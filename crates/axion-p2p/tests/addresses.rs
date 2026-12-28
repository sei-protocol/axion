//! The PQ schedule is process-wide. Cross its scheme boundary on one connection.
#![cfg(feature = "pq")]

use std::collections::HashSet;
use std::time::Duration;

use axion_p2p::addrs::{
    run_validator_addrs_client, serve_validator_addrs, sign_announcement, verify_announcement,
    Anchor, AnchorEpoch, DialTarget, ValidatorAddrs, MAX_HOSTNAME_LEN,
};
use axion_p2p::autobahn::{msg_hash, MsgKind, ValidatorAddrMsg};
use axion_p2p::hot::{self, Cert, Schedule};
use axion_p2p::verify::TAG;
use axion_p2p::{ed25519, giga, mux::Mux, secret::SecretConnection, serve};
use axion_pq::hot::Scheme;
use axion_pq::root;
use prost::Message;

#[tokio::test]
async fn addresses_follow_the_signed_epoch() {
    let seed = [1; 32];
    let validator = ed25519::public(&seed);
    let root = root::Key::from_seed(&[3; 32]);
    let schemes = [Scheme::MlDsa87, Scheme::Shake192f];
    let keys = schemes.map(|scheme| {
        let cert = Cert::issue(&root, &seed, scheme, 1);
        (validator, cert.verify(&root.public(), &validator).unwrap())
    });
    let schedule = Schedule::new(vec![(0, schemes[0]), (1, schemes[1])]).unwrap();
    hot::install(1, schedule, keys).unwrap();
    let target = DialTarget {
        node_key: [7; 32],
        hostname: "a".repeat(MAX_HOSTNAME_LEN),
        port: u16::MAX,
    };
    let epoch = |index| AnchorEpoch {
        index,
        members: HashSet::from([validator]),
    };
    let both = Anchor::new(1, vec![epoch(0), epoch(1)]);
    let source = ValidatorAddrs::new(both.clone(), true);
    assert!(source
        .publish(&seed, &target, |_| Err(std::io::Error::other(
            "unavailable"
        )))
        .is_err());
    assert!(source.is_empty());
    source.publish(&seed, &target, |_| Ok(3)).unwrap();
    assert_eq!(source.len(), 2);
    let [current, next] = [0, 1].map(|i| source.get_for_epoch(&validator, i).unwrap());
    for (i, entry) in [(0, &current), (1, &next)] {
        let msg = entry.wire.msg.as_ref().unwrap();
        assert_eq!(msg.epoch_index, Some(i));
        let digest = msg_hash(MsgKind::ValidatorAddrAnnouncement, msg);
        let sig = entry.wire.sig.as_ref().unwrap().sig.as_ref().unwrap();
        let scheme = schemes[i as usize];
        let key = hot::hot_key(scheme, &seed).public();
        assert!(axion_pq::account::verify(scheme as u8, &key, &digest, sig));
        for wrong in [
            hot::sign(1 - i, &seed, &digest),
            ed25519::sign(&seed, Some(TAG), &digest).to_vec(),
        ] {
            let mut bad = entry.wire.clone();
            bad.sig.as_mut().unwrap().sig = Some(wrong);
            assert!(verify_announcement(&bad, 1).is_err());
        }
    }
    let mut invalid = current.wire.clone();
    invalid.sig.as_mut().unwrap().sig.as_mut().unwrap()[0] ^= 1;
    assert!(source.receive(&invalid).is_err());
    invalid.msg.as_mut().unwrap().version = Some(2);
    source.receive(&invalid).unwrap();
    assert_eq!(source.get(&validator).unwrap().version, 3);
    let mut missing = current.wire.clone();
    missing.msg.as_mut().unwrap().epoch_index = None;
    assert!(verify_announcement(&missing, 1)
        .unwrap_err()
        .to_string()
        .contains("missing announcement epoch"));
    let mut tampered = next.wire.clone();
    tampered.msg.as_mut().unwrap().epoch_index = Some(2);
    assert!(verify_announcement(&tampered, 1).is_err());
    assert!(verify_announcement(&current.wire, 2).is_err());
    let mut unknown = current.wire.clone();
    unknown.sig.as_mut().unwrap().key.as_mut().unwrap().ed25519 = Some(vec![9; 32]);
    assert!(verify_announcement(&unknown, 1).is_err());

    let only_next = ValidatorAddrs::new(both.clone(), true);
    only_next.receive(&next.wire).unwrap();
    assert!(only_next.get(&validator).is_none());

    let destination = ValidatorAddrs::new(both, true);
    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let server = Mux::new(giga::server_config());
    let client = Mux::new(giga::client_config());
    let exchange = async {
        let mut changes = destination.subscribe_changes();
        while destination.len() != 2 {
            changes.changed().await.unwrap();
        }
        assert_eq!(destination.get(&validator), Some(current.clone()));
        assert_eq!(destination.get_for_epoch(&validator, 1), Some(next.clone()));
    };
    tokio::select! {
        r = server.run(x.reader, x.writer) => panic!("server: {r:?}"),
        r = client.run(y.reader, y.writer) => panic!("client: {r:?}"),
        r = serve_validator_addrs(&server, source.clone()) => panic!("serve: {r:?}"),
        r = run_validator_addrs_client(&client, destination.clone()) => panic!("client: {r:?}"),
        r = tokio::time::timeout(Duration::from_secs(10), exchange) => r.unwrap(),
    }

    let mut moved = target.clone();
    moved.port -= 1;
    let conflict = sign_announcement(&seed, 1, 0, 3, &moved).unwrap();
    source.receive(&conflict.wire).unwrap();
    assert_eq!(source.get(&validator), Some(current.clone()));
    source.publish(&seed, &target, |v| Ok(v + 1)).unwrap();
    assert_eq!(source.get(&validator).unwrap().version, 4);
    assert_eq!(source.get_for_epoch(&validator, 1).unwrap().version, 3);

    let updated = sign_announcement(&seed, 1, 1, 4, &moved).unwrap();
    destination.receive(&updated.wire).unwrap();
    destination.receive(&next.wire).unwrap();
    assert_eq!(destination.get(&validator).unwrap().target, target);
    // Retire the stream after its last frame arrives but before processing it.
    let queued = ValidatorAddrMsg {
        epoch: Some(0),
        announcement: Some(current.wire.clone()),
    }
    .encode_to_vec();
    destination.set_anchor(Anchor::new(1, vec![epoch(1)]));
    let frame = ValidatorAddrMsg::decode(queued.as_slice()).unwrap();
    destination.receive(&frame.announcement.unwrap()).unwrap();
    assert_eq!(destination.get(&validator).unwrap().target, moved);
    assert_eq!(destination.len(), 1);
    assert!(destination.get_for_epoch(&validator, 0).is_none());

    // Both epochs are known. A valid signature for epoch zero must not
    // travel on the epoch-one stream, even for the same validator.
    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let server = Mux::new(giga::server_config());
    let client = Mux::new(giga::client_config());
    let mismatch = async {
        let stream = giga::STREAM_VALIDATOR_ADDRS.call(&client).await.unwrap();
        assert!(stream.send(&vec![0; 40_961]).await.is_err());
        let mut hello = ValidatorAddrMsg {
            epoch: Some(1),
            announcement: None,
        }
        .encode_to_vec();
        // Pad the hello with an unknown bytes field up to the exact limit.
        hello.push(0x1a);
        prost::encoding::encode_varint(40_960 - 6, &mut hello);
        hello.resize(40_960, 0);
        stream.send(&hello).await.unwrap();
        stream
            .send_msg(&ValidatorAddrMsg {
                epoch: Some(1),
                announcement: Some(current.wire.clone()),
            })
            .await
            .unwrap();
        std::future::pending::<()>().await;
    };
    tokio::select! {
        r = server.run(x.reader, x.writer) => panic!("server: {r:?}"),
        r = client.run(y.reader, y.writer) => panic!("client: {r:?}"),
        r = serve_validator_addrs(&server, source) => {
            let err = r.unwrap_err();
            assert!(serve::is_refused(&err) && err.to_string().contains("signed epoch mismatch"), "{err}");
        },
        _ = tokio::time::timeout(Duration::from_secs(10), mismatch) => panic!("accepted mismatched epoch"),
    }
}
