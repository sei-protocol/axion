//! Committee signatures once hot keys are installed. Installing is
//! process-wide, so these checks have a test binary of their own.

use axion_p2p::autobahn::{
    lane_proposal_hash, msg_hash, AppProposal, AppQc, Block, LaneProposal, MsgKind, PublicKey,
    Signature, SignedAppVote, StreamQcsReq,
};
use axion_p2p::hot::{self, Cert};
use axion_p2p::rewards::{valid_frame, Evidence};
use axion_p2p::verify::{verify_app_qc, Committee, Epoch, Member, TAG};
use axion_p2p::{ed25519, giga, mux::Mux, secret::SecretConnection};
use axion_pq::hot::Scheme;
use axion_pq::root;

#[tokio::test]
async fn an_installed_committee_signs_and_agrees_post_quantum() {
    let seeds = [[1u8; 32], [2; 32]];
    let [a, b] = seeds.map(|seed| ed25519::public(&seed));
    let msg = [9u8; 32];
    let classical = hot::sign(0, &seeds[0], &msg);
    assert!(hot::verify(0, &a, &msg, &classical));

    let root = root::Key::from_seed(&[3; 32]);
    let certified = [Scheme::MlDsa87, Scheme::Shake192f].map(|scheme| {
        let cert = Cert::issue(&root, &seeds[0], scheme, 0);
        assert_eq!(Cert::decode(&cert.encode()), Some(cert.clone()));
        (a, cert.verify(&root.public(), &a).unwrap())
    });
    // Only `a` is installed.
    let schedule =
        || hot::Schedule::new(vec![(0, Scheme::MlDsa87), (5, Scheme::Shake192f)]).unwrap();
    assert!(hot::install(1, schedule(), [certified[0].clone()]).is_err());
    for (_, key) in &certified {
        assert_eq!(
            hot::install(
                1,
                schedule(),
                certified.clone().into_iter().chain([(b, key.clone())])
            ),
            Err("duplicate PQ public key")
        );
    }
    hot::install(1, schedule(), certified).unwrap();
    assert!(hot::check_signer(&seeds[0]).is_ok());
    assert!(hot::check_signer(&seeds[1]).is_err());
    let [registered, unregistered] = [a, b].map(|key| Member {
        key,
        weight: 1,
        joined: 0,
    });
    assert!(Committee::new(713715, vec![registered, unregistered]).is_err());
    assert!(Committee::new(713715, vec![registered, registered]).is_err());

    let sig = hot::sign(4, &seeds[0], &msg);
    assert_eq!(sig.len(), Scheme::MlDsa87.signature_len());
    assert!(hot::verify(4, &a, &msg, &sig));
    let key = hot::hot_key(Scheme::MlDsa87, &seeds[0]).public();
    assert!(axion_pq::account::verify(
        Scheme::MlDsa87 as u8,
        &key,
        &msg,
        &sig
    ));
    let backup = hot::sign(5, &seeds[0], &msg);
    assert_eq!(backup.len(), Scheme::Shake192f.signature_len());
    assert!(hot::verify(5, &a, &msg, &backup));
    let key = hot::hot_key(Scheme::Shake192f, &seeds[0]).public();
    assert!(axion_pq::account::verify(
        Scheme::Shake192f as u8,
        &key,
        &msg,
        &backup
    ));
    assert!(!hot::verify(4, &a, &msg, &backup));
    assert!(!hot::verify(5, &a, &msg, &sig));
    let block = Block::default();
    let before = lane_proposal_hash(&block, Some(0));
    let after = lane_proposal_hash(&block, Some(5));
    assert_eq!(
        before,
        msg_hash(
            MsgKind::LaneProposalV3,
            &LaneProposal {
                epoch_index: Some(0),
                block: Some(block.clone())
            },
        ),
    );
    let proposed = hot::sign(0, &seeds[0], &before);
    assert!(hot::verify(0, &a, &before, &proposed));
    assert!(!hot::verify(0, &a, &after, &proposed));
    assert!(!hot::verify(5, &a, &before, &proposed));
    assert!(
        hot::verify(4, &a, &msg, &sig),
        "a remembered signature verifies"
    );
    assert!(!hot::verify(4, &a, &[8; 32], &sig));
    assert!(!hot::verify_tagged(5, &a, b"other", &msg, &backup));
    assert!(!hot::verify(4, &a, &msg, &sig[1..]));
    assert!(
        !hot::verify(4, &a, &msg, &classical),
        "ed25519 no longer signs"
    );
    assert!(ed25519::verify(
        &a,
        Some(TAG),
        &msg,
        &classical.try_into().unwrap()
    ));
    let other = hot::sign(4, &seeds[1], &msg);
    assert!(!hot::verify(4, &b, &msg, &other), "b has no hot key");
    assert!(!hot::verify(4, &a, &msg, &other));

    // Check an old proof after the switch, and a valid signature on the
    // same digest made with the wrong epoch's key.
    for (index, wrong) in [(5, 4), (4, 5)] {
        let epoch = Epoch {
            index,
            first_road: 10,
            next_road: 20,
            committee: Committee::new(
                713715,
                vec![Member {
                    key: a,
                    weight: 1,
                    joined: 0,
                }],
            )
            .unwrap(),
        };
        let vote = AppProposal {
            chain_id: Some(713715),
            epoch_index: Some(index),
            road_index: Some(12),
            app_hash: Some(msg.to_vec()),
        };
        let digest = msg_hash(MsgKind::AppVote, &vote);
        let qc = |at| AppQc {
            vote: Some(vote.clone()),
            sigs: vec![Signature {
                key: Some(PublicKey {
                    ed25519: Some(a.to_vec()),
                }),
                sig: Some(hot::sign(at, &seeds[0], &digest)),
            }],
        };
        assert_eq!(verify_app_qc(&qc(index), &epoch).unwrap(), vote);
        assert!(verify_app_qc(&qc(wrong), &epoch).is_err());
        let qc = qc(index);
        let attestation = SignedAppVote {
            msg: qc.vote,
            sig: qc.sigs.into_iter().next(),
        };
        let bytes = Evidence::app([7; 32], &seeds[0], attestation).to_bytes();
        let evidence = Evidence::from_bytes(&bytes).unwrap();
        assert_eq!(evidence.verify([7; 32], &epoch).unwrap().commitment, msg);
        assert!(evidence.verify([8; 32], &epoch).is_none());
        assert!(valid_frame(&[bytes.clone(), bytes]));
    }

    // Connections of this process are now hybrid, and refuse a classical peer.
    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::agree(y, true));
    let (x, y) = (x.unwrap(), y.unwrap());
    assert_eq!(x.challenge, y.challenge);

    // Exercise the negotiated stream size, not the quorum, with 40 signatures.
    let server = Mux::new(giga::server_config());
    let client = Mux::new(giga::client_config());
    let sig = Signature {
        key: Some(PublicKey {
            ed25519: Some(a.to_vec()),
        }),
        sig: Some(backup),
    };
    let qc = AppQc {
        vote: Some(AppProposal {
            chain_id: Some(713715),
            epoch_index: Some(5),
            road_index: Some(12),
            app_hash: Some(msg.to_vec()),
        }),
        sigs: vec![sig; giga::SHAKE_MEMBERS],
    };
    let transfer = async {
        let (send, recv) = tokio::join!(
            giga::STREAM_APP_QCS.serve(&server),
            giga::stream_app_qcs(&client, 0)
        );
        let send = send.unwrap();
        send.recv_msg::<StreamQcsReq>().await.unwrap();
        send.send_msg(&qc).await.unwrap();
        assert!(recv.unwrap().recv_msg::<AppQc>().await.unwrap() == qc);
    };
    tokio::select! {
        result = server.run(x.reader, x.writer) => panic!("server: {result:?}"),
        result = client.run(y.reader, y.writer) => panic!("client: {result:?}"),
        () = transfer => {}
    }

    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::agree(y, false));
    assert!(x.is_err() && y.is_err());
}
