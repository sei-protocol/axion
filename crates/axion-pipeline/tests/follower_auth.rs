//! Follower peer authentication before and after PQ hot keys are installed.
//! Installing hot keys is process-wide, so this test runs in its own binary.

use std::sync::Arc;

use axion_p2p::ed25519;
use axion_p2p::follow::Epochs;
use axion_p2p::giga::{CONSENSUS, STREAM_VALIDATOR_ADDRS};
use axion_p2p::handshake::{
    handshake, handshake_as_validator, handshake_tls, node_id, Giga, Role, Sip9Params, Validator,
};
use axion_p2p::hot::{self, Schedule};
use axion_p2p::tls::{self, Plane};
use axion_p2p::verify::{Committee, Epoch, Member};
use axion_pipeline::following::{connect_secret, connect_tls, Peer};
use axion_pq::hot::{Public, Scheme};
use tokio::net::TcpListener;

fn advertised(node_seed: &[u8; 32]) -> String {
    format!(
        "mconn://{}@127.0.0.1:1",
        node_id(&ed25519::public(node_seed))
    )
}

/// Knows the epochs of these indices, ten roads each, run by the validators of
/// `members`.
struct Known {
    indices: std::ops::Range<u64>,
    members: Vec<[u8; 32]>,
}

impl Epochs for Known {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = road / 10;
        let members = self.members.iter().map(|seed| Member {
            key: ed25519::public(seed),
            joined: 0,
            weight: 1,
        });
        self.indices.contains(&index).then(|| Epoch {
            index,
            first_road: index * 10,
            next_road: (index + 1) * 10,
            committee: Committee::new(CHAIN_ID, members.collect()).unwrap(),
        })
    }
}

struct Single(Epoch);

impl Epochs for Single {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        (road == self.0.first_road).then(|| self.0.clone())
    }
}

async fn check_future_claims(node: [u8; 32], seed: [u8; 32], other: [u8; 32]) {
    let signer = ed25519::public(&seed);
    let node_key = ed25519::public(&node);
    let known = Known {
        indices: 2..4,
        members: vec![seed, other],
    };
    let addr = advertised(&node);
    let val = || Validator {
        seed: &seed,
        evm_rpc: "ws://v",
    };
    let dial = Giga::dial(CHAIN_ID, node_key, Some(signer));
    let accept = Giga::accept(CHAIN_ID);
    for index in [4, 6, u64::MAX] {
        let mut epoch = known.epoch(30).unwrap();
        epoch.index = index;
        let ahead = Single(epoch);
        let server = accept.clone().with_epochs(&ahead, 30);
        let behind = dial.clone().with_epochs(&known, 20);
        let caught_up = dial.clone().with_epochs(&ahead, 30);
        let unpinned = Giga::dial(CHAIN_ID, node_key, None).with_epochs(&known, 20);
        for (client, sync_only) in [
            (behind, Some(true)),
            (caught_up, Some(false)),
            (unpinned, None),
        ] {
            let (a, b) = tokio::io::duplex(128 * 1024);
            let (remote, _) = tokio::join!(
                handshake(a, &[1; 32], None, &client),
                handshake_as_validator(b, &node, &addr, val(), &server)
            );
            match sync_only {
                Some(want) => assert_eq!(remote.unwrap().1.validator.unwrap().sync_only, want),
                None => assert!(remote
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("expected validator")),
            }
        }
        let (a, b) = tokio::io::duplex(128 * 1024);
        let client = Giga::dial(
            CHAIN_ID,
            ed25519::public(&[1; 32]),
            Some(ed25519::public(&other)),
        )
        .with_epochs(&ahead, 30);
        let server = accept.clone().with_epochs(&known, 20);
        let other_addr = advertised(&[1; 32]);
        let behind = Validator {
            seed: &other,
            evm_rpc: "ws://v",
        };
        let (outbound, remote) = tokio::join!(
            handshake_as_validator(a, &node, &addr, val(), &client),
            handshake_as_validator(b, &[1; 32], &other_addr, behind, &server)
        );
        let err = outbound.err().expect("epoch 3 is stale for the dialer");
        assert!(
            err.to_string()
                .contains("not a current or later known epoch"),
            "{err}"
        );
        let claim = remote.unwrap().1.validator.unwrap();
        assert_eq!(claim.key, signer);
        assert!(claim.sync_only);
    }
}

async fn serve_secret(
    listener: Arc<TcpListener>,
    node_seed: [u8; 32],
    known: Known,
    validator_seed: Option<[u8; 32]>,
) {
    let Ok((io, _)) = listener.accept().await else {
        return;
    };
    let giga = Giga::accept(CHAIN_ID).with_epochs(&known, known.indices.start * 10);
    let _ = match validator_seed {
        None => handshake(io, &node_seed, None, &giga).await,
        Some(v) => {
            let addr = advertised(&node_seed);
            handshake_as_validator(
                io,
                &node_seed,
                &addr,
                Validator {
                    seed: &v,
                    evm_rpc: "ws://v",
                },
                &giga,
            )
            .await
        }
    };
}

const CHAIN_ID: u64 = 713_715;
const TEST_NETWORK_ID: &[u8] = b"713715";
const TEST_EPOCH: u64 = 0;

/// Serves one SIP-9 TLS peer handshake across Control, Bulk, and Sync planes,
/// presenting the validator seed given for each plane (`None` omits the claim).
async fn serve_tls(listener: Arc<TcpListener>, node_seed: [u8; 32], claims: [Option<[u8; 32]>; 3]) {
    let id = tls::Identity::from_seed(&node_seed, tls::sig_alg()).unwrap();
    let addr = advertised(&node_seed);
    let accept_plane = |want_plane: Option<Plane>, claims: [Option<[u8; 32]>; 3]| {
        let listener = listener.clone();
        let id = &id;
        let addr = &addr;
        async move {
            let (io, _) = listener.accept().await?;
            let (conn, plane, client_rpk) = tls::accept(io, id, None).await?;
            if let Some(want) = want_plane {
                assert_eq!(plane, want);
            }
            let claim = match plane {
                Plane::Control => claims[0],
                Plane::Bulk => claims[1],
                Plane::Sync => claims[2],
            };
            let params = Sip9Params {
                role: Role::Server,
                network_id: TEST_NETWORK_ID,
                epoch: TEST_EPOCH,
                plane,
                client_spki: &client_rpk,
                server_spki: id.rpk(),
                node_seed: &node_seed,
                self_addr: claim.map(|_| addr.as_str()),
                validator: claim.as_ref().map(|v| Validator {
                    seed: v,
                    evm_rpc: "ws://v",
                }),
                pex_addrs: &[],
            };
            let (conn, peer) = handshake_tls(conn, &params).await?;
            Ok::<_, std::io::Error>((conn, plane, peer))
        }
    };

    let Ok((mut control, _, _)) = accept_plane(Some(Plane::Control), claims).await else {
        return;
    };
    if control.writer.write(&[0x00]).await.is_err() || control.writer.flush().await.is_err() {
        return;
    }
    let c0 = control.challenge;
    let mut got_bulk = false;
    let mut got_sync = false;
    for _ in 0..2 {
        let Ok((mut aux, plane, _)) = accept_plane(None, claims).await else {
            return;
        };
        let mut handle = [0u8; 32];
        if aux.reader.read_exact(&mut handle).await.is_err() || handle != c0 {
            return;
        }
        match plane {
            Plane::Bulk => got_bulk = true,
            Plane::Sync => got_sync = true,
            Plane::Control => return,
        }
    }
    if got_bulk && got_sync {
        let _ = control.writer.write(&[0x01]).await;
        let _ = control.writer.flush().await;
    }
}

#[tokio::test]
async fn pq_committee_requires_expected_validator_claim_on_every_plane() {
    let follower_seed = [1u8; 32];
    let node_seed = [2u8; 32];
    let wrong_node = [5u8; 32];
    let val_a = [3u8; 32];
    let val_b = [4u8; 32];
    let rotated = [6; 32];

    let peer_for = |listener: &TcpListener| Peer {
        validator_key: ed25519::public(&val_a),
        node_key: ed25519::public(&node_seed),
        address: listener.local_addr().unwrap().to_string(),
        tls_rpk: None,
    };

    // The dialer knows epochs 2 and 3, and the server those of `at`.
    let dial_known = |server_node, claim, at: std::ops::Range<u64>, members| async move {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let mut peer = peer_for(&listener);
        if claim == Some(rotated) {
            peer.validator_key = ed25519::public(&rotated);
        }
        let known = Known {
            indices: at,
            members: vec![val_a, val_b, rotated],
        };
        let server = tokio::spawn(serve_secret(listener, server_node, known, claim));
        let known = Known {
            indices: 2..4,
            members,
        };
        let res = connect_secret(&peer, &follower_seed, CHAIN_ID, &known, 20).await;
        server.abort();
        let _ = server.await;
        res
    };

    let dial_secret = |server_node, claim| dial_known(server_node, claim, 2..4, vec![val_a, val_b]);

    let dial_tls = |server_node: [u8; 32], claims: [Option<[u8; 32]>; 3]| async move {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let peer = peer_for(&listener);
        let server = tokio::spawn(serve_tls(listener, server_node, claims));
        let res = connect_tls(&peer, &follower_seed, TEST_NETWORK_ID, TEST_EPOCH).await;
        server.abort();
        let _ = server.await;
        res
    };

    // Classical (no hot keys installed): a peer with the right node key and no
    // validator claim is refused over SecretConnection, as sei-chain does, and
    // accepted over TLS.
    let err = dial_secret(node_seed, None).await.err().unwrap();
    assert!(err.to_string().contains("did not prove"), "got {err}");

    let (_, run) = dial_tls(node_seed, [None, None, None])
        .await
        .expect("classical TLS without claim");
    run.abort();

    // Install PQ hot keys with a multi-epoch schedule (MlDsa65 at epoch 0,
    // Shake192f at epoch 3) so SecretConnection claims cross a scheme change and
    // TLS ones always use the final scheme.
    let schedule = Schedule::new(vec![(0, Scheme::MlDsa65), (3, Scheme::Shake192f)]).unwrap();
    assert_eq!(schedule.at(u64::MAX), Scheme::Shake192f);
    let keys = [val_a, val_b, rotated].into_iter().flat_map(|seed| {
        let member = ed25519::public(&seed);
        let seed = if seed == rotated { [7; 32] } else { seed };
        [Scheme::MlDsa65, Scheme::Shake192f].map(move |scheme| {
            let hot = hot::hot_key(scheme, &seed).public();
            (member, Public::new(scheme, &hot).unwrap())
        })
    });
    hot::install(CHAIN_ID, schedule, keys).unwrap();
    check_future_claims(node_seed, val_a, val_b).await;

    // SecretConnection: missing/wrong validator claim or wrong node key is rejected.
    for (server_node, claim, want_err) in [
        (node_seed, None, Some("did not prove its validator key")),
        (node_seed, Some(val_b), Some("different validator key")),
        (wrong_node, Some(val_a), Some("different node key")),
        (node_seed, Some(val_a), None),
    ] {
        let res = dial_secret(server_node, claim).await;
        match want_err {
            Some(msg) => {
                let err = res.err().expect("must reject invalid peer identity");
                assert!(err.to_string().contains(msg), "got {err}");
            }
            None => {
                let (_, run) = res.expect("valid PQ validator claim over SecretConnection");
                run.abort();
            }
        }
    }

    // A known epoch requires membership. Only a newer epoch allows sync alone.
    for (at, members, want_err) in [
        (1..3, vec![val_a], None),
        (2..4, vec![val_a], None),
        (
            0..2,
            vec![val_a],
            Some("not a current or later known epoch"),
        ),
        (3..5, vec![val_a], None),
        (5..7, vec![val_b], None),
        (2..4, vec![val_b], Some("not a member of epoch 3")),
    ] {
        let res = dial_known(node_seed, Some(val_a), at.clone(), members).await;
        match want_err {
            Some(msg) => {
                let err = res.err().expect("must reject the claimed epoch");
                assert!(err.to_string().contains(msg), "{at:?}: got {err}");
            }
            None => {
                let (mux, run) = res.unwrap_or_else(|e| panic!("{at:?}: {e}"));
                if at.end > 4 {
                    for rpc in [CONSENSUS, STREAM_VALIDATOR_ADDRS] {
                        assert_eq!(
                            rpc.call(&mux).await.err().unwrap().kind(),
                            std::io::ErrorKind::InvalidInput
                        );
                    }
                }
                run.abort();
            }
        }
    }
    for (node, seed, message) in [
        (node_seed, val_b, "different validator key"),
        (wrong_node, val_a, "different node key"),
        (node_seed, rotated, "bad validator claim signature"),
    ] {
        let err = dial_known(node, Some(seed), 3..5, vec![val_a])
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains(message), "{err}");
    }

    // TLS: control, bulk, and sync planes must each prove both expected keys.
    for (server_node, claims, want_err) in [
        (
            node_seed,
            [None, Some(val_a), Some(val_a)],
            Some("did not prove its validator key"),
        ),
        (
            node_seed,
            [Some(val_b), Some(val_a), Some(val_a)],
            Some("different validator key"),
        ),
        (
            wrong_node,
            [Some(val_a), Some(val_a), Some(val_a)],
            Some("different node key"),
        ),
        (
            node_seed,
            [Some(val_a), None, Some(val_a)],
            Some("did not prove its validator key"),
        ),
        (
            node_seed,
            [Some(val_a), Some(val_a), Some(val_b)],
            Some("different validator key"),
        ),
        (node_seed, [Some(val_a), Some(val_a), Some(val_a)], None),
    ] {
        let res = dial_tls(server_node, claims).await;
        match want_err {
            Some(msg) => {
                let err = res
                    .err()
                    .expect("must reject invalid peer identity on TLS plane");
                assert!(err.to_string().contains(msg), "got {err}");
            }
            None => {
                let (_, run) = res.expect("valid PQ validator claim over TLS");
                run.abort();
            }
        }
    }

    // A validator proof signed with the earlier epoch-0 scheme (MlDsa65) is
    // rejected once a later scheme (Shake192f) is scheduled.
    let (a, b) = tokio::io::duplex(64 * 1024);
    let challenge = [0x33u8; 32];
    let c_spki = b"client-spki";
    let s_spki = b"server-spki";
    let mut c_conn = axion_p2p::secret::SecretConnection::sealed_below(a, challenge);
    let s_conn = axion_p2p::secret::SecretConnection::sealed_below(b, challenge);
    let server_task = tokio::spawn(async move {
        let s_params = Sip9Params {
            role: Role::Server,
            network_id: TEST_NETWORK_ID,
            epoch: 1,
            plane: Plane::Control,
            client_spki: c_spki,
            server_spki: s_spki,
            node_seed: &node_seed,
            self_addr: None,
            validator: Some(Validator {
                seed: &val_b,
                evm_rpc: "ws://v",
            }),
            pex_addrs: &[],
        };
        handshake_tls(s_conn, &s_params).await
    });

    // Build a valid SIP-9 client frame for epoch 0, signing the validator proof
    // with epoch 0's MlDsa65 scheme instead of the final scheduled scheme.
    fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn put_lp(out: &mut Vec<u8>, b: &[u8]) {
        put_uvarint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn put_tag_varint(out: &mut Vec<u8>, tag: u64, v: u64) {
        put_uvarint(out, tag << 3);
        put_uvarint(out, v);
    }
    fn put_tag_bytes(out: &mut Vec<u8>, tag: u64, b: &[u8]) {
        put_uvarint(out, (tag << 3) | 2);
        put_lp(out, b);
    }
    let c_node_pub = ed25519::public(&follower_seed);
    let c_val_pub = ed25519::public(&val_a);
    let mut transcript = Vec::new();
    transcript.push(Role::Client as u8);
    put_lp(&mut transcript, TEST_NETWORK_ID);
    transcript.extend_from_slice(&0u64.to_be_bytes());
    put_lp(&mut transcript, Plane::Control.alpn());
    transcript.extend_from_slice(&challenge);
    put_lp(&mut transcript, c_spki);
    put_lp(&mut transcript, s_spki);
    transcript.extend_from_slice(&c_node_pub);
    put_lp(&mut transcript, &c_val_pub);
    put_lp(&mut transcript, &[]);
    put_lp(&mut transcript, &[]);
    let mut node_input = b"SEI_GIGA_NODE_HANDSHAKE_V2".to_vec();
    node_input.extend_from_slice(&transcript);
    let node_sig = ed25519::sign(&follower_seed, None, &node_input);
    let earlier_val_sig =
        hot::sign_context(0, &val_a, b"SEI_GIGA_VALIDATOR_HANDSHAKE_V2", &transcript);

    let mut payload = Vec::new();
    put_tag_varint(&mut payload, 1, 1);
    put_tag_bytes(&mut payload, 2, TEST_NETWORK_ID);
    put_tag_varint(&mut payload, 3, 0);
    put_tag_bytes(&mut payload, 4, &c_node_pub);
    put_tag_bytes(&mut payload, 5, &node_sig);
    put_tag_bytes(&mut payload, 8, &c_val_pub);
    put_tag_bytes(&mut payload, 9, &earlier_val_sig);
    let mut frame = Vec::new();
    put_uvarint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    c_conn.writer.write(&frame).await.unwrap();
    c_conn.writer.flush().await.unwrap();

    let err = server_task
        .await
        .unwrap()
        .err()
        .expect("validator proof using earlier scheduled scheme must be rejected");
    assert!(
        err.to_string().contains("validator_signature"),
        "expected validator_signature error, got: {err}"
    );
    drop(c_conn);
}
