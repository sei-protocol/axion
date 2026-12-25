//! Follower peer authentication before and after PQ hot keys are installed.
//! Installing hot keys is process-wide, so this test runs in its own binary.

use std::sync::Arc;

use axion_p2p::ed25519;
use axion_p2p::handshake::{
    handshake, handshake_as_validator, handshake_tls, node_id, Giga, Role, Sip9Params, Validator,
};
use axion_p2p::hot::{self, Schedule};
use axion_p2p::tls::{self, Plane};
use axion_pipeline::following::{connect_secret, connect_tls, Peer};
use axion_pq::hot::{Public, Scheme};
use tokio::net::TcpListener;

fn advertised(node_seed: &[u8; 32]) -> String {
    format!(
        "mconn://{}@127.0.0.1:1",
        node_id(&ed25519::public(node_seed))
    )
}

async fn serve_secret(
    listener: Arc<TcpListener>,
    node_seed: [u8; 32],
    validator_seed: Option<[u8; 32]>,
) {
    let Ok((io, _)) = listener.accept().await else {
        return;
    };
    let _ = match validator_seed {
        None => handshake(io, &node_seed, None, &Giga::accept(CHAIN_ID)).await,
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
                &Giga::accept(CHAIN_ID),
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

    let peer_for = |listener: &TcpListener| Peer {
        validator_key: ed25519::public(&val_a),
        node_key: ed25519::public(&node_seed),
        address: listener.local_addr().unwrap().to_string(),
        tls_rpk: None,
    };

    let dial_secret = |server_node: [u8; 32], claim: Option<[u8; 32]>| async move {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let peer = peer_for(&listener);
        let server = tokio::spawn(serve_secret(listener, server_node, claim));
        let res = connect_secret(&peer, &follower_seed, CHAIN_ID).await;
        server.abort();
        let _ = server.await;
        res
    };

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
    // Shake192f at epoch 1) so tests verify that validator handshakes always
    // use the final scheduled scheme and cannot be downgraded via peer epoch.
    let schedule = Schedule::new(vec![(0, Scheme::MlDsa65), (1, Scheme::Shake192f)]).unwrap();
    let keys = [val_a, val_b].into_iter().flat_map(|seed| {
        let member = ed25519::public(&seed);
        [Scheme::MlDsa65, Scheme::Shake192f].map(move |scheme| {
            let hot = hot::hot_key(scheme, &seed).public();
            (member, Public::new(scheme, &hot).unwrap())
        })
    });
    hot::install(1, schedule, keys).unwrap();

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
