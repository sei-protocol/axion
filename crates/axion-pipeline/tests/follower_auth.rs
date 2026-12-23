//! Follower peer authentication before and after PQ hot keys are installed.
//! Installing hot keys is process-wide, so this test runs in its own binary.

use std::sync::Arc;

use axion_p2p::ed25519;
use axion_p2p::handshake::{
    handshake, handshake_as_validator, handshake_as_validator_over, handshake_over, node_id,
    Validator,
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
        None => handshake(io, &node_seed, None).await,
        Some(v) => {
            let addr = advertised(&node_seed);
            handshake_as_validator(
                io,
                &node_seed,
                &addr,
                Validator {
                    seed: &v,
                    evm_rpc: "",
                },
            )
            .await
        }
    };
}

/// Serves one TLS peer handshake across Control, Bulk, and Sync planes,
/// presenting the validator seed given for each plane (`None` omits the claim).
async fn serve_tls(listener: Arc<TcpListener>, node_seed: [u8; 32], claims: [Option<[u8; 32]>; 3]) {
    let id = tls::Identity::from_seed(&node_seed, tls::sig_alg()).unwrap();
    let addr = advertised(&node_seed);
    let accept_plane = |want_plane: Plane, claim: Option<[u8; 32]>| {
        let listener = listener.clone();
        let id = &id;
        let addr = &addr;
        async move {
            let (io, _) = listener.accept().await?;
            let (conn, plane, _) = tls::accept(io, id, None).await?;
            assert_eq!(plane, want_plane);
            match claim {
                None => handshake_over(conn, &node_seed, None).await,
                Some(v) => {
                    handshake_as_validator_over(
                        conn,
                        &node_seed,
                        addr,
                        Validator {
                            seed: &v,
                            evm_rpc: "",
                        },
                    )
                    .await
                }
            }
        }
    };

    let Ok((mut control, _)) = accept_plane(Plane::Control, claims[0]).await else {
        return;
    };
    if control.writer.write_sized(&[0]).await.is_err() || control.writer.flush().await.is_err() {
        return;
    }
    let Ok((mut bulk, _)) = accept_plane(Plane::Bulk, claims[1]).await else {
        return;
    };
    if bulk.reader.read_sized(32).await.is_err() {
        return;
    }
    let Ok((mut sync, _)) = accept_plane(Plane::Sync, claims[2]).await else {
        return;
    };
    let _ = sync.reader.read_sized(32).await;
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
        let res = connect_secret(&peer, &follower_seed).await;
        server.abort();
        let _ = server.await;
        res
    };

    let dial_tls = |server_node: [u8; 32], claims: [Option<[u8; 32]>; 3]| async move {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let peer = peer_for(&listener);
        let server = tokio::spawn(serve_tls(listener, server_node, claims));
        let res = connect_tls(&peer, &follower_seed).await;
        server.abort();
        let _ = server.await;
        res
    };

    // Classical (no hot keys installed): a peer with the right node key and no
    // validator claim is accepted over both SecretConnection and TLS.
    let (_, run) = dial_secret(node_seed, None)
        .await
        .expect("classical SecretConnection without claim");
    run.abort();

    let (_, run) = dial_tls(node_seed, [None, None, None])
        .await
        .expect("classical TLS without claim");
    run.abort();

    // Install PQ hot keys for both committee members.
    let schedule = Schedule::new(vec![(0, Scheme::MlDsa65)]).unwrap();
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
}
