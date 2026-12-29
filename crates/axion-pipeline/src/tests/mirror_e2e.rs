//! End-to-end state-sync restore over local HTTP mirrors:
//! kill-and-resume staging, one bad mirror rejected by 2-source agreement and
//! failover, concurrent `S+1` road + AppQC buffering during import, and live
//! road replay matching the source chain's certified `AppHash` and state LtHash.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use axion_giga::block::{decode, unix_nanos, Block};
use axion_p2p::autobahn::{
    hash, msg_hash, AppProposal, AppQc, CommitQc, CommitVote, FullCommitQc, MsgKind, PublicKey,
    RoadBlockHeader, Signature, Timestamp,
};
use axion_p2p::follow::RoadBlock;
use axion_p2p::verify::Road;
use axion_state_sync::{AnchorSource, Params, TrustAnchor};
use axion_storage::{import, Backend, Retention};
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::validator_following::{chain_from_genesis, production_genesis};
use super::*;
use crate::following::replay_buffered_roads;
use crate::mirror::{fetch_snapshot, MirrorConfig};
use crate::road_buffer::{buffer_during_import, BufferedAppQc, RoadBufferConfig};
use crate::state_sync;

async fn spawn_http_mirror(
    routes: HashMap<String, Vec<u8>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let routes = Arc::clone(&routes);
                    async move {
                        let path = req.uri().path().to_owned();
                        let resp = match routes.get(&path) {
                            Some(body) => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body.clone())))
                                .unwrap(),
                            None => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, hyper::Error>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

fn mirror_routes_from_snapshot(snap_root: &Path, road: u64) -> HashMap<String, Vec<u8>> {
    let mut routes = HashMap::new();
    let prefix = format!("/snapshots/{road:020}");
    let snap_dir = snap_root.join("snapshots").join(format!("{road:020}"));
    routes.insert(
        format!("{prefix}/manifest.id"),
        fs::read(snap_dir.join("manifest.id")).unwrap(),
    );
    routes.insert(
        format!("{prefix}/proof.pb"),
        fs::read(snap_dir.join("proof.pb")).unwrap(),
    );
    for shard in fs::read_dir(snap_root.join("objects")).unwrap() {
        let shard = shard.unwrap();
        let shard_name = shard.file_name().into_string().unwrap();
        for obj in fs::read_dir(shard.path()).unwrap() {
            let obj = obj.unwrap();
            let obj_name = obj.file_name().into_string().unwrap();
            routes.insert(
                format!("/objects/{shard_name}/{obj_name}"),
                fs::read(obj.path()).unwrap(),
            );
        }
    }
    routes
}

#[tokio::test]
async fn mirror_restore_kill_resume_bad_mirror_and_live_road_follow() {
    let seed = [7u8; 32];
    let key = axion_p2p::ed25519::public(&seed);
    let mut doc = production_genesis(key, false);
    doc["epoch"]["epoch_length"] = 100.into();

    let src_data = tempfile::tempdir().unwrap();
    let snap_root = tempfile::tempdir().unwrap();
    let mut source = chain_from_genesis(&doc);
    source.store = Some(Arc::from(
        Backend::Redb.open(src_data.path(), Retention::ALL).unwrap(),
    ));
    source.state_sync = Some(
        state_sync::Producer::new(snap_root.path().to_path_buf(), 4, source.epochs.clone())
            .unwrap(),
    );

    let chain_id = source.network.evm.chain_id;
    let sign_commit = |header: RoadBlockHeader| -> CommitQc {
        let epoch = header.epoch_index.unwrap();
        let msg = CommitVote {
            header: Some(header),
            view_number: Some(0),
        };
        let digest = msg_hash(MsgKind::CommitVote, &msg);
        let sig = axion_p2p::hot::sign(epoch, &seed, &digest);
        CommitQc {
            vote: Some(msg),
            sigs: vec![Signature {
                key: Some(PublicKey {
                    ed25519: Some(key.to_vec()),
                }),
                sig: Some(sig),
            }],
        }
    };
    let sign_app = |road: u64, epoch: u64, app_hash: [u8; 32]| -> AppQc {
        let proposal = AppProposal {
            road_index: Some(road),
            epoch_index: Some(epoch),
            app_hash: Some(app_hash.to_vec()),
            chain_id: Some(chain_id),
        };
        let digest = msg_hash(MsgKind::AppVote, &proposal);
        let sig = axion_p2p::hot::sign(epoch, &seed, &digest);
        AppQc {
            vote: Some(proposal),
            sigs: vec![Signature {
                key: Some(PublicKey {
                    ed25519: Some(key.to_vec()),
                }),
                sig: Some(sig),
            }],
        }
    };

    let execute_road = |c: &mut Chain, height: u64| -> (RoadBlockHeader, [u8; 32], AppQc) {
        let timestamp = 1_767_225_600 + height;
        let header = RoadBlockHeader {
            index: Some(height),
            epoch_index: Some(0),
            timestamp: Some(Timestamp {
                seconds: Some(timestamp as i64),
                nanos: Some(0),
            }),
            parent_hash: (height > 1).then(|| c.tip.block_hash.to_vec()),
            chain_id: Some(chain_id),
            ..Default::default()
        };
        let block = Block {
            height,
            timestamp,
            time_nanos: unix_nanos(timestamp, 0),
            prevrandao: axion_giga::block::prevrandao(timestamp, 0),
            hash: hash(&header),
            txs: vec![],
        };
        let decoded = decode(&c.network, block).with_producers(vec![]);
        let (sealed, _) = c.hash_and_execute_next(c.execute_road(decoded), None);
        c.apply_road(sealed).unwrap();
        c.hand_off().unwrap();
        let app_hash = c.tip.app_hash;
        let app_qc = sign_app(height, 0, app_hash);
        if let Some(s) = &mut c.state_sync {
            let full = FullCommitQc {
                qc: Some(sign_commit(header.clone())),
                headers: vec![],
            };
            s.verified(height, full, vec![]);
        }
        c.receive_qc(height, app_hash, &app_qc).unwrap();
        c.settle().unwrap();
        (header, app_hash, app_qc)
    };

    // Execute roads 1..=4 and wait for the chapter 04 snapshot at road 4.
    let snap_road = 4u64;
    for h in 1..=snap_road {
        execute_road(&mut source, h);
    }
    source.save().unwrap();
    if let Some(s) = &mut source.state_sync {
        s.poll(source.hashes.checked);
        s.wait();
    }
    let snap_dir = snap_root
        .path()
        .join("snapshots")
        .join(format!("{snap_road:020}"));
    assert!(
        state_sync::is_snapshot_dir(&snap_dir),
        "expected chapter 04 snapshot at {}",
        snap_dir.display()
    );

    // Continue producing live roads 5..=8 on the source chain.
    let mut live_roads = Vec::new();
    let mut live_qcs = Vec::new();
    for h in (snap_road + 1)..=(snap_road + 4) {
        let (header, app_hash, app_qc) = execute_road(&mut source, h);
        live_roads.push(RoadBlock {
            road: Road {
                hash: hash(&header),
                header,
                header_hashes: vec![],
            },
            blocks: vec![],
            qc: FullCommitQc::default(),
        });
        live_qcs.push(BufferedAppQc {
            road: h,
            app_hash,
            qc: app_qc,
        });
    }

    // Spin up 3 local HTTP mirrors: 2 good + 1 bad (wrong manifest.id & corrupt objects).
    let good_routes = mirror_routes_from_snapshot(snap_root.path(), snap_road);
    let mut bad_routes = good_routes.clone();
    bad_routes.insert(
        format!("/snapshots/{snap_road:020}/manifest.id"),
        format!("{}\n", hex::encode([0xeeu8; 32])).into_bytes(),
    );
    for (k, v) in &mut bad_routes {
        if k.starts_with("/objects/") {
            v.iter_mut().for_each(|b| *b ^= 0xff);
        }
    }

    let (bad_url, bad_h) = spawn_http_mirror(bad_routes).await;
    let (good_a, good_a_h) = spawn_http_mirror(good_routes.clone()).await;
    let (good_b, good_b_h) = spawn_http_mirror(good_routes).await;

    // Simulate kill-and-resume: decode the snapshot manifest and pre-seed the
    // staging dir with the first chunk object (by exact manifest ref, never
    // directory order) plus a truncated `.tmp` leftover for a second chunk.
    let stage_dir = tempfile::tempdir().unwrap();
    let objects_src = snap_root.path().join("objects");
    let manifest_hex = fs::read_to_string(snap_dir.join("manifest.id"))
        .unwrap()
        .trim()
        .to_owned();
    let manifest_bytes =
        fs::read(objects_src.join(&manifest_hex[..2]).join(&manifest_hex)).unwrap();
    let manifest_raw = axion_state_sync::decode_manifest(&manifest_bytes[..]).unwrap();
    let manifest = axion_state_sync::Manifest::parse(&manifest_raw).unwrap();
    let chunk_ids: Vec<_> = manifest.iter_refs().map(|(_, _, c)| c.id).collect();
    assert!(
        !chunk_ids.is_empty(),
        "expected at least one chunk in snapshot manifest"
    );
    let first_chunk_hex = hex::encode(chunk_ids[0]);
    let first_shard = &first_chunk_hex[..2];
    let first_dst_dir = stage_dir.path().join("objects").join(first_shard);
    fs::create_dir_all(&first_dst_dir).unwrap();
    fs::copy(
        objects_src.join(first_shard).join(&first_chunk_hex),
        first_dst_dir.join(&first_chunk_hex),
    )
    .unwrap();
    if let Some(&second) = chunk_ids.get(1) {
        let second_hex = hex::encode(second);
        let second_dst_dir = stage_dir.path().join("objects").join(&second_hex[..2]);
        fs::create_dir_all(&second_dst_dir).unwrap();
        fs::write(
            second_dst_dir.join(format!("{second_hex}.tmp")),
            b"truncated-crash-leftover",
        )
        .unwrap();
    }

    let anchor = TrustAnchor::EpochRegistry {
        epochs: source.epochs.snapshot_epochs(),
        source: AnchorSource::Genesis {
            genesis_time_secs: 1_767_225_600,
        },
    };
    let mirror_cfg = MirrorConfig::new(vec![bad_url, good_a, good_b]);
    let report = fetch_snapshot(
        &mirror_cfg,
        stage_dir.path(),
        snap_road,
        source.network.evm.chain_id,
        &anchor,
        1_767_225_700,
        &Params::PROTOCOL,
    )
    .await
    .unwrap();
    assert_eq!(
        report.chunks_reused, 1,
        "expected exact resumed chunk reuse"
    );
    assert!(
        report.chunks_downloaded >= 1 || report.chunks_total == report.chunks_reused,
        "expected remaining chunks downloaded"
    );

    bad_h.abort();
    good_a_h.abort();
    good_b_h.abort();

    // Import the staged snapshot while concurrently buffering live roads 5..=8 + AppQCs.
    let dst_data = tempfile::tempdir().unwrap();
    let dst_path = dst_data.path().to_path_buf();
    let stage_path = stage_dir.path().to_path_buf();
    let mut restored = chain_from_genesis(&doc);
    let expected = import::ChainParams {
        gas_limit: restored.network.gas_limit,
        first_road: 1,
        chain_id,
        params: restored.epochs.snapshot_epochs()[0].params,
    };
    let import_anchor = anchor.clone();

    let (road_tx, road_rx) = mpsc::channel::<io::Result<RoadBlock>>(8);
    let (qc_tx, qc_rx) = mpsc::channel::<io::Result<BufferedAppQc>>(8);
    for r in live_roads {
        road_tx.send(Ok(r)).await.unwrap();
    }
    for q in live_qcs {
        qc_tx.send(Ok(q)).await.unwrap();
    }
    drop(road_tx);
    drop(qc_tx);

    let import_fut = async move {
        tokio::task::spawn_blocking(move || {
            state_sync::open_dir(
                Backend::Redb,
                &dst_path,
                Retention::ALL,
                &stage_path,
                &import_anchor,
                1_767_225_700,
                chain_id,
                expected,
                b"e2e-followed",
                &Params::PROTOCOL,
            )
        })
        .await
        .unwrap()
    };

    let ((store, _), buffer) = buffer_during_import(
        snap_road + 1,
        RoadBufferConfig::default(),
        import_fut,
        road_rx,
        qc_rx,
    )
    .await
    .unwrap();

    restored.resume(&*store).unwrap();
    restored.store = Some(Arc::from(store));
    assert_eq!(restored.next, snap_road + 1);

    // Replay buffered roads 5..=8 and verify exact AppHash & LtHash parity with source.
    let replayed = replay_buffered_roads(&mut restored, buffer).unwrap();
    assert_eq!(replayed, 4);
    assert_eq!(restored.next, source.next);
    assert_eq!(restored.hashes.checked, snap_road + 4);
    assert_eq!(restored.tip.app_hash, source.tip.app_hash);
    assert_eq!(restored.state.checksum(), source.state.checksum());
}
