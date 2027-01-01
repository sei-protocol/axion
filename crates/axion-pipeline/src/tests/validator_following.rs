//! Live validator and follower tests check road delivery, epoch handover and
//! AppQC progress after restart. A checkpoint must not mark roads checked
//! past the AppQCs durable on disk.

use super::*;
use axion_storage::history::tests::road;

#[cfg(feature = "sedna")]
#[test]
fn sedna_receipt_releases_an_ordinary_successor_at_handoff() {
    use axion_p2p::autobahn::{LaneId, PublicKey};
    use axion_rpc::Chain as _;
    use axion_sedna::{build_bundles, Accumulator, SendParams, Variant};

    let v = Validators::new(2);
    let mut chain = chain();
    chain.epochs = v.epochs.clone();
    chain.network.gas_limit = 30_000_000;
    chain.network.sedna_height = Some(chain.next);
    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let first = transfer(&key, 0);
    let sender = axion_executor::admit(&first, &chain.network.evm, U256::ZERO)
        .unwrap()
        .sender;
    chain.state = FlatState::with_account(
        chain.next - 1,
        sender,
        U256::from(10u64.pow(18)),
        0,
        vec![],
        [],
    )
    .unwrap();
    let keys: Vec<_> = v.seeds.iter().map(axion_p2p::ed25519::public).collect();
    let owner = v
        .epochs
        .epoch(chain.next)
        .unwrap()
        .committee
        .evm_shard(&sender);
    let i = keys.iter().position(|k| *k == owner).unwrap();
    let cfg = member_config(v.seeds[i], v.dir(i), &v.epochs, v.genesis);
    let node = axion_validator::node::Node::open(cfg).unwrap();
    node.executed(chain.next - 1, |_| 0);
    chain.validator = Some(node.clone());
    let gate = chain.admission().unwrap();
    gate.submit(transfer(&key, 1), Instant::now()).unwrap();
    assert_eq!(node.mempool_counts(), (0, 0));

    let params = SendParams {
        variant: Variant::Mds,
        nonce: 0,
        expiry: chain.next + 1,
        fee_per_byte: 0,
        gas_limit: 21_000,
        bounty: 0,
        symbol_len: 128,
        decode_threshold: 2,
        symbols_per_lane: 1,
        lanes: &keys,
        sigma: [7; 32],
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let (_, bundles) = build_bundles(&signer, &params, &first).unwrap();
    let mut lanes = keys
        .iter()
        .map(|k| {
            (
                LaneId {
                    validator: Some(PublicKey {
                        ed25519: Some(k.to_vec()),
                    }),
                    joined: Some(0),
                },
                1,
            )
        })
        .collect();
    let block = Block {
        height: chain.next,
        timestamp: 1_700_000_000,
        time_nanos: 1_700_000_000_000_000_000,
        prevrandao: [0; 32],
        hash: [9; 32],
        txs: bundles.iter().map(|b| b.encode()).collect(),
    };
    let decoded = crate::decoding::decode_sedna(
        &chain.network,
        block,
        &mut lanes,
        &mut Accumulator::new(),
        &chain.state,
        &|_| None,
    )
    .unwrap();
    let (sealed, _) = chain.hash_and_execute_next(chain.execute_road(decoded), None);
    chain.apply_road(sealed).unwrap();
    assert_eq!(chain.head.as_ref().unwrap().txs, [first]);
    assert_eq!(chain.state.nonce(&sender).unwrap(), 1);
    chain.hand_off().unwrap();
    assert_eq!(node.mempool_counts(), (1, 1));
    assert_eq!(gate.pending_nonce(&sender).unwrap(), 2);
}

#[cfg(feature = "sedna")]
#[test]
fn sedna_rpc_checks_full_transaction_gas_but_queues_only_the_lane_share() {
    check_sedna_rpc_quota(20_999, false);
    check_sedna_rpc_quota(21_000, true);
}

#[cfg(feature = "sedna")]
fn check_sedna_rpc_quota(lane_quota: u64, fits: bool) {
    use axion_rpc::Chain as _;
    use axion_sedna::{build_bundles, SendParams, Variant};

    let v = Validators::new(3);
    let mut chain = chain();
    chain.epochs = v.epochs.clone();
    chain.next = 1;
    chain.network.sedna_height = Some(chain.next);
    let mut cfg = member_config(v.seeds[0], v.dir(0), &v.epochs, v.genesis);
    // A contested lane gives Sedna one quarter of its gas budget.
    cfg.limits.gas_wanted = 4 * lane_quota;
    cfg.limits.gas_estimated = 4 * lane_quota;
    cfg.mempool = 2;
    let node = axion_validator::node::Node::open(cfg).unwrap();
    chain.validator = Some(node.clone());

    let lanes: Vec<_> = v.seeds.iter().map(axion_p2p::ed25519::public).collect();
    let mut params = SendParams {
        variant: Variant::Mds,
        nonce: 1,
        expiry: chain.next + 1,
        fee_per_byte: 0,
        gas_limit: 63_000,
        bounty: 0,
        symbol_len: 64,
        decode_threshold: 3,
        symbols_per_lane: 1,
        lanes: &lanes,
        sigma: [7; 32],
    };
    let key = k256::ecdsa::SigningKey::from_slice(&[4; 32]).unwrap();
    let tx = transfer_with_gas(&key, 0, params.gas_limit);
    let signer = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let (id, bundles) = axion_sedna::build_round_bundles_from(&signer, &params, &tx, 1).unwrap();
    let raw = bundles[0].encode();
    // The full 63k limit must pass before reserving the 21k share.
    chain.network.gas_limit = params.gas_limit - 1;
    let rpc = Rpc::new(chain);
    let error = Chain::submit_sedna(&rpc, raw.clone()).unwrap_err();
    assert_eq!(error, "Sedna gas reservation exceeds road limit");
    assert_eq!(node.mempool_counts(), (0, 0));
    rpc.chain_mut().network.gas_limit = 96_000;
    // No sponsor, gas quote or deposit lookup can gate dissemination.
    // The inner transaction still faces the normal fee checks at execution.
    rpc.chain().published.set_base_fee(U256::MAX);
    let result = Chain::submit_sedna(&rpc, raw.clone());
    if fits {
        assert_eq!(result, Ok(id));
        assert_eq!(node.mempool_counts(), (1, 1));
        let cache = Arc::clone(&rpc.chain().sedna_ingress);
        let mut acc = axion_sedna::Accumulator::new().with_ingress_cache(cache);
        let wire: Vec<_> = bundles.iter().map(|b| b.encode()).collect();
        let refs: Vec<_> = lanes
            .iter()
            .copied()
            .zip(wire.iter().map(Vec::as_slice))
            .collect();
        let out = acc.ingest_road(1, &refs);
        // The validator admitted one leaf. Every lane computes its own
        // path to exactly the same signed root.
        assert_eq!(out.reused_checks, lanes.len());
        assert_eq!(out.decoded[0].payload, tx);

        // Only one slot remains. Admission commits in request order, even
        // when an invalid signature or an exact retry precedes valid wires.
        params.nonce += 1;
        let (second_id, second) = build_bundles(&signer, &params, &tx).unwrap();
        let mut forged = second[0].clone();
        let axion_sedna::BundleAuth::Signature(sig) = &mut forged.auth else {
            unreachable!()
        };
        sig[0] ^= 1;
        params.nonce += 1;
        let (_, third) = build_bundles(&signer, &params, &tx).unwrap();
        let answers = Chain::submit_sedna_batch(
            &rpc,
            vec![
                Ok(raw.clone()),
                Ok(forged.encode()),
                Ok(second[1].encode()),
                Ok(second[0].encode()),
                Ok(third[0].encode()),
                Ok(second[0].encode()),
                Ok(vec![]),
                Err("bad hex".into()),
            ],
        );
        assert_eq!(answers.len(), 8);
        assert_eq!(answers[0], Ok(id));
        assert!(answers[1]
            .as_ref()
            .unwrap_err()
            .contains("invalid bundle signature"));
        assert!(answers[2].as_ref().unwrap_err().contains("bundle rejected"));
        assert_eq!(answers[3], Ok(second_id));
        assert_eq!(answers[4], Err("mempool refused bundle: Full".into()));
        assert_eq!(answers[5], Ok(second_id));
        assert!(answers[6].as_ref().unwrap_err().contains("invalid bundle"));
        assert_eq!(answers[7], Err("bad hex".into()));
        assert_eq!(node.mempool_counts(), (2, 2));
        rpc.chain_mut().next = params.expiry + 1;
        assert!(Chain::submit_sedna(&rpc, raw).is_err());
    } else {
        assert_eq!(result.unwrap_err(), "mempool refused bundle: TooLarge");
        assert_eq!(node.mempool_counts(), (0, 0));
    }
}

#[tokio::test]
async fn switches_primary_when_the_verified_road_does_not_advance() {
    check_stalled_download(false).await;
    check_stalled_download(true).await;
}

async fn check_stalled_download(buffering: bool) {
    use axion_p2p::autobahn::{AppQc, StreamQcsReq};
    use axion_p2p::ed25519::public;
    use axion_p2p::giga::{server_config, STREAM_APP_QCS, STREAM_FULL_COMMIT_QCS};
    use axion_p2p::handshake::{handshake_as_validator, node_id, Giga, Validator};
    use tokio::net::TcpListener;

    let chain = production_chain(public(&[1; 32]), false);
    let chain_id = chain.network.evm.chain_id;
    let rpc = Rpc::new(chain);
    let accept = Giga::accept(chain_id);
    let (requests, mut seen) = mpsc::channel(2);
    let mut peers = vec![];
    for seed in [[1; 32], [2; 32]] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let addr = format!("mconn://{}@{address}", node_id(&public(&seed)));
        peers.push(crate::following::Peer {
            address,
            node_key: public(&seed),
            validator_key: public(&seed),
            tls_rpk: None,
        });
        let (tx, accept) = (requests.clone(), accept.clone());
        tokio::spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                let val = Validator {
                    seed: &seed,
                    evm_rpc: "ws://v",
                };
                let (conn, _) = handshake_as_validator(io, &seed, &addr, val, &accept)
                    .await
                    .unwrap();
                let mux = Mux::new(server_config());
                let stall = async {
                    let s = STREAM_FULL_COMMIT_QCS.serve(&mux).await?;
                    let req = s.recv_msg::<StreamQcsReq>().await?;
                    let app = STREAM_APP_QCS.serve(&mux).await?;
                    let from = app.recv_msg::<StreamQcsReq>().await?.next_block;
                    if buffering && seed[0] == 1 {
                        let vote = axion_validator::app::vote(&seed, chain_id, 0, 1, [1; 32]);
                        app.send_msg(&AppQc {
                            vote: vote.msg,
                            sigs: vec![vote.sig.unwrap()],
                        })
                        .await?;
                    }
                    tx.send((seed[0], req.next_block, from)).await.unwrap();
                    std::future::pending::<Result<()>>().await
                };
                tokio::select! {
                    _ = mux.run(conn.reader, conn.writer) => (),
                    _ = stall => (),
                }
            }
        });
    }
    let (mut streams, following) = if buffering {
        let chain = rpc.chain();
        let (roads, qcs, task) = crate::following::spawn_road_buffer_streams(
            peers,
            [3; 32],
            chain.network.evm.chain_id,
            chain.epochs.clone(),
            chain.next,
            false,
        );
        (Some((roads, qcs)), task)
    } else {
        let task = tokio::spawn(async move {
            let _ = crate::following::follow_peers(&rpc, &peers, &[3; 32], None).await;
        });
        (None, task)
    };
    let limit = Duration::from_secs(10);
    assert_eq!(
        tokio::time::timeout(limit, seen.recv()).await.unwrap(),
        Some((1, 1, 1))
    );
    if let Some((_, qcs)) = &mut streams {
        let qc = tokio::time::timeout(limit, qcs.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(qc.road, 1);
    }
    // A peer can see both requests before Sedna finishes restoring state
    // and the fetch timer starts. Let Tokio advance only when idle.
    tokio::time::pause();
    tokio::time::sleep(
        crate::decoding::MIN_STALL + crate::following::RECONNECT + Duration::from_millis(500),
    )
    .await;
    tokio::time::resume();
    assert_eq!(
        tokio::time::timeout(limit, seen.recv()).await.unwrap(),
        Some((2, 1, if buffering { 2 } else { 1 }))
    );
    following.abort();
}

#[test]
fn failover_backs_off_without_progress_and_resets_on_progress() {
    let single = crate::following::Failover::new(1);
    assert_eq!(single.timeout(), crate::decoding::STALL);

    let mut multi = crate::following::Failover::new(3);
    assert_eq!(multi.timeout(), crate::decoding::MIN_STALL);
    // Single-road progress before stalling does not reset backoff, avoiding
    // churn when road cadence temporarily exceeds MIN_STALL.
    for _ in 0..3 {
        multi.note(1);
    }
    assert_eq!(multi.timeout(), crate::decoding::MIN_STALL * 2);
    for _ in 0..3 {
        multi.note(0);
    }
    assert_eq!(multi.timeout(), crate::decoding::MIN_STALL * 4);
    for _ in 0..30 {
        multi.note(0);
    }
    assert_eq!(multi.timeout(), crate::decoding::STALL);
    // Sustained progress resets back to MIN_STALL.
    multi.note(2);
    assert_eq!(multi.timeout(), crate::decoding::MIN_STALL);
}

#[tokio::test]
async fn decodes_roads_while_fetching_ahead() {
    check_decoded_roads(false, false, recoverer(false).unwrap()).await;
    check_decoded_roads(true, false, recoverer(false).unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_reward_evidence_round_trips_through_a_live_validator() {
    check_decoded_roads(true, true, recoverer(false).unwrap()).await;
}

#[cfg(feature = "sedna")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_recovery_worker_follows_across_sedna_activation() {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    check_decoded_roads(true, true, Arc::new(pool)).await;
}

const GRACE: u64 = 12;

#[test]
fn reward_relay_keeps_source_committee_after_a_checked_checkpoint() {
    // Epochs 0 and 1 are pinned. Exercise the first prunable committee.
    for score in [false, true] {
        let mut chain = production_chain(axion_p2p::ed25519::public(&[1; 32]), score);
        let params = chain.network.epochs.as_ref().unwrap().params;
        let last = 3 * params.epoch_length;
        let genesis = Genesis {
            committee: chain.epochs.epoch(1).unwrap().committee,
            first_road: 1,
            length: params.epoch_length,
        };
        let dir = tempfile::tempdir().unwrap();
        let open = || Registry::with_params(genesis.clone(), params, Some(dir.path())).unwrap();
        chain.epochs = open();
        chain.epochs.reach(last - 1, 1).unwrap();
        for height in [last, last + GRACE - 1, last + GRACE] {
            chain.hashes.checked = height;
            chain.head = Some(Arc::new(road(height)));
            chain.hand_off().unwrap();
            // Repeat startup's restore and pruning step at the saved head.
            drop(chain.epochs);
            chain.epochs = open();
            chain.reach_epochs(height).unwrap();
            assert_eq!(
                chain.epochs.epoch(last).is_some(),
                score && height < last + GRACE
            );
        }
    }
}

fn production_chain(key: [u8; 32], score: bool) -> Chain {
    chain_from_genesis(&production_genesis(key, score))
}

pub(super) fn production_genesis(key: [u8; 32], score: bool) -> Value {
    let operator = "0x1111111111111111111111111111111111111111";
    let stake = "1000000000000000000";
    let mut doc = serde_json::json!({
        "version": 1, "chain_id": "axion-test-1", "evm_chain_id": 1328,
        "genesis_time": "2026-01-01T00:00:00Z", "block_gas_limit": 30000000,
        "epoch": {"max_gas": 30000000},
        "validators": [{
            "validator_key": format!("0x{}", hex::encode(key)), "evm_voter": operator,
            "evm_stake": {"operator": operator, "self_delegation": stake, "min_self_delegation": "1"}
        }],
        "evm_alloc": {(operator): {"balance": stake}},
        "evm_governance": {"params": {
            "voting_period_ns": 60_000_000_000u64, "expedited_voting_period_ns": 30_000_000_000u64,
            "max_deposit_period_ns": 60_000_000_000u64,
            "min_deposit": stake, "min_expedited_deposit": "2000000000000000000",
            "quorum": 334_000_000_000_000_000u64, "threshold": 500_000_000_000_000_000u64,
            "veto_threshold": 334_000_000_000_000_000u64, "expedited_quorum": 400_000_000_000_000_000u64,
            "expedited_threshold": 667_000_000_000_000_000u64
        }},
        "evm_staking": {},
        "evm_distribution": {
            "dao_address": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "track_collected_fees": true, "settlement_offset": 0, "production_window": 1
        }
    });
    if score {
        doc["evm_distribution"]["settlement_offset"] = GRACE.into();
        doc["evm_distribution"]["participation"] =
            serde_json::json!({"activity_weights":[1,2,3],"evidence_grace":GRACE});
        // Exercise both decoding paths with a live evidence window.
        #[cfg(feature = "sedna")]
        {
            doc["sedna_height"] = 3.into();
        }
    }
    doc
}

pub(super) fn chain_from_genesis(doc: &Value) -> Chain {
    let genesis = axion_giga::genesis::Genesis::from_bytes(doc.to_string().as_bytes()).unwrap();
    let (network, committee, _) =
        crate::genesis::network_from_genesis(&genesis, 1, governance::RELEASE_NAMES, vec![], false)
            .unwrap();
    let epochs = Registry::with_params(
        Genesis {
            committee,
            first_road: 1,
            length: genesis.epoch.epoch_length,
        },
        genesis.epoch,
        None,
    )
    .unwrap();
    Chain {
        network,
        epochs,
        started: 1,
        next: 1,
        tip: Tip::default(),
        hashes: AppHashTracker::default(),
        ..chain()
    }
}

async fn check_decoded_roads(idle: bool, score: bool, recovery: Arc<rayon::ThreadPool>) {
    use axion_gov::{
        distribution,
        solstorage::{map_u64, map_word, slot},
    };
    use axion_p2p::secret::SecretConnection;
    let mut v = Validators::new(1);
    let key = axion_p2p::ed25519::public(&v.seeds[0]);
    let mut chain = production_chain(key, score);
    v.epochs = chain.epochs.clone();
    let mut start_scored_node = None;
    if score {
        // The normal fixture votes for a fixed test hash. This member must
        // vote only for the hash produced by the chain below.
        use axion_validator::node::{Node, RewardConfig};
        let mut cfg = member_config(v.seeds[0], v.dir(0), &v.epochs, v.genesis);
        cfg.road_interval = Duration::from_millis(150);
        let config = RewardConfig {
            domain: chain.network.reward_domain.unwrap(),
            grace: GRACE,
        };
        let node = Node::open_with_rewards(cfg, Some(1), Some(config)).unwrap();
        chain.validator = Some(node.clone());
        v.nodes.push(node.clone());
        start_scored_node = Some(node);
    } else {
        v.start_member_nodes(0, Some(1), !idle).await;
    }
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let client = Mux::new(client_config());
    let server = Mux::new(axion_p2p::giga::server_config());
    let (c, s) = (client.clone(), server.clone());
    v.tasks.push(tokio::spawn(async move {
        drop(c.run(x.reader, x.writer).await)
    }));
    v.tasks.push(tokio::spawn(async move {
        drop(s.run(y.reader, y.writer).await)
    }));
    let node = v.nodes[0].clone();
    v.tasks.push(tokio::spawn(async move {
        drop(axion_validator::node::serve(&server, key, node).await)
    }));
    let follower = Follower::new(client, v.epochs.clone(), 1, score)
        .await
        .unwrap();
    let (roads_tx, mut roads_rx) = mpsc::channel(1);
    let saved_rows: SavedRows = Arc::new(Mutex::new(None));
    let decoder = tokio::spawn(decode_roads(
        follower,
        chain.network.clone(),
        #[cfg(feature = "sedna")]
        axion_sedna::Accumulator::new(),
        #[cfg(feature = "sedna")]
        axion_rpc::Rpc::new(crate::tests::chain()),
        #[cfg(feature = "sedna")]
        tokio::sync::watch::channel(1).1,
        Some(2),
        Arc::new(Senders::default()),
        recovery,
        saved_rows,
        roads_tx,
    ));
    if let Some(node) = start_scored_node {
        // Start producing roads only after the follower and decoder are wired
        // up so the validator cannot burn through the evidence grace window
        // before the first hand_off vote is sent.
        v.tasks
            .push(tokio::spawn(async move { drop(node.run().await) }));
    }
    let mut ordinary_advance = false;
    let mut credits = 0;
    let mut last = 0;
    let roads = if score { GRACE + 8 } else { 4 };
    for want in 1..=roads {
        let (decoded, proof, created, _) =
            tokio::time::timeout(Duration::from_secs(10), roads_rx.recv())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(decoded.block().height, want);
        // This validator timestamps every sealed block, including idle
        // blocks. Count those independently of the decoded transactions
        // and the producer list, even on roads without a snapshot proof.
        assert_eq!(proof.is_some(), want % 2 == 0);
        if idle {
            assert!(decoded.block().txs.is_empty());
        }
        let producers = decoded.producers().unwrap();
        if let Some((_, blocks)) = proof {
            assert_eq!(created.len(), blocks.len());
        } else if !created.is_empty() {
            ordinary_advance = true;
        }
        if created.is_empty() {
            assert!(producers.is_empty());
        } else {
            assert_eq!(producers, [key]);
            credits += 1;
            last = want;
        }
        // Commit the follower's actual decoded road. Each road is one
        // window, even when the validator advanced without transactions.
        let (sealed, _) = chain.hash_and_execute_next(chain.execute_road(decoded), None);
        chain.apply_road(sealed).unwrap();
        if score {
            chain.hand_off().unwrap();
            #[cfg(feature = "sedna")]
            chain
                .network
                .check_sedna_state(&chain.state, want + 1)
                .unwrap();
        }
        let stored = |at: U256| {
            U256::from_be_bytes(
                chain
                    .state
                    .storage(&distribution::ADDRESS.into_array(), &at.to_be_bytes())
                    .unwrap(),
            )
        };
        let source = map_u64(slot(26), 0);
        assert_eq!(stored(source), U256::from_limbs([want, want, 0, 0]));
        assert_eq!(
            stored(map_word(source, key.into())),
            U256::from_limbs([credits, last, 1, 0])
        );
    }
    assert!(ordinary_advance);
    if score {
        let source = map_u64(slot(28), 0);
        let member = map_word(source, key.into());
        let packed = U256::from_be_bytes(
            chain
                .state
                .storage(&distribution::ADDRESS.into_array(), &member.to_be_bytes())
                .unwrap(),
        );
        let [power, commits, apps, index] = *packed.as_limbs();
        assert_eq!((power, index), (1, 0));
        assert!((1..=roads - GRACE).contains(&commits), "commits {commits}");
        assert!((1..=roads - GRACE).contains(&apps), "apps {apps}");
    }
    drop(roads_rx);
    tokio::time::timeout(Duration::from_secs(5), decoder)
        .await
        .unwrap()
        .unwrap();
    for t in v.tasks.drain(..) {
        t.abort();
    }
}

/// A single member stopped with its head executed but not checked makes
/// AppQCs past that head once it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_member_makes_app_qcs_again() {
    use axion_validator::mempool::{Limits, Tx};
    use axion_validator::node::{Config, Node};

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().to_path_buf();
    let seed = [1; 32];
    let mut chain = chain();
    chain.epochs = Registry::open(
        Genesis {
            committee: Committee::new(
                713715,
                vec![Member {
                    key: axion_p2p::ed25519::public(&seed),
                    joined: 0,
                    weight: 1,
                }],
            )
            .unwrap(),
            first_road: 1,
            length: DEFAULT_EPOCH_LENGTH,
        },
        None,
    )
    .unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let now = now.unwrap().as_secs() as i64;
    let epochs = Arc::new(chain.epochs.clone());
    let config = |start| Config {
        seed,
        dir: dir.clone(),
        epochs: epochs.clone(),
        start,
        genesis: axion_p2p::autobahn::Timestamp {
            seconds: Some(now),
            nanos: Some(0),
        },
        view_timeout: Duration::from_secs(2),
        lane_votes_to_owner: false,
        limits: Limits {
            txs: 100,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        },
        mempool: 1_000,
        tick: Duration::from_millis(5),
        road_interval: Duration::ZERO,
        served_bytes: usize::MAX,
        served_disk_roads: u64::MAX,
        served_disk_bytes: u64::MAX,
    };
    // Runs `node`, feeding it a transaction a millisecond and voting for
    // each road it finalises once it finalises the next.
    let run = |node: Arc<Node>, mut voted: u64| {
        let tasks = [
            tokio::spawn({
                let node = node.clone();
                async move { drop(node.run().await) }
            }),
            tokio::spawn({
                let node = node.clone();
                async move {
                    for i in 0u64..=u64::MAX {
                        let mut sender = [0; 20];
                        sender[..8].copy_from_slice(&i.to_be_bytes());
                        let tx = Tx {
                            raw: i.to_be_bytes().to_vec(),
                            sender,
                            nonce: 0,
                            gas_wanted: 21_000,
                            gas_estimated: 21_000,
                            cost: [0; 32],
                            ..Default::default()
                        };
                        let _ = node.submit(tx, 0, U256::ZERO, 0, false);
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            }),
        ];
        let voter = tokio::spawn(async move {
            loop {
                while voted + 2 < node.index() {
                    voted += 1;
                    node.app_vote(voted, [5; 32]);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        (tasks, voter)
    };
    async fn until(done: impl Fn() -> bool) -> bool {
        let reached = tokio::time::timeout(Duration::from_secs(30), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        reached.await.is_ok()
    }

    let node = Node::open(config(1)).unwrap();
    let ([consensus, feed], voter) = run(node.clone(), 0);
    assert!(until(|| node.app_progress().0 > 20).await);
    feed.abort();
    consensus.abort();
    let _ = (consensus.await, feed.await);
    let head = node.index() - 1;
    assert!(until(|| node.app_progress().0 == head).await);
    voter.abort();
    let _ = voter.await;
    drop(node);

    let node = Node::open(config(head + 1)).unwrap();
    assert_eq!(node.app_progress().0, head);
    (chain.next, chain.hashes.checked) = (head + 1, head - 1);
    let app = [5; 32];
    chain.hashes.computed = BTreeMap::from([(
        head,
        Computed {
            app,
            ..computed(head)
        },
    )]);
    chain.validator = Some(node.clone());
    chain.vote_unchecked();
    let (tasks, voter) = run(node.clone(), head);
    assert!(
        until(|| node.app_progress().0 > head + 200).await,
        "AppQCs stopped at road {}",
        node.app_progress().0
    );
    for t in tasks.into_iter().chain([voter]) {
        t.abort();
        let _ = t.await;
    }
    drop((chain, node));
    let served = axion_validator::served::Served::open(
        &dir.join("served"),
        axion_validator::served::Limits {
            memory_bytes: usize::MAX,
            disk_roads: u64::MAX,
            disk_bytes: u64::MAX,
        },
    )
    .unwrap();
    let qc = served.app_qc(head).expect("no AppQC for the old head");
    let voted = qc.vote.as_ref().and_then(|v| v.app_hash.as_deref());
    assert_eq!(
        voted,
        Some(&app[..]),
        "the old head's AppQC is for another hash"
    );
}

/// The app hash the test validators vote for every road.
const APP: Hash = [5; 32];

/// The validators with `seeds`, from road 1 on.
fn committee_of(seeds: &[[u8; 32]]) -> Registry {
    let members = seeds.iter().map(|s| Member {
        key: axion_p2p::ed25519::public(s),
        joined: 0,
        weight: 1,
    });
    let genesis = Genesis {
        committee: Committee::new(713715, members.collect()).unwrap(),
        first_road: 1,
        length: DEFAULT_EPOCH_LENGTH,
    };
    Registry::open(genesis, None).unwrap()
}

fn member_config(
    seed: [u8; 32],
    dir: PathBuf,
    epochs: &Registry,
    genesis: i64,
) -> axion_validator::node::Config {
    axion_validator::node::Config {
        seed,
        dir,
        epochs: Arc::new(epochs.clone()),
        start: 1,
        genesis: axion_p2p::autobahn::Timestamp {
            seconds: Some(genesis),
            nanos: Some(0),
        },
        view_timeout: Duration::from_secs(2),
        lane_votes_to_owner: false,
        limits: axion_validator::mempool::Limits {
            txs: 100,
            gas_wanted: u64::MAX,
            gas_estimated: u64::MAX,
        },
        mempool: 1_000,
        tick: Duration::from_millis(5),
        road_interval: Duration::ZERO,
        served_bytes: usize::MAX,
        served_disk_roads: u64::MAX,
        served_disk_bytes: u64::MAX,
    }
}

/// Copies `from` into `to`, as a kill leaves it on disk. The served-road
/// writer still prunes and renames files during the copy, so a file that
/// vanishes is skipped, and the copy is topped up until a pass finds no
/// new file, which fills in a road renamed into place behind the listing.
fn copy_dir(from: &Path, to: &Path) {
    while copy_new(from, to) {}
}

/// Copies the files in `from` that `to` lacks, returning whether it copied
/// any.
fn copy_new(from: &Path, to: &Path) -> bool {
    fs::create_dir_all(to).unwrap();
    let mut copied = false;
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        let copy = match entry.file_type() {
            Ok(kind) if kind.is_dir() => {
                copied |= copy_new(&entry.path(), &to);
                continue;
            }
            Ok(_) if to.exists() => continue,
            Ok(_) => fs::copy(entry.path(), &to).map(drop),
            Err(e) => Err(e),
        };
        match copy {
            Ok(()) => copied = true,
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");
                let _ = fs::remove_file(&to);
            }
        }
    }
    copied
}

/// Connects validator `a` to `b`, returning the tasks serving the link.
async fn link(
    a: Arc<axion_validator::node::Node>,
    b: Arc<axion_validator::node::Node>,
    ka: [u8; 32],
    kb: [u8; 32],
) -> Vec<JoinHandle<()>> {
    use axion_p2p::secret::SecretConnection;
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let client = Mux::new(client_config());
    let server = Mux::new(axion_p2p::giga::server_config());
    let (c, s) = (client.clone(), server.clone());
    vec![
        tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
        tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
        tokio::spawn(async move { drop(axion_validator::node::serve(&server, ka, b).await) }),
        tokio::spawn(async move { drop(a.run_peer(client, kb).await) }),
    ]
}

/// Validators each executing what they finalise on a chain saved in
/// their directory, as a validating follower does.
struct Validators {
    seeds: Vec<[u8; 32]>,
    epochs: Registry,
    genesis: i64,
    temp: tempfile::TempDir,
    nodes: Vec<Arc<axion_validator::node::Node>>,
    chains: Vec<Arc<Rpc<Chain>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Validators {
    fn new(n: u8) -> Self {
        let seeds: Vec<[u8; 32]> = (1..=n).map(|i| [i; 32]).collect();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        Self {
            epochs: committee_of(&seeds),
            seeds,
            genesis: now.unwrap().as_secs() as i64,
            temp: tempfile::tempdir().unwrap(),
            nodes: Vec::new(),
            chains: Vec::new(),
            tasks: Vec::new(),
        }
    }

    fn dir(&self, i: usize) -> PathBuf {
        self.temp.path().join(i.to_string())
    }

    /// Opens each validator from its `run`th directory and its chain
    /// from what it saved, votes again for the roads that needs, and
    /// runs them under load.
    async fn start(&mut self, run: usize) {
        self.start_member_nodes(run, None, true).await;
    }

    async fn start_member_nodes(&mut self, run: usize, window: Option<u64>, load: bool) {
        for (i, seed) in self.seeds.iter().enumerate() {
            let dir = self.dir(i).join(format!("validator-{run}"));
            let config = member_config(*seed, dir, &self.epochs, self.genesis);
            let node =
                axion_validator::node::Node::open_with_production_window(config, window).unwrap();
            let store = RedbStore::open(&self.dir(i), Retention::ALL).unwrap();
            let mut chain = chain();
            chain.epochs = self.epochs.clone();
            (chain.next, chain.hashes.checked, chain.hashes.computed) = (1, 0, BTreeMap::new());
            chain.resume(&store).unwrap();
            chain.saves.checked = chain.hashes.checked;
            chain.store = Some(Arc::new(store));
            chain.validator = Some(node.clone());
            chain.vote_unchecked();
            self.nodes.push(node);
            self.chains.push(Rpc::new(chain));
        }
        let keys: Vec<_> = self.seeds.iter().map(axion_p2p::ed25519::public).collect();
        for (a, ka) in self.nodes.iter().zip(&keys) {
            for (b, kb) in self.nodes.iter().zip(&keys).filter(|(_, k)| *k != ka) {
                self.tasks
                    .extend(link(a.clone(), b.clone(), *ka, *kb).await);
            }
        }
        for (node, chain) in self.nodes.iter().zip(&self.chains) {
            let n = node.clone();
            self.tasks
                .push(tokio::spawn(async move { drop(n.run().await) }));
            self.tasks.push(execute(node.clone(), chain.clone()));
        }
        if load {
            self.tasks.push(feed(self.nodes[0].clone()));
        }
    }

    /// Kills every validator, leaving on disk what its log thread wrote,
    /// with its chain as last saved, and copies its directory for run
    /// `run + 1`.
    async fn kill(&mut self, run: usize) {
        for t in self.tasks.drain(..) {
            t.abort();
            let _ = t.await;
        }
        for i in 0..self.seeds.len() {
            let dir = self.dir(i);
            copy_dir(
                &dir.join(format!("validator-{run}")),
                &dir.join(format!("validator-{}", run + 1)),
            );
        }
        // A stopped follower never drops its member, so neither does this.
        self.nodes.drain(..).for_each(std::mem::forget);
        self.chains.clear();
    }

    /// The road the first validator is deciding.
    fn index(&self) -> u64 {
        self.nodes[0].index()
    }

    /// Whether every validator has an AppQC for every road before `road`
    /// and its chain has checked them.
    fn checked(&self, road: u64) -> bool {
        let formed = self.nodes.iter().all(|n| n.app_progress().0 >= road);
        formed
            && self
                .chains
                .iter()
                .all(|c| c.chain().hashes.checked + 1 >= road)
    }
}

/// Executes each road `node` finalises on `chain`, voting for it, and
/// checks the roads `node` has AppQCs for, as a validating follower does.
fn execute(node: Arc<axion_validator::node::Node>, rpc: Arc<Rpc<Chain>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let index = node.index();
            {
                let mut chain = rpc.chain_mut();
                while chain.next < index {
                    let road = chain.next;
                    let c = Computed {
                        app: APP,
                        ..computed(road)
                    };
                    chain.hashes.computed.insert(road, c);
                    chain.next += 1;
                    node.app_vote(road, APP);
                }
                let formed = node.app_progress().0.min(chain.next) - 1;
                chain.hashes.checked = chain.hashes.checked.max(formed);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
}

/// Submits a transaction a millisecond to `node`.
fn feed(node: Arc<axion_validator::node::Node>) -> JoinHandle<()> {
    tokio::spawn(async move {
        for i in 0u64..=u64::MAX {
            let mut sender = [0; 20];
            sender[..8].copy_from_slice(&i.to_be_bytes());
            let tx = axion_validator::mempool::Tx {
                raw: i.to_be_bytes().to_vec(),
                sender,
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
                cost: [0; 32],
                ..Default::default()
            };
            let _ = node.submit(tx, 0, U256::ZERO, 0, false);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
}

async fn until(done: impl Fn() -> bool) -> bool {
    let reached = tokio::time::timeout(Duration::from_secs(30), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    reached.await.is_ok()
}

/// How a test stops its validators once their load ends.
enum Stop {
    /// The follower's stop: saving the head, then syncing.
    Clean,
    /// A kill after a save, before another road comes.
    Kill,
}

/// Runs `n` validators until their load ends and every road has its
/// AppQC, stops them all with `stop`, restarts them and checks that
/// AppQCs form well past the room roads have without one.
async fn resume_after(n: u8, stop: Stop) {
    let mut v = Validators::new(n);
    v.start(0).await;
    assert!(until(|| v.index() > 20).await);
    v.tasks.pop().unwrap().abort();
    let head = v.index() - 1;
    assert!(
        until(|| v.checked(head + 1)).await,
        "no AppQC for road {head}"
    );
    for rpc in &v.chains {
        match stop {
            Stop::Clean => save_for_stop(rpc, true, Instant::now() + STOP_SAVE_WITHIN)
                .await
                .unwrap(),
            Stop::Kill => rpc.chain_mut().save().unwrap(),
        }
    }
    v.kill(0).await;
    v.start(1).await;
    // Twice the roads a validator finalises before more AppQCs form.
    let past = head + 200;
    assert!(
        until(|| v.nodes[0].app_progress().0 > past).await,
        "AppQCs stopped at road {}",
        v.nodes[0].app_progress().0
    );
    v.kill(1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_stopped_as_its_load_ends_makes_app_qcs_again() {
    resume_after(1, Stop::Clean).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_killed_before_the_road_after_its_app_qcs_makes_them_again() {
    resume_after(1, Stop::Kill).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committee_restarted_together_makes_app_qcs_again() {
    resume_after(4, Stop::Clean).await;
}

/// A validator whose chain checked roads by AppQCs from its peers saves
/// as checked no road past the AppQCs it has on disk, nor before the
/// hashes it keeps.
#[tokio::test(flavor = "multi_thread")]
async fn a_validator_saves_as_checked_only_roads_with_app_qcs_on_disk() {
    let temp = tempfile::tempdir().unwrap();
    let mut chain = chain();
    chain.epochs = committee_of(&[[1; 32]]);
    let config = member_config([1; 32], temp.path().join("validator"), &chain.epochs, 0);
    let store = RedbStore::open(temp.path(), Retention::ALL).unwrap();
    chain.store = Some(Arc::new(store));
    chain.validator = Some(axion_validator::node::Node::open(config).unwrap());
    chain.hashes.checked = 8;
    chain.save().unwrap();
    assert_eq!(chain.saves.checked, 5);
    let store = chain.store.take().unwrap();
    let mut resumed = super::chain();
    resumed.resume(&*store).unwrap();
    assert_eq!(resumed.hashes.checked, 5);
    assert_eq!(
        resumed.hashes.computed.keys().copied().collect::<Vec<_>>(),
        [6, 7, 8]
    );
}

#[test]
fn a_follower_publishes_future_committees_at_the_closing_road() {
    let mut chain = chain();
    let closing = DEFAULT_EPOCH_LENGTH;
    let params = EpochParams {
        chain_id: 713715,
        first_road: 1,
        params: ConsensusParams::default(),
        weights: vec![([1; 32], 1)],
    };
    chain.network.epochs = Some(Arc::new(params.clone()));
    let row = params
        .after(None, closing, || Ok(vec![([2; 32], 2)]))
        .unwrap()
        .unwrap()
        .encode();
    chain
        .state
        .apply_store(
            axion_giga::epochs::EPOCH_STORE,
            1,
            &[flat::Write {
                key: axion_giga::epochs::EPOCH_KEY.to_vec(),
                value: Some(row),
            }],
        )
        .unwrap();
    let published = |chain: &Chain| chain.epochs.snapshot_epochs().last().unwrap().index;

    chain.head = Some(Arc::new(road(closing - 1)));
    chain.hand_off().unwrap();
    assert_eq!(published(&chain), 1);

    chain.head = Some(Arc::new(road(closing)));
    chain.hand_off().unwrap();
    assert_eq!(published(&chain), 2);
    assert_eq!(
        chain.epochs.snapshot_epochs().last().unwrap().members,
        vec![axion_giga::epochs::Member {
            key: [2; 32],
            joined: 2,
            weight: 2,
        }]
    );
}
