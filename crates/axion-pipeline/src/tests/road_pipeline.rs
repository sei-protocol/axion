//! Road pipeline tests check timestamps, skipped roads and ordered execution.
//! They cover row prefetch and verify that bulk pools can work apart from execution.

use super::*;
use axion_executor::{Row, SharedRow};
use axion_giga::block::decode;

#[test]
fn only_advancing_lanes_count_once_per_producer() {
    use crate::decoding::producer_keys;
    use axion_p2p::autobahn::{LaneId, LaneRange, PublicKey};

    let lane = |key, first, next| LaneRange {
        first: Some(first),
        next: Some(next),
        lane_id: Some(LaneId {
            validator: Some(PublicKey {
                ed25519: Some(vec![key; 32]),
            }),
            joined: Some(0),
        }),
        ..Default::default()
    };
    // No transaction or certificate data is needed to award production.
    let ranges = [lane(1, 0, 4), lane(2, 8, 8), lane(3, 8, 9)];
    assert_eq!(producer_keys(&ranges).unwrap(), [[1; 32], [3; 32]]);
    assert_eq!(
        producer_keys(&[lane(1, 0, 2), lane(1, 2, 4)]).unwrap(),
        [[1; 32]]
    );
    assert!(producer_keys(&ranges[1..2]).unwrap().is_empty());
    assert!(producer_keys(&[]).unwrap().is_empty());
    assert!(producer_keys(&[lane(1, 4, 3)]).is_err());
    let mut malformed = lane(1, 0, 1);
    malformed.lane_id = None;
    assert!(producer_keys(&[malformed]).is_err());
}

#[test]
fn names_an_out_of_range_road_timestamp() {
    let road = |seconds, nanos| RoadBlock {
        road: axion_p2p::verify::Road {
            header: axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                timestamp: Some(axion_p2p::autobahn::Timestamp {
                    seconds: Some(seconds),
                    nanos: Some(nanos),
                }),
                index: Some(7),
                ..Default::default()
            },
            hash: [0; 32],
            header_hashes: Vec::new(),
        },
        qc: Default::default(),
        blocks: Vec::new(),
    };
    let block = road_block(road(1, 999_999_999)).unwrap();
    assert_eq!((block.timestamp, block.time_nanos), (1, 1_999_999_999));
    for (seconds, nanos) in [(1, 1_000_000_000), (1, -1), (-1, 0)] {
        assert_eq!(
            road_block(road(seconds, nanos)).unwrap_err().to_string(),
            format!("road 7 timestamp {seconds}s {nanos}ns out of range")
        );
    }
}

#[test]
fn times_each_lane_block_from_its_creation_and_names_its_lane() {
    use axion_p2p::autobahn::{BlockHeader, LaneId, Payload, PublicKey, Timestamp};
    let at = |seconds, nanos| Timestamp {
        seconds: Some(seconds),
        nanos: Some(nanos),
    };
    let block = |created_at, key, txs| axion_p2p::autobahn::Block {
        header: Some(BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(LaneId {
                validator: Some(PublicKey {
                    ed25519: Some(vec![key; 2]),
                }),
                joined: Some(4),
            }),
            ..Default::default()
        }),
        payload: Some(Payload {
            created_at,
            txs: vec![vec![]; txs],
            ..Default::default()
        }),
    };
    let road = RoadBlock {
        road: axion_p2p::verify::Road {
            header: axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                timestamp: Some(at(9, 0)),
                ..Default::default()
            },
            hash: [0; 32],
            header_hashes: Vec::new(),
        },
        qc: Default::default(),
        blocks: vec![
            block(Some(at(1, 5)), 0xaa, 2),
            block(None, 0xbb, 0),
            block(Some(at(2, 0)), 0xcc, 1),
        ],
    };
    assert_eq!(
        lane_created(&road),
        [Duration::new(1, 5), Duration::new(2, 0)]
    );
    let lanes = lane_txs(&road);
    let of_tx: Vec<_> = (0..3).map(|index| lane_of(&lanes, index)).collect();
    assert_eq!(of_tx, ["aaaa@e4", "aaaa@e4", "cccc@e4"]);
}

#[test]
fn marks_a_road_unserved_once_every_validator_skips_it() {
    let mut skips = Skips::new(3);
    let skip = |road| Halt::Peer(axion_p2p::follow::skipped(road, road + 2_000));
    let dropped = || Halt::Peer(invalid("no road for a minute"));
    let down = || Halt::Unreachable(invalid("connection refused"));
    assert_eq!(skips.note(0, &skip(7)), None);
    assert_eq!(skips.note(0, &skip(7)), None, "the same validator again");
    assert_eq!(skips.note(1, &skip(7)), None);
    assert_eq!(skips.note(2, &dropped()), None);
    assert_eq!(skips.note(2, &skip(7)), Some(7));
    assert_eq!(skips.note(0, &skip(8)), None, "a new road starts over");
    assert_eq!(skips.note(1, &down()), None);
    assert_eq!(skips.note(2, &skip(8)), Some(8), "one validator is down");
    assert_eq!(skips.note(0, &skip(8)), Some(8));
    assert_eq!(skips.note(1, &dropped()), None);
}

#[test]
fn sizes_bulk_pools_apart_from_execution() {
    let execution = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
    let sealer = execution.install(sealer).unwrap();
    assert_eq!(sealer.current_num_threads(), seal_threads(cpus::budget()));
    let recoverer = execution.install(|| recoverer(true)).unwrap();
    assert_eq!(
        recoverer.current_num_threads(),
        recover_threads(cpus::budget(), true)
    );
}

#[test]
fn shares_bulk_threads_by_budget() {
    for (budget, per, threads) in [
        (1, 4, 1),
        (4, 8, 4),
        (16, 4, 8),
        (16, 8, 8),
        (64, 4, 16),
        (64, 8, 8),
        (128, 8, 16),
    ] {
        assert_eq!(
            bulk_share(budget, per),
            threads,
            "{budget} CPUs, {per} per thread"
        );
    }
    assert_eq!(seal_threads(64), 8);
    assert_eq!(recover_threads(32, true), 8);
    assert_eq!(recover_threads(32, false), 16);
    assert_eq!(recover_threads(64, true), 16);
    assert_eq!(recover_threads(64, false), 32);
}

#[test]
fn recovers_senders_apart_from_execution() {
    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let txs = (0..64).map(|nonce| transfer(&key, nonce)).collect();
    let block = Block {
        height: 1,
        timestamp: 1,
        time_nanos: 1_000_000_000,
        prevrandao: [0; 32],
        hash: [1; 32],
        txs,
    };
    let threads = Mutex::new(std::collections::HashSet::new());
    let known = |_: &[u8; 32]| {
        let name = std::thread::current().name().map(str::to_owned);
        threads.lock().unwrap().insert(name);
        None
    };
    let network = Network::giga_testnet_0(1);
    decode_apart(&recoverer(false).unwrap(), &network, block, &known);
    let threads = threads.into_inner().unwrap();
    let apart = |name: &Option<String>| name.as_deref().is_some_and(|n| n.starts_with("recover-"));
    assert!(
        !threads.is_empty() && threads.iter().all(apart),
        "{threads:?}"
    );
}

#[test]
fn roads_executed_ahead_extend_as_sequential_ones() {
    let road = |chain: &Chain, height: u64| {
        let block = Block {
            height,
            timestamp: 1_700_000_000 + height,
            time_nanos: (1_700_000_000 + height) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs: vec![],
        };
        decode(&chain.network, block)
    };
    let mut sequential = chain();
    for height in 9..12 {
        let planned = sequential.execute_road(road(&sequential, height));
        let (sealed, ahead) = sequential.hash_and_execute_next(planned, None);
        assert!(ahead.is_none());
        sequential.apply_road(sealed).unwrap();
    }
    let stages = || {
        let n = |c: &std::sync::atomic::AtomicU64| c.load(Relaxed);
        [
            &METRICS.plan_nanos,
            &METRICS.seal_nanos,
            &METRICS.apply_nanos,
        ]
        .map(n)
    };
    let before = stages();
    let mut pipelined = chain();
    let mut planned = pipelined.execute_road(road(&pipelined, 9));
    for height in 10..12 {
        let (sealed, ahead) =
            pipelined.hash_and_execute_next(planned, Some(road(&pipelined, height)));
        pipelined.apply_road(sealed).unwrap();
        planned = ahead.unwrap();
    }
    let (sealed, _) = pipelined.hash_and_execute_next(planned, None);
    pipelined.apply_road(sealed).unwrap();
    let after = stages();
    assert!(
        before.iter().zip(&after).all(|(b, a)| a > b),
        "{before:?} {after:?}"
    );
    assert_eq!(pipelined.tip, sequential.tip);
    assert_eq!(pipelined.next, 12);
    assert_eq!(pipelined.state.checksum(), sequential.state.checksum());
    assert_eq!(pipelined.hashes.computed, sequential.hashes.computed);
}

/// Rows that record the keys read from them and hold none.
#[derive(Default)]
struct ReadKeys(Mutex<Vec<Vec<u8>>>);

impl Rows for ReadKeys {
    fn get(&self, _: &[u8]) -> std::result::Result<Option<Row>, StateReadError> {
        panic!("prefetch requested an owned copy");
    }

    fn get_shared(&self, key: &[u8]) -> std::result::Result<Option<SharedRow>, StateReadError> {
        self.0.lock().unwrap().push(key.to_vec());
        Ok(None)
    }

    fn prefixed(&self, _: &[u8]) -> std::result::Result<Vec<(Vec<u8>, Row)>, StateReadError> {
        Ok(Vec::new())
    }
}

fn check_read_ahead(txs: Vec<Vec<u8>>, destinations: &[[u8; 20]]) {
    let count = txs.len();
    let block = Block {
        height: 1,
        timestamp: 1_700_000_000,
        time_nanos: 1_700_000_000_000_000_000,
        prevrandao: [0; 32],
        hash: [9; 32],
        txs,
    };
    let road = decode(&Network::giga_testnet_0(1), block);
    assert_eq!(road.txs().len(), count);
    let rows = ReadKeys::default();
    read_ahead(&recoverer(false).unwrap(), &rows, &road);

    let mut read = rows.0.into_inner().unwrap();
    read.sort();
    let mut want = road
        .txs()
        .iter()
        .map(|tx| &tx.sender)
        .chain(destinations)
        .flat_map(|a| {
            [
                flat::account_row_key(a).to_vec(),
                flat::code_row_key(a).to_vec(),
            ]
        })
        .collect::<Vec<_>>();
    want.sort();
    assert_eq!(read, want);
}

#[test]
fn reads_ahead_the_rows_of_senders_and_recipients() {
    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    check_read_ahead(vec![transfer(&key, 0)], &[[0; 20]]);
    check_read_ahead(Vec::new(), &[]);
}

#[test]
fn prefetches_a_shared_contract_once_across_workers() {
    let txs = (1..=500u64)
        .map(|i| {
            let key =
                k256::ecdsa::SigningKey::from_slice(&U256::from(i).to_be_bytes::<32>()).unwrap();
            transfer(&key, 0)
        })
        .collect();
    check_read_ahead(txs, &[[0; 20]]);
}

#[test]
fn prefetches_intervening_destinations_and_skips_self_calls() {
    use alloy_primitives::TxKind;
    let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let first = transfer(&key, 0);
    let sender = axion_evm_tx::decode(&first).unwrap().sender;
    let call = |nonce, to| {
        sign_eip1559(
            &key,
            alloy_consensus::TxEip1559 {
                chain_id: Network::giga_testnet_0(1).evm.chain_id,
                nonce,
                gas_limit: 100_000,
                max_fee_per_gas: u128::from(axion_rpc::GAS_PRICE),
                to,
                ..Default::default()
            },
        )
    };
    let other = [3; 20];
    check_read_ahead(
        vec![
            first,
            call(1, TxKind::Call(other.into())),
            call(2, TxKind::Create),
            call(3, TxKind::Call(sender.into())),
            transfer(&key, 4),
        ],
        &[[0; 20], other],
    );
}

/// Planning a road while the next road's senders are recovered beside it,
/// on the pool that plans or on one apart from it.
#[test]
#[ignore = "measures; run with --release --ignored --nocapture"]
fn measures_planning_beside_recovery() {
    use axion_giga::block::commit;
    const ROAD: usize = 3_700;
    const ROADS: usize = 24;
    const ROUNDS: usize = 7;
    let network = Network::giga_testnet_0(u64::MAX / 4);
    let key = |i: usize| {
        let mut bytes = [0; 32];
        bytes[24..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        k256::ecdsa::SigningKey::from_slice(&bytes).unwrap()
    };
    let roads: Vec<Vec<Vec<u8>>> = (0..ROADS)
        .map(|r| (0..ROAD).map(|i| transfer(&key(r * ROAD + i), 0)).collect())
        .collect();
    let block = |r: usize| Block {
        height: r as u64 + 1,
        timestamp: 1_700_000_000 + r as u64,
        time_nanos: (1_700_000_000 + r as u64) * 1_000_000_000,
        prevrandao: [0; 32],
        hash: [r as u8 + 1; 32],
        txs: roads[r].clone(),
    };
    let pool = |n| ThreadPoolBuilder::new().num_threads(n).build().unwrap();
    let (exec, apart) = (pool(6), pool(2));
    let engine = BlockStm::default();
    let modes = [
        ("alone", None),
        ("shared", Some(&exec)),
        ("apart", Some(&apart)),
    ];
    let mut took = [(); 3].map(|_| (Vec::new(), Vec::new()));
    for _ in 0..ROUNDS {
        for ((_, beside), (plans, recoveries)) in modes.iter().zip(&mut took) {
            let (mut state, mut tip) = (FlatState::new(), Tip::default());
            let (mut planning, mut recovering) = (Duration::ZERO, Duration::ZERO);
            let mut decoded = Some(decode(&network, block(0)));
            for r in 0..ROADS {
                let road = decoded.take().unwrap();
                let following = r + 1 < ROADS;
                let (planned, next) = std::thread::scope(|s| {
                    let next = beside.filter(|_| following).map(|pool| {
                        s.spawn(|| {
                            let started = Instant::now();
                            let next = pool.install(|| decode(&network, block(r + 1)));
                            (next, started.elapsed())
                        })
                    });
                    let started = Instant::now();
                    let planned = exec.install(|| plan(&engine, &state, &network, &tip, road));
                    planning += started.elapsed();
                    (planned.unwrap(), next.map(|n| n.join().unwrap()))
                });
                decoded = match next {
                    Some((next, took)) => {
                        recovering += took;
                        Some(next)
                    }
                    None => following.then(|| decode(&network, block(r + 1))),
                };
                tip = commit(&mut state, &network, &tip, planned).unwrap().tip;
            }
            let per = |d: Duration| d.as_secs_f64() * 1e3 / ROADS as f64;
            plans.push(per(planning));
            recoveries.push(per(recovering));
        }
    }
    let median = |mut v: Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    for ((name, _), (plans, recoveries)) in modes.iter().zip(took) {
        println!(
            "{name}: plan {:.1} ms/road, recovery beside it {:.1} ms/road",
            median(plans),
            median(recoveries)
        );
    }
}

#[test]
fn reward_evidence_is_bounded_by_lane_and_separate_from_transactions() {
    use crate::decoding::committed_evidence;
    use axion_p2p::autobahn::{Block, BlockHeader, LaneId, Payload, PublicKey};
    use axion_p2p::rewards::{MAX_LANE_RECORDS, MAX_RECORD_BYTES};
    let block = |key, reward_evidence| Block {
        header: Some(BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(LaneId {
                validator: Some(PublicKey {
                    ed25519: Some(vec![key; 32]),
                }),
                joined: Some(0),
            }),
            ..Default::default()
        }),
        payload: Some(Payload {
            txs: vec![vec![key]],
            reward_evidence,
            ..Default::default()
        }),
    };
    let mut blocks = [
        block(1, vec![vec![1]; MAX_LANE_RECORDS]),
        block(1, vec![vec![2]]),
        block(2, vec![vec![3; MAX_RECORD_BYTES]; 3]),
        block(2, vec![vec![4]]),
        block(3, vec![vec![5]]),
    ];
    assert!(committed_evidence(&mut blocks, false).is_err());
    let records = committed_evidence(&mut blocks, true).unwrap().unwrap();
    assert_eq!(records.len(), MAX_LANE_RECORDS + 4);
    assert_eq!(records.last().unwrap(), &[5]);
    assert!(records.iter().all(|r| matches!(r[0], 1 | 3 | 5)));
    for b in &blocks {
        assert_eq!(b.payload.as_ref().unwrap().txs.len(), 1);
    }
    assert_eq!(committed_evidence(&mut [], true).unwrap(), Some(vec![]));
    assert_eq!(committed_evidence(&mut [], false).unwrap(), None);
}
