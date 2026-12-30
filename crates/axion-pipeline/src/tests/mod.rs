//! Shared follower fixtures and the crash tests. The crash tests keep their
//! root paths for CI and run in isolation so forked children cannot hold
//! another test's file locks.

use std::collections::{BTreeMap, HashMap};
use std::io::Result;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use alloy_primitives::{Address, U256};
use axion_blockstm::BlockStm;
use axion_engine::{Natives, NoNatives, Sequential};
use axion_executor::{FlatState, Rows, StateReadError};
use axion_giga::apphash::Hash;
use axion_giga::autobahn::Alloc;
use axion_giga::block::{plan, unix_nanos, Block, Network, Tip};
use axion_giga::cursor::{CURSOR_STORE, GENESIS_ALLOC_KEY};
use axion_giga::epochs::{ConsensusParams, EpochParams};
use axion_giga::governance;
use axion_gov::upgrade;
use axion_p2p::follow::{Epochs, Follower, Genesis, RoadBlock};
use axion_p2p::giga::client_config;
use axion_p2p::mux::Mux;
use axion_p2p::verify::{Committee, Member};
use axion_rpc::{BlockRef, Lookup, Rpc};
use axion_state_layout::flat;
use rayon::ThreadPoolBuilder;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use axion_admission::{absent, Published, SenderRecovery, Senders};
use axion_storage::history::tests::road;
use axion_storage::history::Road;
use axion_storage::store::RedbStore;
use axion_storage::{self as storage, Backend, Computed, History, Retention, State, Store};

use crate::app_hash::AppHashTracker;
use crate::chain::{Chain, HashedRoad};
use crate::decoding::{
    decode_roads, lane_created, lane_of, lane_txs, read_ahead, road_block, SavedRows,
};
use crate::epochs::Registry;
use crate::failure::{invalid, Halt};
use crate::following::Skips;
use crate::genesis::{check_alloc_resume, check_alloc_start, epoch_params, fingerprint};
use crate::metrics::{self, METRICS};
use crate::pools::{bulk_share, decode_apart, recover_threads, recoverer, seal_threads, sealer};
use crate::recorder::Recorder;
use crate::rpc_chain::{Named, RecentRoads, Stored, RECENT_ROADS};
use crate::saves::{
    done_by, halt_for_upgrade, save_and_halt, save_for_stop, save_head, stop_outcome, SaveState,
    STOP_SAVE_WITHIN,
};
use crate::{cpus, state_sync, HISTORY};
use axion_giga::epochs::DEFAULT_EPOCH_LENGTH;
use axion_state_layout::flat::Write;
use axion_state_layout::storage_key;

mod admission;
mod mirror_e2e;
mod persistence;
mod road_pipeline;
mod rpc;
mod saving;
mod snapshots;
mod startup;
mod upgrades;
mod validator_following;

/// A chain at road 9 that executed roads 6 to 8 and checked up to road 6.
pub(super) fn chain() -> Chain {
    let recoverer = recoverer(false).unwrap();
    Chain {
        engine: Box::new(Sequential),
        network: Network {
            missing_account_balance: None,
            ..Network::giga_testnet_0(1)
        },
        epochs: Registry::open(
            Genesis {
                committee: Committee::new(
                    713715,
                    vec![Member {
                        key: [1; 32],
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
        .unwrap(),
        state: FlatState::new(),
        tip: Tip {
            app_hash: [5; 32],
            legacy_hash: [6; 32],
            block_hash: [7; 32],
        },
        head: None,
        head_gas_limited: std::collections::HashSet::new(),
        head_epoch_written: false,
        next: 9,
        started: 9,
        hashes: AppHashTracker {
            computed: (6..9).map(|road| (road, computed(road))).collect(),
            checked: 6,
            ..Default::default()
        },
        store: None,
        recorder: None,
        recent_roads: Arc::default(),
        validator: None,
        routes: Arc::default(),
        published: Published::new(),
        senders: Arc::default(),
        #[cfg(feature = "sedna")]
        sedna_ingress: Arc::default(),
        state_sync: None,
        sealer: sealer().unwrap(),
        recovering: SenderRecovery::new(recoverer.clone()),
        recoverer,
        saved_rows: SavedRows::default(),
        saves: SaveState::default(),
        save_before_halt: false,
        history: HISTORY,
        #[cfg(feature = "bud-proofs")]
        bud_history: 0,
        #[cfg(feature = "bud-proofs")]
        bud_store: None,
        #[cfg(feature = "bud-proofs")]
        bud_recorder: None,
        #[cfg(feature = "bud-proofs")]
        bud_cache: None,
        #[cfg(feature = "bud-proofs")]
        head_bud: None,
    }
}

/// A transfer of nothing to address zero that `key` signs.
fn transfer(key: &k256::ecdsa::SigningKey, nonce: u64) -> Vec<u8> {
    transfer_with_gas(key, nonce, 21_000)
}

/// [`transfer`] with a gas limit of `gas_limit`.
fn transfer_with_gas(key: &k256::ecdsa::SigningKey, nonce: u64, gas_limit: u64) -> Vec<u8> {
    let tx = alloy_consensus::TxEip1559 {
        chain_id: Network::giga_testnet_0(1).evm.chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: u128::from(axion_rpc::GAS_PRICE),
        max_priority_fee_per_gas: u128::from(axion_rpc::GAS_PRICE),
        to: alloy_primitives::TxKind::Call(Address::ZERO),
        ..Default::default()
    };
    sign_eip1559(key, tx)
}

fn sign_eip1559(key: &k256::ecdsa::SigningKey, tx: alloy_consensus::TxEip1559) -> Vec<u8> {
    use alloy_consensus::{SignableTransaction, TxEnvelope};
    use alloy_eips::eip2718::Encodable2718;

    let hash = tx.signature_hash();
    let (sig, recid) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let signature = alloy_primitives::Signature::from_signature_and_parity(sig, recid.is_y_odd());
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

pub(super) fn computed(road: u64) -> Computed {
    let h = [road as u8; 32];
    Computed {
        app: h,
        state: h,
        bud: h,
        receipts: h,
    }
}

// Run alone in CI: a child forked mid-spawn holds other tests' file
// locks until it execs, so their reopen fails.
#[test]
#[ignore = "forks; CI runs it alone"]
fn keeps_recorded_roads_through_a_crash() {
    const DIR: &str = "AXION_FOLLOW_CRASH_DIR";
    const SAVE: &str = "AXION_FOLLOW_CRASH_SAVE";
    if let Some(dir) = env::var_os(DIR) {
        let store: Arc<dyn Store> =
            Arc::new(RedbStore::open(Path::new(&dir), Retention::ALL).unwrap());
        let recorder = Arc::new(Recorder::spawn(store.clone(), true));
        let mut chain = chain();
        chain.store = Some(store);
        chain.recorder = Some(recorder.clone());
        // Sixteen roads, which the recorder makes durable itself.
        for number in 2..=17 {
            recorder.push(Arc::new(road(number)), 0).unwrap();
        }
        recorder.wait_recorded().unwrap();
        if env::var_os(SAVE).is_some() {
            // Roads only the save makes durable.
            for number in 18..=20 {
                recorder.push(Arc::new(road(number)), 0).unwrap();
            }
            chain.save().unwrap();
        }
        recorder.push(Arc::new(road(21)), 0).unwrap();
        recorder.wait_recorded().unwrap();
        std::process::abort();
    }
    for (save, durable) in [(false, 2..=17), (true, 2..=20)] {
        let dir = env::temp_dir().join(format!("axion-follow-crash-{save}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut child = std::process::Command::new(env::current_exe().unwrap());
        child
            .args([
                "--ignored",
                "--exact",
                "tests::keeps_recorded_roads_through_a_crash",
            ])
            .env(DIR, &dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if save {
            child.env(SAVE, "1");
        }
        assert!(!child.status().unwrap().success());
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        assert_eq!(store.load().unwrap().is_some(), save);
        for number in durable {
            assert!(
                store.road(number).unwrap().is_some(),
                "road {number}, save {save}"
            );
        }
        // Recorded after the last sync, so never durable.
        assert!(store.road(21).unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}

// Run alone in CI, as the test above.
#[test]
#[ignore = "forks; CI runs it alone"]
fn reopens_without_a_repair_after_a_kill_mid_save() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    const DIR: &str = "AXION_FOLLOW_KILL_DIR";
    const SLOTS: u32 = 50_000;
    const ADDRESS: [u8; 20] = [7; 20];
    let slot = |i: u32| {
        let mut slot = [0; 32];
        slot[28..].copy_from_slice(&i.to_be_bytes());
        slot
    };
    let word = |n: u64| {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&n.to_be_bytes());
        word
    };
    if let Some(dir) = env::var_os(DIR) {
        let store = RedbStore::open(Path::new(&dir), Retention::ALL).unwrap();
        let mut chain = chain();
        if let Some((next, checked, tip, computed, state)) = store.load().unwrap() {
            (chain.next, chain.hashes.checked, chain.tip) = (next, checked, tip);
            (chain.hashes.computed, chain.state) = (computed, state);
        }
        chain.store = Some(Arc::new(store));
        // Saves until killed, each rewriting every slot with its road.
        loop {
            let writes: Vec<_> = (0..SLOTS)
                .map(|i| Write {
                    key: storage_key(&ADDRESS, &slot(i)).to_vec(),
                    value: Some(word(chain.next).to_vec()),
                })
                .collect();
            chain.state.apply(chain.next, &writes).unwrap();
            chain.next += 1;
            println!(
                "saving {} {}",
                chain.next,
                hex::encode(chain.state.checksum())
            );
            chain.save().unwrap();
            println!("saved {}", chain.next);
        }
    }
    let dir = env::temp_dir().join(format!("axion-follow-kill-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let stderr = dir.with_extension("stderr");
    let mut checksums = HashMap::new();
    let mut saved = 0;
    for round in 0..4u32 {
        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "tests::reopens_without_a_repair_after_a_kill_mid_save",
            ])
            .env(DIR, &dir)
            .stdout(Stdio::piped())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut read = |line: &str| {
            let words: Vec<_> = line.split(' ').collect();
            match words[..] {
                ["saving", next, checksum] => {
                    checksums.insert(next.parse::<u64>().unwrap(), checksum.to_owned());
                }
                ["saved", next] => saved = next.parse().unwrap(),
                _ => {}
            }
        };
        // Kills it a few saves in, at a point that varies by round
        // within the next save, timed by how long the last one took.
        let (mut started, mut at, mut save) = (0, Instant::now(), Duration::ZERO);
        while started < 3 {
            let Some(line) = lines.next() else {
                let status = child.wait().unwrap();
                let stderr = fs::read_to_string(&stderr).unwrap_or_default();
                panic!(
                    "round {round}: the child ended with {status} after {started} saves\n{stderr}"
                );
            };
            let line = line.unwrap();
            if line.starts_with("saving") {
                (started, at) = (started + 1, Instant::now());
            } else if line.starts_with("saved") {
                save = at.elapsed();
            }
            read(&line);
        }
        thread::sleep(save * round / 4);
        child.kill().unwrap();
        child.wait().unwrap();
        lines.map_while(Result::ok).for_each(|line| read(&line));

        let repairs = axion_storage::METRICS.repairs.load(Relaxed);
        let store = RedbStore::open(&dir, Retention::ALL).unwrap();
        assert_eq!(
            axion_storage::METRICS.repairs.load(Relaxed),
            repairs,
            "round {round}"
        );
        let (next, _, _, _, state) = store.load().unwrap().unwrap();
        assert!(next >= saved, "round {round} lost saved road {saved}");
        let checksum = hex::encode(state.checksum());
        assert_eq!(Some(&checksum), checksums.get(&next), "round {round}");
        for i in [0, SLOTS / 2, SLOTS - 1] {
            assert_eq!(state.storage(&ADDRESS, &slot(i)).unwrap(), word(next - 1));
        }
    }
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_file(&stderr).unwrap();
}
