//! Kills the follower at each step of an import and restarts it.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use std::{env, fs};

use alloy_primitives::U256;
use axion_executor::FlatState;
use axion_giga::autobahn::Alloc;
use axion_giga::block_info::{
    block_info_writes, BLOCK_INFO_STORE, EVMONLY_STORE, GENESIS_ALLOC_KEY,
};
use axion_giga::epochs::{ConsensusParams, EpochParams, EPOCH_KEY, EPOCH_STORE};
use axion_state_layout::flat::{database_name, Database, Write};
use axion_state_layout::{balance_key, storage_key};

const GAS: &str = "35000000";
const DATABASES: [Database; 4] = [
    Database::Account,
    Database::Code,
    Database::Storage,
    Database::Misc,
];

/// The `evm_alloc` the dumped chain started with at road 1.
fn alloc() -> Alloc {
    Alloc::from_balances(1, vec![([1; 20].into(), U256::from_be_bytes([1; 32]))])
}

/// The dump of a state at road 2, as `seidb dump-flatkv` writes it.
fn dump(dir: &Path) {
    let write = |key: &[u8], value: &[u8]| Write {
        key: key.to_vec(),
        value: Some(value.to_vec()),
    };
    let mut state = FlatState::new();
    let epochs = EpochParams {
        chain_id: 713_715,
        first_road: 1,
        params: ConsensusParams {
            max_gas: GAS.parse().unwrap(),
            ..Default::default()
        },
        weights: vec![([1; 32], 1)],
    };
    let registry = epochs.genesis().unwrap().encode();
    state
        .apply_store(EPOCH_STORE, 1, &[write(EPOCH_KEY, &registry)])
        .unwrap();
    let a = [1; 20];
    state
        .apply(1, &[write(&balance_key(&a), &[1; 32])])
        .unwrap();
    state
        .apply_store(
            EVMONLY_STORE,
            1,
            &[write(GENESIS_ALLOC_KEY, &alloc().digest())],
        )
        .unwrap();
    state
        .apply(2, &[write(&storage_key(&a, &[1; 32]), &[2; 32])])
        .unwrap();
    let sched = axion_giga::base_fee::Rules::genesis_schedule();
    let bi = block_info_writes(&sched[0], 0, GAS.parse().unwrap(), &sched[1..]);
    state.apply_store(BLOCK_INFO_STORE, 2, &bi).unwrap();
    fs::create_dir_all(dir).unwrap();
    for database in DATABASES {
        let name = database_name(database);
        let mut text = format!("Bucket {name} at version 2\n");
        for (key, (_, value)) in state.entries().iter().filter(|(_, r)| r.0 == database) {
            text += &format!(
                "Key: {}, Value: {}\n",
                hex::encode_upper(key),
                hex::encode_upper(value)
            );
        }
        fs::write(dir.join(name), text).unwrap();
    }
}

/// Runs `axion snapshot import` (when `app_hash` is `Some`) or `axion node`
/// (when `None`), returning its child handle and stdout line receiver.
fn follow(
    dir: &Path,
    store: &str,
    app_hash: Option<u8>,
    stop_at: Option<&str>,
) -> (Child, mpsc::Receiver<String>) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_axion"));
    command
        .arg("--config")
        .arg(dir.join("axion.toml"))
        .env_remove("AXION_FOLLOW_STOP_AT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(byte) = app_hash {
        command
            .args(["snapshot", "import"])
            .arg(dir.join("dump"))
            .args(["--app-hash", &hex::encode([byte; 32])])
            .args(["--block-hash", &hex::encode([4; 32])])
            .arg("--genesis")
            .arg(dir.join("genesis.json"))
            .args(["--store", store, "--data"])
            .arg(dir.join("data"));
    } else {
        command
            .args(["node", "--role", "rpc"])
            .arg("--genesis")
            .arg(dir.join("genesis.json"))
            .args(["--store", store, "--data"])
            .arg(dir.join("data"));
    }
    if let Some(step) = stop_at {
        command.env("AXION_FOLLOW_STOP_AT", step);
    }
    let mut child = command.spawn().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            let _ = send.send(line);
        }
    });
    (child, lines)
}

/// The first line holding `prefix`, or `None` once the follower exits.
fn wait_for(lines: &mpsc::Receiver<String>, prefix: &str) -> Option<String> {
    loop {
        match lines.recv_timeout(Duration::from_secs(60)) {
            Ok(line) if line.contains(prefix) => return Some(line),
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(e) => panic!("no {prefix:?}: {e}"),
        }
    }
}

fn resumed_at(line: Option<String>, resumed: &str) -> bool {
    line.is_some_and(|l| l.ends_with(resumed))
}

fn killed(mut child: Child) {
    child.kill().unwrap();
    child.wait().unwrap();
}

/// The binary holds an import at a step only in a debug build.
#[test]
#[cfg_attr(not(debug_assertions), ignore)]
fn resumes_after_a_kill_at_any_step_of_an_import() {
    let resumed = format!(
        "resuming road=3 checked=2 app_hash={}",
        hex::encode([5; 32])
    );
    let steps: [(&str, &[&str]); 2] = [
        ("redb", &["rows", "built", "history", "moved", "imported"]),
        (
            "changelog",
            &["rows", "built", "removed", "moved", "imported"],
        ),
    ];
    for (store, steps) in steps {
        for &step in steps {
            let dir =
                env::temp_dir().join(format!("axion-kill-{store}-{step}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            dump(&dir.join("dump"));
            let pub_hex = hex::encode([1; 32]);
            let funded = format!("0x{}", hex::encode([1; 20]));
            let balance = format!("{:#x}", U256::from_be_bytes([1; 32]));
            let genesis = serde_json::json!({
                "version": 1,
                "chain_id": "axion-import-kill",
                "evm_chain_id": 713_715,
                "genesis_time": "2026-01-01T00:00:00Z",
                "initial_height": 1,
                "block_gas_limit": GAS.parse::<u64>().unwrap(),
                "epoch": {"max_gas": GAS.parse::<u64>().unwrap()},
                "validators": [{"validator_key": format!("0x{pub_hex}")}],
                "evm_alloc": {funded: {"balance": balance}},
            });
            fs::write(dir.join("genesis.json"), genesis.to_string()).unwrap();
            let toml = format!(
                "[[p2p.peers]]\nvalidator_key = \"{pub_hex}\"\nnode_key = \"{pub_hex}\"\naddress = \"127.0.0.1:1\"\n"
            );
            fs::write(dir.join("axion.toml"), toml).unwrap();

            let (child, lines) = follow(&dir, store, Some(5), Some(step));
            assert!(wait_for(&lines, "stopped at").is_some(), "{store} {step}");
            killed(child);

            let (child, lines) = follow(&dir, store, None, None);
            let line = wait_for(&lines, "resuming");
            if matches!(step, "moved" | "imported") {
                assert!(resumed_at(line, &resumed), "{store} {step}");
                killed(child);
            } else {
                assert_eq!(line, None, "{store} {step}: followed an unfinished import");
                assert!(!child.wait_with_output().unwrap().status.success());

                // Finishing the interrupted import succeeds and writes the tip.
                let (mut child, _) = follow(&dir, store, Some(5), None);
                assert!(child.wait().unwrap().success(), "{store} {step}");

                let (child, lines) = follow(&dir, store, None, None);
                let line = wait_for(&lines, "resuming");
                assert!(resumed_at(line, &resumed), "{store} {step}");
                killed(child);
            }

            // Re-importing into an already-initialized data dir is refused (both same and mismatched hash).
            for app_hash in [5u8, 6u8] {
                let (mut child, _) = follow(&dir, store, Some(app_hash), None);
                assert!(
                    !child.wait().unwrap().success(),
                    "{store} {step} hash={app_hash}"
                );
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
