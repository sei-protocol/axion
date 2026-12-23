//! A bad command line names what is wrong before printing the usage.

use std::process::Command;

#[test]
fn bad_flags_say_what_is_wrong() {
    for (args, want) in [
        (
            &["c.json", "--first-road", "0"][..],
            "--first-road takes a number above 0",
        ),
        (
            &["c.json", "--store", "x"],
            "--store takes redb or changelog",
        ),
        (&["c.json", "--rpc"], "--rpc takes a value"),
        (&["c.json", "--nope"], "unknown flag --nope"),
        (&["c.json"], "--genesis is required"),
        (&[], "missing <autobahn.json>"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_axion-follow"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?}");
        assert!(
            stderr.starts_with(&format!("{want}\nusage: ")),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn refuses_an_incompatible_evm_alloc() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = |prefix: &str| format!("{prefix}{}", "01".repeat(32));
    let validators = format!(
        r#"[{{"validator_key":"{}","node_key":"{}","address":"127.0.0.1:1"}}]"#,
        key("validator:ed25519:public:"),
        key("node:ed25519:public:"),
    );
    let genesis = dir.join("genesis.json");
    std::fs::write(
        &genesis,
        r#"{"consensus_params":{"block":{"max_gas":"35000000"}}}"#,
    )
    .unwrap();
    #[cfg(not(feature = "pq"))]
    let registry = format!(
        r#","evm_alloc":{{"0x{:040x}":{{"balance":"0x1","storage":{{"0x{:064x}":"0x{:064x}"}}}}}}"#,
        0x5105, 3, 1
    );
    for (alloc, want) in [
        ("", "sets no evm_alloc"),
        (r#","evm_alloc":null"#, "sets no evm_alloc"),
        (r#","evm_alloc":{}"#, "evm_alloc funds no account"),
        #[cfg(not(feature = "pq"))]
        (registry.as_str(), "SIP-5 genesis requires --features pq"),
    ] {
        let config = dir.join("autobahn.json");
        let text = format!(r#"{{"evm_chain_id":713714{alloc},"validators":{validators}}}"#);
        std::fs::write(&config, text).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_axion-follow"))
            .arg(&config)
            .arg("--genesis")
            .arg(&genesis)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{alloc}");
        assert!(stderr.contains(want), "{alloc}: {stderr}");
    }
}
