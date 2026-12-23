use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

#[cfg(not(feature = "pq"))]
const PQ_ERR: &str = "this build has no pq support; rebuild with --features pq";

fn axion() -> Command {
    Command::new(env!("CARGO_BIN_EXE_axion"))
}

fn minimal_genesis_json(with_pq: bool) -> String {
    let val_key = format!(
        "0x{}",
        hex::encode(axion_crypto::ed25519_pubkey_from_seed(&[7u8; 32]))
    );
    let pq_root = if with_pq {
        format!(", \"pq_root_key\": \"0x{}\"", "11".repeat(48))
    } else {
        String::new()
    };
    let pq_section = if with_pq {
        r#", "pq": { "consensus_schedule": [[0, "mldsa44"]] }"#
    } else {
        ""
    };
    format!(
        r#"{{
  "version": 1,
  "chain_id": "axion-test-1",
  "evm_chain_id": 713715,
  "genesis_time": "2026-01-01T00:00:00Z",
  "initial_height": 1,
  "block_gas_limit": 100000000,
  "epoch": {{
    "max_gas": 25000000
  }},
  "validators": [
    {{ "validator_key": "{val_key}"{pq_root} }}
  ],
  "evm_alloc": {{
    "0x0000000000000000000000000000000000000001": {{ "balance": "0x1000" }}
  }}{pq_section}
}}"#
    )
}

fn write_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
}

#[test]
fn version_reports_feature_gate() {
    let out = axion().arg("--version").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("axion "));
    #[cfg(feature = "pq")]
    assert!(stdout.contains("pq)"), "expected pq in version: {stdout}");
    #[cfg(not(feature = "pq"))]
    assert!(
        !stdout.contains("pq"),
        "classical build must not report pq: {stdout}"
    );
}

#[test]
fn config_validate_and_show_with_precedence_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("axion.toml");
    write_file(
        &cfg_path,
        r#"
[node]
genesis = "/tmp/genesis.json"
data = "/tmp/data"

[rpc]
receipts_mib = 128
"#,
    );

    let ok = axion()
        .args(["--config", cfg_path.to_str().unwrap(), "config", "validate"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{:?}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let shown = axion()
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
            "config",
            "show",
        ])
        .env("AXION_RECEIPTS_MIB", "512")
        .output()
        .unwrap();
    assert!(shown.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(doc["rpc"]["receipts_mib"], 512);

    // Unknown field exits 3.
    let bad_path = dir.path().join("bad.toml");
    write_file(&bad_path, "[node]\nbogus = 1\n");
    let bad = axion()
        .args(["--config", bad_path.to_str().unwrap(), "config", "validate"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(3));

    // Malformed AXION_LOG_LEVEL exits 3 (config error, not clap exit 2).
    let bad_env = axion()
        .args(["--config", cfg_path.to_str().unwrap(), "config", "validate"])
        .env("AXION_LOG_LEVEL", "verbose")
        .output()
        .unwrap();
    assert_eq!(bad_env.status.code(), Some(3));

    // [p2p].peer matching no [[p2p.peers]] exits 3.
    let bad_peer = dir.path().join("bad-peer.toml");
    write_file(
        &bad_peer,
        "[node]\ngenesis = \"/tmp/genesis.json\"\n[p2p]\npeer = \"127.0.0.1:26656\"\n",
    );
    let peer_out = axion()
        .args(["--config", bad_peer.to_str().unwrap(), "config", "validate"])
        .output()
        .unwrap();
    assert_eq!(peer_out.status.code(), Some(3));

    // Classical build rejects [pq] with exact message and exit 3.
    let pq_path = dir.path().join("pq.toml");
    write_file(&pq_path, "[pq]\nslh_sign_threads = 2\n");
    let pq_out = axion()
        .args([
            "--home",
            dir.path().to_str().unwrap(),
            "--config",
            pq_path.to_str().unwrap(),
            "config",
            "validate",
        ])
        .output()
        .unwrap();
    #[cfg(not(feature = "pq"))]
    {
        assert_eq!(pq_out.status.code(), Some(3));
        assert!(
            String::from_utf8_lossy(&pq_out.stderr).contains(PQ_ERR),
            "{}",
            String::from_utf8_lossy(&pq_out.stderr)
        );
    }
    #[cfg(feature = "pq")]
    assert!(pq_out.status.success());
}

#[test]
fn genesis_validate_and_hash() {
    let dir = tempfile::tempdir().unwrap();
    let gen_path = dir.path().join("genesis.json");
    write_file(&gen_path, &minimal_genesis_json(false));

    let val = axion()
        .args(["--json", "genesis", "validate", gen_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        val.status.success(),
        "{}",
        String::from_utf8_lossy(&val.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&val.stdout).unwrap();
    assert_eq!(doc["valid"], true);
    assert_eq!(doc["chain_id"], "axion-test-1");

    let hash = axion()
        .args(["genesis", "hash", gen_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(hash.status.success());
    let h = String::from_utf8(hash.stdout).unwrap();
    assert_eq!(h.trim(), doc["hash"].as_str().unwrap());

    // PQ genesis section on classical build must fail with exact error and exit 3.
    let pq_gen = dir.path().join("pq-genesis.json");
    write_file(&pq_gen, &minimal_genesis_json(true));
    let pq_res = axion()
        .args(["genesis", "validate", pq_gen.to_str().unwrap()])
        .output()
        .unwrap();
    #[cfg(not(feature = "pq"))]
    {
        assert_eq!(pq_res.status.code(), Some(3));
        assert!(
            String::from_utf8_lossy(&pq_res.stderr).contains(PQ_ERR),
            "{}",
            String::from_utf8_lossy(&pq_res.stderr)
        );
    }
    #[cfg(feature = "pq")]
    assert!(
        pq_res.status.success(),
        "{}",
        String::from_utf8_lossy(&pq_res.stderr)
    );
}

#[test]
fn key_gen_show_pubkey_import_and_cert() {
    let dir = tempfile::tempdir().unwrap();
    let ed_path = dir.path().join("validator.pem");

    // Generate Ed25519 key with mode 0600.
    let gen = axion()
        .args([
            "key",
            "gen",
            "--scheme",
            "ed25519",
            "--out",
            ed_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gen.status.success(),
        "{}",
        String::from_utf8_lossy(&gen.stderr)
    );
    let mode = fs::metadata(&ed_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let pk = axion()
        .args(["key", "pubkey", ed_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(pk.status.success());
    let pk_hex = String::from_utf8(pk.stdout).unwrap().trim().to_owned();
    assert_eq!(pk_hex.len(), 64);

    let show = axion()
        .args(["--json", "key", "show", ed_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(show.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(doc["scheme"], "ed25519");
    assert_eq!(doc["public_key"], pk_hex);

    // Import legacy seid Ed25519 JSON key.
    let seed = [42u8; 32];
    let derived = axion_crypto::ed25519_pubkey_from_seed(&seed);
    let mut raw64 = Vec::with_capacity(64);
    raw64.extend_from_slice(&seed);
    raw64.extend_from_slice(&derived);
    let seid_json = dir.path().join("priv_validator_key.json");
    write_file(
        &seid_json,
        &serde_json::json!({
            "priv_key": { "type": "tendermint/PrivKeyEd25519", "value": STANDARD.encode(&raw64) },
            "pub_key": { "type": "tendermint/PubKeyEd25519", "value": STANDARD.encode(derived) }
        })
        .to_string(),
    );
    let imported = dir.path().join("imported.pem");
    let imp = axion()
        .args([
            "key",
            "import-seid",
            seid_json.to_str().unwrap(),
            "--out",
            imported.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp.status.success());
    let imp_pk = axion()
        .args(["key", "pubkey", imported.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(imp_pk.stdout).unwrap().trim(),
        hex::encode(derived)
    );

    // PQ schemes and key cert behavior.
    #[cfg(not(feature = "pq"))]
    {
        for scheme in ["mldsa44", "mldsa65", "mldsa87", "shake192f"] {
            let out = axion()
                .args(["key", "gen", "--scheme", scheme])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(3));
            assert!(String::from_utf8_lossy(&out.stderr).contains(PQ_ERR));
        }
        let cert_out = axion()
            .args([
                "key",
                "cert",
                "--root-key",
                ed_path.to_str().unwrap(),
                "--hot-key",
                ed_path.to_str().unwrap(),
                "--validator-key",
                &pk_hex,
            ])
            .output()
            .unwrap();
        assert_eq!(cert_out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&cert_out.stderr).contains(PQ_ERR));
    }

    #[cfg(feature = "pq")]
    {
        let root_path = dir.path().join("root.pem");
        let hot_path = dir.path().join("hot-mldsa44.pem");
        for (scheme, path) in [
            ("shake192f", &root_path),
            ("mldsa44", &hot_path),
            ("mldsa65", &dir.path().join("mldsa65.pem")),
            ("mldsa87", &dir.path().join("mldsa87.pem")),
        ] {
            let out = axion()
                .args([
                    "key",
                    "gen",
                    "--scheme",
                    scheme,
                    "--out",
                    path.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{scheme}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let show = axion()
                .args(["--json", "key", "show", path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(show.status.success());
            let doc: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
            assert_eq!(doc["scheme"], scheme);
        }

        // Sign a hot-key certificate and validate the emitted [pq.hot_certs] TOML!
        let cert_out = axion()
            .args([
                "key",
                "cert",
                "--root-key",
                root_path.to_str().unwrap(),
                "--hot-key",
                hot_path.to_str().unwrap(),
                "--validator-key",
                ed_path.to_str().unwrap(),
                "--serial",
                "2",
            ])
            .output()
            .unwrap();
        assert!(
            cert_out.status.success(),
            "{}",
            String::from_utf8_lossy(&cert_out.stderr)
        );
        let toml_snippet = String::from_utf8(cert_out.stdout).unwrap();
        assert!(toml_snippet.contains("[pq.hot_certs]"));
        let toml_path = dir.path().join("axion.toml");
        write_file(&toml_path, &toml_snippet);
        let val = axion()
            .args([
                "--home",
                dir.path().to_str().unwrap(),
                "--config",
                toml_path.to_str().unwrap(),
                "config",
                "validate",
            ])
            .output()
            .unwrap();
        assert!(
            val.status.success(),
            "{}",
            String::from_utf8_lossy(&val.stderr)
        );
    }
}
