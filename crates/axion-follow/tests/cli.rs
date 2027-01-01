use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

#[cfg(not(feature = "pq"))]
const PQ_ERR: &str = "this build has no pq support; rebuild with --features pq";

mod support;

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
        r#", "pq": { "consensus_schedule": [[0, "mldsa65"]] }"#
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
    assert_eq!(
        stdout.contains("legacy-fees"),
        cfg!(feature = "legacy-fees")
    );
    assert_eq!(
        stdout.contains("weighted-fees"),
        cfg!(feature = "weighted-fees")
    );
    assert_eq!(
        stdout.contains("cpu-pinning"),
        cfg!(feature = "cpu-pinning")
    );
    assert_eq!(stdout.contains("bud-proofs"), cfg!(feature = "bud-proofs"));
    #[cfg(feature = "pq")]
    assert!(stdout.contains("pq)"), "expected pq in version: {stdout}");
    #[cfg(not(feature = "pq"))]
    assert!(
        !stdout.contains("pq"),
        "classical build must not report pq: {stdout}"
    );
}

#[test]
fn node_rejects_invalid_cpu_affinity_before_startup() {
    let out = axion()
        .arg("node")
        .env("AXION_CPU_AFFINITY", "3-1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err = String::from_utf8(out.stderr).unwrap();
    let expected = if !cfg!(feature = "cpu-pinning") {
        "--features cpu-pinning"
    } else if cfg!(target_os = "linux") {
        "reversed CPU range"
    } else {
        "requires Linux"
    };
    assert!(err.contains(expected), "{err}");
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
fn fee_build_accepts_only_compatible_genesis() {
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("genesis.json");
    let mut doc: serde_json::Value = serde_json::from_str(&minimal_genesis_json(false)).unwrap();
    support::add_staking(&mut doc);
    for mut fees in [
        json!({}),
        json!({"track_collected_fees": false}),
        json!({"track_collected_fees": true}),
        json!({"track_collected_fees": true, "settlement_offset": 0}),
        json!({"track_collected_fees": true, "settlement_offset": 1, "production_window": 2}),
        json!({"track_collected_fees": true, "settlement_offset": 1, "production_window": 2,
                "participation":{"activity_weights":[1,2,1],"evidence_grace":1}}),
    ] {
        fees["dao_address"] = json!("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        doc["evm_distribution"] = fees;
        fs::write(&path, doc.to_string()).unwrap();
        let native = axion_giga::genesis::Genesis::from_path(&path).unwrap();
        let distribution = native.evm_distribution.as_ref().unwrap();
        let incompatible = if cfg!(all(feature = "legacy-fees", feature = "weighted-fees")) {
            Some("legacy-fees and weighted-fees conflict")
        } else if cfg!(feature = "legacy-fees") && distribution.track_collected_fees {
            Some("legacy-fees")
        } else if cfg!(feature = "weighted-fees") && distribution.participation.is_none() {
            Some("weighted-fees")
        } else {
            None
        };
        let out = axion()
            .args(["genesis", "hash"])
            .arg(&path)
            .output()
            .unwrap();
        if let Some(feature) = incompatible {
            assert_eq!(out.status.code(), Some(3));
            assert!(String::from_utf8_lossy(&out.stderr).contains(feature));

            // Check the shared startup gate before opening any snapshot or store.
            let data = dir.path().join("data");
            let import = axion()
                .args([
                    "snapshot",
                    "import",
                    "unused",
                    "--app-hash",
                    &"01".repeat(32),
                    "--block-hash",
                    &"02".repeat(32),
                    "--genesis",
                ])
                .arg(&path)
                .arg("--data")
                .arg(&data)
                .output()
                .unwrap();
            assert!(!import.status.success());
            assert!(String::from_utf8_lossy(&import.stderr).contains(feature));
            assert!(!data.exists());
        } else {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(
                String::from_utf8(out.stdout).unwrap().trim(),
                format!("0x{}", hex::encode(native.hash()))
            );
        }
    }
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
        for scheme in ["mldsa44", "mldsa65", "mldsa87", "shake192f"] {
            let hp = axion()
                .args([
                    "key",
                    "hot-pubkey",
                    ed_path.to_str().unwrap(),
                    "--scheme",
                    scheme,
                ])
                .output()
                .unwrap();
            assert_eq!(hp.status.code(), Some(3));
            assert!(String::from_utf8_lossy(&hp.stderr).contains(PQ_ERR));
        }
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

        // Offline-root certification using --hot-scheme + --hot-pubkey (no hot private key).
        let hot_pub = axion()
            .args(["key", "pubkey", hot_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(hot_pub.status.success());
        let hot_pub_hex = String::from_utf8(hot_pub.stdout).unwrap().trim().to_owned();
        let offline_cert = axion()
            .args([
                "key",
                "cert",
                "--root-key",
                root_path.to_str().unwrap(),
                "--hot-scheme",
                "mldsa44",
                "--hot-pubkey",
                &hot_pub_hex,
                "--validator-key",
                ed_path.to_str().unwrap(),
                "--serial",
                "3",
            ])
            .output()
            .unwrap();
        assert!(
            offline_cert.status.success(),
            "{}",
            String::from_utf8_lossy(&offline_cert.stderr)
        );
        assert!(String::from_utf8(offline_cert.stdout)
            .unwrap()
            .contains("[pq.hot_certs]"));

        // Seed-derived PQ hot public key for every PQ scheme, wired into `axion key cert`.
        let ed_raw = fs::read_to_string(&ed_path).unwrap();
        let ed_seed = axion_crypto::pem::decode_ed25519(&ed_raw).unwrap();
        for (scheme_str, scheme_enum) in [
            ("mldsa44", axion_pq::hot::Scheme::MlDsa44),
            ("mldsa65", axion_pq::hot::Scheme::MlDsa65),
            ("mldsa87", axion_pq::hot::Scheme::MlDsa87),
            ("shake192f", axion_pq::hot::Scheme::Shake192f),
        ] {
            let expected = hex::encode(axion_p2p::hot::hot_key(scheme_enum, &ed_seed).public());
            let hp = axion()
                .args([
                    "key",
                    "hot-pubkey",
                    ed_path.to_str().unwrap(),
                    "--scheme",
                    scheme_str,
                ])
                .output()
                .unwrap();
            assert!(
                hp.status.success(),
                "{scheme_str}: {}",
                String::from_utf8_lossy(&hp.stderr)
            );
            let got = String::from_utf8(hp.stdout).unwrap().trim().to_owned();
            assert_eq!(got, expected);

            let hp_json = axion()
                .args([
                    "--json",
                    "key",
                    "hot-pubkey",
                    ed_path.to_str().unwrap(),
                    "--scheme",
                    scheme_str,
                ])
                .output()
                .unwrap();
            assert!(hp_json.status.success());
            let doc: serde_json::Value = serde_json::from_slice(&hp_json.stdout).unwrap();
            assert_eq!(doc["validator_key"], pk_hex);
            assert_eq!(doc["scheme"], scheme_str);
            assert_eq!(doc["hot_pubkey"], expected);
        }

        // Default `--scheme` for `axion key hot-pubkey` is `mldsa65`.
        let derived_default = axion()
            .args(["key", "hot-pubkey", ed_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(derived_default.status.success());

        // Certify the seed-derived mldsa65 hot public key using the offline root key.
        let derived_mldsa65 = axion()
            .args([
                "key",
                "hot-pubkey",
                ed_path.to_str().unwrap(),
                "--scheme",
                "mldsa65",
            ])
            .output()
            .unwrap();
        assert!(derived_mldsa65.status.success());
        assert_eq!(derived_default.stdout, derived_mldsa65.stdout);
        let derived_hex = String::from_utf8(derived_mldsa65.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let derived_cert = axion()
            .args([
                "key",
                "cert",
                "--root-key",
                root_path.to_str().unwrap(),
                "--hot-scheme",
                "mldsa65",
                "--hot-pubkey",
                &derived_hex,
                "--validator-key",
                &pk_hex,
                "--serial",
                "4",
            ])
            .output()
            .unwrap();
        assert!(
            derived_cert.status.success(),
            "{}",
            String::from_utf8_lossy(&derived_cert.stderr)
        );
        assert!(String::from_utf8(derived_cert.stdout)
            .unwrap()
            .contains("[pq.hot_certs]"));

        // Reject non-Ed25519 PEM passed to `axion key hot-pubkey`.
        let bad_pem = axion()
            .args([
                "key",
                "hot-pubkey",
                root_path.to_str().unwrap(),
                "--scheme",
                "mldsa65",
            ])
            .output()
            .unwrap();
        assert_eq!(bad_pem.status.code(), Some(3));
    }
}

#[test]
fn init_generates_valid_home_for_all_roles() {
    for role in ["validator", "rpc", "archive"] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let init = axion()
            .args([
                "--home",
                home.to_str().unwrap(),
                "--json",
                "init",
                "--role",
                role,
                "--chain-id",
                "axion-test-9",
                "--evm-chain-id",
                "9999",
            ])
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "{role}: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
        assert_eq!(doc["role"], role);

        // Generated genesis.json passes `axion genesis validate`.
        let gen_val = axion()
            .args([
                "genesis",
                "validate",
                home.join("genesis.json").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            gen_val.status.success(),
            "{role} genesis: {}",
            String::from_utf8_lossy(&gen_val.stderr)
        );

        // Generated axion.toml passes `axion config validate` and wires keys/node.pem.
        let cfg_val = axion()
            .args(["--home", home.to_str().unwrap(), "config", "validate"])
            .output()
            .unwrap();
        assert!(
            cfg_val.status.success(),
            "{role} config: {}",
            String::from_utf8_lossy(&cfg_val.stderr)
        );
        let cfg_show = axion()
            .args(["--home", home.to_str().unwrap(), "--json", "config", "show"])
            .output()
            .unwrap();
        assert!(cfg_show.status.success());
        let shown: serde_json::Value = serde_json::from_slice(&cfg_show.stdout).unwrap();
        assert_eq!(
            shown["node"]["node_key"],
            home.join("keys/node.pem").to_str().unwrap()
        );

        // Refuses overwrite without --force; succeeds with --force.
        let again = axion()
            .args(["--home", home.to_str().unwrap(), "init", "--role", role])
            .output()
            .unwrap();
        assert_eq!(again.status.code(), Some(3));
        let forced = axion()
            .args([
                "--home",
                home.to_str().unwrap(),
                "init",
                "--role",
                role,
                "--force",
            ])
            .output()
            .unwrap();
        assert!(forced.status.success());
    }
}

#[test]
fn completions_and_man_generate_output() {
    for shell in ["bash", "zsh", "fish"] {
        let out = axion().args(["completions", shell]).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("axion"), "{shell} completions missing axion");
    }

    let dir = tempfile::tempdir().unwrap();
    let man_dir = dir.path().join("man");
    let out = axion()
        .args(["man", "--out-dir", man_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(man_dir.join("axion.1").exists());
    assert!(man_dir.join("axion-node.1").exists());
    assert!(man_dir.join("axion-init.1").exists());
}

/// Reads a complete HTTP/1.1 request (headers plus `Content-Length` body).
/// Returns `None` if the peer closes before sending a full header block.
fn read_http_request(stream: &mut std::net::TcpStream) -> Option<String> {
    use std::io::Read as _;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let content_len: usize = head
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    let total = header_end + content_len;
    while buf.len() < total {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[test]
fn status_queries_metrics_and_rpc_endpoints() {
    use std::io::Write as _;
    use std::net::TcpListener;

    let metrics_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let metrics_thread = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = metrics_listener.accept().unwrap();
            let Some(head) = read_http_request(&mut stream) else {
                continue;
            };
            let resp = if head.starts_with("GET /healthz ") || head.starts_with("GET /readyz ") {
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n".to_owned()
            } else {
                let body = "single_token\naxion_next_road 42\naxion_checked_road 41\naxion_roads_total 40\naxion_txs_total 99\n";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_thread = std::thread::spawn(move || {
        let (mut stream, _) = rpc_listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        let json = r#"[
            {"jsonrpc":"2.0","id":1,"result":"0xae3f3"},
            {"jsonrpc":"2.0","id":2,"result":"0x80"},
            {"jsonrpc":"2.0","id":3,"result":false},
            {"jsonrpc":"2.0","id":4,"result":"0x3"},
            {"jsonrpc":"2.0","id":5,"result":"0x3b9aca00"}
        ]"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let out = axion()
        .args([
            "--json",
            "status",
            "--metrics",
            &metrics_addr.to_string(),
            "--rpc",
            &rpc_addr.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["healthy"], true);
    assert_eq!(doc["ready"], true);
    assert_eq!(doc["height"]["next_road"], 42);
    assert_eq!(doc["height"]["checked_road"], 41);
    assert_eq!(doc["height"]["lag"], 1);
    assert_eq!(doc["throughput"]["roads_total"], 40);
    assert_eq!(doc["throughput"]["txs_total"], 99);
    assert_eq!(doc["rpc"]["chain_id"], "0xae3f3");
    assert_eq!(doc["rpc"]["block_number"], "0x80");
    assert_eq!(doc["rpc"]["syncing"], false);

    metrics_thread.join().unwrap();
    rpc_thread.join().unwrap();
}

#[test]
fn status_watch_degrades_cleanly_when_piped() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(head) = read_http_request(&mut stream) {
                        let resp = if head.starts_with("GET /healthz ")
                            || head.starts_with("GET /readyz ")
                        {
                            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
                                .to_owned()
                        } else {
                            let body =
                                "axion_next_road 7\naxion_checked_road 7\naxion_txs_total 50\n";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // Piped plain watch must emit clean non-ANSI lines.
    let mut child = axion()
        .args([
            "status",
            "--metrics",
            &addr.to_string(),
            "--watch",
            "--interval",
            "250ms",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(line.contains("state=READY"), "line={line:?}");
    assert!(line.contains("road=7"), "line={line:?}");
    assert!(
        !line.contains('\x1b'),
        "unexpected ANSI escape in piped watch: {line:?}"
    );

    // Piped --json --watch must emit valid NDJSON.
    let mut child = axion()
        .args([
            "--json",
            "status",
            "--metrics",
            &addr.to_string(),
            "--watch",
            "--interval",
            "250ms",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut json_line = String::new();
    reader.read_line(&mut json_line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let doc: serde_json::Value = serde_json::from_str(&json_line).unwrap();
    assert_eq!(doc["healthy"], true);
    assert_eq!(doc["height"]["next_road"], 7);

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

#[test]
fn dev_produces_blocks_with_builtin_genesis() {
    use std::io::{BufRead as _, BufReader};
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let mut child = axion()
        .args([
            "dev",
            "--data",
            dir.path().to_str().unwrap(),
            "--block-time",
            "50",
            "--rpc",
            "127.0.0.1:0",
            "--ws",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();
    let mut saw_block = false;
    for line in lines.by_ref().take(10) {
        let line = line.unwrap();
        if line.starts_with("block 1 ") {
            saw_block = true;
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(saw_block, "axion dev did not produce block 1");
}

#[test]
fn config_validate_rejects_bad_rust_log_and_duplicate_peer_addrs() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("axion.toml");
    write_file(&cfg, "[node]\ngenesis = \"/tmp/genesis.json\"\n");
    let bad_log = axion()
        .args(["--config", cfg.to_str().unwrap(), "config", "validate"])
        .env("RUST_LOG", "axion=notalevel")
        .output()
        .unwrap();
    assert_eq!(bad_log.status.code(), Some(3));

    let dup_cfg = dir.path().join("dup.toml");
    let k1 = "11".repeat(32);
    let k2 = "22".repeat(32);
    write_file(
        &dup_cfg,
        &format!(
            "[node]\ngenesis = \"/tmp/genesis.json\"\n\
             [[p2p.peers]]\nvalidator_key = \"{k1}\"\nnode_key = \"{k1}\"\naddress = \"127.0.0.1:26656\"\n\
             [[p2p.peers]]\nvalidator_key = \"{k2}\"\nnode_key = \"{k2}\"\naddress = \"127.0.0.1:26656\"\n"
        ),
    );
    let dup = axion()
        .args(["--config", dup_cfg.to_str().unwrap(), "config", "validate"])
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(3));
}

#[test]
fn db_rejects_mixed_stores_even_with_an_explicit_backend() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("state")).unwrap();
    fs::write(dir.path().join("state.redb"), b"untouched").unwrap();

    for action in ["inspect", "prune"] {
        for store in [None, Some("redb"), Some("changelog")] {
            let mut cmd = axion();
            cmd.args(["db", action, "--data"]).arg(dir.path());
            if action == "prune" {
                cmd.args(["--keep", "3"]);
            }
            if let Some(store) = store {
                cmd.args(["--store", store]);
            }
            let out = cmd.output().unwrap();
            let err = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(3), "{err}");
            assert!(err.contains("Both state.redb and state/"), "{err}");
            assert!(err.contains("Use --data"), "{err}");
        }
    }
    assert_eq!(
        fs::read(dir.path().join("state.redb")).unwrap(),
        b"untouched"
    );
}

#[test]
fn db_inspect_and_prune_and_snapshot_inspect_errors() {
    use axion_giga::block::Tip;
    use axion_storage::history::Road;
    use axion_storage::{Backend, Retention};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let empty_dir = dir.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();

    // `db inspect` refuses an empty directory without creating a store inside it.
    let empty_insp = axion()
        .args(["db", "inspect", "--data", empty_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(empty_insp.status.code(), Some(3));
    assert!(!empty_dir.join("state").exists());
    assert!(!empty_dir.join("history.redb").exists());

    // Seed a real changelog store with 10 recorded roads (1..=10) and a saved tip at next=11.
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    {
        let store = Backend::Changelog.open(&data, Retention::ALL).unwrap();
        let roads: Vec<Arc<Road>> = (1..=10u64)
            .map(|n| {
                Arc::new(Road {
                    number: n,
                    hash: [n as u8; 32],
                    parent_hash: [(n - 1) as u8; 32],
                    timestamp: 1_700_000_000 + n,
                    time_nanos: (1_700_000_000 + n) * 1_000_000_000,
                    mix_hash: [0u8; 32],
                    gas_limit: 30_000_000,
                    gas_used: 0,
                    state_root: [0u8; 32],
                    base_fees: Vec::new(),
                    txs: Vec::new(),
                    receipts: Vec::new(),
                })
            })
            .collect();
        store.record(&roads, 1).unwrap();
        store.sync().unwrap();
        let tip = Tip {
            app_hash: [0xaa; 32],
            block_hash: [10u8; 32],
        };
        store
            .write(
                (11, 10, &tip),
                &mut std::iter::empty(),
                &mut std::iter::empty(),
                &Default::default(),
            )
            .unwrap();
    }

    // Supplying the directory through --home must not force the node's redb default.
    let home_db = || {
        let mut cmd = axion();
        cmd.env_clear()
            .arg("--home")
            .arg(dir.path())
            .args(["--json", "db"]);
        cmd
    };
    let insp = home_db().arg("inspect").output().unwrap();
    assert!(
        insp.status.success(),
        "{}",
        String::from_utf8_lossy(&insp.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(doc["store"], "changelog");
    assert_eq!(doc["initialized"], true);
    assert_eq!(doc["next_road"], 11);
    assert_eq!(doc["first_history_road"], 1);

    // Prune keeping the latest 3 roads (8, 9, 10): older roads 1..=7 must be deleted.
    let prune = home_db().args(["prune", "--keep", "3"]).output().unwrap();
    assert!(
        prune.status.success(),
        "{}",
        String::from_utf8_lossy(&prune.stderr)
    );
    let pdoc: serde_json::Value = serde_json::from_slice(&prune.stdout).unwrap();
    assert_eq!(pdoc["kept_roads"], 3);
    assert_eq!(pdoc["first_history_road"], 8);

    // Reopen via `db inspect` and confirm the pruned range persisted while tip stayed intact.
    let after = axion()
        .args(["--json", "db", "inspect", "--data", data.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(after.status.success());
    let adoc: serde_json::Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(adoc["next_road"], 11);
    assert_eq!(adoc["first_history_road"], 8);

    // An explicit backend still takes precedence over auto-detection.
    write_file(
        &dir.path().join("axion.toml"),
        "[storage]\nstore = \"redb\"\n",
    );
    let mut configured = home_db();
    configured.arg("inspect");
    let wrong = configured.output().unwrap();
    assert_eq!(wrong.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("no redb store found"));
    configured.env("AXION_STORE", "changelog");
    assert!(configured.output().unwrap().status.success());
    configured.args(["--store", "redb"]);
    assert_eq!(configured.output().unwrap().status.code(), Some(3));

    // Non-existent data dir exits 3.
    let missing = axion()
        .args([
            "db",
            "inspect",
            "--data",
            dir.path().join("nope").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(3));

    // Non-snapshot dir exits 3 on `snapshot inspect`.
    let bad_snap = axion()
        .args(["snapshot", "inspect", data.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_snap.status.code(), Some(3));

    // Invalid app-hash hex exits 3 on `snapshot import`.
    let bad_hash = axion()
        .args([
            "snapshot",
            "import",
            data.to_str().unwrap(),
            "--app-hash",
            "not-hex",
            "--block-hash",
            &"02".repeat(32),
            "--genesis",
            dir.path().join("genesis.json").to_str().unwrap(),
            "--data",
            data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_hash.status.code(), Some(3));
}

#[test]
fn genesis_rejects_empty_alloc_and_classical_rejects_pq_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let val_key = format!(
        "0x{}",
        hex::encode(axion_crypto::ed25519_pubkey_from_seed(&[9u8; 32]))
    );
    let empty_alloc = dir.path().join("empty_alloc.json");
    std::fs::write(
        &empty_alloc,
        format!(
            r#"{{
  "version": 1,
  "chain_id": "axion-test-1",
  "evm_chain_id": 713715,
  "genesis_time": "2026-01-01T00:00:00Z",
  "initial_height": 1,
  "block_gas_limit": 100000000,
  "epoch": {{ "max_gas": 25000000 }},
  "validators": [{{ "validator_key": "{val_key}" }}],
  "evm_alloc": {{}}
}}"#
        ),
    )
    .unwrap();
    let out = axion()
        .args(["genesis", "validate", empty_alloc.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    let pq_genesis = dir.path().join("pq_genesis.json");
    std::fs::write(&pq_genesis, minimal_genesis_json(true)).unwrap();
    let pq_out = axion()
        .args(["genesis", "validate", pq_genesis.to_str().unwrap()])
        .output()
        .unwrap();
    #[cfg(not(feature = "pq"))]
    {
        assert_eq!(pq_out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&pq_out.stderr).contains(PQ_ERR));
    }
    #[cfg(feature = "pq")]
    {
        assert!(
            pq_out.status.success(),
            "{}",
            String::from_utf8_lossy(&pq_out.stderr)
        );
    }
}

#[test]
fn offline_status_uses_the_configured_store_and_data_directory() {
    use axion_storage::{Backend, Retention};

    let home = tempfile::tempdir().unwrap();
    let default = home.path().join("data");
    let custom = home.path().join("custom");
    for dir in [&default, &custom] {
        fs::create_dir(dir).unwrap();
        drop(Backend::Changelog.open(dir, Retention::ALL).unwrap());
    }
    let config = home.path().join("axion.toml");
    let status = || {
        let mut cmd = axion();
        cmd.env_clear().args(["--json", "status", "--offline"]);
        cmd
    };
    let check = |cmd: &mut Command, expected: &Path| {
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["data"], expected.to_str().unwrap());
        assert_eq!(doc["store"], "changelog");
    };
    let mut by_home = status();
    by_home.arg("--home").arg(home.path());
    check(&mut by_home, &default);

    // Leave a valid but stale store in <home>/data.
    let file = format!("[node]\ndata = \"{}\"\n", custom.display());
    write_file(&config, &file);
    check(&mut by_home, &custom);
    check(status().arg("--config").arg(&config), &custom);
    check(status().env("AXION_DATA", &custom), &custom);
    check(by_home.env("AXION_DATA", &default), &default);
    check(by_home.arg("--data").arg(&custom), &custom);

    let wrong_store = |cmd: &mut Command| {
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&out.stderr).contains("no redb store found"));
    };
    let redb = || {
        let mut cmd = status();
        cmd.env("AXION_STORE", "redb");
        cmd
    };
    wrong_store(redb().env("AXION_DATA", &custom));
    wrong_store(redb().arg("--data").arg(&custom));
    wrong_store(redb().arg("--home").arg(home.path()));

    // A directory override must not reset the configured backend to auto-detection.
    write_file(&config, "[storage]\nstore = \"redb\"\n");
    wrong_store(&mut by_home);
    let mut by_config = status();
    by_config.arg("--config").arg(&config);
    by_config.arg("--data").arg(&custom);
    wrong_store(&mut by_config);
    check(by_config.env("AXION_STORE", "changelog"), &custom);

    let missing = status().output().unwrap();
    assert_eq!(missing.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("AXION_DATA"));
}

#[test]
fn status_rejects_offline_with_watch() {
    let dir = tempfile::tempdir().unwrap();
    let out = axion()
        .args([
            "status",
            "--offline",
            "--data",
            dir.path().to_str().unwrap(),
            "--watch",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--offline cannot be combined with --watch"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn peers_road_tx_and_committee_commands() {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // 1. Mock metrics server serving /metrics and /apphash/10.
    let m_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    m_listener.set_nonblocking(true).unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_m = Arc::clone(&stop);
    let m_srv = std::thread::spawn(move || {
        while !stop_m.load(Ordering::Relaxed) {
            match m_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(head) = read_http_request(&mut stream) {
                        let body = if head.starts_with("GET /apphash/10 ") {
                            "0xdeadbeef00000000000000000000000000000000000000000000000000000000\n"
                                .to_owned()
                        } else {
                            "axion_validator_epoch 2\n\
                             axion_validator_peer_connected{peer=\"v1\"} 1\n\
                             axion_validator_peer_quiet_seconds{peer=\"v1\"} 0.4\n\
                             axion_validator_peer_messages_total{peer=\"v1\",kind=\"vote\"} 12\n\
                             axion_validator_peer_connected{peer=\"v2\"} 0\n\
                             axion_validator_peer_closed_total{reason=\"timeout\"} 5\n\
                             axion_p2p_message_bytes_total{direction=\"received\",kind=\"block\"} 1024\n\
                             axion_p2p_message_bytes_total{direction=\"sent\",kind=\"vote\"} 2048\n"
                                .to_owned()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Mock JSON-RPC server serving road + tx batch queries.
    let r_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    r_listener.set_nonblocking(true).unwrap();
    let r_addr = r_listener.local_addr().unwrap();
    let stop_r = Arc::clone(&stop);
    let tx_hash = format!("0x{}", "11".repeat(32));
    let tx_hash_srv = tx_hash.clone();
    let r_srv = std::thread::spawn(move || {
        while !stop_r.load(Ordering::Relaxed) {
            match r_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(body) = read_http_request(&mut stream) {
                        let json = if body.contains("eth_getBlockByNumber")
                            && body.contains("eth_getBlockReceipts")
                        {
                            format!(
                                r#"[{{"jsonrpc":"2.0","id":1,"result":{{"number":"0xa","hash":"0xaa","parentHash":"0x99","stateRoot":"0xbb","timestamp":"0x64","gasUsed":"0x5208","gasLimit":"0x1c9c380","transactions":["{tx_hash_srv}"]}}}},{{"jsonrpc":"2.0","id":2,"result":[{{"transactionHash":"{tx_hash_srv}","status":"0x1","gasUsed":"0x5208","logs":[]}}]}}]"#
                            )
                        } else if body.contains("eth_getBlockByNumber") {
                            format!(
                                r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0xa","hash":"0xaa","parentHash":"0x99","stateRoot":"0xbb","timestamp":"0x64","gasUsed":"0x5208","gasLimit":"0x1c9c380","transactions":["{tx_hash_srv}"]}}}}"#
                            )
                        } else if body.contains("eth_getBlockReceipts") {
                            // Verify symbolic `latest` pinned receipts to concrete "0xa".
                            assert!(
                                body.contains("\"0xa\""),
                                "expected receipts pinned to 0xa, got: {body}"
                            );
                            format!(
                                r#"{{"jsonrpc":"2.0","id":1,"result":[{{"transactionHash":"{tx_hash_srv}","status":"0x1","gasUsed":"0x5208","logs":[]}}]}}"#
                            )
                        } else {
                            format!(
                                r#"[{{"jsonrpc":"2.0","id":1,"result":{{"hash":"{tx_hash_srv}","blockNumber":"0xa","from":"0x11","to":"0x22","nonce":"0x1","value":"0x0","gas":"0x5208","type":"0x2"}}}},{{"jsonrpc":"2.0","id":2,"result":{{"transactionHash":"{tx_hash_srv}","blockNumber":"0xa","status":"0x1","gasUsed":"0x5208","logs":[]}}}}]"#
                            )
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                            json.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // `axion --json peers`
    let peers_out = axion()
        .args(["--json", "peers", "--metrics", &m_addr.to_string()])
        .output()
        .unwrap();
    assert!(
        peers_out.status.success(),
        "{}",
        String::from_utf8_lossy(&peers_out.stderr)
    );
    let peers_doc: serde_json::Value = serde_json::from_slice(&peers_out.stdout).unwrap();
    assert_eq!(peers_doc["connected"], 1);
    assert_eq!(peers_doc["total"], 2);
    assert_eq!(peers_doc["closed_total"], 5);
    assert_eq!(peers_doc["wire_rx_bytes"], 1024);
    assert_eq!(peers_doc["wire_tx_bytes"], 2048);

    // `axion --json road latest --receipts` (two-call path pinning receipts to 0xa)
    let latest_out = axion()
        .args([
            "--json",
            "road",
            "latest",
            "--rpc",
            &r_addr.to_string(),
            "--receipts",
        ])
        .output()
        .unwrap();
    assert!(
        latest_out.status.success(),
        "{}",
        String::from_utf8_lossy(&latest_out.stderr)
    );
    let latest_doc: serde_json::Value = serde_json::from_slice(&latest_out.stdout).unwrap();
    assert_eq!(latest_doc["height"], 10);
    assert_eq!(latest_doc["receipts"].as_array().unwrap().len(), 1);

    // `axion --json road 10 --receipts`
    let road_out = axion()
        .args([
            "--json",
            "road",
            "10",
            "--rpc",
            &r_addr.to_string(),
            "--metrics",
            &m_addr.to_string(),
            "--receipts",
        ])
        .output()
        .unwrap();
    assert!(
        road_out.status.success(),
        "{}",
        String::from_utf8_lossy(&road_out.stderr)
    );
    let road_doc: serde_json::Value = serde_json::from_slice(&road_out.stdout).unwrap();
    assert_eq!(road_doc["height"], 10);
    assert_eq!(
        road_doc["app_hash"],
        "0xdeadbeef00000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(road_doc["receipts"].as_array().unwrap().len(), 1);

    // `axion --json tx <hash>`
    let tx_out = axion()
        .args(["--json", "tx", &tx_hash, "--rpc", &r_addr.to_string()])
        .output()
        .unwrap();
    assert!(
        tx_out.status.success(),
        "{}",
        String::from_utf8_lossy(&tx_out.stderr)
    );
    let tx_doc: serde_json::Value = serde_json::from_slice(&tx_out.stdout).unwrap();
    assert_eq!(tx_doc["hash"], tx_hash);
    assert_eq!(tx_doc["receipt"]["status"], "0x1");

    // `axion --json committee`
    let dir = tempfile::tempdir().unwrap();
    let gen_path = dir.path().join("genesis.json");
    std::fs::write(&gen_path, minimal_genesis_json(false)).unwrap();
    let comm_out = axion()
        .args([
            "--json",
            "committee",
            "--genesis",
            gen_path.to_str().unwrap(),
            "--metrics",
            &m_addr.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        comm_out.status.success(),
        "{}",
        String::from_utf8_lossy(&comm_out.stderr)
    );
    let comm_doc: serde_json::Value = serde_json::from_slice(&comm_out.stdout).unwrap();
    assert_eq!(comm_doc["committee_size"], 1);
    assert_eq!(comm_doc["quorum"], 1);
    assert_eq!(comm_doc["epoch"], 2);

    stop.store(true, Ordering::Relaxed);
    m_srv.join().unwrap();
    r_srv.join().unwrap();
}

#[test]
fn state_verify_live_peer_comparison_and_offline_lock_refusal() {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // 1. Live AppHash comparison: matching peer passes, mismatched peer fails.
    let spawn_apphash_srv = |hash: &'static str, stop: Arc<AtomicBool>| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(head) = read_http_request(&mut stream) {
                            let body = if head.starts_with("GET /metrics ") {
                                "axion_checked_road 5\n".to_owned()
                            } else {
                                format!("{hash}\n")
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, handle)
    };

    let stop = Arc::new(AtomicBool::new(false));
    let hash_a = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let hash_b = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let (local_m, h1) = spawn_apphash_srv(hash_a, Arc::clone(&stop));
    let (good_peer_m, h2) = spawn_apphash_srv(hash_a, Arc::clone(&stop));
    let (bad_peer_m, h3) = spawn_apphash_srv(hash_b, Arc::clone(&stop));

    let ok = axion()
        .args([
            "--json",
            "state",
            "verify",
            "--metrics",
            &local_m.to_string(),
            "--peer-metrics",
            &good_peer_m.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(doc["match"], true);
    assert_eq!(doc["apphash"]["height"], 5);

    let bad = axion()
        .args([
            "--json",
            "state",
            "verify",
            "--metrics",
            &local_m.to_string(),
            "--peer-metrics",
            &bad_peer_m.to_string(),
            "--height",
            "5",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_doc: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_doc["match"], false);

    stop.store(true, Ordering::Relaxed);
    h1.join().unwrap();
    h2.join().unwrap();
    h3.join().unwrap();

    // 2. Offline verification refuses clearly when state/lock is held.
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let lock_path = state_dir.join("lock");
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().unwrap();

    let locked = axion()
        .args([
            "state",
            "verify",
            "--offline",
            "--data",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!locked.status.success());
    let stderr = String::from_utf8_lossy(&locked.stderr);
    assert!(
        stderr.contains("locked by a running node"),
        "expected clear lock refusal, got: {stderr}"
    );
    drop(lock_file);

    // 3. Offline verification on a populated changelog store recomputes matching LtHash.
    let pop_dir = tempfile::tempdir().unwrap();
    {
        use axion_giga::block::Tip;
        use axion_lthash::LtHash;
        use axion_state_layout::flat::Database;
        use axion_storage::{Backend, Retention};
        let store = Backend::Changelog
            .open(pop_dir.path(), Retention::ALL)
            .unwrap();
        let mut lattice = LtHash::new();
        let row = (Database::Account, b"v1".to_vec());
        lattice.update(b"k1", None, Some(&row.1));
        let tip = Tip {
            app_hash: [0x11; 32],
            block_hash: [0x22; 32],
        };
        let changes = [(b"k1".as_slice(), Some(&row))];
        store
            .save(
                (2, 1, &tip),
                &mut std::iter::empty(),
                &mut changes.into_iter(),
                &lattice,
            )
            .unwrap();
    }
    let verified = axion()
        .args([
            "--json",
            "state",
            "verify",
            "--offline",
            "--data",
            pop_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let vdoc: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(vdoc["match"], true);
    assert_eq!(vdoc["rows_scanned"], 1);

    // 4. Offline verification detects a corrupted/mismatched stored LtHash and exits non-zero.
    let bad_dir = tempfile::tempdir().unwrap();
    {
        use axion_giga::block::Tip;
        use axion_lthash::LtHash;
        use axion_state_layout::flat::Database;
        use axion_storage::{Backend, Retention};
        let store = Backend::Changelog
            .open(bad_dir.path(), Retention::ALL)
            .unwrap();
        let mut wrong_lattice = LtHash::new();
        wrong_lattice.update(b"k1", None, Some(b"DIFFERENT"));
        let row = (Database::Account, b"v1".to_vec());
        let tip = Tip {
            app_hash: [0x11; 32],
            block_hash: [0x22; 32],
        };
        let changes = [(b"k1".as_slice(), Some(&row))];
        store
            .save(
                (2, 1, &tip),
                &mut std::iter::empty(),
                &mut changes.into_iter(),
                &wrong_lattice,
            )
            .unwrap();
    }
    let bad_out = axion()
        .args([
            "--json",
            "state",
            "verify",
            "--offline",
            "--data",
            bad_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let bdoc: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bdoc["match"], false);
    assert_ne!(bdoc["stored_state_hash"], bdoc["recomputed_state_hash"]);
}

#[test]
fn mempool_metrics_and_debug_profile_commands() {
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let scrapes = Arc::new(AtomicU64::new(0));
    let scrapes_c = Arc::clone(&scrapes);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(head) = read_http_request(&mut stream) {
                        if head.starts_with("GET /debug/pprof/profile") {
                            let body = b"worker;execute;evm 42\n";
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(body);
                        } else {
                            let n = scrapes_c.fetch_add(1, Ordering::Relaxed);
                            let txs = 100 + n * 50;
                            let body = format!(
                                "axion_validator_mempool_txs 12\n\
                                 axion_validator_mempool_senders 4\n\
                                 axion_validator_admitted_total {txs}\n\
                                 axion_refused_total 2\n\
                                 axion_txs_rejected_total{{reason=\"nonce\"}} 3\n"
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 1. axion mempool
    let mp = axion()
        .args(["--json", "mempool", "--metrics", &addr.to_string()])
        .output()
        .unwrap();
    assert!(
        mp.status.success(),
        "{}",
        String::from_utf8_lossy(&mp.stderr)
    );
    let mp_doc: serde_json::Value = serde_json::from_slice(&mp.stdout).unwrap();
    assert_eq!(mp_doc["txs"], 12);
    assert_eq!(mp_doc["senders"], 4);
    assert_eq!(mp_doc["refused_total"], 2);
    assert_eq!(mp_doc["rejected_total"], 3);
    assert_eq!(mp_doc["rejected_by_reason"]["nonce"], 3);

    // 2. axion metrics --filter --diff
    let met = axion()
        .args([
            "--json",
            "metrics",
            "--metrics",
            &addr.to_string(),
            "--filter",
            "admitted",
            "--diff",
            "250ms",
        ])
        .output()
        .unwrap();
    assert!(
        met.status.success(),
        "{}",
        String::from_utf8_lossy(&met.stderr)
    );
    let met_doc: serde_json::Value = serde_json::from_slice(&met.stdout).unwrap();
    assert_eq!(met_doc["changed"], 1);
    assert_eq!(met_doc["deltas"][0]["delta"], 50.0);

    // 3. axion debug profile
    let dir = tempfile::tempdir().unwrap();
    let out_file = dir.path().join("cpu.folded");
    let prof = axion()
        .args([
            "--json",
            "debug",
            "profile",
            "--metrics",
            &addr.to_string(),
            "--seconds",
            "1",
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        prof.status.success(),
        "{}",
        String::from_utf8_lossy(&prof.stderr)
    );
    assert_eq!(
        std::fs::read(&out_file).unwrap(),
        b"worker;execute;evm 42\n"
    );
    let prof_doc: serde_json::Value = serde_json::from_slice(&prof.stdout).unwrap();
    assert_eq!(prof_doc["format"], "folded");

    // 4. Reject --seconds above server cap (60s) with config exit code 3.
    let bad_secs = axion()
        .args(["debug", "profile", "--seconds", "61"])
        .output()
        .unwrap();
    assert_eq!(bad_secs.status.code(), Some(3));

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}
