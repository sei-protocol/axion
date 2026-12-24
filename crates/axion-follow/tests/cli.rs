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
    }
}

const REQUEST: &[&str] = &[
    "key",
    "cert-request",
    "--validator-key",
    "validator.pem",
    "--genesis",
    "genesis.json",
    "--out",
    "request.json",
];
const CERTIFY: &[&str] = &[
    "key",
    "cert",
    "--root-key",
    "root.pem",
    "--request",
    "request.json",
    "--serial",
    "2",
    "--out",
    "certs.hex",
];
const CHECK_SIGNER: &[&str] = &["--home", ".", "config", "validate", "--check-signer"];

#[test]
fn cert_request_and_single_key_flags_are_exclusive() {
    for args in [
        &CERTIFY[..6], // --request without --out
        &[
            "key",
            "cert",
            "--root-key",
            "root.pem",
            "--validator-key",
            "validator.pem",
            "--hot-key",
            "hot.pem",
            "--out",
            "certs.hex",
        ],
    ] {
        let out = axion().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
}

#[cfg(not(feature = "pq"))]
#[test]
fn classical_build_refuses_pq_signer_commands() {
    let dir = tempfile::tempdir().unwrap();
    for args in [REQUEST, CERTIFY, CHECK_SIGNER] {
        let out = axion().current_dir(dir.path()).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&out.stderr).contains(PQ_ERR));
    }
}

#[cfg(feature = "pq")]
#[test]
fn offline_hot_certificates_match_the_validator_signer() {
    use axion_crypto::pem;
    use axion_p2p::hot::{hot_key, Cert};
    use axion_pq::{hot::Scheme, root};
    use serde_json::{json, Value};

    let run = |cwd: &Path, args: &[&str], code: i32| {
        let out = axion().current_dir(cwd).args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        err
    };
    let online = tempfile::tempdir().unwrap();
    let offline = tempfile::tempdir().unwrap();
    let home = online.path();
    let seed = [7; 32];
    let validator = axion_crypto::ed25519_pubkey_from_seed(&seed);
    let root = root::Key::from_seed(&[8; 32]);
    let mut genesis: Value = serde_json::from_str(&minimal_genesis_json(true)).unwrap();
    genesis["validators"][0]["pq_root_key"] = json!(format!("0x{}", hex::encode(root.public())));
    genesis["pq"]["consensus_schedule"] = json!([[0, "mldsa44"], [5, "mldsa65"]]);
    write_file(&home.join("genesis.json"), &genesis.to_string());
    write_file(&home.join("validator.pem"), &pem::encode_ed25519(&[9; 32]));
    assert!(run(home, REQUEST, 3).contains("genesis committee"));
    assert!(!home.join("request.json").exists());
    write_file(&home.join("validator.pem"), &pem::encode_ed25519(&seed));
    run(home, REQUEST, 0);
    run(home, REQUEST, 1); // Refuse to overwrite a previous request.

    // Only the public request crosses to the offline machine.
    let request = fs::read(home.join("request.json")).unwrap();
    let doc: Value = serde_json::from_slice(&request).unwrap();
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["chain_id"], 713715);
    assert_eq!(doc["validator"], genesis["validators"][0]["validator_key"]);
    assert_eq!(
        doc["root_public_key"],
        genesis["validators"][0]["pq_root_key"]
    );
    let schemes = [Scheme::MlDsa44, Scheme::MlDsa65, Scheme::Shake192f];
    assert_eq!(doc["keys"].as_array().unwrap().len(), schemes.len());
    for (i, scheme) in schemes.iter().enumerate() {
        let pk = hot_key(*scheme, &seed).public();
        assert_eq!(
            doc["keys"][i]["public_key"],
            format!("0x{}", hex::encode(pk))
        );
    }
    let signer = offline.path();
    let request_path = signer.join("request.json");
    fs::write(&request_path, &request).unwrap();
    let install_root = |key: &root::Key| {
        write_file(
            &signer.join("root.pem"),
            &pem::encode_slh_dsa_shake_192f(&key.secret_bytes()),
        );
    };
    install_root(&root::Key::from_seed(&[10; 32]));
    run(signer, CERTIFY, 3);
    assert!(!signer.join("certs.hex").exists());
    install_root(&root);

    for (field, value) in [
        ("/version", json!(2)),
        ("/validator", json!("0x01")),
        ("/keys/0/scheme", json!("unknown")),
        ("/keys/1/scheme", json!("mldsa44")),
        ("/keys/1/public_key", json!("0xff")),
        ("/keys", json!([doc["keys"][0]])),
    ] {
        let mut invalid = doc.clone();
        *invalid.pointer_mut(field).unwrap() = value;
        write_file(&request_path, &invalid.to_string());
        run(signer, CERTIFY, 3);
        assert!(!signer.join("certs.hex").exists());
    }
    fs::write(&request_path, request).unwrap();
    run(signer, CERTIFY, 0);
    let certs = fs::read_to_string(signer.join("certs.hex")).unwrap();
    assert_eq!(certs.lines().count(), schemes.len());
    for (line, scheme) in certs.lines().zip(schemes) {
        let cert = Cert::decode(&hex::decode(line).unwrap()).unwrap();
        assert_eq!((cert.scheme, cert.serial), (scheme, 2));
        assert!(cert.verify(&root.public(), &validator).is_some());
    }

    write_file(
        &home.join("axion.toml"),
        r#"[node]
role = "validator"
[validator]
key = "validator.pem"
listen = "127.0.0.1:26656"
addr = "127.0.0.1:26656"
evm_rpc = "ws://127.0.0.1:8545"
[pq]
hot_certs_dir = "certs"
"#,
    );
    fs::create_dir(home.join("certs")).unwrap();
    let bundle = home.join("certs/validator.hex");
    // A valid template still needs the mandatory backup before the signer can start.
    write_file(
        &bundle,
        &certs.lines().take(2).collect::<Vec<_>>().join("\n"),
    );
    run(home, &["--home", ".", "config", "validate"], 0);
    assert!(run(home, CHECK_SIGNER, 3).contains("no valid pq_hot_cert"));
    write_file(&bundle, &certs);
    let out = axion()
        .current_dir(home)
        .arg("--json")
        .args(CHECK_SIGNER)
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["valid"], true);
    assert_eq!(
        result["schemes"],
        json!(["mldsa44", "mldsa65", "shake192f"])
    );

    // A newer certificate can be authentic but name a key this validator cannot use.
    let scheme = Scheme::MlDsa65;
    let other = hot_key(scheme, &[9; 32]).public();
    let cert = Cert::certify(&root, &validator, scheme, 3, other);
    write_file(&home.join("certs/new.hex"), &hex::encode(cert.encode()));
    assert!(run(home, CHECK_SIGNER, 3).contains("does not match certified PQ hot key"));
    assert!(!home.join("data").exists());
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

#[test]
fn status_queries_metrics_and_rpc_endpoints() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    let metrics_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let metrics_thread = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = metrics_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let n = stream.read(&mut req).unwrap();
            let head = String::from_utf8_lossy(&req[..n]);
            let resp = if head.starts_with("GET /healthz ") || head.starts_with("GET /readyz ") {
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n".to_owned()
            } else {
                let body = "single_token\naxion_next_road 42\naxion_checked_road 41\naxion_roads_total 40\naxion_txs_total 99\n";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let rpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_addr = rpc_listener.local_addr().unwrap();
    let rpc_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = rpc_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let n = stream.read(&mut req).unwrap();
            let body = String::from_utf8_lossy(&req[..n]);
            let json = if body.contains("eth_chainId") {
                r#"{"jsonrpc":"2.0","id":1,"result":"0xae3f3"}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"result":"0x80"}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
                json.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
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
    assert_eq!(doc["next_road"], 42);
    assert_eq!(doc["checked_road"], 41);
    assert_eq!(doc["roads_total"], 40);
    assert_eq!(doc["txs_total"], 99);
    assert_eq!(doc["rpc_chain_id"], "0xae3f3");
    assert_eq!(doc["rpc_block_number"], "0x80");

    metrics_thread.join().unwrap();
    rpc_thread.join().unwrap();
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
            legacy_hash: [0xbb; 32],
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

    // Inspect reports initialized tip and first_history_road == 1.
    let insp = axion()
        .args(["--json", "db", "inspect", "--data", data.to_str().unwrap()])
        .output()
        .unwrap();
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
    let prune = axion()
        .args([
            "--json",
            "db",
            "prune",
            "--data",
            data.to_str().unwrap(),
            "--keep",
            "3",
        ])
        .output()
        .unwrap();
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
