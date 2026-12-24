//! Public request exchange between a validator host and its offline PQ root.
use std::collections::HashSet;
use std::path::Path;
use std::process::ExitCode;

use axion_p2p::hot::{hot_key, Cert};
use axion_pq::hot::{Public, Scheme};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    pem, read_bounded, read_bounded_utf8, write_pem_0600, CliErr, Genesis, ResolvedConfig,
    MAX_KEY_FILE_BYTES,
};

const REQUEST_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    // Operator metadata only. The existing certificate format has no chain ID.
    chain_id: u64,
    validator: String,
    root_public_key: String,
    keys: Vec<RequestedKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestedKey {
    scheme: String,
    public_key: String,
}

fn name(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::MlDsa44 => "mldsa44",
        Scheme::MlDsa65 => "mldsa65",
        Scheme::MlDsa87 => "mldsa87",
        Scheme::Shake192f => "shake192f",
    }
}

fn write_output(out: &Path, contents: &str) -> Result<(), CliErr> {
    write_pem_0600(out, contents).map_err(|e| CliErr::runtime(format!("{}: {e}", out.display())))
}

pub(super) fn export(
    validator_key: &Path,
    genesis: &Path,
    out: &Path,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let genesis = Genesis::from_path(genesis).map_err(CliErr::config)?;
    let schedule = axion_pipeline::keys::hot_schedule(&genesis)
        .map_err(|e| CliErr::config(e.to_string()))?
        .ok_or_else(|| CliErr::config("cert-request requires PQ consensus in genesis"))?;
    let raw = read_bounded_utf8(validator_key, MAX_KEY_FILE_BYTES)?;
    let seed = pem::decode_ed25519(&raw)
        .map_err(|e| CliErr::config(format!("{}: {e}", validator_key.display())))?;
    let identity = axion_p2p::ed25519::public(&seed);
    let member = genesis
        .validators
        .iter()
        .find(|v| v.validator_key == identity)
        .ok_or_else(|| CliErr::config("validator is not in the genesis committee"))?;
    let root = member
        .pq_root_key
        .ok_or_else(|| CliErr::config("validator has no pq_root_key in genesis"))?;
    let request = Request {
        version: REQUEST_VERSION,
        chain_id: genesis.evm_chain_id,
        validator: format!("0x{}", hex::encode(identity)),
        root_public_key: format!("0x{}", hex::encode(root)),
        keys: schedule
            .required()
            .map(|scheme| RequestedKey {
                scheme: name(scheme).into(),
                public_key: format!("0x{}", hex::encode(hot_key(scheme, &seed).public())),
            })
            .collect(),
    };
    let data =
        serde_json::to_string_pretty(&request).map_err(|e| CliErr::runtime(e.to_string()))?;
    write_output(out, &format!("{data}\n"))?;
    if json {
        println!(
            "{}",
            json!({
                "out": out.to_string_lossy(),
                "validator": request.validator,
                "chain_id": request.chain_id,
                "schemes": schedule.required().map(name).collect::<Vec<_>>(),
            })
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>, CliErr> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| CliErr::config(format!("invalid {field} hex: {e}")))
}

impl Request {
    /// Validate the entire request before asking the root to sign anything.
    fn validate(&self, root: &axion_pq::root::Key) -> Result<([u8; 32], Vec<Public>), CliErr> {
        if self.version != REQUEST_VERSION {
            return Err(CliErr::config("unsupported certificate request version"));
        }
        if self.chain_id == 0 {
            return Err(CliErr::config("chain_id must be positive"));
        }
        if decode_hex(&self.root_public_key, "root_public_key")? != root.public() {
            return Err(CliErr::config(
                "root key does not match the requested root_public_key",
            ));
        }
        let validator = decode_hex(&self.validator, "validator")?
            .try_into()
            .map_err(|_| CliErr::config("validator must be a 32-byte Ed25519 public key"))?;
        if !axion_crypto::is_valid_ed25519_pubkey(&validator) {
            return Err(CliErr::config("invalid Ed25519 validator public key"));
        }
        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        for key in &self.keys {
            let scheme = Scheme::parse(&key.scheme)
                .ok_or_else(|| CliErr::config("unknown hot key scheme in request"))?;
            if !seen.insert(scheme) {
                return Err(CliErr::config(format!(
                    "duplicate {} in request",
                    key.scheme
                )));
            }
            let bytes = decode_hex(&key.public_key, "public_key")?;
            keys.push(
                Public::new(scheme, &bytes)
                    .ok_or_else(|| CliErr::config(format!("invalid {} public key", key.scheme)))?,
            );
        }
        if !seen.contains(&Scheme::Shake192f) {
            return Err(CliErr::config("missing shake192f backup in request"));
        }
        Ok((validator, keys))
    }
}

pub(super) fn issue(
    root: &axion_pq::root::Key,
    path: &Path,
    serial: u64,
    out: &Path,
    json: bool,
) -> Result<ExitCode, CliErr> {
    let data = read_bounded(path, MAX_KEY_FILE_BYTES)?;
    let request: Request = serde_json::from_slice(&data)
        .map_err(|e| CliErr::config(format!("{}: {e}", path.display())))?;
    let (validator, keys) = request.validate(root)?;
    let mut bundle = String::new();
    for key in keys {
        let cert = Cert::certify(root, &validator, key.scheme(), serial, key.bytes().to_vec());
        if cert.verify(&root.public(), &validator).is_none() {
            return Err(CliErr::runtime("issued certificate failed verification"));
        }
        bundle.push_str(&hex::encode(cert.encode()));
        bundle.push('\n');
    }
    write_output(out, &bundle)?;
    if json {
        println!(
            "{}",
            json!({
                "out": out.to_string_lossy(),
                "validator": request.validator,
                "serial": serial,
                "certificates": request.keys.len(),
            })
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn check_signer(cfg: &ResolvedConfig, json: bool) -> Result<ExitCode, CliErr> {
    let schemes = crate::startup::check_signer(cfg).map_err(CliErr::config)?;
    let names: Vec<_> = schemes.into_iter().map(name).collect();
    if json {
        println!(
            "{}",
            json!({"valid": true, "signer": true, "schemes": names})
        );
    } else {
        println!("ok (validator signer matches {})", names.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}
