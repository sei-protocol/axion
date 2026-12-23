//! The load generator of the post-quantum race: writes a local network's
//! configuration and drives it open-loop with classical or SIP-5
//! transactions, measuring what the chain includes.
//!
//! `axion-pqload net` writes native `genesis.json`, `axion.toml`, and each
//! node's PKCS#8 PEM keys. `axion-pqload run` sends one workload at stepped
//! rates and writes what it measured as JSON.

mod net;
mod run;
mod submit;

use std::collections::HashMap;
use std::process::ExitCode;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use axion_pq::account::Key;
use axion_pq_auth::tx::{Fees, PqAuthTx};
use axion_pq_auth::{ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHAKE_192F};
use clap::{Args, Parser, Subcommand};
use k256::ecdsa::SigningKey;

const USAGE: &str = "run `axion-pqload --help` for usage";

#[derive(Debug, Parser)]
#[command(
    name = "axion-pqload",
    version,
    about = "Post-quantum network generator and open-loop load runner for Axion"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate native genesis.json, axion.toml, and PKCS#8 PEM keys for a network.
    Net(NetArgs),
    /// Drive a running network with stepped open-loop workloads and record JSON results.
    Run(RunArgs),
}

#[derive(Debug, Args)]
struct NetArgs {
    /// Output directory for generated network files.
    #[arg(long)]
    dir: String,
    /// Number of validators.
    #[arg(long)]
    validators: String,
    /// Number of funded load accounts (local format).
    #[arg(long)]
    accounts: Option<String>,
    /// Output format (omit for local devnet, or "chart" for Helm values).
    #[arg(long)]
    format: Option<String>,
    /// Chain ID (required with --format chart).
    #[arg(long)]
    chain_id: Option<String>,
    /// EVM chain ID (required with --format chart).
    #[arg(long)]
    evm_chain_id: Option<String>,
    /// Account auth scheme: classical, mldsa44, mldsa65, mldsa87, shake192f.
    #[arg(long)]
    auth: Option<String>,
    /// Consensus committee scheme: classical, mldsa44, mldsa65, mldsa87, shake192f.
    #[arg(long)]
    consensus: Option<String>,
    /// Base port for local network nodes.
    #[arg(long)]
    base_port: Option<String>,
    /// Fallback epoch for PQ transition.
    #[arg(long)]
    fallback_epoch: Option<String>,
    /// Account derivation seed (for sei-load compatibility).
    #[arg(long)]
    account_seed: Option<String>,
    /// Number of account shards (with --account-seed).
    #[arg(long)]
    account_shards: Option<String>,
    /// Number of chart funder accounts (--format chart).
    #[arg(long)]
    funders: Option<String>,
    /// Hex balance per chart funder (--format chart).
    #[arg(long)]
    funder_balance: Option<String>,
    /// Deterministic hex seed (--format chart).
    #[arg(long)]
    seed: Option<String>,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Network directory written by `axion-pqload net`.
    #[arg(long)]
    dir: String,
    /// Workload: noop, erc20, or clob.
    #[arg(long)]
    workload: String,
    /// Account auth scheme override (defaults to the network's saved scheme).
    #[arg(long)]
    auth: Option<String>,
    /// Comma-separated target send rates (tx/s).
    #[arg(long)]
    rates: String,
    /// First account index to use.
    #[arg(long)]
    first_account: String,
    /// Number of accounts to drive.
    #[arg(long)]
    accounts: String,
    /// Duration of each rate step in seconds.
    #[arg(long)]
    step_secs: String,
    /// Output JSON results file path.
    #[arg(long)]
    out: String,
    /// Optional PID file for node process metrics.
    #[arg(long)]
    pids: Option<String>,
    /// Optional directory of pre-signed transactions.
    #[arg(long)]
    presigned: Option<String>,
    /// Percentage of each step sent by maker accounts.
    #[arg(long)]
    maker_share: Option<String>,
    /// Send rate per maker account (tx/s).
    #[arg(long)]
    maker_rate: Option<String>,
    /// Batch signing window in milliseconds for maker accounts.
    #[arg(long)]
    batch_ms: Option<String>,
}

impl NetArgs {
    fn to_map(&self) -> HashMap<&'static str, &str> {
        let mut m = HashMap::new();
        m.insert("dir", self.dir.as_str());
        m.insert("validators", self.validators.as_str());
        for (k, v) in [
            ("accounts", &self.accounts),
            ("format", &self.format),
            ("chain-id", &self.chain_id),
            ("evm-chain-id", &self.evm_chain_id),
            ("auth", &self.auth),
            ("consensus", &self.consensus),
            ("base-port", &self.base_port),
            ("fallback-epoch", &self.fallback_epoch),
            ("account-seed", &self.account_seed),
            ("account-shards", &self.account_shards),
            ("funders", &self.funders),
            ("funder-balance", &self.funder_balance),
            ("seed", &self.seed),
        ] {
            if let Some(val) = v.as_deref() {
                m.insert(k, val);
            }
        }
        m
    }
}

impl RunArgs {
    fn to_map(&self) -> HashMap<&'static str, &str> {
        let mut m = HashMap::new();
        m.insert("dir", self.dir.as_str());
        m.insert("workload", self.workload.as_str());
        m.insert("rates", self.rates.as_str());
        m.insert("first-account", self.first_account.as_str());
        m.insert("accounts", self.accounts.as_str());
        m.insert("step-secs", self.step_secs.as_str());
        m.insert("out", self.out.as_str());
        for (k, v) in [
            ("auth", &self.auth),
            ("pids", &self.pids),
            ("presigned", &self.presigned),
            ("maker-share", &self.maker_share),
            ("maker-rate", &self.maker_rate),
            ("batch-ms", &self.batch_ms),
        ] {
            if let Some(val) = v.as_deref() {
                m.insert(k, val);
            }
        }
        m
    }
}

pub const CHAIN_ID: u64 = 713_799;

/// How a load account authorizes its transactions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    Classical,
    /// A SIP-5 account bound at genesis to a key of this algorithm.
    Pq(u8),
}

impl Auth {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "classical" => Self::Classical,
            "mldsa44" => Self::Pq(ML_DSA_44),
            "mldsa65" => Self::Pq(ML_DSA_65),
            "mldsa87" => Self::Pq(ML_DSA_87),
            "shake192f" => Self::Pq(SLH_DSA_SHAKE_192F),
            _ => return None,
        })
    }
}

/// Load account `index`: its keys come from the index alone, so `net` and
/// `run` agree on them.
pub struct Account {
    classical: SigningKey,
    pq: Option<Key>,
    pub address: Address,
}

impl Account {
    pub fn new(index: u64, auth: Auth) -> Self {
        let seed = keccak256([&b"axion-pqload"[..], &index.to_be_bytes()].concat());
        Self::from_seed(seed, auth)
    }

    fn sei_load(seed: &str, shard: u64, index: u64, auth: Auth) -> Self {
        Self::from_seed(
            keccak256(
                [
                    b"seiload/accounts/".as_slice(),
                    seed.as_bytes(),
                    &shard.to_be_bytes(),
                    &index.to_be_bytes(),
                ]
                .concat(),
            ),
            auth,
        )
    }

    pub(crate) fn from_seed(seed: B256, auth: Auth) -> Self {
        let classical = SigningKey::from_slice(seed.as_slice()).expect("a hash is a key");
        let point = classical.verifying_key().to_encoded_point(false);
        let address = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
        let pq = match auth {
            Auth::Classical => None,
            Auth::Pq(alg) => Some(Key::from_seed(alg, &seed.0).expect("an implemented algorithm")),
        };
        Self {
            classical,
            pq,
            address,
        }
    }

    pub fn public(&self) -> Option<(u8, Vec<u8>)> {
        self.pq.as_ref().map(|key| (key.alg(), key.public()))
    }

    /// A signed transaction of this account: an EIP-1559 one, or a
    /// `PQAuthTx` under its bound key.
    pub fn sign(&self, call: &Call) -> Vec<u8> {
        let Some((key, mut tx)) = self.pq_tx(call) else {
            let tx = TxEip1559 {
                chain_id: CHAIN_ID,
                nonce: call.nonce,
                gas_limit: call.gas_limit,
                max_fee_per_gas: call.max_fee,
                max_priority_fee_per_gas: 0,
                to: call.to,
                value: U256::ZERO,
                input: call.data.clone(),
                ..Default::default()
            };
            let hash = tx.signature_hash();
            let (sig, recid) = (self.classical)
                .sign_prehash_recoverable(hash.as_slice())
                .expect("signs");
            let signature = Signature::from_bytes_and_parity(&sig.to_bytes(), recid.is_y_odd());
            let mut raw = Vec::new();
            TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
            return raw;
        };
        tx.pq_signature = key.sign(tx.message().as_slice()).into();
        tx.encode()
    }
}

impl Account {
    /// The unsigned `PQAuthTx` of `call` and the key that signs it, if this
    /// account has one.
    fn pq_tx(&self, call: &Call) -> Option<(&Key, PqAuthTx)> {
        let key = self.pq.as_ref()?;
        let tx = PqAuthTx {
            fees: Fees {
                chain_id: CHAIN_ID,
                nonce: call.nonce,
                max_priority_fee_per_gas: 0,
                max_fee_per_gas: call.max_fee,
                gas_limit: call.gas_limit + pq_gas(key.alg()),
            },
            to: call.to,
            value: U256::ZERO,
            data: call.data.clone(),
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender: self.address,
            alg_id: key.alg(),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
            batch: None,
            hash_id: axion_pq_auth::tx::KECCAK_256,
            leaves: Bytes::new(),
            relay: None,
        };
        Some((key, tx))
    }

    /// The transactions of `calls`, whose nonces are consecutive, under one
    /// signature: what `eth_sendRawTransaction` takes for them all, and
    /// each one's hash. One call, or a classical account, signs as ever.
    pub fn sign_batch(&self, calls: &[Call]) -> (Vec<u8>, Vec<B256>) {
        let txs = calls.iter().map(|call| self.pq_tx(call));
        let (Some(key), Some(mut txs), true) = (
            self.pq.as_ref(),
            txs.map(|tx| Some(tx?.1)).collect::<Option<Vec<_>>>(),
            calls.len() > 1,
        ) else {
            let raws: Vec<Vec<u8>> = calls.iter().map(|call| self.sign(call)).collect();
            let hashes = raws.iter().map(|raw| tx_hash(raw)).collect();
            return (raws.concat(), hashes);
        };
        assert!(
            axion_pq_auth::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())),
            "a batch within the limit"
        );
        let raws: Vec<Vec<u8>> = txs.iter().map(PqAuthTx::encode).collect();
        let hashes = raws.iter().map(|raw| tx_hash(raw)).collect();
        (axion_pq_auth::tx::encode_batch(&raws), hashes)
    }
}

/// The gas a `PQAuthTx` needs beyond what its call does: verification, the
/// binding read and its authentication bytes.
fn pq_gas(alg: u8) -> u64 {
    let (pk, sig) = axion_pq_auth::lengths(alg).expect("an implemented algorithm");
    axion_pq_auth::gas::verify(alg) + 16 * sig as u64 + 2_100 * (pk as u64).div_ceil(32) + 50_000
}

/// What a transaction does.
pub struct Call {
    pub nonce: u64,
    pub to: TxKind,
    pub data: Bytes,
    pub gas_limit: u64,
    pub max_fee: u128,
}

pub fn tx_hash(raw: &[u8]) -> B256 {
    keccak256(raw)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let ran = match cli.cmd {
        Command::Net(args) => net::write(&args.to_map()),
        Command::Run(args) => run::run(&args.to_map()),
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("axion-pqload: {why}");
            ExitCode::FAILURE
        }
    }
}

/// The value of `flag`, parsed.
fn flag<T: std::str::FromStr>(flags: &HashMap<&str, &str>, flag: &str) -> Result<T, String> {
    let value = flags
        .get(flag)
        .ok_or(format!("--{flag} is missing\n{USAGE}"))?;
    value
        .parse()
        .map_err(|_| format!("--{flag} {value} is not valid"))
}

fn auth<'a>(
    flags: &HashMap<&str, &'a str>,
    network: Option<&'a serde_json::Value>,
) -> Result<(Auth, &'a str), String> {
    let requested = flags.get("auth").copied();
    let name = match network {
        None => requested.unwrap_or("mldsa65"),
        Some(calibration) => match calibration.get("auth") {
            Some(saved) => {
                let saved = saved.as_str().ok_or("invalid auth in calibration.json")?;
                if requested.is_some_and(|name| name != saved) {
                    return Err(format!("--auth must match the network's {saved}"));
                }
                saved
            }
            None => requested.ok_or("this network predates saved auth; pass --auth")?,
        },
    };
    let auth = Auth::parse(name).ok_or_else(|| format!("--auth {name} is not valid\n{USAGE}"))?;
    Ok((auth, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    // Fixtures are copied from sei-protocol/sei-load sender/testdata at commit
    // 5c249ce0e2dc01e7ca06656df3a39c6b8a93fcd6 and checked in CI against that commit.
    #[test]
    fn sei_load_pq_fixtures_match_the_engine_body() {
        check_parity(
            ML_DSA_65,
            135_460,
            "PQLOAD_TEST_VECTORS",
            include_str!("../fixtures/parity-vectors.txt"),
        );
        check_parity(
            ML_DSA_44,
            81_236,
            "PQLOAD_TEST_VECTORS_44",
            include_str!("../fixtures/parity-vectors-44.txt"),
        );
    }

    fn check_parity(alg: u8, expected_surcharge: u64, env: &str, golden: &str) {
        let generated = std::env::var_os(env)
            .map(|path| std::fs::read_to_string(path).expect("adapter test vectors"));
        let vectors = generated.as_deref().unwrap_or(golden);
        let keys: HashMap<_, _> = (1..8)
            .step_by(2)
            .map(|index| {
                let account = Account::sei_load("parity-test", 0, index, Auth::Pq(alg));
                (account.address.0, account.public().unwrap().1)
            })
            .collect();
        let mut transfers = 0;
        let mut clob = 0;
        let mut recipients = HashSet::new();
        let mut markets = HashSet::new();
        for line in vectors.lines() {
            let (classical, pq) = line.split_once(' ').unwrap();
            let classical = axion_evm_tx::decode(&hex::decode(classical).unwrap()).unwrap();
            let raw = hex::decode(pq).unwrap();
            let pq = axion_evm_tx::decode(&raw).unwrap();
            assert_eq!(pq.hash, keccak256(&raw).0);
            assert_eq!(classical.sender, pq.sender);
            let public = &keys[&pq.sender];
            assert_eq!(classical.tx_type(), 2);
            assert_eq!(pq.tx_type(), axion_pq_auth::PQ_AUTH_TX_TYPE);
            let TxEnvelope::Eip1559(classical) = classical.tx else {
                panic!("classical transaction was not EIP-1559");
            };
            let surcharge = pq.surcharge();
            assert_eq!(surcharge, expected_surcharge);
            let TxEnvelope::Eip1559(stand_in) = pq.tx else {
                panic!("SIP-5 did not produce an EIP-1559 stand-in");
            };
            let mut normalized = stand_in.tx().clone();
            normalized.gas_limit -= surcharge;
            assert_eq!(&normalized, classical.tx());
            if normalized.input.is_empty() {
                transfers += 1;
                recipients.insert(normalized.to);
            } else {
                clob += 1;
                markets.insert(U256::from_be_slice(&normalized.input[4..36]));
            }
            let Some(axion_pq_auth::tx::Tx::Auth(auth)) = pq.pq.as_deref() else {
                panic!("expected SIP-5 auth");
            };
            assert!(axion_pq::account::verify(
                alg,
                public,
                auth.message().as_slice(),
                &auth.pq_signature,
            ));
        }
        assert!(transfers >= 32 && recipients.len() >= 4);
        assert!(clob >= 32 && markets.len() >= 4);
    }

    #[test]
    fn sei_load_pq_batch_fixtures_match_the_engine_bodies_and_signature() {
        for (alg, fixture) in [
            (ML_DSA_44, include_str!("../fixtures/parity-batch-44.txt")),
            (ML_DSA_65, include_str!("../fixtures/parity-batch-65.txt")),
        ] {
            check_pinned_sei_load_batch(alg, fixture);
        }
    }

    fn check_pinned_sei_load_batch(alg: u8, fixture: &str) {
        let mut lines = fixture.lines();
        let classical: Vec<_> = lines
            .by_ref()
            .take(3)
            .map(|line| axion_evm_tx::decode(&hex::decode(line).unwrap()).unwrap())
            .collect();
        let batch = hex::decode(lines.next().unwrap()).unwrap();
        assert!(lines.next().is_none());
        let members = axion_pq_auth::tx::decode_batch(&batch).unwrap();
        assert_eq!(members.len(), classical.len());
        let account = Account::sei_load("parity-test", 0, 1, Auth::Pq(alg));
        let (_, public) = account.public().unwrap();
        let params = axion_pq_auth::state::Params::genesis(0, 0).allowing(alg);
        let binding = axion_pq_auth::state::Binding {
            alg,
            transition_mode: axion_pq_auth::SOLO,
            migration_nonce: 0,
            activate_height: 0,
            key_hash: keccak256(&public).0,
        };
        let words: HashMap<_, _> = binding
            .words(account.address, &public, None)
            .into_iter()
            .collect();
        let mut decoded = Vec::new();
        for (raw, classical) in members.iter().zip(classical) {
            let pq = axion_evm_tx::decode(raw).unwrap();
            assert_eq!(pq.hash, keccak256(raw).0);
            assert_eq!(pq.sender, classical.sender);
            assert_eq!(pq.tx_type(), axion_pq_auth::PQ_BATCH_TX_TYPE);
            let TxEnvelope::Eip1559(stand_in) = &pq.tx else {
                panic!("expected an EIP-1559 stand-in");
            };
            let TxEnvelope::Eip1559(classical) = classical.tx else {
                panic!("expected an EIP-1559 transaction");
            };
            let mut normalized = stand_in.tx().clone();
            normalized.gas_limit -= pq.surcharge();
            assert_eq!(&normalized, classical.tx());
            decoded.push(pq);
        }
        assert!(axion_evm_tx::authorize_batch(&decoded, &params, 1, |slot| {
            Ok::<_, std::convert::Infallible>(words.get(&slot).copied().unwrap_or_default())
        })
        .unwrap()
        .is_ok());
    }

    #[test]
    fn only_new_networks_default_to_ml_dsa_65() {
        let flags = HashMap::new();
        assert!(matches!(
            auth(&flags, None),
            Ok((Auth::Pq(ML_DSA_65), "mldsa65"))
        ));
        let saved = serde_json::json!({"auth": "mldsa87"});
        assert!(matches!(
            auth(&flags, Some(&saved)),
            Ok((Auth::Pq(ML_DSA_87), "mldsa87"))
        ));
        let explicit = HashMap::from([("auth", "classical")]);
        assert!(auth(&explicit, Some(&saved)).is_err());
        let old = serde_json::json!({});
        assert!(auth(&flags, Some(&old)).is_err());
        assert!(matches!(
            auth(&explicit, Some(&old)),
            Ok((Auth::Classical, "classical"))
        ));
    }
}
