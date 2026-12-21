//! The load generator of the post-quantum race: writes a local network's
//! configuration and drives it open-loop with classical or SIP-5
//! transactions, measuring what the chain includes.
//!
//! `seth-pqload net` writes `autobahn.json`, `genesis.json` and each node's
//! keys. `seth-pqload run` sends one workload at stepped rates and writes
//! what it measured as JSON.

mod net;
mod run;
mod submit;

use std::collections::HashMap;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, ExitCode};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use seth_pq::account::Key;
use seth_pq_auth::tx::{Fees, PqAuthTx};
use seth_pq_auth::{ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHAKE_192F};

const USAGE: &str = "usage: seth-pqload net --dir DIR --validators N --accounts N [--auth classical|mldsa44|mldsa65|mldsa87|shake192f] [--base-port P] [--consensus classical|mldsa44|mldsa65|mldsa87|shake192f] [--fallback-epoch N]\n\
                     \x20                      [--account-seed SEED --account-shards N]\n\
                     \x20      seth-pqload net --format chart --dir DIR --validators N --chain-id ID --evm-chain-id N [--auth classical|mldsa44|mldsa65|mldsa87|shake192f] [--consensus classical|mldsa44|mldsa65|mldsa87|shake192f] [--fallback-epoch N] [--funder-balance HEX] [--seed HEX]\n\
                     \x20      seth-pqload run --dir DIR --workload noop|erc20|clob [--auth classical|mldsa44|mldsa65|mldsa87|shake192f] --rates R[,R...]\n\
                     \x20                      --first-account I --accounts N --step-secs S --out FILE [--pids FILE]\n\
                     \x20                      [--presigned DIR] [--maker-share PCT --maker-rate R [--batch-ms MS]]\n\
                     \x20      --maker-share sends that percentage of each step from accounts sending R a second\n\
                     \x20      each; --batch-ms has each sign what it sends in that long under one signature.\n\
                     \x20      seth-pqload sei-load ADAPTER [--auth mldsa44|mldsa65] [--pq-batch-size 2..16] --config FILE [sei-load flags...]\n\
                     net defaults to mldsa65. run uses the scheme saved by net; older directories require --auth.";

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
        let seed = keccak256([&b"seth-pqload"[..], &index.to_be_bytes()].concat());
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
            hash_id: seth_pq_auth::tx::KECCAK_256,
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
            seth_pq_auth::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())),
            "a batch within the limit"
        );
        let raws: Vec<Vec<u8>> = txs.iter().map(PqAuthTx::encode).collect();
        let hashes = raws.iter().map(|raw| tx_hash(raw)).collect();
        (seth_pq_auth::tx::encode_batch(&raws), hashes)
    }
}

/// The gas a `PQAuthTx` needs beyond what its call does: verification, the
/// binding read and its authentication bytes.
fn pq_gas(alg: u8) -> u64 {
    let (pk, sig) = seth_pq_auth::lengths(alg).expect("an implemented algorithm");
    seth_pq_auth::gas::verify(alg) + 16 * sig as u64 + 2_100 * (pk as u64).div_ceil(32) + 50_000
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

/// The value of each `--flag value` pair in `args`.
fn flags(args: &[String]) -> Option<HashMap<&str, &str>> {
    let mut flags = HashMap::new();
    for pair in args.chunks(2) {
        let [flag, value] = pair else { return None };
        flags.insert(flag.strip_prefix("--")?, value.as_str());
    }
    Some(flags)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [mode, binary, rest @ ..] = args.as_slice() {
        if mode == "sei-load" {
            eprintln!("seth-pqload: {}", launch_sei_load(binary, rest));
            return ExitCode::FAILURE;
        }
    }
    let ran = match (
        args.first().map(String::as_str),
        flags(args.get(1..).unwrap_or_default()),
    ) {
        (Some("net"), Some(flags)) => net::write(&flags),
        (Some("run"), Some(flags)) => run::run(&flags),
        _ => Err(USAGE.into()),
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("seth-pqload: {why}");
            ExitCode::FAILURE
        }
    }
}

fn launch_sei_load(binary: &str, flags: &[String]) -> String {
    let (auth, flags) = match flags {
        [flag, auth, rest @ ..] if flag == "--auth" => match auth.as_str() {
            "mldsa44" | "mldsa65" => (auth.as_str(), rest),
            _ => return format!("unsupported sei-load PQ scheme {auth}"),
        },
        [flag] if flag == "--auth" => return "--auth requires mldsa44 or mldsa65".into(),
        _ => ("mldsa65", flags),
    };
    let (batch_size, flags) = match flags {
        [flag, size, rest @ ..] if flag == "--pq-batch-size" => {
            if !size
                .parse::<u8>()
                .is_ok_and(|size| (2..=16).contains(&size))
            {
                return "--pq-batch-size requires an integer between 2 and 16".into();
            }
            (size.as_str(), rest)
        }
        [flag] if flag == "--pq-batch-size" => return "--pq-batch-size requires a size".into(),
        _ => ("", flags),
    };
    let adapter = match Command::new(binary)
        .arg("--seth-pqload-adapter-version")
        .output()
    {
        Ok(adapter) => adapter,
        Err(e) => return format!("run {binary}: {e}"),
    };
    if !adapter.status.success() || adapter.stdout != b"seth-pqload-pq-v2\n" {
        return format!("{binary} is not the pinned sei-load PQ adapter");
    }
    let error = Command::new(binary)
        .env("SETH_PQLOAD_AUTH", auth)
        .env("SETH_PQLOAD_BATCH_SIZE", batch_size)
        .args(flags)
        .exec();
    format!("run {binary}: {error}")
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

    #[test]
    fn pinned_sei_load_adapter_matches_the_engine_body() {
        check_parity(
            ML_DSA_65,
            135_460,
            "PQLOAD_TEST_VECTORS",
            include_str!("../sei-load/parity-vectors.txt"),
        );
        check_parity(
            ML_DSA_44,
            81_236,
            "PQLOAD_TEST_VECTORS_44",
            include_str!("../sei-load/parity-vectors-44.txt"),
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
            let classical = seth_evm_tx::decode(&hex::decode(classical).unwrap()).unwrap();
            let raw = hex::decode(pq).unwrap();
            let pq = seth_evm_tx::decode(&raw).unwrap();
            assert_eq!(pq.hash, keccak256(&raw).0);
            assert_eq!(classical.sender, pq.sender);
            let public = &keys[&pq.sender];
            assert_eq!(classical.tx_type(), 2);
            assert_eq!(pq.tx_type(), seth_pq_auth::PQ_AUTH_TX_TYPE);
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
            let Some(seth_pq_auth::tx::Tx::Auth(auth)) = pq.pq.as_deref() else {
                panic!("expected SIP-5 auth");
            };
            assert!(seth_pq::account::verify(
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
    fn pinned_sei_load_batch_matches_the_engine_bodies_and_signature() {
        for (alg, fixture) in [
            (ML_DSA_44, include_str!("../sei-load/parity-batch-44.txt")),
            (ML_DSA_65, include_str!("../sei-load/parity-batch-65.txt")),
        ] {
            check_pinned_sei_load_batch(alg, fixture);
        }
    }

    fn check_pinned_sei_load_batch(alg: u8, fixture: &str) {
        let mut lines = fixture.lines();
        let classical: Vec<_> = lines
            .by_ref()
            .take(3)
            .map(|line| seth_evm_tx::decode(&hex::decode(line).unwrap()).unwrap())
            .collect();
        let batch = hex::decode(lines.next().unwrap()).unwrap();
        assert!(lines.next().is_none());
        let members = seth_pq_auth::tx::decode_batch(&batch).unwrap();
        assert_eq!(members.len(), classical.len());
        let account = Account::sei_load("parity-test", 0, 1, Auth::Pq(alg));
        let (_, public) = account.public().unwrap();
        let params = seth_pq_auth::state::Params::genesis(0, 0).allowing(alg);
        let binding = seth_pq_auth::state::Binding {
            alg,
            transition_mode: seth_pq_auth::SOLO,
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
            let pq = seth_evm_tx::decode(raw).unwrap();
            assert_eq!(pq.hash, keccak256(raw).0);
            assert_eq!(pq.sender, classical.sender);
            assert_eq!(pq.tx_type(), seth_pq_auth::PQ_BATCH_TX_TYPE);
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
        assert!(seth_evm_tx::authorize_batch(&decoded, &params, 1, |slot| {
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
