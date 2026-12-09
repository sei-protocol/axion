//! The load generator of the post-quantum race: writes a local network's
//! configuration and drives it open-loop with classical or SIP-5
//! transactions, measuring what the chain includes.
//!
//! `seth-pqload net` writes `autobahn.json`, `genesis.json` and each node's
//! keys. `seth-pqload run` sends one workload at stepped rates and writes
//! what it measured as JSON.

mod net;
mod run;

use std::collections::HashMap;
use std::process::ExitCode;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use seth_pq::account::Key;
use seth_sip5::tx::{Fees, PqAuthTx};
use seth_sip5::{ML_DSA_65, ML_DSA_87, SLH_DSA_SHAKE_192F};

const USAGE: &str = "usage: seth-pqload net --dir DIR --validators N --accounts N [--auth classical|mldsa65|mldsa87|shake192f] [--base-port P] [--consensus classical|mldsa65|mldsa87]\n\
                     \x20      seth-pqload run --dir DIR --workload noop|transfer|erc20|clob [--auth classical|mldsa65|mldsa87|shake192f] --rates R[,R...]\n\
                     \x20                      --first-account I --accounts N --step-secs S --out FILE [--pids FILE]\n\
                     \x20                      [--presigned DIR] [--maker-share PCT --maker-rate R [--batch-ms MS]] [--relay-ms MS] [--stop-on-fail 1 [--pass window|drained]] [--shape S:M,...] [--sync DIR:LOADERS]\n\
                     \x20      --maker-share sends that percentage of each step from accounts sending R a second\n\
                     \x20      each; --batch-ms has each sign what it sends in that long under one signature.\n\
                     \x20      --shape repeats a cycle of S seconds at M times each rate; the Ms average one;\n\
                     \x20      --pass drained judges inclusion by those sent that land within 10 s of a step's end;\n\
                     \x20      --sync starts each step when LOADERS loaders sharing DIR are ready, on a cycle boundary.\n\
                     AUTH defaults to mldsa65; net enables the selected PQ scheme at genesis.";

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
            "mldsa87" => Self::Pq(ML_DSA_87),
            "shake192f" => Self::Pq(SLH_DSA_SHAKE_192F),
            "mldsa65" => Self::Pq(ML_DSA_65),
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
                value: call.value,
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
            value: call.value,
            data: call.data.clone(),
            access_list: Default::default(),
            sender: self.address,
            alg_id: key.alg(),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
            batch: None,
            relay: None,
            proof: Default::default(),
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
            seth_sip5::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())),
            "a batch within the limit"
        );
        let raws: Vec<Vec<u8>> = txs.iter().map(PqAuthTx::encode).collect();
        let hashes = raws.iter().map(|raw| tx_hash(raw)).collect();
        (seth_sip5::tx::encode_batch(&raws), hashes)
    }
}

impl Account {
    /// The transactions of `calls`, each of the account beside it, under
    /// this account's one signature as its batch `id`: what `eth_sendRawTransaction` takes.
    pub fn sign_relay<'a>(
        &self,
        id: u64,
        calls: impl Iterator<Item = (&'a Account, &'a Call)>,
    ) -> Vec<u8> {
        let key = self.pq.as_ref().expect("a relayer signs with a bound key");
        let mut txs: Vec<PqAuthTx> = calls
            .map(|(sender, call)| sender.pq_tx(call).expect("a bound sender").1)
            .collect();
        // The grants are the genesis ones, at version 0.
        let grants = vec![0; txs.len()];
        let sign = |message: &B256| key.sign(message.as_slice());
        assert!(
            seth_sip5::tx::sign_relay(&mut txs, &grants, self.address, key.alg(), id, sign),
            "a batch within the limit"
        );
        let raws: Vec<Vec<u8>> = txs.iter().map(PqAuthTx::encode).collect();
        seth_sip5::tx::encode_batch(&raws)
    }
}

/// The gas a `PQAuthTx` needs beyond what its call does: verification, the
/// binding read and its authentication bytes.
fn pq_gas(alg: u8) -> u64 {
    let (pk, sig) = seth_sip5::lengths(alg).expect("an implemented algorithm");
    seth_sip5::gas::verify(alg) + 16 * sig as u64 + 2_100 * (pk as u64).div_ceil(32) + 50_000
}

/// What a transaction does.
pub struct Call {
    pub nonce: u64,
    pub to: TxKind,
    pub value: U256,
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

/// The value of `flag`, parsed.
fn flag<T: std::str::FromStr>(flags: &HashMap<&str, &str>, flag: &str) -> Result<T, String> {
    let value = flags
        .get(flag)
        .ok_or(format!("--{flag} is missing\n{USAGE}"))?;
    value
        .parse()
        .map_err(|_| format!("--{flag} {value} is not valid"))
}

fn auth(flags: &HashMap<&str, &str>) -> Result<Auth, String> {
    let name = flags.get("auth").copied().unwrap_or("mldsa65");
    Auth::parse(name).ok_or(format!("--auth {name} is not valid\n{USAGE}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_ml_dsa_65() {
        assert!(matches!(auth(&HashMap::new()), Ok(Auth::Pq(ML_DSA_65))));
    }
}
