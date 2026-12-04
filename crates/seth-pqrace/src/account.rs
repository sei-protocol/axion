//! A load generator's account and the transactions it sends in each mode.

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use seth_pq::mac::{self, MacSetupTx, MacTx, Ratchet};
use seth_pq::registry::REGISTRY;
use seth_pq::session;
use seth_pq::sip5::{Fees, NewKey, PqAuthTx, PqSigner, SetPqKeyTx, SOLO};

use crate::net::{seed, CHAIN_ID};

/// What every transaction offers per gas, in wei.
const FEE: u128 = 100_000_000_000;

pub struct Account {
    classical: SigningKey,
    pub address: Address,
    pq: Option<PqSigner>,
    /// The tag key it shares with each validator.
    pub tag_keys: Vec<Ratchet>,
    index: u64,
    pub nonce: u64,
}

/// What a transaction does.
pub struct Call {
    pub to: TxKind,
    pub data: Bytes,
    pub gas: u64,
}

fn fees(nonce: u64, gas_limit: u64) -> Fees {
    Fees {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: FEE,
        gas_limit,
    }
}

impl Account {
    pub fn new(index: u64) -> Self {
        let classical = SigningKey::from_slice(&seed("pqrace-acct", index)).expect("a scalar");
        let point = classical.verifying_key().to_encoded_point(false);
        Self {
            address: Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]),
            classical,
            pq: None,
            tag_keys: Vec::new(),
            index,
            nonce: 0,
        }
    }

    /// Derives the account's post-quantum key, an SLH-DSA-SHA2-128s one if
    /// `slh` and an ML-DSA-44 one otherwise, which takes a while.
    pub fn with_pq(mut self, slh: bool) -> Self {
        let seed = seed("pqrace-pq", self.index);
        self.pq = Some(match slh {
            true => PqSigner::slh_from_seed(&seed),
            false => PqSigner::from_seed(&seed),
        });
        self
    }

    pub fn pq(&self) -> &PqSigner {
        self.pq.as_ref().expect("an account with a PQ key")
    }

    fn sign(&self, message: &B256) -> Bytes {
        let signed = self.classical.sign_prehash_recoverable(&message.0);
        let (signature, recovery) = signed.expect("a signature");
        let mut out = vec![recovery.to_byte()];
        out.extend_from_slice(&signature.to_bytes());
        out.into()
    }

    /// A secp256k1 transaction and its hash.
    pub fn classical(&self, call: &Call) -> (Vec<u8>, B256) {
        let tx = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: self.nonce,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: FEE,
            gas_limit: call.gas,
            to: call.to,
            value: U256::ZERO,
            access_list: Default::default(),
            input: call.data.clone(),
        };
        let signed = self
            .classical
            .sign_prehash_recoverable(&tx.signature_hash().0);
        let (signature, recovery) = signed.expect("a signature");
        let signature =
            Signature::from_bytes_and_parity(&signature.to_bytes(), recovery.is_y_odd());
        let envelope = TxEnvelope::from(tx.into_signed(signature));
        let mut raw = Vec::new();
        envelope.encode_2718(&mut raw);
        (raw, *envelope.tx_hash())
    }

    /// Binds the account's PQ key to it from the height `activate`, signed
    /// by its classical key.
    pub fn bind(&self, activate: u64) -> Vec<u8> {
        let pq = self.pq();
        let mut tx = SetPqKeyTx {
            fees: fees(self.nonce, 400_000),
            payer: self.address,
            address: self.address,
            key: NewKey {
                alg_id: pq.alg_id,
                pk: pq.pk.clone().into(),
            },
            activate_height: activate,
            transition_mode: SOLO,
            ..Default::default()
        };
        tx.payer_classical_signature = self.sign(&tx.message());
        tx.pop = pq.sign(&tx.pop_message());
        tx.encode()
    }

    /// A SIP-5 transaction signed with the post-quantum key.
    pub fn pq_auth(&self, call: &Call) -> Vec<u8> {
        let mut tx = PqAuthTx {
            fees: fees(self.nonce, call.gas),
            to: call.to,
            data: call.data.clone(),
            sender: self.address,
            alg_id: self.pq().alg_id,
            ..Default::default()
        };
        tx.pq_signature = self.pq().sign(&tx.message());
        tx.encode()
    }

    /// Opts in to the MAC fast path of the committee with the `kem` keys,
    /// or exchanges keys with it anew, in a setup that is to execute in
    /// `epoch`. Keeps the tag keys the setup encapsulates, which ratchet if
    /// `ratchet_epochs` is not zero.
    pub fn mac_setup(
        &mut self,
        committee_id: [u8; 32],
        kem: &[Vec<u8>],
        (epoch, ratchet_epochs): (u64, u64),
    ) -> Vec<u8> {
        let mut ciphertexts = Vec::new();
        let before = std::mem::take(&mut self.tag_keys);
        for (validator, kem) in kem.iter().enumerate() {
            let m = [
                &seed("pqrace-mac", self.index)[..],
                &committee_id,
                &[validator as u8],
                &self.nonce.to_be_bytes(),
            ];
            let made = mac::encapsulate(kem, &keccak256(m.concat()).0);
            let (ciphertext, key) = made.expect("a validator's KEM key");
            ciphertexts.push(ciphertext.into());
            let ratchet = Ratchet::mix(before.get(validator), &key, epoch, ratchet_epochs);
            self.tag_keys.push(ratchet);
        }
        let mut tx = MacSetupTx {
            fees: fees(self.nonce, 400_000 + 20_000 * kem.len() as u64),
            address: self.address,
            committee_id: committee_id.into(),
            per_tx_cap: U256::MAX >> 1,
            epoch_cap: U256::MAX >> 1,
            ciphertexts,
            alg_id: self.pq().alg_id,
            ..Default::default()
        };
        tx.pq_signature = self.pq().sign(&tx.message());
        tx.encode()
    }

    /// A MAC transaction, with a tag for each validator, and its hash.
    pub fn mac(
        &mut self,
        call: &Call,
        (epoch, ratchet_epochs): (u64, u64),
        valid_until: u64,
        bits: u16,
    ) -> (Vec<u8>, B256) {
        let keys = self.tag_keys.iter_mut();
        let keys: Option<Vec<[u8; 32]>> = keys.map(|key| key.key(epoch, ratchet_epochs)).collect();
        let tx = MacTx {
            fees: fees(self.nonce, call.gas),
            to: call.to,
            data: call.data.clone(),
            sender: self.address,
            epoch,
            valid_until,
            ..Default::default()
        };
        let tx = tx.tagged(&keys.expect("tag keys for the epoch"), bits);
        (tx.encode(), tx.transcript())
    }

    /// What a session reveals to make `call` with the nonce `nonce`.
    pub fn body(call: &Call, nonce: u64) -> Bytes {
        let body = session::Body {
            fees: fees(nonce, call.gas),
            to: call.to,
            data: call.data.clone(),
            ..Default::default()
        };
        body.encode().into()
    }

    /// Opens a session, which replaces the account's last, with the nonce
    /// `nonce`.
    pub fn open(&self, nonce: u64, open: &session::Open) -> Vec<u8> {
        let mut tx = PqAuthTx {
            fees: fees(nonce, 400_000 + open.gas()),
            to: TxKind::Call(REGISTRY),
            data: open.encode().into(),
            sender: self.address,
            alg_id: self.pq().alg_id,
            ..Default::default()
        };
        tx.pq_signature = self.pq().sign(&tx.message());
        tx.encode()
    }

    /// Asks the validator with the key `validator` for the key of this
    /// account's admission tags there.
    pub fn hello(&self, validator: &[u8; 32]) -> Bytes {
        let message = session::hello_message(CHAIN_ID, self.address, validator);
        self.pq().sign(&message)
    }
}
