//! The batches this node took or sent on, by the hash of each of their
//! transactions. One signature authorizes a batch, so it is sent whole and
//! `eth_sendRawTransaction` answers the hash of its first transaction alone.
//! A transaction's hash is the Keccak-256 of its own encoding, which the
//! batch holds, so this node names every one of them and serves each until
//! a block holds it, whatever the node that sequences the batch remembers.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axion_evm_tx::DecodedTx;

/// The batches remembered: at most 512 MiB, were each as large as a raw
/// transaction may be.
pub const MAX_BATCHES: usize = 4_096;
/// How long a batch is remembered: past it, one in no block is taken for
/// dropped.
pub const BATCH_TTL: Duration = Duration::from_secs(600);

/// A batch as it was sent.
pub struct Sent {
    /// Each transaction as it goes in a block, in nonce order.
    pub raws: Vec<Vec<u8>>,
    /// Their hashes.
    pub hashes: Vec<[u8; 32]>,
    pub sender: [u8; 20],
    pub first_nonce: u64,
    pub(super) at: Instant,
}

/// A complete SIP-8 batch paired with the bytes each transaction came
/// from. Admission still checks the chain, fees and authorization.
pub struct DecodedBatch {
    sent: Arc<Sent>,
    txs: Vec<DecodedTx>,
}

impl DecodedBatch {
    /// The pool owns its copy of the bytes. RPC retains the originals for
    /// pending lookups, but does not keep the decoded transactions.
    pub fn into_parts(self) -> (Vec<Vec<u8>>, Vec<DecodedTx>) {
        (self.sent.raws.clone(), self.txs)
    }

    pub(super) fn envelope(&self) -> Vec<u8> {
        axion_pq_auth::tx::encode_batch(&self.sent.raws)
    }
}

impl Sent {
    /// The transactions of the envelope `raw`, if it is one whole batch of
    /// one sender, each of which decodes.
    pub fn decode(raw: &[u8]) -> Result<(Arc<Self>, DecodedBatch), String> {
        let raws = axion_pq_auth::tx::decode_batch(raw).ok_or("not a batch of transactions")?;
        let txs = raws.iter().map(|raw| super::served(raw));
        let txs: Vec<DecodedTx> = (txs.collect::<Result<_, _>>()).map_err(|e| e.to_string())?;
        if axion_evm_tx::batch_len(&txs) != txs.len() {
            return Err("not one whole batch".into());
        }
        let sent = Arc::new(Self {
            hashes: txs.iter().map(|tx| tx.hash).collect(),
            raws,
            sender: txs[0].sender,
            first_nonce: txs[0].nonce(),
            at: Instant::now(),
        });
        Ok((sent.clone(), DecodedBatch { sent, txs }))
    }

    pub fn expired(&self) -> bool {
        self.at.elapsed() > BATCH_TTL
    }
}

#[derive(Default)]
struct Index {
    /// The batch of each transaction and its place in it.
    members: HashMap<[u8; 32], (Arc<Sent>, usize)>,
    /// Oldest first.
    batches: VecDeque<Arc<Sent>>,
}

/// The batches sent through this node, the oldest forgotten first.
#[derive(Default)]
pub struct Batches(Mutex<Index>);

impl Batches {
    pub fn remember(&self, sent: Arc<Sent>) -> Arc<Sent> {
        let mut index = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // The same batch sent again takes the place it had, not another, and
        // makes room for none.
        if let Some((old, _)) = index.members.get(&sent.hashes[0]) {
            if old.hashes == sent.hashes {
                let old = old.clone();
                index.batches.retain(|b| !Arc::ptr_eq(b, &old));
            }
        }
        while index
            .batches
            .front()
            .is_some_and(|b| b.expired() || index.batches.len() >= MAX_BATCHES)
        {
            let old = index.batches.pop_front().expect("checked");
            for hash in &old.hashes {
                // A batch sent again owns its hashes.
                if matches!(index.members.get(hash), Some((b, _)) if Arc::ptr_eq(b, &old)) {
                    index.members.remove(hash);
                }
            }
        }
        for (i, hash) in sent.hashes.iter().enumerate() {
            index.members.insert(*hash, (sent.clone(), i));
        }
        index.batches.push_back(sent.clone());
        sent
    }

    /// The batch holding transaction `hash`, and its place in it.
    pub fn of(&self, hash: &[u8; 32]) -> Option<(Arc<Sent>, usize)> {
        let index = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        index.members.get(hash).cloned()
    }
}
