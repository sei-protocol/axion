//! Sessions over a block: its commitments join the set in waiting, and its
//! reveals are replaced by the bodies they run.
//!
//! Reveals are checked first and in block order, against the commitments
//! earlier blocks ordered, so a commitment never serves a reveal of its own
//! block: whoever sees a reveal in flight cannot order a commitment ahead.

use alloy_primitives::U256;
use seth_engine::{PreState, StateReadError};
use seth_evm_tx::{check_chain_id, decode_with, Auth, DecodedTx, Path};
use seth_pq::registry::{self, Writes};
use seth_pq::session::{self, Block};

use crate::pq::REGISTRY;
use crate::ChainSpec;

/// What a block's session transactions come to.
#[derive(Debug, Default)]
pub struct Sessions {
    /// The position of each transaction to run: in the block, or past its
    /// end in `appended`.
    pub origin: Vec<usize>,
    /// The bodies the block's reveals run, as a road holds them once executed.
    pub appended: Vec<Vec<u8>>,
    /// What the commitments and reveals write to the registry.
    pub writes: Writes,
}

struct Registry<'a>(&'a dyn PreState);

impl registry::Slots<StateReadError> for Registry<'_> {
    fn read(&self, slot: U256) -> Result<U256, StateReadError> {
        self.0.storage(REGISTRY, slot)
    }
}

/// Takes the session transactions out of `txs`, a block at `height` on
/// `state`, and puts after the rest the bodies its valid reveals run.
pub fn expand(
    chain: &ChainSpec,
    height: u64,
    txs: &mut Vec<DecodedTx>,
    state: &dyn PreState,
) -> Result<Sessions, StateReadError> {
    let is_session = |tx: &DecodedTx| {
        matches!(
            tx.auth,
            Auth::Commit(_) | Auth::Reveal(_) | Auth::Session(..)
        )
    };
    let mut sessions = Sessions::default();
    if !chain.pq.registering(height) {
        if txs.iter().any(is_session) {
            let kept = (0..txs.len()).filter(|&at| !is_session(&txs[at]));
            sessions.origin = kept.collect();
            txs.retain(|tx| !is_session(tx));
        } else {
            sessions.origin = (0..txs.len()).collect();
        }
        return Ok(sessions);
    }
    let registry = Registry(state);
    let mut block = Block::new(&chain.pq, chain.chain_id, height, &registry)?;
    let mut bodies = Vec::new();
    for tx in txs.iter() {
        let Auth::Reveal(reveal) = &tx.auth else {
            continue;
        };
        let Ok(run) = block.reveal(reveal)? else {
            continue;
        };
        for revealed in run {
            // A body that is no transaction of this chain fills its
            // sequence number and runs nothing.
            let raw = session::executed(reveal.sender, revealed.sid, revealed.seq, &revealed.body);
            let Ok(body) = decode_with(&raw, Path::Block, |_: &[u8; 32]| None) else {
                continue;
            };
            if check_chain_id(&body, chain.chain_id).is_ok() {
                bodies.push((raw, body));
            }
        }
    }
    for tx in txs.iter() {
        if let Auth::Commit(commit) = &tx.auth {
            // One that is refused is dropped, as its lane's validator
            // should have done.
            _ = block.commit(commit)?;
        }
    }
    sessions.writes = block.into_writes();
    let count = txs.len();
    sessions.origin = (0..count).filter(|&at| !is_session(&txs[at])).collect();
    if sessions.origin.len() < count {
        txs.retain(|tx| !is_session(tx));
    }
    for (at, (raw, body)) in bodies.into_iter().enumerate() {
        sessions.origin.push(count + at);
        sessions.appended.push(raw);
        txs.push(body);
    }
    Ok(sessions)
}
