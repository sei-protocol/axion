//! Executes one giga-testnet-0 block the way sei-chain's EVM-only app does,
//! and computes the app hash its validators vote on.

use alloy_primitives::{hex, keccak256, U256};
use rayon::prelude::*;
use rayon::ThreadPool;
use seth_engine::{Engine, Natives, NoNatives};
use seth_executor::{
    decode_block_with, plan_decoded, AccountInfo, BlockError, BlockOutput, ChainSpec, DecodedTx,
    FlatState, Path, Pending, Planned, RowChange, SpecId, View,
};
use seth_gov::Governance;
use seth_ordering::{order, Ordered, Removed, TxMeta};
use seth_state_layout::flat::{physical_key, value_header, Write};
use seth_state_layout::storage_key;
use seth_types::BlockContext;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::apphash::{bud_hash, bud_payload, receipt_hash, AppHashData, Budlet, Hash, Receipt};
use crate::autobahn::{Alloc, Genesis};
use crate::base_fee::{Rules, FEE_COLLECTOR};
use crate::cursor::{
    cursor_base_fees, cursor_value, legacy_hash, CHAIN_ID_KEY, CURSOR_KEY, CURSOR_STORE,
    GENESIS_ALLOC_KEY,
};
use crate::epochs::{EpochError, EpochParams, EPOCH_KEY, EPOCH_STORE};

/// The balance an account with no state reads as on giga-testnet-0, which
/// started without `evm_alloc`.
pub fn missing_account_balance() -> U256 {
    U256::from(1) << 200
}

/// What a network fixes for every block.
#[derive(Debug, Clone)]
pub struct Network {
    pub evm: ChainSpec,
    /// The balance an account with no state reads as, or `None` if it reads
    /// as no account.
    pub missing_account_balance: Option<U256>,
    /// The genesis consensus max gas, which every block executes at.
    pub gas_limit: u64,
    /// The contracts a network with `evm_governance` runs.
    pub governance: Option<Arc<Governance>>,
    /// The height whose block sets up the protocol accounts, or `None` for a
    /// chain this node did not see start.
    pub initial_height: Option<u64>,
    /// The balances a network with `evm_alloc` credits at its initial height.
    pub alloc: Option<Arc<Alloc>>,
    /// The epochs of an Autobahn network, whose registry row its roads
    /// write, or `None` for a chain that writes none.
    pub epochs: Option<Arc<EpochParams>>,
}

impl Network {
    /// The native contracts every block runs with.
    pub fn natives(&self) -> &dyn Natives {
        match &self.governance {
            Some(governance) => governance.as_ref(),
            None => &NoNatives,
        }
    }

    /// giga-testnet-0, whose genesis sets the gas limit.
    pub fn giga_testnet_0(gas_limit: u64) -> Self {
        Self {
            evm: ChainSpec {
                chain_id: 713_715,
                spec: SpecId::AMSTERDAM,
            },
            missing_account_balance: Some(missing_account_balance()),
            gas_limit,
            governance: None,
            initial_height: None,
            alloc: None,
            epochs: None,
        }
    }
}

/// The hashes a block builds on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tip {
    pub app_hash: Hash,
    /// The internal hash chain kept in the cursor row.
    pub legacy_hash: Hash,
    pub block_hash: Hash,
}

/// A finalized road block, its transactions in lane-header order.
///
/// [`plan`] executes them in SIP-6 canonical order.
#[derive(Debug, Clone)]
pub struct Block {
    pub height: u64,
    /// Unix seconds.
    pub timestamp: u64,
    /// [`unix_nanos`] of the block's time.
    pub time_nanos: u64,
    /// [`prevrandao`] of the block's time.
    pub prevrandao: Hash,
    pub hash: Hash,
    pub txs: Vec<Vec<u8>>,
}

/// The time `nanos` past Unix second `seconds` in Unix nanoseconds, modulo
/// 2^64.
pub fn unix_nanos(seconds: u64, nanos: u32) -> u64 {
    seconds
        .wrapping_mul(1_000_000_000)
        .wrapping_add(nanos.into())
}

/// `PREVRANDAO` of a block at `nanos` past Unix second `seconds`: Keccak-256
/// of [`unix_nanos`] as 8 big-endian bytes.
pub fn prevrandao(seconds: u64, nanos: u32) -> Hash {
    keccak256(unix_nanos(seconds, nanos).to_be_bytes()).0
}

#[derive(Debug, Clone)]
pub struct Executed {
    pub output: BlockOutput,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    pub app_data: AppHashData,
    pub tip: Tip,
    /// The base fee schedule the block's cursor row holds: its own base fee,
    /// then those of the blocks after it.
    pub base_fees: Vec<U256>,
    /// The transactions the canonical order left out, by reason.
    pub removed: Removed,
}

/// Why [`execute`] failed, and so what `state` holds afterwards.
#[derive(Debug)]
pub enum ExecuteError {
    /// The block does not execute; `state` is unchanged.
    Invalid(BlockError),
    /// The executed block could not be applied; `state` is unchanged.
    Apply(BlockError),
}

/// Executes `block` on `state` and writes its cursor row.
pub fn execute(
    engine: &dyn Engine,
    state: &mut FlatState,
    network: &Network,
    tip: &Tip,
    block: Block,
) -> Result<Executed, ExecuteError> {
    let plan = plan(engine, state, network, tip, decode(network, block))?;
    commit(state, network, tip, plan)
}

/// A block with its transactions decoded and their senders recovered.
pub struct Decoded {
    block: Block,
    txs: Result<Vec<DecodedTx>, BlockError>,
}

impl Decoded {
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// The decoded transactions, none if the block failed to decode.
    pub fn txs(&self) -> &[DecodedTx] {
        self.txs.as_deref().unwrap_or_default()
    }
}

/// Decodes `block`'s transactions for [`plan`]. It needs no state, so it
/// can run while earlier blocks execute.
pub fn decode(network: &Network, block: Block) -> Decoded {
    decode_with(network, block, &|_| None)
}

/// [`decode`], taking each sender `known` has for a transaction's hash
/// instead of recovering it.
pub fn decode_with(
    network: &Network,
    block: Block,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Decoded {
    let txs = decode_block_with(&block.txs, &network.evm, Path::Follow, known);
    Decoded { block, txs }
}

/// A block executed on a state without changing it, and the rows it changes.
#[derive(Debug)]
pub struct Plan {
    height: u64,
    hash: Hash,
    planned: Planned,
    legacy: Hash,
    base_fees: Vec<U256>,
    pending: Pending,
    removed: Removed,
}

impl Plan {
    /// The rows the plan changes.
    pub fn pending(&self) -> &Pending {
        &self.pending
    }
}

/// The hashes of a [`Plan`] on the state it was made on, for [`apply`].
#[derive(Debug, Clone)]
pub struct Seal {
    evm_lattice: Hash,
    state_hash: Hash,
    bud_hash: Hash,
    receipt_hash: Hash,
    app_data: AppHashData,
    tip: Tip,
}

/// Executes `block` on `state` without changing it, for [`commit`] to apply.
pub fn plan(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    decoded: Decoded,
) -> Result<Plan, ExecuteError> {
    plan_on(
        engine,
        state.view(),
        network,
        (&tip.legacy_hash, &tip.block_hash),
        decoded,
    )
}

/// Executes a block on `state` after the block whose legacy and block hashes
/// are `parent`.
fn plan_on(
    engine: &dyn Engine,
    state: View<'_>,
    network: &Network,
    (parent_legacy, parent_hash): (&Hash, &Hash),
    Decoded { block, txs }: Decoded,
) -> Result<Plan, ExecuteError> {
    let mut txs = txs.map_err(ExecuteError::Invalid)?;
    let scheduled = scheduled_base_fees(state)?;
    let rules = Rules::on(state).map_err(|e| internal(e.to_string()))?;
    let base_fee = scheduled[1];
    let context = BlockContext {
        number: block.height,
        timestamp: block.timestamp,
        time_nanos: block.time_nanos,
        gas_limit: network.gas_limit,
        chain_id: network.evm.chain_id,
        coinbase: FEE_COLLECTOR,
        base_fee: base_fee.to_be_bytes(),
        prevrandao: block.prevrandao,
        parent_hash: *parent_hash,
        epoch: network
            .epochs
            .as_ref()
            .and_then(|e| e.epoch_of(block.height)),
        closing_epoch: network
            .epochs
            .as_ref()
            .and_then(|e| e.closing_epoch(block.height)),
    };
    let Ordered {
        txs: order,
        removed,
    } = canonical_order(&txs, base_fee, state)?;
    arrange(&mut txs, &order);
    let absent = network
        .missing_account_balance
        .map(AccountInfo::from_balance);
    let genesis = Genesis {
        protocol_accounts: network.initial_height == Some(block.height),
        alloc: network
            .alloc
            .as_deref()
            .filter(|a| a.height == block.height),
        natives: network.natives(),
    };
    let natives = if genesis.protocol_accounts || genesis.alloc.is_some() {
        &genesis as &dyn Natives
    } else {
        network.natives()
    };
    let mut planned = plan_decoded(
        engine,
        natives,
        state,
        &move |_| absent.clone(),
        &context,
        &txs,
        &network.evm,
    )
    .map_err(ExecuteError::Invalid)?;
    for position in &mut planned.txs {
        *position = order[*position];
    }
    let base_fees = rules.schedule(&scheduled, planned.gas_used, network.gas_limit);
    let (legacy, staged) = rayon::join(
        || {
            legacy_hash(
                parent_legacy,
                block.height,
                &block.hash,
                &base_fee,
                planned.gas_used,
                &planned.writes,
            )
        },
        || state.stage(block.height, &[("evm", &planned.writes)]),
    );
    let mut misc = vec![
        Write {
            key: CHAIN_ID_KEY.to_vec(),
            value: Some(network.evm.chain_id.to_be_bytes().to_vec()),
        },
        Write {
            key: CURSOR_KEY.to_vec(),
            value: Some(cursor_value(
                block.height,
                &legacy,
                &block.hash,
                network.gas_limit,
                &base_fees,
            )),
        },
    ];
    if let Some(alloc) = network.alloc.as_ref().filter(|a| a.height == block.height) {
        misc.push(Write {
            key: GENESIS_ALLOC_KEY.to_vec(),
            value: Some(alloc.digest().to_vec()),
        });
    }
    let epochs: Vec<Write> = match &network.epochs {
        Some(params) => params
            .row_on(state, block.height, |slot| {
                staking_storage_after(state, &planned.writes, slot)
            })
            .map_err(|e| internal(e.to_string()))?
            .map(|row| Write {
                key: EPOCH_KEY.to_vec(),
                value: Some(row),
            })
            .into_iter()
            .collect(),
        None => Vec::new(),
    };
    let pending = staged
        .and_then(|staged| {
            state.stage_onto(
                staged,
                block.height,
                &[(CURSOR_STORE, &misc), (EPOCH_STORE, &epochs)],
            )
        })
        .map_err(ExecuteError::Apply)?;
    Ok(Plan {
        height: block.height,
        hash: block.hash,
        planned,
        legacy,
        base_fees,
        pending,
        removed,
    })
}

/// The staking address's storage `slot` once the block whose EVM writes are
/// `writes` has executed on `state`.
fn staking_storage_after(
    state: View<'_>,
    writes: &[Write],
    slot: U256,
) -> Result<U256, EpochError> {
    let address = seth_gov::staking::ADDRESS.into_array();
    let slot = slot.to_be_bytes::<32>();
    let key = storage_key(&address, &slot);
    let value = match writes.iter().rev().find(|w| w.key[..] == key[..]) {
        Some(write) => write.value.as_deref().map_or([0; 32], |v| {
            let mut word = [0; 32];
            word[32 - v.len().min(32)..].copy_from_slice(&v[v.len().saturating_sub(32)..]);
            word
        }),
        None => state
            .storage(&address, &slot)
            .map_err(|e| EpochError::from(e.to_string()))?,
    };
    Ok(U256::from_be_bytes(value))
}

/// Moves `txs[order[k]]` to position `k` in place and drops every position
/// `order` does not name. `order` names each position at most once.
fn arrange(txs: &mut Vec<DecodedTx>, order: &[usize]) {
    let mut to = vec![usize::MAX; txs.len()];
    for (k, &i) in order.iter().enumerate() {
        to[i] = k;
    }
    for (k, slot) in (order.len()..).zip(to.iter_mut().filter(|slot| **slot == usize::MAX)) {
        *slot = k;
    }
    for i in 0..txs.len() {
        while to[i] != i {
            let j = to[i];
            txs.swap(i, j);
            to.swap(i, j);
        }
    }
    txs.truncate(order.len());
}

/// The SIP-6 canonical order of `txs` at `base_fee` on the parent state
/// `state`. A transaction whose fee cap is below `base_fee` is left out.
fn canonical_order(
    txs: &[DecodedTx],
    base_fee: U256,
    state: View<'_>,
) -> Result<Ordered, ExecuteError> {
    let metas: Vec<TxMeta> = txs
        .iter()
        .map(|tx| {
            let fee_cap = U256::from(tx.max_fee_per_gas());
            let tip_cap = tx.max_priority_fee_per_gas().map_or(fee_cap, U256::from);
            TxMeta {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                tip: fee_cap
                    .checked_sub(base_fee)
                    .map(|headroom| headroom.min(tip_cap)),
            }
        })
        .collect();
    // The lookups are independent, so read them in parallel up front.
    let nonces: Vec<u64> = metas
        .par_iter()
        .map(|meta| state.nonce(&meta.sender))
        .collect::<Result<_, _>>()
        .map_err(|e| internal(e.to_string()))?;
    order(&metas, |i| Ok::<_, Infallible>(nonces[i])).map_err(|e| match e {})
}

/// The highest base fee `base_fees`, a block's schedule, sets for the blocks
/// after it: what a transaction must pay to be eligible at each of them.
pub fn admission_base_fee(base_fees: &[U256]) -> U256 {
    base_fees.iter().skip(1).copied().max().unwrap_or_default()
}

/// The base fee schedule the cursor row in `state` holds, or the genesis one
/// before the first block writes the row.
pub fn scheduled_base_fees(state: View<'_>) -> Result<Vec<U256>, ExecuteError> {
    let key = physical_key(CURSOR_STORE, CURSOR_KEY).1;
    match state.row(&key).map_err(|e| internal(e.to_string()))? {
        None => Ok(Rules::genesis_schedule()),
        Some(row) => row
            .1
            .get(value_header(0).len()..)
            .and_then(cursor_base_fees)
            .ok_or_else(|| internal("malformed cursor row".to_owned())),
    }
}

fn internal(error: String) -> ExecuteError {
    ExecuteError::Apply(BlockError::Internal(error))
}

/// Hashes a [`plan`] made on `state` and `tip` without changing either.
pub fn seal(
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
) -> Result<Seal, ExecuteError> {
    state
        .check_staged(&plan.pending)
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    let mut lattice = state.lattice().clone();
    lattice.merge(plan.pending.delta());
    let state_hash = lattice.checksum();
    // The EVM lattice is the state's without the misc rows.
    let changes = plan.pending.changes();
    let misc = [CHAIN_ID_KEY, CURSOR_KEY, GENESIS_ALLOC_KEY]
        .map(|key| (CURSOR_STORE, key))
        .into_iter()
        .chain([(EPOCH_STORE, EPOCH_KEY)]);
    for (store, key) in misc {
        let key = physical_key(store, key).1;
        if let Ok(at) = changes.binary_search_by(|(k, _, _)| k.as_slice().cmp(&key)) {
            let (_, old, new) = &changes[at];
            let new = new.as_ref().map(|(_, value)| value.as_slice());
            let old = old.as_ref().map(|(_, value)| value.as_slice());
            lattice.update(&key, new, old);
        }
    }
    let evm_lattice = lattice.checksum();
    let bud_hash = budlets_hash(changes).map_err(ExecuteError::Apply)?;
    let receipts: Vec<Receipt> = plan
        .planned
        .receipts
        .iter()
        .map(|r| Receipt {
            success: r.status,
            tx_hash: r.tx_hash,
            block_index: r.tx_index,
            gas_used: r.gas_used,
            logs: &r.logs,
        })
        .collect();
    let receipt_hash = receipt_hash(&receipts);
    let app_data = AppHashData {
        chain_id: network.evm.chain_id,
        height: plan.height,
        block_hash: plan.hash,
        state_hash,
        bud_hash,
        receipt_hash,
        previous: tip.app_hash,
    };
    let app_hash = app_data.hash();
    Ok(Seal {
        evm_lattice,
        state_hash,
        bud_hash,
        receipt_hash,
        app_data,
        tip: Tip {
            app_hash,
            legacy_hash: plan.legacy,
            block_hash: plan.hash,
        },
    })
}

/// Applies a [`plan`] made on `state` with its [`seal`].
pub fn apply(state: &mut FlatState, plan: Plan, seal: Seal) -> Result<Executed, ExecuteError> {
    let Plan {
        hash,
        planned,
        base_fees,
        pending,
        removed,
        ..
    } = plan;
    if seal.tip.block_hash != hash {
        return Err(ExecuteError::Apply(BlockError::Internal(
            "seal of another block".to_owned(),
        )));
    }
    state
        .apply_pending(pending)
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    Ok(Executed {
        output: BlockOutput {
            receipts: planned.receipts,
            txs: planned.txs,
            gas_used: planned.gas_used,
            evm_lattice: seal.evm_lattice,
            writes: planned.writes,
            rejected: planned.rejected,
        },
        state_hash: seal.state_hash,
        bud_hash: seal.bud_hash,
        receipt_hash: seal.receipt_hash,
        app_data: seal.app_data,
        tip: seal.tip,
        base_fees,
        removed,
    })
}

/// Applies a [`plan`] made on `state` and `tip`, and hashes the result.
pub fn commit(
    state: &mut FlatState,
    network: &Network,
    tip: &Tip,
    plan: Plan,
) -> Result<Executed, ExecuteError> {
    let seal = seal(state, network, tip, &plan)?;
    apply(state, plan, seal)
}

/// Executes `next` on the state that `plan`, made on `state`, leaves.
pub fn plan_next(
    engine: &dyn Engine,
    state: &FlatState,
    network: &Network,
    plan: &Plan,
    next: Decoded,
) -> Result<Plan, ExecuteError> {
    let after = state
        .after(&plan.pending)
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
    plan_on(engine, after, network, (&plan.legacy, &plan.hash), next)
}

/// A stage's result, how long it ran, and when it ended since the stages
/// beside it began.
pub type Timed<T> = (Result<T, ExecuteError>, Duration, Duration);

/// Seals a [`plan`] made on `state` and `tip` on `sealer` while `next`
/// executes on the state the plan leaves, so the next block's execution does
/// not wait for this one's hashes. Also returns how long each of the two ran
/// and when it ended, so a wait for the seal job to start counts too.
pub fn seal_and_plan(
    engine: &dyn Engine,
    sealer: &ThreadPool,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    next: Decoded,
) -> (Timed<Seal>, Timed<Plan>) {
    let mut sealed = None;
    let began = Instant::now();
    let next = sealer.in_place_scope(|scope| {
        scope.spawn(|_| {
            let started = Instant::now();
            let seal = seal(state, network, tip, plan);
            sealed = Some((seal, started.elapsed(), began.elapsed()));
        });
        let started = Instant::now();
        let next = plan_next(engine, state, network, plan, next);
        (next, started.elapsed(), began.elapsed())
    });
    (sealed.expect("the seal ran"), next)
}

/// The BUD hash of the rows a block changes.
fn budlets_hash(changes: &[RowChange]) -> Result<Hash, BlockError> {
    let malformed = |key: &[u8]| {
        BlockError::Internal(format!("malformed stored value at {}", hex::encode(key)))
    };
    let payloads = changes
        .iter()
        .map(|(key, old, new)| {
            let value = match new {
                Some(row) => bud_payload(&row.1).ok_or_else(|| malformed(key))?.0,
                None => Vec::new(),
            };
            let (previous, since) = match old {
                Some(stored) => bud_payload(&stored.1).ok_or_else(|| malformed(key))?,
                None => (Vec::new(), 0),
            };
            Ok((key, value, previous, since))
        })
        .collect::<Result<Vec<_>, BlockError>>()?;
    let budlets: Vec<Budlet> = payloads
        .iter()
        .map(|(key, value, previous, since)| Budlet {
            key,
            value,
            previous,
            not_modified_since: *since,
        })
        .collect();
    bud_hash(&budlets).map_err(|e| BlockError::Internal(e.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{address, hex, Signature, TxKind};
    use k256::ecdsa::SigningKey;
    use seth_blockstm::{BlockStm, Interpreter};
    use seth_engine::{Engine, Sequential};

    const GAS_LIMIT: u64 = 30_000_000;

    fn sign<T: SignableTransaction<Signature>>(tx: &T, key: u8) -> Signature {
        let signer = SigningKey::from_slice(&[key; 32]).expect("signer");
        let (sig, recid) = signer
            .sign_prehash_recoverable(tx.signature_hash().as_slice())
            .expect("signature");
        let bytes = sig.to_bytes();
        Signature::new(
            U256::from_be_slice(&bytes[..32]),
            U256::from_be_slice(&bytes[32..]),
            recid.is_y_odd(),
        )
    }

    fn legacy(nonce: u64, to: TxKind, gas_limit: u64, value: u64, input: &str) -> Vec<u8> {
        legacy_from(1, nonce, to, gas_limit, value, input)
    }

    fn legacy_from(
        key: u8,
        nonce: u64,
        to: TxKind,
        gas_limit: u64,
        value: u64,
        input: &str,
    ) -> Vec<u8> {
        let tx = TxLegacy {
            chain_id: Some(713_715),
            nonce,
            gas_price: 1_000_000_000,
            gas_limit,
            to,
            value: U256::from(value),
            input: hex::decode(input).expect("input").into(),
        };
        let signature = sign(&tx, key);
        let mut raw = Vec::new();
        TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }

    /// The test transfer of sei-chain's EVM-only app tests.
    fn legacy_transfer(nonce: u64) -> Vec<u8> {
        legacy_transfer_from(1, nonce)
    }

    fn legacy_transfer_from(key: u8, nonce: u64) -> Vec<u8> {
        let to = address!("1000000000000000000000000000000000000001");
        legacy_from(key, nonce, TxKind::Call(to), 21_000, 1, "")
    }

    /// The test block of sei-chain's EVM-only app tests at `height`.
    fn test_block(height: u64, txs: Vec<Vec<u8>>) -> Block {
        let mut preimage = b"block-".to_vec();
        preimage.extend_from_slice(&height.to_be_bytes());
        Block {
            height,
            timestamp: 1_700_000_000 + height,
            time_nanos: (1_700_000_000 + height) * 1_000_000_000,
            prevrandao: [0; 32],
            hash: keccak256(preimage).0,
            txs,
        }
    }

    /// Blocks run by sei-chain's EVM-only app (d1142e120) with the default
    /// storage config and epochs of 1000 roads, starting from InitChain at
    /// height 1: two transfers in reverse nonce order, a transfer whose nonce
    /// is stale, a create that writes storage and logs, a call that fails, and
    /// an empty block.
    #[test]
    fn matches_sei_chain() {
        let sender = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let expected = [
            (
                vec![legacy_transfer(1), legacy_transfer(0)],
                "0a5d898d948bc6f8fb931e6c421035cc88ac03a4479b3fbfcc915414ecdd3c3d",
                "1293ed1c6de150c5e51dd30ee5969f07ffbce0fbdc0c8f223d5e8394f2ab0ff0",
                "81951044cbcbf3a8abd7f790cb8ffbca9f4365daad1c1cc183d43d4433b75b6c",
                "98fe31af5bc26cdc5cf956e60873a359fd8e32e7d1de64d299b6399f4653f100",
                "23a284c3358b2199bdb3e9029c805518dac6bc79ad55a6ceefab29e3bd0c1124",
            ),
            (
                vec![legacy_transfer(1)],
                "d147a2fa8a883ccd7632bc0e092530c7268137f5aa372f7e8f956e82bf5b04c2",
                "beb14118a007408e8504f838a29f2d0cb711af9c36e73c3924546bd290258091",
                "7e2d2003f1744f035927f1c393026b7bb28bcabfc2c544d330973dbe99a58da7",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "2625c27478d702e4dff0f7c1418c1d7e32fded30a17420c0f18257b6d9dedad7",
            ),
            (
                vec![
                    legacy(
                        2,
                        TxKind::Create,
                        200_000,
                        0,
                        "600160005560aa60006000a160fe60005360016000f3",
                    ),
                    legacy(3, TxKind::Call(sender.create(2)), 50_000, 0, ""),
                ],
                "a7c0563d9a89a66c336340ba60949b10252aa920a84db116324c16875aa86c9a",
                "94513bfaea05cdb035220ea9ca056c9e22211164581ade423605073cffddad44",
                "95989206f9b918078ebd59551d15d37ad1ce4a0726fb04ad81265d247169f024",
                "3fa33fe81cf04de1be4c41d41da98b3fdef9d5077f504566236f2b8803d6110b",
                "1a5f6dfe620be146e7bd342e529d711054a7cb40c4feb73644d34a0660f6cea1",
            ),
            (
                vec![],
                "8f8769b10a3b28ab44ff79cb867492bf8d59a857b6488cfb4954aab0f7932bb8",
                "3fe97da9ac605f4bb635db45d5219dfd8e705026e5cbd92c753bbc342e5b6d2c",
                "63ab178800c875a72ae1c32102bb76b43baa7aa581dc375ccde15009a6d95b5b",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "05f5992088d8cf57870cdcbd551bbc4e12e431913237486d17d003c59aadffe8",
            ),
        ];
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.epochs = two_validator_epochs(1_000);
        check(&network, expected);
    }

    /// App hashes of blocks run by sei-chain's EVM-only app (d1142e120) from
    /// InitChain at height 1, with epochs of 1000 roads and an `evm_alloc` of 2^70 wei for the test
    /// signer and 7 wei for 0x…02: a transfer from the signer beside one from
    /// an account the alloc does not fund, another transfer, and an empty
    /// block.
    #[test]
    fn matches_sei_chain_with_an_alloc() {
        let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let other = address!("0000000000000000000000000000000000000002");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.epochs = two_validator_epochs(1_000);
        network.missing_account_balance = None;
        network.alloc = Some(Arc::new(Alloc::from_balances(
            1,
            vec![(other, U256::from(7)), (signer, U256::from(1) << 70)],
        )));
        let expected = [
            (
                vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
                "b80600c32c1009aa35efbdbddd19b715560f6cbc6901af6f6dd308808d6b78b5",
                "429fe570b9258a9282d5f49d277e95afed0804953fe906f83211895d1cf65314",
                "3d569c0076006b62e245061faebbd6ff7b90e962d4d43be12c1501a5a471024a",
                "47c4da701a21b957517bb4e8f8bb7bb52c9704f4bac18049b13068b53a4e98c2",
                "4e18cbe300fd21d7089cae5d7e81e3ff22af18475d8203374c4d93529a1ae66b",
            ),
            (
                vec![legacy_transfer(1)],
                "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
                "55fa7b27427e8b95c53cc2aea9c42c1e9dad4c698e7734edff1e8e811f54c254",
                "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
                "6b8f755effc1b6e8bdc867b5d1322522b8221fc7bdf75712e60b9a8b750701bc",
                "4a35cd847a4371c2f5306d433acf23aa6a3b57caa0617ef10a03c6a418b9095d",
            ),
            (
                vec![],
                "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
                "92bd31bb3fbc3063701de4cec98d5fa93fc84957c4b0eca1bce8fca9ceb312ab",
                "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "4eec7da4f6ae957b1bb2c95e6c327de5a158f2aad6b9e417601429c7b4cfecbe",
            ),
        ];
        check(&network, expected);
    }

    #[test]
    fn matches_sei_chain_with_a_zero_balance_in_the_alloc() {
        let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let other = address!("0000000000000000000000000000000000000002");
        let unfunded = address!("0000000000000000000000000000000000000003");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.epochs = two_validator_epochs(1_000);
        network.missing_account_balance = None;
        network.alloc = Some(Arc::new(Alloc::from_balances(
            1,
            vec![
                (other, U256::from(7)),
                (unfunded, U256::ZERO),
                (signer, U256::from(1) << 70),
            ],
        )));
        let expected = [
            (
                vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
                "b80600c32c1009aa35efbdbddd19b715560f6cbc6901af6f6dd308808d6b78b5",
                "e6648620460e592ef43dca4203ea9e64f4cb24ede67699f4a9bdaf2c2b923daf",
                "a6af9031dee8f5474e10540a30a677a1429c7aca5651b40388e814aea9852530",
                "47c4da701a21b957517bb4e8f8bb7bb52c9704f4bac18049b13068b53a4e98c2",
                "06628b4d5102d0963aa025133d75e5df83f1af24f80ca192fba1d67c153e050b",
            ),
            (
                vec![legacy_transfer(1)],
                "ec2fb38063d7e42e6e991518a671274598cf1b1a4559850a7bbbd29697423afa",
                "0ed5f87ef96ee6e441f3ce560de7f0b5651459bfead26835b52d43e1bb7f00f0",
                "6bc38578984023270726d76ac06617687faf696249bce4ace8660c359a8ad144",
                "6b8f755effc1b6e8bdc867b5d1322522b8221fc7bdf75712e60b9a8b750701bc",
                "a91c218aef369954ec12350864003f0d042b86a4353389779d7cb7df5c7ca53f",
            ),
            (
                vec![],
                "acbfd9ea369e1950ba0f56e05c2951ee16cefc68e056f0560d6e9d06f8a5a813",
                "bd421767b0b576a4c99696051814dcd09d414dfe0cf3f864ce211b4150ce995e",
                "eafa6758f9a9ea80a32d71e6576859c676ecb5ab6d41aff8d7da3276f10a45db",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "3a0b21a17491f94e734cbf1a341c3cab376a7e93c953b3a390d7a011a794a290",
            ),
        ];
        check(&network, expected);
    }

    /// Storage gives an evm_alloc account no nonce, with or without a
    /// balance, as sei-chain's genesis `SetState` does.
    #[test]
    fn alloc_storage_gives_no_nonce() {
        let autobahn = br#"{"evm_alloc":{
            "0x0000000000000000000000000000000000005701":{"balance":"0x1","storage":{"0x0000000000000000000000000000000000000000000000000000000000000000":"0x0000000000000000000000000000000000000000000000000000000000000009"}},
            "0x0000000000000000000000000000000000005702":{"storage":{"0x0000000000000000000000000000000000000000000000000000000000000000":"0x000000000000000000000000000000000000000000000000000000000000000b","0x0000000000000000000000000000000000000000000000000000000000000003":"0x0000000000000000000000000000000000000000000000000000000000000000"}}}}"#;
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.alloc = crate::autobahn::Alloc::from_autobahn(autobahn, 1)
            .expect("alloc")
            .map(Arc::new);
        network.missing_account_balance = None;
        let mut state = FlatState::new();
        execute(
            &Sequential,
            &mut state,
            &network,
            &Tip::default(),
            test_block(1, vec![]),
        )
        .expect("block");
        let word = |n: u8| {
            let mut word = [0; 32];
            word[31] = n;
            word
        };
        for (last, slot, value) in [(1, 0, 9), (2, 0, 11), (2, 3, 0)] {
            let mut address = [0; 20];
            address[18..].copy_from_slice(&[0x57, last]);
            assert_eq!(state.nonce(&address).unwrap(), 0);
            assert_eq!(state.storage(&address, &word(slot)).unwrap(), word(value));
        }
    }

    /// The history contract set up at the initial height keeps the parent
    /// hash of that block, as sei-chain's `runBlockStart` stores it after the
    /// genesis accounts.
    #[test]
    fn the_initial_height_stores_its_parent_hash() {
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        let mut state = FlatState::new();
        let tip = Tip {
            block_hash: [7; 32],
            ..Tip::default()
        };
        execute(
            &Sequential,
            &mut state,
            &network,
            &tip,
            test_block(1, vec![]),
        )
        .expect("block");
        let history = seth_engine::HISTORY_STORAGE_ADDRESS.into_array();
        assert_eq!(state.storage(&history, &[0; 32]).unwrap(), [7; 32]);
    }

    /// Two validators staking 30 and 20 SEI from genesis, with epochs of 3
    /// roads: staking's snapshot at the end of epoch 0 gives epoch 2 its
    /// committee, as sei-chain's node does.
    #[test]
    fn staking_gives_epoch_2_its_committee() {
        let keys = [[1u8; 32], [2u8; 32]];
        let validator = |i: usize, stake: &str| {
            format!(
                r#"{{"validator_key":"validator:ed25519:public:{}","evm_voter":"0x00000000000000000000000000000000000000a{i}","evm_stake":{{"operator":"0x00000000000000000000000000000000000000b{i}","self_delegation":"{stake}","min_self_delegation":"0xde0b6b3a7640000"}}}}"#,
                hex::encode(keys[i])
            )
        };
        let autobahn = format!(
            r#"{{"validators":[{},{}],"evm_staking":{{}},
            "evm_alloc":{{"0x00000000000000000000000000000000000000b0":"0x1a055690d9db80000",
            "0x00000000000000000000000000000000000000b1":"0x1158e460913d00000"}},
            "evm_governance":{{"params":{{"voting_period":"48h","expedited_voting_period":"24h",
            "min_deposit":10000000000000000000,"max_deposit_period":"48h",
            "min_expedited_deposit":20000000000000000000,"quorum":334000000000000000,
            "threshold":500000000000000000,"veto_threshold":334000000000000000,
            "expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000}}}}}}"#,
            validator(0, "0x1a055690d9db80000"),
            validator(1, "0x1158e460913d00000"),
        );
        let governance = crate::governance::from_autobahn(
            autobahn.as_bytes(),
            crate::governance::RELEASE_NAMES,
            vec![],
            false,
        )
        .expect("config")
        .expect("governed");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.governance = Some(Arc::new(governance));
        network.alloc = crate::autobahn::Alloc::from_autobahn(autobahn.as_bytes(), 1)
            .expect("alloc")
            .map(Arc::new);
        network.missing_account_balance = None;
        network.epochs = Some(Arc::new(EpochParams {
            first_road: 1,
            length: 3,
            weights: keys.map(|key| (key, 1)).to_vec(),
        }));
        let mut state = FlatState::new();
        let mut tip = Tip::default();
        for height in 1..=3 {
            tip = execute(
                &Sequential,
                &mut state,
                &network,
                &tip,
                test_block(height, vec![]),
            )
            .expect("block")
            .tip;
        }
        let registry = crate::epochs::read(state.view())
            .expect("row")
            .expect("registry");
        let weights = |index: usize| {
            registry.epochs()[index]
                .members
                .iter()
                .map(|m| (m.key, m.weight))
                .collect::<Vec<_>>()
        };
        assert_eq!(weights(1), [(keys[0], 1), (keys[1], 1)]);
        assert_eq!(weights(2), [(keys[0], 30), (keys[1], 20)]);
    }

    /// The epochs of two validators of weight 1, `length` roads each, from
    /// road 1.
    fn two_validator_epochs(length: u64) -> Option<Arc<EpochParams>> {
        let weights = [
            hex!("e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"),
            hex!("d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"),
        ]
        .map(|key| (key, 1));
        Some(Arc::new(EpochParams {
            first_road: 1,
            length,
            weights: weights.to_vec(),
        }))
    }

    /// A block's transactions, and its legacy, state, BUD, receipt and app
    /// hashes.
    type Expected<'a> = (Vec<Vec<u8>>, &'a str, &'a str, &'a str, &'a str, &'a str);

    /// Empty blocks run by sei-chain's EVM-only app (d1142e120) from
    /// InitChain at height 1, with two validators of weight 1 and epochs of
    /// 3 roads: roads 1, 3 and 6 write the epoch registry row.
    #[test]
    fn matches_sei_chain_with_the_epoch_registry() {
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.initial_height = Some(1);
        network.epochs = two_validator_epochs(3);
        check(
            &network,
            [
                (
                    Vec::new(),
                    "89e6383fb43a0e8847f6f82693675c5d47bbe859c235c0cfe8cf870207345e2b",
                    "e4e1f98231056f442c9a8cad1ad1bdd7b4115db2db78a6e2f1f044c6ed2ec42e",
                    "42ef8b2f6e91c866a7e4e0290ed5a9819e5d755ff03ea4e07853648893f84718",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "0a35b77e9e3b023be9a757799623c9f95095dbea2b3e1b1b208416a0796c50fa",
                ),
                (
                    Vec::new(),
                    "4a3722b416f11edded99250d9a668fc814aa4f4e0b703e4f177d5ef3ff3ec7f5",
                    "a3077ad0f7ac10d13bc010b3e2d0cce616be0a91e4a5a34a336b9f0268a416b4",
                    "31ef5de0827daa670b30f6635ad7c76d33aa430e38a35092cab9515ae3d8035e",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "1e1ae3716a8a2cd6ffff67e0a3f7801dc5ded0984c3dd49393d9e8111805aa25",
                ),
                (
                    Vec::new(),
                    "3f06e3e3b85b50e080e73bf70963fcb07943bf77ccc597884f29c01d592e183f",
                    "88e4e7257147c26e136b1f8b9b2220c36bdd43541d412d62c60b29dcca77cb7a",
                    "c51a6025913f820190a1ce13a3bf9fd9d9bd3cb131f95b8610bf6cdbb1f3a23b",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "35d38c54a5c01433769be5a93058869df67f87c872255a483aec6daf10c60a35",
                ),
                (
                    Vec::new(),
                    "7b04ec8d8e32d2fcf514ec52d3fc58d543b2aee65b3d5aa843f42166d7dbcf53",
                    "26ab6d133f3733eb8438a73db3e8d84353710fb05fada535b2e3094f16b76f62",
                    "3730f50f4c057c6adb39440dc7141937ce8e2d0f0b886365a6a958fed79340ad",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "c6240e21f340c92ebad64460cfb50f9a14f7f9b0b4a9e71e85f6c54af4c5006e",
                ),
                (
                    Vec::new(),
                    "7fd5d5e796aa1c5b898342bffcea5207d861a1f602d484c8314138af3220392a",
                    "80774fcb2c09b6824c426d9507d10c1157c47c016e61607fdc525760e068ee74",
                    "35abfd036fdcab84bc662582e2e84cba4df97f541628e8134f5a753192f419fa",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "79ed3de662376b76fcb37c354204a19edc8f68cb5cfe37cd39c543c47b9f4c6a",
                ),
                (
                    Vec::new(),
                    "8f4b418f7e8f106c4d39ddc316912c555130723a967760c7801831921182db94",
                    "b14f61c3945c16be215ad83194c06345cb6221a6179a3f3d2513894301ecb9d3",
                    "eb3181eed3b1eb37a331ad35b04e07ac8a4f039b409a49e155ef9185373a146e",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "9f6dfea12180f6575cd61329dffadf271ca676998a92fb8cd78bfd8d355f7527",
                ),
                (
                    Vec::new(),
                    "d417b57127b6dfd94d67c377da88f775876ba3ac56bb537202ae4d37d4aed168",
                    "312e185ea3c56fcd1080fe217295bdb13e3ab87282fb1a209cf46b1feafadf3d",
                    "0caf4b5740103113f5a130bf42c358340df12ea739615c531fbb6fb4c1549592",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "7bd91ebc04ea6490f61e364c37d1be7ebe8116b4c8a6f30f07efe7e93585befd",
                ),
            ],
        );
    }

    /// Runs each block of `expected` under both engines from an empty state
    /// and checks its legacy, state, BUD, receipt and app hashes.
    fn check<const N: usize>(network: &Network, expected: [Expected<'_>; N]) {
        let block_stm = BlockStm {
            min_txs: 0,
            ..BlockStm::default()
        };
        let evm2_block_stm = BlockStm {
            interpreter: Interpreter::Evm2,
            ..block_stm
        };
        for (name, engine) in [
            ("sequential", &Sequential as &dyn Engine),
            ("block-stm", &block_stm),
            ("evm2-block-stm", &evm2_block_stm),
        ] {
            let mut state = FlatState::new();
            let mut tip = Tip::default();
            for (i, (txs, legacy, state_hash, bud, receipts, app)) in
                expected.iter().cloned().enumerate()
            {
                let height = i as u64 + 1;
                let out = execute(engine, &mut state, network, &tip, test_block(height, txs))
                    .expect("block");
                let got = [
                    out.tip.legacy_hash,
                    out.state_hash,
                    out.bud_hash,
                    out.receipt_hash,
                    out.tip.app_hash,
                ];
                let want = [legacy, state_hash, bud, receipts, app];
                for (part, (got, want)) in ["legacy", "state", "BUD", "receipt", "app"]
                    .iter()
                    .zip(got.iter().zip(want))
                {
                    assert_eq!(hex::encode(got), want, "{part} hash {height} on {name}");
                }
                tip = out.tip;
            }
        }
    }

    /// Each road spends nonces the one before it leaves, so a road executed
    /// ahead of the last one's apply rejects them unless it reads its writes.
    #[test]
    fn pipelined_roads_commit_as_sequential_ones() {
        let network = Network::giga_testnet_0(GAS_LIMIT);
        let roads = [
            vec![legacy_transfer(0), legacy_transfer(1)],
            vec![legacy_transfer(2)],
            vec![],
            vec![legacy_transfer(3), legacy_transfer(4)],
        ];
        let decoded = || {
            (1..).zip(roads.clone()).map(|(height, txs)| {
                let block = Block {
                    height,
                    timestamp: 1_700_000_000 + height,
                    time_nanos: (1_700_000_000 + height) * 1_000_000_000,
                    prevrandao: [0; 32],
                    hash: [height as u8; 32],
                    txs,
                };
                decode(&network, block)
            })
        };
        let sealer = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .expect("sealer");
        for engine in [&Sequential as &dyn Engine, &BlockStm::default()] {
            let (mut state, mut tip) = (FlatState::new(), Tip::default());
            let mut sequential = Vec::new();
            for road in decoded() {
                let planned = plan(engine, &state, &network, &tip, road).expect("plan");
                let executed = commit(&mut state, &network, &tip, planned).expect("commit");
                tip = executed.tip;
                sequential.push(executed);
            }
            assert!(sequential
                .iter()
                .flat_map(|e| &e.output.receipts)
                .all(|r| r.status));

            let (mut piped, mut tip, mut pipelined) =
                (FlatState::new(), Tip::default(), Vec::new());
            let mut roads = decoded();
            let mut ahead =
                plan(engine, &piped, &network, &tip, roads.next().expect("road")).expect("plan");
            for road in roads {
                let ((sealed, ..), (next, ..)) =
                    seal_and_plan(engine, &sealer, &piped, &network, &tip, &ahead, road);
                let executed = apply(&mut piped, ahead, sealed.expect("seal")).expect("apply");
                tip = executed.tip;
                pipelined.push(executed);
                ahead = next.expect("plan");
            }
            pipelined.push(commit(&mut piped, &network, &tip, ahead).expect("commit"));
            let hashes = |e: &Executed| {
                (
                    e.tip,
                    e.state_hash,
                    e.bud_hash,
                    e.receipt_hash,
                    e.output.evm_lattice,
                )
            };
            assert_eq!(
                pipelined.iter().map(hashes).collect::<Vec<_>>(),
                sequential.iter().map(hashes).collect::<Vec<_>>()
            );
            assert_eq!(piped.entries(), state.entries());
        }
    }

    fn gov_call(signature: &str, args: &[seth_gov::abi::Token<'_>]) -> String {
        let mut input = seth_gov::abi::selector(signature).to_vec();
        input.extend(seth_gov::abi::encode(args));
        hex::encode(input)
    }

    /// The release names with `name` added.
    fn with_name(name: &str) -> String {
        format!("{}\n{name}\n", crate::governance::RELEASE_NAMES)
    }

    /// A network whose one voter signs [`legacy`]'s transactions, knowing
    /// the upgrades in `release_names`.
    fn governed(release_names: &str) -> Network {
        let autobahn = r#"{"validators":[{"evm_voter":"0x1a642f0E3c3aF545E7AcBD38b07251B3990914F1"}],
            "evm_governance":{"params":{"voting_period":"48h","expedited_voting_period":"24h",
            "min_deposit":10000000000000000000,"max_deposit_period":"48h",
            "min_expedited_deposit":20000000000000000000,"quorum":334000000000000000,
            "threshold":500000000000000000,"veto_threshold":334000000000000000,
            "expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000}}}"#;
        let governance =
            crate::governance::from_autobahn(autobahn.as_bytes(), release_names, vec![], false)
                .expect("config")
                .expect("governed");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.governance = Some(Arc::new(governance));
        network
    }

    /// A proposal submitted, voted on and passed through the governance
    /// contracts ends with the same state under both engines.
    #[test]
    fn governed_blocks_match_across_engines() {
        use seth_gov::abi::Token;
        let call = gov_call;
        let gov = TxKind::Call(seth_gov::gov::ADDRESS);
        let network = governed(crate::governance::RELEASE_NAMES);
        let submit = call(
            "submitTextProposal(string,string,bool)",
            &[
                Token::String("t"),
                Token::String("d"),
                Token::Uint(U256::ZERO),
            ],
        );
        let vote = call(
            "vote(uint64,int32)",
            &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
        );
        let deposit = 10_000_000_000_000_000_000u64;
        let start = 1_700_000_000;
        let blocks = [
            (start, vec![legacy_transfer(0)]),
            (
                start + 1,
                vec![
                    legacy(1, gov, 10_000_000, deposit, &submit),
                    legacy(2, gov, 10_000_000, 0, &vote),
                ],
            ),
            (start + 1 + 48 * 3_600, vec![legacy_transfer(3)]),
        ];
        let run = |engine: &dyn Engine, network: &Network| {
            let (mut state, mut tip) = (FlatState::new(), Tip::default());
            let mut out = Vec::new();
            for (height, (timestamp, txs)) in (1..).zip(blocks.clone()) {
                let block = Block {
                    height,
                    timestamp,
                    time_nanos: timestamp * 1_000_000_000,
                    prevrandao: [0; 32],
                    hash: [height as u8; 32],
                    txs,
                };
                let executed = execute(engine, &mut state, network, &tip, block).expect("executes");
                assert!(
                    executed.output.receipts.iter().all(|r| r.status),
                    "block {height}"
                );
                tip = executed.tip;
                out.push((executed.state_hash, executed.output.gas_used));
            }
            out
        };
        let sequential = run(&Sequential, &network);
        assert_eq!(sequential, run(&BlockStm::default(), &network));
        assert_eq!(sequential, run(&BlockStm::default(), &network));
        let ungoverned = Network::giga_testnet_0(GAS_LIMIT);
        assert_ne!(sequential[0].0, run(&Sequential, &ungoverned)[0].0);
    }

    /// An upgrade the release names lack halts its block; restarting the
    /// halted state with the name added to them resumes it, and the old
    /// names then refuse the upgraded state.
    #[test]
    fn resumes_an_upgrade_named_in_the_release_names() {
        use seth_gov::abi::Token;
        let gov = TxKind::Call(seth_gov::gov::ADDRESS);
        let submit = gov_call(
            "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
            &[
                Token::String("t"),
                Token::String("d"),
                Token::Uint(U256::ZERO),
                Token::Tuple(vec![
                    Token::String("v9.9"),
                    Token::Uint(U256::from(4)),
                    Token::String(""),
                ]),
            ],
        );
        let vote = gov_call(
            "vote(uint64,int32)",
            &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
        );
        let deposit = 10_000_000_000_000_000_000u64;
        let start = 1_700_000_000;
        let passed = start + 1 + 48 * 3_600;
        let block = |height: u64, timestamp, txs| Block {
            height,
            timestamp,
            time_nanos: timestamp * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs,
        };
        let old = governed(crate::governance::RELEASE_NAMES);
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        for block in [
            block(1, start, vec![legacy_transfer(0)]),
            block(
                2,
                start + 1,
                vec![
                    legacy(1, gov, 10_000_000, deposit, &submit),
                    legacy(2, gov, 10_000_000, 0, &vote),
                ],
            ),
            block(3, passed, vec![]),
        ] {
            tip = execute(&Sequential, &mut state, &old, &tip, block)
                .expect("executes")
                .tip;
        }
        let halted = block(4, passed + 1, vec![]);
        assert!(matches!(
            execute(&Sequential, &mut state.clone(), &old, &tip, halted.clone()),
            Err(ExecuteError::Invalid(_))
        ));

        let new = governed(&with_name("v9.9"));
        tip = execute(&Sequential, &mut state, &new, &tip, halted)
            .expect("upgraded")
            .tip;
        let next = block(5, passed + 2, vec![]);
        assert!(matches!(
            execute(&Sequential, &mut state.clone(), &old, &tip, next.clone()),
            Err(ExecuteError::Invalid(_))
        ));
        execute(&Sequential, &mut state, &new, &tip, next).expect("executes");
    }

    /// A passed upgrade with no handler halts its block, and the block
    /// executes once a handler is added.
    #[test]
    fn needs_the_upgrade_it_has_no_handler_for() {
        use seth_engine::EngineError;
        use seth_gov::abi::Token;
        use seth_gov::upgrade;
        let gov = TxKind::Call(seth_gov::gov::ADDRESS);
        let info = r#"{"binaries":{"linux/amd64":"https://example.com/seth?a=1&b=2"}}"#;
        let submit = gov_call(
            "submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))",
            &[
                Token::String("t"),
                Token::String("d"),
                Token::Uint(U256::ZERO),
                Token::Tuple(vec![
                    Token::String("v9.9"),
                    Token::Uint(U256::from(5)),
                    Token::String(info),
                ]),
            ],
        );
        let vote = gov_call(
            "vote(uint64,int32)",
            &[Token::Uint(U256::from(1)), Token::Uint(U256::from(1))],
        );
        let deposit = 10_000_000_000_000_000_000u64;
        let start = 1_700_000_000;
        let passed = start + 1 + 48 * 3_600;
        let block = |height: u64, timestamp, txs| Block {
            height,
            timestamp,
            time_nanos: timestamp * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs,
        };
        let network = governed(crate::governance::RELEASE_NAMES);
        let (mut state, mut tip) = (FlatState::new(), Tip::default());
        for block in [
            block(1, start, vec![legacy_transfer(0)]),
            block(
                2,
                start + 1,
                vec![
                    legacy(1, gov, 10_000_000, deposit, &submit),
                    legacy(2, gov, 10_000_000, 0, &vote),
                ],
            ),
            block(3, passed, vec![]),
            block(4, passed + 1, vec![]),
        ] {
            tip = execute(&Sequential, &mut state, &network, &tip, block)
                .expect("executes")
                .tip;
        }
        let halted = block(5, passed + 2, vec![]);
        let error = execute(&Sequential, &mut state, &network, &tip, halted.clone())
            .expect_err("needs the upgrade");
        let ExecuteError::Invalid(BlockError::Engine(EngineError::Hook(error))) = error else {
            panic!("expected a hook error, got {error:?}");
        };
        assert_eq!(
            error.downcast_ref::<upgrade::Halt>(),
            Some(&upgrade::Halt::Needed {
                plan: upgrade::Plan {
                    name: "v9.9".into(),
                    height: 5,
                    info: info.as_bytes().to_vec(),
                },
                block: 5,
            })
        );

        let ungoverned = Network::giga_testnet_0(GAS_LIMIT);
        plan(
            &Sequential,
            &state,
            &ungoverned,
            &tip,
            decode(&ungoverned, halted.clone()),
        )
        .expect("ungoverned");
        let upgraded = governed(&with_name("v9.9"));
        execute(&Sequential, &mut state, &upgraded, &tip, halted).expect("upgraded");
    }
}
