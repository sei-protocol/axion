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
use seth_ordering::{order, TxMeta};
use seth_state_layout::flat::{physical_key, value_header, Write};
use seth_types::BlockContext;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::apphash::{bud_hash, bud_payload, receipt_hash, AppHashData, Budlet, Hash, Receipt};
use crate::autobahn::{Alloc, Credited};
use crate::base_fee::{Rules, FEE_COLLECTOR};
use crate::cursor::{
    cursor_base_fees, cursor_value, legacy_hash, CHAIN_ID_KEY, CURSOR_KEY, CURSOR_STORE,
    GENESIS_ALLOC_KEY,
};
use crate::epochs::{EpochParams, EPOCH_KEY, EPOCH_STORE};

/// The balance an account with no state reads as on giga-testnet-0.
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
    /// The chain ID the app hash commits to, which the live network leaves at 0.
    pub app_chain_id: u64,
    /// The genesis consensus max gas, which every block executes at.
    pub gas_limit: u64,
    /// The contracts a network with `evm_governance` runs.
    pub governance: Option<Arc<Governance>>,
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
            app_chain_id: 0,
            gas_limit,
            governance: None,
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
    /// [`prevrandao`] of the block's time.
    pub prevrandao: Hash,
    pub hash: Hash,
    pub txs: Vec<Vec<u8>>,
}

/// `PREVRANDAO` of a block at `nanos` past Unix second `seconds`: Keccak-256
/// of the time in Unix nanoseconds as 8 big-endian bytes.
pub fn prevrandao(seconds: u64, nanos: u32) -> Hash {
    let time = seconds
        .wrapping_mul(1_000_000_000)
        .wrapping_add(nanos.into());
    keccak256(time.to_be_bytes()).0
}

#[derive(Debug, Clone)]
pub struct Executed {
    pub output: BlockOutput,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    pub tip: Tip,
    /// The base fee schedule the block's cursor row holds: its own base fee,
    /// then those of the blocks after it.
    pub base_fees: Vec<U256>,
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
        gas_limit: network.gas_limit,
        chain_id: network.evm.chain_id,
        coinbase: FEE_COLLECTOR,
        base_fee: base_fee.to_be_bytes(),
        prevrandao: block.prevrandao,
        parent_hash: *parent_hash,
    };
    let order = canonical_order(&txs, base_fee, state)?;
    arrange(&mut txs, &order);
    let absent = network
        .missing_account_balance
        .map(AccountInfo::from_balance);
    let credited;
    let natives = match &network.alloc {
        Some(alloc) if alloc.height == block.height => {
            credited = Credited {
                alloc,
                natives: network.natives(),
            };
            &credited as &dyn Natives
        }
        _ => network.natives(),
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
            .row_on(state, block.height)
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
    })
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

/// The positions of `txs` in SIP-6 canonical order at `base_fee` on the
/// parent state `state`. A transaction whose fee cap is below `base_fee` is
/// left out.
fn canonical_order(
    txs: &[DecodedTx],
    base_fee: U256,
    state: View<'_>,
) -> Result<Vec<usize>, ExecuteError> {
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
    let app_hash = AppHashData {
        chain_id: network.app_chain_id,
        height: plan.height,
        block_hash: plan.hash,
        state_hash,
        bud_hash,
        receipt_hash,
        previous: tip.app_hash,
    }
    .hash();
    Ok(Seal {
        evm_lattice,
        state_hash,
        bud_hash,
        receipt_hash,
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
        },
        state_hash: seal.state_hash,
        bud_hash: seal.bud_hash,
        receipt_hash: seal.receipt_hash,
        tip: seal.tip,
        base_fees,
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

/// A stage's result and how long it took.
pub type Timed<T> = (Result<T, ExecuteError>, Duration);

/// Seals a [`plan`] made on `state` and `tip` on `sealer` while `next`
/// executes on the state the plan leaves, so the next block's execution does
/// not wait for this one's hashes. Also returns how long each of the two took.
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
    let next = sealer.in_place_scope(|scope| {
        scope.spawn(|_| {
            let started = Instant::now();
            let seal = seal(state, network, tip, plan);
            sealed = Some((seal, started.elapsed()));
        });
        let started = Instant::now();
        (
            plan_next(engine, state, network, plan, next),
            started.elapsed(),
        )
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
    use seth_blockstm::BlockStm;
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
            prevrandao: [0; 32],
            hash: keccak256(preimage).0,
            txs,
        }
    }

    /// Hashes of blocks as Seth runs them, with the default storage config
    /// and epochs of 1000 roads, starting from InitChain at height 1: two
    /// transfers in reverse nonce order, a transfer whose nonce is stale, a
    /// create that writes storage and logs, a call that fails, and an empty
    /// block. The parity harness matches their receipts and post-state with
    /// sei-chain's EVM-only app at e57194e36.
    #[test]
    fn matches_sei_chain() {
        let sender = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let expected = [
            (
                vec![legacy_transfer(1), legacy_transfer(0)],
                "0534971fa53951dac97f179d080cc23423a5c7b942d644b96fd38816412d571d",
                "bf57349b4d57ed4b94e85da8cb5b4904523a3c7bdf676462568b457e496d5cb9",
                "7c7455a7b3139b8604062066b787d0abed088d6296f426cb7305a0aff2363c45",
                "98fe31af5bc26cdc5cf956e60873a359fd8e32e7d1de64d299b6399f4653f100",
                "d2a597cca15636e2fa73712c137d7d14cf4a4cae757b8947946f713acaaec697",
            ),
            (
                vec![legacy_transfer(1)],
                "09ad224670fd93bce934782083b708301443532ccf39f72b1b2e539655e228e3",
                "a99f64eb41d99e21bb2ef66b3ba46635702bd2b1ec88390d25d47090a11daf72",
                "1bb615f91d2bafdc2e9a2787079597c85b1ed2bf6a5998cf70302e1514cfc4b8",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "947efc8362e13cc2445f7e4850ea700b1b97b7ae7d6e1d3a38f6132177f401dd",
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
                "72abfa8a05965af672fa717ccd36b15062bb5169136b1cd5f0c8ea0ba6a1643b",
                "3ceba47d1d78e8acf860912faec272570c4bbbd72700e10500a6f64354ef267c",
                "f7a644c2c42c4295bf8c5f5de039c690e6b24131f37cc1d04fde620c6920b76f",
                "4759d2b39d80cf88d2d21e1d80391ffdf06c19761a49a0e242e978e71bf6d285",
                "8cd3a6fbd222a28f05ab45a933d8c54546504e142e182689747a98f0b9f63e52",
            ),
            (
                vec![],
                "7e10e8b6b8da14e5ebc9ad3cb744ae0087568c5247ea9819043aba2fda6f9f0d",
                "ebe59380ff7b29d2706a4a339ee758945592aba0e11a8a67db561677c13bc003",
                "5ef45a265c1de09bd9fe9fb26f795c4dd87f31e25fed3f51ab9e14b9f84c91b6",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "23d224679cddcfdca455cfecc287c887fc6bc63bef6eba64d649dbeea29cc32d",
            ),
        ];
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.epochs = two_validator_epochs(1_000);
        check(&network, expected);
    }

    /// Hashes of blocks as Seth runs them, whose receipts and post-state the
    /// parity harness matches with sei-chain's EVM-only app at e57194e36, from
    /// InitChain at height 1, with epochs of 1000 roads and an `evm_alloc` of 2^70 wei for the test
    /// signer and 7 wei for 0x…02: a transfer from the signer beside one from
    /// an account the alloc does not fund, another transfer, and an empty
    /// block.
    #[test]
    fn matches_sei_chain_with_an_alloc() {
        let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let other = address!("0000000000000000000000000000000000000002");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.epochs = two_validator_epochs(1_000);
        network.missing_account_balance = None;
        network.alloc = Some(Arc::new(Alloc {
            height: 1,
            balances: vec![(other, U256::from(7)), (signer, U256::from(1) << 70)],
        }));
        let expected = [
            (
                vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
                "1c156f3016a6c8cbbb5538bec89da89c6cf9fb3c8030b2be193ee222b41d72d5",
                "18c03781f91307ea2cc4dd4ba480fccdea58375cc9a421ae5b392793d2da46fd",
                "ab4361bb660a791471300ceed3f6d5beef30581f029e6f72d0df8938ab7e772e",
                "47c4da701a21b957517bb4e8f8bb7bb52c9704f4bac18049b13068b53a4e98c2",
                "5cf34c49fa5f90ebb9923fead880682161203a6031dc8da28793c249360417ed",
            ),
            (
                vec![legacy_transfer(1)],
                "4ea66f2a87de52264e7d0d4fbcfe2961e0ac4858dea7e7227336e65b26b2b493",
                "d23f5989b5c113f2e656cfda8f6d42427fde9d955dcb3cc032736125f58ec5e8",
                "ce0dce075b383419f0b8e80bb24c7a620fd57be47e6053ac9d15734a55c5cefd",
                "6b8f755effc1b6e8bdc867b5d1322522b8221fc7bdf75712e60b9a8b750701bc",
                "0742bd9e2a54c277784bbdf5d6c7cb24fbfb56cb8ef5fc6eab426241c83fede0",
            ),
            (
                vec![],
                "bd2f76c289ffd25347a5b03c7ae839bcda20ca0164df081e0730ebdcf708fa80",
                "44b1a9b319612b59bc748aa7d75d1b7a9c7193cd46e28b84d84aa19eab2396fc",
                "ab2aaf3c84b6ea94cc09dc13e81cf780e397304dc1f78866303d2ef9acae91e6",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "2953edac8a243d4fa8366c21dd5a2b40019dec27d2d4232c3f8c01e92cdaf748",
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
        network.epochs = two_validator_epochs(1_000);
        network.missing_account_balance = None;
        network.alloc = Some(Arc::new(Alloc {
            height: 1,
            balances: vec![
                (other, U256::from(7)),
                (unfunded, U256::ZERO),
                (signer, U256::from(1) << 70),
            ],
        }));
        let expected = [
            (
                vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
                "1c156f3016a6c8cbbb5538bec89da89c6cf9fb3c8030b2be193ee222b41d72d5",
                "45b3a0f093671101522c76e606a2b65363d480c229b43eaaec1c204e12cba17d",
                "d09f4298fb8d6645602239ce080aba3d1287aea74fb127cec185fadec171a672",
                "47c4da701a21b957517bb4e8f8bb7bb52c9704f4bac18049b13068b53a4e98c2",
                "916588dcd27a5161496a1904d3e5bc4933507f9a6871b43b14420d9157816640",
            ),
            (
                vec![legacy_transfer(1)],
                "4ea66f2a87de52264e7d0d4fbcfe2961e0ac4858dea7e7227336e65b26b2b493",
                "5efbbc3bcef329c93c395ed14d2b4bfaab33eeced6dd3192a580682107342b2b",
                "ce0dce075b383419f0b8e80bb24c7a620fd57be47e6053ac9d15734a55c5cefd",
                "6b8f755effc1b6e8bdc867b5d1322522b8221fc7bdf75712e60b9a8b750701bc",
                "21368d43788cc9da30550cf760156334b3d779fd1f51accf60dba1b401fcd99a",
            ),
            (
                vec![],
                "bd2f76c289ffd25347a5b03c7ae839bcda20ca0164df081e0730ebdcf708fa80",
                "e8ba693f8a5df8f9b57583b8e3e37f48230e7ff62829629b4b555acee2b147fa",
                "ab2aaf3c84b6ea94cc09dc13e81cf780e397304dc1f78866303d2ef9acae91e6",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "f4926b2e608bb72e1e51ad013d08e7bdca31e266613bc7fc8a967baed65df511",
            ),
        ];
        check(&network, expected);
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

    /// Empty blocks run by sei-chain's EVM-only app (9fbee8c5d) from
    /// InitChain at height 1, with two validators of weight 1 and epochs of
    /// 3 roads: roads 1, 3 and 6 write the epoch registry row.
    #[test]
    fn matches_sei_chain_with_the_epoch_registry() {
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.epochs = two_validator_epochs(3);
        check(
            &network,
            [
                (
                    Vec::new(),
                    "a1e3054e9365d27845543e9e9f89f98eb6b259c82b0807bedf8407a3e01582ac",
                    "dc31019523e0cda586c9cd1ec777d028ae9c321f43b3b0a1163f922d240b8186",
                    "d7cff00902cab5221eec3ae1b4cc7938e36ad04045796a914ac066243724b64d",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "047062d9d7b9c8f2339d64d8c34a9aa1df8e11ba926706ffeabcf489aa7b9d90",
                ),
                (
                    Vec::new(),
                    "e77849839d7fea2f81009b8628fa4f1769b4bbe917b9018aba6fc90181a95282",
                    "cba49ddb4fbf00451ff9337f278c48a74e0dd9b3407612b34e62b85154c67a8e",
                    "7990e742488242db0e67db06852c6e7966e375619c272aeafbd34d2fb943eb42",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "e982c8d84c6064743c4cbdf09a7d4b71114c3dc36e2b5d56b637d33002514bef",
                ),
                (
                    Vec::new(),
                    "b6fedb318feec9475c2d83eb09024e75201f05b342ec41b1f7a940795a88f5b2",
                    "2562752d81316b86aa6249dddba8c8abe2d73712784a93de5e315139503ee6cb",
                    "d49142b61f805ec42e40e53f716e16ca3f8038a4a18c943ed376f8887b7c537e",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "6a3e297ef02cfa8faeb81b242e111375686aa2073d33a2396ae458b1802127e1",
                ),
                (
                    Vec::new(),
                    "7cd025b3df4ceb993dcc44eb6b987f07b95d5c692cae716aed8a8c3ab6d45fcf",
                    "a36d6051aea82e68ed1c3147ea437abb270a9c24e1e721c92a95e8bcc5b2c2c6",
                    "16d00795b0b6c5f7d0aed96eeaf9774e949f8283149068ebd82803f1cc2f860a",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "eaa79cf81849310a9fbe28cafbb0ed2cc00ab59da985da282655e2614694a446",
                ),
                (
                    Vec::new(),
                    "05cda2bfadd4a08d3b0843c8d4e344401ef88324dcd2f17642e446ff3ae7a69a",
                    "e249e2324f3d9a6d2195f3bf00b6f871ad1ed461e083df05ff25b2be22242ec5",
                    "9e650c2ee1ca36fb3a5198dcbd31373578d32d094afe0ef1dadc428178925608",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "2e7ffc7ee9fb2d25dab6536a042dc8e8895eb898c5c9ff150dca428031062b85",
                ),
                (
                    Vec::new(),
                    "6ea66d1f2729e7239e714bfc93dec383747acef531a26259609f44c38c72343e",
                    "48d1cead342c4ccbb71c4a59b688fb94defbce7f7fb81414f597f4a03a7d1f30",
                    "fdb2980f59fb5b508b4679668a30c9df3f58a87f065b4b5b1a166bd97c1c7350",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "ba9cec39b9fdc864573493530acacfdab31dee72128f68380650a88dfcd73032",
                ),
                (
                    Vec::new(),
                    "07cc9f018f10acbe2c978b9df7e8b90d3bd2782d9347c5dd3dc55d91697f4219",
                    "aa1c886743d06bd59a1f7d59c95cb0379e85da0d1c662933d211bb4eee3c8988",
                    "bf6dcb867c6b2ff84704e1fd0a0288d74d0514221a284c2559ed8358e63111ac",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "66dce54d550a4a3fa7c65fd72c735a0e0de6d11b2f8a9785789ae0e4e096d7b6",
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
        for (name, engine) in [
            ("sequential", &Sequential as &dyn Engine),
            ("block-stm", &block_stm),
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
                let ((sealed, _), (next, _)) =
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
                    legacy(1, gov, 1_000_000, deposit, &submit),
                    legacy(2, gov, 1_000_000, 0, &vote),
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
                    legacy(1, gov, 1_000_000, deposit, &submit),
                    legacy(2, gov, 1_000_000, 0, &vote),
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
                    legacy(1, gov, 1_000_000, deposit, &submit),
                    legacy(2, gov, 1_000_000, 0, &vote),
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
