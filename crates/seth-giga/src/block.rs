//! Executes one giga-testnet-0 block the way sei-chain's EVM-only app does,
//! and computes the app hash its validators vote on.

use alloy_primitives::{hex, keccak256, U256};
use rayon::ThreadPool;
use seth_engine::{Engine, Natives, NoNatives};
use seth_executor::{
    decode_block_with, plan_decoded, AccountInfo, BlockError, BlockOutput, ChainSpec, DecodedTx,
    FlatState, Path, Pending, Planned, RowChange, SpecId, View,
};
use seth_gov::Governance;
use seth_state_layout::flat::{physical_key, Write};
use seth_types::BlockContext;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::apphash::{bud_hash, bud_payload, receipt_hash, AppHashData, Budlet, Hash, Receipt};
use crate::autobahn::{Alloc, Credited};
use crate::cursor::{
    cursor_value, legacy_hash, CHAIN_ID_KEY, CURSOR_KEY, CURSOR_STORE, GENESIS_ALLOC_KEY,
};
use crate::epochs::{EpochParams, EPOCH_KEY, EPOCH_STORE};

/// The minimum gas price giga-testnet-0 accepts, in wei.
pub const MIN_GAS_PRICE: u128 = 1_000_000_000;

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
                spec: SpecId::PRAGUE,
                min_gas_price: MIN_GAS_PRICE,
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
    let txs = txs.map_err(ExecuteError::Invalid)?;
    let context = BlockContext {
        number: block.height,
        timestamp: block.timestamp,
        gas_limit: network.gas_limit,
        chain_id: network.evm.chain_id,
        coinbase: [0; 20],
        base_fee: [0; 32],
        prevrandao: block.prevrandao,
        parent_hash: *parent_hash,
    };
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
    let planned = plan_decoded(
        engine,
        natives,
        state,
        &move |_| absent.clone(),
        &context,
        &txs,
        &network.evm,
    )
    .map_err(ExecuteError::Invalid)?;
    let (legacy, staged) = rayon::join(
        || {
            legacy_hash(
                parent_legacy,
                block.height,
                &block.hash,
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
            value: Some(
                cursor_value(block.height, &legacy, &block.hash, network.gas_limit).to_vec(),
            ),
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
            .map_err(|e| ExecuteError::Apply(BlockError::Internal(e.to_string())))?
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
        pending,
    })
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
        // An executed transaction pays at least its intrinsic gas, so only a
        // stale one uses none; it consumed no nonce and is not hashed.
        .filter(|r| r.gas_used != 0)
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
            gas_used: planned.gas_used,
            evm_lattice: seal.evm_lattice,
            writes: planned.writes,
        },
        state_hash: seal.state_hash,
        bud_hash: seal.bud_hash,
        receipt_hash: seal.receipt_hash,
        tip: seal.tip,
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
            gas_price: MIN_GAS_PRICE,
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

    /// Blocks run by sei-chain's EVM-only app (2d80ef6a7) with the default
    /// storage config, starting from InitChain at height 1: a transaction
    /// rejected for its header position, a create that writes storage and
    /// logs, a call that fails, and an empty block.
    #[test]
    fn matches_sei_chain() {
        let sender = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let expected = [
            (
                vec![legacy_transfer(1), legacy_transfer(0)],
                "3204180e53be46d2f532182af8d8aa1d7454cd1bc29f049ae5d33a77f1ee49ff",
                "2e776f57e089bee9aa6854535cb8308ea0744a3f3c763f3bf1c2504555e9834f",
                "dda30f05ab88306e4a0b5b5b666620a6cce6f6e617fc589243584aac30c488c0",
                "e4a6981aff8c7d40ba2c8233a68e0a979c5453c6dac467c9d130cb02cc7fcc34",
                "1b6b9aa647f2b68b97fc090edd20f0307cf1e6561bcd4309c46acd31af17f26b",
            ),
            (
                vec![legacy_transfer(1)],
                "ae6d772dfcb382f44946437082ddf6d0a41a70205ffd3c2523e83b5de3e7c635",
                "56684f92a3740de812b292f1ec605081f7ca9c6da970c737f580ac7bb17fd0fa",
                "86cddb1daa0b1bb033333f38d47f18e6a0bc5db36fbf0650a4eb2707c1ace17e",
                "8f34ebea4fb917984345ca55d053d21ce29a07a0f065f57a77b0d7587f78f84a",
                "37b7d87f594aa4a78bd02275f4d07d7170b9496b63d8fb26513ca6cd9fd6c2f2",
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
                "74fb35e1e96ac2ca667d46bf4ad1d57a785655c10e3cac2bbb38cf0cffae0141",
                "362a05097f884c865b09e8dc1cae6df5885b7d0ff7b472ddaa4a563b59cf7f49",
                "0adea1b70e27fd43005d5c57d3d581606c7a11fd98d3d4a8dac22fc5cf6be9fd",
                "4759d2b39d80cf88d2d21e1d80391ffdf06c19761a49a0e242e978e71bf6d285",
                "4642be57fec3fdb6a15e8d653806f16681cf1ea0c5d18030a681d7f0d87f8bfe",
            ),
            (
                vec![],
                "0063f70795ae102f1fbd6967e921f66733a666706090125a0b6aac37e9f49468",
                "ee75c07ab91b7e03439838f59993aa6740112163318164202583503917305689",
                "de0c1faa531cf684a671de7a6f51d8976cf273b06073513ca0b007492950000a",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "76280d6b5dc0dd1da03e7ccb6bac6a0e54d7e268659aafc36f2dc2ed441b1fda",
            ),
        ];
        check(&Network::giga_testnet_0(GAS_LIMIT), expected);
    }

    /// App hashes of blocks run by sei-chain's EVM-only app (2d80ef6a7) from
    /// InitChain at height 1, with an `evm_alloc` of 2^70 wei for the test
    /// signer and 7 wei for 0x…02: a transfer from the signer beside one from
    /// an account the alloc does not fund, another transfer, and an empty
    /// block.
    #[test]
    fn matches_sei_chain_with_an_alloc() {
        let signer = address!("1a642f0E3c3aF545E7AcBD38b07251B3990914F1");
        let other = address!("0000000000000000000000000000000000000002");
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        network.missing_account_balance = None;
        network.alloc = Some(Arc::new(Alloc {
            height: 1,
            balances: vec![(other, U256::from(7)), (signer, U256::from(1) << 70)],
        }));
        let expected = [
            (
                vec![legacy_transfer(0), legacy_transfer_from(2, 0)],
                "7423759140fb3a2d100c5d7343b9d33f712e514e51374f428caec7fa51e84afa",
                "cb48208e694c98e6399c391dd8eec5455a7d3c18cecca46ab3ec78cec4e8ae03",
                "b3f201449d40f473bb34ac44dd125bd5372f33a93eadb7a1ac3faecea3ef3c63",
                "2e667308f7c3a7063d7f8efe9865a153aa6b26fe365b1231400ee2390008c29b",
                "5b04f9e4557b1e9e47c6834422561b790dfdcaaf37e7c6b5fb5e02d50b4354e5",
            ),
            (
                vec![legacy_transfer(1)],
                "b811779286f7080ae94a076bb81e726ff01f69e488da932cf73be7428a69d72f",
                "c66195dad1e7b434968af7ee5a36a49b777c01e2faca019422e2b3008d092207",
                "29d81bb33e46cfbf80f4d15acb0a245ccd08f8fae65390c423a91e00118aa93c",
                "8f34ebea4fb917984345ca55d053d21ce29a07a0f065f57a77b0d7587f78f84a",
                "974e5a3930119aacbc4273ff73240f04c3e68fc8fe64741fb436c61d30e8c398",
            ),
            (
                vec![],
                "c5b1f7fe71f50dac084afb7e0128625da3a04aae33c740e26ccc222663be012d",
                "5a9b00950779d6c65884ad375fc7d1281139dc715d1fb0f0c82e953bd2002219",
                "1b81f1203e3250126227fe0c46ebf12e7adec04b8302f47a1283b8262bedaac6",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "3d949c07515f6bcde6e23669d75e94493c195fcf532f65ee4a842f1e789307e6",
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
                "7423759140fb3a2d100c5d7343b9d33f712e514e51374f428caec7fa51e84afa",
                "5ae88b7e5eed1a8725eb872577f27a95888b386fab4b10a56473832bd7ce5b4b",
                "5b60d8a7086bf43af663b658eb6634bda765b0852a857ea20d2400090f3e42fd",
                "2e667308f7c3a7063d7f8efe9865a153aa6b26fe365b1231400ee2390008c29b",
                "23a705e87f607b7b7f09a8aee576153c6adfbde3af82dbd07fa4a57fffd8e7a0",
            ),
            (
                vec![legacy_transfer(1)],
                "b811779286f7080ae94a076bb81e726ff01f69e488da932cf73be7428a69d72f",
                "de0d7693ec79da5cebed666226ca0b5b1e9bf27b91cbae8c6ce5cefa54dad525",
                "29d81bb33e46cfbf80f4d15acb0a245ccd08f8fae65390c423a91e00118aa93c",
                "8f34ebea4fb917984345ca55d053d21ce29a07a0f065f57a77b0d7587f78f84a",
                "a6d2131ad5189e073effbbd827132a9a2fd3a8c2b95cd6c8978df679d4195a59",
            ),
            (
                vec![],
                "c5b1f7fe71f50dac084afb7e0128625da3a04aae33c740e26ccc222663be012d",
                "93265b96edb13e9f85a1515bee124648bf99a5d710d9e7019c1efe0f98214cb4",
                "1b81f1203e3250126227fe0c46ebf12e7adec04b8302f47a1283b8262bedaac6",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "ae3abd48c39b0803f3734d908899390abbae029e7ea4974be83451b25762884d",
            ),
        ];
        check(&network, expected);
    }

    /// A block's transactions, and its legacy, state, BUD, receipt and app
    /// hashes.
    type Expected<'a> = (Vec<Vec<u8>>, &'a str, &'a str, &'a str, &'a str, &'a str);

    /// Empty blocks run by sei-chain's EVM-only app (1d3b80212) from
    /// InitChain at height 1, with two validators of weight 1 and epochs of
    /// 3 roads: roads 1, 3 and 6 write the epoch registry row.
    #[test]
    fn matches_sei_chain_with_the_epoch_registry() {
        let mut network = Network::giga_testnet_0(GAS_LIMIT);
        let weights = [
            hex!("e0e9f8e88a68d78726d9789517121a4c168a416a95baf6cfca951c725a86f96c"),
            hex!("d3bfb03c5ea8aa2884363bf4d68ebd5e38059b03b8a1519b0e0f5abb627e3bd2"),
        ]
        .map(|key| (key, 1));
        network.epochs = Some(Arc::new(EpochParams {
            first_road: 1,
            length: 3,
            weights: weights.to_vec(),
        }));
        check(
            &network,
            [
                (
                    Vec::new(),
                    "c33ecc148d847ed1c3fdddcb218772be21a6d682520d40e45ac9f6c4419985f9",
                    "4d00e29d1e036fbb72ceee604ff50ae0ac682b28c9d31e5ceb4db80c871b652c",
                    "212e28cef266362d973eac8911357d6aa698f0f445a8512d489c2917c81ed6f0",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "b3e69e5206249332eb27a75d0576850ac1e5488aff7be0c4f8e549d03da7c378",
                ),
                (
                    Vec::new(),
                    "66d58dc20d181101469c02d6b2d80b51a35de58ff6647120b1b2e8af3efdd1fe",
                    "bcb8cd2162d085be5b2791d23a22378043d2a96719d0543061d19642c9e048c4",
                    "a4974ea9979db2e67bc3cddcee84a4c602f06acfa641d114f8f8a2370871edf9",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "4458c111df8345f2765db5da5152f2b3d4519ec05a17ad52527b612b1bbbfc90",
                ),
                (
                    Vec::new(),
                    "e072fa82a984da694f4999d311ce5ebbb27f49d3a0b23ffb678c8ecc4eaab84e",
                    "adda21c8f486eabc9db9a22471c66dfdd35e6a163d3bdb8bb4d1679d8002245c",
                    "cf7242759bb1c905300f3474fd29fbebc3e523e779931e8e0036a52c273f0018",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "3b180640d4dcfac2ad18602fc47f2cedd2fabb2c67aea6fa065d4417526bd8ae",
                ),
                (
                    Vec::new(),
                    "c85f2cfe2ddc5640733055e7b6e88800ef1434152dc437e218a3edd6565ed404",
                    "f63a4443653b28db939f3d8dfbbf0e923b4153d90a3fe389193a2a275997bf0a",
                    "8b0e58cb3a2c75a485a0b1fb70b31eba6dcc466b9b2d146702a459a3cb8104ec",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "43431997a36bb4b73c32f9bf5538ecdfeac48b81adf1e4df841a855f7584d5de",
                ),
                (
                    Vec::new(),
                    "682cc0da940370929fc9efc9273c70a29711e2f1b90669e9927d2669417e4a85",
                    "71481ca7546099ab1659637606391a4e0fdcd6cd2a4cc777babac37c6ccbb729",
                    "76495df7661fb42edd8f9998de4bf803ccd3c40dbeaa1a0e59712d5f721096ca",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "67317568b9164bd285dd42cc6bbdad9da4bcf489b8e811e18a67d0358ad29b28",
                ),
                (
                    Vec::new(),
                    "ab6375566d5289b04718be4b2a7d8eabff9f90be3fa8ac472b5ba3a80dc6572a",
                    "1a57e5c5ea74793a287aefb3e530d9f7118d70d1e40980c142ba2f50d08b7156",
                    "8c35b02f5276ddb23b1dd8839beffc0c6f741fd4385babe60180fabed85053b9",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "4c0b21c14dd0602f15092f19d234964b5c7a433ff7a1164d1397ee297dea87f4",
                ),
                (
                    Vec::new(),
                    "5b4d3b7d48ed954490c58d4a3dec6ef5c90df4f54bd65d34a650ea4b7a1b3cc3",
                    "57d3731b450f51e3284370d6876691799b983e4a2ebc3c1b3fc4c8ae6104fd4a",
                    "49d19dfae8a0606c0fd0647f62b0a74b62d7a7933a00dc5f8cccf7e7acd339d6",
                    "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                    "4befe06be638b5a6dd243bd1427dca25a741847237fefab7afd1038837a5a4af",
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
