//! Executes one giga-testnet-0 block the way sei-chain's EVM-only app does,
//! and computes the app hash its validators vote on.

use alloy_primitives::{hex, keccak256, Address, B256, U256};
use rayon::ThreadPool;
use seth_engine::{Engine, Env};
use seth_engine::{Natives, NoNatives};
use seth_executor::{
    decode_block, plan_decoded, AccountInfo, BlockError, BlockOutput, ChainSpec, DecodedTx,
    FlatState, Pending, Planned, RowChange, SpecId, View,
};
use seth_gov::Governance;
use seth_state_layout::flat::{physical_key, Write};
use seth_types::BlockContext;
use std::sync::Arc;

use crate::apphash::{bud_hash, bud_payload, receipt_hash, AppHashData, Budlet, Hash, Receipt};
use crate::cursor::{cursor_value, legacy_hash, CURSOR_KEY, CURSOR_STORE};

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
    /// The balance an account with no state reads as.
    pub missing_account_balance: U256,
    /// The chain ID the app hash commits to, which the live network leaves at 0.
    pub app_chain_id: u64,
    /// The genesis consensus max gas, which every block executes at.
    pub gas_limit: u64,
    /// The contracts a network with `evm_governance` runs.
    pub governance: Option<Arc<Governance>>,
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
            missing_account_balance: missing_account_balance(),
            app_chain_id: 0,
            gas_limit,
            governance: None,
        }
    }
}

/// The upgrade plan `network` halts block `height` for over `state` because
/// this binary has no handler for it, if any.
pub fn needed_upgrade(
    state: &FlatState,
    network: &Network,
    height: u64,
) -> Option<seth_gov::upgrade::Plan> {
    let env = Env {
        chain_id: network.evm.chain_id,
        spec: network.evm.spec,
        number: height,
        timestamp: 0,
        gas_limit: network.gas_limit,
        coinbase: Address::ZERO,
        base_fee: 0,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
    };
    crate::governance::needed_upgrade(network.governance.as_deref()?, state, &env)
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
    pub hash: Hash,
    pub txs: Vec<Vec<u8>>,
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
    let txs = decode_block(&block.txs, &network.evm);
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
        prevrandao: keccak256(block.timestamp.to_be_bytes()).0,
        parent_hash: *parent_hash,
    };
    let funded = AccountInfo::from_balance(network.missing_account_balance);
    let planned = plan_decoded(
        engine,
        network.natives(),
        state,
        &move |_| Some(funded.clone()),
        &context,
        &txs,
        &network.evm,
    )
    .map_err(ExecuteError::Invalid)?;
    let legacy = legacy_hash(
        parent_legacy,
        block.height,
        &block.hash,
        planned.gas_used,
        &planned.writes,
    );
    let cursor = Write {
        key: CURSOR_KEY.to_vec(),
        value: Some(cursor_value(block.height, &legacy, &block.hash, network.gas_limit).to_vec()),
    };
    let pending = state
        .stage(
            block.height,
            &[("evm", &planned.writes), (CURSOR_STORE, &[cursor])],
        )
        .map_err(|e| ExecuteError::Apply(BlockError::Internal(e)))?;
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
    // The EVM lattice is the state's without the cursor row.
    let cursor = physical_key(CURSOR_STORE, CURSOR_KEY).1;
    let changes = plan.pending.changes();
    if let Ok(at) = changes.binary_search_by(|(key, _, _)| key.as_slice().cmp(&cursor)) {
        let (_, old, new) = &changes[at];
        let new = new.as_ref().map(|(_, value)| value.as_slice());
        let old = old.as_ref().map(|(_, value)| value.as_slice());
        lattice.update(&cursor, new, old);
    }
    let evm_lattice = lattice.checksum();
    let bud_hash = budlets_hash(changes).map_err(ExecuteError::Apply)?;
    let receipts: Vec<Receipt> = plan
        .planned
        .receipts
        .iter()
        // An executed transaction pays at least its intrinsic gas, so only a
        // rejected one uses none; it consumed no nonce and has no receipt.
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

/// Seals a [`plan`] made on `state` and `tip` on `sealer` while `next`
/// executes on the state the plan leaves, so the next block's execution does
/// not wait for this one's hashes.
pub fn seal_and_plan(
    engine: &dyn Engine,
    sealer: &ThreadPool,
    state: &FlatState,
    network: &Network,
    tip: &Tip,
    plan: &Plan,
    next: Decoded,
) -> (Result<Seal, ExecuteError>, Result<Plan, ExecuteError>) {
    let mut sealed = None;
    let next = sealer.in_place_scope(|scope| {
        scope.spawn(|_| sealed = Some(seal(state, network, tip, plan)));
        plan_next(engine, state, network, plan, next)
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
    use alloy_primitives::{address, Signature, TxKind};
    use k256::ecdsa::SigningKey;
    use seth_blockstm::BlockStm;
    use seth_engine::{Engine, Sequential};

    const GAS_LIMIT: u64 = 30_000_000;

    fn sign<T: SignableTransaction<Signature>>(tx: &T) -> Signature {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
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
        let tx = TxLegacy {
            chain_id: Some(713_715),
            nonce,
            gas_price: MIN_GAS_PRICE,
            gas_limit,
            to,
            value: U256::from(value),
            input: hex::decode(input).expect("input").into(),
        };
        let signature = sign(&tx);
        let mut raw = Vec::new();
        TxEnvelope::Legacy(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }

    /// The test transfer of sei-chain's EVM-only app tests.
    fn legacy_transfer(nonce: u64) -> Vec<u8> {
        let to = address!("1000000000000000000000000000000000000001");
        legacy(nonce, TxKind::Call(to), 21_000, 1, "")
    }

    /// Blocks run by sei-chain's EVM-only app (c03430f14) with the default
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
                "a5bde9e17351f2da3313e72d55af9b2cf7e6068195a22089715251aa02d74410",
                "4aaf54453df1156bb2b6fdbdffe874d15e683a81e4be3b36b4da55c90f2fe7b8",
                "e4a6981aff8c7d40ba2c8233a68e0a979c5453c6dac467c9d130cb02cc7fcc34",
                "f5126d5cd677b42258829f41341446200b0aeba3054f198d36d45b798783848c",
            ),
            (
                vec![legacy_transfer(1)],
                "ae6d772dfcb382f44946437082ddf6d0a41a70205ffd3c2523e83b5de3e7c635",
                "bcaf46c89931435a419cf396ab282d721ba7aaed5682ae31943b98b2ce1f8130",
                "c0caa74664e5b5bff2f9bfc54097a05b4b3d2eef3c74cdac534866295b8dcea2",
                "8f34ebea4fb917984345ca55d053d21ce29a07a0f065f57a77b0d7587f78f84a",
                "da322c7342ce9ef06dc8b04458f69fe6c421dd7ecd2e43ebbce5ceafffbb8214",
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
                "39a79af61d2b3d0919c018aee57dd0fd808eb7958ad963633a90e2b076e8f089",
                "6b728ffe1878f1b3cafde957305bd416e3690cb4691b80ae3466a972ece0b288",
                "4759d2b39d80cf88d2d21e1d80391ffdf06c19761a49a0e242e978e71bf6d285",
                "81866f243759bccdda8284001dd933793b4ae4f5c217a0233696e1060977cfdd",
            ),
            (
                vec![],
                "0063f70795ae102f1fbd6967e921f66733a666706090125a0b6aac37e9f49468",
                "d79305fc617ef84d4562a4471c8e7aa5efc3f8fe0c56367c5e7809fdbbb37402",
                "392c5cdd67c036f0280c71eeab474fecfee48839a6f61604ca09b4aaf21950d0",
                "b76c94e23577845473017e9ffd350313a3a8fe4e63fd7ac0a869ae9ff2f9129b",
                "801b5d7181036af752ca1978cb8a8c360621cdad18ec39c7e0bd71c5a1e98ca3",
            ),
        ];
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
                let mut preimage = b"block-".to_vec();
                preimage.extend_from_slice(&height.to_be_bytes());
                let block = Block {
                    height,
                    timestamp: 1_700_000_000 + height,
                    hash: keccak256(preimage).0,
                    txs,
                };
                let out = execute(
                    engine,
                    &mut state,
                    &Network::giga_testnet_0(GAS_LIMIT),
                    &tip,
                    block,
                )
                .expect("block");
                assert_eq!(
                    hex::encode(out.tip.legacy_hash),
                    legacy,
                    "legacy hash {height} on {name}"
                );
                assert_eq!(
                    hex::encode(out.state_hash),
                    state_hash,
                    "state hash {height} on {name}"
                );
                assert_eq!(
                    hex::encode(out.bud_hash),
                    bud,
                    "BUD hash {height} on {name}"
                );
                assert_eq!(
                    hex::encode(out.receipt_hash),
                    receipts,
                    "receipt hash {height} on {name}"
                );
                assert_eq!(
                    hex::encode(out.tip.app_hash),
                    app,
                    "app hash {height} on {name}"
                );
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
                let (sealed, next) =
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
    fn with_name(name: &str) -> &'static str {
        Box::leak(format!("{}\n{name}\n", crate::governance::RELEASE_NAMES).into_boxed_str())
    }

    /// A network whose one voter signs [`legacy`]'s transactions, knowing
    /// the upgrades in `release_names`.
    fn governed(release_names: &'static str) -> Network {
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

        let new = governed(with_name("v9.9"));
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
        use seth_gov::abi::Token;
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
            assert_eq!(needed_upgrade(&state, &network, block.height), None);
            tip = execute(&Sequential, &mut state, &network, &tip, block)
                .expect("executes")
                .tip;
        }
        let halted = block(5, passed + 2, vec![]);
        assert!(matches!(
            execute(&Sequential, &mut state, &network, &tip, halted.clone()),
            Err(ExecuteError::Invalid(_))
        ));
        let needed = needed_upgrade(&state, &network, 5).expect("needed");
        assert_eq!((needed.name.as_str(), needed.height), ("v9.9", 5));
        assert_eq!(needed.info, info.as_bytes());
        assert_eq!(
            needed_upgrade(&state, &Network::giga_testnet_0(GAS_LIMIT), 5),
            None
        );

        let upgraded = governed(with_name("v9.9"));
        assert_eq!(needed_upgrade(&state, &upgraded, 5), None);
        execute(&Sequential, &mut state, &upgraded, &tip, halted).expect("upgraded");
    }
}
