//! Settle funded bundle fees once, before executing the road. The native
//! journal combines the transfers with any later writes to the same accounts.

use std::collections::BTreeMap;

use alloy_primitives::{Address, U256};
use axion_engine::{BlockFees, Env, HookError, NativeCall, NativeOutcome, NativeState, Natives};
use axion_executor::View;
use axion_state_layout::flat::Write;

use super::{internal, ExecuteError};

#[derive(Default)]
pub(super) struct Road {
    pub changes: Vec<Write>,
    pub fees: BTreeMap<[u8; 20], u128>,
    #[cfg(feature = "pq")]
    pub first_tx: usize,
}

pub(super) struct Charge<'a> {
    inner: &'a dyn Natives,
    fees: &'a BTreeMap<[u8; 20], u128>,
}

impl<'a> Charge<'a> {
    pub(super) fn new(
        inner: &'a dyn Natives,
        state: View<'_>,
        fees: &'a BTreeMap<[u8; 20], u128>,
    ) -> Result<Self, ExecuteError> {
        // Check the exact parent view, including a pipelined predecessor.
        // In particular, a testnet's synthetic balance for absent accounts
        // cannot fund a bundle. The decoder already excluded unpaid bundles.
        for (payer, &amount) in fees {
            let balance = state.balance(payer).map_err(|e| internal(e.to_string()))?;
            if balance < U256::from(amount) {
                return Err(internal("Sedna fees exceed the funded balance".into()));
            }
        }
        Ok(Self { inner, fees })
    }
}

impl Natives for Charge<'_> {
    fn addresses(&self) -> &[Address] {
        self.inner.addresses()
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        self.inner.required_gas(address, input)
    }

    fn max_input(&self, address: Address) -> usize {
        self.inner.max_input(address)
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        self.inner.run(call, state)
    }

    fn set_up(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.set_up(env, state)?;
        let mut total = U256::ZERO;
        for (&payer, &amount) in self.fees {
            let amount = U256::from(amount);
            if !state.sub_balance(Address::from(payer), amount) {
                return Err("Sedna fee debit failed".into());
            }
            total = total
                .checked_add(amount)
                .ok_or("Sedna fee total overflow")?;
        }
        state.add_balance(env.coinbase, total);
        Ok(())
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.begin_block(env, state)
    }

    fn needs_tip_total(&self) -> bool {
        self.inner.needs_tip_total()
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
    ) -> Result<(), HookError> {
        self.inner.end_block(env, state, fees)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{
        commit, decode, plan, plan_next, Block, Decoded, FlatState, Network, Tip, FEE_COLLECTOR,
    };
    use axion_engine::Sequential;
    use axion_state_layout::balance_key;

    const A: [u8; 20] = [11; 20];
    const B: [u8; 20] = [22; 20];

    fn charge(network: &Network, height: u64, fees: BTreeMap<[u8; 20], u128>) -> Decoded {
        let block = Block {
            height,
            timestamp: height,
            time_nanos: height * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs: vec![],
        };
        decode(network, block).with_sedna(network, &|_| None, vec![], std::iter::empty(), fees)
    }

    #[cfg(feature = "pq")]
    #[test]
    fn active_registry_survives_sedna_activation() {
        use axion_state_layout::{registry, storage_key};

        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        let mut state = FlatState::new();
        let slot = U256::from(registry::MAX_AUTH_BYTES).to_be_bytes();
        let param = Write {
            key: storage_key(&registry::REGISTRY.into_array(), &slot).to_vec(),
            value: Some(U256::from(1_000_000).to_be_bytes::<32>().to_vec()),
        };
        state.apply(0, &[param]).unwrap();
        assert!(network.pq_active(state.view(), 1).unwrap());
        network.check_sedna_state(&state, 1).unwrap();

        let tip = Tip::default();
        let road = charge(&network, 1, BTreeMap::new());
        let planned = plan(&Sequential, &state, &network, &tip, road).unwrap();
        commit(&mut state, &network, &tip, planned).unwrap();
        network.check_sedna_state(&state, 2).unwrap();
        assert!(network.pq_active(state.view(), 2).unwrap());
    }

    #[test]
    fn recovery_rejects_older_sedna_checkpoints_even_at_the_same_height() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        let height = 1u64.to_be_bytes();
        for (prefix, compatible) in [
            (b"".as_slice(), false),
            (b"sedna-height-v2".as_slice(), false),
            (b"sedna-height-v3".as_slice(), false),
            (b"sedna-height-v4".as_slice(), true),
        ] {
            let mut state = FlatState::new();
            state
                .apply_store(
                    crate::block::SEDNA_STORE,
                    1,
                    &[Write {
                        key: crate::block::SEDNA_ACTIVATION.to_vec(),
                        value: Some([prefix, &height].concat()),
                    }],
                )
                .unwrap();
            assert_eq!(network.check_sedna_state(&state, 2).is_ok(), compatible);
        }
    }

    #[test]
    fn bundle_only_roads_settle_once_on_the_correct_parent() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        network.missing_account_balance = None;
        let mut state = FlatState::new();
        let genesis = [(A, 40), (B, 30), (FEE_COLLECTOR, 10)].map(|(payer, balance)| Write {
            key: balance_key(&payer).to_vec(),
            value: Some(U256::from(balance).to_be_bytes::<32>().to_vec()),
        });
        state.apply(0, &genesis).unwrap();
        let tip = Tip::default();
        let first = plan(
            &Sequential,
            &state,
            &network,
            &tip,
            charge(&network, 1, BTreeMap::from([(A, 15), (B, 30)])),
        )
        .unwrap();
        // A stale balance would authorize spending 26 of A's remaining 25.
        assert!(plan_next(
            &Sequential,
            &state,
            &network,
            &first,
            charge(&network, 2, BTreeMap::from([(A, 26)]))
        )
        .is_err());
        let second = plan_next(
            &Sequential,
            &state,
            &network,
            &first,
            charge(&network, 2, BTreeMap::from([(A, 25)])),
        )
        .unwrap();
        assert_eq!(state.balance(&A).unwrap(), U256::from(40));
        let applied = commit(&mut state, &network, &tip, first).unwrap();
        assert!(applied.output.receipts.is_empty());
        assert_eq!(applied.output.gas_used, 0);
        assert_eq!(state.balance(&A).unwrap(), U256::from(25));
        assert_eq!(state.balance(&B).unwrap(), U256::ZERO);
        assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::from(55));
        commit(&mut state, &network, &applied.tip, second).unwrap();
        assert_eq!(state.balance(&A).unwrap(), U256::ZERO);
        assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::from(80));
    }

    #[test]
    fn sealing_excludes_only_this_roads_sedna_changes_from_the_evm_lattice() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[Write {
                    key: balance_key(&A).to_vec(),
                    value: Some(U256::from(100).to_be_bytes::<32>().to_vec()),
                }],
            )
            .unwrap();
        let row = |index: u8, value: Option<u8>| Write {
            key: [b"tx/".as_slice(), &[index; 32]].concat(),
            value: value.map(|byte| vec![byte]),
        };
        let mut first = charge(&network, 1, BTreeMap::new());
        first.sedna.as_mut().unwrap().changes = vec![row(0, Some(1)), row(1, Some(2))];
        let tip = Tip::default();
        let initial = plan(&Sequential, &state, &network, &tip, first).unwrap();
        let tip = commit(&mut state, &network, &tip, initial).unwrap().tip;

        // Seal the same fee debit without new Sedna rows, then apply those
        // rows independently to obtain the reference full-state checksum.
        let second = || charge(&network, 2, BTreeMap::from([(A, 25)]));
        let mut reference = state.clone();
        let plain = plan(&Sequential, &reference, &network, &tip, second()).unwrap();
        let expected = commit(&mut reference, &network, &tip, plain).unwrap();
        let changes = || vec![row(0, None), row(1, Some(3)), row(2, Some(4))];
        reference
            .apply_store(crate::block::SEDNA_STORE, 2, &changes())
            .unwrap();
        assert_ne!(reference.checksum(), expected.state_hash);

        for warm in [false, true] {
            let mut road = second();
            road.sedna.as_mut().unwrap().changes = changes();
            let mut current = state.clone();
            let planned = plan(&Sequential, &current, &network, &tip, road).unwrap();
            if warm {
                let _ = planned.pending().delta();
            }
            let result = commit(&mut current, &network, &tip, planned).unwrap();
            assert_eq!(result.output.evm_lattice, expected.output.evm_lattice);
            assert_eq!(result.state_hash, reference.checksum());
            assert_eq!(current.checksum(), result.state_hash);
            assert_eq!(current.entries(), reference.entries());
        }
    }

    #[test]
    fn absent_row_deletions_commit_to_the_bud_even_when_the_lattice_is_unchanged() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        let run = |deletions: bool| {
            let mut state = FlatState::new();
            let tip = Tip::default();
            let mut road = charge(&network, 1, BTreeMap::new());
            if deletions {
                let delta = road.sedna.as_mut().unwrap();
                // An ID first seen on its expiry road leaves only deletions.
                for key in [
                    [b"tx/".as_slice(), &[9; 32]].concat(),
                    [b"index/".as_slice(), &1u64.to_be_bytes(), &[0; 8]].concat(),
                ] {
                    delta.changes.push(Write { key, value: None });
                }
            }
            let planned = plan(&Sequential, &state, &network, &tip, road).unwrap();
            commit(&mut state, &network, &tip, planned).unwrap()
        };
        let (empty, deleted) = (run(false), run(true));
        assert_eq!(empty.state_hash, deleted.state_hash);
        assert_eq!(empty.receipt_hash, deleted.receipt_hash);
        assert_ne!(empty.bud_hash, deleted.bud_hash);
        assert_ne!(empty.tip.app_hash, deleted.tip.app_hash);
    }

    #[test]
    fn absent_testnet_account_cannot_pay_bundle_fees() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        let state = FlatState::new();
        let decoded = charge(&network, 1, BTreeMap::from([(A, 1)]));
        let result = plan(&Sequential, &state, &network, &Tip::default(), decoded);
        assert!(matches!(result, Err(ExecuteError::Apply(_))));
        assert!(state.is_empty());
    }
}
