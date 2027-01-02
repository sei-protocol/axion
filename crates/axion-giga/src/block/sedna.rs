//! Changes to the coded payload accumulator and their position in the cut.
//! Reconstructed transactions pay through ordinary execution only.

use axion_state_layout::flat::Write;

mod gaps;
use gaps::Waiting;
pub use gaps::{
    gas_after_retries, RetryDropReason, RetryStats, MAX_BYTES as MAX_RETRY_BYTES,
    MAX_WAITING as MAX_RETRY_WAITING,
};

/// First claim on execution gas. Rotate whole roads so that even a
/// road-sized reservation can make progress. Unused capacity is shared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GasTurn {
    Ordinary,
    Payloads,
    Retries,
}

impl GasTurn {
    pub const ALL: [Self; 3] = [Self::Ordinary, Self::Payloads, Self::Retries];

    pub fn at(height: u64) -> Self {
        match height % 8 {
            0 => Self::Retries,
            4 => Self::Payloads,
            _ => Self::Ordinary,
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Ordinary => "ordinary",
            Self::Payloads => "payloads",
            Self::Retries => "retries",
        }
    }
}

/// Per-road Sedna execution and retry-queue accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoadStats {
    pub executed_txs: u64,
    pub executed_gas: u64,
    pub gas_turn: GasTurn,
    pub retry: RetryStats,
}

#[derive(Default)]
pub(super) struct Road {
    pub changes: Vec<Write>,
    pub first_tx: usize,
    pub members: Vec<(u64, u64)>,
    pub remaining_gas: Option<u64>,
    waiting: Waiting,
}

impl Road {
    pub(super) fn retry_stats(&self) -> RetryStats {
        self.waiting.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{
        commit, decode, plan, plan_next, Block, Decoded, FlatState, Network, Tip, FEE_COLLECTOR,
    };
    use alloy_primitives::U256;
    use axion_engine::Sequential;
    use axion_state_layout::balance_key;

    const A: [u8; 20] = [11; 20];

    fn empty_road(network: &Network, height: u64) -> Decoded {
        let block = Block {
            height,
            timestamp: height,
            time_nanos: height * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [height as u8; 32],
            txs: vec![],
        };
        decode(network, block).with_sedna_members(
            network,
            &|_| None,
            vec![],
            std::iter::empty(),
            None,
        )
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
        let road = empty_road(&network, 1);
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
            (b"sedna-height-v4".as_slice(), false),
            (b"sedna-height-v5".as_slice(), false),
            (b"sedna-height-v6".as_slice(), false),
            (b"sedna-height-v7".as_slice(), false),
            (b"sedna-height-v8".as_slice(), false),
            (b"sedna-height-v9".as_slice(), true),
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
    fn checkpoint_only_roads_leave_balances_alone_even_when_pipelined() {
        let mut network = Network::giga_testnet_0(30_000_000);
        network.sedna_height = Some(1);
        network.missing_account_balance = None;
        let mut state = FlatState::with_account(0, A, U256::from(40), 0, vec![], []).unwrap();
        let checkpoint = |height, value| {
            let mut road = empty_road(&network, height);
            road.sedna.as_mut().unwrap().changes.push(Write {
                key: [b"tx/".as_slice(), &[9; 32]].concat(),
                value,
            });
            road
        };
        let tip = Tip::default();
        let first = plan(
            &Sequential,
            &state,
            &network,
            &tip,
            checkpoint(1, Some(vec![0])),
        )
        .unwrap();
        let second = plan_next(&Sequential, &state, &network, &first, checkpoint(2, None)).unwrap();
        let mut head = tip;
        for planned in [first, second] {
            let applied = commit(&mut state, &network, &head, planned).unwrap();
            assert!(applied.output.receipts.is_empty());
            assert_eq!(applied.output.gas_used, 0);
            assert_eq!(state.balance(&A).unwrap(), U256::from(40));
            assert_eq!(state.balance(&FEE_COLLECTOR).unwrap(), U256::ZERO);
            head = applied.tip;
        }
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
        let mut first = empty_road(&network, 1);
        first.sedna.as_mut().unwrap().changes = vec![row(0, Some(1)), row(1, Some(2))];
        let tip = Tip::default();
        let initial = plan(&Sequential, &state, &network, &tip, first).unwrap();
        let tip = commit(&mut state, &network, &tip, initial).unwrap().tip;

        // Seal the same road without new Sedna rows, then apply those
        // rows independently to obtain the reference full-state checksum.
        let second = || empty_road(&network, 2);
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
            let mut road = empty_road(&network, 1);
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
}
