//! Zero-downtime protocol upgrade state and closing-road readiness gate
//! (specs Chapter 06 §6.2, §6.3) stored in the upgrade contract at `0x1015`.

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_engine::NativeState;

use super::plan::ADDRESS;
use crate::solstorage::{slot, Store};
use crate::staking;

pub const SLOT_PENDING_VERSION: u64 = 9;
pub const SLOT_EARLIEST_EPOCH: u64 = 10;
pub const SLOT_EXPIRY_EPOCH: u64 = 11;
pub const SLOT_MIN_READINESS_BPS: u64 = 12;
pub const SLOT_VALIDATOR_SIGNALS: u64 = 13;

pub const MIN_READINESS_BPS: u64 = 6_667;
pub const MAX_READINESS_BPS: u64 = 10_000;
pub const DEFAULT_READINESS_BPS: u64 = 8_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PendingProtocolUpgrade {
    pub version: u64,
    pub earliest_epoch: u64,
    pub expiry_epoch: u64,
    pub min_readiness_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadinessOutcome {
    pub next_version: u64,
    pub activated: bool,
    pub cleared: bool,
    pub ready_weight: u64,
    pub total_weight: u64,
}

fn store(state: &mut dyn NativeState) -> Store<'_> {
    Store {
        state,
        address: ADDRESS,
    }
}

fn signal_slot(validator_key: B256) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(validator_key.as_slice());
    preimage[32..].copy_from_slice(&slot(SLOT_VALIDATOR_SIGNALS).to_be_bytes::<32>());
    U256::from_be_bytes(keccak256(preimage).0)
}

pub fn supported_version(state: &mut dyn NativeState, validator_key: B256) -> u64 {
    store(state).u64(signal_slot(validator_key), 0)
}

pub fn pending_protocol_upgrade(state: &mut dyn NativeState) -> PendingProtocolUpgrade {
    let mut s = store(state);
    PendingProtocolUpgrade {
        version: s.u64(slot(SLOT_PENDING_VERSION), 0),
        earliest_epoch: s.u64(slot(SLOT_EARLIEST_EPOCH), 0),
        expiry_epoch: s.u64(slot(SLOT_EXPIRY_EPOCH), 0),
        min_readiness_bps: s.u64(slot(SLOT_MIN_READINESS_BPS), 0),
    }
}

/// Records `version` as the highest protocol version supported by `caller`'s
/// registered validator consensus key.
pub fn signal_support(
    state: &mut dyn NativeState,
    caller: Address,
    version: u64,
) -> Result<bool, String> {
    if version == 0 {
        return Err("protocol version must be greater than 0".into());
    }
    let key = staking::consensus_pubkey(state, caller);
    if key.is_zero() {
        return Err("caller is not a registered validator operator".into());
    }
    let slot_key = signal_slot(key);
    let mut s = store(state);
    let current = s.u64(slot_key, 0);
    if version > current {
        s.set_u64(slot_key, 0, version);
    }
    Ok(true)
}

/// Schedules a pending protocol upgrade from governance after validating bounds.
pub fn schedule_protocol_upgrade(
    state: &mut dyn NativeState,
    active_version: u64,
    current_epoch: u64,
    plan: PendingProtocolUpgrade,
) -> Result<(), String> {
    let expected = active_version
        .checked_add(1)
        .ok_or_else(|| "protocol version overflow".to_string())?;
    if plan.version != expected {
        return Err(format!(
            "pending protocol version must be {expected}, got {}",
            plan.version
        ));
    }
    let min_earliest = current_epoch
        .checked_add(2)
        .ok_or_else(|| "epoch overflow".to_string())?;
    if plan.earliest_epoch < min_earliest {
        return Err(format!(
            "earliest epoch must be at least {min_earliest}, got {}",
            plan.earliest_epoch
        ));
    }
    if plan.expiry_epoch < plan.earliest_epoch {
        return Err("expiry epoch must not be before earliest epoch".into());
    }
    if !(MIN_READINESS_BPS..=MAX_READINESS_BPS).contains(&plan.min_readiness_bps) {
        return Err(format!(
            "min_readiness_bps must be in {MIN_READINESS_BPS}..={MAX_READINESS_BPS}"
        ));
    }
    let mut s = store(state);
    s.set_u64(slot(SLOT_PENDING_VERSION), 0, plan.version);
    s.set_u64(slot(SLOT_EARLIEST_EPOCH), 0, plan.earliest_epoch);
    s.set_u64(slot(SLOT_EXPIRY_EPOCH), 0, plan.expiry_epoch);
    s.set_u64(slot(SLOT_MIN_READINESS_BPS), 0, plan.min_readiness_bps);
    Ok(())
}

/// Clears any pending protocol upgrade without changing committed epochs.
pub fn cancel_protocol_upgrade(state: &mut dyn NativeState) {
    let mut s = store(state);
    s.set_u64(slot(SLOT_PENDING_VERSION), 0, 0);
    s.set_u64(slot(SLOT_EARLIEST_EPOCH), 0, 0);
    s.set_u64(slot(SLOT_EXPIRY_EPOCH), 0, 0);
    s.set_u64(slot(SLOT_MIN_READINESS_BPS), 0, 0);
}

/// Evaluates the Chapter 06 §6.3 closing-road readiness rule for epoch `target_epoch` (`E + 2`).
pub fn evaluate_readiness(
    state: &mut dyn NativeState,
    current_version: u64,
    target_epoch: u64,
    committee_weights: &[([u8; 32], u64)],
) -> ReadinessOutcome {
    let outcome = evaluate_readiness_pure(
        current_version,
        target_epoch,
        pending_protocol_upgrade(state),
        committee_weights,
        |key| supported_version(state, B256::from(key)),
    );
    if outcome.cleared {
        cancel_protocol_upgrade(state);
    }
    outcome
}

/// Pure Chapter 06 §6.3 closing-road readiness evaluation for callers with a
/// read-only state view (e.g. `axion-giga` block commit) that emit slot clears
/// as FlatKV `Write`s when `outcome.cleared` is true.
pub fn evaluate_readiness_pure(
    current_version: u64,
    target_epoch: u64,
    pending: PendingProtocolUpgrade,
    committee_weights: &[([u8; 32], u64)],
    mut signal_of: impl FnMut([u8; 32]) -> u64,
) -> ReadinessOutcome {
    let total_weight: u64 = committee_weights
        .iter()
        .fold(0u64, |acc, (_, w)| acc.saturating_add(*w));

    if pending.version == 0 {
        return ReadinessOutcome {
            next_version: current_version,
            activated: false,
            cleared: false,
            ready_weight: 0,
            total_weight,
        };
    }

    if target_epoch > pending.expiry_epoch {
        return ReadinessOutcome {
            next_version: current_version,
            activated: false,
            cleared: true,
            ready_weight: 0,
            total_weight,
        };
    }

    if pending.version != current_version.saturating_add(1) || target_epoch < pending.earliest_epoch
    {
        return ReadinessOutcome {
            next_version: current_version,
            activated: false,
            cleared: false,
            ready_weight: 0,
            total_weight,
        };
    }

    let mut ready_weight = 0u64;
    for &(key, weight) in committee_weights {
        if signal_of(key) >= pending.version {
            ready_weight = ready_weight.saturating_add(weight);
        }
    }

    let lhs = u128::from(ready_weight) * u128::from(MAX_READINESS_BPS);
    let rhs = u128::from(total_weight) * u128::from(pending.min_readiness_bps);
    if total_weight > 0 && lhs >= rhs {
        return ReadinessOutcome {
            next_version: pending.version,
            activated: true,
            cleared: true,
            ready_weight,
            total_weight,
        };
    }

    ReadinessOutcome {
        next_version: current_version,
        activated: false,
        cleared: false,
        ready_weight,
        total_weight,
    }
}

/// Computes the EVM storage slot for `validatorSignals[validator_key]` (slot 13).
pub fn validator_signal_slot(validator_key: [u8; 32]) -> U256 {
    signal_slot(B256::from(validator_key))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, Bytes, Log, B256, U256};
    use axion_engine::NativeState;

    use super::*;

    #[derive(Default)]
    struct MemState {
        storage: BTreeMap<(Address, U256), U256>,
    }

    impl NativeState for MemState {
        fn balance(&mut self, _address: Address) -> U256 {
            U256::ZERO
        }
        fn add_balance(&mut self, _address: Address, _amount: U256) {}
        fn sub_balance(&mut self, _address: Address, _amount: U256) -> bool {
            false
        }
        fn nonce(&mut self, _address: Address) -> u64 {
            0
        }
        fn set_nonce(&mut self, _address: Address, _nonce: u64) {}
        fn set_code(&mut self, _address: Address, _code: Bytes) {}
        fn code(&mut self, _address: Address) -> Bytes {
            Bytes::new()
        }
        fn storage(&mut self, address: Address, key: U256) -> U256 {
            self.storage
                .get(&(address, key))
                .copied()
                .unwrap_or(U256::ZERO)
        }
        fn set_storage(&mut self, address: Address, key: U256, value: U256) {
            if value.is_zero() {
                self.storage.remove(&(address, key));
            } else {
                self.storage.insert((address, key), value);
            }
        }
        fn log(&mut self, _log: Log) {}
        fn failed(&self) -> bool {
            false
        }
        fn snapshot(&mut self) -> usize {
            0
        }
        fn revert_to(&mut self, _snapshot: usize) {}
    }

    fn seed_signal(state: &mut MemState, key: [u8; 32], version: u64) {
        let mut s = store(state);
        s.set_u64(signal_slot(B256::from(key)), 0, version);
    }

    #[test]
    fn readiness_gate_matches_chapter_06_vectors() {
        let k1 = [0x01; 32];
        let k2 = [0x02; 32];
        let k3 = [0x03; 32];
        let weights = [(k1, 40), (k2, 40), (k3, 20)];
        let plan = PendingProtocolUpgrade {
            version: 2,
            earliest_epoch: 4,
            expiry_epoch: 8,
            min_readiness_bps: 8_000,
        };

        // Activates when ready stake meets threshold (80/100 >= 8000 bps).
        let mut st = MemState::default();
        schedule_protocol_upgrade(&mut st, 1, 2, plan).unwrap();
        seed_signal(&mut st, k1, 2);
        seed_signal(&mut st, k2, 2);
        let out = evaluate_readiness(&mut st, 1, 4, &weights);
        assert_eq!(
            out,
            ReadinessOutcome {
                next_version: 2,
                activated: true,
                cleared: true,
                ready_weight: 80,
                total_weight: 100,
            }
        );
        assert_eq!(pending_protocol_upgrade(&mut st).version, 0);

        // Defers when ready stake is below threshold (60/100 < 8000 bps).
        let mut st = MemState::default();
        schedule_protocol_upgrade(&mut st, 1, 2, plan).unwrap();
        seed_signal(&mut st, k1, 2);
        seed_signal(&mut st, k3, 2);
        let out = evaluate_readiness(&mut st, 1, 4, &weights);
        assert!(!out.activated && !out.cleared && out.next_version == 1 && out.ready_weight == 60);
        assert_eq!(pending_protocol_upgrade(&mut st).version, 2);

        // Defers before earliest_epoch even when 100% ready.
        let mut st = MemState::default();
        schedule_protocol_upgrade(&mut st, 1, 1, plan).unwrap();
        for (k, _) in weights {
            seed_signal(&mut st, k, 2);
        }
        let out = evaluate_readiness(&mut st, 1, 3, &weights);
        assert!(!out.activated && !out.cleared && out.next_version == 1);

        // Clears after expiry_epoch.
        let out = evaluate_readiness(&mut st, 1, 9, &weights);
        assert!(!out.activated && out.cleared && out.next_version == 1);
        assert_eq!(pending_protocol_upgrade(&mut st).version, 0);

        // Exact integer boundary at 6667 bps over 300 weight: 200 fails, 201 passes.
        let b_plan = PendingProtocolUpgrade {
            version: 2,
            earliest_epoch: 4,
            expiry_epoch: 8,
            min_readiness_bps: 6_667,
        };
        let mut st = MemState::default();
        schedule_protocol_upgrade(&mut st, 1, 2, b_plan).unwrap();
        seed_signal(&mut st, k1, 2);
        seed_signal(&mut st, k2, 2);
        let out = evaluate_readiness(&mut st, 1, 4, &[(k1, 100), (k2, 100), (k3, 100)]);
        assert!(!out.activated && out.ready_weight == 200);
        let out = evaluate_readiness(&mut st, 1, 4, &[(k1, 101), (k2, 100), (k3, 99)]);
        assert!(out.activated && out.cleared && out.next_version == 2 && out.ready_weight == 201);
    }
}
