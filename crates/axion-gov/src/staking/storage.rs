//! The staking contract's storage, laid out as solc lays out sei-chain's
//! `docs/giga-storage/StakingStorage.sol`.

use alloy_primitives::{Address, B256, U256};
use axion_engine::NativeState;

use super::dec::{self, Wide};
use super::{consensus_power, ADDRESS};
use crate::distribution::hooks::Hooks;
use crate::params::{self, MAX_BONDED_VALIDATORS};
use crate::solstorage::{
    address_key, array_data, map_address, map_u64, map_word, offset, slot, InvalidString, Set,
    Store,
};

// Top-level slots.
const LAST_VALIDATORS: u64 = 0;
const LAST_TOTAL_POWER: u64 = 1;
const EPOCH_VALIDATORS: u64 = 2;
const VALIDATORS: u64 = 3;
const VALIDATOR_SET: u64 = 4;
const VALIDATORS_BY_CONSENSUS_PUBKEY: u64 = 6;
pub const VALIDATORS_BY_POWER: u64 = 7;
const DELEGATIONS: u64 = 8;
const DELEGATIONS_BY_DELEGATOR: u64 = 9;
const DELEGATIONS_BY_VALIDATOR: u64 = 10;
const UNBONDING_DELEGATIONS: u64 = 11;
const REDELEGATION_ENTRY_COUNTS: u64 = 12;
const REDELEGATIONS_BY_VAL_DST: u64 = 13;
const UNBONDING_QUEUE_BOUNDS: u64 = 14;
const UNBONDING_QUEUE: u64 = 15;
const REDELEGATION_QUEUE_BOUNDS: u64 = 16;
const REDELEGATION_QUEUE: u64 = 17;
const VALIDATOR_QUEUE_BOUNDS: u64 = 18;
const VALIDATOR_QUEUE: u64 = 19;
const CURRENT_EPOCH: u64 = 20;
const STAGED_QUEUE_BOUNDS: u64 = 21;
const STAGED_QUEUE: u64 = 22;
const STAGED_DELEGATIONS: u64 = 23;
const STAGED_INBOUND: u64 = 24;
const STAGED_WORK: u64 = 25;
const PARAMS: u64 = 26;
const PENDING_COMMISSION_SET: u64 = 32;
const PENDING_COMMISSIONS: u64 = 34;

/// A struct member: its slot from the struct's base, and its byte offset in
/// that slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member(pub u64, pub usize);

// Validator.
const V_CONSENSUS_PUBKEY: Member = Member(0, 0);
const V_JAILED: Member = Member(1, 0);
pub(super) const V_STATUS: Member = Member(1, 1);
const V_UNRANKED: Member = Member(1, 2);
pub(super) const V_TOKENS: Member = Member(2, 0);
pub(super) const V_DELEGATOR_SHARES: Member = Member(3, 0);
pub const V_MONIKER: Member = Member(4, 0);
pub const V_IDENTITY: Member = Member(5, 0);
pub const V_WEBSITE: Member = Member(6, 0);
pub const V_SECURITY_CONTACT: Member = Member(7, 0);
pub const V_DETAILS: Member = Member(8, 0);
const V_UNBONDING_HEIGHT: Member = Member(9, 0);
const V_UNBONDING_TIME: Member = Member(9, 8);
pub const V_COMMISSION_RATE: Member = Member(10, 0);
pub const V_COMMISSION_MAX_RATE: Member = Member(11, 0);
pub const V_COMMISSION_MAX_CHANGE: Member = Member(12, 0);
pub const V_COMMISSION_UPDATE: Member = Member(13, 0);
const V_MIN_SELF_DELEGATION: Member = Member(14, 0);
const VALIDATOR_SLOTS: u64 = 15;

// StakingStorage.PendingCommission.
const PC_RATE: Member = Member(0, 0);
const PC_EPOCH: Member = Member(1, 0);
const PENDING_COMMISSION_SLOTS: u64 = 2;

/// The most validators the power index holds.
pub const MAX_RANKED_VALIDATORS: u64 = 2 * MAX_BONDED_VALIDATORS as u64;

// ValidatorPower.
const VP_OPERATOR: Member = Member(0, 0);
const VP_POWER: Member = Member(0, 20);

// StakingStorage.EpochValidator.
const EV_OPERATOR: Member = Member(0, 0);
const EV_POWER: Member = Member(0, 20);
const EV_CONSENSUS_PUBKEY: Member = Member(1, 0);
const EPOCH_VALIDATOR_SLOTS: u64 = 2;

// UnbondingDelegationEntry.
const UE_CREATION_HEIGHT: Member = Member(0, 0);
const UE_COMPLETION_TIME: Member = Member(0, 8);
const UE_INITIAL_BALANCE: Member = Member(1, 0);
const UE_BALANCE: Member = Member(2, 0);
const UNBONDING_ENTRY_SLOTS: u64 = 3;

// QueueBounds, and the completionTime every queue entry begins with.
const QUEUE_HEAD: Member = Member(0, 0);
const QUEUE_TAIL: Member = Member(0, 8);
pub const QUEUE_COMPLETION_TIME: Member = Member(0, 0);

// UnbondingQueueEntry.
const UQ_DELEGATOR: Member = Member(0, 8);
const UQ_VALIDATOR: Member = Member(1, 0);

// RedelegationQueueEntry.
pub const RQ_DELEGATOR: Member = Member(0, 8);
pub const RQ_CREATION_HEIGHT: Member = Member(1, 0);
pub const RQ_SRC_VALIDATOR: Member = Member(1, 8);
pub const RQ_DST_VALIDATOR: Member = Member(2, 0);
pub const RQ_INITIAL_BALANCE: Member = Member(3, 0);
pub const RQ_SHARES_DST: Member = Member(4, 0);

// ValidatorQueueEntry.
pub const VQ_UNBONDING_HEIGHT: Member = Member(0, 8);
pub const VQ_OPERATOR: Member = Member(1, 0);

// StakingStorage.StagedOperation members after its epoch, the completion
// time every queue entry begins with.
const SO_KIND: Member = Member(0, 8);
const SO_DELEGATOR: Member = Member(0, 9);
const SO_VALIDATOR: Member = Member(1, 0);
const SO_DST_VALIDATOR: Member = Member(2, 0);
const SO_AMOUNT: Member = Member(3, 0);

// StakingStorage.StagedDelegation members.
const SD_SHARES_OUT: Member = Member(0, 0);
const SD_UNDELEGATIONS: Member = Member(1, 0);
const SD_REDELEGATIONS_OUT: Member = Member(1, 8);
const SD_REDELEGATIONS_IN: Member = Member(1, 16);

// StakingStorage.Params members.
const P_UNBONDING_TIME: Member = Member(0, 0);
const P_MAX_VALIDATORS: Member = Member(0, 8);
const P_MAX_ENTRIES: Member = Member(0, 12);
const P_MAX_VOTING_POWER_RATIO: Member = Member(1, 0);
const P_MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD: Member = Member(2, 0);

const UNBONDING_QUEUE_ENTRY_SLOTS: u64 = 2;
const REDELEGATION_QUEUE_ENTRY_SLOTS: u64 = 5;
const VALIDATOR_QUEUE_ENTRY_SLOTS: u64 = 2;
const STAGED_QUEUE_ENTRY_SLOTS: u64 = 4;

pub const STATUS_UNBONDED: u8 = 1;
pub const STATUS_UNBONDING: u8 = 2;
pub const STATUS_BONDED: u8 = 3;

pub const ERR_INVALID_STORED_SET: &str = "invalid stored bonded set";
pub const ERR_QUEUE_CORRUPT: &str = "queue head is past its tail";
pub const ERR_QUEUE_EXHAUSTED: &str = "queue has used every index";
pub const ERR_POWER_INDEX_CORRUPT: &str = "validator is not where the power index orders it";
pub const ERR_INSUFFICIENT_SHARES: &str = "insufficient delegation shares";
pub const ERR_INVALID_STORED_ENTRIES: &str = "invalid stored unbonding entries";

/// The slot `m` names in the struct at `base`.
pub fn at(base: U256, m: Member) -> U256 {
    offset(base, m.0)
}

/// A validator's stored fields that staking reads back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validator {
    pub consensus_pubkey: B256,
    pub jailed: bool,
    pub status: u8,
    /// Whether the power index holds the validator.
    pub ranked: bool,
    pub tokens: U256,
    pub delegator_shares: U256,
    pub unbonding_height: u64,
    pub unbonding_time: u64,
    pub min_self_delegation: U256,
}

impl Validator {
    pub fn bonded(&self) -> bool {
        self.status == STATUS_BONDED
    }

    /// Whether the validator has shares but no tokens to back them.
    pub fn invalid_ex_rate(&self) -> bool {
        self.tokens.is_zero() && !self.delegator_shares.is_zero()
    }

    /// The shares `amount` tokens buy, truncated.
    pub fn shares_from_tokens(&self, amount: U256) -> Result<Wide, String> {
        if self.tokens.is_zero() {
            return Err(ERR_INSUFFICIENT_SHARES.into());
        }
        Ok(Wide::from(self.delegator_shares) * Wide::from(amount) / Wide::from(self.tokens))
    }

    /// The tokens taking `shares` out pays, truncated: the last shares out
    /// take every token left.
    pub fn unbonded_tokens(&self, shares: U256) -> U256 {
        if shares == self.delegator_shares {
            return self.tokens;
        }
        (self.tokens_from_shares(shares) / Wide::from(dec::ONE)).wrapping_to()
    }

    /// The tokens `shares` are worth, rounded as `sdk.Dec` rounds.
    pub fn tokens_from_shares(&self, shares: U256) -> Wide {
        if self.delegator_shares.is_zero() {
            return Wide::ZERO;
        }
        dec::quo(
            Wide::from(shares) * Wide::from(self.tokens),
            Wide::from(self.delegator_shares),
        )
    }
}

/// A validator's description, its fields as stored bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Description {
    pub moniker: Vec<u8>,
    pub identity: Vec<u8>,
    pub website: Vec<u8>,
    pub security_contact: Vec<u8>,
    pub details: Vec<u8>,
}

impl Description {
    pub fn fields(&self) -> [&[u8]; 5] {
        [
            &self.moniker,
            &self.identity,
            &self.website,
            &self.security_contact,
            &self.details,
        ]
    }
}

const DESCRIPTION_MEMBERS: [Member; 5] = [
    V_MONIKER,
    V_IDENTITY,
    V_WEBSITE,
    V_SECURITY_CONTACT,
    V_DETAILS,
];

/// A validator's 1e18-scaled commission rates and the time, in nanoseconds,
/// its rate was last set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Commission {
    pub rate: U256,
    pub max_rate: U256,
    pub max_change_rate: U256,
    pub update_time: u64,
}

/// A commission rate an editValidator call set and the epoch at whose end it
/// takes effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingCommission {
    pub rate: U256,
    pub epoch: u64,
}

/// A member of the bonded set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BondedValidator {
    pub operator: Address,
    /// ed25519.
    pub consensus_pubkey: B256,
    pub power: u64,
}

/// A bonded validator and the consensus power last sent for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidatorPower {
    pub operator: Address,
    pub power: u64,
}

/// An operation staged to take effect at the end of `epoch`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedOperation {
    pub epoch: u64,
    pub kind: u8,
    pub delegator: Address,
    pub validator: Address,
    pub dst_validator: Address,
    pub amount: U256,
}

/// What a delegator's staged operations will take from or add to one of its
/// delegations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedDelegation {
    pub shares_out: U256,
    pub undelegations: u64,
    pub redelegations_out: u64,
    pub redelegations_in: u64,
}

/// One unbonding delegation entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnbondingEntry {
    pub creation_height: u64,
    pub completion_time: u64,
    pub initial_balance: U256,
    pub balance: U256,
}

/// The staking contract's storage.
pub struct StakingStore<'s> {
    pub s: Store<'s>,
    pub(super) hooks: Hooks,
}

pub(super) fn validator_base(op: Address) -> U256 {
    map_address(slot(VALIDATORS), op)
}

fn pending_commission_base(op: Address) -> U256 {
    map_address(slot(PENDING_COMMISSIONS), op)
}

fn validator_by_pubkey_slot(pubkey: B256) -> U256 {
    map_word(slot(VALIDATORS_BY_CONSENSUS_PUBKEY), pubkey)
}

fn delegation_slot(delegator: Address, op: Address) -> U256 {
    map_address(map_address(slot(DELEGATIONS), delegator), op)
}

fn unbonding_base(delegator: Address, op: Address) -> U256 {
    map_address(map_address(slot(UNBONDING_DELEGATIONS), delegator), op)
}

fn redelegation_count_slot(delegator: Address, src: Address, dst: Address) -> U256 {
    map_address(
        map_address(map_address(slot(REDELEGATION_ENTRY_COUNTS), delegator), src),
        dst,
    )
}

fn staged_delegation_base(delegator: Address, op: Address) -> U256 {
    map_address(map_address(slot(STAGED_DELEGATIONS), delegator), op)
}

fn receiving_slot(dst: Address, delegator: Address) -> U256 {
    map_address(map_address(slot(REDELEGATIONS_BY_VAL_DST), dst), delegator)
}

impl<'s> StakingStore<'s> {
    pub fn new(state: &'s mut dyn NativeState) -> Self {
        Self::with_hooks(state, false, false)
    }

    pub(super) fn with_hooks(
        state: &'s mut dyn NativeState,
        distribution: bool,
        gov: bool,
    ) -> Self {
        Self {
            hooks: Hooks::new(distribution).with_gov(gov),
            s: Store {
                state,
                address: ADDRESS,
            },
        }
    }

    /// The params staking applies.
    pub fn params(&mut self) -> params::Staking {
        let base = slot(PARAMS);
        params::Staking {
            unbonding_time: self.s.u64(at(base, P_UNBONDING_TIME), P_UNBONDING_TIME.1),
            max_validators: self.s.u32(at(base, P_MAX_VALIDATORS), P_MAX_VALIDATORS.1),
            max_entries: self.s.u32(at(base, P_MAX_ENTRIES), P_MAX_ENTRIES.1),
            max_voting_power_ratio: self.s.u256(at(base, P_MAX_VOTING_POWER_RATIO)),
            max_voting_power_enforcement_threshold: self
                .s
                .u256(at(base, P_MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD)),
            // Staking's copy leaves it out: the gate reads the param as it
            // stands.
            create_validator_enabled: false,
        }
    }

    /// Makes the params precompile's staking params the ones staking
    /// applies, and returns them.
    pub fn adopt_params(&mut self) -> params::Staking {
        let p = params::read_staking(self.s.state);
        let base = slot(PARAMS);
        self.s.set_u64(
            at(base, P_UNBONDING_TIME),
            P_UNBONDING_TIME.1,
            p.unbonding_time,
        );
        self.s.set_u32(
            at(base, P_MAX_VALIDATORS),
            P_MAX_VALIDATORS.1,
            p.max_validators,
        );
        self.s
            .set_u32(at(base, P_MAX_ENTRIES), P_MAX_ENTRIES.1, p.max_entries);
        self.s
            .set_u256(at(base, P_MAX_VOTING_POWER_RATIO), p.max_voting_power_ratio);
        self.s.set_u256(
            at(base, P_MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD),
            p.max_voting_power_enforcement_threshold,
        );
        p
    }

    /// Whether staking has bonded a set.
    pub fn started(&mut self) -> bool {
        !self.last_total_power().is_zero()
    }

    pub fn failed(&self) -> bool {
        self.s.state.failed()
    }

    /// `op`'s consensus key, zero when `op` is no validator.
    pub fn consensus_pubkey(&mut self, op: Address) -> B256 {
        self.s
            .word(at(validator_base(op), V_CONSENSUS_PUBKEY))
            .into()
    }

    pub fn validator(&mut self, op: Address) -> Option<Validator> {
        let base = validator_base(op);
        let s = &mut self.s;
        let status = s.u8(at(base, V_STATUS), V_STATUS.1);
        if status == 0 {
            return None;
        }
        Some(Validator {
            consensus_pubkey: s.word(at(base, V_CONSENSUS_PUBKEY)).into(),
            jailed: s.bool(at(base, V_JAILED), V_JAILED.1),
            status,
            // Stored negated: a record whose byte was never written reads as
            // ranked.
            ranked: !s.bool(at(base, V_UNRANKED), V_UNRANKED.1),
            tokens: s.u256(at(base, V_TOKENS)),
            delegator_shares: s.u256(at(base, V_DELEGATOR_SHARES)),
            unbonding_height: s.u64(at(base, V_UNBONDING_HEIGHT), V_UNBONDING_HEIGHT.1),
            unbonding_time: s.u64(at(base, V_UNBONDING_TIME), V_UNBONDING_TIME.1),
            min_self_delegation: s.u256(at(base, V_MIN_SELF_DELEGATION)),
        })
    }

    pub fn set_validator(&mut self, op: Address, v: &Validator) {
        let base = validator_base(op);
        let s = &mut self.s;
        s.set_word(at(base, V_CONSENSUS_PUBKEY), v.consensus_pubkey.0);
        s.set_bool(at(base, V_JAILED), V_JAILED.1, v.jailed);
        s.set_u8(at(base, V_STATUS), V_STATUS.1, v.status);
        s.set_bool(at(base, V_UNRANKED), V_UNRANKED.1, !v.ranked);
        s.set_u256(at(base, V_TOKENS), v.tokens);
        s.set_u256(at(base, V_DELEGATOR_SHARES), v.delegator_shares);
        s.set_u64(
            at(base, V_UNBONDING_HEIGHT),
            V_UNBONDING_HEIGHT.1,
            v.unbonding_height,
        );
        s.set_u64(
            at(base, V_UNBONDING_TIME),
            V_UNBONDING_TIME.1,
            v.unbonding_time,
        );
        s.set_u256(at(base, V_MIN_SELF_DELEGATION), v.min_self_delegation);
    }

    /// Clears every slot of the validator, its description's strings included.
    pub fn delete_validator(&mut self, op: Address) -> Result<(), InvalidString> {
        let base = validator_base(op);
        for m in DESCRIPTION_MEMBERS {
            self.s.set_string(at(base, m), "")?;
        }
        for i in 0..VALIDATOR_SLOTS {
            self.s.set_word(offset(base, i), [0; 32]);
        }
        Ok(())
    }

    /// `op`'s stored description. A field that does not decode reads as
    /// empty.
    pub fn description(&mut self, op: Address) -> Description {
        let base = validator_base(op);
        let [moniker, identity, website, security_contact, details] =
            DESCRIPTION_MEMBERS.map(|m| self.s.bytes(at(base, m)).unwrap_or_default());
        Description {
            moniker,
            identity,
            website,
            security_contact,
            details,
        }
    }

    pub fn set_description(&mut self, op: Address, d: &Description) -> Result<(), InvalidString> {
        let base = validator_base(op);
        for (m, value) in DESCRIPTION_MEMBERS.into_iter().zip(d.fields()) {
            self.s.set_bytes(at(base, m), value)?;
        }
        Ok(())
    }

    pub fn commission(&mut self, op: Address) -> Commission {
        let base = validator_base(op);
        Commission {
            rate: self.s.u256(at(base, V_COMMISSION_RATE)),
            max_rate: self.s.u256(at(base, V_COMMISSION_MAX_RATE)),
            max_change_rate: self.s.u256(at(base, V_COMMISSION_MAX_CHANGE)),
            update_time: self
                .s
                .u64(at(base, V_COMMISSION_UPDATE), V_COMMISSION_UPDATE.1),
        }
    }

    pub fn set_commission(&mut self, op: Address, c: &Commission) {
        let base = validator_base(op);
        self.s.set_u256(at(base, V_COMMISSION_RATE), c.rate);
        self.s.set_u256(at(base, V_COMMISSION_MAX_RATE), c.max_rate);
        self.s
            .set_u256(at(base, V_COMMISSION_MAX_CHANGE), c.max_change_rate);
        self.s.set_u64(
            at(base, V_COMMISSION_UPDATE),
            V_COMMISSION_UPDATE.1,
            c.update_time,
        );
    }

    /// Every operator with a pending commission rate change.
    pub fn pending_commission_set() -> Set {
        Set {
            base: slot(PENDING_COMMISSION_SET),
        }
    }

    /// `op`'s pending commission rate change, if it has one.
    pub fn pending_commission(&mut self, op: Address) -> Option<PendingCommission> {
        if !Self::pending_commission_set().contains(&mut self.s, address_key(op)) {
            return None;
        }
        let base = pending_commission_base(op);
        Some(PendingCommission {
            rate: self.s.u256(at(base, PC_RATE)),
            epoch: self.s.u64(at(base, PC_EPOCH), PC_EPOCH.1),
        })
    }

    pub fn set_pending_commission(&mut self, op: Address, p: &PendingCommission) {
        let base = pending_commission_base(op);
        self.s.set_u256(at(base, PC_RATE), p.rate);
        self.s.set_u64(at(base, PC_EPOCH), PC_EPOCH.1, p.epoch);
        Self::pending_commission_set().add(&mut self.s, address_key(op));
    }

    /// Removes `op`'s pending commission rate change, if it has one.
    pub fn clear_pending_commission(&mut self, op: Address) {
        let base = pending_commission_base(op);
        for i in 0..PENDING_COMMISSION_SLOTS {
            self.s.set_word(offset(base, i), [0; 32]);
        }
        Self::pending_commission_set().remove(&mut self.s, address_key(op));
    }

    pub fn validator_power(&mut self, op: Address) -> U256 {
        consensus_power(self.s.u256(at(validator_base(op), V_TOKENS)))
    }

    /// Every operator in `validators`.
    pub fn validator_set() -> Set {
        Set {
            base: slot(VALIDATOR_SET),
        }
    }

    pub fn validator_by_pubkey(&mut self, pubkey: B256) -> Address {
        self.s.address_at(validator_by_pubkey_slot(pubkey), 0)
    }

    pub fn set_validator_by_pubkey(&mut self, pubkey: B256, op: Address) {
        self.s
            .set_address_at(validator_by_pubkey_slot(pubkey), 0, op);
    }

    /// The bonded set, as last sent to consensus.
    pub fn last_validators(&mut self) -> Result<Vec<ValidatorPower>, String> {
        let base = slot(LAST_VALIDATORS);
        let n = self.s.u64(base, 0);
        if n > u64::from(MAX_BONDED_VALIDATORS) {
            return Err(format!("{ERR_INVALID_STORED_SET}: {n} validators"));
        }
        let data = array_data(base);
        Ok((0..n)
            .map(|i| {
                let slot = offset(data, i);
                ValidatorPower {
                    operator: self.s.address_at(slot, VP_OPERATOR.1),
                    power: self.s.u64(slot, VP_POWER.1),
                }
            })
            .collect())
    }

    pub fn set_last_validators(&mut self, set: &[ValidatorPower]) {
        let base = slot(LAST_VALIDATORS);
        let old = self.s.u64(base, 0).min(u64::from(MAX_BONDED_VALIDATORS));
        let data = array_data(base);
        for (i, v) in (0..).zip(set) {
            let slot = offset(data, i);
            self.s.set_word(slot, [0; 32]);
            self.s.set_address_at(slot, VP_OPERATOR.1, v.operator);
            self.s.set_u64(slot, VP_POWER.1, v.power);
        }
        let len = set.len() as u64;
        for i in len..old {
            self.s.set_word(offset(data, i), [0; 32]);
        }
        self.s.set_u256(base, U256::from(len));
    }

    /// The latest epoch snapshot, or none before the first. It fails on a
    /// set longer than any `max_validators` allows.
    pub fn epoch_validators(&mut self) -> Result<Vec<BondedValidator>, String> {
        let base = slot(EPOCH_VALIDATORS);
        let n = self.s.u64(base, 0);
        if n > u64::from(MAX_BONDED_VALIDATORS) {
            return Err(format!("{ERR_INVALID_STORED_SET}: {n} validators"));
        }
        let data = array_data(base);
        Ok((0..n)
            .map(|i| {
                let e = offset(data, i * EPOCH_VALIDATOR_SLOTS);
                BondedValidator {
                    operator: self.s.address_at(at(e, EV_OPERATOR), EV_OPERATOR.1),
                    consensus_pubkey: self.s.word(at(e, EV_CONSENSUS_PUBKEY)).into(),
                    power: self.s.u64(at(e, EV_POWER), EV_POWER.1),
                }
            })
            .collect())
    }

    /// Replaces the epoch snapshot, zeroing the slots the new one no longer
    /// covers.
    pub fn set_epoch_validators(&mut self, set: &[BondedValidator]) {
        let base = slot(EPOCH_VALIDATORS);
        let old = self.s.u64(base, 0).min(u64::from(MAX_BONDED_VALIDATORS));
        let data = array_data(base);
        for (i, v) in (0..).zip(set) {
            let e = offset(data, i * EPOCH_VALIDATOR_SLOTS);
            self.s.set_word(at(e, EV_OPERATOR), [0; 32]);
            self.s
                .set_address_at(at(e, EV_OPERATOR), EV_OPERATOR.1, v.operator);
            self.s.set_u64(at(e, EV_POWER), EV_POWER.1, v.power);
            self.s
                .set_word(at(e, EV_CONSENSUS_PUBKEY), v.consensus_pubkey.0);
        }
        let len = set.len() as u64;
        for i in len * EPOCH_VALIDATOR_SLOTS..old * EPOCH_VALIDATOR_SLOTS {
            self.s.set_word(offset(data, i), [0; 32]);
        }
        self.s.set_u256(base, U256::from(len));
    }

    /// The epoch in progress as of the last EndBlock, or 0 before any.
    pub fn current_epoch(&mut self) -> u64 {
        self.s.u64(slot(CURRENT_EPOCH), 0)
    }

    pub fn set_current_epoch(&mut self, epoch: u64) {
        self.s.set_u64(slot(CURRENT_EPOCH), 0, epoch);
    }

    /// The work staged during the current epoch, one unit per delegation an
    /// operation changes.
    pub fn staged_work(&mut self) -> u64 {
        self.s.u64(slot(STAGED_WORK), 0)
    }

    pub fn set_staged_work(&mut self, units: u64) {
        self.s.set_u64(slot(STAGED_WORK), 0, units);
    }

    /// The staged operation at staged queue entry `e`.
    pub fn staged_operation(&mut self, e: U256) -> StagedOperation {
        StagedOperation {
            epoch: self
                .s
                .u64(at(e, QUEUE_COMPLETION_TIME), QUEUE_COMPLETION_TIME.1),
            kind: self.s.u8(at(e, SO_KIND), SO_KIND.1),
            delegator: self.s.address_at(at(e, SO_DELEGATOR), SO_DELEGATOR.1),
            validator: self.s.address_at(at(e, SO_VALIDATOR), SO_VALIDATOR.1),
            dst_validator: self
                .s
                .address_at(at(e, SO_DST_VALIDATOR), SO_DST_VALIDATOR.1),
            amount: self.s.u256(at(e, SO_AMOUNT)),
        }
    }

    /// Writes `op` at staged queue entry `e`, whose epoch the push wrote.
    pub fn set_staged_operation(&mut self, e: U256, op: &StagedOperation) {
        self.s.set_u8(at(e, SO_KIND), SO_KIND.1, op.kind);
        self.s
            .set_address_at(at(e, SO_DELEGATOR), SO_DELEGATOR.1, op.delegator);
        self.s
            .set_address_at(at(e, SO_VALIDATOR), SO_VALIDATOR.1, op.validator);
        self.s.set_address_at(
            at(e, SO_DST_VALIDATOR),
            SO_DST_VALIDATOR.1,
            op.dst_validator,
        );
        self.s.set_u256(at(e, SO_AMOUNT), op.amount);
    }

    /// What `delegator`'s staged operations will take from or add to its
    /// delegation to `op`.
    pub fn staged_delegation(&mut self, delegator: Address, op: Address) -> StagedDelegation {
        let base = staged_delegation_base(delegator, op);
        StagedDelegation {
            shares_out: self.s.u256(at(base, SD_SHARES_OUT)),
            undelegations: self.s.u64(at(base, SD_UNDELEGATIONS), SD_UNDELEGATIONS.1),
            redelegations_out: self
                .s
                .u64(at(base, SD_REDELEGATIONS_OUT), SD_REDELEGATIONS_OUT.1),
            redelegations_in: self
                .s
                .u64(at(base, SD_REDELEGATIONS_IN), SD_REDELEGATIONS_IN.1),
        }
    }

    pub fn set_staged_delegation(
        &mut self,
        delegator: Address,
        op: Address,
        staged: &StagedDelegation,
    ) {
        let base = staged_delegation_base(delegator, op);
        self.s.set_u256(at(base, SD_SHARES_OUT), staged.shares_out);
        self.s.set_u64(
            at(base, SD_UNDELEGATIONS),
            SD_UNDELEGATIONS.1,
            staged.undelegations,
        );
        self.s.set_u64(
            at(base, SD_REDELEGATIONS_OUT),
            SD_REDELEGATIONS_OUT.1,
            staged.redelegations_out,
        );
        self.s.set_u64(
            at(base, SD_REDELEGATIONS_IN),
            SD_REDELEGATIONS_IN.1,
            staged.redelegations_in,
        );
    }

    /// How many staged delegates and redelegates move stake to `op`.
    pub fn staged_inbound(&mut self, op: Address) -> u64 {
        self.s.u64(map_address(slot(STAGED_INBOUND), op), 0)
    }

    pub fn set_staged_inbound(&mut self, op: Address, n: u64) {
        self.s.set_u64(map_address(slot(STAGED_INBOUND), op), 0, n);
    }

    pub fn last_total_power(&mut self) -> U256 {
        self.s.u256(slot(LAST_TOTAL_POWER))
    }

    pub fn set_last_total_power(&mut self, power: U256) {
        self.s.set_u256(slot(LAST_TOTAL_POWER), power);
    }

    /// The validators `delegator` delegates to.
    pub fn delegated_validators(delegator: Address) -> Set {
        Set {
            base: map_address(slot(DELEGATIONS_BY_DELEGATOR), delegator),
        }
    }

    /// The delegators of `op`.
    pub fn delegators(op: Address) -> Set {
        Set {
            base: map_address(slot(DELEGATIONS_BY_VALIDATOR), op),
        }
    }

    /// The delegation's shares, and whether it exists: a delegation may hold
    /// zero shares.
    pub fn delegation(&mut self, delegator: Address, op: Address) -> (U256, bool) {
        let shares = self.s.u256(delegation_slot(delegator, op));
        if !shares.is_zero() {
            return (shares, true);
        }
        let exists = Self::delegated_validators(delegator).contains(&mut self.s, address_key(op));
        (shares, exists)
    }

    pub fn set_delegation(&mut self, delegator: Address, op: Address, shares: U256) {
        self.s.set_u256(delegation_slot(delegator, op), shares);
        Self::delegated_validators(delegator).add(&mut self.s, address_key(op));
        Self::delegators(op).add(&mut self.s, address_key(delegator));
    }

    pub fn remove_delegation(&mut self, delegator: Address, op: Address) {
        self.s.set_u256(delegation_slot(delegator, op), U256::ZERO);
        Self::delegated_validators(delegator).remove(&mut self.s, address_key(op));
        Self::delegators(op).remove(&mut self.s, address_key(delegator));
    }

    pub fn unbonding_entry_count(&mut self, delegator: Address, op: Address) -> u64 {
        self.s.u64(unbonding_base(delegator, op), 0)
    }

    pub fn unbonding_entries(
        &mut self,
        delegator: Address,
        op: Address,
    ) -> Result<Vec<UnbondingEntry>, String> {
        let base = unbonding_base(delegator, op);
        let data = array_data(base);
        let n = self.s.u64(base, 0);
        if n > u64::from(u32::MAX) {
            return Err(format!("{ERR_INVALID_STORED_ENTRIES}: {n} entries"));
        }
        let mut out = Vec::new();
        let mut i = 0;
        while i < n && !self.failed() {
            let e = offset(data, i * UNBONDING_ENTRY_SLOTS);
            out.push(UnbondingEntry {
                creation_height: self.s.u64(at(e, UE_CREATION_HEIGHT), UE_CREATION_HEIGHT.1),
                completion_time: self.s.u64(at(e, UE_COMPLETION_TIME), UE_COMPLETION_TIME.1),
                initial_balance: self.s.u256(at(e, UE_INITIAL_BALANCE)),
                balance: self.s.u256(at(e, UE_BALANCE)),
            });
            i += 1;
        }
        Ok(out)
    }

    pub fn set_unbonding_entries(
        &mut self,
        delegator: Address,
        op: Address,
        entries: &[UnbondingEntry],
    ) {
        let base = unbonding_base(delegator, op);
        let data = array_data(base);
        let old = self.s.u64(base, 0);
        for (i, entry) in (0u64..).zip(entries) {
            self.set_unbonding_entry(offset(data, i * UNBONDING_ENTRY_SLOTS), entry);
        }
        let len = entries.len() as u64;
        let mut i = len * UNBONDING_ENTRY_SLOTS;
        while i < old.wrapping_mul(UNBONDING_ENTRY_SLOTS) && !self.failed() {
            self.s.set_word(offset(data, i), [0; 32]);
            i += 1;
        }
        self.s.set_u256(base, U256::from(len));
    }

    pub fn append_unbonding_entry(
        &mut self,
        delegator: Address,
        op: Address,
        entry: &UnbondingEntry,
    ) {
        let base = unbonding_base(delegator, op);
        let n = self.s.u64(base, 0);
        self.set_unbonding_entry(
            offset(array_data(base), n.wrapping_mul(UNBONDING_ENTRY_SLOTS)),
            entry,
        );
        self.s.set_u256(base, U256::from(n.wrapping_add(1)));
    }

    fn set_unbonding_entry(&mut self, e: U256, entry: &UnbondingEntry) {
        self.s.set_word(at(e, UE_CREATION_HEIGHT), [0; 32]);
        self.s.set_u64(
            at(e, UE_CREATION_HEIGHT),
            UE_CREATION_HEIGHT.1,
            entry.creation_height,
        );
        self.s.set_u64(
            at(e, UE_COMPLETION_TIME),
            UE_COMPLETION_TIME.1,
            entry.completion_time,
        );
        self.s
            .set_u256(at(e, UE_INITIAL_BALANCE), entry.initial_balance);
        self.s.set_u256(at(e, UE_BALANCE), entry.balance);
    }

    pub fn redelegation_entry_count(
        &mut self,
        delegator: Address,
        src: Address,
        dst: Address,
    ) -> U256 {
        self.s.u256(redelegation_count_slot(delegator, src, dst))
    }

    pub fn set_redelegation_entry_count(
        &mut self,
        delegator: Address,
        src: Address,
        dst: Address,
        n: U256,
    ) {
        self.s
            .set_u256(redelegation_count_slot(delegator, src, dst), n);
    }

    /// The open redelegation entries of `delegator` into `dst`.
    pub fn receiving_redelegations(&mut self, dst: Address, delegator: Address) -> U256 {
        self.s.u256(receiving_slot(dst, delegator))
    }

    pub fn set_receiving_redelegations(&mut self, dst: Address, delegator: Address, n: U256) {
        self.s.set_u256(receiving_slot(dst, delegator), n);
    }

    /// The delegator and validator of the unbonding queue entry at `e`.
    pub fn unbonding_queue_entry(&mut self, e: U256) -> (Address, Address) {
        (
            self.s.address_at(at(e, UQ_DELEGATOR), UQ_DELEGATOR.1),
            self.s.address_at(at(e, UQ_VALIDATOR), UQ_VALIDATOR.1),
        )
    }

    pub fn set_unbonding_queue_entry(&mut self, e: U256, delegator: Address, op: Address) {
        self.s
            .set_address_at(at(e, UQ_DELEGATOR), UQ_DELEGATOR.1, delegator);
        self.s
            .set_address_at(at(e, UQ_VALIDATOR), UQ_VALIDATOR.1, op);
    }

    pub fn queue(&mut self, q: Queue) -> QueueStore<'_, 's> {
        QueueStore { st: self, q }
    }
}

/// One of staking's three first-in first-out queues, its entries at indexes
/// `[head, tail)`.
#[derive(Debug, Clone, Copy)]
pub struct Queue {
    bounds: u64,
    entries: u64,
    width: u64,
}

impl Queue {
    pub const UNBONDING: Queue = Queue {
        bounds: UNBONDING_QUEUE_BOUNDS,
        entries: UNBONDING_QUEUE,
        width: UNBONDING_QUEUE_ENTRY_SLOTS,
    };
    pub const REDELEGATION: Queue = Queue {
        bounds: REDELEGATION_QUEUE_BOUNDS,
        entries: REDELEGATION_QUEUE,
        width: REDELEGATION_QUEUE_ENTRY_SLOTS,
    };
    pub const VALIDATOR: Queue = Queue {
        bounds: VALIDATOR_QUEUE_BOUNDS,
        entries: VALIDATOR_QUEUE,
        width: VALIDATOR_QUEUE_ENTRY_SLOTS,
    };
    pub const STAGED: Queue = Queue {
        bounds: STAGED_QUEUE_BOUNDS,
        entries: STAGED_QUEUE,
        width: STAGED_QUEUE_ENTRY_SLOTS,
    };
}

/// A queue in the staking contract's storage.
pub struct QueueStore<'q, 's> {
    st: &'q mut StakingStore<'s>,
    q: Queue,
}

impl QueueStore<'_, '_> {
    pub fn head(&mut self) -> u64 {
        self.st
            .s
            .u64(at(slot(self.q.bounds), QUEUE_HEAD), QUEUE_HEAD.1)
    }

    pub fn tail(&mut self) -> u64 {
        self.st
            .s
            .u64(at(slot(self.q.bounds), QUEUE_TAIL), QUEUE_TAIL.1)
    }

    /// Fails when the stored head is past the tail.
    pub fn check(&mut self) -> Result<(), String> {
        let (head, tail) = (self.head(), self.tail());
        if head > tail {
            return Err(format!("{ERR_QUEUE_CORRUPT}: head {head}, tail {tail}"));
        }
        Ok(())
    }

    /// The base slot of the entry at index `i`.
    pub fn entry(&self, i: u64) -> U256 {
        map_u64(slot(self.q.entries), i)
    }

    fn completion_time(&mut self, e: U256) -> u64 {
        self.st
            .s
            .u64(at(e, QUEUE_COMPLETION_TIME), QUEUE_COMPLETION_TIME.1)
    }

    /// The head entry, when it completes at or before `now`.
    pub fn due(&mut self, now: u64) -> Option<U256> {
        let head = self.head();
        if head >= self.tail() {
            return None;
        }
        let e = self.entry(head);
        (self.completion_time(e) <= now).then_some(e)
    }

    /// `t`, raised to the tail entry's completion time so the queue stays
    /// ordered.
    pub fn clamp(&mut self, t: u64) -> u64 {
        let (head, tail) = (self.head(), self.tail());
        if tail <= head {
            return t;
        }
        let e = self.entry(tail - 1);
        t.max(self.completion_time(e))
    }

    /// Appends an entry completing at `t`, returning its base slot.
    pub fn push(&mut self, t: u64) -> Result<U256, String> {
        let tail = self.tail();
        if tail == u64::MAX {
            return Err(ERR_QUEUE_EXHAUSTED.into());
        }
        let e = self.entry(tail);
        self.st
            .s
            .set_u64(at(e, QUEUE_COMPLETION_TIME), QUEUE_COMPLETION_TIME.1, t);
        let bounds = slot(self.q.bounds);
        self.st
            .s
            .set_u64(at(bounds, QUEUE_TAIL), QUEUE_TAIL.1, tail + 1);
        Ok(e)
    }

    /// Clears the head entry and moves the head past it.
    pub fn pop(&mut self) {
        let head = self.head();
        let e = self.entry(head);
        for i in 0..self.q.width {
            self.st.s.set_word(offset(e, i), [0; 32]);
        }
        let bounds = slot(self.q.bounds);
        self.st
            .s
            .set_u64(at(bounds, QUEUE_HEAD), QUEUE_HEAD.1, head.wrapping_add(1));
    }
}

/// Whether a validator of power `pa` at `a` comes before one of power `pb` at
/// `b`: higher power first, ties to the lower address.
pub fn ranks_before(pa: U256, a: Address, pb: U256, b: Address) -> bool {
    match pa.cmp(&pb) {
        std::cmp::Ordering::Equal => a < b,
        order => order.is_gt(),
    }
}

/// `validatorsByPower`: every unjailed validator in x/staking's power index
/// order. Each operation takes the indexed power of the validator it moves, so
/// it never reads that validator's tokens.
impl StakingStore<'_> {
    fn power_base() -> U256 {
        slot(VALIDATORS_BY_POWER)
    }

    pub fn power_len(&mut self) -> u64 {
        self.s.u64(Self::power_base(), 0)
    }

    /// The operator at index `i`, which must be below the length.
    pub fn power_at(&mut self, i: u64) -> Address {
        self.s
            .address_at(offset(array_data(Self::power_base()), i), 0)
    }

    fn power_set(&mut self, i: u64, op: Address) {
        self.s
            .set_word(offset(array_data(Self::power_base()), i), address_key(op));
    }

    /// The first index whose validator does not rank before `op` at `power`.
    fn power_search(&mut self, op: Address, power: U256) -> u64 {
        let (mut lo, mut hi) = (0, self.power_len());
        while lo < hi && !self.failed() {
            let mid = lo + (hi - lo) / 2;
            let v = self.power_at(mid);
            if v != op && ranks_before(self.validator_power(v), v, power, op) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The index of `op`, where its indexed power places it.
    pub fn power_find(&mut self, op: Address, indexed: U256) -> Result<u64, String> {
        let i = self.power_search(op, indexed);
        if i >= self.power_len() || self.power_at(i) != op {
            return Err(format!("{ERR_POWER_INDEX_CORRUPT}: {op}"));
        }
        Ok(i)
    }

    pub fn power_insert(&mut self, op: Address, power: U256) {
        let (i, n) = (self.power_search(op, power), self.power_len());
        let mut j = n;
        while j > i && !self.failed() {
            let prev = self.power_at(j - 1);
            self.power_set(j, prev);
            j -= 1;
        }
        self.power_set(i, op);
        self.s
            .set_u256(Self::power_base(), U256::from(n) + U256::from(1));
    }

    /// Takes out `op`, indexed at `indexed`.
    pub fn power_remove(&mut self, op: Address, indexed: U256) -> Result<(), String> {
        let i = self.power_find(op, indexed)?;
        let n = self.power_len();
        let mut j = i;
        while j + 1 < n && !self.failed() {
            let next = self.power_at(j + 1);
            self.power_set(j, next);
            j += 1;
        }
        self.s
            .set_word(offset(array_data(Self::power_base()), n - 1), [0; 32]);
        self.s.set_u256(Self::power_base(), U256::from(n - 1));
        Ok(())
    }

    /// Reorders `op` from indexed power `from` to `to`, one write per
    /// validator it passes.
    pub fn power_move(&mut self, op: Address, from: U256, to: U256) -> Result<(), String> {
        if from == to {
            return Ok(());
        }
        let start = self.power_find(op, from)?;
        let mut i = start;
        if to > from {
            while i > 0 && !self.failed() {
                let prev = self.power_at(i - 1);
                if !ranks_before(to, op, self.validator_power(prev), prev) {
                    break;
                }
                self.power_set(i, prev);
                i -= 1;
            }
        } else {
            let n = self.power_len();
            while i + 1 < n && !self.failed() {
                let next = self.power_at(i + 1);
                if !ranks_before(self.validator_power(next), next, to, op) {
                    break;
                }
                self.power_set(i, next);
                i += 1;
            }
        }
        if i != start {
            self.power_set(i, op);
        }
        Ok(())
    }
}

impl StakingStore<'_> {
    /// Sets `v`'s tokens and shares. A ranked `v` moves to its new place in
    /// the power index, and an unranked one that is not jailed is ranked if
    /// `rank` admits it.
    pub fn set_tokens_and_shares(
        &mut self,
        op: Address,
        v: &mut Validator,
        tokens: U256,
        shares: U256,
    ) -> Result<(), String> {
        if v.ranked {
            self.power_move(op, consensus_power(v.tokens), consensus_power(tokens))?;
        } else if !v.jailed {
            v.ranked = self.rank(op, consensus_power(tokens))?;
        }
        (v.tokens, v.delegator_shares) = (tokens, shares);
        self.set_validator(op, v);
        Ok(())
    }

    /// Adds `op`, which the power index does not hold, to it at `power`, and
    /// reports whether it did. It does so when `power` is positive and either
    /// fewer than `MAX_RANKED_VALIDATORS` are ranked or `op` ranks before the
    /// last of them, which then stops being ranked.
    fn rank(&mut self, op: Address, power: U256) -> Result<bool, String> {
        if power.is_zero() {
            return Ok(false);
        }
        let n = self.power_len();
        if n >= MAX_RANKED_VALIDATORS {
            let last = self.power_at(n - 1);
            if !ranks_before(power, op, self.validator_power(last), last) {
                return Ok(false);
            }
            self.unrank(last)?;
        }
        self.power_insert(op, power);
        Ok(true)
    }

    /// Takes `op`'s validator, which must be ranked, out of the power index.
    fn unrank(&mut self, op: Address) -> Result<(), String> {
        let mut v = self
            .validator(op)
            .ok_or_else(|| format!("{}: {op}", super::endblock::ERR_UNKNOWN_VALIDATOR))?;
        self.power_remove(op, consensus_power(v.tokens))?;
        v.ranked = false;
        self.set_validator(op, &v);
        Ok(())
    }

    /// Adds `amount` tokens to `v` and returns the shares they issue.
    pub fn add_tokens_from_delegation(
        &mut self,
        op: Address,
        v: &mut Validator,
        amount: U256,
    ) -> Result<U256, String> {
        let issued = if v.delegator_shares.is_zero() {
            Wide::from(amount) * Wide::from(dec::ONE)
        } else {
            v.shares_from_tokens(amount)?
        };
        let tokens = (Wide::from(v.tokens) + Wide::from(amount)).wrapping_to();
        let shares = (Wide::from(v.delegator_shares) + issued).wrapping_to();
        self.set_tokens_and_shares(op, v, tokens, shares)?;
        Ok(issued.wrapping_to())
    }

    /// Removes `shares` from `v` and returns the tokens they were worth.
    pub fn remove_delegation_shares(
        &mut self,
        op: Address,
        v: &mut Validator,
        shares: U256,
    ) -> Result<U256, String> {
        let Some(remaining) = v.delegator_shares.checked_sub(shares) else {
            return Err(format!(
                "{ERR_INSUFFICIENT_SHARES}: removing {shares} of {}",
                v.delegator_shares
            ));
        };
        let issued = v.unbonded_tokens(shares);
        let Some(tokens) = v.tokens.checked_sub(issued) else {
            return Err(format!(
                "{ERR_INSUFFICIENT_SHARES}: removing {issued} tokens of {}",
                v.tokens
            ));
        };
        self.set_tokens_and_shares(op, v, tokens, remaining)?;
        Ok(issued)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeMap;

    fn sub(m: Member, base: Member) -> Member {
        Member(m.0 - base.0, m.1)
    }

    /// The slots above against solc's layout of `StakingStorage.sol`.
    #[test]
    fn layout_matches_solc() {
        let layout: Value = serde_json::from_str(include_str!(
            "../../tests/testdata/staking_storage_layout.json"
        ))
        .unwrap();
        let num = |v: &Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let got: BTreeMap<&str, u64> = layout["storage"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                assert_eq!(e["offset"], 0, "{}", e["label"]);
                (e["label"].as_str().unwrap(), num(&e["slot"]))
            })
            .collect();
        let want = BTreeMap::from([
            ("lastValidators", LAST_VALIDATORS),
            ("lastTotalPower", LAST_TOTAL_POWER),
            ("epochValidators", EPOCH_VALIDATORS),
            ("validators", VALIDATORS),
            ("validatorSet", VALIDATOR_SET),
            (
                "validatorsByConsensusPubkey",
                VALIDATORS_BY_CONSENSUS_PUBKEY,
            ),
            ("validatorsByPower", VALIDATORS_BY_POWER),
            ("delegations", DELEGATIONS),
            ("delegationsByDelegator", DELEGATIONS_BY_DELEGATOR),
            ("delegationsByValidator", DELEGATIONS_BY_VALIDATOR),
            ("unbondingDelegations", UNBONDING_DELEGATIONS),
            ("redelegationEntryCounts", REDELEGATION_ENTRY_COUNTS),
            ("redelegationsByValDst", REDELEGATIONS_BY_VAL_DST),
            ("unbondingQueueBounds", UNBONDING_QUEUE_BOUNDS),
            ("unbondingQueue", UNBONDING_QUEUE),
            ("redelegationQueueBounds", REDELEGATION_QUEUE_BOUNDS),
            ("redelegationQueue", REDELEGATION_QUEUE),
            ("validatorQueueBounds", VALIDATOR_QUEUE_BOUNDS),
            ("validatorQueue", VALIDATOR_QUEUE),
            ("currentEpoch", CURRENT_EPOCH),
            ("stagedQueueBounds", STAGED_QUEUE_BOUNDS),
            ("stagedQueue", STAGED_QUEUE),
            ("stagedDelegations", STAGED_DELEGATIONS),
            ("stagedInbound", STAGED_INBOUND),
            ("stagedWork", STAGED_WORK),
            ("params", PARAMS),
            ("migrating", 29),
            ("migrationCursor", 30),
            ("migrationFailures", 31),
            ("pendingCommissionSet", PENDING_COMMISSION_SET),
            ("pendingCommissions", PENDING_COMMISSIONS),
        ]);
        assert_eq!(got, want);

        // Description and Commission are read through Validator's flattened
        // members.
        type Struct<'a> = (Vec<(&'a str, Member)>, u64);
        let structs: BTreeMap<&str, Struct> = BTreeMap::from([
            (
                "struct StakingStorage.Validator",
                (
                    vec![
                        ("consensusPubkey", V_CONSENSUS_PUBKEY),
                        ("jailed", V_JAILED),
                        ("status", V_STATUS),
                        ("unranked", V_UNRANKED),
                        ("tokens", V_TOKENS),
                        ("delegatorShares", V_DELEGATOR_SHARES),
                        ("description", V_MONIKER),
                        ("unbondingHeight", V_UNBONDING_HEIGHT),
                        ("unbondingTime", V_UNBONDING_TIME),
                        ("commission", V_COMMISSION_RATE),
                        ("minSelfDelegation", V_MIN_SELF_DELEGATION),
                    ],
                    VALIDATOR_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.Description",
                (
                    vec![
                        ("moniker", sub(V_MONIKER, V_MONIKER)),
                        ("identity", sub(V_IDENTITY, V_MONIKER)),
                        ("website", sub(V_WEBSITE, V_MONIKER)),
                        ("securityContact", sub(V_SECURITY_CONTACT, V_MONIKER)),
                        ("details", sub(V_DETAILS, V_MONIKER)),
                    ],
                    5,
                ),
            ),
            (
                "struct StakingStorage.Commission",
                (
                    vec![
                        ("commissionRates", sub(V_COMMISSION_RATE, V_COMMISSION_RATE)),
                        ("updateTime", sub(V_COMMISSION_UPDATE, V_COMMISSION_RATE)),
                    ],
                    4,
                ),
            ),
            (
                "struct StakingStorage.CommissionRates",
                (
                    vec![
                        ("rate", sub(V_COMMISSION_RATE, V_COMMISSION_RATE)),
                        ("maxRate", sub(V_COMMISSION_MAX_RATE, V_COMMISSION_RATE)),
                        (
                            "maxChangeRate",
                            sub(V_COMMISSION_MAX_CHANGE, V_COMMISSION_RATE),
                        ),
                    ],
                    3,
                ),
            ),
            (
                "struct StakingStorage.ValidatorPower",
                (vec![("operator", VP_OPERATOR), ("power", VP_POWER)], 1),
            ),
            (
                "struct StakingStorage.EpochValidator",
                (
                    vec![
                        ("operator", EV_OPERATOR),
                        ("power", EV_POWER),
                        ("consensusPubkey", EV_CONSENSUS_PUBKEY),
                    ],
                    EPOCH_VALIDATOR_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.Delegation",
                (vec![("shares", Member(0, 0))], 1),
            ),
            (
                "struct StakingStorage.UnbondingDelegationEntry",
                (
                    vec![
                        ("creationHeight", UE_CREATION_HEIGHT),
                        ("completionTime", UE_COMPLETION_TIME),
                        ("initialBalance", UE_INITIAL_BALANCE),
                        ("balance", UE_BALANCE),
                    ],
                    UNBONDING_ENTRY_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.UnbondingQueueEntry",
                (
                    vec![
                        ("completionTime", QUEUE_COMPLETION_TIME),
                        ("delegator", UQ_DELEGATOR),
                        ("validator", UQ_VALIDATOR),
                    ],
                    UNBONDING_QUEUE_ENTRY_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.RedelegationQueueEntry",
                (
                    vec![
                        ("completionTime", QUEUE_COMPLETION_TIME),
                        ("delegator", RQ_DELEGATOR),
                        ("creationHeight", RQ_CREATION_HEIGHT),
                        ("srcValidator", RQ_SRC_VALIDATOR),
                        ("dstValidator", RQ_DST_VALIDATOR),
                        ("initialBalance", RQ_INITIAL_BALANCE),
                        ("sharesDst", RQ_SHARES_DST),
                    ],
                    REDELEGATION_QUEUE_ENTRY_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.StagedOperation",
                (
                    vec![
                        ("epoch", QUEUE_COMPLETION_TIME),
                        ("kind", SO_KIND),
                        ("delegator", SO_DELEGATOR),
                        ("validator", SO_VALIDATOR),
                        ("dstValidator", SO_DST_VALIDATOR),
                        ("amount", SO_AMOUNT),
                    ],
                    STAGED_QUEUE_ENTRY_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.StagedDelegation",
                (
                    vec![
                        ("sharesOut", SD_SHARES_OUT),
                        ("undelegations", SD_UNDELEGATIONS),
                        ("redelegationsOut", SD_REDELEGATIONS_OUT),
                        ("redelegationsIn", SD_REDELEGATIONS_IN),
                    ],
                    2,
                ),
            ),
            (
                "struct StakingStorage.Params",
                (
                    vec![
                        ("unbondingTime", P_UNBONDING_TIME),
                        ("maxValidators", P_MAX_VALIDATORS),
                        ("maxEntries", P_MAX_ENTRIES),
                        ("maxVotingPowerRatio", P_MAX_VOTING_POWER_RATIO),
                        (
                            "maxVotingPowerEnforcementThreshold",
                            P_MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD,
                        ),
                    ],
                    3,
                ),
            ),
            (
                "struct StakingStorage.ValidatorQueueEntry",
                (
                    vec![
                        ("completionTime", QUEUE_COMPLETION_TIME),
                        ("unbondingHeight", VQ_UNBONDING_HEIGHT),
                        ("operator", VQ_OPERATOR),
                    ],
                    VALIDATOR_QUEUE_ENTRY_SLOTS,
                ),
            ),
            (
                "struct StakingStorage.QueueBounds",
                (vec![("head", QUEUE_HEAD), ("tail", QUEUE_TAIL)], 1),
            ),
            (
                "struct StakingStorage.PendingCommission",
                (
                    vec![("rate", PC_RATE), ("epoch", PC_EPOCH)],
                    PENDING_COMMISSION_SLOTS,
                ),
            ),
            (
                "struct AddressSet",
                (
                    vec![("values", Member(0, 0)), ("positions", Member(1, 0))],
                    2,
                ),
            ),
        ]);
        let mut seen = 0;
        for typ in layout["types"].as_object().unwrap().values() {
            let Some(members) = typ.get("members").and_then(Value::as_array) else {
                continue;
            };
            if members.is_empty() {
                continue;
            }
            let label = typ["label"].as_str().unwrap();
            let (want, slots) = structs
                .get(label)
                .unwrap_or_else(|| panic!("{label} has no layout"));
            let got: BTreeMap<&str, Member> = members
                .iter()
                .map(|e| {
                    let off = e["offset"].as_u64().unwrap() as usize;
                    (e["label"].as_str().unwrap(), Member(num(&e["slot"]), off))
                })
                .collect();
            assert_eq!(got, want.iter().copied().collect(), "{label}");
            assert_eq!(num(&typ["numberOfBytes"]), slots * 32, "{label}");
            seen += 1;
        }
        assert_eq!(seen, structs.len());
    }
}
