//! sei-chain's params contract at `0x1013`: governance, staking, EVM and distribution parameters,
//! read by flat key and changed only by passed proposals.

use alloy_primitives::{address, Address, U256};
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use crate::abi::{self, Token};
use crate::solstorage::{offset, slot, Store};

pub const ADDRESS: Address = address!("0000000000000000000000000000000000001013");

const UNKNOWN_METHOD_GAS: u64 = 3_000;
const QUERY_GAS: u64 = 1_000;
const QUERY_BYTE_GAS: u64 = 3;
const INVALID: &str = "invalid param value";

const NANOS_PER_SECOND: u64 = 1_000_000_000;
pub const MIN_PERIOD: u64 = NANOS_PER_SECOND;
pub const MAX_PERIOD: u64 = 1 << 62;
pub const MAX_VOTING_PERIOD: u64 = 30 * 24 * 3_600 * NANOS_PER_SECOND;
pub const MIN_CHANGED_VOTING_PERIOD: u64 = 5 * 60 * NANOS_PER_SECOND;
const WEI_PER_USEI: U256 = U256::from_limbs([1_000_000_000_000, 0, 0, 0]);
const DEC_ONE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const MAX_QUORUM: U256 = U256::from_limbs([800_000_000_000_000_000, 0, 0, 0]);
const MAX_THRESHOLD: U256 = MAX_QUORUM;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dec,
    Duration,
    Coins,
    Int,
    Uint64,
    Uint32,
    Bool,
    Address,
}

impl Kind {
    pub fn sol_type(self) -> &'static str {
        match self {
            Kind::Bool => "bool",
            Kind::Address => "address",
            Kind::Uint32 => "uint32",
            Kind::Duration | Kind::Uint64 => "uint64",
            Kind::Dec | Kind::Coins | Kind::Int => "uint256",
        }
    }

    fn bits(self) -> usize {
        match self {
            Kind::Bool => 1,
            Kind::Address => 160,
            Kind::Uint32 => 32,
            Kind::Duration | Kind::Uint64 => 64,
            Kind::Dec | Kind::Coins | Kind::Int => 256,
        }
    }

    /// The bytes the param takes in its slot: a bool's one bit takes a whole
    /// byte.
    fn width(self) -> usize {
        self.bits().div_ceil(8)
    }
}

#[derive(Debug)]
pub struct Param {
    pub key: &'static str,
    pub kind: Kind,
    slot: u64,
    offset: usize,
    least: u64,
}

#[derive(Debug)]
pub struct Subspace {
    pub name: &'static str,
    slot: u64,
    pub params: &'static [Param],
    check: fn(&Values) -> Result<(), String>,
}

impl Param {
    fn value_in(&self, word: &[u8; 32]) -> U256 {
        let end = 32 - self.offset;
        U256::from_be_slice(&word[end - self.kind.width()..end])
    }
}

const fn param(key: &'static str, kind: Kind, slot: u64, offset: usize) -> Param {
    Param {
        key,
        kind,
        slot,
        offset,
        least: 0,
    }
}

const MIN_DEPOSIT: &str = "depositparams.min_deposit";
const MAX_DEPOSIT_PERIOD: &str = "depositparams.max_deposit_period";
const MIN_EXPEDITED_DEPOSIT: &str = "depositparams.min_expedited_deposit";
const VOTING_PERIOD: &str = "votingparams.voting_period";
const EXPEDITED_VOTING_PERIOD: &str = "votingparams.expedited_voting_period";
const QUORUM: &str = "tallyparams.quorum";
const THRESHOLD: &str = "tallyparams.threshold";
const VETO_THRESHOLD: &str = "tallyparams.veto_threshold";
const EXPEDITED_QUORUM: &str = "tallyparams.expedited_quorum";
const EXPEDITED_THRESHOLD: &str = "tallyparams.expedited_threshold";

pub static GOV: Subspace = Subspace {
    name: "gov",
    slot: 0,
    params: &[
        param(MIN_DEPOSIT, Kind::Coins, 1, 0),
        param(MAX_DEPOSIT_PERIOD, Kind::Duration, 0, 0),
        param(MIN_EXPEDITED_DEPOSIT, Kind::Coins, 2, 0),
        Param {
            least: MIN_CHANGED_VOTING_PERIOD,
            ..param(VOTING_PERIOD, Kind::Duration, 0, 8)
        },
        param(EXPEDITED_VOTING_PERIOD, Kind::Duration, 0, 16),
        param(QUORUM, Kind::Dec, 3, 0),
        param(THRESHOLD, Kind::Dec, 4, 0),
        param(VETO_THRESHOLD, Kind::Dec, 5, 0),
        param(EXPEDITED_QUORUM, Kind::Dec, 6, 0),
        param(EXPEDITED_THRESHOLD, Kind::Dec, 7, 0),
    ],
    check: |v| Gov::from_values(v).validate(),
};

const UNBONDING_TIME: &str = "UnbondingTime";
const MAX_VALIDATORS: &str = "MaxValidators";
const MAX_ENTRIES: &str = "MaxEntries";
const MAX_VOTING_POWER: &str = "MaxVotingPower";
const MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD: &str = "MaxVotingPowerEnforcementThreshold";
const CREATE_VALIDATOR_ENABLED: &str = "CreateValidatorEnabled";

pub static STAKING: Subspace = Subspace {
    name: "staking",
    slot: 16,
    params: &[
        param(UNBONDING_TIME, Kind::Duration, 0, 0),
        param(MAX_VALIDATORS, Kind::Uint32, 0, 8),
        param(MAX_ENTRIES, Kind::Uint32, 0, 12),
        param(MAX_VOTING_POWER, Kind::Dec, 1, 0),
        param(MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD, Kind::Int, 2, 0),
        // Sei V2 has no such key. It keeps createValidator off until a
        // validator it creates can be reached by the rest of the committee.
        param(CREATE_VALIDATOR_ENABLED, Kind::Bool, 3, 0),
    ],
    check: |v| Staking::from_values(v).validate(),
};

const MAX_INCREASE: &str = "KeyMaxDynamicBaseFeeUpwardAdjustment";
const MAX_DECREASE: &str = "KeyMaxDynamicBaseFeeDownwardAdjustment";
const MIN_FEE_PER_GAS: &str = "KeyMinFeePerGas";
const BASE_FEE_LAG: &str = "KeyBaseFeeLag";

/// The least downward base fee adjustment, 0.0001.
const MIN_DECREASE: u64 = 100_000_000_000_000;
pub const MAX_BASE_FEE_LAG: u32 = 16;

pub static EVM: Subspace = Subspace {
    name: "evm",
    slot: 27,
    params: &[
        param(MAX_INCREASE, Kind::Dec, 0, 0),
        Param {
            least: MIN_DECREASE,
            ..param(MAX_DECREASE, Kind::Dec, 1, 0)
        },
        param(MIN_FEE_PER_GAS, Kind::Dec, 2, 0),
        param(BASE_FEE_LAG, Kind::Uint32, 3, 0),
    ],
    check: |v| Evm::from_values(v).validate(),
};

const WITHDRAW_ADDR_ENABLED: &str = "withdrawaddrenabled";
const DAO_ADDRESS: &str = "daoaddress";

pub static DISTRIBUTION: Subspace = Subspace {
    name: "distribution",
    slot: 37,
    params: &[
        param(WITHDRAW_ADDR_ENABLED, Kind::Bool, 0, 0),
        param(DAO_ADDRESS, Kind::Address, 0, 1),
    ],
    check: |v| Distribution::from_values(v).validate(),
};

const AUTOBAHN_EPOCH_LENGTH: &str = "epoch_length";
const AUTOBAHN_VIEW_TIMEOUT: &str = "view_timeout";
const AUTOBAHN_ROAD_INTERVAL: &str = "road_interval";
const AUTOBAHN_LANE_RANGE_CAP: &str = "lane_range_cap";
const AUTOBAHN_LANE_BUFFER_CAP: &str = "lane_buffer_cap";
const AUTOBAHN_MAX_GAS: &str = "max_gas";
const AUTOBAHN_MAX_GAS_WANTED: &str = "max_gas_wanted";
const AUTOBAHN_MAX_TXS: &str = "max_txs";

/// The maximum `epoch_length` governance may set. Genesis may set a longer one.
pub const MAX_AUTOBAHN_EPOCH_LENGTH: u64 = 1_080_000;
const MAX_LANE_RANGE_CAP: u64 = 20;
const MAX_TXS_PER_LANE_BLOCK: u64 = 2_000;

pub static AUTOBAHN: Subspace = Subspace {
    name: "autobahn",
    slot: 46,
    params: &[
        param(AUTOBAHN_EPOCH_LENGTH, Kind::Uint64, 0, 0),
        param(AUTOBAHN_VIEW_TIMEOUT, Kind::Duration, 0, 8),
        param(AUTOBAHN_ROAD_INTERVAL, Kind::Duration, 0, 16),
        param(AUTOBAHN_LANE_RANGE_CAP, Kind::Uint64, 0, 24),
        param(AUTOBAHN_LANE_BUFFER_CAP, Kind::Uint64, 1, 0),
        param(AUTOBAHN_MAX_GAS, Kind::Uint64, 1, 8),
        param(AUTOBAHN_MAX_GAS_WANTED, Kind::Uint64, 1, 16),
        param(AUTOBAHN_MAX_TXS, Kind::Uint64, 1, 24),
    ],
    check: check_autobahn,
};

static SUBSPACES: [&Subspace; 5] = [&GOV, &STAKING, &EVM, &DISTRIBUTION, &AUTOBAHN];

/// The number of params across every subspace.
pub fn key_count() -> usize {
    SUBSPACES.iter().map(|s| s.params.len()).sum()
}

/// A subspace's values, in its params' order.
type Values = Vec<U256>;

impl Subspace {
    fn index(&self, key: &[u8]) -> Option<usize> {
        self.params.iter().position(|p| p.key.as_bytes() == key)
    }

    fn slot_of(&self, p: &Param) -> U256 {
        offset(slot(self.slot), p.slot)
    }

    fn get(&self, store: &mut Store<'_>, p: &Param) -> U256 {
        p.value_in(&store.word(self.slot_of(p)))
    }

    fn set(&self, store: &mut Store<'_>, p: &Param, value: U256) {
        let slot = self.slot_of(p);
        let mut word = store.word(slot);
        let end = 32 - p.offset;
        let bytes = value.to_be_bytes::<32>();
        let width = p.kind.width();
        word[end - width..end].copy_from_slice(&bytes[32 - width..]);
        store.set_word(slot, word);
    }

    fn read(&self, store: &mut Store<'_>) -> Values {
        self.params.iter().map(|p| self.get(store, p)).collect()
    }

    fn validate(&self, values: &Values) -> Result<(), String> {
        for (p, value) in self.params.iter().zip(values) {
            if value.bit_len() > p.kind.bits() {
                return Err(format!(
                    "{INVALID}: {} does not fit {}",
                    p.key,
                    p.kind.sol_type()
                ));
            }
        }
        (self.check)(values)
    }
}

fn lookup(name: &[u8], key: &[u8]) -> Result<(&'static Subspace, usize), String> {
    let Some(subspace) = SUBSPACES.iter().find(|s| s.name.as_bytes() == name) else {
        return Err(format!(
            "unknown param subspace: {}",
            abi::go_quote(name, 64)
        ));
    };
    let Some(index) = subspace.index(key) else {
        return Err(format!(
            "unknown param key: {}/{}",
            abi::go_quote(name, 64),
            abi::go_quote(key, 64)
        ));
    };
    Ok((subspace, index))
}

fn store(state: &mut dyn NativeState) -> Store<'_> {
    Store {
        state,
        address: ADDRESS,
    }
}

/// A proposed change: `value` is the new value as one ABI word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub subspace: Vec<u8>,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

struct Update {
    subspace: &'static Subspace,
    index: usize,
    value: U256,
}

fn resolve(changes: &[Change]) -> Result<Vec<Update>, String> {
    if changes.is_empty() {
        return Err("at least one parameter change must be specified".into());
    }
    let mut updates: Vec<Update> = Vec::with_capacity(changes.len());
    for change in changes {
        let (subspace, index) = lookup(&change.subspace, &change.key)?;
        let p = &subspace.params[index];
        if updates
            .iter()
            .any(|u| std::ptr::eq(u.subspace, subspace) && u.index == index)
        {
            return Err(format!(
                "param changed more than once: {}/{}",
                subspace.name, p.key
            ));
        }
        let value = decode(p, &change.value)
            .map_err(|error| format!("{}/{}: {error}", subspace.name, p.key))?;
        updates.push(Update {
            subspace,
            index,
            value,
        });
    }
    Ok(updates)
}

fn decode(p: &Param, value: &[u8]) -> Result<U256, String> {
    if value.len() != 32 {
        return Err(format!("{INVALID}: {} bytes, want 32", value.len()));
    }
    let value = U256::from_be_slice(value);
    if value.bit_len() > p.kind.bits() {
        return Err(format!("{INVALID}: does not fit {}", p.kind.sol_type()));
    }
    if value < U256::from(p.least) {
        return Err(format!("{INVALID}: must be at least {}", p.least));
    }
    Ok(value)
}

fn plan(state: &mut dyn NativeState, changes: &[Change]) -> Result<Vec<Update>, String> {
    let updates = resolve(changes)?;
    let mut store = store(state);
    let mut working: Vec<(&'static Subspace, Values)> = Vec::new();
    for update in &updates {
        let at = match working
            .iter()
            .position(|(s, _)| std::ptr::eq(*s, update.subspace))
        {
            Some(at) => at,
            None => {
                // Only genesis may start distribution, never a governance change.
                if std::ptr::eq(update.subspace, &DISTRIBUTION) && !has_distribution(store.state) {
                    return Err("param subspace's params are not written: distribution".into());
                }
                working.push((update.subspace, update.subspace.read(&mut store)));
                working.len() - 1
            }
        };
        working[at].1[update.index] = update.value;
    }
    for (subspace, values) in &working {
        subspace
            .validate(values)
            .map_err(|error| format!("{INVALID}: {}: {error}", subspace.name))?;
    }
    Ok(updates)
}

/// Checks `changes` without reading state.
pub fn check_changes(changes: &[Change]) -> Result<(), String> {
    resolve(changes).map(drop)
}

fn check_deferred_dao(updates: &[Update]) -> Result<(), String> {
    for update in updates {
        if std::ptr::eq(update.subspace, &DISTRIBUTION)
            && update.subspace.params[update.index].key == DAO_ADDRESS
        {
            crate::distribution::validate_deferred_dao(Address::from_word(update.value.into()))?;
        }
    }
    Ok(())
}

fn check_deferred_autobahn(updates: &[Update], offset: u64) -> Result<(), String> {
    for update in updates {
        if std::ptr::eq(update.subspace, &AUTOBAHN)
            && update.subspace.params[update.index].key == "epoch_length"
            && update.value.saturating_to::<u64>() <= offset
        {
            return Err(format!(
                "{INVALID}: autobahn: epoch_length must exceed settlement_offset {offset}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_deferred_changes(changes: &[Change], offset: u64) -> Result<(), String> {
    let updates = resolve(changes)?;
    check_deferred_dao(&updates)?;
    check_deferred_autobahn(&updates, offset)
}

/// Governance dispatch has already checked the proposal's DAO against its
/// configured mode. Avoid an extra metered storage read during submission.
pub(crate) fn check_proposal_values(
    state: &mut dyn NativeState,
    changes: &[Change],
) -> Result<(), String> {
    plan(state, changes).map(drop)
}

fn checked_plan(state: &mut dyn NativeState, changes: &[Change]) -> Result<Vec<Update>, String> {
    let updates = plan(state, changes)?;
    // Both preflight and execution use the mode committed in state, including
    // for proposals loaded from a snapshot.
    if let Some(offset) =
        crate::distribution::storage::DistributionStore::new(state).settlement_offset()
    {
        check_deferred_dao(&updates)?;
        check_deferred_autobahn(&updates, offset)?;
    }
    Ok(updates)
}

/// Checks `changes` against the current values and settlement policy.
pub fn check(state: &mut dyn NativeState, changes: &[Change]) -> Result<(), String> {
    checked_plan(state, changes).map(drop)
}

pub fn apply(state: &mut dyn NativeState, changes: &[Change]) -> Result<(), String> {
    let updates = checked_plan(state, changes)?;
    let mut store = store(state);
    for update in updates {
        let p = &update.subspace.params[update.index];
        update.subspace.set(&mut store, p, update.value);
    }
    Ok(())
}

/// Gov's params: periods in nanoseconds, deposits in wei, ratios scaled by 1e18.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gov {
    pub max_deposit_period: u64,
    pub voting_period: u64,
    pub expedited_voting_period: u64,
    pub min_deposit: U256,
    pub min_expedited_deposit: U256,
    pub quorum: U256,
    pub threshold: U256,
    pub veto_threshold: U256,
    pub expedited_quorum: U256,
    pub expedited_threshold: U256,
}

impl Gov {
    fn from_values(v: &Values) -> Self {
        let get = |key: &str| v[GOV.index(key.as_bytes()).expect("declared")];
        let period = |key: &str| get(key).saturating_to::<u64>();
        Gov {
            max_deposit_period: period(MAX_DEPOSIT_PERIOD),
            voting_period: period(VOTING_PERIOD),
            expedited_voting_period: period(EXPEDITED_VOTING_PERIOD),
            min_deposit: get(MIN_DEPOSIT),
            min_expedited_deposit: get(MIN_EXPEDITED_DEPOSIT),
            quorum: get(QUORUM),
            threshold: get(THRESHOLD),
            veto_threshold: get(VETO_THRESHOLD),
            expedited_quorum: get(EXPEDITED_QUORUM),
            expedited_threshold: get(EXPEDITED_THRESHOLD),
        }
    }

    fn values(&self) -> Values {
        GOV.params
            .iter()
            .map(|p| match p.key {
                MAX_DEPOSIT_PERIOD => U256::from(self.max_deposit_period),
                VOTING_PERIOD => U256::from(self.voting_period),
                EXPEDITED_VOTING_PERIOD => U256::from(self.expedited_voting_period),
                MIN_DEPOSIT => self.min_deposit,
                MIN_EXPEDITED_DEPOSIT => self.min_expedited_deposit,
                QUORUM => self.quorum,
                THRESHOLD => self.threshold,
                VETO_THRESHOLD => self.veto_threshold,
                EXPEDITED_QUORUM => self.expedited_quorum,
                _ => self.expedited_threshold,
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        for (name, v) in [
            ("voting_period", self.voting_period),
            ("expedited_voting_period", self.expedited_voting_period),
            ("max_deposit_period", self.max_deposit_period),
        ] {
            if !(MIN_PERIOD..=MAX_PERIOD).contains(&v) {
                return Err(format!(
                    "{name} must be in {MIN_PERIOD}..{MAX_PERIOD} nanoseconds"
                ));
            }
        }
        if self.voting_period > MAX_VOTING_PERIOD {
            return Err(format!(
                "voting_period must be at most {MAX_VOTING_PERIOD} nanoseconds"
            ));
        }
        if self.expedited_voting_period >= self.voting_period {
            return Err("expedited_voting_period must be below voting_period".into());
        }
        for (name, v) in [
            ("min_deposit", self.min_deposit),
            ("min_expedited_deposit", self.min_expedited_deposit),
        ] {
            if v.is_zero() || !(v % WEI_PER_USEI).is_zero() {
                return Err(format!(
                    "{name} must be a positive whole number of usei, in wei"
                ));
            }
        }
        let max_min_deposit = WEI_PER_USEI * U256::from(1_000_000_000_000u64);
        if self.min_deposit > max_min_deposit {
            return Err(format!("min_deposit must be at most {max_min_deposit} wei"));
        }
        if self.min_expedited_deposit <= self.min_deposit {
            return Err("min_expedited_deposit must be above min_deposit".into());
        }
        for (name, v) in [
            ("quorum", self.quorum),
            ("expedited_quorum", self.expedited_quorum),
        ] {
            if v > DEC_ONE {
                return Err(format!("{name} must be in 0..1"));
            }
        }
        for (name, v) in [
            ("threshold", self.threshold),
            ("veto_threshold", self.veto_threshold),
            ("expedited_threshold", self.expedited_threshold),
        ] {
            if v.is_zero() || v > DEC_ONE {
                return Err(format!("{name} must be above 0 and at most 1"));
            }
        }
        if self.quorum > MAX_QUORUM {
            return Err(format!("quorum must be at most {MAX_QUORUM}"));
        }
        if self.threshold > MAX_THRESHOLD {
            return Err(format!("threshold must be at most {MAX_THRESHOLD}"));
        }
        if self.expedited_quorum <= self.quorum {
            return Err("expedited_quorum must be above quorum".into());
        }
        if self.expedited_threshold <= self.threshold {
            return Err("expedited_threshold must be above threshold".into());
        }
        Ok(())
    }
}

/// The most validators staking may bond: the most members an Autobahn
/// committee holds.
pub const MAX_BONDED_VALIDATORS: u32 = 100;

/// Staking's params: the unbonding time in nanoseconds, the max voting power
/// ratio scaled by 1e18, and its enforcement threshold in consensus power.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Staking {
    pub unbonding_time: u64,
    pub max_validators: u32,
    pub max_entries: u32,
    pub max_voting_power_ratio: U256,
    pub max_voting_power_enforcement_threshold: U256,
    /// Whether staking's createValidator accepts calls.
    pub create_validator_enabled: bool,
}

impl Staking {
    fn from_values(v: &Values) -> Self {
        let get = |key: &str| v[STAKING.index(key.as_bytes()).expect("declared")];
        Staking {
            unbonding_time: get(UNBONDING_TIME).saturating_to(),
            max_validators: get(MAX_VALIDATORS).saturating_to(),
            max_entries: get(MAX_ENTRIES).saturating_to(),
            max_voting_power_ratio: get(MAX_VOTING_POWER),
            max_voting_power_enforcement_threshold: get(MAX_VOTING_POWER_ENFORCEMENT_THRESHOLD),
            create_validator_enabled: !get(CREATE_VALIDATOR_ENABLED).is_zero(),
        }
    }

    fn values(&self) -> Values {
        STAKING
            .params
            .iter()
            .map(|p| match p.key {
                UNBONDING_TIME => U256::from(self.unbonding_time),
                MAX_VALIDATORS => U256::from(self.max_validators),
                MAX_ENTRIES => U256::from(self.max_entries),
                MAX_VOTING_POWER => self.max_voting_power_ratio,
                CREATE_VALIDATOR_ENABLED => U256::from(self.create_validator_enabled),
                _ => self.max_voting_power_enforcement_threshold,
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_PERIOD..=MAX_PERIOD).contains(&self.unbonding_time) {
            return Err(format!(
                "unbonding_time must be in {MIN_PERIOD}..{MAX_PERIOD} nanoseconds"
            ));
        }
        if !(1..=MAX_BONDED_VALIDATORS).contains(&self.max_validators) {
            return Err(format!(
                "max_validators must be in 1..{MAX_BONDED_VALIDATORS}"
            ));
        }
        if self.max_entries == 0 {
            return Err("max_entries must be positive".into());
        }
        let ratio = self.max_voting_power_ratio;
        if ratio.is_zero() || ratio > DEC_ONE {
            return Err("max_voting_power_ratio must be above 0 and at most 1".into());
        }
        Ok(())
    }
}

pub fn read_staking(state: &mut dyn NativeState) -> Staking {
    Staking::from_values(&STAKING.read(&mut store(state)))
}

pub fn has_staking(state: &mut dyn NativeState) -> bool {
    let p = &STAKING.params[STAKING.index(UNBONDING_TIME.as_bytes()).expect("declared")];
    !STAKING.get(&mut store(state), p).is_zero()
}

/// Whether staking's createValidator accepts calls, as the param stands now.
pub fn create_validator_enabled(state: &mut dyn NativeState) -> bool {
    let p = &STAKING.params[STAKING
        .index(CREATE_VALIDATOR_ENABLED.as_bytes())
        .expect("declared")];
    !STAKING.get(&mut store(state), p).is_zero()
}

pub fn write_staking(state: &mut dyn NativeState, staking: &Staking) -> Result<(), String> {
    if has_staking(state) {
        return Err("staking's params are already written".into());
    }
    let values = staking.values();
    STAKING.validate(&values)?;
    let mut store = store(state);
    for (p, value) in STAKING.params.iter().zip(values) {
        STAKING.set(&mut store, p, value);
    }
    Ok(())
}

/// Distribution's two parameters are packed in the same Solidity slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distribution {
    pub withdraw_addr_enabled: bool,
    pub dao_address: Address,
}

impl Distribution {
    fn from_values(values: &Values) -> Self {
        Self {
            withdraw_addr_enabled: !values[0].is_zero(),
            dao_address: Address::from_word(values[1].into()),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.dao_address.is_zero() {
            return Err(format!("{DAO_ADDRESS} must not be the zero address"));
        }
        Ok(())
    }
}

pub fn read_distribution(state: &mut dyn NativeState) -> Distribution {
    Distribution::from_values(&DISTRIBUTION.read(&mut store(state)))
}

pub fn has_distribution(state: &mut dyn NativeState) -> bool {
    let p = &DISTRIBUTION.params[DISTRIBUTION
        .index(DAO_ADDRESS.as_bytes())
        .expect("declared")];
    !DISTRIBUTION.get(&mut store(state), p).is_zero()
}

pub fn write_distribution(state: &mut dyn NativeState, d: &Distribution) -> Result<(), String> {
    if has_distribution(state) {
        return Err("distribution's params are already written".into());
    }
    d.validate()?;
    let mut store = store(state);
    let values = [
        U256::from(u8::from(d.withdraw_addr_enabled)),
        U256::from_be_slice(d.dao_address.as_slice()),
    ];
    for (p, value) in DISTRIBUTION.params.iter().zip(values) {
        DISTRIBUTION.set(&mut store, p, value);
    }
    Ok(())
}

pub fn read_gov(state: &mut dyn NativeState) -> Gov {
    Gov::from_values(&GOV.read(&mut store(state)))
}

pub fn has_gov(state: &mut dyn NativeState) -> bool {
    let p = &GOV.params[GOV.index(VOTING_PERIOD.as_bytes()).expect("declared")];
    !GOV.get(&mut store(state), p).is_zero()
}

pub fn write_gov(state: &mut dyn NativeState, gov: &Gov) -> Result<(), String> {
    if has_gov(state) {
        return Err("gov's params are already written".into());
    }
    let values = gov.values();
    GOV.validate(&values)?;
    let mut store = store(state);
    for (p, value) in GOV.params.iter().zip(values) {
        GOV.set(&mut store, p, value);
    }
    Ok(())
}

/// The base fee parameters, each adjustment and the minimum fee per gas
/// scaled by 1e18.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evm {
    pub max_increase: U256,
    pub max_decrease: U256,
    pub min_fee_per_gas: U256,
    pub base_fee_lag: u32,
}

impl Evm {
    /// The params a network's first block writes: 0.6% each way, 1 gwei and
    /// a lag of 2 blocks.
    pub fn genesis() -> Self {
        let adjustment = U256::from(6_000_000_000_000_000u64);
        Evm {
            max_increase: adjustment,
            max_decrease: adjustment,
            min_fee_per_gas: U256::from(1_000_000_000u64) * DEC_ONE,
            base_fee_lag: 2,
        }
    }

    fn from_values(v: &Values) -> Self {
        let get = |key: &str| v[EVM.index(key.as_bytes()).expect("declared")];
        Evm {
            max_increase: get(MAX_INCREASE),
            max_decrease: get(MAX_DECREASE),
            min_fee_per_gas: get(MIN_FEE_PER_GAS),
            base_fee_lag: get(BASE_FEE_LAG).saturating_to(),
        }
    }

    fn values(&self) -> Values {
        vec![
            self.max_increase,
            self.max_decrease,
            self.min_fee_per_gas,
            U256::from(self.base_fee_lag),
        ]
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_increase.is_zero() || self.max_increase > DEC_ONE {
            return Err(format!("{MAX_INCREASE} must be above 0 and at most 1"));
        }
        if self.max_decrease < U256::from(MIN_DECREASE) || self.max_decrease > DEC_ONE {
            return Err(format!("{MAX_DECREASE} must be between 0.0001 and 1"));
        }
        if !(self.min_fee_per_gas % DEC_ONE).is_zero() {
            return Err(format!("{MIN_FEE_PER_GAS} must be a whole number of wei"));
        }
        if !(1..=MAX_BASE_FEE_LAG).contains(&self.base_fee_lag) {
            return Err(format!(
                "{BASE_FEE_LAG} must be in 1..{MAX_BASE_FEE_LAG} blocks"
            ));
        }
        Ok(())
    }
}

/// The evm params in the storage words `word` reads, or `None` before they
/// are written.
pub fn read_evm(mut word: impl FnMut(U256) -> [u8; 32]) -> Option<Evm> {
    let values: Values = EVM
        .params
        .iter()
        .map(|p| p.value_in(&word(EVM.slot_of(p))))
        .collect();
    let evm = Evm::from_values(&values);
    (!evm.max_increase.is_zero()).then_some(evm)
}

pub fn write_evm(state: &mut dyn NativeState, evm: &Evm) -> Result<(), String> {
    let mut store = store(state);
    if read_evm(|slot| store.word(slot)).is_some() {
        return Err("evm's params are already written".into());
    }
    let values = evm.values();
    EVM.validate(&values)?;
    for (p, value) in EVM.params.iter().zip(values) {
        EVM.set(&mut store, p, value);
    }
    Ok(())
}

/// Autobahn epoch consensus parameters, durations in nanoseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Autobahn {
    pub epoch_length: u64,
    pub view_timeout: u64,
    pub road_interval: u64,
    pub lane_range_cap: u64,
    pub lane_buffer_cap: u64,
    pub max_gas: u64,
    pub max_gas_wanted: u64,
    pub max_txs: u64,
}

impl Autobahn {
    /// Default Autobahn epoch consensus parameters.
    pub fn genesis() -> Self {
        Self {
            epoch_length: 108_000,
            view_timeout: 1_500_000_000,
            road_interval: 150_000_000,
            lane_range_cap: 10,
            lane_buffer_cap: 40,
            max_gas: 100_000_000,
            max_gas_wanted: 50_000_000,
            max_txs: MAX_TXS_PER_LANE_BLOCK,
        }
    }

    fn from_values(v: &Values) -> Self {
        let get = |key: &str| v[AUTOBAHN.index(key.as_bytes()).expect("declared")].saturating_to();
        Self {
            epoch_length: get(AUTOBAHN_EPOCH_LENGTH),
            view_timeout: get(AUTOBAHN_VIEW_TIMEOUT),
            road_interval: get(AUTOBAHN_ROAD_INTERVAL),
            lane_range_cap: get(AUTOBAHN_LANE_RANGE_CAP),
            lane_buffer_cap: get(AUTOBAHN_LANE_BUFFER_CAP),
            max_gas: get(AUTOBAHN_MAX_GAS),
            max_gas_wanted: get(AUTOBAHN_MAX_GAS_WANTED),
            max_txs: get(AUTOBAHN_MAX_TXS),
        }
    }

    fn values(&self) -> Values {
        AUTOBAHN
            .params
            .iter()
            .map(|p| match p.key {
                AUTOBAHN_EPOCH_LENGTH => U256::from(self.epoch_length),
                AUTOBAHN_VIEW_TIMEOUT => U256::from(self.view_timeout),
                AUTOBAHN_ROAD_INTERVAL => U256::from(self.road_interval),
                AUTOBAHN_LANE_RANGE_CAP => U256::from(self.lane_range_cap),
                AUTOBAHN_LANE_BUFFER_CAP => U256::from(self.lane_buffer_cap),
                AUTOBAHN_MAX_GAS => U256::from(self.max_gas),
                AUTOBAHN_MAX_GAS_WANTED => U256::from(self.max_gas_wanted),
                _ => U256::from(self.max_txs),
            })
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.view_timeout > i64::MAX as u64 {
            return Err("view_timeout overflows int64".into());
        }
        if self.road_interval > i64::MAX as u64 {
            return Err("road_interval overflows int64".into());
        }
        if self.epoch_length == 0 {
            return Err("epoch_length must be positive".into());
        }
        if self.view_timeout == 0 {
            return Err("view_timeout must be positive".into());
        }
        if self.road_interval >= self.view_timeout {
            return Err("road_interval must be shorter than view_timeout".into());
        }
        if self.road_interval == 0 {
            return Err("road_interval must be positive".into());
        }
        if self.lane_range_cap == 0 || self.lane_range_cap > MAX_LANE_RANGE_CAP {
            return Err(format!("lane_range_cap must be in 1..{MAX_LANE_RANGE_CAP}"));
        }
        if self.lane_buffer_cap < self.lane_range_cap
            || self.lane_buffer_cap > u64::MAX / MAX_BONDED_VALIDATORS as u64
        {
            return Err(
                "lane_buffer_cap must be at least lane_range_cap and fit the aggregate lane capacity"
                    .into(),
            );
        }
        if self.max_gas == 0 {
            return Err("max_gas must be positive".into());
        }
        if self.max_gas_wanted == 0 {
            return Err("max_gas_wanted must be positive".into());
        }
        if self.max_txs == 0 || self.max_txs > MAX_TXS_PER_LANE_BLOCK {
            return Err(format!("max_txs must be in 1..{MAX_TXS_PER_LANE_BLOCK}"));
        }
        Ok(())
    }
}

fn check_autobahn(v: &Values) -> Result<(), String> {
    let a = Autobahn::from_values(v);
    if a.epoch_length > MAX_AUTOBAHN_EPOCH_LENGTH {
        return Err(format!(
            "epoch_length {} exceeds max {MAX_AUTOBAHN_EPOCH_LENGTH}",
            a.epoch_length
        ));
    }
    a.validate()
}

pub fn read_autobahn(state: &mut dyn NativeState) -> Autobahn {
    Autobahn::from_values(&AUTOBAHN.read(&mut store(state)))
}

/// The autobahn params in the storage words `word` reads, or `None` before
/// they are written.
pub fn read_autobahn_with<E>(
    mut word: impl FnMut(U256) -> Result<[u8; 32], E>,
) -> Result<Option<Autobahn>, E> {
    let first = word(AUTOBAHN.slot_of(&AUTOBAHN.params[0]))?;
    if AUTOBAHN.params[0].value_in(&first).is_zero() {
        return Ok(None);
    }
    let second = word(AUTOBAHN.slot_of(&AUTOBAHN.params[4]))?;
    let values: Values = AUTOBAHN
        .params
        .iter()
        .map(|p| {
            let w = if p.slot == 0 { &first } else { &second };
            p.value_in(w)
        })
        .collect();
    Ok(Some(Autobahn::from_values(&values)))
}

pub fn has_autobahn(state: &mut dyn NativeState) -> bool {
    let p = &AUTOBAHN.params[AUTOBAHN
        .index(AUTOBAHN_EPOCH_LENGTH.as_bytes())
        .expect("declared")];
    !AUTOBAHN.get(&mut store(state), p).is_zero()
}

pub fn write_autobahn(state: &mut dyn NativeState, a: &Autobahn) -> Result<(), String> {
    if has_autobahn(state) {
        return Err("autobahn's params are already written".into());
    }
    a.validate()?;
    let values = a.values();
    let mut store = store(state);
    for (p, value) in AUTOBAHN.params.iter().zip(values) {
        AUTOBAHN.set(&mut store, p, value);
    }
    Ok(())
}

fn is_param(input: &[u8]) -> Option<bool> {
    let selector: [u8; 4] = input.get(..4)?.try_into().ok()?;
    if selector == abi::selector("param(string,string)") {
        Some(true)
    } else if selector == abi::selector("params(string,string)") {
        Some(false)
    } else {
        None
    }
}

pub fn required_gas(input: &[u8]) -> u64 {
    match is_param(input) {
        None => UNKNOWN_METHOD_GAS,
        Some(_) => QUERY_GAS + QUERY_BYTE_GAS * (input.len() as u64 - 4),
    }
}

pub fn run(call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
    if call.delegate_call || call.call_code {
        return NativeOutcome::Halt("cannot delegatecall params".into());
    }
    match is_param(call.input) {
        None => NativeOutcome::Halt("unknown params method".into()),
        Some(false) => NativeOutcome::Revert(abi::revert(
            "params(string,string) is not supported; use param(string,string), which takes a flat key and returns the ABI-encoded value",
        ).into()),
        Some(true) => {
            let args = &call.input[4..];
            let (name, key) = match (abi::string(args, 0), abi::string(args, 1)) {
                (Ok(name), Ok(key)) => (name, key),
                (Err(error), _) | (_, Err(error)) => return NativeOutcome::Halt(error),
            };
            if !call.value.is_zero() {
                return NativeOutcome::Halt("sending funds to a non-payable function".into());
            }
            match lookup(&name, &key) {
                Err(error) => NativeOutcome::Revert(abi::revert(&error).into()),
                Ok((subspace, index)) => {
                    let value = subspace.get(&mut store(state), &subspace.params[index]);
                    let word = value.to_be_bytes::<32>();
                    NativeOutcome::Return(abi::encode(&[Token::Bytes(&word)]).into())
                }
            }
        }
    }
}
