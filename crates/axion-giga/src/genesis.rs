//! Axion-native strict `genesis.json` parser, validator, and deterministic hash.
//!
//! Enforces exact lowercase field names, rejects unknown fields (including
//! deprecated sei-chain fields `min_road_block_interval`, `lane_block_interval`,
//! and unimplemented `lane_vote_routing`), rejects duplicate JSON object keys
//! anywhere in the document, requires numeric JSON numbers for integer fields,
//! and requires explicit `block_gas_limit` and `epoch.max_gas` with no fallback.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use alloy_primitives::{Address, Bytes, B256, U256};
use axion_engine::ForkSchedule;
use axion_gov::gov::{Electorate, Genesis as GovGenesis};
use axion_gov::params::{self, Gov};
use axion_gov::staking::{self, GenesisValidator as StakingValidator};
use axion_gov::{distribution, upgrade, Governance};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::autobahn::{Account, Alloc};
use crate::epochs::{ConsensusParams, LaneLimits};
use crate::governance;

const GENESIS_VERSION: u8 = 1;
const GENESIS_HASH_DOMAIN: &[u8] = b"axion-genesis-v1";
const MAX_COMMITTEE_SIZE: usize = 100;
const MAX_JSON_DEPTH: usize = 32;

/// Normalized UTC genesis timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenesisTime {
    pub seconds: i64,
    pub nanos: u32,
}

/// Validated Axion-native genesis document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    pub version: u8,
    pub chain_id: String,
    pub evm_chain_id: u64,
    pub genesis_time: GenesisTime,
    pub initial_height: u64,
    /// First road that accepts Sedna bundles. Omission keeps Sedna disabled.
    pub sedna_height: Option<u64>,
    pub block_gas_limit: u64,
    pub epoch: ConsensusParams,
    /// Chapter 06 genesis protocol version (`0` = legacy, `1` = zero-downtime upgrades enabled).
    #[cfg(feature = "zero-downtime-upgrades")]
    pub protocol_version: u64,
    pub validators: Vec<GenesisValidator>,
    pub evm_alloc: Alloc,
    pub evm_governance: Option<EvmGovernance>,
    pub evm_staking: Option<EvmStaking>,
    pub evm_distribution: Option<distribution::Genesis>,
    pub forks: ForkSchedule,
    pub pq: Option<PqGenesis>,
}

/// One genesis validator entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisValidator {
    pub validator_key: [u8; 32],
    pub evm_voter: Option<Address>,
    pub evm_stake: Option<GenesisStake>,
    pub pq_root_key: Option<[u8; 48]>,
}

/// Initial EVM staking delegation for a genesis validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisStake {
    pub operator: Address,
    pub self_delegation: U256,
    pub min_self_delegation: U256,
}

/// Initial EVM governance configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmGovernance {
    pub params: Gov,
    pub starting_proposal_id: u64,
    pub applied_upgrades: Vec<String>,
}

/// Initial EVM staking configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmStaking {
    pub params: params::Staking,
}

/// Optional post-quantum genesis configuration (requires `--features pq`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqGenesis {
    pub h_batch: Option<u64>,
    pub consensus_schedule: Vec<(u64, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGenesis {
    version: u8,
    chain_id: String,
    evm_chain_id: u64,
    genesis_time: String,
    #[serde(default = "default_initial_height")]
    initial_height: u64,
    #[serde(default)]
    sedna_height: Option<u64>,
    block_gas_limit: u64,
    epoch: RawEpoch,
    validators: Vec<RawValidator>,
    evm_alloc: BTreeMap<String, RawAccount>,
    #[serde(default)]
    evm_governance: Option<RawGovernance>,
    #[serde(default)]
    evm_staking: Option<RawStaking>,
    #[serde(default)]
    evm_distribution: Option<RawDistribution>,
    #[serde(default = "default_fork_time")]
    osaka_time: Option<i64>,
    #[serde(default = "default_fork_time")]
    sei_amsterdam_time: Option<i64>,
    #[serde(default)]
    pq: Option<RawPq>,
}

fn default_initial_height() -> u64 {
    1
}

fn default_fork_time() -> Option<i64> {
    Some(0)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEpoch {
    #[serde(default = "default_epoch_length")]
    epoch_length: u64,
    #[serde(default = "default_view_timeout_ns")]
    view_timeout_ns: u64,
    #[serde(default = "default_road_interval_ns")]
    road_interval_ns: u64,
    #[serde(default = "default_lane_range_cap")]
    lane_range_cap: u64,
    #[serde(default = "default_lane_buffer_cap")]
    lane_buffer_cap: u64,
    max_gas: u64,
    #[serde(default = "default_max_gas_wanted")]
    max_gas_wanted: u64,
    #[serde(default = "default_max_txs")]
    max_txs: u64,
    #[serde(default)]
    protocol_version: u64,
}

// Frozen v1 genesis defaults. Changing live protocol defaults must never
// alter the parsed values or hash of an existing v1 genesis document.
const V1_DEFAULT_EPOCH_LENGTH: u64 = 108_000;
const V1_DEFAULT_VIEW_TIMEOUT_NS: u64 = 1_500_000_000;
const V1_DEFAULT_ROAD_INTERVAL_NS: u64 = 150_000_000;
const V1_DEFAULT_LANE_RANGE_CAP: u64 = 10;
const V1_DEFAULT_LANE_BUFFER_CAP: u64 = 40;
const V1_DEFAULT_MAX_GAS_WANTED: u64 = 50_000_000;
const V1_DEFAULT_MAX_TXS: u64 = 2_000;

const V1_DEFAULT_STAKING_UNBONDING_TIME_NS: u64 = 21 * 24 * 3_600 * 1_000_000_000;
const V1_DEFAULT_STAKING_MAX_VALIDATORS: u32 = 35;
const V1_DEFAULT_STAKING_MAX_ENTRIES: u32 = 7;
const V1_DEFAULT_STAKING_MAX_VOTING_POWER_RATIO: u64 = 200_000_000_000_000_000;
const V1_DEFAULT_STAKING_MAX_VOTING_POWER_THRESHOLD: u64 = 1_000_000;

fn default_epoch_length() -> u64 {
    V1_DEFAULT_EPOCH_LENGTH
}
fn default_view_timeout_ns() -> u64 {
    V1_DEFAULT_VIEW_TIMEOUT_NS
}
fn default_road_interval_ns() -> u64 {
    V1_DEFAULT_ROAD_INTERVAL_NS
}
fn default_lane_range_cap() -> u64 {
    V1_DEFAULT_LANE_RANGE_CAP
}
fn default_lane_buffer_cap() -> u64 {
    V1_DEFAULT_LANE_BUFFER_CAP
}
fn default_max_gas_wanted() -> u64 {
    V1_DEFAULT_MAX_GAS_WANTED
}
fn default_max_txs() -> u64 {
    V1_DEFAULT_MAX_TXS
}
fn v1_default_staking_params() -> params::Staking {
    params::Staking {
        unbonding_time: V1_DEFAULT_STAKING_UNBONDING_TIME_NS,
        max_validators: V1_DEFAULT_STAKING_MAX_VALIDATORS,
        max_entries: V1_DEFAULT_STAKING_MAX_ENTRIES,
        max_voting_power_ratio: U256::from(V1_DEFAULT_STAKING_MAX_VOTING_POWER_RATIO),
        max_voting_power_enforcement_threshold: U256::from(
            V1_DEFAULT_STAKING_MAX_VOTING_POWER_THRESHOLD,
        ),
        create_validator_enabled: false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawValidator {
    validator_key: String,
    #[serde(default)]
    evm_voter: Option<String>,
    #[serde(default)]
    evm_stake: Option<RawStake>,
    #[serde(default)]
    pq_root_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStake {
    operator: String,
    self_delegation: String,
    min_self_delegation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccount {
    #[serde(default)]
    balance: Option<String>,
    #[serde(default)]
    nonce: u64,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    storage: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGovernance {
    params: RawGovParams,
    #[serde(default)]
    starting_proposal_id: u64,
    #[serde(default)]
    applied_upgrades: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGovParams {
    voting_period_ns: u64,
    expedited_voting_period_ns: u64,
    max_deposit_period_ns: u64,
    min_deposit: String,
    min_expedited_deposit: String,
    quorum: u64,
    threshold: u64,
    veto_threshold: u64,
    expedited_quorum: u64,
    expedited_threshold: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStaking {
    #[serde(default)]
    params: Option<RawStakingParams>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStakingParams {
    #[serde(default)]
    unbonding_time_ns: u64,
    #[serde(default)]
    max_validators: u32,
    #[serde(default)]
    max_entries: u32,
    max_voting_power_ratio: String,
    max_voting_power_enforcement_threshold: String,
    #[serde(default)]
    create_validator_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDistribution {
    dao_address: String,
    #[serde(default)]
    track_collected_fees: bool,
    #[serde(default)]
    settlement_offset: Option<u64>,
    #[serde(default)]
    production_window: Option<u64>,
    #[serde(default)]
    participation: Option<distribution::Participation>,
    #[serde(default = "withdraw_enabled")]
    withdraw_addr_enabled: bool,
    #[serde(default)]
    token_release_schedule: Vec<RawReleasePeriod>,
}

fn withdraw_enabled() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReleasePeriod {
    start_time: String,
    end_time: String,
    #[serde(default)]
    amount: String,
}

// The reference genesis uses hexutil.U256. An omitted or empty amount is
// zero, and leading zeroes do not count toward the 256-bit bound.
fn release_amount(s: &str) -> Result<U256, String> {
    if s.is_empty() {
        return Ok(U256::ZERO);
    }
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .filter(|hex| !hex.is_empty())
        .ok_or_else(|| "expected a 0x-prefixed amount in wei".to_owned())?;
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Ok(U256::ZERO);
    }
    if significant.len() > 64 || !significant.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid uint256 amount".into());
    }
    U256::from_str_radix(significant, 16).map_err(|e| e.to_string())
}

impl RawDistribution {
    fn validate(self, epoch_length: u64) -> Result<distribution::Genesis, String> {
        fn nanos(s: &str) -> Result<u64, String> {
            let t = parse_rfc3339(s)?;
            let ns = i128::from(t.seconds) * 1_000_000_000 + i128::from(t.nanos);
            if !(0..=i128::from(i64::MAX)).contains(&ns) {
                return Err(format!("{s} is outside 1970 to 2262"));
            }
            Ok(ns as u64)
        }
        let mut release_schedule = Vec::new();
        for (i, p) in self.token_release_schedule.into_iter().enumerate() {
            release_schedule.push(distribution::ReleasePeriod {
                start_time: nanos(&p.start_time)
                    .map_err(|e| format!("period {i} start_time: {e}"))?,
                end_time: nanos(&p.end_time).map_err(|e| format!("period {i} end_time: {e}"))?,
                amount: release_amount(&p.amount).map_err(|e| format!("period {i} amount: {e}"))?,
            });
        }
        let genesis = distribution::Genesis {
            track_collected_fees: self.track_collected_fees,
            settlement_offset: self.settlement_offset,
            production_window: self.production_window,
            participation: self.participation,
            params: params::Distribution {
                dao_address: parse_address(&self.dao_address)
                    .map_err(|e| format!("dao_address: {e}"))?,
                withdraw_addr_enabled: self.withdraw_addr_enabled,
            },
            release_schedule,
        };
        genesis.validate()?;
        genesis.validate_epoch_length(epoch_length)?;
        Ok(genesis)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "pq"), allow(dead_code))]
struct RawPq {
    #[serde(default)]
    h_batch: Option<u64>,
    #[serde(default)]
    consensus_schedule: Vec<(u64, String)>,
}

impl Genesis {
    /// Reads and validates a strict Axion-native `genesis.json` from disk.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parses and validates a strict Axion-native `genesis.json` from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        check_no_duplicate_keys(bytes)?;
        let val: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid genesis JSON: {e}"))?;
        check_object_shapes(&val)?;
        let raw: RawGenesis =
            serde_json::from_value(val).map_err(|e| format!("invalid genesis JSON: {e}"))?;

        if raw.version != GENESIS_VERSION {
            return Err(format!(
                "unsupported genesis version {}, expected {GENESIS_VERSION}",
                raw.version
            ));
        }
        if raw.chain_id.is_empty() {
            return Err("chain_id must not be empty".into());
        }
        if raw.evm_chain_id == 0 {
            return Err("evm_chain_id must be positive".into());
        }
        let genesis_time = parse_rfc3339(&raw.genesis_time)?;
        if raw.initial_height == 0 {
            return Err("initial_height must be at least 1".into());
        }
        if raw
            .sedna_height
            .is_some_and(|height| height < raw.initial_height)
        {
            return Err("sedna_height must be at least initial_height".into());
        }
        if raw.block_gas_limit == 0 {
            return Err("block_gas_limit must be positive".into());
        }

        let lanes = LaneLimits::new(raw.epoch.lane_range_cap, raw.epoch.lane_buffer_cap)
            .map_err(|e| format!("invalid epoch lane limits: {e}"))?;
        let epoch = ConsensusParams {
            epoch_length: raw.epoch.epoch_length,
            view_timeout: Duration::from_nanos(raw.epoch.view_timeout_ns),
            road_interval: Duration::from_nanos(raw.epoch.road_interval_ns),
            lanes,
            max_gas: raw.epoch.max_gas,
            max_gas_wanted: raw.epoch.max_gas_wanted,
            max_txs: raw.epoch.max_txs,
        };
        epoch
            .validate()
            .map_err(|e| format!("invalid epoch params: {e}"))?;
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        if raw.epoch.protocol_version != 0 {
            return Err(
                "epoch.protocol_version > 0 requires the zero-downtime-upgrades feature".into(),
            );
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        if raw.epoch.protocol_version > 1 {
            return Err(format!(
                "epoch.protocol_version at genesis must be 0 or 1, got {}",
                raw.epoch.protocol_version
            ));
        }

        if raw.validators.is_empty() || raw.validators.len() > MAX_COMMITTEE_SIZE {
            return Err(format!(
                "validators must contain 1..={MAX_COMMITTEE_SIZE} entries, got {}",
                raw.validators.len()
            ));
        }

        let mut seen_keys = BTreeSet::new();
        let mut seen_voters = BTreeSet::new();
        let mut validators = Vec::with_capacity(raw.validators.len());
        for (i, rv) in raw.validators.iter().enumerate() {
            let validator_key = parse_hex_fixed::<32>(&rv.validator_key)
                .map_err(|e| format!("validators[{i}].validator_key: {e}"))?;
            if !axion_crypto::is_valid_ed25519_pubkey(&validator_key) {
                return Err(format!(
                    "validators[{i}].validator_key is not a valid Ed25519 public key"
                ));
            }
            if !seen_keys.insert(validator_key) {
                return Err(format!("validators[{i}].validator_key is duplicated"));
            }
            let evm_voter = match &rv.evm_voter {
                Some(s) => {
                    let addr =
                        parse_address(s).map_err(|e| format!("validators[{i}].evm_voter: {e}"))?;
                    if addr.is_zero() {
                        return Err(format!("validators[{i}].evm_voter must not be zero"));
                    }
                    if !seen_voters.insert(addr) {
                        return Err(format!("validators[{i}].evm_voter {addr} is duplicated"));
                    }
                    Some(addr)
                }
                None => None,
            };
            let evm_stake = match &rv.evm_stake {
                Some(rs) => {
                    let operator = parse_address(&rs.operator)
                        .map_err(|e| format!("validators[{i}].evm_stake.operator: {e}"))?;
                    if operator.is_zero() {
                        return Err(format!(
                            "validators[{i}].evm_stake.operator must not be zero"
                        ));
                    }
                    let self_delegation = parse_u256(&rs.self_delegation)
                        .map_err(|e| format!("validators[{i}].evm_stake.self_delegation: {e}"))?;
                    let min_self_delegation = parse_u256(&rs.min_self_delegation).map_err(|e| {
                        format!("validators[{i}].evm_stake.min_self_delegation: {e}")
                    })?;
                    if self_delegation.is_zero() {
                        return Err(format!(
                            "validators[{i}].evm_stake.self_delegation must be positive"
                        ));
                    }
                    if min_self_delegation.is_zero() {
                        return Err(format!(
                            "validators[{i}].evm_stake.min_self_delegation must be positive"
                        ));
                    }
                    Some(GenesisStake {
                        operator,
                        self_delegation,
                        min_self_delegation,
                    })
                }
                None => None,
            };
            let pq_root_key = match &rv.pq_root_key {
                Some(s) => {
                    #[cfg(not(feature = "pq"))]
                    {
                        let _ = s;
                        return Err(format!(
                            "validators[{i}].pq_root_key: this build has no pq support; rebuild with --features pq"
                        ));
                    }
                    #[cfg(feature = "pq")]
                    {
                        Some(
                            parse_hex_fixed::<48>(s)
                                .map_err(|e| format!("validators[{i}].pq_root_key: {e}"))?,
                        )
                    }
                }
                None => None,
            };
            validators.push(GenesisValidator {
                validator_key,
                evm_voter,
                evm_stake,
                pq_root_key,
            });
        }

        let evm_alloc = parse_alloc(raw.initial_height, raw.evm_alloc)?;

        let evm_governance = match raw.evm_governance {
            Some(rg) => {
                for (i, v) in validators.iter().enumerate() {
                    if v.evm_voter.is_none() {
                        return Err(format!(
                            "evm_governance: validators[{i}] is missing evm_voter"
                        ));
                    }
                }
                upgrade::check_genesis_names(&rg.applied_upgrades)
                    .map_err(|e| format!("evm_governance: {e}"))?;
                let params = Gov {
                    voting_period: rg.params.voting_period_ns,
                    expedited_voting_period: rg.params.expedited_voting_period_ns,
                    max_deposit_period: rg.params.max_deposit_period_ns,
                    min_deposit: parse_u256(&rg.params.min_deposit)
                        .map_err(|e| format!("evm_governance.params.min_deposit: {e}"))?,
                    min_expedited_deposit: parse_u256(&rg.params.min_expedited_deposit)
                        .map_err(|e| format!("evm_governance.params.min_expedited_deposit: {e}"))?,
                    quorum: U256::from(rg.params.quorum),
                    threshold: U256::from(rg.params.threshold),
                    veto_threshold: U256::from(rg.params.veto_threshold),
                    expedited_quorum: U256::from(rg.params.expedited_quorum),
                    expedited_threshold: U256::from(rg.params.expedited_threshold),
                };
                params
                    .validate()
                    .map_err(|e| format!("evm_governance: {e}"))?;
                Some(EvmGovernance {
                    params,
                    starting_proposal_id: rg.starting_proposal_id,
                    applied_upgrades: rg.applied_upgrades,
                })
            }
            None => {
                if validators.iter().any(|v| v.evm_voter.is_some()) {
                    return Err("a validator sets evm_voter without evm_governance".into());
                }
                None
            }
        };

        let evm_staking = match raw.evm_staking {
            Some(rs) => {
                if evm_governance.is_none() {
                    return Err("evm_staking requires evm_governance".into());
                }
                let params = match rs.params {
                    Some(rp) => {
                        let p = params::Staking {
                            unbonding_time: rp.unbonding_time_ns,
                            max_validators: rp.max_validators,
                            max_entries: rp.max_entries,
                            max_voting_power_ratio: parse_u256(&rp.max_voting_power_ratio)
                                .map_err(|e| {
                                    format!("evm_staking.params.max_voting_power_ratio: {e}")
                                })?,
                            max_voting_power_enforcement_threshold: parse_u256(
                                &rp.max_voting_power_enforcement_threshold,
                            )
                            .map_err(|e| {
                                format!(
                                    "evm_staking.params.max_voting_power_enforcement_threshold: {e}"
                                )
                            })?,
                            create_validator_enabled: rp.create_validator_enabled,
                        };
                        p.validate().map_err(|e| format!("evm_staking: {e}"))?;
                        p
                    }
                    None => v1_default_staking_params(),
                };
                let mut staking_vals = Vec::with_capacity(validators.len());
                for (i, v) in validators.iter().enumerate() {
                    let s = v.evm_stake.as_ref().ok_or_else(|| {
                        format!("evm_staking: validators[{i}] is missing evm_stake")
                    })?;
                    let balance = evm_alloc.balance(s.operator).unwrap_or_default();
                    if balance < s.self_delegation {
                        return Err(format!(
                            "evm_staking: operator {} holds {balance} wei in evm_alloc, less than self_delegation {}",
                            s.operator, s.self_delegation
                        ));
                    }
                    staking_vals.push(StakingValidator {
                        operator: s.operator,
                        consensus_pubkey: B256::from(v.validator_key),
                        self_delegation: s.self_delegation,
                        min_self_delegation: s.min_self_delegation,
                    });
                }
                staking::Genesis {
                    params: params.clone(),
                    validators: staking_vals,
                }
                .validate()
                .map_err(|e| format!("evm_staking: {e}"))?;
                Some(EvmStaking { params })
            }
            None => {
                if validators.iter().any(|v| v.evm_stake.is_some()) {
                    return Err("a validator sets evm_stake without evm_staking".into());
                }
                None
            }
        };

        if raw.evm_distribution.is_some() && evm_staking.is_none() {
            return Err("evm_distribution requires evm_staking".into());
        }
        let evm_distribution = raw
            .evm_distribution
            .map(|d| d.validate(epoch.epoch_length))
            .transpose()
            .map_err(|e| format!("evm_distribution: {e}"))?;

        let fork_time = |raw: Option<i64>| match raw {
            None => None,
            Some(t) if t < 0 => None,
            Some(t) => Some(t as u64),
        };
        let forks = ForkSchedule {
            osaka_time: fork_time(raw.osaka_time),
            sei_amsterdam_time: fork_time(raw.sei_amsterdam_time),
        };
        forks.validate().map_err(|e| format!("evm forks: {e}"))?;

        let pq = match raw.pq {
            Some(rpq) => {
                #[cfg(not(feature = "pq"))]
                {
                    let _ = rpq;
                    return Err("this build has no pq support; rebuild with --features pq".into());
                }
                #[cfg(feature = "pq")]
                {
                    if !rpq.consensus_schedule.is_empty() {
                        let mut entries = Vec::with_capacity(rpq.consensus_schedule.len());
                        for (epoch_num, scheme_str) in &rpq.consensus_schedule {
                            let scheme =
                                axion_pq::hot::Scheme::parse(scheme_str).ok_or_else(|| {
                                    format!("pq.consensus_schedule: unknown scheme {scheme_str:?}")
                                })?;
                            entries.push((*epoch_num, scheme));
                        }
                        let schedule = axion_p2p::hot::Schedule::new(entries)
                            .map_err(|e| format!("pq.consensus_schedule: {e}"))?;
                        let limit = axion_p2p::giga::SHAKE_MEMBERS;
                        if schedule.uses_shake() && validators.len() > limit {
                            return Err(format!(
                                "pq.consensus_schedule: SHAKE committee messages support at most {limit} validators"
                            ));
                        }
                        if schedule.required().next().is_some() {
                            for (i, v) in validators.iter().enumerate() {
                                if v.pq_root_key.is_none() {
                                    return Err(format!(
                                        "pq.consensus_schedule: validators[{i}] is missing pq_root_key"
                                    ));
                                }
                            }
                        }
                    }
                    Some(PqGenesis {
                        h_batch: rpq.h_batch,
                        consensus_schedule: rpq.consensus_schedule,
                    })
                }
            }
            None => None,
        };

        Ok(Self {
            version: raw.version,
            chain_id: raw.chain_id,
            evm_chain_id: raw.evm_chain_id,
            genesis_time,
            initial_height: raw.initial_height,
            sedna_height: raw.sedna_height,
            block_gas_limit: raw.block_gas_limit,
            epoch,
            #[cfg(feature = "zero-downtime-upgrades")]
            protocol_version: raw.epoch.protocol_version,
            validators,
            evm_alloc,
            evm_governance,
            evm_staking,
            evm_distribution,
            forks,
            pq,
        })
    }

    /// Deterministic `SHA-256("axion-genesis-v1" || canonical_bytes)` over all
    /// validated genesis fields.
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(GENESIS_HASH_DOMAIN);
        h.update([self.version]);
        put_str(&mut h, &self.chain_id);
        h.update(self.evm_chain_id.to_be_bytes());
        h.update(self.genesis_time.seconds.to_be_bytes());
        h.update(self.genesis_time.nanos.to_be_bytes());
        h.update(self.initial_height.to_be_bytes());
        h.update(self.block_gas_limit.to_be_bytes());

        // Epoch parameters
        h.update(self.epoch.epoch_length.to_be_bytes());
        h.update((self.epoch.view_timeout.as_nanos() as u64).to_be_bytes());
        h.update((self.epoch.road_interval.as_nanos() as u64).to_be_bytes());
        h.update(self.epoch.lanes.range().to_be_bytes());
        h.update(self.epoch.lanes.buffer().to_be_bytes());
        h.update(self.epoch.max_gas.to_be_bytes());
        h.update(self.epoch.max_gas_wanted.to_be_bytes());
        h.update(self.epoch.max_txs.to_be_bytes());
        #[cfg(feature = "zero-downtime-upgrades")]
        if self.protocol_version != 0 {
            put_str(&mut h, "protocol_version");
            h.update(self.protocol_version.to_be_bytes());
        }

        // Validators (in genesis order)
        h.update((self.validators.len() as u64).to_be_bytes());
        for v in &self.validators {
            h.update(v.validator_key);
            match v.evm_voter {
                Some(addr) => {
                    h.update([1]);
                    h.update(addr.as_slice());
                }
                None => h.update([0]),
            }
            match &v.evm_stake {
                Some(s) => {
                    h.update([1]);
                    h.update(s.operator.as_slice());
                    h.update(s.self_delegation.to_be_bytes::<32>());
                    h.update(s.min_self_delegation.to_be_bytes::<32>());
                }
                None => h.update([0]),
            }
            match v.pq_root_key {
                Some(k) => {
                    h.update([1]);
                    h.update(k);
                }
                None => h.update([0]),
            }
        }

        // Alloc digest
        h.update(self.evm_alloc.digest());

        // Governance
        match &self.evm_governance {
            Some(g) => {
                h.update([1]);
                h.update(g.params.voting_period.to_be_bytes());
                h.update(g.params.expedited_voting_period.to_be_bytes());
                h.update(g.params.max_deposit_period.to_be_bytes());
                h.update(g.params.min_deposit.to_be_bytes::<32>());
                h.update(g.params.min_expedited_deposit.to_be_bytes::<32>());
                h.update(g.params.quorum.to_be_bytes::<32>());
                h.update(g.params.threshold.to_be_bytes::<32>());
                h.update(g.params.veto_threshold.to_be_bytes::<32>());
                h.update(g.params.expedited_quorum.to_be_bytes::<32>());
                h.update(g.params.expedited_threshold.to_be_bytes::<32>());
                h.update(g.starting_proposal_id.to_be_bytes());
                h.update((g.applied_upgrades.len() as u64).to_be_bytes());
                for name in &g.applied_upgrades {
                    put_str(&mut h, name);
                }
            }
            None => h.update([0]),
        }

        // Staking
        match &self.evm_staking {
            Some(s) => {
                h.update([1]);
                h.update(s.params.unbonding_time.to_be_bytes());
                h.update(s.params.max_validators.to_be_bytes());
                h.update(s.params.max_entries.to_be_bytes());
                h.update(s.params.max_voting_power_ratio.to_be_bytes::<32>());
                h.update(
                    s.params
                        .max_voting_power_enforcement_threshold
                        .to_be_bytes::<32>(),
                );
                h.update([u8::from(s.params.create_validator_enabled)]);
            }
            None => h.update([0]),
        }

        // Preserve the exact v1 hash of chains that never enable Sedna.
        if let Some(height) = self.sedna_height {
            h.update(crate::block::sedna_activation_marker(height));
        }

        // PQ
        match &self.pq {
            Some(pq) => {
                h.update([1]);
                match pq.h_batch {
                    Some(hb) => {
                        h.update([1]);
                        h.update(hb.to_be_bytes());
                    }
                    None => h.update([0]),
                }
                h.update((pq.consensus_schedule.len() as u64).to_be_bytes());
                for (epoch, scheme) in &pq.consensus_schedule {
                    h.update(epoch.to_be_bytes());
                    put_str(&mut h, scheme);
                }
            }
            None => h.update([0]),
        }

        // An optional trailing extension preserves the genesis hashes of
        // existing networks, including those with a PQ schedule.
        if let Some(d) = &self.evm_distribution {
            put_str(&mut h, "evm_distribution");
            h.update(d.params.dao_address.as_slice());
            h.update([u8::from(d.params.withdraw_addr_enabled)]);
            h.update((d.release_schedule.len() as u64).to_be_bytes());
            for period in &d.release_schedule {
                h.update(period.start_time.to_be_bytes());
                h.update(period.end_time.to_be_bytes());
                h.update(period.amount.to_be_bytes::<32>());
            }
            if d.track_collected_fees {
                put_str(&mut h, "track_collected_fees");
            }
            if let Some(offset) = d.settlement_offset {
                put_str(&mut h, "settlement_offset");
                h.update(offset.to_be_bytes());
            }
            if let Some(window) = d.production_window {
                put_str(&mut h, "production_window");
                h.update(window.to_be_bytes());
            }
            if let Some(p) = d.participation {
                put_str(&mut h, "participation-v1");
                for weight in p.activity_weights {
                    h.update(weight.to_be_bytes());
                }
                h.update(p.evidence_grace.to_be_bytes());
            }
        }
        if self.forks != ForkSchedule::AMSTERDAM_AT_GENESIS {
            put_str(&mut h, "evm_forks");
            for time in [self.forks.osaka_time, self.forks.sei_amsterdam_time] {
                match time {
                    Some(t) => {
                        h.update([1]);
                        h.update(t.to_be_bytes());
                    }
                    None => h.update([0]),
                }
            }
        }
        h.finalize().into()
    }

    /// Builds the [`Governance`] instance for this genesis, matching sei-chain's
    /// first-EndBlock genesis initialization semantics.
    pub fn build_governance(
        &self,
        release_names: &str,
        skip_heights: Vec<u64>,
        test_upgrades: bool,
    ) -> Result<Option<Governance>, String> {
        if let Some(d) = &self.evm_distribution {
            d.validate()?;
            d.validate_epoch_length(self.epoch.epoch_length)?;
        }
        let Some(g) = self.evm_governance.as_ref() else {
            return Ok(None);
        };
        let voters: Vec<(Address, U256)> = self
            .validators
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let voter = v.evm_voter.ok_or_else(|| {
                    format!("evm_governance: validators[{i}] is missing evm_voter")
                })?;
                Ok((voter, U256::from(1)))
            })
            .collect::<Result<_, String>>()?;
        let gov = Governance::new(
            GovGenesis {
                params: g.params.clone(),
                starting_proposal_id: g.starting_proposal_id,
                applied_upgrades: g.applied_upgrades.clone(),
                autobahn: Some(self.epoch.to_autobahn()),
            },
            Electorate::new(voters),
            governance::upgrades(release_names, skip_heights, test_upgrades),
        );
        match &self.evm_staking {
            Some(s) => {
                let validators = self
                    .validators
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let st = v.evm_stake.as_ref().ok_or_else(|| {
                            format!("evm_staking: validators[{i}] is missing evm_stake")
                        })?;
                        Ok(StakingValidator {
                            operator: st.operator,
                            consensus_pubkey: B256::from(v.validator_key),
                            self_delegation: st.self_delegation,
                            min_self_delegation: st.min_self_delegation,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                let mut gov = gov.with_staking(staking::Genesis {
                    params: s.params.clone(),
                    validators,
                });
                if let Some(d) = &self.evm_distribution {
                    gov = gov.with_distribution(d.clone());
                }
                Ok(Some(gov))
            }
            None => Ok(Some(gov)),
        }
    }
}

fn put_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn parse_alloc(initial_height: u64, raw: BTreeMap<String, RawAccount>) -> Result<Alloc, String> {
    let mut accounts = BTreeMap::new();
    for (addr_str, ra) in raw {
        let addr = parse_address(&addr_str).map_err(|e| format!("evm_alloc[{addr_str:?}]: {e}"))?;
        let balance = match ra.balance {
            Some(s) => Some(parse_u256(&s).map_err(|e| format!("evm_alloc[{addr}].balance: {e}"))?),
            None => None,
        };
        let code = match ra.code {
            Some(s) => {
                let hex = s
                    .strip_prefix("0x")
                    .ok_or_else(|| format!("evm_alloc[{addr}].code: missing 0x prefix"))?;
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "evm_alloc[{addr}].code: non-hex character in {s:?}"
                    ));
                }
                Bytes::from(
                    alloy_primitives::hex::decode(hex)
                        .map_err(|e| format!("evm_alloc[{addr}].code: {e}"))?,
                )
            }
            None => Bytes::new(),
        };
        let mut storage_map = BTreeMap::new();
        for (slot_str, val_str) in ra.storage {
            let slot = parse_u256(&slot_str)
                .map_err(|e| format!("evm_alloc[{addr}].storage[{slot_str:?}]: {e}"))?;
            let val = parse_u256(&val_str)
                .map_err(|e| format!("evm_alloc[{addr}].storage[{slot_str:?}]: {e}"))?;
            if storage_map.insert(slot, val).is_some() {
                return Err(format!("evm_alloc[{addr}].storage: duplicate slot {slot}"));
            }
        }
        if accounts
            .insert(
                addr,
                Account {
                    balance,
                    nonce: ra.nonce,
                    code,
                    storage: storage_map.into_iter().collect(),
                },
            )
            .is_some()
        {
            return Err(format!("evm_alloc: duplicate address {addr}"));
        }
    }
    Alloc::from_accounts(initial_height, accounts).map_err(|e| e.to_string())
}

fn parse_address(s: &str) -> Result<Address, String> {
    let hex = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("expected 0x-prefixed 20-byte hex address, got {s:?}"))?;
    if hex.len() != 40 {
        return Err(format!("expected 40 hex chars, got {}", hex.len()));
    }
    hex.parse::<Address>()
        .map_err(|e| format!("invalid hex address: {e}"))
}

fn parse_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let hex = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("expected 0x-prefixed {N}-byte hex string"))?;
    if hex.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, hex.len()));
    }
    let mut out = [0u8; N];
    alloy_primitives::hex::decode_to_slice(hex, &mut out)
        .map_err(|e| format!("invalid hex: {e}"))?;
    Ok(out)
}

fn parse_u256(s: &str) -> Result<U256, String> {
    if let Some(hex) = s.strip_prefix("0x") {
        if hex.is_empty() || hex.len() > 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid 0x U256 {s:?}"));
        }
        U256::from_str_radix(hex, 16).map_err(|e| format!("invalid 0x U256 {s:?}: {e}"))
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        U256::from_str_radix(s, 10).map_err(|e| format!("invalid decimal U256 {s:?}: {e}"))
    } else {
        Err(format!("expected 0x-hex or decimal U256 string, got {s:?}"))
    }
}

/// Rejects positional JSON arrays for any struct field.
fn check_object_shapes(val: &serde_json::Value) -> Result<(), String> {
    let root = val
        .as_object()
        .ok_or_else(|| "genesis root must be a JSON object".to_string())?;
    if let Some(value) = root.get("evm_distribution") {
        let d = value
            .as_object()
            .ok_or("evm_distribution must be a JSON object")?;
        for key in ["settlement_offset", "production_window"] {
            if d.get(key).is_some_and(|v| !v.is_u64()) {
                return Err(format!(
                    "evm_distribution.{key} must be a nonnegative integer"
                ));
            }
        }
        if d.get("participation").is_some_and(|v| !v.is_object()) {
            return Err("evm_distribution.participation must be an object".into());
        }
        if let Some(schedule) = d.get("token_release_schedule") {
            let periods = schedule
                .as_array()
                .ok_or("token_release_schedule must be an array")?;
            if periods.len() > distribution::mint::MAX_RELEASE_PERIODS {
                return Err("too many token release periods".into());
            }
            if periods.iter().any(|p| !p.is_object()) {
                return Err("each token release period must be a JSON object".into());
            }
        }
    }
    if root.get("sedna_height").is_some_and(|v| !v.is_u64()) {
        return Err("sedna_height must be an unsigned integer when present".into());
    }
    fn require_obj<'a>(
        map: &'a serde_json::Map<String, serde_json::Value>,
        key: &str,
        required: bool,
    ) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>, String> {
        match map.get(key) {
            Some(v) if v.is_object() => Ok(v.as_object()),
            Some(v) if v.is_null() && !required => Ok(None),
            Some(_) => Err(format!("{key} must be a JSON object")),
            None if required => Err(format!("missing required field {key}")),
            None => Ok(None),
        }
    }
    require_obj(root, "epoch", true)?;
    if let Some(vals) = root.get("validators").and_then(|v| v.as_array()) {
        for (i, v) in vals.iter().enumerate() {
            let Some(vobj) = v.as_object() else {
                return Err(format!("validators[{i}] must be a JSON object"));
            };
            if let Some(stake) = vobj.get("evm_stake") {
                if !stake.is_null() && !stake.is_object() {
                    return Err(format!("validators[{i}].evm_stake must be a JSON object"));
                }
            }
        }
    }
    if let Some(alloc) = require_obj(root, "evm_alloc", true)? {
        for (addr, acct) in alloc {
            let Some(aobj) = acct.as_object() else {
                return Err(format!("evm_alloc[{addr:?}] must be a JSON object"));
            };
            if let Some(storage) = aobj.get("storage") {
                if !storage.is_null() && !storage.is_object() {
                    return Err(format!("evm_alloc[{addr:?}].storage must be a JSON object"));
                }
            }
        }
    }
    if let Some(gov) = require_obj(root, "evm_governance", false)? {
        require_obj(gov, "params", true)?;
    }
    if let Some(staking) = require_obj(root, "evm_staking", false)? {
        require_obj(staking, "params", false)?;
    }
    require_obj(root, "pq", false)?;
    Ok(())
}

fn parse_ascii_digits<T: std::str::FromStr>(s: &str, label: &str, full: &str) -> Result<T, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {label} in {full:?}"));
    }
    s.parse()
        .map_err(|_| format!("invalid {label} in {full:?}"))
}

/// Parses an RFC 3339 timestamp into normalized UTC `(seconds, nanos)`.
fn parse_rfc3339(s: &str) -> Result<GenesisTime, String> {
    if !s.is_ascii() {
        return Err(format!("genesis_time {s:?} must be ASCII RFC 3339"));
    }
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(format!("genesis_time {s:?} is not RFC 3339"));
    }
    let year: i64 = parse_ascii_digits(&s[0..4], "year", s)?;
    let month: u32 = parse_ascii_digits(&s[5..7], "month", s)?;
    let day: u32 = parse_ascii_digits(&s[8..10], "day", s)?;
    let hour: u32 = parse_ascii_digits(&s[11..13], "hour", s)?;
    let min: u32 = parse_ascii_digits(&s[14..16], "minute", s)?;
    let sec: u32 = parse_ascii_digits(&s[17..19], "second", s)?;

    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return Err(format!("out-of-range component in genesis_time {s:?}"));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(format!("invalid calendar date in genesis_time {s:?}"));
    }

    let mut rest = &s[19..];
    let mut nanos: u32 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 9 {
            return Err(format!("invalid fractional seconds in genesis_time {s:?}"));
        }
        let mut val: u32 = parse_ascii_digits(&after_dot[..frac_len], "fractional seconds", s)?;
        for _ in frac_len..9 {
            val *= 10;
        }
        nanos = val;
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let oh: i64 = parse_ascii_digits(&rest[1..3], "offset", s)?;
        let om: i64 = parse_ascii_digits(&rest[4..6], "offset", s)?;
        if oh > 23 || om > 59 {
            return Err(format!("out-of-range timezone offset in {s:?}"));
        }
        let total = oh * 3600 + om * 60;
        if rest.starts_with('-') {
            -total
        } else {
            total
        }
    } else {
        return Err(format!("invalid timezone in genesis_time {s:?}"));
    };

    let days = days_from_civil(year, month as i64, day as i64);
    let seconds =
        days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64) - offset_secs;
    Ok(GenesisTime { seconds, nanos })
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Strict recursive JSON key uniqueness checker (runs before `serde_json`).
fn check_no_duplicate_keys(input: &[u8]) -> Result<(), String> {
    let s = std::str::from_utf8(input).map_err(|e| format!("genesis is not valid UTF-8: {e}"))?;
    let mut p = JsonScanner {
        bytes: s.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    p.scan_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing data after JSON document".into());
    }
    Ok(())
}

struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => {
                self.scan_string()?;
                Ok(())
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_ws();
            let key = self.scan_string()?;
            if !keys.insert(key.clone()) {
                return Err(format!("duplicate JSON key {key:?}"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), String> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.scan_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn scan_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    self.pos += 1;
                    let raw = &self.bytes[start..self.pos];
                    return serde_json::from_slice::<String>(raw)
                        .map_err(|e| format!("invalid JSON string: {e}"));
                }
                b'\\' => {
                    self.pos += 2;
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".into()),
                _ => self.pos += 1,
            }
        }
        Err("unterminated JSON string".into())
    }

    fn scan_number(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len()
            && matches!(
                self.bytes[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        Ok(())
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_json() -> &'static str {
        r#"{
  "version": 1,
  "chain_id": "axion-test-1",
  "evm_chain_id": 1328,
  "genesis_time": "2026-01-01T00:00:00Z",
  "initial_height": 1,
  "block_gas_limit": 100000000,
  "epoch": {
    "max_gas": 100000000
  },
  "validators": [
    {
      "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101"
    }
  ],
  "evm_alloc": {
    "0x0000000000000000000000000000000000000001": {
      "balance": "0xde0b6b3a7640000"
    }
  }
}"#
    }

    #[test]
    fn parses_minimal_genesis_and_hashes_deterministically() {
        let g1 = Genesis::from_bytes(minimal_json().as_bytes()).unwrap();
        // Equivalent timestamp with +02:00 offset normalizes to the same UTC instant and hash.
        let with_offset =
            minimal_json().replace("2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00");
        let g2 = Genesis::from_bytes(with_offset.as_bytes()).unwrap();
        assert_eq!(g1, g2);
        assert_eq!(g1.hash(), g2.hash());
        assert_eq!(g1.block_gas_limit, 100_000_000);
        assert_eq!(g1.epoch.max_gas, 100_000_000);
        assert_eq!(g1.epoch.max_gas_wanted, 50_000_000);
        assert_eq!(g1.epoch.max_txs, 2_000);
    }

    #[test]
    fn sedna_activation_is_optional_and_committed_at_its_exact_height() {
        let mut doc: serde_json::Value = serde_json::from_str(minimal_json()).unwrap();
        doc["initial_height"] = serde_json::json!(5);
        let parse =
            |value: &serde_json::Value| Genesis::from_bytes(&serde_json::to_vec(value).unwrap());
        let disabled = parse(&doc).unwrap();
        assert_eq!(disabled.sedna_height, None);
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!("5"),
            serde_json::json!(-1),
            serde_json::json!(0),
            serde_json::json!(4),
        ] {
            doc["sedna_height"] = invalid;
            assert!(parse(&doc).unwrap_err().contains("sedna_height"));
        }
        doc["sedna_height"] = serde_json::json!(5);
        let enabled = parse(&doc).unwrap();
        assert_eq!(enabled.sedna_height, Some(5));
        assert_ne!(enabled.hash(), disabled.hash());
        doc["sedna_height"] = serde_json::json!(6);
        assert_ne!(parse(&doc).unwrap().hash(), enabled.hash());
    }

    #[test]
    fn rejects_duplicate_keys_and_unknown_or_deprecated_fields() {
        let dup = minimal_json().replace(
            r#""evm_chain_id": 1328,"#,
            r#""evm_chain_id": 1328, "evm_chain_id": 1329,"#,
        );
        assert!(Genesis::from_bytes(dup.as_bytes())
            .unwrap_err()
            .contains("duplicate JSON key"));

        for bad in [
            r#""min_road_block_interval": 150000000,"#,
            r#""lane_block_interval": 50000000,"#,
            r#""lane_vote_routing": "owner","#,
        ] {
            let doc = minimal_json().replace(
                r#""max_gas": 100000000"#,
                &format!("{bad} \"max_gas\": 100000000"),
            );
            assert!(
                Genesis::from_bytes(doc.as_bytes()).is_err(),
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn rejects_missing_required_gas_fields() {
        let no_block_gas = minimal_json().replace(r#""block_gas_limit": 100000000,"#, "");
        assert!(Genesis::from_bytes(no_block_gas.as_bytes()).is_err());

        let no_epoch_gas = minimal_json().replace(r#""max_gas": 100000000"#, "");
        assert!(Genesis::from_bytes(no_epoch_gas.as_bytes()).is_err());
    }

    #[test]
    fn distribution_release_amounts_are_hex_quantities() {
        assert_eq!(release_amount("").unwrap(), U256::ZERO);
        assert_eq!(release_amount("0x0").unwrap(), U256::ZERO);
        assert_eq!(
            release_amount(&format!("0x{}ff", "0".repeat(65))).unwrap(),
            U256::from(255)
        );
        assert_eq!(
            release_amount(&format!("0x{}", "f".repeat(64))).unwrap(),
            U256::MAX
        );
        assert!(release_amount(&format!("0x1{}", "0".repeat(64))).is_err());
        assert!(release_amount("0x").is_err());
    }

    #[test]
    fn distribution_requires_staking_and_a_valid_release_schedule() {
        use serde_json::json;
        let dao = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let mut simple: serde_json::Value = serde_json::from_str(minimal_json()).unwrap();
        simple["evm_distribution"] = json!({"dao_address": dao});
        assert!(Genesis::from_bytes(&serde_json::to_vec(&simple).unwrap())
            .unwrap_err()
            .contains("requires evm_staking"));
        let mut doc = full_fixture();
        let p = json!({"start_time":"2026-01-01T00:00:00Z","end_time":"2026-02-01T00:00:00Z","amount":"0x1"});
        for bad in [
            json!({}),
            json!({"dao_address": "0x0000000000000000000000000000000000000000"}),
            json!({"dao_address":dao,"extra":true}),
            json!({"dao_address":dao,"track_collected_fees":null}),
            json!({"dao_address":dao,"track_collected_fees":"true"}),
            json!({"dao_address":dao,"token_release_schedule":[p,p]}),
            json!({"dao_address":dao,"token_release_schedule":[["2026-01-01T00:00:00Z","2026-02-01T00:00:00Z","1"]]}),
            json!({"dao_address":dao,"token_release_schedule":vec![p.clone();65]}),
        ] {
            doc["evm_distribution"] = bad;
            assert!(Genesis::from_bytes(&serde_json::to_vec(&doc).unwrap()).is_err());
        }
        for (field, bad) in [
            ("start_time", "1969-01-01T00:00:00Z"),
            ("end_time", "2262-04-11T23:47:16.854775808Z"),
            ("amount", "-1"),
            ("amount", "100"),
            ("start_time", "2026-02-01T00:00:00Z"),
        ] {
            doc["evm_distribution"] = json!({"dao_address":dao,"token_release_schedule":[p]});
            doc["evm_distribution"]["token_release_schedule"][0][field] = json!(bad);
            assert!(
                Genesis::from_bytes(&serde_json::to_vec(&doc).unwrap()).is_err(),
                "{field} = {bad}"
            );
        }
    }

    #[test]
    fn deferred_settlement_requires_tracking_and_a_road_in_the_next_epoch() {
        use serde_json::json;
        let mut doc = full_fixture();
        doc["epoch"]["epoch_length"] = json!(3);
        doc["evm_distribution"] = json!({
            "dao_address": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "settlement_offset": 0
        });
        let parse = |v: &serde_json::Value| Genesis::from_bytes(&serde_json::to_vec(v).unwrap());
        assert!(parse(&doc).unwrap_err().contains("track_collected_fees"));
        doc["evm_distribution"]["track_collected_fees"] = json!(true);
        let first = parse(&doc).unwrap();
        let gov = first.build_governance("", vec![], false).unwrap().unwrap();
        assert_eq!(gov.distribution.unwrap().settlement_offset, Some(0));
        doc["evm_distribution"]["settlement_offset"] = json!(2);
        let mut last = parse(&doc).unwrap();
        assert_ne!(first.hash(), last.hash());
        // A typed genesis can change after parsing.
        last.epoch.epoch_length = 2;
        assert!(last
            .build_governance("", vec![], false)
            .unwrap_err()
            .contains("settlement_offset"));
        for bad in [
            json!(3),
            json!(u64::MAX),
            json!(-1),
            json!(null),
            json!("0"),
            json!(0.5),
        ] {
            doc["evm_distribution"]["settlement_offset"] = bad;
            assert!(parse(&doc).unwrap_err().contains("settlement_offset"));
        }
        doc["evm_distribution"]
            .as_object_mut()
            .unwrap()
            .remove("settlement_offset");
        assert_ne!(first.hash(), parse(&doc).unwrap().hash());
    }

    #[test]
    fn production_windows_require_deferred_settlement_and_bind_the_genesis() {
        use serde_json::json;
        let mut doc = full_fixture();
        doc["epoch"]["epoch_length"] = json!(3);
        doc["evm_distribution"] = json!({
            "dao_address": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "track_collected_fees": true,
            "production_window": 2
        });
        let parse = |v: &serde_json::Value| Genesis::from_bytes(&serde_json::to_vec(v).unwrap());
        assert!(parse(&doc)
            .unwrap_err()
            .contains("requires settlement_offset"));
        doc["evm_distribution"]["settlement_offset"] = json!(0);
        // Two roads, then one final road. A longer window covers the whole epoch.
        let partial = parse(&doc).unwrap();
        let gov = partial
            .build_governance("", vec![], false)
            .unwrap()
            .unwrap();
        assert_eq!(gov.distribution.unwrap().production_window, Some(2));
        doc["evm_distribution"]["production_window"] = json!(4);
        assert_ne!(partial.hash(), parse(&doc).unwrap().hash());
        for bad in [json!(0), json!(-1), json!(null), json!("1"), json!(1.5)] {
            doc["evm_distribution"]["production_window"] = bad;
            assert!(parse(&doc).unwrap_err().contains("production_window"));
        }
        doc["evm_distribution"]
            .as_object_mut()
            .unwrap()
            .remove("production_window");
        assert_ne!(partial.hash(), parse(&doc).unwrap().hash());
    }

    #[test]
    fn participation_requires_a_complete_profile_and_binds_the_genesis() {
        use serde_json::json;
        let mut doc = full_fixture();
        doc["epoch"]["epoch_length"] = json!(4);
        doc["evm_distribution"] = json!({
            "dao_address": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "track_collected_fees": true, "settlement_offset": 2, "production_window": 2
        });
        let parse = |v: &serde_json::Value| Genesis::from_bytes(&serde_json::to_vec(v).unwrap());
        let prior = parse(&doc).unwrap().hash();
        let profile = json!({"activity_weights":[2,3,4], "evidence_grace":2});
        doc["evm_distribution"]["participation"] = profile.clone();
        let active = parse(&doc).unwrap();
        assert_ne!(prior, active.hash());
        let gov = active.build_governance("", vec![], false).unwrap().unwrap();
        let p = gov.distribution.unwrap().participation.unwrap();
        assert_eq!(p.activity_weights, [2, 3, 4]);
        assert_eq!(p.evidence_grace, 2);
        for variant in [
            json!({"activity_weights":[2,3,4], "evidence_grace":1}),
            json!({"activity_weights":[2,4,3], "evidence_grace":2}),
        ] {
            doc["evm_distribution"]["participation"] = variant;
            assert_ne!(parse(&doc).unwrap().hash(), active.hash());
        }
        for bad in [
            json!(null),
            json!({}),
            json!([[1, 1, 1], 1]),
            json!({"activity_weights":[0,1,1], "evidence_grace":1}),
            json!({"activity_weights":[1,1], "evidence_grace":1}),
            json!({"activity_weights":[1,1,1], "evidence_grace":0}),
            json!({"activity_weights":[1,1,1], "evidence_grace":3}),
            json!({"activity_weights":[1,1,1], "evidence_grace":1, "extra":1}),
        ] {
            doc["evm_distribution"]["participation"] = bad;
            assert!(parse(&doc).is_err());
        }
        doc["evm_distribution"]["participation"] = profile;
        doc["evm_distribution"]
            .as_object_mut()
            .unwrap()
            .remove("production_window");
        assert!(parse(&doc).is_err());
    }

    #[test]
    fn genesis_binds_normalised_distribution_fields() {
        use serde_json::json;
        let mut doc = full_fixture();
        let parse =
            |v: &serde_json::Value| Genesis::from_bytes(&serde_json::to_vec(v).unwrap()).unwrap();
        let old = parse(&doc);
        doc["evm_distribution"] =
            json!({"dao_address":"0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"});
        let plain = parse(&doc);
        assert_ne!(old.hash(), plain.hash());
        let gov = plain.build_governance("", vec![], false).unwrap().unwrap();
        assert_eq!(gov.distribution, plain.evm_distribution);
        assert!(gov.distribution.unwrap().params.withdraw_addr_enabled);
        doc["evm_distribution"]["track_collected_fees"] = json!(true);
        let tracked = parse(&doc);
        assert_ne!(plain.hash(), tracked.hash());
        let gov = tracked
            .build_governance("", vec![], false)
            .unwrap()
            .unwrap();
        assert!(gov.distribution.unwrap().track_collected_fees);
        doc["evm_distribution"]["track_collected_fees"] = json!(false);
        assert_eq!(plain.hash(), parse(&doc).hash());
        doc["evm_distribution"]["withdraw_addr_enabled"] = json!(true);
        doc["evm_distribution"]["token_release_schedule"] = json!([]);
        assert_eq!(plain.hash(), parse(&doc).hash());
        doc["evm_distribution"]["token_release_schedule"] = json!([{"start_time":"2026-01-01T00:00:00Z","end_time":"2026-01-02T00:00:00Z","amount":"0x100"}]);
        let enabled = parse(&doc);
        assert_ne!(plain.hash(), enabled.hash());
        doc["evm_distribution"]["token_release_schedule"][0]["start_time"] =
            json!("2026-01-01T02:00:00+02:00");
        assert_eq!(enabled.hash(), parse(&doc).hash());
        for (key, value) in [
            ("start_time", "2026-01-01T00:00:00.000000001Z"),
            ("end_time", "2026-01-03T00:00:00Z"),
            ("amount", "0x101"),
        ] {
            let mut changed = doc.clone();
            changed["evm_distribution"]["token_release_schedule"][0][key] = json!(value);
            assert_ne!(enabled.hash(), parse(&changed).hash());
        }
        doc["evm_distribution"]["withdraw_addr_enabled"] = json!(false);
        assert_ne!(enabled.hash(), parse(&doc).hash());
        doc["evm_distribution"]["withdraw_addr_enabled"] = json!(true);
        doc["evm_distribution"]["dao_address"] =
            json!("0xdddddddddddddddddddddddddddddddddddddddd");
        assert_ne!(enabled.hash(), parse(&doc).hash());
    }

    #[test]
    fn builds_governance_and_staking() {
        let doc = r#"{
  "version": 1,
  "chain_id": "axion-gov-1",
  "evm_chain_id": 1328,
  "genesis_time": "2026-01-01T00:00:00Z",
  "block_gas_limit": 100000000,
  "epoch": { "max_gas": 100000000 },
  "validators": [
    {
      "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101",
      "evm_voter": "0x0000000000000000000000000000000000000002",
      "evm_stake": {
        "operator": "0x0000000000000000000000000000000000000001",
        "self_delegation": "0xde0b6b3a7640000",
        "min_self_delegation": "0x1"
      }
    }
  ],
  "evm_alloc": {
    "0x0000000000000000000000000000000000000001": {
      "balance": "0xde0b6b3a7640000"
    }
  },
  "evm_governance": {
    "params": {
      "voting_period_ns": 172800000000000,
      "expedited_voting_period_ns": 86400000000000,
      "max_deposit_period_ns": 172800000000000,
      "min_deposit": "0xde0b6b3a7640000",
      "min_expedited_deposit": "0x1bc16d674ec80000",
      "quorum": 334000000000000000,
      "threshold": 500000000000000000,
      "veto_threshold": 334000000000000000,
      "expedited_quorum": 400000000000000000,
      "expedited_threshold": 667000000000000000
    },
    "starting_proposal_id": 1,
    "applied_upgrades": []
  },
  "evm_staking": {}
}"#;
        let g = Genesis::from_bytes(doc.as_bytes()).unwrap();
        assert!(g
            .build_governance(governance::RELEASE_NAMES, vec![], false)
            .unwrap()
            .is_some());
    }

    #[test]
    fn pq_genesis_gated_by_feature() {
        let mut doc: serde_json::Value = serde_json::from_str(minimal_json()).unwrap();
        doc["pq"] = serde_json::json!({
            "h_batch": 10,
            "consensus_schedule": [[0, "shake192f"]]
        });
        doc["validators"][0]["pq_root_key"] = serde_json::json!(format!("0x{}", "ab".repeat(48)));
        let bytes = serde_json::to_vec(&doc).unwrap();
        #[cfg(not(feature = "pq"))]
        assert!(Genesis::from_bytes(&bytes)
            .unwrap_err()
            .contains("--features pq"));
        #[cfg(feature = "pq")]
        {
            let g = Genesis::from_bytes(&bytes).unwrap();
            let pq = g.pq.unwrap();
            assert_eq!(pq.h_batch, Some(10));
            assert_eq!(pq.consensus_schedule, vec![(0, "shake192f".to_string())]);

            // Schedule not starting at epoch 0 must be rejected.
            let mut bad_start = doc.clone();
            bad_start["pq"]["consensus_schedule"] = serde_json::json!([[1, "shake192f"]]);
            assert!(Genesis::from_bytes(&serde_json::to_vec(&bad_start).unwrap()).is_err());

            // Missing pq_root_key when a PQ scheme is scheduled must be rejected.
            let mut missing_root = doc.clone();
            missing_root["validators"][0]
                .as_object_mut()
                .unwrap()
                .remove("pq_root_key");
            assert!(
                Genesis::from_bytes(&serde_json::to_vec(&missing_root).unwrap())
                    .unwrap_err()
                    .contains("pq_root_key")
            );
        }
    }

    #[test]
    fn rejects_null_evm_distribution() {
        let doc = minimal_json().replace(
            r#""evm_chain_id": 1328,"#,
            r#""evm_chain_id": 1328, "evm_distribution": null,"#,
        );
        assert!(Genesis::from_bytes(doc.as_bytes())
            .unwrap_err()
            .contains("evm_distribution"));
    }

    #[test]
    fn rejects_positional_arrays_for_structs() {
        let mut doc: serde_json::Value = serde_json::from_str(minimal_json()).unwrap();
        doc["epoch"] =
            serde_json::json!([108000, 1500000000, 150000000, 10, 40, 100000000, 50000000, 2000]);
        assert!(Genesis::from_bytes(&serde_json::to_vec(&doc).unwrap())
            .unwrap_err()
            .contains("must be a JSON object"));

        let mut doc: serde_json::Value = serde_json::from_str(minimal_json()).unwrap();
        doc["evm_alloc"]["0x0000000000000000000000000000000000000001"] =
            serde_json::json!(["0xde0b6b3a7640000", 0, null, {}]);
        assert!(Genesis::from_bytes(&serde_json::to_vec(&doc).unwrap())
            .unwrap_err()
            .contains("must be a JSON object"));
    }

    #[test]
    fn rejects_malformed_timestamps_hex_and_invalid_ed25519_key() {
        for bad_ts in [
            "2026-+1-01T00:00:00Z",
            "2026-01-01T00:00:00+-1:00",
            "+202-01-01T00:00:00Z",
            "2026-01-01T+0:00:00Z",
        ] {
            let doc = minimal_json().replace("2026-01-01T00:00:00Z", bad_ts);
            assert!(
                Genesis::from_bytes(doc.as_bytes()).is_err(),
                "expected error for {bad_ts}"
            );
        }

        // Underscore in U256 hex must be rejected.
        let bad_u256 = minimal_json().replace("0xde0b6b3a7640000", "0xde0b_6b3a7640000");
        assert!(Genesis::from_bytes(bad_u256.as_bytes()).is_err());

        // Double 0x prefix in code must be rejected.
        let bad_code = minimal_json().replace(
            r#""balance": "0xde0b6b3a7640000""#,
            r#""balance": "0xde0b6b3a7640000", "code": "0x0x60""#,
        );
        assert!(Genesis::from_bytes(bad_code.as_bytes()).is_err());

        // Non-curve and small-order Ed25519 points must be rejected.
        for invalid in [
            "0x0200000000000000000000000000000000000000000000000000000000000000",
            "0x0100000000000000000000000000000000000000000000000000000000000000",
        ] {
            let bad_key = minimal_json().replace(
                "0x0101010101010101010101010101010101010101010101010101010101010101",
                invalid,
            );
            assert!(
                Genesis::from_bytes(bad_key.as_bytes())
                    .unwrap_err()
                    .contains("valid Ed25519 public key"),
                "expected invalid/weak key error for {invalid}"
            );
        }
    }

    fn full_fixture() -> serde_json::Value {
        #[allow(unused_mut)]
        let mut doc = serde_json::json!({
            "version": 1,
            "chain_id": "axion-full-1",
            "evm_chain_id": 1328,
            "genesis_time": "2026-01-01T00:00:00Z",
            "initial_height": 1,
            "block_gas_limit": 50000000,
            "epoch": {
                "epoch_length": 108000,
                "view_timeout_ns": 1500000000,
                "road_interval_ns": 150000000,
                "lane_range_cap": 10,
                "lane_buffer_cap": 40,
                "max_gas": 50000000,
                "max_gas_wanted": 50000000,
                "max_txs": 2000
            },
            "validators": [{
                "validator_key": "0x0101010101010101010101010101010101010101010101010101010101010101",
                "evm_voter": "0x0000000000000000000000000000000000000001",
                "evm_stake": {
                    "operator": "0x0000000000000000000000000000000000000001",
                    "self_delegation": "0xde0b6b3a7640000",
                    "min_self_delegation": "0x1"
                }
            }],
            "evm_alloc": {
                "0x0000000000000000000000000000000000000001": {
                    "balance": "0x1bc16d674ec80000",
                    "nonce": 1,
                    "code": "0x6000",
                    "storage": {
                        "0x0000000000000000000000000000000000000000000000000000000000000001":
                        "0x0000000000000000000000000000000000000000000000000000000000000002"
                    }
                },
                "0x0000000000000000000000000000000000000002": {
                    "balance": "0xde0b6b3a7640000"
                }
            },
            "evm_governance": {
                "params": {
                    "voting_period_ns": 60000000000_u64,
                    "expedited_voting_period_ns": 30000000000_u64,
                    "max_deposit_period_ns": 60000000000_u64,
                    "min_deposit": "0xe8d4a51000",
                    "min_expedited_deposit": "0x2ba7def3000",
                    "quorum": 334000000000000000_u64,
                    "threshold": 500000000000000000_u64,
                    "veto_threshold": 334000000000000000_u64,
                    "expedited_quorum": 400000000000000000_u64,
                    "expedited_threshold": 667000000000000000_u64
                },
                "starting_proposal_id": 1,
                "applied_upgrades": ["v6.0.0"]
            },
            "evm_staking": {
                "params": {
                    "unbonding_time_ns": 1814400000000000_u64,
                    "max_validators": 35,
                    "max_entries": 7,
                    "max_voting_power_ratio": "0x2c68af0bb140000",
                    "max_voting_power_enforcement_threshold": "0xf4240",
                    "create_validator_enabled": false
                }
            }
        });
        #[cfg(feature = "pq")]
        {
            doc["validators"][0]["pq_root_key"] =
                serde_json::json!(format!("0x{}", "ab".repeat(48)));
            doc["pq"] = serde_json::json!({
                "h_batch": 10,
                "consensus_schedule": [[0, "shake192f"]]
            });
        }
        doc
    }

    #[test]
    fn pins_v1_defaults_golden_hash() {
        let g = Genesis::from_bytes(minimal_json().as_bytes()).unwrap();
        assert_eq!(
            hex::encode(g.hash()),
            "51aba978553a5e80004538a99b58e8f012792d956e06e3e0917d3e893769bd66"
        );
        let full = Genesis::from_bytes(&serde_json::to_vec(&full_fixture()).unwrap()).unwrap();
        #[cfg(not(feature = "pq"))]
        assert_eq!(
            hex::encode(full.hash()),
            "deafbef81de93a514549862750001c24364721ba63b67f17c32e484050e420fc"
        );
        #[cfg(feature = "pq")]
        assert_eq!(
            hex::encode(full.hash()),
            "562759046a8ea5775e2d17b7dfc3c95f36b0124b25fa526af2880655432bbe53"
        );
    }

    #[test]
    fn hash_changes_for_each_field() {
        let base_val = full_fixture();
        let base_hash = Genesis::from_bytes(&serde_json::to_vec(&base_val).unwrap())
            .unwrap()
            .hash();
        type Mutation = (&'static str, fn(&mut serde_json::Value));
        #[allow(unused_mut)]
        let mut mutations: Vec<Mutation> = vec![
            ("chain_id", |v| {
                v["chain_id"] = serde_json::json!("axion-full-2")
            }),
            ("evm_chain_id", |v| {
                v["evm_chain_id"] = serde_json::json!(1329)
            }),
            ("genesis_time", |v| {
                v["genesis_time"] = serde_json::json!("2026-01-01T00:00:01Z")
            }),
            ("initial_height", |v| {
                v["initial_height"] = serde_json::json!(2)
            }),
            ("block_gas_limit", |v| {
                v["block_gas_limit"] = serde_json::json!(99_999_999)
            }),
            ("epoch.epoch_length", |v| {
                v["epoch"]["epoch_length"] = serde_json::json!(108_001)
            }),
            ("epoch.view_timeout_ns", |v| {
                v["epoch"]["view_timeout_ns"] = serde_json::json!(1_600_000_000)
            }),
            ("epoch.road_interval_ns", |v| {
                v["epoch"]["road_interval_ns"] = serde_json::json!(160_000_000)
            }),
            ("epoch.lane_range_cap", |v| {
                v["epoch"]["lane_range_cap"] = serde_json::json!(11)
            }),
            ("epoch.lane_buffer_cap", |v| {
                v["epoch"]["lane_buffer_cap"] = serde_json::json!(41)
            }),
            ("epoch.max_gas", |v| {
                v["epoch"]["max_gas"] = serde_json::json!(99_999_999)
            }),
            ("epoch.max_gas_wanted", |v| {
                v["epoch"]["max_gas_wanted"] = serde_json::json!(99_999_999)
            }),
            ("epoch.max_txs", |v| {
                v["epoch"]["max_txs"] = serde_json::json!(1_999)
            }),
            ("validators.validator_key", |v| {
                v["validators"][0]["validator_key"] = serde_json::json!(
                    "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                );
            }),
            ("validators.evm_voter", |v| {
                v["validators"][0]["evm_voter"] =
                    serde_json::json!("0x0000000000000000000000000000000000000002");
            }),
            ("validators.evm_stake.operator", |v| {
                v["validators"][0]["evm_stake"]["operator"] =
                    serde_json::json!("0x0000000000000000000000000000000000000002");
            }),
            ("validators.evm_stake.self_delegation", |v| {
                v["validators"][0]["evm_stake"]["self_delegation"] =
                    serde_json::json!("0x1bc16d674ec80000");
            }),
            ("validators.evm_stake.min_self_delegation", |v| {
                v["validators"][0]["evm_stake"]["min_self_delegation"] = serde_json::json!("0x2");
            }),
            ("evm_alloc.balance", |v| {
                v["evm_alloc"]["0x0000000000000000000000000000000000000001"]["balance"] =
                    serde_json::json!("0xde0b6b3a7640001");
            }),
            ("evm_alloc.nonce", |v| {
                v["evm_alloc"]["0x0000000000000000000000000000000000000001"]["nonce"] =
                    serde_json::json!(2);
            }),
            ("evm_alloc.code", |v| {
                v["evm_alloc"]["0x0000000000000000000000000000000000000001"]["code"] =
                    serde_json::json!("0x6001");
            }),
            ("evm_alloc.storage", |v| {
                v["evm_alloc"]["0x0000000000000000000000000000000000000001"]["storage"]
                    ["0x0000000000000000000000000000000000000000000000000000000000000001"] = serde_json::json!(
                    "0x0000000000000000000000000000000000000000000000000000000000000003"
                );
            }),
            ("evm_governance.voting_period_ns", |v| {
                v["evm_governance"]["params"]["voting_period_ns"] =
                    serde_json::json!(61_000_000_000_u64);
            }),
            ("evm_governance.expedited_voting_period_ns", |v| {
                v["evm_governance"]["params"]["expedited_voting_period_ns"] =
                    serde_json::json!(31_000_000_000_u64);
            }),
            ("evm_governance.max_deposit_period_ns", |v| {
                v["evm_governance"]["params"]["max_deposit_period_ns"] =
                    serde_json::json!(61_000_000_000_u64);
            }),
            ("evm_governance.min_deposit", |v| {
                v["evm_governance"]["params"]["min_deposit"] = serde_json::json!("0x1d1a94a2000");
            }),
            ("evm_governance.min_expedited_deposit", |v| {
                v["evm_governance"]["params"]["min_expedited_deposit"] =
                    serde_json::json!("0x3a352944000");
            }),
            ("evm_governance.quorum", |v| {
                v["evm_governance"]["params"]["quorum"] =
                    serde_json::json!(335_000_000_000_000_000_u64);
            }),
            ("evm_governance.threshold", |v| {
                v["evm_governance"]["params"]["threshold"] =
                    serde_json::json!(501_000_000_000_000_000_u64);
            }),
            ("evm_governance.veto_threshold", |v| {
                v["evm_governance"]["params"]["veto_threshold"] =
                    serde_json::json!(335_000_000_000_000_000_u64);
            }),
            ("evm_governance.expedited_quorum", |v| {
                v["evm_governance"]["params"]["expedited_quorum"] =
                    serde_json::json!(401_000_000_000_000_000_u64);
            }),
            ("evm_governance.expedited_threshold", |v| {
                v["evm_governance"]["params"]["expedited_threshold"] =
                    serde_json::json!(668_000_000_000_000_000_u64);
            }),
            ("evm_governance.starting_proposal_id", |v| {
                v["evm_governance"]["starting_proposal_id"] = serde_json::json!(2);
            }),
            ("evm_governance.applied_upgrades", |v| {
                v["evm_governance"]["applied_upgrades"] = serde_json::json!(["v6.0.0", "v6.1.0"]);
            }),
            ("evm_staking.unbonding_time_ns", |v| {
                v["evm_staking"]["params"]["unbonding_time_ns"] =
                    serde_json::json!(1_814_400_000_000_001_u64);
            }),
            ("evm_staking.max_validators", |v| {
                v["evm_staking"]["params"]["max_validators"] = serde_json::json!(36);
            }),
            ("evm_staking.max_entries", |v| {
                v["evm_staking"]["params"]["max_entries"] = serde_json::json!(8);
            }),
            ("evm_staking.max_voting_power_ratio", |v| {
                v["evm_staking"]["params"]["max_voting_power_ratio"] =
                    serde_json::json!("0x2c68af0bb140001");
            }),
            ("evm_staking.max_voting_power_enforcement_threshold", |v| {
                v["evm_staking"]["params"]["max_voting_power_enforcement_threshold"] =
                    serde_json::json!("0xf4241");
            }),
            ("evm_staking.create_validator_enabled", |v| {
                v["evm_staking"]["params"]["create_validator_enabled"] = serde_json::json!(true);
            }),
            ("osaka_time", |v| {
                v["osaka_time"] = serde_json::json!(1_000);
                v["sei_amsterdam_time"] = serde_json::json!(2_000);
            }),
            ("sei_amsterdam_time_null", |v| {
                v["sei_amsterdam_time"] = serde_json::Value::Null;
            }),
        ];
        #[cfg(feature = "pq")]
        {
            mutations.push(("validators.pq_root_key", |v| {
                v["validators"][0]["pq_root_key"] =
                    serde_json::json!(format!("0x{}", "cd".repeat(48)));
            }));
            mutations.push(("pq.h_batch", |v| v["pq"]["h_batch"] = serde_json::json!(11)));
            mutations.push(("pq.consensus_schedule", |v| {
                v["pq"]["consensus_schedule"] = serde_json::json!([[0, "mldsa65"]]);
            }));
        }
        for (name, mutate) in mutations {
            let mut v = base_val.clone();
            mutate(&mut v);
            let g = Genesis::from_bytes(&serde_json::to_vec(&v).unwrap())
                .unwrap_or_else(|e| panic!("mutation {name} failed to parse: {e}"));
            assert_ne!(g.hash(), base_hash, "mutation {name} did not change hash");
        }
    }
}
