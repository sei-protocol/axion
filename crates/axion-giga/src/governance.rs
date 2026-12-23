//! A governed Giga network: autobahn.json's `evm_governance`, run as
//! sei-chain runs it.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use alloy_primitives::{Address, B256, U256};
use axion_engine::NativeState;
use axion_gov::gov::{Electorate, Genesis};
use axion_gov::params::{self, Change, Gov};
use axion_gov::staking::{self, GenesisValidator};
use axion_gov::{upgrade, Governance, Upgrades};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Value;

use crate::autobahn::{parse_balance, Alloc};
use crate::autobahn_json;
use crate::autobahn_params::duration;

/// The Giga upgrade names this binary ships, none of which changes EVM-only
/// state, one per line as in sei-chain's `app/upgradenames/giga_tags`.
pub const RELEASE_NAMES: &str = include_str!("giga_upgrade_names");

/// The upgrade a `giga_test_upgrade` build of sei-chain applies.
pub const TEST_UPGRADE: &str = "vX.Y-test";
/// The minor upgrade a `giga_test_upgrade` build ships a handler for.
pub const TEST_MINOR_UPGRADE: &str = "vX.Y-minor-test";
const TEST_UPGRADE_MAX_DEPOSIT_PERIOD: u64 = 72 * 3_600 * 1_000_000_000;

/// The file a halt for an upgrade writes into the data directory, as
/// sei-chain writes it for cosmovisor and sei-k8s-controller.
pub const UPGRADE_INFO_FILE: &str = "upgrade-info.json";

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    validators: Vec<Validator>,
    evm_governance: Option<Config>,
    evm_staking: Option<Staking>,
}

#[derive(Deserialize)]
struct Validator {
    validator_key: Option<String>,
    evm_voter: Option<String>,
    evm_stake: Option<Stake>,
}

#[derive(Deserialize)]
struct Staking {
    params: Option<StakingParams>,
}

/// Staking's genesis params. Absent fields are zero, as in sei-chain.
#[derive(Deserialize)]
struct StakingParams {
    unbonding_time: Option<String>,
    #[serde(default)]
    max_validators: u32,
    #[serde(default)]
    max_entries: u32,
    max_voting_power_ratio: Option<Value>,
    max_voting_power_enforcement_threshold: Option<Value>,
    #[serde(default)]
    create_validator_enabled: bool,
}

/// A validator's stake when staking starts. Absent fields are zero, as in
/// sei-chain.
#[derive(Deserialize)]
struct Stake {
    operator: Option<Value>,
    self_delegation: Option<Value>,
    min_self_delegation: Option<Value>,
}

#[derive(Deserialize)]
struct Config {
    params: Params,
    #[serde(default)]
    starting_proposal_id: u64,
    #[serde(default)]
    applied_upgrades: Vec<String>,
}

#[derive(Deserialize)]
struct Params {
    voting_period: String,
    expedited_voting_period: String,
    min_deposit: Box<RawValue>,
    max_deposit_period: String,
    min_expedited_deposit: Box<RawValue>,
    quorum: u64,
    threshold: u64,
    veto_threshold: u64,
    expedited_quorum: u64,
    expedited_threshold: u64,
}

/// The governance contracts `autobahn` (an autobahn.json) enables, if any.
/// `release_names` are the upgrades that change nothing Axion executes, as
/// [`RELEASE_NAMES`]; `skip_heights` are sei-chain's `unsafe_skip_upgrades`;
/// `test_upgrades` adds the handlers of a `giga_test_upgrade` build.
pub fn from_autobahn(
    autobahn: &[u8],
    release_names: &str,
    skip_heights: Vec<u64>,
    test_upgrades: bool,
) -> Result<Option<Governance>, String> {
    let doc = autobahn_json::read(autobahn).map_err(|e| e.to_string())?;
    let file: File = serde_json::from_str(&doc.text).map_err(|e| e.to_string())?;
    let staking = staking_genesis(&file, autobahn).map_err(|e| format!("evm_staking: {e}"))?;
    let Some(config) = file.evm_governance else {
        if file.validators.iter().any(|v| v.evm_voter.is_some()) {
            return Err("a validator sets evm_voter without evm_governance".into());
        }
        return Ok(None);
    };
    let mut voters = Vec::with_capacity(file.validators.len());
    for (i, v) in file.validators.iter().enumerate() {
        let voter = v
            .evm_voter
            .as_deref()
            .ok_or_else(|| format!("evm_governance: validator {i} is missing evm_voter"))?;
        let voter = voter
            .strip_prefix("0x")
            .and_then(|hex| hex.parse::<Address>().ok())
            .filter(|a| !a.is_zero())
            .ok_or_else(|| format!("evm_governance: validator {i} has evm_voter {voter:?}"))?;
        if voters.contains(&voter) {
            return Err(format!("evm_governance: evm_voter {voter} is repeated"));
        }
        voters.push(voter);
    }
    upgrade::check_genesis_names(&config.applied_upgrades)
        .map_err(|e| format!("evm_governance: {e}"))?;
    let p = config.params;
    let gov = Gov {
        voting_period: period("voting_period", &p.voting_period)?,
        expedited_voting_period: period("expedited_voting_period", &p.expedited_voting_period)?,
        max_deposit_period: period("max_deposit_period", &p.max_deposit_period)?,
        min_deposit: wei("min_deposit", &p.min_deposit)?,
        min_expedited_deposit: wei("min_expedited_deposit", &p.min_expedited_deposit)?,
        quorum: U256::from(p.quorum),
        threshold: U256::from(p.threshold),
        veto_threshold: U256::from(p.veto_threshold),
        expedited_quorum: U256::from(p.expedited_quorum),
        expedited_threshold: U256::from(p.expedited_threshold),
    };
    gov.validate().map_err(|e| format!("evm_governance: {e}"))?;
    let genesis = Genesis {
        params: gov,
        starting_proposal_id: config.starting_proposal_id,
        applied_upgrades: config.applied_upgrades,
    };
    // sei-chain gives every genesis validator power 1.
    let electorate = Electorate::new(voters.into_iter().map(|v| (v, U256::from(1))));
    let governance = Governance::new(
        genesis,
        electorate,
        upgrades(release_names, skip_heights, test_upgrades),
    );
    Ok(Some(match staking {
        Some(staking) => governance.with_staking(staking),
        None => governance,
    }))
}

/// The genesis staking starts from when `file` sets `evm_staking`, checked as
/// sei-chain checks it before it starts a node. `autobahn` is the file's text,
/// whose `evm_alloc` must pay each operator's self-delegation.
fn staking_genesis(file: &File, autobahn: &[u8]) -> Result<Option<staking::Genesis>, String> {
    let Some(config) = &file.evm_staking else {
        if file.validators.iter().any(|v| v.evm_stake.is_some()) {
            return Err("a validator sets evm_stake without evm_staking".into());
        }
        return Ok(None);
    };
    if file.evm_governance.is_none() {
        return Err("needs evm_governance".into());
    }
    let params = match &config.params {
        Some(p) => {
            let unbonding_time = match p.unbonding_time.as_deref().map(|t| (t, duration(t))) {
                None => 0,
                Some((_, Some(ns))) if ns >= 0 => ns as u64,
                Some((t, _)) => return Err(format!("unbonding_time {t:?} is not a duration")),
            };
            let params = params::Staking {
                unbonding_time,
                max_validators: p.max_validators,
                max_entries: p.max_entries,
                max_voting_power_ratio: amount(
                    "max_voting_power_ratio",
                    p.max_voting_power_ratio.as_ref(),
                )?,
                max_voting_power_enforcement_threshold: match &p
                    .max_voting_power_enforcement_threshold
                {
                    Some(v) => amount("max_voting_power_enforcement_threshold", Some(v))?,
                    None => return Err("max_voting_power_enforcement_threshold is missing".into()),
                },
                create_validator_enabled: p.create_validator_enabled,
            };
            params.validate()?;
            params
        }
        None => staking::default_params(),
    };
    let mut validators = Vec::with_capacity(file.validators.len());
    for (i, v) in file.validators.iter().enumerate() {
        let stake = v
            .evm_stake
            .as_ref()
            .ok_or_else(|| format!("validator {i} is missing evm_stake"))?;
        let operator = match &stake.operator {
            None => Address::ZERO,
            Some(a) => address(a).ok_or_else(|| format!("validator {i}: operator {a}"))?,
        };
        let stake = GenesisValidator {
            operator,
            consensus_pubkey: consensus_key(v.validator_key.as_deref())
                .ok_or_else(|| format!("validator {i}: bad validator_key"))?,
            self_delegation: amount("self_delegation", stake.self_delegation.as_ref())?,
            min_self_delegation: amount("min_self_delegation", stake.min_self_delegation.as_ref())?,
        };
        if stake.operator.is_zero() {
            return Err(format!(
                "validator {i} evm_stake: operator is the zero address"
            ));
        }
        if stake.self_delegation.is_zero() {
            return Err(format!(
                "validator {i} evm_stake: self_delegation must be positive"
            ));
        }
        if stake.min_self_delegation.is_zero() {
            return Err(format!(
                "validator {i} evm_stake: min_self_delegation must be positive"
            ));
        }
        validators.push(stake);
    }
    let genesis = staking::Genesis { params, validators };
    genesis.validate()?;
    if let Some(alloc) = Alloc::from_autobahn(autobahn, 1).map_err(|e| e.to_string())? {
        for v in &genesis.validators {
            let balance = alloc.balance(v.operator).unwrap_or_default();
            if balance < v.self_delegation {
                return Err(format!(
                    "operator {} holds {balance} wei in evm_alloc, less than its self_delegation {}",
                    v.operator, v.self_delegation
                ));
            }
        }
    }
    Ok(Some(genesis))
}

/// A `0x`-prefixed hex amount, as go-ethereum's `hexutil.U256` reads it, or
/// zero when absent.
fn amount(name: &str, v: Option<&Value>) -> Result<U256, String> {
    match v {
        None => Ok(U256::ZERO),
        Some(v) => parse_balance(v).ok_or_else(|| format!("{name} {v} is not a hex amount")),
    }
}

/// A `0x`-prefixed address of 40 hex digits, as go-ethereum reads it.
fn address(v: &Value) -> Option<Address> {
    let s = v.as_str()?;
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    (digits.len() == 40).then(|| digits.parse().ok())?
}

/// The ed25519 key of a `validator:ed25519:public:<hex>` validator key.
fn consensus_key(key: Option<&str>) -> Option<B256> {
    let mut bytes = [0; 32];
    alloy_primitives::hex::decode_to_slice(
        key?.strip_prefix("validator:ed25519:public:")?,
        &mut bytes,
    )
    .ok()?;
    Some(B256::from(bytes))
}

pub(crate) fn upgrades(
    release_names: &str,
    skip_heights: Vec<u64>,
    test_upgrades: bool,
) -> Upgrades {
    let mut handlers: std::collections::BTreeMap<Box<str>, Option<upgrade::Handler>> =
        release_names
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| (name.into(), None))
            .collect();
    if test_upgrades {
        handlers.insert(TEST_UPGRADE.into(), Some(apply_test_upgrade));
        handlers.insert(TEST_MINOR_UPGRADE.into(), None);
    }
    Upgrades {
        handlers,
        skip_heights,
    }
}

/// Sets gov's max deposit period to 72h, as sei-chain's test upgrade does.
fn apply_test_upgrade(_block: u64, state: &mut dyn NativeState) -> Result<(), String> {
    params::apply(
        state,
        &[Change {
            subspace: b"gov".to_vec(),
            key: b"depositparams.max_deposit_period".to_vec(),
            value: U256::from(TEST_UPGRADE_MAX_DEPOSIT_PERIOD)
                .to_be_bytes::<32>()
                .to_vec(),
        }],
    )
}

#[derive(Serialize)]
struct UpgradeInfo<'a> {
    name: &'a str,
    /// The block halted at.
    height: u64,
    #[serde(skip_serializing_if = "str::is_empty")]
    info: &'a str,
}

/// Writes [`UPGRADE_INFO_FILE`] into `dir` for a halt at `block` for `plan`,
/// replacing it whole.
pub fn write_upgrade_info(dir: &Path, plan: &upgrade::Plan, block: u64) -> io::Result<()> {
    let info = String::from_utf8_lossy(&plan.info);
    let bytes = serde_json::to_vec(&UpgradeInfo {
        name: &plan.name,
        height: block,
        info: &info,
    })?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let path = dir.join(UPGRADE_INFO_FILE);
    let partial = path.with_extension("json.partial");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&partial)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&partial, &path)?;
    fs::File::open(dir)?.sync_all()
}

fn wei(name: &str, raw: &RawValue) -> Result<U256, String> {
    let text = raw.get();
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| U256::from_str_radix(text, 10).ok())
        .flatten()
        .ok_or_else(|| format!("evm_governance: {name} {text} is not a whole number of wei"))
}

fn period(name: &str, text: &str) -> Result<u64, String> {
    match duration(text) {
        Some(ns) if ns < 0 => Err(format!("evm_governance: {name} {text} is negative")),
        Some(ns) => Ok(ns as u64),
        None => Err(format!("evm_governance: {name} {text:?} is not a duration")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn autobahn(governance: &str, voters: [&str; 2]) -> String {
        let v = |voter: &str| {
            format!(
                r#"{{"validator_key":"validator:ed25519:public:{}","evm_voter":{voter}}}"#,
                "0".repeat(64)
            )
        };
        format!(
            r#"{{"validators":[{},{}]{governance}}}"#,
            v(voters[0]),
            v(voters[1])
        )
    }

    const GOVERNANCE: &str = r#","evm_governance":{"params":{"voting_period":"48h","expedited_voting_period":"24h","min_deposit":10000000000000000000,"max_deposit_period":"48h","min_expedited_deposit":20000000000000000000,"quorum":334000000000000000,"threshold":500000000000000000,"veto_threshold":334000000000000000,"expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000},"starting_proposal_id":7,"applied_upgrades":["v6.7","v6.8"]}"#;
    const A: &str = r#""0x00000000000000000000000000000000000000a1""#;
    const B: &str = r#""0x00000000000000000000000000000000000000b2""#;

    fn staked(staking: &str, alloc: &str) -> String {
        let v = |i: u8, voter: &str| {
            format!(
                r#"{{"validator_key":"validator:ed25519:public:{}","evm_voter":{voter},"evm_stake":{{"operator":"0x00000000000000000000000000000000000000c{i}","self_delegation":"0x1a055690d9db80000","min_self_delegation":"0xde0b6b3a7640000"}}}}"#,
                format!("{i:02x}").repeat(32)
            )
        };
        format!(
            r#"{{"validators":[{},{}]{GOVERNANCE}{staking}{alloc}}}"#,
            v(1, A),
            v(2, B)
        )
    }

    #[test]
    fn reads_evm_staking() {
        let read = |text: &str| from_autobahn(text.as_bytes(), RELEASE_NAMES, vec![], false);
        let g = read(&staked(r#","evm_staking":{}"#, "")).unwrap().unwrap();
        let s = g.staking.unwrap();
        assert_eq!(s.params, staking::default_params());
        assert_eq!(s.validators[1].consensus_pubkey, B256::repeat_byte(2));
        assert_eq!(
            s.validators[0].self_delegation,
            U256::from(30) * staking::POWER_REDUCTION
        );
        for bad in [
            staked("", ""),
            staked(r#","evm_staking":{"params":{}}"#, ""),
            staked(
                r#","evm_staking":{}"#,
                r#","evm_alloc":{"0x00000000000000000000000000000000000000c1":"0x1"}"#,
            ),
        ] {
            assert!(read(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_sei_chain_defaults() {
        let g = from_autobahn(
            autobahn(GOVERNANCE, [A, B]).as_bytes(),
            RELEASE_NAMES,
            vec![9],
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(g.genesis.params.voting_period, 48 * 3_600_000_000_000);
        assert_eq!(
            g.genesis.params.min_expedited_deposit,
            U256::from(20_000_000_000_000_000_000u128)
        );
        assert_eq!(g.genesis.starting_proposal_id, 7);
        assert_eq!(g.genesis.applied_upgrades, ["v6.7", "v6.8"]);
        assert_eq!(g.upgrades.skip_heights, [9]);
        assert!(
            !g.upgrades.handlers.contains_key("v6.8"),
            "a mainnet release name is not a Giga upgrade"
        );
        assert!(g.upgrades.handlers[TEST_UPGRADE].is_some());
    }

    #[test]
    fn takes_release_names_from_a_file() {
        let g = {
            let release_names = String::from("v6.7\r\n v6.8 \n\nv9.9\n");
            from_autobahn(
                autobahn(GOVERNANCE, [A, B]).as_bytes(),
                &release_names,
                vec![],
                true,
            )
            .unwrap()
            .unwrap()
        };
        let names: Vec<_> = g.upgrades.handlers.keys().map(Box::as_ref).collect();
        assert_eq!(
            names,
            ["v6.7", "v6.8", "v9.9", TEST_MINOR_UPGRADE, TEST_UPGRADE]
        );
        assert!(g.upgrades.handlers["v9.9"].is_none());
    }

    #[test]
    fn rejects_bad_configs() {
        let plain = autobahn("", ["null", "null"]);
        assert!(
            from_autobahn(plain.as_bytes(), RELEASE_NAMES, vec![], false)
                .unwrap()
                .is_none()
        );
        for bad in [
            autobahn("", [A, "null"]),
            autobahn(GOVERNANCE, [A, "null"]),
            autobahn(GOVERNANCE, [A, A]),
            autobahn(
                GOVERNANCE,
                [A, r#""0x0000000000000000000000000000000000000000""#],
            ),
            autobahn(
                GOVERNANCE,
                [A, r#""00000000000000000000000000000000000000b2""#],
            ),
            autobahn(&GOVERNANCE.replace("\"48h\"", "\"-48h\""), [A, B]),
            autobahn(&GOVERNANCE.replace("10000000000000000000", "1e19"), [A, B]),
            autobahn(
                &GOVERNANCE.replace("334000000000000000", "900000000000000000"),
                [A, B],
            ),
            autobahn(&GOVERNANCE.replace("\"v6.8\"", "\"v6.7\""), [A, B]),
            r#"{"evm_staking":{}}"#.into(),
            r#"{"validators":[{"evm_stake":{}}]}"#.into(),
        ] {
            assert!(
                from_autobahn(bad.as_bytes(), RELEASE_NAMES, vec![], false).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn reads_periods_as_go_durations_or_nanoseconds() {
        assert_eq!(period("p", "48h"), Ok(172_800_000_000_000));
        assert_eq!(period("p", "1.5s"), Ok(1_500_000_000));
        assert_eq!(period("p", "5"), Ok(5));
        for bad in ["", "-2m", "1d", "h"] {
            assert!(period("p", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn writes_upgrade_info_as_sei_chain() {
        let dir = std::env::temp_dir().join(format!("axion-upgrade-info-{}", std::process::id()));
        let plan = |info: &str| upgrade::Plan {
            name: "v9.9".into(),
            height: 5,
            info: info.into(),
        };
        let path = dir.join(UPGRADE_INFO_FILE);
        for (info, want) in [
            (
                r#"{"binaries":{}}"#,
                r#"{"name":"v9.9","height":6,"info":"{\"binaries\":{}}"}"#,
            ),
            ("", r#"{"name":"v9.9","height":6}"#),
        ] {
            write_upgrade_info(&dir, &plan(info), 6).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), want);
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir) & !0o750, 0, "the umask may only narrow 0750");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
