//! A governed Giga network: autobahn.json's `evm_governance`, run as
//! sei-chain runs it.

use alloy_primitives::{Address, U256};
use serde::Deserialize;
use serde_json::value::RawValue;
use seth_engine::NativeState;
use seth_gov::gov::{Electorate, Genesis};
use seth_gov::params::{self, Change, Gov};
use seth_gov::{upgrade, Governance, Upgrades};

/// The upgrade names this binary ships, none of which changes EVM-only
/// state, in the format of sei-chain's `app/upgradenames/tags`.
pub const RELEASE_NAMES: &str = include_str!("upgrade_names");

/// The upgrade a `giga_test_upgrade` build of sei-chain applies.
pub const TEST_UPGRADE: &str = "vX.Y-test";
/// The minor upgrade a `giga_test_upgrade` build ships a handler for.
pub const TEST_MINOR_UPGRADE: &str = "vX.Y-minor-test";
const TEST_UPGRADE_MAX_DEPOSIT_PERIOD: u64 = 72 * 3_600 * 1_000_000_000;

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    validators: Vec<Validator>,
    evm_governance: Option<Config>,
}

#[derive(Deserialize)]
struct Validator {
    evm_voter: Option<String>,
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
/// `release_names` are the upgrades that change nothing Seth executes, as
/// [`RELEASE_NAMES`]; `skip_heights` are sei-chain's `unsafe_skip_upgrades`;
/// `test_upgrades` adds the handlers of a `giga_test_upgrade` build.
pub fn from_autobahn(
    autobahn: &[u8],
    release_names: &'static str,
    skip_heights: Vec<u64>,
    test_upgrades: bool,
) -> Result<Option<Governance>, String> {
    let file: File = serde_json::from_slice(autobahn).map_err(|e| e.to_string())?;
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
    Ok(Some(Governance::new(
        genesis,
        electorate,
        upgrades(release_names, skip_heights, test_upgrades),
    )))
}

fn upgrades(release_names: &'static str, skip_heights: Vec<u64>, test_upgrades: bool) -> Upgrades {
    let mut handlers: std::collections::BTreeMap<&'static str, Option<upgrade::Handler>> =
        release_names
            .split(['\n', ','])
            .map(|name| name.strip_suffix('\r').unwrap_or(name))
            .filter(|name| !name.is_empty())
            .map(|name| (name, None))
            .collect();
    if test_upgrades {
        handlers.insert(TEST_UPGRADE, Some(apply_test_upgrade));
        handlers.insert(TEST_MINOR_UPGRADE, None);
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

fn wei(name: &str, raw: &RawValue) -> Result<U256, String> {
    let text = raw.get();
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| U256::from_str_radix(text, 10).ok())
        .flatten()
        .ok_or_else(|| format!("evm_governance: {name} {text} is not a whole number of wei"))
}

fn period(name: &str, text: &str) -> Result<u64, String> {
    match go_duration(text) {
        Some(ns) if ns < 0 => Err(format!("evm_governance: {name} {text} is negative")),
        Some(ns) => Ok(ns as u64),
        None => Err(format!("evm_governance: {name} {text:?} is not a duration")),
    }
}

/// Nanoseconds in a Go `time.Duration` string such as "48h" or "1h30m".
fn go_duration(text: &str) -> Option<i64> {
    let (negative, mut rest) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
        let whole_len = digits(rest);
        let whole = &rest[..whole_len];
        rest = &rest[whole_len..];
        let mut fraction = "";
        if let Some(after) = rest.strip_prefix('.') {
            let len = digits(after);
            fraction = &after[..len];
            rest = &after[len..];
        }
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let unit_len = rest
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit: u64 = match &rest[..unit_len] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        rest = &rest[unit_len..];
        let whole: u64 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok()?
        };
        let mut value = whole.checked_mul(unit)?;
        if !fraction.is_empty() {
            let mut scale = 1f64;
            let mut f: u64 = 0;
            for b in fraction.bytes() {
                if f > (1 << 63) / 10 {
                    break;
                }
                f = f * 10 + u64::from(b - b'0');
                scale *= 10.0;
            }
            value = value.checked_add((f as f64 * (unit as f64 / scale)) as u64)?;
        }
        total = total.checked_add(value)?;
        if total > 1 << 63 {
            return None;
        }
    }
    if negative {
        Some((total as i64).checked_neg().unwrap_or(i64::MIN))
    } else {
        i64::try_from(total).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn autobahn(governance: &str, voters: [&str; 2]) -> String {
        let v = |voter: &str| format!(r#"{{"validator_key":"k","evm_voter":{voter}}}"#);
        format!(
            r#"{{"validators":[{},{}]{governance}}}"#,
            v(voters[0]),
            v(voters[1])
        )
    }

    const GOVERNANCE: &str = r#","evm_governance":{"params":{"voting_period":"48h","expedited_voting_period":"24h","min_deposit":10000000000000000000,"max_deposit_period":"48h","min_expedited_deposit":20000000000000000000,"quorum":334000000000000000,"threshold":500000000000000000,"veto_threshold":334000000000000000,"expedited_quorum":667000000000000000,"expedited_threshold":667000000000000000},"starting_proposal_id":7,"applied_upgrades":["v6.7","v6.8"]}"#;
    const A: &str = r#""0x00000000000000000000000000000000000000a1""#;
    const B: &str = r#""0x00000000000000000000000000000000000000b2""#;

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
        assert!(g.upgrades.handlers.contains_key("v6.8"));
        assert!(g.upgrades.handlers[TEST_UPGRADE].is_some());
    }

    #[test]
    fn takes_release_names_from_a_file() {
        let g = from_autobahn(
            autobahn(GOVERNANCE, [A, B]).as_bytes(),
            "v6.7\r\nv6.8,v9.9\n",
            vec![],
            true,
        )
        .unwrap()
        .unwrap();
        let names: Vec<_> = g.upgrades.handlers.keys().copied().collect();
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
        ] {
            assert!(
                from_autobahn(bad.as_bytes(), RELEASE_NAMES, vec![], false).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn parses_go_durations() {
        for (text, ns) in [
            ("0", 0),
            ("48h", 172_800_000_000_000),
            ("1h30m", 5_400_000_000_000),
            ("1.5s", 1_500_000_000),
            ("300ms", 300_000_000),
            ("-2m", -120_000_000_000),
            (".5us", 500),
            ("1.h", 3_600_000_000_000),
        ] {
            assert_eq!(go_duration(text), Some(ns), "{text}");
        }
        for bad in ["", "5", "h", "1d", ".h", "9999999999999999999h"] {
            assert_eq!(go_duration(bad), None, "{bad}");
        }
    }
}
