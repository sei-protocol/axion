//! The scheduled upgrade plan and the record of applied upgrades, laid out as
//! sei-chain's `precompiles/upgrade` stores them.

use std::fmt;

use alloy_primitives::{Address, U256};
use axion_engine::NativeState;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::solstorage::{map_string, offset, slot, Store};

pub const ADDRESS: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x15,
]);
pub const MAX_NAME_LENGTH: usize = 128;
pub const MAX_INFO_LENGTH: usize = 4 << 10;

const SLOT_PLAN: u64 = 0;
const SLOT_APPLIED_HEIGHT: u64 = 7;
const SLOT_LAST_APPLIED: u64 = 8;
const PLAN_NAME: u64 = 0;
const PLAN_HEIGHT: u64 = 1;
const PLAN_INFO: u64 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub name: String,
    pub height: u64,
    pub info: Vec<u8>,
}

fn store(state: &mut dyn NativeState) -> Store<'_> {
    Store {
        state,
        address: ADDRESS,
    }
}

fn plan_slot(member: u64) -> U256 {
    offset(slot(SLOT_PLAN), member)
}

fn applied_height_slot(name: impl AsRef<[u8]>) -> U256 {
    map_string(slot(SLOT_APPLIED_HEIGHT), name.as_ref())
}

pub fn validate_name(name: &str) -> Result<(), String> {
    validate_name_bytes(name.as_bytes())
}

pub(crate) fn validate_name_bytes(name: &[u8]) -> Result<(), String> {
    if name.is_empty() {
        return Err("upgrade name is empty".into());
    }
    if name.len() > MAX_NAME_LENGTH {
        return Err(format!(
            "upgrade name is longer than {MAX_NAME_LENGTH} bytes"
        ));
    }
    if !name
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-'))
    {
        return Err("upgrade name may hold only ASCII letters, digits, '.', '+' and '-'".into());
    }
    Ok(())
}

impl Plan {
    pub fn validate_basic(&self) -> Result<(), String> {
        validate_name(&self.name)?;
        if self.info.len() > MAX_INFO_LENGTH {
            return Err(format!(
                "upgrade info is longer than {MAX_INFO_LENGTH} bytes"
            ));
        }
        if self.height == 0 {
            return Err("upgrade height must be greater than 0".into());
        }
        if self.height > i64::MAX as u64 {
            return Err(format!("upgrade height is greater than {}", i64::MAX));
        }
        Ok(())
    }

    /// Whether `info` is JSON naming a minor upgrade, which a binary may
    /// carry before its height.
    pub fn is_minor_release(&self) -> bool {
        serde_json::from_str::<UpgradeType>(&String::from_utf8_lossy(&self.info))
            .is_ok_and(|kind| kind.0.eq_ignore_ascii_case(b"minor"))
    }
}

/// The `upgradeType` Go's `json.Unmarshal` reads from a JSON object into a
/// struct field: the last key matching it in any case wins, a `null` keeps the
/// value before it, and any other non-string value is an error.
struct UpgradeType(Vec<u8>);

/// A JSON string's bytes, with lone surrogate escapes kept rather than refused.
struct RawString(Vec<u8>);

impl<'de> Deserialize<'de> for RawString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = RawString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<RawString, E> {
                Ok(RawString(v.to_vec()))
            }
        }
        d.deserialize_bytes(V)
    }
}

impl<'de> Deserialize<'de> for UpgradeType {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UpgradeType;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UpgradeType, A::Error> {
                let mut kind = Vec::new();
                while let Some(RawString(key)) = map.next_key()? {
                    if !key.eq_ignore_ascii_case(b"upgradeType") {
                        map.next_value::<IgnoredAny>()?;
                    } else if let Some(RawString(value)) = map.next_value()? {
                        kind = value;
                    }
                }
                Ok(UpgradeType(kind))
            }
        }
        d.deserialize_map(V)
    }
}

pub fn check(state: &mut dyn NativeState, block: u64, plan: &Plan) -> Result<(), String> {
    plan.validate_basic()?;
    if plan.height < block {
        return Err(format!(
            "upgrade height {} is below the current block {block}",
            plan.height
        ));
    }
    let height = applied(state, &plan.name);
    if height != 0 {
        return Err(format!(
            "upgrade {:?} was already applied at block {height}",
            plan.name
        ));
    }
    Ok(())
}

pub fn schedule(state: &mut dyn NativeState, block: u64, plan: &Plan) -> Result<(), String> {
    check(state, block, plan)?;
    write_plan(&mut store(state), plan)
}

pub fn check_cancel(state: &mut dyn NativeState, name: &str) -> Result<(), String> {
    match scheduled_plan(state)? {
        None => Err(format!(
            "upgrade is not scheduled: {name:?}, and no plan is scheduled"
        )),
        Some(plan) if plan.name != name => Err(format!(
            "upgrade is not scheduled: {name:?}, the scheduled plan is {:?}",
            plan.name
        )),
        Some(_) => Ok(()),
    }
}

pub fn cancel(state: &mut dyn NativeState, name: &str) -> Result<(), String> {
    check_cancel(state, name)?;
    write_plan(&mut store(state), &Plan::default())
}

pub fn current_plan(state: &mut dyn NativeState) -> Result<Option<Plan>, String> {
    let Some(mut plan) = scheduled_plan(state)? else {
        return Ok(None);
    };
    plan.info = plan_info(state)?;
    Ok(Some(plan))
}

pub(crate) fn plan_info(state: &mut dyn NativeState) -> Result<Vec<u8>, String> {
    store(state)
        .bytes(plan_slot(PLAN_INFO))
        .map_err(|e| format!("upgrade plan info: {}", e.0))
}

pub(crate) fn write_plan_cleared(state: &mut dyn NativeState) -> Result<(), String> {
    write_plan(&mut store(state), &Plan::default())
}

/// The scheduled plan, without its info.
pub fn scheduled_plan(state: &mut dyn NativeState) -> Result<Option<Plan>, String> {
    let mut s = store(state);
    let height = s.u64(plan_slot(PLAN_HEIGHT), 0);
    if height == 0 {
        return Ok(None);
    }
    let name = s
        .string(plan_slot(PLAN_NAME))
        .map_err(|e| format!("upgrade plan name: {}", e.0))?;
    Ok(Some(Plan {
        name,
        height,
        info: Vec::new(),
    }))
}

pub fn applied(state: &mut dyn NativeState, name: impl AsRef<[u8]>) -> u64 {
    store(state).u64(applied_height_slot(name), 0)
}

pub fn last_applied(state: &mut dyn NativeState) -> Result<String, String> {
    store(state)
        .string(slot(SLOT_LAST_APPLIED))
        .map_err(|e| e.0)
}

pub fn has_genesis(state: &mut dyn NativeState) -> bool {
    store(state).word(slot(SLOT_LAST_APPLIED)) != [0; 32]
}

pub fn check_genesis_names(names: &[String]) -> Result<(), String> {
    for (i, name) in names.iter().enumerate() {
        if name.is_empty() {
            return Err(format!("applied upgrade {i}: upgrade name is empty"));
        }
        if name.len() > MAX_NAME_LENGTH {
            return Err(format!(
                "applied upgrade {i}: upgrade name is longer than {MAX_NAME_LENGTH} bytes"
            ));
        }
        if names[..i].contains(name) {
            return Err(format!("applied upgrade names repeat: {name:?}"));
        }
    }
    Ok(())
}

pub fn write_genesis(
    state: &mut dyn NativeState,
    names: &[String],
    height: u64,
) -> Result<(), String> {
    if has_genesis(state) {
        return Err("applied upgrades are already written".into());
    }
    check_genesis_names(names)?;
    let Some(last) = names.last() else {
        return Ok(());
    };
    let mut s = store(state);
    for name in names {
        s.set_u64(applied_height_slot(name), 0, height);
    }
    set_string(&mut s, slot(SLOT_LAST_APPLIED), last)
}

pub(crate) fn mark_applied(
    state: &mut dyn NativeState,
    name: &str,
    height: u64,
) -> Result<(), String> {
    let mut s = store(state);
    s.set_u64(applied_height_slot(name), 0, height);
    set_string(&mut s, slot(SLOT_LAST_APPLIED), name)?;
    write_plan(&mut s, &Plan::default())
}

fn write_plan(s: &mut Store<'_>, plan: &Plan) -> Result<(), String> {
    set_string(s, plan_slot(PLAN_NAME), &plan.name)?;
    s.set_u64(plan_slot(PLAN_HEIGHT), 0, plan.height);
    set_bytes(s, plan_slot(PLAN_INFO), &plan.info)
}

fn set_string(s: &mut Store<'_>, at: U256, value: &str) -> Result<(), String> {
    set_bytes(s, at, value.as_bytes())
}

/// Writes `value`, first clearing a head word that holds no valid string.
fn set_bytes(s: &mut Store<'_>, at: U256, value: &[u8]) -> Result<(), String> {
    if s.string_chunks(at).is_err() {
        s.set_word(at, [0; 32]);
    }
    s.set_bytes(at, value).map_err(|e| e.0)
}
