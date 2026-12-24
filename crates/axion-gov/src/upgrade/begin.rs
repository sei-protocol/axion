//! The upgrade contract's begin-block work, as sei-chain's
//! `precompiles/upgrade/beginblock.go` does it.

use axion_engine::NativeState;

use super::plan::{last_applied, mark_applied, scheduled_plan, write_plan_cleared, Plan};
use super::Upgrades;

/// The node must stop at this block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// The plan is due and this binary has no handler for it.
    Needed { plan: Plan, block: u64 },
    /// This binary already carries a major plan that is not yet due.
    UpdatedBeforeTrigger(String),
    /// This binary lacks the handler of the upgrade applied last.
    WrongBinary(String),
    /// A handler or a storage write failed.
    Failed(String),
}

impl std::fmt::Display for Halt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Halt::Needed { plan, .. } => write!(
                f,
                "UPGRADE \"{}\" NEEDED at height: {}: {}",
                plan.name,
                plan.height,
                String::from_utf8_lossy(&plan.info)
            ),
            Halt::UpdatedBeforeTrigger(name) => write!(
                f,
                "BINARY UPDATED BEFORE TRIGGER! UPGRADE \"{name}\" - in binary but not executed on chain"
            ),
            Halt::WrongBinary(name) => write!(
                f,
                "wrong binary: upgrade handler is missing for {name:?}, the upgrade applied last"
            ),
            Halt::Failed(error) => f.write_str(error),
        }
    }
}

impl std::error::Error for Halt {}

/// Runs the upgrade contract's begin-block work at `block`. `replay` is set
/// while re-executing blocks a newer binary already applied, which skips the
/// binary checks. Returns the degraded-state notices sei-chain logs.
pub fn begin_block(
    upgrades: &Upgrades,
    state: &mut dyn NativeState,
    block: u64,
    replay: bool,
) -> Result<Vec<String>, Halt> {
    begin_block_with_version(upgrades, state, block, replay, 0)
}

pub fn begin_block_with_version(
    upgrades: &Upgrades,
    state: &mut dyn NativeState,
    block: u64,
    replay: bool,
    protocol_version: u64,
) -> Result<Vec<String>, Halt> {
    let plan = match scheduled_plan(state) {
        Ok(plan) => plan,
        Err(error) => return clear_undecodable(state, &error),
    };
    if let Some(mut plan) = plan.clone().filter(|plan| plan.height <= block) {
        match super::plan::plan_info(state) {
            Ok(info) => plan.info = info,
            Err(error) => return clear_undecodable(state, &error),
        }
        return apply_due(upgrades, state, plan, block, replay);
    }
    let failures = check_last_applied(upgrades, state, replay)?;
    match plan {
        Some(plan) if !replay && upgrades.has_handler(&plan.name) => {
            check_early_binary(state, plan, failures, protocol_version)
        }
        _ => Ok(failures),
    }
}

fn clear_undecodable(state: &mut dyn NativeState, error: &str) -> Result<Vec<String>, Halt> {
    write_plan_cleared(state).map_err(Halt::Failed)?;
    Ok(vec![format!(
        "degraded: cleared an upgrade plan that does not decode: {error}"
    )])
}

fn check_early_binary(
    state: &mut dyn NativeState,
    mut plan: Plan,
    mut failures: Vec<String>,
    protocol_version: u64,
) -> Result<Vec<String>, Halt> {
    match super::plan::plan_info(state) {
        Ok(info) => plan.info = info,
        Err(error) => {
            failures.push(format!(
                "degraded: skipped the early-binary check, the scheduled plan does not decode: {error}"
            ));
            return Ok(failures);
        }
    }
    if !plan.is_minor_release() {
        #[cfg(feature = "zero-downtime-upgrades")]
        if protocol_version >= 1 {
            return Ok(failures);
        }
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        let _ = protocol_version;
        return Err(Halt::UpdatedBeforeTrigger(plan.name));
    }
    Ok(failures)
}

fn apply_due(
    upgrades: &Upgrades,
    state: &mut dyn NativeState,
    plan: Plan,
    block: u64,
    replay: bool,
) -> Result<Vec<String>, Halt> {
    if upgrades.skip_heights.contains(&block) {
        let mut failures = check_last_applied(upgrades, state, replay)?;
        write_plan_cleared(state).map_err(Halt::Failed)?;
        failures.push(format!(
            "UPGRADE \"{}\" SKIPPED at {}: {}",
            plan.name,
            plan.height,
            String::from_utf8_lossy(&plan.info)
        ));
        return Ok(failures);
    }
    let Some(handler) = upgrades.handlers.get(plan.name.as_str()) else {
        return Err(Halt::Needed { plan, block });
    };
    if let Some(handler) = handler {
        handler(block, state)
            .map_err(|error| Halt::Failed(format!("upgrade {:?} handler: {error}", plan.name)))?;
    }
    mark_applied(state, &plan.name, block).map_err(Halt::Failed)?;
    Ok(Vec::new())
}

fn check_last_applied(
    upgrades: &Upgrades,
    state: &mut dyn NativeState,
    replay: bool,
) -> Result<Vec<String>, Halt> {
    if replay {
        return Ok(Vec::new());
    }
    match last_applied(state) {
        Err(error) => Ok(vec![format!(
            "degraded: skipped the wrong-binary check, the upgrade applied last does not decode: {error}"
        )]),
        Ok(last) if !last.is_empty() && !upgrades.has_handler(&last) => {
            Err(Halt::WrongBinary(last))
        }
        Ok(_) => Ok(Vec::new()),
    }
}
