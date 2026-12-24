//! Proposal content: what a passed proposal does, stored ABI-encoded.

use alloy_sol_types::SolValue;

use super::end::Failure;
use super::store::GovStore;
use super::types;
use super::types::{
    CancelSoftwareUpgradeContent, ParamChangeContent, SoftwareUpgradeContent, TextContent,
};
use crate::params::{self, Change};
use crate::upgrade::{self, Plan};

pub const MAX_TITLE_LENGTH: usize = 140;
pub const MAX_DESCRIPTION_LENGTH: usize = 10_000;
pub const MAX_CONTENT_LENGTH: usize = 16 << 10;

pub const TEXT: u8 = 0;
pub const SOFTWARE_UPGRADE: u8 = 1;
pub const CANCEL_SOFTWARE_UPGRADE: u8 = 2;
pub const PARAMETER_CHANGE: u8 = 3;

pub enum Content {
    Text(TextContent),
    Upgrade(SoftwareUpgradeContent),
    Cancel(CancelSoftwareUpgradeContent),
    Params(ParamChangeContent),
}

pub fn plan(p: &types::UpgradePlan) -> Result<Plan, String> {
    Ok(Plan {
        name: upgrade_name(&p.name)?.to_owned(),
        height: p.height,
        info: p.info.to_vec(),
    })
}

pub(super) fn upgrade_name(name: &[u8]) -> Result<&str, String> {
    upgrade::validate_name_bytes(name)?;
    Ok(std::str::from_utf8(name).expect("validated ASCII upgrade name"))
}

pub fn changes(changes: &[types::ParamChange]) -> Vec<Change> {
    changes
        .iter()
        .map(|c| Change {
            subspace: c.subspace.to_vec(),
            key: c.key.to_vec(),
            value: c.value.to_vec(),
        })
        .collect()
}

impl Content {
    pub fn kind(&self) -> u8 {
        match self {
            Content::Text(_) => TEXT,
            Content::Upgrade(_) => SOFTWARE_UPGRADE,
            Content::Cancel(_) => CANCEL_SOFTWARE_UPGRADE,
            Content::Params(_) => PARAMETER_CHANGE,
        }
    }

    pub fn is_expedited(&self) -> bool {
        match self {
            Content::Text(c) => c.isExpedited,
            Content::Upgrade(c) => c.isExpedited,
            Content::Cancel(c) => c.isExpedited,
            Content::Params(c) => c.isExpedited,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Content::Text(c) => (c.clone(),).abi_encode_params(),
            Content::Upgrade(c) => (c.clone(),).abi_encode_params(),
            Content::Cancel(c) => (c.clone(),).abi_encode_params(),
            Content::Params(c) => (c.clone(),).abi_encode_params(),
        }
    }

    fn decode(kind: u8, bytes: &[u8]) -> Result<Self, String> {
        let invalid = |e: alloy_sol_types::Error| format!("invalid stored proposal content: {e}");
        Ok(match kind {
            TEXT => Content::Text(
                <(TextContent,)>::abi_decode_params(bytes)
                    .map_err(invalid)?
                    .0,
            ),
            SOFTWARE_UPGRADE => Content::Upgrade(
                <(SoftwareUpgradeContent,)>::abi_decode_params(bytes)
                    .map_err(invalid)?
                    .0,
            ),
            CANCEL_SOFTWARE_UPGRADE => Content::Cancel(
                <(CancelSoftwareUpgradeContent,)>::abi_decode_params(bytes)
                    .map_err(invalid)?
                    .0,
            ),
            PARAMETER_CHANGE => Content::Params(
                <(ParamChangeContent,)>::abi_decode_params(bytes)
                    .map_err(invalid)?
                    .0,
            ),
            kind => return Err(format!("invalid stored proposal content: type {kind}")),
        })
    }

    /// Checks the content against state when it is submitted.
    pub fn validate(&self, g: &mut GovStore<'_>, number: u64) -> Result<(), String> {
        let state = g.state();
        match self {
            Content::Text(_) => Ok(()),
            Content::Upgrade(c) => upgrade::check(state, number, &plan(&c.plan)?),
            Content::Cancel(c) => upgrade::check_cancel(state, upgrade_name(&c.name)?),
            Content::Params(c) => params::check_proposal_values(state, &changes(&c.changes)),
        }
    }

    fn run(&self, g: &mut GovStore<'_>, number: u64) -> Result<(), String> {
        let state = g.state();
        match self {
            Content::Text(_) => Ok(()),
            Content::Upgrade(c) => upgrade::schedule(state, number, &plan(&c.plan)?),
            Content::Cancel(c) => upgrade::cancel(state, upgrade_name(&c.name)?),
            Content::Params(c) => params::apply(state, &changes(&c.changes)),
        }
    }
}

pub fn check_text(title: &[u8], description: &[u8]) -> Result<(), String> {
    if title.is_empty() || description.is_empty() {
        return Err("proposal title and description are required".into());
    }
    if title.len() > MAX_TITLE_LENGTH || description.len() > MAX_DESCRIPTION_LENGTH {
        return Err(format!(
            "proposal content is too long: title max {MAX_TITLE_LENGTH}, description max {MAX_DESCRIPTION_LENGTH}"
        ));
    }
    Ok(())
}

/// Runs a passed proposal's content.
pub fn execute(g: &mut GovStore<'_>, number: u64, id: u64) -> Result<(), Failure> {
    let degraded = |message| Failure {
        degraded: true,
        message,
    };
    let (kind, bytes) = g.content(id);
    let bytes = bytes.map_err(|e| degraded(format!("stored data does not add up: {}", e.0)))?;
    let content = Content::decode(kind, &bytes)
        .map_err(|e| degraded(format!("stored data does not add up: {e}")))?;
    content.run(g, number).map_err(|message| Failure {
        degraded: false,
        message,
    })
}
