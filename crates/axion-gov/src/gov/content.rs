//! Proposal content: what a passed proposal does, stored ABI-encoded.

use alloy_sol_types::SolValue;

use super::end::Failure;
use super::store::GovStore;
use super::types;
#[cfg(feature = "zero-downtime-upgrades")]
use super::types::{CancelProtocolUpgradeContent, ProtocolUpgradeContent};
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
#[cfg(feature = "zero-downtime-upgrades")]
pub const PROTOCOL_UPGRADE: u8 = 4;
#[cfg(feature = "zero-downtime-upgrades")]
pub const CANCEL_PROTOCOL_UPGRADE: u8 = 5;

pub enum Content {
    Text(TextContent),
    Upgrade(SoftwareUpgradeContent),
    Cancel(CancelSoftwareUpgradeContent),
    Params(ParamChangeContent),
    #[cfg(feature = "zero-downtime-upgrades")]
    ProtocolUpgrade(ProtocolUpgradeContent),
    #[cfg(feature = "zero-downtime-upgrades")]
    CancelProtocolUpgrade(CancelProtocolUpgradeContent),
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
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::ProtocolUpgrade(_) => PROTOCOL_UPGRADE,
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::CancelProtocolUpgrade(_) => CANCEL_PROTOCOL_UPGRADE,
        }
    }

    pub fn is_expedited(&self) -> bool {
        match self {
            Content::Text(c) => c.isExpedited,
            Content::Upgrade(c) => c.isExpedited,
            Content::Cancel(c) => c.isExpedited,
            Content::Params(c) => c.isExpedited,
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::ProtocolUpgrade(c) => c.isExpedited,
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::CancelProtocolUpgrade(c) => c.isExpedited,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Content::Text(c) => (c.clone(),).abi_encode_params(),
            Content::Upgrade(c) => (c.clone(),).abi_encode_params(),
            Content::Cancel(c) => (c.clone(),).abi_encode_params(),
            Content::Params(c) => (c.clone(),).abi_encode_params(),
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::ProtocolUpgrade(c) => (c.clone(),).abi_encode_params(),
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::CancelProtocolUpgrade(c) => (c.clone(),).abi_encode_params(),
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
            #[cfg(feature = "zero-downtime-upgrades")]
            PROTOCOL_UPGRADE => Content::ProtocolUpgrade(
                <(ProtocolUpgradeContent,)>::abi_decode_params(bytes)
                    .map_err(invalid)?
                    .0,
            ),
            #[cfg(feature = "zero-downtime-upgrades")]
            CANCEL_PROTOCOL_UPGRADE => Content::CancelProtocolUpgrade(
                <(CancelProtocolUpgradeContent,)>::abi_decode_params(bytes)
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
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::ProtocolUpgrade(c) => upgrade::validate_protocol_upgrade_basic(
                c.version,
                c.earliestEpoch,
                c.expiryEpoch,
                c.minReadinessBps,
            ),
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::CancelProtocolUpgrade(_) => Ok(()),
        }
    }

    fn run(
        &self,
        g: &mut GovStore<'_>,
        number: u64,
        current_epoch: u64,
        active_version: u64,
    ) -> Result<(), String> {
        #[cfg(not(feature = "zero-downtime-upgrades"))]
        let _ = (current_epoch, active_version);
        let state = g.state();
        match self {
            Content::Text(_) => Ok(()),
            Content::Upgrade(c) => upgrade::schedule(state, number, &plan(&c.plan)?),
            Content::Cancel(c) => upgrade::cancel(state, upgrade_name(&c.name)?),
            Content::Params(c) => params::apply(state, &changes(&c.changes)),
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::ProtocolUpgrade(c) => upgrade::schedule_protocol_upgrade(
                state,
                active_version,
                current_epoch,
                c.version,
                c.earliestEpoch,
                c.expiryEpoch,
                c.minReadinessBps,
            )
            .map(|_| ()),
            #[cfg(feature = "zero-downtime-upgrades")]
            Content::CancelProtocolUpgrade(c) => upgrade::cancel_protocol_upgrade(state, c.planId),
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
pub fn execute(
    g: &mut GovStore<'_>,
    number: u64,
    current_epoch: u64,
    active_version: u64,
    id: u64,
) -> Result<(), Failure> {
    let degraded = |message| Failure {
        degraded: true,
        message,
    };
    let (kind, bytes) = g.content(id);
    let bytes = bytes.map_err(|e| degraded(format!("stored data does not add up: {}", e.0)))?;
    let content = Content::decode(kind, &bytes)
        .map_err(|e| degraded(format!("stored data does not add up: {e}")))?;
    content
        .run(g, number, current_epoch, active_version)
        .map_err(|message| Failure {
            degraded: false,
            message,
        })
}

#[cfg(all(test, feature = "zero-downtime-upgrades"))]
mod protocol_content_tests {
    use super::*;

    #[test]
    fn stored_payloads_match_chapter_06_vectors() {
        let schedule = Content::ProtocolUpgrade(ProtocolUpgradeContent {
            title: b"v2".to_vec().into(),
            description: b"upgrade to v2".to_vec().into(),
            version: 2,
            earliestEpoch: 10,
            expiryEpoch: 20,
            minReadinessBps: 8000,
            isExpedited: true,
        });
        assert_eq!(
            alloy_primitives::hex::encode(schedule.encode()),
            "0000000000000000000000000000000000000000000000000000000000000020\
             00000000000000000000000000000000000000000000000000000000000000e0\
             0000000000000000000000000000000000000000000000000000000000000120\
             0000000000000000000000000000000000000000000000000000000000000002\
             000000000000000000000000000000000000000000000000000000000000000a\
             0000000000000000000000000000000000000000000000000000000000000014\
             0000000000000000000000000000000000000000000000000000000000001f40\
             0000000000000000000000000000000000000000000000000000000000000001\
             0000000000000000000000000000000000000000000000000000000000000002\
             7632000000000000000000000000000000000000000000000000000000000000\
             000000000000000000000000000000000000000000000000000000000000000d\
             7570677261646520746f20763200000000000000000000000000000000000000"
        );

        let cancel = Content::CancelProtocolUpgrade(CancelProtocolUpgradeContent {
            title: b"cancel".to_vec().into(),
            description: b"abort v2".to_vec().into(),
            planId: 1,
            isExpedited: false,
        });
        assert_eq!(
            alloy_primitives::hex::encode(cancel.encode()),
            "0000000000000000000000000000000000000000000000000000000000000020\
             0000000000000000000000000000000000000000000000000000000000000080\
             00000000000000000000000000000000000000000000000000000000000000c0\
             0000000000000000000000000000000000000000000000000000000000000001\
             0000000000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000006\
             63616e63656c0000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000008\
             61626f7274207632000000000000000000000000000000000000000000000000"
        );
    }
}
