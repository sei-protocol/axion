//! Trust anchors and state-sync proof verification (chapter 04 §4.4).

use axion_giga::apphash::Hash;
use axion_giga::epochs;
use axion_p2p::autobahn::StateSyncProof;
use axion_p2p::verify::{
    verify_app_qc, verify_commit_qc, verify_state_sync_proof, Committee, Epoch as P2pEpoch,
    Member as P2pMember,
};

use crate::{Error, Step, MAX_ANCHOR_AGE};

/// Where an epoch-registry trust anchor came from (chapter 04 §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorSource {
    /// Genesis committee; subject to [`MAX_ANCHOR_AGE`] against `genesis_time_secs`.
    Genesis { genesis_time_secs: u64 },
    /// Local state's `autobahn/epoch_registry` row; subject to [`MAX_ANCHOR_AGE`]
    /// against the road's block timestamp.
    StateRow { road_timestamp_secs: u64 },
    /// Operator-configured anchor with no age check (e.g. test fixtures or
    /// explicit override).
    Unchecked,
}

/// Trust anchor supplied by the operator or local state (chapter 04 §4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAnchor {
    /// A certified application hash; no age limit (chapter 04 §4.4).
    AppHash(Hash),
    /// An epoch registry (from genesis or local state); subject to
    /// [`MAX_ANCHOR_AGE`] when `source` carries a timestamp.
    EpochRegistry {
        epochs: Vec<epochs::Epoch>,
        source: AnchorSource,
    },
}

impl TrustAnchor {
    /// Enforces [`MAX_ANCHOR_AGE`] for genesis and state-row epoch-registry
    /// anchors against `now_secs` (Unix seconds).
    ///
    /// Application-hash anchors have no age limit (chapter 04 §4.4).
    pub fn check_age(&self, now_secs: u64) -> Result<(), Error> {
        let Self::EpochRegistry { source, .. } = self else {
            return Ok(());
        };
        let anchor_time = match *source {
            AnchorSource::Genesis { genesis_time_secs } => genesis_time_secs,
            AnchorSource::StateRow {
                road_timestamp_secs,
            } => road_timestamp_secs,
            AnchorSource::Unchecked => return Ok(()),
        };
        if now_secs.saturating_sub(anchor_time) > MAX_ANCHOR_AGE {
            return Err(Error::new(
                Step::AnchorTooOld,
                format!(
                    "epoch-registry anchor age {}s exceeds MAX_ANCHOR_AGE ({MAX_ANCHOR_AGE}s)",
                    now_secs.saturating_sub(anchor_time)
                ),
            ));
        }
        Ok(())
    }
}

/// Result of verifying a [`StateSyncProof`] against an epoch registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedProof {
    pub epoch_index: u64,
    pub app_hash: Hash,
    /// `SHA-256` of the canonical `RoadBlockHeader` in the commit QC.
    pub header_hash: Hash,
}

fn to_p2p_epoch(e: &epochs::Epoch) -> Result<P2pEpoch, String> {
    e.validate_params().map_err(|err| err.to_string())?;
    let members = e
        .members
        .iter()
        .map(|m| P2pMember {
            key: m.key,
            joined: m.joined,
            weight: m.weight,
        })
        .collect();
    let committee = Committee::new(members).map_err(|err| err.to_string())?;
    Ok(P2pEpoch {
        index: e.index,
        first_road: e.first_road,
        next_road: e.next_road,
        committee: committee.with_lane_limits(e.params.lanes),
    })
}

/// Verifies `proof` for `road` against `registry` (chapter 04 §4.4, steps R
/// and P1..P6).
///
/// When `anchor_hash` is `Some(h)` (application-hash anchor), step P2 checks
/// that the `AppQC` certifies `h`.
pub fn verify_proof(
    proof: &StateSyncProof,
    registry: &[epochs::Epoch],
    road: u64,
    anchor_hash: Option<Hash>,
) -> Result<VerifiedProof, Error> {
    // R. Find epoch E in registry covering `road`.
    let epoch = registry
        .iter()
        .find(|e| e.first_road <= road && road < e.next_road)
        .ok_or_else(|| Error::new(Step::R, format!("no epoch in registry covers road {road}")))?;

    let p2p_epoch = to_p2p_epoch(epoch)
        .map_err(|e| Error::new(Step::R, format!("invalid epoch committee: {e}")))?;

    // P1. AppQC vote names road S and epoch E.
    let app_qc = proof
        .app_qc
        .as_ref()
        .ok_or_else(|| Error::new(Step::P1, "missing app_qc"))?;
    let vote = app_qc
        .vote
        .as_ref()
        .ok_or_else(|| Error::new(Step::P1, "missing app_qc.vote"))?;
    if vote.road_index != Some(road) || vote.epoch_index != Some(epoch.index) {
        return Err(Error::new(
            Step::P1,
            format!(
                "app_qc vote road {:?} / epoch {:?} != ({road}, {})",
                vote.road_index, vote.epoch_index, epoch.index
            ),
        ));
    }
    let app_hash: Hash = vote
        .app_hash
        .as_deref()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::new(Step::P1, "app_qc.vote.app_hash is not 32 bytes"))?;

    // P2. Under an application-hash anchor, AppQC certifies the anchor hash.
    if let Some(expected) = anchor_hash {
        if app_hash != expected {
            return Err(Error::new(
                Step::P2,
                "app_qc certifies a different application hash than the trust anchor",
            ));
        }
    }

    // P3. Quorum of E's committee signs AppQC.
    verify_app_qc(app_qc, &p2p_epoch)
        .map_err(|e| Error::new(Step::P3, format!("app_qc verification failed: {e}")))?;

    // P4. Commit QC header names road S and epoch E.
    let full_commit_qc = proof
        .commit_qc
        .as_ref()
        .ok_or_else(|| Error::new(Step::P4, "missing commit_qc"))?;
    let commit_qc = full_commit_qc
        .qc
        .as_ref()
        .ok_or_else(|| Error::new(Step::P4, "missing commit_qc.qc"))?;
    let commit_header = commit_qc
        .vote
        .as_ref()
        .and_then(|v| v.header.as_ref())
        .ok_or_else(|| Error::new(Step::P4, "missing commit_qc header"))?;
    if commit_header.index != Some(road) || commit_header.epoch_index != Some(epoch.index) {
        return Err(Error::new(
            Step::P4,
            format!(
                "commit_qc header road {:?} / epoch {:?} != ({road}, {})",
                commit_header.index, commit_header.epoch_index, epoch.index
            ),
        ));
    }

    // P5. Quorum of E's committee signs CommitQC.
    verify_commit_qc(commit_qc, &p2p_epoch)
        .map_err(|e| Error::new(Step::P5, format!("commit_qc verification failed: {e}")))?;

    // P6. Full state-sync proof (headers + lane blocks) satisfies chapter 02 §2.7.
    let (verified_road, verified_app_hash) = verify_state_sync_proof(proof, &p2p_epoch)
        .map_err(|e| Error::new(Step::P6, format!("state sync proof failed: {e}")))?;

    Ok(VerifiedProof {
        epoch_index: epoch.index,
        app_hash: verified_app_hash,
        header_hash: verified_road.hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_age_limits() {
        // Application-hash anchors have no age limit.
        assert!(TrustAnchor::AppHash([0xaa; 32]).check_age(u64::MAX).is_ok());

        // Genesis anchor: accepted up to MAX_ANCHOR_AGE, rejected above.
        let genesis = TrustAnchor::EpochRegistry {
            epochs: Vec::new(),
            source: AnchorSource::Genesis {
                genesis_time_secs: 1_000,
            },
        };
        assert!(genesis.check_age(1_000 + MAX_ANCHOR_AGE).is_ok());
        assert_eq!(
            genesis
                .check_age(1_000 + MAX_ANCHOR_AGE + 1)
                .unwrap_err()
                .step,
            Step::AnchorTooOld
        );

        // State-row anchor: accepted up to MAX_ANCHOR_AGE, rejected above.
        let state = TrustAnchor::EpochRegistry {
            epochs: Vec::new(),
            source: AnchorSource::StateRow {
                road_timestamp_secs: 2_000,
            },
        };
        assert!(state.check_age(2_000 + MAX_ANCHOR_AGE).is_ok());
        assert_eq!(
            state
                .check_age(2_000 + MAX_ANCHOR_AGE + 1)
                .unwrap_err()
                .step,
            Step::AnchorTooOld
        );
    }
}
