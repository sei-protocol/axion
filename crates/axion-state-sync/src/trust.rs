//! Trust anchors and state-sync proof verification (chapter 04 §4.4).

use axion_giga::apphash::Hash;
use axion_giga::epochs;
use axion_p2p::autobahn::{hash as msg_proto_hash, StateSyncProof};
use axion_p2p::verify::{
    verify_app_qc, verify_commit_qc, Committee, Epoch as P2pEpoch, Member as P2pMember,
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
    let committee = Committee::new(e.chain_id, members).map_err(|err| err.to_string())?;
    Ok(P2pEpoch {
        index: e.index,
        first_road: e.first_road,
        next_road: e.next_road,
        committee: committee.with_lane_limits(e.params.lanes),
    })
}

/// Verifies `proof` for `road` of chain `chain_id` against `registry` (chapter 04 §4.4, steps R
/// and P1..P6).
///
/// When `anchor_hash` is `Some(h)` (application-hash anchor), step P2 checks
/// that the `AppQC` certifies `h`.
pub fn verify_proof(
    proof: &StateSyncProof,
    registry: &[epochs::Epoch],
    chain_id: u64,
    road: u64,
    anchor_hash: Option<Hash>,
) -> Result<VerifiedProof, Error> {
    // R. Find epoch E in registry covering `road`.
    let epoch = registry
        .iter()
        .find(|e| e.first_road <= road && road < e.next_road)
        .ok_or_else(|| Error::new(Step::R, format!("no epoch in registry covers road {road}")))?;

    if let Some(e) = registry.iter().find(|e| e.chain_id != chain_id) {
        return Err(Error::new(
            Step::R,
            format!(
                "epoch {}: wrong chain ID: got {}, want {chain_id}",
                e.index, e.chain_id
            ),
        ));
    }

    let p2p_epoch = to_p2p_epoch(epoch)
        .map_err(|e| Error::new(Step::R, format!("invalid epoch committee: {e}")))?;

    // P1. AppQC vote names the chain, road S and epoch E.
    let app_qc = proof
        .app_qc
        .as_ref()
        .ok_or_else(|| Error::new(Step::P1, "missing app_qc"))?;
    let vote = app_qc
        .vote
        .as_ref()
        .ok_or_else(|| Error::new(Step::P1, "missing app_qc.vote"))?;
    p2p_epoch
        .committee
        .check_chain(vote.chain_id)
        .map_err(|e| Error::new(Step::P1, format!("app_qc: {e}")))?;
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

    // P4. Commit QC header names the chain, road S and epoch E.
    let commit_qc = proof
        .commit_qc_v2
        .as_ref()
        .ok_or_else(|| Error::new(Step::P4, "missing commit_qc_v2"))?;
    let commit_header = commit_qc
        .vote
        .as_ref()
        .and_then(|v| v.header.as_ref())
        .ok_or_else(|| Error::new(Step::P4, "missing commit_qc_v2 header"))?;
    p2p_epoch
        .committee
        .check_chain(commit_header.chain_id)
        .map_err(|e| Error::new(Step::P4, format!("commit_qc_v2: {e}")))?;
    if commit_header.index != Some(road) || commit_header.epoch_index != Some(epoch.index) {
        return Err(Error::new(
            Step::P4,
            format!(
                "commit_qc_v2 header road {:?} / epoch {:?} != ({road}, {})",
                commit_header.index, commit_header.epoch_index, epoch.index
            ),
        ));
    }

    axion_p2p::verify::road_header(commit_header)
        .and_then(|h| axion_p2p::verify::check_range_lanes(&h, &p2p_epoch.committee))
        .map_err(|e| Error::new(Step::P4, format!("commit_qc_v2: {e}")))?;

    // P5. Quorum of E's committee signs CommitQC.
    let verified_header = verify_commit_qc(commit_qc, &p2p_epoch)
        .map_err(|e| Error::new(Step::P5, format!("commit_qc_v2 verification failed: {e}")))?;

    // P6. app_hash_data is present, is a 177-byte version 2 record of road S
    // on the chain of E, and SHA-256("sei-apphash" || app_hash_data) equals app_hash.
    axion_p2p::verify::verify_app_hash_data(
        proof.app_hash_data.as_deref(),
        &p2p_epoch.committee,
        road,
        app_hash,
    )
    .map_err(|e| Error::new(Step::P6, e.to_string()))?;

    Ok(VerifiedProof {
        epoch_index: epoch.index,
        app_hash,
        header_hash: msg_proto_hash(&verified_header),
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

    #[test]
    fn p6_app_hash_data_checks() {
        use axion_giga::apphash::AppHashData;
        use axion_giga::epochs::{Epoch as RegEpoch, Member as RegMember};
        use axion_p2p::autobahn::{
            msg_hash, AppProposal, AppQc, CommitQc, CommitVote, MsgKind, PublicKey,
            RoadBlockHeader, Signature, Timestamp,
        };

        let seed = [5u8; 32];
        let pk = axion_p2p::ed25519::public(&seed);
        let params = axion_giga::epochs::ConsensusParams::default();
        let registry = vec![RegEpoch::new(
            1328,
            params,
            0,
            1,
            1 + params.epoch_length,
            vec![RegMember {
                key: pk,
                joined: 0,
                weight: 1,
            }],
        )];
        let road = 42u64;
        let header = RoadBlockHeader {
            index: Some(road),
            epoch_index: Some(0),
            lane_ranges: Vec::new(),
            timestamp: Some(Timestamp {
                seconds: Some(1_700_000_000),
                nanos: Some(0),
            }),
            parent_hash: Some(vec![0u8; 32]),
            chain_id: Some(1328),
        };
        let app_data = AppHashData {
            chain_id: 1328,
            height: road,
            block_hash: msg_proto_hash(&header),
            state_hash: [0x11; 32],
            previous: [0x22; 32],
            receipt_hash: [0x33; 32],
            bud_hash: [0x44; 32],
        };
        let app_hash = app_data.hash();
        let commit_vote = CommitVote {
            header: Some(header),
            view_number: Some(1),
        };
        let app_vote = AppProposal {
            road_index: Some(road),
            epoch_index: Some(0),
            app_hash: Some(app_hash.to_vec()),
            chain_id: Some(1328),
        };
        let pub_key = Some(PublicKey {
            ed25519: Some(pk.to_vec()),
        });
        let sign_app = |vote: &AppProposal| AppQc {
            vote: Some(vote.clone()),
            sigs: vec![Signature {
                key: pub_key.clone(),
                sig: Some(
                    axion_p2p::ed25519::sign(
                        &seed,
                        Some(axion_p2p::verify::TAG),
                        &msg_hash(MsgKind::AppVote, vote),
                    )
                    .to_vec(),
                ),
            }],
        };
        let base = StateSyncProof {
            app_qc: Some(sign_app(&app_vote)),
            app_hash_data: Some(app_data.encode().to_vec()),
            commit_qc_v2: Some(CommitQc {
                vote: Some(commit_vote.clone()),
                sigs: vec![Signature {
                    key: pub_key.clone(),
                    sig: Some(
                        axion_p2p::ed25519::sign(
                            &seed,
                            Some(axion_p2p::verify::TAG),
                            &msg_hash(MsgKind::CommitVote, &commit_vote),
                        )
                        .to_vec(),
                    ),
                }],
            }),
        };

        verify_proof(&base, &registry, 1328, road, Some(app_hash)).unwrap();

        let mut absent = base.clone();
        absent.app_hash_data = None;
        assert_eq!(
            verify_proof(&absent, &registry, 1328, road, None)
                .unwrap_err()
                .step,
            Step::P6
        );

        let mut empty = base.clone();
        empty.app_hash_data = Some(Vec::new());
        assert_eq!(
            verify_proof(&empty, &registry, 1328, road, None)
                .unwrap_err()
                .step,
            Step::P6
        );

        let mut bad_ver = base.clone();
        bad_ver.app_hash_data.as_mut().unwrap()[0] = 1;
        assert_eq!(
            verify_proof(&bad_ver, &registry, 1328, road, None)
                .unwrap_err()
                .step,
            Step::P6
        );

        let mut bad_height = base.clone();
        bad_height.app_hash_data.as_mut().unwrap()[9..17]
            .copy_from_slice(&(road + 1).to_be_bytes());
        assert_eq!(
            verify_proof(&bad_height, &registry, 1328, road, None)
                .unwrap_err()
                .step,
            Step::P6
        );

        // The AppQC certifies a record of another chain.
        let mut bad_chain = base.clone();
        let other = AppHashData {
            chain_id: 1329,
            ..app_data
        };
        bad_chain.app_qc = Some(sign_app(&AppProposal {
            app_hash: Some(other.hash().to_vec()),
            ..app_vote.clone()
        }));
        bad_chain.app_hash_data = Some(other.encode().to_vec());
        let err = verify_proof(&bad_chain, &registry, 1328, road, None).unwrap_err();
        assert_eq!(err.step, Step::P6);
        assert!(err.to_string().contains("wrong chain ID"), "{err}");

        let mut bad_hash = base.clone();
        bad_hash.app_hash_data.as_mut().unwrap()[176] ^= 1;
        assert_eq!(
            verify_proof(&bad_hash, &registry, 1328, road, None)
                .unwrap_err()
                .step,
            Step::P6
        );
    }
}
