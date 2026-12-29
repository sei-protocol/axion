//! Signed participation records carried by a later lane block. Verification
//! identifies a vote. Execution compares the commitment to the canonical road
//! or application hash, checks the deadline and combines commit votes by view.

use prost::{Message, Oneof};
use sha2::{Digest, Sha256};

use crate::autobahn::{hash, msg_hash, Hash, MsgKind, SignedAppVote, SignedCommitVote};
use crate::hot;
use crate::verify::{verify_app_vote, verify_commit_vote, Epoch};

const VERSION: u32 = 1;
const CONTEXT: &[u8] = b"axion.reward-evidence.v1";

pub const MAX_LANE_RECORDS: usize = 8;
// Leave space for a commit, an app vote and a relay even with two
// SHAKE-192f signatures in each record.
pub const MAX_RECORD_BYTES: usize = 96 * 1024;
pub const MAX_LANE_BYTES: usize = 3 * MAX_RECORD_BYTES;

/// Check framing before voting for a lane. A malformed proof inside the
/// envelope earns no credit and cannot invalidate other evidence or the cut.
pub fn valid_frame(records: &[Vec<u8>]) -> bool {
    records.len() <= MAX_LANE_RECORDS
        && records.iter().all(|r| r.len() <= MAX_RECORD_BYTES)
        && records.iter().map(Vec::len).sum::<usize>() <= MAX_LANE_BYTES
}

/// The original signed vote and the same signer's binding of that vote to
/// the chain's genesis hash. In particular, a classical commit signature
/// alone does not identify its chain.
#[derive(Clone, PartialEq, Message)]
pub struct Evidence {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(oneof = "Vote", tags = "2, 3")]
    vote: Option<Vote>,
    #[prost(bytes = "vec", tag = "4")]
    binding: Vec<u8>,
}

#[derive(Clone, PartialEq, Oneof)]
enum Vote {
    #[prost(message, tag = "2")]
    Commit(SignedCommitVote),
    #[prost(message, tag = "3")]
    App(SignedAppVote),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub key: [u8; 32],
    pub road: u64,
    pub epoch: u64,
    /// A commit vote has a view. A state attestation is independent of views.
    pub view: Option<u64>,
    pub commitment: Hash,
}

impl Evidence {
    pub fn commit(domain: Hash, seed: &[u8; 32], vote: SignedCommitVote) -> Self {
        Self::signed(domain, seed, Vote::Commit(vote))
    }

    pub fn app(domain: Hash, seed: &[u8; 32], vote: SignedAppVote) -> Self {
        Self::signed(domain, seed, Vote::App(vote))
    }

    fn signed(domain: Hash, seed: &[u8; 32], vote: Vote) -> Self {
        let mut record = Self {
            version: VERSION,
            vote: Some(vote),
            binding: Vec::new(),
        };
        if let Some((epoch, digest)) = record.epoch().zip(record.digest(domain)) {
            record.binding = hot::sign_context(epoch, seed, CONTEXT, &digest);
        }
        record
    }

    // The first two parts have fixed width. msg_hash includes the protocol
    // message kind. The binding also covers the exact original signature.
    fn digest(&self, domain: Hash) -> Option<Hash> {
        let (message, signature) = match self.vote.as_ref()? {
            Vote::Commit(v) => (msg_hash(MsgKind::CommitVote, v.msg.as_ref()?), &v.sig),
            Vote::App(v) => (msg_hash(MsgKind::AppVote, v.msg.as_ref()?), &v.sig),
        };
        let sig = signature.as_ref()?.sig.as_deref()?;
        Some(
            Sha256::new()
                .chain_update(domain)
                .chain_update(message)
                .chain_update(sig)
                .finalize()
                .into(),
        )
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    /// Only accept the canonical encoding. Unknown fields, repeated fields
    /// and non-minimal varints must not create alternate wire identities.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return None;
        }
        let record = Self::decode(bytes).ok()?;
        record.road()?;
        record.epoch()?;
        let signature = match record.vote.as_ref()? {
            Vote::Commit(v) => {
                let vote = v.msg.as_ref()?;
                vote.view_number?;
                if vote.header.as_ref()?.lane_ranges.len() > axion_types::MAX_VALIDATORS {
                    return None;
                }
                v.sig.as_ref()?
            }
            Vote::App(v) => {
                if v.msg.as_ref()?.app_hash.as_ref()?.len() != 32 {
                    return None;
                }
                v.sig.as_ref()?
            }
        };
        if record.version != VERSION
            || record.binding.is_empty()
            || signature.sig.as_ref()?.len() != record.binding.len()
            || signature.key.as_ref()?.ed25519.as_ref()?.len() != 32
            || record.to_bytes() != bytes
        {
            return None;
        }
        Some(record)
    }

    /// Unverified metadata, for finding the source committee only.
    pub fn road(&self) -> Option<u64> {
        match self.vote.as_ref()? {
            Vote::Commit(v) => v.msg.as_ref()?.header.as_ref()?.index,
            Vote::App(v) => v.msg.as_ref()?.road_index,
        }
    }

    pub fn epoch(&self) -> Option<u64> {
        match self.vote.as_ref()? {
            Vote::Commit(v) => v.msg.as_ref()?.header.as_ref()?.epoch_index,
            Vote::App(v) => v.msg.as_ref()?.epoch_index,
        }
    }

    /// Check both signatures under the source committee and key schedule.
    pub fn verify(&self, domain: Hash, epoch: &Epoch) -> Option<Verified> {
        if self.version != VERSION || self.binding.len() != hot::signature_len(epoch.index) {
            return None;
        }
        let (key, view, commitment) = match self.vote.as_ref()? {
            Vote::Commit(v) => {
                let (key, vote, view) = verify_commit_vote(v, epoch).ok()?;
                // Do not accept permutations of the signed header's lanes.
                if v.msg.as_ref()? != &vote {
                    return None;
                }
                (key, Some(view.number), hash(vote.header.as_ref()?))
            }
            Vote::App(v) => {
                let (key, vote) = verify_app_vote(v, epoch).ok()?;
                (key, None, vote.app_hash.as_deref()?.try_into().ok()?)
            }
        };
        hot::verify_context(
            epoch.index,
            &key,
            CONTEXT,
            &self.digest(domain)?,
            &self.binding,
        )
        .then_some(Verified {
            key,
            road: self.road()?,
            epoch: epoch.index,
            view,
            commitment,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autobahn::{
        AppProposal, Block, BlockHeader, CommitVote, LaneId, Payload, PublicKey, RoadBlockHeader,
        Signature, Timestamp,
    };
    use crate::ed25519;
    use crate::verify::{verify_block, Committee, Member};

    const SEED: Hash = [1; 32];
    const DOMAIN: Hash = [2; 32];
    const EPOCH: u64 = 3;

    fn epoch(seed: &Hash) -> Epoch {
        Epoch {
            index: EPOCH,
            first_road: 10,
            next_road: 20,
            committee: Committee::new(
                713715,
                vec![Member {
                    key: ed25519::public(seed),
                    joined: 0,
                    weight: 1,
                }],
            )
            .unwrap(),
        }
    }

    fn signature(hash: Hash) -> Signature {
        Signature {
            key: Some(PublicKey {
                ed25519: Some(ed25519::public(&SEED).to_vec()),
            }),
            sig: Some(hot::sign(EPOCH, &SEED, &hash)),
        }
    }

    fn app_vote() -> SignedAppVote {
        let msg = AppProposal {
            chain_id: Some(713715),
            app_hash: Some(vec![4; 32]),
            epoch_index: Some(EPOCH),
            road_index: Some(11),
        };
        SignedAppVote {
            sig: Some(signature(msg_hash(MsgKind::AppVote, &msg))),
            msg: Some(msg),
        }
    }

    #[test]
    fn both_signatures_must_be_from_the_source_member_on_this_chain() {
        let ep = epoch(&SEED);
        let vote = app_vote();
        let proof = Evidence::app(DOMAIN, &SEED, vote.clone());
        let proof = Evidence::from_bytes(&proof.to_bytes()).unwrap();
        assert_eq!(
            proof.verify(DOMAIN, &ep),
            Some(Verified {
                key: ed25519::public(&SEED),
                epoch: EPOCH,
                road: 11,
                view: None,
                commitment: [4; 32],
            })
        );
        assert!(proof.verify([9; 32], &ep).is_none());
        assert!(proof.verify(DOMAIN, &epoch(&[8; 32])).is_none());
        assert!(proof
            .verify(
                DOMAIN,
                &Epoch {
                    first_road: 12,
                    ..ep.clone()
                }
            )
            .is_none());
        let wrong = Evidence::app(DOMAIN, &[8; 32], vote.clone());
        assert!(wrong.verify(DOMAIN, &ep).is_none());
        // Even a fresh binding cannot repair an altered original vote.
        let mut altered = vote;
        altered.msg.as_mut().unwrap().app_hash = Some(vec![5; 32]);
        assert!(Evidence::app(DOMAIN, &SEED, altered)
            .verify(DOMAIN, &ep)
            .is_none());
    }

    #[test]
    fn commit_evidence_authenticates_the_header_and_view() {
        let header = RoadBlockHeader {
            chain_id: Some(713715),
            timestamp: Some(Timestamp {
                seconds: Some(2),
                nanos: Some(1),
            }),
            index: Some(12),
            epoch_index: Some(EPOCH),
            ..Default::default()
        };
        let commitment = hash(&header);
        let msg = CommitVote {
            header: Some(header),
            view_number: Some(7),
        };
        let mut vote = SignedCommitVote {
            sig: Some(signature(msg_hash(MsgKind::CommitVote, &msg))),
            msg: Some(msg),
        };
        let ep = epoch(&SEED);
        let proof = Evidence::commit(DOMAIN, &SEED, vote.clone());
        let verified = Evidence::from_bytes(&proof.to_bytes())
            .unwrap()
            .verify(DOMAIN, &ep)
            .unwrap();
        assert_eq!(
            (verified.road, verified.view, verified.commitment),
            (12, Some(7), commitment)
        );
        vote.msg.as_mut().unwrap().view_number = Some(8);
        assert!(Evidence::commit(DOMAIN, &SEED, vote)
            .verify(DOMAIN, &ep)
            .is_none());
    }

    #[test]
    fn rejects_unknown_versions_and_noncanonical_records() {
        let mut proof = Evidence::app(DOMAIN, &SEED, app_vote());
        let mut bytes = proof.to_bytes();
        bytes.extend([8, 1]); // Duplicate version tag.
        assert!(Evidence::from_bytes(&bytes).is_none());
        assert!(Evidence::from_bytes(&[]).is_none());
        assert!(Evidence::from_bytes(&[0xff]).is_none());
        proof.version += 1;
        assert!(Evidence::from_bytes(&proof.to_bytes()).is_none());
    }

    #[test]
    fn lane_hash_binds_evidence_and_certification_enforces_only_framing() {
        let payload = Payload {
            created_at: Some(Timestamp {
                seconds: Some(1),
                nanos: Some(0),
            }),
            total_gas_wanted: Some(0),
            total_gas_estimated: Some(0),
            reward_evidence: vec![vec![0xff; MAX_RECORD_BYTES]; 3],
            ..Default::default()
        };
        let header = BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(LaneId {
                validator: signature([0; 32]).key,
                joined: Some(0),
            }),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(hash(&payload).to_vec()),
        };
        let want = hash(&header);
        let mut block = Block {
            header: Some(header),
            payload: Some(payload),
        };
        verify_block(&block, &want).unwrap();
        block.payload.as_mut().unwrap().reward_evidence[0][0] ^= 1;
        assert!(verify_block(&block, &want).is_err());
        let payload = block.payload.as_mut().unwrap();
        payload.reward_evidence.push(vec![1]);
        let header = block.header.as_mut().unwrap();
        header.payload_hash = Some(hash(payload).to_vec());
        let want = hash(header);
        assert!(verify_block(&block, &want).is_err());
        assert!(!valid_frame(&[vec![1; MAX_RECORD_BYTES + 1]]));
        assert!(!valid_frame(&vec![vec![1]; MAX_LANE_RECORDS + 1]));
    }
}
