//! The lane blocks a committee member holds: those it produces on its own lane
//! and the other members' blocks, which it keeps so it can vote that they are
//! available. The epoch limits the unpruned blocks of each lane.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use seth_p2p::autobahn::{
    msg_hash, Block, BlockHeader, Hash, LaneId, LaneVote, MsgKind, Payload, SignedBlock,
    SignedLaneVote,
};
use seth_p2p::ed25519;
use seth_p2p::giga;
use seth_p2p::hot;
use seth_p2p::verify::{
    block_header_hash, lane_batch_hash, lane_vote_hash, verify_block, MAX_LANE_BATCH,
};

use crate::signature;

/// Even with a larger epoch buffer, the tip proofs for all lanes together
/// must fit a single PQ consensus RPC.
pub(crate) const TIP_WINDOW: u64 = 60;

#[derive(Debug)]
pub struct Error {
    msg: String,
    bad_signature: bool,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::new(msg))
}

impl Error {
    fn new(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            bad_signature: false,
        }
    }

    /// Whether the block's signature by its lane's validator failed.
    pub fn is_bad_signature(&self) -> bool {
        self.bad_signature
    }
}

/// A proposal that `Lanes::check` passed, with its header hash.
pub struct Checked {
    proposal: giga::LaneProposal,
    hash: Hash,
}

impl Checked {
    pub fn block(&self) -> &SignedBlock {
        self.proposal
            .lane_proposal
            .as_ref()
            .expect("checked proposal has a block")
    }

    pub fn proposal(&self) -> &giga::LaneProposal {
        &self.proposal
    }
}

/// What became of a block a peer sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Pushed {
    /// It is the lane's next block and is now held.
    Added,
    /// It is ahead of the lane's next block or past its capacity; offer it again
    /// once the lane has advanced or been pruned.
    Later,
    /// It is not wanted: already held or pruned, on a lane outside the
    /// committee, or not naming the held predecessor as its parent.
    Dropped,
}

struct Lane {
    id: LaneId,
    first: u64,
    /// The header hash of the block at `first - 1`, zero at block 0, or none
    /// if it is unknown.
    parent_of_first: Option<Hash>,
    blocks: VecDeque<(Hash, giga::LaneProposal)>,
}

impl Lane {
    fn next(&self) -> u64 {
        self.first + self.blocks.len() as u64
    }

    fn parent(&self) -> Option<Hash> {
        self.blocks.back().map(|(h, _)| *h).or(self.parent_of_first)
    }
}

pub struct Lanes {
    buffer: u64,
    seed: [u8; 32],
    key: [u8; 32],
    lanes: HashMap<[u8; 32], Lane>,
}

/// The block header in a lane proposal.
pub fn header(proposal: &giga::LaneProposal) -> Option<&BlockHeader> {
    proposal
        .lane_proposal
        .as_ref()?
        .msg
        .as_ref()?
        .header
        .as_ref()
}

fn lane_key(id: &LaneId) -> Result<[u8; 32]> {
    id.validator
        .as_ref()
        .and_then(|k| k.ed25519.as_deref())
        .and_then(|k| k.try_into().ok())
        .map_or_else(|| err("lane without an ed25519 validator"), Ok)
}

impl Lanes {
    pub(crate) fn set_buffer(&mut self, buffer: u64) {
        self.buffer = if hot::enabled() {
            buffer.min(TIP_WINDOW)
        } else {
            buffer
        };
    }

    /// The committee's lanes, each starting empty at block `first`.
    pub fn new(seed: [u8; 32], lanes: impl IntoIterator<Item = (LaneId, u64)>) -> Result<Self> {
        let mut map = HashMap::new();
        for (id, first) in lanes {
            let lane = Lane {
                id,
                first,
                parent_of_first: (first == 0).then_some(Hash::default()),
                blocks: VecDeque::new(),
            };
            map.insert(lane_key(&lane.id)?, lane);
        }
        Ok(Self {
            buffer: seth_p2p::verify::LaneLimits::default().buffer(),
            key: ed25519::public(&seed),
            seed,
            lanes: map,
        })
    }

    /// Holds the lanes `ids`: a lane already held keeps its blocks, a new one
    /// starts empty at block 0, and a held lane not in `ids` is dropped.
    /// Returns the validators whose lanes are new.
    pub fn set(&mut self, ids: impl IntoIterator<Item = LaneId>) -> Result<Vec<[u8; 32]>> {
        let mut lanes = HashMap::new();
        let mut new = Vec::new();
        for id in ids {
            let key = lane_key(&id)?;
            let lane = match self.lanes.remove(&key) {
                Some(lane) if lane.id == id => lane,
                _ => {
                    new.push(key);
                    Lane {
                        id,
                        first: 0,
                        parent_of_first: Some(Hash::default()),
                        blocks: VecDeque::new(),
                    }
                }
            };
            lanes.insert(key, lane);
        }
        self.lanes = lanes;
        Ok(new)
    }

    /// The number of the next block on `validator`'s lane.
    pub fn next(&self, validator: &[u8; 32]) -> Option<u64> {
        self.lanes.get(validator).map(Lane::next)
    }

    pub fn block(&self, validator: &[u8; 32], number: u64) -> Option<&SignedBlock> {
        let lane = self.lanes.get(validator)?;
        let i = number.checked_sub(lane.first)?;
        lane.blocks
            .get(usize::try_from(i).ok()?)?
            .1
            .lane_proposal
            .as_ref()
    }

    /// A held lane proposal, including the headers needed to verify its batch.
    pub fn proposal(&self, validator: &[u8; 32], number: u64) -> Option<&giga::LaneProposal> {
        let lane = self.lanes.get(validator)?;
        let i = number.checked_sub(lane.first)?;
        lane.blocks.get(usize::try_from(i).ok()?).map(|(_, p)| p)
    }

    /// The number of blocks this member can still hold on its own lane.
    pub fn room(&self) -> u64 {
        self.lanes.get(&self.key).map_or(0, |lane| {
            if lane.parent().is_none() {
                0
            } else {
                self.buffer.saturating_sub(lane.blocks.len() as u64)
            }
        })
    }

    /// Whether this member's lane can take another block: it has room, and
    /// the block's parent is known.
    pub fn has_capacity(&self) -> bool {
        self.room() > 0
    }

    /// Signs payloads as consecutive blocks on this member's own lane and
    /// holds them. Post-quantum blocks share one signature; classical mode
    /// accepts exactly one payload. The caller must persist each proposal
    /// before sending it.
    pub fn produce(&mut self, payloads: Vec<Payload>) -> Result<Vec<giga::LaneProposal>> {
        if payloads.is_empty() {
            return err("lane batch is empty");
        }
        if payloads.len() > 1 && !hot::enabled() {
            return err("classical lane proposals cannot be batched");
        }
        if payloads.len() > MAX_LANE_BATCH {
            return err("lane batch is too large");
        }
        let count =
            u64::try_from(payloads.len()).map_err(|_| Error::new("lane batch is too large"))?;
        let Some(lane) = self.lanes.get(&self.key) else {
            return err("this validator has no lane in the committee");
        };
        if lane.blocks.len() as u64 >= self.buffer {
            return err("lane full");
        }
        let Some(parent) = lane.parent() else {
            return err("the parent of this lane's next block is unknown");
        };
        if self.room() < count {
            return err("lane full");
        }

        let first = lane.next();
        let lane_id = lane.id.clone();
        let mut previous = parent;
        let mut blocks = Vec::with_capacity(payloads.len());
        let mut headers = Vec::with_capacity(payloads.len());
        let mut hashes = Vec::with_capacity(payloads.len());
        for (index, payload) in payloads.into_iter().enumerate() {
            let number = first
                .checked_add(index as u64)
                .ok_or_else(|| Error::new("lane block number overflow"))?;
            let header = BlockHeader {
                block_number: Some(number),
                parent_hash: Some(previous.to_vec()),
                payload_hash: Some(seth_p2p::autobahn::hash(&payload).to_vec()),
                lane_id: Some(lane_id.clone()),
            };
            let hash = block_header_hash(&header).map_err(|e| Error::new(e.to_string()))?;
            let block = Block {
                header: Some(header.clone()),
                payload: Some(payload),
            };
            verify_block(&block, &hash).map_err(|e| Error::new(e.to_string()))?;
            previous = hash;
            hashes.push(hash);
            headers.push(header);
            blocks.push(block);
        }

        let sig = if hot::enabled() {
            let last = headers.last().expect("nonempty payloads");
            signature(u64::MAX, &self.seed, &lane_batch_hash(last))
        } else {
            signature(
                u64::MAX,
                &self.seed,
                &msg_hash(
                    MsgKind::LaneProposal,
                    blocks.first().expect("nonempty payloads"),
                ),
            )
        };
        let lane = self.lanes.get_mut(&self.key).expect("lane checked above");
        let mut proposals = Vec::with_capacity(blocks.len());
        for (i, (msg, hash)) in blocks.into_iter().zip(hashes).enumerate() {
            let signed = SignedBlock {
                msg: Some(msg),
                sig: sig.clone(),
            };
            let proposal = giga::LaneProposal {
                lane_proposal: Some(signed),
                later: if hot::enabled() {
                    headers[i + 1..].to_vec()
                } else {
                    Vec::new()
                },
            };
            proposals.push(proposal.clone());
            lane.blocks.push_back((hash, proposal));
        }
        Ok(proposals)
    }

    /// Takes a lane proposal a validator sent. An invalid block, or one signed by
    /// anyone but its lane's validator, is an error and its sender misbehaved.
    pub fn push(&mut self, proposal: giga::LaneProposal) -> Result<Pushed> {
        self.push_checked(&Self::check(proposal)?)
    }

    /// Checks a lane proposal a validator sent, as `push` does, for
    /// `push_checked`.
    pub fn check(proposal: giga::LaneProposal) -> Result<Checked> {
        if !hot::enabled() && !proposal.later.is_empty() {
            return err("classical lane proposal has later headers");
        }
        if hot::enabled() && proposal.later.len() >= MAX_LANE_BATCH {
            return err("lane proposal has too many later headers");
        }
        let Some(signed) = &proposal.lane_proposal else {
            return err("lane proposal without a block or signature");
        };
        let (Some(block), Some(sig)) = (&signed.msg, &signed.sig) else {
            return err("lane proposal without a block or signature");
        };
        let Some(header) = &block.header else {
            return err("block without a header");
        };
        let id = header
            .lane_id
            .as_ref()
            .map_or_else(|| err("block without a lane"), Ok)?;
        let validator = lane_key(id)?;
        if sig.key.as_ref().and_then(|k| k.ed25519.as_deref()) != Some(&validator[..]) {
            return err("lane proposal not signed by its lane's validator");
        }
        let hash = block_header_hash(header).map_err(|e| Error::new(e.to_string()))?;
        verify_block(block, &hash).map_err(|e| Error::new(e.to_string()))?;

        let signed_hash = if hot::enabled() {
            let mut previous = header;
            for later in &proposal.later {
                if later.lane_id.as_ref() != Some(id) {
                    return err("lane batch changes lanes");
                }
                let number = previous
                    .block_number
                    .and_then(|n| n.checked_add(1))
                    .ok_or_else(|| Error::new("lane batch block number overflow"))?;
                if later.block_number != Some(number) {
                    return err("lane batch block numbers are not consecutive");
                }
                let parent = block_header_hash(previous).map_err(|e| Error::new(e.to_string()))?;
                if later.parent_hash.as_deref() != Some(&parent[..]) {
                    return err("lane batch has a wrong parent");
                }
                previous = later;
            }
            lane_batch_hash(proposal.later.last().unwrap_or(header))
        } else {
            msg_hash(MsgKind::LaneProposal, block)
        };
        let Some(sig) = sig.sig.as_deref() else {
            return err("malformed lane proposal signature");
        };
        if !hot::verify(u64::MAX, &validator, &signed_hash, sig) {
            return Err(Error {
                msg: "bad lane proposal signature".into(),
                bad_signature: true,
            });
        }
        Ok(Checked { proposal, hash })
    }

    /// Takes a block that `check` passed.
    pub fn push_checked(&mut self, checked: &Checked) -> Result<Pushed> {
        let header = checked
            .proposal
            .lane_proposal
            .as_ref()
            .and_then(|b| b.msg.as_ref())
            .and_then(|b| b.header.as_ref());
        let Some((header, id)) = header.and_then(|h| Some((h, h.lane_id.as_ref()?))) else {
            return err("block without a lane");
        };
        let validator = lane_key(id)?;
        let Some(lane) = self.lanes.get_mut(&validator) else {
            return Ok(Pushed::Dropped);
        };
        if lane.id != *id {
            return Ok(Pushed::Dropped);
        }
        let n = header.block_number.unwrap_or_default();
        if n < lane.next() {
            return Ok(Pushed::Dropped);
        }
        if n > lane.next() || lane.blocks.len() as u64 >= self.buffer {
            return Ok(Pushed::Later);
        }
        // As in sei-tendermint, the parent is only checked against a held
        // predecessor; a block right after a prune is taken on its CommitQC.
        if lane
            .blocks
            .back()
            .is_some_and(|(h, _)| header.parent_hash.as_deref() != Some(&h[..]))
        {
            return Ok(Pushed::Dropped);
        }
        lane.blocks
            .push_back((checked.hash, checked.proposal.clone()));
        Ok(Pushed::Added)
    }

    /// The header hash of `validator`'s block `first - 1`, if it is known.
    pub fn parent_of_first(&self, validator: &[u8; 32]) -> Option<Hash> {
        self.lanes.get(validator)?.parent_of_first
    }

    /// Drops `validator`'s blocks below `first`, which a CommitQC has passed.
    /// The lane's parent becomes the dropped block `first - 1`, else `parent`,
    /// the header hash of that block if the caller knows it.
    pub fn prune(&mut self, validator: &[u8; 32], first: u64, parent: Option<Hash>) {
        let Some(lane) = self.lanes.get_mut(validator) else {
            return;
        };
        if first < lane.first {
            return;
        }
        let skip = first - lane.first;
        let drop = skip.min(lane.blocks.len() as u64);
        let last = lane.blocks.drain(..drop as usize).next_back();
        lane.first = first;
        let dropped = last.filter(|_| drop == skip).map(|(h, _)| h);
        if let Some(h) = dropped.or(parent) {
            lane.parent_of_first = Some(h);
        } else if skip > 0 {
            lane.parent_of_first = None;
        }
    }

    /// This member's vote, cast in epoch `epoch`, that `header`'s block is
    /// available. The caller must persist the block before sending the vote.
    pub fn vote(&self, header: &BlockHeader, epoch: u64) -> giga::LaneVote {
        let vote = LaneVote {
            epoch_index: Some(epoch),
            header: Some(header.clone()),
        };
        giga::LaneVote {
            lane_vote: Some(SignedLaneVote {
                // A post-quantum member signs a tip vote for it instead.
                sig: if hot::enabled() {
                    None
                } else {
                    signature(epoch, &self.seed, &lane_vote_hash(&vote))
                },
                msg: Some(vote),
            }),
            lane_qc: None,
            tip_vote: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_p2p::autobahn::{PublicKey, Timestamp};
    use seth_p2p::verify::TAG;

    fn id(seed: &[u8; 32]) -> LaneId {
        LaneId {
            validator: Some(PublicKey {
                ed25519: Some(ed25519::public(seed).to_vec()),
            }),
            joined: Some(0),
        }
    }

    fn payload(tx: u8) -> Payload {
        Payload {
            created_at: Some(Timestamp {
                seconds: Some(1),
                nanos: Some(0),
            }),
            txs: vec![vec![tx]],
            total_gas_wanted: Some(21_000),
            total_gas_estimated: Some(21_000),
        }
    }

    #[test]
    fn peers_take_produced_blocks_in_order() {
        let (a, b) = ([1; 32], [2; 32]);
        let lanes = || [(id(&a), 0), (id(&b), 0)];
        let mut producer = Lanes::new(a, lanes()).unwrap();
        let mut peer = Lanes::new(b, lanes()).unwrap();
        let proposals: Vec<_> = (0..3)
            .map(|i| producer.produce(vec![payload(i)]).unwrap().remove(0))
            .collect();
        let blocks: Vec<_> = proposals
            .iter()
            .map(|p| p.lane_proposal.as_ref().unwrap().clone())
            .collect();
        let key = ed25519::public(&a);

        assert_eq!(peer.push(proposals[1].clone()).unwrap(), Pushed::Later);
        assert_eq!(peer.push(proposals[0].clone()).unwrap(), Pushed::Added);
        assert_eq!(peer.push(proposals[0].clone()).unwrap(), Pushed::Dropped);
        assert_eq!(peer.push(proposals[1].clone()).unwrap(), Pushed::Added);
        assert_eq!(peer.block(&key, 1), Some(&blocks[1]));

        let mut forged = blocks[2].clone();
        forged.msg.as_mut().unwrap().payload = Some(payload(9));
        assert!(peer
            .push(giga::LaneProposal {
                lane_proposal: Some(forged),
                later: Vec::new(),
            })
            .is_err());

        let mut stolen = Lanes::new(b, lanes()).unwrap();
        let mut theirs = stolen.produce(vec![payload(0)]).unwrap().remove(0);
        theirs
            .lane_proposal
            .as_mut()
            .unwrap()
            .msg
            .as_mut()
            .unwrap()
            .header
            .as_mut()
            .unwrap()
            .lane_id = Some(id(&a));
        assert!(peer.push(theirs).is_err());

        peer.prune(&key, 2, Some([7; 32]));
        assert_eq!(peer.block(&key, 1), None);
        assert_eq!(peer.push(proposals[2].clone()).unwrap(), Pushed::Added);

        let header = header(&proposals[2]).unwrap();
        let vote = peer.vote(header, 0).lane_vote.unwrap();
        let sig: [u8; 64] = vote.sig.unwrap().sig.unwrap().try_into().unwrap();
        let hash = lane_vote_hash(vote.msg.as_ref().unwrap());
        assert!(ed25519::verify(
            &ed25519::public(&b),
            Some(TAG),
            &hash,
            &sig
        ));
    }

    #[test]
    fn a_lane_holds_at_most_blocks_per_lane() {
        let a = [1; 32];
        let mut lanes = Lanes::new(a, [(id(&a), 0)]).unwrap();
        lanes.set_buffer(3);
        for i in 0..3 {
            lanes.produce(vec![payload(i as u8)]).unwrap();
        }
        assert!(!lanes.has_capacity());
        assert!(lanes.produce(vec![payload(0)]).is_err());
        let tip = *lanes.lanes[&ed25519::public(&a)]
            .blocks
            .back()
            .map(|(h, _)| h)
            .unwrap();
        lanes.prune(&ed25519::public(&a), 1, None);
        let next = lanes.produce(vec![payload(0)]).unwrap().remove(0);
        let header = header(&next).unwrap();
        assert_eq!(header.block_number, Some(3));
        assert_eq!(header.parent_hash.as_deref(), Some(&tip[..]));
    }

    #[test]
    fn a_lane_opened_past_a_commit_chains_to_its_certified_parent() {
        let seed = [1; 32];
        let mut lanes = Lanes::new(seed, [(id(&seed), 5)]).unwrap();
        lanes.prune(&ed25519::public(&seed), 5, Some([7; 32]));
        let proposal = lanes.produce(vec![payload(1)]).unwrap().remove(0);
        let header = header(&proposal).unwrap();
        assert_eq!(header.block_number, Some(5));
        assert_eq!(header.parent_hash, Some(vec![7; 32]));
    }

    #[test]
    fn a_commit_that_moves_first_without_a_hash_chains_to_the_lane_block_before_it() {
        let seed = [1; 32];
        let key = ed25519::public(&seed);
        let mut lanes = Lanes::new(seed, [(id(&seed), 0)]).unwrap();
        let parent = |lanes: &mut Lanes| {
            let proposal = lanes.produce(vec![payload(1)])?.remove(0);
            Ok::<_, Error>(header(&proposal).unwrap().parent_hash.clone().unwrap())
        };
        assert_eq!(parent(&mut lanes).unwrap(), [0; 32]);
        let held = lanes.lanes[&key].blocks[0].0;
        lanes.prune(&key, 1, None);
        assert_eq!(parent(&mut lanes).unwrap(), held);
        lanes.prune(&key, 5, None);
        assert!(!lanes.has_capacity());
        assert!(parent(&mut lanes).is_err());
    }

    #[test]
    fn classical_production_rejects_multiple_payloads() {
        let seed = [1; 32];
        let mut lanes = Lanes::new(seed, [(id(&seed), 0)]).unwrap();
        assert!(lanes.produce(vec![payload(1), payload(2)]).is_err());
    }

    #[test]
    fn classical_proposals_reject_later_headers() {
        let seed = [1; 32];
        let mut lanes = Lanes::new(seed, [(id(&seed), 0)]).unwrap();
        let mut proposal = lanes.produce(vec![payload(1)]).unwrap().remove(0);
        proposal.later.push(BlockHeader::default());
        let error = Lanes::check(proposal).err().unwrap();
        assert!(!error.is_bad_signature());
    }

    /// Signs sei-chain's lane vote vector byte for byte.
    #[test]
    fn signs_votes_as_sei_chain() {
        use prost::Message;

        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../seth-p2p/testdata/lane_vote.json")).unwrap();
        let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
        let header = BlockHeader::decode(&raw(&v["header"])[..]).unwrap();
        let epoch = v["epoch_index"].as_u64().unwrap();
        let members = v["members"].as_array().unwrap();
        for (m, signed) in members
            .iter()
            .zip(v["signed_lane_vote"].as_array().unwrap())
        {
            let seed = raw(&m["seed"]).try_into().unwrap();
            let lanes = Lanes::new(seed, [(header.lane_id.clone().unwrap(), 0)]).unwrap();
            let vote = lanes.vote(&header, epoch);
            assert_eq!(vote.lane_vote.unwrap().encode_to_vec(), raw(signed));
        }
        let lanes = Lanes::new(raw(&members[0]["seed"]).try_into().unwrap(), []).unwrap();
        let vote = lanes.vote(&header, epoch);
        assert_eq!(vote.encode_to_vec(), raw(&v["giga_lane_vote"]));
    }
}
