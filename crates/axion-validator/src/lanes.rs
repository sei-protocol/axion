//! The lane blocks a committee member holds: those it produces on its own lane
//! and the other members' blocks, which it keeps so it can vote that they are
//! available. The epoch limits the unpruned blocks of each lane.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, OnceLock};

use axion_p2p::autobahn::{
    lane_proposal_hash, Block, BlockHeader, Hash, LaneId, LaneVote, Payload, SignedBlock,
    SignedLaneVote,
};
use axion_p2p::giga;
use axion_p2p::hot;
use axion_p2p::serve::encode_lane_proposal;
use axion_p2p::verify::{block_header_hash, lane_vote_hash, verify_block};
use prost::bytes::Bytes;

use crate::Signer;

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

/// Only our own lane fills the wire cache. It leaves the lane with the block,
/// and in-flight sends can finish with the signed version they took.
#[derive(Clone)]
pub(crate) struct HeldBlock {
    pub(crate) signed: SignedBlock,
    wire: OnceLock<Bytes>,
}

impl HeldBlock {
    fn shared(signed: SignedBlock) -> Arc<Self> {
        Arc::new(Self {
            signed,
            wire: OnceLock::new(),
        })
    }

    pub(crate) fn encoded(&self) -> Bytes {
        self.wire
            .get_or_init(|| encode_lane_proposal(self.signed.clone()))
            .clone()
    }
}

/// A block that `Lanes::check` passed, with its header hash.
pub struct Checked {
    block: Arc<HeldBlock>,
    hash: Hash,
}

impl Checked {
    pub fn block(&self) -> &SignedBlock {
        &self.block.signed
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
    blocks: VecDeque<(Hash, Arc<HeldBlock>)>,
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
    chain_id: u64,
    buffer: u64,
    signer: Signer,
    lanes: HashMap<[u8; 32], Lane>,
}

fn lane_key(id: &LaneId) -> Result<[u8; 32]> {
    id.validator
        .as_ref()
        .and_then(|k| k.ed25519.as_deref())
        .and_then(|k| k.try_into().ok())
        .map_or_else(|| err("lane without an ed25519 validator"), Ok)
}

impl Lanes {
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub(crate) fn set_buffer(&mut self, buffer: u64) {
        self.buffer = if hot::enabled() {
            buffer.min(TIP_WINDOW)
        } else {
            buffer
        };
    }

    /// The committee's lanes, each starting empty at block `first`.
    pub fn new(
        chain_id: u64,
        seed: [u8; 32],
        lanes: impl IntoIterator<Item = (LaneId, u64)>,
    ) -> Result<Self> {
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
            chain_id,
            buffer: axion_p2p::verify::LaneLimits::default().buffer(),
            signer: Signer::new(seed),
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
        Some(&self.held_block(validator, number)?.signed)
    }

    pub(crate) fn held_block(&self, validator: &[u8; 32], number: u64) -> Option<&Arc<HeldBlock>> {
        let lane = self.lanes.get(validator)?;
        let i = number.checked_sub(lane.first)?;
        let (_, block) = lane.blocks.get(usize::try_from(i).ok()?)?;
        Some(block)
    }

    /// A carried block gets a new signature and a fresh cache together.
    pub(crate) fn own_proposal(
        &mut self,
        id: &LaneId,
        number: u64,
        epoch: u64,
    ) -> Option<Arc<HeldBlock>> {
        let lane = self
            .lanes
            .get_mut(&self.signer.key)
            .filter(|lane| lane.id == *id)?;
        let i = usize::try_from(number.checked_sub(lane.first)?).ok()?;
        let (_, held) = lane.blocks.get_mut(i)?;
        if held.signed.epoch_index.is_some_and(|e| e < epoch) {
            let block = Arc::make_mut(held);
            let signed = &mut block.signed;
            let msg = signed.msg.as_ref()?;
            signed.epoch_index = Some(epoch);
            signed.sig = self
                .signer
                .signature(epoch, &lane_proposal_hash(msg, signed.epoch_index));
            block.wire.take();
        }
        Some(Arc::clone(held))
    }

    /// Whether this member's lane can take another block: it has room, and
    /// the block's parent is known.
    pub fn has_capacity(&self) -> bool {
        self.lanes
            .get(&self.signer.key)
            .is_some_and(|l| (l.blocks.len() as u64) < self.buffer && l.parent().is_some())
    }

    /// Signs `payload` as the next block on this member's own lane and holds it.
    /// The caller must persist the block before sending it.
    pub fn produce(&mut self, payload: Payload, epoch: u64) -> Result<SignedBlock> {
        let Some(lane) = self.lanes.get_mut(&self.signer.key) else {
            return err("this validator has no lane in the committee");
        };
        if lane.blocks.len() as u64 >= self.buffer {
            return err("lane full");
        }
        let Some(parent) = lane.parent() else {
            return err("the parent of this lane's next block is unknown");
        };
        let header = BlockHeader {
            block_number: Some(lane.next()),
            parent_hash: Some(parent.to_vec()),
            payload_hash: Some(axion_p2p::autobahn::hash(&payload).to_vec()),
            lane_id: Some(lane.id.clone()),
            chain_id: Some(self.chain_id),
        };
        let hash = block_header_hash(&header).map_err(|e| Error::new(e.to_string()))?;
        let block = Block {
            header: Some(header),
            payload: Some(payload),
        };
        verify_block(&block, &hash).map_err(|e| Error::new(e.to_string()))?;
        let epoch_index = hot::enabled().then_some(epoch);
        let sig = self
            .signer
            .signature(epoch, &lane_proposal_hash(&block, epoch_index));
        let signed = SignedBlock {
            msg: Some(block),
            sig,
            epoch_index,
        };
        lane.blocks
            .push_back((hash, HeldBlock::shared(signed.clone())));
        Ok(signed)
    }

    /// Takes a block a lane's validator sent. An invalid block, or one signed by
    /// anyone but its lane's validator, is an error and its sender misbehaved.
    pub fn push(&mut self, signed: SignedBlock) -> Result<Pushed> {
        self.push_checked(&Self::check(self.chain_id, signed)?)
    }

    /// Checks a block a lane's validator sent, as `push` does, for
    /// `push_checked`.
    pub fn check(chain_id: u64, signed: SignedBlock) -> Result<Checked> {
        let (Some(block), Some(sig)) = (&signed.msg, &signed.sig) else {
            return err("lane proposal without a block or signature");
        };
        let Some(header) = &block.header else {
            return err("block without a header");
        };
        if header.chain_id != Some(chain_id) {
            return err(format!(
                "lane block of chain ID {:?}, want {chain_id}",
                header.chain_id
            ));
        }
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
        let Some(sig) = sig.sig.as_deref() else {
            return err("malformed lane proposal signature");
        };
        if hot::enabled() != signed.epoch_index.is_some() {
            return err("incorrect lane proposal encoding for this chain");
        }
        if !hot::verify(
            signed.epoch_index.unwrap_or_default(),
            &validator,
            &lane_proposal_hash(block, signed.epoch_index),
            sig,
        ) {
            return Err(Error {
                msg: "bad lane proposal signature".into(),
                bad_signature: true,
            });
        }
        Ok(Checked {
            block: HeldBlock::shared(signed),
            hash,
        })
    }

    /// Takes a block that `check` passed.
    pub fn push_checked(&mut self, checked: &Checked) -> Result<Pushed> {
        let header = checked.block().msg.as_ref().and_then(|b| b.header.as_ref());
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
        lane.blocks.push_back((checked.hash, checked.block.clone()));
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
        // A finalised road may still hold the block. Drop only the lane's reference.
        self.prune_with(validator, first, parent, |_, _| {});
    }

    /// Like [`Self::prune`], passing each dropped block and its header hash to
    /// `keep` before discarding it.
    pub fn prune_keeping(
        &mut self,
        validator: &[u8; 32],
        first: u64,
        parent: Option<Hash>,
        mut keep: impl FnMut(Hash, Block),
    ) {
        self.prune_with(validator, first, parent, |h, b| {
            if let Some(msg) = Arc::unwrap_or_clone(b).signed.msg {
                keep(h, msg);
            }
        });
    }

    fn prune_with(
        &mut self,
        validator: &[u8; 32],
        first: u64,
        parent: Option<Hash>,
        mut keep: impl FnMut(Hash, Arc<HeldBlock>),
    ) {
        let Some(lane) = self.lanes.get_mut(validator) else {
            return;
        };
        if first < lane.first {
            return;
        }
        let skip = first - lane.first;
        let drop = skip.min(lane.blocks.len() as u64);
        let mut last = None;
        for (h, b) in lane.blocks.drain(..drop as usize) {
            keep(h, b);
            last = Some(h);
        }
        lane.first = first;
        let dropped = last.filter(|_| drop == skip);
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
                    self.signer.signature(epoch, &lane_vote_hash(&vote))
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
    use axion_p2p::autobahn::{PublicKey, Timestamp};
    use axion_p2p::ed25519;
    use axion_p2p::verify::TAG;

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
            reward_evidence: Vec::new(),
            total_gas_wanted: Some(21_000),
            total_gas_estimated: Some(21_000),
        }
    }

    #[test]
    fn peers_take_produced_blocks_in_order() {
        let (a, b) = ([1; 32], [2; 32]);
        let lanes = || [(id(&a), 0), (id(&b), 0)];
        let mut producer = Lanes::new(713715, a, lanes()).unwrap();
        let mut peer = Lanes::new(713715, b, lanes()).unwrap();
        let blocks: Vec<_> = (0..3)
            .map(|i| producer.produce(payload(i), 0).unwrap())
            .collect();
        let key = ed25519::public(&a);

        assert_eq!(peer.push(blocks[1].clone()).unwrap(), Pushed::Later);
        assert_eq!(peer.push(blocks[0].clone()).unwrap(), Pushed::Added);
        assert_eq!(peer.push(blocks[0].clone()).unwrap(), Pushed::Dropped);
        assert_eq!(peer.push(blocks[1].clone()).unwrap(), Pushed::Added);
        assert_eq!(peer.block(&key, 1), Some(&blocks[1]));

        let mut forged = blocks[2].clone();
        forged.msg.as_mut().unwrap().payload = Some(payload(9));
        assert!(peer.push(forged).is_err());

        let mut stolen = Lanes::new(713715, b, lanes()).unwrap();
        let mut theirs = stolen.produce(payload(0), 0).unwrap();
        theirs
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
        assert_eq!(peer.push(blocks[2].clone()).unwrap(), Pushed::Added);

        let header = blocks[2].msg.as_ref().unwrap().header.as_ref().unwrap();
        let vote = peer.vote(header, 0).lane_vote.unwrap();
        let signature = vote.sig.unwrap();
        let voter = ed25519::public(&b);
        assert_eq!(signature.key.unwrap().ed25519.unwrap(), voter);
        let sig: [u8; 64] = signature.sig.unwrap().try_into().unwrap();
        let hash = lane_vote_hash(vote.msg.as_ref().unwrap());
        assert!(ed25519::verify(&voter, Some(TAG), &hash, &sig));
    }

    /// A lane block of another chain is refused as such, whether or not its
    /// signature is valid.
    #[test]
    fn checks_the_chain_id_of_lane_blocks_before_signatures() {
        let key = [1; 32];
        let mut lanes = Lanes::new(713715, key, [(id(&key), 0)]).unwrap();
        let block = lanes.produce(payload(0), 0).unwrap();
        Lanes::check(713715, block.clone()).unwrap();

        let refused = |chain_id, block| {
            let error = Lanes::check(chain_id, block).err().unwrap();
            assert!(!error.bad_signature);
            assert!(error.to_string().contains("chain ID"), "{error}");
        };
        refused(713716, block.clone());
        for chain_id in [None, Some(0), Some(713716)] {
            let mut other = block.clone();
            let header = other.msg.as_mut().unwrap().header.as_mut().unwrap();
            header.chain_id = chain_id;
            refused(713715, other);
        }
    }

    #[test]
    fn a_lane_holds_at_most_blocks_per_lane() {
        let a = [1; 32];
        let mut lanes = Lanes::new(713715, a, [(id(&a), 0)]).unwrap();
        lanes.set_buffer(3);
        for i in 0..3 {
            lanes.produce(payload(i as u8), 0).unwrap();
        }
        assert!(!lanes.has_capacity());
        assert!(lanes.produce(payload(0), 0).is_err());
        let tip = *lanes.lanes[&ed25519::public(&a)]
            .blocks
            .back()
            .map(|(h, _)| h)
            .unwrap();
        lanes.prune(&ed25519::public(&a), 1, None);
        let next = lanes.produce(payload(0), 0).unwrap();
        let header = next.msg.unwrap().header.unwrap();
        assert_eq!(header.block_number, Some(3));
        assert_eq!(header.parent_hash, Some(tip.to_vec()));
    }

    #[test]
    fn a_lane_opened_past_a_commit_chains_to_its_certified_parent() {
        let seed = [1; 32];
        let mut lanes = Lanes::new(713715, seed, [(id(&seed), 5)]).unwrap();
        lanes.prune(&ed25519::public(&seed), 5, Some([7; 32]));
        let b = lanes.produce(payload(1), 0).unwrap();
        let header = b.msg.unwrap().header.unwrap();
        assert_eq!(header.block_number, Some(5));
        assert_eq!(header.parent_hash, Some(vec![7; 32]));
    }

    #[test]
    fn a_commit_that_moves_first_without_a_hash_chains_to_the_lane_block_before_it() {
        let seed = [1; 32];
        let key = ed25519::public(&seed);
        let mut lanes = Lanes::new(713715, seed, [(id(&seed), 0)]).unwrap();
        let parent = |lanes: &mut Lanes| {
            let b = lanes.produce(payload(1), 0)?.msg.unwrap();
            Ok::<_, Error>(b.header.unwrap().parent_hash.unwrap())
        };
        assert_eq!(parent(&mut lanes).unwrap(), [0; 32]);
        let held = lanes.lanes[&key].blocks[0].0;
        lanes.prune(&key, 1, None);
        assert_eq!(parent(&mut lanes).unwrap(), held);
        lanes.prune(&key, 5, None);
        assert!(!lanes.has_capacity());
        assert!(parent(&mut lanes).is_err());
    }

    /// Signs sei-chain's lane vote vector byte for byte.
    #[test]
    fn signs_votes_as_sei_chain() {
        use prost::Message;

        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../axion-p2p/testdata/lane_vote.json")).unwrap();
        let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
        let header = BlockHeader::decode(&raw(&v["header"])[..]).unwrap();
        let epoch = v["epoch_index"].as_u64().unwrap();
        let members = v["members"].as_array().unwrap();
        for (m, signed) in members
            .iter()
            .zip(v["signed_lane_vote"].as_array().unwrap())
        {
            let seed = raw(&m["seed"]).try_into().unwrap();
            let lanes = Lanes::new(713715, seed, [(header.lane_id.clone().unwrap(), 0)]).unwrap();
            let vote = lanes.vote(&header, epoch);
            assert_eq!(vote.lane_vote.unwrap().encode_to_vec(), raw(signed));
        }
        let lanes = Lanes::new(713715, raw(&members[0]["seed"]).try_into().unwrap(), []).unwrap();
        let vote = lanes.vote(&header, epoch);
        assert_eq!(vote.encode_to_vec(), raw(&v["giga_lane_vote"]));
    }
}
