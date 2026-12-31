//! V8 authenticates one round of addressed bundles with a single signature.
//! Only the signed message can be shared. Always derive it independently
//! from this lane, its exact rows and its authentication path.
use super::*;

pub(super) const ROUND_FLAG: u8 = 0x80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleAuth {
    Signature([u8; 64]),
    Round(RoundProof),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoundProof {
    count: u16,
    index: u16,
    siblings: Vec<[u8; 32]>,
}

fn depth(count: u16) -> usize {
    u16::BITS as usize - count.saturating_sub(1).leading_zeros() as usize
}

/// Additional bytes per bundle relative to a 64-byte lane signature.
/// Use direct signatures for one or two lanes.
pub fn round_proof_overhead(lanes: usize) -> Option<usize> {
    let count = u16::try_from(lanes).ok()?;
    if count < 3 {
        return None;
    }
    Some(4 + 32 * depth(count) - 64)
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"sedna/v8/node")
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

fn message(tx_id: &[u8; 32], count: u16, root: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"sedna/v8/round")
        .chain_update(tx_id)
        .chain_update(count.to_be_bytes())
        .chain_update(root)
        .finalize()
        .into()
}

impl RoundProof {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        for sibling in &self.siblings {
            out.extend_from_slice(sibling);
        }
    }

    pub(super) fn message(&self, bundle: &Bundle) -> [u8; 32] {
        let leaf = bundle_signing_digest(&bundle.tx_id, bundle.lane, &bundle.symbols);
        ProofRef {
            count: self.count,
            index: self.index,
            siblings: &self.siblings,
        }
        .message(&bundle.tx_id, leaf)
    }

    pub(super) fn overhead(&self) -> usize {
        4 + 32 * self.siblings.len() - 64
    }
}

/// A finalized lane can fold its proof directly from the wire. Only a
/// caller requesting an owned Bundle needs a copy of the siblings.
pub(super) struct ProofRef<'a> {
    count: u16,
    index: u16,
    siblings: &'a [[u8; 32]],
}

impl<'a> ProofRef<'a> {
    pub(super) fn decode(raw: &'a [u8], at: &mut usize) -> Result<Self, BundleError> {
        let fields = raw.get(*at..*at + 4).ok_or(BundleError::Truncated)?;
        let count = u16::from_be_bytes([fields[0], fields[1]]);
        let index = u16::from_be_bytes([fields[2], fields[3]]);
        if count < 3 || index >= count {
            return Err(BundleError::InvalidRoundProof);
        }
        *at += 4;
        let end = *at + 32 * depth(count);
        let path = raw.get(*at..end).ok_or(BundleError::Truncated)?;
        *at = end;
        let siblings = path.as_chunks::<32>().0;
        Ok(Self {
            count,
            index,
            siblings,
        })
    }

    pub(super) fn into_owned(self) -> RoundProof {
        RoundProof {
            count: self.count,
            index: self.index,
            siblings: self.siblings.to_vec(),
        }
    }

    pub(super) fn message(&self, tx_id: &[u8; 32], mut hash: [u8; 32]) -> [u8; 32] {
        let mut index = self.index;
        for sibling in self.siblings {
            hash = if index & 1 == 0 {
                node(&hash, sibling)
            } else {
                node(sibling, &hash)
            };
            index >>= 1;
        }
        message(tx_id, self.count, &hash)
    }
}

/// Pad to a complete tree by repeating the final leaf. The signed count
/// excludes padding, so no padded position is a valid wire index.
pub(super) fn sign(sk: &SigningKey, tx_id: &[u8; 32], bundles: &mut [Bundle]) {
    let count = bundles.len() as u16;
    let size = 1usize << depth(count);
    let mut tree = vec![[0; 32]; size * 2];
    for (leaf, b) in tree[size..].iter_mut().zip(bundles.iter()) {
        *leaf = bundle_signing_digest(tx_id, b.lane, &b.symbols);
    }
    let last = tree[size + bundles.len() - 1];
    tree[size + bundles.len()..].fill(last);
    for i in (1..size).rev() {
        tree[i] = node(&tree[i * 2], &tree[i * 2 + 1]);
    }
    let sig = sk.sign(&message(tx_id, count, &tree[1])).to_bytes();
    for (i, b) in bundles.iter_mut().enumerate() {
        let mut pos = size + i;
        let mut siblings = Vec::with_capacity(depth(count));
        while pos > 1 {
            siblings.push(tree[pos ^ 1]);
            pos >>= 1;
        }
        b.header.header_sig = sig;
        b.auth = BundleAuth::Round(RoundProof {
            count,
            index: i as u16,
            siblings,
        });
    }
}
