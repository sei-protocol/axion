//! The binary Merkle tree over one validator's one-time keys of an epoch.
//! Its root, with the validator's public seed, is the validator's epoch
//! public key; a share carries its leaf's authentication path.

use crate::hash::{tweak, Address, Use};

fn node<const N: usize>(
    public_seed: &[u8; N],
    address: Address,
    height: u32,
    index: usize,
    left: &[u8; N],
    right: &[u8; N],
) -> [u8; N] {
    let index = u32::try_from(index).expect("a tree has under 2^32 nodes a level");
    tweak(
        public_seed,
        &address.with(Use::Tree, height, index),
        &[left, right],
    )
}

#[derive(Clone)]
pub struct Tree<const N: usize> {
    /// Every level of the tree, the leaves first and the root last.
    levels: Vec<Vec<[u8; N]>>,
}

impl<const N: usize> Tree<N> {
    /// # Panics
    ///
    /// When the number of leaves is not a power of two.
    pub fn new(leaves: Vec<[u8; N]>, public_seed: &[u8; N], address: Address) -> Self {
        assert!(leaves.len().is_power_of_two(), "a tree is complete");
        let mut levels = vec![leaves];
        while let Some(below) = levels.last().filter(|l| l.len() > 1) {
            let height = levels.len() as u32;
            let level = below
                .as_chunks::<2>()
                .0
                .iter()
                .enumerate()
                .map(|(i, [left, right])| node(public_seed, address, height, i, left, right))
                .collect();
            levels.push(level);
        }
        Self { levels }
    }

    pub fn root(&self) -> [u8; N] {
        self.levels[self.levels.len() - 1][0]
    }

    pub fn height(&self) -> u32 {
        self.levels.len() as u32 - 1
    }

    pub fn leaves(&self) -> usize {
        self.levels[0].len()
    }

    /// The siblings of `leaf` and of each of its ancestors below the root.
    pub fn path(&self, leaf: usize) -> Vec<[u8; N]> {
        self.levels[..self.levels.len() - 1]
            .iter()
            .enumerate()
            .map(|(h, level)| level[(leaf >> h) ^ 1])
            .collect()
    }
}

/// The root that `path` leads to from `node` at `leaf`.
pub fn root_from_path<const N: usize>(
    public_seed: &[u8; N],
    address: Address,
    leaf: usize,
    node_: [u8; N],
    path: &[[u8; N]],
) -> [u8; N] {
    path.iter()
        .zip(1u32..)
        .fold(node_, |acc, (sibling, height)| {
            let index = leaf >> (height - 1);
            let (left, right) = if index & 1 == 0 {
                (&acc, sibling)
            } else {
                (sibling, &acc)
            };
            node(public_seed, address, height, index >> 1, left, right)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn every_path_leads_to_the_root_from_its_leaf_only() {
        let seed = [3u8; 24];
        let address = Address::new(Kind::App, 0);
        let leaves: Vec<[u8; 24]> = (0..16u8).map(|i| [i; 24]).collect();
        let tree = Tree::new(leaves.clone(), &seed, address);
        assert_eq!(tree.height(), 4);
        for (i, leaf) in leaves.iter().enumerate() {
            let path = tree.path(i);
            assert_eq!(root_from_path(&seed, address, i, *leaf, &path), tree.root());
            assert_ne!(
                root_from_path(&seed, address, i ^ 1, *leaf, &path),
                tree.root()
            );
        }
    }
}
