//! Epoch keys, shares and QCs.
//!
//! Each validator holds, per certificate kind and epoch, a tree of one-time
//! keys, one per context (an AppQC's road). The tree's root and the
//! validator's public seed are its epoch public key, published to the
//! committee before the epoch starts. A share is the one-time signature on
//! the validator's word plus the leaf's authentication path; a QC is the
//! shares of a quorum.

use rayon::prelude::*;

use crate::guard::OneTimeLog;
use crate::hash::{shake, Address};
use crate::layout::Layout;
use crate::merkle::{root_from_path, Tree};
use crate::{wots, Error, Kind, STATEMENT_LEN};

pub type Statement = [u8; STATEMENT_LEN];

/// The statement for `payload` at a context. Binding the kind, epoch and
/// leaf in means a share can only ever count for its own context.
pub fn statement(kind: Kind, epoch: u64, leaf: u32, payload: &[u8]) -> Statement {
    shake(&[
        b"seth-quasi/v0/statement",
        &(kind as u32).to_be_bytes(),
        &epoch.to_be_bytes(),
        &leaf.to_be_bytes(),
        payload,
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochPublic<const N: usize> {
    pub public_seed: [u8; N],
    pub root: [u8; N],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share<const N: usize> {
    pub chains: Vec<[u8; N]>,
    pub path: Vec<[u8; N]>,
}

impl<const N: usize> Share<N> {
    pub fn wire_len(&self) -> usize {
        (self.chains.len() + self.path.len()) * N
    }
}

/// The shares of a quorum, by increasing validator index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qc<const N: usize> {
    pub shares: Vec<(u16, Share<N>)>,
}

impl<const N: usize> Qc<N> {
    /// The encoded length: a 2-byte validator index and the share's hashes
    /// for each signer.
    pub fn wire_len(&self) -> usize {
        self.shares.iter().map(|(_, s)| 2 + s.wire_len()).sum()
    }
}

/// One kind's committee for an epoch, as every validator sees it.
pub struct Committee<const N: usize> {
    kind: Kind,
    epoch: u64,
    height: u32,
    layout: Layout,
    keys: Vec<EpochPublic<N>>,
}

impl<const N: usize> Committee<N> {
    pub fn new(
        kind: Kind,
        epoch: u64,
        height: u32,
        layout: Layout,
        keys: Vec<EpochPublic<N>>,
    ) -> Result<Self, Error> {
        if keys.len() != layout.validators() {
            return Err(Error::Layout("an epoch key per validator"));
        }
        if height >= 32 {
            return Err(Error::Layout("leaves are 32-bit"));
        }
        Ok(Self {
            kind,
            epoch,
            height,
            layout,
            keys,
        })
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    fn address(&self) -> Address {
        Address::new(self.kind, self.epoch)
    }

    pub fn verify_share(
        &self,
        validator: u16,
        leaf: u32,
        statement: &Statement,
        share: &Share<N>,
    ) -> Result<(), Error> {
        let bad = || Error::BadShare { validator };
        let key = self
            .keys
            .get(usize::from(validator))
            .ok_or(Error::UnknownSigner { validator })?;
        if leaf >> self.height != 0 {
            return Err(Error::LeafOutOfRange { leaf });
        }
        if share.path.len() != self.height as usize {
            return Err(bad());
        }
        let word = self.layout.word(usize::from(validator), statement);
        let address = self.address();
        let node = wots::leaf_from_signature(
            &key.public_seed,
            address.with_leaf(leaf),
            &word,
            &share.chains,
        )
        .ok_or_else(bad)?;
        let root = root_from_path(&key.public_seed, address, leaf as usize, node, &share.path);
        if root == key.root {
            Ok(())
        } else {
            Err(bad())
        }
    }

    /// Checks the signers are distinct, in order and weigh a quorum, then
    /// every share, in parallel on the current rayon pool.
    pub fn verify(&self, leaf: u32, statement: &Statement, qc: &Qc<N>) -> Result<(), Error> {
        if !qc.shares.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(Error::UnorderedSigners);
        }
        let mut weight = 0u64;
        for &(validator, _) in &qc.shares {
            if usize::from(validator) >= self.layout.validators() {
                return Err(Error::UnknownSigner { validator });
            }
            weight += self.layout.weight(usize::from(validator));
        }
        let quorum = self.layout.quorum();
        if weight < quorum {
            return Err(Error::ShortQuorum { weight, quorum });
        }
        qc.shares.par_iter().try_for_each(|(validator, share)| {
            self.verify_share(*validator, leaf, statement, share)
        })
    }

    /// The QC of the valid shares among `shares`, keeping the first share
    /// of each validator.
    pub fn aggregate(
        &self,
        leaf: u32,
        statement: &Statement,
        mut shares: Vec<(u16, Share<N>)>,
    ) -> Result<Qc<N>, Error> {
        shares.sort_by_key(|(validator, _)| *validator);
        shares.dedup_by_key(|(validator, _)| *validator);
        shares.retain(|(validator, share)| {
            self.verify_share(*validator, leaf, statement, share)
                .is_ok()
        });
        let weight = shares
            .iter()
            .map(|&(v, _)| self.layout.weight(usize::from(v)))
            .sum();
        let quorum = self.layout.quorum();
        if weight < quorum {
            return Err(Error::ShortQuorum { weight, quorum });
        }
        Ok(Qc { shares })
    }
}

/// A validator's one-time keys of one kind for one epoch.
#[derive(Clone)]
pub struct EpochKey<const N: usize> {
    validator: u16,
    secret_seed: [u8; N],
    public_seed: [u8; N],
    address: Address,
    tree: Tree<N>,
}

impl<const N: usize> EpochKey<N> {
    /// The `2^height` one-time keys `seed` derives for the epoch, their
    /// leaves computed on the current rayon pool.
    pub fn generate(
        seed: &[u8; 32],
        kind: Kind,
        epoch: u64,
        height: u32,
        validator: u16,
        layout: &Layout,
    ) -> Self {
        let derive = |label: &[u8]| {
            shake(&[
                b"seth-quasi/v0/key",
                label,
                &(kind as u32).to_be_bytes(),
                &epoch.to_be_bytes(),
                seed,
            ])
        };
        let secret_seed = derive(b"secret");
        let public_seed = derive(b"public");
        let address = Address::new(kind, epoch);
        let word_len = layout.word_len(usize::from(validator));
        let leaves = (0..1u32 << height)
            .into_par_iter()
            .map(|leaf| {
                wots::leaf(
                    &secret_seed,
                    &public_seed,
                    address.with_leaf(leaf),
                    word_len,
                )
            })
            .collect();
        Self {
            validator,
            secret_seed,
            public_seed,
            address,
            tree: Tree::new(leaves, &public_seed, address),
        }
    }

    pub fn public(&self) -> EpochPublic<N> {
        EpochPublic {
            public_seed: self.public_seed,
            root: self.tree.root(),
        }
    }

    /// Signs `statement` with the one-time key of `leaf`, after recording it
    /// in `log` so the key can never sign another statement.
    pub fn sign(
        &self,
        log: &mut OneTimeLog,
        committee: &Committee<N>,
        leaf: u32,
        statement: &Statement,
    ) -> Result<Share<N>, Error> {
        log.reserve(leaf, statement)?;
        self.sign_unlogged(committee, leaf, statement)
    }

    /// The same one-time keys signing as `validator`, for benchmarks that
    /// share one tree among simulated validators.
    #[doc(hidden)]
    pub fn impersonate(mut self, validator: u16) -> Self {
        self.validator = validator;
        self
    }

    /// [`Self::sign`] without the log, for benchmarks and for building
    /// forgeries in tests. Signing two statements at one leaf leaks the key.
    #[doc(hidden)]
    pub fn sign_unlogged(
        &self,
        committee: &Committee<N>,
        leaf: u32,
        statement: &Statement,
    ) -> Result<Share<N>, Error> {
        if leaf as usize >= self.tree.leaves() {
            return Err(Error::LeafOutOfRange { leaf });
        }
        let word = committee
            .layout
            .word(usize::from(self.validator), statement);
        Ok(Share {
            chains: wots::sign(
                &self.secret_seed,
                &self.public_seed,
                self.address.with_leaf(leaf),
                &word,
            ),
            path: self.tree.path(leaf as usize),
        })
    }
}
