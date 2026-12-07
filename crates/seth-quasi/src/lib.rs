//! A prototype of deterministic QUASI (Ioffe, Malkhi, Marsh,
//! Ranchal-Pedrosa, arXiv:2612.06526) for Seth's AppQCs: a committee
//! attests one 32-byte statement, each validator signing only the few
//! bytes of a Reed–Solomon codeword its stake assigns it, with one-time
//! hash-based keys under a Merkle root per epoch.
//!
//! It is safe only where every honest validator signs at most one
//! statement per context: an AppQC, or a CommitQC whose votes follow a
//! full-signature PrepareQC. Never prepare, lane or timeout votes.
//!
//! - [`gf256`], [`code`]: the field and the Reed–Solomon evaluation code.
//! - [`hash`]: SHAKE256 tweakable hashing in the style of FIPS 205.
//! - [`wots`]: base-256 Winternitz one-time signatures (the paper's QOTS).
//! - [`merkle`]: the per-epoch tree over a validator's one-time keys.
//! - [`layout`]: the stake-weighted assignment of codeword coordinates.
//! - [`committee`]: keys, shares and QCs.
//! - [`guard`]: the persisted record that keeps a one-time key one-time.
//! - [`stake`]: the stake distributions the benchmarks use.

pub mod code;
pub mod committee;
pub mod gf256;
pub mod guard;
pub mod hash;
pub mod layout;
pub mod merkle;
pub mod stake;
pub mod wots;

use std::fmt;

/// The length of the statement a committee attests.
pub const STATEMENT_LEN: usize = 32;

/// Which certificate a one-time key signs for. Each kind has its own
/// per-epoch tree, so an AppQC share can never be read as a commit share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    App = 1,
    Commit = 2,
}

#[derive(Debug)]
pub enum Error {
    /// The committee cannot be given a layout, and why.
    Layout(&'static str),
    /// The context lies past the last one-time key of the epoch.
    LeafOutOfRange {
        leaf: u32,
    },
    /// The one-time key of `leaf` already signed another statement.
    Reused {
        leaf: u32,
    },
    /// A share does not verify for the statement.
    BadShare {
        validator: u16,
    },
    UnknownSigner {
        validator: u16,
    },
    /// Signers must be listed once each, in increasing order.
    UnorderedSigners,
    ShortQuorum {
        weight: u64,
        quorum: u64,
    },
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Layout(why) => write!(f, "no layout: {why}"),
            Self::LeafOutOfRange { leaf } => write!(f, "leaf {leaf} is past the epoch's keys"),
            Self::Reused { leaf } => write!(f, "leaf {leaf} already signed another statement"),
            Self::BadShare { validator } => write!(f, "share of validator {validator} is invalid"),
            Self::UnknownSigner { validator } => write!(f, "validator {validator} is unknown"),
            Self::UnorderedSigners => write!(f, "signers are not in increasing order"),
            Self::ShortQuorum { weight, quorum } => {
                write!(f, "signers weigh {weight}, the quorum is {quorum}")
            }
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
