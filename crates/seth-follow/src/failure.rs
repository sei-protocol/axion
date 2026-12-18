//! Classifies follower exits so peer failures can retry without swallowing a
//! fatal execution error or an upgrade halt. No locks or disk writes here.

use std::io::{Error, ErrorKind};

use seth_gov::upgrade;

pub(super) fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

/// Why following stopped for good, as opposed to a peer failing.
#[derive(Debug)]
pub(super) enum Halt {
    Fatal(String),
    Peer(Error),
    /// The peer could not be connected to.
    Unreachable(Error),
    /// Road `block` needs an upgrade this binary has no handler for.
    Upgrade {
        plan: upgrade::Plan,
        block: u64,
    },
}

impl From<Error> for Halt {
    fn from(e: Error) -> Self {
        Halt::Peer(e)
    }
}
