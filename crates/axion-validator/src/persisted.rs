//! The consensus state a validator persists before it sends a vote, so that
//! after a crash it neither votes twice in a view nor forgets the QCs that
//! justify the view it is in. The record is sei-tendermint's
//! `PersistedInner`, replaced whole on every change.

use std::io::{Error, ErrorKind, Result};
use std::path::Path;

use axion_p2p::autobahn::{
    FullTimeoutVote, PrepareQc, SignedCommitVote, SignedPrepareVote, TimeoutQc,
};
use axion_wal::Slot;
use prost::Message;

const NAME: &str = "inner";

/// This validator's votes in its current view and the QCs justifying it.
#[derive(Clone, PartialEq, Message)]
pub struct Inner {
    /// The road the current view is deciding.
    #[prost(uint64, optional, tag = "9")]
    pub index: Option<u64>,
    #[prost(message, optional, tag = "2")]
    pub prepare_qc: Option<PrepareQc>,
    #[prost(message, optional, tag = "3")]
    pub timeout_qc: Option<TimeoutQc>,
    #[prost(message, optional, tag = "10")]
    pub commit_vote: Option<SignedCommitVote>,
    #[prost(message, optional, tag = "11")]
    pub prepare_vote: Option<SignedPrepareVote>,
    #[prost(message, optional, tag = "6")]
    pub timeout_vote: Option<FullTimeoutVote>,
}

/// Where `Inner` is kept.
pub struct Persisted(Slot);

impl Persisted {
    /// Opens the record in `dir`, returning it and the last `Inner` stored.
    pub fn open(dir: &Path) -> Result<(Self, Option<Inner>)> {
        let (slot, record) = Slot::open(dir, NAME)?;
        let inner = record
            .map(|r| Inner::decode(r.as_slice()))
            .transpose()
            .map_err(|e| Error::new(ErrorKind::InvalidData, e))?;
        Ok((Persisted(slot), inner))
    }

    /// Stores `inner`, durably once this returns. Votes in it may be sent
    /// only after that.
    pub fn store(&mut self, inner: &Inner) -> Result<()> {
        self.0.write(&inner.encode_to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_p2p::autobahn::{CommitVote, PrepareVote};

    #[test]
    fn keeps_the_last_inner() {
        let dir = tempfile::tempdir().unwrap();
        let (mut p, none) = Persisted::open(dir.path()).unwrap();
        assert_eq!(none, None);
        let mut inner = Inner {
            index: Some(4),
            prepare_vote: Some(SignedPrepareVote {
                msg: Some(PrepareVote {
                    view_number: Some(2),
                    ..Default::default()
                }),
                sig: None,
            }),
            ..Default::default()
        };
        p.store(&inner).unwrap();
        inner.commit_vote = Some(SignedCommitVote {
            msg: Some(CommitVote::default()),
            sig: None,
        });
        p.store(&inner).unwrap();
        drop(p);
        assert_eq!(Persisted::open(dir.path()).unwrap().1, Some(inner));
    }
}
