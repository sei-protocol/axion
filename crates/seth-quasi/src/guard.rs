//! The persisted record of which statement each one-time key signed.
//!
//! A one-time key that signs two words leaks enough chain values to forge
//! a third, so a validator must never sign twice at one leaf, including
//! after a crash or restart. [`OneTimeLog::reserve`] appends the leaf and
//! statement and syncs the file before the signature exists; a crash
//! between the two leaves a reservation but no share, which is safe.
//!
//! The log protects one running node. Restoring it from a backup, or
//! running two nodes on one key, defeats it: an operator must rotate to
//! a fresh seed instead (see the write-up).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::committee::Statement;
use crate::{Error, STATEMENT_LEN};

const RECORD: usize = 4 + STATEMENT_LEN;

pub struct OneTimeLog {
    file: File,
    signed: HashMap<u32, Statement>,
}

impl OneTimeLog {
    /// Opens or creates the log at `path`, dropping a torn last record:
    /// its sync never finished, so its share was never released.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let whole = bytes.len() - bytes.len() % RECORD;
        if whole != bytes.len() {
            file.set_len(whole as u64)?;
            file.sync_data()?;
        }
        let signed = bytes[..whole]
            .as_chunks::<RECORD>()
            .0
            .iter()
            .map(|r| {
                let leaf = u32::from_be_bytes(r[..4].try_into().expect("4 bytes"));
                let statement = r[4..].try_into().expect("a statement");
                (leaf, statement)
            })
            .collect();
        Ok(Self { file, signed })
    }

    /// Records that `leaf` signs `statement`, durably, unless it already
    /// signed it. Fails if it signed another.
    pub fn reserve(&mut self, leaf: u32, statement: &Statement) -> Result<(), Error> {
        match self.signed.get(&leaf) {
            Some(signed) if signed == statement => Ok(()),
            Some(_) => Err(Error::Reused { leaf }),
            None => {
                let mut record = [0; RECORD];
                record[..4].copy_from_slice(&leaf.to_be_bytes());
                record[4..].copy_from_slice(statement);
                self.file.write_all(&record)?;
                self.file.sync_data()?;
                self.signed.insert(leaf, *statement);
                Ok(())
            }
        }
    }
}
