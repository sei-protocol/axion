//! Maps a node data directory onto the tables this crate reads.
//!
//! The specification defines the records, not where a node keeps them. This module encodes the
//! directory layout of the reference node so that the rest of the crate can stay layout-neutral;
//! every path can be overridden individually.

use std::path::{Path, PathBuf};

use crate::Result;

/// Directories of the receipt table and its metadata database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptDirs {
    pub table: PathBuf,
    pub metadata: PathBuf,
}

/// Resolved locations of every table under one data directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDirs {
    /// Directory holding the `account/ code/ storage/ misc/` state tables.
    pub state: PathBuf,
    pub receipts: ReceiptDirs,
    /// Directory holding the block table.
    pub blocks: PathBuf,
}

impl DataDirs {
    /// Resolves the reference node layout under `root`, following its `current` state link.
    pub fn from_reference_root(root: &Path) -> Result<Self> {
        let state_root = root.join("data/state_commit/flatkv");
        let receipts = root.join("data/ledger/receipt/littidx");
        Ok(Self {
            state: current_state_dir(&state_root)?,
            receipts: ReceiptDirs {
                table: receipts.join("littdb/receipts"),
                metadata: receipts.join("log-index"),
            },
            blocks: root.join("blockdb/blocks"),
        })
    }
}

/// Resolves the directory a state root's `current` link points at.
pub fn current_state_dir(state_root: &Path) -> Result<PathBuf> {
    let target = std::fs::read_link(state_root.join("current"))?;
    Ok(if target.is_absolute() {
        target
    } else {
        state_root.join(target)
    })
}

/// Parses the height out of a `snapshot-NNNN…` directory name.
pub fn snapshot_dir_height(dir: &Path) -> Option<u64> {
    dir.file_name()?
        .to_str()?
        .strip_prefix("snapshot-")?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_dir_name_height() {
        assert_eq!(
            snapshot_dir_height(Path::new("/x/snapshot-00000000000000010000")),
            Some(10000)
        );
        assert_eq!(snapshot_dir_height(Path::new("/x/working")), None);
    }
}
