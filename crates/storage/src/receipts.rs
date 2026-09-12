//! The receipt table (`specs/encoding/README.md`, "Receipt records").
//!
//! A receipt value is `0x01 || block_number(8) || tx_offset(4) || tx_length(4) || Receipt`; any
//! other leading byte marks a legacy bare protobuf body. The retention floor `m:earliest` lives in
//! a separate metadata database and can move while the table is open.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use prost::Message;
use seth_codec::proto::receipt::Receipt;

use crate::engine::litt::LittTable;
use crate::engine::pebble::PebbleDb;
use crate::layout::ReceiptDirs;
use crate::{Error, KvReader, Result};

const RECEIPT_DATA_V1: u8 = 1;
/// Metadata key holding the retention floor.
const EARLIEST_VERSION_KEY: &[u8] = b"m:earliest";
const V1_HEADER_LEN: usize = 1 + 8 + 4 + 4;
/// How long a cached retention floor is trusted before the metadata database is re-read.
const FLOOR_TTL: Duration = Duration::from_secs(1);

/// Decodes a stored receipt value into its protobuf record.
pub fn decode_receipt_value(raw: &[u8]) -> Result<Receipt> {
    let body = match raw.first() {
        None => {
            return Err(Error::Corrupt {
                what: "receipt value",
                detail: "empty".into(),
            })
        }
        Some(&RECEIPT_DATA_V1) => {
            if raw.len() < V1_HEADER_LEN {
                return Err(Error::Corrupt {
                    what: "receipt value",
                    detail: format!("v1 header truncated: {} bytes", raw.len()),
                });
            }
            &raw[V1_HEADER_LEN..]
        }
        Some(_) => raw,
    };
    Receipt::decode(body).map_err(|e| Error::Corrupt {
        what: "receipt protobuf",
        detail: e.to_string(),
    })
}

/// Read-only receipt lookups by transaction hash.
pub struct ReceiptTable {
    table: LittTable,
    index_dir: PathBuf,
    /// Receipts below this block are not available even when their bytes are still present.
    /// A read-only handle is a point-in-time view, so the database is reopened to refresh it.
    floor: Mutex<(Instant, u64)>,
}

fn read_floor(index_dir: &Path) -> Result<u64> {
    let index = PebbleDb::open(index_dir, true)?;
    match index.get(EARLIEST_VERSION_KEY)? {
        None => Ok(0),
        Some(v) => Ok(u64::from_be_bytes(v.as_slice().try_into().map_err(
            |_| Error::Corrupt {
                what: "receipt index m:earliest",
                detail: format!("{} bytes", v.len()),
            },
        )?)),
    }
}

impl ReceiptTable {
    /// Opens the receipt table and its metadata database.
    pub fn open(dirs: &ReceiptDirs) -> Result<Self> {
        let table = LittTable::open(&dirs.table)?;
        let index_dir = dirs.metadata.clone();
        let floor = read_floor(&index_dir)?;
        Ok(Self {
            table,
            index_dir,
            floor: Mutex::new((Instant::now(), floor)),
        })
    }

    /// The retention floor: receipts in blocks below it read as unknown.
    pub fn retention_floor(&self) -> Result<u64> {
        let mut cached = self.floor.lock().unwrap();
        if cached.0.elapsed() >= FLOOR_TTL {
            *cached = (Instant::now(), read_floor(&self.index_dir)?);
        }
        Ok(cached.1)
    }

    /// The receipt for `tx_hash`, or `None` when unknown or below the retention floor.
    pub fn get(&self, tx_hash: &[u8; 32]) -> Result<Option<Receipt>> {
        let Some(raw) = self.table.get(tx_hash)? else {
            return Ok(None);
        };
        let r = decode_receipt_value(&raw)?;
        let floor = self.retention_floor()?;
        if floor > 0 && r.block_number < floor {
            return Ok(None);
        }
        Ok(Some(r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_v1_and_legacy_values() {
        let r = Receipt {
            block_number: 9,
            gas_used: 21000,
            status: 1,
            ..Default::default()
        };
        let body = r.encode_to_vec();
        let mut v1 = vec![RECEIPT_DATA_V1];
        v1.extend_from_slice(&9u64.to_be_bytes());
        v1.extend_from_slice(&0u32.to_be_bytes());
        v1.extend_from_slice(&(body.len() as u32).to_be_bytes());
        v1.extend_from_slice(&body);
        assert_eq!(decode_receipt_value(&v1).unwrap(), r);
        assert_eq!(decode_receipt_value(&body).unwrap(), r);
        assert!(decode_receipt_value(&[]).is_err());
    }
}
