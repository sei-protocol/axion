//! Logical EVM writes borrowed from the pending physical rows. Only the
//! choice of account fields needs extra information from the engine diff.

use axion_state_layout::flat::{self, Kind};
use axion_state_layout::{
    BALANCE_PREFIX, CODE_HASH_PREFIX, CODE_PREFIX, NONCE_PREFIX, STORAGE_PREFIX,
};

use crate::{FlatStateError, Pending, SharedChange, View};

#[derive(Debug, Clone, Copy)]
pub(super) struct Fields {
    pub balance: bool,
    pub nonce: bool,
    pub code_hash: bool,
}

/// Physical changes and the account fields written by the engine. A missing
/// account can have a synthetic balance, so comparing the stored rows alone
/// cannot recover which fields were written.
#[derive(Debug)]
pub struct StagedEvm {
    pub(super) pending: Pending,
    pub(super) slots: usize,
    pub(super) codes: usize,
    pub(super) fields: Vec<Fields>,
}

impl StagedEvm {
    pub fn pending(&self) -> &Pending {
        &self.pending
    }

    pub fn into_pending(self) -> Pending {
        self.pending
    }

    /// Add other stores without disturbing the correspondence between the
    /// logical writes and physical EVM rows.
    pub fn stage_onto(
        mut self,
        view: View<'_>,
        height: u64,
        stores: &[(&str, &[flat::Write])],
    ) -> Result<Self, FlatStateError> {
        if stores
            .iter()
            .any(|(store, _)| *store == "evm" || store.starts_with("evm/"))
        {
            return Err(FlatStateError::Internal(
                "cannot extend the staged EVM diff with EVM writes".into(),
            ));
        }
        self.pending = view.stage_onto(self.pending, height, stores)?;
        Ok(self)
    }

    pub fn writes(&self) -> EvmWrites<'_> {
        // The epoch registry can precede the EVM rows. The cursor and
        // Sedna stores follow them. No other store can interleave them.
        let rows = self.pending.shared_changes();
        let first = rows.partition_point(|(key, _, _)| key.as_ref() < b"evm/".as_slice());
        let (slots, tail) = rows[first..].split_at(self.slots);
        let (codes, tail) = tail.split_at(self.codes);
        EvmWrites {
            slots,
            codes,
            accounts: &tail[..self.fields.len()],
            fields: &self.fields,
        }
    }
}

/// A projection of EVM changes onto the logical store. No keys or values
/// have to be copied to read or hash this view.
#[derive(Clone, Copy)]
pub struct EvmWrites<'a> {
    slots: &'a [SharedChange],
    codes: &'a [SharedChange],
    accounts: &'a [SharedChange],
    fields: &'a [Fields],
}

impl<'a> EvmWrites<'a> {
    /// Number of candidate rows for a field, including accounts on which
    /// the field is unchanged.
    pub fn candidate_count(self, kind: Kind) -> usize {
        match kind {
            Kind::Storage => self.slots.len(),
            Kind::Code => self.codes.len(),
            Kind::CodeHash | Kind::Nonce | Kind::Balance => self.accounts.len(),
            Kind::Misc => 0,
        }
    }

    /// Logical key without its kind byte, and value or deletion. Unchanged
    /// fields and out-of-range indices return no write.
    pub fn get(self, kind: Kind, index: usize) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        let row = match kind {
            Kind::Storage => self.slots.get(index)?,
            Kind::Code => self.codes.get(index)?,
            Kind::CodeHash | Kind::Nonce | Kind::Balance => self.accounts.get(index)?,
            Kind::Misc => return None,
        };
        // Skip "evm/" and the physical kind, and the 9-byte value header.
        let key = &row.0[5..];
        let body = row.2.as_deref().map(|(_, v)| &v[9..]);
        let value = match kind {
            Kind::Storage | Kind::Code => body,
            Kind::Balance if self.fields[index].balance => {
                body.map(|v| &v[..32]).filter(|v| *v != [0; 32])
            }
            Kind::Nonce if self.fields[index].nonce => {
                body.map(|v| &v[32..40]).filter(|v| *v != [0; 8])
            }
            Kind::CodeHash if self.fields[index].code_hash => body.and_then(|v| v.get(40..72)),
            _ => return None,
        };
        Some((key, value))
    }

    /// Expand only for callers that require owned writes, in canonical order.
    pub fn to_vec(self) -> Vec<flat::Write> {
        let mut writes =
            Vec::with_capacity(self.slots.len() + self.codes.len() + self.accounts.len());
        for (kind, prefix) in [
            (Kind::Storage, STORAGE_PREFIX),
            (Kind::Code, CODE_PREFIX),
            (Kind::CodeHash, CODE_HASH_PREFIX),
            (Kind::Nonce, NONCE_PREFIX),
            (Kind::Balance, BALANCE_PREFIX),
        ] {
            for i in 0..self.candidate_count(kind) {
                if let Some((suffix, value)) = self.get(kind, i) {
                    let mut key = Vec::with_capacity(1 + suffix.len());
                    key.push(prefix);
                    key.extend_from_slice(suffix);
                    writes.push(flat::Write {
                        key,
                        value: value.map(<[u8]>::to_vec),
                    });
                }
            }
        }
        writes
    }
}
