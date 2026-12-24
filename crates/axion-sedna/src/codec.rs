//! Rateless (Reed–Solomon prefix and GF(256) random linear repairs) and
//! fixed-rate MDS encoders behind one deterministic symbol interface (paper §3).

use std::collections::HashSet;
use std::fmt;

use sha2::{Digest, Sha256};

use crate::gf256;

/// Upper bound on source blocks per message, including commitment randomness.
pub const MAX_SOURCE_BLOCKS: usize = 512;

/// Distinct nonzero evaluation points available to a GF(256) Vandermonde code.
pub(crate) const MDS_SYMBOLS: usize = u8::MAX as usize;

/// Coding variant carried in a Sedna preimage header (`H_pre`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Variant {
    /// For up to 255 source blocks, the first 255 rows form an MDS code.
    /// Further rows and larger source sets use deterministic linear repairs.
    Rateless = 0,
    /// Baseline fixed-rate MDS variant (`Π_mds`): Vandermonde Reed–Solomon over
    /// GF(256) for `1..=255` symbols (`δ_code = 0`).
    Mds = 1,
}

impl Variant {
    pub fn from_byte(b: u8) -> Result<Self, CodecError> {
        match b {
            0 => Ok(Self::Rateless),
            1 => Ok(Self::Mds),
            _ => Err(CodecError::InvalidVariant(b)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    InvalidVariant(u8),
    EmptyMessage,
    InvalidSymbolLen,
    TooManySourceBlocks(usize),
    InvalidSymbolIndex(u32),
    DuplicateSymbolIndex(u32),
    SymbolLenMismatch {
        expected: usize,
        actual: usize,
    },
    /// Fewer than `k_src` linearly independent symbols (the paper's `δ_code`
    /// residual failure; the accumulator retries when more symbols finalize).
    Underdetermined,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVariant(b) => write!(f, "unknown Sedna coding variant {b:#x}"),
            Self::EmptyMessage => write!(f, "message is empty"),
            Self::InvalidSymbolLen => write!(f, "symbol length must be nonzero"),
            Self::TooManySourceBlocks(k) => {
                write!(
                    f,
                    "source block count {k} exceeds limit {MAX_SOURCE_BLOCKS}"
                )
            }
            Self::InvalidSymbolIndex(j) => write!(f, "invalid symbol index {j}"),
            Self::DuplicateSymbolIndex(j) => write!(f, "duplicate symbol index {j}"),
            Self::SymbolLenMismatch { expected, actual } => {
                write!(
                    f,
                    "symbol length {actual} does not match expected {expected}"
                )
            }
            Self::Underdetermined => write!(f, "symbol matrix is underdetermined"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Number of source blocks `k_src = ceil(msg_len / symbol_len)`.
pub fn source_blocks(
    variant: Variant,
    msg_len: usize,
    symbol_len: usize,
) -> Result<usize, CodecError> {
    if msg_len == 0 {
        return Err(CodecError::EmptyMessage);
    }
    if symbol_len == 0 {
        return Err(CodecError::InvalidSymbolLen);
    }
    let k = msg_len.div_ceil(symbol_len);
    let cap = match variant {
        Variant::Rateless => MAX_SOURCE_BLOCKS,
        Variant::Mds => MDS_SYMBOLS,
    };
    if k > cap {
        return Err(CodecError::TooManySourceBlocks(k));
    }
    Ok(k)
}

/// Deterministic coefficient row for symbol index `j >= 1`.
fn coeff_row(variant: Variant, k_src: usize, index: u32) -> Result<Vec<u8>, CodecError> {
    if index == 0 {
        return Err(CodecError::InvalidSymbolIndex(0));
    }
    // Any k_src rows of the prefix have a nonzero Vandermonde determinant.
    // The planner relies on this property, never on a random-matrix estimate.
    if k_src <= MDS_SYMBOLS && index <= MDS_SYMBOLS as u32 {
        let x = index as u8;
        let mut row = Vec::with_capacity(k_src);
        let mut power = 1u8;
        for _ in 0..k_src {
            row.push(power);
            power = gf256::mul(power, x);
        }
        return Ok(row);
    }
    match variant {
        Variant::Rateless => {
            let mut row = Vec::with_capacity(k_src);
            let mut ctr: u32 = 0;
            while row.len() < k_src {
                let mut h = Sha256::new();
                h.update(b"sedna/v1/rlnc");
                h.update((k_src as u32).to_be_bytes());
                h.update(index.to_be_bytes());
                h.update(ctr.to_be_bytes());
                let digest = h.finalize();
                let take = (k_src - row.len()).min(digest.len());
                row.extend_from_slice(&digest[..take]);
                ctr += 1;
            }
            Ok(row)
        }
        Variant::Mds => Err(CodecError::InvalidSymbolIndex(index)),
    }
}

/// Computes `y_j = R_j(msg)` deterministically for symbol index `index >= 1`.
pub fn encode_symbol(
    variant: Variant,
    msg: &[u8],
    symbol_len: usize,
    index: u32,
) -> Result<Vec<u8>, CodecError> {
    let k_src = source_blocks(variant, msg.len(), symbol_len)?;
    let coeffs = coeff_row(variant, k_src, index)?;
    let mut out = vec![0u8; symbol_len];
    let mut padded_tail = Vec::new();
    for (block_idx, &c) in coeffs.iter().enumerate() {
        if c == 0 {
            continue;
        }
        let start = block_idx * symbol_len;
        let end = (start + symbol_len).min(msg.len());
        let slice = if end - start == symbol_len {
            &msg[start..end]
        } else {
            padded_tail.clear();
            padded_tail.extend_from_slice(&msg[start..end]);
            padded_tail.resize(symbol_len, 0);
            &padded_tail
        };
        gf256::add_scaled_row(&mut out, slice, c);
    }
    Ok(out)
}

/// Reconstructs `msg` (of length `msg_len`) from distinct `(index, symbol)` pairs.
pub fn decode(
    variant: Variant,
    msg_len: usize,
    symbol_len: usize,
    symbols: &[(u32, &[u8])],
) -> Result<Vec<u8>, CodecError> {
    let k_src = source_blocks(variant, msg_len, symbol_len)?;
    if symbols.len() < k_src {
        return Err(CodecError::Underdetermined);
    }
    let mut seen = HashSet::with_capacity(symbols.len());
    let mut a = Vec::with_capacity(symbols.len());
    let mut b = Vec::with_capacity(symbols.len());
    for &(idx, sym) in symbols {
        if !seen.insert(idx) {
            return Err(CodecError::DuplicateSymbolIndex(idx));
        }
        if sym.len() != symbol_len {
            return Err(CodecError::SymbolLenMismatch {
                expected: symbol_len,
                actual: sym.len(),
            });
        }
        a.push(coeff_row(variant, k_src, idx)?);
        b.push(sym.to_vec());
    }

    let blocks = gf256::solve(a, b, k_src)?;
    let mut out = Vec::with_capacity(k_src * symbol_len);
    for block in blocks {
        out.extend_from_slice(&block);
    }
    out.truncate(msg_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rateless_round_trip_with_extra_symbols() {
        let msg: Vec<u8> = (0..1000).map(|i| (i * 37 % 251) as u8).collect();
        let sym_len = 64;
        // k_src = 16; generate 20 symbols and decode from an arbitrary subset of 18.
        let syms: Vec<(u32, Vec<u8>)> = (247..=266)
            .map(|j| {
                (
                    j,
                    encode_symbol(Variant::Rateless, &msg, sym_len, j).unwrap(),
                )
            })
            .collect();
        let subset: Vec<(u32, &[u8])> = syms[2..20]
            .iter()
            .map(|(j, s)| (*j, s.as_slice()))
            .collect();
        let decoded = decode(Variant::Rateless, msg.len(), sym_len, &subset).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn mds_round_trip_exact_threshold() {
        let msg: Vec<u8> = (0..700).map(|i| (i * 19 % 253) as u8).collect();
        let sym_len = 128;
        // k_src = 6; decode from any 6 distinct symbols.
        let syms: Vec<(u32, Vec<u8>)> = (1..=12)
            .map(|j| (j, encode_symbol(Variant::Mds, &msg, sym_len, j).unwrap()))
            .collect();
        let subset: Vec<(u32, &[u8])> = syms
            .iter()
            .step_by(2)
            .map(|(j, s)| (*j, s.as_slice()))
            .collect();
        assert_eq!(subset.len(), 6);
        let decoded = decode(Variant::Mds, msg.len(), sym_len, &subset).unwrap();
        assert_eq!(decoded, msg);
    }
}
