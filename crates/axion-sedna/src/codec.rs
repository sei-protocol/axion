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
    for (block, factor) in msg.chunks(symbol_len).zip(coeffs) {
        // The omitted padding is zero and contributes nothing to the sum.
        gf256::add_scaled_row(&mut out[..block.len()], block, factor);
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
    if k_src <= MDS_SYMBOLS
        && symbols
            .iter()
            .all(|&(j, _)| (1..=MDS_SYMBOLS as u32).contains(&j))
    {
        // Distinct prefix rows are Vandermonde evaluations for both variants.
        // The generic solver always obtains its pivots from the first k here,
        // even with inconsistent surplus values. Still validate every row.
        let mut seen = [false; MDS_SYMBOLS + 1];
        for &(idx, sym) in symbols {
            if std::mem::replace(&mut seen[idx as usize], true) {
                return Err(CodecError::DuplicateSymbolIndex(idx));
            }
            if sym.len() != symbol_len {
                return Err(CodecError::SymbolLenMismatch {
                    expected: symbol_len,
                    actual: sym.len(),
                });
            }
        }
        let mut out = gf256::interpolate(&symbols[..k_src], symbol_len);
        out.truncate(msg_len);
        return Ok(out);
    }
    decode_linear(variant, msg_len, symbol_len, symbols, k_src)
}

fn decode_linear(
    variant: Variant,
    msg_len: usize,
    symbol_len: usize,
    symbols: &[(u32, &[u8])],
    k_src: usize,
) -> Result<Vec<u8>, CodecError> {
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
    fn prefix_interpolation_matches_elimination_in_input_order() {
        // An arbitrary permutation of 1..=255, with deliberately inconsistent
        // surplus values. Include the compact and original PQ transfer sizes.
        for (k, width) in [
            (1, 8),
            (2, 1),
            (3, 33),
            (3, 1195),
            (4, 1166),
            (9, 380),
            (14, 7763),
            (19, 5720),
            (20, 128),
            (54, 64),
            (70, 64),
            (255, 2),
        ] {
            let len = k * width - width / 2;
            let rows: Vec<_> = (0..(k + 5).min(MDS_SYMBOLS))
                .map(|i| {
                    let index = 1 + (149 * i + 97) % MDS_SYMBOLS;
                    let bytes: Vec<_> =
                        (0..width).map(|j| (i * i + 31 * j + i * j) as u8).collect();
                    (index as u32, bytes)
                })
                .collect();
            let mut symbols: Vec<_> = rows.iter().map(|(i, v)| (*i, v.as_slice())).collect();
            for _ in 0..2 {
                for variant in [Variant::Mds, Variant::Rateless] {
                    assert_eq!(
                        decode(variant, len, width, &symbols),
                        decode_linear(variant, len, width, &symbols, k)
                    );
                }
                symbols.reverse();
            }
        }
    }

    #[test]
    fn surplus_validation_matches_elimination() {
        let good = &[1, 2][..];
        let short = &[3][..];
        for tail in [
            (2, good),
            (2, short),
            (3, short),
            (0, good),
            (256, good),
            (256, short),
        ] {
            let symbols = [(2, good), (1, good), tail];
            for variant in [Variant::Mds, Variant::Rateless] {
                assert_eq!(
                    decode(variant, 4, 2, &symbols),
                    decode_linear(variant, 4, 2, &symbols, 2)
                );
            }
        }
    }

    #[test]
    #[ignore = "isolated solver comparison, run in release mode"]
    fn compare_prefix_solvers() {
        use std::{hint::black_box, time::Instant};

        for (len, width, count) in [
            (2525, 884, 4),
            (3414, 1195, 4),
            (4440, 1166, 5),
            (3414, 64, 73),
            (4440, 64, 89),
            (3415, 380, 21),
            (108_678, 7763, 27),
            (108_678, 5720, 32),
        ] {
            let variant = Variant::Rateless;
            let k = source_blocks(variant, len, width).unwrap();
            let msg: Vec<_> = (0..len).map(|i| (31 * i + 7) as u8).collect();
            let rows: Vec<_> = (1..=count)
                .map(|idx| (idx, encode_symbol(variant, &msg, width, idx).unwrap()))
                .collect();
            let symbols: Vec<_> = rows.iter().map(|(i, v)| (*i, v.as_slice())).collect();
            let repeats = if k > 4 { 100 } else { 5_000 };
            for name in ["elimination", "interpolation"] {
                let run = || {
                    if name == "elimination" {
                        decode_linear(variant, len, width, &symbols, k).unwrap()
                    } else {
                        decode(variant, len, width, &symbols).unwrap()
                    }
                };
                assert_eq!(run(), msg);
                let start = Instant::now();
                for _ in 0..repeats {
                    black_box(run());
                }
                println!("{name} k={k} width={width} {:?}", start.elapsed() / repeats);
            }
        }
    }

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
