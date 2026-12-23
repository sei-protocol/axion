//! Bounded raw / Zstandard transport encoding for state-sync objects
//! (chapter 04 §4.6).

use std::io::{Cursor, Read, Write};

use crate::{Error, Step, MAX_CHUNK, MAX_MANIFEST};

/// Zstandard frame magic bytes (RFC 8878 §3.1.1).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Maximum compressed wire length for an object of uncompressed bound `n`:
/// `n + floor(n / 256) + 64` (chapter 04 §4.6).
pub const fn max_compressed_len(n: usize) -> usize {
    n.saturating_add(n / 256).saturating_add(64)
}

/// Compresses `raw` into a single Zstandard frame with no dictionary and
/// window size `<= max_window`.
pub fn encode_object(raw: &[u8], level: i32, max_window: usize) -> Result<Vec<u8>, Error> {
    if max_window < 1024 {
        return Err(Error::new(Step::Transport, "max_window below 1024 bytes"));
    }
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), level)
        .map_err(|e| Error::new(Step::Transport, format!("zstd encoder init: {e}")))?;
    enc.window_log(max_window.ilog2())
        .map_err(|e| Error::new(Step::Transport, format!("zstd window_log: {e}")))?;
    enc.include_checksum(false)
        .map_err(|e| Error::new(Step::Transport, format!("zstd checksum: {e}")))?;
    enc.set_pledged_src_size(Some(raw.len() as u64))
        .map_err(|e| Error::new(Step::Transport, format!("zstd src size: {e}")))?;
    enc.write_all(raw)
        .map_err(|e| Error::new(Step::Transport, format!("zstd write: {e}")))?;
    let out = enc
        .finish()
        .map_err(|e| Error::new(Step::Transport, format!("zstd finish: {e}")))?;
    let limit = max_compressed_len(raw.len());
    if out.len() > limit {
        // Uncompressible input may still be sent raw per §4.6.
        return Ok(raw.to_vec());
    }
    Ok(out)
}

/// Encodes a chunk with `MAX_CHUNK` window bound.
pub fn encode_chunk(raw: &[u8], level: i32) -> Result<Vec<u8>, Error> {
    if raw.len() > MAX_CHUNK {
        return Err(Error::new(Step::Transport, "chunk exceeds MAX_CHUNK"));
    }
    encode_object(raw, level, MAX_CHUNK)
}

/// Encodes a manifest with `MAX_MANIFEST` window bound.
pub fn encode_manifest(raw: &[u8], level: i32) -> Result<Vec<u8>, Error> {
    if raw.len() > MAX_MANIFEST {
        return Err(Error::new(Step::Transport, "manifest exceeds MAX_MANIFEST"));
    }
    encode_object(raw, level, MAX_MANIFEST)
}

/// Decodes a state-sync object (raw or single Zstandard frame) from `reader`,
/// enforcing all chapter 04 §4.6 bounds before and during decompression:
/// - compressed wire length `<= max_compressed_len(max_decoded)`
/// - single Zstandard frame with no trailing bytes
/// - no dictionary ID in the frame header
/// - frame window size `<= max_window`
/// - decoded byte length `<= max_decoded`
pub fn decode_object(
    mut reader: impl Read,
    max_decoded: usize,
    max_window: usize,
) -> Result<Vec<u8>, Error> {
    if max_window < 1024 {
        return Err(Error::new(Step::Transport, "max_window below 1024 bytes"));
    }
    let mut prefix = Vec::with_capacity(4);
    reader
        .by_ref()
        .take(4)
        .read_to_end(&mut prefix)
        .map_err(|e| Error::new(Step::Transport, format!("read object prefix: {e}")))?;

    if prefix.len() < 4 || prefix[..4] != ZSTD_MAGIC {
        // Raw object.
        if prefix.len() > max_decoded {
            return Err(Error::new(
                Step::Transport,
                "raw object exceeds max_decoded",
            ));
        }
        let remaining = (max_decoded - prefix.len()).saturating_add(1);
        let mut raw = prefix;
        reader
            .take(remaining as u64)
            .read_to_end(&mut raw)
            .map_err(|e| Error::new(Step::Transport, format!("read raw object: {e}")))?;
        if raw.len() > max_decoded {
            return Err(Error::new(
                Step::Transport,
                format!("raw object exceeds max_decoded {max_decoded}"),
            ));
        }
        return Ok(raw);
    }

    // Zstandard frame: read up to max_compressed_len(max_decoded) + 1 bytes.
    let wire_limit = max_compressed_len(max_decoded);
    let remaining_wire = wire_limit.saturating_sub(4).saturating_add(1);
    let mut wire = prefix;
    reader
        .take(remaining_wire as u64)
        .read_to_end(&mut wire)
        .map_err(|e| Error::new(Step::Transport, format!("read compressed object: {e}")))?;
    if wire.len() > wire_limit {
        return Err(Error::new(
            Step::Transport,
            format!("compressed object exceeds wire limit {wire_limit}"),
        ));
    }

    validate_zstd_header(&wire, max_decoded, max_window)?;

    let mut dec = zstd::stream::read::Decoder::with_buffer(Cursor::new(wire.as_slice()))
        .map_err(|e| Error::new(Step::Transport, format!("zstd decoder init: {e}")))?
        .single_frame();
    dec.window_log_max(max_window.ilog2())
        .map_err(|e| Error::new(Step::Transport, format!("zstd window_log_max: {e}")))?;

    let mut decoded = Vec::new();
    dec.by_ref()
        .take((max_decoded as u64).saturating_add(1))
        .read_to_end(&mut decoded)
        .map_err(|e| Error::new(Step::Transport, format!("zstd decode: {e}")))?;
    if decoded.len() > max_decoded {
        return Err(Error::new(
            Step::Transport,
            format!("decompressed object exceeds max_decoded {max_decoded}"),
        ));
    }

    let cursor = dec.finish();
    if cursor.position() as usize != wire.len() {
        return Err(Error::new(
            Step::Transport,
            "trailing bytes after Zstandard frame",
        ));
    }
    Ok(decoded)
}

/// Decodes a chunk object with `max_decoded = expected_len.min(MAX_CHUNK)` and
/// `max_window = MAX_CHUNK`.
pub fn decode_chunk(reader: impl Read, expected_len: usize) -> Result<Vec<u8>, Error> {
    if expected_len == 0 || expected_len > MAX_CHUNK {
        return Err(Error::new(
            Step::Transport,
            format!("expected chunk length {expected_len} outside 1..={MAX_CHUNK}"),
        ));
    }
    decode_object(reader, expected_len, MAX_CHUNK)
}

/// Decodes a manifest object with `max_decoded = MAX_MANIFEST` and
/// `max_window = MAX_MANIFEST`.
pub fn decode_manifest(reader: impl Read) -> Result<Vec<u8>, Error> {
    decode_object(reader, MAX_MANIFEST, MAX_MANIFEST)
}

/// Validates RFC 8878 §3.1.1.1 frame header fields before allocating or decoding.
fn validate_zstd_header(wire: &[u8], max_decoded: usize, max_window: usize) -> Result<(), Error> {
    let fhd = *wire
        .get(4)
        .ok_or_else(|| Error::new(Step::Transport, "truncated zstd frame header"))?;
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd >> 5) & 0x01 == 1;
    let unused_or_reserved = (fhd >> 3) & 0x03;
    let dict_id_flag = fhd & 0x03;

    if unused_or_reserved != 0 {
        return Err(Error::new(
            Step::Transport,
            "zstd frame sets reserved header bits",
        ));
    }
    if dict_id_flag != 0 {
        return Err(Error::new(
            Step::Transport,
            "zstd frame must not name a dictionary",
        ));
    }

    let mut pos = 5usize;
    if !single_segment {
        let wd = *wire
            .get(pos)
            .ok_or_else(|| Error::new(Step::Transport, "truncated zstd window descriptor"))?;
        pos += 1;
        let exponent = u32::from(wd >> 3);
        let mantissa = u64::from(wd & 0x07);
        let window_log = 10u32 + exponent;
        let window_base = 1u64
            .checked_shl(window_log)
            .ok_or_else(|| Error::new(Step::Transport, "zstd window size overflow"))?;
        let window_size = window_base
            .checked_add((window_base / 8).saturating_mul(mantissa))
            .ok_or_else(|| Error::new(Step::Transport, "zstd window size overflow"))?;
        if window_size > max_window as u64 {
            return Err(Error::new(
                Step::Transport,
                format!("zstd window size {window_size} exceeds max_window {max_window}"),
            ));
        }
    }

    let fcs: Option<u64> = match (fcs_flag, single_segment) {
        (0, false) => None,
        (0, true) => {
            let b = *wire
                .get(pos)
                .ok_or_else(|| Error::new(Step::Transport, "truncated zstd 1-byte FCS"))?;
            Some(u64::from(b))
        }
        (1, _) => {
            let b: [u8; 2] = wire
                .get(pos..pos + 2)
                .ok_or_else(|| Error::new(Step::Transport, "truncated zstd 2-byte FCS"))?
                .try_into()
                .expect("2 bytes");
            Some(u64::from(u16::from_le_bytes(b)) + 256)
        }
        (2, _) => {
            let b: [u8; 4] = wire
                .get(pos..pos + 4)
                .ok_or_else(|| Error::new(Step::Transport, "truncated zstd 4-byte FCS"))?
                .try_into()
                .expect("4 bytes");
            Some(u64::from(u32::from_le_bytes(b)))
        }
        (3, _) => {
            let b: [u8; 8] = wire
                .get(pos..pos + 8)
                .ok_or_else(|| Error::new(Step::Transport, "truncated zstd 8-byte FCS"))?
                .try_into()
                .expect("8 bytes");
            Some(u64::from_le_bytes(b))
        }
        _ => unreachable!(),
    };

    if let Some(size) = fcs {
        if size > max_decoded as u64 {
            return Err(Error::new(
                Step::Transport,
                format!("zstd declared content size {size} exceeds max_decoded {max_decoded}"),
            ));
        }
        if single_segment && size > max_window as u64 {
            return Err(Error::new(
                Step::Transport,
                format!("zstd single-segment window {size} exceeds max_window {max_window}"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_raw_and_zstd() {
        let payload = b"SEISYNC\x01hello world".repeat(100);
        let compressed = encode_object(&payload, 3, MAX_CHUNK).unwrap();
        assert_eq!(&compressed[..4], &ZSTD_MAGIC);
        let decoded = decode_object(compressed.as_slice(), payload.len(), MAX_CHUNK).unwrap();
        assert_eq!(decoded, payload);

        let raw_decoded = decode_object(payload.as_slice(), payload.len(), MAX_CHUNK).unwrap();
        assert_eq!(raw_decoded, payload);
    }

    #[test]
    fn rejects_trailing_bytes_after_frame() {
        let payload = b"hello state sync".repeat(16);
        let mut wire = encode_object(&payload, 1, MAX_CHUNK).unwrap();
        wire.push(0x00);
        let err = decode_object(wire.as_slice(), MAX_CHUNK, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }

    #[test]
    fn rejects_concatenated_frames() {
        let a = encode_object(b"frame1", 1, MAX_CHUNK).unwrap();
        let b = encode_object(b"frame2", 1, MAX_CHUNK).unwrap();
        let mut wire = a;
        wire.extend_from_slice(&b);
        let err = decode_object(wire.as_slice(), MAX_CHUNK, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }

    #[test]
    fn rejects_dictionary_frame() {
        // FHD with dict_id_flag = 1 (bits 0..2 = 01).
        let wire = [0x28, 0xb5, 0x2f, 0xfd, 0x01, 0x00, 0x01];
        let err = decode_object(wire.as_slice(), MAX_CHUNK, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }

    #[test]
    fn rejects_window_above_limit() {
        // FHD = 0x00 (not single segment, no dict, no FCS), WD = (15 << 3) => window_log = 25 (32 MiB > 16 MiB).
        let wire = [0x28, 0xb5, 0x2f, 0xfd, 0x00, 15 << 3];
        let err = decode_object(wire.as_slice(), MAX_CHUNK, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }

    #[test]
    fn rejects_decompressed_over_limit() {
        let payload = vec![0x42u8; 4096];
        let wire = encode_object(&payload, 3, MAX_CHUNK).unwrap();
        assert!(wire.len() < 100);
        let err = decode_object(wire.as_slice(), 1024, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }

    #[test]
    fn rejects_compressed_over_wire_limit() {
        // Even a tiny max_decoded=16 caps wire length at 16 + 0 + 64 = 80 bytes.
        let mut wire = ZSTD_MAGIC.to_vec();
        wire.resize(100, 0);
        let err = decode_object(wire.as_slice(), 16, MAX_CHUNK).unwrap_err();
        assert_eq!(err.step, Step::Transport);
    }
}
