//! Sedna V5 framing. This tag is reserved inside the committed payload only.
//! It is never a transaction type passed to the EVM or a lane bundle type.
use crate::MAX_PAYLOAD_LEN;

pub const MAX_MICROBATCH: usize = 32;
pub type MicrobatchMembers<'a> = Vec<(&'a [u8], u64)>;
const PREFIX: &[u8] = b"\x7dSDN\x01";
const HEADER: usize = PREFIX.len() + 1;
const ENTRY: usize = 8 + 4;
// Every member incurs at least the EVM base transaction cost. Enforce this
// before expanding a single payload into multiple sender recoveries.
const MIN_MEMBER_GAS: u64 = 21_000;

/// Whether the payload uses the reserved framing tag. A tagged payload
/// still needs full validation by [`decode_microbatch`].
pub fn has_microbatch_tag(bytes: &[u8]) -> bool {
    bytes.first() == PREFIX.first()
}

fn valid_member(raw: &[u8], gas: u64) -> Result<(), &'static str> {
    if gas < MIN_MEMBER_GAS {
        return Err("Sedna microbatch member reserves less than 21,000 gas");
    }
    if raw.is_empty() || has_microbatch_tag(raw) {
        return Err("invalid or nested Sedna microbatch member");
    }
    Ok(())
}

/// Each member is a complete independently signed transaction and its own
/// gas reservation of at least 21,000. Sign the checked sum as the outer
/// pre-header gas limit.
pub fn encode_microbatch(members: &[(&[u8], u64)]) -> Result<Vec<u8>, &'static str> {
    if !(2..=MAX_MICROBATCH).contains(&members.len()) {
        return Err("invalid Sedna microbatch count");
    }
    let mut len = HEADER + ENTRY * members.len();
    let mut total = 0u64;
    for &(raw, gas) in members {
        valid_member(raw, gas)?;
        total = total.checked_add(gas).ok_or("microbatch gas overflow")?;
        len = len
            .checked_add(raw.len())
            .filter(|&n| n <= MAX_PAYLOAD_LEN as usize)
            .ok_or("Sedna microbatch too large")?;
    }
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(PREFIX);
    bytes.push(members.len() as u8);
    for &(raw, gas) in members {
        bytes.extend_from_slice(&gas.to_be_bytes());
        bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        bytes.extend_from_slice(raw);
    }
    Ok(bytes)
}

/// Unframed payloads remain single transactions. Validate the entire frame,
/// including its signed gas budget, before releasing even the first member.
/// No RLP or signature work is performed here.
pub fn decode_microbatch(
    bytes: &[u8],
    reservation: u64,
) -> Result<Option<MicrobatchMembers<'_>>, &'static str> {
    if !has_microbatch_tag(bytes) {
        return Ok(None);
    }
    if bytes.len() > MAX_PAYLOAD_LEN as usize || bytes.len() < HEADER || !bytes.starts_with(PREFIX)
    {
        return Err("invalid Sedna microbatch header");
    }
    let count = usize::from(bytes[PREFIX.len()]);
    if !(2..=MAX_MICROBATCH).contains(&count) {
        return Err("invalid Sedna microbatch count");
    }
    let mut rest = &bytes[HEADER..];
    let mut remaining = reservation;
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        let header = rest.get(..ENTRY).ok_or("truncated microbatch entry")?;
        let gas = u64::from_be_bytes(header[..8].try_into().unwrap());
        let len = u32::from_be_bytes(header[8..].try_into().unwrap()) as usize;
        rest = &rest[ENTRY..];
        let raw = rest.get(..len).ok_or("truncated microbatch transaction")?;
        valid_member(raw, gas)?;
        remaining = remaining
            .checked_sub(gas)
            .ok_or("microbatch over reservation")?;
        members.push((raw, gas));
        rest = &rest[len..];
    }
    if !rest.is_empty() || remaining != 0 {
        return Err("trailing bytes or inconsistent microbatch reservation");
    }
    Ok(Some(members))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_framing_and_sum_before_unpacking() {
        let members = [
            (b"\x70abc".as_slice(), 21_000),
            (b"\x02def".as_slice(), 22_000),
        ];
        let wire = encode_microbatch(&members).unwrap();
        assert_eq!(decode_microbatch(&wire, 43_000).unwrap().unwrap(), members);
        assert!(decode_microbatch(members[0].0, 21_000).unwrap().is_none());
        for end in 1..wire.len() {
            assert!(decode_microbatch(&wire[..end], 43_000).is_err());
        }
        for gas in [0, 42_999, 43_001, u64::MAX] {
            assert!(decode_microbatch(&wire, gas).is_err());
        }
        for (i, b) in [
            (4, 2),
            (5, 1),
            (5, 33),
            (HEADER + 8, 255),
            (HEADER + ENTRY, PREFIX[0]),
        ] {
            let mut bad = wire.clone();
            bad[i] = b;
            assert!(decode_microbatch(&bad, 43_000).is_err());
        }
        let mut bad = wire.clone();
        bad.push(0);
        assert!(decode_microbatch(&bad, 43_000).is_err());
        assert!(encode_microbatch(&[(&wire, 43_000), members[0]]).is_err());
        assert!(encode_microbatch(&[members[0], (b"x", u64::MAX)]).is_err());
        assert!(encode_microbatch(&[members[0], (b"", 21_000)]).is_err());
        assert!(encode_microbatch(&[members[0], (b"x", 0)]).is_err());
        assert!(encode_microbatch(&[members[0]; MAX_MICROBATCH + 1]).is_err());
        let huge = vec![1; MAX_PAYLOAD_LEN as usize];
        assert!(encode_microbatch(&[(&huge, 21_000), members[0]]).is_err());
    }

    #[test]
    fn member_below_gas_floor_rejects_the_frame_even_with_exact_sum() {
        let first = (b"\x70abc".as_slice(), 22_001);
        let last = b"\x02def".as_slice();
        assert!(encode_microbatch(&[first, (last, 20_999)]).is_err());

        // A sender can construct a frame without going through the encoder.
        // Keep the advertised sum exact so only the per-member check can fail.
        let mut wire = encode_microbatch(&[first, (last, 21_000)]).unwrap();
        let offset = HEADER + ENTRY + first.0.len();
        wire[offset..offset + 8].copy_from_slice(&20_999u64.to_be_bytes());
        assert!(decode_microbatch(&wire, 43_000).is_err());
    }
}
