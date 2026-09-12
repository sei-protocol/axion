//! RLP helpers on top of `alloy-rlp`.

use alloy_primitives::{keccak256, B256};
pub use alloy_rlp::{Decodable, Encodable, Error, Header};

/// Decodes the RLP header of `buf` and returns the payload bytes it frames.
pub fn payload(buf: &[u8]) -> Result<(Header, &[u8]), Error> {
    let mut cursor = buf;
    let header = Header::decode(&mut cursor)?;
    if cursor.len() < header.payload_length {
        return Err(Error::InputTooShort);
    }
    let len = header.payload_length;
    Ok((header, &cursor[..len]))
}

/// The transaction hash of a raw signed transaction as accepted by `eth_sendRawTransaction`.
///
/// For every transaction type this is `keccak256` over the exact envelope bytes: legacy
/// transactions are a bare RLP list, typed transactions are `type || rlp(payload)`.
pub fn raw_tx_hash(raw: &[u8]) -> B256 {
    keccak256(raw)
}

/// Whether `raw` looks like a syntactically valid signed transaction envelope: either an
/// RLP list (legacy) or a known EIP-2718 type byte followed by an RLP list.
pub fn is_tx_envelope(raw: &[u8]) -> bool {
    match raw.first() {
        None => false,
        Some(b) if *b >= 0xc0 => payload(raw).map(|(h, _)| h.list).unwrap_or(false),
        Some(0x01..=0x04) => payload(&raw[1..]).map(|(h, _)| h.list).unwrap_or(false),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_tx_hash_matches_known_vector() {
        // https://etherscan.io/tx/0x... is not needed; keccak of the envelope is the definition.
        let raw = alloy_primitives::hex!("f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
        assert_eq!(
            raw_tx_hash(&raw),
            alloy_primitives::b256!(
                "33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788"
            )
        );
        assert!(is_tx_envelope(&raw));
        assert!(!is_tx_envelope(&[0x80]));
    }
}
