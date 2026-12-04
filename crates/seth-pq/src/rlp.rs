//! The RLP SIP-5 messages are built from.

use alloy_primitives::Bytes;
use alloy_rlp::{Decodable, Encodable, Header};

/// A list being encoded.
#[derive(Default)]
pub struct List(Vec<u8>);

impl List {
    pub fn push(mut self, item: &dyn Encodable) -> Self {
        item.encode(&mut self.0);
        self
    }

    /// `prefix` followed by the list.
    pub fn finish(self, prefix: &[u8]) -> Vec<u8> {
        let header = Header {
            list: true,
            payload_length: self.0.len(),
        };
        let mut out = Vec::with_capacity(prefix.len() + header.length() + self.0.len());
        out.extend_from_slice(prefix);
        header.encode(&mut out);
        out.extend_from_slice(&self.0);
        out
    }
}

/// The payload of the list that is all of `buf`.
pub fn list(mut buf: &[u8]) -> alloy_rlp::Result<&[u8]> {
    let header = Header::decode(&mut buf)?;
    if !header.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    if buf.len() != header.payload_length {
        return Err(alloy_rlp::Error::UnexpectedLength);
    }
    Ok(buf)
}

pub fn item<T: Decodable>(buf: &mut &[u8]) -> alloy_rlp::Result<T> {
    T::decode(buf)
}

/// A byte string that is empty or `len` bytes long.
pub fn optional(buf: &mut &[u8], len: usize) -> alloy_rlp::Result<Bytes> {
    let bytes = Bytes::decode(buf)?;
    if bytes.is_empty() || bytes.len() == len {
        Ok(bytes)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

/// A byte string of one of the lengths in `lens`.
pub fn sized(buf: &mut &[u8], lens: &[usize]) -> alloy_rlp::Result<Bytes> {
    let bytes = Bytes::decode(buf)?;
    if lens.contains(&bytes.len()) {
        Ok(bytes)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

/// The end of a list: nothing may follow its last field.
pub fn end(buf: &[u8]) -> alloy_rlp::Result<()> {
    if buf.is_empty() {
        Ok(())
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

/// The length of `item`'s encoding.
pub fn len(item: &dyn Encodable) -> u64 {
    item.length() as u64
}
