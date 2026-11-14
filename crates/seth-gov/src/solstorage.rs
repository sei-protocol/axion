//! Solidity's storage layout, as sei-chain's `precompiles/solstorage` keeps
//! its native contracts' state.

use alloy_primitives::{keccak256, Address, B256, U256};
use seth_engine::NativeState;

/// The longest string a contract stores.
pub const MAX_STRING_LENGTH: usize = 32 << 10;

pub fn slot(n: u64) -> U256 {
    U256::from(n)
}

pub fn offset(slot: U256, n: u64) -> U256 {
    slot.wrapping_add(U256::from(n))
}

pub fn map_word(base: U256, key: B256) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(key.as_slice());
    preimage[32..].copy_from_slice(&base.to_be_bytes::<32>());
    keccak256(preimage).into()
}

pub fn map_u64(base: U256, key: u64) -> U256 {
    map_word(base, B256::from(U256::from(key)))
}

pub fn map_address(base: U256, key: Address) -> U256 {
    map_word(base, key.into_word())
}

pub fn map_string(base: U256, key: &[u8]) -> U256 {
    let mut preimage = key.to_vec();
    preimage.extend_from_slice(&base.to_be_bytes::<32>());
    keccak256(preimage).into()
}

pub fn array_data(base: U256) -> U256 {
    keccak256(base.to_be_bytes::<32>()).into()
}

/// A stored string's head word does not encode a valid length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidString(pub String);

/// One contract's storage.
pub struct Store<'s> {
    pub state: &'s mut dyn NativeState,
    pub address: Address,
}

impl Store<'_> {
    pub fn word(&mut self, slot: U256) -> [u8; 32] {
        self.state.storage(self.address, slot).to_be_bytes()
    }

    pub fn set_word(&mut self, slot: U256, value: [u8; 32]) {
        self.state
            .set_storage(self.address, slot, U256::from_be_bytes(value));
    }

    pub fn u256(&mut self, slot: U256) -> U256 {
        self.state.storage(self.address, slot)
    }

    pub fn set_u256(&mut self, slot: U256, value: U256) {
        self.state.set_storage(self.address, slot, value);
    }

    /// The `u64` packed `offset` bytes from the low end of `slot`.
    pub fn u64(&mut self, slot: U256, offset: usize) -> u64 {
        let word = self.word(slot);
        u64::from_be_bytes(
            word[32 - offset - 8..32 - offset]
                .try_into()
                .expect("8 bytes"),
        )
    }

    pub fn set_u64(&mut self, slot: U256, offset: usize, value: u64) {
        self.set_packed(slot, offset, &value.to_be_bytes());
    }

    pub fn i64(&mut self, slot: U256, offset: usize) -> i64 {
        self.u64(slot, offset) as i64
    }

    pub fn set_i64(&mut self, slot: U256, offset: usize, value: i64) {
        self.set_u64(slot, offset, value as u64);
    }

    pub fn i32(&mut self, slot: U256, offset: usize) -> i32 {
        let word = self.word(slot);
        i32::from_be_bytes(
            word[32 - offset - 4..32 - offset]
                .try_into()
                .expect("4 bytes"),
        )
    }

    pub fn set_i32(&mut self, slot: U256, offset: usize, value: i32) {
        self.set_packed(slot, offset, &value.to_be_bytes());
    }

    pub fn u8(&mut self, slot: U256, offset: usize) -> u8 {
        self.word(slot)[31 - offset]
    }

    pub fn set_u8(&mut self, slot: U256, offset: usize, value: u8) {
        self.set_packed(slot, offset, &[value]);
    }

    pub fn bool(&mut self, slot: U256, offset: usize) -> bool {
        self.u8(slot, offset) != 0
    }

    pub fn set_bool(&mut self, slot: U256, offset: usize, value: bool) {
        self.set_u8(slot, offset, value.into());
    }

    fn set_packed(&mut self, slot: U256, offset: usize, bytes: &[u8]) {
        let mut word = self.word(slot);
        word[32 - offset - bytes.len()..32 - offset].copy_from_slice(bytes);
        self.set_word(slot, word);
    }

    pub fn string(&mut self, slot: U256) -> Result<String, InvalidString> {
        Ok(String::from_utf8_lossy(&self.bytes(slot)?).into_owned())
    }

    /// A Solidity `string` or `bytes`, which share one layout.
    pub fn bytes(&mut self, slot: U256) -> Result<Vec<u8>, InvalidString> {
        let head = self.word(slot);
        let (length, inline) = string_length(&head)?;
        if inline {
            return Ok(head[..length].to_vec());
        }
        let data = array_data(slot);
        let mut out = Vec::with_capacity(length);
        let mut i = 0;
        while out.len() < length && !self.state.failed() {
            let chunk = self.word(offset(data, i));
            out.extend_from_slice(&chunk[..32.min(length - out.len())]);
            i += 1;
        }
        Ok(out)
    }

    pub fn set_string(&mut self, slot: U256, value: &str) -> Result<(), InvalidString> {
        self.set_bytes(slot, value.as_bytes())
    }

    pub fn set_bytes(&mut self, slot: U256, value: &[u8]) -> Result<(), InvalidString> {
        if value.len() > MAX_STRING_LENGTH {
            return Err(InvalidString(format!(
                "{} bytes, max {MAX_STRING_LENGTH}",
                value.len()
            )));
        }
        let old_chunks = self.string_chunks(slot)?;
        let mut head = [0u8; 32];
        let mut new_chunks = 0;
        let data = array_data(slot);
        if value.len() <= 31 {
            head[..value.len()].copy_from_slice(value);
            head[31] = (value.len() * 2) as u8;
        } else {
            head = U256::from(value.len() * 2 + 1).to_be_bytes();
            for chunk in value.chunks(32) {
                let mut word = [0u8; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                self.set_word(offset(data, new_chunks), word);
                new_chunks += 1;
            }
        }
        let mut i = new_chunks;
        while i < old_chunks && !self.state.failed() {
            self.set_word(offset(data, i), [0; 32]);
            i += 1;
        }
        self.set_word(slot, head);
        Ok(())
    }

    pub fn string_chunks(&mut self, slot: U256) -> Result<u64, InvalidString> {
        let (length, inline) = string_length(&self.word(slot))?;
        Ok(if inline {
            0
        } else {
            length.div_ceil(32) as u64
        })
    }
}

fn string_length(head: &[u8; 32]) -> Result<(usize, bool), InvalidString> {
    if head[31] & 1 == 0 {
        let length = usize::from(head[31] / 2);
        if length > 31 {
            return Err(InvalidString(format!("inline length {length}")));
        }
        return Ok((length, true));
    }
    let n = U256::from_be_bytes(*head) >> 1;
    match usize::try_from(n) {
        Ok(length) if length > 31 && length <= MAX_STRING_LENGTH => Ok((length, false)),
        _ => Err(InvalidString(format!("length {n}"))),
    }
}
