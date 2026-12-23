use alloy_primitives::{address, Address, U256};

/// The native address that holds the SIP-5 registry as EVM storage.
pub const REGISTRY: Address = address!("0x0000000000000000000000000000000000005105");

pub const DEPRECATE_NOTICE: u64 = 3;
pub const MAX_AUTH_BYTES: u64 = 4;
pub const MAX_PROBES: u64 = 5;
pub const ADMIN: u64 = 6;
pub const ALLOWED: u64 = 7;
pub const DEPRECATIONS: u64 = 0x100;
pub const DEPRECATION_SLOTS: [u64; 4] = [0x101, 0x108, 0x109, 0x10b];

pub struct ParameterWords {
    pub deprecate_notice: U256,
    pub max_auth_bytes: U256,
    pub max_probes: U256,
    pub admin: Address,
    pub allowed: U256,
    pub deprecations: [U256; DEPRECATION_SLOTS.len()],
}

impl ParameterWords {
    pub fn read<E>(mut slot: impl FnMut(U256) -> Result<U256, E>) -> Result<Self, E> {
        let mut word = |n| slot(U256::from(n));
        let mut params = Self {
            deprecate_notice: word(DEPRECATE_NOTICE)?,
            max_auth_bytes: word(MAX_AUTH_BYTES)?,
            max_probes: word(MAX_PROBES)?,
            admin: Address::from_word(word(ADMIN)?.into()),
            allowed: word(ALLOWED)?,
            deprecations: [U256::ZERO; DEPRECATION_SLOTS.len()],
        };
        for (value, n) in params.deprecations.iter_mut().zip(DEPRECATION_SLOTS) {
            *value = word(n)?;
        }
        Ok(params)
    }

    pub fn active(&self) -> bool {
        !self.allowed.is_zero()
            || !self.deprecate_notice.is_zero()
            || !self.max_auth_bytes.is_zero()
            || !self.max_probes.is_zero()
            || !self.admin.is_zero()
            || self.deprecations.iter().any(|word| !word.is_zero())
    }
}
