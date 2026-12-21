use alloy_primitives::{address, Address, U256};

/// The native address that holds the SIP-5 registry as EVM storage.
pub const REGISTRY: Address = address!("0x0000000000000000000000000000000000005105");

pub(crate) const DEPRECATE_NOTICE: u64 = 3;
pub(crate) const MAX_AUTH_BYTES: u64 = 4;
pub(crate) const MAX_PROBES: u64 = 5;
pub(crate) const ADMIN: u64 = 6;
pub(crate) const ALLOWED: u64 = 7;
#[cfg(feature = "pq")]
pub(crate) const DEPRECATIONS: u64 = 0x100;
const DEPRECATION_SLOTS: [u64; 4] = [0x101, 0x108, 0x109, 0x10b];

#[cfg(feature = "pq")]
const _: () = {
    let schemes = crate::SCHEMES;
    assert!(DEPRECATION_SLOTS.len() == schemes.len());
    let mut i = 0;
    while i < schemes.len() {
        assert!(DEPRECATION_SLOTS[i] == DEPRECATIONS + schemes[i].id as u64);
        i += 1;
    }
};

pub struct ParameterWords {
    pub(crate) deprecate_notice: U256,
    pub(crate) max_auth_bytes: U256,
    pub(crate) max_probes: U256,
    pub(crate) admin: Address,
    pub(crate) allowed: U256,
    pub(crate) deprecations: [U256; DEPRECATION_SLOTS.len()],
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
