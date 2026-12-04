//! Where SIP-5 and MAC state lives: the storage of one system account.
//!
//! A slot is `keccak256(domain || address || index)`. A binding is its
//! metadata in slot 0 and its key in the slots after; a MAC setup is five
//! slots; the network's `H_Q`, once the governor sets it, is one.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use alloy_primitives::{address, keccak256, Address, B256, U256};

use crate::mac::Account;
use crate::sip5::Binding;

/// The account whose storage is the registry, and which registry
/// transactions call.
pub const REGISTRY: Address = address!("0x0000000000000000000000000000000000005105");
/// The selector of the governor's call that sets `H_Q`: `setCutoff(uint64)`.
pub const SET_CUTOFF: [u8; 4] = [0x5e, 0x15, 0x00, 0x01];

const BINDING: u8 = 1;
const MAC: u8 = 2;
const PARAMS: u8 = 3;

fn slot(domain: u8, address: Address, index: u32) -> U256 {
    let mut preimage = [0u8; 25];
    preimage[0] = domain;
    preimage[1..21].copy_from_slice(address.as_slice());
    preimage[21..].copy_from_slice(&index.to_be_bytes());
    keccak256(preimage).into()
}

/// The registry's slots as some state has them.
pub trait Slots<E> {
    fn read(&self, slot: U256) -> Result<U256, E>;
}

impl<E, F: Fn(U256) -> Result<U256, E>> Slots<E> for F {
    fn read(&self, slot: U256) -> Result<U256, E> {
        self(slot)
    }
}

/// Slots to write.
pub type Writes = BTreeMap<U256, U256>;

/// Bindings read lately, by address and metadata slot: a binding's metadata
/// changes whenever its key does, as the migration nonce is in it.
static BINDINGS: Mutex<BTreeMap<Address, (U256, Binding)>> = Mutex::new(BTreeMap::new());
const CACHED_BINDINGS: usize = 1 << 16;

fn meta(binding: &Binding) -> U256 {
    let mut word = [0u8; 32];
    word[0] = binding.alg_id;
    word[1] = binding.transition_mode;
    word[2..10].copy_from_slice(&binding.migration_nonce.to_be_bytes());
    word[10..18].copy_from_slice(&binding.activate_height.to_be_bytes());
    word[18..20].copy_from_slice(&(binding.pk.len() as u16).to_be_bytes());
    // Part of the key's hash, so the metadata names the key.
    word[20..].copy_from_slice(&keccak256(&binding.pk)[..12]);
    U256::from_be_bytes(word)
}

/// `PQBinding[address]`.
pub fn binding<E>(slots: &impl Slots<E>, address: Address) -> Result<Option<Binding>, E> {
    let word = slots.read(slot(BINDING, address, 0))?;
    if word.is_zero() {
        return Ok(None);
    }
    let cached = || BINDINGS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, binding)) = cached().get(&address).filter(|(meta, _)| *meta == word) {
        return Ok(Some(binding.clone()));
    }
    let bytes = word.to_be_bytes::<32>();
    let len = usize::from(u16::from_be_bytes([bytes[18], bytes[19]]));
    let mut pk = Vec::with_capacity(len.next_multiple_of(32));
    for index in 0..len.div_ceil(32) {
        let chunk = slots.read(slot(BINDING, address, index as u32 + 1))?;
        pk.extend_from_slice(&chunk.to_be_bytes::<32>());
    }
    pk.truncate(len);
    let binding = Binding {
        alg_id: bytes[0],
        transition_mode: bytes[1],
        migration_nonce: u64::from_be_bytes(bytes[2..10].try_into().expect("8 bytes")),
        activate_height: u64::from_be_bytes(bytes[10..18].try_into().expect("8 bytes")),
        pk,
    };
    let mut cache = cached();
    if cache.len() >= CACHED_BINDINGS {
        cache.clear();
    }
    cache.insert(address, (word, binding.clone()));
    Ok(Some(binding))
}

/// Writes `PQBinding[address]`.
pub fn set_binding(writes: &mut Writes, address: Address, binding: &Binding) {
    writes.insert(slot(BINDING, address, 0), meta(binding));
    for (index, chunk) in binding.pk.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        writes.insert(
            slot(BINDING, address, index as u32 + 1),
            U256::from_be_bytes(word),
        );
    }
}

/// The MAC setup of `address`, if it has one.
pub fn mac_account<E>(slots: &impl Slots<E>, address: Address) -> Result<Option<Account>, E> {
    let committee_id = slots.read(slot(MAC, address, 0))?;
    if committee_id.is_zero() {
        return Ok(None);
    }
    let spent = slots.read(slot(MAC, address, 3))?.to_be_bytes::<32>();
    Ok(Some(Account {
        committee_id: committee_id.to_be_bytes(),
        per_tx_cap: slots.read(slot(MAC, address, 1))?,
        epoch_cap: slots.read(slot(MAC, address, 2))?,
        spent_epoch: u64::from_be_bytes(spent[..8].try_into().expect("8 bytes")),
        spent: U256::from_be_slice(&spent[8..]),
    }))
}

/// Writes the MAC setup of `address`; a zero committee removes it.
pub fn set_mac_account(writes: &mut Writes, address: Address, account: &Account, keys: B256) {
    writes.insert(
        slot(MAC, address, 0),
        U256::from_be_bytes(account.committee_id),
    );
    writes.insert(slot(MAC, address, 1), account.per_tx_cap);
    writes.insert(slot(MAC, address, 2), account.epoch_cap);
    writes.insert(slot(MAC, address, 4), keys.into());
    set_mac_spent(writes, address, account);
}

/// Writes what `account` has spent in its epoch. The amount saturates at
/// 192 bits, far above any balance.
pub fn set_mac_spent(writes: &mut Writes, address: Address, account: &Account) {
    let mut word = [0u8; 32];
    word[..8].copy_from_slice(&account.spent_epoch.to_be_bytes());
    let spent = account.spent.min(U256::MAX >> 64).to_be_bytes::<32>();
    word[8..].copy_from_slice(&spent[8..]);
    writes.insert(slot(MAC, address, 3), U256::from_be_bytes(word));
}

/// `H_Q`: what the governor last set, or else `genesis`.
pub fn h_q<E>(slots: &impl Slots<E>, genesis: u64) -> Result<u64, E> {
    let set = slots.read(slot(PARAMS, Address::ZERO, 0))?;
    Ok(match set.checked_sub(U256::from(1)) {
        Some(h_q) => u64::try_from(h_q).unwrap_or(u64::MAX),
        None => genesis,
    })
}

/// Writes `H_Q`.
pub fn set_h_q(writes: &mut Writes, h_q: u64) {
    writes.insert(
        slot(PARAMS, Address::ZERO, 0),
        U256::from(h_q) + U256::from(1),
    );
}

/// Whether the governor may move `H_Q` from `old` to `new` at `height`, by
/// SIP-5's notice rule.
pub fn cutoff_allowed(old: u64, new: u64, height: u64, notice: u64) -> bool {
    if height >= old {
        // The cutoff has taken effect.
        return false;
    }
    if new < old {
        new >= height.saturating_add(notice)
    } else {
        // Postponing needs no notice, only that the cutoff has not passed.
        true
    }
}
