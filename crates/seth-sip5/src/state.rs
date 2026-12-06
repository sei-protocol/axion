//! The registry's storage at [`REGISTRY`](crate::REGISTRY): the SIP-5
//! parameters in fixed slots and one binding per address.
//!
//! A binding at `base = keccak256(address || "SEI_PQ_BINDING")` fills
//! `base` with its fixed fields, `base + 1` with `keccak256(pk_pq)` and
//! `base + 2..` with `pk_pq` in 32-byte words, the last padded with zeros.
//! A binding is never erased, as SIP-5 requires.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use alloy_primitives::{keccak256, Address, U256};

use crate::{lengths, scheme, NO_CUTOFF, SCHEMES};

/// The algorithms this client implements, the only ones governance can allow.
pub fn implemented() -> impl Iterator<Item = u8> {
    SCHEMES.iter().map(|scheme| scheme.id)
}

const H_REG: u64 = 0;
const H_Q: u64 = 1;
const CUTOFF_NOTICE: u64 = 2;
const DEPRECATE_NOTICE: u64 = 3;
const MAX_AUTH_BYTES: u64 = 4;

/// `MaxPQAuthBytesPerBlock` at genesis: 64 MiB, which must hold a binding's
/// three signatures of the longest scheme or no block could take one.
const GENESIS_AUTH_BYTES: u64 = 64 << 20;
const _: () = assert!(GENESIS_AUTH_BYTES >= 3 * crate::MAX_SIGNATURE as u64);
const MAX_PROBES: u64 = 5;
const ADMIN: u64 = 6;
const ALLOWED: u64 = 7;
const DEPRECATIONS: u64 = 0x100;

/// The storage slots a binding of `alg` fills.
pub const fn slots(alg: u8) -> u64 {
    match lengths(alg) {
        Some((pk, _)) => 2 + pk.div_ceil(32) as u64,
        None => 0,
    }
}

/// The SIP-5 network parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub h_reg: u64,
    pub h_q: u64,
    pub cutoff_notice: u64,
    pub deprecate_notice: u64,
    pub max_auth_bytes_per_block: u64,
    pub max_create_probes: u64,
    /// PIN: the account that may change these parameters, standing in for
    /// the governance contract.
    pub admin: Address,
    /// `AllowedPQAlgorithms`, bit `alg_id` set for each.
    pub allowed: u64,
    /// `AlgorithmDeprecations`: algorithm to its deprecation height.
    pub deprecations: BTreeMap<u8, u64>,
}

impl Params {
    /// SIP-5 before activation: nothing registers and nothing is cut off.
    pub fn inactive() -> Self {
        Self::genesis(NO_CUTOFF, NO_CUTOFF)
    }

    /// Parameters with every scheme that is not an experiment allowed, notice windows of
    /// 100 blocks, 8 probes and 64 MiB of authentication bytes a block.
    pub fn genesis(h_reg: u64, h_q: u64) -> Self {
        Self {
            h_reg,
            h_q,
            cutoff_notice: 100,
            deprecate_notice: 100,
            max_auth_bytes_per_block: GENESIS_AUTH_BYTES,
            max_create_probes: 8,
            admin: Address::ZERO,
            allowed: SCHEMES
                .iter()
                .filter(|scheme| !scheme.experiment)
                .fold(0, |bits, scheme| bits | 1 << scheme.id),
            deprecations: BTreeMap::new(),
        }
    }

    /// These parameters with `alg` allowed as well. Only genesis can allow
    /// an experiment: no governance call adds an algorithm.
    pub fn allowing(mut self, alg: u8) -> Self {
        if scheme(alg).is_some() {
            self.allowed |= 1 << alg;
        }
        self
    }

    pub fn allowed(&self, alg: u8) -> bool {
        alg < 64 && self.allowed >> alg & 1 == 1 && scheme(alg).is_some()
    }

    /// Whether `alg` no longer authorizes at height `h`.
    pub fn disabled(&self, alg: u8, h: u64) -> bool {
        !self.allowed(alg) || self.deprecations.get(&alg).is_some_and(|dep| h >= *dep)
    }

    /// Whether a new binding may use `alg`: allowed and not announced
    /// for deprecation.
    pub fn accepts_new(&self, alg: u8) -> bool {
        self.allowed(alg) && !self.deprecations.contains_key(&alg)
    }

    /// Reads the parameters; a registry never written is [`Self::inactive`].
    pub fn read<E>(mut slot: impl FnMut(U256) -> Result<U256, E>) -> Result<Self, E> {
        let mut word = |n: u64| slot(U256::from(n));
        let Some(h_reg) = word(H_REG)?.checked_sub(U256::from(1)) else {
            return Ok(Self::inactive());
        };
        let mut params = Self {
            h_reg: h_reg.saturating_to(),
            h_q: word(H_Q)?.saturating_to(),
            cutoff_notice: word(CUTOFF_NOTICE)?.saturating_to(),
            deprecate_notice: word(DEPRECATE_NOTICE)?.saturating_to(),
            max_auth_bytes_per_block: word(MAX_AUTH_BYTES)?.saturating_to(),
            max_create_probes: word(MAX_PROBES)?.saturating_to(),
            admin: Address::from_word(word(ADMIN)?.into()),
            allowed: word(ALLOWED)?.saturating_to(),
            deprecations: BTreeMap::new(),
        };
        for alg in implemented() {
            let dep = word(DEPRECATIONS + u64::from(alg))?.saturating_to::<u64>();
            if dep != 0 {
                params.deprecations.insert(alg, dep);
            }
        }
        Ok(params)
    }

    /// The slots and words that store these parameters, for genesis and for
    /// a governance update.
    pub fn words(&self) -> Vec<(U256, U256)> {
        let mut words = vec![
            (H_REG, U256::from(self.h_reg) + U256::from(1)),
            (H_Q, U256::from(self.h_q)),
            (CUTOFF_NOTICE, U256::from(self.cutoff_notice)),
            (DEPRECATE_NOTICE, U256::from(self.deprecate_notice)),
            (MAX_AUTH_BYTES, U256::from(self.max_auth_bytes_per_block)),
            (MAX_PROBES, U256::from(self.max_create_probes)),
            (ADMIN, U256::from_be_slice(self.admin.as_slice())),
            (ALLOWED, U256::from(self.allowed)),
        ];
        for alg in implemented() {
            let dep = self.deprecations.get(&alg).copied().unwrap_or(0);
            words.push((DEPRECATIONS + u64::from(alg), U256::from(dep)));
        }
        words.into_iter().map(|(n, w)| (U256::from(n), w)).collect()
    }
}

/// The fixed fields of `PQBinding[address]`; the key is read by its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub alg: u8,
    pub transition_mode: u8,
    pub migration_nonce: u64,
    pub activate_height: u64,
    pub key_hash: [u8; 32],
}

/// Slot `i` of `address`'s binding.
pub fn slot(address: Address, i: u64) -> U256 {
    base(address) + U256::from(i)
}

fn base(address: Address) -> U256 {
    keccak256([address.as_slice(), b"SEI_PQ_BINDING"].concat()).into()
}

/// A sender's leave for `relayer` to sign its transactions in relayed
/// batches: calls to `target`, of `selector` if it names one, that send at
/// most `value_cap` and bid at most `fee_cap` a gas, up to height `expiry`.
/// Each grant the sender sets has the next `version`, so a batch signed
/// under an earlier one no longer passes. Stored in four slots from
/// `keccak256(address || "SEI_PQ_RELAY")`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub relayer: Address,
    pub expiry: u64,
    pub target: Address,
    pub selector: Option<[u8; 4]>,
    pub value_cap: U256,
    pub fee_cap: u128,
    pub version: u32,
}

/// The call a relayed transaction makes, as a [`Grant`] judges it.
#[derive(Debug, Clone, Copy)]
pub struct Relayed<'a> {
    pub relayer: Address,
    pub to: Option<Address>,
    pub data: &'a [u8],
    pub value: U256,
    pub max_fee_per_gas: u128,
    pub version: u32,
}

impl Grant {
    /// The bytes of [`Grant::terms`].
    pub const TERMS: usize = 101;

    pub fn base(address: Address) -> U256 {
        keccak256([address.as_slice(), b"SEI_PQ_RELAY"].concat()).into()
    }

    pub fn read<E>(
        address: Address,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Self, E> {
        let base = Self::base(address);
        let head = slot(base)?.to_be_bytes::<32>();
        let call = slot(base + U256::from(1))?.to_be_bytes::<32>();
        let fee_cap = slot(base + U256::from(3))?;
        Ok(Self {
            relayer: Address::from_slice(&head[4..24]),
            expiry: u64::from_be_bytes(head[24..].try_into().unwrap()),
            target: Address::from_slice(&call[12..]),
            selector: (call[7] == 1).then(|| call[8..12].try_into().unwrap()),
            value_cap: slot(base + U256::from(2))?,
            fee_cap: fee_cap.saturating_to(),
            version: u32::from_be_bytes(head[..4].try_into().unwrap()),
        })
    }

    pub fn words(&self, address: Address) -> [(U256, U256); 4] {
        let base = Self::base(address);
        let mut head = [0u8; 32];
        head[..4].copy_from_slice(&self.version.to_be_bytes());
        head[4..24].copy_from_slice(self.relayer.as_slice());
        head[24..].copy_from_slice(&self.expiry.to_be_bytes());
        let mut call = [0u8; 32];
        if let Some(selector) = self.selector {
            call[7] = 1;
            call[8..12].copy_from_slice(&selector);
        }
        call[12..].copy_from_slice(self.target.as_slice());
        [
            (base, U256::from_be_bytes(head)),
            (base + U256::from(1), U256::from_be_bytes(call)),
            (base + U256::from(2), self.value_cap),
            (base + U256::from(3), U256::from(self.fee_cap)),
        ]
    }

    /// What a sender asks the registry to set: `relayer || expiry || target
    /// || has_selector || selector || value_cap || fee_cap`, every integer
    /// big-endian. The registry gives the version.
    pub fn terms(&self) -> [u8; Self::TERMS] {
        let mut terms = [0u8; Self::TERMS];
        terms[..20].copy_from_slice(self.relayer.as_slice());
        terms[20..28].copy_from_slice(&self.expiry.to_be_bytes());
        terms[28..48].copy_from_slice(self.target.as_slice());
        terms[48] = self.selector.is_some().into();
        terms[49..53].copy_from_slice(&self.selector.unwrap_or_default());
        terms[53..85].copy_from_slice(&self.value_cap.to_be_bytes::<32>());
        terms[85..].copy_from_slice(&self.fee_cap.to_be_bytes());
        terms
    }

    /// The grant of [`Grant::terms`] at `version`, `None` for bytes that are
    /// no grant's terms.
    pub fn from_terms(terms: &[u8], version: u32) -> Option<Self> {
        let terms: &[u8; Self::TERMS] = terms.try_into().ok()?;
        let selector = match (terms[48], &terms[49..53]) {
            (0, [0, 0, 0, 0]) => None,
            (1, selector) => Some(selector.try_into().unwrap()),
            _ => return None,
        };
        Some(Self {
            relayer: Address::from_slice(&terms[..20]),
            expiry: u64::from_be_bytes(terms[20..28].try_into().unwrap()),
            target: Address::from_slice(&terms[28..48]),
            selector,
            value_cap: U256::from_be_slice(&terms[53..85]),
            fee_cap: u128::from_be_bytes(terms[85..].try_into().unwrap()),
            version,
        })
    }

    /// Whether the grant lets its relayer send `call` at `height`.
    pub fn permits(&self, call: &Relayed<'_>, height: u64) -> bool {
        self.relayer == call.relayer
            && self.relayer != Address::ZERO
            && self.version == call.version
            && height <= self.expiry
            && self.target != Address::ZERO
            && self.target != crate::REGISTRY
            && call.to == Some(self.target)
            && self.selector.is_none_or(|s| call.data.starts_with(&s))
            && call.value <= self.value_cap
            && call.max_fee_per_gas <= self.fee_cap
    }
}

impl Binding {
    /// Reads `PQBinding[address]`, `None` for null.
    pub fn read<E>(
        address: Address,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Option<Self>, E> {
        let base = base(address);
        let meta = slot(base)?.to_be_bytes::<32>();
        if meta[13] != 1 {
            return Ok(None);
        }
        Ok(Some(Self {
            alg: meta[14],
            transition_mode: meta[15],
            migration_nonce: u64::from_be_bytes(meta[16..24].try_into().unwrap()),
            activate_height: u64::from_be_bytes(meta[24..].try_into().unwrap()),
            key_hash: slot(base + U256::from(1))?.to_be_bytes(),
        }))
    }

    /// The public key of `address`'s binding `self`. Keys are cached by
    /// their hash, so a transaction reads two slots rather than the 83 an
    /// ML-DSA-87 binding fills. `None` if the stored words do not hash to
    /// `key_hash`, which only corrupt state can cause.
    ///
    /// Which slots this reads depends on what the process has seen, so it
    /// is for reads that cost no gas; a metered one takes
    /// [`Binding::stored_key`].
    pub fn key<E>(
        &self,
        address: Address,
        slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Option<Arc<Vec<u8>>>, E> {
        if let Some(key) = keys().lock().unwrap().get(&self.key_hash) {
            return Ok(Some(key.clone()));
        }
        let Some(key) = self.stored_key(address, slot)?.map(Arc::new) else {
            return Ok(None);
        };
        let mut keys = keys().lock().unwrap();
        if keys.len() >= MAX_CACHED_KEYS {
            keys.clear();
        }
        keys.insert(self.key_hash, key.clone());
        Ok(Some(key))
    }

    /// [`Binding::key`] read from every slot of the key on every call, so
    /// each node reads the same slots and charges the same gas for them.
    pub fn stored_key<E>(
        &self,
        address: Address,
        mut slot: impl FnMut(U256) -> Result<U256, E>,
    ) -> Result<Option<Vec<u8>>, E> {
        let Some((len, _)) = lengths(self.alg) else {
            return Ok(None);
        };
        let base = base(address) + U256::from(2);
        let mut key = Vec::with_capacity(len.next_multiple_of(32));
        for i in 0..len.div_ceil(32) {
            key.extend_from_slice(&slot(base + U256::from(i))?.to_be_bytes::<32>());
        }
        key.truncate(len);
        Ok((keccak256(&key) == self.key_hash).then_some(key))
    }

    /// The slots and words that store `self` with public key `pk` for
    /// `address`, replacing a binding of algorithm `old` if there was one:
    /// a shorter key leaves no words of a longer one.
    pub fn words(&self, address: Address, pk: &[u8], old: Option<u8>) -> Vec<(U256, U256)> {
        let base = base(address);
        let mut meta = [0u8; 32];
        meta[13] = 1;
        meta[14] = self.alg;
        meta[15] = self.transition_mode;
        meta[16..24].copy_from_slice(&self.migration_nonce.to_be_bytes());
        meta[24..].copy_from_slice(&self.activate_height.to_be_bytes());
        let mut words = vec![
            (base, U256::from_be_bytes(meta)),
            (base + U256::from(1), U256::from_be_bytes(self.key_hash)),
        ];
        let chunks = slots(self.alg).max(old.map_or(0, slots)).saturating_sub(2);
        for i in 0..chunks as usize {
            let mut word = [0u8; 32];
            if let Some(chunk) = pk.chunks(32).nth(i) {
                word[..chunk.len()].copy_from_slice(chunk);
            }
            words.push((base + U256::from(2 + i), U256::from_be_bytes(word)));
        }
        words
    }
}

/// About 124 MiB of ML-DSA-87 keys.
const MAX_CACHED_KEYS: usize = 50_000;

type Keys = Mutex<HashMap<[u8; 32], Arc<Vec<u8>>>>;

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(Default::default)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use crate::{ML_DSA_65, ML_DSA_87, RETIRED, SLH_DSA_SHAKE_192F};

    type Store = HashMap<U256, U256>;

    fn read(store: &Store) -> impl FnMut(U256) -> Result<U256, Infallible> + '_ {
        |slot| Ok(store.get(&slot).copied().unwrap_or_default())
    }

    #[test]
    fn parameters_round_trip_and_an_unwritten_registry_is_inactive() {
        let mut store = Store::new();
        assert_eq!(Params::read(read(&store)), Ok(Params::inactive()));
        let mut unwritten = Store::new();
        unwritten.extend(Params::inactive().words());
        assert_eq!(Params::read(read(&unwritten)), Ok(Params::inactive()));
        let mut params = Params::genesis(0, NO_CUTOFF);
        params.admin = Address::repeat_byte(7);
        params.deprecations.insert(SLH_DSA_SHAKE_192F, 900);
        store.extend(params.words());
        assert_eq!(Params::read(read(&store)), Ok(params.clone()));
        assert!(params.accepts_new(ML_DSA_87) && !params.accepts_new(SLH_DSA_SHAKE_192F));
        assert!(!params.disabled(SLH_DSA_SHAKE_192F, 899));
        assert!(params.disabled(SLH_DSA_SHAKE_192F, 900));
        for alg in RETIRED {
            // Genesis cannot name a retired id, and its bit means nothing.
            assert_eq!(params.clone().allowing(alg), params);
            params.allowed |= 1 << alg;
            assert!(!params.allowed(alg) && params.disabled(alg, 0));
        }
        // An experiment is a scheme only where genesis names it.
        assert!(!params.allowed(ML_DSA_65) && params.disabled(ML_DSA_65, 0));
        let params = params.allowing(ML_DSA_65);
        assert!(params.accepts_new(ML_DSA_65) && params.allowed(ML_DSA_87));
        store.extend(params.words());
        assert_eq!(Params::read(read(&store)), Ok(params));
    }

    #[test]
    fn a_binding_round_trips_and_a_replacement_leaves_no_old_key_words() {
        let address = Address::repeat_byte(1);
        let mut store = Store::new();
        assert_eq!(Binding::read(address, read(&store)), Ok(None));
        let (long, _) = lengths(ML_DSA_87).unwrap();
        let long: Vec<u8> = (0..long).map(|i| i as u8 | 1).collect();
        let mut binding = Binding {
            alg: ML_DSA_87,
            transition_mode: 1,
            migration_nonce: 3,
            activate_height: u64::MAX,
            key_hash: keccak256(&long).0,
        };
        store.extend(binding.words(address, &long, None));
        assert_eq!(Binding::read(address, read(&store)), Ok(Some(binding)));
        assert_eq!(
            binding
                .key(address, read(&store))
                .unwrap()
                .unwrap()
                .as_slice(),
            long
        );
        // The key is cached by now, and a metered read still reads it all.
        let mut reads = 0;
        let counted = |slot| {
            reads += 1;
            read(&store)(slot)
        };
        assert_eq!(binding.stored_key(address, counted), Ok(Some(long.clone())));
        assert_eq!(reads, long.len().div_ceil(32));
        assert_eq!(
            Binding::read(Address::repeat_byte(2), read(&store)),
            Ok(None)
        );

        let short = vec![9u8; lengths(SLH_DSA_SHAKE_192F).unwrap().0];
        binding.alg = SLH_DSA_SHAKE_192F;
        binding.key_hash = keccak256(&short).0;
        store.extend(binding.words(address, &short, Some(ML_DSA_87)));
        assert_eq!(
            binding
                .key(address, read(&store))
                .unwrap()
                .unwrap()
                .as_slice(),
            short
        );
        let stored = store.values().filter(|w| !w.is_zero()).count();
        assert_eq!(stored, 4);

        // A key that does not hash to the stored hash is refused.
        binding.key_hash = [5; 32];
        assert_eq!(binding.key(address, read(&store)), Ok(None));
    }
}
