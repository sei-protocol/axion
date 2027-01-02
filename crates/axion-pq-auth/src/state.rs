//! The registry's storage at [`REGISTRY`](crate::REGISTRY): the SIP-5
//! parameters in fixed slots and one binding per address.
//!
//! A binding at `base = keccak256(address || "SEI_PQ_BINDING")` fills
//! `base` with its fixed fields, `base + 1` with `keccak256(pk_pq)` and
//! `base + 2..` with `pk_pq` in 32-byte words, the last padded with zeros.
//! A binding is never erased, as SIP-5 requires.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};

use alloy_primitives::{keccak256, Address, U256};

pub use axion_state_layout::registry::DEPRECATIONS;
use axion_state_layout::registry::{
    ParameterWords, ADMIN, ALLOWED, DEPRECATE_NOTICE, DEPRECATION_SLOTS, MAX_AUTH_BYTES, MAX_PROBES,
};

use crate::{lengths, scheme, ML_DSA_65, NO_CUTOFF, SCHEMES, SLH_DSA_SHAKE_192F};

const _: () = {
    assert!(DEPRECATION_SLOTS.len() == SCHEMES.len());
    let mut i = 0;
    while i < SCHEMES.len() {
        assert!(DEPRECATION_SLOTS[i] == DEPRECATIONS + SCHEMES[i].id as u64);
        i += 1;
    }
};

/// The algorithms this client implements, the only ones governance can allow.
pub fn implemented() -> impl Iterator<Item = u8> {
    SCHEMES.iter().map(|scheme| scheme.id)
}

/// `MaxPQAuthBytesPerBlock` at genesis: 64 MiB, which must hold a binding's
/// three signatures of the longest scheme or no block could take one.
const GENESIS_AUTH_BYTES: u64 = 64 << 20;
const _: () = assert!(GENESIS_AUTH_BYTES >= 3 * crate::MAX_SIGNATURE as u64);

pub const GRANT: u8 = 0xe0;

pub fn grant_slot(address: Address) -> U256 {
    keccak256([address.as_slice(), b"SEI_PQ_RELAY"].concat()).into()
}

pub fn grant_words(version: u32, terms: &[u8]) -> Option<[U256; 4]> {
    let terms: &[u8; 101] = terms.try_into().ok()?;
    if terms[48] > 1 {
        return None;
    }
    let mut head = [0; 32];
    head[..4].copy_from_slice(&version.to_be_bytes());
    head[4..].copy_from_slice(&terms[..28]);
    let mut call = [0; 32];
    call[7..12].copy_from_slice(&terms[48..53]);
    call[12..].copy_from_slice(&terms[28..48]);
    Some([
        U256::from_be_bytes(head),
        U256::from_be_bytes(call),
        U256::from_be_slice(&terms[53..85]),
        U256::from_be_slice(&terms[85..]),
    ])
}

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

    /// Parameters with ML-DSA-65 and SLH-DSA-SHAKE-192f allowed by default,
    /// notice windows of 100 blocks, 8 probes and 64 MiB of authentication bytes a block.
    pub fn genesis(h_reg: u64, h_q: u64) -> Self {
        Self {
            h_reg,
            h_q,
            cutoff_notice: 0,
            deprecate_notice: 100,
            max_auth_bytes_per_block: GENESIS_AUTH_BYTES,
            max_create_probes: 8,
            admin: Address::ZERO,
            allowed: (1 << ML_DSA_65) | (1 << SLH_DSA_SHAKE_192F),
            deprecations: BTreeMap::new(),
        }
    }

    /// These parameters with the registered scheme `alg` allowed as well.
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
    pub fn read<E>(slot: impl FnMut(U256) -> Result<U256, E>) -> Result<Self, E> {
        let words = ParameterWords::read(slot)?;
        if !words.active() {
            return Ok(Self::inactive());
        }
        let mut params = Self {
            h_reg: 0,
            h_q: 0,
            cutoff_notice: 0,
            deprecate_notice: words.deprecate_notice.saturating_to(),
            max_auth_bytes_per_block: words.max_auth_bytes.saturating_to(),
            max_create_probes: words.max_probes.saturating_to(),
            admin: words.admin,
            allowed: words.allowed.saturating_to(),
            deprecations: BTreeMap::new(),
        };
        for (alg, word) in implemented().zip(words.deprecations) {
            let dep = word.saturating_to::<u64>();
            if dep != 0 {
                params.deprecations.insert(alg, dep);
            }
        }
        Ok(params)
    }

    /// The slots and words that store these parameters, for genesis and for
    /// a governance update.
    pub fn words(&self) -> Vec<(U256, U256)> {
        if self == &Self::inactive() {
            return Vec::new();
        }
        let mut words = vec![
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
    let mut buf = [0u8; 34];
    buf[..20].copy_from_slice(address.as_slice());
    buf[20..].copy_from_slice(b"SEI_PQ_BINDING");
    keccak256(buf).into()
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
        let shard = key_shard(&self.key_hash);
        if let Some(key) = shard.get(&self.key_hash) {
            KEY_CACHE_HITS.fetch_add(1, Relaxed);
            return Ok(Some(key));
        }
        KEY_CACHE_MISSES.fetch_add(1, Relaxed);
        // Read and validate all the words outside the shard lock.
        let Some(key) = self.stored_key(address, slot)? else {
            return Ok(None);
        };
        Ok(Some(shard.insert(self.key_hash, key)))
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
pub const MAX_CACHED_KEYS: usize = 50_000;
const KEY_SHARDS: usize = 64;
type KeyHash = [u8; 32];

static KEY_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static KEY_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static KEY_CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static KEY_CACHE_ENTRIES: AtomicU64 = AtomicU64::new(0);

/// Public-key cache `(hits, misses, evictions, current_entries, limit)`.
pub fn key_cache_stats() -> (u64, u64, u64, u64, usize) {
    (
        KEY_CACHE_HITS.load(Relaxed),
        KEY_CACHE_MISSES.load(Relaxed),
        KEY_CACHE_EVICTIONS.load(Relaxed),
        KEY_CACHE_ENTRIES.load(Relaxed),
        MAX_CACHED_KEYS,
    )
}

struct KeyShard {
    limit: usize,
    entries: Mutex<Entries>,
}

struct Entries {
    keys: HashMap<KeyHash, Arc<Vec<u8>>>,
    fifo: VecDeque<KeyHash>,
}

impl KeyShard {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            entries: Mutex::new(Entries {
                keys: HashMap::with_capacity(limit),
                fifo: VecDeque::with_capacity(limit),
            }),
        }
    }

    fn get(&self, hash: &KeyHash) -> Option<Arc<Vec<u8>>> {
        self.entries.lock().unwrap().keys.get(hash).cloned()
    }

    fn insert(&self, hash: KeyHash, key: Vec<u8>) -> Arc<Vec<u8>> {
        let key = Arc::new(key);
        let mut entries = self.entries.lock().unwrap();
        // Another reader may have filled the miss while we read the slots.
        // Keep one FIFO position per hash, even when the shard is full.
        if let Some(cached) = entries.keys.get(&hash) {
            return Arc::clone(cached);
        }
        let evicted = if entries.keys.len() == self.limit {
            let oldest = entries.fifo.pop_front().expect("full key shard");
            KEY_CACHE_EVICTIONS.fetch_add(1, Relaxed);
            entries.keys.remove(&oldest)
        } else {
            KEY_CACHE_ENTRIES.fetch_add(1, Relaxed);
            None
        };
        entries.fifo.push_back(hash);
        entries.keys.insert(hash, Arc::clone(&key));
        drop(entries);
        drop(evicted);
        key
    }
}

fn key_shard(hash: &KeyHash) -> &'static KeyShard {
    static SHARDS: [OnceLock<KeyShard>; KEY_SHARDS] = [const { OnceLock::new() }; KEY_SHARDS];
    let i = usize::from(hash[0]) % KEY_SHARDS;
    SHARDS[i].get_or_init(|| {
        let extra = usize::from(i < MAX_CACHED_KEYS % KEY_SHARDS);
        KeyShard::new(MAX_CACHED_KEYS / KEY_SHARDS + extra)
    })
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use crate::{ML_DSA_44, ML_DSA_65, ML_DSA_87, RETIRED, SLH_DSA_SHAKE_192F};

    type Store = HashMap<U256, U256>;

    fn read(store: &Store) -> impl FnMut(U256) -> Result<U256, Infallible> + '_ {
        |slot| Ok(store.get(&slot).copied().unwrap_or_default())
    }

    #[test]
    fn key_shards_split_the_full_cache_budget() {
        let mut total = 0;
        for i in 0..KEY_SHARDS {
            total += key_shard(&[i as u8; 32]).limit;
        }
        assert_eq!(total, MAX_CACHED_KEYS);
    }

    #[test]
    fn a_late_duplicate_insert_keeps_the_original_fifo_position() {
        let shard = KeyShard::new(2);
        let first = shard.insert([1; 32], vec![1]);
        let second = shard.insert([2; 32], vec![2]);
        // A second miss for the first key completes after the shard fills.
        let again = shard.insert([1; 32], vec![1]);
        assert!(Arc::ptr_eq(&again, &first));
        assert_eq!(shard.get(&[2; 32]), Some(second.clone()));

        let third = shard.insert([3; 32], vec![3]);
        assert_eq!(shard.get(&[1; 32]), None);
        assert_eq!(shard.get(&[2; 32]), Some(second));
        assert_eq!(shard.get(&[3; 32]), Some(third));
    }

    #[test]
    fn parameters_round_trip_and_an_unwritten_registry_is_inactive() {
        let mut store = Store::new();
        assert_eq!(Params::read(read(&store)), Ok(Params::inactive()));
        let mut unwritten = Store::new();
        unwritten.extend(Params::inactive().words());
        assert_eq!(Params::read(read(&unwritten)), Ok(Params::inactive()));
        let mut params = Params::genesis(0, 0);
        params.admin = Address::repeat_byte(7);
        params.deprecations.insert(SLH_DSA_SHAKE_192F, 900);
        store.extend(params.words());
        for slot in 0..3 {
            store.insert(U256::from(slot), U256::MAX);
        }
        assert_eq!(Params::read(read(&store)), Ok(params.clone()));
        assert_eq!(
            params.allowed,
            (1u64 << ML_DSA_65) | (1u64 << SLH_DSA_SHAKE_192F)
        );
        assert!(params.allowed(ML_DSA_65) && params.allowed(SLH_DSA_SHAKE_192F));
        assert!(!params.allowed(ML_DSA_44));
        assert!(!params.allowed(ML_DSA_87));
        assert!(params.accepts_new(ML_DSA_65) && !params.accepts_new(SLH_DSA_SHAKE_192F));
        assert!(!params.disabled(SLH_DSA_SHAKE_192F, 899));
        assert!(params.disabled(SLH_DSA_SHAKE_192F, 900));
        for alg in RETIRED {
            // Genesis cannot name a retired id, and its bit means nothing.
            assert_eq!(params.clone().allowing(alg), params);
            params.allowed |= 1u64 << alg;
            assert!(!params.allowed(alg) && params.disabled(alg, 0));
        }
        let params = params.allowing(ML_DSA_87).allowing(ML_DSA_44);
        assert!(params.accepts_new(ML_DSA_87) && params.allowed(ML_DSA_65));
        assert!(params.accepts_new(ML_DSA_44));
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
        // A warm lookup needs no slots. A metered read still reads them all.
        let cached = binding.key(address, |_| Err(())).unwrap();
        assert_eq!(cached.as_deref(), Some(&long));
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

    #[test]
    fn key_cache_stats_counts_evictions_on_fifo_rollover() {
        let before = key_cache_stats();
        let shard = KeyShard::new(2);
        shard.insert([10; 32], vec![1]);
        shard.insert([11; 32], vec![2]);
        shard.insert([12; 32], vec![3]);
        let after = key_cache_stats();
        assert!(after.2 > before.2, "expected FIFO eviction to be counted");
        assert_eq!(after.4, MAX_CACHED_KEYS);
    }
}
