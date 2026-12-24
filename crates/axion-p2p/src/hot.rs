//! Post-quantum committee signatures. A validator keeps its ed25519 key as
//! its name; once a committee's hot keys are installed, every signature it
//! makes as a committee member uses a hot key its offline
//! SLH-DSA-SHAKE-192f root key certified, and an ed25519 signature no longer
//! verifies. A signature names its signer by the 32-byte validator key, so
//! no hot key travels with it.
//!
//! The hot keys are process-wide: a process follows one network.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use axion_pq::hot::{Key, Public, Scheme};
use axion_pq::root;
use sha2::{Digest, Sha256};

use crate::ed25519;
use crate::verify::TAG;

/// The context every hot-key certificate is signed under.
const CERT_TAG: &[u8] = b"sei_giga_pq_hot_cert";

/// How many valid signatures `verify` remembers: every vote of a hundred
/// validators over some hundred lane blocks.
const REMEMBERED: usize = 16_384;

/// Activation epochs, in the order specified by the network.
#[derive(Debug, PartialEq, Eq)]
pub struct Schedule(Vec<(u64, Scheme)>);

impl Schedule {
    pub fn uses_shake(&self) -> bool {
        self.0.iter().any(|e| e.1 == Scheme::Shake192f)
    }

    pub fn new(entries: Vec<(u64, Scheme)>) -> Result<Self, &'static str> {
        if entries.first().map(|e| e.0) != Some(0) {
            return Err("pq_consensus must start at epoch 0");
        }
        for (i, &(epoch, scheme)) in entries.iter().enumerate().skip(1) {
            if epoch <= entries[i - 1].0 {
                return Err("pq_consensus epochs must strictly increase");
            }
            if entries[..i].iter().any(|e| e.1 == scheme) {
                return Err("pq_consensus must not repeat a scheme");
            }
        }
        Ok(Self(entries))
    }

    pub fn at(&self, epoch: u64) -> Scheme {
        self.0[self.0.partition_point(|e| e.0 <= epoch) - 1].1
    }

    pub fn required(&self) -> impl Iterator<Item = Scheme> + '_ {
        self.0
            .iter()
            .map(|e| e.1)
            .filter(|s| *s != Scheme::Shake192f)
            .chain([Scheme::Shake192f])
    }
}

type KeyId = (Scheme, [u8; 32]);

struct Hot {
    chain_id: u64,
    schedule: Schedule,
    keys: HashMap<KeyId, Public>,
}

static HOT: OnceLock<Hot> = OnceLock::new();
static SIGNERS: LazyLock<Mutex<HashMap<KeyId, Arc<Key>>>> = LazyLock::new(Mutex::default);
static VERIFIED: LazyLock<Mutex<Remembered>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Remembered {
    set: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

/// A root key's statement that `hot` signs for `validator` from `serial` on.
/// A root key signs a higher serial to rotate its hot key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub scheme: Scheme,
    pub serial: u64,
    pub hot: Vec<u8>,
    pub sig: Vec<u8>,
}

impl Cert {
    fn message(validator: &[u8; 32], scheme: Scheme, serial: u64, hot: &[u8]) -> Vec<u8> {
        [
            &[CERT_TAG.len() as u8][..],
            CERT_TAG,
            validator,
            &[scheme as u8],
            &serial.to_be_bytes(),
            hot,
        ]
        .concat()
    }

    /// Certifies the hot key of the validator with `seed` under `root`.
    pub fn issue(root: &root::Key, seed: &[u8; 32], scheme: Scheme, serial: u64) -> Self {
        let hot = hot_key(scheme, seed).public();
        Self::certify(root, &ed25519::public(seed), scheme, serial, hot)
    }

    /// Certifies `hot` as `validator`'s hot key from `serial` on: the first
    /// certificate, or a rotation to a new key under a higher serial.
    pub fn certify(
        root: &root::Key,
        validator: &[u8; 32],
        scheme: Scheme,
        serial: u64,
        hot: Vec<u8>,
    ) -> Self {
        let sig = root.sign(&Self::message(validator, scheme, serial, &hot));
        Self {
            scheme,
            serial,
            hot,
            sig,
        }
    }

    /// The unique hot key at the highest valid serial, or `None` if absent
    /// or ambiguous. Use [`Self::try_newest`] to diagnose a conflict.
    pub fn newest<'a>(
        certs: impl IntoIterator<Item = &'a Cert>,
        root: &[u8; root::PUBLIC_LEN],
        validator: &[u8; 32],
        scheme: Scheme,
    ) -> Option<Public> {
        Self::try_newest(certs, root, validator, scheme)
            .ok()
            .flatten()
    }

    /// Select the newest key certified by this root for this validator and
    /// scheme. If the highest valid serial names distinct keys, return that
    /// serial as an error. Never break ties by input order or fall back to
    /// an older serial on conflict.
    pub fn try_newest<'a>(
        certs: impl IntoIterator<Item = &'a Cert>,
        root: &[u8; root::PUBLIC_LEN],
        validator: &[u8; 32],
        scheme: Scheme,
    ) -> Result<Option<Public>, u64> {
        let mut certs: Vec<&Cert> = certs.into_iter().filter(|c| c.scheme == scheme).collect();
        certs.sort_by_key(|c| std::cmp::Reverse(c.serial));
        let mut candidates = certs.into_iter();
        let Some((cert, key)) = candidates.find_map(|c| c.verify(root, validator).map(|k| (c, k)))
        else {
            return Ok(None);
        };
        for other in candidates.take_while(|c| c.serial == cert.serial) {
            if other.hot != cert.hot && other.verify(root, validator).is_some() {
                return Err(cert.serial);
            }
        }
        Ok(Some(key))
    }

    /// `scheme || serial || hot key || root signature`.
    pub fn encode(&self) -> Vec<u8> {
        [
            &[self.scheme as u8][..],
            &self.serial.to_be_bytes(),
            &self.hot,
            &self.sig,
        ]
        .concat()
    }

    /// Reads `encode`'s bytes, refusing any length but the scheme's.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let scheme = Scheme::from_id(*bytes.first()?)?;
        let key_end = 9 + scheme.public_len();
        if bytes.len() != key_end + root::SIGNATURE_LEN {
            return None;
        }
        Some(Self {
            scheme,
            serial: u64::from_be_bytes(bytes[1..9].try_into().unwrap()),
            hot: bytes[9..key_end].to_vec(),
            sig: bytes[key_end..].to_vec(),
        })
    }

    /// The hot key, if `root` certified it for `validator`.
    pub fn verify(&self, root: &[u8; root::PUBLIC_LEN], validator: &[u8; 32]) -> Option<Public> {
        let message = Self::message(validator, self.scheme, self.serial, &self.hot);
        let hot = Public::new(self.scheme, &self.hot)?;
        root::verify(root, &message, &self.sig).then_some(hot)
    }
}

/// Derive a hot key from the validator seed. SHAKE expands the seed with
/// its own hot-key domain. Keep the existing ML-DSA key derivation.
pub fn hot_key(scheme: Scheme, seed: &[u8; 32]) -> Key {
    if scheme == Scheme::Shake192f {
        return Key::from_seed(scheme, seed);
    }
    let derived = Sha256::new()
        .chain_update(b"sei_giga_pq_hot_seed")
        .chain_update(seed)
        .finalize()
        .into();
    Key::from_seed(scheme, &derived)
}

/// Installs the scheme schedule and certified keys before opening any
/// connections. Until then, tagged signing and verification use Ed25519.
/// Loading replacement certificates requires restarting the process.
pub fn install(
    chain_id: u64,
    schedule: Schedule,
    keys: impl IntoIterator<Item = ([u8; 32], Public)>,
) -> Result<(), &'static str> {
    let mut registered = HashMap::new();
    let mut public_keys = HashSet::new();
    for (validator, key) in keys {
        if !public_keys.insert(key.bytes().to_vec()) {
            return Err("duplicate PQ public key");
        }
        if registered.insert((key.scheme(), validator), key).is_some() {
            return Err("duplicate validator hot key");
        }
    }
    if registered.is_empty()
        || registered.keys().any(|&(_, validator)| {
            schedule
                .required()
                .any(|scheme| !registered.contains_key(&(scheme, validator)))
        })
    {
        return Err("incomplete PQ committee");
    }
    HOT.set(Hot {
        chain_id,
        schedule,
        keys: registered,
    })
    .map_err(|_| "PQ committee already installed")
}

pub(crate) fn chain_id() -> Option<u64> {
    HOT.get().map(|hot| hot.chain_id)
}

/// Whether the validator has every required key on the configured PQ chain.
pub fn has_keys(validator: &[u8; 32]) -> bool {
    HOT.get().is_none_or(|hot| {
        hot.schedule
            .required()
            .all(|scheme| hot.keys.contains_key(&(scheme, *validator)))
    })
}

pub fn enabled() -> bool {
    HOT.get().is_some()
}

pub(crate) fn shake_scheduled() -> bool {
    HOT.get().is_some_and(|hot| hot.schedule.uses_shake())
}

/// Resolve all of a validator's keys before publishing any of them. An
/// omitted scheme retains the original derivation from the validator seed.
pub fn install_signer(seed: &[u8; 32], mut keys: HashMap<Scheme, Key>) -> Result<(), String> {
    let Some(hot) = HOT.get() else {
        return if keys.is_empty() {
            Ok(())
        } else {
            Err("validator.hot_keys requires a PQ committee".into())
        };
    };
    for scheme in keys.keys() {
        if !hot.schedule.required().any(|s| s == *scheme) {
            return Err(format!(
                "validator.hot_keys contains unused scheme {scheme:?}"
            ));
        }
    }
    let validator = ed25519::public(seed);
    for scheme in hot.schedule.required() {
        let key = keys.entry(scheme).or_insert_with(|| hot_key(scheme, seed));
        if !hot.certified(validator, scheme, key) {
            return Err(format!(
                "validator hot key for {scheme:?} does not match its certificate"
            ));
        }
    }
    let mut signers = SIGNERS.lock().unwrap_or_else(PoisonError::into_inner);
    signers.extend(
        keys.into_iter()
            .map(|(scheme, key)| ((scheme, *seed), Arc::new(key))),
    );
    Ok(())
}

impl Hot {
    fn certified(&self, validator: [u8; 32], scheme: Scheme, key: &Key) -> bool {
        key.scheme() == scheme
            && self
                .keys
                .get(&(scheme, validator))
                .is_some_and(|k| k.bytes() == key.public())
    }
}

fn signer(scheme: Scheme, seed: &[u8; 32]) -> Arc<Key> {
    let mut signers = SIGNERS.lock().unwrap_or_else(PoisonError::into_inner);
    signers
        .entry((scheme, *seed))
        .or_insert_with(|| Arc::new(hot_key(scheme, seed)))
        .clone()
}

/// A member needs to be able to sign with every registered key, not just
/// the active one, before joining consensus.
pub fn check_signer(seed: &[u8; 32]) -> Result<(), &'static str> {
    if let Some(hot) = HOT.get() {
        let validator = ed25519::public(seed);
        for scheme in hot.schedule.required() {
            let cached = SIGNERS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(scheme, *seed))
                .cloned();
            let key = cached.unwrap_or_else(|| Arc::new(hot_key(scheme, seed)));
            if !hot.certified(validator, scheme, &key) {
                return Err("validator key does not match certified PQ hot keys");
            }
        }
    }
    Ok(())
}

/// Binds the store to the complete scheme schedule, not to hot keys or serials.
pub fn fingerprint(out: &mut Vec<u8>) {
    if let Some(hot) = HOT.get() {
        out.extend_from_slice(b"pq-committee-v1");
        for (epoch, scheme) in &hot.schedule.0 {
            out.extend_from_slice(&epoch.to_be_bytes());
            out.push(*scheme as u8);
        }
    }
}

/// Signs `msg` with the active committee scheme for `epoch` under FIPS 204/205
/// context `ctx` (or Ed25519ctx when PQ hot keys are not installed).
pub fn sign_context(epoch: u64, seed: &[u8; 32], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let Some(hot) = HOT.get() else {
        return ed25519::sign(seed, Some(ctx), msg).to_vec();
    };
    let key = signer(hot.schedule.at(epoch), seed);
    key.sign_with_context(ctx, msg)
}

/// Verifies `sig` over `msg` under FIPS 204/205 context `ctx` using `validator`'s
/// active committee key for `epoch` (or Ed25519ctx when PQ hot keys are not installed).
pub fn verify_context(
    epoch: u64,
    validator: &[u8; 32],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let Some(hot) = HOT.get() else {
        let sig: Result<[u8; 64], _> = sig.try_into();
        return sig.is_ok_and(|sig| ed25519::verify(validator, Some(ctx), msg, &sig));
    };
    let scheme = hot.schedule.at(epoch);
    let Some(key) = hot.keys.get(&(scheme, *validator)) else {
        return false;
    };
    key.verify_with_context(ctx, msg, sig)
}

/// Expected committee signature length in bytes for `epoch`.
pub fn signature_len(epoch: u64) -> usize {
    HOT.get()
        .map_or(64, |hot| hot.schedule.at(epoch).signature_len())
}

/// Signs an epochless validator claim with the final scheduled scheme so
/// the signature does not depend on either peer's current epoch.
pub fn sign_tagged(seed: &[u8; 32], tag: &[u8], msg: &[u8]) -> Vec<u8> {
    sign_in(u64::MAX, seed, Some(tag), msg)
}

fn sign_in(epoch: u64, seed: &[u8; 32], tag: Option<&[u8]>, msg: &[u8]) -> Vec<u8> {
    let Some(hot) = HOT.get() else {
        return ed25519::sign(seed, Some(tag.unwrap_or(TAG)), msg).to_vec();
    };
    let key = signer(hot.schedule.at(epoch), seed);
    match tag {
        Some(tag) => key.sign(tag, msg),
        None => key.sign_consensus(msg),
    }
}

pub fn sign(epoch: u64, seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sign_in(epoch, seed, None, msg)
}

/// Checks the validator claim with the same final scheme from startup onward.
pub fn verify_tagged(validator: &[u8; 32], tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_in(u64::MAX, validator, Some(tag), msg, sig)
}

fn verify_in(epoch: u64, validator: &[u8; 32], tag: Option<&[u8]>, msg: &[u8], sig: &[u8]) -> bool {
    let Some(hot) = HOT.get() else {
        let sig: Result<[u8; 64], _> = sig.try_into();
        return sig
            .is_ok_and(|sig| ed25519::verify(validator, Some(tag.unwrap_or(TAG)), msg, &sig));
    };
    let scheme = hot.schedule.at(epoch);
    let Some(key) = hot.keys.get(&(scheme, *validator)) else {
        return false;
    };
    let domain = tag.unwrap_or_default();
    if sig.len() != scheme.signature_len() || domain.len() > u8::MAX as usize {
        return false;
    }
    let digest: [u8; 32] = Sha256::new()
        .chain_update([scheme as u8])
        .chain_update(validator)
        .chain_update([u8::from(tag.is_some()), domain.len() as u8])
        .chain_update(domain)
        .chain_update((msg.len() as u64).to_be_bytes())
        .chain_update(msg)
        .chain_update(sig)
        .finalize()
        .into();
    let remembered = || VERIFIED.lock().unwrap_or_else(PoisonError::into_inner);
    if remembered().set.contains(&digest) {
        return true;
    }
    if !match tag {
        Some(tag) => key.verify(tag, msg, sig),
        None => axion_pq::account::verify(scheme as u8, key.bytes(), msg, sig),
    } {
        return false;
    }
    let mut r = remembered();
    if r.set.insert(digest) {
        if r.order.len() == REMEMBERED {
            if let Some(old) = r.order.pop_front() {
                r.set.remove(&old);
            }
        }
        r.order.push_back(digest);
    }
    true
}

/// Whether `sig` is `validator`'s consensus signature over `msg`.
pub fn verify(epoch: u64, validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_in(epoch, validator, None, msg, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_binds_one_hot_key_to_one_validator() {
        let (seed, root) = ([7; 32], root::Key::from_seed(&[8; 32]));
        let cert = Cert::issue(&root, &seed, Scheme::MlDsa65, 3);
        let validator = ed25519::public(&seed);
        assert_eq!(Cert::decode(&cert.encode()), Some(cert.clone()));
        assert!(cert.verify(&root.public(), &validator).is_some());

        assert!(cert
            .verify(&root.public(), &ed25519::public(&[9; 32]))
            .is_none());
        let other = root::Key::from_seed(&[10; 32]).public();
        assert!(cert.verify(&other, &validator).is_none());
        let later = Cert {
            serial: 4,
            ..cert.clone()
        };
        assert!(later.verify(&root.public(), &validator).is_none());
        let mut short = cert.encode();
        short.pop();
        assert_eq!(Cert::decode(&short), None);
    }

    #[test]
    fn only_conflicts_at_the_highest_valid_serial_are_fatal() {
        let (seed, root) = ([7; 32], root::Key::from_seed(&[8; 32]));
        let (validator, scheme) = (ed25519::public(&seed), Scheme::MlDsa65);
        let first = Cert::issue(&root, &seed, scheme, 1);
        let a = Cert::issue(&root, &seed, scheme, 2);
        let other = Cert::issue(&root, &[9; 32], scheme, 2);
        let b = Cert::certify(&root, &validator, scheme, 2, other.hot.clone());
        let newer = Cert::issue(&root, &seed, scheme, 3);
        let select = |certs: &[&Cert]| {
            Cert::try_newest(certs.iter().copied(), &root.public(), &validator, scheme)
                .map(|key| key.map(|k| k.bytes().to_vec()))
        };
        assert_eq!(select(&[&first, &a, &b]), Err(2));
        assert_eq!(select(&[&b, &a, &first]), Err(2));
        assert!(Cert::newest([&a, &b], &root.public(), &validator, scheme).is_none());
        assert_eq!(select(&[&a, &a, &other]), Ok(Some(a.hot.clone())));
        assert_eq!(select(&[&other, &a]), Ok(Some(a.hot.clone())));
        assert_eq!(select(&[&a, &b, &newer]), Ok(Some(newer.hot.clone())));
        assert_eq!(select(&[&other]), Ok(None));
    }

    #[test]
    fn the_root_key_rotates_a_hot_key_by_a_higher_serial() {
        let (seed, root) = ([7; 32], root::Key::from_seed(&[8; 32]));
        let (validator, scheme) = (ed25519::public(&seed), Scheme::MlDsa65);
        let first = Cert::issue(&root, &seed, scheme, 0);
        let rotated_key = Key::from_seed(scheme, &[9; 32]).public();
        let rotated = Cert::certify(&root, &validator, scheme, 1, rotated_key.clone());
        let newest = |certs: &[&Cert]| {
            let hot = Cert::newest(certs.iter().copied(), &root.public(), &validator, scheme);
            hot.map(|hot| hot.bytes().to_vec())
        };
        assert_eq!(newest(&[&first]), Some(first.hot.clone()));
        assert_eq!(newest(&[&first, &rotated]), Some(rotated_key.clone()));
        assert_eq!(newest(&[&rotated, &first]), Some(rotated_key.clone()));

        // Only the root key rotates: a higher serial under another root, or
        // with its key swapped, changes nothing.
        let other = root::Key::from_seed(&[10; 32]);
        let forged = Cert::certify(&other, &validator, scheme, 2, first.hot.clone());
        let swapped = Cert {
            hot: first.hot.clone(),
            serial: 3,
            ..rotated.clone()
        };
        assert_eq!(
            newest(&[&first, &rotated, &forged, &swapped]),
            Some(rotated_key)
        );
        // Nor does a certificate of another scheme.
        assert_eq!(
            Cert::newest([&first], &root.public(), &validator, Scheme::MlDsa87).map(drop),
            None
        );
        assert_eq!(newest(&[]), None);
    }
}
