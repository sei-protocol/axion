//! Post-quantum committee signatures. A validator keeps its ed25519 key as
//! its name; once a committee's hot keys are installed, every signature it
//! makes as a committee member is ML-DSA under the hot key its offline
//! SLH-DSA-SHA2-256s root key certified, and an ed25519 signature no longer
//! verifies. A signature names its signer by the 32-byte validator key, so
//! no ML-DSA key travels with it.
//!
//! The hot keys are process-wide: a process follows one network.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};
use std::time::Instant;

use seth_pq::hot::{Key, Public, Scheme};
use seth_pq::root;
use sha2::{Digest, Sha256};

use crate::ed25519;
use crate::verify::TAG;

/// The context every hot-key certificate is signed under.
const CERT_TAG: &[u8] = b"sei_giga_pq_hot_cert";

/// How many valid signatures `verify` remembers: every vote of a hundred
/// validators over some hundred lane blocks.
const REMEMBERED: usize = 16_384;

struct Hot {
    scheme: Scheme,
    keys: HashMap<[u8; 32], Public>,
}

static HOT: RwLock<Option<Hot>> = RwLock::new(None);
/// Hot-key signatures made, and the nanoseconds making them took.
static SIGNED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Hot-key signatures verified, and the nanoseconds verifying them took.
static CHECKED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// The hot-key signatures this process made and those it verified, each
/// with the nanoseconds they took.
pub fn work() -> [(u64, u64); 2] {
    let read = |c: &[AtomicU64; 2]| (c[0].load(Relaxed), c[1].load(Relaxed));
    [read(&SIGNED), read(&CHECKED)]
}
static SIGNERS: LazyLock<Mutex<HashMap<[u8; 32], Arc<Key>>>> = LazyLock::new(Mutex::default);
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
        let hot = Key::from_seed(scheme, &hot_seed(seed)).public();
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

    /// The hot key `validator` signs with: that of the certificate with the
    /// highest serial among those of `certs` that `root` signed for it in
    /// `scheme`. A certificate that does not verify is passed over, so
    /// nobody but the root key retires a hot key.
    pub fn newest<'a>(
        certs: impl IntoIterator<Item = &'a Cert>,
        root: &[u8; root::PUBLIC_LEN],
        validator: &[u8; 32],
        scheme: Scheme,
    ) -> Option<Public> {
        let mut certs: Vec<&Cert> = certs.into_iter().filter(|c| c.scheme == scheme).collect();
        certs.sort_by_key(|c| std::cmp::Reverse(c.serial));
        certs.into_iter().find_map(|c| c.verify(root, validator))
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

/// The seed of the hot key of the validator with ed25519 `seed`. A
/// production validator keeps an independent hot seed; deriving it keeps
/// this network's key files those of a classical one.
pub fn hot_seed(seed: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"sei_giga_pq_hot_seed")
        .chain_update(seed)
        .finalize()
        .into()
}

/// Makes every committee signature of this process post-quantum under
/// `keys`, the certified hot key of each validator, all of `scheme`.
pub fn install(scheme: Scheme, keys: impl IntoIterator<Item = ([u8; 32], Public)>) {
    let keys = keys.into_iter().collect();
    *HOT.write().unwrap_or_else(PoisonError::into_inner) = Some(Hot { scheme, keys });
}

/// The scheme committee members sign with, if it is post-quantum.
pub fn scheme() -> Option<Scheme> {
    let hot = HOT.read().unwrap_or_else(PoisonError::into_inner);
    hot.as_ref().map(|hot| hot.scheme)
}

/// The signature of the validator with `seed` over `msg` under `tag`.
pub fn sign_tagged(seed: &[u8; 32], tag: &[u8], msg: &[u8]) -> Vec<u8> {
    let Some(scheme) = scheme() else {
        return ed25519::sign(seed, Some(tag), msg).to_vec();
    };
    let key = {
        let mut signers = SIGNERS.lock().unwrap_or_else(PoisonError::into_inner);
        let key = || Arc::new(Key::from_seed(scheme, &hot_seed(seed)));
        signers.entry(*seed).or_insert_with(key).clone()
    };
    let started = Instant::now();
    let sig = key.sign(tag, msg);
    SIGNED[0].fetch_add(1, Relaxed);
    SIGNED[1].fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    sig
}

/// The consensus signature of the validator with `seed` over `msg`.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sign_tagged(seed, TAG, msg)
}

/// Whether `sig` is `validator`'s signature over `msg` under `tag`: ML-DSA
/// under its hot key once hot keys are installed, ed25519 before.
pub fn verify_tagged(validator: &[u8; 32], tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let hot = HOT.read().unwrap_or_else(PoisonError::into_inner);
    let Some(hot) = hot.as_ref() else {
        let sig: Result<[u8; 64], _> = sig.try_into();
        return sig.is_ok_and(|sig| ed25519::verify(validator, Some(tag), msg, &sig));
    };
    let Some(key) = hot.keys.get(validator) else {
        return false;
    };
    if sig.len() != hot.scheme.signature_len() {
        return false;
    }
    let digest: [u8; 32] = Sha256::new()
        .chain_update(validator)
        .chain_update([tag.len() as u8])
        .chain_update(tag)
        .chain_update((msg.len() as u64).to_be_bytes())
        .chain_update(msg)
        .chain_update(sig)
        .finalize()
        .into();
    let remembered = || VERIFIED.lock().unwrap_or_else(PoisonError::into_inner);
    if remembered().set.contains(&digest) {
        return true;
    }
    let started = Instant::now();
    let valid = key.verify(tag, msg, sig);
    CHECKED[0].fetch_add(1, Relaxed);
    CHECKED[1].fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    if !valid {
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
pub fn verify(validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_tagged(validator, TAG, msg, sig)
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
