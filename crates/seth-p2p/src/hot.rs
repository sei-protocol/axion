//! Post-quantum committee signatures. A validator keeps its ed25519 key as
//! its name; once a committee's hot keys are installed, every signature it
//! makes as a committee member is ML-DSA under the hot key its offline
//! SLH-DSA-SHAKE-256s root key certified, and an ed25519 signature no longer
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
    /// The scheme of each epoch from the one named on, in epoch order: the
    /// first entry is the scheme from epoch 0.
    schedule: Vec<(u64, Scheme)>,
    /// Each validator's certified hot key in each scheduled scheme.
    keys: HashMap<(Scheme, [u8; 32]), Public>,
}

impl Hot {
    fn scheme_at(&self, epoch: u64) -> Scheme {
        let at = self.schedule.iter().rev().find(|(from, _)| *from <= epoch);
        at.unwrap_or(&self.schedule[0]).1
    }
}

/// The epoch this process's committee member has entered: what it signs
/// in, and what a signature that names no epoch is checked in.
static ENTERED: AtomicU64 = AtomicU64::new(0);
/// Signatures made and verified with hot keys, and the nanoseconds each took.
static SIGNED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static CHECKED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// The hot-key signatures this process made and those it verified, each
/// with the nanoseconds they took.
pub fn work() -> [(u64, u64); 2] {
    let read = |c: &[AtomicU64; 2]| (c[0].load(Relaxed), c[1].load(Relaxed));
    [read(&SIGNED), read(&CHECKED)]
}

/// Has this process sign in `epoch`'s scheme from now on.
pub fn enter(epoch: u64) {
    ENTERED.fetch_max(epoch, Relaxed);
}

static HOT: RwLock<Option<Hot>> = RwLock::new(None);
/// The signing keys expanded so far, by scheme and seed.
type Signers = HashMap<(Scheme, [u8; 32]), Arc<Key>>;
static SIGNERS: LazyLock<Mutex<Signers>> = LazyLock::new(Mutex::default);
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
/// `keys`, the certified hot keys of each validator, all of `scheme`.
pub fn install(scheme: Scheme, keys: impl IntoIterator<Item = ([u8; 32], Public)>) {
    install_schedule(vec![(0, scheme)], keys);
}

/// Whether `schedule`, in epoch order, only moves forward: it starts at
/// epoch 0, names one scheme an epoch, and never returns to a scheme it has
/// left. A scheme is left because it is no longer trusted, so its keys
/// retire at the switch and no later switch restores them.
pub fn forward_only(schedule: &[(u64, Scheme)]) -> Result<(), String> {
    if schedule.first().map(|(from, _)| *from) != Some(0) {
        return Err("the schedule does not start at epoch 0".into());
    }
    for (i, (from, scheme)) in schedule.iter().enumerate().skip(1) {
        let (before, last) = schedule[i - 1];
        if *from <= before {
            return Err(format!("two schemes from epoch {from}"));
        }
        if *scheme != last && schedule[..i].iter().any(|(_, s)| s == scheme) {
            return Err(format!(
                "epoch {from} restores {}, a scheme the schedule has left",
                scheme.name()
            ));
        }
    }
    Ok(())
}

/// Makes every committee signature of this process post-quantum: those of
/// an epoch are in the scheme `schedule` gives it, under the hot key each
/// validator has certified in that scheme. `schedule` starts at epoch 0.
pub fn install_schedule(
    mut schedule: Vec<(u64, Scheme)>,
    keys: impl IntoIterator<Item = ([u8; 32], Public)>,
) {
    schedule.sort_by_key(|(from, _)| *from);
    assert_eq!(forward_only(&schedule), Ok(()));
    let keys = keys
        .into_iter()
        .map(|(v, k)| ((k.scheme(), v), k))
        .collect();
    *HOT.write().unwrap_or_else(PoisonError::into_inner) = Some(Hot { schedule, keys });
}

/// The scheme committee members sign with in the epoch this process has
/// entered, if it is post-quantum.
pub fn scheme() -> Option<Scheme> {
    scheme_at(ENTERED.load(Relaxed))
}

/// The scheme committee members sign with in `epoch`, if it is post-quantum.
pub fn scheme_at(epoch: u64) -> Option<Scheme> {
    let hot = HOT.read().unwrap_or_else(PoisonError::into_inner);
    hot.as_ref().map(|hot| hot.scheme_at(epoch))
}

/// The signature of the validator with `seed` over `msg` under `tag`, in
/// the scheme of the epoch this process has entered.
pub fn sign_tagged(seed: &[u8; 32], tag: &[u8], msg: &[u8]) -> Vec<u8> {
    sign_in(ENTERED.load(Relaxed), seed, tag, msg)
}

fn sign_in(epoch: u64, seed: &[u8; 32], tag: &[u8], msg: &[u8]) -> Vec<u8> {
    let Some(scheme) = scheme_at(epoch) else {
        return ed25519::sign(seed, Some(tag), msg).to_vec();
    };
    let key = {
        let mut signers = SIGNERS.lock().unwrap_or_else(PoisonError::into_inner);
        let key = || Arc::new(Key::from_seed(scheme, &hot_seed(seed)));
        signers.entry((scheme, *seed)).or_insert_with(key).clone()
    };
    let started = Instant::now();
    let sig = key.sign(tag, msg);
    SIGNED[0].fetch_add(1, Relaxed);
    SIGNED[1].fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
    sig
}

/// The tag of a signature over the Merkle root of a batch of messages.
const BATCH_TAG: &[u8] = b"sei_giga_pq_vote_batch";

fn leaf(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0, tag.len() as u8])
        .chain_update(tag)
        .chain_update(msg)
        .finalize()
        .into()
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The consensus signatures of the validator with `seed` over each of
/// `msgs`, messages of `epoch`, made with one signature: over the root of
/// the Merkle tree of the messages. Each is that signature, the message's
/// place among `msgs.len()` and its path to the root, so it verifies alone
/// and names the one message it is over.
pub fn sign_batch_at(epoch: u64, seed: &[u8; 32], msgs: &[&[u8]]) -> Vec<Vec<u8>> {
    if msgs.len() < 2 || scheme_at(epoch).is_none() {
        return msgs.iter().map(|msg| sign_at(epoch, seed, msg)).collect();
    }
    let mut levels = vec![msgs.iter().map(|msg| leaf(TAG, msg)).collect::<Vec<_>>()];
    while levels.last().is_some_and(|l| l.len() > 1) {
        let last = levels.last().expect("a level");
        let next = last.chunks(2).map(|pair| match pair {
            [left, right] => node(left, right),
            // An odd node out rises as it is.
            _ => pair[0],
        });
        levels.push(next.collect());
    }
    let root = levels.last().expect("a root")[0];
    let sig = sign_in(epoch, seed, BATCH_TAG, &root);
    (0..msgs.len())
        .map(|index| {
            let mut out = sig.clone();
            out.extend((index as u32).to_be_bytes());
            out.extend((msgs.len() as u32).to_be_bytes());
            let mut at = index;
            for level in &levels[..levels.len() - 1] {
                if let Some(sibling) = level.get(at ^ 1) {
                    out.extend(sibling);
                }
                at /= 2;
            }
            out
        })
        .collect()
}

/// The root a batched signature's `rest`, what follows the scheme's
/// signature, gives for the message with `leaf`.
fn batch_root(mut hash: [u8; 32], rest: &[u8]) -> Option<[u8; 32]> {
    let (place, path) = rest.split_at_checked(8)?;
    let word = |b: &[u8]| u32::from_be_bytes(b.try_into().expect("four bytes")) as usize;
    let (mut at, mut width) = (word(&place[..4]), word(&place[4..]));
    let (path, []) = path.as_chunks::<32>() else {
        return None;
    };
    if at >= width {
        return None;
    }
    let mut path = path.iter();
    while width > 1 {
        if at ^ 1 < width {
            let sibling = path.next()?;
            hash = if at & 1 == 0 {
                node(&hash, sibling)
            } else {
                node(sibling, &hash)
            };
        }
        (at, width) = (at / 2, width.div_ceil(2));
    }
    path.next().is_none().then_some(hash)
}

/// The consensus signature of the validator with `seed` over `msg`.
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sign_tagged(seed, TAG, msg)
}

/// The consensus signature of the validator with `seed` over `msg`, a
/// message of `epoch`.
pub fn sign_at(epoch: u64, seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    sign_in(epoch, seed, TAG, msg)
}

/// Whether `sig` is `validator`'s signature over `msg` under `tag` in the
/// epoch this process has entered.
pub fn verify_tagged(validator: &[u8; 32], tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_in(Some(ENTERED.load(Relaxed)), validator, tag, msg, sig)
}

/// Whether `sig` is `validator`'s signature over `msg` under `tag` in the
/// epoch this process has entered, the one before or the one after: for a
/// message that names no epoch, which a peer an epoch apart may have
/// signed. A lane block and a handshake claim are such messages.
pub fn verify_tagged_near(validator: &[u8; 32], tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let entered = ENTERED.load(Relaxed);
    let near = [
        entered,
        entered.saturating_sub(1),
        entered.saturating_add(1),
    ];
    (near.iter()).any(|epoch| verify_in(Some(*epoch), validator, tag, msg, sig))
}

/// [`verify_tagged_near`] for a consensus message.
pub fn verify_near(validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_tagged_near(validator, TAG, msg, sig)
}

/// Whether `sig` is `validator`'s signature over `msg` under `tag`: under
/// its hot key in the scheme of `epoch` once hot keys are installed (in
/// any scheduled scheme without an epoch), ed25519 before. A key of a
/// scheme the schedule has left signs nothing in a later epoch.
fn verify_in(epoch: Option<u64>, validator: &[u8; 32], tag: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // A batched signature: the root's signature verifies once for every
    // message of the batch.
    let plain = epoch.and_then(scheme_at).map(|s| s.signature_len());
    match plain.and_then(|len| sig.split_at_checked(len)) {
        Some((sig, rest)) if !rest.is_empty() => batch_root(leaf(tag, msg), rest)
            .is_some_and(|root| verify_one(epoch, validator, BATCH_TAG, &root, sig)),
        _ => verify_one(epoch, validator, tag, msg, sig),
    }
}

fn verify_one(
    epoch: Option<u64>,
    validator: &[u8; 32],
    tag: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    let hot = HOT.read().unwrap_or_else(PoisonError::into_inner);
    let Some(hot) = hot.as_ref() else {
        let sig: Result<[u8; 64], _> = sig.try_into();
        return sig.is_ok_and(|sig| ed25519::verify(validator, Some(tag), msg, &sig));
    };
    let schemes: Vec<Scheme> = match epoch {
        Some(epoch) => vec![hot.scheme_at(epoch)],
        None => hot.schedule.iter().map(|(_, s)| *s).collect(),
    };
    let keys = schemes
        .iter()
        .filter(|s| sig.len() == s.signature_len())
        .filter_map(|s| hot.keys.get(&(*s, *validator)));
    let digest: [u8; 32] = Sha256::new()
        .chain_update(validator)
        .chain_update(
            epoch
                .map_or(u64::MAX, |e| hot.scheme_at(e) as u64)
                .to_be_bytes(),
        )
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
    let mut keys = keys.peekable();
    if keys.peek().is_none() {
        return false;
    }
    let valid = keys.any(|key| key.verify(tag, msg, sig));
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

/// Whether `sig` is `validator`'s consensus signature over `msg` in the
/// epoch this process has entered.
pub fn verify(validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_tagged(validator, TAG, msg, sig)
}

/// Whether `sig` is `validator`'s consensus signature over `msg`, a
/// message of `epoch`.
pub fn verify_at(epoch: u64, validator: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    verify_in(Some(epoch), validator, TAG, msg, sig)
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
    fn a_schedule_never_returns_to_a_scheme_it_has_left() {
        use Scheme::{MlDsa87, Slh192fShake};
        assert_eq!(forward_only(&[(0, MlDsa87), (2, Slh192fShake)]), Ok(()));
        assert_eq!(forward_only(&[(0, MlDsa87), (2, MlDsa87)]), Ok(()));
        // The rollback: the retired scheme may not sign again.
        let rollback = [(0, MlDsa87), (2, Slh192fShake), (4, MlDsa87)];
        assert!(forward_only(&rollback).unwrap_err().contains("restores"));
        assert!(forward_only(&[(1, MlDsa87)]).is_err());
        assert!(forward_only(&[(0, MlDsa87), (0, Slh192fShake)]).is_err());
        assert!(forward_only(&[]).is_err());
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
