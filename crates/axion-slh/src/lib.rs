#![cfg(feature = "pq")]

//! SLH-DSA signing for the SHAKE parameter sets of FIPS 205, with the FORS
//! trees and the XMSS leaves of every hypertree layer computed on a bounded
//! number of threads. Each of them depends only on the keys and on indices
//! the message digest gives, so the signature is the one Algorithm 19
//! produces serially, byte for byte. Verification is left to the library.
//!
//! [`Signer`] is the SLH-DSA-SHAKE-192f key a node signs with. It signs with
//! the RustCrypto `slh-dsa` library unless `AXION_SLH_SIGN_THREADS` asks for
//! threads. Both crates are unaudited. A [`Key`] wipes its secret seeds when
//! it is dropped, and signing wipes the WOTS+ chain values it keeps, but not
//! the other values it derives from the secret seed.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};

use shake::{ExtendableOutput, Shake256, Update};
use slh_dsa::Shake192f;
use zeroize::Zeroizing;

/// A SHAKE parameter set of FIPS 205 Table 2, with `lg_w` 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    name: &'static str,
    n: usize,
    h: usize,
    d: usize,
    a: usize,
    k: usize,
    m: usize,
}

pub const SHAKE_192F: Params = Params::new("SLH-DSA-SHAKE-192f", 24, 66, 22, 8, 33, 42);
pub const SHAKE_192S: Params = Params::new("SLH-DSA-SHAKE-192s", 24, 63, 7, 14, 17, 39);
pub const SHAKE_256F: Params = Params::new("SLH-DSA-SHAKE-256f", 32, 68, 17, 9, 35, 49);
pub const SHAKE_256S: Params = Params::new("SLH-DSA-SHAKE-256s", 32, 64, 8, 14, 22, 47);

const W: usize = 16;
const LEN2: usize = 3;
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

impl Params {
    const fn new(
        name: &'static str,
        n: usize,
        h: usize,
        d: usize,
        a: usize,
        k: usize,
        m: usize,
    ) -> Self {
        Self {
            name,
            n,
            h,
            d,
            a,
            k,
            m,
        }
    }

    /// The height of each XMSS tree.
    const fn hp(&self) -> usize {
        self.h / self.d
    }

    /// The number of WOTS+ chains.
    const fn len(&self) -> usize {
        2 * self.n + LEN2
    }

    pub const fn signature_len(&self) -> usize {
        self.n * (1 + self.k * (1 + self.a) + self.d * (self.len() + self.hp()))
    }
}

/// An address, FIPS 205 §4.2.
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    fn new(layer: u32, tree: u64) -> Self {
        let mut a = [0; 32];
        a[..4].copy_from_slice(&layer.to_be_bytes());
        a[8..16].copy_from_slice(&tree.to_be_bytes());
        Self(a)
    }

    /// Sets the type and key pair, and clears the two words after them.
    fn of(mut self, kind: u32, key_pair: u32) -> Self {
        self.0[16..20].copy_from_slice(&kind.to_be_bytes());
        self.0[20..24].copy_from_slice(&key_pair.to_be_bytes());
        self.0[24..].fill(0);
        self
    }

    /// Sets the chain address or tree height, and the hash address or tree
    /// index.
    fn at(mut self, first: u32, second: u32) -> Self {
        self.0[24..28].copy_from_slice(&first.to_be_bytes());
        self.0[28..].copy_from_slice(&second.to_be_bytes());
        self
    }
}

/// The `n` bytes that one call of `F`, `H`, `T_l` or `PRF` gives.
struct Node([u8; 32], usize);

impl std::ops::Deref for Node {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

/// A private key and the public key it signs under.
pub struct Key {
    params: Params,
    sk_seed: Zeroizing<Vec<u8>>,
    sk_prf: Zeroizing<Vec<u8>>,
    pk_seed: Vec<u8>,
    pk_root: Vec<u8>,
    /// SHAKE256 with the public seed absorbed, which starts `F`, `H`, `T_l`
    /// and `PRF`.
    seeded: Shake256,
}

/// What one task of a signature computes.
enum Part {
    /// A FORS tree: its secret value and authentication path, and its root.
    Fors(Vec<u8>, Vec<u8>),
    /// One XMSS leaf, and every value of its chains when it is the leaf that
    /// signs.
    Leaf(Vec<u8>, Option<Zeroizing<Vec<u8>>>),
}

impl Key {
    /// The key of FIPS 205 Algorithm 18 for the three seeds, each `n` bytes.
    ///
    /// # Panics
    ///
    /// When a seed is not `n` bytes.
    pub fn generate(params: Params, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Self {
        assert!(
            [sk_seed, sk_prf, pk_seed]
                .iter()
                .all(|s| s.len() == params.n),
            "{} takes {}-byte seeds",
            params.name,
            params.n
        );
        let mut key = Self {
            params,
            sk_seed: Zeroizing::new(sk_seed.to_vec()),
            sk_prf: Zeroizing::new(sk_prf.to_vec()),
            pk_seed: pk_seed.to_vec(),
            pk_root: Vec::new(),
            seeded: Shake256::default().chain(pk_seed),
        };
        let top = Adrs::new(params.d as u32 - 1, 0);
        let leaves: Vec<u8> = (0..1u32 << params.hp())
            .flat_map(|i| key.leaf(top, i, false).0)
            .collect();
        key.pk_root = key.tree(top.of(TREE, 0), 0, leaves, 0).1;
        key
    }

    /// The key with private key bytes `sk`: the two secret seeds, the public
    /// seed and the root. `None` when `sk` is not `4n` bytes, or when its root
    /// is not the one its seeds give.
    pub fn from_bytes(params: Params, sk: &[u8]) -> Option<Self> {
        let n = params.n;
        if sk.len() != 4 * n {
            return None;
        }
        let key = Self::generate(params, &sk[..n], &sk[n..2 * n], &sk[2 * n..3 * n]);
        (key.pk_root == sk[3 * n..]).then_some(key)
    }

    pub fn public(&self) -> Vec<u8> {
        [&self.pk_seed[..], &self.pk_root].concat()
    }

    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) {
        let mut h = Shake256::default();
        parts.iter().for_each(|p| h.update(p));
        h.finalize_xof_into(out);
    }

    /// `F`, `H` and `T_l` over `msg`, and `PRF` over the secret seed.
    fn f(&self, adrs: Adrs, msg: &[u8]) -> Node {
        let mut out = Node([0; 32], self.params.n);
        let mut h = self.seeded.clone();
        h.update(&adrs.0);
        h.update(msg);
        h.finalize_xof_into(&mut out.0[..out.1]);
        out
    }

    fn prf(&self, adrs: Adrs) -> Node {
        self.f(adrs, &self.sk_seed)
    }

    /// The WOTS+ public key of key pair `i` in the tree of `adrs`, and with
    /// `keep` the sixteen values of each of its chains.
    fn leaf(&self, adrs: Adrs, i: u32, keep: bool) -> (Vec<u8>, Option<Zeroizing<Vec<u8>>>) {
        let (n, len) = (self.params.n, self.params.len());
        let mut ends = Vec::with_capacity(len * n);
        let mut chains = keep.then(|| Zeroizing::new(Vec::with_capacity(len * W * n)));
        for chain in 0..len as u32 {
            let mut x = self.prf(adrs.of(WOTS_PRF, i).at(chain, 0));
            for step in 0..W as u32 - 1 {
                if let Some(c) = &mut chains {
                    c.extend_from_slice(&x);
                }
                x = self.f(adrs.of(WOTS_HASH, i).at(chain, step), &x);
            }
            if let Some(c) = &mut chains {
                c.extend_from_slice(&x);
            }
            ends.extend_from_slice(&x);
        }
        (self.f(adrs.of(WOTS_PK, i), &ends).to_vec(), chains)
    }

    /// The authentication path of leaf `idx` and the root of the tree with
    /// `leaves`, whose node `j` at height `z` has tree index `(first >> z) + j`.
    fn tree(&self, adrs: Adrs, first: u32, mut level: Vec<u8>, idx: usize) -> (Vec<u8>, Vec<u8>) {
        let n = self.params.n;
        let mut auth = Vec::new();
        let mut z = 0;
        while level.len() > n {
            let sibling = (idx >> z) ^ 1;
            auth.extend_from_slice(&level[sibling * n..(sibling + 1) * n]);
            z += 1;
            let mut above = Vec::with_capacity(level.len() / 2);
            for (j, pair) in level.chunks(2 * n).enumerate() {
                above.extend_from_slice(&self.f(adrs.at(z, (first >> z) + j as u32), pair));
            }
            level = above;
        }
        (auth, level)
    }

    /// FORS tree `i` for the key pair of `adrs`, opened at leaf `idx`.
    fn fors(&self, adrs: Adrs, key_pair: u32, i: usize, idx: usize) -> Part {
        let first = (i << self.params.a) as u32;
        let secret = |j: u32| self.prf(adrs.of(FORS_PRF, key_pair).at(0, first + j));
        let tree = adrs.of(FORS_TREE, key_pair);
        let mut leaves = Vec::with_capacity(self.params.n << self.params.a);
        for j in 0..1u32 << self.params.a {
            leaves.extend_from_slice(&self.f(tree.at(0, first + j), &secret(j)));
        }
        let (auth, root) = self.tree(tree, first, leaves, idx);
        Part::Fors([&secret(idx as u32)[..], &auth].concat(), root)
    }

    /// Signs `msg`, the message of Algorithm 19 with no added randomness, on
    /// at most `threads` threads, the caller's among them, and never more than
    /// [`MAX_SIGN_THREADS`].
    fn sign_internal(&self, msg: &[u8], threads: usize) -> Vec<u8> {
        let p = self.params;
        let (n, hp) = (p.n, p.hp());
        let mut r = vec![0; n];
        self.hash(&[&self.sk_prf[..], &self.pk_seed, msg], &mut r);
        let mut digest = vec![0; p.m];
        self.hash(&[&r, &self.pk_seed, &self.pk_root, msg], &mut digest);
        let md = (p.k * p.a).div_ceil(8);
        let tree_bytes = (p.h - hp).div_ceil(8);
        let int = |b: &[u8]| b.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b));
        let mask = |bits: usize| {
            if bits == 64 {
                u64::MAX
            } else {
                (1 << bits) - 1
            }
        };
        let idx_tree = int(&digest[md..md + tree_bytes]) & mask(p.h - hp);
        let idx_leaf = (int(&digest[md + tree_bytes..]) & mask(hp)) as u32;
        let opened = base_2b(&digest[..md], p.a, p.k);

        // The tree and the signing leaf of each hypertree layer.
        let layers: Vec<(Adrs, u32)> = (0..p.d)
            .map(|j| match j {
                0 => (Adrs::new(0, idx_tree), idx_leaf),
                _ => {
                    let above = idx_tree >> (hp * (j - 1));
                    (Adrs::new(j as u32, above >> hp), (above & mask(hp)) as u32)
                }
            })
            .collect();
        let fors_adrs = layers[0].0;
        let per_layer = 1usize << hp;
        let tasks = p.k + p.d * per_layer;
        let run = |t: usize| match t.checked_sub(p.k) {
            None => self.fors(fors_adrs, idx_leaf, t, opened[t]),
            Some(t) => {
                let ((adrs, signer), i) = (layers[t / per_layer], (t % per_layer) as u32);
                let (pk, chains) = self.leaf(adrs, i, i == signer);
                Part::Leaf(pk, chains)
            }
        };
        let parts = in_parallel(tasks, threads, run);

        let mut sig = r;
        let mut roots = Vec::with_capacity(p.k * n);
        for part in &parts[..p.k] {
            let Part::Fors(opening, root) = part else {
                unreachable!("the first tasks are the FORS trees");
            };
            sig.extend_from_slice(opening);
            roots.extend_from_slice(root);
        }
        let mut root = self.f(fors_adrs.of(FORS_ROOTS, idx_leaf), &roots).to_vec();
        for (j, (adrs, signer)) in layers.iter().enumerate() {
            let mut leaves = Vec::with_capacity(per_layer * n);
            let mut chains = &[][..];
            for part in &parts[p.k + j * per_layer..p.k + (j + 1) * per_layer] {
                let Part::Leaf(pk, kept) = part else {
                    unreachable!("the tasks after the FORS trees are leaves");
                };
                leaves.extend_from_slice(pk);
                if let Some(kept) = kept {
                    chains = &kept[..];
                }
            }
            for (chain, step) in wots_steps(&root, n).into_iter().enumerate() {
                let at = (chain * W + step) * n;
                sig.extend_from_slice(&chains[at..at + n]);
            }
            let (auth, above) = self.tree(adrs.of(TREE, 0), 0, leaves, *signer as usize);
            sig.extend_from_slice(&auth);
            root = above;
        }
        debug_assert_eq!(sig.len(), p.signature_len());
        sig
    }

    /// Signs `msg` under the empty context as pure SLH-DSA does, FIPS 205
    /// Algorithm 22, deterministically.
    pub fn sign(&self, msg: &[u8], threads: usize) -> Vec<u8> {
        self.sign_internal(&[&[0, 0], msg].concat(), threads)
    }
}

/// How far along each WOTS+ chain the signature of `msg` goes: the base-16
/// digits of `msg` and of its checksum.
fn wots_steps(msg: &[u8], n: usize) -> Vec<usize> {
    let mut steps = base_2b(msg, 4, 2 * n);
    let sum: usize = steps.iter().map(|s| W - 1 - s).sum();
    steps.extend(base_2b(&((sum << 4) as u16).to_be_bytes(), 4, LEN2));
    steps
}

/// The first `out` `b`-bit digits of `x`, FIPS 205 Algorithm 4.
fn base_2b(x: &[u8], b: usize, out: usize) -> Vec<usize> {
    let (mut bytes, mut bits, mut total) = (x.iter(), 0, 0usize);
    (0..out)
        .map(|_| {
            while bits < b {
                total = (total << 8) | usize::from(*bytes.next().expect("x holds the digits"));
                bits += 8;
            }
            bits -= b;
            (total >> bits) & ((1 << b) - 1)
        })
        .collect()
}

/// Runs `tasks` tasks on at most `threads` threads, the caller's among them,
/// and never more than [`MAX_SIGN_THREADS`], and returns what each produced,
/// in order.
fn in_parallel<T: Send>(tasks: usize, threads: usize, run: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let threads = threads.clamp(1, tasks.clamp(1, MAX_SIGN_THREADS));
    if threads == 1 {
        return (0..tasks).map(run).collect();
    }
    let next = AtomicUsize::new(0);
    let out: Vec<Mutex<Option<T>>> = (0..tasks).map(|_| Mutex::new(None)).collect();
    let work = || loop {
        let t = next.fetch_add(1, Relaxed);
        if t >= tasks {
            break;
        }
        *out[t].lock().expect("no task panics with its slot held") = Some(run(t));
    };
    std::thread::scope(|s| {
        for _ in 1..threads {
            s.spawn(work);
        }
        work();
    });
    out.into_iter()
        .map(|slot| slot.into_inner().ok().flatten().expect("every task ran"))
        .collect()
}

/// The most threads a signature may use.
pub const MAX_SIGN_THREADS: usize = 8;

static SIGN_THREADS: OnceLock<usize> = OnceLock::new();

/// Sets the SLH-DSA signing thread count from resolved configuration before
/// `sign_threads()` is first queried.
pub fn set_sign_threads(threads: usize) {
    let _ = SIGN_THREADS.set(threads.min(MAX_SIGN_THREADS));
}

/// How many threads a [`Signer`] signs on, from `AXION_SLH_SIGN_THREADS`, at
/// most [`MAX_SIGN_THREADS`]. Unset or 0 leaves signing to the library, on
/// the caller's thread.
///
/// # Panics
///
/// When `AXION_SLH_SIGN_THREADS` is set and is not a number.
pub fn sign_threads() -> usize {
    *SIGN_THREADS.get_or_init(|| match std::env::var("AXION_SLH_SIGN_THREADS") {
        Ok(v) => {
            let n: usize = v.parse().expect("AXION_SLH_SIGN_THREADS is a number");
            n.min(MAX_SIGN_THREADS)
        }
        Err(_) => 0,
    })
}

/// The FIPS 205 context string exceeds 255 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextTooLong;

impl std::fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SLH-DSA context exceeds 255 bytes")
    }
}

impl std::error::Error for ContextTooLong {}

/// An SLH-DSA-SHAKE-192f private key. Its signature does not depend on how
/// many threads it signs on.
pub struct Signer(Inner);

enum Inner {
    Library(Box<slh_dsa::SigningKey<Shake192f>>),
    Threaded(Box<Key>, usize),
}

impl Signer {
    /// Load a SHAKE-192f private key, checking the stored root against its seeds.
    pub fn from_bytes(secret: &[u8; 96]) -> Option<Self> {
        let (parts, _) = secret.as_chunks::<24>();
        let signer = Self::new(&parts[0], &parts[1], &parts[2]);
        (signer.public() == secret[48..]).then_some(signer)
    }

    /// The key of the three 24-byte seeds, signing as [`sign_threads`] says.
    pub fn new(sk_seed: &[u8; 24], sk_prf: &[u8; 24], pk_seed: &[u8; 24]) -> Self {
        Self::on(sk_seed, sk_prf, pk_seed, sign_threads())
    }

    /// The key of the three seeds that signs on `threads` threads, or with
    /// the library when `threads` is 0.
    pub fn on(sk_seed: &[u8; 24], sk_prf: &[u8; 24], pk_seed: &[u8; 24], threads: usize) -> Self {
        Self(match threads {
            0 => Inner::Library(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
                sk_seed, sk_prf, pk_seed,
            ))),
            _ => Inner::Threaded(
                Box::new(Key::generate(SHAKE_192F, sk_seed, sk_prf, pk_seed)),
                threads.min(MAX_SIGN_THREADS),
            ),
        })
    }

    pub fn public(&self) -> Vec<u8> {
        match &self.0 {
            Inner::Library(sk) => {
                let vk: &slh_dsa::VerifyingKey<Shake192f> = (**sk).as_ref();
                vk.to_vec()
            }
            Inner::Threaded(key, _) => key.public(),
        }
    }

    /// Signs `msg` under the empty context, deterministically.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_context(msg, &[])
            .expect("empty context is at most 255 bytes")
    }

    /// Signs `msg` under `context`, deterministically. Returns [`ContextTooLong`]
    /// when `context` exceeds 255 bytes (FIPS 205 Algorithm 22).
    pub fn sign_with_context(&self, msg: &[u8], context: &[u8]) -> Result<Vec<u8>, ContextTooLong> {
        let len = u8::try_from(context.len()).map_err(|_| ContextTooLong)?;
        Ok(match &self.0 {
            Inner::Library(sk) => sk
                .try_sign_with_context(msg, context, None)
                .map_err(|_| ContextTooLong)?
                .to_vec(),
            Inner::Threaded(key, threads) => {
                key.sign_internal(&[&[0, len][..], context, msg].concat(), *threads)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slh_dsa::signature::Verifier;
    use slh_dsa::{ParameterSet, Shake192f, Shake192s, Shake256f, Shake256s};

    /// The library's key and deterministic signature for the same seeds.
    fn library<P: ParameterSet>(n: usize, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let seed = |b: u8| vec![b; n];
        let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed(1), &seed(2), &seed(3));
        let sig = sk.try_sign_with_context(msg, &[], None).unwrap();
        let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
        vk.verify(msg, &sig).unwrap();
        (vk.to_vec(), sig.to_vec())
    }

    fn matches<P: ParameterSet>(params: Params) {
        let n = params.n;
        let key = Key::generate(params, &vec![1; n], &vec![2; n], &vec![3; n]);
        for msg in [&b""[..], b"a road", &[7; 300]] {
            let (public, want) = library::<P>(n, msg);
            assert_eq!(key.public(), public, "{}", params.name);
            for threads in [1, 3, 8, 64] {
                assert!(
                    key.sign(msg, threads) == want,
                    "{} on {threads}",
                    params.name
                );
            }
        }
    }

    #[test]
    fn signs_what_the_library_signs_at_192f() {
        matches::<Shake192f>(SHAKE_192F);
    }

    #[test]
    fn signs_what_the_library_signs_at_256f() {
        matches::<Shake256f>(SHAKE_256F);
    }

    #[test]
    fn a_signer_signs_the_same_with_and_without_threads() {
        let (a, b, c) = ([1; 24], [2; 24], [3; 24]);
        let (library, threaded) = (Signer::on(&a, &b, &c, 0), Signer::on(&a, &b, &c, 4));
        assert!(matches!(library.0, Inner::Library(_)));
        assert!(matches!(
            Signer::on(&a, &b, &c, 99).0,
            Inner::Threaded(_, 8)
        ));
        assert_eq!(threaded.public(), library.public());
        assert!(threaded.sign(b"a road") == library.sign(b"a road"));
    }

    #[test]
    fn sign_with_context_rejects_contexts_over_255_bytes() {
        let (a, b, c) = ([1; 24], [2; 24], [3; 24]);
        let (library, threaded) = (Signer::on(&a, &b, &c, 0), Signer::on(&a, &b, &c, 4));
        let max_ctx = [0xab; 255];
        let lib_sig = library.sign_with_context(b"a road", &max_ctx).unwrap();
        let thr_sig = threaded.sign_with_context(b"a road", &max_ctx).unwrap();
        assert_eq!(thr_sig, lib_sig);
        let vk = slh_dsa::VerifyingKey::<Shake192f>::try_from(library.public().as_slice()).unwrap();
        let sig = slh_dsa::Signature::<Shake192f>::try_from(thr_sig.as_slice()).unwrap();
        vk.try_verify_with_context(b"a road", &max_ctx, &sig)
            .unwrap();

        let over_ctx = [0xab; 256];
        assert_eq!(
            library.sign_with_context(b"a road", &over_ctx),
            Err(ContextTooLong)
        );
        assert_eq!(
            threaded.sign_with_context(b"a road", &over_ctx),
            Err(ContextTooLong)
        );
    }

    #[test]
    #[should_panic(expected = "SLH-DSA-SHAKE-192f takes 24-byte seeds")]
    fn a_key_refuses_a_short_seed() {
        Key::generate(SHAKE_192F, &[], &[2; 24], &[3; 24]);
    }

    #[test]
    fn a_key_loads_only_with_the_root_its_seeds_give() {
        let key = Key::generate(SHAKE_192F, &[1; 24], &[2; 24], &[3; 24]);
        let mut sk = [&[1; 24][..], &[2; 24], &[3; 24], &key.public()[24..]].concat();
        assert!(Key::from_bytes(SHAKE_192F, &sk).is_some());
        assert!(Key::from_bytes(SHAKE_192S, &sk).is_none());
        sk[95] ^= 1;
        assert!(Key::from_bytes(SHAKE_192F, &sk).is_none());
        assert!(Key::from_bytes(SHAKE_192F, &sk[1..]).is_none());
    }

    /// Slow: the small parameter sets sign in seconds.
    #[test]
    #[ignore]
    fn signs_what_the_library_signs_at_the_small_sets() {
        matches::<Shake192s>(SHAKE_192S);
        matches::<Shake256s>(SHAKE_256S);
    }
}

#[cfg(test)]
mod kat {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Signs every NIST case of the parameter sets `wanted` picks and
    /// returns how many there were.
    fn signs(wanted: impl Fn(&Params) -> bool) -> usize {
        let cases = include_str!("../tests/data/slh-dsa-shake-siggen.txt");
        let mut ran = 0;
        for line in cases.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split(' ').collect();
            let params = [SHAKE_192F, SHAKE_192S, SHAKE_256F, SHAKE_256S]
                .into_iter()
                .find(|p| p.name == f[0])
                .unwrap();
            if !wanted(&params) {
                continue;
            }
            let key = Key::from_bytes(params, &hex(f[2])).unwrap();
            let sig = key.sign_internal(&hex(f[3]), 4);
            assert_eq!(sig.len(), params.signature_len());
            assert!(
                Sha256::digest(&sig)[..] == hex(f[4])[..],
                "{} tcId {}",
                f[0],
                f[1]
            );
            ran += 1;
        }
        ran
    }

    #[test]
    fn signs_the_nist_cases_of_the_fast_sets() {
        assert_eq!(signs(|p| p.name.ends_with('f')), 14);
    }

    /// Slow: the small parameter sets sign in seconds.
    #[test]
    #[ignore]
    fn signs_the_nist_cases_of_the_small_sets() {
        assert_eq!(signs(|p| p.name.ends_with('s')), 14);
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    /// Prints the median and 99th percentile of signing at 192f by thread
    /// count: `cargo test -p axion-slh --features pq --release sign_times -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn sign_times() {
        let key = Key::generate(SHAKE_192F, &[1; 24], &[2; 24], &[3; 24]);
        let lib = slh_dsa::SigningKey::<slh_dsa::Shake192f>::slh_keygen_internal(
            &[1; 24], &[2; 24], &[3; 24],
        );
        let mut ms: Vec<f64> = (0..100u32)
            .map(|i| {
                let at = Instant::now();
                std::hint::black_box(
                    lib.try_sign_with_context(&i.to_be_bytes(), &[], None)
                        .unwrap(),
                );
                at.elapsed().as_secs_f64() * 1e3
            })
            .collect();
        ms.sort_by(f64::total_cmp);
        println!("192f library p50={:.1}ms p99={:.1}ms", ms[50], ms[98]);
        for threads in [1, 2, 4, 8] {
            let mut ms: Vec<f64> = (0..200u32)
                .map(|i| {
                    let at = Instant::now();
                    std::hint::black_box(key.sign(&i.to_be_bytes(), threads));
                    at.elapsed().as_secs_f64() * 1e3
                })
                .collect();
            ms.sort_by(f64::total_cmp);
            println!(
                "192f threads={threads} p50={:.1}ms p99={:.1}ms",
                ms[100], ms[198]
            );
        }
    }
}
