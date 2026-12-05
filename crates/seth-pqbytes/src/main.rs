//! Measures ways to make post-quantum transaction authorisation smaller:
//! general compression, a shorter ML-DSA-44 signature encoding, what
//! SLH-DSA signatures of one key share, one signature over a batch of
//! transactions, and other signature schemes. Each command prints one JSON
//! object.

mod mldsa;

use std::collections::HashSet;
use std::time::Instant;

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fn_dsa::{
    KeyPairGenerator as _, SigningKey as _, VerifyingKey as _, DOMAIN_NONE, FN_DSA_LOGN_512,
    HASH_ID_RAW,
};
use rayon::prelude::*;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

const USAGE: &str =
    "usage: seth-pqbytes compress FILE...   FILE holds transactions, each behind its length\n\
                     \x20      seth-pqbytes mldsa FILE...\n\
                     \x20      seth-pqbytes slh [SIGNATURES]\n\
                     \x20      seth-pqbytes batch\n\
                     \x20      seth-pqbytes schemes";

/// The transactions a 2,048,000-byte lane block holds of ML-DSA-44 noops.
const LANE_BLOCK: usize = 787;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let files = args.get(1..).unwrap_or_default();
    let report = match args.first().map(String::as_str) {
        Some("compress") => compress(files),
        Some("mldsa") => mldsa_report(files),
        Some("slh") => slh(files.first().and_then(|n| n.parse().ok()).unwrap_or(512)),
        Some("batch") => batch(),
        Some("schemes") => schemes(),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    println!("{report:#}");
}

fn read(path: &str) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let (mut txs, mut rest) = (Vec::new(), &bytes[..]);
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let Some((tx, tail)) = tail.split_at_checked(u32::from_be_bytes(*len) as usize) else {
            break;
        };
        txs.push(tx.to_vec());
        rest = tail;
    }
    txs
}

/// A `PQAuthTx` ends with its ML-DSA-44 signature.
fn split(tx: &[u8]) -> (&[u8], &[u8; mldsa::SIG]) {
    let (body, sig) = tx.split_at(tx.len() - mldsa::SIG);
    (body, sig.try_into().expect("a signature"))
}

fn slices(v: &[Vec<u8>]) -> Vec<&[u8]> {
    v.iter().map(Vec::as_slice).collect()
}

fn secs(since: Instant) -> f64 {
    since.elapsed().as_secs_f64()
}

/// The microseconds one of `n` runs of `f` takes on one core.
fn micros(n: usize, mut f: impl FnMut(usize)) -> f64 {
    let start = Instant::now();
    for i in 0..n {
        f(i);
    }
    secs(start) * 1e6 / n as f64
}

type Codec<'a> = (&'a str, Box<dyn Fn(&[u8]) -> Vec<u8> + Sync + 'a>);

/// The bytes each codec makes of `items`, each coded on its own, as a
/// fraction of theirs.
fn ratios(items: &[&[u8]], train: &[&[u8]]) -> Value {
    let dict = |size| zstd::dict::from_samples(train, size).ok();
    let (small, large) = (dict(16 << 10), dict(112 << 10));
    let with = |dict: &Option<Vec<u8>>, level| {
        let dict = dict.clone();
        move |b: &[u8]| match &dict {
            Some(d) => zstd::bulk::Compressor::with_dictionary(level, d)
                .and_then(|mut c| c.compress(b))
                .expect("compresses"),
            None => b.to_vec(),
        }
    };
    let codecs: Vec<Codec> = vec![
        ("lz4", Box::new(lz4_flex::compress)),
        (
            "zstd3",
            Box::new(|b| zstd::bulk::compress(b, 3).expect("compresses")),
        ),
        (
            "zstd19",
            Box::new(|b| zstd::bulk::compress(b, 19).expect("compresses")),
        ),
        ("zstd3_dict16k", Box::new(with(&small, 3))),
        ("zstd19_dict112k", Box::new(with(&large, 19))),
    ];
    let raw: usize = items.iter().map(|i| i.len()).sum();
    let mut out = json!({ "items": items.len(), "bytes_each": raw as f64 / items.len() as f64 });
    for (name, codec) in &codecs {
        let start = Instant::now();
        let coded: usize = items.par_iter().map(|i| codec(i).len().min(i.len())).sum();
        out[name] = json!(coded as f64 / raw as f64);
        out[format!("{name}_mb_per_core_sec")] =
            json!(raw as f64 / 1e6 / secs(start) / rayon::current_num_threads() as f64);
    }
    out
}

fn compress(files: &[String]) -> Value {
    let mut out = json!({});
    for path in files {
        let txs = read(path);
        let (train, test) = txs.split_at(txs.len() / 2);
        let test = &test[..test.len().min(40 * LANE_BLOCK)];
        let train: Vec<&[u8]> = train
            .iter()
            .step_by(4)
            .take(4000)
            .map(Vec::as_slice)
            .collect();
        let part = |txs: &[&[u8]], f: fn(&[u8]) -> &[u8]| -> Vec<Vec<u8>> {
            txs.iter().map(|tx| f(tx).to_vec()).collect()
        };
        let blocks = |txs: &[Vec<u8>]| -> Vec<Vec<u8>> {
            txs.chunks(LANE_BLOCK).map(|b| b.concat()).collect()
        };
        let whole: fn(&[u8]) -> &[u8] = |tx| tx;
        let body: fn(&[u8]) -> &[u8] = |tx| split(tx).0;
        let sig: fn(&[u8]) -> &[u8] = |tx| split(tx).1;
        let mut file = json!({});
        for (name, f) in [("transaction", whole), ("body", body), ("signature", sig)] {
            let (items, train) = (part(&slices(test), f), part(&train, f));
            file[name] = ratios(&slices(&items), &slices(&train));
            let (items, train) = (blocks(&items), blocks(&train));
            file[format!("lane_block_of_{name}s")] = ratios(&slices(&items), &slices(&train));
        }
        out[path.rsplit('/').next().unwrap_or(path)] = file;
    }
    out
}

fn mldsa_report(files: &[String]) -> Value {
    let sigs: Vec<[u8; mldsa::SIG]> = files
        .iter()
        .flat_map(|f| read(f))
        .map(|tx| *split(&tx).1)
        .collect();
    let coded: Vec<Vec<u8>> = sigs.par_iter().map(mldsa::encode).collect();
    let exact = sigs
        .par_iter()
        .zip(&coded)
        .all(|(sig, coded)| mldsa::decode(coded) == Some(*sig));
    let mut lens: Vec<usize> = coded.iter().map(Vec::len).collect();
    lens.sort_unstable();
    let hints: usize = coded.iter().map(|c| c[mldsa::BODY] as usize).sum();

    // The entropy of z, from how often each of its 2^18 packed values occurs.
    let mut seen = vec![0u64; 1 << 18];
    for sig in &sigs {
        for v in mldsa::z(sig) {
            seen[v as usize] += 1;
        }
    }
    let n = (sigs.len() * 1024) as f64;
    let entropy: f64 = seen
        .iter()
        .filter(|c| **c > 0)
        .map(|c| -(*c as f64 / n) * (*c as f64 / n).log2())
        .sum();
    let used = seen.iter().filter(|c| **c > 0).count();

    // Fresh signatures, checked by the FIPS 204 verifier once decoded.
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[1; 32]);
    let fresh: Vec<_> = (0..2000u32)
        .into_par_iter()
        .map(|i| {
            let msg = i.to_be_bytes();
            let sig = sk
                .try_sign_with_seed(&[0; 32], &msg, b"SEI_SIP_5_V1")
                .expect("signs");
            let back = mldsa::decode(&mldsa::encode(&sig));
            back == Some(sig) && pk.verify(&msg, &back.expect("decodes"), b"SEI_SIP_5_V1")
        })
        .collect();
    let take = sigs.len().min(20_000);
    json!({
        "signatures": sigs.len(),
        "decoded_equal_encoded": exact,
        "fresh_decoded_verify_fips204": fresh.iter().filter(|ok| **ok).count(),
        "fresh": fresh.len(),
        "coded_bytes_mean": lens.iter().sum::<usize>() as f64 / lens.len() as f64,
        "coded_bytes_min": lens[0],
        "coded_bytes_p50": lens[lens.len() / 2],
        "coded_bytes_max": lens[lens.len() - 1],
        "hints_mean": hints as f64 / sigs.len() as f64,
        "z_entropy_bits_of_18": entropy,
        "z_entropy_estimate_bias_bits": (used as f64 - 1.0) / (2.0 * n * std::f64::consts::LN_2),
        "z_values_used": used,
        "z_values_valid": 2 * ((1 << 17) - 78) - 1,
        "encode_micros": micros(take, |i| { std::hint::black_box(mldsa::encode(&sigs[i])); }),
        "decode_micros": micros(take, |i| { std::hint::black_box(mldsa::decode(&coded[i])); }),
    })
}

fn slh(count: usize) -> Value {
    use slh_dsa::Sha2_128s;
    let key = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
    let start = Instant::now();
    let sigs: Vec<Vec<u8>> = (0..count as u32)
        .into_par_iter()
        .map(|i| {
            key.try_sign_with_context(&i.to_be_bytes(), b"SEI_SIP_5_V1", None)
                .expect("signs")
                .to_vec()
        })
        .collect();
    let sign = secs(start) * rayon::current_num_threads() as f64 / count as f64;
    // The signature ends with the hypertree's layers, lowest first: each a
    // WOTS+ signature of 35 hashes and a path of 9, of 16 bytes each.
    const LAYER: usize = (35 + 9) * 16;
    let mut shared = json!({});
    for layers in 1..=3 {
        let mut seen = HashSet::new();
        let repeats = sigs
            .iter()
            .filter(|s| !seen.insert(&s[s.len() - layers * LAYER..s.len() - (layers - 1) * LAYER]))
            .count();
        shared[format!("layer_{layers}_from_top_repeats")] = json!(repeats);
    }
    let (train, test) = sigs.split_at(count / 2);
    json!({
        "signatures_of_one_key": count,
        "signature_bytes": sigs[0].len(),
        "layer_bytes": LAYER,
        "sign_core_secs": sign,
        "shared": shared,
        "each": ratios(&slices(test), &slices(train)),
        "together": ratios(&[&test.concat()], &[]),
    })
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The Merkle tree over `leaves`, a power of two of them: its levels from
/// the leaves to the root.
fn tree(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().expect("a level").len() > 1 {
        let last = levels.last().expect("a level");
        let next = last
            .chunks(2)
            .map(|p| hash(&[&[1], &p[0], &p[1]]))
            .collect();
        levels.push(next);
    }
    levels
}

fn path(levels: &[Vec<[u8; 32]>], mut i: usize) -> Vec<[u8; 32]> {
    levels[..levels.len() - 1]
        .iter()
        .map(|l| {
            let sibling = l[i ^ 1];
            i /= 2;
            sibling
        })
        .collect()
}

fn root_of(leaf: [u8; 32], mut i: usize, path: &[[u8; 32]]) -> [u8; 32] {
    path.iter().fold(leaf, |node, sibling| {
        let parent = if i.is_multiple_of(2) {
            hash(&[&[1], &node, sibling])
        } else {
            hash(&[&[1], sibling, &node])
        };
        i /= 2;
        parent
    })
}

/// One ML-DSA-44 signature over the Merkle root of a sender's next N
/// transactions. `together` is the N carried as one unit, which needs no
/// paths; `apart` is each carrying its path, with the signature held once by
/// whatever holds them all; `alone` is each carrying path and signature.
fn batch() -> Value {
    const BODY: usize = 71;
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[1; 32]);
    let single_sign = micros(200, |i| {
        std::hint::black_box(sk.try_sign_with_seed(&[0; 32], &[i as u8; 32], b"SEI_SIP_5_V1"))
            .expect("signs");
    });
    let sig = sk
        .try_sign_with_seed(&[0; 32], &[0; 32], b"SEI_SIP_5_V1")
        .expect("signs");
    let single_verify = micros(2000, |_| {
        assert!(std::hint::black_box(pk.verify(
            &[0; 32],
            &sig,
            b"SEI_SIP_5_V1"
        )));
    });
    let mut rows = Vec::new();
    for log in 0..=10 {
        let n = 1usize << log;
        let bodies: Vec<Vec<u8>> = (0..n)
            .map(|i| [&i.to_be_bytes()[..], &[7; BODY - 8]].concat())
            .collect();
        let rounds = (4096 / n).max(8);
        let mut signed = Vec::new();
        let sign = micros(rounds, |_| {
            let levels = tree(bodies.iter().map(|b| hash(&[&[0], b])).collect());
            let root = levels[log][0];
            let sig = sk
                .try_sign_with_seed(&[0; 32], &root, b"SEI_SIP_5_V1")
                .expect("signs");
            let paths: Vec<_> = (0..n).map(|i| path(&levels, i)).collect();
            signed = vec![(root, sig, paths)];
        });
        let (root, sig, paths) = &signed[0];
        let together = micros(rounds, |_| {
            let levels = tree(bodies.iter().map(|b| hash(&[&[0], b])).collect());
            assert!(pk.verify(&levels[log][0], sig, b"SEI_SIP_5_V1"));
        });
        let apart = micros(rounds, |_| {
            assert!(pk.verify(root, sig, b"SEI_SIP_5_V1"));
            for (i, b) in bodies.iter().enumerate() {
                assert_eq!(root_of(hash(&[&[0], b]), i, &paths[i]), *root);
            }
        });
        let alone = micros(rounds.min(64), |_| {
            for (i, b) in bodies.iter().enumerate() {
                assert_eq!(root_of(hash(&[&[0], b]), i, &paths[i]), *root);
                assert!(pk.verify(root, sig, b"SEI_SIP_5_V1"));
            }
        });
        let per = |micros: f64| micros / n as f64;
        rows.push(json!({
            "n": n,
            "together_bytes_per_tx": BODY as f64 + mldsa::SIG as f64 / n as f64,
            "apart_bytes_per_tx": (BODY + 32 * log) as f64 + (mldsa::SIG + 32) as f64 / n as f64,
            "alone_bytes_per_tx": BODY + 32 * log + mldsa::SIG,
            "sign_micros_per_tx": per(sign),
            "together_verify_micros_per_tx": per(together),
            "apart_verify_micros_per_tx": per(apart),
            "alone_verify_micros_per_tx": per(alone),
        }));
    }
    json!({
        "body_bytes": BODY,
        "single_sign_micros": single_sign,
        "single_verify_micros": single_verify,
        "rows": rows,
    })
}

/// SHA-256 in counter mode: repeatable randomness for keys and signatures.
struct Stream(u64);

impl Stream {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            self.0 += 1;
            chunk.copy_from_slice(&hash(&[&self.0.to_be_bytes()])[..chunk.len()]);
        }
    }
}

impl rand_core::CryptoRng for Stream {}
impl rand_core::RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill(&mut b);
        u64::from_be_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill(dest);
        Ok(())
    }
}

impl signature::rand_core::TryRng for Stream {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand_core::RngCore::next_u32(self))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand_core::RngCore::next_u64(self))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dest);
        Ok(())
    }
}
impl signature::rand_core::TryCryptoRng for Stream {}

/// LMS under one mode: the key is made, and each signature signed, as the
/// crate does it, by building the whole tree.
macro_rules! lms {
    ($mode:ty, $name:expr, $signs:expr) => {{
        use signature::{RandomizedSignerMut as _, Verifier as _};
        let mut rng = Stream(0);
        let start = Instant::now();
        let mut sk = lms_signature::lms::SigningKey::<$mode>::new(&mut rng);
        let keygen = secs(start);
        let pk = sk.public();
        let mut sigs = Vec::new();
        let sign = micros($signs, |i| {
            sigs.push(sk.try_sign_with_rng(&mut rng, &[i as u8; 32]).expect("signs"));
        });
        let verify = micros($signs, |i| pk.verify(&[i as u8; 32], &sigs[i]).expect("verifies"));
        let sig: Vec<u8> = sigs.pop().expect("signed").into();
        // An LMS public key is its two type codes, identifier and root.
        json!({
            "scheme": $name, "pk_bytes": 4 + 4 + 16 + 32, "sig_bytes": sig.len(),
            "keygen_micros": keygen * 1e6, "sign_micros": sign, "verify_micros": verify,
        })
    }};
}

fn schemes() -> Value {
    let msg = [9u8; 32];
    let mut rows = Vec::new();

    let start = Instant::now();
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[1; 32]);
    let keygen = secs(start);
    let sig = sk
        .try_sign_with_seed(&[0; 32], &msg, b"SEI_SIP_5_V1")
        .expect("signs");
    rows.push(json!({
        "scheme": "ML-DSA-44 (fips204 0.4.6)", "pk_bytes": pk.clone().into_bytes().len(), "sig_bytes": sig.len(),
        "keygen_micros": keygen * 1e6,
        "sign_micros": micros(500, |i| { std::hint::black_box(sk.try_sign_with_seed(&[0; 32], &[i as u8; 32], b"SEI_SIP_5_V1")).expect("signs"); }),
        "verify_micros": micros(5000, |_| assert!(pk.verify(&msg, &sig, b"SEI_SIP_5_V1"))),
    }));

    let mut rng = Stream(0);
    let mut kg = fn_dsa::KeyPairGeneratorStandard::default();
    let mut sk = [0u8; fn_dsa::sign_key_size(FN_DSA_LOGN_512)];
    let mut pk = [0u8; fn_dsa::vrfy_key_size(FN_DSA_LOGN_512)];
    let keygen = micros(20, |_| {
        kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sk, &mut pk)
    });
    let mut key = fn_dsa::SigningKeyStandard::decode(&sk).expect("a key");
    let vk = fn_dsa::VerifyingKeyStandard::decode(&pk).expect("a key");
    let mut sig = [0u8; fn_dsa::signature_size(FN_DSA_LOGN_512)];
    let ctx = fn_dsa::DomainContext(b"SEI_SIP_5_V1");
    let mut padding = 0;
    let sign = micros(5000, |i| {
        key.sign(&mut rng, &ctx, &HASH_ID_RAW, &[i as u8; 32], &mut sig);
        padding += sig.iter().rev().take_while(|b| **b == 0).count();
    });
    key.sign(&mut rng, &ctx, &HASH_ID_RAW, &msg, &mut sig);
    assert!(!vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
    rows.push(json!({
        "scheme": "FN-DSA-512 (fn-dsa 0.4.0)", "pk_bytes": pk.len(), "sig_bytes": sig.len(),
        "sig_padding_bytes_mean": padding as f64 / 5000.0,
        "keygen_micros": keygen, "sign_micros": sign,
        "verify_micros": micros(20_000, |_| assert!(vk.verify(&sig, &ctx, &HASH_ID_RAW, &msg))),
    }));

    {
        use slh_dsa::Sha2_128s;
        let start = Instant::now();
        let sk =
            slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let keygen = secs(start);
        let vk: &slh_dsa::VerifyingKey<Sha2_128s> = sk.as_ref();
        let sig = sk
            .try_sign_with_context(&msg, b"SEI_SIP_5_V1", None)
            .expect("signs");
        rows.push(json!({
            "scheme": "SLH-DSA-SHA2-128s (slh-dsa 0.2.0)", "pk_bytes": vk.to_vec().len(), "sig_bytes": sig.to_vec().len(),
            "keygen_micros": keygen * 1e6,
            "sign_micros": micros(4, |i| { std::hint::black_box(sk.try_sign_with_context(&[i as u8], b"SEI_SIP_5_V1", None)).expect("signs"); }),
            "verify_micros": micros(500, |_| vk.try_verify_with_context(&msg, b"SEI_SIP_5_V1", &sig).expect("verifies")),
        }));
    }

    use lms_signature::lms::{LmsSha256M32H10, LmsSha256M32H5};
    use lms_signature::ots::{LmsOtsSha256N32W4, LmsOtsSha256N32W8};
    rows.push(lms!(
        LmsSha256M32H5<LmsOtsSha256N32W8>,
        "LMS-SHA256-M32-H5/W8 (lms-signature 0.1.0-rc.2), 32 signatures",
        16
    ));
    rows.push(lms!(
        LmsSha256M32H10<LmsOtsSha256N32W8>,
        "LMS-SHA256-M32-H10/W8, 1,024 signatures",
        16
    ));
    rows.push(lms!(
        LmsSha256M32H10<LmsOtsSha256N32W4>,
        "LMS-SHA256-M32-H10/W4, 1,024 signatures",
        16
    ));
    json!({ "rows": rows })
}
