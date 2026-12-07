//! Why QUASI must never sign prepare votes: with honest validators split
//! between two proposals, as an equivocating leader can split them, the
//! `f` faulty validators complete two conflicting QCs by grinding a
//! payload until one honest share for the first proposal also counts for
//! the second. At n = 40, d = 3 that takes about 2^24 / (f + 1) tries.
//!
//! cargo run --release -p seth-quasi --example grind

use std::time::Instant;

use seth_quasi::committee::{statement, Committee, EpochKey, Share, Statement};
use seth_quasi::layout::Layout;
use seth_quasi::{stake, Kind};

const N: usize = 24;
const HEIGHT: u32 = 2;
const LEAF: u32 = 1;
const ROUNDS: u32 = 8;

fn main() {
    let weights = stake::equal(40);
    let layout = Layout::one_each(&weights).unwrap();
    let keys: Vec<EpochKey<N>> = (0..40u16)
        .map(|v| EpochKey::generate(&[v as u8; 32], Kind::App, 0, HEIGHT, v, &layout))
        .collect();
    let publics = keys.iter().map(EpochKey::public).collect();
    let committee = Committee::new(Kind::App, 0, HEIGHT, layout, publics).unwrap();
    let layout = committee.layout();
    let f = (layout.faulty()) as usize;
    let first: Vec<usize> = (0..f + 1).collect();
    let second: Vec<usize> = (f + 1..2 * f + 1).collect();
    let faulty: Vec<usize> = (2 * f + 1..40).collect();

    let expected = f64::from(1 << 24) / first.len() as f64;
    println!(
        "n = 40, f = {f}, d = {}; expected tries 2^24 / {} = {expected:.0}",
        layout.word_len(0),
        first.len()
    );
    let mut total = 0;
    let mut last = None;
    for round in 0..ROUNDS {
        let m = statement(Kind::App, 0, LEAF, format!("proposal A{round}").as_bytes());
        let started = Instant::now();
        let (tries, m2, helper) = grind(layout, &first, &m);
        println!(
            "round {round}: {tries} tries in {:.2?}, helper validator {helper}",
            started.elapsed()
        );
        total += tries;
        last = Some((m, m2, helper));
    }
    println!(
        "mean {:.0} tries over {ROUNDS} rounds",
        total as f64 / f64::from(ROUNDS)
    );
    let (m, m2, helper) = last.unwrap();

    let sign = |signers: &[usize], m| -> Vec<(u16, Share<N>)> {
        signers
            .iter()
            .map(|&v| {
                (
                    v as u16,
                    keys[v].sign_unlogged(&committee, LEAF, m).unwrap(),
                )
            })
            .collect()
    };
    let qc_a = committee
        .aggregate(LEAF, &m, [sign(&first, &m), sign(&faulty, &m)].concat())
        .unwrap();
    let replayed = sign(&[helper], &m);
    let qc_b = committee
        .aggregate(
            LEAF,
            &m2,
            [sign(&second, &m2), sign(&faulty, &m2), replayed].concat(),
        )
        .unwrap();
    committee.verify(LEAF, &m, &qc_a).unwrap();
    committee.verify(LEAF, &m2, &qc_b).unwrap();

    println!("validator {helper} signed only proposal A; its share also certifies proposal B");
    println!(
        "two valid QCs at leaf {LEAF}: {} signers on A, {} on B, {} faulty validators",
        qc_a.shares.len(),
        qc_b.shares.len(),
        faulty.len()
    );
}

/// Grinds payloads for a second proposal until one of `first`'s words for
/// `m` is also its word for the second's statement.
fn grind(layout: &Layout, first: &[usize], m: &Statement) -> (u64, Statement, usize) {
    let words: Vec<Vec<u8>> = first.iter().map(|&v| layout.word(v, m)).collect();
    (0u64..)
        .find_map(|i| {
            let m2 = statement(
                Kind::App,
                0,
                LEAF,
                &[b"proposal B".as_slice(), &i.to_be_bytes()].concat(),
            );
            first
                .iter()
                .zip(&words)
                .find(|(&v, word)| layout.word(v, &m2) == **word)
                .map(|(&v, _)| (i + 1, m2, v))
        })
        .unwrap()
}
