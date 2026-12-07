//! Prints how the stake distribution sets each validator's word length,
//! and the QC sizes that follow, against ML-DSA-87 and SLH-DSA-SHAKE-192f.
//!
//! cargo run --release -p seth-quasi --example report

use seth_quasi::layout::Layout;
use seth_quasi::{stake, wots};

/// Hash length: 24 bytes, NIST category 3 like SHAKE-192f.
const N: usize = 24;
/// One one-time key per road of a 108,000-road epoch.
const HEIGHT: usize = 17;
const INDEX: usize = 2;
const ML_DSA_87: usize = 4627;
const SLH_192F: usize = 35_664;

fn share_bytes(word_len: usize, n: usize) -> usize {
    (wots::chains(word_len) + HEIGHT) * n
}

fn qc_bytes(layout: &Layout, signers: &[usize], n: usize) -> usize {
    signers
        .iter()
        .map(|&v| INDEX + share_bytes(layout.word_len(v), n))
        .sum()
}

/// The bytes of the larger of the two extreme quorums.
fn worst_qc(layout: &Layout) -> usize {
    let lightest = qc_bytes(layout, &layout.lightest_quorum(), N);
    let heaviest = qc_bytes(layout, &layout.heaviest_quorum(), N);
    lightest.max(heaviest)
}

fn main() {
    let scenarios: Vec<(&str, Vec<u64>)> = vec![
        ("equal 25", stake::equal(25)),
        ("equal 40", stake::equal(40)),
        ("mainnet top 25", stake::mainnet_top(25)),
        ("mainnet 40", stake::mainnet()),
        ("zipf 25", stake::zipf(25)),
        ("zipf 40", stake::zipf(40)),
        ("one at 30%, 25", stake::whale(25, 30)),
        ("one at 30%, 40", stake::whale(40, 30)),
    ];

    println!("## Word length by stake distribution (N = {N} B hashes, {HEIGHT}-level trees)\n");
    println!("| stake | layout | coords | h | stripes | d min-max | signers light/heavy | QC light B | QC heavy B | ML-DSA-87 QC B | SLH-192f QC B | agreeing |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|");
    for (name, weights) in &scenarios {
        let one_each = Layout::one_each(weights).expect("one each fits");
        let cheapest = Layout::cheapest(weights, worst_qc).expect("a layout fits");
        for (label, layout) in [("one each", &one_each), ("cheapest", &cheapest)] {
            let n = layout.validators();
            let coords: usize = (0..n).map(|v| layout.multiplicity(v)).sum();
            let words: Vec<usize> = (0..n).map(|v| layout.word_len(v)).collect();
            let light = layout.lightest_quorum();
            let heavy = layout.heaviest_quorum();
            println!(
                "| {name} | {label} | {coords} | {} | {} | {}-{} | {}/{} | {} | {} | {} | {} | {} |",
                layout.honest_coordinates(),
                layout.stripes(),
                words.iter().min().unwrap(),
                words.iter().max().unwrap(),
                light.len(),
                heavy.len(),
                qc_bytes(layout, &light, N),
                qc_bytes(layout, &heavy, N),
                light.len() * (INDEX + ML_DSA_87),
                light.len() * (INDEX + SLH_192F),
                layout.most_agreeing_validators(),
            );
        }
    }

    println!("\n## Equal stake: share and QC bytes by component\n");
    println!("| n | d | chains | share B (N=24) | of which path | share B (N=32) | QC B (N=24) | QC B (N=32) | paper-style QC B (no path, N=24) | ML-DSA-87 QC B | SLH-192f QC B |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
    for n in [25, 40] {
        let layout = Layout::one_each(&stake::equal(n)).expect("fits");
        let d = layout.word_len(0);
        let q = layout.lightest_quorum().len();
        let chains = wots::chains(d);
        println!(
            "| {n} | {d} | {chains} | {} | {} | {} | {} | {} | {} | {} | {} |",
            share_bytes(d, 24),
            HEIGHT * 24,
            share_bytes(d, 32),
            q * (INDEX + share_bytes(d, 24)),
            q * (INDEX + share_bytes(d, 32)),
            q * chains * 24,
            q * (INDEX + ML_DSA_87),
            q * (INDEX + SLH_192F),
        );
    }

    println!("\n## Accountability with equal stake\n");
    println!("Two conflicting QCs share at least 2q - n signers. Signers whose words agree on both statements");
    println!("are not provably guilty. The statement is a SHAKE256 output, so making one more signer's word agree");
    println!("costs about 2^(8d) hashes divided by the candidates; the code bounds the count without hashing.\n");
    println!("| n | q | overlap | agreeing at most (code bound) | exposed at least (code bound) | exposed, full signatures |");
    println!("|---|---|---|---|---|---|");
    for n in [25, 40] {
        let layout = Layout::one_each(&stake::equal(n)).expect("fits");
        let q = layout.lightest_quorum().len();
        let overlap = 2 * q - n;
        let agreeing = layout.most_agreeing_validators();
        println!(
            "| {n} | {q} | {overlap} | {agreeing} | {} | {overlap} |",
            overlap - agreeing
        );
    }
}
