use std::path::PathBuf;

use seth_quasi::committee::{statement, Committee, EpochKey, Qc, Share, Statement};
use seth_quasi::guard::OneTimeLog;
use seth_quasi::layout::Layout;
use seth_quasi::{stake, Error, Kind};

const HEIGHT: u32 = 2;

struct Network {
    keys: Vec<EpochKey<24>>,
    committee: Committee<24>,
}

fn network(weights: &[u64], layout: Layout) -> Network {
    let keys: Vec<EpochKey<24>> = (0..weights.len() as u16)
        .map(|v| {
            let seed = [v as u8; 32];
            EpochKey::generate(&seed, Kind::App, 7, HEIGHT, v, &layout)
        })
        .collect();
    let publics = keys.iter().map(EpochKey::public).collect();
    let committee = Committee::new(Kind::App, 7, HEIGHT, layout, publics).unwrap();
    Network { keys, committee }
}

fn shares(net: &Network, signers: &[usize], leaf: u32, m: &Statement) -> Vec<(u16, Share<24>)> {
    signers
        .iter()
        .map(|&v| {
            let share = net.keys[v].sign_unlogged(&net.committee, leaf, m).unwrap();
            (v as u16, share)
        })
        .collect()
}

fn temp_log(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("seth-quasi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn a_quorum_certifies_its_statement_at_its_leaf_only() {
    let weights = stake::equal(7);
    let net = network(&weights, Layout::one_each(&weights).unwrap());
    let leaf = 1;
    let m = statement(Kind::App, 7, leaf, b"road 1");
    let qc = net
        .committee
        .aggregate(leaf, &m, shares(&net, &[0, 1, 2, 3, 4], leaf, &m))
        .unwrap();
    net.committee.verify(leaf, &m, &qc).unwrap();

    let other = statement(Kind::App, 7, leaf, b"road 1'");
    assert!(matches!(
        net.committee.verify(leaf, &other, &qc),
        Err(Error::BadShare { .. })
    ));
    assert!(net.committee.verify(2, &m, &qc).is_err());
    assert!(matches!(
        net.committee.verify(1 << HEIGHT, &m, &qc),
        Err(Error::LeafOutOfRange { .. })
    ));

    let short = Qc {
        shares: qc.shares[..4].to_vec(),
    };
    assert!(matches!(
        net.committee.verify(leaf, &m, &short),
        Err(Error::ShortQuorum { .. })
    ));
    let mut doubled = qc.clone();
    doubled.shares[1].0 = doubled.shares[0].0;
    assert!(matches!(
        net.committee.verify(leaf, &m, &doubled),
        Err(Error::UnorderedSigners)
    ));
}

#[test]
fn aggregation_drops_invalid_and_repeated_shares() {
    let weights = stake::equal(4);
    let net = network(&weights, Layout::one_each(&weights).unwrap());
    let m = statement(Kind::App, 7, 0, b"road 0");
    let wrong = statement(Kind::App, 7, 0, b"road 0'");
    let mut all = shares(&net, &[0, 1, 2], 0, &m);
    all.extend(shares(&net, &[1], 0, &m));
    all.extend(shares(&net, &[3], 0, &wrong));
    let qc = net.committee.aggregate(0, &m, all).unwrap();
    assert_eq!(qc.shares.iter().map(|s| s.0).collect::<Vec<_>>(), [0, 1, 2]);
    net.committee.verify(0, &m, &qc).unwrap();
}

#[test]
fn weighted_layouts_certify_with_the_heaviest_and_the_lightest_quorums() {
    let weights = stake::mainnet();
    let layout = Layout::proportional(&weights, 120).unwrap();
    let net = network(&weights, layout);
    let m = statement(Kind::App, 7, 3, b"road 3");
    for signers in [
        net.committee.layout().heaviest_quorum(),
        net.committee.layout().lightest_quorum(),
    ] {
        let qc = net
            .committee
            .aggregate(3, &m, shares(&net, &signers, 3, &m))
            .unwrap();
        net.committee.verify(3, &m, &qc).unwrap();
    }
}

#[test]
fn the_log_lets_a_leaf_sign_one_statement_across_restarts() {
    let weights = stake::equal(4);
    let net = network(&weights, Layout::one_each(&weights).unwrap());
    let path = temp_log("restart");
    let m = statement(Kind::App, 7, 0, b"road 0");
    let other = statement(Kind::App, 7, 0, b"road 0'");

    let mut log = OneTimeLog::open(&path).unwrap();
    net.keys[0].sign(&mut log, &net.committee, 0, &m).unwrap();
    net.keys[0].sign(&mut log, &net.committee, 0, &m).unwrap();
    drop(log);

    let mut log = OneTimeLog::open(&path).unwrap();
    assert!(matches!(
        net.keys[0].sign(&mut log, &net.committee, 0, &other),
        Err(Error::Reused { leaf: 0 })
    ));
    net.keys[0]
        .sign(&mut log, &net.committee, 1, &other)
        .unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn the_log_drops_a_torn_record() {
    let path = temp_log("torn");
    let m = statement(Kind::App, 7, 0, b"road 0");
    let mut log = OneTimeLog::open(&path).unwrap();
    log.reserve(0, &m).unwrap();
    drop(log);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0, 0, 0, 1, 9, 9]);
    std::fs::write(&path, &bytes).unwrap();

    let mut log = OneTimeLog::open(&path).unwrap();
    log.reserve(1, &m).unwrap();
    assert!(matches!(
        log.reserve(0, &[0; 32]),
        Err(Error::Reused { leaf: 0 })
    ));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 72);
    std::fs::remove_file(path).unwrap();
}
