//! Run `cargo test -p axion-validator --lib reward_inclusion_delay -- --ignored --nocapture`
//! with or without `--features pq`. Four validators run over in-memory links,
//! with real persistence and consensus, no user traffic and a stub executor.
//! This measures transport. Whether a commit view reached quorum by the
//! deadline is a separate execution-layer check.

use super::*;
use axion_p2p::follow::Follower;
use axion_p2p::rewards::{Evidence, Verified};
use std::collections::HashSet;

const SOURCES: std::ops::Range<u64> = 8..40;
const REWARDS: RewardConfig = RewardConfig {
    domain: [83; 32],
    grace: 4,
};
// Give every source the same observation window, including four late roads.
const OBSERVE: u64 = REWARDS.grace + 4;

#[derive(Default)]
struct Deliveries {
    records: HashSet<(u64, Hash, Option<u64>)>,
    first: HashMap<(u64, Hash), u64>,
    duplicates: usize,
    bytes: usize,
    duplicate_bytes: usize,
}

impl Deliveries {
    fn record(&mut self, vote: Verified, delay: u64, bytes: usize) {
        self.bytes += bytes;
        if !self.records.insert((vote.road, vote.key, vote.view)) {
            self.duplicates += 1;
            self.duplicate_bytes += bytes;
        }
        self.first.entry((vote.road, vote.key)).or_insert(delay);
    }

    fn report(&self, duty: &str, expected: usize) {
        let mut delays: Vec<_> = self.first.values().copied().collect();
        delays.sort_unstable();
        let n = delays.len();
        assert_ne!(n, 0, "no {duty} evidence in the sample");
        // Nearest rank among first deliveries, including late arrivals.
        let percentile = |p: usize| delays[(n * p).div_ceil(100) - 1];
        let late = delays.iter().filter(|&&d| d > REWARDS.grace).count();
        println!(
            "{duty} expected={expected} delivered={n} late={late} missing={} \
             p50_roads={} p95_roads={} max_roads={} extra_views={} duplicates={} \
             record_bytes={} duplicate_bytes={}",
            expected - n,
            percentile(50),
            percentile(95),
            delays[n - 1],
            self.records.len() - n,
            self.duplicates,
            self.bytes,
            self.duplicate_bytes
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live four-validator inclusion measurement"]
async fn reward_inclusion_delay() {
    let _one = COMMITTEE.lock().await;
    let mut net = Net::new();
    net.pace = Duration::from_millis(100);
    #[cfg(feature = "pq")]
    if !install_pq(&net) {
        return;
    }
    tokio::time::timeout(Duration::from_secs(120), measure(&net))
        .await
        .expect("timed out following committed reward evidence");
}

async fn measure(net: &Net) {
    let mut nodes = Vec::new();
    let mut running = Vec::new();
    for i in 0..net.seeds.len() {
        let node = Node::open_with_rewards(net.config(i), Some(8), Some(REWARDS)).unwrap();
        let mut tasks = join(&node, &nodes).await;
        tasks.push(execute(node.clone()));
        running.push((node.clone(), tasks));
        nodes.push(node);
    }
    let (mux, connection) = outsider(nodes[0].clone()).await;
    let mut follower = Follower::new(mux, (*net.epochs).clone(), 0, true)
        .await
        .unwrap();
    let mut headers = Vec::new();
    let mut commits = Deliveries::default();
    let mut apps = Deliveries::default();
    let (mut offered, mut relayed) = (0, 0);
    for height in 0..SOURCES.end + OBSERVE {
        let block = follower.next().await.unwrap();
        assert_eq!(block.road.index(), height);
        headers.push(block.road.hash);
        // Offer one extra copy to the next validator one road after the
        // source. A lagging relay may miss the admission window.
        if height > 0 && SOURCES.contains(&(height - 1)) {
            for (i, node) in nodes.iter().enumerate() {
                let next = &nodes[(i + 1) % nodes.len()];
                if let Ok(records) = node.reward_evidence(height - 1) {
                    offered += records.len();
                    for bytes in records {
                        if next.submit_reward_evidence(bytes).is_ok() {
                            relayed += 1;
                        }
                    }
                }
            }
        }
        for lane in block.blocks {
            for bytes in lane.payload.unwrap().reward_evidence {
                let record = Evidence::from_bytes(&bytes).unwrap();
                let road = record.road().unwrap();
                assert!(road < height);
                let delay = height - road;
                if !SOURCES.contains(&road) || delay > OBSERVE {
                    continue;
                }
                let epoch = net.epochs.epoch(road).unwrap();
                let vote = record.verify(REWARDS.domain, &epoch).unwrap();
                if vote.view.is_some() {
                    assert_eq!(vote.commitment, headers[road as usize]);
                    commits.record(vote, delay, bytes.len());
                } else {
                    assert_eq!(vote.commitment, TEST_APP_HASH);
                    apps.record(vote, delay, bytes.len());
                }
            }
        }
    }
    let profile = if axion_p2p::hot::enabled() {
        "ML-DSA-44"
    } else {
        "Ed25519"
    };
    println!(
        "profile={profile} sources={SOURCES:?} validators={} pace_ms={} grace={} \
         observe={OBSERVE} offered={offered} relayed={relayed}",
        nodes.len(),
        net.pace.as_millis(),
        REWARDS.grace
    );
    let expected = SOURCES.count() * nodes.len();
    commits.report("commit", expected);
    apps.report("app", expected);
    // Stop writers before the temporary consensus directories are removed.
    drop(follower);
    drop(nodes);
    for task in connection {
        task.abort();
        let _ = task.await;
    }
    while !running.is_empty() {
        stop_last(&mut running).await;
    }
}

// Isolate the process-wide hot keys from the classical validator tests.
#[cfg(feature = "pq")]
fn install_pq(net: &Net) -> bool {
    use axion_p2p::hot;
    use axion_pq::hot::{Public, Scheme};
    const CHILD: &str = "AXION_TEST_PQ_REWARD_DELAY";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "node::tests::reward_delay::reward_inclusion_delay",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return false;
    }
    let scheme = match std::env::var("AXION_PQ_SCHEME") {
        Ok(name) => {
            Scheme::parse(&name).unwrap_or_else(|| panic!("unknown AXION_PQ_SCHEME={name:?}"))
        }
        Err(_) => Scheme::MlDsa65,
    };
    let schedule = hot::Schedule::new(vec![(0, scheme)]).unwrap();
    let keys = net.seeds.iter().flat_map(|seed| {
        let schemes: Vec<Scheme> = if scheme == Scheme::Shake192f {
            vec![Scheme::Shake192f]
        } else {
            vec![scheme, Scheme::Shake192f]
        };
        schemes.into_iter().map(|s| {
            let key = hot::hot_key(s, seed);
            (
                ed25519::public(seed),
                Public::new(s, &key.public()).unwrap(),
            )
        })
    });
    hot::install(1, schedule, keys).unwrap();
    true
}
