//! Members killed at each point their consensus state reaches disk, then
//! restarted, keep every vote they sent and every CommitQC they synced.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

/// The points a member is killed at, and how many times each is passed
/// first, so the kills land on different records.
pub(super) const POINTS: [&str; 7] = [
    "sync", "store", "send", "lane", "roll", "commit", "proposal",
];
const HITS: u32 = 3;

/// A vote's phase and view, and the signed part that must not change.
pub(super) fn vote(m: &ConsensusMsg) -> Option<((usize, u64, u64), Vec<u8>)> {
    let (view, signed) = match m.t.as_ref()? {
        Msg::PrepareVote(v) => {
            let v = v.msg.as_ref()?;
            (
                (v.header.as_ref()?.index?, v.view_number?),
                v.encode_to_vec(),
            )
        }
        Msg::CommitVote(v) => {
            let v = v.msg.as_ref()?;
            (
                (v.header.as_ref()?.index?, v.view_number?),
                v.encode_to_vec(),
            )
        }
        Msg::TimeoutVote(v) => {
            let v = v.vote.as_ref()?.msg.as_ref()?;
            let view = v.view.as_ref()?;
            ((view.index?, view.number?), v.encode_to_vec())
        }
        _ => return None,
    };
    Some(((kind(m), view.0, view.1), signed))
}

/// Appends `record` to `file`, length first, and syncs it.
pub(super) fn append(file: &mut std::fs::File, record: &[u8]) {
    file.write_all(&(record.len() as u32).to_le_bytes())
        .unwrap();
    file.write_all(record).unwrap();
    file.sync_data().unwrap();
}

/// The records `append` wrote to `path`, ignoring a torn last one.
pub(super) fn records(path: &Path) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(path).unwrap_or_default();
    let (mut out, mut at) = (Vec::new(), 0);
    while let Some(len) = bytes.get(at..at + 4) {
        let len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        let Some(record) = bytes.get(at + 4..at + 4 + len) else {
            break;
        };
        out.push(record.to_vec());
        at += 4 + len;
    }
    out
}

/// Runs the committee in `base` and stops member 0 for good at its persister
/// point `at`, once passed `hit` times after road 3. Logs to `sent` each
/// vote member 0 sends, before it leaves, and to `acked` each CommitQC it
/// has synced.
async fn run_until_killed(base: &Path, genesis: i64, at: Point, hit: u32) {
    let net = Net::at(1 << 20, base, genesis);
    let nodes: Vec<_> = (0..4).map(|i| net.open(i)).collect();
    log_sent(&nodes[0], base);
    let mut tasks = Vec::new();
    for n in &nodes {
        tasks.extend(join(n, &[]).await);
        tasks.push(feed(n.clone()));
    }
    for a in 0..4 {
        for b in (0..4).filter(|&b| b != a) {
            tasks.extend(link(nodes[a].clone(), nodes[b].clone()).await);
        }
    }
    reach(&nodes[0], 3).await;
    kill_at(&nodes[0], base, at, hit).await;
}

/// Logs to `sent` each vote `n` sends, before it leaves.
pub(super) fn log_sent(n: &Node, base: &Path) {
    let mut log = std::fs::File::create(base.join("sent")).unwrap();
    n.persister.on_send(Box::new(move |m| {
        if vote(m).is_some() {
            append(&mut log, &m.encode_to_vec());
        }
    }));
}

/// Stops `n` for good at point `at` once passed `hit` times, logging to
/// `acked` each CommitQC it has synced until then. Never returns.
pub(super) async fn kill_at(n: &Node, base: &Path, at: Point, hit: u32) {
    let stopped = base.join("stopped");
    let left = AtomicU32::new(hit);
    let gate = n.persister.gate();
    n.persister.set_hook(move |p| {
        if p == at && left.fetch_sub(1, Ordering::SeqCst) == 1 {
            gate.close();
            std::fs::write(&stopped, []).unwrap();
            park_forever();
        }
        Ok(())
    });
    let mut acked = std::fs::File::create(base.join("acked")).unwrap();
    let mut synced = n.persister.synced();
    let mut road = 0;
    loop {
        let upto = *synced.borrow_and_update();
        while road < upto {
            let qc = n.commit_qc(road).await.unwrap();
            append(&mut acked, &qc.encode_to_vec());
            road += 1;
        }
        if synced.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// With SETH_MATRIX_DIR set, the half of
/// `members_killed_at_each_write_keep_their_votes` that is killed.
#[test]
fn matrix_child() {
    let Ok(base) = std::env::var("SETH_MATRIX_DIR") else {
        return;
    };
    let at = point(&std::env::var("SETH_MATRIX_AT").unwrap());
    let hit = std::env::var("SETH_MATRIX_HIT").unwrap().parse().unwrap();
    let genesis = std::env::var("SETH_MATRIX_GENESIS")
        .unwrap()
        .parse()
        .unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(run_until_killed(Path::new(&base), genesis, at, hit));
}

/// Member 0 is killed at each persister point, the whole committee is then
/// restarted from disk, and member 0 must sign no vote that differs from one
/// it sent before, keep every CommitQC it had synced, and finalise again.
// Run alone in CI: a child forked mid-spawn holds other tests' log locks
// until it execs, so their reopen fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "forks; CI runs it alone"]
async fn members_killed_at_each_write_keep_their_votes() {
    let _one = COMMITTEE.lock().await;
    let genesis = Net::new().genesis.seconds.unwrap();
    for at in POINTS {
        for hit in 1..=HITS {
            let base = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "node::tests::crash_matrix::matrix_child",
                    "--exact",
                    "--nocapture",
                ])
                .env("SETH_MATRIX_DIR", base.path())
                .env("SETH_MATRIX_AT", at)
                .env("SETH_MATRIX_HIT", hit.to_string())
                .env("SETH_MATRIX_GENESIS", genesis.to_string())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let stopped = base.path().join("stopped");
            let killed = async {
                while !stopped.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(60), killed)
                .await
                .unwrap_or_else(|_| panic!("member 0 reaches {at} {hit} times"));
            child.kill().unwrap();
            child.wait().unwrap();

            let mut before = HashMap::new();
            for m in records(&base.path().join("sent")) {
                let (key, signed) = vote(&ConsensusMsg::decode(&m[..]).unwrap()).unwrap();
                let was = before.insert(key, signed.clone());
                assert!(
                    was.is_none_or(|w| w == signed),
                    "{at} {hit}: two votes before"
                );
            }
            let acked = records(&base.path().join("acked"));

            let net = Net::at(1 << 20, base.path(), genesis);
            let nodes: Vec<_> = (0..4).map(|i| net.open(i)).collect();
            let top = nodes.iter().map(|n| n.index()).max().unwrap() + 3;
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = sent.clone();
            nodes[0]
                .persister
                .on_send(Box::new(move |m| log.lock().unwrap().push(m.clone())));
            let mut tasks = Vec::new();
            for n in &nodes {
                tasks.extend(join(n, &[]).await);
                tasks.push(feed(n.clone()));
            }
            for a in 0..4 {
                for b in (0..4).filter(|&b| b != a) {
                    tasks.extend(link(nodes[a].clone(), nodes[b].clone()).await);
                }
            }
            for (road, qc) in acked.iter().enumerate() {
                let kept = nodes[0].commit_qc(road as u64).await.unwrap();
                assert_eq!(&kept.encode_to_vec(), qc, "{at} {hit}: CommitQC {road}");
            }
            for n in &nodes {
                reach(n, top).await;
            }
            let mut after = 0;
            for m in std::mem::take(&mut *sent.lock().unwrap()) {
                if let Some((key, signed)) = vote(&m) {
                    after += 1;
                    let was = before.get(&key);
                    assert!(
                        was.is_none_or(|w| *w == signed),
                        "{at} {hit}: {key:?} signed twice"
                    );
                }
            }
            assert!(after > 0, "{at} {hit}: member 0 votes again");
            eprintln!(
                "killed at {at} #{hit}: {} votes and {} CommitQCs before, {after} votes after, past road {top}",
                before.len(),
                acked.len()
            );
            for t in tasks {
                t.abort();
                let _ = t.await;
            }
            drop(nodes);
        }
    }
}

/// The point a name in `POINTS` stands for.
pub(super) fn point(name: &str) -> Point {
    match name {
        "sync" => Point::Sync,
        "store" => Point::Store,
        "send" => Point::Send,
        "lane" => Point::LaneAppend,
        "roll" => Point::LaneRoll,
        "commit" => Point::CommitAppend,
        _ => Point::Proposal,
    }
}
