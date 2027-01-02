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
    Some(((ConsensusKind::of(m) as usize, view.0, view.1), signed))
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
            let got = road_of(&qc).expect("CommitQC road");
            append(&mut acked, &qc.encode_to_vec());
            road = got + 1;
        }
        if synced.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Checks that `n` reopened with every synced CommitQC in `acked` at or
/// behind its committed frontier, and identical bytes for each road that
/// was not replaced by a later catch-up jump.
pub(super) fn assert_kept_qcs(n: &Node, acked: &[Vec<u8>], ctx: &str) {
    let entries: Vec<(u64, &[u8])> = acked
        .iter()
        .map(|raw| {
            let qc = CommitQc::decode(&raw[..]).unwrap();
            (road_of(&qc).expect("acked CommitQC road"), raw.as_slice())
        })
        .collect();
    let Some(&(last_road, _)) = entries.last() else {
        return;
    };
    let st = n.lock();
    assert!(
        st.consensus.index() > last_road,
        "{ctx}: recovered frontier {} regressed behind acked road {last_road}",
        st.consensus.index()
    );
    let first_kept =
        st.qcs.front().and_then(road_of).unwrap_or_else(|| {
            panic!("{ctx}: no CommitQCs recovered after acked road {last_road}")
        });
    // Only roads before a catch-up `commits.replace` gap may be absent: either
    // a gap already observed in `acked`, or a replace past `last_road` before
    // the kill (in which case `first_kept > last_road`).
    let skip_below = if first_kept > last_road {
        first_kept
    } else {
        entries
            .windows(2)
            .filter_map(|w| (w[1].0 > w[0].0 + 1).then_some(w[1].0))
            .next_back()
            .unwrap_or(0)
    };
    for &(road, raw) in &entries {
        if road < skip_below {
            continue;
        }
        let kept = st
            .qcs
            .iter()
            .find(|q| road_of(q) == Some(road))
            .unwrap_or_else(|| panic!("{ctx}: missing CommitQC {road}"));
        assert_eq!(&kept.encode_to_vec(), raw, "{ctx}: CommitQC {road}");
    }
}

/// With AXION_MATRIX_DIR set, the half of
/// `members_killed_at_each_write_keep_their_votes` that is killed.
#[test]
fn matrix_child() {
    let Ok(base) = std::env::var("AXION_MATRIX_DIR") else {
        return;
    };
    let at = point(&std::env::var("AXION_MATRIX_AT").unwrap());
    let hit = std::env::var("AXION_MATRIX_HIT").unwrap().parse().unwrap();
    let genesis = std::env::var("AXION_MATRIX_GENESIS")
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

#[test]
fn commit_gap_child() {
    let Ok(base) = std::env::var("AXION_COMMIT_GAP_DIR") else {
        return;
    };
    let base = Path::new(&base);
    let genesis = std::env::var("AXION_MATRIX_GENESIS")
        .unwrap()
        .parse()
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let net = Net::at(1 << 20, base, genesis);
        let n = net.open(3);
        let qc = |name| CommitQc::decode(&*std::fs::read(base.join(name)).unwrap()).unwrap();
        let peer = ed25519::public(&net.seeds[0]);
        n.take_commit_qc(peer, qc("first")).unwrap();
        let mut synced = n.persister.synced();
        synced.wait_for(|&next| next == 1).await.unwrap();

        let stopped = base.join("stopped");
        n.persister.set_hook(move |p| {
            if p == Point::CommitAppend {
                std::fs::write(&stopped, []).unwrap();
                park_forever();
            }
            Ok(())
        });
        n.take_commit_qc(peer, qc("later")).unwrap();
        panic!("the later CommitQC must reach CommitAppend");
    });
}

async fn keep_commits_when_killed_before_a_gap_append() {
    let net = Net::new();
    let genesis = net.genesis.seconds.unwrap();
    let up = start_loaded(&net, 0..3).await;
    let first = reach(&up[0].0, 0).await;
    let later = reach(&up[0].0, 2).await;
    assert_eq!(road_of(&first), Some(0));
    assert_eq!(road_of(&later), Some(2));

    let base = tempfile::tempdir().unwrap();
    std::fs::write(base.path().join("first"), first.encode_to_vec()).unwrap();
    std::fs::write(base.path().join("later"), later.encode_to_vec()).unwrap();
    let child = Killed(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["node::tests::crash_matrix::commit_gap_child", "--exact"])
            .env("AXION_COMMIT_GAP_DIR", base.path())
            .env("AXION_MATRIX_GENESIS", genesis.to_string())
            .spawn()
            .unwrap(),
    );
    let stopped = base.path().join("stopped");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !stopped.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the member reaches CommitAppend for the later road");
    drop(child);

    let reopened = Net::at(1 << 20, base.path(), genesis).open(3);
    assert_eq!(*reopened.persister.synced().borrow(), 1);
    assert_eq!(reopened.lock().qcs.back(), Some(&first));
    let peer = up[0].0.key;
    reopened.take_commit_qc(peer, later.clone()).unwrap();
    assert_eq!(reopened.lock().commits.next(), Some(3));
    drop(reopened);
    let reopened = Net::at(1 << 20, base.path(), genesis).open(3);
    assert_eq!(*reopened.persister.synced().borrow(), 3);
    assert_eq!(reopened.lock().qcs.back(), Some(&later));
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
    keep_commits_when_killed_before_a_gap_append().await;
    let genesis = Net::new().genesis.seconds.unwrap();
    for at in POINTS {
        for hit in 1..=HITS {
            let base = tempfile::tempdir().unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "node::tests::crash_matrix::matrix_child",
                    "--exact",
                    "--nocapture",
                ])
                .env("AXION_MATRIX_DIR", base.path())
                .env("AXION_MATRIX_AT", at)
                .env("AXION_MATRIX_HIT", hit.to_string())
                .env("AXION_MATRIX_GENESIS", genesis.to_string())
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let child = Killed(child);
            let stopped = base.path().join("stopped");
            let killed = async {
                while !stopped.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(60), killed)
                .await
                .unwrap_or_else(|_| panic!("member 0 reaches {at} {hit} times"));
            drop(child);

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
            assert_kept_qcs(&nodes[0], &acked, &format!("{at} {hit}"));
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
