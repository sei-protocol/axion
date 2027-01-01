mod crash_matrix;
mod crash_one;
mod reward_delay;
mod reward_evidence;
mod unknown_fields;
use super::commits::road_of;
use super::epoch::{held_lanes, restored_lanes};
use super::peers::{Checked, BAD_SIGNATURES};
use super::serving::{ServedReads, Unserved, MAX_UNSERVED};
use super::tick::{room, ProposalCost, MAX_ROAD_BLOCKS, PACE_BURST};
use super::votes::vote_header;
use super::*;
use crate::app::{self, AppVotes};
use crate::blocks::{hex, Blocks};
use crate::consensus::Out;
use crate::lanes::Lanes;
use crate::mempool::{Limits, Mempool, Tx};
use crate::persisted::{Inner, Persisted};
use crate::persister::park_forever;
use crate::persister::Point;
use crate::served::Served;
use crate::stats::Signed;
use alloy_primitives::U256;
use axion_p2p::autobahn::FullTimeoutVote;
use axion_p2p::autobahn::{
    AppQc, Block, BlockHeader, CommitQc, Consensus as Msg, ConsensusMsg, FullCommitQc, Hash,
    LaneBlockPos, LaneQc, PublicKey, Signature, SignedBlock, Timestamp,
};
use axion_p2p::follow::Epochs;
use axion_p2p::giga::LaneVote;
use axion_p2p::giga::{self, client_config, server_config};
use axion_p2p::mux::Mux;
use axion_p2p::secret::SecretConnection;
use axion_p2p::serve;
use axion_p2p::verify::{
    app_vote_signer, block_header_hash, lane_range, lane_vote_signer, verify_commit_qc, Epoch,
    LaneLimits,
};
use axion_p2p::verify::{Committee, Member};
use axion_p2p::{ed25519, serve::Validator};
use axion_wal::Log;
use std::collections::HashMap;
use std::future::Future;
use std::io::{Error, ErrorKind, Result};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

#[test]
fn caps_concurrent_served_road_decodes() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(9)
        .build()
        .unwrap();
    static READS: ServedReads = ServedReads::new();
    let (started, starts) = std::sync::mpsc::channel();
    let mut releases = Vec::new();
    let mut requests = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());

    {
        let _runtime = runtime.enter();
        for _ in 0..9 {
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let started = started.clone();
            let mut request = Box::pin(READS.decode(move || {
                started.send(()).unwrap();
                let _ = wait.recv();
            }));
            assert_eq!(request.as_mut().poll(&mut cx), Poll::Pending);
            requests.push(request);
            releases.push(release);
        }

        drop(requests.remove(0));
        assert_eq!(
            requests.last_mut().unwrap().as_mut().poll(&mut cx),
            Poll::Pending
        );
    }

    drop(requests);
    drop(releases);
    drop(started);
    assert_eq!(starts.into_iter().count(), 8);
}

/// Connects member `from` to `b`, returning its mux and the tasks that
/// serve the connection.
async fn dial(from: [u8; 32], b: Arc<Node>) -> (Mux, Vec<JoinHandle<()>>) {
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
    let (c, s) = (client.clone(), server.clone());
    let tasks = vec![
        tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
        tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
        tokio::spawn(async move { drop(serve(&server, from, b).await) }),
    ];
    (client, tasks)
}

/// Connects `a` to `b`, returning the tasks that serve the connection.
async fn link(a: Arc<Node>, b: Arc<Node>) -> Vec<JoinHandle<()>> {
    let kb = b.key;
    let (client, mut tasks) = dial(a.key, b).await;
    tasks.push(tokio::spawn(
        async move { drop(a.run_peer(client, kb).await) },
    ));
    tasks
}

/// A peer slow to read one kind of consensus message still gets the others.
#[tokio::test]
async fn unread_proposals_do_not_hold_back_votes() {
    let net = Net::new();
    let n = net.open(0);
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
    let (c, s) = (client.clone(), server.clone());
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { drop(c.run(x.reader, x.writer).await) });
    tasks.spawn(async move { drop(s.run(y.reader, y.writer).await) });
    let (sender, peer) = (n.clone(), ed25519::public(&net.seeds[1]));
    tasks.spawn(async move { drop(sender.run_peer(client, peer).await) });

    let vote = async {
        let mut reads = JoinSet::new();
        for _ in 0..5 {
            let s = giga::CONSENSUS.serve(&server).await.unwrap();
            // Reads one message and leaves the rest unread.
            reads.spawn(async move { (s.recv_msg::<ConsensusMsg>().await.unwrap(), s) });
        }
        for t in [
            Msg::Proposal(Default::default()),
            Msg::Proposal(Default::default()),
            Msg::CommitVote(Default::default()),
        ] {
            n.persister.send(ConsensusMsg { t: Some(t) }).unwrap();
        }
        let mut streams = Vec::new();
        loop {
            let (m, s) = reads.join_next().await.unwrap().unwrap();
            streams.push(s);
            if matches!(m.t, Some(Msg::CommitVote(_))) {
                break;
            }
        }
    };
    let vote = tokio::time::timeout(Duration::from_secs(10), vote).await;
    assert!(vote.is_ok(), "the vote waits behind the proposal");
}

/// Connects a node outside the committee to `member`, returning its mux
/// and the tasks that serve the connection.
async fn outsider(member: Arc<Node>) -> (Mux, Vec<JoinHandle<()>>) {
    let (x, y) = tokio::io::duplex(1 << 20);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
    let (x, y) = (x.unwrap(), y.unwrap());
    let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
    let (c, s) = (client.clone(), server.clone());
    let tasks = vec![
        tokio::spawn(async move { drop(c.run(x.reader, x.writer).await) }),
        tokio::spawn(async move { drop(s.run(y.reader, y.writer).await) }),
        tokio::spawn(async move { drop(serve_node(&server, member).await) }),
    ];
    (client, tasks)
}

/// Links `node` both ways with each of `others` and runs it.
async fn join(node: &Arc<Node>, others: &[Arc<Node>]) -> Vec<JoinHandle<()>> {
    let mut tasks = Vec::new();
    for o in others.iter().filter(|o| o.key != node.key) {
        tasks.extend(link(node.clone(), o.clone()).await);
        tasks.extend(link(o.clone(), node.clone()).await);
    }
    let n = node.clone();
    tasks.push(tokio::spawn(async move { drop(n.run().await) }));
    tasks
}

/// Held by each test running a committee, so they don't starve each other.
static COMMITTEE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Epochs of `len` roads, all run by one committee.
#[derive(Clone)]
struct Every(u64, Committee);

impl Epochs for Every {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = road / self.0;
        Some(Epoch {
            index,
            first_road: index * self.0,
            next_road: (index + 1) * self.0,
            committee: self.1.clone(),
        })
    }
}

struct Net {
    epochs: Arc<Every>,
    genesis: Timestamp,
    seeds: Vec<[u8; 32]>,
    dirs: Vec<PathBuf>,
    _temp: Option<tempfile::TempDir>,
    pace: Duration,
    tick: Duration,
    view_timeout: Duration,
    /// Whether each member sends its lane votes to the lane's owner alone.
    to_owner: [bool; 4],
    served_bytes: usize,
    served_disk_roads: u64,
}

impl Net {
    fn new() -> Self {
        Self::with_epochs(1 << 20)
    }

    /// A committee whose epochs are `len` roads long.
    fn with_epochs(len: u64) -> Self {
        let seeds: Vec<[u8; 32]> = (1..=4).map(|i| [i; 32]).collect();
        let members = seeds
            .iter()
            .map(|s| Member {
                key: ed25519::public(s),
                joined: 0,
                weight: 1,
            })
            .collect();
        let now = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        Self {
            epochs: Arc::new(Every(len, Committee::new(713715, members).unwrap())),
            genesis: Timestamp {
                seconds: Some(now.as_secs() as i64),
                nanos: Some(0),
            },
            dirs: Vec::new(),
            _temp: None,
            seeds,
            pace: Duration::ZERO,
            tick: Duration::from_millis(20),
            view_timeout: Duration::from_secs(2),
            to_owner: [false; 4],
            served_bytes: usize::MAX,
            served_disk_roads: u64::MAX,
        }
        .in_temp()
    }

    /// Puts the members' directories on tmpfs where there is one: the
    /// members share one disk here, so syncing it for every vote of each
    /// would pace the roads at the disk's rate rather than consensus's.
    fn in_temp(mut self) -> Self {
        let temp = tempfile::tempdir_in("/dev/shm")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        self.dirs = (0..self.seeds.len())
            .map(|i| temp.path().join(i.to_string()))
            .collect();
        self._temp = Some(temp);
        self
    }

    /// The committee of `with_epochs(len)`, its members' directories
    /// under `base` and its genesis at `seconds`.
    fn at(len: u64, base: &std::path::Path, seconds: i64) -> Self {
        let mut net = Self::with_epochs(len);
        net.dirs = (0..net.seeds.len())
            .map(|i| base.join(i.to_string()))
            .collect();
        net.genesis.seconds = Some(seconds);
        net._temp = None;
        net
    }

    /// Opens member `i` from its directory.
    fn open(&self, i: usize) -> Arc<Node> {
        Node::open(self.config(i)).unwrap()
    }

    fn config(&self, i: usize) -> Config {
        Config {
            seed: self.seeds[i],
            dir: self.dirs[i].clone(),
            epochs: self.epochs.clone(),
            start: 0,
            genesis: self.genesis.clone(),
            view_timeout: self.view_timeout,
            lane_votes_to_owner: self.to_owner[i],
            road_interval: self.pace,
            limits: Limits {
                txs: 100,
                gas_wanted: u64::MAX,
                gas_estimated: u64::MAX,
            },
            mempool: 1000,
            tick: self.tick,
            served_bytes: self.served_bytes,
            served_disk_roads: self.served_disk_roads,
            served_disk_bytes: u64::MAX,
        }
    }
}

/// Waits for `n` to finalise `road` or a later one.
async fn reach(n: &Node, road: u64) -> CommitQc {
    tokio::time::timeout(Duration::from_secs(60), n.commit_qc(road))
        .await
        .unwrap_or_else(|_| panic!("road {road} is finalised"))
        .unwrap()
}

/// Where `qc` leaves `lane`: the next block number a road may take.
fn lane_next(qc: &CommitQc, lane: [u8; 32]) -> u64 {
    let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
    lane_range(header, (lane, 0)).unwrap().1
}

/// Whether the road `qc` finalises takes new blocks from `lane`.
fn extends(qc: &CommitQc, lane: [u8; 32]) -> bool {
    let header = qc.vote.as_ref().and_then(|v| v.header.as_ref());
    let (first, next, _) = lane_range(header, (lane, 0)).unwrap();
    first < next
}

/// Keeps `node`'s mempool fed with distinct transactions.
fn feed(node: Arc<Node>) -> JoinHandle<()> {
    feed_every(node, Duration::from_millis(100))
}

/// Keeps `node`'s mempool fed with a distinct transaction every `every`.
fn feed_every(node: Arc<Node>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        for i in 0u64..=u64::MAX {
            let mut sender = [0; 20];
            sender[..8].copy_from_slice(&i.to_be_bytes());
            let tx = Tx {
                raw: i.to_be_bytes().to_vec(),
                sender,
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
                cost: [0; 32],
                ..Default::default()
            };
            let _ = node.submit(tx, 0, U256::ZERO, node.index(), false);
            tokio::time::sleep(every).await;
        }
    })
}

/// Stops the last member of `up` and waits until nothing holds it.
async fn stop_last(up: &mut Vec<(Arc<Node>, Vec<JoinHandle<()>>)>) {
    let (gone, tasks) = up.pop().unwrap();
    for t in tasks {
        t.abort();
        let _ = t.await;
    }
    // Wake what it still serves, so those tasks see their connections closed.
    while Arc::strong_count(&gone) > 1 {
        gone.changed.send_modify(|n| *n += 1);
        gone.kept_qcs.send_modify(|_| ());
        gone.own_lane.send_modify(|_| ());
        gone.unserved_front.send_modify(|_| ());
        gone.served_changed.send_modify(|n| *n += 1);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Opens and runs members `ids`, each linked with the ones before it.
async fn start(net: &Net, ids: std::ops::Range<usize>) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
    let mut up: Vec<(Arc<Node>, Vec<JoinHandle<()>>)> = Vec::new();
    for i in ids {
        let n = net.open(i);
        let others: Vec<_> = up.iter().map(|(o, _)| o.clone()).collect();
        let tasks = join(&n, &others).await;
        up.push((n, tasks));
    }
    up
}

const TEST_APP_HASH: Hash = [5; 32];

/// Votes for each road `n` finalises, as an executor would.
fn execute(n: Arc<Node>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut next = 0;
        while let Ok(q) = n.commit_qc(next).await {
            let road = road_of(&q).unwrap();
            for r in next..=road {
                n.executed(r, |_| 1);
                n.app_vote(r, TEST_APP_HASH);
            }
            next = road + 1;
        }
    })
}

/// Runs members `ids` under load, each executing what it finalises.
async fn start_loaded(
    net: &Net,
    ids: std::ops::Range<usize>,
) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
    start_fed(net, ids, Duration::from_millis(100)).await
}

/// Runs members `ids`, each fed a transaction every `every` and executing
/// what it finalises.
async fn start_fed(
    net: &Net,
    ids: std::ops::Range<usize>,
    every: Duration,
) -> Vec<(Arc<Node>, Vec<JoinHandle<()>>)> {
    let mut up = start(net, ids).await;
    for (n, tasks) in &mut up {
        tasks.extend([feed_every(n.clone(), every), execute(n.clone())]);
    }
    up
}

/// The roads `n` finalises in ten seconds.
async fn rate(n: &Node) -> u64 {
    let from = n.index();
    tokio::time::sleep(Duration::from_secs(10)).await;
    n.index() - from
}

/// With one of four members down, a view it leads ends as soon as the
/// others time it out, so they keep finalising at close to the full rate.
/// Timed, so run alone. Fed fast enough that leaders always have lane
/// blocks to propose, so the rate counts what the members can finalise
/// rather than how often transactions arrive.
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_of_four_members_keep_the_full_rate() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start_fed(&net, 0..4, Duration::from_millis(10)).await;
    reach(&up[0].0, 20).await;
    let all = rate(&up[0].0).await;
    stop_last(&mut up).await;
    let three = rate(&up[0].0).await;
    assert!(
        three * 5 >= all * 4,
        "{three} roads with one member down, {all} with all up"
    );
}

/// A member back after the others finalised hundreds of roads without it
/// catches up, and then makes up a quorum with two of them: its consensus
/// and app votes count again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_back_from_an_outage_rejoins_cleanly() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start_loaded(&net, 0..4).await;
    reach(&up[0].0, 20).await;
    stop_last(&mut up).await;
    reach(&up[0].0, up[0].0.index() + 300).await;
    let back = net.open(3);
    // Its links are each other member's tasks, so stopping one ends them.
    for (o, tasks) in &mut up {
        tasks.extend(link(back.clone(), o.clone()).await);
        tasks.extend(link(o.clone(), back.clone()).await);
    }
    let n = back.clone();
    let _back = [
        tokio::spawn(async move { drop(n.run().await) }),
        feed(back.clone()),
        execute(back.clone()),
    ];
    reach(&back, up[0].0.index() + 3).await;
    stop_last(&mut up).await;
    let head = up[0].0.index();
    reach(&up[0].0, head + 20).await;
    let checked = tokio::time::timeout(Duration::from_secs(30), async {
        while up[0].0.lock().app.next() <= head {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    checked
        .await
        .expect("roads finalised with the member back get AppQCs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_back_after_its_peers_dropped_its_app_qcs_votes_at_once() {
    let _one = COMMITTEE.lock().await;
    let mut net = Net::new();
    net.served_bytes = 1;
    net.served_disk_roads = 64;
    let mut up = start_loaded(&net, 0..4).await;
    reach(&up[0].0, 20).await;
    stop_last(&mut up).await;
    let gone = up[0].0.index();
    while up[0].0.index() < gone + crate::served::KEEP_APP_QCS as u64 + 64 {
        reach(&up[0].0, up[0].0.index() + 100).await;
    }
    let first = up[0].0.lock_served().app_qc(gone).cloned();
    let first = first.and_then(|q| q.vote?.road_index).unwrap();
    assert!(
        first > gone + 1,
        "peers still hold AppQCs from road {first}"
    );
    let back = net.open(3);
    let head = up[0].0.index();
    for (o, tasks) in &mut up {
        tasks.extend(link(back.clone(), o.clone()).await);
        tasks.extend(link(o.clone(), back.clone()).await);
    }
    let n = back.clone();
    let _back = [
        tokio::spawn(async move { drop(n.run().await) }),
        feed(back.clone()),
        execute(back.clone()),
    ];
    let caught_up = tokio::time::timeout(Duration::from_secs(30), async {
        while back.lock().app.next() <= head {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    caught_up
        .await
        .expect("the member's roads without an AppQC reach the head");
    let behind = up[0].0.index() - head;
    let max = crate::app::MAX_HELD as u64 / 2;
    assert!(behind < max, "caught up {behind} roads after the head");
    stop_last(&mut up).await;
    let head = up[0].0.index();
    reach(&up[0].0, head + 20).await;
    let checked = tokio::time::timeout(Duration::from_secs(30), async {
        while up[0].0.lock().app.next() <= head {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    checked
        .await
        .expect("roads finalised with the member back get AppQCs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_carry_on_into_later_epochs() {
    let _one = COMMITTEE.lock().await;
    let net = Net::with_epochs(2);
    let up = start(&net, 0..4).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    for (n, _) in &up {
        let qc = reach(n, 4).await;
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref()).unwrap();
        assert_eq!(header.epoch_index, Some(header.index.unwrap() / 2));
    }
}

#[test]
fn paces_turns_after_a_burst() {
    let interval = Duration::from_millis(100);
    let mut pace = Pace {
        interval,
        due: None,
    };
    let t = Instant::now();
    let waits: Vec<_> = (0..7).map(|_| pace.reserve(t) - t).collect();
    let burst = vec![Duration::ZERO; PACE_BURST as usize];
    assert_eq!(waits, [burst, vec![interval, interval * 2]].concat());
    let later = t + interval * 20;
    assert_eq!(pace.reserve(later), later);
    let mut free = Pace {
        interval: Duration::ZERO,
        due: None,
    };
    assert!((0..10).all(|_| free.reserve(t) == t));
}

#[test]
fn consensus_waits_out_the_road_interval() {
    let mut net = Net::new();
    net.pace = Duration::from_secs(3600);
    let n = net.open(0);
    let mut st = n.lock();
    let lane_ranges: Vec<_> = net
        .seeds
        .iter()
        .map(|s| axion_p2p::autobahn::LaneRange {
            first: Some(0),
            next: Some(0),
            last_hash: Some(Hash::default().to_vec()),
            lane_id: Some(lane_id(&ed25519::public(s), 0)),
        })
        .collect();
    let qc = |index| CommitQc {
        vote: Some(axion_p2p::autobahn::CommitVote {
            header: Some(axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(index),
                lane_ranges: lane_ranges.clone(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..u64::from(PACE_BURST) {
        n.committed(&mut st, qc(i)).unwrap();
        assert!(st.held.is_none());
    }
    n.committed(&mut st, qc(5)).unwrap();
    assert!(st.held.is_some());
    let timeout = || ConsensusMsg {
        t: Some(Msg::TimeoutVote(Default::default())),
    };
    for from in [[1; 32], [1; 32], [2; 32]] {
        n.dispatch_or_hold(&mut st, from, timeout()).unwrap();
    }
    assert_eq!(st.waiting.len(), 2);
    n.release(&mut st).unwrap();
    // Counted where they arrive, so not again when held ones are released.
    assert!(st.heard.is_empty());
    assert!(st.held.is_none() && st.waiting.is_empty());
    assert_eq!(st.refused.len(), 2);
}

/// Paced roads start when due, neither sooner nor on the next tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paced_roads_do_not_wait_for_the_tick() {
    let _one = COMMITTEE.lock().await;
    let mut net = Net::new();
    net.pace = Duration::from_millis(50);
    net.tick = Duration::from_secs(3600);
    net.view_timeout = Duration::from_secs(3600);
    let up = start(&net, 0..4).await;
    let n = &up[0].0;
    reach(n, u64::from(PACE_BURST) + 5).await;
    // The limiter runs a burst ahead and has taken the next road's turn too.
    let due = n.lock().pace.due.unwrap();
    assert!(Instant::now() + net.pace * (PACE_BURST + 1) >= due);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn votes_finalise_lane_blocks_in_later_epochs() {
    let _one = COMMITTEE.lock().await;
    const EPOCH: u64 = 2;
    let net = Net::with_epochs(EPOCH);
    let up = start(&net, 0..4).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let (n, lane) = (&up[0].0, up[0].0.key);
    let first = reach(n, 4).await;
    // Empty roads need no new lane block, so wait for a road of a later
    // epoch that itself takes one.
    let moved = async {
        let mut road = (road_of(&first).unwrap() / EPOCH + 1) * EPOCH;
        loop {
            let qc = reach(n, road).await;
            if extends(&qc, lane) {
                break;
            }
            road = road_of(&qc).unwrap() + 1;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), moved)
        .await
        .expect("a later epoch finalises a lane block");
}

#[tokio::test]
async fn peers_share_a_lane_proposal_only_after_sync() {
    use axion_p2p::giga::LaneProposal;
    use std::task::{Context, Waker};

    let net = Net::new();
    let node = net.open(0);
    let lane = lane_id(&node.key, 0);
    let tx = Tx {
        raw: vec![7; 24 * 1024],
        sender: [7; 20],
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        ..Default::default()
    };
    node.submit(tx, 0, U256::ZERO, 0, false).unwrap();
    let written = node
        .produce_lane_block(true, &mut None, &mut None)
        .unwrap()
        .unwrap();
    let mut first = std::pin::pin!(node.encoded_lane_proposal(&lane, 0));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    node.sync_and_vote(written).await.unwrap();
    let first = first.await.unwrap().unwrap();
    let again = node.encoded_lane_proposal(&lane, 0).await.unwrap().unwrap();
    assert_eq!(first.as_ptr(), again.as_ptr());
    let expected = node.lane_proposal(&lane, 0).await.unwrap();
    node.lock().lanes.prune(&node.key, 1, None);
    assert!(node
        .encoded_lane_proposal(&lane, 0)
        .await
        .unwrap()
        .is_none());
    assert_eq!(LaneProposal::decode(first).unwrap().into_block(), expected);
}

/// A peer waiting for a member's next lane block gets it once the member
/// produces and syncs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lane_proposal_waiter_wakes_for_the_next_block() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..4).await;
    let n = up[0].0.clone();
    let lane = lane_id(&n.key, 0);
    let waiting = tokio::spawn({
        let n = n.clone();
        async move { n.lane_proposal(&lane, 0).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished());
    let tx = Tx {
        raw: vec![7],
        sender: [7; 20],
        nonce: 0,
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        cost: [0; 32],
        ..Default::default()
    };
    assert!(n.submit(tx, 0, U256::ZERO, 0, false).is_ok());
    let block = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the waiter wakes")
        .unwrap()
        .unwrap()
        .expect("the block is served");
    let header = block.msg.and_then(|b| b.header).unwrap();
    assert_eq!(header.block_number, Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_members_finalise_a_lane_block() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..4).await;
    let tx = Tx {
        raw: vec![7],
        sender: [7; 20],
        nonce: 0,
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        cost: [0; 32],
        ..Default::default()
    };
    assert!(up[0].0.submit(tx, 0, U256::ZERO, 0, false).is_ok());
    let lane = up[0].0.key;
    let stats = up[0].0.stats();
    for (n, _) in &up {
        let mut next = 0;
        loop {
            let qc = reach(n, next).await;
            next = road_of(&qc).unwrap() + 1;
            if lane_next(&qc, lane) > 0 {
                break;
            }
        }
    }
    assert_eq!(stats.lane_blocks.load(Relaxed), 1);
    assert_eq!(stats.lane_blocks_final.load(Relaxed), 1);
    assert!(stats.roads.load(Relaxed) > 0);
}

/// Lane blocks finalise when every member sends its lane votes to the
/// lane's owner alone, and when only two of the four do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lane_votes_sent_to_the_owner_alone_finalise_lane_blocks() {
    let _one = COMMITTEE.lock().await;
    for to_owner in [[true; 4], [true, true, false, false]] {
        let mut net = Net::new();
        net.to_owner = to_owner;
        let up = start(&net, 0..4).await;
        for (i, (n, _)) in up.iter().enumerate() {
            let tx = Tx {
                raw: vec![7],
                sender: [i as u8; 20],
                nonce: 0,
                gas_wanted: 21_000,
                gas_estimated: 21_000,
                cost: [0; 32],
                ..Default::default()
            };
            assert!(n.submit(tx, 0, U256::ZERO, 0, false).is_ok());
        }
        for (n, _) in &up {
            let mut next = 0;
            loop {
                let qc = reach(n, next).await;
                next = road_of(&qc).unwrap() + 1;
                if up.iter().all(|(o, _)| lane_next(&qc, o.key) > 0) {
                    break;
                }
            }
        }
        for (_, tasks) in up {
            tasks.iter().for_each(JoinHandle::abort);
        }
    }
}

/// Votes for `header` as `n` would once it holds the block.
fn vote_for(n: &Node, header: &BlockHeader) {
    let mut st = n.lock();
    let v = st.lanes.vote(header, st.epoch.index);
    n.vote(&mut st, v);
}

fn age_unsettled(n: &Node, by: Duration) {
    let mut st = n.lock();
    for (at, _) in &mut st.unsettled {
        *at -= by;
    }
}

/// A vote for a peer's lane goes to that peer alone, and to every member
/// once a view timeout passes with no LaneQC held for the block.
#[tokio::test]
async fn a_vote_its_lane_s_owner_leaves_unanswered_goes_to_every_member() {
    let mut net = Net::new();
    net.to_owner = [true; 4];
    net.view_timeout = Duration::from_millis(50);
    let (n, owner) = (net.open(0), net.open(1));
    let mut sent = n.lane_votes.subscribe();
    vote_for(&n, &lane_header(&owner));
    assert_eq!(sent.try_recv().unwrap().1, Some(owner.key));
    assert_eq!(n.lane_votes().held[0].1, Some(owner.key));
    n.send_overdue(&mut n.lock());
    assert!(sent.try_recv().is_err());

    age_unsettled(&n, net.view_timeout);
    n.send_overdue(&mut n.lock());
    let (again, to) = sent.try_recv().unwrap();
    assert_eq!((again.lane_vote.is_some(), to), (true, None));
    assert_eq!(n.lane_votes().held[0].1, None);
    n.send_overdue(&mut n.lock());
    assert!(sent.try_recv().is_err());

    // The owner's vote for its own block goes the same way.
    let mut sent = owner.lane_votes.subscribe();
    vote_for(&owner, &lane_header(&owner));
    assert_eq!(sent.try_recv().unwrap().1, Some(owner.key));
    age_unsettled(&owner, net.view_timeout);
    owner.send_overdue(&mut owner.lock());
    let (again, to) = sent.try_recv().unwrap();
    assert_eq!((again.lane_vote.is_some(), to), (true, None));
}

/// A lane's owner sends every member the LaneQC it forms. A member that
/// takes it, whichever way it sends its own votes, holds it to propose.
/// Once a view timeout passes with the block not finalised, it sends
/// every member that LaneQC and not its vote.
#[tokio::test]
async fn a_member_keeps_the_lane_qc_its_owner_sends() {
    let mut net = Net::new();
    net.to_owner = [true, true, false, true];
    net.view_timeout = Duration::from_millis(50);
    let (owner, voter, other) = (net.open(0), net.open(1), net.open(2));
    let header = lane_header(&owner);
    vote_for(&owner, &header);
    vote_for(&voter, &header);
    let vote = voter.lane_votes().held.remove(0).0;
    let mut sent = owner.lane_votes.subscribe();
    owner.take_lane_vote(voter.key, &vote).unwrap();
    let (qc, to) = sent.try_recv().unwrap();
    assert_eq!(
        (qc.lane_vote.is_none(), qc.lane_qc.is_some(), to),
        (true, true, None)
    );

    for n in [&voter, &other] {
        n.take_lane_vote(owner.key, &qc).unwrap();
        assert!(n.lock().tally.usable().contains_key(&owner.key));
    }
    let mut sent = voter.lane_votes.subscribe();
    age_unsettled(&voter, net.view_timeout);
    voter.send_overdue(&mut voter.lock());
    assert_eq!(sent.try_recv().unwrap(), (qc.clone(), None));
    assert!(sent.try_recv().is_err());
    // A member that connects later gets it too.
    assert!(voter.lane_votes().held.contains(&(qc.clone(), None)));

    // The owner sent its LaneQC already and holds it once.
    let mut sent = owner.lane_votes.subscribe();
    owner.send_overdue(&mut owner.lock());
    assert!(sent.try_recv().is_err());
    let held = owner.lane_votes().held;
    assert_eq!(held.iter().filter(|v| **v == (qc.clone(), None)).count(), 1);
}

/// A member whose vote went to every member sends them the LaneQC it
/// takes later, once, and one that held the LaneQC in time does not.
#[tokio::test]
async fn a_lane_qc_taken_after_the_vote_went_to_every_member_goes_too() {
    let mut net = Net::new();
    net.to_owner = [true; 4];
    net.view_timeout = Duration::from_millis(50);
    let (owner, voter, late) = (net.open(0), net.open(1), net.open(2));
    let header = lane_header(&owner);
    for n in [&owner, &voter, &late] {
        vote_for(n, &header);
    }
    let vote = voter.lane_votes().held.remove(0).0;
    let mut sent = owner.lane_votes.subscribe();
    owner.take_lane_vote(voter.key, &vote).unwrap();
    let qc = sent.try_recv().unwrap().0;

    let mut sent = late.lane_votes.subscribe();
    age_unsettled(&late, net.view_timeout);
    late.send_overdue(&mut late.lock());
    assert!(sent.try_recv().unwrap().0.lane_vote.is_some());
    for _ in 0..2 {
        late.take_lane_vote(owner.key, &qc).unwrap();
    }
    assert_eq!(sent.try_recv().unwrap(), (qc.clone(), None));
    assert!(sent.try_recv().is_err());
    assert!(late.lane_votes().held.contains(&(qc.clone(), None)));

    let mut sent = voter.lane_votes.subscribe();
    voter.take_lane_vote(owner.key, &qc).unwrap();
    assert!(sent.try_recv().is_err());
}

/// A LaneQC of the next epoch is kept until the member enters it.
#[tokio::test]
async fn a_lane_qc_of_the_next_epoch_is_kept_until_it_is_entered() {
    let net = Net::new();
    let (owner, voter, n) = (net.open(0), net.open(1), net.open(2));
    let header = lane_header(&owner);
    let index = n.lock().epoch.index;
    let votes = [&owner, &voter].map(|m| m.lock().lanes.vote(&header, index + 1));
    let [a, b] = votes.map(|v| v.lane_vote.unwrap());
    let qc = LaneQc {
        sigs: vec![a.sig.unwrap(), b.sig.unwrap()],
        vote: a.msg,
    };
    n.take_lane_qc(owner.key, &qc).unwrap();
    let mut st = n.lock();
    assert!(!st.tally.usable().contains_key(&owner.key));
    st.epoch.index += 1;
    n.revote(&mut st);
    assert!(st.tally.usable().contains_key(&owner.key));
    assert!(st.early_qcs.is_empty());
}

/// A lane vote message must hold a vote or a LaneQC and not both, and a
/// LaneQC whose signatures fail counts against the peer that sent it.
#[tokio::test]
async fn a_lane_vote_message_holds_one_vote_or_one_valid_lane_qc() {
    let net = Net::new();
    let (owner, voter, n) = (net.open(0), net.open(1), net.open(2));
    let header = lane_header(&owner);
    vote_for(&owner, &header);
    vote_for(&voter, &header);
    let vote = voter.lane_votes().held.remove(0).0;
    owner.take_lane_vote(voter.key, &vote).unwrap();
    let mut qc = owner.lock().tally.usable().remove(&owner.key).unwrap();
    let both = LaneVote {
        lane_qc: Some(qc.clone()),
        ..vote
    };
    assert!(n.take_lane_vote(owner.key, &both).is_err());
    assert!(n.take_lane_vote(owner.key, &LaneVote::default()).is_err());

    qc.sigs[0].sig = Some(vec![1; 64]);
    let forged = LaneVote {
        lane_vote: None,
        lane_qc: Some(qc),
        tip_vote: None,
    };
    let before = bad_signatures(&n).0[Signed::LaneVote as usize];
    n.take_lane_vote(owner.key, &forged).unwrap();
    assert_eq!(bad_signatures(&n).0[Signed::LaneVote as usize], before + 1);
    assert!(n.lock().tally.usable().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committee_with_nothing_to_do_finalises_empty_roads() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    // A quorum can time out an unconnected leader immediately. Connect
    // everyone before starting the view timers, including the last leader.
    let nodes: Vec<_> = (0..4).map(|i| net.open(i)).collect();
    let mut tasks = Vec::new();
    for n in &nodes {
        for peer in nodes.iter().filter(|p| p.key != n.key) {
            tasks.extend(link(n.clone(), peer.clone()).await);
        }
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        for n in &nodes {
            while n.heard().iter().filter(|(_, h)| h.connections > 0).count() < nodes.len() - 1 {
                tokio::task::yield_now().await;
            }
        }
    })
    .await
    .expect("all committee members connected");
    for n in &nodes {
        tasks.extend(join(n, &[]).await);
    }
    reach(&nodes[0], 0).await;
    let stats = nodes[0].stats();
    let timed_out = stats.views_timed_out.load(Relaxed);
    tokio::time::timeout(Duration::from_secs(30), reach(&nodes[0], 5))
        .await
        .expect("empty roads finalise");
    assert_eq!(stats.lane_blocks.load(Relaxed), 0);
    assert_eq!(stats.views_timed_out.load(Relaxed), timed_out);
}

#[cfg(feature = "sedna")]
#[tokio::test]
async fn sedna_seals_at_the_partial_block_deadline_between_ticks() {
    let net = Net::new();
    let mut cfg = net.config(0);
    let interval = Duration::from_millis(20);
    cfg.road_interval = interval;
    cfg.tick = Duration::from_secs(60);
    cfg.view_timeout = cfg.tick;
    let node = Node::open(cfg).unwrap();
    // Admit before the initial tick. The permit must survive that tick,
    // which starts the interval but cannot yet seal this partial block.
    node.sedna_lane()
        .unwrap()
        .submit(vec![0x7e, 1].into(), 0, 5, 1)
        .unwrap();
    let start = Instant::now();
    let task = tokio::spawn(node.clone().run());
    let lane = lane_id(&node.key, 0);
    let block = tokio::time::timeout(Duration::from_secs(10), node.lane_proposal(&lane, 0))
        .await
        .expect("lane should seal before the next consensus tick")
        .unwrap()
        .unwrap();
    task.abort();
    assert!(start.elapsed() >= interval);
    let payload = block.msg.unwrap().payload.unwrap();
    assert_eq!(payload.txs, [vec![0x7e, 1]]);
}

#[cfg(feature = "sedna")]
#[tokio::test]
async fn sedna_wakeup_drains_multiple_blocks_between_ticks() {
    let net = Net::new();
    let mut cfg = net.config(0);
    let interval = Duration::from_millis(20);
    cfg.road_interval = interval;
    cfg.tick = Duration::from_secs(60);
    cfg.view_timeout = cfg.tick;
    cfg.limits.txs = 1;
    let node = Node::open(cfg).unwrap();
    // The initial tick seals the first block and the admission permit
    // seals the second. The third needs a new permit without new arrivals.
    for id in 0..3 {
        node.sedna_lane()
            .unwrap()
            .submit(vec![0x7e, id].into(), 0, 5, 1)
            .unwrap();
    }
    let start = Instant::now();
    let task = tokio::spawn(node.clone().run());
    let lane = lane_id(&node.key, 0);
    let block = tokio::time::timeout(Duration::from_secs(10), node.lane_proposal(&lane, 2))
        .await
        .expect("queued shards should drain before the next consensus tick")
        .unwrap()
        .unwrap();
    task.abort();
    assert!(start.elapsed() >= 2 * interval);
    assert_eq!(block.msg.unwrap().payload.unwrap().txs, [vec![0x7e, 2]]);
}

#[cfg(feature = "sedna")]
fn take_sedna_wakeup(node: &Node) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    std::pin::pin!(node.sedna_ready.notified())
        .poll(&mut cx)
        .is_ready()
}

#[cfg(feature = "sedna")]
#[test]
fn sedna_replacing_expired_queue_issues_a_fresh_wakeup() {
    let net = Net::new();
    let node = net.open(0);
    let mut lane = node.sedna_lane().unwrap();
    lane.submit(vec![0x7e, 1].into(), 0, 0, 1).unwrap();
    assert!(take_sedna_wakeup(&node));
    // Advance the road during insertion, without a separate preflight.
    lane.submit(vec![0x7e, 2].into(), 1, 5, 1).unwrap();
    assert!(take_sedna_wakeup(&node));
    // A retry or another shard in the same queue needs no extra wakeup.
    lane.submit(vec![0x7e, 2].into(), 1, 5, 1).unwrap();
    lane.submit(vec![0x7e, 3].into(), 1, 5, 1).unwrap();
    assert!(!take_sedna_wakeup(&node));
}

#[cfg(feature = "sedna")]
#[tokio::test]
async fn blocked_sedna_wakeup_survives_until_the_restarted_deadline() {
    let net = Net::new();
    let mut cfg = net.config(0);
    let interval = Duration::from_secs(5);
    cfg.road_interval = interval;
    let node = Node::open(cfg).unwrap();
    node.sedna_lane()
        .unwrap()
        .submit(vec![0x7e, 1].into(), 0, 5, 1)
        .unwrap();

    // Consume the wake as the lane runs out of space.
    node.lock().lanes.set_buffer(0);
    let mut available = Some(Instant::now() - interval);
    let mut blocked = None;
    assert!(take_sedna_wakeup(&node));
    assert!(node
        .produce_lane_block(false, &mut available, &mut blocked)
        .unwrap()
        .is_none());
    assert!(available.is_none());
    assert!(blocked.is_some());

    // Capacity returns. The tick starts a fresh interval for the partial block.
    node.lock().lanes.set_buffer(1);
    assert!(node
        .produce_lane_block(true, &mut available, &mut blocked)
        .unwrap()
        .is_none());
    assert!(available.is_some());
    assert!(blocked.is_none());

    // Simulate the deadline with no further ticks or admissions.
    available = Some(Instant::now() - interval);
    assert!(take_sedna_wakeup(&node));
    let written = node
        .produce_lane_block(false, &mut available, &mut blocked)
        .unwrap()
        .unwrap();
    node.sync_and_vote(written).await.unwrap();
    assert!(!node.lock_mempool().has_sedna());
    assert!(!take_sedna_wakeup(&node));
}

#[cfg(feature = "sedna")]
#[tokio::test]
async fn stale_sedna_wakeup_preserves_pacing_when_the_lane_is_full() {
    let net = Net::new();
    let node = net.open(0);
    node.lock().lanes.set_buffer(1);
    node.sedna_lane()
        .unwrap()
        .submit(vec![0x7e, 1].into(), 0, 5, 1)
        .unwrap();
    tick_lane(&node).await.unwrap();
    assert!(!node.lock().lanes.has_capacity());
    assert!(take_sedna_wakeup(&node));
    let start = Instant::now();
    let mut available = Some(start);
    let mut blocked = None;
    assert!(node
        .produce_lane_block(false, &mut available, &mut blocked)
        .unwrap()
        .is_none());
    assert_eq!(available, Some(start));
    assert_eq!(blocked, None);
    assert_eq!(node.stats.lane_capacity_waiting.load(Relaxed), 0);
    // A regular tick still records the capacity wait.
    assert!(node
        .produce_lane_block(true, &mut available, &mut blocked)
        .unwrap()
        .is_none());
    assert_eq!(available, None);
    assert!(blocked.is_some());
    assert_eq!(node.stats.lane_capacity_waiting.load(Relaxed), 1);
}

#[cfg(feature = "sedna")]
#[tokio::test]
async fn stale_sedna_wakeup_cannot_seal_ordinary_work() {
    let net = Net::new();
    let node = net.open(0);
    node.sedna_lane()
        .unwrap()
        .submit(vec![0x7e, 1].into(), 0, 5, 1)
        .unwrap();
    // A regular tick consumes the only pending shard first.
    tick_lane(&node).await.unwrap();
    assert!(take_sedna_wakeup(&node));
    // Retrying a sealed bundle must not generate a fresh wakeup.
    node.sedna_lane()
        .unwrap()
        .submit(vec![0x7e, 1].into(), 0, 5, 1)
        .unwrap();
    assert!(!take_sedna_wakeup(&node));
    let tx = Tx {
        raw: vec![7],
        sender: [7; 20],
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        ..Default::default()
    };
    node.submit(tx, 0, U256::ZERO, 0, false).unwrap();
    assert!(node
        .produce_lane_block(false, &mut Some(Instant::now()), &mut None)
        .unwrap()
        .is_none());
    assert_eq!(tick_lane(&node).await.unwrap().txs, [vec![7]]);
}

/// Drive a single lane tick through the normal log, signature and vote paths.
async fn tick_lane(node: &Node) -> Option<axion_p2p::autobahn::Payload> {
    let written = node
        .produce_lane_block(true, &mut None, &mut None)
        .unwrap()?;
    let number = written.0.block_number.unwrap();
    node.sync_and_vote(written).await.unwrap();
    let block = node.lock().lanes.block(&node.key, number).unwrap().clone();
    Lanes::check(713715, block.clone()).unwrap();
    Some(block.msg.unwrap().payload.unwrap())
}

/// Commit a signed road when this node leads the view and holds a quorum.
fn commit_lane_road(node: &Node, include_lane: bool) {
    let mut st = node.lock();
    let proposal = if include_lane {
        node.proposal(&mut st).unwrap().unwrap()
    } else {
        st.consensus
            .propose(SystemTime::now(), &HashMap::new())
            .unwrap()
            .unwrap()
    };
    let step = st.consensus.on_proposal(proposal).unwrap();
    let qc = step.committed.as_ref().unwrap();
    let header = verify_commit_qc(qc, &st.epoch).unwrap();
    let joined = st.epoch.committee.member(&node.key).unwrap().joined;
    let (first, next, _) = lane_range(Some(&header), (node.key, joined)).unwrap();
    assert_eq!(first < next, include_lane);
    node.apply_consensus_step(&mut st, step).unwrap();
}

// Rank one leads all six roads and can commit without a peer.
fn rank_one_leader(window: u64) -> (Net, Arc<Node>) {
    let mut net = Net::with_epochs(6);
    let mut members = net.epochs.1.members()[..2].to_vec();
    members[1].weight = 4;
    let i = net
        .seeds
        .iter()
        .position(|s| ed25519::public(s) == members[1].key)
        .unwrap();
    net.epochs = Arc::new(Every(6, Committee::new(713715, members).unwrap()));
    let node = Node::open_with_production_window(net.config(i), Some(window)).unwrap();
    (net, node)
}

#[tokio::test]
async fn committed_road_moves_lane_payload_unless_a_sender_shares_it() {
    for shared in [false, true] {
        let (_net, node) = rank_one_leader(3);
        let tx = Tx {
            raw: vec![7; 1024],
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            ..Default::default()
        };
        node.submit(tx, 0, U256::ZERO, node.index(), false).unwrap();
        let payload = tick_lane(&node).await.unwrap();
        let tx_ptr = |b: &Block| b.payload.as_ref().unwrap().txs[0].as_ptr();
        let (original, sending) = {
            let st = node.lock();
            let held = st.lanes.held_block(&node.key, 0).unwrap();
            (
                tx_ptr(held.signed.msg.as_ref().unwrap()),
                shared.then(|| held.clone()),
            )
        };
        commit_lane_road(&node, true);

        // This node has no sync task running, so the first road is still queued.
        let st = node.lock();
        assert!(st.lanes.block(&node.key, 0).is_none());
        let road = st.unserved.front().unwrap();
        assert!(road.complete());
        assert_eq!(st.unserved_bytes, road.bytes());
        let block = road.blocks[0].as_ref().unwrap();
        assert_eq!(block.payload.as_ref(), Some(&payload));
        assert_eq!(tx_ptr(block) == original, !shared);
        if let Some(sending) = sending {
            assert_eq!(sending.signed.msg.as_ref(), Some(block));
        }
    }
}

#[tokio::test]
async fn idle_lane_seals_once_at_its_nonzero_slot() {
    let (_net, node) = rank_one_leader(3);
    // The second window starts with a nonzero committed lane prefix.
    for start in [0, 3] {
        assert_eq!(node.index(), start);
        assert!(tick_lane(&node).await.is_none());
        commit_lane_road(&node, false);

        assert_eq!(node.index(), start + 1);
        assert!(tick_lane(&node).await.unwrap().txs.is_empty());
        assert!(tick_lane(&node).await.is_none());
        commit_lane_road(&node, true);

        assert!(tick_lane(&node).await.is_none());
        commit_lane_road(&node, false);
    }
    assert_eq!(node.stats().lane_blocks.load(Relaxed), 2);
}

#[tokio::test]
async fn idle_lane_leaves_a_road_for_inclusion_in_each_window() {
    let (_net, node) = rank_one_leader(2);
    // Delay every inclusion by one road. Scheduling rank one at the last
    // slot would move its credit into the next window and suppress a seal.
    for start in [0, 2, 4] {
        assert_eq!(node.index(), start);
        assert!(tick_lane(&node).await.unwrap().txs.is_empty());
        commit_lane_road(&node, false);
        assert!(tick_lane(&node).await.is_none());
        commit_lane_road(&node, true);
    }
    assert_eq!(node.stats().lane_blocks.load(Relaxed), 3);
}

#[tokio::test]
async fn idle_lanes_are_staggered_even_in_a_short_epoch() {
    let net = Net::with_epochs(3);
    assert!(Node::open_with_production_window(net.config(0), Some(0)).is_err());
    for i in 0..net.seeds.len() {
        let mut cfg = net.config(i);
        cfg.start = 3;
        let node = Node::open_with_production_window(cfg, Some(8)).unwrap();
        let members = net.epochs.1.members();
        let rank = members.iter().position(|m| m.key == node.key).unwrap();
        assert_eq!(tick_lane(&node).await.is_some(), rank.is_multiple_of(2));
        assert!(tick_lane(&node).await.is_none());
    }
}

#[tokio::test]
async fn idle_lanes_resume_from_signed_blocks_and_committed_ranges() {
    // A one-member committee lets the test control inclusion and commit
    // real, signed roads without relying on timing between peers.
    let mut net = Net::with_epochs(3);
    let member = Member {
        key: ed25519::public(&net.seeds[0]),
        joined: 0,
        weight: 1,
    };
    net.epochs = Arc::new(Every(3, Committee::new(713715, vec![member]).unwrap()));
    let open = || Node::open_with_production_window(net.config(0), Some(2)).unwrap();

    let node = open();
    let payload = tick_lane(&node).await.unwrap();
    assert!(payload.txs.is_empty());
    assert!(payload.created_at.is_some());
    assert_eq!(payload.total_gas_wanted, Some(0));
    assert_eq!(payload.total_gas_estimated, Some(0));
    drop(node);

    let node = open();
    assert_eq!(node.index(), 0);
    assert!(tick_lane(&node).await.is_none());
    commit_lane_road(&node, true);
    drop(node);

    let node = open();
    assert_eq!(node.index(), 1);
    assert!(tick_lane(&node).await.is_none());
    commit_lane_road(&node, false);
    // Road 2 forms a one-road final window. Leave the block pending
    // across the epoch boundary and include it under the next committee.
    assert!(tick_lane(&node).await.unwrap().txs.is_empty());
    commit_lane_road(&node, false);
    assert_eq!(node.index(), 3);
    assert!(tick_lane(&node).await.is_none());
    commit_lane_road(&node, true);
    assert!(tick_lane(&node).await.is_none());
    commit_lane_road(&node, false);

    // Seal the final short window. The schedule resets at the next epoch.
    assert!(tick_lane(&node).await.unwrap().txs.is_empty());
    commit_lane_road(&node, true);
    assert_eq!(node.index(), 6);

    // A transaction wins over an idle seal and satisfies the full window.
    let tx = Tx {
        raw: vec![1],
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        ..Default::default()
    };
    node.submit(tx, 0, U256::ZERO, node.index(), false).unwrap();
    assert_eq!(tick_lane(&node).await.unwrap().txs, vec![vec![1]]);
    commit_lane_road(&node, true);
    assert!(tick_lane(&node).await.is_none());
    commit_lane_road(&node, false);
    assert!(tick_lane(&node).await.unwrap().txs.is_empty());
}

/// With no AppQC, members stop at the roads sei-tendermint's data state
/// holds, and go on once one forms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_wait_for_an_app_qc_after_a_hundred_roads() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..4).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    reach(&up[0].0, MAX_ROAD_BLOCKS - 2).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let held = up.iter().map(|(n, _)| n.index()).max().unwrap();
    assert!(held <= MAX_ROAD_BLOCKS + 1, "finalised up to road {held}");
    for (n, _) in &up[..3] {
        for road in 0..=50 {
            n.app_vote(road, [5; 32]);
        }
    }
    reach(&up[0].0, MAX_ROAD_BLOCKS + 20).await;
}

#[test]
fn members_wait_for_an_app_qc_past_the_aggregate_lane_buffer() {
    use axion_p2p::autobahn::{CommitVote, LaneRange, RoadBlockHeader};
    let net = Net::new();
    let n = net.open(0);
    let qc = |index, first, next| {
        let ranges = net.seeds.iter().map(|s| LaneRange {
            first: Some(first),
            next: Some(next),
            last_hash: Some(vec![0; 32]),
            lane_id: Some(lane_id(&ed25519::public(s), 0)),
        });
        CommitQc {
            vote: Some(CommitVote {
                header: Some(RoadBlockHeader {
                    chain_id: Some(713715),
                    index: Some(index),
                    lane_ranges: ranges.collect(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    };
    let mut st = n.lock();
    st.epoch.committee = st
        .epoch
        .committee
        .clone()
        .with_lane_limits(LaneLimits::new(4, 8).unwrap());
    st.qcs.extend([qc(0, 0, 4), qc(1, 4, 8), qc(2, 8, 8)]);
    assert!(room(&st, 3));
    st.qcs.push_back(qc(3, 8, 9));
    assert!(!room(&st, 4));
    st.app.prune(1);
    assert!(room(&st, 4));
}

/// Without peers the member times out but cannot advance to another view.
#[tokio::test]
async fn a_timeout_with_room_counts_only_towards_total_timeouts() {
    let mut net = Net::new();
    net.view_timeout = Duration::from_millis(50);
    let mut up = start(&net, 0..1).await;
    let n = &up[0].0;
    let sent = async {
        while sent_timeout_vote(n).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), sent)
        .await
        .expect("the member sends a timeout vote");
    assert!(has_room(&n.lock()));
    assert_eq!(n.stats().views_timed_out.load(Relaxed), 1);
    assert_eq!(n.stats().views_timed_out_without_room.load(Relaxed), 0);
    stop_last(&mut up).await;
}

/// Only the restarted member has room to propose. It still needs the
/// other members' timeout votes to reach a view it leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_can_lead_while_others_wait_for_app_qcs() {
    let _one = COMMITTEE.lock().await;
    let mut net = Net::new();
    net.view_timeout = Duration::from_millis(200);
    let road = MAX_ROAD_BLOCKS;
    let leader = net.epochs.1.leader(road, 0);
    net.seeds.sort_by_key(|s| ed25519::public(s) != leader);
    let mut up = start(&net, 0..4).await;
    for (n, _) in &up {
        reach(n, road - 1).await;
        assert!(!has_room(&n.lock()));
    }
    stop_last(&mut up).await;
    let back = net.open(3);
    assert!(has_room(&back.lock()));
    let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
    let tasks = join(&back, &others).await;
    let qc = reach(&others[0], road).await;
    assert!(qc.vote.unwrap().view_number.unwrap() > 0);
    assert!(others
        .iter()
        .any(|n| n.stats().views_timed_out_without_room.load(Relaxed) > 0));
    drop(others);
    up.push((back, tasks));
    while !up.is_empty() {
        stop_last(&mut up).await;
    }
}

/// A reopened member counts the roads without an AppQC from the AppQCs
/// it served, not from the first road, which no vote would come for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reopened_member_counts_from_the_app_qcs_it_served() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start_loaded(&net, 0..4).await;
    let checked = tokio::time::timeout(Duration::from_secs(60), async {
        while up[3].0.lock().app.next() <= MAX_ROAD_BLOCKS {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    checked.await.expect("roads get AppQCs");
    stop_last(&mut up).await;
    let back = net.open(3);
    let next = back.lock().app.next();
    assert!(next > MAX_ROAD_BLOCKS, "counts from road {next}");
}

/// Votes for each road `n` finalises from `from` on, as an executor
/// would, but for `held`, whose vote waits for the four roads after it.
fn execute_from(n: Arc<Node>, from: u64, held: u64) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut next = from;
        while let Ok(q) = n.commit_qc(next).await {
            let road = road_of(&q).unwrap();
            for r in next..=road {
                if r != held {
                    n.app_vote(r, [5; 32]);
                }
                if held.checked_add(4) == Some(r) {
                    n.app_vote(held, [5; 32]);
                }
            }
            next = road + 1;
        }
    })
}

/// An AppQC formed after a later road's leaves its road without one on
/// disk, so a committee restarted together moves past that road only if
/// each member votes for it again, from the road its sync reports.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committee_restarted_together_votes_again_for_a_gap_in_its_app_qcs() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let held = 30;
    let mut up = start(&net, 0..4).await;
    for (n, tasks) in &mut up {
        tasks.extend([feed(n.clone()), execute_from(n.clone(), 0, held)]);
    }
    let formed = tokio::time::timeout(Duration::from_secs(60), async {
        while up.iter().any(|(n, _)| n.lock().app.next() <= held + 4) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    formed.await.expect("roads get AppQCs");
    // As a follower's save does, from the first road it still holds.
    let from: Vec<_> = up.iter().map(|(n, _)| n.sync_app_qcs(held - 10)).collect();
    while !up.is_empty() {
        stop_last(&mut up).await;
    }
    let mut up = start(&net, 0..4).await;
    for ((n, tasks), from) in up.iter_mut().zip(from) {
        let from = from.unwrap();
        tasks.extend([feed(n.clone()), execute_from(n.clone(), from, u64::MAX)]);
    }
    let head = up[0].0.index();
    let checked = tokio::time::timeout(Duration::from_secs(30), async {
        while up.iter().any(|(n, _)| n.lock().app.next() <= head) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    checked
        .await
        .expect("the restarted committee forms the AppQC missing on disk");
}

/// A member that missed a road's app votes moves past it once a peer
/// serves its AppQC.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_takes_the_app_qcs_its_peers_serve() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let road = 50;
    let epoch = n.epochs.epoch(road).unwrap();
    let mut votes = AppVotes::new(epoch.clone(), road, u64::MAX);
    let qc = net.seeds[..3]
        .iter()
        .find_map(|s| {
            votes
                .push(&app::vote(s, 713715, epoch.index, road, [5; 32]))
                .unwrap()
        })
        .unwrap();
    peer.keep_app_qcs(&peer.lock(), Some(qc));
    n.lock().app.prune(road);
    let _tasks = link(n.clone(), peer).await;
    let moved = async {
        while n.lock().app.next() <= road {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), moved)
        .await
        .expect("the member moves past the road");
}

/// A peer's AppQC for a road leaves the votes for the roads before it, so
/// they still get AppQCs of their own.
#[tokio::test]
async fn a_peer_s_app_qc_keeps_the_votes_for_earlier_roads() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let n = net.open(0);
    let road = 50;
    let epoch = n.epochs.epoch(road).unwrap();
    let vote = |s: &[u8; 32], road: u64| app::vote(s, 713715, epoch.index, road, [5; 32]);
    let mut votes = AppVotes::new(epoch.clone(), road, u64::MAX);
    let qc = net.seeds[..3]
        .iter()
        .find_map(|s| votes.push(&vote(s, road)).unwrap())
        .unwrap();
    for s in &net.seeds[..2] {
        assert_eq!(n.lock().app.push(&vote(s, road - 1)).unwrap(), None);
    }
    n.take_app_qc(qc);
    assert_eq!(n.lock().app.signers(road - 1), 2);
    let served = n.lock_served();
    assert_eq!(served.app_qc(road - 1), None);
    assert!(served.app_qc(road).is_some());
}

#[tokio::test]
async fn an_epoch_s_last_roads_get_app_qcs_after_the_next_begins() {
    let _one = COMMITTEE.lock().await;
    let net = Net::with_epochs(100);
    let n = net.open(0);
    let vote = |s: &[u8; 32], road: u64| app::vote(s, 713715, road / 100, road, [5; 32]);
    let mut st = n.lock();
    st.app.finalise(100);
    for s in &net.seeds[..2] {
        for road in [98, 99] {
            assert_eq!(st.app.push(&vote(s, road)).unwrap(), None);
        }
    }
    n.enter(&mut st, n.epochs.epoch(100).unwrap(), None)
        .unwrap();
    for road in [98, 99] {
        let qc = st.app.push(&vote(&net.seeds[2], road)).unwrap().unwrap();
        assert_eq!(qc.vote.unwrap().road_index, Some(road));
    }
    st.app.finalise(101);
    for s in &net.seeds[..2] {
        assert_eq!(st.app.push(&vote(s, 100)).unwrap(), None);
    }
    let qc = st.app.push(&vote(&net.seeds[2], 100)).unwrap().unwrap();
    assert_eq!(qc.vote.unwrap().road_index, Some(100));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_vote_for_a_road_not_finalised_counts_at_its_commit_qc() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..4).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let n = &up[0].0;
    let road = road_of(&reach(n, 1).await).unwrap() + 30;
    for (m, _) in &up[1..] {
        m.app_vote(road, [5; 32]);
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while n.lock().app.signers(road) < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the peers' votes are held");
    assert!(
        n.index() <= road,
        "the votes are held before road {road} is finalised"
    );
    reach(n, road).await;
    assert_eq!(n.lock().app.signers(road), 0);
    let served = n.lock_served();
    let qc = served.app_qc(road).unwrap();
    assert_eq!(qc.vote.as_ref().unwrap().road_index, Some(road));
}

#[tokio::test]
async fn a_member_serves_its_votes_for_every_road_without_an_app_qc() {
    let n = Net::new().open(0);
    for road in 0..100 {
        n.app_vote(road, [5; 32]);
    }
    assert_eq!(serve::Validator::app_votes(&*n).held.len(), 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_far_behind_follows_a_member_from_its_roads_on_disk() {
    let _one = COMMITTEE.lock().await;
    let mut net = Net::new();
    net.served_bytes = 1;
    let up = start(&net, 0..4).await;
    for (n, _) in &up {
        n.lock().max_unserved_bytes = usize::MAX;
    }
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    reach(&up[0].0, 30).await;
    let held = up[0].0.lock_served().held_full_commit_qc(0).cloned();
    let first_held = held.and_then(|f| f.qc.as_ref().and_then(road_of));
    assert!(first_held > Some(0), "road 0 is held in memory");
    let (mux, _tasks) = outsider(up[0].0.clone()).await;
    let mut follower = axion_p2p::follow::Follower::new(mux, (*net.epochs).clone(), 0, false)
        .await
        .unwrap();
    let mut blocks = 0;
    for road in 0..30 {
        let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
        let b = next.await.expect("road is served").unwrap();
        assert_eq!(b.road.index(), road);
        blocks += b.blocks.len();
    }
    assert!(blocks > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_outside_the_committee_follows_a_member() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..4).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let (mux, _tasks) = outsider(up[0].0.clone()).await;
    let epochs = (*net.epochs).clone();
    let mut follower = axion_p2p::follow::Follower::new(mux, epochs, 0, false)
        .await
        .unwrap();
    let mut blocks = 0;
    for road in 0..20 {
        let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
        let b = next.await.expect("road is served").unwrap();
        assert_eq!(b.road.index(), road);
        blocks += b.blocks.len();
    }
    assert!(blocks > 0);

    for (n, _) in &up {
        for road in 0..=3 {
            n.app_vote(road, [5; 32]);
        }
    }
    let qc = serve::Data::app_qc(&*up[0].0, 3);
    let qc = tokio::time::timeout(Duration::from_secs(60), qc).await;
    let vote = qc.expect("AppQC is served").unwrap().vote.unwrap();
    assert_eq!(
        (vote.road_index, vote.app_hash),
        (Some(3), Some([5; 32].to_vec()))
    );
}

#[tokio::test]
async fn votes_for_lanes_outside_the_committee_are_dropped() {
    let net = Net::new();
    let n = net.open(0);
    let mut st = n.lock();
    let mut vote = |key: [u8; 32], joined: u64| {
        let header = BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(lane_id(&key, joined)),
            block_number: Some(0),
            parent_hash: Some(vec![0; 32]),
            payload_hash: Some(vec![0; 32]),
        };
        let v = st.lanes.vote(&header, st.epoch.index);
        n.count(&mut st, &v, None);
        st.tally
            .lanes
            .get(&key)
            .is_some_and(|(_, votes)| votes.contains_key(&0))
    };
    assert!(!vote([9; 32], 0));
    assert!(!vote(n.key, 1));
    assert!(vote(n.key, 0));
}

#[tokio::test]
async fn votes_checked_before_the_lock_stand_while_their_committee_is_current() {
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let header = BlockHeader {
        chain_id: Some(713715),
        lane_id: Some(lane_id(&n.key, 0)),
        block_number: Some(0),
        parent_hash: Some(vec![0; 32]),
        payload_hash: Some(vec![0; 32]),
    };
    let index = n.lock().epoch.index;
    let good = peer.lock().lanes.vote(&header, index);
    let mut bad = good.clone();
    let sig = bad.lane_vote.as_mut().and_then(|s| s.sig.as_mut()).unwrap();
    sig.sig = Some(vec![0; 64]);
    let signer = (peer.key, block_header_hash(&header).unwrap());
    let stale = Arc::new((*n.committee()).clone());
    fn checked<T>(
        committee: &Arc<Committee>,
        signed: axion_p2p::verify::Result<T>,
    ) -> Option<Checked<T>> {
        Some(Checked {
            committee: committee.clone(),
            signed,
        })
    }
    let signed = |v: &LaneVote| v.lane_vote.clone().unwrap();
    let refused = || lane_vote_signer(&signed(&bad), &n.committee());
    let mut st = n.lock();
    let counted = |st: &State| {
        st.tally
            .lanes
            .get(&n.key)
            .and_then(|(_, votes)| votes.get(&0))
            .is_some_and(|(signers, _)| signers.contains(&peer.key))
    };
    n.count(&mut st, &bad, checked(&stale, Ok(signer)));
    assert!(!counted(&st));
    n.count(&mut st, &good, checked(&n.committee(), refused()));
    assert!(!counted(&st));
    n.count(&mut st, &bad, checked(&n.committee(), Ok(signer)));
    assert!(counted(&st));

    let road = 1;
    let good = |seed: &[u8; 32]| app::vote(seed, 713715, index, road, [5; 32]);
    let bad = |seed: &[u8; 32]| {
        let mut v = good(seed);
        v.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
        v
    };
    let signer = |seed: &[u8; 32]| Ok((ed25519::public(seed), good(seed).msg.unwrap()));
    let [_, a, b] = [0, 1, 2].map(|i| net.seeds[i]);
    let refused = || app_vote_signer(&bad(&b), &n.committee());
    n.count_app_vote(&mut st, &bad(&a), checked(&stale, signer(&a)));
    n.count_app_vote(&mut st, &good(&b), checked(&n.committee(), refused()));
    assert_eq!(st.app.signers(road), 0);
    n.count_app_vote(&mut st, &bad(&a), checked(&n.committee(), signer(&a)));
    n.count_app_vote(&mut st, &good(&b), checked(&stale, refused()));
    assert_eq!(st.app.signers(road), 2);
}

#[test]
fn bad_signatures_drain_at_their_rate() {
    let (mut b, t) = (BadSignatures::default(), Instant::now());
    for _ in 0..BAD_SIGNATURES as usize {
        assert!(b.add(t));
    }
    assert!(!b.add(t));
    assert!(b.add(t + Duration::from_millis(250)));
    assert!(!b.add(t + Duration::from_millis(250)));
    assert!(b.add(t + Duration::from_secs(2)));
}

#[test]
fn retains_only_lane_headers_used_to_verify_the_proposal() {
    let net = Net::new();
    let nodes: Vec<_> = (0..4).map(|i| net.open(i)).collect();
    let node = &nodes[0];
    let leader_key = node.lock().consensus.leader();
    let leader = nodes.iter().find(|n| n.key == leader_key).unwrap();
    let header = lane_header(node);
    let mut votes = nodes
        .iter()
        .map(|n| n.lock().lanes.vote(&header, 0).lane_vote.unwrap());
    let first = votes.next().unwrap();
    let qc = LaneQc {
        vote: first.msg,
        sigs: first
            .sig
            .into_iter()
            .chain(votes.map(|v| v.sig.unwrap()))
            .collect(),
    };
    let qcs = HashMap::from([(node.key, qc.clone())]);
    let mut proposal = leader
        .lock()
        .consensus
        .propose(SystemTime::now(), &qcs)
        .unwrap()
        .unwrap();

    let extra = |lane, payload| {
        let mut q = qc.clone();
        let header = q.vote.as_mut().unwrap().header.as_mut().unwrap();
        header.lane_id = Some(lane_id(&lane, 0));
        header.payload_hash = Some(vec![payload; 32]);
        q
    };
    let earlier = extra(node.key, 1);
    let unused = extra(nodes[1].key, 2);
    let outside = extra([99; 32], 3);
    for q in [&earlier, &unused, &outside] {
        proposal.lane_qcs.insert(0, q.clone());
    }
    let mut st = node.lock();
    node.dispatch_or_hold(
        &mut st,
        leader_key,
        ConsensusMsg {
            t: Some(Msg::Proposal(proposal)),
        },
    )
    .unwrap();
    assert_eq!(
        st.tally
            .header(&node.key, 0, &block_header_hash(&header).unwrap()),
        Some(&header)
    );
    for q in [&earlier, &unused, &outside] {
        let h = q.header().unwrap();
        let lane = lane_of(h).unwrap();
        assert!(
            st.tally
                .header(&lane, 0, &block_header_hash(h).unwrap())
                .is_none(),
            "retained a header not checked by proposal verification"
        );
    }
}

fn lane_header(n: &Node) -> BlockHeader {
    BlockHeader {
        chain_id: Some(713715),
        lane_id: Some(lane_id(&n.key, 0)),
        block_number: Some(0),
        parent_hash: Some(vec![0; 32]),
        payload_hash: Some(vec![0; 32]),
    }
}

fn bad_signatures(n: &Node) -> ([u64; Signed::NAMES.len()], u64) {
    let s = n.stats();
    (
        s.bad_signatures.each_ref().map(|a| a.load(Relaxed)),
        s.closed_bad_signatures.load(Relaxed),
    )
}

/// A member back from a restart votes for a road again with the vote it
/// signed before, which its peers count once and take without refusing.
#[tokio::test]
async fn a_vote_again_after_a_restart_counts_once() {
    let net = Net::new();
    let (n, voter) = (net.open(0), net.open(1));
    let index = n.lock().epoch.index;
    n.view.send_replace(Some(axion_p2p::verify::View {
        epoch: index,
        index: 0,
        number: 0,
    }));
    let signed = app::vote(&net.seeds[1], 713715, index, 1, [5; 32]);
    voter.app_vote(1, [5; 32]);
    assert_eq!(voter.app_votes().held, std::slice::from_ref(&signed));
    drop(voter);
    let back = net.open(1);
    back.app_vote(1, [5; 32]);
    let again = back.app_votes().held;
    assert_eq!(again, [signed]);
    let before = bad_signatures(&n);
    for v in [&again[0], &again[0]] {
        n.take_app_vote(back.key, v).unwrap();
    }
    assert_eq!(n.lock().app.signers(1), 1);
    assert_eq!(bad_signatures(&n), before);
}

#[tokio::test]
async fn a_peer_whose_signatures_fail_is_closed() {
    use axion_p2p::autobahn::{
        PrepareVote, PublicKey, RoadBlockHeader, Signature, SignedPrepareVote, Timestamp,
    };
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let index = n.lock().epoch.index;
    n.view.send_replace(Some(axion_p2p::verify::View {
        epoch: index,
        index: 0,
        number: 0,
    }));
    let bad = Some(vec![0; 64]);
    let mut lane = peer.lock().lanes.vote(&lane_header(&n), index);
    lane.lane_vote
        .as_mut()
        .and_then(|s| s.sig.as_mut())
        .unwrap()
        .sig = bad.clone();
    let refused = |r: Result<()>| r.as_ref().is_err_and(axion_p2p::serve::is_refused);
    let taken = (0..64)
        .take_while(|_| !refused(n.take_lane_vote(peer.key, &lane)))
        .count();
    assert!((BAD_SIGNATURES as usize..64).contains(&taken));

    let mut app = app::vote(&net.seeds[1], 713715, index, 1, [5; 32]);
    app.sig.as_mut().unwrap().sig = bad.clone();
    assert!((0..64).any(|_| refused(n.take_app_vote(peer.key, &app))));

    let prepare = SignedPrepareVote {
        msg: Some(PrepareVote {
            header: Some(RoadBlockHeader {
                chain_id: Some(713715),
                timestamp: Some(Timestamp {
                    seconds: Some(0),
                    nanos: Some(0),
                }),
                lane_ranges: Vec::new(),
                epoch_index: Some(index),
                index: Some(0),
                parent_hash: None,
            }),
            view_number: Some(0),
        }),
        sig: Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(peer.key.to_vec()),
            }),
            sig: bad,
        }),
    };
    let msg = ConsensusMsg {
        t: Some(Msg::PrepareVote(prepare)),
    };
    let (client, tasks) = dial(peer.key, n.clone()).await;
    let s = axion_p2p::giga::consensus(&client).await.unwrap();
    for _ in 0..64 {
        if s.send_msg(&msg).await.is_err() {
            break;
        }
    }
    let served = tasks.into_iter().nth(2).unwrap();
    tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .unwrap()
        .unwrap();
    let (classes, closed) = bad_signatures(&n);
    assert!(classes[..=Signed::Consensus as usize]
        .iter()
        .all(|&c| c > 0));
    assert_eq!(closed, 1);
}

#[tokio::test]
async fn commit_qcs_and_blocks_whose_signatures_fail_are_refused() {
    use axion_p2p::autobahn::{CommitVote, PublicKey, RoadBlockHeader, Signature, Timestamp};
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let index = n.lock().epoch.index;
    let qc = CommitQc {
        vote: Some(CommitVote {
            header: Some(RoadBlockHeader {
                chain_id: Some(713715),
                timestamp: Some(Timestamp {
                    seconds: Some(0),
                    nanos: Some(0),
                }),
                lane_ranges: Vec::new(),
                epoch_index: Some(index),
                index: Some(0),
                parent_hash: None,
            }),
            view_number: Some(0),
        }),
        sigs: vec![Signature {
            key: Some(PublicKey {
                ed25519: Some(peer.key.to_vec()),
            }),
            sig: Some(vec![0; 64]),
        }],
    };
    let refused = |r: &Result<()>| r.as_ref().is_err_and(axion_p2p::serve::is_refused);
    let mut later = qc.clone();
    let header = later.vote.as_mut().and_then(|v| v.header.as_mut()).unwrap();
    header.epoch_index = Some(index + 1);
    for _ in 0..64 {
        n.take_commit_qc(peer.key, later.clone()).unwrap();
    }
    assert_eq!(bad_signatures(&n).0[Signed::CommitQc as usize], 0);
    let taken = (0..64)
        .take_while(|_| !refused(&n.take_commit_qc(peer.key, qc.clone())))
        .count();
    assert!((BAD_SIGNATURES as usize..64).contains(&taken));

    let block = peer_block(&peer);
    let mut unsigned = block.clone();
    unsigned.sig = None;
    let r = n.take_block(unsigned).await;
    assert!(r.is_err() && !refused(&r));
    let mut forged = block;
    forged.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
    assert!(refused(&n.take_block(forged).await));

    let (classes, _) = bad_signatures(&n);
    assert_eq!(classes[Signed::LaneBlock as usize], 1);
    assert!(classes[Signed::CommitQc as usize] > BAD_SIGNATURES as u64);
}

#[tokio::test]
async fn counts_signature_failures_on_later_epoch_commit_qcs() {
    use axion_p2p::autobahn::{CommitVote, RoadBlockHeader};

    let net = Net::with_epochs(100);
    let n = net.open(0);
    let peer = ed25519::public(&net.seeds[1]);
    let road = n.lock().epoch.next_road;
    let epoch = n.epochs.epoch(road).unwrap();
    let qc = CommitQc {
        vote: Some(CommitVote {
            header: Some(RoadBlockHeader {
                chain_id: Some(713715),
                timestamp: Some(net.genesis.clone()),
                epoch_index: Some(epoch.index),
                index: Some(road),
                ..Default::default()
            }),
            view_number: Some(0),
        }),
        sigs: vec![Signature {
            key: Some(PublicKey {
                ed25519: Some(peer.to_vec()),
            }),
            sig: Some(vec![0; 64]),
        }],
    };
    assert!(verify_commit_qc(&qc, &epoch)
        .unwrap_err()
        .is_bad_signature());

    n.take_commit_qc(peer, qc).unwrap();

    assert_eq!(bad_signatures(&n).0[Signed::CommitQc as usize], 1);
    assert_eq!(n.lock().epoch.next_road, road);
}

/// Votes for other epochs, from signers outside the committee, or found
/// failing against a committee since replaced count for nothing.
#[tokio::test]
async fn a_peer_is_not_closed_for_votes_around_an_epoch_change() {
    let _one = COMMITTEE.lock().await;
    let net = Net::with_epochs(100);
    let (n, peer) = (net.open(0), net.open(1));
    let header = lane_header(&n);
    let outsider = [9; 32];
    for epoch in [0, 1] {
        if epoch == 1 {
            let old = n.committee();
            n.enter(&mut n.lock(), n.epochs.epoch(100).unwrap(), None)
                .unwrap();
            let mut bad = app::vote(&net.seeds[1], 713715, 0, 1, [5; 32]);
            bad.sig.as_mut().unwrap().sig = Some(vec![0; 64]);
            let signed = app_vote_signer(&bad, &old);
            assert!(signed.as_ref().is_err_and(|e| e.is_bad_signature()));
            let _st = n.lock();
            assert!(!n.bad_signature(&Some(Checked {
                committee: old,
                signed,
            })));
        }
        n.view.send_replace(Some(axion_p2p::verify::View {
            epoch,
            index: epoch * 100,
            number: 0,
        }));
        for _ in 0..2 * BAD_SIGNATURES as usize {
            for e in epoch.saturating_sub(1)..=epoch + 2 {
                let v = peer.lock().lanes.vote(&header, e);
                n.take_lane_vote(peer.key, &v).unwrap();
            }
            for road in [epoch * 100, epoch * 100 + 99, epoch * 100 + 100] {
                for seed in [&net.seeds[1], &outsider] {
                    let v = app::vote(seed, 713715, road / 100, road, [5; 32]);
                    n.take_app_vote(peer.key, &v).unwrap();
                }
            }
        }
    }
    assert_eq!(bad_signatures(&n), ([0; Signed::NAMES.len()], 0));
}

#[tokio::test]
async fn votes_count_in_their_epoch_and_are_recast_in_the_next() {
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let mut st = n.lock();
    let header = BlockHeader {
        chain_id: Some(713715),
        lane_id: Some(lane_id(&n.key, 0)),
        block_number: Some(0),
        parent_hash: Some(vec![0; 32]),
        payload_hash: Some(vec![0; 32]),
    };
    let counted = |st: &State, signer: &[u8; 32]| {
        st.tally
            .lanes
            .get(&n.key)
            .and_then(|(_, votes)| votes.get(&0))
            .is_some_and(|(signers, _)| signers.contains(signer))
    };
    let index = st.epoch.index;
    let early = peer.lock().lanes.vote(&header, index + 1);
    for v in [st.lanes.vote(&header, index + 2), early] {
        n.count(&mut st, &v, None);
        assert!(!counted(&st, &peer.key) && !counted(&st, &n.key));
    }
    let v = st.lanes.vote(&header, index);
    n.vote(&mut st, v);
    assert!(counted(&st, &n.key));

    st.epoch.index += 1;
    n.revote(&mut st);
    assert!(counted(&st, &n.key) && counted(&st, &peer.key));
    let [v] = &st.lane_votes[..] else {
        panic!("{} lane votes", st.lane_votes.len());
    };
    let msg = v.lane_vote.as_ref().and_then(|s| s.msg.as_ref());
    assert_eq!(msg.and_then(|m| m.epoch_index), Some(index + 1));
}

fn peer_block(peer: &Node) -> SignedBlock {
    let mut st = peer.lock();
    let payload = peer.lock_mempool().seal(SystemTime::now());
    let epoch = st.epoch.index;
    st.lanes.produce(payload, epoch).unwrap()
}

#[cfg(feature = "pq")]
#[tokio::test]
async fn lane_proposals_follow_the_epoch_boundary() {
    use axion_p2p::{autobahn, hot};
    use axion_pq::hot::{Public, Scheme};

    const CHILD: &str = "AXION_TEST_LANE_EPOCHS";
    if std::env::var_os(CHILD).is_none() {
        // Hot keys are process-wide; the other node tests use classical signing.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "node::tests::lane_proposals_follow_the_epoch_boundary",
                "--exact",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let net = Net::with_epochs(2);
    let (old, new) = (Scheme::MlDsa65, Scheme::MlDsa87);
    let schedule = hot::Schedule::new(vec![(0, old), (1, new)]).unwrap();
    let keys = net.seeds.iter().flat_map(|seed| {
        [old, new, Scheme::Shake192f].map(|scheme| {
            let key = hot::hot_key(scheme, seed);
            (
                ed25519::public(seed),
                Public::new(scheme, &key.public()).unwrap(),
            )
        })
    });
    hot::install(1, schedule, keys).unwrap();
    let (n, peer) = (net.open(0), net.open(1));
    let earlier = peer_block(&peer);
    let committed = peer_block(&peer);
    let carried = peer_block(&peer);
    let header = committed.msg.as_ref().unwrap().header.as_ref().unwrap();
    let lane = header.lane_id.as_ref().unwrap();
    let old_wire = peer.encoded_lane_proposal(lane, 2).await.unwrap().unwrap();
    assert_eq!(old_wire, serve::encode_lane_proposal(carried.clone()));
    assert_eq!(
        committed.sig.as_ref().unwrap().sig.as_ref().unwrap().len(),
        old.signature_len()
    );
    n.take_block(earlier.clone()).await.unwrap();
    {
        let mut st = n.lock();
        st.epoch = net.epochs.epoch(2).unwrap();
        st.qcs.push_back(CommitQc {
            vote: Some(autobahn::CommitVote {
                header: Some(autobahn::RoadBlockHeader {
                    chain_id: Some(713715),
                    index: Some(1),
                    epoch_index: Some(0),
                    lane_ranges: vec![autobahn::LaneRange {
                        lane_id: Some(lane.clone()),
                        first: Some(0),
                        next: Some(2),
                        last_hash: Some(block_header_hash(header).unwrap().to_vec()),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    let mut different = committed.clone();
    let msg = different.msg.as_mut().unwrap();
    let payload = msg.payload.as_mut().unwrap();
    payload.total_gas_estimated = Some(payload.total_gas_estimated.unwrap() + 1);
    msg.header.as_mut().unwrap().payload_hash = Some(autobahn::hash(payload).to_vec());
    different.sig = crate::signature(
        0,
        &peer.seed,
        &autobahn::lane_proposal_hash(msg, different.epoch_index),
    );
    assert!(Lanes::check(713715, different.clone()).is_ok());
    for block in [different, earlier, carried.clone()] {
        assert_eq!(
            n.take_block(block).await.unwrap_err().to_string(),
            "lane proposal is outside the previous epoch boundary"
        );
    }
    n.take_block(committed.clone()).await.unwrap();
    assert_eq!(n.lock().lanes.next(&peer.key), Some(2));
    {
        peer.lock().epoch = net.epochs.epoch(2).unwrap();
    }
    let new_wire = peer.encoded_lane_proposal(lane, 2).await.unwrap().unwrap();
    let current = peer.lane_proposal(lane, 2).await.unwrap().unwrap();
    assert_ne!(old_wire, new_wire);
    assert_eq!(new_wire, serve::encode_lane_proposal(current.clone()));
    assert_eq!(current.msg, carried.msg);
    assert_eq!(current.epoch_index, Some(1));
    assert_eq!(
        current.sig.as_ref().unwrap().sig.as_ref().unwrap().len(),
        new.signature_len()
    );
    assert_eq!(peer.lock().lanes.block(&peer.key, 2), Some(&current));
    assert_eq!(
        peer.lane_proposal(lane, 2).await.unwrap(),
        Some(current.clone())
    );
    n.take_block(current).await.unwrap();
    peer.lock().lanes.prune(
        &peer.key,
        3,
        Some(block_header_hash(carried.msg.as_ref().unwrap().header.as_ref().unwrap()).unwrap()),
    );
    assert_eq!(peer.lane_proposal(lane, 2).await.unwrap(), None);

    n.lock().epoch = net.epochs.epoch(4).unwrap();
    assert_eq!(
        n.take_block(committed).await.unwrap_err().to_string(),
        "unknown lane proposal epoch"
    );
}

#[tokio::test]
async fn a_peer_block_is_voted_for_after_its_stream_is_dropped() {
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let block = peer_block(&peer);
    let mut changed = n.changed.subscribe();
    let _ = tokio::time::timeout(Duration::ZERO, n.take_block(block)).await;
    let voted = |n: &Node| {
        n.lock()
            .lane_votes
            .iter()
            .any(|v| vote_header(v).and_then(lane_of) == Some(peer.key))
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while !voted(&n) {
            changed.changed().await.unwrap();
        }
    })
    .await
    .expect("the block is voted for");
}

async fn assert_stopped_without_voting(n: Arc<Node>) {
    let stopped = tokio::time::timeout(Duration::from_secs(10), n.clone().run())
        .await
        .expect("the member stops, not just the peer stream");
    assert_eq!(stopped.unwrap_err().kind(), ErrorKind::StorageFull);
    assert!(n.lock().lane_votes.is_empty());
}

#[tokio::test]
async fn a_failed_peer_sync_stops_votes_for_the_whole_lane() {
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let first = std::sync::atomic::AtomicBool::new(true);
    n.persister.set_hook(move |point| {
        if point == Point::LaneSync && first.swap(false, Relaxed) {
            return Err(ErrorKind::StorageFull.into());
        }
        Ok(())
    });
    n.take_block(peer_block(&peer)).await.unwrap();
    n.take_block(peer_block(&peer)).await.unwrap();
    let second = n.lock().syncing.remove(&peer.key).unwrap();
    tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .expect("both writes finish")
        .expect_err("the second block depends on the first");
    assert_stopped_without_voting(n).await;
}

#[tokio::test]
async fn a_failed_peer_append_stops_the_member_until_it_reopens_the_lane() {
    let net = Net::new();
    let (n, peer) = (net.open(0), net.open(1));
    let block = peer_block(&peer);
    n.persister.set_hook(|point| match point {
        Point::LaneAppend => Err(ErrorKind::StorageFull.into()),
        _ => Ok(()),
    });
    let err = n.take_block(block.clone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::StorageFull);
    assert_stopped_without_voting(n).await;

    let n = net.open(0);
    assert_eq!(n.lock().lanes.next(&peer.key), Some(0));
    let header = block.msg.as_ref().unwrap().header.clone().unwrap();
    let mut sent = n.lane_votes.subscribe();
    n.take_block(block).await.unwrap();
    let (vote, _) = tokio::time::timeout(Duration::from_secs(10), sent.recv())
        .await
        .expect("the retried block is voted for")
        .unwrap();
    assert_eq!(vote_header(&vote), Some(&header));
}

/// Three busy members finalise while the fourth is away, so its views time
/// out and their lanes run past what one road may take. The fourth then
/// joins, after the others have pruned the lane blocks it would ask for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_member_catches_up_with_a_busy_lane() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let _executors: Vec<_> = up.iter().map(|(n, _)| execute(n.clone())).collect();
    let busy = up[0].0.clone();
    let past = async {
        let mut qc = reach(&busy, 0).await;
        while lane_next(&qc, busy.key) <= 3 * busy.committee().lane_limits().range() {
            qc = reach(&busy, road_of(&qc).unwrap() + 1).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), past)
        .await
        .expect("the busy lane runs past what one road may take");
    let late = net.open(3);
    let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
    let _tasks = join(&late, &others).await;
    let _executor = execute(late.clone());
    reach(&late, busy.index() + 3).await;
}

/// A member that missed the lane blocks of earlier roads still serves
/// every road, in order, as the others finalised it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_member_serves_every_road() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    reach(&up[0].0, 10).await;
    let late = net.open(3);
    let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
    let _tasks = join(&late, &others).await;
    let (mux, _outsider) = outsider(late.clone()).await;
    let mut lacking = Vec::new();
    let mut _tasks = Vec::new();
    for n in &others {
        let (other, tasks) = outsider(n.clone()).await;
        lacking.push(other);
        _tasks.extend(tasks);
    }
    let epochs = (*net.epochs).clone();
    let follower = axion_p2p::follow::Follower::new(mux, epochs, 0, false).await;
    let mut follower = follower.unwrap().with_others(lacking);
    for road in 0..10 {
        let next = tokio::time::timeout(Duration::from_secs(60), follower.next());
        let b = next.await.expect("road is served").unwrap();
        assert_eq!(b.road.index(), road);
    }
}

/// The first road `node` serves with at least `min` lane blocks, its
/// FullCommitQC and those blocks.
async fn served_road_of(node: &Node, min: usize) -> (u64, FullCommitQc, Vec<Option<Block>>) {
    let mut next = 0;
    loop {
        let full = serve::Data::full_commit_qc(node, next).await.unwrap();
        let index = full.qc.as_ref().and_then(road_of).unwrap();
        if full.headers.len() >= min {
            let s = node.lock_served();
            let blocks = (0..full.headers.len() as u64)
                .map(|o| s.block_now(index, o))
                .collect::<Vec<_>>();
            assert!(blocks.iter().all(Option::is_some));
            return (index, full, blocks);
        }
        next = index + 1;
    }
}

/// Queues road `index` in `node`'s `unserved`, holding the lane blocks of
/// `blocks` whose offset `keep` accepts.
fn wait_with(
    node: &Node,
    index: u64,
    full: &FullCommitQc,
    blocks: &[Option<Block>],
    keep: impl Fn(usize) -> bool,
) {
    let u = Unserved {
        index,
        full: Some(full.clone()),
        blocks: blocks
            .iter()
            .enumerate()
            .map(|(o, b)| b.clone().filter(|_| keep(o)))
            .collect(),
    };
    let mut st = node.lock();
    st.unserved_bytes += u.bytes();
    st.unserved.push_back(u);
    node.serve_known(&mut st);
}

/// Waits until `member` serves road `index` with lane blocks `want`.
async fn until_served(member: &Node, index: u64, want: &[Option<Block>]) {
    let served = || -> Vec<_> {
        let s = member.lock_served();
        (0..want.len() as u64)
            .map(|o| s.block_now(index, o))
            .collect()
    };
    let filled = async {
        while served() != want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), filled)
        .await
        .expect("the member serves every lane block of the road");
}

/// A member that holds a road's headers but none of its lane blocks
/// serves the road only once a peer has supplied every block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_serves_the_lane_blocks_it_missed() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let peer = up[0].0.clone();
    let (index, full, want) = served_road_of(&peer, 1).await;
    let member = net.open(3);
    wait_with(&member, index, &full, &want, |_| false);
    let (mux, _tasks) = dial(member.key, peer).await;
    let m = member.clone();
    let _fill = tokio::spawn(async move { drop(m.fill_from(&mux).await) });
    until_served(&member, index, &want).await;
    let fetches = member.stats.fetches.load(Relaxed);
    assert!(fetches >= want.len() as u64, "{fetches}");
    assert!(member.stats.fetch_nanos.load(Relaxed) > 0);
    assert_eq!(member.stats.fetch_failures.load(Relaxed), 0);
}

#[test]
fn serving_a_complete_road_notifies_waiters_of_the_next_incomplete_road() {
    let net = Net::new();
    let member = net.open(0);
    let mut st = member.lock();
    st.unserved.extend([
        Unserved {
            index: 0,
            full: Some(FullCommitQc::default()),
            blocks: vec![],
        },
        Unserved {
            index: 1,
            full: None,
            blocks: vec![],
        },
    ]);
    member.bump(&st);
    let mut front = member.unserved_front.subscribe();
    let changed = member.changed.subscribe();
    assert_eq!(*front.borrow_and_update(), Some((0, true)));

    member.serve_known(&mut st);

    assert_eq!(member.lock_served().next(), Some(1));
    assert!(
        front.has_changed().unwrap(),
        "front waiters were not notified"
    );
    assert_eq!(*front.borrow_and_update(), Some((1, false)));
    assert!(!changed.has_changed().unwrap());

    member.serve_known(&mut st);
    assert!(!front.has_changed().unwrap());

    st.unserved[0].full = Some(FullCommitQc::default());
    member.serve_known(&mut st);
    assert!(front.has_changed().unwrap());
    assert_eq!(*front.borrow_and_update(), None);
}

/// A member that gives up a road with a missing lane block does not
/// serve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_does_not_serve_a_road_it_gives_up_incomplete() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let (index, full, want) = served_road_of(&up[0].0, 1).await;
    let member = net.open(3);
    let mut st = member.lock();
    st.unserved
        .extend((index..=index + MAX_UNSERVED as u64).map(|i| Unserved {
            index: i,
            full: (i == index).then(|| full.clone()),
            blocks: vec![None; want.len()],
        }));
    member.serve_known(&mut st);
    assert_eq!(st.unserved.front().map(|u| u.index), Some(index + 1));
    drop(st);
    assert_eq!(member.unserved(), (MAX_UNSERVED, 0));
    assert_eq!(member.lock_served().next(), None);
}

/// A member fills a road from peers that each hold some of its lane
/// blocks and serve none of it yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_fills_a_road_from_peers_holding_parts_of_it() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let (index, full, want) = served_road_of(&up[0].0, 2).await;
    let member = net.open(3);
    wait_with(&member, index, &full, &want, |_| false);
    let (mut _dirs, mut _tasks) = (Vec::new(), Vec::new());
    for part in 0..2 {
        let dir = tempfile::tempdir().unwrap();
        let peer = Node::open(Config {
            dir: dir.path().to_path_buf(),
            ..net.config(3)
        })
        .unwrap();
        wait_with(&peer, index, &full, &want, |o| o % 2 == part);
        let (mux, tasks) = dial(member.key, peer).await;
        let m = member.clone();
        _tasks.extend(tasks);
        _tasks.push(tokio::spawn(async move { drop(m.fill_from(&mux).await) }));
        _dirs.push(dir);
    }
    until_served(&member, index, &want).await;
}

/// Skipping over a road via CommitQC keeps the pushed lane blocks already
/// pruned from memory so filling its FullCommitQC requires zero GET_BLOCK RPCs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_skipped_road_keeps_its_pushed_lane_blocks_without_fetching() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let peer = up[0].0.clone();
    // A fresh commit log has no next index. Finalise an empty predecessor
    // before feeding blocks so the road we skip cannot be road zero.
    reach(&peer, 0).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let (index, _full, want) = served_road_of(&peer, 2).await;
    assert!(index > 0);
    let next_full = serve::Data::full_commit_qc(&*peer, index + 1)
        .await
        .unwrap();
    let next_blocks: Vec<_> = {
        let s = peer.lock_served();
        (0..next_full.headers.len() as u64)
            .map(|o| s.block_now(index + 1, o))
            .collect()
    };
    let next_qc = next_full.qc.clone().unwrap();

    // Open member 3, populate its lanes with the pushed blocks of `index` and
    // `index + 1`, then commit `index + 1` directly so `index` is queued as a
    // skipped road (`full: None`) and `prune_finalised_lanes` prunes `index`'s blocks.
    let member = net.open(3);
    // Advance commits next to `index` so `append_commit(index + 1)` marks `index` missed.
    {
        let prev = serve::Data::full_commit_qc(&*peer, index - 1)
            .await
            .unwrap();
        let mut st = member.lock();
        member.committed(&mut st, prev.qc.unwrap()).unwrap();
        assert_eq!(st.commits.next(), Some(index));
        st.unserved.clear();
        st.unserved_bytes = 0;
    }
    {
        let mut st = member.lock();
        for b in want.iter().chain(next_blocks.iter()).flatten() {
            let h = b.header.as_ref().unwrap();
            let lane = lane_of(h).unwrap();
            let seed = net
                .seeds
                .iter()
                .find(|s| ed25519::public(s) == lane)
                .unwrap();
            let signed = SignedBlock {
                msg: Some(b.clone()),
                sig: crate::signature(0, seed, &axion_p2p::autobahn::lane_proposal_hash(b, None)),
                epoch_index: None,
            };
            assert_eq!(st.lanes.push(signed).unwrap(), crate::lanes::Pushed::Added);
        }
        member.committed(&mut st, next_qc).unwrap();
        assert!(st
            .unserved
            .iter()
            .any(|u| u.index == index && u.full.is_none()));
    }

    let (mux, _tasks) = dial(member.key, peer).await;
    let m = member.clone();
    let _fill = tokio::spawn(async move { drop(m.fill_from(&mux).await) });
    until_served(&member, index, &want).await;
    assert_eq!(
        member.stats.fetches.load(Relaxed),
        0,
        "skipped road re-fetched blocks already received by push"
    );
    assert!(member.lock().pruned_blocks.is_empty());
}

/// Multi-peer fill_from deduplicates block fetches across peers and fetches
/// blocks in parallel rather than repeating every block sequentially on every
/// peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fill_from_deduplicates_and_parallelises_fetches_across_delayed_peers() {
    use axion_p2p::autobahn::{GetBlockReq, GetBlockResp};
    use axion_p2p::giga::GET_BLOCK;

    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let peer = up[0].0.clone();
    let (index, full, want) = served_road_of(&peer, 3).await;

    let member = net.open(3);
    wait_with(&member, index, &full, &want, |_| false);

    let parallel = want.len().min(3);
    assert!(parallel >= 2, "expected at least 2 missing blocks");
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let barrier = Arc::new(tokio::sync::Barrier::new(parallel));
    let parallel_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut _tasks = Vec::new();
    for _ in 0..3 {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let (c, s) = (client.clone(), server.clone());
        _tasks.push(tokio::spawn(async move {
            drop(c.run(x.reader, x.writer).await)
        }));
        _tasks.push(tokio::spawn(async move {
            drop(s.run(y.reader, y.writer).await)
        }));
        let blocks = want.clone();
        let entered = entered.clone();
        let barrier = barrier.clone();
        let parallel_ok = parallel_ok.clone();
        _tasks.push(tokio::spawn(async move {
            while let Ok(stream) = GET_BLOCK.serve(&server).await {
                let blocks = blocks.clone();
                let entered = entered.clone();
                let barrier = barrier.clone();
                let parallel_ok = parallel_ok.clone();
                tokio::spawn(async move {
                    let Ok(req) = stream.recv_msg::<GetBlockReq>().await else {
                        return;
                    };
                    if entered.fetch_add(1, Relaxed) < parallel
                        && tokio::time::timeout(Duration::from_secs(5), barrier.wait())
                            .await
                            .is_ok()
                    {
                        parallel_ok.store(true, Relaxed);
                    }
                    let offset = req.pos.and_then(|p| p.offset).unwrap_or(0) as usize;
                    let block = blocks.get(offset).and_then(Clone::clone);
                    let _ = stream.send_msg(&GetBlockResp { block }).await;
                });
            }
        }));
        let m = member.clone();
        _tasks.push(tokio::spawn(
            async move { drop(m.fill_from(&client).await) },
        ));
    }

    until_served(&member, index, &want).await;

    assert!(
        parallel_ok.load(Relaxed),
        "missing blocks should be fetched in parallel across peers"
    );

    assert_eq!(
        member.stats.fetches.load(Relaxed),
        want.len() as u64,
        "each missing block should be fetched once across all peers"
    );
}

/// A peer that keeps streaming genuine older FullCommitQCs must not hold the
/// exclusive `fill_qcs` claim indefinitely; the claim is released as a miss so
/// another peer can serve the wanted road.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fill_qcs_from_releases_claim_on_older_qc() {
    use axion_p2p::autobahn::{GetBlockReq, GetBlockResp, StreamQcsReq};
    use axion_p2p::giga::{GET_BLOCK, STREAM_FULL_COMMIT_QCS};

    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let peer = up[0].0.clone();
    let (older_idx, older_full, _) = served_road_of(&peer, 1).await;
    let index = older_idx + 2;
    let full = loop {
        if let Ok(qc) = serve::Data::full_commit_qc(&*peer, index).await {
            break qc;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let want: Vec<_> = {
        let s = peer.lock_served();
        (0..full.headers.len() as u64)
            .map(|o| s.block_now(index, o))
            .collect()
    };
    assert!(index > older_idx);

    let member = net.open(3);
    {
        let mut st = member.lock();
        st.unserved.push_back(Unserved {
            index,
            full: None,
            blocks: Vec::new(),
        });
        st.synced = index + 1;
        member.publish_unserved_front(&st);
    }

    let mut _tasks = Vec::new();
    let claimed = Arc::new(tokio::sync::Notify::new());
    // Stalling peer: streams a genuine older FullCommitQC repeatedly.
    {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let (c, s) = (client.clone(), server.clone());
        _tasks.push(tokio::spawn(async move {
            drop(c.run(x.reader, x.writer).await)
        }));
        _tasks.push(tokio::spawn(async move {
            drop(s.run(y.reader, y.writer).await)
        }));
        let claimed = claimed.clone();
        _tasks.push(tokio::spawn(async move {
            while let Ok(stream) = STREAM_FULL_COMMIT_QCS.serve(&server).await {
                let older = older_full.clone();
                let claimed = claimed.clone();
                tokio::spawn(async move {
                    let Ok(_) = stream.recv_msg::<StreamQcsReq>().await else {
                        return;
                    };
                    claimed.notify_one();
                    for _ in 0..100 {
                        if stream.send_msg(&older).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                });
            }
        }));
        let m = member.clone();
        _tasks.push(tokio::spawn(
            async move { drop(m.fill_from(&client).await) },
        ));
    }

    // Wait until the stalling peer has received the StreamQcsReq and holds the claim.
    claimed.notified().await;

    // Healthy peer: serves the wanted FullCommitQC and its lane blocks.
    {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::new(y));
        let (x, y) = (x.unwrap(), y.unwrap());
        let (client, server) = (Mux::new(client_config()), Mux::new(server_config()));
        let (c, s) = (client.clone(), server.clone());
        _tasks.push(tokio::spawn(async move {
            drop(c.run(x.reader, x.writer).await)
        }));
        _tasks.push(tokio::spawn(async move {
            drop(s.run(y.reader, y.writer).await)
        }));
        let full_qc = full.clone();
        let s_qc = server.clone();
        _tasks.push(tokio::spawn(async move {
            while let Ok(stream) = STREAM_FULL_COMMIT_QCS.serve(&s_qc).await {
                let full_qc = full_qc.clone();
                tokio::spawn(async move {
                    let Ok(_) = stream.recv_msg::<StreamQcsReq>().await else {
                        return;
                    };
                    let _ = stream.send_msg(&full_qc).await;
                });
            }
        }));
        let blocks = want.clone();
        _tasks.push(tokio::spawn(async move {
            while let Ok(stream) = GET_BLOCK.serve(&server).await {
                let blocks = blocks.clone();
                tokio::spawn(async move {
                    let Ok(req) = stream.recv_msg::<GetBlockReq>().await else {
                        return;
                    };
                    let offset = req.pos.and_then(|p| p.offset).unwrap_or(0) as usize;
                    let block = blocks.get(offset).and_then(Clone::clone);
                    let _ = stream.send_msg(&GetBlockResp { block }).await;
                });
            }
        }));
        let m = member.clone();
        _tasks.push(tokio::spawn(
            async move { drop(m.fill_from(&client).await) },
        ));
    }

    until_served(&member, index, &want).await;
}

/// Filling a single missing block does not wake every peer task via
/// `fill_changed`, avoiding a lock-contending scan per block.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_block_does_not_wake_fill_changed() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let up = start(&net, 0..3).await;
    let _feeds: Vec<_> = up.iter().map(|(n, _)| feed(n.clone())).collect();
    let peer = up[0].0.clone();
    let (index, full, want) = served_road_of(&peer, 3).await;

    let member = net.open(3);
    wait_with(&member, index, &full, &want, |_| false);
    let before = *member.fill_changed.borrow();
    let first = want[0].clone().expect("road holds at least one block");
    member.keep_block(index, full.headers.len(), 0, first);
    assert_eq!(
        *member.fill_changed.borrow(),
        before,
        "keep_block should not wake waiting fill_from tasks"
    );
}

/// `pruned_blocks` and `unserved` share the single `max_unserved_bytes` budget.
#[test]
fn pruned_blocks_share_max_unserved_bytes_budget() {
    use axion_p2p::autobahn::{Block, BlockHeader, Payload};
    use prost::Message;

    let net = Net::new();
    let member = net.open(0);
    let make = |n: u64| Block {
        header: Some(BlockHeader {
            chain_id: Some(713715),
            block_number: Some(n),
            ..Default::default()
        }),
        payload: Some(Payload {
            txs: vec![vec![n as u8; 64]],
            ..Default::default()
        }),
    };
    let b0 = make(0);
    let size = b0.encoded_len();
    let mut st = member.lock();
    st.max_unserved_bytes = size * 2;
    st.keep_pruned([1; 32], b0);
    st.keep_pruned([2; 32], make(1));
    assert_eq!(st.pruned_bytes, size * 2);

    st.unserved_bytes = size;
    st.trim_pruned();
    assert!(
        st.unserved_bytes + st.pruned_bytes <= st.max_unserved_bytes,
        "trim_pruned must keep combined bytes within max_unserved_bytes"
    );
    st.keep_pruned([3; 32], make(2));
    assert!(
        st.unserved_bytes + st.pruned_bytes <= st.max_unserved_bytes,
        "keep_pruned must respect remaining budget after unserved_bytes"
    );
}

/// A member that stops mid-run and reopens from its records rejoins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_rejoins() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start(&net, 0..4).await;
    let _feed = feed(up[0].0.clone());
    reach(&up[3].0, 5).await;
    stop_last(&mut up).await;
    let back = net.open(3);
    let held = serve::Data::full_commit_qc(&*back, 0);
    let held = tokio::time::timeout(Duration::from_secs(1), held).await;
    let held = held
        .expect("roads held before the restart are served")
        .unwrap();
    assert_eq!(held.qc.as_ref().and_then(road_of), Some(0));
    let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
    let _tasks = join(&back, &others).await;
    reach(&back, up[0].0.index() + 3).await;
}

/// Members restarted one after another, under load, keep finalising.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_restarted_in_turn_keep_finalising() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut members = Vec::new();
    for id in 0..4 {
        let n = net.open(id);
        let mut tasks = join(&n, &[]).await;
        tasks.push(feed(n.clone()));
        members.push(Some((n, tasks)));
    }
    let mut links = Vec::new();
    for a in 0..4 {
        for b in (0..4).filter(|&b| b != a) {
            let (from, to) = (&members[a], &members[b]);
            let (from, to) = (from.as_ref().unwrap(), to.as_ref().unwrap());
            links.push(((a, b), link(from.0.clone(), to.0.clone()).await));
        }
    }
    reach(&members[0].as_ref().unwrap().0, 5).await;
    for round in 0..8 {
        let id = 3 - round % 4;
        let (gone, mut tasks) = members[id].take().unwrap();
        links.retain_mut(|((a, b), t)| {
            let held = *a == id || *b == id;
            if held {
                tasks.append(t);
            }
            !held
        });
        stop_last(&mut vec![(gone, tasks)]).await;
        let back = net.open(id);
        let mut tasks = join(&back, &[]).await;
        tasks.push(feed(back.clone()));
        for (o, (n, _)) in members
            .iter()
            .enumerate()
            .filter_map(|(o, m)| Some((o, m.as_ref()?)))
        {
            links.push(((id, o), link(back.clone(), n.clone()).await));
            links.push(((o, id), link(n.clone(), back.clone()).await));
        }
        let newest = members.iter().flatten().map(|(n, _)| n.index()).max();
        members[id] = Some((back, tasks));
        for (n, _) in members.iter().flatten() {
            reach(n, newest.unwrap() + 3).await;
        }
    }
}

/// A restarted member takes the votes for the finalised roads of its epoch
/// that it holds no AppQC for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_takes_app_votes_for_earlier_roads() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start(&net, 0..4).await;
    let _feed = feed(up[0].0.clone());
    reach(&up[3].0, 5).await;
    stop_last(&mut up).await;
    let back = net.open(3);
    assert!(back.lock().consensus.index() > 3);
    for s in &net.seeds[..2] {
        let qc = back.lock().app.push(&app::vote(s, 713715, 0, 2, [5; 32]));
        assert_eq!(qc.unwrap(), None);
    }
    let qc = back
        .lock()
        .app
        .push(&app::vote(&net.seeds[2], 713715, 0, 2, [5; 32]));
    back.keep_app_qcs(&back.lock(), qc.unwrap());
    let served = serve::Data::app_qc(&*back, 2).await.unwrap();
    assert_eq!(served.vote.unwrap().road_index, Some(2));
    assert!(has_room(&back.lock()));
}

/// A member restarted with roads in its commits log beyond its served log
/// serves them once it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_member_serves_the_roads_it_had_not() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start(&net, 0..4).await;
    let _feed = feed(up[0].0.clone());
    reach(&up[3].0, 5).await;
    stop_last(&mut up).await;
    std::fs::remove_dir_all(net.config(3).dir.join("served")).unwrap();
    let back = net.open(3);
    let others: Vec<_> = up.iter().map(|(n, _)| n.clone()).collect();
    let _tasks = join(&back, &others).await;
    let held = serve::Data::full_commit_qc(&*back, 2);
    let held = tokio::time::timeout(Duration::from_secs(10), held).await;
    let held = held.expect("road 2 is served").unwrap();
    assert_eq!(held.qc.as_ref().and_then(road_of), Some(2));
}

/// Roads waiting behind one whose headers are unknown are given up once
/// there are too many of them, or their lane blocks hold too many bytes.
#[tokio::test]
async fn a_member_gives_up_a_road_that_holds_back_too_many() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let n = net.open(0);
    let st = &mut *n.lock();
    let waiting = |index, blocks| Unserved {
        index,
        full: None,
        blocks,
    };
    st.unserved
        .extend((0..=MAX_UNSERVED as u64).map(|i| waiting(i, Vec::new())));
    n.serve_known(st);
    assert_eq!(st.unserved.len(), MAX_UNSERVED);
    assert_eq!(st.unserved.front().map(|u| u.index), Some(1));
    let block = Block {
        header: Some(BlockHeader::default()),
        ..Default::default()
    };
    let road = waiting(MAX_UNSERVED as u64 + 1, vec![Some(block)]);
    st.unserved.pop_back();
    st.max_unserved_bytes = road.bytes() - 1;
    st.unserved_bytes += road.bytes();
    st.unserved.push_back(road);
    n.serve_known(st);
    assert_eq!((st.unserved.len(), st.unserved_bytes), (0, 0));
}

/// Roads 0 and 1 run `.0`, later ones `.1`.
struct Changing(Committee, Committee);

impl Epochs for Changing {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let index = road.min(2) / 2;
        Some(Epoch {
            index,
            first_road: index * 2,
            next_road: if index == 0 { 2 } else { u64::MAX },
            committee: [&self.0, &self.1][index as usize].clone(),
        })
    }
}

#[test]
fn a_member_restarted_after_an_empty_commit_chains_to_its_last_block() {
    let net = Net::new();
    let key = ed25519::public(&net.seeds[0]);
    let qc = |index, first, next, last: Hash| CommitQc {
        vote: Some(axion_p2p::autobahn::CommitVote {
            header: Some(axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(index),
                lane_ranges: vec![axion_p2p::autobahn::LaneRange {
                    first: Some(first),
                    next: Some(next),
                    last_hash: Some(last.to_vec()),
                    lane_id: Some(lane_id(&key, 0)),
                }],
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let parent = |qcs: &[CommitQc], fresh: bool| {
        if fresh {
            let _ = std::fs::remove_dir_all(net.dirs[0].join("lanes"));
        }
        let dir = net.dirs[0].join("commits");
        let _ = std::fs::remove_dir_all(&dir);
        let (mut commits, _) = Log::open(&dir, SEGMENT_SIZE).unwrap();
        for q in qcs {
            commits
                .append(road_of(q).unwrap(), &q.encode_to_vec())
                .unwrap();
        }
        commits.sync().unwrap();
        drop(commits);
        let n = net.open(0);
        let mut st = n.lock();
        let payload = n.lock_mempool().seal(SystemTime::now());
        let epoch = st.epoch.index;
        let block = st.lanes.produce(payload, epoch).map(|b| b.msg.unwrap());
        block.map(|b| b.header.unwrap().parent_hash.unwrap())
    };
    let (full, empty) = (qc(1, 0, 3, [7; 32]), qc(2, 3, 3, [0; 32]));
    assert_eq!(parent(&[full, empty.clone()], true).unwrap(), [7; 32]);
    let old_empty = qc(1, 3, 3, [7; 32]);
    assert_eq!(parent(&[old_empty, empty.clone()], true).unwrap(), [7; 32]);
    // The QCs naming the parent have aged out; the saved parent remains.
    assert_eq!(
        parent(std::slice::from_ref(&empty), false).unwrap(),
        [7; 32]
    );
    assert_eq!(
        parent(&[qc(1, 0, 2, [7; 32]), empty], true).unwrap(),
        [0; 32]
    );
}

#[test]
fn a_member_restarted_past_a_lane_change_holds_both_epochs_lanes() {
    let net = Net::new();
    let mut members = net.epochs.1.members().to_vec();
    let dropped = members.pop().unwrap().key;
    let added = ed25519::public(&[9; 32]);
    members.push(Member {
        key: added,
        joined: 1,
        weight: 1,
    });
    let epochs = Changing(
        net.epochs.1.clone(),
        Committee::new(713715, members).unwrap(),
    );
    let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
    let qc = CommitQc {
        vote: Some(axion_p2p::autobahn::CommitVote {
            header: Some(axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    commits.append(1, &qc.encode_to_vec()).unwrap();
    commits.sync().unwrap();
    drop(commits);
    let later = Epoch {
        index: 2,
        ..epochs.epoch(2).unwrap()
    };
    let cfg = Config {
        epochs: Arc::new(epochs),
        ..net.config(0)
    };
    let n = Node::open(cfg).unwrap();
    {
        let st = n.lock();
        assert_eq!(st.epoch.index, 1);
        assert_eq!(st.lanes.next(&dropped), Some(0));
        assert_eq!(st.lanes.next(&added), Some(0));
    }
    let lanes = net.dirs[0].join("lanes");
    assert!(lanes.join(hex(&dropped)).exists());
    // With no AppQC, the anchor is still in epoch 0, which has the lane.
    let mut st = n.lock();
    n.hand_over_lanes(&mut st, &later).unwrap();
    assert_eq!(st.lanes.next(&dropped), Some(0));
    assert!(lanes.join(hex(&dropped)).exists());
    let app_qc = AppQc {
        vote: Some(axion_p2p::autobahn::AppProposal {
            chain_id: Some(713715),
            road_index: Some(3),
            ..Default::default()
        }),
        ..Default::default()
    };
    n.keep_app_qcs(&st, Some(app_qc));
    n.retire_lanes(&mut st).unwrap();
    assert_eq!(st.lanes.next(&dropped), None);
    assert_eq!(st.lanes.next(&added), Some(0));
    assert!(!lanes.join(hex(&dropped)).exists());
}

/// The epoch after the genesis one, which drops the last genesis member,
/// and the epoch after that, which it rejoins.
fn away_and_back(net: &Net) -> (Member, Epoch, Epoch) {
    let mut members = net.epochs.1.members().to_vec();
    let back = members.pop().unwrap();
    let away = Epoch {
        index: 1,
        first_road: 2,
        next_road: 4,
        committee: Committee::new(713715, members.clone()).unwrap(),
    };
    members.push(Member { joined: 2, ..back });
    let rejoined = Epoch {
        index: 2,
        first_road: 4,
        next_road: u64::MAX,
        committee: Committee::new(713715, members).unwrap(),
    };
    (back, away, rejoined)
}

fn lane_vote(key: &[u8; 32], joined: u64) -> LaneVote {
    LaneVote {
        lane_vote: Some(axion_p2p::autobahn::SignedLaneVote {
            msg: Some(axion_p2p::autobahn::LaneVote {
                epoch_index: Some(0),
                header: Some(BlockHeader {
                    chain_id: Some(713715),
                    lane_id: Some(lane_id(key, joined)),
                    block_number: Some(0),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        }),
        lane_qc: None,
        tip_vote: None,
    }
}

#[test]
fn a_rejoined_lane_drops_the_votes_of_its_old_lane() {
    let net = Net::new();
    let (back, away, rejoined) = away_and_back(&net);
    let i = (0..4)
        .find(|i| ed25519::public(&net.seeds[*i]) != back.key)
        .unwrap();
    let stays = away.committee.members()[0].key;
    let n = net.open(i);
    let mut st = n.lock();
    n.hand_over_lanes(&mut st, &away).unwrap();
    st.epoch = away;
    st.tally.prune(back.key, 500);
    st.tally.prune(stays, 7);
    st.syncing.insert(back.key, oneshot::channel().1);
    st.lane_votes = vec![lane_vote(&back.key, 0), lane_vote(&stays, 0)];
    n.hand_over_lanes(&mut st, &rejoined).unwrap();
    assert_eq!(st.lanes.next(&back.key), Some(0));
    let first = |k| st.tally.lanes.get(k).map(|(f, _)| *f);
    assert_eq!(first(&back.key), None);
    assert_eq!(first(&stays), Some(7));
    assert!(!st.syncing.contains_key(&back.key));
    assert_eq!(st.lane_votes, vec![lane_vote(&stays, 0)]);
}

#[test]
fn a_rejoined_lane_keeps_its_old_log_while_the_anchor_is_in_its_epoch() {
    let net = Net::new();
    let (back, away, rejoined) = away_and_back(&net);
    let n = net.open(0);
    let mut st = n.lock();
    n.hand_over_lanes(&mut st, &away).unwrap();
    st.epoch = away;
    n.hand_over_lanes(&mut st, &rejoined).unwrap();
    let lanes = net.dirs[0].join("lanes");
    assert!(lanes.join(hex(&back.key)).exists());
    assert!(lanes.join(format!("{}-2", hex(&back.key))).exists());
    assert_eq!(st.lanes.next(&back.key), Some(0));
    n.hold_lanes(&mut st, &held_lanes(None, &rejoined)).unwrap();
    assert!(!lanes.join(hex(&back.key)).exists());
}

#[test]
fn a_member_that_leaves_queues_its_unfinalised_transactions_again() {
    let net = Net::new();
    let (back, away, _) = away_and_back(&net);
    let i = (0..4)
        .find(|i| ed25519::public(&net.seeds[*i]) == back.key)
        .unwrap();
    let n = net.open(i);
    let mut st = n.lock();
    let tx = Tx {
        raw: vec![1],
        sender: [1; 20],
        nonce: 0,
        gas_wanted: 21_000,
        gas_estimated: 21_000,
        cost: [0; 32],
        ..Default::default()
    };
    n.lock_mempool().insert(tx, 0, U256::ZERO).unwrap();
    n.lock_mempool().seal(SystemTime::now());
    st.produced.push_back((0, Instant::now(), false));
    n.hand_over_lanes(&mut st, &away).unwrap();
    assert!(st.produced.is_empty());
    assert_eq!(n.lock_mempool().len(), 1);
}

#[tokio::test]
async fn counts_what_each_peer_sends_as_it_arrives() {
    let net = Net::new();
    let n = net.open(0);
    let timeout = || ConsensusMsg {
        t: Some(Msg::TimeoutVote(Default::default())),
    };
    for from in [[1; 32], [1; 32], [2; 32]] {
        Validator::push(&*n, from, timeout()).await.unwrap();
    }
    let heard: HashMap<_, _> = n
        .heard()
        .into_iter()
        .map(|(k, h)| (k, h.messages))
        .collect();
    assert_eq!(heard[&[1; 32]], [0, 0, 0, 2, 0]);
    assert_eq!(heard[&[2; 32]], [0, 0, 0, 1, 0]);
}

#[tokio::test]
async fn replaces_inbound_connections_per_member() {
    use std::cell::Cell;
    use std::task::{Context, Poll, Waker};

    let net = Net::new();
    let node = net.open(0);
    let from = ed25519::public(&net.seeds[1]);
    let other = ed25519::public(&net.seeds[2]);
    let mut cx = Context::from_waker(Waker::noop());
    let mux = Mux::new(server_config());
    let (transport, mut closed) = oneshot::channel::<()>();
    let mut first = std::pin::pin!(serve_with_transport(&mux, from, node.clone(), async move {
        let _transport = transport;
        std::future::pending().await
    }));
    assert!(first.as_mut().poll(&mut cx).is_pending());

    let extra = Mux::new(server_config());
    let next_started = Cell::new(false);
    let mut next = Box::pin(serve_with_transport(&extra, from, node.clone(), async {
        next_started.set(true);
        std::future::pending().await
    }));
    let count = || {
        node.heard()
            .into_iter()
            .find(|(key, _)| *key == from)
            .unwrap()
            .1
            .connections
    };
    assert!(next.as_mut().poll(&mut cx).is_pending());
    assert!(!next_started.get());
    assert_eq!(count(), 1);
    let another = Mux::new(server_config());
    let separate_started = Cell::new(false);
    let mut separate = std::pin::pin!(serve_with_transport(&another, other, node.clone(), async {
        separate_started.set(true);
        std::future::pending().await
    }));
    assert!(separate.as_mut().poll(&mut cx).is_pending());
    assert!(separate_started.get());
    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(closed.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    assert_eq!(count(), 1);
    assert!(next.as_mut().poll(&mut cx).is_pending());
    assert!(next_started.get());
    drop(next);
    assert_eq!(count(), 0);
}

#[test]
fn admits_while_consensus_holds_its_state() {
    let net = Net::new();
    let n = net.open(0);
    let _st = n.lock();
    let (done, admitted) = std::sync::mpsc::channel();
    let node = n.clone();
    std::thread::spawn(move || {
        let tx = Tx {
            raw: vec![1],
            sender: [1; 20],
            nonce: 0,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        node.evm_shard(&[1; 20]);
        let submitted = node.submit(tx, 0, U256::ZERO, 0, false);
        let _ = done.send((submitted, node.pending_nonce(&[1; 20], 0, 0)));
    });
    let admitted = admitted.recv_timeout(Duration::from_secs(10));
    assert_eq!(
        admitted.expect("admitted while the state is held"),
        (Ok(()), Some(1))
    );
}

#[tokio::test]
async fn a_member_restarted_mid_epoch_serves_a_lane_the_epoch_dropped() {
    let net = Net::new();
    let mut members = net.epochs.1.members().to_vec();
    let gone = members.pop().unwrap().key;
    let seed = *net
        .seeds
        .iter()
        .find(|s| ed25519::public(s) == gone)
        .unwrap();
    let epochs = Changing(
        net.epochs.1.clone(),
        Committee::new(713715, members).unwrap(),
    );
    let mut lane = Lanes::new(713715, seed, [(lane_id(&gone, 0), 0)]).unwrap();
    let (mut blocks, _) = Blocks::open(&net.dirs[0].join("lanes"), &[(gone, 0)]).unwrap();
    // Road 0 finalised and served block 0, which the log no longer holds.
    let mut hashes = Vec::new();
    for n in 0..3 {
        let payload = Mempool::new(net.config(0).limits, 1).seal(SystemTime::now());
        let block = lane.produce(payload, 0).unwrap();
        let header = block.msg.as_ref().and_then(|b| b.header.as_ref()).unwrap();
        hashes.push(block_header_hash(header).unwrap());
        if n == 0 {
            blocks.prune(&gone, 1, Some(hashes[0])).unwrap();
        } else {
            blocks.append(&gone, n, &block).unwrap();
        }
    }
    blocks.sync(&gone).unwrap();
    drop(blocks);
    let qc = |index, lane_ranges| CommitQc {
        vote: Some(axion_p2p::autobahn::CommitVote {
            header: Some(axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(index),
                lane_ranges,
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let range = axion_p2p::autobahn::LaneRange {
        first: Some(1),
        next: Some(3),
        last_hash: Some(hashes[2].to_vec()),
        lane_id: Some(lane_id(&gone, 0)),
    };
    let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
    commits
        .append(1, &qc(1, vec![range]).encode_to_vec())
        .unwrap();
    for road in 2..4 {
        commits
            .append(road, &qc(road, vec![]).encode_to_vec())
            .unwrap();
    }
    commits.sync().unwrap();
    drop(commits);
    let epochs = Arc::new(epochs);
    let cfg = Config {
        epochs: epochs.clone(),
        ..net.config(0)
    };
    let n = Node::open(cfg).unwrap();
    assert_eq!(n.lock().epoch.index, 1);
    for offset in 0..2 {
        let pos = LaneBlockPos {
            index: Some(1),
            offset: Some(offset),
        };
        assert!(serve::Data::block(&*n, &pos).await.unwrap().is_some());
    }
    assert_eq!(n.lock().lanes.next(&gone), Some(3));
    // With an AppQC in epoch 1, seid's anchor no longer holds epoch 0.
    let held = restored_lanes(&*epochs, 3, None, &epochs.epoch(4).unwrap());
    assert!(held.iter().all(|(key, _)| *key != gone));
}

#[tokio::test]
async fn a_reopened_lane_keeps_a_log_that_starts_past_its_unserved_road() {
    let net = Net::new();
    let peer = ed25519::public(&net.seeds[1]);
    let mut lane = Lanes::new(713715, net.seeds[1], [(lane_id(&peer, 0), 0)]).unwrap();
    let (mut blocks, _) = Blocks::open(&net.dirs[0].join("lanes"), &[(peer, 0)]).unwrap();
    // Road 0 holds blocks 0 and 1, which this member missed; it then
    // logged blocks 2 and 3.
    let mut hashes = Vec::new();
    for n in 0..4 {
        let payload = Mempool::new(net.config(0).limits, 1).seal(SystemTime::now());
        let block = lane.produce(payload, 0).unwrap();
        let header = block.msg.as_ref().and_then(|b| b.header.as_ref()).unwrap();
        hashes.push(block_header_hash(header).unwrap());
        if n >= 2 {
            blocks.append(&peer, n, &block).unwrap();
        }
    }
    blocks.sync(&peer).unwrap();
    drop(blocks);
    let range = axion_p2p::autobahn::LaneRange {
        first: Some(0),
        next: Some(2),
        last_hash: Some(hashes[1].to_vec()),
        lane_id: Some(lane_id(&peer, 0)),
    };
    let qc = CommitQc {
        vote: Some(axion_p2p::autobahn::CommitVote {
            header: Some(axion_p2p::autobahn::RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(0),
                lane_ranges: vec![range],
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (mut commits, _) = Log::open(&net.dirs[0].join("commits"), SEGMENT_SIZE).unwrap();
    commits.append(0, &qc.encode_to_vec()).unwrap();
    commits.sync().unwrap();
    drop(commits);
    let n = Node::open(net.config(0)).unwrap();
    assert_eq!(n.lock().lanes.next(&peer), Some(4));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_carry_on_when_an_epoch_drops_a_lane() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let old = net.epochs.1.clone();
    let mut members = old.members().to_vec();
    let dropped = members.pop().unwrap().key;
    let epochs = Arc::new(Changing(old, Committee::new(713715, members).unwrap()));
    let (mut nodes, mut tasks) = (Vec::new(), Vec::new());
    for i in 0..4 {
        let cfg = Config {
            epochs: epochs.clone(),
            ..net.config(i)
        };
        let n = Node::open(cfg).unwrap();
        tasks.extend(join(&n, &nodes).await);
        nodes.push(n);
    }
    let _feeds: Vec<_> = nodes.iter().map(|n| feed(n.clone())).collect();
    for n in nodes.iter().filter(|n| n.key != dropped) {
        let qc = reach(n, 6).await;
        let header = qc.vote.as_ref().and_then(|v| v.header.as_ref()).unwrap();
        assert_eq!(header.epoch_index, Some(1));
        let lanes = header.lane_ranges.iter().filter_map(|r| r.lane_id.as_ref());
        let keys: Vec<_> = lanes
            .filter_map(|l| l.validator.as_ref()?.ed25519.clone())
            .collect();
        assert!(!keys.contains(&dropped.to_vec()));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routes_by_the_committee_of_the_epoch_entered() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let old = net.epochs.1.clone();
    let mut members = old.members().to_vec();
    members[0].weight = 5;
    let new = Committee::new(713715, members).unwrap();
    let sender = (0..=u8::MAX)
        .map(|i| [i; 20])
        .find(|s| old.evm_shard(s) != new.evm_shard(s))
        .unwrap();
    let route = |c: &Committee, n: &Node| Some(c.evm_shard(&sender)).filter(|o| *o != n.key);
    let epochs = Arc::new(Changing(old.clone(), new.clone()));
    let (mut nodes, mut tasks) = (Vec::new(), Vec::new());
    for i in 0..4 {
        let cfg = Config {
            epochs: epochs.clone(),
            ..net.config(i)
        };
        let n = Node::open(cfg).unwrap();
        // Once linked, a quorum can finalise empty roads and change epochs
        // before the last member has joined.
        assert_eq!(n.evm_shard(&sender), route(&old, &n));
        tasks.extend(join(&n, &nodes).await);
        nodes.push(n);
    }
    let _feeds: Vec<_> = nodes.iter().map(|n| feed(n.clone())).collect();
    for n in &nodes {
        reach(n, 1).await;
        assert!(n.index() >= 2);
        assert_eq!(n.evm_shard(&sender), route(&new, n));
    }
}

/// Has `n` vote to end its current view, returning the vote it queues.
fn time_out(n: &Node) -> FullTimeoutVote {
    let mut st = n.lock();
    let view = st.consensus.view();
    let step = st.consensus.on_view_timeout(view).unwrap();
    let vote = step.send.iter().find_map(|o| match o {
        Out::Timeout(v) => Some(v.clone()),
        _ => None,
    });
    n.apply_consensus_step(&mut st, step).unwrap();
    vote.expect("a timeout vote")
}

/// The timeout vote `n` has sent, if any.
fn sent_timeout_vote(n: &Node) -> Option<FullTimeoutVote> {
    n.persister.last().iter().find_map(|m| match &m.t {
        Some(Msg::TimeoutVote(v)) => Some(v.clone()),
        _ => None,
    })
}

/// Waits until `n` has sent `vote`.
async fn until_sent(n: &Node, vote: &FullTimeoutVote) {
    let sent = async {
        while sent_timeout_vote(n).as_ref() != Some(vote) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), sent)
        .await
        .expect("the vote is sent");
}

/// The consensus record on disk in `dir`.
fn stored(dir: &std::path::Path) -> Option<Inner> {
    Persisted::open(&dir.join("consensus")).unwrap().1
}

/// A hook that blocks holds up only the thread it runs on.
#[tokio::test]
async fn a_blocked_hook_holds_up_only_its_own_thread() {
    let n = Net::new().open(0);
    let (at_append, blocked) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    n.persister.set_hook(move |p| {
        if p == Point::LaneAppend {
            let _ = at_append.send(());
            let _ = released.lock().unwrap().recv();
        }
        Ok(())
    });
    let m = n.clone();
    let appending = std::thread::spawn(move || m.persister.at(Point::LaneAppend));
    blocked
        .recv_timeout(Duration::from_secs(10))
        .expect("the append hook runs");
    let (passed, past) = std::sync::mpsc::channel();
    let m = n.clone();
    std::thread::spawn(move || passed.send(m.persister.at(Point::Proposal).is_ok()));
    assert_eq!(past.recv_timeout(Duration::from_secs(10)), Ok(true));
    drop(release);
    appending.join().unwrap().unwrap();
}

/// Once the gate is closed, a thread stops at its next hook point without
/// running the hook, and a thread whose hook was running stops after it.
#[tokio::test]
async fn a_closed_gate_stops_threads_at_their_next_hook_point() {
    let n = Net::new().open(0);
    let (in_hook, running) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    n.persister.set_hook(move |_| {
        counted.fetch_add(1, Relaxed);
        let _ = in_hook.send(());
        let _ = released.lock().unwrap().recv();
        Ok(())
    });
    let (passed, past) = std::sync::mpsc::channel();
    let (m, during) = (n.clone(), passed.clone());
    std::thread::spawn(move || during.send(m.persister.at(Point::Proposal).is_ok()));
    running
        .recv_timeout(Duration::from_secs(10))
        .expect("the proposal hook runs");
    n.persister.gate().close();
    drop(release);
    std::thread::spawn(move || passed.send(n.persister.at(Point::LaneAppend).is_ok()));
    assert!(past.recv_timeout(Duration::from_millis(500)).is_err());
    assert_eq!(calls.load(Relaxed), 1);
}

/// While its record is written, a vote waits and the state is free.
#[tokio::test]
async fn a_vote_waits_for_its_record_but_not_the_state() {
    let net = Net::new();
    let n = net.open(0);
    let (at_store, stopped) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Mutex::new(released);
    n.persister.set_hook(move |p| {
        if p == Point::Store {
            let _ = at_store.send(());
            let _ = released.lock().unwrap().recv();
        }
        Ok(())
    });
    let vote = time_out(&n);
    stopped
        .recv_timeout(Duration::from_secs(10))
        .expect("the store hook runs");
    assert!(n.state.try_lock().is_ok());
    assert_eq!(sent_timeout_vote(&n), None);
    drop(release);
    until_sent(&n, &vote).await;
}

/// A failed CommitQC sync or record write sends nothing queued behind it,
/// refuses what is queued later and stops the member, with no vote on disk.
#[tokio::test]
async fn a_failed_write_sends_nothing_after_it() {
    for failed in [Point::Sync, Point::Store] {
        let net = Net::new();
        let n = net.open(0);
        n.persister.set_hook(move |p| match p == failed {
            true => Err(Error::other("injected")),
            false => Ok(()),
        });
        {
            let mut st = n.lock();
            n.persister.sync_commits(1, st.commits.syncer()).unwrap();
            let view = st.consensus.view();
            let step = st.consensus.on_view_timeout(view).unwrap();
            let _ = n.apply_consensus_step(&mut st, step);
        }
        let ran = tokio::time::timeout(Duration::from_secs(10), n.clone().run()).await;
        assert!(ran.expect("the member stops").is_err(), "{failed:?}");
        assert_eq!(sent_timeout_vote(&n), None, "{failed:?}");
        assert!(n.persister.send(ConsensusMsg::default()).is_err());
        drop(n);
        let kept = stored(&net.config(0).dir).and_then(|i| i.timeout_vote);
        assert_eq!(kept, None, "{failed:?}");
    }
}

/// A road waits to be served, and keeps the lane blocks it passed,
/// until its CommitQC is on disk, which a member that stops still serves.
#[tokio::test]
async fn a_road_is_served_once_its_commit_qc_is_on_disk() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let mut up = start(&net, 0..4).await;
    let _feed = feed(up[0].0.clone());
    reach(&up[3].0, 2).await;
    let (at_sync, stopped) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let pause = Mutex::new(Some((at_sync, released)));
    up[3].0.persister.set_hook(move |p| {
        let paused = pause.lock().unwrap().take_if(|_| p == Point::Sync);
        if let Some((at_sync, released)) = paused {
            let _ = at_sync.send(());
            let _ = released.recv();
        }
        Ok(())
    });
    let paused = async {
        while stopped.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), paused)
        .await
        .expect("a CommitQC sync starts");
    let index = {
        let st = up[3].0.lock();
        let index = st.commits.next().unwrap() - 1;
        assert!(st.synced <= index);
        assert!(st.unpruned.iter().any(|(road, _)| *road == index));
        index
    };
    assert!(up[3].0.lock_served().next() <= Some(index));
    let (gone, tasks) = up.pop().unwrap();
    for t in tasks {
        t.abort();
        let _ = t.await;
    }
    while Arc::strong_count(&gone) > 1 {
        gone.changed.send_modify(|n| *n += 1);
        gone.kept_qcs.send_modify(|_| ());
        gone.own_lane.send_modify(|_| ());
        gone.unserved_front.send_modify(|_| ());
        gone.served_changed.send_modify(|n| *n += 1);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(release);
    drop(gone);
    let cfg = net.config(3);
    let served = Served::open(&cfg.dir.join("served"), cfg.served_limits()).unwrap();
    assert!(served.next() > Some(index));
}

/// Kill and reap the child even if a timeout unwinds the test.
struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let killed = self.0.kill();
        let reaped = self.0.wait();
        if !std::thread::panicking() {
            killed.unwrap();
            reaped.unwrap();
        }
    }
}

/// With AXION_CRASH_DIR set, the half of
/// `a_member_killed_mid_write_never_equivocates` that is killed: it votes
/// to end its view, writes the vote to `vote`, and stops for good at the
/// persister point AXION_CRASH_AT names, after touching `stopped`.
#[test]
fn crash_child() {
    let Ok(dir) = std::env::var("AXION_CRASH_DIR") else {
        return;
    };
    let at = match std::env::var("AXION_CRASH_AT").as_deref() {
        Ok("store") => Point::Store,
        _ => Point::Send,
    };
    let dir = PathBuf::from(dir);
    let genesis = std::env::var("AXION_CRASH_GENESIS").unwrap();
    let n = Node::open(crash_config(&dir, genesis.parse().unwrap())).unwrap();
    let stopped = dir.join("stopped");
    let gate = n.persister.gate();
    n.persister.set_hook(move |p| {
        if p == at {
            gate.close();
            std::fs::write(&stopped, []).unwrap();
            park_forever();
        }
        Ok(())
    });
    let vote = time_out(&n);
    let tmp = dir.join("vote.tmp");
    std::fs::write(&tmp, vote.encode_to_vec()).unwrap();
    std::fs::rename(tmp, dir.join("vote")).unwrap();
    park_forever();
}

/// Member 0's config in `dir`, with genesis at `seconds`.
fn crash_config(dir: &std::path::Path, seconds: i64) -> Config {
    let mut cfg = Net::new().config(0);
    cfg.dir = dir.to_owned();
    cfg.genesis.seconds = Some(seconds);
    cfg
}

/// A member killed before its record is written has neither sent nor
/// kept its vote; one killed after, but before the vote is sent, sends
/// that same vote once restarted and signs no other in the view.
// Run alone in CI: a child forked mid-spawn holds other tests' log locks
// until it execs, so their reopen fails.
#[tokio::test]
#[ignore = "forks; CI runs it alone"]
async fn a_member_killed_mid_write_never_equivocates() {
    let genesis = Net::new().genesis.seconds.unwrap();
    for (at, kept) in [("store", false), ("send", true)] {
        let dir = tempfile::tempdir().unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["node::tests::crash_child", "--exact", "--nocapture"])
            .env("AXION_CRASH_DIR", dir.path())
            .env("AXION_CRASH_AT", at)
            .env("AXION_CRASH_GENESIS", genesis.to_string())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let child = Killed(child);
        let (stopped, vote) = (dir.path().join("stopped"), dir.path().join("vote"));
        let written = async {
            while !stopped.exists() || !vote.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), written)
            .await
            .expect("the child stops mid-write");
        drop(child);
        let vote = FullTimeoutVote::decode(&std::fs::read(vote).unwrap()[..]).unwrap();
        let record = stored(dir.path());
        let kept_vote = record.as_ref().and_then(|i| i.timeout_vote.clone());
        assert_eq!(kept_vote, kept.then(|| vote.clone()), "killed at {at}");
        let n = Node::open(crash_config(dir.path(), genesis)).unwrap();
        if kept {
            until_sent(&n, &vote).await;
            let mut st = n.lock();
            let view = st.consensus.view();
            // A later timeout resends the kept vote and nothing else.
            let step = st.consensus.on_view_timeout(view).unwrap();
            assert!(step.persist.is_none());
            let resent = |o: &Out| matches!(o, Out::Timeout(v) if *v == vote);
            assert!(step.send.iter().any(resent), "the kept vote is not resent");
            let kept_qc = record.and_then(|i| i.timeout_qc);
            for o in step.send {
                match o {
                    Out::Timeout(v) => assert_eq!(v, vote),
                    Out::TimeoutQc(q) => assert_eq!(Some(q), kept_qc),
                    _ => panic!("sent a vote it did not keep"),
                }
            }
        }
    }
}

/// Road proposals defer excess lanes when the combined locally known gas of
/// certified lane blocks would exceed the road gas limit, and deferred lanes
/// finalise on subsequent roads without starving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn road_proposal_caps_lane_gas_to_road_limit() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let max_road_gas = 100_000;
    let nodes: Vec<_> = (0..4)
        .map(|i| {
            let mut cfg = net.config(i);
            cfg.limits.gas_estimated = max_road_gas;
            Node::open(cfg).unwrap()
        })
        .collect();
    let mut tasks = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        tasks.extend(join(n, &nodes[..i]).await);
    }

    // Submit one 60k-gas tx to every validator (4 * 60k = 240k > 100k road limit).
    for (i, n) in nodes.iter().enumerate() {
        let mut sender = [0u8; 20];
        sender[0] = (i + 1) as u8;
        let tx = Tx {
            raw: vec![(i + 1) as u8; 8],
            sender,
            nonce: 0,
            gas_wanted: 60_000,
            gas_estimated: 60_000,
            cost: [0; 32],
            ..Default::default()
        };
        n.submit(tx, 0, U256::ZERO, n.index(), false).unwrap();
    }

    // Wait until every lane has finalised its block across consecutive roads.
    let keys: Vec<[u8; 32]> = nodes.iter().map(|n| n.key).collect();
    let mut finalized_lanes = 0usize;
    let mut checked_road = 0u64;
    let mut lane_seen = [false; 4];
    tokio::time::timeout(Duration::from_secs(30), async {
        while finalized_lanes < 4 {
            let qc = reach(&nodes[0], checked_road).await;
            let mut road_gas = 0u64;
            for (i, key) in keys.iter().enumerate() {
                if extends(&qc, *key) {
                    assert!(
                        !lane_seen[i],
                        "lane {i} unexpectedly extended twice with one tx"
                    );
                    lane_seen[i] = true;
                    finalized_lanes += 1;
                    road_gas += 60_000;
                }
            }
            assert!(
                road_gas <= max_road_gas,
                "road {checked_road} packed {road_gas} gas, exceeding limit {max_road_gas}"
            );
            checked_road += 1;
        }
    })
    .await
    .expect("all 4 lanes finalise across consecutive roads");

    assert_eq!(finalized_lanes, 4);
    for t in tasks {
        t.abort();
    }
}

/// Road proposals also defer excess lanes when combined transaction bytes would
/// exceed `max_road_bytes` (such as the SIP-5 `MaxPQAuthBytesPerBlock` budget),
/// even when total gas is well below the road gas limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn road_proposal_caps_lane_bytes_to_road_limit() {
    let _one = COMMITTEE.lock().await;
    let net = Net::new();
    let max_road_bytes = 1_000u64;
    let nodes: Vec<_> = (0..4)
        .map(|i| {
            let node = Node::open(net.config(i)).unwrap();
            node.set_max_road_bytes(max_road_bytes);
            node
        })
        .collect();
    let mut tasks = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        tasks.extend(join(n, &nodes[..i]).await);
    }

    // Submit one 600-byte tx to every validator (4 * 600 = 2400 > 1000 byte limit).
    for (i, n) in nodes.iter().enumerate() {
        let mut sender = [0u8; 20];
        sender[0] = (i + 1) as u8;
        let tx = Tx {
            raw: vec![(i + 1) as u8; 600],
            sender,
            nonce: 0,
            gas_wanted: 21_000,
            gas_estimated: 21_000,
            cost: [0; 32],
            ..Default::default()
        };
        n.submit(tx, 0, U256::ZERO, n.index(), false).unwrap();
    }

    let keys: Vec<[u8; 32]> = nodes.iter().map(|n| n.key).collect();
    let mut finalized_lanes = 0usize;
    let mut checked_road = 0u64;
    let mut lane_seen = [false; 4];
    tokio::time::timeout(Duration::from_secs(30), async {
        while finalized_lanes < 4 {
            let qc = reach(&nodes[0], checked_road).await;
            let mut road_bytes = 0u64;
            for (i, key) in keys.iter().enumerate() {
                if extends(&qc, *key) {
                    assert!(
                        !lane_seen[i],
                        "lane {i} unexpectedly extended twice with one tx"
                    );
                    lane_seen[i] = true;
                    finalized_lanes += 1;
                    road_bytes += 600;
                }
            }
            assert!(
                road_bytes <= max_road_bytes,
                "road {checked_road} packed {road_bytes} bytes, exceeding limit {max_road_bytes}"
            );
            checked_road += 1;
        }
    })
    .await
    .expect("all 4 lanes finalise across consecutive roads");

    assert_eq!(finalized_lanes, 4);
    for t in tasks {
        t.abort();
    }
}

#[cfg(all(feature = "pq", feature = "sedna"))]
#[test]
fn sedna_proposal_allowance_starts_at_activation_unless_overridden() {
    let (_net, node) = rank_one_leader(3);
    let limits = || ProposalCost::limits(&node.lock(), 2_000_000_000);
    let plain = ProposalCost {
        gas: 2_000_000_000,
        bytes: 64 << 20,
        ordinary: 0,
    };
    assert_eq!(limits(), plain);
    node.set_sedna_proposal_height(1);
    assert_eq!(limits(), plain);
    commit_lane_road(&node, false);
    assert_eq!(node.index(), 1);
    assert_eq!(
        limits(),
        ProposalCost {
            bytes: 80 << 20,
            ordinary: 64 << 20,
            ..plain
        }
    );
    // Even an override equal to the old default replaces the allowance.
    for bytes in [64 << 20, 1_000, 0] {
        node.set_max_road_bytes(bytes);
        assert_eq!(limits(), ProposalCost { bytes, ..plain });
    }
}

/// Hold signed lane blocks and inject their certified tips for selector tests.
fn hold_proposal_lane(
    st: &mut State,
    qcs: &mut HashMap<[u8; 32], LaneQc>,
    seed: &[u8; 32],
    payloads: impl IntoIterator<Item = axion_p2p::autobahn::Payload>,
) {
    use axion_p2p::autobahn::{LaneId, LaneVote};
    let key = ed25519::public(seed);
    let mut prev_hash = vec![0u8; 32];
    for (n, payload) in payloads.into_iter().enumerate() {
        let n = n as u64;
        let header = BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(LaneId {
                validator: Some(PublicKey {
                    ed25519: Some(key.to_vec()),
                }),
                joined: Some(0),
            }),
            block_number: Some(n),
            parent_hash: Some(prev_hash.clone()),
            payload_hash: Some(axion_p2p::autobahn::hash(&payload).to_vec()),
        };
        let block = Block {
            header: Some(header.clone()),
            payload: Some(payload),
        };
        prev_hash = block_header_hash(&header).unwrap().to_vec();
        let sig = crate::signature(
            0,
            seed,
            &axion_p2p::autobahn::lane_proposal_hash(&block, None),
        );
        let signed = SignedBlock {
            msg: Some(block),
            sig,
            epoch_index: None,
        };
        assert_eq!(st.lanes.push(signed).unwrap(), crate::lanes::Pushed::Added);
        let qc = LaneQc {
            vote: Some(LaneVote {
                header: Some(header),
                epoch_index: None,
            }),
            sigs: Vec::new(),
        };
        st.tally.take(key, n, &qc);
        qcs.insert(key, qc);
    }
}

/// Match the rotating 9-of-21 singleton replay with representative lengths,
/// tags and gas. Give the first member enough weight to lead and certify
/// the road locally while retaining all forty independently signed lanes.
#[cfg(all(feature = "pq", feature = "sedna"))]
fn commit_forty_lane_sedna_road() -> (Net, CommitQc) {
    use axion_p2p::autobahn::Payload;
    use axion_p2p::verify::{MAX_TXS, MAX_TXS_BYTES};

    let mut net = Net::new();
    net.seeds = (1..=40).map(|i| [i; 32]).collect();
    let members = net
        .seeds
        .iter()
        .map(|seed| Member {
            key: ed25519::public(seed),
            joined: 0,
            weight: if seed == &net.seeds[0] { 80 } else { 1 },
        })
        .collect();
    net.epochs = Arc::new(Every(100, Committee::new(713715, members).unwrap()));
    let node = Node::open(net.config(0)).unwrap();
    let mut st = node.lock();
    let mut counts = [0usize; 40];
    for group in 0..4512 {
        for lane in 0..21 {
            counts[(group + lane) % 40] += 1;
        }
    }
    let mut qcs = HashMap::new();
    for (seed, count) in net.seeds.iter().zip(counts) {
        let blocks = (0..count).step_by(MAX_TXS).map(|start| {
            let n = (count - start).min(MAX_TXS);
            assert!(n * 792 <= MAX_TXS_BYTES);
            Payload {
                txs: vec![vec![0x7e; 792]; n],
                reward_evidence: Vec::new(),
                created_at: Some(Timestamp {
                    seconds: Some(1),
                    nanos: Some(0),
                }),
                total_gas_estimated: Some(n as u64 * 17_778),
                total_gas_wanted: Some(n as u64 * 17_778),
            }
        });
        hold_proposal_lane(&mut st, &mut qcs, seed, blocks);
    }
    assert_eq!(qcs.len(), 40);
    assert!(qcs
        .values()
        .all(|qc| qc.header().unwrap().block_number == Some(1)));
    let fits = |st: &State, gas| {
        let mut selected = qcs.clone();
        super::tick::cap_proposal(st, &mut selected, None, ProposalCost::limits(st, gas));
        selected == qcs
    };
    let gas = 4512 * 21 * 17_778;
    assert!(!fits(&st, gas));
    st.sedna_height = Some(st.consensus.index());
    assert!(fits(&st, gas));
    assert!(!fits(&st, gas - 1));

    // Replace the selector's injected tips with actual signed lane votes.
    st.tally.clear();
    drop(st);
    for qc in qcs.values() {
        vote_for(&node, qc.header().unwrap());
    }
    commit_lane_road(&node, true);
    let qc = node.lock().qcs.back().unwrap().clone();
    (net, qc)
}

#[cfg(all(feature = "pq", feature = "sedna"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "persists and fetches a full 75 MB road with 80 signed lane blocks"]
async fn forty_lane_sedna_proposal_fits_after_activation() {
    // Dropping the original node drains both the commit and served writers.
    // A follower of the reopened member must read the road from disk.
    let (net, committed) = commit_forty_lane_sedna_road();
    let reopened = net.open(0);
    assert!(matches!(
        reopened.lock_served().full_commit_qc(0),
        Some(crate::served::Found::OnDisk(_, 0))
    ));
    let (mux, _tasks) = outsider(reopened).await;
    let mut follower = axion_p2p::follow::Follower::new(mux, (*net.epochs).clone(), 0, false)
        .await
        .unwrap();
    let fetched = tokio::time::timeout(Duration::from_secs(60), follower.next())
        .await
        .expect("large Sedna road is served")
        .unwrap();
    assert_eq!(fetched.qc.qc, Some(committed));
    assert_eq!(fetched.blocks.len(), 80);
    let bytes: usize = fetched
        .blocks
        .iter()
        .flat_map(|b| &b.payload.as_ref().unwrap().txs)
        .map(Vec::len)
        .sum();
    assert_eq!(bytes, 75_043_584);
}

/// A single lane with multiple certified pending blocks is trimmed to the
/// longest prefix that fits the road budget instead of keeping its whole
/// backlog, and a lane whose blocks are not held locally is deferred.
#[test]
fn cap_proposal_trims_multi_block_lane_prefix_and_defers_missing_blocks() {
    use axion_p2p::autobahn::{LaneId, LaneQc, LaneVote, Payload, PublicKey};

    let net = Net::new();
    let node = Node::open(net.config(0)).unwrap();
    let mut st = node.lock();
    let lane0 = ed25519::public(&net.seeds[0]);
    let lane1 = ed25519::public(&net.seeds[1]);

    let mut qcs = HashMap::new();
    // Lane 0 has two certified blocks of 60k gas each (120k > 100k limit).
    let payload = Payload {
        txs: vec![vec![1u8; 450], vec![0x7e; 100]],
        reward_evidence: vec![vec![0x7e; 50]],
        created_at: Some(Timestamp {
            seconds: Some(1),
            nanos: Some(0),
        }),
        total_gas_estimated: Some(60_000),
        total_gas_wanted: Some(60_000),
    };
    hold_proposal_lane(&mut st, &mut qcs, &net.seeds[0], [payload.clone(), payload]);

    // Lane 1 has a QC at block 0, but its block is not held locally.
    let missing_qc = LaneQc {
        vote: Some(LaneVote {
            header: Some(BlockHeader {
                chain_id: Some(713715),
                lane_id: Some(LaneId {
                    validator: Some(PublicKey {
                        ed25519: Some(lane1.to_vec()),
                    }),
                    joined: Some(0),
                }),
                block_number: Some(0),
                ..Default::default()
            }),
            epoch_index: None,
        }),
        sigs: Vec::new(),
    };
    st.tally.take(lane1, 0, &missing_qc);
    qcs.insert(lane1, missing_qc);

    let limits = ProposalCost {
        gas: 100_000,
        bytes: 1_000,
        ordinary: 0,
    };
    // Each certified block has 500 ordinary bytes including the evidence
    // (even though it starts with the shard tag), plus 100 shard bytes.
    for (bytes, ordinary, tip) in [(1_200, 1_000, 1), (1_199, 1_000, 0), (1_200, 999, 0)] {
        let mut mixed = qcs.clone();
        let budget = ProposalCost {
            gas: 120_000,
            bytes,
            ordinary,
        };
        super::tick::cap_proposal(&st, &mut mixed, None, budget);
        assert_eq!(mixed[&lane0].header().unwrap().block_number, Some(tip));
        assert!(!mixed.contains_key(&lane1));
    }

    super::tick::cap_proposal(&st, &mut qcs, None, limits);
    // Lane 0 is trimmed back from block 1 to block 0 (60k gas, 600 bytes).
    assert_eq!(
        qcs.get(&lane0)
            .and_then(|qc| qc.header())
            .and_then(|h| h.block_number),
        Some(0),
        "multi-block lane should be trimmed to the longest prefix that fits"
    );
    // Lane 1 is deferred because its block is missing locally.
    assert!(
        !qcs.contains_key(&lane1),
        "lane with missing local block should be deferred"
    );

    // Hot (tip-vote) path with no tally QCs: trims the cut to block 0 and
    // prepends block 1's header so the tip votes still certify block 0.
    st.tally.qcs.clear();
    let tip_header = st
        .lanes
        .block(&lane0, 1)
        .unwrap()
        .msg
        .as_ref()
        .unwrap()
        .header
        .clone()
        .unwrap();
    let tip_qc = LaneQc {
        vote: Some(LaneVote {
            header: Some(tip_header.clone()),
            epoch_index: None,
        }),
        sigs: Vec::new(),
    };
    let mut hot_qcs = HashMap::from([(lane0, tip_qc.clone())]);
    let mut cuts = HashMap::from([(
        lane0,
        crate::tips::Cut {
            qc: tip_qc.clone(),
            headers: Vec::new(),
        },
    )]);
    super::tick::cap_proposal(&st, &mut hot_qcs, Some(&mut cuts), limits);
    assert_eq!(
        hot_qcs
            .get(&lane0)
            .and_then(|qc| qc.header())
            .and_then(|h| h.block_number),
        Some(0),
        "hot-mode cut should trim to block 0 without tally QCs"
    );
    assert_eq!(
        cuts.get(&lane0).map(|c| c
            .headers
            .iter()
            .filter_map(|h| h.block_number)
            .collect::<Vec<_>>()),
        Some(vec![1]),
        "trimmed hot-mode cut should prepend block 1 to tip_headers"
    );

    // Classical path where only the tip (block 1) is certified and two blocks
    // overflow: fallback must NOT keep the 2-block backlog.
    let mut uncertified_qcs = HashMap::from([(lane0, tip_qc.clone())]);
    super::tick::cap_proposal(&st, &mut uncertified_qcs, None, limits);
    assert!(
        !uncertified_qcs.contains_key(&lane0),
        "fallback must not keep a multi-block uncertified backlog"
    );

    // Single oversized block (60k gas > 50k cap) falls back to block 0 alone
    // when nothing else fits.
    let mut oversized_qcs = HashMap::from([(lane0, tip_qc.clone())]);
    let mut oversized_cuts = HashMap::from([(
        lane0,
        crate::tips::Cut {
            qc: tip_qc,
            headers: Vec::new(),
        },
    )]);
    super::tick::cap_proposal(
        &st,
        &mut oversized_qcs,
        Some(&mut oversized_cuts),
        ProposalCost {
            gas: 50_000,
            bytes: 500,
            ordinary: 0,
        },
    );
    assert_eq!(
        oversized_qcs
            .get(&lane0)
            .and_then(|qc| qc.header())
            .and_then(|h| h.block_number),
        Some(0),
        "single oversized block fallback should keep only block 0"
    );
}
