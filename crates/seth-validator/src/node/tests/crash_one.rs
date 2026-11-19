//! One member killed at a write while the other three keep finalising, then
//! restarted behind them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::crash_matrix::{kill_at, log_sent, point, records, vote, POINTS};
use super::*;

/// How long the other three may take to finalise five roads while member 0
/// is down, and how long member 0 may take to catch up once restarted.
const STALL: Duration = Duration::from_secs(20);
const CATCH_UP: Duration = Duration::from_secs(30);

/// Serves `node` to each member that dials `listener`, which first sends its
/// key.
async fn listen(node: Arc<Node>, listener: TcpListener) {
    while let Ok((mut io, _)) = listener.accept().await {
        let node = node.clone();
        tokio::spawn(async move {
            let mut from = [0; 32];
            io.read_exact(&mut from).await.ok()?;
            let conn = SecretConnection::new(io).await.ok()?;
            let server = Mux::new(server_config());
            let s = server.clone();
            tokio::spawn(async move { drop(s.run(conn.reader, conn.writer).await) });
            serve(&server, from, node).await.ok()
        });
    }
}

/// Keeps `node` connected to `peer` at `addr`, redialling whenever it drops.
async fn redial(node: Arc<Node>, peer: [u8; 32], addr: SocketAddr) {
    loop {
        if let Ok(mut io) = TcpStream::connect(addr).await {
            if io.write_all(&node.key).await.is_ok() {
                if let Ok(conn) = SecretConnection::new(io).await {
                    let client = Mux::new(client_config());
                    let c = client.clone();
                    let running =
                        tokio::spawn(async move { drop(c.run(conn.reader, conn.writer).await) });
                    drop(node.clone().run_peer(client, peer).await);
                    running.abort();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Connects `nodes` to member 0 once it has written the address it listens at.
async fn connect(nodes: &[Arc<Node>], addr: &Path, k0: [u8; 32]) -> Vec<JoinHandle<()>> {
    wait_for(addr).await;
    let to: SocketAddr = std::fs::read_to_string(addr).unwrap().parse().unwrap();
    nodes
        .iter()
        .map(|n| tokio::spawn(redial(n.clone(), k0, to)))
        .collect()
}

/// Kills the child process when dropped, so a failing test leaves none behind.
struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for(path: &Path) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} is written", path.display()));
}

/// With SETH_ONE_DIR set, member 0 of
/// `a_member_killed_while_the_others_finalise_catches_up`, connected over TCP
/// to the others at SETH_ONE_PEERS. With SETH_ONE_AT it is stopped for good at
/// that point; with SETH_ONE_TARGET it checks it kept its votes and CommitQCs,
/// then exits once it has caught up to that road.
#[test]
fn one_child() {
    let Ok(base) = std::env::var("SETH_ONE_DIR") else {
        return;
    };
    let base = PathBuf::from(base);
    let var = |k: &str| std::env::var(k).unwrap();
    let genesis = var("SETH_ONE_GENESIS").parse().unwrap();
    let peers: Vec<SocketAddr> = var("SETH_ONE_PEERS")
        .split(',')
        .map(|a| a.parse().unwrap())
        .collect();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let net = Net::at(1 << 20, &base, genesis);
            let n = net.open(0);
            let sent = records(&base.join("sent"));
            let acked = records(&base.join("acked"));
            let resumed = std::env::var("SETH_ONE_TARGET").ok();
            let conflicts = Arc::new(AtomicUsize::new(0));
            let votes = Arc::new(AtomicUsize::new(0));
            if resumed.is_some() {
                let mut before = HashMap::new();
                for r in &sent {
                    let (key, signed) = vote(&ConsensusMsg::decode(&r[..]).unwrap()).unwrap();
                    let was = before.insert(key, signed.clone());
                    assert!(was.is_none_or(|w| w == signed), "two votes before");
                }
                let (c, v) = (conflicts.clone(), votes.clone());
                n.persister.on_send(Box::new(move |m| {
                    if let Some((key, signed)) = vote(m) {
                        v.fetch_add(1, Relaxed);
                        if before.get(&key).is_some_and(|w| *w != signed) {
                            c.fetch_add(1, Relaxed);
                        }
                    }
                }));
            } else {
                log_sent(&n, &base);
            }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            tokio::spawn(listen(n.clone(), listener));
            for (i, peer) in peers.into_iter().enumerate() {
                tokio::spawn(redial(n.clone(), ed25519::public(&net.seeds[i + 1]), peer));
            }
            join(&n, &[]).await;
            feed(n.clone());
            std::fs::write(base.join("addr.new"), addr).unwrap();
            std::fs::rename(base.join("addr.new"), base.join("addr")).unwrap();
            let Some(target) = resumed else {
                reach(&n, 3).await;
                let at = point(&var("SETH_ONE_AT"));
                return kill_at(&n, &base, at, 1).await;
            };
            for (road, qc) in acked.iter().enumerate() {
                let kept = n.commit_qc(road as u64).await.unwrap();
                assert_eq!(&kept.encode_to_vec(), qc, "CommitQC {road}");
            }
            reach(&n, target.parse().unwrap()).await;
            assert_eq!(conflicts.load(Relaxed), 0, "a vote differs from one sent");
            tokio::time::timeout(CATCH_UP, async {
                while votes.load(Relaxed) == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("member 0 votes again");
            std::process::exit(0);
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "forks; CI runs it alone"]
async fn a_member_killed_while_the_others_finalise_catches_up() {
    let _one = COMMITTEE.lock().await;
    let genesis = Net::new().genesis.seconds.unwrap();
    for at in POINTS {
        let base = tempfile::tempdir().unwrap();
        let net = Net::at(1 << 20, base.path(), genesis);
        let nodes: Vec<_> = (1..4).map(|i| net.open(i)).collect();
        let mut tasks = Vec::new();
        let mut addrs = Vec::new();
        for n in &nodes {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.push(listener.local_addr().unwrap().to_string());
            tasks.push(tokio::spawn(listen(n.clone(), listener)));
            tasks.extend(join(n, &[]).await);
            tasks.push(feed(n.clone()));
        }
        for a in 0..3 {
            for b in (0..3).filter(|&b| b != a) {
                tasks.extend(link(nodes[a].clone(), nodes[b].clone()).await);
            }
        }
        let addr = base.path().join("addr");
        let start = |mode: (&str, String)| {
            Killed(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "node::tests::crash_one::one_child",
                        "--exact",
                        "--nocapture",
                    ])
                    .env("SETH_ONE_DIR", base.path())
                    .env("SETH_ONE_GENESIS", genesis.to_string())
                    .env("SETH_ONE_PEERS", addrs.join(","))
                    .env(mode.0, mode.1)
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        };
        let k0 = ed25519::public(&net.seeds[0]);

        let killed = start(("SETH_ONE_AT", at.to_string()));
        let dialling = connect(&nodes, &addr, k0).await;
        wait_for(&base.path().join("stopped")).await;
        drop(killed);
        for d in dialling {
            d.abort();
        }
        std::fs::remove_file(&addr).unwrap();

        let from = nodes.iter().map(|n| n.index()).max().unwrap() + 5;
        let down = Instant::now();
        for n in &nodes {
            tokio::time::timeout(STALL, n.commit_qc(from))
                .await
                .unwrap_or_else(|_| panic!("{at}: the others finalise road {from}"))
                .unwrap();
        }
        let down = down.elapsed();

        let target = nodes.iter().map(|n| n.index()).max().unwrap() + 3;
        let resumed = start(("SETH_ONE_TARGET", target.to_string()));
        tasks.extend(connect(&nodes, &addr, k0).await);
        let up = Instant::now();
        let exited = tokio::task::spawn_blocking(move || {
            let mut resumed = resumed;
            let deadline = std::time::Instant::now() + CATCH_UP;
            loop {
                if let Some(status) = resumed.0.try_wait().unwrap() {
                    return Some(status);
                }
                if std::time::Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
        .await
        .unwrap();
        let status = exited.unwrap_or_else(|| panic!("{at}: member 0 catches up to road {target}"));
        assert!(
            status.success(),
            "{at}: member 0 keeps its votes and CommitQCs"
        );
        eprintln!(
            "killed at {at}: the others finalised 5 roads in {down:?}, member 0 caught up to road {target} in {:?}",
            up.elapsed()
        );
        for t in tasks {
            t.abort();
            let _ = t.await;
        }
        drop(nodes);
    }
}
