//! Runs the follower as a committee member: the [`Node`] takes part in
//! consensus with the other members while the follower executes the roads
//! they finalise and app-votes for each.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use seth_p2p::autobahn::Timestamp;
use seth_p2p::follow::Epochs;
use seth_p2p::giga::{client_config, server_config};
use seth_p2p::handshake::{handshake_as_validator, node_id, Peer as Remote, Validator};
use seth_p2p::mux::Mux;
use seth_p2p::{ed25519, tcp};
use seth_validator::mempool::Limits;
use seth_validator::node::{self, Config, Node};
use seth_validator::stats::Actor;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;

use crate::genesis::GasLimits;
use crate::{invalid, Peer, DIAL_TIMEOUT, RECONNECT};

/// The most transactions this member's mempool holds.
pub const MEMPOOL: usize = 10_000;
/// How often the member tries to produce a lane block and to propose.
pub const TICK: Duration = Duration::from_millis(50);
/// The most MiB the finalised roads the member keeps in memory to serve nodes
/// outside the committee may encode to.
pub const SERVED_MIB: usize = 4096;
/// The most finalised roads the member keeps on disk to serve nodes outside
/// the committee: about 25 minutes of roads at 42 roads/s.
pub const SERVED_ROADS: u64 = 65_536;
/// The most GiB the finalised roads the member keeps on disk may take: about
/// 10 minutes of roads at 50 MB/s.
pub const SERVED_DISK_GIB: u64 = 32;
/// The most nodes outside the committee served at once.
const MAX_OUTSIDERS: usize = 64;
/// The most inbound connections handshaking at once from one host.
const MAX_HANDSHAKES_PER_HOST: usize = 8;

/// What `--validator-*` options configure.
pub struct Options {
    pub key: PathBuf,
    /// Where other members connect to this one.
    pub listen: String,
    /// The address this member advertises in its handshake.
    pub addr: String,
    pub evm_rpc: String,
    pub genesis: PathBuf,
    pub gas: GasLimits,
    pub view_timeout: Duration,
    pub min_road_block_interval: Duration,
    pub tick: Duration,
    pub mempool: usize,
    /// Cast and accept lane votes in the epoch-indexed format.
    pub lane_vote_epoch: bool,
    pub served_mib: usize,
    pub served_roads: u64,
    pub served_disk_gib: u64,
}

/// Opens the member in `dir`, deciding from road `start` on unless it has
/// committed past it, and starts it, its listener and a connection to every
/// other member in `peers`. The task it returns ends with why the member
/// stopped.
pub async fn start(
    opts: &Options,
    dir: &Path,
    node_seed: [u8; 32],
    epochs: Arc<dyn Epochs + Send + Sync>,
    start: u64,
    peers: &[Peer],
) -> std::result::Result<(Arc<Node>, JoinHandle<String>), String> {
    let key =
        seth_validator::key::load(&opts.key).map_err(|e| format!("{}: {e}", opts.key.display()))?;
    let epoch = epochs
        .epoch(start)
        .ok_or_else(|| format!("no committee for road {start}"))?;
    if epoch.committee.member(&ed25519::public(&key)).is_none() {
        return Err(format!("{} is not in the committee", opts.key.display()));
    }
    let genesis =
        genesis_time(&opts.genesis).map_err(|e| format!("{}: {e}", opts.genesis.display()))?;
    if opts.gas.max_gas_wanted == 0 {
        tracing::warn!("genesis max_gas_wanted is 0, so this member's lane takes no transactions");
    }
    let node = Node::open(Config {
        seed: key,
        dir: dir.to_owned(),
        epochs,
        start,
        genesis,
        view_timeout: opts.view_timeout,
        min_road_block_interval: opts.min_road_block_interval,
        limits: limits(opts.gas),
        mempool: opts.mempool,
        tick: opts.tick,
        lane_vote_epoch: opts.lane_vote_epoch,
        served_bytes: opts.served_mib.saturating_mul(1 << 20),
        served_disk_roads: opts.served_roads,
        served_disk_bytes: opts.served_disk_gib.saturating_mul(1 << 30),
    })
    .map_err(|e| format!("{}: {e}", dir.display()))?;
    let listener = TcpListener::bind(&opts.listen)
        .await
        .map_err(|e| format!("validator on {}: {e}", opts.listen))?;
    let me = Me {
        node: node.clone(),
        key,
        node_seed,
        addr: advertised(&opts.addr, &node_seed),
        evm_rpc: opts.evm_rpc.clone(),
        outsiders: Arc::new(Semaphore::new(MAX_OUTSIDERS)),
        handshaking: Arc::default(),
    };
    let me = Arc::new(me);
    let running = run_consensus(node.clone())?;
    let accepting = tokio::spawn(me.clone().accept(listener));
    let running = tokio::spawn(async move {
        tokio::select! {
            why = running => why.unwrap_or_else(|e| format!("validator: {e}")),
            why = crate::ended("accepting validator peers", accepting) => why,
        }
    });
    let own = ed25519::public(&node_seed);
    for peer in peers.iter().filter(|p| p.node_key != own) {
        tokio::spawn(me.clone().dial(peer.clone()));
    }
    Ok((node, running))
}

/// Runs consensus on its own thread and runtime, so that no other task
/// delays its ticks and timeouts.
fn run_consensus(node: Arc<Node>) -> std::result::Result<JoinHandle<String>, String> {
    on_consensus_thread(move || node.run())
}

/// Runs `run` on the consensus thread. The handle ends with why it stopped,
/// including a panic on that thread.
fn on_consensus_thread<F, E>(
    run: impl FnOnce() -> F + Send + 'static,
) -> std::result::Result<JoinHandle<String>, String>
where
    F: std::future::Future<Output = std::result::Result<(), E>>,
    E: std::fmt::Display,
{
    let (stopped, why) = oneshot::channel();
    std::thread::Builder::new()
        .name("seth-consensus".into())
        .spawn(move || {
            let _up = Actor::Consensus.up();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let why = match runtime {
                Ok(runtime) => match runtime.block_on(run()) {
                    Ok(()) => "validator stopped".to_string(),
                    Err(e) => format!("validator stopped: {e}"),
                },
                Err(e) => format!("starting the consensus runtime: {e}"),
            };
            let _ = stopped.send(why);
        })
        .map_err(|e| format!("starting the consensus thread: {e}"))?;
    Ok(tokio::spawn(async move {
        why.await
            .unwrap_or_else(|_| "validator stopped: the consensus thread panicked".to_string())
    }))
}

/// The address in sei-tendermint's `mconn://<node id>@host:port` form, which
/// its peers require and sign over.
fn advertised(addr: &str, node_seed: &[u8; 32]) -> String {
    let addr = addr.strip_prefix("mconn://").unwrap_or(addr);
    if addr.contains('@') {
        return format!("mconn://{addr}");
    }
    format!("mconn://{}@{addr}", node_id(&ed25519::public(node_seed)))
}

struct Me {
    node: Arc<Node>,
    key: [u8; 32],
    node_seed: [u8; 32],
    addr: String,
    evm_rpc: String,
    /// Permits for the nodes outside the committee being served.
    outsiders: Arc<Semaphore>,
    /// The inbound connections still handshaking.
    handshaking: Arc<Handshaking>,
}

impl Me {
    async fn handshake(
        &self,
        io: TcpStream,
    ) -> Result<(seth_p2p::secret::SecretConnection<TcpStream>, Remote)> {
        let validator = Validator {
            seed: &self.key,
            evm_rpc: &self.evm_rpc,
        };
        tokio::time::timeout(
            DIAL_TIMEOUT,
            handshake_as_validator(io, &self.node_seed, &self.addr, validator),
        )
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "handshake timed out"))?
    }

    fn member(&self, remote: &Remote) -> Result<[u8; 32]> {
        let key = remote.validator.as_ref().map(|v| v.key);
        key.filter(|k| *k != ed25519::public(&self.key) && self.node.is_member(k))
            .ok_or_else(|| invalid("peer is not another committee member"))
    }

    /// Serves consensus to every other member that connects as one, and
    /// finalised roads to up to `MAX_OUTSIDERS` other nodes. A connection
    /// from a host already handshaking `MAX_HANDSHAKES_PER_HOST` is closed.
    async fn accept(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((io, from)) = tcp::accept(&listener).await else {
                continue;
            };
            let Some(handshaking) = self.handshaking.admit(from) else {
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let served = async {
                    let (conn, remote) = me.handshake(io).await?;
                    drop(handshaking);
                    let member = me.member(&remote).ok();
                    let _outsider = match member {
                        Some(_) => None,
                        None => Some(me.outsiders.clone().try_acquire_owned().map_err(|_| {
                            invalid("too many nodes outside the committee are connected")
                        })?),
                    };
                    let mux = Mux::new(server_config());
                    let run = mux.clone();
                    let run = tokio::spawn(async move { run.run(conn.reader, conn.writer).await });
                    let r = match member {
                        Some(key) => node::serve(&mux, key, me.node.clone()).await,
                        None => node::serve_node(&mux, me.node.clone()).await,
                    };
                    run.abort();
                    r
                };
                if let Err(e) = served.await {
                    tracing::warn!(%from, error = %e, "validator connection");
                }
            });
        }
    }

    /// Keeps a connection to `peer`, taking its consensus traffic.
    async fn dial(self: Arc<Self>, peer: Peer) {
        loop {
            let dialled = async {
                let io = tcp::dial(&peer.address).await?;
                let (conn, remote) = self.handshake(io).await?;
                let key = self.member(&remote)?;
                let mux = Mux::new(client_config());
                let run = mux.clone();
                let run = tokio::spawn(async move { run.run(conn.reader, conn.writer).await });
                let r = self.node.clone().run_peer(mux, key).await;
                run.abort();
                r
            };
            if let Err(e) = dialled.await {
                tracing::warn!(peer = %peer.address, error = %e, "validator connection");
            }
            tokio::time::sleep(RECONNECT).await;
        }
    }
}

/// The inbound connections still handshaking, counted by host.
#[derive(Default)]
struct Handshaking(Mutex<HashMap<IpAddr, usize>>);

/// One inbound connection's place among those handshaking from its host.
struct Place {
    host: IpAddr,
    of: Arc<Handshaking>,
}

impl Handshaking {
    /// A place for a connection from `from`, unless its host already holds
    /// `MAX_HANDSHAKES_PER_HOST`.
    fn admit(self: &Arc<Self>, from: SocketAddr) -> Option<Place> {
        let host = host(from.ip());
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(host).or_default();
        if *count == MAX_HANDSHAKES_PER_HOST {
            return None;
        }
        *count += 1;
        Some(Place {
            host,
            of: self.clone(),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.of.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.host) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.host);
            }
        }
    }
}

/// The host behind `ip`; an IPv6 address stands for its /64.
fn host(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        ip => ip,
    }
}

/// What this member's lane blocks may hold: a transaction declares its gas
/// limit as both the gas it wants and the gas it is estimated to use.
fn limits(gas: GasLimits) -> Limits {
    Limits {
        txs: seth_p2p::verify::MAX_TXS,
        gas_wanted: gas.max_gas_wanted,
        gas_estimated: gas.max_gas,
    }
}

/// The `genesis_time` of a CometBFT genesis file, an RFC 3339 UTC time.
fn genesis_time(path: &Path) -> Result<Timestamp> {
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?).map_err(invalid)?;
    let time = doc["genesis_time"]
        .as_str()
        .ok_or_else(|| invalid("no genesis_time"))?;
    parse_time(time).ok_or_else(|| invalid(format!("bad genesis_time {time}")))
}

fn parse_time(s: &str) -> Option<Timestamp> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.splitn(3, '-').map(str::parse::<i64>);
    let (y, m, day) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.splitn(3, ':').map(str::parse::<i64>);
    let (h, min, sec) = (t.next()?.ok()?, t.next()?.ok()?, t.next()?.ok()?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) || h > 23 || min > 59 || sec > 60 {
        return None;
    }
    if frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos = format!("{frac:0<9}").parse::<i32>().ok()?;
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(Timestamp {
        seconds: Some(days * 86_400 + h * 3600 + min * 60 + sec),
        nanos: Some(nanos),
    })
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use seth_validator::mempool::{Mempool, Refused, Tx};

    use seth_p2p::giga::{client_config, get_block};
    use seth_p2p::handshake::handshake;
    use seth_p2p::verify::{Committee, Epoch, Member};

    use super::*;

    #[tokio::test]
    async fn a_consensus_thread_that_ends_says_why() {
        let thread = || std::thread::current().name().map(str::to_string);
        let failed = on_consensus_thread(move || async move { Err(thread().unwrap()) });
        let why = failed.unwrap().await.unwrap();
        assert_eq!(why, "validator stopped: seth-consensus");

        let panicked = on_consensus_thread(move || async move {
            if thread().is_some() {
                panic!("consensus failed");
            }
            Ok::<(), String>(())
        });
        let why = panicked.unwrap().await.unwrap();
        assert_eq!(why, "validator stopped: the consensus thread panicked");
    }

    struct One(Committee);

    impl Epochs for One {
        fn epoch(&self, _: u64) -> Option<Epoch> {
            Some(Epoch {
                index: 0,
                first_road: 0,
                next_road: u64::MAX,
                committee: self.0.clone(),
            })
        }
    }

    /// A one-member committee's `Me`, listening on the returned address.
    async fn listening(name: &str) -> (Me, TcpListener, PathBuf) {
        let (seed, node_seed) = ([1; 32], [2; 32]);
        let member = Member {
            key: ed25519::public(&seed),
            joined: 0,
            weight: 1,
        };
        let dir = std::env::temp_dir().join(format!("seth-follow-{name}-{}", std::process::id()));
        let node = Node::open(Config {
            seed,
            dir: dir.clone(),
            epochs: Arc::new(One(Committee::new(vec![member]).unwrap())),
            start: 0,
            genesis: Timestamp {
                seconds: Some(0),
                nanos: Some(0),
            },
            view_timeout: Duration::from_secs(2),
            limits: limits(GasLimits {
                max_gas: 1,
                max_gas_wanted: 1,
            }),
            mempool: 1,
            tick: Duration::from_millis(20),
            served_bytes: 1,
            served_disk_roads: 1,
            served_disk_bytes: 1,
            min_road_block_interval: Duration::ZERO,
            lane_vote_epoch: false,
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let me = Me {
            node,
            key: seed,
            node_seed,
            addr: advertised(&listener.local_addr().unwrap().to_string(), &node_seed),
            evm_rpc: String::new(),
            outsiders: Arc::new(Semaphore::new(MAX_OUTSIDERS)),
            handshaking: Arc::default(),
        };
        (me, listener, dir)
    }

    #[tokio::test]
    async fn serves_roads_to_a_node_outside_the_committee() {
        let (mut me, listener, dir) = listening("serves").await;
        let addr = listener.local_addr().unwrap();
        me.outsiders = Arc::new(Semaphore::new(2));
        tokio::spawn(Arc::new(me).accept(listener));

        let outsider = Validator {
            seed: &[4; 32],
            evm_rpc: "",
        };
        // Connections stay open, so the third is one more than the two served.
        for (validator, served) in [(None, true), (Some(outsider), true), (None, false)] {
            let io = TcpStream::connect(addr).await.unwrap();
            let (conn, _) = match validator {
                None => handshake(io, &[3; 32], None).await,
                Some(v) => {
                    let addr = advertised("127.0.0.1:1", &[3; 32]);
                    handshake_as_validator(io, &[3; 32], &addr, v).await
                }
            }
            .unwrap();
            let mux = Mux::new(client_config());
            let run = mux.clone();
            tokio::spawn(async move { run.run(conn.reader, conn.writer).await });
            let block = tokio::time::timeout(Duration::from_secs(10), get_block(&mux, 0, 0)).await;
            match served {
                true => assert_eq!(block.expect("answered").unwrap(), None),
                false => assert!(!matches!(block, Ok(Ok(_))), "{block:?}"),
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn closes_connections_beyond_the_handshakes_per_host() {
        use tokio::io::AsyncReadExt;
        let (me, listener, dir) = listening("handshakes").await;
        let addr = listener.local_addr().unwrap();
        let handshaking = me.handshaking.clone();
        tokio::spawn(Arc::new(me).accept(listener));
        let connect = |from: [u8; 4]| async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((from, 0).into()).unwrap();
            socket.connect(addr).await.unwrap()
        };

        // They send nothing, so they hold their host's places until they hang up.
        let mut silent = Vec::new();
        for _ in 0..MAX_HANDSHAKES_PER_HOST {
            silent.push(connect([127, 0, 0, 1]).await);
        }
        let mut closed = connect([127, 0, 0, 1]).await;
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), closed.read_to_end(&mut rest));
        assert!(matches!(read.await, Ok(Ok(0))));
        let other = connect([127, 0, 0, 2]).await;
        handshake(other, &[3; 32], None).await.unwrap();

        drop(silent);
        let freed = async {
            while !handshaking.0.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), freed)
            .await
            .unwrap();
        handshake(connect([127, 0, 0, 1]).await, &[3; 32], None)
            .await
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hosts_group_ipv6_by_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(host(ip("1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(host(ip("::ffff:1.2.3.4")), ip("1.2.3.4"));
        assert_eq!(host(ip("2001:db8:0:1:aa::1")), ip("2001:db8:0:1::"));
    }

    #[test]
    fn lane_blocks_keep_to_the_genesis_gas_limits() {
        let gas = GasLimits {
            max_gas: 100_000_000,
            max_gas_wanted: 50_000_000,
        };
        let mut pool = Mempool::new(limits(gas), 10);
        let tx = |nonce, gas| Tx {
            raw: vec![0],
            sender: [1; 20],
            nonce,
            gas_wanted: gas,
            gas_estimated: gas,
        };
        assert_eq!(pool.insert(tx(0, 50_000_001), 0), Err(Refused::TooLarge));
        for nonce in 0..3 {
            assert!(pool.insert(tx(nonce, 20_000_000), 0).is_ok());
        }
        let block = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(block.total_gas_wanted, Some(40_000_000));
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 1);
    }

    #[test]
    fn advertises_the_node_id() {
        let seed = [7; 32];
        let id = node_id(&ed25519::public(&seed));
        let want = format!("mconn://{id}@v-3:26656");
        assert_eq!(advertised("v-3:26656", &seed), want);
        assert_eq!(advertised(&want, &seed), want);
        assert_eq!(advertised(&format!("{id}@v-3:26656"), &seed), want);
    }

    #[test]
    fn parses_rfc3339_utc() {
        let t = parse_time("2026-11-15T10:44:21.5Z").unwrap();
        assert_eq!(
            (t.seconds, t.nanos),
            (Some(1_794_739_461), Some(500_000_000))
        );
        let t = parse_time("1970-01-01T00:00:00Z").unwrap();
        assert_eq!((t.seconds, t.nanos), (Some(0), Some(0)));
        assert!(parse_time("2026-13-01T00:00:00Z").is_none());
        assert!(parse_time("2026-11-15T10:44:21").is_none());
    }
}
