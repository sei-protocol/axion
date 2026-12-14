//! Runs the follower as a committee member: the [`Node`] takes part in
//! consensus with the other members while the follower executes the roads
//! they finalise and app-votes for each.

#[cfg(feature = "pq")]
use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "pq")]
use std::sync::Mutex;
use std::time::Duration;

use seth_giga::epochs::ConsensusParams;
use seth_p2p::autobahn::Timestamp;
use seth_p2p::follow::Epochs;
use seth_p2p::giga::{client_config, server_config, BULK_KINDS};
use seth_p2p::handshake::{handshake_as_validator_over, node_id, Peer as Remote, Validator};
use seth_p2p::mux::Mux;
#[cfg(feature = "pq")]
use seth_p2p::secret::Challenge;
use seth_p2p::secret::SecretConnection;
#[cfg(feature = "pq")]
use seth_p2p::tls::{self, Io, Plane};
use seth_p2p::{ed25519, tcp};
use seth_validator::mempool::Limits;
use seth_validator::node::{self, Config, Node};
use seth_validator::stats::Actor;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;

use crate::hosts::{Hosts, Place};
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
    pub params: ConsensusParams,
    pub lane_votes_to_owner: bool,
    pub tick: Duration,
    pub mempool: usize,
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
    #[cfg(feature = "pq")]
    seth_p2p::hot::check_signer(&key)?;
    let genesis =
        genesis_time(&opts.genesis).map_err(|e| format!("{}: {e}", opts.genesis.display()))?;
    let node = Node::open(Config {
        seed: key,
        dir: dir.to_owned(),
        epochs,
        start,
        genesis,
        view_timeout: opts.params.view_timeout,
        lane_votes_to_owner: opts.lane_votes_to_owner,
        road_interval: opts.params.road_interval,
        limits: limits(opts.params),
        mempool: opts.mempool,
        tick: opts.tick,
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
        handshaking: Hosts::new(MAX_HANDSHAKES_PER_HOST),
        #[cfg(feature = "pq")]
        waiting: Hosts::new(MAX_HANDSHAKES_PER_HOST),
        #[cfg(feature = "pq")]
        unpaired: Mutex::default(),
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
    handshaking: Arc<Hosts>,
    /// The inbound TLS control connections waiting for their bulk
    /// connection, as many from one host as may handshake.
    #[cfg(feature = "pq")]
    waiting: Arc<Hosts>,
    /// The inbound TLS control connections waiting for their bulk
    /// connection, by challenge.
    #[cfg(feature = "pq")]
    unpaired: Mutex<HashMap<Challenge, Unpaired>>,
}

/// An authenticated connection to a peer.
#[cfg(feature = "pq")]
type Conn = SecretConnection<Io>;

#[cfg(not(feature = "pq"))]
type Conn = SecretConnection<TcpStream>;

/// Who opened a control connection, and where its bulk connection goes.
#[cfg(feature = "pq")]
struct Unpaired {
    who: Identity,
    bulk: oneshot::Sender<Conn>,
}

/// The node key and validator key a peer proved in its handshake.
#[cfg(feature = "pq")]
type Identity = ([u8; 32], Option<[u8; 32]>);

#[cfg(feature = "pq")]
fn identity(remote: &Remote) -> Identity {
    (remote.node_key, remote.validator.as_ref().map(|v| v.key))
}

/// Runs `mux` over `conn`, and over `bulk` too when the peer has one.
fn run_mux(mux: &Mux, conn: Conn, bulk: Option<Conn>) -> JoinHandle<Result<()>> {
    let run = mux.clone();
    tokio::spawn(async move { drive_mux(&run, conn, bulk).await })
}

async fn drive_mux(mux: &Mux, conn: Conn, bulk: Option<Conn>) -> Result<()> {
    match bulk {
        Some(bulk) => {
            let planes = ((conn.reader, conn.writer), (bulk.reader, bulk.writer));
            mux.run_planes(planes.0, planes.1, &BULK_KINDS).await
        }
        None => mux.run(conn.reader, conn.writer).await,
    }
}

fn timed_out<T>(taken: std::result::Result<Result<T>, tokio::time::error::Elapsed>) -> Result<T> {
    taken.map_err(|_| Error::new(ErrorKind::TimedOut, "handshake timed out"))?
}

impl Me {
    async fn handshake(&self, conn: Conn) -> Result<(Conn, Remote)> {
        let validator = Validator {
            seed: &self.key,
            evm_rpc: &self.evm_rpc,
        };
        handshake_as_validator_over(conn, &self.node_seed, &self.addr, validator).await
    }

    /// Opens a connection to the peer at `address`, and over TLS its bulk
    /// connection too.
    async fn open(&self, address: &str) -> Result<(Conn, Option<Conn>, Remote)> {
        #[cfg(feature = "pq")]
        if tls::enabled() {
            return self.open_tls(address).await;
        }
        let io = tcp::dial(address).await?;
        #[cfg(feature = "pq")]
        let io = Io::Tcp(io);
        let conn = SecretConnection::new(io).await?;
        let (conn, remote) = self.handshake(conn).await?;
        Ok((conn, None, remote))
    }

    #[cfg(feature = "pq")]
    async fn open_tls(&self, address: &str) -> Result<(Conn, Option<Conn>, Remote)> {
        let open = |plane| async move {
            let conn = tls::connect(tcp::dial(address).await?, plane).await?;
            self.handshake(conn).await
        };
        let (mut conn, remote) = open(Plane::Control).await?;
        // The peer says when it waits for the bulk connection, which it
        // would refuse before.
        conn.reader.read_sized(1).await?;
        let (mut bulk, same) = open(Plane::Bulk).await?;
        if identity(&remote) != identity(&same) {
            return Err(invalid("the two connections reached different peers"));
        }
        // The bulk connection names its control connection by that one's
        // challenge, which only the two ends of it know.
        bulk.writer.write_sized(&conn.challenge).await?;
        bulk.writer.flush().await?;
        Ok((conn, Some(bulk), remote))
    }

    /// Takes an inbound connection. A TLS bulk connection yields `None`: it
    /// goes to the control connection it names, which the same peer must
    /// have opened and which is still waiting for it.
    ///
    /// `admitted` is the connection's place among the handshakes of the host
    /// it came `from`. A control connection changes it for a place among
    /// that host's waiting connections, since its bulk connection needs one
    /// to handshake.
    async fn take(
        &self,
        io: TcpStream,
        from: SocketAddr,
        admitted: &mut Option<Place>,
    ) -> Result<Option<(Conn, Option<Conn>, Remote)>> {
        #[cfg(feature = "pq")]
        if tls::enabled() {
            return self.take_tls(io, from, admitted).await;
        }
        #[cfg(not(feature = "pq"))]
        let _ = (from, admitted);
        #[cfg(feature = "pq")]
        let io = Io::Tcp(io);
        let conn = SecretConnection::new(io).await?;
        let (conn, remote) = self.handshake(conn).await?;
        Ok(Some((conn, None, remote)))
    }

    #[cfg(feature = "pq")]
    async fn take_tls(
        &self,
        io: TcpStream,
        from: SocketAddr,
        admitted: &mut Option<Place>,
    ) -> Result<Option<(Conn, Option<Conn>, Remote)>> {
        let (conn, plane) = tls::accept(io).await?;
        let (mut conn, remote) = self.handshake(conn).await?;
        let who = identity(&remote);
        if plane == Plane::Control {
            let place = (self.waiting.admit(from))
                .ok_or_else(|| invalid("too many of the host's connections wait for a bulk"))?;
            *admitted = Some(place);
            let (bulk, paired) = oneshot::channel();
            let waiting = Unpaired { who, bulk };
            {
                let mut unpaired = self.unpaired.lock().unwrap();
                unpaired.retain(|_, waiting| !waiting.bulk.is_closed());
                unpaired.insert(conn.challenge, waiting);
            }
            conn.writer.write_sized(&[0]).await?;
            conn.writer.flush().await?;
            let bulk = paired
                .await
                .map_err(|_| invalid("the control connection got no bulk connection"))?;
            return Ok(Some((conn, Some(bulk), remote)));
        }
        let of = conn.reader.read_sized(32).await?;
        let of: Challenge = of.try_into().map_err(|_| invalid("not a challenge"))?;
        let control = {
            let mut unpaired = self.unpaired.lock().unwrap();
            match unpaired.get(&of) {
                Some(waiting) if waiting.who == who => unpaired.remove(&of),
                _ => None,
            }
        };
        let control = control.ok_or_else(|| invalid("a bulk connection without its control"))?;
        match control.bulk.send(conn) {
            Ok(()) => Ok(None),
            Err(_) => Err(invalid("the control connection was given up")),
        }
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
                    let mut handshaking = Some(handshaking);
                    let taken = me.take(io, from, &mut handshaking);
                    let taken = tokio::time::timeout(DIAL_TIMEOUT, taken).await;
                    let Some((conn, bulk, remote)) = timed_out(taken)? else {
                        return Ok(());
                    };
                    drop(handshaking);
                    let member = me.member(&remote).ok();
                    let _outsider = match member {
                        Some(_) => None,
                        None => Some(me.outsiders.clone().try_acquire_owned().map_err(|_| {
                            invalid("too many nodes outside the committee are connected")
                        })?),
                    };
                    let mux = Mux::new(server_config());
                    match member {
                        Some(key) => {
                            let transport = drive_mux(&mux, conn, bulk);
                            node::serve_with_transport(&mux, key, me.node.clone(), transport).await
                        }
                        None => {
                            let run = run_mux(&mux, conn, bulk);
                            let r = node::serve_node(&mux, me.node.clone()).await;
                            run.abort();
                            r
                        }
                    }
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
                let opened = tokio::time::timeout(DIAL_TIMEOUT, self.open(&peer.address)).await;
                let (conn, bulk, remote) = timed_out(opened)?;
                let key = self.member(&remote)?;
                let mux = Mux::new(client_config());
                let run = run_mux(&mux, conn, bulk);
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

/// What this member's lane blocks may hold: a transaction declares its gas
/// limit as both the gas it wants and the gas it is estimated to use.
fn limits(params: ConsensusParams) -> Limits {
    Limits {
        txs: params.max_txs as usize,
        gas_wanted: params.max_gas_wanted,
        gas_estimated: params.max_gas,
    }
}

/// The `genesis_time` of a CometBFT genesis file, an RFC 3339 UTC time.
pub(crate) fn genesis_time(path: &Path) -> Result<Timestamp> {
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

    use alloy_primitives::U256;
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
            lane_votes_to_owner: false,
            limits: limits(ConsensusParams {
                max_gas: 1,
                max_gas_wanted: 1,
                ..Default::default()
            }),
            mempool: 1,
            tick: Duration::from_millis(20),
            served_bytes: 1,
            served_disk_roads: 1,
            served_disk_bytes: 1,
            road_interval: Duration::ZERO,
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
            handshaking: Hosts::new(MAX_HANDSHAKES_PER_HOST),
            #[cfg(feature = "pq")]
            waiting: Hosts::new(MAX_HANDSHAKES_PER_HOST),
            #[cfg(feature = "pq")]
            unpaired: Mutex::default(),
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
                    seth_p2p::handshake::handshake_as_validator(io, &[3; 32], &addr, v).await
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
    #[cfg(feature = "pq")]
    async fn a_bulk_connection_joins_only_its_own_control_connection() {
        let (me, listener, dir) = listening("planes").await;
        let (me, listener) = (Arc::new(me), Arc::new(listener));
        let addr = listener.local_addr().unwrap();
        // Dials as the node with `seed`; a bulk connection then names `of`.
        let dial = |plane, seed: [u8; 32], of: Option<Challenge>| async move {
            let io = TcpStream::connect(addr).await.unwrap();
            let conn = tls::connect(io, plane).await.unwrap();
            let (mut conn, _) = seth_p2p::handshake::handshake_over(conn, &seed, None)
                .await
                .unwrap();
            if let Some(of) = of {
                conn.writer.write_sized(&of).await.unwrap();
                conn.writer.flush().await.unwrap();
            }
            conn
        };
        let take = || {
            let (me, listener) = (me.clone(), listener.clone());
            async move {
                let (io, from) = listener.accept().await.unwrap();
                let mut admitted = me.handshaking.admit(from);
                me.take_tls(io, from, &mut admitted).await
            }
        };

        let (stray, taken) = tokio::join!(dial(Plane::Bulk, [3; 32], Some([9; 32])), take());
        assert!(taken.is_err(), "names no control connection");
        drop(stray);

        let control = tokio::spawn(take());
        let mut conn = dial(Plane::Control, [3; 32], None).await;
        // The peer answers once it waits for the bulk connection.
        conn.reader.read_sized(1).await.unwrap();
        assert_eq!(me.unpaired.lock().unwrap().len(), 1);
        assert!(me.handshaking.is_empty() && !me.waiting.is_empty());
        let of = Some(conn.challenge);
        let (other, taken) = tokio::join!(dial(Plane::Bulk, [4; 32], of), take());
        assert!(taken.is_err(), "another node names the control connection");
        drop(other);
        let (_bulk, taken) = tokio::join!(dial(Plane::Bulk, [3; 32], of), take());
        assert!(matches!(taken, Ok(None)));
        let (_, bulk, remote) = control.await.unwrap().unwrap().unwrap();
        assert!(bulk.is_some());
        assert_eq!(remote.node_key, ed25519::public(&[3; 32]));
        assert!(me.unpaired.lock().unwrap().is_empty());
        assert!(me.waiting.is_empty());

        // A host has as many control connections waiting as may handshake.
        let mut waiting = Vec::new();
        for _ in 0..MAX_HANDSHAKES_PER_HOST {
            let control = tokio::spawn(take());
            let mut conn = dial(Plane::Control, [3; 32], None).await;
            conn.reader.read_sized(1).await.unwrap();
            waiting.push((control, conn));
        }
        let (_more, taken) = tokio::join!(dial(Plane::Control, [3; 32], None), take());
        assert!(taken.is_err(), "one control connection too many waits");
        let _ = std::fs::remove_dir_all(dir);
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
            while !handshaking.is_empty() {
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
    fn lane_blocks_keep_to_the_genesis_gas_limits() {
        let gas = ConsensusParams {
            max_gas: 41_000_000,
            max_gas_wanted: 45_000_000,
            ..Default::default()
        };
        let mut pool = Mempool::new(limits(gas), 10);
        let tx = |nonce, gas| Tx {
            raw: vec![0],
            sender: [1; 20],
            nonce,
            gas_wanted: gas,
            gas_estimated: gas,
            cost: [0; 32],
            ..Default::default()
        };
        assert_eq!(
            pool.insert(tx(0, 41_000_001), 0, U256::ZERO),
            Err(Refused::TooLarge)
        );
        for nonce in 0..3 {
            assert!(pool.insert(tx(nonce, 20_000_000), 0, U256::ZERO).is_ok());
        }
        let block = pool.seal(SystemTime::UNIX_EPOCH);
        assert_eq!(block.total_gas_wanted, Some(40_000_000));
        assert_eq!(pool.seal(SystemTime::UNIX_EPOCH).txs.len(), 1);
        let mut pool = Mempool::new(limits(ConsensusParams { max_txs: 1, ..gas }), 10);
        for nonce in 0..2 {
            pool.insert(tx(nonce, 1), 0, U256::ZERO).unwrap();
        }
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
