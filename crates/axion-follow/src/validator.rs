//! Runs the follower as a committee member: the [`Node`] takes part in
//! consensus with the other members while the follower executes the roads
//! they finalise and app-votes for each.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axion_giga::epochs::ConsensusParams;
use axion_p2p::autobahn::Timestamp;
use axion_p2p::follow::Epochs;
use axion_p2p::giga::{client_config, server_config, BULK_KINDS, SYNC_KINDS};
use axion_p2p::handshake::{handshake_as_validator_over, node_id, Peer as Remote, Validator};
use axion_p2p::mux::Mux;
use axion_p2p::secret::{Challenge, SecretConnection};
use axion_p2p::tls::{self, Io, Plane};
use axion_p2p::{ed25519, tcp};
use axion_validator::mempool::Limits;
use axion_validator::node::{self, Config, Node};
use axion_validator::stats::Actor;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;

use axion_pipeline::failure::invalid;
use axion_pipeline::following::{Peer, DIAL_TIMEOUT, RECONNECT};
use axion_pipeline::hosts::{Hosts, Place};

use crate::startup::ended;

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
    /// When true, `key` is loaded as PKCS#8 PEM rather than legacy seid JSON.
    pub pem_keys: bool,
    /// Pre-parsed genesis timestamp from native `genesis.json` (avoids re-parsing
    /// with the stricter CometBFT UTC-Z parser).
    pub genesis_time: Option<Timestamp>,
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
    let key = if opts.pem_keys {
        axion_validator::key::load_pem(&opts.key)
    } else {
        axion_validator::key::load(&opts.key)
    }
    .map_err(|e| format!("{}: {e}", opts.key.display()))?;
    let epoch = epochs
        .epoch(start)
        .ok_or_else(|| format!("no committee for road {start}"))?;
    if epoch.committee.member(&ed25519::public(&key)).is_none() {
        return Err(format!("{} is not in the committee", opts.key.display()));
    }
    #[cfg(feature = "pq")]
    axion_p2p::hot::check_signer(&key)?;
    let genesis = match opts.genesis_time.clone() {
        Some(t) => t,
        None => {
            genesis_time(&opts.genesis).map_err(|e| format!("{}: {e}", opts.genesis.display()))?
        }
    };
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
    let tls_id = tls::Identity::from_seed(&node_seed, tls::sig_alg())
        .map_err(|e| format!("TLS identity: {e}"))?;
    let pins = peers
        .iter()
        .filter_map(|p| p.tls_rpk.as_ref().map(|rpk| (p.node_key, rpk.clone())))
        .collect();
    let me = Me {
        node: node.clone(),
        key,
        node_seed,
        tls_id,
        pins,
        addr: advertised(&opts.addr, &node_seed),
        evm_rpc: opts.evm_rpc.clone(),
        outsiders: Arc::new(Semaphore::new(MAX_OUTSIDERS)),
        handshaking: Hosts::new(MAX_HANDSHAKES_PER_HOST),
        waiting: Hosts::new(MAX_HANDSHAKES_PER_HOST),
        unpaired: Mutex::default(),
    };
    let me = Arc::new(me);
    let running = run_consensus(node.clone())?;
    let accepting = tokio::spawn(me.clone().accept(listener));
    let running = tokio::spawn(async move {
        tokio::select! {
            why = running => why.unwrap_or_else(|e| format!("validator: {e}")),
            why = ended("accepting validator peers", accepting) => why,
        }
    });
    let own = ed25519::public(&node_seed);
    for peer in peers.iter().filter(|p| p.node_key != own) {
        tokio::spawn(me.clone().dial(peer.clone()));
    }
    Ok((node, running))
}

/// Schedules ticks, timeouts and serving synced roads on a dedicated runtime.
/// Peer handlers call `Node::push` and contend for the same state lock.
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
        .name("axion-consensus".into())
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
    tls_id: tls::Identity,
    /// Optional configured TLS raw public key pins indexed by peer `node_key`.
    pins: HashMap<[u8; 32], Vec<u8>>,
    addr: String,
    evm_rpc: String,
    /// Permits for the nodes outside the committee being served.
    outsiders: Arc<Semaphore>,
    /// The inbound connections still handshaking.
    handshaking: Arc<Hosts>,
    /// The inbound TLS control connections waiting for their bulk and sync
    /// connections, as many from one host as may handshake.
    waiting: Arc<Hosts>,
    /// The inbound TLS control connections waiting for their bulk and sync
    /// connections, by challenge.
    unpaired: Mutex<HashMap<Challenge, Unpaired>>,
}

/// An authenticated connection to a peer.
type Conn = SecretConnection<Io>;

/// Bulk and sync auxiliary connections paired with a TLS control connection.
type AuxPlanes = (Conn, Conn);

/// Who opened a control connection, and where its bulk and sync connections go.
struct Unpaired {
    who: Identity,
    rpk: Vec<u8>,
    bulk: Option<oneshot::Sender<Conn>>,
    sync: Option<oneshot::Sender<Conn>>,
}

/// The node key and validator key a peer proved in its handshake.
type Identity = ([u8; 32], Option<[u8; 32]>);

fn identity(remote: &Remote) -> Identity {
    (remote.node_key, remote.validator.as_ref().map(|v| v.key))
}

/// Runs `mux` over `conn`, and over `aux` (bulk and sync) too when the peer has them.
fn run_mux(mux: &Mux, conn: Conn, aux: Option<AuxPlanes>) -> JoinHandle<Result<()>> {
    let run = mux.clone();
    tokio::spawn(async move { drive_mux(&run, conn, aux).await })
}

async fn drive_mux(mux: &Mux, conn: Conn, aux: Option<AuxPlanes>) -> Result<()> {
    match aux {
        Some((bulk, sync)) => {
            mux.run_three_planes(
                (conn.reader, conn.writer),
                (bulk.reader, bulk.writer),
                (sync.reader, sync.writer),
                &BULK_KINDS,
                &SYNC_KINDS,
            )
            .await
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

    /// Opens a connection to `peer`, and over TLS its bulk and sync
    /// connections too.
    async fn open(&self, peer: &Peer) -> Result<(Conn, Option<AuxPlanes>, Remote)> {
        if tls::enabled() {
            return self.open_tls(peer).await;
        }
        let io = Io::Tcp(tcp::dial(&peer.address).await?);
        let conn = SecretConnection::new(io).await?;
        let (conn, remote) = self.handshake(conn).await?;
        Ok((conn, None, remote))
    }

    async fn open_tls_plane(
        &self,
        address: &str,
        plane: Plane,
        pin: Option<&[u8]>,
    ) -> Result<(Conn, Remote, Vec<u8>)> {
        let (conn, rpk) = tls::connect(tcp::dial(address).await?, plane, &self.tls_id, pin).await?;
        let (conn, remote) = self.handshake(conn).await?;
        Ok((conn, remote, rpk))
    }

    async fn open_tls(&self, peer: &Peer) -> Result<(Conn, Option<AuxPlanes>, Remote)> {
        let (mut conn, remote, peer_rpk) = self
            .open_tls_plane(&peer.address, Plane::Control, peer.tls_rpk.as_deref())
            .await?;
        // The peer says when it waits for the bulk and sync connections, which
        // it would refuse before.
        conn.reader.read_sized(1).await?;
        let (mut bulk, same_bulk, _) = self
            .open_tls_plane(&peer.address, Plane::Bulk, Some(&peer_rpk))
            .await?;
        if identity(&remote) != identity(&same_bulk) {
            return Err(invalid("the bulk connection reached a different peer"));
        }
        // Each auxiliary connection names its control connection by that one's
        // challenge, which only the two ends of it know.
        bulk.writer.write_sized(&conn.challenge).await?;
        bulk.writer.flush().await?;
        let (mut sync, same_sync, _) = self
            .open_tls_plane(&peer.address, Plane::Sync, Some(&peer_rpk))
            .await?;
        if identity(&remote) != identity(&same_sync) {
            return Err(invalid("the sync connection reached a different peer"));
        }
        sync.writer.write_sized(&conn.challenge).await?;
        sync.writer.flush().await?;
        Ok((conn, Some((bulk, sync)), remote))
    }

    /// Takes an inbound connection. A TLS bulk or sync connection yields `None`:
    /// it goes to the control connection it names, which the same peer must
    /// have opened and which is still waiting for it.
    ///
    /// `admitted` is the connection's place among the handshakes of the host
    /// it came `from`. A control connection changes it for a place among
    /// that host's waiting connections, since its bulk and sync connections
    /// need one to handshake.
    async fn take(
        &self,
        io: TcpStream,
        from: SocketAddr,
        admitted: &mut Option<Place>,
    ) -> Result<Option<(Conn, Option<AuxPlanes>, Remote)>> {
        if tls::enabled() {
            return self.take_tls(io, from, admitted).await;
        }
        let io = Io::Tcp(io);
        let conn = SecretConnection::new(io).await?;
        let (conn, remote) = self.handshake(conn).await?;
        Ok(Some((conn, None, remote)))
    }

    async fn take_tls(
        &self,
        io: TcpStream,
        from: SocketAddr,
        admitted: &mut Option<Place>,
    ) -> Result<Option<(Conn, Option<AuxPlanes>, Remote)>> {
        let (conn, plane, peer_rpk) = tls::accept(io, &self.tls_id, None).await?;
        let (mut conn, remote) = self.handshake(conn).await?;
        if let Some(expected) = self.pins.get(&remote.node_key) {
            if peer_rpk != *expected {
                return Err(invalid("peer TLS key does not match configured pin"));
            }
        }
        let who = identity(&remote);
        if plane == Plane::Control {
            let place = (self.waiting.admit(from))
                .ok_or_else(|| invalid("too many of the host's connections wait for pairing"))?;
            *admitted = Some(place);
            let (bulk_tx, bulk_rx) = oneshot::channel();
            let (sync_tx, sync_rx) = oneshot::channel();
            let waiting = Unpaired {
                who,
                rpk: peer_rpk,
                bulk: Some(bulk_tx),
                sync: Some(sync_tx),
            };
            {
                let mut unpaired = self.unpaired.lock().unwrap();
                unpaired.retain(|_, w| {
                    w.bulk.as_ref().is_some_and(|tx| !tx.is_closed())
                        || w.sync.as_ref().is_some_and(|tx| !tx.is_closed())
                });
                unpaired.insert(conn.challenge, waiting);
            }
            conn.writer.write_sized(&[0]).await?;
            conn.writer.flush().await?;
            let (bulk, sync) = tokio::try_join!(bulk_rx, sync_rx)
                .map_err(|_| invalid("the control connection did not receive bulk and sync"))?;
            return Ok(Some((conn, Some((bulk, sync)), remote)));
        }
        let of = conn.reader.read_sized(32).await?;
        let of: Challenge = of.try_into().map_err(|_| invalid("not a challenge"))?;
        let tx = {
            let mut unpaired = self.unpaired.lock().unwrap();
            let Some(waiting) = unpaired.get_mut(&of) else {
                return Err(invalid("an auxiliary connection without its control"));
            };
            if waiting.who != who || waiting.rpk != peer_rpk {
                return Err(invalid("an auxiliary connection from a different peer"));
            }
            let tx = match plane {
                Plane::Bulk => waiting.bulk.take(),
                Plane::Sync => waiting.sync.take(),
                Plane::Control => unreachable!(),
            };
            if waiting.bulk.is_none() && waiting.sync.is_none() {
                unpaired.remove(&of);
            }
            tx
        };
        let tx = tx.ok_or_else(|| invalid("duplicate auxiliary connection for control"))?;
        match tx.send(conn) {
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
                let opened = tokio::time::timeout(DIAL_TIMEOUT, self.open(&peer)).await;
                let (conn, aux, remote) = timed_out(opened)?;
                let key = self.member(&remote)?;
                let mux = Mux::new(client_config());
                let run = run_mux(&mux, conn, aux);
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
    use axion_validator::mempool::{Mempool, Refused, Tx};

    use axion_p2p::giga::{client_config, get_block};
    use axion_p2p::handshake::handshake;
    use axion_p2p::verify::{Committee, Epoch, Member};

    use super::*;

    #[tokio::test]
    async fn a_consensus_thread_that_ends_says_why() {
        let thread = || std::thread::current().name().map(str::to_string);
        let failed = on_consensus_thread(move || async move { Err(thread().unwrap()) });
        let why = failed.unwrap().await.unwrap();
        assert_eq!(why, "validator stopped: axion-consensus");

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
        let dir = std::env::temp_dir().join(format!("axion-follow-{name}-{}", std::process::id()));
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
        let tls_id = tls::Identity::from_seed(&node_seed, tls::sig_alg()).unwrap();
        let me = Me {
            node,
            key: seed,
            node_seed,
            tls_id,
            pins: HashMap::new(),
            addr: advertised(&listener.local_addr().unwrap().to_string(), &node_seed),
            evm_rpc: String::new(),
            outsiders: Arc::new(Semaphore::new(MAX_OUTSIDERS)),
            handshaking: Hosts::new(MAX_HANDSHAKES_PER_HOST),
            waiting: Hosts::new(MAX_HANDSHAKES_PER_HOST),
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
                    axion_p2p::handshake::handshake_as_validator(io, &[3; 32], &addr, v).await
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
    async fn bulk_and_sync_connections_join_only_their_own_control_connection() {
        let (mut me, listener, dir) = listening("planes").await;
        let pinned_node = [5; 32];
        let pinned_tls = tls::Identity::from_seed(&[5; 32], tls::sig_alg()).unwrap();
        me.pins
            .insert(ed25519::public(&pinned_node), pinned_tls.rpk().to_vec());
        let server_rpk = me.tls_id.rpk().to_vec();
        let (me, listener) = (Arc::new(me), Arc::new(listener));
        let addr = listener.local_addr().unwrap();
        // Dials with separate `node_seed` and `tls_seed`; bulk/sync connections
        // then name `of`.
        let dial = |plane, node_seed: [u8; 32], tls_seed: [u8; 32], of: Option<Challenge>| {
            let server_rpk = server_rpk.clone();
            async move {
                let local = tls::Identity::from_seed(&tls_seed, tls::sig_alg()).unwrap();
                let io = TcpStream::connect(addr).await.unwrap();
                let (conn, _) = tls::connect(io, plane, &local, Some(&server_rpk))
                    .await
                    .unwrap();
                let (mut conn, _) = axion_p2p::handshake::handshake_over(conn, &node_seed, None)
                    .await
                    .unwrap();
                if let Some(of) = of {
                    conn.writer.write_sized(&of).await.unwrap();
                    conn.writer.flush().await.unwrap();
                }
                conn
            }
        };
        let take = || {
            let (me, listener) = (me.clone(), listener.clone());
            async move {
                let (io, from) = listener.accept().await.unwrap();
                let mut admitted = me.handshaking.admit(from);
                me.take_tls(io, from, &mut admitted).await
            }
        };

        // Inbound peer with a configured pin is rejected when its TLS key differs.
        let (bad_pin, taken) =
            tokio::join!(dial(Plane::Control, pinned_node, [6; 32], None), take());
        assert!(taken.is_err(), "pinned peer used wrong TLS key");
        drop(bad_pin);

        let (stray, taken) =
            tokio::join!(dial(Plane::Bulk, [3; 32], [3; 32], Some([9; 32])), take());
        assert!(taken.is_err(), "names no control connection");
        drop(stray);

        let control = tokio::spawn(take());
        let mut conn = dial(Plane::Control, [3; 32], [3; 32], None).await;
        // The peer answers once it waits for the bulk and sync connections.
        conn.reader.read_sized(1).await.unwrap();
        assert_eq!(me.unpaired.lock().unwrap().len(), 1);
        assert!(me.handshaking.is_empty() && !me.waiting.is_empty());
        let of = Some(conn.challenge);
        let (other, taken) = tokio::join!(dial(Plane::Bulk, [4; 32], [4; 32], of), take());
        assert!(taken.is_err(), "another node names the control connection");
        drop(other);
        // Same node key but different TLS RPK is refused by the RPK check.
        let (wrong_rpk, taken) = tokio::join!(dial(Plane::Bulk, [3; 32], [4; 32], of), take());
        assert!(taken.is_err(), "same node key but different TLS key");
        drop(wrong_rpk);
        let (_bulk, taken) = tokio::join!(dial(Plane::Bulk, [3; 32], [3; 32], of), take());
        assert!(matches!(taken, Ok(None)));
        // Duplicate bulk for the same control is refused.
        let (dup, taken) = tokio::join!(dial(Plane::Bulk, [3; 32], [3; 32], of), take());
        assert!(taken.is_err(), "duplicate bulk for same control");
        drop(dup);
        let (_sync, taken) = tokio::join!(dial(Plane::Sync, [3; 32], [3; 32], of), take());
        assert!(matches!(taken, Ok(None)));
        let (_, aux, remote) = control.await.unwrap().unwrap().unwrap();
        assert!(aux.is_some());
        assert_eq!(remote.node_key, ed25519::public(&[3; 32]));
        assert!(me.unpaired.lock().unwrap().is_empty());
        assert!(me.waiting.is_empty());

        // A host has as many control connections waiting as may handshake.
        let mut waiting = Vec::new();
        for _ in 0..MAX_HANDSHAKES_PER_HOST {
            let control = tokio::spawn(take());
            let mut conn = dial(Plane::Control, [3; 32], [3; 32], None).await;
            conn.reader.read_sized(1).await.unwrap();
            waiting.push((control, conn));
        }
        let (_more, taken) = tokio::join!(dial(Plane::Control, [3; 32], [3; 32], None), take());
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
