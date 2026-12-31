//! Runs the follower as a committee member: the [`Node`] takes part in
//! consensus with the other members while the follower executes the roads
//! they finalise and app-votes for each.

use std::collections::{HashMap, HashSet};
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axion_giga::epochs::ConsensusParams;
use axion_p2p::addrs::{
    anchor_from_epochs, node_id_from_pubkey, parse_host_port, routable_ip,
    run_validator_addrs_client, serve_validator_addrs, DialTarget, ValidatorAddrs,
};
use axion_p2p::autobahn::Timestamp;
use axion_p2p::follow::Epochs;
use axion_p2p::giga::{client_config, server_config, BULK_KINDS, SYNC_KINDS};
use axion_p2p::handshake::{
    handshake_as_validator_over, handshake_tls, node_id, Giga, Peer as Remote, Role, Sip9Params,
    Sip9Peer, Validator,
};
use axion_p2p::mux::Mux;
use axion_p2p::secret::{Challenge, SecretConnection};
use axion_p2p::tls::{self, Io, Plane};
use axion_p2p::{ed25519, hot, tcp};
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
    #[cfg(feature = "pq")]
    pub hot_keys: std::collections::BTreeMap<String, PathBuf>,
    #[cfg(feature = "pq")]
    pub pq_roots: Vec<[u8; axion_pq::root::PUBLIC_LEN]>,
    /// Where other members connect to this one.
    pub listen: String,
    /// The address this member advertises in its handshake.
    pub addr: String,
    pub evm_rpc: String,
    pub params: ConsensusParams,
    pub lane_votes_to_owner: bool,
    pub production_window: Option<u64>,
    #[cfg(all(feature = "pq", feature = "sedna"))]
    pub sedna_height: Option<u64>,
    pub rewards: Option<axion_validator::node::RewardConfig>,
    pub tick: Duration,
    pub mempool: usize,
    pub served_mib: usize,
    pub served_roads: u64,
    pub served_disk_gib: u64,
    /// Pre-parsed genesis timestamp from native `genesis.json`.
    pub genesis_time: Timestamp,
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
    network_id: String,
) -> std::result::Result<(Arc<Node>, JoinHandle<String>), String> {
    let key = axion_validator::key::load_pem(&opts.key)
        .map_err(|e| format!("{}: {e}", opts.key.display()))?;
    let epoch = epochs
        .epoch(start)
        .ok_or_else(|| format!("no committee for road {start}"))?;
    if epoch.committee.member(&ed25519::public(&key)).is_none() {
        return Err(format!("{} is not in the committee", opts.key.display()));
    }
    #[cfg(feature = "pq")]
    {
        let keys = crate::key::load_hot_keys(&opts.hot_keys, &opts.pq_roots)?;
        axion_p2p::hot::install_signer(&key, keys)?;
    }
    let genesis = opts.genesis_time.clone();
    let config = Config {
        seed: key,
        dir: dir.to_owned(),
        epochs: epochs.clone(),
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
    };
    let node = Node::open_with_rewards(config, opts.production_window, opts.rewards)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(all(feature = "pq", feature = "sedna"))]
    if let Some(height) = opts.sedna_height {
        node.set_sedna_proposal_height(height);
    }
    let listener = TcpListener::bind(&opts.listen)
        .await
        .map_err(|e| format!("validator on {}: {e}", opts.listen))?;
    let tls_id = tls::Identity::from_seed(&node_seed, tls::sig_alg())
        .map_err(|e| format!("TLS identity: {e}"))?;
    let pins = peers
        .iter()
        .filter_map(|p| p.tls_rpk.as_ref().map(|rpk| (p.node_key, rpk.clone())))
        .collect();
    let chain_id = epoch.committee.chain_id();
    let anchor = anchor_from_epochs(chain_id, epochs.as_ref(), start)
        .ok_or_else(|| format!("no committee for road {start}"))?;
    let allow_local = parse_host_port(&opts.addr)
        .is_some_and(|(host, _)| !axion_p2p::addrs::routable_addr(&host, false));
    let validator_addrs = ValidatorAddrs::new(anchor, allow_local);
    let self_target = parse_host_port(&opts.addr).map(|(hostname, port)| DialTarget {
        node_key: ed25519::public(&node_seed),
        hostname,
        port,
    });
    let me = Me {
        node: node.clone(),
        start,
        epochs,
        chain_id,
        network_id: network_id.into_bytes(),
        key,
        node_seed,
        tls_id,
        pins,
        peer_ips: peers
            .iter()
            .filter_map(|p| p.address.parse::<SocketAddr>().ok())
            .map(|addr| addr.ip().to_canonical())
            .collect(),
        validator_addrs,
        allow_local,
        self_target,
        validator_dir: dir.to_owned(),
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
    let refreshing = me.clone();
    let running = tokio::spawn(async move {
        tokio::select! {
            why = running => why.unwrap_or_else(|e| format!("validator: {e}")),
            why = ended("accepting validator peers", accepting) => why,
            never = refreshing.refresh_anchors() => never,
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

// Persist before signing. The clock gives a fresh store a floor, and a
// verified copy of our own announcement can advance a restored store.
fn reserve_addr_version(dir: &Path, observed: u64, now_ms: u64) -> Result<u64> {
    let (mut slot, last) = axion_wal::Slot::open(dir, "addr-version")?;
    let previous = match last {
        None => 0,
        Some(bytes) => u64::from_le_bytes(
            bytes
                .try_into()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid address version"))?,
        ),
    };
    let version = previous
        .max(observed)
        .checked_add(1)
        .ok_or_else(|| Error::other("address version exhausted"))?
        .max(now_ms);
    slot.write(&version.to_le_bytes())?;
    Ok(version)
}

struct Me {
    node: Arc<Node>,
    /// The road this node executes first.
    start: u64,
    epochs: Arc<dyn Epochs + Send + Sync>,
    chain_id: u64,
    network_id: Vec<u8>,
    key: [u8; 32],
    node_seed: [u8; 32],
    tls_id: tls::Identity,
    /// Optional configured TLS raw public key pins indexed by peer `node_key`.
    pins: HashMap<[u8; 32], Vec<u8>>,
    /// Literal peer IPs from local configuration, for handshake limits only.
    peer_ips: HashSet<IpAddr>,
    /// Signed validator address table exchanged over SIP-9 kind 9 on Sync.
    validator_addrs: Arc<ValidatorAddrs>,
    allow_local: bool,
    self_target: Option<DialTarget>,
    validator_dir: PathBuf,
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

/// Admission decision computed once during `take` / `take_tls` so committee
/// changes between admission and serving cannot bypass outsider limits.
enum Admitted {
    Member([u8; 32]),
    Outsider(tokio::sync::OwnedSemaphorePermit),
    SyncOnly(tokio::sync::OwnedSemaphorePermit),
}

/// Who opened a control connection, and where its bulk and sync connections go.
struct Unpaired {
    who: Sip9Peer,
    rpk: Vec<u8>,
    bulk: Option<oneshot::Sender<Conn>>,
    sync: Option<oneshot::Sender<Conn>>,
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
    fn current_epoch(&self) -> u64 {
        self.epochs
            .epoch(self.node.index())
            .map(|e| e.index)
            .unwrap_or(0)
    }

    /// The next road this node executes, which may trail the one being decided.
    fn next_road(&self) -> u64 {
        self.node.executed_below().max(self.start)
    }

    async fn handshake(&self, conn: Conn, giga: &Giga) -> Result<(Conn, Remote)> {
        let validator = Validator {
            seed: &self.key,
            evm_rpc: &self.evm_rpc,
        };
        handshake_as_validator_over(conn, &self.node_seed, &self.addr, validator, giga).await
    }

    async fn handshake_tls(
        &self,
        conn: Conn,
        role: Role,
        plane: Plane,
        epoch: u64,
        client_spki: &[u8],
        server_spki: &[u8],
    ) -> Result<(Conn, Sip9Peer)> {
        let params = Sip9Params {
            role,
            network_id: &self.network_id,
            epoch,
            plane,
            client_spki,
            server_spki,
            node_seed: &self.node_seed,
            self_addr: Some(&self.addr),
            validator: Some(Validator {
                seed: &self.key,
                evm_rpc: &self.evm_rpc,
            }),
            pex_addrs: &[],
        };
        handshake_tls(conn, &params).await
    }

    async fn dial_tcp(&self, address: &str, filter_routable: bool) -> Result<TcpStream> {
        if !filter_routable {
            return tcp::dial(address).await;
        }
        let mut last_err = None;
        for addr in tokio::net::lookup_host(address).await? {
            if !routable_ip(addr.ip(), self.allow_local) {
                continue;
            }
            match tcp::dial(&addr.to_string()).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| invalid(format!("no routable address for {address}"))))
    }

    /// Opens a connection to `peer`, and over TLS its bulk and sync
    /// connections too.
    async fn open(
        &self,
        peer: &Peer,
        filter_routable: bool,
    ) -> Result<(Conn, Option<AuxPlanes>, Remote)> {
        if tls::enabled() {
            return self.open_tls(peer, filter_routable).await;
        }
        let io = Io::Tcp(self.dial_tcp(&peer.address, filter_routable).await?);
        let conn = SecretConnection::new(io).await?;
        let giga = Giga::dial(self.chain_id, peer.node_key, Some(peer.validator_key))
            .with_epochs(self.epochs.as_ref(), self.next_road());
        let (conn, remote) = self.handshake(conn, &giga).await?;
        Ok((conn, None, remote))
    }

    async fn open_tls_plane(
        &self,
        address: &str,
        plane: Plane,
        epoch: u64,
        pin: Option<&[u8]>,
        filter_routable: bool,
    ) -> Result<(Conn, Sip9Peer, Vec<u8>)> {
        let (conn, rpk) = tls::connect(
            self.dial_tcp(address, filter_routable).await?,
            plane,
            &self.tls_id,
            pin,
        )
        .await?;
        let (conn, remote) = self
            .handshake_tls(conn, Role::Client, plane, epoch, self.tls_id.rpk(), &rpk)
            .await?;
        Ok((conn, remote, rpk))
    }

    async fn open_tls(
        &self,
        peer: &Peer,
        filter_routable: bool,
    ) -> Result<(Conn, Option<AuxPlanes>, Remote)> {
        let epoch = self.current_epoch();
        let (mut conn, remote, peer_rpk) = self
            .open_tls_plane(
                &peer.address,
                Plane::Control,
                epoch,
                peer.tls_rpk.as_deref(),
                filter_routable,
            )
            .await?;
        // SIP-9 §5: wait for raw 0x00 before opening Bulk and Sync.
        let mut phase = [0u8; 1];
        conn.reader.read_exact(&mut phase).await?;
        if phase[0] != 0x00 {
            return Err(invalid("unexpected SIP-9 attach byte"));
        }
        let c0 = conn.challenge;
        let attach = |plane: Plane| {
            let peer_rpk = &peer_rpk;
            let remote = &remote;
            async move {
                let (mut aux, aux_remote, _) = self
                    .open_tls_plane(&peer.address, plane, epoch, Some(peer_rpk), filter_routable)
                    .await?;
                if !remote.same_identity(&aux_remote) {
                    return Err(invalid("auxiliary connection reached a different peer"));
                }
                aux.writer.write(&c0).await?;
                aux.writer.flush().await?;
                Ok::<_, Error>(aux)
            }
        };
        let (bulk, sync) = tokio::try_join!(attach(Plane::Bulk), attach(Plane::Sync))?;
        // SIP-9 §5: wait for raw 0x01 Ready on Control before enabling RPC dispatch.
        let mut ready = [0u8; 1];
        conn.reader.read_exact(&mut ready).await?;
        if ready[0] != 0x01 {
            return Err(invalid("unexpected SIP-9 ready byte"));
        }
        Ok((conn, Some((bulk, sync)), remote.to_peer()))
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
    ) -> Result<Option<(Conn, Option<AuxPlanes>, Admitted)>> {
        if tls::enabled() {
            return self.take_tls(io, from, admitted).await;
        }
        let io = Io::Tcp(io);
        let conn = SecretConnection::new(io).await?;
        let giga = Giga::accept(self.chain_id).with_epochs(self.epochs.as_ref(), self.next_road());
        let (conn, remote) = self.handshake(conn, &giga).await?;
        let role = self.admit_role(&remote)?;
        Ok(Some((conn, None, role)))
    }

    fn admit_role(&self, remote: &Remote) -> Result<Admitted> {
        match self.member(remote) {
            Ok(key) => Ok(Admitted::Member(key)),
            Err(_) => {
                let permit =
                    self.outsiders.clone().try_acquire_owned().map_err(|_| {
                        invalid("too many nodes outside the committee are connected")
                    })?;
                if remote.validator.as_ref().is_some_and(|v| v.sync_only) {
                    Ok(Admitted::SyncOnly(permit))
                } else {
                    Ok(Admitted::Outsider(permit))
                }
            }
        }
    }

    async fn take_tls(
        &self,
        io: TcpStream,
        from: SocketAddr,
        admitted: &mut Option<Place>,
    ) -> Result<Option<(Conn, Option<AuxPlanes>, Admitted)>> {
        let epoch = self.current_epoch();
        let (conn, plane, peer_rpk) = tls::accept(io, &self.tls_id, None).await?;
        let (mut conn, remote) = self
            .handshake_tls(
                conn,
                Role::Server,
                plane,
                epoch,
                &peer_rpk,
                self.tls_id.rpk(),
            )
            .await?;
        if let Some(expected) = self.pins.get(&remote.node_key) {
            if peer_rpk != *expected {
                return Err(invalid("peer TLS key does not match configured pin"));
            }
        }
        if plane == Plane::Control {
            let place = (self.waiting.admit(from))
                .ok_or_else(|| invalid("too many of the host's connections wait for pairing"))?;
            *admitted = Some(place);
            let (bulk_tx, bulk_rx) = oneshot::channel();
            let (sync_tx, sync_rx) = oneshot::channel();
            let waiting = Unpaired {
                who: remote.clone(),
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
            conn.writer.write(&[0x00]).await?;
            conn.writer.flush().await?;
            let (bulk, sync) = tokio::try_join!(bulk_rx, sync_rx)
                .map_err(|_| invalid("the control connection did not receive bulk and sync"))?;
            let peer = remote.to_peer();
            let role = self.admit_role(&peer)?;
            conn.writer.write(&[0x01]).await?;
            conn.writer.flush().await?;
            return Ok(Some((conn, Some((bulk, sync)), role)));
        }
        let mut of: Challenge = [0u8; 32];
        conn.reader.read_exact(&mut of).await?;
        let tx = {
            let mut unpaired = self.unpaired.lock().unwrap();
            let Some(waiting) = unpaired.get_mut(&of) else {
                return Err(invalid("an auxiliary connection without its control"));
            };
            if !waiting.who.same_identity(&remote) || waiting.rpk != peer_rpk {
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
        let key = remote
            .validator
            .as_ref()
            .filter(|v| !v.sync_only)
            .map(|v| v.key);
        key.filter(|k| *k != ed25519::public(&self.key) && self.node.is_member(k))
            .ok_or_else(|| invalid("peer is not another committee member"))
    }

    /// Serves consensus to every other member that connects as one, and
    /// finalised roads to up to `MAX_OUTSIDERS` other nodes. A connection
    /// from a host already handshaking `MAX_HANDSHAKES_PER_HOST` is closed.
    async fn accept(self: Arc<Self>, listener: TcpListener) {
        let handshakes = Arc::new(Semaphore::new(MAX_OUTSIDERS));
        loop {
            let Ok((io, from)) = tcp::accept(&listener).await else {
                continue;
            };
            let Some(handshaking) = self.handshaking.admit(from) else {
                continue;
            };
            // Configured hosts have their own per-host limit. An IP never
            // proves membership or grants a slot after the handshake.
            let slot = if tls::enabled() || self.peer_ips.contains(&from.ip().to_canonical()) {
                None
            } else {
                let Ok(slot) = handshakes.clone().try_acquire_owned() else {
                    continue;
                };
                Some(slot)
            };
            let me = self.clone();
            tokio::spawn(async move {
                let served = async {
                    let mut handshaking = Some(handshaking);
                    let taken = me.take(io, from, &mut handshaking);
                    let taken = tokio::time::timeout(DIAL_TIMEOUT, taken).await;
                    let Some((conn, bulk, role)) = timed_out(taken)? else {
                        return Ok(());
                    };
                    drop(handshaking);
                    drop(slot);
                    match role {
                        Admitted::SyncOnly(_permit) => {
                            let mux = Mux::new(axion_p2p::giga::sync_only(server_config()));
                            tokio::select! {
                                r = drive_mux(&mux, conn, bulk) => r,
                                r = node::serve_node(&mux, me.node.clone()) => r,
                            }
                        }
                        Admitted::Member(key) => {
                            let mux = Mux::new(server_config());
                            let transport = drive_mux(&mux, conn, bulk);
                            let addrs_mux = mux.clone();
                            let addrs_store = me.validator_addrs.clone();
                            let serve_main =
                                node::serve_with_transport(&mux, key, me.node.clone(), transport);
                            let serve_addrs = async move {
                                match serve_validator_addrs(&addrs_mux, addrs_store).await {
                                    Err(e) if axion_p2p::serve::is_refused(&e) => Err(e),
                                    _ => std::future::pending().await,
                                }
                            };
                            tokio::select! {
                                r = serve_main => r,
                                r = serve_addrs => r,
                            }
                        }
                        Admitted::Outsider(_permit) => {
                            let mux = Mux::new(server_config());
                            let run = run_mux(&mux, conn, bulk);
                            let addrs_mux = mux.clone();
                            let addrs_store = me.validator_addrs.clone();
                            let serve_main = node::serve_node(&mux, me.node.clone());
                            let serve_addrs = async move {
                                match serve_validator_addrs(&addrs_mux, addrs_store).await {
                                    Err(e) if axion_p2p::serve::is_refused(&e) => Err(e),
                                    _ => std::future::pending().await,
                                }
                            };
                            let r = tokio::select! {
                                r = serve_main => r,
                                r = serve_addrs => r,
                            };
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

    async fn publish_self_addr(self: &Arc<Self>) -> Result<()> {
        let Some(target) = self.self_target.clone() else {
            return Ok(());
        };
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            me.validator_addrs.publish(&me.key, &target, |observed| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                if hot::enabled() {
                    reserve_addr_version(&me.validator_dir, observed, now.as_millis() as u64)
                } else {
                    Ok(now.as_secs().max(observed.saturating_add(1)))
                }
            })
        })
        .await
        .map_err(Error::other)?
    }

    fn refresh_anchor(&self) {
        let road = if hot::enabled() {
            self.next_road()
        } else {
            self.node.index()
        };
        if let Some(anchor) = anchor_from_epochs(self.chain_id, self.epochs.as_ref(), road) {
            self.validator_addrs.set_anchor(anchor);
        }
    }

    async fn refresh_anchors(self: Arc<Self>) -> ! {
        // The first tick publishes immediately. Gossip is optional for consensus.
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut updates = self.validator_addrs.subscribe_anchor();
        let mut warned = false;
        loop {
            tokio::select! {
                _ = interval.tick() => self.refresh_anchor(),
                _ = updates.changed() => {}
            }
            match self.publish_self_addr().await {
                Ok(()) => warned = false,
                Err(e) if !warned => {
                    tracing::warn!(error = %e, "will retry validator address publication");
                    warned = true;
                }
                Err(_) => {}
            }
        }
    }

    /// Keeps a connection to `peer`, taking its consensus traffic and
    /// exchanging SIP-9 kind 9 validator address announcements.
    async fn dial(self: Arc<Self>, peer: Peer) {
        let persistent: HashSet<[u8; 20]> = if peer.tls_rpk.is_some() {
            HashSet::from([node_id_from_pubkey(&peer.node_key)])
        } else {
            HashSet::new()
        };
        let mut prefer_configured = false;
        loop {
            self.refresh_anchor();
            let effective = if prefer_configured {
                peer.clone()
            } else {
                self.resolve_dial_peer(&peer, &persistent)
            };
            let used_gossip = effective.address != peer.address;
            let dialled = async {
                let opened =
                    tokio::time::timeout(DIAL_TIMEOUT, self.open(&effective, used_gossip)).await;
                let (conn, aux, remote) = timed_out(opened)?;
                let key = self.member(&remote)?;
                let mux = Mux::new(client_config());
                let run = run_mux(&mux, conn, aux);
                let addrs_mux = mux.clone();
                let addrs_store = self.validator_addrs.clone();
                let run_peer = self.node.clone().run_peer(mux, key);
                let run_addrs = async move {
                    match run_validator_addrs_client(&addrs_mux, addrs_store).await {
                        Err(e) if axion_p2p::serve::is_refused(&e) => Err(e),
                        _ => std::future::pending().await,
                    }
                };
                let r = tokio::select! {
                    r = run_peer => r,
                    r = run_addrs => r,
                };
                run.abort();
                r
            };
            match dialled.await {
                Ok(()) => prefer_configured = false,
                Err(e) => {
                    tracing::warn!(peer = %effective.address, error = %e, "validator connection");
                    prefer_configured = used_gossip;
                }
            }
            tokio::time::sleep(RECONNECT).await;
        }
    }

    fn resolve_dial_peer(&self, peer: &Peer, persistent: &HashSet<[u8; 20]>) -> Peer {
        let configured = parse_host_port(&peer.address).map(|(hostname, port)| DialTarget {
            node_key: peer.node_key,
            hostname,
            port,
        });
        let Some(target) =
            self.validator_addrs
                .dial_addr(&peer.validator_key, configured.as_ref(), persistent)
        else {
            return peer.clone();
        };
        let mut resolved = peer.clone();
        resolved.node_key = target.node_key;
        resolved.address = target.address();
        resolved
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

    /// Dials the node that [`listening`] opens.
    fn dial() -> Giga {
        Giga::dial(
            713_715,
            ed25519::public(&[2; 32]),
            Some(ed25519::public(&[1; 32])),
        )
    }

    async fn listening(name: &str) -> (Me, TcpListener, PathBuf) {
        let (seed, node_seed) = ([1; 32], [2; 32]);
        let members = [seed, [7; 32]].map(|s| Member {
            key: ed25519::public(&s),
            joined: 0,
            weight: 1,
        });
        let dir = std::env::temp_dir().join(format!("axion-follow-{name}-{}", std::process::id()));
        let epochs: Arc<dyn Epochs + Send + Sync> =
            Arc::new(One(Committee::new(713715, members.into()).unwrap()));
        let node = Node::open(Config {
            seed,
            dir: dir.clone(),
            epochs: epochs.clone(),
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
        let anchor = anchor_from_epochs(713_715, epochs.as_ref(), 0).unwrap();
        let me = Me {
            node,
            start: 0,
            epochs,
            chain_id: 713_715,
            network_id: b"713715".to_vec(),
            key: seed,
            node_seed,
            tls_id,
            pins: HashMap::new(),
            peer_ips: HashSet::new(),
            validator_addrs: ValidatorAddrs::new(anchor, true),
            allow_local: true,
            self_target: None,
            validator_dir: dir.clone(),
            addr: advertised(&listener.local_addr().unwrap().to_string(), &node_seed),
            evm_rpc: "ws://v".into(),
            outsiders: Arc::new(Semaphore::new(MAX_OUTSIDERS)),
            handshaking: Hosts::new(MAX_HANDSHAKES_PER_HOST),
            waiting: Hosts::new(MAX_HANDSHAKES_PER_HOST),
            unpaired: Mutex::default(),
        };
        (me, listener, dir)
    }

    #[test]
    fn address_versions_advance_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(reserve_addr_version(dir.path(), 0, 100).unwrap(), 100);
        assert_eq!(reserve_addr_version(dir.path(), 0, 90).unwrap(), 101);
        assert_eq!(reserve_addr_version(dir.path(), 200, 90).unwrap(), 201);
        assert_eq!(reserve_addr_version(dir.path(), 0, 90).unwrap(), 202);
        let (mut slot, _) = axion_wal::Slot::open(dir.path(), "addr-version").unwrap();
        slot.write(&u64::MAX.to_le_bytes()).unwrap();
        drop(slot);
        assert!(reserve_addr_version(dir.path(), 0, 90).is_err());
    }

    #[tokio::test]
    async fn refresh_repairs_a_previous_address_without_an_epoch_change() {
        let (mut me, _listener, dir) = listening("repair").await;
        let target = DialTarget {
            node_key: ed25519::public(&me.node_seed),
            hostname: "localhost".into(),
            port: 1234,
        };
        me.self_target = Some(target.clone());
        let me = Arc::new(me);
        me.publish_self_addr().await.unwrap();
        let key = ed25519::public(&me.key);
        let old = DialTarget {
            port: 1235,
            ..target.clone()
        };
        me.validator_addrs
            .publish(&me.key, &old, |_| Ok(u64::MAX - 1))
            .unwrap();
        let mut changes = me.validator_addrs.subscribe_changes();
        changes.borrow_and_update();
        tokio::select! {
            never = me.clone().refresh_anchors() => never,
            r = tokio::time::timeout(Duration::from_secs(5), changes.changed()) => r.unwrap().unwrap(),
        }
        assert_eq!(me.validator_addrs.get(&key).unwrap().target, target);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn the_next_road_follows_execution() {
        let (mut me, _listener, dir) = listening("next").await;
        me.start = 5;
        assert_eq!(me.next_road(), 5);
        me.node.executed(9, |_| 0);
        assert_eq!((me.next_road(), me.node.index()), (10, 0));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_future_claim_uses_an_outside_slot_even_for_a_current_member() {
        let (mut me, _listener, dir) = listening("future").await;
        me.outsiders = Arc::new(Semaphore::new(1));
        let key = ed25519::public(&[7; 32]);
        let peer = |sync_only| Remote {
            node_key: ed25519::public(&[8; 32]),
            self_addr: None,
            pex_addrs: vec![],
            validator: Some(axion_p2p::handshake::ValidatorClaim {
                key,
                evm_rpc: "ws://v".into(),
                sync_only,
            }),
        };
        let future = peer(true);
        assert!(me.member(&future).is_err());
        let Admitted::SyncOnly(_slot) = me.admit_role(&future).unwrap() else {
            panic!("expected sync only");
        };
        assert!(me.admit_role(&future).is_err());
        assert!(matches!(me.admit_role(&peer(false)), Ok(Admitted::Member(k)) if k == key));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn serves_roads_to_a_node_outside_the_committee() {
        let (mut me, listener, dir) = listening("serves").await;
        let addr = listener.local_addr().unwrap();
        me.outsiders = Arc::new(Semaphore::new(2));
        tokio::spawn(Arc::new(me).accept(listener));

        let outsider = Validator {
            seed: &[4; 32],
            evm_rpc: "ws://v",
        };
        // Connections stay open, so the third is one more than the two served.
        for (validator, served) in [(None, true), (Some(outsider), true), (None, false)] {
            let io = TcpStream::connect(addr).await.unwrap();
            let (conn, _) = match validator {
                None => handshake(io, &[3; 32], None, &dial()).await,
                Some(v) => {
                    let addr = advertised("127.0.0.1:1", &[3; 32]);
                    axion_p2p::handshake::handshake_as_validator(io, &[3; 32], &addr, v, &dial())
                        .await
                }
            }
            .unwrap();
            let mux = Mux::new(client_config());
            let run = mux.clone();
            tokio::spawn(async move { run.run(conn.reader, conn.writer).await });
            let block =
                tokio::time::timeout(Duration::from_secs(10), get_block(&mux, 0, 0, false)).await;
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
                let (conn, s_rpk) = tls::connect(io, plane, &local, Some(&server_rpk))
                    .await
                    .unwrap();
                let params = Sip9Params {
                    role: Role::Client,
                    network_id: b"713715",
                    epoch: 0,
                    plane,
                    client_spki: local.rpk(),
                    server_spki: &s_rpk,
                    node_seed: &node_seed,
                    self_addr: None,
                    validator: None,
                    pex_addrs: &[],
                };
                let (mut conn, _) = handshake_tls(conn, &params).await.unwrap();
                if let Some(of) = of {
                    conn.writer.write(&of).await.unwrap();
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
        let mut phase = [0u8; 1];
        conn.reader.read_exact(&mut phase).await.unwrap();
        assert_eq!(phase[0], 0x00);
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
        let (_, aux, role) = control.await.unwrap().unwrap().unwrap();
        let mut ready = [0u8; 1];
        conn.reader.read_exact(&mut ready).await.unwrap();
        assert_eq!(ready[0], 0x01);
        assert!(aux.is_some());
        assert!(matches!(role, Admitted::Outsider(_)));
        assert!(me.unpaired.lock().unwrap().is_empty());
        assert!(me.waiting.is_empty());

        // A host has as many control connections waiting as may handshake.
        let mut waiting = Vec::new();
        for _ in 0..MAX_HANDSHAKES_PER_HOST {
            let control = tokio::spawn(take());
            let mut conn = dial(Plane::Control, [3; 32], [3; 32], None).await;
            let mut phase = [0u8; 1];
            conn.reader.read_exact(&mut phase).await.unwrap();
            assert_eq!(phase[0], 0x00);
            waiting.push((control, conn));
        }
        let (_more, taken) = tokio::join!(dial(Plane::Control, [3; 32], [3; 32], None), take());
        assert!(taken.is_err(), "one control connection too many waits");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn configured_hosts_can_handshake_when_the_shared_budget_is_full() {
        use tokio::io::AsyncReadExt;
        let (mut me, listener, dir) = listening("configured").await;
        let addr = listener.local_addr().unwrap();
        me.peer_ips.insert([127, 0, 0, 1].into());
        tokio::spawn(Arc::new(me).accept(listener));
        let mut silent = Vec::new();
        for i in 0..=MAX_OUTSIDERS {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            let last = 2 + (i / MAX_HANDSHAKES_PER_HOST) as u8;
            socket.bind(([127, 0, 0, last], 0).into()).unwrap();
            silent.push(socket.connect(addr).await.unwrap());
        }
        let mut closed = silent.pop().unwrap();
        let read = closed.read_u8();
        let err = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        handshake(
            TcpStream::connect(addr).await.unwrap(),
            &[3; 32],
            None,
            &dial(),
        )
        .await
        .unwrap();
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
        handshake(other, &[3; 32], None, &dial()).await.unwrap();

        drop(silent);
        let freed = async {
            while !handshaking.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), freed)
            .await
            .unwrap();
        handshake(connect([127, 0, 0, 1]).await, &[3; 32], None, &dial())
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
}
