//! Ethereum JSON-RPC over HTTP and WebSocket for any [`Chain`].
//!
//! State queries only see the head block: there is no historical state.

#[cfg(feature = "pq")]
mod batches;
#[cfg(feature = "bud-proofs")]
mod bud;
mod calls;
mod debug;
mod encoding;
mod eth;
mod filters;
mod receipts_body;
mod rewards;
mod subscriptions;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, U256};
use axion_engine::{ForkSchedule, Natives, NoNatives, Receipt, StateReadError};
use axion_evm_tx::{decode_with, DecodedTx, Path, Signed, TxError};
use axion_flat_state::FlatState;
use jsonrpsee::core::client::{ClientT, Error as ClientError};
use jsonrpsee::core::params::ArrayParams;
use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::server::middleware::rpc::RpcServiceBuilder;
use jsonrpsee::server::{
    BatchRequestConfig, RandomStringIdProvider, RpcModule, Server, ServerConfig, ServerHandle,
};
use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::ws_client::{WsClient, WsClientBuilder};
use revm::state::AccountInfo;
use serde_json::Value;

#[cfg(feature = "pq")]
use batches::Batches;
#[cfg(feature = "pq")]
pub use batches::DecodedBatch;
#[cfg(feature = "bud-proofs")]
pub use bud::{BudRpcError, MAX_BUD_KEY_BYTES};
#[cfg(feature = "sedna")]
pub use calls::sedna_busy;
use calls::Counted;
pub use calls::{Calls, Count, CALLS};
#[cfg(feature = "fuzzing")]
pub use encoding::fuzz_params;
use encoding::Receipts;
pub use encoding::RECEIPTS_MIB;
use eth::{dial, request};
use filters::Filters;
pub use filters::{Logs, FILTER_TIMEOUT, LOGS, MAX_FILTERS};
pub use rewards::RewardRelay;
use subscriptions::announcer;
use tokio::sync::{broadcast, Semaphore};

/// The gas price the node quotes. Blocks have no base fee, so this only sets tips.
pub const GAS_PRICE: u64 = 1_000_000_000;
static MAX_SIMULATIONS_OVERRIDE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Overrides the simulation concurrency limit from resolved configuration.
pub fn set_max_simulations(limit: usize) {
    if limit > 0 {
        let _ = MAX_SIMULATIONS_OVERRIDE.set(limit.min(Semaphore::MAX_PERMITS));
    }
}

/// The most `eth_call` and `eth_estimateGas` requests that run at once:
/// `AXION_MAX_SIMULATIONS` when set, otherwise one per CPU in `AXION_CPUS`, or
/// per core.
pub fn max_simulations() -> usize {
    if let Some(&n) = MAX_SIMULATIONS_OVERRIDE.get() {
        return n;
    }
    let var = |name| std::env::var(name).ok();
    simulations(
        var("AXION_MAX_SIMULATIONS").as_deref(),
        var("AXION_CPUS").as_deref(),
    )
}

/// The simulation limit `set` names, if it is a positive integer, otherwise
/// one per CPU `cpus` names, or per core, at most what a semaphore can hold.
fn simulations(set: Option<&str>, cpus: Option<&str>) -> usize {
    let positive = |n: Option<&str>| n.and_then(|n| n.parse().ok()).filter(|&n| n > 0);
    let cores = || std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    positive(set)
        .or_else(|| positive(cpus))
        .unwrap_or_else(cores)
        .min(Semaphore::MAX_PERMITS)
}
/// How many times a simulation runs off the chain lock before it holds it.
pub(crate) const UNLOCKED_RUNS: usize = 1;
/// The most rows a state may hold over its base for a simulation to run
/// from a copy of it, off the chain lock, once a run off the lock failed.
pub(crate) const SNAPSHOT_ROWS: usize = 16_384;
/// The most blocks one `eth_getLogs` call scans.
pub const MAX_LOG_BLOCKS: u64 = 10_000;
/// The most logs one `eth_getLogs` call returns.
pub const MAX_LOGS: usize = 10_000;

/// The most reward percentiles one `eth_feeHistory` call takes.
pub const MAX_PERCENTILES: usize = 100;
/// The most HTTP requests and WebSocket connections the server serves at once,
/// sei-chain's default for its open connections.
pub const MAX_CONNECTIONS: u32 = 2_000;
/// The largest request body the server reads, geth's and sei-chain's default.
pub const MAX_REQUEST_BODY: u32 = 5 * 1024 * 1024;
/// The most calls one batch request carries, geth's default.
pub const MAX_BATCH: u32 = 1_000;
/// The most bytes a batch's responses take together, geth's default. A
/// single response is not capped, as in geth.
pub const MAX_BATCH_RESPONSE: u32 = 25_000_000;
/// The largest raw transaction `eth_sendRawTransaction` takes, geth's limit.
pub const MAX_RAW_TX: usize = 128 * 1024;

/// How long a forwarded transaction may wait for the server it goes to.
pub const FORWARD_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type RpcResult = Result<Value, ErrorObjectOwned>;
pub(crate) type Method = fn(&dyn Chain, &[Value]) -> RpcResult;

/// The head of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub number: u64,
    pub hash: [u8; 32],
    pub timestamp: u64,
    /// The time in Unix nanoseconds, which a call gives Sei precompiles.
    pub time_nanos: u64,
}

/// How far a chain that is catching up has come, as `eth_syncing` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Syncing {
    pub starting: u64,
    pub current: u64,
    pub highest: u64,
}

/// A block as the RPC serves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    /// The time in Unix nanoseconds.
    pub time_nanos: u64,
    /// `PREVRANDAO` of the block.
    pub mix_hash: [u8; 32],
    pub gas_limit: u64,
    pub gas_used: u64,
    pub state_root: [u8; 32],
    /// The base fee schedule after the block: its own base fee, then those
    /// of the blocks after it.
    pub base_fees: Vec<U256>,
    pub txs: Vec<Vec<u8>>,
    pub receipts: Vec<Receipt>,
}

impl Block {
    pub fn base_fee(&self) -> U256 {
        self.base_fees.first().copied().unwrap_or_default()
    }

    pub fn next_base_fee(&self) -> U256 {
        self.base_fees.get(1).copied().unwrap_or_default()
    }
}

/// Takes what [`Signed::decode`] made of a raw transaction.
pub type Decoded = Box<dyn FnOnce(Result<Signed, (Vec<u8>, TxError)>) + Send>;

/// Admits transactions and reads the head state's nonces and balances
/// without the chain, so none of them waits while the chain is extended.
pub trait Admission: Send + Sync {
    /// Why every transaction is refused, if it is.
    fn refusal(&self) -> Option<&'static str>;
    /// As [`Chain::owner`].
    fn owner(&self, sender: &[u8; 20]) -> Option<String>;
    /// As [`Chain::submit`], for a transaction the RPC took at `started`.
    fn submit(&self, raw: Vec<u8>, started: Instant) -> Result<[u8; 32], String>;
    /// As [`Admission::submit`], for a transaction already decoded.
    fn submit_signed(&self, tx: Signed, started: Instant) -> Result<[u8; 32], String>;
    /// As [`Admission::submit`], for an already decoded SIP-8 batch.
    #[cfg(feature = "pq")]
    fn submit_batch(&self, batch: DecodedBatch, started: Instant) -> Result<[u8; 32], String> {
        self.submit(batch.envelope(), started)
    }
    /// Hands `done` the [`Signed::decode`] of `raw`, by default at once. An
    /// admission may recover the sender elsewhere, off the RPC's workers, and
    /// refuses `raw` when it has no room to; it drops `done` uncalled if
    /// decoding panics.
    fn decode(&self, raw: Vec<u8>, done: Decoded) -> Result<(), &'static str> {
        done(Signed::decode(raw));
        Ok(())
    }
    /// The nonce of `sender` in the head state.
    fn nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError>;
    /// As [`Chain::pending_nonce`].
    fn pending_nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError>;
    /// The balance an account reads as, [`Chain::absent`] included.
    fn balance(&self, address: Address) -> Result<U256, StateReadError>;
}

/// A block a chain lends for a read: borrowed from it, or shared with a
/// cache of decoded blocks so that serving it copies nothing.
pub enum BlockRef<'a> {
    Borrowed(&'a Block),
    Shared(Arc<Block>),
}

impl std::ops::Deref for BlockRef<'_> {
    type Target = Block;

    fn deref(&self) -> &Block {
        match self {
            Self::Borrowed(block) => block,
            Self::Shared(block) => block,
        }
    }
}

impl BlockRef<'_> {
    /// The block shared, copied only if it is borrowed.
    fn into_shared(self) -> Arc<Block> {
        match self {
            Self::Borrowed(block) => Arc::new(block.clone()),
            Self::Shared(block) => block,
        }
    }
}

/// A block a chain holds in memory, or the read of one it stored, each with
/// what was looked up in the block. The read needs the chain no longer, so
/// it is made once the chain is let go and whatever extends the chain does
/// not wait for it.
pub enum Lookup<'a, T = ()> {
    Held(BlockRef<'a>, T),
    Stored(Read<T>),
}

/// A recorded history read failed and the chain logged the underlying error.
#[derive(Clone, Copy, Debug)]
pub struct HistoryReadError;

pub type HistoryRead<T> = Result<Option<T>, HistoryReadError>;

/// The read of a stored block.
pub type Read<T = ()> = Box<dyn FnOnce() -> HistoryRead<(Arc<Block>, T)> + Send>;

/// The block holding a transaction and its index, if found.
pub type Transaction<'a> = HistoryRead<(BlockRef<'a>, usize)>;

impl<'a, T> Lookup<'a, T> {
    /// The block held, or the read of it.
    fn read(self) -> Result<BlockRef<'a>, Read<T>> {
        match self {
            Self::Held(block, _) => Ok(block),
            Self::Stored(read) => Err(read),
        }
    }

    /// The block to keep once the chain is let go, or the read of it.
    fn shared(self) -> Result<(Arc<Block>, T), Read<T>> {
        match self {
            Self::Held(block, with) => Ok((block.into_shared(), with)),
            Self::Stored(read) => Err(read),
        }
    }
}

impl<'a> From<BlockRef<'a>> for Lookup<'a> {
    fn from(block: BlockRef<'a>) -> Self {
        Self::Held(block, ())
    }
}

impl From<Block> for BlockRef<'_> {
    fn from(block: Block) -> Self {
        Self::Shared(Arc::new(block))
    }
}

/// The chain an RPC server reads, and where it sends transactions.
pub trait Chain: Send + Sync + 'static {
    fn chain_id(&self) -> u64;
    fn forks(&self) -> ForkSchedule;
    fn gas_limit(&self) -> u64;
    /// The most gas a lane block lets a transaction declare, and so the most
    /// an `eth_call` runs with. `eth_estimateGas` also stays within the
    /// EIP-7825 cap.
    fn max_tx_gas(&self) -> u64 {
        self.gas_limit()
    }
    fn head(&self) -> Head;
    /// The state after the head block.
    fn state(&self) -> &FlatState;
    fn block(&self, number: u64) -> Option<BlockRef<'_>>;
    /// The oldest block the chain holds; the ones below it are pruned.
    fn earliest(&self) -> u64 {
        0
    }
    fn block_by_hash(&self, hash: &[u8; 32]) -> Option<BlockRef<'_>>;
    /// As [`Chain::block`], leaving the read of a stored block for later.
    fn lookup(&self, number: u64) -> Option<Lookup<'_>> {
        self.block(number).map(Lookup::from)
    }
    /// As [`Chain::block_by_hash`], leaving the read of a stored block for
    /// later.
    fn lookup_by_hash(&self, hash: &[u8; 32]) -> Option<Lookup<'_>> {
        self.block_by_hash(hash).map(Lookup::from)
    }
    /// The block holding a transaction and its index in that block.
    fn transaction(&self, hash: &[u8; 32]) -> Transaction<'_>;
    /// As [`Chain::transaction`], leaving the read of a stored block for
    /// later.
    fn lookup_transaction(&self, hash: &[u8; 32]) -> HistoryRead<Lookup<'_, usize>> {
        Ok(self
            .transaction(hash)?
            .map(|(block, index)| Lookup::Held(block, index)))
    }
    /// Takes a raw transaction for inclusion and returns its hash.
    fn submit(&self, raw: Vec<u8>) -> Result<[u8; 32], String>;

    /// Takes a raw Sedna coded bundle directly for this node's lane and
    /// returns its 32-byte `txID`. Called on a blocking worker without a
    /// chain guard so implementations can verify outside the lock.
    #[cfg(feature = "sedna")]
    fn submit_sedna(_rpc: &Rpc<Self>, _raw: Vec<u8>) -> Result<[u8; 32], String>
    where
        Self: Sized,
    {
        Err("sedna bundle submission is not enabled on this node".into())
    }

    /// One positional result per wire, including any hex errors already
    /// detected by the RPC. Validators can verify these together while
    /// retaining input order for capacity checks and insertion.
    #[cfg(feature = "sedna")]
    fn submit_sedna_batch(
        rpc: &Rpc<Self>,
        wires: Vec<Result<Vec<u8>, String>>,
    ) -> Vec<Result<[u8; 32], String>>
    where
        Self: Sized,
    {
        wires
            .into_iter()
            .map(|wire| wire.and_then(|raw| Self::submit_sedna(rpc, raw)))
            .collect()
    }

    /// Resolves a BUD proof for `(height, key)` off the chain lock.
    #[cfg(feature = "bud-proofs")]
    fn bud_proof(
        _rpc: &Rpc<Self>,
        _height: u64,
        _key: &[u8],
    ) -> Result<Option<axion_bud::BudProof>, BudRpcError>
    where
        Self: Sized,
    {
        Err(BudRpcError::Disabled)
    }

    /// Resolves a BUD state proof for `(height, key)` off the chain lock.
    #[cfg(feature = "bud-proofs")]
    fn bud_state_proof(
        _rpc: &Rpc<Self>,
        _height: u64,
        _key: &[u8],
    ) -> Result<Option<axion_bud::BudStateProof>, BudRpcError>
    where
        Self: Sized,
    {
        Err(BudRpcError::Disabled)
    }

    /// Why the chain refuses every transaction, if it does.
    fn refusal(&self) -> Option<&'static str> {
        None
    }

    /// How far the chain has caught up, while it is behind the chain it
    /// follows.
    fn syncing(&self) -> Option<Syncing> {
        None
    }

    /// The peers this node has a connection open with.
    fn peer_count(&self) -> u64 {
        0
    }

    /// The sender's next nonce, counting transactions not yet in a block.
    fn pending_nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError> {
        self.state().nonce(sender)
    }

    /// What an account with no head state reads as; `None` reads as empty.
    /// It stays valid after the chain lock is released.
    fn absent(&self) -> Absent {
        Arc::new(|_| None)
    }

    /// The EVM RPC of the node that sequences `sender`'s transactions, when
    /// that is not this one.
    fn owner(&self, _sender: &[u8; 20]) -> Option<String> {
        None
    }

    /// The raw bytes of a transaction not yet in a block.
    fn pending_tx(&self, _hash: &[u8; 32]) -> Option<Vec<u8>> {
        None
    }

    /// What admits transactions and reads the head state's nonces and
    /// balances in place of the chain, if anything does.
    fn admission(&self) -> Option<Arc<dyn Admission>> {
        None
    }

    /// Local validator evidence, when this chain has participation enabled.
    fn reward_relay(&self) -> Option<Arc<dyn RewardRelay>> {
        None
    }

    /// The native contracts calls run with.
    fn natives(&self) -> Arc<dyn Natives + Send> {
        Arc::new(NoNatives)
    }
}

/// A chain shared between whatever extends it and the RPC.
pub struct Rpc<C> {
    chain: RwLock<C>,
    admission: Option<Arc<dyn Admission>>,
    /// Each subscriber clones a handle to the same head JSON.
    heads: broadcast::Sender<Arc<Value>>,
    /// Head blocks for the announcer thread to publish to `heads`.
    announced: SyncSender<Arc<Block>>,
    forward: Option<HttpClient>,
    /// Clients for the owners [`Chain::owner`] names, by URL.
    owners: Arc<Mutex<HashMap<String, Slot>>>,
    simulations: Arc<Semaphore>,
    /// Bound concurrent BUD proof loads/verifications separately from EVM calls.
    #[cfg(feature = "bud-proofs")]
    bud_proofs: Arc<Semaphore>,
    /// Bound queued and running bundle checks separately from EVM calls.
    #[cfg(feature = "sedna")]
    sedna_verifiers: Arc<Semaphore>,
    filters: Filters,
    /// The batches sent through this node.
    #[cfg(feature = "pq")]
    batches: Batches,
    /// The hash of each transaction this node took or sent on, for
    /// `newPendingTransactions` subscribers.
    sent: broadcast::Sender<[u8; 32]>,
    receipts: Mutex<Receipts>,
}

/// How long a node whose EVM RPC could not be reached is left before it is
/// dialled again.
pub(crate) const REDIAL: Duration = Duration::from_secs(1);

/// A client for another node's EVM RPC, or the dial for one.
pub(crate) enum Slot {
    Dialling,
    Ready(Arc<Owner>),
}

/// A client for another node's EVM RPC.
pub(crate) enum Owner {
    Http(HttpClient),
    Ws(WsClient),
}

impl Owner {
    async fn connect(url: &str) -> Result<Self, String> {
        if url.starts_with("ws://") || url.starts_with("wss://") {
            let client = WsClientBuilder::default()
                .request_timeout(FORWARD_TIMEOUT)
                .connection_timeout(FORWARD_TIMEOUT)
                .build(url)
                .await;
            return client.map(Self::Ws).map_err(|e| format!("{url}: {e}"));
        }
        let client = HttpClientBuilder::default()
            .request_timeout(FORWARD_TIMEOUT)
            .build(url)
            .map_err(|e| format!("{url}: {e}"))?;
        // Building an HTTP client opens no connection, so ask for something.
        let probe = client.request::<Value, _>("eth_chainId", ArrayParams::new());
        probe.await.map_err(|e| format!("{url}: {e}"))?;
        Ok(Self::Http(client))
    }

    fn connected(&self) -> bool {
        match self {
            Self::Http(_) => true,
            Self::Ws(client) => client.is_connected(),
        }
    }

    async fn request(&self, method: &str, args: Vec<Value>) -> Result<Value, ClientError> {
        match self {
            Self::Http(client) => request(client, method, args).await,
            Self::Ws(client) => request(client, method, args).await,
        }
    }
}

impl<C: Chain> Rpc<C> {
    pub fn new(chain: C) -> Arc<Self> {
        Self::with(chain, None)
    }

    /// Like [`Rpc::new`], but sends raw transactions to the JSON-RPC server
    /// at `url` instead of to [`Chain::submit`].
    pub fn forwarding(chain: C, url: &str) -> Result<Arc<Self>, String> {
        let client = HttpClientBuilder::default()
            .request_timeout(FORWARD_TIMEOUT)
            .build(url)
            .map_err(|e| format!("{url}: {e}"))?;
        Ok(Self::with(chain, Some(client)))
    }

    fn with(chain: C, forward: Option<HttpClient>) -> Arc<Self> {
        let heads = broadcast::channel(64).0;
        Arc::new(Self {
            admission: chain.admission(),
            chain: RwLock::new(chain),
            announced: announcer(heads.clone()),
            heads,
            forward,
            owners: Arc::default(),
            simulations: Arc::new(Semaphore::new(max_simulations())),
            #[cfg(feature = "bud-proofs")]
            bud_proofs: Arc::new(Semaphore::new(max_simulations().clamp(1, 8))),
            #[cfg(feature = "sedna")]
            sedna_verifiers: Arc::new(Semaphore::new(max_simulations().min(4))),
            filters: Filters::default(),
            #[cfg(feature = "pq")]
            batches: Batches::default(),
            sent: broadcast::channel(4096).0,
            receipts: Mutex::new(Receipts::new(RECEIPTS_MIB << 20)),
        })
    }

    /// Holds the receipts JSON of recent blocks while it takes at most
    /// `max_bytes`, dropping the oldest held first.
    pub fn hold_receipts(&self, max_bytes: usize) {
        let mut receipts = self.receipts();
        receipts.max_bytes = max_bytes;
        receipts.trim();
    }

    pub(crate) fn receipts(&self) -> MutexGuard<'_, Receipts> {
        self.receipts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Shares the chain with other readers.
    pub fn chain(&self) -> RwLockReadGuard<'_, C> {
        self.chain.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the chain from every reader, to extend it.
    pub fn chain_mut(&self) -> RwLockWriteGuard<'_, C> {
        self.chain.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// A client for the owner of `sender`'s shard, if another node owns it
    /// and is connected. As in sei-tendermint, a transaction for an owner not
    /// yet connected stays with this node, and the owner is dialled for the
    /// next.
    pub(crate) fn owner(&self, sender: &[u8; 20]) -> Option<(String, Arc<Owner>)> {
        let url = match &self.admission {
            Some(admission) => admission.owner(sender),
            None => self.chain().owner(sender),
        }?;
        let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
        match owners.get(&url) {
            Some(Slot::Ready(owner)) if owner.connected() => return Some((url, owner.clone())),
            Some(Slot::Dialling) => return None,
            _ => {}
        }
        owners.insert(url.clone(), Slot::Dialling);
        tokio::spawn(dial(self.owners.clone(), url));
        None
    }

    /// Asks the owner of `sender`'s shard, if another node owns it and is
    /// connected. `None` means this node answers: there is no such owner, or
    /// it failed to answer, and is then dropped to be dialled again.
    async fn ask_owner(
        &self,
        sender: &[u8; 20],
        method: &str,
        args: impl FnOnce() -> Vec<Value>,
    ) -> Option<RpcResult> {
        let (url, owner) = self.owner(sender)?;
        match owner.request(method, args()).await {
            Ok(value) => Some(Ok(value)),
            Err(ClientError::Call(error)) => Some(Err(error)),
            Err(e) => {
                eprintln!("owner {url}: {e}");
                let mut owners = self.owners.lock().unwrap_or_else(PoisonError::into_inner);
                if matches!(owners.get(&url), Some(Slot::Ready(o)) if Arc::ptr_eq(o, &owner)) {
                    owners.remove(&url);
                }
                None
            }
        }
    }

    /// Announces the head block to `newHeads` subscribers. Its JSON is built
    /// on a thread of its own, so this waits for neither that nor them.
    /// A head that finds `ANNOUNCED` heads still unpublished is skipped,
    /// as is one a lagging subscriber has no room for.
    pub fn announce(&self) {
        if self.heads.receiver_count() == 0 {
            return;
        }
        let head = {
            let chain = self.chain();
            chain.block(chain.head().number).map(|block| match block {
                BlockRef::Shared(block) => block,
                BlockRef::Borrowed(block) => Arc::new(block.clone()),
            })
        };
        if let Some(head) = head {
            let _ = self.announced.try_send(head);
        }
    }
}

/// Decodes a stored transaction to serve it.
pub(crate) fn served(raw: &[u8]) -> Result<DecodedTx, TxError> {
    decode_with(raw, Path::Rpc, |_| None)
}

/// Serves `rpc` on `addr` and returns the bound address.
pub async fn serve<C: Chain>(
    rpc: Arc<Rpc<C>>,
    addr: SocketAddr,
) -> std::io::Result<(SocketAddr, ServerHandle)> {
    let module = module(rpc.clone()).map_err(std::io::Error::other)?;
    let config = ServerConfig::builder()
        .set_id_provider(RandomStringIdProvider::new(16))
        .max_connections(MAX_CONNECTIONS)
        .max_request_body_size(MAX_REQUEST_BODY)
        .max_response_body_size(u32::MAX)
        .set_batch_request_config(BatchRequestConfig::Limit(MAX_BATCH))
        .build();
    let calls = CALLS.get_or_init(|| Calls::new(module.method_names()));
    let connections = calls::Connections::default();
    let layer = receipts_body::Layer {
        rpc,
        calls,
        connections: connections.clone(),
    };
    let counted = RpcServiceBuilder::new().layer_fn(move |service| Counted {
        service,
        calls,
        connections: connections.clone(),
    });
    let receipts = tower::ServiceBuilder::new().layer(layer);
    let server = Server::builder()
        .set_config(config)
        .set_http_middleware(receipts)
        .set_rpc_middleware(counted)
        .build(addr)
        .await?;
    let addr = server.local_addr()?;
    Ok((addr, server.start(module)))
}

/// What an account with no head state reads as.
pub type Absent = Arc<dyn Fn(Address) -> Option<AccountInfo> + Send + Sync>;

fn module<C: Chain>(rpc: Arc<Rpc<C>>) -> Result<RpcModule<Rpc<C>>, RegisterMethodError> {
    // Resolve the local validator once. No evidence operation takes the chain lock.
    let relay = rpc.chain().reward_relay();
    let mut module = RpcModule::from_arc(rpc);
    if let Some(relay) = relay {
        rewards::register(&mut module, relay)?;
    }
    eth::register(&mut module)?;
    debug::register(&mut module)?;
    #[cfg(feature = "bud-proofs")]
    bud::register(&mut module)?;
    filters::register(&mut module)?;
    subscriptions::register(&mut module)?;
    Ok(module)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "pq")]
    use crate::batches::Sent;
    #[cfg(feature = "pq")]
    use crate::encoding::created_pq_address;
    use crate::encoding::{
        data, gas_price_quote, log_json, quantity, receipt_json, receipts_json, receipts_len,
        stored, transaction_json, Written, RECEIPTS_ENTRY_BYTES,
    };
    use crate::eth::eth_call;
    #[cfg(feature = "pq")]
    use crate::eth::pending_member;
    use crate::filters::pending_filter_args;
    use alloy_primitives::{keccak256, Bytes};
    use axion_engine::{ForkSchedule, Log, NativeCall, NativeOutcome, NativeState, Receipt};
    use axion_evm_tx::decode;
    use jsonrpsee::types::Params;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

    const TEST_NATIVE: Address = Address::new([0x42; 20]);
    const MISSING: Address = Address::new([0x43; 20]);
    const STORED: Address = Address::new([0x44; 20]);

    type Probe = Box<dyn Fn() + Sync + Send>;

    struct TestChain {
        chain_id: u64,
        forks: ForkSchedule,
        state: FlatState,
        number: u64,
        timestamp: u64,
        native: Arc<TestNative>,
        included: Option<Block>,
        relay: Option<Arc<dyn RewardRelay>>,
        #[cfg(feature = "pq")]
        history_error: Option<[u8; 32]>,
    }

    #[derive(Default)]
    struct TestNative(Mutex<Option<Probe>>);

    impl Natives for TestNative {
        fn addresses(&self) -> &[Address] {
            &[TEST_NATIVE]
        }

        fn required_gas(&self, _: Address, _: &[u8]) -> u64 {
            0
        }

        fn run(&self, _: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
            self.0.lock().unwrap().as_ref().unwrap()();
            NativeOutcome::Return(Bytes::from(
                [
                    state.balance(MISSING).to_be_bytes::<32>(),
                    state.balance(STORED).to_be_bytes::<32>(),
                ]
                .concat(),
            ))
        }
    }

    impl Chain for TestChain {
        fn chain_id(&self) -> u64 {
            self.chain_id
        }
        fn forks(&self) -> ForkSchedule {
            self.forks
        }

        fn gas_limit(&self) -> u64 {
            30_000_000
        }

        fn head(&self) -> Head {
            Head {
                number: self.number,
                hash: [0; 32],
                timestamp: self.timestamp,
                time_nanos: self.timestamp.saturating_mul(1_000_000_000),
            }
        }

        fn state(&self) -> &FlatState {
            &self.state
        }

        fn block(&self, _: u64) -> Option<BlockRef<'_>> {
            None
        }

        fn block_by_hash(&self, _: &[u8; 32]) -> Option<BlockRef<'_>> {
            None
        }

        fn transaction(&self, hash: &[u8; 32]) -> Transaction<'_> {
            #[cfg(feature = "pq")]
            if self.history_error == Some(*hash) {
                return Err(HistoryReadError);
            }
            Ok(self.included.as_ref().and_then(|block| {
                let index = block.txs.iter().position(|raw| keccak256(raw).0 == *hash)?;
                Some((BlockRef::Borrowed(block), index))
            }))
        }

        fn submit(&self, _: Vec<u8>) -> Result<[u8; 32], String> {
            Err("test".to_owned())
        }

        fn reward_relay(&self) -> Option<Arc<dyn RewardRelay>> {
            self.relay.clone()
        }

        #[cfg(feature = "sedna")]
        fn submit_sedna(rpc: &Rpc<Self>, raw: Vec<u8>) -> Result<[u8; 32], String> {
            if raw.first() != Some(&0x7e) {
                return Err("wrong wire".into());
            }
            let chain = rpc.chain.try_write().map_err(|_| "chain lock held")?;
            let probe = chain.native.0.lock().unwrap();
            let check = probe.as_ref().ok_or("no Sedna test handler")?;
            check();
            Ok([raw.get(1).copied().unwrap_or(7); 32])
        }

        fn natives(&self) -> Arc<dyn Natives + Send> {
            self.native.clone()
        }

        fn absent(&self) -> Absent {
            let number = self.number;
            Arc::new(move |address| missing_account(address, number))
        }
    }

    fn missing_account(address: Address, number: u64) -> Option<AccountInfo> {
        (address == MISSING).then(|| AccountInfo::from_balance(U256::from(number + 1)))
    }

    #[test]
    fn gas_price_markup_respects_the_transaction_fee_width() {
        let max_cap = U256::from(u128::MAX);
        assert_eq!(gas_price_quote(max_cap), max_cap);
        let wide_fee = max_cap + U256::ONE;
        assert_eq!(
            gas_price_quote(wide_fee),
            wide_fee + wide_fee / U256::from(10)
        );
        assert_eq!(gas_price_quote(U256::MAX), U256::MAX);
    }

    #[test]
    fn pending_filter_arguments_match_seid() {
        for raw in [
            None,
            Some("null"),
            Some("[ ]"),
            Some("[null]"),
            Some("[true]"),
            Some("[false]"),
        ] {
            pending_filter_args(&Params::new(raw)).unwrap();
        }
        for (raw, message) in [
            ("{}", "non-array args"),
            ("[ true ,null]", "too many arguments, want at most 1"),
            (
                "[\"true\",false]",
                "invalid argument 0: json: cannot unmarshal string into Go value of type bool",
            ),
            (
                "[1]",
                "invalid argument 0: json: cannot unmarshal number into Go value of type bool",
            ),
            (
                "[{}]",
                "invalid argument 0: json: cannot unmarshal object into Go value of type bool",
            ),
            (
                "[[]]",
                "invalid argument 0: json: cannot unmarshal array into Go value of type bool",
            ),
        ] {
            let error = pending_filter_args(&Params::new(Some(raw))).unwrap_err();
            assert_eq!(error.code(), -32602, "{raw}");
            assert_eq!(error.message(), message, "{raw}");
            assert!(error.data().is_none(), "{raw}");
        }
    }

    fn test_rpc(state: FlatState) -> Arc<Rpc<TestChain>> {
        Rpc::new(TestChain {
            chain_id: 1,
            forks: ForkSchedule::AMSTERDAM_AT_GENESIS,
            state,
            number: 0,
            timestamp: 0,
            native: Arc::default(),
            included: None,
            relay: None,
            #[cfg(feature = "pq")]
            history_error: None,
        })
    }

    #[cfg(feature = "sedna")]
    #[tokio::test]
    async fn sedna_batch_preserves_positions_on_individual_failures() {
        let rpc = test_rpc(FlatState::new());
        let runtime = std::thread::current().id();
        *rpc.chain().native.0.lock().unwrap() = Some(Box::new(move || {
            assert_ne!(runtime, std::thread::current().id());
        }));
        let api = module(rpc).unwrap();
        let big = "00".repeat(MAX_RAW_TX + 1);
        let answers: Vec<(Option<String>, Option<String>)> = api
            .call(
                "sedna_sendBundles",
                [["0x7e02", "0xzz", "0x7d", &big, "0x7e01", "0x7e02"]],
            )
            .await
            .unwrap();
        assert_eq!(answers.len(), 6);
        assert_eq!(answers[0], (Some(format!("0x{}", "02".repeat(32))), None));
        assert_eq!(answers[5], answers[0]);
        assert_eq!(answers[4], (Some(format!("0x{}", "01".repeat(32))), None));
        assert_eq!(answers[2], (None, Some("wrong wire".into())));
        assert!(answers[1..4]
            .iter()
            .all(|(id, msg)| id.is_none() && msg.is_some()));
        let full: Vec<Value> = api
            .call("sedna_sendBundles", [vec!["0x7e"; 64]])
            .await
            .unwrap();
        assert_eq!(full, vec![json!([data(&[7; 32]), null]); 64]);
    }

    #[cfg(feature = "sedna")]
    #[tokio::test]
    async fn sedna_batch_accepts_json_escapes_and_keeps_hex_errors_positional() {
        let rpc = test_rpc(FlatState::new());
        *rpc.chain().native.0.lock().unwrap() = Some(Box::new(|| {}));
        let api = module(rpc).unwrap();
        // Raw JSON keeps escapes intact until they reach the batch parser.
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"sedna_sendBundles","params":[["0x7e02","0x7\u006502","0x\u007a\u007a","0\u00787e01"]]}"#;
        let (reply, _) = api.raw_json_request(request, 1).await.unwrap();
        let reply: Value = serde_json::from_str(reply.get()).unwrap();
        let answers = &reply["result"];
        assert_eq!(answers[0], json!([data(&[2; 32]), null]));
        assert_eq!(answers[1], answers[0]);
        assert!(answers[2][0].is_null());
        assert!(answers[2][1]
            .as_str()
            .unwrap()
            .contains("invalid bundle hex"));
        assert_eq!(answers[3], json!([data(&[1; 32]), null]));
    }

    #[cfg(feature = "sedna")]
    #[tokio::test]
    async fn sedna_batch_rejects_bad_shape_or_excess_total_before_submission() {
        use jsonrpsee::core::server::MethodsError;
        let rpc = test_rpc(FlatState::new());
        *rpc.chain().native.0.lock().unwrap() = Some(Box::new(|| panic!("unexpected admission")));
        let api = module(rpc).unwrap();
        let big = "7e".repeat(MAX_RAW_TX);
        for args in [
            vec![],
            vec![json!([])],
            vec![json!("0x7e")],
            vec![json!(["0x7e"]), json!(["0x7e"])],
            vec![json!(["0x7e", null])],
            vec![json!(vec!["0x7e"; 65])],
            vec![json!(vec![big; 9])],
        ] {
            let result: Result<Value, _> = api.call("sedna_sendBundles", args).await;
            let MethodsError::JsonRpc(error) = result.unwrap_err() else {
                panic!("expected invalid parameters");
            };
            assert_eq!(error.code(), -32602);
        }
    }

    #[cfg(feature = "sedna")]
    #[tokio::test]
    async fn sedna_submission_is_bounded_and_runs_unlocked_off_the_runtime() {
        let rpc = test_rpc(FlatState::new());
        let runtime = std::thread::current().id();
        *rpc.chain().native.0.lock().unwrap() = Some(Box::new(move || {
            assert_ne!(runtime, std::thread::current().id());
        }));
        let api = module(rpc.clone()).unwrap();
        let slots = rpc.sedna_verifiers.available_permits();
        let held = rpc.sedna_verifiers.try_acquire_many(slots as u32).unwrap();
        let busy: Result<Value, _> = api.call("sedna_sendBundle", ["0x7e"]).await;
        assert!(busy.is_err());
        let batch: Result<Value, _> = api.call("sedna_sendBundles", [["0x7e"]]).await;
        assert!(batch.is_err());
        drop(held);
        let accepted: Value = api.call("sedna_sendBundle", ["0x7e"]).await.unwrap();
        assert_eq!(accepted, data(&[7; 32]));
        assert_eq!(rpc.sedna_verifiers.available_permits(), slots);
    }

    #[tokio::test]
    async fn reward_relay_is_local_bounded_and_off_the_chain_lock() {
        use jsonrpsee::core::server::MethodsError;

        struct Relay(std::sync::Weak<Rpc<TestChain>>);

        impl RewardRelay for Relay {
            fn max_record_bytes(&self) -> usize {
                2
            }

            fn get(&self, road: u64) -> std::io::Result<Vec<Vec<u8>>> {
                assert!(self.0.upgrade().unwrap().chain.try_write().is_ok());
                assert_eq!(road, 10);
                Ok(vec![vec![0, 0xab], vec![0xff]])
            }

            fn submit(&self, bytes: Vec<u8>) -> std::io::Result<()> {
                assert!(self.0.upgrade().unwrap().chain.try_write().is_ok());
                match bytes.as_slice() {
                    [0, 0xab] => Ok(()),
                    [0xff] => Err(std::io::Error::other("proof refused")),
                    _ => panic!("unexpected submission"),
                }
            }
        }

        const GET: &str = "sei_getRewardEvidence";
        const SUBMIT: &str = "sei_submitRewardEvidence";
        let mut rpc = test_rpc(FlatState::new());
        let disabled = module(rpc.clone()).unwrap();
        assert!(!disabled.method_names().any(|m| m == GET || m == SUBMIT));
        drop(disabled);
        // The forwarding client must never receive a proof.
        Arc::get_mut(&mut rpc).unwrap().forward = Some(
            HttpClientBuilder::default()
                .build("http://127.0.0.1:1")
                .unwrap(),
        );
        rpc.chain_mut().relay = Some(Arc::new(Relay(Arc::downgrade(&rpc))));
        let api = module(rpc).unwrap();
        let records: Vec<String> = api.call(GET, ["0xa"]).await.unwrap();
        assert_eq!(records, ["0x00ab", "0xff"]);
        let accepted: bool = api.call(SUBMIT, [&records[0]]).await.unwrap();
        assert!(accepted);
        for (method, args) in [
            (GET, vec!["0x0a"]),
            (GET, vec!["0x10000000000000000"]),
            (GET, vec!["0x+1"]),
            (GET, vec!["latest"]),
            (SUBMIT, vec!["00ab"]),
            (SUBMIT, vec!["0x"]),
            (SUBMIT, vec!["0x0"]),
            (SUBMIT, vec!["0xgg"]),
            (SUBMIT, vec!["0x0000ab"]),
            (SUBMIT, vec!["0x00ab", "0xff"]),
        ] {
            let result: Result<Value, _> = api.call(method, args).await;
            let Err(MethodsError::JsonRpc(error)) = result else {
                panic!("expected invalid parameters");
            };
            assert_eq!(error.code(), -32602);
        }
        let refused: Result<Value, _> = api.call(SUBMIT, [&records[1]]).await;
        let Err(MethodsError::JsonRpc(error)) = refused else {
            panic!("expected admission failure");
        };
        assert_eq!(error.message(), "proof refused");
    }

    #[tokio::test]
    async fn local_requests_skip_owner_arguments() {
        let rpc = test_rpc(FlatState::new());
        let answer = rpc
            .ask_owner(&[0; 20], "eth_sendRawTransaction", || {
                panic!("built forwarding arguments for a local request")
            })
            .await;
        assert!(answer.is_none());
    }

    #[tokio::test]
    async fn raw_submission_keeps_local_and_forwarded_decode_errors_distinct() {
        use jsonrpsee::core::server::MethodsError;

        let local = test_rpc(FlatState::new());
        let mut forward = test_rpc(FlatState::new());
        Arc::get_mut(&mut forward).unwrap().forward = Some(
            HttpClientBuilder::default()
                .build("http://127.0.0.1:1")
                .unwrap(),
        );
        let decode_error = decode(&[]).unwrap_err().to_string();
        for (rpc, code, message) in [(local, -32000, "test"), (forward, -32602, &decode_error)] {
            let result: Result<Value, _> = module(rpc)
                .unwrap()
                .call("eth_sendRawTransaction", ["0x"])
                .await;
            let MethodsError::JsonRpc(error) = result.unwrap_err() else {
                panic!("expected a JSON-RPC error");
            };
            assert_eq!(error.code(), code);
            assert_eq!(error.message(), message);
        }
    }

    #[test]
    fn pq_methods_follow_the_build() {
        let api = module(test_rpc(FlatState::new())).unwrap();
        for name in [
            "sei_getPQParameters",
            "sei_getPQBinding",
            "sei_getPQAuthorizationMode",
            "sei_sendRawTransactionBatch",
            "sei_getBatchByHash",
        ] {
            assert_eq!(
                api.method_names().any(|method| method == name),
                cfg!(feature = "pq"),
                "{name}"
            );
        }
    }

    #[cfg(not(feature = "pq"))]
    #[tokio::test]
    async fn classical_rpc_rejects_sip5_before_submission() {
        let api = module(test_rpc(FlatState::new())).unwrap();
        for ty in 0x70..=0x76 {
            let result: Result<Value, _> = api
                .call("eth_sendRawTransaction", [format!("0x{ty:02x}")])
                .await;
            assert!(result.unwrap_err().to_string().contains("--features pq"));
        }
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn local_batches_reuse_the_rpc_decoding() {
        use axion_pq_auth::tx::{encode_batch, sign_batch, Fees, PqAuthTx};
        use axion_pq_auth::{lengths, MAX_BATCH, ML_DSA_65};

        struct Local;
        impl Admission for Local {
            fn refusal(&self) -> Option<&'static str> {
                None
            }

            fn owner(&self, sender: &[u8; 20]) -> Option<String> {
                assert_eq!(*sender, [7; 20]);
                None
            }

            fn submit(&self, _: Vec<u8>, _: Instant) -> Result<[u8; 32], String> {
                panic!("batch sent for a second decode")
            }

            fn submit_signed(&self, _: Signed, _: Instant) -> Result<[u8; 32], String> {
                panic!("batch submitted as a single transaction")
            }

            fn submit_batch(&self, batch: DecodedBatch, _: Instant) -> Result<[u8; 32], String> {
                let (raws, txs) = batch.into_parts();
                assert_eq!(txs.len(), usize::from(MAX_BATCH));
                assert_eq!(raws.len(), txs.len());
                for (i, (raw, tx)) in raws.iter().zip(&txs).enumerate() {
                    assert_eq!(tx.hash, keccak256(raw).0);
                    assert_eq!(tx.nonce(), i as u64);
                }
                Ok(txs[0].hash)
            }

            fn nonce(&self, _: &[u8; 20]) -> Result<u64, StateReadError> {
                unreachable!()
            }

            fn pending_nonce(&self, _: &[u8; 20]) -> Result<u64, StateReadError> {
                unreachable!()
            }

            fn balance(&self, _: Address) -> Result<U256, StateReadError> {
                unreachable!()
            }
        }

        let mut txs: Vec<_> = (0..u64::from(MAX_BATCH))
            .map(|nonce| PqAuthTx {
                fees: Fees {
                    chain_id: 1,
                    nonce,
                    max_priority_fee_per_gas: 1,
                    max_fee_per_gas: 1,
                    gas_limit: 100_000,
                },
                to: alloy_primitives::TxKind::Call(Address::ZERO),
                value: U256::ZERO,
                data: Default::default(),
                access_list: Default::default(),
                authorization_list: Vec::new(),
                sender: Address::repeat_byte(7),
                alg_id: ML_DSA_65,
                batch: None,
                relay: None,
                hash_id: axion_pq_auth::tx::KECCAK_256,
                leaves: Default::default(),
                classical_signature: Default::default(),
                pq_signature: Default::default(),
            })
            .collect();
        let size = lengths(ML_DSA_65).unwrap().1;
        assert!(sign_batch(&mut txs, |_| vec![0; size]));
        let raws: Vec<_> = txs.iter().map(PqAuthTx::encode).collect();
        let hashes: Vec<_> = raws.iter().map(|raw| data(&keccak256(raw).0)).collect();
        let mut rpc = test_rpc(FlatState::new());
        Arc::get_mut(&mut rpc).unwrap().admission = Some(Arc::new(Local));
        let api = module(rpc.clone()).unwrap();
        let method = "sei_sendRawTransactionBatch";
        let short = data(&encode_batch(&raws[1..]));
        let rejected: Result<Value, _> = api.call(method, [short]).await;
        assert!(rejected.is_err());
        assert!(rpc.batches.of(&keccak256(&raws[1]).0).is_none());
        let raw = data(&encode_batch(&raws));
        let all: Vec<Value> = api.call(method, [raw.clone()]).await.unwrap();
        assert_eq!(all, hashes);
        let first: Value = api.call("eth_sendRawTransaction", [raw]).await.unwrap();
        assert_eq!(first, hashes[0]);
        for (i, raw) in raws.iter().enumerate() {
            let (sent, at) = rpc.batches.of(&keccak256(raw).0).unwrap();
            assert_eq!(at, i);
            assert_eq!(&sent.raws[at], raw);
        }
    }

    #[cfg(feature = "pq")]
    fn batch_rpc(
        raws: &[Vec<u8>],
        included: &[Vec<u8>],
        used: bool,
        expired: bool,
    ) -> Arc<Rpc<TestChain>> {
        let sender = [1; 20];
        let mut state = FlatState::new();
        if used {
            state
                .apply(
                    1,
                    &[axion_state_layout::flat::Write {
                        key: axion_state_layout::nonce_key(&sender).to_vec(),
                        value: Some(1u64.to_be_bytes().to_vec()),
                    }],
                )
                .unwrap();
        }
        let rpc = test_rpc(state);
        rpc.chain_mut().included = Some(Block {
            number: 1,
            hash: [1; 32],
            parent_hash: [0; 32],
            timestamp: 0,
            time_nanos: 0,
            mix_hash: [0; 32],
            gas_limit: 30_000_000,
            gas_used: 0,
            state_root: [0; 32],
            base_fees: Vec::new(),
            txs: included.to_vec(),
            receipts: Vec::new(),
        });
        let mut at = Instant::now();
        if expired {
            at -= batches::BATCH_TTL + Duration::from_secs(1);
        }
        rpc.batches.remember(Arc::new(Sent {
            raws: raws.to_vec(),
            hashes: raws.iter().map(|raw| keccak256(raw).0).collect(),
            sender,
            first_nonce: 0,
            at,
        }));
        rpc
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn batch_lookups_with_an_unreadable_sibling() {
        use jsonrpsee::core::server::MethodsError;

        let raws = [vec![1], vec![2], vec![3]];
        let args = [data(&keccak256(&raws[0]).0)];
        let expected = crate::encoding::history_failed(HistoryReadError);
        // The queried member always misses. Exercise both orders of the
        // unreadable and mined siblings, then a spent nonce alone.
        let none: &[Vec<u8>] = &[];
        for (failed, included, used) in [
            (1, none, false),
            (1, &raws[2..], false),
            (2, &raws[1..2], false),
            (1, none, true),
        ] {
            let rpc = batch_rpc(&raws, included, used, false);
            rpc.chain_mut().history_error = Some(keccak256(&raws[failed]).0);
            let api = module(rpc).unwrap();
            // Batch status needs every block number, even for a spent batch.
            let spent = used || !included.is_empty();
            for (method, expect_null) in [
                ("sei_getBatchByHash", false),
                ("eth_getTransactionByHash", spent),
                ("eth_getRawTransactionByHash", spent),
            ] {
                let result: Result<Value, _> = api.call(method, args.clone()).await;
                if expect_null {
                    assert_eq!(result.unwrap(), Value::Null, "{method}, failed={failed}");
                    continue;
                }
                let MethodsError::JsonRpc(error) = result.unwrap_err() else {
                    panic!("{method}: expected a JSON-RPC error");
                };
                assert_eq!(error.code(), expected.code(), "{method}");
                assert_eq!(error.message(), expected.message(), "{method}");
            }
        }
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn pending_lookup_and_batch_status_agree() {
        let raws = [vec![1], vec![2]];
        let args = [data(&keccak256(&raws[1]).0)];
        for (expired, used, held, expected) in [
            (false, false, 0, ["pending", "pending"]),
            (true, false, 0, ["dropped", "dropped"]),
            (false, true, 0, ["replaced", "replaced"]),
            (false, false, 1, ["included", "replaced"]),
            (true, true, 2, ["included", "included"]),
            (false, true, 2, ["included", "included"]),
        ] {
            let rpc = batch_rpc(&raws, &raws[..held], used, expired);
            let module = module(rpc.clone()).unwrap();
            let batch: Value = module
                .call("sei_getBatchByHash", args.clone())
                .await
                .unwrap();
            for (i, status) in expected.iter().enumerate() {
                assert_eq!(batch["transactions"][i]["status"], *status);
            }
            assert_eq!(
                pending_member(&rpc, &args).await.unwrap(),
                (expected[1] == "pending").then(|| raws[1].clone())
            );
        }
    }

    /// Runs a call whose every run moves the head and writes `STORED`, from
    /// `state`, and returns its output and whether a run found the chain lock
    /// held.
    fn retried_call(state: FlatState) -> (Value, bool) {
        let rpc = test_rpc(state);
        let native = rpc.chain().native.clone();
        let locked = Arc::new(AtomicBool::new(false));
        let (shared, seen) = (Arc::downgrade(&rpc), locked.clone());
        *native.0.lock().unwrap() = Some(Box::new(move || {
            let rpc = shared.upgrade().unwrap();
            let Ok(mut chain) = rpc.chain.try_write() else {
                seen.store(true, Relaxed);
                return;
            };
            chain.number += 1;
            let height = chain.number;
            chain
                .state
                .apply(
                    height,
                    &[axion_state_layout::flat::Write {
                        key: axion_state_layout::balance_key(&STORED.into_array()).to_vec(),
                        value: Some(U256::from(height).to_be_bytes::<32>().to_vec()),
                    }],
                )
                .unwrap();
        }));
        let output = eth_call(&rpc, &[json!({"to": format!("{TEST_NATIVE:#x}")})]).unwrap();
        (output, locked.load(Relaxed))
    }

    fn balances(missing: u64, stored: u64) -> Value {
        let words = [U256::from(missing), U256::from(stored)];
        data(&words.map(|w| w.to_be_bytes::<32>()).concat())
    }

    #[test]
    fn a_retry_over_a_base_runs_from_a_copy_off_the_chain_lock() {
        let mut state = FlatState::default();
        state.freeze();
        // The retry reads the state as the first run left it, while its own
        // run moves the head on to 2 and writes `STORED` again.
        assert_eq!(retried_call(state), (balances(2, 1), false));
    }

    #[test]
    fn a_retry_without_a_base_runs_under_the_chain_lock() {
        assert_eq!(retried_call(FlatState::default()), (balances(2, 1), true));
    }

    #[test]
    fn receipts_are_written_once_and_the_oldest_dropped_past_the_limit() {
        let json = |n: usize| Written("x".repeat(n).into());
        let entry = RECEIPTS_ENTRY_BYTES;
        let mut held = Receipts::new(2 * entry + 10);
        let first = held.cell([1; 32]);
        assert!(Arc::ptr_eq(&first, &held.cell([1; 32])));
        first.set(json(6)).ok().unwrap();
        held.written([1; 32], &first);
        assert_eq!(held.bytes, entry + 6);
        let second = held.cell([2; 32]);
        let unwritten = held.cell([3; 32]);
        second.set(json(6)).ok().unwrap();
        held.written([2; 32], &second);
        assert_eq!((held.bytes, held.order.len()), (2 * entry + 6, 2));
        assert!(!held.held.contains_key(&[1; 32]));
        let huge = held.cell([4; 32]);
        assert!(held.held.contains_key(&[3; 32]) && !held.held.contains_key(&[2; 32]));
        huge.set(json(3 * entry)).ok().unwrap();
        held.written([4; 32], &huge);
        assert_eq!((held.bytes, held.order.len()), (4 * entry, 1));
        // Dropped before it was counted, so it is not counted at all.
        unwritten.set(json(6)).ok().unwrap();
        held.written([3; 32], &unwritten);
        assert_eq!((held.bytes, held.order.len()), (4 * entry, 1));
        // However small their JSON, blocks held are bounded by the limit.
        for n in 5..1000u16 {
            let mut hash = [0; 32];
            hash[..2].copy_from_slice(&n.to_be_bytes());
            let cell = held.cell(hash);
            cell.set(json(2)).ok().unwrap();
            held.written(hash, &cell);
        }
        assert_eq!(held.order.len(), 2);
        assert!(held.bytes <= held.max_bytes);
    }

    #[test]
    fn the_simulation_limit_falls_back_to_one_per_cpu() {
        let cores = simulations(None, None);
        assert!(cores > 0);
        assert_eq!(simulations(Some("8"), Some("3")), 8);
        assert_eq!(simulations(None, Some("3")), 3);
        for bad in ["0", "-1", "eight", "8 ", ""] {
            assert_eq!(simulations(Some(bad), None), cores, "{bad:?}");
            assert_eq!(simulations(Some(bad), Some("3")), 3, "{bad:?}");
            assert_eq!(simulations(None, Some(bad)), cores, "{bad:?}");
        }
        let huge = usize::MAX.to_string();
        assert_eq!(simulations(Some(&huge), None), Semaphore::MAX_PERMITS);
    }

    #[test]
    fn writes_receipts_as_values_would() {
        // The JSON `eth_getBlockReceipts` answered with before it was written
        // directly.
        fn valued(block: &Block, index: usize) -> Value {
            let receipt = &block.receipts[index];
            let first_log = block.receipts[..index]
                .iter()
                .map(|r| r.logs.len())
                .sum::<usize>();
            let to = stored(block, index).ok().and_then(|tx| tx.to());
            let receipt_json = json!({
                "transactionHash": data(&receipt.tx_hash),
                "transactionIndex": quantity(index),
                "blockHash": data(&block.hash),
                "blockNumber": quantity(block.number),
                "from": data(&receipt.sender),
                "to": to.map_or(Value::Null, |to| data(&to)),
                "type": quantity(receipt.tx_type),
                "status": quantity(u8::from(receipt.status)),
                "gasUsed": quantity(receipt.gas_used),
                "cumulativeGasUsed": quantity(receipt.cumulative_gas_used),
                "effectiveGasPrice": quantity(receipt.effective_gas_price),
                "contractAddress": receipt.contract_address.map_or(Value::Null, |a| data(&a)),
                "logs": receipt.logs.iter().enumerate()
                    .map(|(offset, log)| log_json(block, index, first_log + offset, log))
                    .collect::<Vec<_>>(),
                "logsBloom": data(&receipt.bloom),
            });
            #[cfg(feature = "pq")]
            let mut receipt_json = receipt_json;
            #[cfg(feature = "pq")]
            if let Some(created) = created_pq_address(receipt) {
                receipt_json["createdPQAddress"] = data(created);
            }
            receipt_json
        }
        let mut raw = vec![0xdf, 0x80, 0x01, 0x82, 0x52, 0x08, 0x94];
        raw.extend([0x11; 20]);
        raw.extend([0x80, 0x80, 0x25, 0x01, 0x01]);
        let log = |n: u8, topics: usize| Log {
            address: [n; 20],
            topics: vec![[n; 32]; topics],
            data: vec![n; 100 * usize::from(n)],
        };
        let receipt = |logs, contract_address, tx_hash| Receipt {
            tx_type: 2,
            status: true,
            gas_used: 50_000,
            cumulative_gas_used: 100_000,
            effective_gas_price: U256::MAX,
            logs,
            bloom: [0xab; 256],
            tx_hash,
            tx_index: 0,
            sender: [0x22; 20],
            to: None,
            contract_address,
        };
        let hash = decode(&raw).unwrap().hash;
        let mut failed = receipt(Vec::new(), None, [0; 32]);
        failed.status = false;
        let block = Block {
            number: 0x1234,
            hash: [1; 32],
            parent_hash: [0; 32],
            timestamp: 0,
            time_nanos: 0,
            mix_hash: [0; 32],
            gas_limit: 30_000_000,
            gas_used: 21_000,
            state_root: [0; 32],
            base_fees: Vec::new(),
            txs: vec![raw.clone(), raw.clone(), raw],
            receipts: vec![
                receipt(vec![log(1, 0)], None, hash),
                receipt(vec![log(2, 4), log(3, 1)], Some([0x33; 20]), [7; 32]),
                failed,
            ],
        };
        let values: Vec<_> = (0..3).map(|index| valued(&block, index)).collect();
        let written = serde_json::to_string(&receipts_json(&block)).unwrap();
        assert_eq!(written, serde_json::to_string(&values).unwrap());
        assert!(written.len() <= receipts_len(&block));
        for (index, value) in values.iter().enumerate() {
            assert_eq!(&receipt_json(&block, index), value);
        }
        assert_eq!(values[0]["to"], json!(format!("0x{}", "11".repeat(20))));
        assert_eq!(
            values[0]["effectiveGasPrice"],
            json!(format!("0x{}", "ff".repeat(32)))
        );
        assert_eq!(values[1]["logs"][1]["logIndex"], json!("0x2"));
    }

    fn transfer_block() -> Block {
        // A legacy transfer to 0x11.., whose signature (r = s = 1) does not
        // recover to the receipt's sender.
        let mut raw = vec![0xdf, 0x80, 0x01, 0x82, 0x52, 0x08, 0x94];
        raw.extend([0x11; 20]);
        raw.extend([0x80, 0x80, 0x25, 0x01, 0x01]);
        let receipt = Receipt {
            tx_type: 0,
            status: true,
            gas_used: 21_000,
            cumulative_gas_used: 21_000,
            effective_gas_price: U256::ONE,
            logs: Vec::new(),
            bloom: [0; 256],
            tx_hash: decode(&raw).unwrap().hash,
            tx_index: 0,
            sender: [0x22; 20],
            to: Some([0x11; 20]),
            contract_address: None,
        };
        Block {
            number: 1,
            hash: [1; 32],
            parent_hash: [0; 32],
            timestamp: 0,
            time_nanos: 0,
            mix_hash: [0; 32],
            gas_limit: 30_000_000,
            gas_used: 21_000,
            state_root: [0; 32],
            base_fees: Vec::new(),
            txs: vec![raw],
            receipts: vec![receipt],
        }
    }

    #[test]
    fn head_subscribers_share_the_same_json() {
        let block = Arc::new(transfer_block());
        let expected = encoding::block_json(&block, false);
        let (heads, mut first) = broadcast::channel(1);
        let mut second = heads.subscribe();
        announcer(heads).send(block).unwrap();

        let first = first.blocking_recv().unwrap();
        let second = second.blocking_recv().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(*first, expected);
    }

    #[tokio::test]
    async fn encoding_shared_receipts_releases_the_chain() {
        let rpc = test_rpc(FlatState::new());
        let block = Arc::new(transfer_block());
        let expected = receipt_json(&block, 0);
        let result = eth::found(
            rpc.clone(),
            move |_| Ok(Some(Lookup::Held(BlockRef::Shared(block), 0))),
            move |block, index| {
                assert!(rpc.chain.try_write().is_ok());
                receipt_json(block, index)
            },
        )
        .await
        .unwrap();
        assert_eq!(result, expected);
    }

    #[test]
    fn serves_the_sender_its_receipt_records() {
        let mut block = transfer_block();
        let sender = Value::String(format!("0x{}", "22".repeat(20)));
        let to = Value::String(format!("0x{}", "11".repeat(20)));
        assert_eq!(
            encoding::block_json(&block, false)["transactions"],
            json!([data(&block.receipts[0].tx_hash)])
        );
        assert_eq!(
            encoding::block_json(&block, true)["transactions"],
            json!([transaction_json(&block, 0)])
        );
        assert_eq!(transaction_json(&block, 0)["from"], sender);
        assert_eq!(transaction_json(&block, 0)["to"], to);
        assert_eq!(receipt_json(&block, 0)["to"], to);

        block.receipts[0].tx_hash = [0; 32];
        assert_ne!(transaction_json(&block, 0)["from"], sender);

        block.txs.clear();
        block.receipts.clear();
        block.gas_used = 0;
        for full in [false, true] {
            let empty = encoding::block_json(&block, full);
            assert_eq!(empty["transactions"], json!([]));
        }
    }

    #[tokio::test]
    async fn rpc_call_and_estimate_use_fork_schedule() {
        let clz_addr = [0xf1; 20];
        // PUSH1 1, CLZ (0x1e), PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let clz_code = vec![
            0x60, 0x01, 0x1e, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ];
        let mut state = FlatState::new();
        state
            .apply(
                0,
                &[
                    axion_state_layout::flat::Write {
                        key: axion_state_layout::code_key(&clz_addr).to_vec(),
                        value: Some(clz_code.clone()),
                    },
                    axion_state_layout::flat::Write {
                        key: axion_state_layout::code_hash_key(&clz_addr).to_vec(),
                        value: Some(alloy_primitives::keccak256(&clz_code).to_vec()),
                    },
                ],
            )
            .unwrap();

        let make = |forks: ForkSchedule, timestamp: u64| {
            Rpc::new(TestChain {
                chain_id: 1,
                forks,
                state: state.clone(),
                number: 1,
                timestamp,
                native: Arc::default(),
                included: None,
                relay: None,
                #[cfg(feature = "pq")]
                history_error: None,
            })
        };

        let staged = ForkSchedule {
            osaka_time: Some(1_000),
            sei_amsterdam_time: Some(2_000),
        };
        let to = format!("0x{}", hex::encode(clz_addr));

        let pre = make(staged, 999);
        let pre_res: Result<Value, _> = module(pre)
            .unwrap()
            .call("eth_call", (json!({"to": to}), "latest"))
            .await;
        assert!(pre_res.is_err(), "CLZ must fail before osaka_time");

        let post = make(staged, 1_000);
        let post_res: Value = module(post)
            .unwrap()
            .call("eth_call", (json!({"to": to}), "latest"))
            .await
            .expect("CLZ must succeed at osaka_time");
        assert_eq!(
            post_res,
            json!(format!("0x{:064x}", 255u64)),
            "CLZ(1) == 255 at osaka_time"
        );

        let est_pre: Result<Value, _> = module(make(staged, 999))
            .unwrap()
            .call("eth_estimateGas", (json!({"to": to}), "latest"))
            .await;
        assert!(
            est_pre.is_err(),
            "estimateGas on CLZ must fail before osaka_time"
        );

        let est_post: Value = module(make(staged, 1_000))
            .unwrap()
            .call("eth_estimateGas", (json!({"to": to}), "latest"))
            .await
            .expect("estimateGas on CLZ must succeed at osaka_time");
        assert!(est_post.is_string());

        // Pre-Osaka (unscheduled) call gas cap is 10M; scheduled Osaka raises it to 16,777,216.
        assert_eq!(ForkSchedule::PRAGUE.call_gas_cap(), 10_000_000);
        assert_eq!(staged.call_gas_cap(), 16_777_216);
    }
}
