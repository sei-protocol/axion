//! Ethereum JSON-RPC over HTTP and WebSocket for any [`Chain`].
//!
//! State queries only see the head block: there is no historical state.

#[cfg(feature = "pq")]
mod batches;
mod calls;
mod filters;
mod receipts_body;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::time::{Duration, Instant};

use alloy_primitives::{b256, keccak256, Address, Bytes, TxKind, B256, U256};
use jsonrpsee::core::client::{ClientT, Error as ClientError};
use jsonrpsee::core::params::ArrayParams;
use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::server::middleware::rpc::RpcServiceBuilder;
use jsonrpsee::server::{
    BatchRequestConfig, RandomStringIdProvider, RpcModule, Server, ServerConfig, ServerHandle,
};
use jsonrpsee::types::{error::INTERNAL_ERROR_CODE, ErrorObjectOwned, Params};
use jsonrpsee::ws_client::{WsClient, WsClientBuilder};
use revm::context::result::ExecutionResult;
use revm::context::transaction::{AccessList, AccessListItem};
use revm::context::TxEnv;
use revm::state::{AccountInfo, Bytecode};
use serde_json::{json, value::RawValue, Value};
use seth_engine::{tx_gas_cap, EngineError, Env, Natives, NoNatives, PreState, StateReadError};
use seth_evm_tx::{decode, decode_with, DecodedTx, Path, Signed, TxError};
use seth_executor::{ChainSpec, FlatState, Receipt};
#[cfg(feature = "pq")]
use seth_sip5::mode::Mode;
#[cfg(feature = "pq")]
use seth_sip5::state::{Binding, Params as PqParams};
#[cfg(feature = "pq")]
use seth_sip5::{CREATE_PQ_ACCOUNT_TX_TYPE, REGISTRY};

#[cfg(feature = "pq")]
use batches::{Batches, Sent};
use calls::Counted;
pub use calls::{Calls, Count, CALLS};
use filters::{Filters, MAX_BLOCK_FILTER_HASHES, MAX_POLL_BLOCKS};
pub use filters::{FILTER_TIMEOUT, MAX_FILTERS};
use tokio::sync::{broadcast, oneshot, Semaphore};

/// The gas price the node quotes. Blocks have no base fee, so this only sets tips.
pub const GAS_PRICE: u64 = 1_000_000_000;
/// The most `eth_call` and `eth_estimateGas` requests that run at once:
/// `SETH_MAX_SIMULATIONS` when set, otherwise one per CPU in `SETH_CPUS`, or
/// per core.
pub fn max_simulations() -> usize {
    let var = |name| std::env::var(name).ok();
    simulations(
        var("SETH_MAX_SIMULATIONS").as_deref(),
        var("SETH_CPUS").as_deref(),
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
const UNLOCKED_RUNS: usize = 1;
/// The most rows a state may hold over its base for a simulation to run
/// from a copy of it, off the chain lock, once a run off the lock failed.
const SNAPSHOT_ROWS: usize = 16_384;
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

const EMPTY_ROOT: B256 = b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
const EMPTY_UNCLES: B256 =
    b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

type RpcResult = Result<Value, ErrorObjectOwned>;
type Method = fn(&dyn Chain, &[Value]) -> RpcResult;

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
    fn chain(&self) -> &ChainSpec;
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

    /// The native contracts calls run with.
    fn natives(&self) -> Arc<dyn Natives + Send> {
        Arc::new(NoNatives)
    }
}

/// A chain shared between whatever extends it and the RPC.
pub struct Rpc<C> {
    chain: RwLock<C>,
    admission: Option<Arc<dyn Admission>>,
    heads: broadcast::Sender<Value>,
    /// Head blocks for the announcer thread to publish to `heads`.
    announced: SyncSender<Arc<Block>>,
    forward: Option<HttpClient>,
    /// Clients for the owners [`Chain::owner`] names, by URL.
    owners: Arc<Mutex<HashMap<String, Slot>>>,
    simulations: Arc<Semaphore>,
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
const REDIAL: Duration = Duration::from_secs(1);

/// A client for another node's EVM RPC, or the dial for one.
enum Slot {
    Dialling,
    Ready(Arc<Owner>),
}

/// A client for another node's EVM RPC.
enum Owner {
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

    fn receipts(&self) -> MutexGuard<'_, Receipts> {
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
    fn owner(&self, sender: &[u8; 20]) -> Option<(String, Arc<Owner>)> {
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
        args: Vec<Value>,
    ) -> Option<RpcResult> {
        let (url, owner) = self.owner(sender)?;
        match owner.request(method, args).await {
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
    /// A head that finds [`ANNOUNCED`] heads still unpublished is skipped,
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

/// The most head blocks waiting for the announcer thread.
const ANNOUNCED: usize = 4;

/// Starts the thread that publishes announced heads to `heads`, in order,
/// until the [`Rpc`] holding the returned sender is dropped.
fn announcer(heads: broadcast::Sender<Value>) -> SyncSender<Arc<Block>> {
    let (announced, blocks) = sync_channel::<Arc<Block>>(ANNOUNCED);
    std::thread::Builder::new()
        .name("seth-announcer".into())
        .spawn(move || {
            for block in blocks {
                if heads.receiver_count() > 0 {
                    let _ = heads.send(block_json(&block, false));
                }
            }
        })
        .expect("spawn the announcer thread");
    announced
}

/// Decodes a stored transaction to serve it.
fn served(raw: &[u8]) -> Result<DecodedTx, TxError> {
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

/// Sends `raw` on if it decodes, passing back the server's answer and errors.
async fn forward(client: &HttpClient, raw: &[u8]) -> RpcResult {
    decode(raw).map_err(|e| invalid(e.to_string()))?;
    relay(client, "eth_sendRawTransaction", vec![data(raw)]).await
}

/// Connects to the owner at `url` in `owners`, or leaves it to be dialled
/// again after [`REDIAL`].
async fn dial(owners: Arc<Mutex<HashMap<String, Slot>>>, url: String) {
    let owner = Owner::connect(&url).await;
    if let Err(e) = &owner {
        eprintln!("owner {e}");
        tokio::time::sleep(REDIAL).await;
    }
    let mut owners = owners.lock().unwrap_or_else(PoisonError::into_inner);
    match owner {
        Ok(owner) => owners.insert(url, Slot::Ready(Arc::new(owner))),
        Err(_) => owners.remove(&url),
    };
}

/// Asks the node transactions are forwarded to, which holds them until they
/// are in a block, and passes back its answer.
async fn relay(client: &impl ClientT, method: &str, args: Vec<Value>) -> RpcResult {
    request(client, method, args).await.map_err(|e| match e {
        ClientError::Call(error) => error,
        other => failed(format!("forwarding: {other}")),
    })
}

async fn request(
    client: &impl ClientT,
    method: &str,
    args: Vec<Value>,
) -> Result<Value, ClientError> {
    let mut params = ArrayParams::new();
    for arg in args {
        params.insert(arg)?;
    }
    client.request(method, params).await
}

/// Runs `tx` on the head state in the head block's context, without keeping its
/// effects. `balances` replace the balances of the given accounts.
///
/// A run takes the chain lock only for each state read, so it does not hold
/// up whatever extends the chain. A run during which the head moved is
/// repeated from a copy of the head state when that is cheap, or else under
/// the chain lock.
fn call<C: Chain>(
    rpc: &Rpc<C>,
    tx: &TxEnv,
    balances: &HashMap<Address, U256>,
) -> Result<ExecutionResult, EngineError> {
    let natives = rpc.chain().natives();
    for _ in 0..UNLOCKED_RUNS {
        let (env, head, absent) = {
            let chain = rpc.chain();
            (head_env(&*chain), chain.head(), chain.absent())
        };
        let live = Live {
            rpc,
            head,
            absent,
            moved: AtomicBool::new(false),
        };
        let result = run(&env, &live, &*natives, tx, balances);
        if !live.moved.load(Relaxed) {
            return result;
        }
    }
    let chain = rpc.chain();
    let env = head_env(&*chain);
    let absent = chain.absent();
    match snapshot(chain.state()) {
        Some(state) => {
            drop(chain);
            run(&env, &Snapshot { state, absent }, &*natives, tx, balances)
        }
        None => {
            let state = AsExecuted(&*chain, &absent);
            run(&env, &state, &*natives, tx, balances)
        }
    }
}

/// A copy of `state` when it holds at most [`SNAPSHOT_ROWS`] rows over its
/// base, so copying it costs little next to reading through the base.
fn snapshot(state: &FlatState) -> Option<FlatState> {
    let (rows, deleted) = state.held();
    let small = state.base().is_some() && rows + deleted <= SNAPSHOT_ROWS;
    small.then(|| state.clone())
}

fn run(
    env: &Env,
    state: &dyn PreState,
    natives: &dyn Natives,
    tx: &TxEnv,
    balances: &HashMap<Address, U256>,
) -> Result<ExecutionResult, EngineError> {
    let state = Overridden { state, balances };
    seth_engine::call(env, &state, natives, tx.clone())
}

/// The context the head block executed in, which a call against the head
/// state runs in.
fn head_env(chain: &dyn Chain) -> Env {
    let head = chain.head();
    let (parent_hash, prevrandao) = chain
        .block(head.number)
        .map_or((B256::ZERO, B256::ZERO), |block| {
            (B256::from(block.parent_hash), B256::from(block.mix_hash))
        });
    Env {
        chain_id: chain.chain().chain_id,
        spec: chain.chain().spec,
        number: head.number,
        timestamp: head.timestamp,
        time_nanos: head.time_nanos,
        gas_limit: chain.gas_limit(),
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao,
        parent_hash,
        epoch: None,
        closing_epoch: None,
    }
}

/// The head state as the chain executes it, with what absent accounts read as.
struct AsExecuted<'a>(&'a dyn Chain, &'a Absent);

impl PreState for AsExecuted<'_> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(self
            .0
            .state()
            .account(address)?
            .or_else(|| (self.1)(address)))
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        PreState::storage(self.0.state(), address, slot)
    }

    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        self.0.state().code_by_hash(hash)
    }
}

/// What an account with no head state reads as.
pub type Absent = Arc<dyn Fn(Address) -> Option<AccountInfo> + Send + Sync>;

/// A copy of the head state, read without the chain lock.
struct Snapshot {
    state: FlatState,
    absent: Absent,
}

impl PreState for Snapshot {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        Ok(self
            .state
            .account(address)?
            .or_else(|| (self.absent)(address)))
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        PreState::storage(&self.state, address, slot)
    }

    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        self.state.code_by_hash(hash)
    }
}

/// The head state, read under the chain lock one access at a time. Notes
/// when a read finds the head is no longer `head`.
struct Live<'a, C> {
    rpc: &'a Rpc<C>,
    head: Head,
    absent: Absent,
    moved: AtomicBool,
}

impl<C: Chain> Live<'_, C> {
    fn read<T>(&self, read: impl FnOnce(&AsExecuted<'_>) -> T) -> T {
        let chain = self.rpc.chain();
        if chain.head() != self.head {
            self.moved.store(true, Relaxed);
        }
        read(&AsExecuted(&*chain, &self.absent))
    }
}

impl<C: Chain> PreState for Live<'_, C> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        self.read(|state| state.account(address))
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        self.read(|state| state.storage(address, slot))
    }

    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        self.read(|state| state.code_by_hash(hash))
    }
}

struct Overridden<'a> {
    state: &'a dyn PreState,
    balances: &'a HashMap<Address, U256>,
}

impl PreState for Overridden<'_> {
    fn account(&self, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
        let info = self.state.account(address)?;
        Ok(match self.balances.get(&address) {
            Some(&balance) => Some(AccountInfo {
                balance,
                ..info.unwrap_or_default()
            }),
            None => info,
        })
    }

    fn storage(&self, address: Address, slot: U256) -> Result<U256, StateReadError> {
        self.state.storage(address, slot)
    }

    fn code_by_hash(&self, hash: B256) -> Result<Bytecode, StateReadError> {
        self.state.code_by_hash(hash)
    }
}

/// The head state's account at `address`, as the chain executes it.
fn account(chain: &dyn Chain, address: Address) -> Result<Option<AccountInfo>, StateReadError> {
    AsExecuted(chain, &chain.absent()).account(address)
}

fn balance(chain: &dyn Chain, address: Address) -> Result<U256, StateReadError> {
    Ok(account(chain, address)?.map_or(U256::ZERO, |info| info.balance))
}

fn module<C: Chain>(rpc: Arc<Rpc<C>>) -> Result<RpcModule<Rpc<C>>, RegisterMethodError> {
    let mut module = RpcModule::from_arc(rpc);
    let methods: &[(&'static str, Method)] = &[
        ("web3_clientVersion", |_, _| {
            Ok(json!(concat!("seth/", env!("CARGO_PKG_VERSION"))))
        }),
        ("net_version", |node, _| {
            Ok(json!(node.chain().chain_id.to_string()))
        }),
        ("eth_chainId", |node, _| Ok(quantity(node.chain().chain_id))),
        ("eth_blockNumber", |node, _| {
            Ok(quantity(node.head().number))
        }),
        ("eth_gasPrice", |node, _| Ok(quantity(gas_price(node)))),
        ("eth_maxPriorityFeePerGas", |_, _| Ok(quantity(GAS_PRICE))),
        ("eth_getCode", |node, args| {
            let address = address(arg(args, 0)?)?;
            head_state(node, args.get(1))?;
            Ok(data(&node.state().code(&address).map_err(state_failed)?))
        }),
        ("eth_getStorageAt", |node, args| {
            let address = address(arg(args, 0)?)?;
            let slot = u256(arg(args, 1)?)?.to_be_bytes::<32>();
            head_state(node, args.get(2))?;
            Ok(data(
                &node
                    .state()
                    .storage(&address, &slot)
                    .map_err(state_failed)?,
            ))
        }),
        #[cfg(feature = "pq")]
        ("sei_getPQParameters", |node, _| {
            let params = PqParams::read(registry(node))?;
            Ok(json!({
                "registrationHeight": quantity(params.h_reg),
                "classicalCutoffHeight": quantity(params.h_q),
                "cutoffNotice": quantity(params.cutoff_notice),
                "deprecationNotice": quantity(params.deprecate_notice),
                "maxPQAuthBytesPerBlock": quantity(params.max_auth_bytes_per_block),
                "maxCreateProbes": quantity(params.max_create_probes),
                "allowedAlgorithms": (0..64u8)
                    .filter(|alg| params.allowed >> alg & 1 == 1)
                    .map(quantity)
                    .collect::<Vec<_>>(),
                "algorithmDeprecations": params.deprecations.iter()
                    .map(|(alg, height)| (format!("{alg:#x}"), quantity(height)))
                    .collect::<serde_json::Map<_, _>>(),
            }))
        }),
        #[cfg(feature = "pq")]
        ("sei_getPQBinding", |node, args| {
            let address = Address::from(address(arg(args, 0)?)?);
            head_state(node, args.get(1))?;
            let Some(binding) = Binding::read(address, registry(node))? else {
                return Ok(Value::Null);
            };
            let key = binding.key(address, registry(node))?;
            Ok(json!({
                "algId": quantity(binding.alg),
                "transitionMode": quantity(binding.transition_mode),
                "migrationNonce": quantity(binding.migration_nonce),
                "activateHeight": quantity(binding.activate_height),
                "pkHash": data(&binding.key_hash),
                "pk": key.map_or(Value::Null, |key| data(&key)),
            }))
        }),
        #[cfg(feature = "pq")]
        ("sei_getPQAuthorizationMode", |node, args| {
            let address = Address::from(address(arg(args, 0)?)?);
            head_state(node, args.get(1))?;
            let params = PqParams::read(registry(node))?;
            let binding = Binding::read(address, registry(node))?;
            // The mode the next block authorizes with.
            let next = node.head().number + 1;
            Ok(json!(Mode::at(&params, binding.as_ref(), next).name()))
        }),
        ("eth_getBlockTransactionCountByNumber", |node, args| {
            let number = block_number(node, arg(args, 0)?)?;
            Ok(held(node, number)?.map_or(Value::Null, |block| quantity(block.receipts.len())))
        }),
        ("eth_getBlockTransactionCountByHash", |node, args| {
            let hash = hash(arg(args, 0)?)?;
            Ok(node
                .block_by_hash(&hash)
                .map_or(Value::Null, |block| quantity(block.receipts.len())))
        }),
        ("eth_getTransactionByBlockNumberAndIndex", |node, args| {
            let number = block_number(node, arg(args, 0)?)?;
            let index = u64_quantity(arg(args, 1)?)?;
            Ok(held(node, number)?.map_or(Value::Null, |block| transaction_at(&block, index)))
        }),
        ("eth_getTransactionByBlockHashAndIndex", |node, args| {
            let hash = hash(arg(args, 0)?)?;
            let index = u64_quantity(arg(args, 1)?)?;
            Ok(node
                .block_by_hash(&hash)
                .map_or(Value::Null, |block| transaction_at(&block, index)))
        }),
        ("eth_accounts", |_, _| Ok(json!([]))),
        ("eth_syncing", |node, args| {
            if !args.is_empty() {
                return Err(invalid("too many arguments, want at most 0"));
            }
            Ok(node.syncing().map_or(json!(false), |syncing| {
                json!({
                    "startingBlock": quantity(syncing.starting),
                    "currentBlock": quantity(syncing.current),
                    "highestBlock": quantity(syncing.highest),
                })
            }))
        }),
        ("net_peerCount", |node, _| Ok(quantity(node.peer_count()))),
    ];
    module.register_method("eth_blobBaseFee", |params, _, _| {
        unsupported_without_args(&params, "blobs not supported on this chain")
    })?;
    module.register_method("debug_getRawTransaction", |params, _, _| {
        unsupported_raw_transaction(&params)
    })?;
    for &(name, method) in methods {
        module.register_async_method(name, move |params: Params, rpc, _| {
            let args = args(&params);
            read(rpc, move |chain| method(chain, &args))
        })?;
    }
    module.register_async_method(receipts_body::METHOD, |params, rpc, _| {
        block_receipts(rpc, args(&params))
    })?;
    module.register_async_method("eth_call", |params, rpc, _| simulate(rpc, params, eth_call))?;
    module.register_async_method("eth_estimateGas", |params, rpc, _| {
        simulate(rpc, params, |rpc, args| {
            estimate_gas(rpc, args).map(quantity)
        })
    })?;
    module.register_blocking_method("eth_feeHistory", |params, rpc, _| {
        fee_history(&rpc, &args(&params))
    })?;
    module.register_async_method("eth_getBlockByNumber", |params, rpc, _| {
        let args = args(&params);
        let full = args.get(1).and_then(Value::as_bool).unwrap_or(false);
        found(
            rpc,
            move |chain| held_later(chain, arg(&args, 0)?),
            move |block, ()| block_json(block, full),
        )
    })?;
    module.register_async_method("eth_getBlockByHash", |params, rpc, _| {
        let args = args(&params);
        let full = args.get(1).and_then(Value::as_bool).unwrap_or(false);
        found(
            rpc,
            move |chain| Ok(chain.lookup_by_hash(&hash(arg(&args, 0)?)?)),
            move |block, ()| block_json(block, full),
        )
    })?;
    module.register_async_method("eth_getTransactionReceipt", |params, rpc, _| {
        let args = args(&params);
        // Stored lookups run after releasing the chain. The backend may
        // report unavailable history as a miss, which is returned as null.
        found(
            rpc,
            move |chain| {
                chain
                    .lookup_transaction(&hash(arg(&args, 0)?)?)
                    .map_err(history_failed)
            },
            receipt_json,
        )
    })?;
    module.register_blocking_method("eth_getLogs", |params, rpc, _| {
        get_logs(&rpc, arg(&args(&params), 0)?)
    })?;
    module.register_blocking_method("eth_newFilter", |params, rpc, _| {
        let criteria = arg(&args(&params), 0)?.clone();
        Matcher::new(&criteria)?;
        if let Some(block) = criteria.get("blockHash").filter(|value| !value.is_null()) {
            hash(block)?;
        }
        let start = poll_start(&*rpc.chain(), &criteria)?;
        let id = rpc.filters.add(Some(criteria), start).map_err(failed)?;
        Ok::<_, ErrorObjectOwned>(json!(id))
    })?;
    module.register_blocking_method("eth_newBlockFilter", |_, rpc, _| {
        let start = rpc.chain().head().number + 1;
        let id = rpc.filters.add(None, start).map_err(failed)?;
        Ok::<_, ErrorObjectOwned>(json!(id))
    })?;
    module.register_method("eth_newPendingTransactionFilter", |params, _, _| {
        pending_filter_args(&params)?;
        Err::<Value, _>(failed(
            "eth_newPendingTransactionFilter is not supported on Sei EVM RPC",
        ))
    })?;
    module.register_blocking_method("eth_getFilterChanges", |params, rpc, _| {
        filter_changes(&rpc, &filter_id(&args(&params))?)
    })?;
    module.register_blocking_method("eth_getFilterLogs", |params, rpc, _| {
        let id = filter_id(&args(&params))?;
        let filter = rpc.filters.get(&id).ok_or_else(no_filter)?;
        match filter.criteria().map_err(|e| failed(e.to_string()))? {
            Some(criteria) => get_logs(&rpc, &criteria),
            None => Err(no_filter()),
        }
    })?;
    module.register_method("eth_uninstallFilter", |params, rpc, _| {
        Ok::<_, ErrorObjectOwned>(json!(rpc.filters.remove(&filter_id(&args(&params))?)))
    })?;
    module.register_async_method("eth_getTransactionCount", |params, rpc, _| async move {
        let args = args(&params);
        let pending = args.get(1).and_then(Value::as_str) == Some("pending");
        match &rpc.forward {
            Some(client) if pending => relay(client, "eth_getTransactionCount", args).await,
            None if pending => {
                let sender = address(arg(&args, 0)?)?;
                let asked = rpc.ask_owner(&sender, "eth_getTransactionCount", args.clone());
                let owner = asked.await.transpose()?;
                let local = transaction_count_of(rpc, args).await?;
                // This node may hold transactions sent while the owner
                // was out of reach.
                Ok(match owner {
                    Some(owner) if count(&owner)? > count(&local)? => owner,
                    _ => local,
                })
            }
            _ => transaction_count_of(rpc, args).await,
        }
    })?;
    module.register_async_method("eth_getBalance", |params, rpc, _| async move {
        let args = args(&params);
        match &rpc.admission {
            Some(admission) if at_head(args.get(1)) => {
                let address = address(arg(&args, 0)?)?;
                Ok(quantity(
                    admission.balance(address.into()).map_err(state_failed)?,
                ))
            }
            _ => {
                read(rpc, move |chain| {
                    let address = address(arg(&args, 0)?)?;
                    head_state(chain, args.get(1))?;
                    Ok(quantity(
                        balance(chain, address.into()).map_err(state_failed)?,
                    ))
                })
                .await
            }
        }
    })?;
    module.register_async_method("eth_getTransactionByHash", |params, rpc, _| async move {
        let args = args(&params);
        let local = {
            let args = args.clone();
            read(rpc.clone(), move |chain| transaction_by_hash(chain, &args)).await?
        };
        if !local.is_null() {
            return Ok(local);
        }
        // The node this one forwards to is asked first: it may have a
        // block that holds the transaction before this node follows it.
        let relayed = match &rpc.forward {
            Some(client) => relay(client, "eth_getTransactionByHash", args.clone()).await?,
            None => local,
        };
        #[cfg(feature = "pq")]
        if relayed.is_null() {
            let pending = pending_member(&rpc, &args).await?;
            if let Some(tx) = pending.and_then(|raw| served(&raw).ok()) {
                return Ok(tx_json(&tx, quantity(tx.max_fee_per_gas()), None));
            }
        }
        Ok::<_, ErrorObjectOwned>(relayed)
    })?;
    module.register_async_method("eth_getRawTransactionByHash", |params, rpc, _| async move {
        let args = args(&params);
        let local = {
            let args = args.clone();
            read(rpc.clone(), move |chain| {
                raw_transaction_by_hash(chain, &args)
            })
            .await?
        };
        if !local.is_null() {
            return Ok(local);
        }
        let relayed = match &rpc.forward {
            Some(client) => relay(client, "eth_getRawTransactionByHash", args.clone()).await?,
            None => local,
        };
        #[cfg(feature = "pq")]
        if relayed.is_null() {
            if let Some(raw) = pending_member(&rpc, &args).await? {
                return Ok(data(&raw));
            }
        }
        Ok::<_, ErrorObjectOwned>(relayed)
    })?;
    module.register_async_method("eth_sendRawTransaction", |params, rpc, _| async move {
        send_transaction(&rpc, &params).await
    })?;
    #[cfg(feature = "pq")]
    module.register_async_method("sei_sendRawTransactionBatch", |params, rpc, _| async move {
        let given = args(&params);
        let raw = arg(&given, 0)?;
        let size = text(raw)?.len() / 2;
        if size > MAX_RAW_TX {
            let refusal = format!("oversized data: transaction size {size}, limit {MAX_RAW_TX}");
            return Err(failed(refusal));
        }
        let sent = send_batch(&rpc, bytes(raw)?).await?;
        Ok::<_, ErrorObjectOwned>(json!(sent
            .hashes
            .iter()
            .map(|h| data(h))
            .collect::<Vec<_>>()))
    })?;
    #[cfg(feature = "pq")]
    module.register_async_method("sei_getBatchByHash", |params, rpc, _| async move {
        let args = args(&params);
        let Some((sent, _)) = rpc.batches.of(&hash(arg(&args, 0)?)?) else {
            return Ok(Value::Null);
        };
        let (sent, blocks, spent) = read(rpc, move |chain| {
            let blocks: Vec<_> = sent
                .hashes
                .iter()
                .map(|hash| {
                    chain
                        .transaction(hash)
                        .ok()
                        .flatten()
                        .map(|(block, _)| block.number)
                })
                .collect();
            let spent = blocks.iter().any(Option::is_some) || nonce_used(chain, &sent)?;
            Ok((sent, blocks, spent))
        })
        .await?;
        Ok::<_, ErrorObjectOwned>(batch_json(&sent, &blocks, spent))
    })?;
    module.register_subscription(
        "eth_subscribe",
        "eth_subscription",
        "eth_unsubscribe",
        |params, pending, rpc, _| async move {
            let mut given = params.sequence();
            let kind = given.next::<String>().ok();
            if kind.as_deref() == Some("newPendingTransactions") {
                if given.optional_next::<bool>().ok().flatten() == Some(true) {
                    let only = "newPendingTransactions sends hashes only";
                    pending.reject(invalid(only)).await;
                    return Ok(());
                }
                let mut sent = rpc.sent.subscribe();
                let sink = pending.accept().await?;
                let _live = CALLS.get().map(Calls::subscribed);
                loop {
                    tokio::select! {
                        () = sink.closed() => return Ok(()),
                        hash = sent.recv() => match hash {
                            Ok(hash) => {
                                sink.send(serde_json::value::to_raw_value(&data(&hash))?).await?
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => return Ok(()),
                        },
                    }
                }
            }
            if kind.as_deref() != Some("newHeads") {
                let only = "only newHeads and newPendingTransactions are supported";
                pending.reject(invalid(only)).await;
                return Ok(());
            }
            let mut heads = rpc.heads.subscribe();
            let sink = pending.accept().await?;
            let _live = CALLS.get().map(Calls::subscribed);
            loop {
                tokio::select! {
                    () = sink.closed() => return Ok(()),
                    head = heads.recv() => match head {
                        Ok(head) => sink.send(serde_json::value::to_raw_value(&head)?).await?,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    },
                }
            }
        },
    )?;
    Ok(module)
}

/// Sends the batch envelope `raw` where a transaction goes: to the node
/// transactions are forwarded to, to the owner of its sender's shard, or to
/// this node's own pool. Once that node takes it, every transaction of the
/// batch is remembered by hash and announced as pending.
///
/// The node that takes a batch answers the hash of its first transaction.
/// One that answers another hash decoded another batch than this node
/// did, and the batch is refused rather than served under hashes no block
/// will hold.
#[cfg(feature = "pq")]
async fn send_batch<C: Chain>(
    rpc: &Arc<Rpc<C>>,
    raw: Vec<u8>,
) -> Result<Arc<Sent>, ErrorObjectOwned> {
    let sent = Sent::decode(&raw).map_err(invalid)?;
    let send = vec![data(&raw)];
    let taken = match &rpc.forward {
        Some(client) => relay(client, "eth_sendRawTransaction", send).await?,
        None => {
            let refusal = match &rpc.admission {
                Some(admission) => admission.refusal(),
                None => rpc.chain().refusal(),
            };
            if let Some(refusal) = refusal {
                return Err(failed(refusal));
            }
            let asked = rpc.ask_owner(&sent.sender, "eth_sendRawTransaction", send);
            match (asked.await, &rpc.admission) {
                (Some(answer), _) => answer?,
                (None, Some(admission)) => {
                    let submitted = admission.submit(raw, Instant::now());
                    data(&submitted.map_err(failed)?)
                }
                (None, None) => {
                    let submitted = read(rpc.clone(), move |chain| Ok(chain.submit(raw))).await?;
                    data(&submitted.map_err(failed)?)
                }
            }
        }
    };
    if hash(&taken).ok() != Some(sent.hashes[0]) {
        return Err(failed(format!(
            "the node sequencing the batch answered {taken}, not the hash of its first transaction"
        )));
    }
    // Remembered first, so a subscriber finds what it is told of.
    let sent = rpc.batches.remember(sent);
    for hash in &sent.hashes {
        _ = rpc.sent.send(*hash);
    }
    Ok(sent)
}

#[cfg(feature = "pq")]
fn nonce_used(node: &dyn Chain, sent: &Sent) -> Result<bool, ErrorObjectOwned> {
    Ok(node.state().nonce(&sent.sender).map_err(state_failed)? > sent.first_nonce)
}

/// Serve a pending member only while the entire batch can still be included.
#[cfg(feature = "pq")]
async fn pending_member<C: Chain>(
    rpc: &Arc<Rpc<C>>,
    args: &[Value],
) -> Result<Option<Vec<u8>>, ErrorObjectOwned> {
    let Some((sent, at)) = rpc.batches.of(&hash(arg(args, 0)?)?) else {
        return Ok(None);
    };
    read(rpc.clone(), move |chain| {
        if sent.expired()
            || sent
                .hashes
                .iter()
                .any(|hash| chain.transaction(hash).is_ok_and(|tx| tx.is_some()))
            || nonce_used(chain, &sent)?
        {
            return Ok(None);
        }
        Ok(Some(sent.raws[at].clone()))
    })
    .await
}

/// Format the snapshot after releasing the chain lock.
#[cfg(feature = "pq")]
fn batch_json(sent: &Sent, blocks: &[Option<u64>], spent: bool) -> Value {
    let expired = sent.expired();
    let members: Vec<Value> = (sent.hashes.iter().zip(sent.first_nonce..))
        .zip(blocks)
        .map(|((hash, at), &included)| {
            let status = match included {
                Some(_) => "included",
                None if spent => "replaced",
                None if expired => "dropped",
                None => "pending",
            };
            json!({
                "hash": data(hash),
                "nonce": quantity(at),
                "status": status,
                "blockNumber": included.map(quantity),
            })
        })
        .collect();
    json!({
        "from": data(&sent.sender),
        "firstNonce": quantity(sent.first_nonce),
        "count": quantity(sent.hashes.len()),
        "leader": data(&sent.hashes[0]),
        "transactions": members,
    })
}

async fn send_transaction<C: Chain>(rpc: &Arc<Rpc<C>>, params: &Params<'_>) -> RpcResult {
    let given = args(params);
    let raw = arg(&given, 0)?;
    let size = text(raw)?.len() / 2;
    if size > MAX_RAW_TX {
        let refusal = format!("oversized data: transaction size {size}, limit {MAX_RAW_TX}");
        return Err(failed(refusal));
    }
    let raw = bytes(raw)?;
    #[cfg(not(feature = "pq"))]
    if matches!(raw.first(), Some(0x70..=0x75)) {
        return Err(invalid("SIP-5 requires --features pq"));
    }
    #[cfg(feature = "pq")]
    if raw.first() == Some(&seth_sip5::PQ_BATCH_TYPE) {
        // The hash of the batch's first transaction, as the node that
        // sequences it answers.
        return Ok(data(&send_batch(rpc, raw).await?.hashes[0]));
    }
    let sent = match &rpc.forward {
        Some(client) => forward(client, &raw).await,
        None => submit_local(rpc, raw).await,
    }?;
    if let Ok(hash) = hash(&sent) {
        _ = rpc.sent.send(hash);
    }
    Ok(sent)
}

async fn submit_local<C: Chain>(rpc: &Arc<Rpc<C>>, raw: Vec<u8>) -> RpcResult {
    let refusal = match &rpc.admission {
        Some(admission) => admission.refusal(),
        None => rpc.chain().refusal(),
    };
    if let Some(refusal) = refusal {
        return Err(failed(refusal));
    }
    let started = Instant::now();
    let decoded = match &rpc.admission {
        Some(admission) => {
            let (send, decoded) = oneshot::channel();
            admission
                .decode(raw, Box::new(|tx| _ = send.send(tx)))
                .map_err(failed)?;
            decoded
                .await
                .map_err(|_| failed("decoding the transaction failed"))?
        }
        None => Signed::decode(raw),
    };
    let (raw, hash) = match decoded {
        Ok(tx) => {
            let args = vec![data(tx.raw())];
            if let Some(answer) = rpc
                .ask_owner(&tx.tx().sender, "eth_sendRawTransaction", args)
                .await
            {
                return answer;
            }
            let (hash, sender, nonce) = (tx.tx().hash, tx.tx().sender, tx.tx().nonce());
            if let Some(admission) = &rpc.admission {
                return match admission.submit_signed(tx, started) {
                    Ok(hash) => Ok(data(&hash)),
                    // Only a nonce the sender has used can be in a block.
                    Err(refusal) if admission.nonce(&sender).is_ok_and(|n| nonce < n) => {
                        refused(rpc.clone(), hash, refusal).await
                    }
                    Err(refusal) => Err(failed(refusal)),
                };
            }
            (tx.into_parts().0, Some(hash))
        }
        Err((raw, _)) => {
            // Let local admission, or the chain without admission, return its usual refusal.
            if let Some(admission) = &rpc.admission {
                let submitted = admission.submit(raw, started);
                return submitted.map(|hash| data(&hash)).map_err(failed);
            }
            (raw, None)
        }
    };
    let submitted = read(rpc.clone(), move |chain| match chain.refusal() {
        Some(refusal) => Err(failed(refusal)),
        None => Ok(chain.submit(raw)),
    })
    .await?;
    match (submitted, hash) {
        (Ok(hash), _) => Ok(data(&hash)),
        (Err(refusal), Some(hash)) => refused(rpc.clone(), hash, refusal).await,
        (Err(refusal), None) => Err(failed(refusal)),
    }
}

/// Refuses transaction `hash` with `refusal`, or as already known if a
/// block holds it.
async fn refused<C: Chain>(rpc: Arc<Rpc<C>>, hash: [u8; 32], refusal: String) -> RpcResult {
    let included = read(rpc, move |chain| {
        Ok(chain.transaction(&hash).is_ok_and(|tx| tx.is_some()))
    })
    .await?;
    Err(failed(if included {
        "already known".into()
    } else {
        refusal
    }))
}

/// Runs `method` on the chain, on a blocking thread if the chain is being
/// extended, so waiting for it holds up no other request.
async fn read<C: Chain, T: Send + 'static>(
    rpc: Arc<Rpc<C>>,
    method: impl FnOnce(&C) -> Result<T, ErrorObjectOwned> + Send + 'static,
) -> Result<T, ErrorObjectOwned> {
    if let Ok(chain) = rpc.chain.try_read() {
        return method(&chain);
    }
    tokio::task::spawn_blocking(move || method(&rpc.chain()))
        .await
        .map_err(|e| failed(e.to_string()))?
}

/// The receipts `eth_getBlockReceipts` answers with, if the block is held.
async fn block_receipts<C: Chain>(
    rpc: Arc<Rpc<C>>,
    args: Vec<Value>,
) -> Result<Option<Written>, ErrorObjectOwned> {
    let held = rpc.clone();
    let block = move |chain: &C| Ok(receipts_block(chain, &args)?.map(Lookup::shared));
    let Some(block) = read(rpc, block).await? else {
        return Ok(None);
    };
    let receipts = move || {
        let block = match block {
            Ok(block) => Some(block),
            Err(read) => read().map_err(history_failed)?,
        };
        Ok(block.map(|(block, ())| shared_receipts(&held, &block)))
    };
    tokio::task::spawn_blocking(receipts)
        .await
        .map_err(|e| failed(e.to_string()))?
}

/// The block `eth_getBlockReceipts` asks for, shared so that it is read
/// if stored and its receipts are encoded once the chain is released.
fn receipts_block<'a>(
    node: &'a dyn Chain,
    args: &[Value],
) -> Result<Option<Lookup<'a>>, ErrorObjectOwned> {
    let tag = arg(args, 0)?;
    match tag.as_str().filter(|tag| tag.len() == 66) {
        Some(_) => Ok(node.lookup_by_hash(&hash(tag)?)),
        None => match tag.get("blockHash") {
            Some(hash_value) => Ok(node.lookup_by_hash(&hash(hash_value)?)),
            None => held_later(node, tag),
        },
    }
}

/// As [`held`] finds the block numbered or tagged `tag`, leaving the read
/// of a stored block for later.
fn held_later<'a>(
    node: &'a dyn Chain,
    tag: &Value,
) -> Result<Option<Lookup<'a>>, ErrorObjectOwned> {
    let (number, earliest) = (block_number(node, tag)?, node.earliest());
    match number {
        0 => Ok(node.lookup(earliest)),
        number if number < earliest => Err(not_held(number, earliest)),
        number => Ok(node.lookup(number)),
    }
}

/// What `lookup` finds on the chain as `answer` puts it, or null, on a
/// thread that may block. A block held is answered with in place, and a
/// stored one is read and answered with once the chain is released.
async fn found<C: Chain, T: Send + 'static>(
    rpc: Arc<Rpc<C>>,
    lookup: impl for<'a> FnOnce(&'a C) -> Result<Option<Lookup<'a, T>>, ErrorObjectOwned>
        + Send
        + 'static,
    answer: impl FnOnce(&Block, T) -> Value + Send + 'static,
) -> RpcResult {
    let found = move || {
        let chain = rpc.chain();
        let read = match lookup(&chain)? {
            None => return Ok(Value::Null),
            Some(Lookup::Held(block, with)) => return Ok(answer(&block, with)),
            Some(Lookup::Stored(read)) => read,
        };
        drop(chain);
        Ok(read()
            .map_err(history_failed)?
            .map_or(Value::Null, |(block, with)| answer(&block, with)))
    };
    tokio::task::spawn_blocking(found)
        .await
        .map_err(|e| failed(e.to_string()))?
}

/// A follower that forwards transactions asks where it sent them for the
/// pending nonce, as its own state only moves once they are in a block.
fn transaction_count(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let address = address(arg(args, 0)?)?;
    if args.get(1).and_then(Value::as_str) == Some("pending") {
        return Ok(quantity(
            node.pending_nonce(&address).map_err(state_failed)?,
        ));
    }
    head_state(node, args.get(1))?;
    Ok(quantity(
        node.state().nonce(&address).map_err(state_failed)?,
    ))
}

/// [`transaction_count`], read through the chain's [`Admission`] where it
/// can be.
async fn transaction_count_of<C: Chain>(rpc: Arc<Rpc<C>>, args: Vec<Value>) -> RpcResult {
    match &rpc.admission {
        Some(admission) if at_head(args.get(1)) => {
            let address = address(arg(&args, 0)?)?;
            let nonce = if args.get(1).and_then(Value::as_str) == Some("pending") {
                admission.pending_nonce(&address)
            } else {
                admission.nonce(&address)
            };
            Ok(quantity(nonce.map_err(state_failed)?))
        }
        _ => read(rpc, move |chain| transaction_count(chain, &args)).await,
    }
}

/// Whether block `tag` reads the head state, as an [`Admission`] does.
fn at_head(tag: Option<&Value>) -> bool {
    tag.is_none_or(|tag| tag.is_null() || matches!(tag.as_str(), Some("latest" | "pending")))
}

fn transaction_by_hash(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let hash = hash(arg(args, 0)?)?;
    if let Some((block, index)) = node.transaction(&hash).map_err(history_failed)? {
        return Ok(transaction_json(&block, index));
    }
    Ok(node.pending_tx(&hash).map_or(Value::Null, |raw| {
        served(&raw).map_or(Value::Null, |tx| {
            tx_json(&tx, quantity(tx.max_fee_per_gas()), None)
        })
    }))
}

fn raw_transaction_by_hash(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let hash = hash(arg(args, 0)?)?;
    if let Some((block, index)) = node.transaction(&hash).map_err(history_failed)? {
        return Ok(block.txs.get(index).map_or(Value::Null, |raw| data(raw)));
    }
    Ok(node.pending_tx(&hash).map_or(Value::Null, |raw| data(&raw)))
}

fn args(params: &Params) -> Vec<Value> {
    params.parse().unwrap_or_default()
}

fn arg(args: &[Value], index: usize) -> Result<&Value, ErrorObjectOwned> {
    args.get(index)
        .filter(|value| !value.is_null())
        .ok_or_else(|| invalid(format!("missing parameter {index}")))
}

fn invalid(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32602, message, None::<()>)
}

/// Rejects a parameterless method with the same argument and endpoint errors as seid.
fn unsupported_without_args(params: &Params, message: &str) -> RpcResult {
    let raw = params.as_str().unwrap_or("null");
    if raw != "null" {
        let rest = raw
            .strip_prefix('[')
            .ok_or_else(|| invalid("non-array args"))?;
        if !rest.trim_start().starts_with(']') {
            return Err(invalid("too many arguments, want at most 0"));
        }
    }
    Err(failed(message))
}

fn unsupported_raw_transaction(params: &Params) -> RpcResult {
    let raw = params.as_str().unwrap_or("null");
    let missing = || invalid("missing value for required argument 0");
    if raw == "null" {
        return Err(missing());
    }
    let args = raw
        .strip_prefix('[')
        .ok_or_else(|| invalid("non-array args"))?
        .trim_start();
    if args.starts_with(']') || args.starts_with("null") {
        return Err(missing());
    }
    if !args.starts_with('"') {
        return Err(invalid_hash("non-string"));
    }
    // Read only the hash argument. Its quoted hex is validated without unescaping it, as in seid.
    let mut values = serde_json::Deserializer::from_str(args).into_iter::<&RawValue>();
    let hash = values
        .next()
        .ok_or_else(missing)?
        .map_err(|error| invalid(error.to_string()))?
        .get();
    let hex = hash
        .strip_prefix('"')
        .and_then(|hash| hash.strip_suffix('"'))
        .ok_or_else(|| invalid_hash("non-string"))?;
    let digits = if hex.is_empty() {
        hex
    } else {
        hex.strip_prefix("0x")
            .or_else(|| hex.strip_prefix("0X"))
            .ok_or_else(|| invalid_hash("hex string without 0x prefix"))?
    };
    if !digits.len().is_multiple_of(2) {
        return Err(invalid_hash("hex string of odd length"));
    }
    if digits.len() != 64 {
        return Err(invalid(format!(
            "invalid argument 0: hex string has length {}, want 64 for common.Hash",
            digits.len()
        )));
    }
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_hash("invalid hex string"));
    }
    if !args[values.byte_offset()..].trim_start().starts_with(']') {
        return Err(invalid("too many arguments, want at most 1"));
    }
    Err(failed(
        "debug_getRawTransaction is not supported on Sei EVM RPC",
    ))
}

fn invalid_hash(kind: &str) -> ErrorObjectOwned {
    invalid(format!(
        "invalid argument 0: json: cannot unmarshal {kind} into Go value of type common.Hash"
    ))
}

/// Checks seid's optional boolean against the request's validated JSON.
fn pending_filter_args(params: &Params) -> Result<(), ErrorObjectOwned> {
    let raw = params.as_str().unwrap_or("null");
    if raw == "null" {
        return Ok(());
    }
    let args = raw
        .strip_prefix('[')
        .ok_or_else(|| invalid("non-array args"))?
        .trim_start();
    if args.starts_with(']') {
        return Ok(());
    }
    for value in ["true", "false", "null"] {
        if let Some(rest) = args.strip_prefix(value) {
            return if rest.trim_start().starts_with(']') {
                Ok(())
            } else {
                Err(invalid("too many arguments, want at most 1"))
            };
        }
    }
    let kind = match args.as_bytes().first() {
        Some(b'"') => "string",
        Some(b'[') => "array",
        Some(b'{') => "object",
        _ => "number",
    };
    Err(invalid(format!(
        "invalid argument 0: json: cannot unmarshal {kind} into Go value of type bool"
    )))
}

fn failed(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, message, None::<()>)
}

fn history_failed(_: HistoryReadError) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        INTERNAL_ERROR_CODE,
        "reading the transaction history",
        None::<()>,
    )
}

/// Reads a storage word of the SIP-5 registry from the head state.
#[cfg(feature = "pq")]
fn registry(node: &dyn Chain) -> impl FnMut(U256) -> Result<U256, ErrorObjectOwned> + '_ {
    |slot| {
        let word = node
            .state()
            .storage(&REGISTRY.into_array(), &slot.to_be_bytes());
        word.map(U256::from_be_bytes).map_err(state_failed)
    }
}

/// The address a successful `CreatePQAccountTx` created, which its last log
/// names.
#[cfg(feature = "pq")]
fn created_pq_address(receipt: &Receipt) -> Option<&[u8]> {
    let created = receipt.tx_type == CREATE_PQ_ACCOUNT_TX_TYPE && receipt.status;
    let log = receipt.logs.last().filter(|_| created)?;
    Some(&log.topics.get(1)?[12..])
}

fn state_failed(_error: StateReadError) -> ErrorObjectOwned {
    failed("reading the state database")
}

fn execution_failed(error: EngineError) -> ErrorObjectOwned {
    match error {
        EngineError::State(error) => state_failed(error),
        // Retain the existing RPC message for revm failures.
        EngineError::Execution(error) => failed(format!("{error:?}")),
        error => failed(error.to_string()),
    }
}

fn reverted(result: &ExecutionResult) -> ErrorObjectOwned {
    match result {
        ExecutionResult::Halt { reason, .. } => failed(format!("execution halted: {reason:?}")),
        _ => ErrorObjectOwned::owned(
            3,
            "execution reverted",
            Some(data(result.output().map_or(&[][..], |out| out))),
        ),
    }
}

/// A transaction count as `eth_getTransactionCount` answers it.
fn count(value: &Value) -> Result<u64, ErrorObjectOwned> {
    let hex = value.as_str().and_then(|s| s.strip_prefix("0x"));
    hex.and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .ok_or_else(|| failed(format!("bad transaction count {value}")))
}

/// 110% of the least gas price a transaction admitted now pays: the highest
/// base fee the head schedules, and at least [`GAS_PRICE`].
fn gas_price(chain: &dyn Chain) -> U256 {
    let scheduled = chain
        .block(chain.head().number)
        .and_then(|head| head.base_fees.get(1..)?.iter().copied().max())
        .unwrap_or_default();
    gas_price_quote(scheduled)
}

fn gas_price_quote(scheduled: U256) -> U256 {
    let fee = scheduled.max(U256::from(GAS_PRICE));
    let quote = fee.saturating_add(fee / U256::from(10));
    let max_cap = U256::from(u128::MAX);
    if fee <= max_cap {
        quote.min(max_cap)
    } else {
        quote
    }
}

fn quantity(value: impl std::fmt::LowerHex) -> Value {
    json!(format!("{value:#x}"))
}

fn data(bytes: &[u8]) -> Value {
    json!(format!("0x{}", hex::encode(bytes)))
}

fn text(value: &Value) -> Result<&str, ErrorObjectOwned> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid("expected a hex string"))?;
    Ok(text.strip_prefix("0x").unwrap_or(text))
}

fn bytes(value: &Value) -> Result<Vec<u8>, ErrorObjectOwned> {
    hex::decode(text(value)?).map_err(|e| invalid(e.to_string()))
}

fn address(value: &Value) -> Result<[u8; 20], ErrorObjectOwned> {
    bytes(value)?
        .try_into()
        .map_err(|_| invalid("an address is 20 bytes"))
}

fn hash(value: &Value) -> Result<[u8; 32], ErrorObjectOwned> {
    bytes(value)?
        .try_into()
        .map_err(|_| invalid("a hash is 32 bytes"))
}

fn u256(value: &Value) -> Result<U256, ErrorObjectOwned> {
    U256::from_str_radix(text(value)?, 16).map_err(|e| invalid(e.to_string()))
}

fn u64_quantity(value: &Value) -> Result<u64, ErrorObjectOwned> {
    u64::try_from(u256(value)?).map_err(|_| invalid("quantity exceeds 64 bits"))
}

fn block_number(node: &dyn Chain, tag: &Value) -> Result<u64, ErrorObjectOwned> {
    match tag.as_str() {
        Some("latest" | "pending" | "safe" | "finalized") => Ok(node.head().number),
        Some("earliest") => Ok(node.earliest()),
        _ => match tag.get("blockHash") {
            Some(hash_value) => node
                .block_by_hash(&hash(hash_value)?)
                .map(|block| block.number)
                .ok_or_else(|| failed("unknown block")),
            None => u64_quantity(tag.get("blockNumber").unwrap_or(tag)),
        },
    }
}

fn head_state(node: &dyn Chain, tag: Option<&Value>) -> Result<(), ErrorObjectOwned> {
    match tag.filter(|tag| !tag.is_null()) {
        Some(tag) if block_number(node, tag)? != node.head().number => {
            Err(failed("only the head state is available"))
        }
        _ => Ok(()),
    }
}

fn overrides(value: Option<&Value>) -> Result<HashMap<Address, U256>, ErrorObjectOwned> {
    let Some(accounts) = value.and_then(Value::as_object) else {
        return Ok(HashMap::new());
    };
    accounts
        .iter()
        .map(|(account, fields)| {
            let fields = fields
                .as_object()
                .ok_or_else(|| invalid("override is not an object"))?;
            if fields.keys().any(|field| field != "balance") {
                return Err(invalid("only balance overrides are supported"));
            }
            let balance = fields.get("balance").map_or(Ok(U256::ZERO), u256)?;
            Ok((Address::from(address(&json!(account))?), balance))
        })
        .collect()
}

fn call_tx(node: &dyn Chain, call: &Value) -> Result<TxEnv, ErrorObjectOwned> {
    let field = |name: &str| call.get(name).filter(|value| !value.is_null());
    let caller = field("from").map(address).transpose()?.unwrap_or_default();
    let cap = node.max_tx_gas();
    let gas_limit = field("gas")
        .map(u64_quantity)
        .transpose()?
        .map_or(cap, |gas| gas.min(cap));
    Ok(TxEnv {
        caller: Address::from(caller),
        gas_limit,
        gas_price: call_gas_price(call)?,
        tx_type: u8::from(field("accessList").is_some()),
        access_list: field("accessList")
            .map(access_list)
            .transpose()?
            .unwrap_or_default(),
        kind: field("to")
            .map(address)
            .transpose()?
            .map_or(TxKind::Create, |to| TxKind::Call(to.into())),
        value: field("value").map(u256).transpose()?.unwrap_or_default(),
        data: Bytes::from(
            field("input")
                .or(field("data"))
                .map(bytes)
                .transpose()?
                .unwrap_or_default(),
        ),
        nonce: node.state().nonce(&caller).map_err(state_failed)?,
        ..TxEnv::default()
    })
}

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_params(data: &[u8]) {
    let Ok(Value::Array(params)) = serde_json::from_slice(data) else {
        return;
    };
    for param in &params {
        let _ = address(param);
        let _ = u64_quantity(param);
        let _ = overrides(Some(param));
        for field in ["from", "to", "address"] {
            if let Some(value) = param.get(field) {
                let _ = address(value);
            }
        }
        for field in ["gas", "blockNumber"] {
            if let Some(value) = param.get(field) {
                let _ = u64_quantity(value);
            }
        }
        let _ = call_gas_price(param);
        if let Some(value) = param.get("accessList") {
            let _ = access_list(value);
        }
        for field in ["value", "input", "data"] {
            if let Some(value) = param.get(field) {
                let _ = if field == "value" {
                    u256(value).map(|_| ())
                } else {
                    bytes(value).map(|_| ())
                };
            }
        }
    }
}

/// The price a call pays per gas with no base fee: `gasPrice`, or the
/// priority fee capped by the fee cap.
fn call_gas_price(call: &Value) -> Result<u128, ErrorObjectOwned> {
    let field = |name: &str| {
        let value = call.get(name).filter(|value| !value.is_null());
        value.map(u256).transpose()
    };
    let price = match (field("gasPrice")?, field("maxFeePerGas")?) {
        (Some(price), _) => price,
        (None, Some(cap)) => field("maxPriorityFeePerGas")?.map_or(cap, |tip| tip.min(cap)),
        (None, None) => U256::ZERO,
    };
    u128::try_from(price).map_err(|_| invalid("gas price above 128 bits"))
}

fn access_list(value: &Value) -> Result<AccessList, ErrorObjectOwned> {
    let items = value
        .as_array()
        .ok_or_else(|| invalid("accessList is not a list"))?;
    let items = items.iter().map(|item| {
        let keys = item["storageKeys"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        Ok::<_, ErrorObjectOwned>(AccessListItem {
            address: address(&item["address"])?.into(),
            storage_keys: keys
                .iter()
                .map(|key| hash(key).map(B256::from))
                .collect::<Result<_, _>>()?,
        })
    });
    Ok(AccessList(items.collect::<Result<_, _>>()?))
}

/// Runs `method` on a blocking thread once fewer than [`max_simulations`]
/// others are running. A dropped request still holds its place until the
/// run ends.
async fn simulate<C: Chain>(
    rpc: Arc<Rpc<C>>,
    params: Params<'static>,
    method: fn(&Rpc<C>, &[Value]) -> RpcResult,
) -> RpcResult {
    let permit = rpc.simulations.clone().acquire_owned().await;
    let permit = permit.expect("never closed");
    let args = args(&params);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        method(&rpc, &args)
    })
    .await
    .map_err(|e| failed(e.to_string()))?
}

fn eth_call<C: Chain>(rpc: &Rpc<C>, args: &[Value]) -> RpcResult {
    let balances = overrides(args.get(2))?;
    let tx = {
        let chain = rpc.chain();
        head_state(&*chain, args.get(1))?;
        call_tx(&*chain, arg(args, 0)?)?
    };
    let result = call(rpc, &tx, &balances).map_err(execution_failed)?;
    match result {
        ExecutionResult::Success { .. } => Ok(data(result.output().map_or(&[][..], |out| out))),
        other => Err(reverted(&other)),
    }
}

/// The least gas limit with which the call succeeds, found by bisection.
/// Each run sees one head state, but the head may move between runs.
fn estimate_gas<C: Chain>(rpc: &Rpc<C>, args: &[Value]) -> Result<u64, ErrorObjectOwned> {
    let balances = overrides(args.get(2))?;
    let (mut base, balance) = {
        let chain = rpc.chain();
        head_state(&*chain, args.get(1))?;
        let mut base = call_tx(&*chain, arg(args, 0)?)?;
        // Like go-ethereum under Osaka, estimate only gas a transaction may declare.
        base.gas_limit = base.gas_limit.min(tx_gas_cap(chain.chain().spec));
        let balance = match balances.get(&base.caller) {
            Some(&balance) => balance,
            None => balance(&*chain, base.caller).map_err(state_failed)?,
        };
        (base, balance)
    };
    if base.gas_price > 0 {
        // Like go-ethereum, search only the gas the caller can pay for.
        let affordable = balance.saturating_sub(base.value) / U256::from(base.gas_price);
        base.gas_limit = base.gas_limit.min(affordable.saturating_to());
    }
    let succeeds = |gas_limit| {
        let tx = TxEnv {
            gas_limit,
            ..base.clone()
        };
        match call(rpc, &tx, &balances) {
            Ok(result) => Ok(result.is_success()),
            Err(EngineError::State(error)) => Err(state_failed(error)),
            Err(_) => Ok(false),
        }
    };
    let full = call(rpc, &base, &balances).map_err(execution_failed)?;
    if !full.is_success() {
        return Err(reverted(&full));
    }
    let mut low = full.tx_gas_used().saturating_sub(1);
    let mut high = base.gas_limit;
    let guess = (full.tx_gas_used().saturating_mul(64) / 63).saturating_add(2_300);
    if guess < high {
        if succeeds(guess)? {
            high = guess;
        } else {
            low = guess;
        }
    }
    while low + 1 < high {
        let mid = low + (high - low) / 2;
        if succeeds(mid)? {
            high = mid;
        } else {
            low = mid;
        }
    }
    if high == base.gas_limit {
        // No probe succeeded, and each may have run on a later head than `full`.
        let last = call(rpc, &base, &balances).map_err(execution_failed)?;
        if !last.is_success() {
            return Err(reverted(&last));
        }
    }
    Ok(high)
}

/// Blocks have no base fee, so every tip reward is [`GAS_PRICE`].
///
/// Reads each block under its own lock and keeps only its gas ratio, so a
/// long range neither holds up whatever extends the chain nor keeps whole
/// blocks in memory.
fn fee_history<C: Chain>(rpc: &Rpc<C>, args: &[Value]) -> RpcResult {
    let count =
        arg(args, 0).and_then(|count| count.as_u64().map_or_else(|| u64_quantity(count), Ok))?;
    let percentiles = args.get(2).and_then(Value::as_array).map_or(0, Vec::len);
    if percentiles > MAX_PERCENTILES {
        return Err(invalid(format!(
            "at most {MAX_PERCENTILES} reward percentiles"
        )));
    }
    let newest = {
        let chain = rpc.chain();
        block_number(&*chain, arg(args, 1)?)?.min(chain.head().number)
    };
    let count = count.clamp(1, 1_024).min(newest + 1);
    let mut oldest = None;
    let (mut ratios, mut base_fees, mut next) = (Vec::new(), Vec::new(), U256::ZERO);
    for number in newest + 1 - count..=newest {
        let chain = rpc.chain();
        let Some(block) = chain.block(number) else {
            continue;
        };
        oldest.get_or_insert(block.number);
        ratios.push(block.gas_used as f64 / block.gas_limit as f64);
        base_fees.push(quantity(block.base_fee()));
        next = block.next_base_fee();
    }
    base_fees.push(quantity(next));
    Ok(json!({
        "oldestBlock": quantity(oldest.unwrap_or(newest + 1)),
        "baseFeePerGas": base_fees,
        "gasUsedRatio": ratios,
        "reward": vec![vec![quantity(GAS_PRICE); percentiles]; ratios.len()],
    }))
}

/// Scans each block under its own lock, so a long scan does not hold up
/// whatever extends the chain.
fn get_logs<C: Chain>(rpc: &Rpc<C>, filter: &Value) -> RpcResult {
    let field = |name: &str| filter.get(name).filter(|value| !value.is_null());
    let (from, to) = log_range(
        &*rpc.chain(),
        field("blockHash"),
        field("fromBlock"),
        field("toBlock"),
    )?;
    let logs = Matcher::new(filter)?
        .scan(rpc, from, to)
        .map_err(|(number, _)| not_held(number, rpc.chain().earliest()))?;
    logs.map(Value::Array).ok_or_else(|| {
        LOGS.over_logs.fetch_add(1, Relaxed);
        invalid(format!("more than {MAX_LOGS} logs match"))
    })
}

/// What log queries have cost since the process started.
pub static LOGS: Logs = Logs {
    blocks: AtomicU64::new(0),
    examined: AtomicU64::new(0),
    matched: AtomicU64::new(0),
    over_blocks: AtomicU64::new(0),
    over_logs: AtomicU64::new(0),
};

pub struct Logs {
    /// Blocks scanned for logs.
    pub blocks: AtomicU64,
    /// Logs in them checked against a filter.
    pub examined: AtomicU64,
    /// Logs that matched.
    pub matched: AtomicU64,
    /// Queries refused for spanning more than [`MAX_LOG_BLOCKS`].
    pub over_blocks: AtomicU64,
    /// Queries refused for matching more than [`MAX_LOGS`].
    pub over_logs: AtomicU64,
}

/// What one scan has cost, added to [`LOGS`] once it ends.
#[derive(Default)]
struct Scanned {
    blocks: u64,
    examined: u64,
    matched: u64,
}

impl Drop for Scanned {
    fn drop(&mut self) {
        LOGS.blocks.fetch_add(self.blocks, Relaxed);
        LOGS.examined.fetch_add(self.examined, Relaxed);
        LOGS.matched.fetch_add(self.matched, Relaxed);
    }
}

/// The logs a filter's `address` and `topics` select.
struct Matcher {
    addresses: Option<HashSet<[u8; 20]>>,
    topics: Vec<Option<HashSet<[u8; 32]>>>,
}

impl Matcher {
    fn new(filter: &Value) -> Result<Self, ErrorObjectOwned> {
        let field = |name: &str| filter.get(name).filter(|value| !value.is_null());
        let addresses = match field("address") {
            None => None,
            Some(Value::Array(list)) => Some(
                list.iter()
                    .map(address)
                    .collect::<Result<HashSet<_>, _>>()?,
            ),
            Some(one) => Some(HashSet::from([address(one)?])),
        };
        let topics = match field("topics") {
            None => Vec::new(),
            Some(Value::Array(positions)) => positions
                .iter()
                .map(|position| match position {
                    Value::Null => Ok(None),
                    Value::Array(list) => list
                        .iter()
                        .map(hash)
                        .collect::<Result<HashSet<_>, _>>()
                        .map(Some),
                    one => hash(one).map(|topic| Some(HashSet::from([topic]))),
                })
                .collect::<Result<Vec<_>, _>>()?,
            Some(_) => return Err(invalid("topics must be an array")),
        };
        Ok(Self { addresses, topics })
    }

    fn matches(&self, log: &seth_executor::Log) -> bool {
        let address_matches = self
            .addresses
            .as_ref()
            .is_none_or(|set| set.contains(&log.address));
        address_matches
            && self.topics.iter().enumerate().all(|(position, wanted)| {
                wanted.as_ref().is_none_or(|set| {
                    log.topics
                        .get(position)
                        .is_some_and(|topic| set.contains(topic))
                })
            })
    }

    /// The matching logs in blocks `from` through `to`, or none when more
    /// than [`MAX_LOGS`] match. Fails on the first block the chain does not
    /// hold, with its number and the logs matched before it.
    fn scan<C: Chain>(
        &self,
        rpc: &Rpc<C>,
        from: u64,
        to: u64,
    ) -> Result<Option<Vec<Value>>, (u64, Vec<Value>)> {
        let mut logs = Vec::new();
        let mut scanned = Scanned::default();
        for number in from..=to {
            let mut scan = |block: &Block| self.matched(block, &mut logs, &mut scanned);
            let chain = rpc.chain();
            let within = match chain.lookup(number).map(Lookup::read) {
                Some(Ok(block)) => Some(scan(&block)),
                Some(Err(read)) => {
                    // A stored block is read once the chain is let go.
                    drop(chain);
                    read().ok().flatten().map(|(block, ())| scan(&block))
                }
                None => None,
            };
            match within {
                Some(true) => {}
                Some(false) => return Ok(None),
                None => return Err((number, logs)),
            }
        }
        Ok(Some(logs))
    }

    /// Adds the matching logs of `block` to `logs`, unless that makes more
    /// than [`MAX_LOGS`].
    fn matched(&self, block: &Block, logs: &mut Vec<Value>, scanned: &mut Scanned) -> bool {
        scanned.blocks += 1;
        let mut log_index = 0usize;
        for (tx_index, receipt) in block.receipts.iter().enumerate() {
            for log in &receipt.logs {
                scanned.examined += 1;
                if self.matches(log) {
                    scanned.matched += 1;
                    if logs.len() == MAX_LOGS {
                        return false;
                    }
                    logs.push(log_json(block, tx_index, log_index, log));
                }
                log_index += 1;
            }
        }
        true
    }
}

fn filter_id(args: &[Value]) -> Result<String, ErrorObjectOwned> {
    arg(args, 0)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("filter id must be a string"))
}

/// The block at `number`, with block 0 naming the earliest one held, refusing
/// one pruned from this node's history and `None` for one above the head.
fn held(node: &dyn Chain, number: u64) -> Result<Option<BlockRef<'_>>, ErrorObjectOwned> {
    let earliest = node.earliest();
    match number {
        0 => Ok(node.block(earliest)),
        number if number < earliest => Err(not_held(number, earliest)),
        number => Ok(node.block(number)),
    }
}

/// Why the chain lacks block `number`, given the oldest block it holds.
fn not_held(number: u64, earliest: u64) -> ErrorObjectOwned {
    if number < earliest {
        failed(format!(
            "block {number} is not in this node's history, which starts at block {earliest}"
        ))
    } else {
        failed(format!("block {number} could not be read"))
    }
}

fn no_filter() -> ErrorObjectOwned {
    failed("filter does not exist")
}

/// A block number a filter names as a number or as `earliest`.
fn numeric_bound(bound: Option<&Value>) -> Result<Option<u64>, ErrorObjectOwned> {
    match bound.filter(|bound| !bound.is_null()) {
        None => Ok(None),
        Some(Value::String(tag))
            if matches!(tag.as_str(), "latest" | "pending" | "safe" | "finalized") =>
        {
            Ok(None)
        }
        Some(Value::String(tag)) if tag == "earliest" => Ok(Some(0)),
        Some(number) => u64_quantity(number).map(Some),
    }
}

/// The first block a log filter's polls scan: 0 for a `blockHash` filter or
/// an `earliest` `fromBlock`, a numeric `fromBlock` as given, and otherwise
/// the block after the head.
fn poll_start(node: &dyn Chain, criteria: &Value) -> Result<u64, ErrorObjectOwned> {
    let field = |name: &str| criteria.get(name).filter(|value| !value.is_null());
    if field("blockHash").is_some() {
        return Ok(0);
    }
    let start = numeric_bound(field("fromBlock"))?.unwrap_or(node.head().number + 1);
    match numeric_bound(field("toBlock"))? {
        Some(to) if to < start => Err(invalid(format!(
            "toBlock {to} is before the filter's start block {start}"
        ))),
        _ => Ok(start),
    }
}

/// What the filter installed as `id` matched since its previous poll: block
/// hashes for a block filter, logs for a log filter.
fn filter_changes<C: Chain>(rpc: &Rpc<C>, id: &str) -> RpcResult {
    let filter = rpc.filters.get(id).ok_or_else(no_filter)?;
    let mut cursor = filter.cursor();
    match filter.criteria().map_err(|e| failed(e.to_string()))? {
        None => block_changes(rpc, id, &mut cursor),
        Some(criteria) => log_changes(rpc, &criteria, &mut cursor),
    }
}

/// The hashes of the blocks from `cursor` to the head. A filter that fell
/// more than [`MAX_BLOCK_FILTER_HASHES`] blocks behind is removed instead.
fn block_changes<C: Chain>(rpc: &Rpc<C>, id: &str, cursor: &mut u64) -> RpcResult {
    let head = rpc.chain().head().number;
    if *cursor > head {
        return Ok(json!([]));
    }
    if head - *cursor + 1 > MAX_BLOCK_FILTER_HASHES {
        rpc.filters.remove(id);
        return Err(failed(format!(
            "filter does not exist: it was not polled for more than {MAX_BLOCK_FILTER_HASHES} blocks"
        )));
    }
    let mut hashes = Vec::new();
    while *cursor <= head {
        let Some(block) = rpc.chain().block(*cursor).map(|block| block.hash) else {
            break;
        };
        hashes.push(data(&block));
        *cursor += 1;
    }
    Ok(Value::Array(hashes))
}

/// The logs a log filter matches from `cursor` to the head, or to its numeric
/// `toBlock`, over at most [`MAX_POLL_BLOCKS`] blocks. When more than
/// [`MAX_LOGS`] match, it scans fewer blocks, and fails on a block that alone
/// has more, moving past it. It stops before a block it does not hold, and
/// fails on that block, moving past the blocks pruned from its history.
fn log_changes<C: Chain>(rpc: &Rpc<C>, criteria: &Value, cursor: &mut u64) -> RpcResult {
    let field = |name: &str| criteria.get(name).filter(|value| !value.is_null());
    let (from, last) = match field("blockHash") {
        Some(_) if *cursor > 0 => return Ok(json!([])),
        Some(hash_value) => {
            let hash = hash(hash_value)?;
            let number = rpc.chain().block_by_hash(&hash).map(|block| block.number);
            let Some(number) = number else {
                return Ok(json!([]));
            };
            (number, number)
        }
        None => {
            let head = rpc.chain().head().number;
            let last = numeric_bound(field("toBlock"))?.map_or(head, |to| to.min(head));
            (*cursor, last)
        }
    };
    if from > last {
        return Ok(json!([]));
    }
    let matcher = Matcher::new(criteria)?;
    let mut to = last.min(from + MAX_POLL_BLOCKS - 1);
    loop {
        let logs = match matcher.scan(rpc, from, to) {
            Ok(logs) => logs,
            Err((number, logs)) if number > from => {
                *cursor = number;
                return Ok(Value::Array(logs));
            }
            Err(_) => {
                let earliest = rpc.chain().earliest();
                *cursor = from.max(earliest);
                return Err(not_held(from, earliest));
            }
        };
        if let Some(logs) = logs {
            *cursor = to + 1;
            return Ok(Value::Array(logs));
        }
        if from == to {
            *cursor = to + 1;
            LOGS.over_logs.fetch_add(1, Relaxed);
            return Err(invalid(format!(
                "block {from} has more than {MAX_LOGS} matching logs"
            )));
        }
        to = from + (to - from) / 2;
    }
}

fn log_range(
    node: &dyn Chain,
    block_hash: Option<&Value>,
    from: Option<&Value>,
    to: Option<&Value>,
) -> Result<(u64, u64), ErrorObjectOwned> {
    let (from, to) = match block_hash {
        Some(hash_value) => {
            let number = block_number(node, &json!({ "blockHash": hash_value }))?;
            (number, number)
        }
        None => (
            from.map_or(Ok(node.head().number), |tag| block_number(node, tag))?,
            to.map_or(Ok(node.head().number), |tag| block_number(node, tag))?,
        ),
    };
    let to = to.min(node.head().number);
    if to.saturating_sub(from) >= MAX_LOG_BLOCKS {
        LOGS.over_blocks.fetch_add(1, Relaxed);
        return Err(invalid(format!(
            "block range must be at most {MAX_LOG_BLOCKS} blocks"
        )));
    }
    Ok((from, to))
}

fn log_json(block: &Block, tx_index: usize, log_index: usize, log: &seth_executor::Log) -> Value {
    json!({
        "address": data(&log.address),
        "topics": log.topics.iter().map(|topic| data(topic)).collect::<Vec<_>>(),
        "data": data(&log.data),
        "blockNumber": quantity(block.number),
        "blockHash": data(&block.hash),
        "transactionHash": data(&block.receipts[tx_index].tx_hash),
        "transactionIndex": quantity(tx_index),
        "logIndex": quantity(log_index),
        "removed": false,
    })
}

fn root(block: &Block, item: impl Fn(&seth_executor::Receipt) -> Vec<u8>) -> B256 {
    if block.receipts.is_empty() {
        EMPTY_ROOT
    } else {
        keccak256(block.receipts.iter().flat_map(item).collect::<Vec<_>>())
    }
}

fn block_json(block: &Block, full: bool) -> Value {
    let mut bloom = [0u8; 256];
    for receipt in &block.receipts {
        for (out, bits) in bloom.iter_mut().zip(receipt.bloom) {
            *out |= bits;
        }
    }
    json!({
        "number": quantity(block.number),
        "hash": data(&block.hash),
        "parentHash": data(&block.parent_hash),
        "nonce": "0x0000000000000000",
        "sha3Uncles": data(EMPTY_UNCLES.as_slice()),
        "logsBloom": data(&bloom),
        "transactionsRoot": data(root(block, |r| r.tx_hash.to_vec()).as_slice()),
        "receiptsRoot": data(root(block, |r| {
            [&r.tx_hash[..], &[u8::from(r.status)], &r.cumulative_gas_used.to_be_bytes()].concat()
        }).as_slice()),
        "stateRoot": data(&block.state_root),
        "miner": data(&[0; 20]),
        "difficulty": "0x0",
        "totalDifficulty": "0x0",
        "extraData": "0x",
        "size": "0x0",
        "gasLimit": quantity(block.gas_limit),
        "gasUsed": quantity(block.gas_used),
        "timestamp": quantity(block.timestamp),
        "baseFeePerGas": quantity(block.base_fee()),
        "mixHash": data(&block.mix_hash),
        "transactions": (0..block.receipts.len())
            .map(|index| {
                if full {
                    transaction_json(block, index)
                } else {
                    data(&block.receipts[index].tx_hash)
                }
            })
            .collect::<Vec<_>>(),
        "uncles": [],
    })
}

/// The receipts of `block`, as `eth_getBlockReceipts` answers, written
/// straight to JSON: building a `Value` tree per receipt took most of the call
/// on roads of thousands of receipts.
fn receipts_json(block: &Block) -> Written {
    let mut out = String::with_capacity(receipts_len(block));
    out.push('[');
    let mut first_log = 0;
    for (index, receipt) in block.receipts.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_receipt(&mut out, block, index, first_log);
        first_log += receipt.logs.len();
    }
    out.push(']');
    Written(out.into())
}

/// The receipts JSON of `block`, written once for every request for it while
/// [`Receipts`] holds it: each of many readers polling every block would
/// otherwise write it again.
fn shared_receipts<C: Chain>(rpc: &Rpc<C>, block: &Block) -> Written {
    let cell = rpc.receipts().cell(block.hash);
    let mut wrote = false;
    let json = cell
        .get_or_init(|| {
            wrote = true;
            receipts_json(block)
        })
        .clone();
    if wrote {
        rpc.receipts().written(block.hash, &cell);
    }
    json
}

/// Megabytes of receipts JSON held by default.
pub const RECEIPTS_MIB: usize = 256;

/// The bytes counted for each block held besides its JSON, so that blocks
/// with few receipts cannot fill memory with entries.
const RECEIPTS_ENTRY_BYTES: usize = 256;

/// The receipts JSON of the blocks last asked for, by block hash, held
/// while it takes at most `max_bytes`. The oldest is dropped first, though
/// the latest is held whatever its size.
struct Receipts {
    max_bytes: usize,
    bytes: usize,
    order: VecDeque<[u8; 32]>,
    /// Each block's JSON once written, with the bytes counted for it.
    held: HashMap<[u8; 32], (Arc<OnceLock<Written>>, usize)>,
}

impl Receipts {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            bytes: 0,
            order: VecDeque::new(),
            held: HashMap::new(),
        }
    }

    /// The cell holding the JSON of the block with `hash`, for whoever
    /// writes it to count once written.
    fn cell(&mut self, hash: [u8; 32]) -> Arc<OnceLock<Written>> {
        if let Some((cell, _)) = self.held.get(&hash) {
            return cell.clone();
        }
        let cell = Arc::new(OnceLock::new());
        self.held.insert(hash, (cell.clone(), RECEIPTS_ENTRY_BYTES));
        self.order.push_back(hash);
        self.bytes += RECEIPTS_ENTRY_BYTES;
        self.trim();
        cell
    }

    /// Counts the JSON written in `cell` if it is still held, dropping the
    /// oldest blocks held past the limit.
    fn written(&mut self, hash: [u8; 32], cell: &Arc<OnceLock<Written>>) {
        let Some((held, bytes)) = self.held.get_mut(&hash) else {
            return;
        };
        if !Arc::ptr_eq(held, cell) {
            return;
        }
        let written = cell.get().map_or(0, |json| json.0.len());
        *bytes += written;
        self.bytes += written;
        self.trim();
    }

    fn trim(&mut self) {
        while self.bytes > self.max_bytes && self.order.len() > 1 {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, bytes)) = self.held.remove(&oldest) {
                self.bytes -= bytes;
            }
        }
    }
}

/// At least the length of what [`receipts_json`] writes for `block`, so that
/// the text is not moved as it grows.
fn receipts_len(block: &Block) -> usize {
    // What a receipt and a log take at most, apart from the log's topics
    // and data.
    const RECEIPT: usize = 1_216;
    const LOG: usize = 448;
    const TOPIC: usize = 2 * 32 + 5;
    let logs = block.receipts.iter().flat_map(|receipt| &receipt.logs);
    let logs: usize = logs
        .map(|log| LOG + log.topics.len() * TOPIC + 2 * log.data.len())
        .sum();
    2 + block.receipts.len() * RECEIPT + logs
}

/// JSON written here, which serde_json emits as it is. A `RawValue` made
/// from a string would parse it all again to check it, which on a road's
/// receipts took a quarter of the call.
#[derive(Clone)]
struct Written(Arc<str>);

impl serde::Serialize for Written {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        // The name serde_json gives raw JSON, as `RawValue` serializes.
        const RAW: &str = "$serde_json::private::RawValue";
        let mut raw = serializer.serialize_struct(RAW, 1)?;
        raw.serialize_field(RAW, &*self.0)?;
        raw.end()
    }
}

fn receipt_json(block: &Block, index: usize) -> Value {
    let first_log = block.receipts[..index]
        .iter()
        .map(|r| r.logs.len())
        .sum::<usize>();
    let mut out = String::new();
    write_receipt(&mut out, block, index, first_log);
    serde_json::from_str(&out).expect("a receipt is JSON")
}

/// Writes the receipt at `index`, whose first log is the block's `first_log`
/// one, with its keys in the order a `Value` keeps them.
fn write_receipt(out: &mut String, block: &Block, index: usize, first_log: usize) {
    let receipt = &block.receipts[index];
    let to = seth_evm_tx::recipient(&block.txs[index]);
    out.push_str("{\"blockHash\":");
    hex(out, &block.hash);
    out.push_str(",\"blockNumber\":");
    quantity_to(out, block.number);
    out.push_str(",\"contractAddress\":");
    hex_or_null(out, receipt.contract_address.as_ref().map(|a| &a[..]));
    #[cfg(feature = "pq")]
    if let Some(created) = created_pq_address(receipt) {
        out.push_str(",\"createdPQAddress\":");
        hex(out, created);
    }
    out.push_str(",\"cumulativeGasUsed\":");
    quantity_to(out, receipt.cumulative_gas_used);
    out.push_str(",\"effectiveGasPrice\":");
    quantity_to(out, receipt.effective_gas_price);
    out.push_str(",\"from\":");
    hex(out, &receipt.sender);
    out.push_str(",\"gasUsed\":");
    quantity_to(out, receipt.gas_used);
    out.push_str(",\"logs\":[");
    for (offset, log) in receipt.logs.iter().enumerate() {
        if offset > 0 {
            out.push(',');
        }
        out.push_str("{\"address\":");
        hex(out, &log.address);
        out.push_str(",\"blockHash\":");
        hex(out, &block.hash);
        out.push_str(",\"blockNumber\":");
        quantity_to(out, block.number);
        out.push_str(",\"data\":");
        hex(out, &log.data);
        out.push_str(",\"logIndex\":");
        quantity_to(out, (first_log + offset) as u64);
        out.push_str(",\"removed\":false,\"topics\":[");
        for (i, topic) in log.topics.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            hex(out, topic);
        }
        out.push_str("],\"transactionHash\":");
        hex(out, &receipt.tx_hash);
        out.push_str(",\"transactionIndex\":");
        quantity_to(out, index as u64);
        out.push('}');
    }
    out.push_str("],\"logsBloom\":");
    hex(out, &receipt.bloom);
    out.push_str(",\"status\":");
    quantity_to(out, u8::from(receipt.status));
    out.push_str(",\"to\":");
    hex_or_null(out, to.as_ref().map(|to| &to[..]));
    out.push_str(",\"transactionHash\":");
    hex(out, &receipt.tx_hash);
    out.push_str(",\"transactionIndex\":");
    quantity_to(out, index as u64);
    out.push_str(",\"type\":");
    quantity_to(out, receipt.tx_type);
    out.push('}');
}

/// Writes `bytes` as a quoted `0x` hex JSON string, as [`data`] makes them.
fn hex(out: &mut String, bytes: &[u8]) {
    out.push_str("\"0x");
    // Most of what is written is an address or a hash, and clearing a buffer
    // for more than that would cost more than encoding it.
    if bytes.len() <= 32 {
        hex_chunks::<64>(out, bytes);
    } else {
        hex_chunks::<512>(out, bytes);
    }
    out.push('"');
}

/// Writes `bytes` as hex digits, `N / 2` bytes at a time.
fn hex_chunks<const N: usize>(out: &mut String, bytes: &[u8]) {
    let mut buf = [0; N];
    for chunk in bytes.chunks(N / 2) {
        let hex = alloy_primitives::hex::encode_to_str(chunk, &mut buf[..chunk.len() * 2]);
        out.push_str(hex.expect("the buffer holds twice the chunk"));
    }
}

/// Writes `bytes` as [`hex`] does, or JSON's `null` for none.
fn hex_or_null(out: &mut String, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => hex(out, bytes),
        None => out.push_str("null"),
    }
}

/// Writes `value` as a quoted hex JSON string, as [`quantity`] makes it.
fn quantity_to(out: &mut String, value: impl std::fmt::LowerHex) {
    use std::fmt::Write as _;
    write!(out, "\"{value:#x}\"").expect("writing to a string");
}

/// The transaction at `index` in `block`, null past its end.
fn transaction_at(block: &Block, index: u64) -> Value {
    usize::try_from(index)
        .ok()
        .filter(|&index| index < block.txs.len())
        .map_or(Value::Null, |index| transaction_json(block, index))
}

/// The transaction at `index` in `block`, with the sender its receipt records.
fn stored(block: &Block, index: usize) -> Result<DecodedTx, TxError> {
    let receipt = &block.receipts[index];
    decode_with(&block.txs[index], Path::Rpc, |hash| {
        (*hash == receipt.tx_hash).then_some(receipt.sender)
    })
}

/// The transaction without its signature fields.
fn transaction_json(block: &Block, index: usize) -> Value {
    stored(block, index).map_or(Value::Null, |tx| {
        let price = quantity(block.receipts[index].effective_gas_price);
        tx_json(&tx, price, Some((block, index)))
    })
}

/// A transaction with its inclusion fields, null while it is pending.
fn tx_json(tx: &DecodedTx, gas_price: Value, included: Option<(&Block, usize)>) -> Value {
    json!({
        "hash": data(&tx.hash),
        "from": data(&tx.sender),
        "to": tx.to().map_or(Value::Null, |to| data(&to)),
        "type": quantity(tx.tx_type()),
        "nonce": quantity(tx.nonce()),
        "gas": quantity(tx.gas_limit()),
        "value": quantity(tx.value()),
        "input": data(tx.input()),
        "chainId": tx.chain_id().map_or(Value::Null, quantity),
        "gasPrice": gas_price,
        "maxFeePerGas": quantity(tx.max_fee_per_gas()),
        "maxPriorityFeePerGas": tx.max_priority_fee_per_gas().map_or(Value::Null, quantity),
        "blockHash": included.map_or(Value::Null, |(block, _)| data(&block.hash)),
        "blockNumber": included.map_or(Value::Null, |(block, _)| quantity(block.number)),
        "transactionIndex": included.map_or(Value::Null, |(_, index)| quantity(index)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use seth_engine::{NativeCall, NativeOutcome, NativeState};
    use seth_executor::SpecId;

    const TEST_NATIVE: Address = Address::new([0x42; 20]);
    const MISSING: Address = Address::new([0x43; 20]);
    const STORED: Address = Address::new([0x44; 20]);

    type Probe = Box<dyn Fn() + Sync + Send>;

    struct TestChain {
        spec: ChainSpec,
        state: FlatState,
        number: u64,
        native: Arc<TestNative>,
        included: Option<Block>,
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
        fn chain(&self) -> &ChainSpec {
            &self.spec
        }

        fn gas_limit(&self) -> u64 {
            30_000_000
        }

        fn head(&self) -> Head {
            Head {
                number: self.number,
                hash: [0; 32],
                timestamp: 0,
                time_nanos: 0,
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
            Ok(self.included.as_ref().and_then(|block| {
                let index = block.txs.iter().position(|raw| keccak256(raw).0 == *hash)?;
                Some((BlockRef::Borrowed(block), index))
            }))
        }

        fn submit(&self, _: Vec<u8>) -> Result<[u8; 32], String> {
            Err("test".to_owned())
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
            spec: ChainSpec {
                chain_id: 1,
                spec: SpecId::AMSTERDAM,
                h_batch: None,
            },
            state,
            number: 0,
            native: Arc::default(),
            included: None,
        })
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
        for ty in 0x70..=0x75 {
            let result: Result<Value, _> = api
                .call("eth_sendRawTransaction", [format!("0x{ty:02x}")])
                .await;
            assert!(result.unwrap_err().to_string().contains("--features pq"));
        }
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn pending_lookup_and_batch_status_agree() {
        let sender = [1; 20];
        let raws = vec![vec![1], vec![2]];
        let hashes: Vec<_> = raws.iter().map(|raw| keccak256(raw).0).collect();
        let args = [data(&hashes[1])];
        for (expired, used, held, expected) in [
            (false, false, 0, ["pending", "pending"]),
            (true, false, 0, ["dropped", "dropped"]),
            (false, true, 0, ["replaced", "replaced"]),
            (false, false, 1, ["included", "replaced"]),
            (true, true, 2, ["included", "included"]),
            (false, true, 2, ["included", "included"]),
        ] {
            let mut state = FlatState::new();
            if used {
                state
                    .apply(
                        1,
                        &[seth_state_layout::flat::Write {
                            key: seth_state_layout::nonce_key(&sender).to_vec(),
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
                txs: raws[..held].to_vec(),
                receipts: Vec::new(),
            });
            let mut at = Instant::now();
            if expired {
                at -= batches::BATCH_TTL + Duration::from_secs(1);
            }
            rpc.batches.remember(Sent {
                raws: raws.clone(),
                hashes: hashes.clone(),
                sender,
                first_nonce: 0,
                at,
            });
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
                    &[seth_state_layout::flat::Write {
                        key: seth_state_layout::balance_key(&STORED.into_array()).to_vec(),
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
        let log = |n: u8, topics: usize| seth_executor::Log {
            address: [n; 20],
            topics: vec![[n; 32]; topics],
            data: vec![n; 100 * usize::from(n)],
        };
        let receipt = |logs, contract_address, tx_hash| seth_executor::Receipt {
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
        assert_eq!(receipt_json(&block, 1), values[1]);
        assert_eq!(values[0]["to"], json!(format!("0x{}", "11".repeat(20))));
        assert_eq!(
            values[0]["effectiveGasPrice"],
            json!(format!("0x{}", "ff".repeat(32)))
        );
        assert_eq!(values[1]["logs"][1]["logIndex"], json!("0x2"));
    }

    #[test]
    fn serves_the_sender_its_receipt_records() {
        // A legacy transfer to 0x11.., whose signature (r = s = 1) does not
        // recover to the receipt's sender.
        let mut raw = vec![0xdf, 0x80, 0x01, 0x82, 0x52, 0x08, 0x94];
        raw.extend([0x11; 20]);
        raw.extend([0x80, 0x80, 0x25, 0x01, 0x01]);
        let receipt = seth_executor::Receipt {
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
            contract_address: None,
        };
        let mut block = Block {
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
        };
        let sender = Value::String(format!("0x{}", "22".repeat(20)));
        let to = Value::String(format!("0x{}", "11".repeat(20)));
        assert_eq!(transaction_json(&block, 0)["from"], sender);
        assert_eq!(transaction_json(&block, 0)["to"], to);
        assert_eq!(receipt_json(&block, 0)["to"], to);

        block.receipts[0].tx_hash = [0; 32];
        assert_ne!(transaction_json(&block, 0)["from"], sender);
    }
}
