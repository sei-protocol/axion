//! Log queries and installed block/log filters (`eth_getLogs`, `eth_newFilter`,
//! `eth_newBlockFilter`, `eth_newPendingTransactionFilter`,
//! `eth_getFilterChanges`, `eth_getFilterLogs`, `eth_uninstallFilter`).
//!
//! Owns the bounded filter table ([`Filters`]), log filter matching
//! ([`Matcher`]), and global log-scan counters ([`LOGS`]).
//!
//! Lock-order invariant: each block in a log or block-filter scan acquires the
//! chain lock per block rather than across the whole range. Stored blocks
//! release the chain read guard before reading history and formatting logs;
//! in-memory blocks run `scan` while holding the read guard for that block.
//! [`Filters::installed`] is never held while taking the chain lock.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use jsonrpsee::core::traits::IdProvider;
use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::server::RandomStringIdProvider;
use jsonrpsee::types::{ErrorObjectOwned, Params, SubscriptionId};
use jsonrpsee::RpcModule;
use serde_json::{json, Value};

use crate::encoding::{
    address, arg, args, block_number, data, failed, hash, invalid, log_json, u64_quantity,
};
use crate::{Block, BlockRef, Chain, Lookup, Rpc, RpcResult, MAX_LOGS, MAX_LOG_BLOCKS};

/// How long a filter stays installed without a poll, as in sei-chain.
pub const FILTER_TIMEOUT: Duration = Duration::from_secs(120);
/// The most filters installed at once, as in sei-chain.
pub const MAX_FILTERS: usize = 1000;
/// The most blocks a block filter may fall behind before it is removed.
pub const MAX_BLOCK_FILTER_HASHES: u64 = 1000;
/// The most blocks one poll of a log filter scans.
pub const MAX_POLL_BLOCKS: u64 = 2000;
/// The largest serialized log filter retained by the node.
pub const MAX_FILTER_BYTES: usize = 1 << 20;

/// An installed filter: a log filter's criteria, or none for a block filter,
/// and the first block its next poll scans.
pub(crate) struct Filter {
    logs: Option<Box<[u8]>>,
    // A fixed upper bound is a literal height, even at genesis.
    end: Option<u64>,
    pub cursor: Mutex<u64>,
}

impl Filter {
    pub fn criteria(&self) -> Result<Option<Value>, serde_json::Error> {
        self.logs.as_deref().map(serde_json::from_slice).transpose()
    }

    pub fn cursor(&self) -> MutexGuard<'_, u64> {
        self.cursor.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Installed {
    filter: Arc<Filter>,
    polled: Instant,
}

impl Installed {
    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.polled) > FILTER_TIMEOUT
    }
}

#[derive(Default)]
pub(crate) struct Filters {
    installed: Mutex<HashMap<String, Installed>>,
}

impl Filters {
    fn installed(&self) -> MutexGuard<'_, HashMap<String, Installed>> {
        self.installed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Installs a filter and returns its ID.
    fn add(&self, logs: Option<Value>, cursor: u64, end: Option<u64>) -> Result<String, String> {
        let logs = logs
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| error.to_string())?;
        if logs
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_FILTER_BYTES)
        {
            return Err(format!(
                "filter is too large: maximum is {MAX_FILTER_BYTES} bytes"
            ));
        }
        let now = Instant::now();
        let mut installed = self.installed();
        installed.retain(|_, filter| !filter.expired(now));
        if installed.len() >= MAX_FILTERS {
            return Err(format!(
                "too many filters: maximum allowed is {MAX_FILTERS}"
            ));
        }
        let id = loop {
            let id = match RandomStringIdProvider::new(16).next_id() {
                SubscriptionId::Str(id) => format!("0x{}", hex::encode(id.as_bytes())),
                SubscriptionId::Num(id) => format!("0x{id:x}"),
            };
            if !installed.contains_key(&id) {
                break id;
            }
        };
        let filter = Arc::new(Filter {
            logs: logs.map(Vec::into_boxed_slice),
            end,
            cursor: Mutex::new(cursor),
        });
        installed.insert(
            id.clone(),
            Installed {
                filter,
                polled: now,
            },
        );
        Ok(id)
    }

    /// The filter installed as `id`, restarting its timeout.
    pub fn get(&self, id: &str) -> Option<Arc<Filter>> {
        let now = Instant::now();
        let mut installed = self.installed();
        let entry = installed.get_mut(id)?;
        if entry.expired(now) {
            installed.remove(id);
            return None;
        }
        entry.polled = now;
        Some(entry.filter.clone())
    }

    /// Removes the filter installed as `id`, reporting whether it was installed.
    pub fn remove(&self, id: &str) -> bool {
        self.installed()
            .remove(id)
            .is_some_and(|entry| !entry.expired(Instant::now()))
    }
}

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
) -> Result<(), RegisterMethodError> {
    module.register_blocking_method("eth_getLogs", |params, rpc, _| {
        get_logs(&rpc, arg(&args(&params), 0)?, None)
    })?;
    module.register_blocking_method("eth_newFilter", |params, rpc, _| {
        let criteria = arg(&args(&params), 0)?.clone();
        Matcher::new(&criteria)?;
        if let Some(block) = criteria.get("blockHash").filter(|value| !value.is_null()) {
            hash(block)?;
        }
        let (start, end) = poll_bounds(&*rpc.chain(), &criteria)?;
        let id = rpc
            .filters
            .add(Some(criteria), start, end)
            .map_err(failed)?;
        Ok::<_, ErrorObjectOwned>(json!(id))
    })?;
    module.register_blocking_method("eth_newBlockFilter", |_, rpc, _| {
        let start = rpc.chain().head().number + 1;
        let id = rpc.filters.add(None, start, None).map_err(failed)?;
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
            Some(criteria) => get_logs(&rpc, &criteria, filter.end),
            None => Err(no_filter()),
        }
    })?;
    module.register_method("eth_uninstallFilter", |params, rpc, _| {
        Ok::<_, ErrorObjectOwned>(json!(rpc.filters.remove(&filter_id(&args(&params))?)))
    })?;
    Ok(())
}

/// Checks seid's optional boolean against the request's validated JSON.
pub(crate) fn pending_filter_args(params: &Params) -> Result<(), ErrorObjectOwned> {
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
/// Scans each block under its own lock, so a long scan does not hold up
/// whatever extends the chain.
fn get_logs<C: Chain>(rpc: &Rpc<C>, filter: &Value, end: Option<u64>) -> RpcResult {
    let Some((from, to)) = log_range(&*rpc.chain(), filter, end)? else {
        return Ok(json!([]));
    };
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
pub(crate) struct Matcher {
    addresses: Option<HashSet<[u8; 20]>>,
    topics: Vec<Option<HashSet<[u8; 32]>>>,
}

impl Matcher {
    pub(crate) fn new(filter: &Value) -> Result<Self, ErrorObjectOwned> {
        let field = |name: &str| filter.get(name).filter(|value| !value.is_null());
        let addresses = match field("address") {
            None => None,
            Some(Value::Array(list)) if list.is_empty() => None,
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
                    Value::Array(list) if list.is_empty() => Ok(None),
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

    fn matches(&self, log: &axion_engine::Log) -> bool {
        // A wildcard still requires a topic at that position.
        if self.topics.len() > log.topics.len() {
            return false;
        }
        let address_matches = self
            .addresses
            .as_ref()
            .is_none_or(|set| set.contains(&log.address));
        address_matches
            && self
                .topics
                .iter()
                .zip(&log.topics)
                .all(|(wanted, topic)| wanted.as_ref().is_none_or(|set| set.contains(topic)))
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

#[test]
fn empty_alternatives_are_wildcards_but_topic_positions_must_exist() {
    let log = axion_engine::Log {
        address: [1; 20],
        topics: vec![[7; 32]],
        data: Vec::new(),
    };
    let matches = |filter: Value| Matcher::new(&filter).unwrap().matches(&log);
    let topic = data(&log.topics[0]);
    assert!(matches(json!({"address": []})));
    assert!(matches(json!({"topics": [[]]})));
    assert!(matches(json!({"topics": [null]})));
    assert!(!matches(json!({"topics": [topic, null]})));
    assert!(!matches(json!({"topics": [topic, []]})));
    assert!(!matches(json!({"topics": [[data(&[8; 32])]]})));
}

fn filter_id(args: &[Value]) -> Result<String, ErrorObjectOwned> {
    arg(args, 0)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid("filter id must be a string"))
}

/// The block at `number`, with block 0 naming the earliest one held, refusing
/// one pruned from this node's history and `None` for one above the head.
pub(crate) fn held(
    node: &dyn Chain,
    number: u64,
) -> Result<Option<BlockRef<'_>>, ErrorObjectOwned> {
    let earliest = node.earliest();
    match number {
        0 => Ok(node.block(earliest)),
        number if number < earliest => Err(not_held(number, earliest)),
        number => Ok(node.block(number)),
    }
}

/// Why the chain lacks block `number`, given the oldest block it holds.
pub(crate) fn not_held(number: u64, earliest: u64) -> ErrorObjectOwned {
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

/// Parse a range bound without reading the chain. Zero denotes earliest and None the head.
pub(crate) fn numeric_bound(bound: Option<&Value>) -> Result<Option<u64>, ErrorObjectOwned> {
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

/// An earliest lower bound follows retention until the first poll. An
/// earliest upper bound is fixed when the filter is installed.
fn poll_bounds(node: &dyn Chain, filter: &Value) -> Result<(u64, Option<u64>), ErrorObjectOwned> {
    let field = |name: &str| filter.get(name).filter(|value| !value.is_null());
    if field("blockHash").is_some() {
        return Ok((0, None));
    }
    let start = numeric_bound(field("fromBlock"))?.unwrap_or(node.head().number + 1);
    let earliest = node.earliest();
    if start != 0 && start < earliest {
        return Err(not_held(start, earliest));
    }
    let end = match numeric_bound(field("toBlock"))? {
        Some(0) => earliest,
        Some(to) => to,
        None => return Ok((start, None)),
    };
    let first = start.max(earliest);
    if end < first {
        return Err(invalid(format!(
            "toBlock {end} is before the filter's start block {first}"
        )));
    }
    Ok((start, Some(end)))
}

/// What the filter installed as `id` matched since its previous poll: block
/// hashes for a block filter, logs for a log filter.
fn filter_changes<C: Chain>(rpc: &Rpc<C>, id: &str) -> RpcResult {
    let filter = rpc.filters.get(id).ok_or_else(no_filter)?;
    let mut cursor = filter.cursor();
    match filter.criteria().map_err(|e| failed(e.to_string()))? {
        None => block_changes(rpc, id, &mut cursor),
        Some(criteria) => log_changes(rpc, &criteria, &mut cursor, filter.end),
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
    // A missing block ends a successful prefix. A read error returns no
    // hashes, so the next poll must retry the entire range.
    let mut next = *cursor;
    let mut hashes = Vec::new();
    while next <= head {
        let chain = rpc.chain();
        let hash = match chain.lookup(next).map(Lookup::read) {
            Some(Ok(block)) => block.hash,
            Some(Err(read)) => {
                drop(chain);
                let Some((block, ())) = read().map_err(crate::encoding::history_failed)? else {
                    break;
                };
                block.hash
            }
            None => break,
        };
        hashes.push(data(&hash));
        next += 1;
    }
    *cursor = next;
    Ok(Value::Array(hashes))
}

/// The logs a log filter matches from `cursor` to the head, or to its numeric
/// `toBlock`, over at most [`MAX_POLL_BLOCKS`] blocks. When more than
/// [`MAX_LOGS`] match, it scans fewer blocks, and fails on a block that alone
/// has more, moving past it. It stops before a block it does not hold, and
/// fails on that block, moving past the blocks pruned from its history.
fn log_changes<C: Chain>(
    rpc: &Rpc<C>,
    criteria: &Value,
    cursor: &mut u64,
    end: Option<u64>,
) -> RpcResult {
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
            let chain = rpc.chain();
            let head = chain.head().number;
            let mut from = *cursor;
            if from == 0 {
                from = chain.earliest();
            }
            (from, end.map_or(head, |to| to.min(head)))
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
    filter: &Value,
    end: Option<u64>,
) -> Result<Option<(u64, u64)>, ErrorObjectOwned> {
    let field = |name: &str| filter.get(name).filter(|value| !value.is_null());
    let head = node.head().number;
    let (from, to) = match field("blockHash") {
        Some(hash_value) => {
            let number = block_number(node, &json!({ "blockHash": hash_value }))?;
            (number, number)
        }
        None => {
            let resolve = |tag: &Value| match block_number(node, tag) {
                Ok(0) => Ok(node.earliest()),
                other => other,
            };
            let from = field("fromBlock").map_or(Ok(head), resolve)?;
            let to = match end {
                // Only a range lost to pruning is empty. A head tag past a
                // still-retained end is an ordinary reversed range.
                Some(last) if from > last && node.earliest() > last => return Ok(None),
                Some(last) => last,
                None => field("toBlock").map_or(Ok(head), resolve)?,
            };
            (from, to)
        }
    };
    // A successful historical query must cover the entire requested range.
    if from > to {
        return Err(invalid(format!("fromBlock {from} is after toBlock {to}")));
    }
    if to > head {
        return Err(invalid(format!("toBlock {to} is above head {head}")));
    }
    if to - from >= MAX_LOG_BLOCKS {
        LOGS.over_blocks.fetch_add(1, Relaxed);
        return Err(invalid(format!(
            "block range must be at most {MAX_LOG_BLOCKS} blocks"
        )));
    }
    Ok(Some((from, to)))
}
