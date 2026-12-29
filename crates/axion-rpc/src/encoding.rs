//! Shared JSON-RPC parameter parsing, error constructors, and block/receipt/log/tx
//! JSON encoding.
//!
//! Owns the bounded serialized-receipts cache ([`Receipts`]) and hex/JSON wire
//! formatting shared across namespaces.
//!
//! Lock-order invariant: [`Receipts`] uses only its own internal mutex and never
//! calls into the chain lock while holding it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{b256, keccak256, Address, Bytes, TxKind, B256, U256};
use axion_engine::{EngineError, Log, Receipt, StateReadError};
use axion_evm_tx::{decode_with, DecodedTx, Path, TxError};
#[cfg(feature = "pq")]
use axion_pq_auth::CREATE_PQ_ACCOUNT_TX_TYPE;
use jsonrpsee::types::error::INTERNAL_ERROR_CODE;
use jsonrpsee::types::{ErrorObjectOwned, Params};
use revm::context::result::ExecutionResult;
use revm::context::transaction::{AccessList, AccessListItem};
use revm::context::TxEnv;
use serde_json::{json, Value};

use crate::{Block, Chain, HistoryReadError, Rpc, RpcResult, GAS_PRICE};

const EMPTY_ROOT: B256 = b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
const EMPTY_UNCLES: B256 =
    b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

pub(crate) fn args(params: &Params) -> Vec<Value> {
    params.parse().unwrap_or_default()
}

pub(crate) fn arg(args: &[Value], index: usize) -> Result<&Value, ErrorObjectOwned> {
    args.get(index)
        .filter(|value| !value.is_null())
        .ok_or_else(|| invalid(format!("missing parameter {index}")))
}

pub(crate) fn invalid(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32602, message, None::<()>)
}

/// Rejects a parameterless method with the same argument and endpoint errors as seid.
pub(crate) fn unsupported_without_args(params: &Params, message: &str) -> RpcResult {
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
pub(crate) fn failed(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32000, message, None::<()>)
}

pub(crate) fn history_failed(_: HistoryReadError) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        INTERNAL_ERROR_CODE,
        "reading the transaction history",
        None::<()>,
    )
}
/// The address a successful `CreatePQAccountTx` created, which its last log
/// names.
#[cfg(feature = "pq")]
pub(crate) fn created_pq_address(receipt: &Receipt) -> Option<&[u8]> {
    let created = receipt.tx_type == CREATE_PQ_ACCOUNT_TX_TYPE && receipt.status;
    let log = receipt.logs.last().filter(|_| created)?;
    Some(&log.topics.get(1)?[12..])
}

pub(crate) fn state_failed(_error: StateReadError) -> ErrorObjectOwned {
    failed("reading the state database")
}

pub(crate) fn execution_failed(error: EngineError) -> ErrorObjectOwned {
    match error {
        EngineError::State(error) => state_failed(error),
        // Retain the existing RPC message for revm failures.
        EngineError::Execution(error) => failed(format!("{error:?}")),
        error => failed(error.to_string()),
    }
}

pub(crate) fn reverted(result: &ExecutionResult) -> ErrorObjectOwned {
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
pub(crate) fn count(value: &Value) -> Result<u64, ErrorObjectOwned> {
    let hex = value.as_str().and_then(|s| s.strip_prefix("0x"));
    hex.and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .ok_or_else(|| failed(format!("bad transaction count {value}")))
}

/// 110% of the least gas price a transaction admitted now pays: the highest
/// base fee the head schedules, and at least [`GAS_PRICE`].
pub(crate) fn gas_price(chain: &dyn Chain) -> U256 {
    let scheduled = chain
        .block(chain.head().number)
        .and_then(|head| head.base_fees.get(1..)?.iter().copied().max())
        .unwrap_or_default();
    gas_price_quote(scheduled)
}

pub(crate) fn gas_price_quote(scheduled: U256) -> U256 {
    let fee = scheduled.max(U256::from(GAS_PRICE));
    let quote = fee.saturating_add(fee / U256::from(10));
    let max_cap = U256::from(u128::MAX);
    if fee <= max_cap {
        quote.min(max_cap)
    } else {
        quote
    }
}

pub(crate) fn quantity(value: impl std::fmt::LowerHex) -> Value {
    Value::String(format!("{value:#x}"))
}

pub(crate) fn data(bytes: &[u8]) -> Value {
    Value::String(alloy_primitives::hex::encode_prefixed(bytes))
}

pub(crate) fn text(value: &Value) -> Result<&str, ErrorObjectOwned> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid("expected a hex string"))?;
    Ok(text.strip_prefix("0x").unwrap_or(text))
}

pub(crate) fn bytes(value: &Value) -> Result<Vec<u8>, ErrorObjectOwned> {
    hex::decode(text(value)?).map_err(|e| invalid(e.to_string()))
}

pub(crate) fn address(value: &Value) -> Result<[u8; 20], ErrorObjectOwned> {
    bytes(value)?
        .try_into()
        .map_err(|_| invalid("an address is 20 bytes"))
}

pub(crate) fn hash(value: &Value) -> Result<[u8; 32], ErrorObjectOwned> {
    bytes(value)?
        .try_into()
        .map_err(|_| invalid("a hash is 32 bytes"))
}

pub(crate) fn u256(value: &Value) -> Result<U256, ErrorObjectOwned> {
    U256::from_str_radix(text(value)?, 16).map_err(|e| invalid(e.to_string()))
}

pub(crate) fn u64_quantity(value: &Value) -> Result<u64, ErrorObjectOwned> {
    u64::try_from(u256(value)?).map_err(|_| invalid("quantity exceeds 64 bits"))
}

pub(crate) fn block_number(node: &dyn Chain, tag: &Value) -> Result<u64, ErrorObjectOwned> {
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

pub(crate) fn head_state(node: &dyn Chain, tag: Option<&Value>) -> Result<(), ErrorObjectOwned> {
    match tag.filter(|tag| !tag.is_null()) {
        Some(tag) if block_number(node, tag)? != node.head().number => {
            Err(failed("only the head state is available"))
        }
        _ => Ok(()),
    }
}

pub(crate) fn overrides(value: Option<&Value>) -> Result<HashMap<Address, U256>, ErrorObjectOwned> {
    let Some(accounts) = value.and_then(Value::as_object) else {
        return Ok(HashMap::new());
    };
    let mut balances = HashMap::new();
    for (account, fields) in accounts {
        let fields = fields
            .as_object()
            .ok_or_else(|| invalid("override is not an object"))?;
        if fields.keys().any(|field| field != "balance") {
            return Err(invalid("only balance overrides are supported"));
        }
        let account = Address::from(address(&json!(account))?);
        if let Some(balance) = fields.get("balance") {
            balances.insert(account, u256(balance)?);
        }
    }
    Ok(balances)
}

pub(crate) fn call_tx(node: &dyn Chain, call: &Value) -> Result<TxEnv, ErrorObjectOwned> {
    let field = |name: &str| call.get(name).filter(|value| !value.is_null());
    if let Some(chain_id) = field("chainId") {
        let have = u256(chain_id)?;
        let want = node.chain_id();
        if have != U256::from(want) {
            return Err(failed(format!(
                "chainId does not match node's (have={have}, want={want})"
            )));
        }
    }
    let caller = field("from").map(address).transpose()?.unwrap_or_default();
    let cap = node.max_tx_gas();
    let gas_limit = field("gas")
        .map(u64_quantity)
        .transpose()?
        .map_or(cap, |gas| gas.min(cap));
    Ok(TxEnv {
        caller: Address::from(caller),
        gas_limit,
        gas_price: call_gas_price(call, caller)?,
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
        let _ = call_gas_price(param, [0; 20]);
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

/// The price a call pays per gas with no base fee. Like geth, check the tip
/// against the original fee cap, which defaults to zero when omitted.
fn call_gas_price(call: &Value, caller: [u8; 20]) -> Result<u128, ErrorObjectOwned> {
    let field = |name: &str| {
        let value = call.get(name).filter(|value| !value.is_null());
        value.map(u256).transpose()
    };
    let legacy = field("gasPrice")?;
    let cap = field("maxFeePerGas")?;
    let tip = field("maxPriorityFeePerGas")?;
    let price = match (legacy, cap, tip) {
        (Some(price), None, None) => price,
        (Some(_), _, _) => {
            return Err(failed(
                "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified",
            ));
        }
        (None, cap, Some(tip)) => {
            let cap = cap.unwrap_or_default();
            if tip > cap {
                return Err(failed(format!(
                    "max priority fee per gas higher than max fee per gas: address {}, \
                     maxPriorityFeePerGas: {tip}, maxFeePerGas: {cap}",
                    Address::from(caller).to_checksum(None)
                )));
            }
            tip
        }
        (None, cap, None) => cap.unwrap_or_default(),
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

pub(crate) fn log_json(block: &Block, tx_index: usize, log_index: usize, log: &Log) -> Value {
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

fn block_roots(receipts: &[Receipt]) -> (B256, B256) {
    if receipts.is_empty() {
        return (EMPTY_ROOT, EMPTY_ROOT);
    }
    // Reuse one buffer sized for the larger input: hash, status and cumulative gas.
    let mut bytes = Vec::with_capacity(receipts.len() * (32 + 1 + 8));
    for receipt in receipts {
        bytes.extend_from_slice(&receipt.tx_hash);
    }
    let transactions = keccak256(&bytes);
    bytes.clear();
    for receipt in receipts {
        bytes.extend_from_slice(&receipt.tx_hash);
        bytes.push(u8::from(receipt.status));
        bytes.extend_from_slice(&receipt.cumulative_gas_used.to_be_bytes());
    }
    (transactions, keccak256(bytes))
}

pub(crate) fn block_json(block: &Block, full: bool) -> Value {
    let (transactions_root, receipts_root) = block_roots(&block.receipts);
    let mut bloom = [0u8; 256];
    for receipt in &block.receipts {
        for (out, bits) in bloom.iter_mut().zip(receipt.bloom) {
            *out |= bits;
        }
    }
    let mut result = json!({
        "number": quantity(block.number),
        "hash": data(&block.hash),
        "parentHash": data(&block.parent_hash),
        "nonce": "0x0000000000000000",
        "sha3Uncles": data(EMPTY_UNCLES.as_slice()),
        "logsBloom": data(&bloom),
        "transactionsRoot": data(transactions_root.as_slice()),
        "receiptsRoot": data(receipts_root.as_slice()),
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
        "transactions": [],
        "uncles": [],
    });
    if block.receipts.is_empty() {
        return result;
    }
    // Move the values into the response. Passing them through json! copies them.
    result["transactions"] = Value::Array(
        block
            .receipts
            .iter()
            .enumerate()
            .map(|(index, receipt)| {
                if full {
                    transaction_json(block, index)
                } else {
                    data(&receipt.tx_hash)
                }
            })
            .collect(),
    );
    result
}

/// The receipts of `block`, as `eth_getBlockReceipts` answers, written
/// straight to JSON: building a `Value` tree per receipt took most of the call
/// on roads of thousands of receipts.
pub(crate) fn receipts_json(block: &Block) -> Written {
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
pub(crate) fn shared_receipts<C: Chain>(rpc: &Rpc<C>, block: &Block) -> Written {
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
pub(crate) const RECEIPTS_ENTRY_BYTES: usize = 256;

/// The receipts JSON of the blocks last asked for, by block hash, held
/// while it takes at most `max_bytes`. The oldest is dropped first, though
/// the latest is held whatever its size.
pub(crate) struct Receipts {
    pub(crate) max_bytes: usize,
    #[cfg(test)]
    pub(crate) bytes: usize,
    #[cfg(not(test))]
    bytes: usize,
    #[cfg(test)]
    pub(crate) order: VecDeque<[u8; 32]>,
    #[cfg(not(test))]
    order: VecDeque<[u8; 32]>,
    /// Each block's JSON once written, with the bytes counted for it.
    #[cfg(test)]
    pub(crate) held: HashMap<[u8; 32], (Arc<OnceLock<Written>>, usize)>,
    #[cfg(not(test))]
    held: HashMap<[u8; 32], (Arc<OnceLock<Written>>, usize)>,
}

impl Receipts {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            bytes: 0,
            order: VecDeque::new(),
            held: HashMap::new(),
        }
    }

    /// The cell holding the JSON of the block with `hash`, for whoever
    /// writes it to count once written.
    pub(crate) fn cell(&mut self, hash: [u8; 32]) -> Arc<OnceLock<Written>> {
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
    pub(crate) fn written(&mut self, hash: [u8; 32], cell: &Arc<OnceLock<Written>>) {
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

    pub(crate) fn trim(&mut self) {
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
pub(crate) fn receipts_len(block: &Block) -> usize {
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
pub(crate) struct Written(pub(crate) Arc<str>);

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

pub(crate) fn receipt_json(block: &Block, index: usize) -> Value {
    let first_log = if block.receipts[index].logs.is_empty() {
        0
    } else {
        block.receipts[..index].iter().map(|r| r.logs.len()).sum()
    };
    let mut out = String::new();
    write_receipt(&mut out, block, index, first_log);
    serde_json::from_str(&out).expect("a receipt is JSON")
}

/// Writes the receipt at `index`, whose first log is the block's `first_log`
/// one, with its keys in the order a `Value` keeps them.
fn write_receipt(out: &mut String, block: &Block, index: usize, first_log: usize) {
    let receipt = &block.receipts[index];
    let to = axion_evm_tx::recipient(&block.txs[index]);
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

/// Writes `bytes` as [`hex()`] does, or JSON's `null` for none.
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
pub(crate) fn transaction_at(block: &Block, index: u64) -> Value {
    usize::try_from(index)
        .ok()
        .filter(|&index| index < block.txs.len())
        .map_or(Value::Null, |index| transaction_json(block, index))
}

/// The transaction at `index` in `block`, with the sender its receipt records.
pub(crate) fn stored(block: &Block, index: usize) -> Result<DecodedTx, TxError> {
    let receipt = &block.receipts[index];
    decode_with(&block.txs[index], Path::Rpc, |hash| {
        (*hash == receipt.tx_hash).then_some(receipt.sender)
    })
}

/// The transaction without its signature fields.
pub(crate) fn transaction_json(block: &Block, index: usize) -> Value {
    stored(block, index).map_or(Value::Null, |tx| {
        let price = quantity(block.receipts[index].effective_gas_price);
        tx_json(&tx, price, Some((block, index)))
    })
}

/// A transaction with its inclusion fields, null while it is pending.
pub(crate) fn tx_json(
    tx: &DecodedTx,
    gas_price: Value,
    included: Option<(&Block, usize)>,
) -> Value {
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
        "maxFeePerGas": quantity(tx.fee_cap()),
        "maxPriorityFeePerGas": tx.tip_cap().map_or(Value::Null, quantity),
        "blockHash": included.map_or(Value::Null, |(block, _)| data(&block.hash)),
        "blockNumber": included.map_or(Value::Null, |(block, _)| quantity(block.number)),
        "transactionIndex": included.map_or(Value::Null, |(_, index)| quantity(index)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_roots_keep_receipt_order_and_layout() {
        assert_eq!(block_roots(&[]), (EMPTY_ROOT, EMPTY_ROOT));

        let receipt = |hash, status, cumulative_gas_used| Receipt {
            tx_type: 2,
            status,
            gas_used: 0,
            cumulative_gas_used,
            effective_gas_price: U256::ZERO,
            logs: Vec::new(),
            bloom: [0; 256],
            tx_hash: [hash; 32],
            tx_index: 0,
            sender: [0; 20],
            to: None,
            contract_address: None,
        };
        let receipts = [
            receipt(1, true, 0x0102_0304_0506_0708),
            receipt(2, false, 0x1112_1314_1516_1718),
        ];
        let transactions = [[1; 32], [2; 32]].concat();
        let packed = [
            &[1; 32][..],
            &[1, 1, 2, 3, 4, 5, 6, 7, 8],
            &[2; 32],
            &[0, 17, 18, 19, 20, 21, 22, 23, 24],
        ]
        .concat();
        assert_eq!(
            block_roots(&receipts),
            (keccak256(transactions), keccak256(packed))
        );
    }
}
