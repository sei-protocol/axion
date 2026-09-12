//! Natively served point-query methods (Phase 1).
//!
//! State reads are anchored to one FlatKV snapshot at height `N`. A request for a block at or
//! above `N` is served from that snapshot; a request below `N` is rejected with a clear error
//! because that history is not available. Receipts come from the receipt store with the block
//! header hash overlaid from the Autobahn block store at read time.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use serde_json::{json, Value};
use seth_codec::receipt::{encode_receipt, hex_u64};
use seth_storage::blockdb::BlockDb;
use seth_storage::flatkv::{self, FlatKv};
use seth_storage::pebble::PebbleDb;
use seth_storage::receipt::ReceiptStore;

use crate::jsonrpc::RpcError;

/// Methods `seth` answers itself; everything else is proxied.
pub const NATIVE_METHODS: &[&str] = &[
    "eth_chainId",
    "eth_blockNumber",
    "eth_gasPrice",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_getTransactionReceipt",
];

/// Filesystem roots under a node's Autobahn data directory (`$HOME/.sei/data/autobahn`).
#[derive(Clone, Debug)]
pub struct DataDirs {
    /// A FlatKV snapshot directory containing `account/ code/ storage/ misc/`.
    pub flatkv_snapshot: PathBuf,
    /// `data/ledger/receipt/littidx`.
    pub receipts: PathBuf,
    /// `blockdb`.
    pub blockdb: PathBuf,
}

impl DataDirs {
    /// Derives the standard layout from an Autobahn data root, resolving `flatkv/current`.
    pub fn from_autobahn_root(root: &Path) -> seth_storage::Result<Self> {
        let flatkv_root = root.join("data/state_commit/flatkv");
        Ok(Self {
            flatkv_snapshot: flatkv::current_snapshot_dir(&flatkv_root)?,
            receipts: root.join("data/ledger/receipt/littidx"),
            blockdb: root.join("blockdb"),
        })
    }
}

/// `evmOnlyBaseBalance` in sei-tendermint `internal/evmonlyapp/app.go`: the balance the EVM-only
/// chain credits to any address that has no account row yet (`1 << 200` wei).
pub fn default_base_balance() -> U256 {
    U256::from(1u8) << 200
}

pub struct Native {
    chain_id: u64,
    gas_price: u64,
    base_balance: U256,
    flatkv: FlatKv<PebbleDb>,
    receipts: ReceiptStore,
    blocks: BlockDb,
}

impl Native {
    pub fn open(
        chain_id: u64,
        gas_price: u64,
        base_balance: U256,
        dirs: &DataDirs,
    ) -> seth_storage::Result<Arc<Self>> {
        let flatkv = FlatKv::open(&dirs.flatkv_snapshot)?;
        tracing::info!(
            snapshot = %dirs.flatkv_snapshot.display(),
            height = flatkv.height(),
            "opened FlatKV snapshot"
        );
        Ok(Arc::new(Self {
            chain_id,
            gas_price,
            base_balance,
            flatkv,
            receipts: ReceiptStore::open(&dirs.receipts)?,
            blocks: BlockDb::open(&dirs.blockdb)?,
        }))
    }

    /// The snapshot height `N` every state read is anchored to.
    pub fn snapshot_height(&self) -> u64 {
        self.flatkv.height()
    }

    pub fn is_native(method: &str) -> bool {
        NATIVE_METHODS.contains(&method)
    }

    /// Dispatches a native method. Callers must check [`Native::is_native`] first.
    pub fn call(&self, method: &str, params: &[Value]) -> Result<Value, RpcError> {
        match method {
            "eth_chainId" => {
                expect_arity(params, 0, method)?;
                Ok(json!(hex_u64(self.chain_id)))
            }
            "eth_gasPrice" => {
                expect_arity(params, 0, method)?;
                Ok(json!(hex_u64(self.gas_price)))
            }
            "eth_blockNumber" => {
                expect_arity(params, 0, method)?;
                self.block_number()
            }
            "eth_getBalance" => {
                let (addr, _) = self.addr_and_block(params, "eth_getBalance")?;
                // EvmBalance: an address without an account row holds the chain's base balance.
                let bal = self
                    .account(&addr)?
                    .map(|a| U256::from_be_bytes(a.balance))
                    .unwrap_or(self.base_balance);
                Ok(json!(format!("0x{bal:x}")))
            }
            "eth_getTransactionCount" => {
                let (addr, _) = self.addr_and_block(params, "eth_getTransactionCount")?;
                let nonce = self.account(&addr)?.map(|a| a.nonce).unwrap_or(0);
                Ok(json!(hex_u64(nonce)))
            }
            "eth_getCode" => {
                let (addr, _) = self.addr_and_block(params, "eth_getCode")?;
                let code = self
                    .flatkv
                    .code(&addr.0 .0)
                    .map_err(storage_err)?
                    .unwrap_or_default();
                Ok(json!(format!("0x{}", alloy_primitives::hex::encode(code))))
            }
            "eth_getStorageAt" => {
                expect_arity(params, 3, "eth_getStorageAt")?;
                let addr = parse_address(&params[0], 0)?;
                let slot = parse_slot(&params[1], 1)?;
                self.check_block(&params[2])?;
                let v = self
                    .flatkv
                    .storage(&addr.0 .0, &slot.0)
                    .map_err(storage_err)?
                    .unwrap_or([0u8; 32]);
                Ok(json!(format!("0x{}", alloy_primitives::hex::encode(v))))
            }
            "eth_getTransactionReceipt" => {
                expect_arity(params, 1, "eth_getTransactionReceipt")?;
                let hash = parse_hash(&params[0], 0)?;
                self.receipt(hash)
            }
            other => Err(RpcError::method_not_found(other)),
        }
    }

    fn block_number(&self) -> Result<Value, RpcError> {
        let n = self.blocks.latest_number().map_err(storage_err)?;
        Ok(json!(hex_u64(n.unwrap_or(0))))
    }

    fn account(&self, addr: &Address) -> Result<Option<flatkv::AccountData>, RpcError> {
        self.flatkv.account(&addr.0 .0).map_err(storage_err)
    }

    fn receipt(&self, hash: B256) -> Result<Value, RpcError> {
        let Some(stored) = self.receipts.get(&hash.0).map_err(storage_err)? else {
            return Ok(Value::Null);
        };
        // Like the Go reference, a receipt whose block is not (yet) readable reads as unknown.
        let Some(block_hash) = self
            .blocks
            .hash_by_number(stored.block_number)
            .map_err(storage_err)?
        else {
            return Ok(Value::Null);
        };
        Ok(encode_receipt(hash, &stored, B256::from(block_hash)))
    }

    fn addr_and_block(&self, params: &[Value], method: &str) -> Result<(Address, u64), RpcError> {
        expect_arity(params, 2, method)?;
        let addr = parse_address(&params[0], 0)?;
        let height = self.check_block(&params[1])?;
        Ok((addr, height))
    }

    /// Validates a block-number-or-tag argument against the snapshot anchor.
    fn check_block(&self, v: &Value) -> Result<u64, RpcError> {
        let n = self.snapshot_height();
        let requested = match v {
            Value::String(s) => match s.as_str() {
                "latest" | "pending" | "safe" | "finalized" => return Ok(n),
                "earliest" => 0,
                hex => parse_u64_hex(hex).map_err(|_| {
                    RpcError::invalid_params(format!("invalid block number {hex:?}"))
                })?,
            },
            Value::Object(o) => {
                if o.contains_key("blockHash") {
                    return Err(RpcError::invalid_params(
                        "blockHash lookups are not supported; state is anchored to a snapshot height",
                    ));
                }
                match o.get("blockNumber") {
                    Some(Value::String(s)) => return self.check_block(&Value::String(s.clone())),
                    _ => return Err(RpcError::invalid_params("missing blockNumber")),
                }
            }
            _ => {
                return Err(RpcError::invalid_params(
                    "block argument must be a hex number or tag",
                ))
            }
        };
        if requested < n {
            return Err(RpcError::server(format!(
                "requested height {requested} is below the snapshot height {n}; seth serves state at height {n} and later only"
            )));
        }
        Ok(requested)
    }
}

fn storage_err(e: seth_storage::Error) -> RpcError {
    RpcError::internal(e)
}

/// Argument errors use go-ethereum's `rpc` package wording so that error vectors recorded from
/// `seid` replay byte-for-byte against `seth`.
fn expect_arity(params: &[Value], n: usize, _method: &str) -> Result<(), RpcError> {
    if params.len() < n {
        return Err(RpcError::invalid_params(format!(
            "missing value for required argument {}",
            params.len()
        )));
    }
    if params.len() > n {
        return Err(RpcError::invalid_params(format!(
            "too many arguments, want at most {n}"
        )));
    }
    Ok(())
}

fn arg_err(idx: usize, msg: impl std::fmt::Display) -> RpcError {
    RpcError::invalid_params(format!("invalid argument {idx}: {msg}"))
}

/// `hexutil.UnmarshalFixedJSON` semantics for a `want`-byte Go type named `ty`.
fn parse_fixed(v: &Value, idx: usize, want: usize, ty: &str) -> Result<Vec<u8>, RpcError> {
    let s = v.as_str().ok_or_else(|| {
        arg_err(
            idx,
            format!("json: cannot unmarshal non-string into Go value of type {ty}"),
        )
    })?;
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).ok_or_else(|| {
        arg_err(idx, format!("json: cannot unmarshal hex string without 0x prefix into Go value of type {ty}"))
    })?;
    if hex.len() != want * 2 {
        return Err(arg_err(
            idx,
            format!(
                "hex string has length {}, want {} for {ty}",
                hex.len(),
                want * 2
            ),
        ));
    }
    alloy_primitives::hex::decode(hex).map_err(|_| arg_err(idx, "invalid hex string"))
}

fn parse_address(v: &Value, idx: usize) -> Result<Address, RpcError> {
    parse_fixed(v, idx, 20, "common.Address").map(|b| Address::from_slice(&b))
}

fn parse_hash(v: &Value, idx: usize) -> Result<B256, RpcError> {
    parse_fixed(v, idx, 32, "common.Hash").map(|b| B256::from_slice(&b))
}

/// geth decodes the slot as `hexutil.Bytes`-like input of at most 32 bytes and left-pads it.
fn parse_slot(v: &Value, idx: usize) -> Result<B256, RpcError> {
    let s = v.as_str().ok_or_else(|| {
        arg_err(
            idx,
            "json: cannot unmarshal non-string into Go value of type string",
        )
    })?;
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if hex.is_empty() || hex.len() > 64 {
        return Err(arg_err(
            idx,
            "hex string must be a quantity of at most 32 bytes",
        ));
    }
    let padded = format!("{hex:0>64}");
    padded
        .parse()
        .map_err(|_| arg_err(idx, "invalid hex string"))
}

fn parse_u64_hex(s: &str) -> Result<u64, ()> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or(())?;
    if h.is_empty() {
        return Err(());
    }
    u64::from_str_radix(h, 16).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_parsing_pads() {
        let s = parse_slot(&json!("0x1"), 1).unwrap();
        assert_eq!(s.0[31], 1);
        assert!(parse_slot(&json!("0x"), 1).is_err());
        assert_eq!(
            parse_hash(&json!("0x12"), 0).unwrap_err().message,
            "invalid argument 0: hex string has length 2, want 64 for common.Hash"
        );
        assert_eq!(parse_u64_hex("0x10"), Ok(16));
        assert!(parse_u64_hex("10").is_err());
    }
}
