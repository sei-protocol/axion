//! JSON-RPC endpoints for Block Update Digest (BUD) proofs.
//!
//! `sei_getBudProof` and `sei_getBudStateProof` are registered only when built
//! with `--features bud-proofs`. Both resolve `(blockNumber, key)` off the
//! chain lock under a dedicated concurrency semaphore so heavy proof requests
//! cannot starve EVM simulation workers.

use std::sync::Arc;

use axion_bud::{BudProof, BudStateProof};
use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::server::RpcModule;
use jsonrpsee::types::ErrorObjectOwned;
use serde_json::{json, Value};

use crate::encoding::{arg, args, block_number, bytes, data, failed, invalid, quantity, text};
use crate::{Chain, Rpc, RpcResult};

/// Maximum raw BUD key length accepted over JSON-RPC.
pub const MAX_BUD_KEY_BYTES: usize = 1024;

/// Errors returned by [`Chain::bud_proof`] and [`Chain::bud_state_proof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudRpcError {
    /// Node was started without `--bud-history` (or is a validator).
    Disabled,
    /// Requested block height is greater than the node's executed head.
    Ahead { height: u64, head: u64 },
    /// Requested block is pruned or not recorded in `bud.redb`.
    Unavailable { height: u64, earliest: Option<u64> },
    /// Storage or proof construction failure.
    Internal(String),
}

impl BudRpcError {
    fn into_rpc(self) -> ErrorObjectOwned {
        match self {
            Self::Disabled => failed("BUD proof history is not enabled on this node"),
            Self::Ahead { height, head } => {
                failed(format!("block height {height} is ahead of head {head}"))
            }
            Self::Unavailable { height, earliest } => match earliest {
                Some(first) => failed(format!(
                    "BUD proof for block {height} is not available (earliest retained: {first})"
                )),
                None => failed(format!("BUD proof for block {height} is not available")),
            },
            Self::Internal(message) => failed(format!("BUD proof failed: {message}")),
        }
    }
}

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
) -> Result<(), RegisterMethodError> {
    module.register_async_method("sei_getBudProof", |params, rpc, _| async move {
        let given = args(&params);
        let (block_tag, key) = parse_request(&given)?;
        let permit = Arc::clone(&rpc.bud_proofs)
            .try_acquire_owned()
            .map_err(|_| failed("BUD proof service busy"))?;
        let (height, proof) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let height = {
                let chain = rpc.chain();
                block_number(&*chain, &block_tag)?
            };
            let proof = C::bud_proof(&rpc, height, &key).map_err(BudRpcError::into_rpc)?;
            Ok::<_, ErrorObjectOwned>((height, proof))
        })
        .await
        .map_err(|e| failed(e.to_string()))??;
        match proof {
            Some(proof) => proof_json(height, &proof),
            None => Ok(Value::Null),
        }
    })?;
    module.register_async_method("sei_getBudStateProof", |params, rpc, _| async move {
        let given = args(&params);
        let (block_tag, key) = parse_request(&given)?;
        let permit = Arc::clone(&rpc.bud_proofs)
            .try_acquire_owned()
            .map_err(|_| failed("BUD proof service busy"))?;
        let proof = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let height = {
                let chain = rpc.chain();
                block_number(&*chain, &block_tag)?
            };
            C::bud_state_proof(&rpc, height, &key).map_err(BudRpcError::into_rpc)
        })
        .await
        .map_err(|e| failed(e.to_string()))??;
        match proof {
            Some(proof) => state_proof_json(&proof),
            None => Ok(Value::Null),
        }
    })?;
    Ok(())
}

fn parse_request(given: &[Value]) -> Result<(Value, Vec<u8>), ErrorObjectOwned> {
    if given.len() > 2 {
        return Err(invalid("expected at most 2 parameters: [blockNumber, key]"));
    }
    let block_tag = arg(given, 0)?.clone();
    let key_arg = arg(given, 1)?;
    let key_hex = text(key_arg)?;
    if key_hex.len() / 2 > MAX_BUD_KEY_BYTES {
        return Err(invalid(format!(
            "oversized key: {} bytes, limit {MAX_BUD_KEY_BYTES}",
            key_hex.len() / 2
        )));
    }
    let key = bytes(key_arg)?;
    if key.is_empty() {
        return Err(invalid("key must not be empty"));
    }
    if key.len() > MAX_BUD_KEY_BYTES {
        return Err(invalid(format!(
            "oversized key: {} bytes, limit {MAX_BUD_KEY_BYTES}",
            key.len()
        )));
    }
    Ok((block_tag, key))
}

fn proof_json(height: u64, proof: &BudProof) -> RpcResult {
    let encoded = proof
        .serialize()
        .map_err(|e| failed(format!("serializing BUD proof: {e}")))?;
    let bud_hash = proof
        .compute_bud_hash()
        .map_err(|e| failed(format!("computing BUD hash: {e}")))?;
    Ok(json!({
        "blockNumber": quantity(height),
        "budHash": data(&bud_hash),
        "key": data(&proof.budlet.key),
        "value": data(&proof.budlet.value),
        "previous": data(&proof.budlet.previous),
        "notModifiedSince": quantity(proof.budlet.not_modified_since),
        "proof": data(&encoded),
    }))
}

fn state_proof_json(proof: &BudStateProof) -> RpcResult {
    let encoded = proof
        .serialize()
        .map_err(|e| failed(format!("serializing BUD state proof: {e}")))?;
    let app_data = proof.app_hash_data();
    let app_hash = proof.app_hash();
    let budlet = &proof.bud_proof().budlet;
    Ok(json!({
        "blockNumber": quantity(app_data.height),
        "appHash": data(&app_hash),
        "budHash": data(&app_data.bud_hash),
        "key": data(&budlet.key),
        "value": data(&budlet.value),
        "previous": data(&budlet.previous),
        "notModifiedSince": quantity(budlet.not_modified_since),
        "proof": data(&encoded),
    }))
}
