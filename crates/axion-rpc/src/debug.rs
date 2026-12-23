//! `debug_*` JSON-RPC namespace handlers.
//!
//! Owns argument validation and seid-compatible unsupported responses for the
//! `debug` namespace (`debug_getRawTransaction`). Holds no locks or shared state.

use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::types::{ErrorObjectOwned, Params};
use jsonrpsee::RpcModule;
use serde_json::value::RawValue;

use crate::encoding::{failed, invalid};
use crate::{Chain, Rpc, RpcResult};

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
) -> Result<(), RegisterMethodError> {
    module.register_method("debug_getRawTransaction", |params, _, _| {
        unsupported_raw_transaction(&params)
    })?;
    Ok(())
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
