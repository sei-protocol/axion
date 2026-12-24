//! Fee-free relay for this validator only. Neither method uses transaction
//! admission, shard routing or the node's RPC forwarding configuration.

use std::sync::Arc;

use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::RpcModule;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::encoding::{data, failed, invalid};
use crate::{Chain, Rpc, RpcResult};

/// The validator owns the proof queue, the signing keys and the deadline check.
pub trait RewardRelay: Send + Sync {
    fn max_record_bytes(&self) -> usize;
    fn get(&self, road: u64) -> std::io::Result<Vec<Vec<u8>>>;
    fn submit(&self, bytes: Vec<u8>) -> std::io::Result<()>;
}

type Handler = fn(&dyn RewardRelay, &str) -> RpcResult;

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
    relay: Arc<dyn RewardRelay>,
) -> Result<(), RegisterMethodError> {
    let methods: [(&str, Handler); 2] = [
        ("sei_getRewardEvidence", get),
        ("sei_submitRewardEvidence", submit),
    ];
    for (name, handler) in methods {
        let relay = relay.clone();
        // Separate limits keep verification bursts from starving retrieval.
        // Reject excess calls before scheduling work on the blocking pool.
        let slots = Arc::new(Semaphore::new(2));
        module.register_async_method(name, move |params, _, _| {
            let relay = relay.clone();
            let permit = slots.clone().try_acquire_owned();
            async move {
                let permit = permit.map_err(|_| failed("reward relay busy"))?;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let value = params.one::<&str>()?;
                    let digits = value
                        .strip_prefix("0x")
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| invalid("expected nonempty 0x-prefixed hex"))?;
                    handler(&*relay, digits)
                })
                .await
                .map_err(|e| failed(e.to_string()))?
            }
        })?;
    }
    Ok(())
}

fn get(relay: &dyn RewardRelay, digits: &str) -> RpcResult {
    if digits.len() > 16 || (digits.len() > 1 && digits.starts_with('0')) || digits.starts_with('+')
    {
        return Err(invalid("expected a 64-bit hex quantity"));
    }
    let road = u64::from_str_radix(digits, 16).map_err(|_| invalid("invalid reward road"))?;
    let records = relay.get(road).map_err(|e| failed(e.to_string()))?;
    Ok(Value::Array(records.iter().map(|r| data(r)).collect()))
}

fn submit(relay: &dyn RewardRelay, digits: &str) -> RpcResult {
    if digits.len() > relay.max_record_bytes().saturating_mul(2) {
        return Err(invalid("reward evidence above the record limit"));
    }
    let bytes = hex::decode(digits).map_err(|e| invalid(e.to_string()))?;
    relay.submit(bytes).map_err(|e| failed(e.to_string()))?;
    // Admission does not guarantee inclusion or credit.
    Ok(Value::Bool(true))
}
