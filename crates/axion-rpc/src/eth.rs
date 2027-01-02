//! `eth_*`, `web3_*`, `net_*`, and `sei_*` JSON-RPC namespace handlers,
//! EVM simulation (`eth_call`, `eth_estimateGas`), transaction submission and
//! forwarding, and block/receipt/transaction history lookups.
//!
//! Lock-order invariant: simulations first run up to `UNLOCKED_RUNS` times
//! taking the chain read lock per state access (`Live`) without a snapshot;
//! if the head moves, they take a `FlatState` snapshot under the read lock
//! when it has a base and at most `SNAPSHOT_ROWS` held rows, falling back to
//! holding the chain read lock for the run otherwise. The chain lock is never
//! taken while holding the `owners` or `receipts` mutexes. Deferred `Lookup`
//! history reads release the chain lock before awaiting the history pool;
//! `transaction_by_hash` and `raw_transaction_by_hash` call
//! `Chain::transaction` while holding the read lock.

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use alloy_primitives::{Address, B256, U256};
use axion_engine::{EngineError, Env, Natives, PreState, StateReadError};
use axion_evm_tx::{decode, Signed};
use axion_flat_state::FlatState;
#[cfg(feature = "pq")]
use axion_pq_auth::mode::Mode;
#[cfg(feature = "pq")]
use axion_pq_auth::state::{Binding, Params as PqParams};
#[cfg(feature = "pq")]
use axion_pq_auth::REGISTRY;
use jsonrpsee::core::client::{ClientT, Error as ClientError};
use jsonrpsee::core::params::ArrayParams;
use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::http_client::HttpClient;
use jsonrpsee::types::{ErrorObjectOwned, Params};
use jsonrpsee::RpcModule;
use revm::context::result::ExecutionResult;
use revm::context::TxEnv;
use revm::state::{AccountInfo, Bytecode};
use serde_json::{json, Value};
use tokio::sync::oneshot;

#[cfg(feature = "pq")]
use crate::batches::Sent;
use crate::encoding::{
    address, arg, args, block_json, block_number, bytes, call_tx, count, data, execution_failed,
    failed, gas_price, hash, head_state, history_failed, invalid, overrides, quantity,
    receipt_json, reverted, shared_receipts, state_failed, text, transaction_at, transaction_json,
    tx_json, u256, u64_quantity, unsupported_without_args, Written,
};
use crate::filters::{held, not_held, numeric_bound};
use crate::{
    receipts_body, served, Absent, Block, BlockRef, Chain, Head, Lookup, Method, Owner, Rpc,
    RpcResult, Slot, GAS_PRICE, MAX_PERCENTILES, MAX_RAW_TX, REDIAL, SNAPSHOT_ROWS, UNLOCKED_RUNS,
};

/// Sends `raw` on if it decodes, passing back the server's answer and errors.
async fn forward(client: &HttpClient, raw: &[u8]) -> RpcResult {
    decode(raw).map_err(|e| invalid(e.to_string()))?;
    relay(client, "eth_sendRawTransaction", vec![data(raw)]).await
}

/// Connects to the owner at `url` in `owners`, or leaves it to be dialled
/// again after [`REDIAL`].
pub(crate) async fn dial(owners: Arc<Mutex<HashMap<String, Slot>>>, url: String) {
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

pub(crate) async fn request(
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
    axion_engine::call(env, &state, natives, tx.clone())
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
        chain_id: chain.chain_id(),
        spec: chain.forks().spec_at(head.timestamp),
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

/// Bound both count and decoded bytes before submitting any bundle.
/// Malformed hex and oversized individual wires are positional refusals.
#[cfg(feature = "sedna")]
struct SednaWires(Vec<Result<Vec<u8>, String>>);

#[cfg(feature = "sedna")]
impl<'de> serde::Deserialize<'de> for SednaWires {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, SeqAccess, Visitor};
        // Borrow ordinary hex directly. JSON escapes require owned, unescaped
        // text so the same byte limits and per-item errors apply to both.
        #[derive(serde::Deserialize)]
        #[serde(transparent)]
        struct Wire<'a>(#[serde(borrow)] std::borrow::Cow<'a, str>);
        struct Wires;
        impl<'de> Visitor<'de> for Wires {
            type Value = SednaWires;

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("1 to 64 Sedna bundles with at most 1 MiB of wire data")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut wires = Vec::new();
                let mut remaining = 1 << 20;
                while let Some(Wire(encoded)) = seq.next_element::<Wire<'_>>()? {
                    if wires.len() == 64 {
                        return Err(S::Error::invalid_length(65, &self));
                    }
                    let digits = encoded.strip_prefix("0x").unwrap_or(&encoded);
                    let size = digits.len().div_ceil(2);
                    if size > remaining {
                        return Err(S::Error::custom("Sedna batch exceeds 1 MiB"));
                    }
                    remaining -= size;
                    wires.push(if size > MAX_RAW_TX {
                        Err(format!(
                            "oversized data: bundle size {size}, limit {MAX_RAW_TX}"
                        ))
                    } else {
                        hex::decode(digits).map_err(|e| format!("invalid bundle hex: {e}"))
                    });
                }
                if wires.is_empty() {
                    return Err(S::Error::invalid_length(0, &self));
                }
                Ok(SednaWires(wires))
            }
        }
        deserializer.deserialize_seq(Wires)
    }
}

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
) -> Result<(), RegisterMethodError> {
    let methods: &[(&'static str, Method)] = &[
        ("web3_clientVersion", |_, _| {
            Ok(json!(concat!("axion/", env!("CARGO_PKG_VERSION"))))
        }),
        ("net_version", |node, _| {
            Ok(json!(node.chain_id().to_string()))
        }),
        ("eth_chainId", |node, _| Ok(quantity(node.chain_id()))),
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
    module.register_async_method("eth_getTransactionCount", |params, rpc, _| async move {
        let args = args(&params);
        let pending = args.get(1).and_then(Value::as_str) == Some("pending");
        match &rpc.forward {
            Some(client) if pending => relay(client, "eth_getTransactionCount", args).await,
            None if pending => {
                let sender = address(arg(&args, 0)?)?;
                let asked = rpc.ask_owner(&sender, "eth_getTransactionCount", || args.clone());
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
                return Ok(tx_json(&tx, quantity(tx.fee_cap()), None));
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
    #[cfg(feature = "sedna")]
    module.register_async_method("sedna_sendBundles", |params, rpc, _| async move {
        // Share the single-wire concurrency limit. Hold the permit on the
        // blocking worker even if the caller disconnects during verification.
        let permit = Arc::clone(&rpc.sedna_verifiers)
            .try_acquire_owned()
            .map_err(|_| {
                crate::calls::record_sedna_busy();
                failed("Sedna verification busy")
            })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let SednaWires(wires) = params.one()?;
            let replies = C::submit_sedna_batch(&rpc, wires);
            Ok::<_, ErrorObjectOwned>(
                replies
                    .into_iter()
                    .map(|reply| match reply {
                        Ok(id) => (Some(data(&id)), None),
                        Err(message) => (None, Some(message)),
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .await
        .map_err(|e| failed(e.to_string()))?
    })?;
    #[cfg(feature = "sedna")]
    module.register_async_method("sedna_sendBundle", |params, rpc, _| async move {
        let given = args(&params);
        let raw = arg(&given, 0)?;
        let encoded = text(raw)?;
        let size = encoded
            .strip_prefix("0x")
            .unwrap_or(encoded)
            .len()
            .div_ceil(2);
        if size > MAX_RAW_TX {
            let refusal = format!("oversized data: bundle size {size}, limit {MAX_RAW_TX}");
            return Err(failed(refusal));
        }
        let permit = Arc::clone(&rpc.sedna_verifiers)
            .try_acquire_owned()
            .map_err(|_| {
                crate::calls::record_sedna_busy();
                failed("Sedna verification busy")
            })?;
        let raw = bytes(raw)?;
        let tx_id = tokio::task::spawn_blocking(move || {
            // Cancellation of the RPC must not free a running worker's slot.
            let _permit = permit;
            C::submit_sedna(&rpc, raw)
        })
        .await
        .map_err(|e| failed(e.to_string()))?
        .map_err(failed)?;
        Ok::<_, ErrorObjectOwned>(data(&tx_id))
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
        Ok::<_, ErrorObjectOwned>(Value::Array(
            sent.hashes.iter().map(|hash| data(hash)).collect(),
        ))
    })?;
    #[cfg(feature = "pq")]
    module.register_async_method("sei_getBatchByHash", |params, rpc, _| async move {
        let args = args(&params);
        let Some((sent, _)) = rpc.batches.of(&hash(arg(&args, 0)?)?) else {
            return Ok(Value::Null);
        };
        let (sent, blocks, spent) = read(rpc, move |chain| {
            let mut blocks = Vec::with_capacity(sent.hashes.len());
            for hash in &sent.hashes {
                let tx = chain.transaction(hash).map_err(history_failed)?;
                blocks.push(tx.map(|(block, _)| block.number));
            }
            let spent = blocks.iter().any(Option::is_some) || nonce_used(chain, &sent)?;
            Ok((sent, blocks, spent))
        })
        .await?;
        Ok::<_, ErrorObjectOwned>(batch_json(&sent, &blocks, spent))
    })?;
    Ok(())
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
    let (sent, batch) = Sent::decode(&raw).map_err(invalid)?;
    let send = || vec![data(&raw)];
    let taken = match &rpc.forward {
        Some(client) => {
            drop(batch);
            relay(client, "eth_sendRawTransaction", send()).await?
        }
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
                    let submitted = admission.submit_batch(batch, Instant::now());
                    data(&submitted.map_err(failed)?)
                }
                (None, None) => {
                    drop(batch);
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
pub(crate) async fn pending_member<C: Chain>(
    rpc: &Arc<Rpc<C>>,
    args: &[Value],
) -> Result<Option<Vec<u8>>, ErrorObjectOwned> {
    let Some((sent, at)) = rpc.batches.of(&hash(arg(args, 0)?)?) else {
        return Ok(None);
    };
    read(rpc.clone(), move |chain| {
        if sent.expired() {
            return Ok(None);
        }
        // A mined sibling or a spent nonce rules out the whole batch,
        // even if an earlier sibling's history was unreadable.
        let mut read_error = None;
        for hash in &sent.hashes {
            match chain.transaction(hash) {
                Ok(Some(_)) => return Ok(None),
                Ok(None) => {}
                Err(err) => {
                    read_error.get_or_insert(err);
                }
            }
        }
        match (nonce_used(chain, &sent), read_error) {
            (Ok(true), _) => Ok(None),
            (_, Some(err)) => Err(history_failed(err)),
            (Err(err), None) => Err(err),
            (Ok(false), None) => Ok(Some(sent.raws[at].clone())),
        }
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
    if matches!(raw.first(), Some(0x70..=0x76)) {
        return Err(invalid("SIP-5 requires --features pq"));
    }
    #[cfg(feature = "pq")]
    if raw.first() == Some(&axion_pq_auth::PQ_BATCH_TYPE) {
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
            let args = || vec![data(tx.raw())];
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
pub(crate) async fn block_receipts<C: Chain>(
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
/// thread that may block. Only borrowed blocks need the read guard
/// during encoding. Shared and stored blocks can be answered off-lock.
pub(super) async fn found<C: Chain, T: Send + 'static>(
    rpc: Arc<Rpc<C>>,
    lookup: impl for<'a> FnOnce(&'a C) -> Result<Option<Lookup<'a, T>>, ErrorObjectOwned>
        + Send
        + 'static,
    answer: impl FnOnce(&Block, T) -> Value + Send + 'static,
) -> RpcResult {
    let found = move || {
        let chain = rpc.chain();
        let block = match lookup(&chain)? {
            None => return Ok(Value::Null),
            Some(Lookup::Held(BlockRef::Borrowed(block), with)) => return Ok(answer(block, with)),
            Some(lookup) => lookup.shared(),
        };
        drop(chain);
        let held = match block {
            Ok(held) => Some(held),
            Err(read) => read().map_err(history_failed)?,
        };
        Ok(held.map_or(Value::Null, |(block, with)| answer(&block, with)))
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

/// [`transaction_count`], read through the chain's [`crate::Admission`] where it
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

/// Whether block `tag` reads the head state, as an [`crate::Admission`] does.
fn at_head(tag: Option<&Value>) -> bool {
    tag.is_none_or(|tag| tag.is_null() || matches!(tag.as_str(), Some("latest" | "pending")))
}

fn transaction_by_hash(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let hash = hash(arg(args, 0)?)?;
    if let Some((block, index)) = node.transaction(&hash).map_err(history_failed)? {
        return Ok(transaction_json(&block, index));
    }
    Ok(node.pending_tx(&hash).map_or(Value::Null, |raw| {
        served(&raw).map_or(Value::Null, |tx| tx_json(&tx, quantity(tx.fee_cap()), None))
    }))
}

fn raw_transaction_by_hash(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let hash = hash(arg(args, 0)?)?;
    if let Some((block, index)) = node.transaction(&hash).map_err(history_failed)? {
        return Ok(block.txs.get(index).map_or(Value::Null, |raw| data(raw)));
    }
    Ok(node.pending_tx(&hash).map_or(Value::Null, |raw| data(&raw)))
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

/// Runs `method` on a blocking thread once fewer than [`crate::max_simulations`]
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

pub(crate) fn eth_call<C: Chain>(rpc: &Rpc<C>, args: &[Value]) -> RpcResult {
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
pub(crate) fn estimate_gas<C: Chain>(
    rpc: &Rpc<C>,
    args: &[Value],
) -> Result<u64, ErrorObjectOwned> {
    let balances = overrides(args.get(2))?;
    let (mut base, balance) = {
        let chain = rpc.chain();
        head_state(&*chain, args.get(1))?;
        let mut base = call_tx(&*chain, arg(args, 0)?)?;
        // Like sei-chain, cap estimation at the EIP-7825 tx gas cap once Osaka
        // is scheduled, and DEFAULT_CALL_GAS_CAP before.
        base.gas_limit = base.gas_limit.min(chain.forks().call_gas_cap());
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

/// Validate the requested percentiles even though every tip reward is [`GAS_PRICE`].
fn reward_percentile_count(value: Option<&Value>, count: u64) -> Result<usize, ErrorObjectOwned> {
    let values = match value {
        None | Some(Value::Null) => return Ok(0),
        Some(Value::Array(values)) => values,
        Some(_) => return Err(invalid("rewardPercentiles must be an array")),
    };
    // Even an empty range must decode as a list of numbers. Only a non-empty
    // range needs the percentile limits and ordering checks.
    if count != 0 && values.len() > MAX_PERCENTILES {
        return Err(invalid(format!(
            "rewardPercentiles length must be less than or equal to {MAX_PERCENTILES}"
        )));
    }
    let mut previous = -1.0;
    for value in values {
        let percentile = value
            .as_f64()
            .ok_or_else(|| invalid("reward percentiles must be numbers"))?;
        if count != 0 && (!(0.0..=100.0).contains(&percentile) || percentile <= previous) {
            return Err(invalid(
                "invalid reward percentiles: must be ascending and between 0 and 100",
            ));
        }
        previous = percentile;
    }
    Ok(values.len())
}

/// The base fees, gas ratios and tip rewards for a range ending at the requested block.
///
/// Reads each block under its own lock and keeps only its gas ratio, so a
/// long range neither holds up whatever extends the chain nor keeps whole
/// blocks in memory.
fn fee_history<C: Chain>(rpc: &Rpc<C>, args: &[Value]) -> RpcResult {
    let count =
        arg(args, 0).and_then(|count| count.as_u64().map_or_else(|| u64_quantity(count), Ok))?;
    let last = numeric_bound(Some(arg(args, 1)?))?;
    let percentiles = reward_percentile_count(args.get(2), count)?;
    if count == 0 {
        return Ok(json!({"oldestBlock": "0x0", "gasUsedRatio": []}));
    }
    let newest = {
        let chain = rpc.chain();
        let head = chain.head().number;
        let number = match last {
            None => head,
            Some(0) => chain.earliest(),
            Some(height) => height,
        };
        if number > head {
            return Err(invalid(format!(
                "requested last block {number} is not yet available; latest is {head}"
            )));
        }
        number
    };
    let count = count.min(1_024).min(newest + 1);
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
