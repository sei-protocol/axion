//! Replays giga-testnet-0 blocks written by `fetch.py` through Axion's
//! compatibility mode, starting each from the live pre-state the prestate
//! tracer reports, and prints every receipt or post-state field where Axion and
//! the live network disagree.

use std::collections::{btree_map::Entry, BTreeMap};
use std::{env, fs, process::ExitCode};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEip2930, TxEip7702, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{keccak256, Address, Signature, TxKind, B256, U256};
use axion_blockstm::{BlockStm, Interpreter};
use axion_conformance::{fixed_hex, hex_value};
use axion_engine::{Engine, Receipt, Sequential};
use axion_flat_state::FlatState;
use axion_giga::block::{execute, Block, Network, Tip};
use axion_state_layout::flat::Write;
use serde_json::{Map, Value};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Account {
    balance: U256,
    nonce: u64,
    code: Vec<u8>,
    storage: BTreeMap<B256, B256>,
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let block_stm = BlockStm {
        min_txs: 0,
        min_gas: 0,
        ..BlockStm::default()
    };
    let evm2_block_stm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..block_stm
    };
    #[cfg(feature = "exact-repair")]
    let repair = axion_blockstm::ExactRepair::new(block_stm);
    let engine: &dyn Engine = match args.first().map(String::as_str) {
        #[cfg(feature = "exact-repair")]
        Some("--exact-repair") => {
            args.remove(0);
            &repair
        }
        #[cfg(not(feature = "exact-repair"))]
        Some("--exact-repair") => {
            eprintln!("rebuild with --features exact-repair");
            return ExitCode::from(2);
        }
        Some("--block-stm") => {
            args.remove(0);
            &block_stm
        }
        Some("--evm2-block-stm") => {
            args.remove(0);
            &evm2_block_stm
        }
        _ => &Sequential,
    };
    if args.is_empty() {
        eprintln!("usage: axion-giga-replay [--block-stm|--evm2-block-stm] <block.json>...");
        return ExitCode::from(2);
    }
    let mut differences = 0usize;
    for path in &args {
        let found = fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|raw| serde_json::from_slice(&raw).map_err(|e| e.to_string()))
            .and_then(|doc| replay(engine, &doc))
            .unwrap_or_else(|error| vec![error]);
        for difference in &found {
            println!("{path}: {difference}");
        }
        differences += found.len();
    }
    println!("{} blocks, {differences} differences", args.len());
    if differences == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn replay(engine: &dyn Engine, doc: &Value) -> Result<Vec<String>> {
    let block = &doc["block"];
    let height = quantity(&block["number"])?.to::<u64>();
    let pre = pre_state(&doc["prestate"])?;
    let mut state = FlatState::new();
    state
        .apply(height.checked_sub(1).ok_or("block 0")?, &writes(&pre))
        .map_err(|e| e.to_string())?;
    let txs = block["transactions"]
        .as_array()
        .ok_or("transactions missing")?
        .iter()
        .map(raw_tx)
        .collect::<Result<Vec<_>>>()?;
    let tip = Tip {
        block_hash: fixed_hex(&block["parentHash"], "parentHash")?,
        ..Tip::default()
    };
    let network = Network::giga_testnet_0(quantity(&block["gasLimit"])?.to());
    let timestamp: u64 = quantity(&block["timestamp"])?.to();
    let executed = execute(
        engine,
        &mut state,
        &network,
        &tip,
        Block {
            height,
            timestamp,
            // The RPC block holds whole seconds only.
            time_nanos: timestamp.wrapping_mul(1_000_000_000),
            prevrandao: fixed_hex(&block["mixHash"], "mixHash")?,
            hash: fixed_hex(&block["hash"], "hash")?,
            txs,
        },
    )
    .map_err(|e| format!("block rejected by Axion: {e:?}"))?;

    let mut found = Vec::new();
    let mut check = |what: String, axion: String, live: String| {
        if axion != live {
            found.push(format!("{what}: axion={axion} live={live}"));
        }
    };
    check(
        "gas used".into(),
        executed.output.gas_used.to_string(),
        quantity(&block["gasUsed"])?.to_string(),
    );
    let live: BTreeMap<B256, &Value> = doc["receipts"]
        .as_array()
        .ok_or("receipts missing")?
        .iter()
        .map(|r| Ok((B256::from(fixed_hex(&r["transactionHash"], "hash")?), r)))
        .collect::<Result<_>>()?;
    for receipt in &executed.output.receipts {
        let what = format!("tx {}", receipt.tx_index);
        let live = live.get(&B256::from(receipt.tx_hash)).copied();
        check(
            format!("{what} receipt"),
            summary(receipt),
            live_summary(live)?,
        );
    }
    let post = post_state(pre, &doc["diff"])?;
    for (address, live) in &post {
        let axion = Account {
            balance: state.balance(&address.0 .0).map_err(|e| e.to_string())?,
            nonce: state.nonce(&address.0 .0).map_err(|e| e.to_string())?,
            code: state.code(&address.0 .0).map_err(|e| e.to_string())?,
            storage: live
                .storage
                .keys()
                .map(|slot| {
                    state
                        .storage(&address.0 .0, &slot.0)
                        .map(|value| (*slot, B256::from(value)))
                })
                .collect::<std::result::Result<_, _>>()
                .map_err(|e| e.to_string())?,
        };
        check(
            format!("{address}"),
            format!("{axion:?}"),
            format!("{live:?}"),
        );
    }
    Ok(found)
}

/// A receipt as both sides render it. Axion reports a rejected transaction as
/// using no gas; the live node stores no receipt for it.
fn summary(r: &Receipt) -> String {
    if r.gas_used == 0 {
        return "rejected".into();
    }
    let logs: Vec<String> = r
        .logs
        .iter()
        .map(|l| {
            let topics: Vec<String> = l
                .topics
                .iter()
                .map(|t| B256::from(*t).to_string())
                .collect();
            format!(
                "{}{topics:?}{}",
                Address::from(l.address),
                alloy_primitives::hex::encode_prefixed(&l.data)
            )
        })
        .collect();
    format!(
        "status={} gas={} contract={:?} logs={logs:?}",
        r.status,
        r.gas_used,
        r.contract_address.map(Address::from)
    )
}

fn live_summary(receipt: Option<&Value>) -> Result<String> {
    let Some(r) = receipt else {
        return Ok("rejected".into());
    };
    let logs = r["logs"]
        .as_array()
        .ok_or("logs missing")?
        .iter()
        .map(|l| {
            let topics = l["topics"]
                .as_array()
                .ok_or("topics missing")?
                .iter()
                .map(|t| Ok(B256::from(fixed_hex(t, "topic")?).to_string()))
                .collect::<Result<Vec<_>>>()?;
            Ok(format!(
                "{}{topics:?}{}",
                Address::from(fixed_hex::<20>(&l["address"], "address")?),
                alloy_primitives::hex::encode_prefixed(hex_value(&l["data"])?)
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let contract = match &r["contractAddress"] {
        Value::Null => None,
        v => Some(Address::from(fixed_hex::<20>(v, "contractAddress")?)),
    };
    Ok(format!(
        "status={} gas={} contract={contract:?} logs={logs:?}",
        quantity(&r["status"])? == U256::from(1),
        quantity(&r["gasUsed"])?
    ))
}

fn quantity(value: &Value) -> Result<U256> {
    match value {
        Value::Number(n) => n.as_u64().map(U256::from).ok_or("bad number".into()),
        Value::String(s) => U256::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16)
            .map_err(|e| format!("{s}: {e}")),
        _ => Err(format!("expected a quantity, got {value}")),
    }
}

fn account(fields: &Map<String, Value>) -> Result<Account> {
    let mut account = Account::default();
    apply_fields(&mut account, fields)?;
    Ok(account)
}

fn apply_fields(account: &mut Account, fields: &Map<String, Value>) -> Result<()> {
    if let Some(v) = fields.get("balance") {
        account.balance = quantity(v)?;
    }
    if let Some(v) = fields.get("nonce") {
        account.nonce = quantity(v)?.to();
    }
    if let Some(v) = fields.get("code") {
        account.code = hex_value(v)?;
    }
    for (slot, value) in fields
        .get("storage")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        account.storage.insert(
            fixed_hex(&Value::String(slot.clone()), "slot")?.into(),
            fixed_hex(value, "slot value")?.into(),
        );
    }
    Ok(())
}

fn traces(doc: &Value) -> Result<impl Iterator<Item = &Value>> {
    Ok(doc
        .as_array()
        .ok_or("trace missing")?
        .iter()
        .map(|t| &t["result"]))
}

fn address(key: &str) -> Result<Address> {
    key.parse().map_err(|e| format!("{key}: {e}"))
}

/// The state at the start of the block: each account and slot as the first
/// transaction to touch it saw it.
fn pre_state(doc: &Value) -> Result<BTreeMap<Address, Account>> {
    let mut pre = BTreeMap::<Address, Account>::new();
    for trace in traces(doc)? {
        for (key, fields) in trace.as_object().ok_or("prestate missing")? {
            let fields = fields.as_object().ok_or("account missing")?;
            let seen = account(fields)?;
            match pre.entry(address(key)?) {
                Entry::Vacant(e) => {
                    e.insert(seen);
                }
                Entry::Occupied(mut e) => {
                    for (slot, value) in seen.storage {
                        e.get_mut().storage.entry(slot).or_insert(value);
                    }
                }
            }
        }
    }
    Ok(pre)
}

/// The state at the end of the block: the pre-state with every transaction's
/// diff applied. A field in a diff's `pre` but not its `post` was cleared.
fn post_state(
    mut state: BTreeMap<Address, Account>,
    doc: &Value,
) -> Result<BTreeMap<Address, Account>> {
    for trace in traces(doc)? {
        let empty = Map::new();
        let pre = trace["pre"].as_object().unwrap_or(&empty);
        let post = trace["post"].as_object().unwrap_or(&empty);
        for (key, before) in pre {
            let account = state.entry(address(key)?).or_default();
            let Some(after) = post.get(key).and_then(Value::as_object) else {
                *account = Account {
                    storage: account.storage.keys().map(|k| (*k, B256::ZERO)).collect(),
                    ..Account::default()
                };
                continue;
            };
            let before = before.as_object().ok_or("account missing")?;
            if before.contains_key("balance") && !after.contains_key("balance") {
                account.balance = U256::ZERO;
            }
            if before.contains_key("code") && !after.contains_key("code") {
                account.code.clear();
            }
            for slot in before
                .get("storage")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                let cleared = after.get("storage").and_then(|s| s.get(slot.0)).is_none();
                if cleared {
                    account.storage.insert(
                        fixed_hex(&Value::String(slot.0.clone()), "slot")?.into(),
                        B256::ZERO,
                    );
                }
            }
        }
        for (key, after) in post {
            let account = state.entry(address(key)?).or_default();
            apply_fields(account, after.as_object().ok_or("account missing")?)?;
        }
    }
    Ok(state)
}

fn writes(pre: &BTreeMap<Address, Account>) -> Vec<Write> {
    let mut writes = Vec::new();
    let mut put = |key: &[u8], value: Vec<u8>| {
        writes.push(Write {
            key: key.to_vec(),
            value: Some(value),
        })
    };
    for (address, account) in pre {
        let a = &address.0 .0;
        if !account.balance.is_zero() {
            put(
                &axion_state_layout::balance_key(a),
                account.balance.to_be_bytes_vec(),
            );
        }
        if account.nonce != 0 {
            put(
                &axion_state_layout::nonce_key(a),
                account.nonce.to_be_bytes().to_vec(),
            );
        }
        if !account.code.is_empty() {
            put(&axion_state_layout::code_key(a), account.code.clone());
            put(
                &axion_state_layout::code_hash_key(a),
                keccak256(&account.code).to_vec(),
            );
        }
        for (slot, value) in &account.storage {
            if !value.is_zero() {
                put(&axion_state_layout::storage_key(a, &slot.0), value.to_vec());
            }
        }
    }
    writes
}

/// Re-encodes an RPC transaction, checking it reproduces the transaction hash.
fn raw_tx(tx: &Value) -> Result<Vec<u8>> {
    let to = match &tx["to"] {
        Value::Null => TxKind::Create,
        v => TxKind::Call(fixed_hex::<20>(v, "to")?.into()),
    };
    let nonce = quantity(&tx["nonce"])?.to();
    let gas_limit = quantity(&tx["gas"])?.to();
    let value = quantity(&tx["value"])?;
    let input = hex_value(&tx["input"])?.into();
    let (r, s) = (quantity(&tx["r"])?, quantity(&tx["s"])?);
    let access_list = || -> Result<AccessList> {
        let items = tx["accessList"].as_array().ok_or("accessList missing")?;
        Ok(AccessList(
            items
                .iter()
                .map(|item| {
                    Ok(AccessListItem {
                        address: fixed_hex::<20>(&item["address"], "address")?.into(),
                        storage_keys: item["storageKeys"]
                            .as_array()
                            .ok_or("storageKeys missing")?
                            .iter()
                            .map(|k| Ok(fixed_hex::<32>(k, "storage key")?.into()))
                            .collect::<Result<_>>()?,
                    })
                })
                .collect::<Result<_>>()?,
        ))
    };
    let typed_parity = || -> Result<bool> {
        let v = if tx["yParity"].is_null() {
            &tx["v"]
        } else {
            &tx["yParity"]
        };
        Ok(quantity(v)? == U256::from(1))
    };
    let envelope = match quantity(&tx["type"])?.to::<u64>() {
        0 => {
            let v = quantity(&tx["v"])?.to::<u64>();
            let (chain_id, parity) = if v >= 35 {
                (Some((v - 35) / 2), (v - 35) % 2 == 1)
            } else {
                (None, v == 28)
            };
            let tx = TxLegacy {
                chain_id,
                nonce,
                gas_price: quantity(&tx["gasPrice"])?.to(),
                gas_limit,
                to,
                value,
                input,
            };
            TxEnvelope::Legacy(tx.into_signed(Signature::new(r, s, parity)))
        }
        1 => {
            let unsigned = TxEip2930 {
                chain_id: quantity(&tx["chainId"])?.to(),
                nonce,
                gas_price: quantity(&tx["gasPrice"])?.to(),
                gas_limit,
                to,
                value,
                access_list: access_list()?,
                input,
            };
            TxEnvelope::Eip2930(unsigned.into_signed(Signature::new(r, s, typed_parity()?)))
        }
        2 => {
            let unsigned = TxEip1559 {
                chain_id: quantity(&tx["chainId"])?.to(),
                nonce,
                gas_limit,
                max_fee_per_gas: quantity(&tx["maxFeePerGas"])?.to(),
                max_priority_fee_per_gas: quantity(&tx["maxPriorityFeePerGas"])?.to(),
                to,
                value,
                access_list: access_list()?,
                input,
            };
            TxEnvelope::Eip1559(unsigned.into_signed(Signature::new(r, s, typed_parity()?)))
        }
        4 => {
            let TxKind::Call(to) = to else {
                return Err("type-4 transaction without a recipient".to_owned());
            };
            let authorizations = tx["authorizationList"]
                .as_array()
                .ok_or("authorizationList missing")?
                .iter()
                .map(|a| {
                    let authorization = Authorization {
                        chain_id: quantity(&a["chainId"])?,
                        address: fixed_hex::<20>(&a["address"], "address")?.into(),
                        nonce: quantity(&a["nonce"])?.to(),
                    };
                    let y_parity = quantity(&a["yParity"])?.to();
                    let (r, s) = (quantity(&a["r"])?, quantity(&a["s"])?);
                    Ok(SignedAuthorization::new_unchecked(
                        authorization,
                        y_parity,
                        r,
                        s,
                    ))
                })
                .collect::<Result<_>>()?;
            let unsigned = TxEip7702 {
                chain_id: quantity(&tx["chainId"])?.to(),
                nonce,
                gas_limit,
                max_fee_per_gas: quantity(&tx["maxFeePerGas"])?.to(),
                max_priority_fee_per_gas: quantity(&tx["maxPriorityFeePerGas"])?.to(),
                to,
                value,
                access_list: access_list()?,
                authorization_list: authorizations,
                input,
            };
            TxEnvelope::Eip7702(unsigned.into_signed(Signature::new(r, s, typed_parity()?)))
        }
        other => return Err(format!("transaction type {other} is not replayed")),
    };
    let raw = envelope.encoded_2718();
    let hash: [u8; 32] = fixed_hex(&tx["hash"], "hash")?;
    if keccak256(&raw) != hash {
        return Err(format!(
            "{}: re-encoding changes the hash",
            B256::from(hash)
        ));
    }
    Ok(raw)
}
