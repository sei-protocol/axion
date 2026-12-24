//! Input handling shared by the specs vector tests and the sei-chain parity
//! runner.

use alloy_primitives::keccak256;
use axion_executor::{ChainSpec, FlatState, ForkSchedule};
use axion_types::{BlockContext, OrderedBlock};
use serde_json::Value;

pub fn hex_value(value: &Value) -> Result<Vec<u8>, String> {
    value
        .as_str()
        .ok_or_else(|| "expected hex string".to_owned())
        .and_then(|text| {
            hex::decode(text.strip_prefix("0x").unwrap_or(text)).map_err(|e| e.to_string())
        })
}

pub fn fixed_hex<const N: usize>(value: &Value, name: &str) -> Result<[u8; N], String> {
    let bytes = hex_value(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be {N} bytes"))
}

/// The pre-state, block and chain of a `03-evm-only-execution` case input.
pub fn evm_only_input(input: &Value) -> Result<(FlatState, OrderedBlock, ChainSpec), String> {
    let context = &input["context"];
    let number = context["number"].as_u64().ok_or("number missing")?;
    let timestamp = context["timestamp"].as_u64().ok_or("timestamp missing")?;
    let block_context = BlockContext {
        number,
        timestamp,
        time_nanos: timestamp.wrapping_mul(1_000_000_000),
        gas_limit: context["gas_limit"].as_u64().ok_or("gas_limit missing")?,
        chain_id: input["chain_id"].as_u64().ok_or("chain_id missing")?,
        coinbase: fixed_hex(&context["coinbase"], "coinbase")?,
        base_fee: fixed_hex(&context["base_fee"], "base_fee")?,
        prevrandao: fixed_hex(&context["prevrandao"], "prevrandao")?,
        parent_hash: fixed_hex(&context["parent_hash"], "parent_hash")?,
        epoch: context["epoch"].as_u64(),
        closing_epoch: context["closing_epoch"].as_u64(),
    };
    let mut writes = Vec::new();
    for account in input["pre_state"].as_array().ok_or("pre_state missing")? {
        let address = fixed_hex(&account["address"], "address")?;
        let balance = alloy_primitives::U256::from_str_radix(
            account["balance"].as_str().ok_or("balance missing")?,
            10,
        )
        .map_err(|e| e.to_string())?;
        if !balance.is_zero() {
            writes.push(axion_state_layout::flat::Write {
                key: axion_state_layout::balance_key(&address).to_vec(),
                value: Some(balance.to_be_bytes::<32>().to_vec()),
            });
        }
        let nonce = account["nonce"].as_u64().ok_or("nonce missing")?;
        if nonce != 0 {
            writes.push(axion_state_layout::flat::Write {
                key: axion_state_layout::nonce_key(&address).to_vec(),
                value: Some(nonce.to_be_bytes().to_vec()),
            });
        }
        let code = hex_value(&account["code"])?;
        if !code.is_empty() {
            writes.push(axion_state_layout::flat::Write {
                key: axion_state_layout::code_key(&address).to_vec(),
                value: Some(code.clone()),
            });
            writes.push(axion_state_layout::flat::Write {
                key: axion_state_layout::code_hash_key(&address).to_vec(),
                value: Some(keccak256(&code).to_vec()),
            });
        }
        for slot in account["storage"].as_array().into_iter().flatten() {
            let slot_key = fixed_hex(&slot["slot"], "slot")?;
            let value = fixed_hex(&slot["value"], "storage value")?;
            if value != [0; 32] {
                writes.push(axion_state_layout::flat::Write {
                    key: axion_state_layout::storage_key(&address, &slot_key).to_vec(),
                    value: Some(value.to_vec()),
                });
            }
        }
    }
    let mut state = FlatState::new();
    state
        .apply(number.saturating_sub(1), &writes)
        .map_err(|e| e.to_string())?;
    let txs = input["txs"]
        .as_array()
        .ok_or("txs missing")?
        .iter()
        .map(hex_value)
        .collect::<Result<Vec<_>, _>>()?;
    let block = OrderedBlock {
        context: block_context,
        txs,
    };
    let forks = if input.get("osaka_time").is_some() || input.get("sei_amsterdam_time").is_some() {
        let parse_time = |name: &str| -> Result<Option<u64>, String> {
            match input.get(name) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => v
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| format!("{name} must be an unsigned integer")),
            }
        };
        let schedule = ForkSchedule {
            osaka_time: parse_time("osaka_time")?,
            sei_amsterdam_time: parse_time("sei_amsterdam_time")?,
        };
        schedule.validate().map_err(str::to_owned)?;
        schedule
    } else {
        match input["fork"].as_str() {
            Some("prague") => ForkSchedule::PRAGUE,
            Some("osaka") => ForkSchedule::OSAKA_AT_GENESIS,
            Some("sei-amsterdam") => ForkSchedule::AMSTERDAM_AT_GENESIS,
            Some(other) => return Err(format!("unsupported fork {other}")),
            None => return Err("fork missing".to_owned()),
        }
    };
    let chain = ChainSpec {
        chain_id: block.context.chain_id,
        forks,
        h_batch: input["h_batch"].as_u64(),
    };
    Ok((state, block, chain))
}
