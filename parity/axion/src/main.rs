//! Runs every case of a file written by the sei-chain runner through Axion and
//! prints each field where the two executors disagree.

use axion_blockstm::{BlockStm, Interpreter};
use axion_conformance::evm_only_input;
use axion_engine::{Engine, Evm2Sequential, Natives, NoNatives, Sequential};
use axion_executor::{decode_block, execute_block_over, plan_cut, FlatState, Receipt};
use axion_giga::apphash::{
    effective_gas_price_u96, receipt_hash, AppHashData, Receipt as AppHashReceipt,
};
use axion_giga::autobahn::{evm_genesis, Alloc, Genesis};
use axion_giga::autobahn_json;
use axion_giga::governance::{from_autobahn, RELEASE_NAMES};
use axion_state_layout::{CODE_PREFIX, NONCE_PREFIX, STORAGE_PREFIX};
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, fs, process::ExitCode};

fn main() -> ExitCode {
    let block_stm = BlockStm {
        min_txs: 0,
        min_gas: 0,
        ..BlockStm::default()
    };
    let evm2_block_stm = BlockStm {
        interpreter: Interpreter::Evm2,
        ..block_stm
    };
    let (Some(path), engine) = (env::args().nth(1), env::args().nth(2)) else {
        eprintln!(
            "usage: axion-parity <sei-chain output> [sequential|block-stm|evm2|evm2-block-stm]"
        );
        return ExitCode::from(2);
    };
    let engine: &dyn Engine = match engine.as_deref() {
        None | Some("sequential") => &Sequential,
        Some("evm2") => &Evm2Sequential,
        Some("block-stm") => &block_stm,
        Some("evm2-block-stm") => &evm2_block_stm,
        Some(other) => {
            eprintln!("unknown engine {other}");
            return ExitCode::from(2);
        }
    };
    let doc: Value = match fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|raw| serde_json::from_slice(&raw).map_err(|e| e.to_string()))
    {
        Ok(doc) => doc,
        Err(error) => {
            eprintln!("{path}: {error}");
            return ExitCode::from(2);
        }
    };
    let cases = doc["cases"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut differences = 0usize;
    for case in cases {
        let name = case["name"].as_str().unwrap_or("unnamed");
        let mut found = Vec::new();
        if let Some(config) = case["input"]["autobahn_config"].as_str() {
            let axion = start(config.as_bytes());
            let sei = &case["output"];
            if axion.is_ok() != (sei["valid"] == true) {
                found.push(format!(
                    "valid: axion={:?} sei-chain={} ({})",
                    axion.err(),
                    sei["valid"],
                    sei["error"]
                ));
            }
        } else {
            match run(engine, &case["input"]) {
                Ok(axion) => compare("", &axion, &case["output"], &mut found),
                Err(error) => found.push(format!("input rejected by Axion: {error}")),
            }
        }
        for difference in &found {
            println!("{name}: {difference}");
        }
        differences += found.len();
    }
    println!(
        "sei-chain {}: {} cases, {differences} differences",
        doc["sei_chain"].as_str().unwrap_or("unknown"),
        cases.len()
    );
    if differences == 0 && !cases.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Reads an autobahn.json as `axion-follow` does at startup: the chain ID and
/// `evm_alloc`, governance and staking, and a committee that is not empty.
fn start(config: &[u8]) -> Result<(), String> {
    let (_, alloc) = evm_genesis(config, 1).map_err(|e| e.to_string())?;
    alloc.ok_or("no evm_alloc")?;
    from_autobahn(config, RELEASE_NAMES, vec![], false)?;
    let doc = autobahn_json::read(config).map_err(|e| e.to_string())?;
    let file: Value = serde_json::from_str(&doc.text).map_err(|e| e.to_string())?;
    match file["validators"].as_array() {
        Some(validators) if !validators.is_empty() => Ok(()),
        _ => Err("no validators".into()),
    }
}

fn run(engine: &dyn Engine, input: &Value) -> Result<Value, String> {
    let (mut state, block, chain) = evm_only_input(input)?;
    let governance = match input["autobahn"].as_str() {
        Some(autobahn) => Some(
            from_autobahn(autobahn.as_bytes(), RELEASE_NAMES, vec![], false)?
                .ok_or("autobahn sets no evm_governance")?,
        ),
        None => None,
    };
    let natives: &dyn Natives = match &governance {
        Some(governance) => governance,
        None => &NoNatives,
    };
    // A chain's first block is 1, and it sets up the protocol accounts and
    // the evm_alloc accounts.
    let first = input["context"]["number"] == 1;
    let alloc = match input["autobahn"].as_str() {
        Some(autobahn) if first => {
            Alloc::from_autobahn(autobahn.as_bytes(), 1).map_err(|e| e.to_string())?
        }
        _ => None,
    };
    let genesis = first.then_some(Genesis {
        protocol_accounts: true,
        alloc: alloc.as_ref(),
        natives,
    });
    let natives: &dyn Natives = match &genesis {
        Some(genesis) => genesis,
        None => natives,
    };
    let executed = if input["cut"] == true {
        plan_cut(
            engine,
            natives,
            state.view(),
            &|_| None,
            &block.context,
            decode_block(&block.txs, &chain),
            &chain,
        )
        .and_then(|(plan, _)| {
            state.apply(block.context.number, &plan.writes)?;
            Ok((plan.gas_used, plan.receipts, plan.txs))
        })
    } else {
        execute_block_over(engine, natives, &mut state, &|_| None, &block, &chain)
            .map(|output| (output.gas_used, output.receipts, output.txs))
    };
    Ok(match executed {
        Ok((gas_used, executed, positions)) => {
            let hashables: Vec<AppHashReceipt> = executed
                .iter()
                .map(|r| {
                    Ok(AppHashReceipt {
                        success: r.status,
                        tx_hash: r.tx_hash,
                        gas_used: r.gas_used,
                        tx_type: r.tx_type,
                        from: r.sender,
                        to: r.to,
                        contract_address: r.contract_address,
                        effective_gas_price: effective_gas_price_u96(r.effective_gas_price)
                            .map_err(str::to_owned)?,
                        logs: &r.logs,
                    })
                })
                .collect::<Result<_, String>>()?;
            let rh = receipt_hash(&hashables);
            let ah = AppHashData {
                chain_id: chain.chain_id,
                height: block.context.number,
                block_hash: block.context.parent_hash,
                state_hash: [0; 32],
                bud_hash: [0; 32],
                receipt_hash: rh,
                previous: [0; 32],
            }
            .hash();
            json!({
                "valid": true,
                "gas_used": gas_used,
                "post_state": post_state(&state).map_err(|e| e.to_string())?,
                "receipts": receipts(&executed, &positions, block.txs.len()),
                "receipt_hash": hex0x(rh),
                "app_hash": hex0x(ah),
            })
        }
        Err(error) => json!({ "valid": false, "error": format!("{error:?}") }),
    })
}

/// Compares Axion's output with sei-chain's field by field. Invalid blocks are
/// compared on validity only, since the two report errors differently.
fn compare(path: &str, axion: &Value, sei: &Value, found: &mut Vec<String>) {
    if path.is_empty() && (axion["valid"] != true || sei["valid"] != true) {
        if axion["valid"] != sei["valid"] {
            found.push(format!(
                "valid: axion={} ({}) sei-chain={} ({})",
                axion["valid"], axion["error"], sei["valid"], sei["error"]
            ));
        }
        return;
    }
    match (axion, sei) {
        (Value::Object(a), Value::Object(b)) => {
            for key in a.keys().chain(b.keys().filter(|key| !a.contains_key(*key))) {
                let missing = Value::Null;
                let (x, y) = (
                    a.get(key).unwrap_or(&missing),
                    b.get(key).unwrap_or(&missing),
                );
                compare(&format!("{path}/{key}"), x, y, found);
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            for (index, (a, b)) in a.iter().zip(b).enumerate() {
                compare(&format!("{path}/{index}"), a, b, found);
            }
        }
        _ if axion != sei => found.push(format!("{path}: axion={axion} sei-chain={sei}")),
        _ => {}
    }
}

fn hex0x(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// One entry per transaction: its receipt, or null when it has none.
fn receipts(executed: &[Receipt], positions: &[usize], txs: usize) -> Vec<Value> {
    let mut receipts = vec![Value::Null; txs];
    for (r, &position) in executed.iter().zip(positions) {
        receipts[position] = receipt(r);
    }
    receipts
}

fn receipt(receipt: &Receipt) -> Value {
    json!({
        "type": receipt.tx_type,
        "transaction_index": receipt.tx_index,
        "status": u64::from(receipt.status),
        "gas_used": receipt.gas_used,
        "cumulative_gas_used": receipt.cumulative_gas_used,
        "effective_gas_price": receipt.effective_gas_price.to_string(),
        "contract_address": receipt.contract_address.map(hex0x),
        "logs": receipt.logs.iter().map(|log| json!({
            "address": hex0x(log.address),
            "topics": log.topics.iter().map(hex0x).collect::<Vec<_>>(),
            "data": hex0x(&log.data),
        })).collect::<Vec<_>>(),
        "bloom": hex0x(receipt.bloom),
    })
}

/// Every non-empty account in `state`, by address, with its non-zero slots.
fn post_state(state: &FlatState) -> Result<Vec<Value>, axion_executor::StateReadError> {
    let mut accounts = BTreeMap::<[u8; 20], Vec<Value>>::new();
    for key in state.entries().keys() {
        let Some(key) = key.strip_prefix(b"evm/") else {
            continue;
        };
        let Some(address) = key.get(1..21).and_then(|a| <[u8; 20]>::try_from(a).ok()) else {
            continue;
        };
        if ![NONCE_PREFIX, CODE_PREFIX, STORAGE_PREFIX].contains(&key[0]) {
            continue;
        }
        let slots = accounts.entry(address).or_default();
        if key[0] == STORAGE_PREFIX {
            if let Some(slot) = key.get(21..53).and_then(|s| <[u8; 32]>::try_from(s).ok()) {
                let value = state.storage(&address, &slot)?;
                if value != [0; 32] {
                    slots.push(json!({ "slot": hex0x(slot), "value": hex0x(value) }));
                }
            }
        }
    }
    let mut output = Vec::new();
    for (address, storage) in accounts {
        let balance = state.balance(&address)?;
        let nonce = state.nonce(&address)?;
        let code = state.code(&address)?;
        if !balance.is_zero() || nonce != 0 || !code.is_empty() || !storage.is_empty() {
            output.push(json!({
                "address": hex0x(address),
                "balance": balance.to_string(),
                "nonce": nonce,
                "code": hex0x(code),
                "storage": storage,
            }));
        }
    }
    Ok(output)
}
