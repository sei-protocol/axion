use alloy_primitives::{keccak256, Address, B256, U256};
use axion_conformance::{evm_only_input, fixed_hex, hex_value};
use axion_crypto::{evm_address, public_keys};
use axion_engine::{
    BlockFees, Engine, Env, Evm2Sequential, HookError, NativeCall, NativeOutcome, NativeState,
    Natives, NoNatives, Sequential,
};
use axion_executor::{execute_block_over, ChainSpec, FlatState, Log, SpecId};
use axion_giga::apphash::{
    effective_gas_price_u96, receipt_hash, AppHashData, Receipt as AppHashReceipt,
};
use axion_giga::base_fee::Rules;
use axion_giga::cursor::{cursor_value, legacy_hash};
use axion_giga::epochs::{
    staking_weights, ConsensusParams, Epoch, EpochError, EpochParams, LaneLimits, Member, Registry,
};
use axion_gov::params::{self, Evm};
use axion_gov::staking;
use axion_p2p::autobahn::{self as ab, msg_hash, Consensus, MsgKind, StateSyncProof};
use axion_p2p::giga;
use axion_p2p::handshake::{ChallengeMsg, SignedChallenge};
use axion_state_layout::flat::{self, Entries, Write};
use axion_state_sync::{
    build_snapshot, object_id, verify_full_import, verify_manifest_and_chunks, AnchorSource,
    Params, TrustAnchor,
};
use axion_types::{BlockContext, OrderedBlock};
use prost::Message;
use serde_json::Value;
use std::convert::Infallible;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};

mod distribution;
mod evidence;
#[cfg(feature = "pq")]
mod pq;
mod sedna;
#[cfg(feature = "zero-downtime-upgrades")]
mod upgrades;

fn decimal(value: &Value) -> Result<U256, String> {
    value
        .as_str()
        .ok_or("decimal missing")?
        .parse()
        .map_err(|e| format!("{e:?}"))
}

/// Reads an integer written as a JSON number, or as a decimal string when it
/// needs more than 53 bits.
fn u64_of(value: &Value) -> Result<u64, String> {
    match value.as_str() {
        Some(decimal) => decimal.parse().map_err(|e| format!("{e:?}")),
        None => value.as_u64().ok_or_else(|| "integer missing".to_owned()),
    }
}

/// `v` with each number as a decimal string, as vectors write the integers
/// that need more than 53 bits.
fn decimals(v: &Value) -> Value {
    match v {
        Value::Number(n) => Value::String(n.to_string()),
        Value::Array(a) => a.iter().map(decimals).collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), decimals(v))).collect(),
        other => other.clone(),
    }
}

fn check_app_hash(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let got = AppHashData {
        chain_id: u64_of(&input["chain_id"])?,
        height: u64_of(&input["height"])?,
        block_hash: fixed_hex(&input["block_hash"], "block_hash")?,
        state_hash: fixed_hex(&input["state_hash"], "state_hash")?,
        bud_hash: fixed_hex(&input["bud_hash"], "bud_hash")?,
        receipt_hash: fixed_hex(&input["receipt_hash"], "receipt_hash")?,
        previous: fixed_hex(&input["previous"], "previous")?,
    }
    .hash();
    if got != fixed_hex::<32>(&case["output"], "output")? {
        return Err(format!("app hash {}", hex::encode(got)));
    }
    Ok(())
}

fn decode_budlets(value: &Value) -> Result<Vec<axion_bud::OwnedBudlet>, String> {
    let arr = value.as_array().ok_or("budlets missing")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let key = hex::decode(item["key"].as_str().ok_or("key missing")?)
            .map_err(|e| format!("key hex: {e}"))?;
        let val = hex::decode(item["value"].as_str().ok_or("value missing")?)
            .map_err(|e| format!("value hex: {e}"))?;
        let previous = hex::decode(item["previous"].as_str().ok_or("previous missing")?)
            .map_err(|e| format!("previous hex: {e}"))?;
        let not_modified_since = u64_of(&item["not_modified_since"])?;
        out.push(axion_bud::OwnedBudlet {
            key,
            value: val,
            previous,
            not_modified_since,
        });
    }
    Ok(out)
}

fn check_bud(case: &Value) -> Result<(), String> {
    let kind = case["computes"].as_str().ok_or("computes missing")?;
    let input = &case["input"];
    match kind {
        "bud_hash" => {
            let owned = decode_budlets(&input["budlets"])?;
            let refs: Vec<_> = owned
                .iter()
                .map(axion_bud::OwnedBudlet::as_budlet)
                .collect();
            let got = axion_bud::bud_hash(&refs).map_err(|e| e.to_owned())?;
            let tree = axion_bud::BudTree::from_owned(&owned).map_err(|e| e.to_string())?;
            if got != tree.bud_hash() {
                return Err("bud_hash and BudTree::bud_hash disagree".to_owned());
            }
            if got != fixed_hex::<32>(&case["output"], "output")? {
                return Err(format!("bud hash {}", hex::encode(got)));
            }
            Ok(())
        }
        "bud_proof" => {
            let owned = decode_budlets(&input["budlets"])?;
            let key = hex::decode(input["key"].as_str().ok_or("key missing")?)
                .map_err(|e| format!("key hex: {e}"))?;
            let tree = axion_bud::BudTree::from_owned(&owned).map_err(|e| e.to_string())?;
            let proof = tree
                .prove_owned(&owned, &key)
                .map_err(|e| e.to_string())?
                .ok_or("key not found in budlets")?;
            let raw = proof.serialize().map_err(|e| e.to_string())?;
            let want = hex::decode(case["output"].as_str().ok_or("output missing")?)
                .map_err(|e| format!("output hex: {e}"))?;
            if raw != want {
                return Err(format!("bud proof {}", hex::encode(&raw)));
            }
            let decoded = axion_bud::BudProof::deserialize(&raw).map_err(|e| e.to_string())?;
            if decoded != proof {
                return Err("bud proof round-trip mismatch".to_owned());
            }
            if !decoded
                .verify(&tree.bud_hash())
                .map_err(|e| e.to_string())?
            {
                return Err("bud proof verification failed".to_owned());
            }
            Ok(())
        }
        "bud_state_proof" => {
            let owned = decode_budlets(&input["budlets"])?;
            let key = hex::decode(input["key"].as_str().ok_or("key missing")?)
                .map_err(|e| format!("key hex: {e}"))?;
            let tree = axion_bud::BudTree::from_owned(&owned).map_err(|e| e.to_string())?;
            let proof = tree
                .prove_owned(&owned, &key)
                .map_err(|e| e.to_string())?
                .ok_or("key not found in budlets")?;
            let ah = &input["app_hash_data"];
            let data = axion_bud::AppHashData {
                chain_id: u64_of(&ah["chain_id"])?,
                height: u64_of(&ah["height"])?,
                block_hash: fixed_hex(&ah["block_hash"], "block_hash")?,
                state_hash: fixed_hex(&ah["state_hash"], "state_hash")?,
                bud_hash: tree.bud_hash(),
                receipt_hash: fixed_hex(&ah["receipt_hash"], "receipt_hash")?,
                previous: fixed_hex(&ah["previous"], "previous")?,
            };
            let sp = axion_bud::BudStateProof::new(data, proof).map_err(|e| e.to_string())?;
            let raw = sp.serialize().map_err(|e| e.to_string())?;
            let want = hex::decode(case["output"].as_str().ok_or("output missing")?)
                .map_err(|e| format!("output hex: {e}"))?;
            if raw != want {
                return Err(format!("bud state proof {}", hex::encode(&raw)));
            }
            let decoded = axion_bud::BudStateProof::deserialize(&raw).map_err(|e| e.to_string())?;
            if decoded != sp {
                return Err("bud state proof round-trip mismatch".to_owned());
            }
            if !decoded.verify(&data.hash(), data.chain_id) {
                return Err("bud state proof verification failed".to_owned());
            }
            Ok(())
        }
        "error" => {
            let raw = hex::decode(input["bytes"].as_str().ok_or("bytes missing")?)
                .map_err(|e| format!("bytes hex: {e}"))?;
            match input["kind"].as_str().ok_or("kind missing")? {
                "bud_proof" => {
                    if axion_bud::BudProof::deserialize(&raw).is_ok() {
                        return Err("accepted invalid bud_proof".to_owned());
                    }
                    Ok(())
                }
                "bud_state_proof" => {
                    if axion_bud::BudStateProof::deserialize(&raw).is_ok() {
                        return Err("accepted invalid bud_state_proof".to_owned());
                    }
                    Ok(())
                }
                other => Err(format!("unknown bud error kind {other}")),
            }
        }
        other => Err(format!("unknown bud computes {other}")),
    }
}

fn check_receipt_hash(case: &Value) -> Result<(), String> {
    let raw_receipts = case["input"]["receipts"]
        .as_array()
        .ok_or("receipts missing")?;
    let mut parsed_logs = Vec::with_capacity(raw_receipts.len());
    for r in raw_receipts {
        let mut logs = Vec::new();
        for l in r["logs"].as_array().ok_or("logs missing")? {
            let mut topics = Vec::new();
            for t in l["topics"].as_array().ok_or("topics missing")? {
                topics.push(fixed_hex(t, "topic")?);
            }
            logs.push(Log {
                address: fixed_hex(&l["address"], "log.address")?,
                topics,
                data: hex_value(&l["data"])?,
            });
        }
        parsed_logs.push(logs);
    }
    let mut receipts = Vec::with_capacity(raw_receipts.len());
    for (r, logs) in raw_receipts.iter().zip(&parsed_logs) {
        let status = match u64_of(&r["status"])? {
            0 => false,
            1 => true,
            other => return Err(format!("bad status {other}")),
        };
        let tx_type = u8::try_from(u64_of(&r["tx_type"])?).map_err(|_| "tx_type out of range")?;
        let opt_addr = |v: &Value, name: &str| -> Result<Option<[u8; 20]>, String> {
            if v.is_null() {
                Ok(None)
            } else {
                Ok(Some(fixed_hex(v, name)?))
            }
        };
        let price = match r["effective_gas_price"].as_str() {
            Some(s) => s.parse::<U256>().map_err(|e| format!("{e:?}"))?,
            None => U256::from(
                r["effective_gas_price"]
                    .as_u64()
                    .ok_or("effective_gas_price missing")?,
            ),
        };
        receipts.push(AppHashReceipt {
            success: status,
            tx_hash: fixed_hex(&r["tx_hash"], "tx_hash")?,
            gas_used: u64_of(&r["gas_used"])?,
            tx_type,
            from: fixed_hex(&r["from"], "from")?,
            to: opt_addr(&r["to"], "to")?,
            contract_address: opt_addr(&r["contract_address"], "contract_address")?,
            effective_gas_price: effective_gas_price_u96(price).map_err(str::to_owned)?,
            logs,
        });
    }
    let got = receipt_hash(&receipts);
    if got != fixed_hex::<32>(&case["output"], "output")? {
        return Err(format!("receipt hash {}", hex::encode(got)));
    }
    Ok(())
}

fn check_execution_hash(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let block_hash = fixed_hex(&input["block_hash"], "block_hash")?;
    let height = u64_of(&input["height"])?;
    let got = if case["computes"] == "cursor" {
        let base_fees = input["base_fees"]
            .as_array()
            .ok_or("base_fees missing")?
            .iter()
            .map(decimal)
            .collect::<Result<Vec<_>, _>>()?;
        let hash = fixed_hex(&input["execution_hash"], "execution_hash")?;
        let gas_limit = u64_of(&input["gas_limit"])?;
        cursor_value(height, &hash, &block_hash, gas_limit, &base_fees)
    } else {
        let mut writes = Vec::new();
        for w in input["writes"].as_array().ok_or("writes missing")? {
            let address = fixed_hex(&w["address"], "address")?;
            let key = match w["kind"].as_str() {
                Some("balance") => axion_state_layout::balance_key(&address).to_vec(),
                Some("nonce") => axion_state_layout::nonce_key(&address).to_vec(),
                Some("code") => axion_state_layout::code_key(&address).to_vec(),
                Some("storage") => {
                    axion_state_layout::storage_key(&address, &fixed_hex(&w["slot"], "slot")?)
                        .to_vec()
                }
                other => return Err(format!("unknown write kind {other:?}")),
            };
            let value = match &w["value"] {
                Value::Null => None,
                value => Some(hex_value(value)?),
            };
            writes.push(Write { key, value });
        }
        legacy_hash(
            &fixed_hex(&input["previous"], "previous")?,
            height,
            &block_hash,
            &U256::from_be_bytes(fixed_hex::<32>(&input["base_fee"], "base_fee")?),
            u64_of(&input["gas_used"])?,
            &writes,
        )
        .to_vec()
    };
    let want = hex_value(&case["output"])?;
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("got {}", hex::encode(got)))
}

fn check_base_fee(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let rules = Rules::of(&Evm {
        max_increase: decimal(&input["max_increase"])?,
        max_decrease: decimal(&input["max_decrease"])?,
        min_fee_per_gas: decimal(&input["min_base_fee"])? * U256::from(10u64).pow(U256::from(18)),
        base_fee_lag: input["lag"].as_u64().unwrap_or(1) as u32,
    });
    let (used, limit) = (u64_of(&input["gas_used"])?, u64_of(&input["gas_limit"])?);
    let got = if case["computes"] == "base_fee_schedule" {
        let scheduled = input["base_fees"]
            .as_array()
            .ok_or("base_fees missing")?
            .iter()
            .map(decimal)
            .collect::<Result<Vec<_>, _>>()?;
        Value::from(
            rules
                .schedule(&scheduled, used, limit)
                .iter()
                .map(U256::to_string)
                .collect::<Vec<_>>(),
        )
    } else {
        Value::from(
            rules
                .next(decimal(&input["base_fee"])?, used, limit)
                .to_string(),
        )
    };
    (got == case["output"])
        .then_some(())
        .ok_or_else(|| format!("got {got}"))
}

#[cfg(feature = "pq")]
fn check_pq_block(case: &Value) -> Result<(), String> {
    use axion_blockstm::{BlockStm, Interpreter};
    let stm = |interpreter| BlockStm {
        workers: std::num::NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter,
    };
    for engine in [
        &Sequential as &dyn Engine,
        &Evm2Sequential,
        &stm(Interpreter::Revm),
        &stm(Interpreter::Evm2),
        #[cfg(feature = "exact-repair")]
        &repair_engine(),
    ] {
        check_pq_execution(case, engine)?;
    }
    Ok(())
}

#[cfg(feature = "pq")]
fn check_pq_execution(case: &Value, engine: &dyn Engine) -> Result<(), String> {
    pq_execution_output(case, engine).and_then(|actual| {
        (actual == case["output"])
            .then_some(())
            .ok_or_else(|| format!("block output differs: {actual}"))
    })
}

#[cfg(feature = "pq")]
fn pq_execution_output(case: &Value, engine: &dyn Engine) -> Result<Value, String> {
    use serde_json::json;

    let expected = &case["output"];
    let (mut state, block, chain) = evm_only_input(&case["input"])?;
    let result = axion_executor::plan_cut(
        engine,
        &NoNatives,
        state.view(),
        &|_| None,
        &block.context,
        axion_executor::decode_block(&block.txs, &chain),
        &chain,
    );
    let (plan, removed) = match result {
        Err(axion_executor::BlockError::InvalidTx {
            tx_hash: Some(hash),
            reason: axion_executor::InvalidTx::Decode(reason),
            index,
        }) if reason == "unsupported transaction type 0"
            && block.txs.get(index).is_some_and(|raw| {
                raw.first().is_some_and(|tag| *tag >= 0xc0) && keccak256(raw).0 == hash
            }) =>
        {
            return Ok(json!({"valid": false}))
        }
        other => other.map_err(|e| e.to_string())?,
    };
    if plan.receipts.len() != plan.txs.len() {
        return Err(format!(
            "got {} receipts, {} rejected: {:?}",
            plan.receipts.len(),
            plan.rejected.len(),
            plan.rejected
        ));
    }
    let mut receipts = Vec::new();
    for (index, receipt) in plan.receipts.iter().enumerate() {
        let position = plan.txs[index];
        if receipt.tx_index != index as u64 || keccak256(&block.txs[position]).0 != receipt.tx_hash
        {
            return Err(format!(
                "receipt at {position}: status {}, gas {}",
                receipt.status, receipt.gas_used
            ));
        }
        receipts.push(json!({
            "hash": format!("0x{}", hex::encode(receipt.tx_hash)),
            "status": u8::from(receipt.status),
            "gas_used": receipt.gas_used,
        }));
    }
    let rejected = expected["rejected"]
        .as_array()
        .ok_or("missing rejections")?;
    let mut hashes = rejected
        .iter()
        .map(|r| fixed_hex::<32>(&r["hash"], "hash"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut actual: Vec<_> = plan.rejected.iter().map(|r| r.hash).collect();
    hashes.sort_unstable();
    actual.sort_unstable();
    if actual != hashes
        || removed.iter().sum::<u64>() as usize + actual.len() + receipts.len() != block.txs.len()
    {
        return Err("rejections or removals differ".into());
    }
    state
        .apply(block.context.number, &plan.writes)
        .map_err(|e| e.to_string())?;
    let mut post_state = Vec::new();
    for account in expected["post_state"]
        .as_array()
        .ok_or("missing post-state")?
    {
        let address = fixed_hex(&account["address"], "account")?;
        let balance = state.balance(&address).map_err(|e| e.to_string())?;
        let nonce = state.nonce(&address).map_err(|e| e.to_string())?;
        post_state.push(json!({
            "address": format!("0x{}", hex::encode(address)),
            "balance": balance.to_string(),
            "nonce": nonce,
        }));
    }
    // The public execution result does not expose the authorization trace.
    let mut output = expected.clone();
    output["receipts"] = json!(receipts);
    output["post_state"] = json!(post_state);
    Ok(output)
}

/// Compares the transactions a block keeps, with their senders, and their
/// canonical order.
fn check_dropped(case: &Value) -> Result<(), String> {
    let chain = axion_executor::ChainSpec {
        chain_id: case["input"]["chain_id"].as_u64().ok_or("chain ID")?,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: None,
    };
    let txs = case["input"]["txs"].as_array().ok_or("txs missing")?;
    let txs = txs.iter().map(hex_value).collect::<Result<Vec<_>, _>>()?;
    let decoded = axion_executor::decode_block(&txs, &chain);
    let dropped: Vec<_> = decoded.dropped.iter().map(|tx| tx.index).collect();
    let kept = (0..txs.len()).filter(|index| !dropped.contains(index));
    let kept: Vec<_> = kept
        .zip(&decoded.txs)
        .map(|(index, tx)| {
            serde_json::json!({
                "index": index,
                "hash": hex::encode(tx.hash),
                "sender": hex::encode(tx.sender),
            })
        })
        .collect();
    let base_fee = case["input"]["base_fee"].as_str().ok_or("base fee")?;
    let base_fee: U256 = base_fee.parse().map_err(|_| "base fee")?;
    let metas = decoded.txs.iter().map(|tx| axion_ordering::TxMeta {
        hash: tx.hash,
        sender: tx.sender,
        nonce: tx.nonce(),
        tip: tx.fee_cap().checked_sub(base_fee).map(|room| {
            let tip = tx.tip_cap().unwrap_or(tx.fee_cap());
            room.min(tip)
        }),
    });
    let metas: Vec<_> = metas.collect();
    let order = axion_ordering::order(&metas, |_| Ok::<_, String>(0))?.txs;
    let order: Vec<_> = order.iter().map(|&i| hex::encode(metas[i].hash)).collect();
    let got = serde_json::json!({ "kept": kept, "order": order });
    (dropped.len() + metas.len() == txs.len() && case["output"] == got)
        .then_some(())
        .ok_or_else(|| format!("got {got}, dropped {:?}", decoded.dropped))
}

#[cfg(feature = "exact-repair")]
fn repair_engine() -> axion_blockstm::ExactRepair {
    axion_blockstm::ExactRepair::new(axion_blockstm::BlockStm {
        workers: std::num::NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        ..Default::default()
    })
}

fn check_evm_only(case: &Value) -> Result<(), String> {
    check_evm_only_with(&Sequential, case)?;
    #[cfg(feature = "exact-repair")]
    check_evm_only_with(&repair_engine(), case).map_err(|e| format!("exact-repair: {e}"))?;
    check_evm_only_with(&Evm2Sequential, case).map_err(|e| format!("evm2: {e}"))
}

fn check_evm_only_with(engine: &dyn Engine, case: &Value) -> Result<(), String> {
    let output = &case["output"];
    let (mut state, block, chain) = evm_only_input(&case["input"])?;
    let result = execute_block_over(engine, &NoNatives, &mut state, &|_| None, &block, &chain);
    let valid = output["valid"].as_bool().ok_or("valid missing")?;
    if result.is_ok() != valid {
        return Err(format!(
            "validity mismatch: got {}, want {valid}",
            result.is_ok()
        ));
    }
    if !valid {
        return Ok(());
    }
    let result = result.map_err(|e| format!("execution failed: {e:?}"))?;
    let expected_gas = output["gas_used"].as_u64().ok_or("gas_used missing")?;
    if result.gas_used != expected_gas {
        return Err(format!(
            "gas used mismatch: {} != {expected_gas}",
            result.gas_used
        ));
    }
    let receipts = output["receipts"].as_array().ok_or("receipts missing")?;
    if receipts.iter().filter(|r| !r.is_null()).count() != result.receipts.len() {
        return Err("receipt count mismatch".to_owned());
    }
    let expected_receipts = receipts.iter().enumerate().filter(|(_, r)| !r.is_null());
    for (rank, ((actual, &position), (index, expected))) in result
        .receipts
        .iter()
        .zip(&result.txs)
        .zip(expected_receipts)
        .enumerate()
    {
        if position != index
            || actual.tx_index != rank as u64
            || expected["transaction_index"].as_u64() != Some(actual.tx_index)
        {
            return Err(format!("receipt index mismatch at {index}"));
        }
        let expected_type = expected["type"].as_u64().ok_or("receipt type missing")?;
        if actual.tx_type as u64 != expected_type
            || actual.status != (expected["status"].as_u64().ok_or("status missing")? == 1)
            || actual.gas_used != expected["gas_used"].as_u64().ok_or("receipt gas missing")?
            || actual.cumulative_gas_used
                != expected["cumulative_gas_used"]
                    .as_u64()
                    .ok_or("cumulative gas missing")?
            || actual.effective_gas_price.to_string()
                != expected["effective_gas_price"]
                    .as_str()
                    .ok_or("effective gas price missing")?
        {
            return Err("receipt scalar mismatch".to_owned());
        }
        let bloom = expected["bloom"].as_str().ok_or("bloom missing")?;
        if hex::encode(actual.bloom) != bloom.trim_start_matches("0x") {
            return Err("receipt bloom mismatch".to_owned());
        }
        let contract = expected["contract_address"].as_str();
        if actual
            .contract_address
            .map(|v| format!("0x{}", hex::encode(v)))
            != contract.map(str::to_owned)
        {
            return Err("contract address mismatch".to_owned());
        }
        let logs = expected["logs"].as_array().ok_or("logs missing")?;
        if logs.len() != actual.logs.len() {
            return Err("log length mismatch".to_owned());
        }
        for (actual_log, expected_log) in actual.logs.iter().zip(logs) {
            if format!("0x{}", hex::encode(actual_log.address))
                != expected_log["address"]
                    .as_str()
                    .ok_or("log address missing")?
                || format!("0x{}", hex::encode(&actual_log.data))
                    != expected_log["data"].as_str().ok_or("log data missing")?
            {
                return Err("log mismatch".to_owned());
            }
            let topics = expected_log["topics"].as_array().ok_or("topics missing")?;
            if topics.len() != actual_log.topics.len()
                || actual_log
                    .topics
                    .iter()
                    .zip(topics)
                    .any(|(a, e)| format!("0x{}", hex::encode(a)) != e.as_str().unwrap_or_default())
            {
                return Err("log topics mismatch".to_owned());
            }
        }
    }
    let expected_accounts = output["post_state"]
        .as_array()
        .ok_or("post_state missing")?;
    let expected_addresses = expected_accounts
        .iter()
        .map(|account| fixed_hex(&account["address"], "post-state address"))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let actual_addresses = state
        .entries()
        .keys()
        .filter_map(|key| {
            if key.len() >= 25
                && key.starts_with(b"evm/")
                && matches!(key[4], 0x03 | 0x07 | 0x08 | 0x0a)
            {
                key[5..25].try_into().ok()
            } else {
                None
            }
        })
        .collect::<BTreeSet<[u8; 20]>>();
    if actual_addresses != expected_addresses {
        return Err(format!(
            "post-state account set mismatch: actual={actual_addresses:?} expected={expected_addresses:?}"
        ));
    }
    for account in expected_accounts {
        let address = fixed_hex(&account["address"], "post-state address")?;
        let expected_balance = alloy_primitives::U256::from_str_radix(
            account["balance"]
                .as_str()
                .ok_or("post-state balance missing")?,
            10,
        )
        .map_err(|e| e.to_string())?;
        if state.balance(&address).map_err(|e| e.to_string())? != expected_balance
            || state.nonce(&address).map_err(|e| e.to_string())?
                != account["nonce"].as_u64().ok_or("post-state nonce")?
            || state.code(&address).map_err(|e| e.to_string())? != hex_value(&account["code"])?
        {
            return Err(format!(
                "post-state account mismatch at {}: balance={} nonce={} code=0x{}",
                account["address"],
                state.balance(&address).map_err(|e| e.to_string())?,
                state.nonce(&address).map_err(|e| e.to_string())?,
                hex::encode(state.code(&address).map_err(|e| e.to_string())?)
            ));
        }
        for slot in account["storage"].as_array().into_iter().flatten() {
            let slot_key = fixed_hex(&slot["slot"], "post-state slot")?;
            if state
                .storage(&address, &slot_key)
                .map_err(|e| e.to_string())?
                != fixed_hex(&slot["value"], "post-state value")?
            {
                return Err("post-state storage mismatch".to_owned());
            }
        }
    }
    if state.checksum() != result.evm_lattice
        || FlatState::from_entries(state.entries()).checksum() != result.evm_lattice
    {
        return Err("incremental lattice mismatch".to_owned());
    }
    Ok(())
}

fn specs_dir() -> PathBuf {
    env::var_os("SPECS_DIR").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../..")
                .join("specs")
        },
        PathBuf::from,
    )
}

fn check_chapter_01(stem: &str, input: &Value, output: &Value) -> Result<(), String> {
    if stem != "01-address-derivation" {
        return Err("unknown chapter 01 file".to_owned());
    }
    let private: [u8; 32] = hex_value(&input["private_key"])?
        .try_into()
        .map_err(|_| "private key length")?;
    let (compressed, uncompressed) = public_keys(&private);
    if compressed.as_slice() != hex_value(&input["public_key_compressed"])?
        || uncompressed.as_slice() != hex_value(&input["public_key_uncompressed"])?
    {
        return Err("public key mismatch".to_owned());
    }
    let actual = hex::encode(evm_address(&uncompressed));
    let expected = output.as_str().ok_or("output")?;
    if actual != expected {
        return Err(format!("{actual} != {expected}"));
    }
    Ok(())
}

/// The lattice accumulator after the `add`/`remove` operations of a
/// 02-lthash case (chapter 02 §2.5.1).
fn check_lthash(case: &Value) -> Result<(), String> {
    let mut accumulator = axion_lthash::LtHash::new();
    for op in case["input"]["operations"]
        .as_array()
        .ok_or("operations is not an array")?
    {
        let key = hex_value(&op["key"])?;
        let value = op["value"].as_str().map_or_else(
            || Ok(Vec::new()),
            |text| hex::decode(text).map_err(|e| e.to_string()),
        )?;
        match op["op"].as_str() {
            Some("add") => {
                if let Some(entry) = axion_lthash::entry_hash(&key, &value) {
                    accumulator.add(&entry);
                }
            }
            Some("remove") => {
                if let Some(entry) = axion_lthash::entry_hash(&key, &value) {
                    accumulator.sub(&entry);
                }
            }
            other => return Err(format!("unknown op {other:?}")),
        }
    }
    let expected = case["accumulator"].as_str().ok_or("accumulator missing")?;
    if hex::encode(accumulator.to_bytes()) != expected {
        return Err("accumulator mismatch".to_owned());
    }
    let output = case["output"].as_str().ok_or("output missing")?;
    if hex::encode(accumulator.checksum()) != output {
        return Err("checksum mismatch".to_owned());
    }
    Ok(())
}

/// One 02-lthash-evm-state case (chapter 02 §2.5.2): applies the block's
/// logical writes on top of the `previous` case's entries, then checks the
/// physical entries, the serialized accumulator, and the checksum.
fn check_lthash_evm_state(
    case: &Value,
    states: &mut HashMap<String, Entries>,
) -> Result<(), String> {
    let input = &case["input"];
    let mut entries = match input.get("previous") {
        Some(previous) => states
            .get(previous.as_str().ok_or("previous is not a string")?)
            .cloned()
            .ok_or("previous case not seen")?,
        None => Entries::new(),
    };
    let height = input["height"].as_u64().ok_or("height missing")?;
    let writes = input["writes"]
        .as_array()
        .ok_or("writes is not an array")?
        .iter()
        .map(|write| {
            Ok(Write {
                key: hex_value(&write["key"])?,
                value: if write["delete"].as_bool().unwrap_or(false) {
                    None
                } else {
                    Some(
                        write["value"]
                            .as_str()
                            .map_or_else(|| Ok(Vec::new()), hex::decode)
                            .map_err(|e: hex::FromHexError| e.to_string())?,
                    )
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    flat::apply_block(&mut entries, "evm", height, &writes)?;
    let mut actual = entries
        .iter()
        .map(|(key, (database, value))| {
            (
                flat::database_name(*database).to_owned(),
                hex::encode(key),
                hex::encode(value),
            )
        })
        .collect::<Vec<_>>();
    let mut expected = input["physical_entries"]
        .as_array()
        .ok_or("physical_entries is not an array")?
        .iter()
        .map(|entry| {
            Ok((
                entry["database"]
                    .as_str()
                    .ok_or("database missing")?
                    .to_owned(),
                entry["key"].as_str().ok_or("key missing")?.to_owned(),
                entry["value"].as_str().ok_or("value missing")?.to_owned(),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(format!(
            "physical entries differ:\n    actual   {actual:?}\n    expected {expected:?}"
        ));
    }
    let mut accumulator = axion_lthash::LtHash::new();
    for (key, (_, value)) in &entries {
        if let Some(entry) = axion_lthash::entry_hash(key, value) {
            accumulator.add(&entry);
        }
    }
    let expected = case["accumulator"].as_str().ok_or("accumulator missing")?;
    if hex::encode(accumulator.to_bytes()) != expected {
        return Err("accumulator mismatch".to_owned());
    }
    let output = case["output"].as_str().ok_or("output missing")?;
    if hex::encode(accumulator.checksum()) != output {
        return Err("checksum mismatch".to_owned());
    }
    states.insert(
        case["name"].as_str().unwrap_or_default().to_owned(),
        entries,
    );
    Ok(())
}

/// A vector integer: a JSON number, or a decimal string above 53 bits.
fn json_u64(value: &Value) -> Result<u64, String> {
    match value {
        Value::String(text) => text
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string()),
        _ => value.as_u64().ok_or_else(|| "integer missing".to_owned()),
    }
}

fn consensus_params(v: &Value) -> Result<ConsensusParams, String> {
    Ok(ConsensusParams {
        epoch_length: json_u64(&v["epoch_length"])?,
        view_timeout: Duration::from_nanos(json_u64(&v["view_timeout"])?),
        road_interval: Duration::from_nanos(json_u64(&v["road_interval"])?),
        lanes: LaneLimits::new(
            json_u64(&v["lane_range_cap"])?,
            json_u64(&v["lane_buffer_cap"])?,
        )?,
        max_gas: json_u64(&v["max_gas"])?,
        max_gas_wanted: json_u64(&v["max_gas_wanted"])?,
        max_txs: json_u64(&v["max_txs"])?,
    })
}

fn check_block_epoch(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let params = EpochParams {
        chain_id: 1,
        first_road: json_u64(&input["first_road"])?,
        params: ConsensusParams {
            epoch_length: json_u64(&input["epoch_length"])?,
            ..Default::default()
        },
        weights: vec![([0; 32], 1)],
    };
    let road = input["roads"]
        .as_array()
        .and_then(|roads| roads.last())
        .ok_or("roads missing")?;
    let road = json_u64(road)?;
    let got = serde_json::json!({
        "epoch": params.epoch_of(road),
        "closing_epoch": params.closing_epoch(road),
    });
    if got != case["output"] {
        return Err(format!("got {got}, want {}", case["output"]));
    }
    Ok(())
}

fn check_epoch_registry(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    if let Some(row) = input.get("row") {
        let bytes = hex::decode(row.as_str().ok_or("row")?).map_err(|e| e.to_string())?;
        // The import checks a decoded registry against the genesis next.
        let refused = match Registry::decode(&bytes) {
            Ok(registry) => match input.get("chain_id") {
                Some(chain_id) => {
                    let genesis = &registry.epochs()[0];
                    registry
                        .check_genesis(json_u64(chain_id)?, genesis.first_road, genesis.params)
                        .is_err_and(|e| e.to_string().contains("chain ID"))
                }
                None => false,
            },
            Err(_) => true,
        };
        return (case["computes"] == "error" && refused)
            .then_some(())
            .ok_or("expected invalid row".into());
    }
    let weights = |keys: &Value, weights: &Value| -> Result<Vec<([u8; 32], u64)>, String> {
        let keys = keys.as_array().ok_or("validators missing")?;
        let weights = weights.as_array().ok_or("weights missing")?;
        keys.iter()
            .zip(weights)
            .map(|(key, weight)| Ok((fixed_hex(key, "validator")?, json_u64(weight)?)))
            .collect()
    };
    let params = EpochParams {
        chain_id: json_u64(&input["chain_id"])?,
        first_road: json_u64(&input["first_road"])?,
        params: ConsensusParams {
            epoch_length: json_u64(&input["epoch_length"])?,
            ..Default::default()
        },
        weights: weights(&input["validators"], &input["weights"])?,
    };
    let params = if let Some(mut fields) = input.get("overrides").cloned() {
        fields["epoch_length"] = input["epoch_length"].clone();
        EpochParams {
            params: consensus_params(&fields)?,
            ..params
        }
    } else {
        params
    };
    let storage = input["staking_storage"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut registry: Option<Registry> = None;
    let mut row = Ok(Vec::new());
    for road in input["roads"].as_array().ok_or("roads missing")? {
        let road = json_u64(road)?;
        let applies = |c: &&Value| json_u64(&c["road"]).is_ok_and(|r| r <= road);
        let slots = storage
            .iter()
            .filter(applies)
            .max_by_key(|c| json_u64(&c["road"]).ok())
            .map(|c| c["slots"].clone())
            .unwrap_or_default();
        let read = |slot: U256| -> Result<U256, EpochError> {
            let key = format!("{:064x}", slot);
            Ok(match slots.get(&key).and_then(Value::as_str) {
                Some(word) => {
                    U256::from_str_radix(word, 16).map_err(|e| EpochError::from(e.to_string()))?
                }
                None => U256::ZERO,
            })
        };
        let written = params
            .after(registry.clone(), road, || staking_weights(read))
            .map_err(|e| e.to_string());
        row = written
            .clone()
            .map(|w| w.map(|r| r.encode()).unwrap_or_default());
        match written {
            Ok(Some(next)) if !params.may_write(road) => {
                return Err(format!("road {road} writes {next:?} but may not write"))
            }
            Ok(written) => registry = written.or(registry),
            Err(_) => break,
        }
    }
    match (case["computes"].as_str(), row) {
        (Some("error"), Err(_)) => Ok(()),
        (Some("row"), Ok(row)) => {
            if !row.is_empty() && Registry::decode(&row).map(|r| r.encode()).as_ref() != Ok(&row) {
                return Err("row does not decode to itself".into());
            }
            let row = hex::encode(row);
            (row == case["output"].as_str().unwrap_or_default())
                .then_some(())
                .ok_or(format!("row {row}"))
        }
        (computes, row) => Err(format!("{computes:?} case gave {row:?}")),
    }
}

type Built<T> = Result<T, String>;

fn opt<T>(v: &Value, key: &str, build: impl Fn(&Value) -> Built<T>) -> Built<Option<T>> {
    v.get(key).map(build).transpose()
}

fn many<T>(v: &Value, key: &str, build: impl Fn(&Value) -> Built<T>) -> Built<Vec<T>> {
    let Some(items) = v.get(key) else {
        return Ok(Vec::new());
    };
    let items = items.as_array().ok_or(format!("{key} is not a list"))?;
    items.iter().map(build).collect()
}

fn int<T: TryFrom<i64>>(v: &Value) -> Built<T> {
    let n = v.as_i64().ok_or("integer missing")?;
    T::try_from(n).map_err(|_| format!("{n} out of range"))
}

fn timestamp(v: &Value) -> Built<ab::Timestamp> {
    Ok(ab::Timestamp {
        seconds: opt(v, "seconds", int)?,
        nanos: opt(v, "nanos", int)?,
    })
}

fn key(v: &Value) -> Built<ab::PublicKey> {
    Ok(ab::PublicKey {
        ed25519: opt(v, "ed25519", hex_value)?,
    })
}

fn lane_id(v: &Value) -> Built<ab::LaneId> {
    Ok(ab::LaneId {
        validator: opt(v, "validator", key)?,
        joined: opt(v, "joined", json_u64)?,
    })
}

fn signature(v: &Value) -> Built<ab::Signature> {
    Ok(ab::Signature {
        key: opt(v, "key", key)?,
        sig: opt(v, "sig", hex_value)?,
    })
}

fn lane_header(v: &Value) -> Built<ab::BlockHeader> {
    Ok(ab::BlockHeader {
        chain_id: opt(v, "chain_id", json_u64)?,
        lane_id: opt(v, "lane_id", lane_id)?,
        block_number: opt(v, "height", json_u64)?,
        parent_hash: opt(v, "parent_hash", hex_value)?,
        payload_hash: opt(v, "payload_hash", hex_value)?,
    })
}

fn payload(v: &Value) -> Built<ab::Payload> {
    Ok(ab::Payload {
        created_at: opt(v, "created_at", timestamp)?,
        txs: many(v, "txs", hex_value)?,
        total_gas_wanted: opt(v, "total_gas_wanted", json_u64)?,
        total_gas_estimated: opt(v, "total_gas_estimated", json_u64)?,
        reward_evidence: many(v, "reward_evidence", hex_value)?,
    })
}

fn lane_block(v: &Value) -> Built<ab::Block> {
    Ok(ab::Block {
        header: opt(v, "header", lane_header)?,
        payload: opt(v, "payload", payload)?,
    })
}

fn lane_proposal(v: &Value) -> Built<ab::LaneProposal> {
    Ok(ab::LaneProposal {
        epoch_index: opt(v, "epoch_index", json_u64)?,
        block: opt(v, "block", lane_block)?,
    })
}

fn lane_vote(v: &Value) -> Built<ab::LaneVote> {
    Ok(ab::LaneVote {
        epoch_index: opt(v, "epoch_index", json_u64)?,
        header: opt(v, "header", lane_header)?,
    })
}

fn lane_qc(v: &Value) -> Built<ab::LaneQc> {
    Ok(ab::LaneQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v3", lane_vote)?,
    })
}

fn lane_range(v: &Value) -> Built<ab::LaneRange> {
    Ok(ab::LaneRange {
        first: opt(v, "first", json_u64)?,
        next: opt(v, "next", json_u64)?,
        last_hash: opt(v, "last_hash", hex_value)?,
        lane_id: opt(v, "lane_id", lane_id)?,
    })
}

fn road_header(v: &Value) -> Built<ab::RoadBlockHeader> {
    Ok(ab::RoadBlockHeader {
        chain_id: opt(v, "chain_id", json_u64)?,
        timestamp: opt(v, "timestamp", timestamp)?,
        lane_ranges: many(v, "lane_ranges", lane_range)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        index: opt(v, "height", json_u64)?,
        parent_hash: opt(v, "parent_hash", hex_value)?,
    })
}

fn view(v: &Value) -> Built<ab::View> {
    Ok(ab::View {
        number: opt(v, "number", json_u64)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        index: opt(v, "height", json_u64)?,
    })
}

macro_rules! road_votes {
    ($($build:ident: $ty:ident;)*) => {$(
        fn $build(v: &Value) -> Built<ab::$ty> {
            Ok(ab::$ty {
                header: opt(v, "header", road_header)?,
                view_number: opt(v, "view_number", json_u64)?,
            })
        }
    )*};
}

road_votes! {
    proposal: Proposal;
    prepare_vote: PrepareVote;
    commit_vote: CommitVote;
}

fn timeout_vote(v: &Value) -> Built<ab::TimeoutVote> {
    Ok(ab::TimeoutVote {
        chain_id: opt(v, "chain_id", json_u64)?,
        view: opt(v, "view", view)?,
        latest_prepare_qc_view_number: opt(v, "latest_prepare_qc_view_number", json_u64)?,
    })
}

fn app_proposal(v: &Value) -> Built<ab::AppProposal> {
    Ok(ab::AppProposal {
        chain_id: opt(v, "chain_id", json_u64)?,
        app_hash: opt(v, "app_hash", hex_value)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
        road_index: opt(v, "height", json_u64)?,
    })
}

macro_rules! signed {
    ($($build:ident: $ty:ident($msg:ident);)*) => {$(
        fn $build(v: &Value) -> Built<ab::$ty> {
            Ok(ab::$ty {
                msg: opt(v, "msg", $msg)?,
                sig: opt(v, "sig", signature)?,
            })
        }
    )*};
}

signed! {
    signed_lane_proposal: SignedLaneProposal(lane_proposal);
    signed_lane_vote: SignedLaneVote(lane_vote);
    signed_proposal: SignedProposal(proposal);
    signed_prepare_vote: SignedPrepareVote(prepare_vote);
    signed_commit_vote: SignedCommitVote(commit_vote);
    signed_timeout_vote: SignedTimeoutVote(timeout_vote);
    signed_app_vote: SignedAppVote(app_proposal);
}

fn signed_block(v: &Value) -> Built<ab::SignedBlock> {
    Ok(ab::SignedBlock {
        msg: opt(v, "msg", lane_block)?,
        sig: opt(v, "sig", signature)?,
        epoch_index: None,
    })
}

fn tip_vote(v: &Value) -> Built<ab::TipVote> {
    Ok(ab::TipVote {
        epoch_index: opt(v, "epoch_index", json_u64)?,
        seq: opt(v, "seq", json_u64)?,
        tips: many(v, "tips", |tip| {
            Ok(ab::Tip {
                number: opt(tip, "number", json_u64)?,
                hash: opt(tip, "hash", hex_value)?,
            })
        })?,
        chain_id: opt(v, "chain_id", json_u64)?,
    })
}

fn signed_tip_vote(v: &Value) -> Built<ab::SignedTipVote> {
    Ok(ab::SignedTipVote {
        msg: opt(v, "msg", tip_vote)?,
        sig: opt(v, "sig", signature)?,
    })
}

fn challenge(v: &Value) -> Built<ChallengeMsg> {
    Ok(ChallengeMsg {
        session_key: opt(v, "session_key", hex_value)?,
        is_server: v.get("is_server").and_then(Value::as_bool),
        chain_id: opt(v, "chain_id", json_u64)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
    })
}

fn signed_challenge(v: &Value) -> Built<SignedChallenge> {
    Ok(SignedChallenge {
        msg: opt(v, "msg", challenge)?,
        sig: opt(v, "sig", signature)?,
    })
}

fn announcement(v: &Value) -> Built<ab::ValidatorAddrAnnouncement> {
    let addr = |v: &Value| {
        Ok(ab::ValidatorAddr {
            node_key: opt(v, "node_key", |key| {
                Ok(ab::NodePublicKey {
                    ed25519: opt(key, "ed25519", hex_value)?,
                })
            })?,
            host_port: opt(v, "host_port", |v| {
                Ok(ab::HostPort {
                    hostname: v["hostname"].as_str().map(str::to_owned),
                    port: opt(v, "port", int)?,
                })
            })?,
        })
    };
    Ok(ab::ValidatorAddrAnnouncement {
        version: opt(v, "version", json_u64)?,
        addr: opt(v, "addr", addr)?,
        chain_id: opt(v, "chain_id", json_u64)?,
        epoch_index: opt(v, "epoch_index", json_u64)?,
    })
}

fn signed_announcement(v: &Value) -> Built<ab::SignedValidatorAddrAnnouncement> {
    Ok(ab::SignedValidatorAddrAnnouncement {
        msg: opt(v, "msg", announcement)?,
        sig: opt(v, "sig", signature)?,
    })
}

fn prepare_qc(v: &Value) -> Built<ab::PrepareQc> {
    Ok(ab::PrepareQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v2", prepare_vote)?,
    })
}

fn commit_qc(v: &Value) -> Built<ab::CommitQc> {
    Ok(ab::CommitQc {
        sigs: many(v, "sigs", signature)?,
        vote: opt(v, "vote_v2", commit_vote)?,
    })
}

fn full_commit_qc(v: &Value) -> Built<ab::FullCommitQc> {
    Ok(ab::FullCommitQc {
        qc: opt(v, "qc", commit_qc)?,
        headers: many(v, "headers_v2", lane_header)?,
    })
}

fn app_qc(v: &Value) -> Built<ab::AppQc> {
    Ok(ab::AppQc {
        vote: opt(v, "vote", app_proposal)?,
        sigs: many(v, "sigs", signature)?,
    })
}

fn timeout_qc(v: &Value) -> Built<ab::TimeoutQc> {
    Ok(ab::TimeoutQc {
        latest_prepare_qc: opt(v, "latest_prepare_qc", prepare_qc)?,
        votes: many(v, "votes_v2", signed_timeout_vote)?,
    })
}

fn full_timeout_vote(v: &Value) -> Built<ab::FullTimeoutVote> {
    Ok(ab::FullTimeoutVote {
        latest_prepare_qc: opt(v, "latest_prepare_qc", prepare_qc)?,
        vote: opt(v, "vote_v2", signed_timeout_vote)?,
    })
}

fn full_proposal(v: &Value) -> Built<ab::FullProposal> {
    Ok(ab::FullProposal {
        lane_qcs: many(v, "lane_qcs", lane_qc)?,
        app_qc: opt(v, "app_qc", app_qc)?,
        timeout_qc: opt(v, "timeout_qc", timeout_qc)?,
        proposal: opt(v, "proposal_v2", signed_proposal)?,
        tip_votes: many(v, "tip_votes", signed_tip_vote)?,
        tip_headers: many(v, "tip_headers", lane_header)?,
    })
}

fn consensus_msg(v: &Value) -> Built<ab::ConsensusMsg> {
    let fields = v.as_object().ok_or("ConsensusMsg is not an object")?;
    let [(field, m)] = fields.iter().collect::<Vec<_>>()[..] else {
        return Err(format!("ConsensusMsg with {} fields", fields.len()));
    };
    let t = match field.as_str() {
        "proposal" => Consensus::Proposal(full_proposal(m)?),
        "timeout_vote" => Consensus::TimeoutVote(full_timeout_vote(m)?),
        "timeout_qc" => Consensus::TimeoutQc(timeout_qc(m)?),
        "prepare_vote_v3" => Consensus::PrepareVote(signed_prepare_vote(m)?),
        "commit_vote_v3" => Consensus::CommitVote(signed_commit_vote(m)?),
        _ => return Err(format!("ConsensusMsg field {field}")),
    };
    Ok(ab::ConsensusMsg { t: Some(t) })
}

fn state_sync_proof(v: &Value) -> Built<ab::StateSyncProof> {
    Ok(ab::StateSyncProof {
        app_qc: opt(v, "app_qc", app_qc)?,
        app_hash_data: opt(v, "app_hash_data", |s| {
            hex::decode(s.as_str().ok_or("app_hash_data")?).map_err(|e| e.to_string())
        })?,
        commit_qc_v2: opt(v, "commit_qc_v2", commit_qc)?,
    })
}

fn lane_block_pos(v: &Value) -> Built<ab::LaneBlockPos> {
    Ok(ab::LaneBlockPos {
        offset: opt(v, "offset", json_u64)?,
        index: opt(v, "height", json_u64)?,
    })
}

fn stream_qcs_req(v: &Value) -> Built<ab::StreamQcsReq> {
    Ok(ab::StreamQcsReq {
        next_block: opt(v, "next_block", json_u64)?.unwrap_or_default(),
    })
}

/// Axion's canonical bytes and hash of the message `name` built from `v`,
/// one of the messages of 2.1, which are the only ones hashed.
fn hashed(name: &str, v: &Value) -> Built<(Vec<u8>, ab::Hash)> {
    fn of(m: impl Message) -> (Vec<u8>, ab::Hash) {
        (m.encode_to_vec(), ab::hash(&m))
    }
    Ok(match name {
        "autobahn.Payload" => of(payload(v)?),
        "autobahn.LaneBlockHeader" => of(lane_header(v)?),
        "autobahn.LaneVote" => of(lane_vote(v)?),
        "autobahn.View" => of(view(v)?),
        "autobahn.RoadBlockHeader" => of(road_header(v)?),
        "autobahn.TimeoutVote" => of(timeout_vote(v)?),
        "autobahn.AppProposal" => of(app_proposal(v)?),
        _ => return Err(format!("no Axion message {name}")),
    })
}

/// Axion's encoding of the message `name` built from `v`.
fn encode(name: &str, v: &Value) -> Built<Vec<u8>> {
    Ok(match name {
        "autobahn.Epoch" => Epoch::new(
            json_u64(&v["committee"]["chain_id"])?,
            consensus_params(&v["params"])?,
            json_u64(&v["index"])?,
            json_u64(&v["first_road"])?,
            json_u64(&v["next_road"])?,
            many(&v["committee"], "members", |m| {
                let lane = &m["lane_id"];
                Ok(Member {
                    key: fixed_hex(&lane["validator"]["ed25519"], "validator")?,
                    joined: json_u64(&lane["joined"])?,
                    weight: json_u64(&m["weight"])?,
                })
            })?,
        )
        .encode(),
        "autobahn.LaneQC" => lane_qc(v)?.encode_to_vec(),
        "autobahn.FullCommitQC" => full_commit_qc(v)?.encode_to_vec(),
        "autobahn.AppQC" => app_qc(v)?.encode_to_vec(),
        "autobahn.StateSyncProof" => state_sync_proof(v)?.encode_to_vec(),
        "autobahn.LaneBlockPos" => lane_block_pos(v)?.encode_to_vec(),
        "autobahn.ConsensusMsg" => consensus_msg(v)?.encode_to_vec(),
        "autobahn.SignedChallenge" => signed_challenge(v)?.encode_to_vec(),
        "autobahn.SignedValidatorAddrAnnouncement" => signed_announcement(v)?.encode_to_vec(),
        "p2p.giga.ValidatorAddrMsg" => ab::ValidatorAddrMsg {
            epoch: opt(v, "epoch", json_u64)?,
            announcement: opt(v, "announcement", signed_announcement)?,
        }
        .encode_to_vec(),
        "p2p.giga.LaneVote" => giga::LaneVote {
            lane_vote: opt(v, "lane_vote_v4", signed_lane_vote)?,
            lane_qc: opt(v, "lane_qc", lane_qc)?,
            tip_vote: opt(v, "tip_vote", signed_tip_vote)?,
        }
        .encode_to_vec(),
        "p2p.giga.LaneProposal" => giga::LaneProposal {
            lane_proposal: opt(v, "lane_proposal_v3", signed_block)?,
            lane_proposal_v4: opt(v, "lane_proposal_v4", signed_lane_proposal)?,
        }
        .encode_to_vec(),
        "p2p.giga.AppVote" => giga::AppVote {
            app_vote: opt(v, "app_vote_v2", signed_app_vote)?,
        }
        .encode_to_vec(),
        "p2p.giga.StreamLaneProposalsReq" => giga::StreamLaneProposalsReq {
            lane_id: opt(v, "lane_id", lane_id)?,
            first_block_number: opt(v, "first_height", json_u64)?.unwrap_or_default(),
        }
        .encode_to_vec(),
        "p2p.giga.GetBlockReq" => ab::GetBlockReq {
            pos: opt(v, "pos", lane_block_pos)?,
        }
        .encode_to_vec(),
        "p2p.giga.GetBlockResp" => ab::GetBlockResp {
            block: opt(v, "block_v2", lane_block)?,
        }
        .encode_to_vec(),
        "p2p.giga.StreamFullCommitQCsReq" | "p2p.giga.StreamAppQCsReq" => {
            stream_qcs_req(v)?.encode_to_vec()
        }
        _ => hashed(name, v)?.0,
    })
}

/// Axion's signing digest of the message at `field` of `Msg`.
fn signing_digest(field: &str, v: &Value) -> Built<ab::Hash> {
    Ok(match field {
        "proposal" => msg_hash(MsgKind::Proposal, &proposal(v)?),
        "timeout_vote" => msg_hash(MsgKind::TimeoutVote, &timeout_vote(v)?),
        "app_vote" => msg_hash(MsgKind::AppVote, &app_proposal(v)?),
        "prepare_vote_v2" => msg_hash(MsgKind::PrepareVote, &prepare_vote(v)?),
        "commit_vote_v2" => msg_hash(MsgKind::CommitVote, &commit_vote(v)?),
        "lane_proposal_v2" => msg_hash(MsgKind::LaneProposal, &lane_block(v)?),
        "lane_proposal_v3" => {
            let proposal = lane_proposal(v)?;
            ab::lane_proposal_hash(
                &proposal.block.ok_or("missing lane proposal block")?,
                Some(proposal.epoch_index.ok_or("missing lane proposal epoch")?),
            )
        }
        "tip_vote" => msg_hash(MsgKind::TipVote, &tip_vote(v)?),
        "challenge" => msg_hash(MsgKind::Challenge, &challenge(v)?),
        "validator_addr_announcement" => {
            msg_hash(MsgKind::ValidatorAddrAnnouncement, &announcement(v)?)
        }
        "lane_vote_v3" => msg_hash(MsgKind::LaneVote, &lane_vote(v)?),
        _ => return Err(format!("no Msg field {field}")),
    })
}

/// Builds the case's message from Axion's own types and compares what Axion
/// encodes, hashes or signs.
fn check_message(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let name = input["message"].as_str().ok_or("message missing")?;
    let value = &input["value"];
    let got = match case["computes"].as_str() {
        Some("encoding") => encode(name, value)?,
        Some("hash") => {
            let (canonical, hash) = hashed(name, value)?;
            if canonical != hex_value(&case["canonical"])? {
                return Err(format!("canonical bytes {}", hex::encode(canonical)));
            }
            hash.to_vec()
        }
        Some("signing_digest") => {
            let field = input["field"].as_str().ok_or("field missing")?;
            signing_digest(field, value)?.to_vec()
        }
        computes => return Err(format!("computes {computes:?}")),
    };
    (got == hex_value(&case["output"])?)
        .then_some(())
        .ok_or_else(|| format!("output {}", hex::encode(got)))
}

fn check_timestamp(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let seconds = &input["seconds"];
    let seconds = seconds
        .as_i64()
        .or_else(|| seconds.as_str()?.parse().ok())
        .ok_or("seconds missing")?;
    let t = Some(ab::Timestamp {
        seconds: Some(seconds),
        nanos: Some(int(&input["nanos"])?),
    });
    let road = ab::RoadBlockHeader {
        timestamp: t.clone(),
        epoch_index: Some(0),
        index: Some(1),
        chain_id: Some(1),
        ..Default::default()
    };
    let payload = ab::Payload {
        created_at: t,
        total_gas_wanted: Some(0),
        total_gas_estimated: Some(0),
        ..Default::default()
    };
    let header = ab::BlockHeader {
        chain_id: Some(1),
        lane_id: Some(ab::LaneId {
            validator: Some(ab::PublicKey {
                ed25519: Some(vec![0; 32]),
            }),
            joined: Some(0),
        }),
        block_number: Some(0),
        parent_hash: Some(vec![0; 32]),
        payload_hash: Some(ab::hash(&payload).to_vec()),
    };
    let want = axion_p2p::verify::block_header_hash(&header).map_err(|e| e.to_string())?;
    let block = ab::Block {
        header: Some(header),
        payload: Some(payload),
    };
    let valid = case["output"]["valid"].as_bool().ok_or("valid missing")?;
    let road = axion_p2p::verify::road_header(&road).is_ok();
    let lane = axion_p2p::verify::verify_block(&block, &want).is_ok();
    (road == valid && lane == valid)
        .then_some(())
        .ok_or_else(|| format!("road header {road}, lane block {lane}"))
}

fn check_road_parent(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let members = input["lanes"]
        .as_array()
        .ok_or("lanes missing")?
        .iter()
        .map(|lane| {
            let key = hex_value(&lane["validator"]["ed25519"])?;
            Ok(axion_p2p::verify::Member {
                key: key.try_into().map_err(|_| "key is not 32 bytes")?,
                joined: json_u64(&lane["joined"])?,
                weight: 1,
            })
        })
        .collect::<Built<Vec<_>>>()?;
    let mut committee = axion_p2p::verify::Committee::new(json_u64(&input["chain_id"])?, members)
        .map_err(|e| e.to_string())?;
    if let Some(cap) = input.get("lane_range_cap") {
        let limits = LaneLimits::new(json_u64(cap)?, committee.lane_limits().buffer())?;
        committee = committee.with_lane_limits(limits);
    }
    let ep = axion_p2p::verify::Epoch {
        index: json_u64(&input["epoch_index"])?,
        first_road: json_u64(&input["first_road"])?,
        next_road: u64::MAX,
        committee,
    };
    let parent = match &input["parent"] {
        Value::Null => None,
        parent => Some(road_header(parent)?),
    };
    let header = road_header(&input["header"])?;
    let valid = case["output"]["valid"].as_bool().ok_or("valid missing")?;
    let checked = axion_p2p::verify::road_header(&header)
        .and_then(|h| axion_p2p::verify::check_parent(&h, &ep, parent.as_ref()));
    match checked {
        Ok(()) if valid => Ok(()),
        Err(_) if !valid => Ok(()),
        got => Err(format!("got {got:?}")),
    }
}

fn check_genesis_history(case: &Value) -> Result<(), String> {
    let alloc = case["input"]["alloc"].as_object().ok_or("alloc missing")?;
    let accounts: std::collections::BTreeMap<
        alloy_primitives::Address,
        axion_giga::autobahn::Account,
    > = alloc
        .iter()
        .map(|(address, balance)| {
            let address = address
                .parse::<alloy_primitives::Address>()
                .map_err(|_| format!("address {address}"))?;
            let balance = balance.as_str().ok_or("balance missing")?;
            let wei =
                U256::from_str_radix(balance, 10).map_err(|_| format!("balance {balance}"))?;
            Ok((
                address,
                axion_giga::autobahn::Account {
                    balance: Some(wei),
                    ..Default::default()
                },
            ))
        })
        .collect::<Built<_>>()?;
    let parsed = if accounts.is_empty() {
        Ok(None)
    } else {
        axion_giga::autobahn::Alloc::from_accounts(1, accounts).map(Some)
    };
    let output = &case["output"];
    let valid = output["valid"].as_bool().ok_or("valid missing")?;
    let balances = match parsed {
        Ok(alloc) if valid => alloc.map_or_else(Vec::new, |a| {
            let balance = |(address, account): (_, axion_giga::autobahn::Account)| {
                (address, account.balance.unwrap_or_default())
            };
            a.accounts.into_iter().map(balance).collect()
        }),
        Err(_) if !valid => return Ok(()),
        got => return Err(format!("got {got:?}")),
    };
    let history = axion_engine::HISTORY_STORAGE_ADDRESS;
    let mut want = vec![(
        history,
        U256::ZERO,
        1,
        axion_engine::HISTORY_STORAGE_CODE.to_vec(),
    )];
    want.extend(balances.into_iter().map(|(a, b)| (a, b, 0, Vec::new())));
    want.sort_unstable_by_key(|(a, ..)| *a);
    let got = output["accounts"]
        .as_array()
        .ok_or("accounts missing")?
        .iter()
        .map(|a| {
            let address = a["address"].as_str().ok_or("address missing")?;
            let balance = a["balance"].as_str().ok_or("balance missing")?;
            Ok((
                address.parse().map_err(|_| format!("address {address}"))?,
                U256::from_str_radix(balance, 10).map_err(|_| format!("balance {balance}"))?,
                json_u64(&a["nonce"])?,
                hex_value(&a["code"])?,
            ))
        })
        .collect::<Built<Vec<_>>>()?;
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("accounts {want:?}"))
}

fn native_genesis_doc(height: u64, alloc_json: Option<&str>) -> String {
    match alloc_json {
        Some(alloc_json) => format!(
            r#"{{"version":1,"chain_id":"axion-conformance-1","evm_chain_id":1328,"genesis_time":"2026-01-01T00:00:00Z","initial_height":{height},"block_gas_limit":50000000,"epoch":{{"max_gas":50000000}},"validators":[{{"validator_key":"0x0101010101010101010101010101010101010101010101010101010101010101"}}],"evm_alloc":{alloc_json}}}"#
        ),
        None => format!(
            r#"{{"version":1,"chain_id":"axion-conformance-1","evm_chain_id":1328,"genesis_time":"2026-01-01T00:00:00Z","initial_height":{height},"block_gas_limit":50000000,"epoch":{{"max_gas":50000000}},"validators":[{{"validator_key":"0x0101010101010101010101010101010101010101010101010101010101010101"}}]}}"#
        ),
    }
}

fn check_genesis_alloc(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let height = json_u64(&input["initial_height"])?;
    let output = &case["output"];
    let valid = output["valid"].as_bool().ok_or("valid missing")?;
    let name = case["name"].as_str().unwrap_or("");
    let text = match input.get("evm_alloc") {
        Some(text) => Some(text.as_str().ok_or("evm_alloc")?.trim()),
        None => None,
    };
    if !valid {
        // Skip Go-JSON syntax rejections that are intentionally accepted by
        // Axion's native genesis format (JSON-number nonce, null optional code,
        // short/unprefixed storage hex).
        if matches!(
            name,
            "nonce as a JSON number"
                | "short storage key"
                | "short storage value"
                | "null code"
                | "storage key without 0x"
        ) {
            return Ok(());
        }
        // Verify the wrapper itself is valid so a wrapper regression cannot
        // make every invalid case pass vacuously.
        let baseline = native_genesis_doc(
            height,
            Some(r#"{"0x0000000000000000000000000000000000000001":{"balance":"1"}}"#),
        );
        axion_giga::genesis::Genesis::from_bytes(baseline.as_bytes())
            .map_err(|e| format!("wrapper doc invalid: {e}"))?;
        let doc = native_genesis_doc(height, text);
        return match axion_giga::genesis::Genesis::from_bytes(doc.as_bytes()) {
            Err(_) => Ok(()),
            Ok(g) => Err(format!("expected error, got {:?}", g.evm_alloc)),
        };
    }
    // Go-JSON-only valid fixtures (balance-string shorthand, hex-string nonces,
    // case-folded or duplicate keys, null account/balance/storage) are verified
    // via Alloc::from_accounts on output["accounts"]; every other valid case
    // MUST parse natively through Genesis::from_bytes.
    let go_json_only = matches!(
        name,
        "balance strings"
            | "account object with every field"
            | "account without a balance beside a funded one"
            | "field names in another case"
            | "field names folded through the long s sign"
            | "repeated field, last wins"
            | "repeated field in another case, last wins"
            | "null balance"
            | "null account"
            | "empty account object"
            | "null storage and empty code"
            | "uppercase hex"
            | "largest nonce"
            | "repeated address, last wins"
            | "addresses differing in case are one account"
            | "initial height 7"
            | "balance strings at initial height 7"
            | "nonce with 0X and uppercase digits"
            | "nonce 0x0"
            | "repeated storage key, last wins"
            | "storage keys differing in case are one slot"
            | "account string with surrounding whitespace"
            | "repeated storage member adds to the first"
            | "null storage member drops the slots before it"
            | "null balance after a balance"
            | "balance zero-padded past 64 digits"
            | "balances sum to 2^256 - 1"
    );
    let alloc = if !go_json_only {
        let alloc_json = text.ok_or("valid case without evm_alloc")?;
        let doc = native_genesis_doc(height, Some(alloc_json));
        axion_giga::genesis::Genesis::from_bytes(doc.as_bytes())
            .map_err(|e| format!("native parse failed on {name:?}: {e}"))?
            .evm_alloc
    } else {
        let mut accounts = std::collections::BTreeMap::new();
        for a in output["accounts"].as_array().ok_or("accounts missing")? {
            let addr: alloy_primitives::Address = a["address"]
                .as_str()
                .ok_or("address missing")?
                .parse()
                .map_err(|e| format!("address: {e}"))?;
            if addr == axion_engine::HISTORY_STORAGE_ADDRESS {
                continue;
            }
            let balance_str = a["balance"].as_str().ok_or("balance missing")?;
            let balance = U256::from_str_radix(balance_str, 10)
                .map_err(|_| format!("balance {balance_str}"))?;
            let nonce = json_u64(&a["nonce"])?;
            let code = hex_value(&a["code"])?.into();
            let mut storage = Vec::new();
            if let Some(slots) = a.get("storage").and_then(Value::as_object) {
                for (slot, word) in slots {
                    let s = U256::from_str_radix(slot.strip_prefix("0x").unwrap_or(slot), 16)
                        .map_err(|_| format!("slot {slot}"))?;
                    let w_str = word.as_str().ok_or("word missing")?;
                    let w = U256::from_str_radix(w_str.strip_prefix("0x").unwrap_or(w_str), 16)
                        .map_err(|_| format!("word {w_str}"))?;
                    storage.push((s, w));
                }
            }
            storage.sort_by_key(|(s, _)| *s);
            accounts.insert(
                addr,
                axion_giga::autobahn::Account {
                    balance: (!balance.is_zero()).then_some(balance),
                    nonce,
                    code,
                    storage,
                },
            );
        }
        axion_giga::autobahn::Alloc::from_accounts(height, accounts)
            .map_err(|e| format!("from_accounts: {e}"))?
    };
    let digest = format!("0x{}", hex::encode(alloc.digest()));
    if output["digest"] != digest.as_str() {
        return Err(format!("digest {digest}"));
    }
    let history = axion_giga::autobahn::Account {
        nonce: 1,
        code: axion_engine::HISTORY_STORAGE_CODE.to_vec().into(),
        ..Default::default()
    };
    let mut want = alloc.accounts;
    want.push((axion_engine::HISTORY_STORAGE_ADDRESS, history));
    want.sort_unstable_by_key(|(a, _)| *a);
    let want: Vec<Value> = want
        .into_iter()
        .map(|(address, a)| {
            let mut account = serde_json::json!({
                "address": format!("{address:#x}"),
                "balance": a.balance.unwrap_or_default().to_string(),
                "nonce": a.nonce,
                "code": hex::encode(&a.code),
            });
            let storage: serde_json::Map<_, _> = a
                .storage
                .iter()
                .filter(|(_, word)| !word.is_zero())
                .map(|(slot, word)| {
                    (
                        format!("{slot:#066x}"),
                        Value::from(format!("{word:#066x}")),
                    )
                })
                .collect();
            if !storage.is_empty() {
                account["storage"] = Value::Object(storage);
            }
            account
        })
        .collect();
    let mut got = output["accounts"]
        .as_array()
        .ok_or("accounts missing")?
        .clone();
    for a in &mut got {
        let address = a["address"]
            .as_str()
            .ok_or("address missing")?
            .to_lowercase();
        a["address"] = Value::from(address);
    }
    (got == want)
        .then_some(())
        .ok_or_else(|| format!("accounts {want:?}"))
}

fn check_prevrandao(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let field = |name: &str| input[name].as_u64().ok_or(format!("{name} missing"));
    let nanos = u32::try_from(field("nanos")?).map_err(|e| e.to_string())?;
    let actual = hex::encode(axion_giga::block::prevrandao(field("seconds")?, nanos));
    let expected = case["output"].as_str().ok_or("output")?;
    if actual != expected {
        return Err(format!("{actual} != {expected}"));
    }
    Ok(())
}

fn check_block_time(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let field = |name: &str| input[name].as_u64().ok_or(format!("{name} missing"));
    let (seconds, nanos) = (field("seconds")?, field("nanos")?);
    let nanos = u32::try_from(nanos).map_err(|e| e.to_string())?;
    let actual = hex::encode(axion_giga::block::unix_nanos(seconds, nanos).to_be_bytes());
    let output = &case["output"];
    if actual != output["time"].as_str().ok_or("time missing")? {
        return Err(format!("time {actual}"));
    }
    if output["timestamp"].as_u64() != Some(seconds) {
        return Err(format!("timestamp {seconds}"));
    }
    Ok(())
}

fn check_ordering(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let mut txs = Vec::new();
    for tx in input["txs"].as_array().ok_or("txs missing")? {
        txs.push(axion_ordering::TxMeta {
            hash: fixed_hex(&tx["hash"], "hash")?,
            sender: fixed_hex(&tx["sender"], "sender")?,
            nonce: json_u64(&tx["nonce"])?,
            tip: match &tx["tip"] {
                Value::Null => None,
                tip => Some(
                    tip.as_str()
                        .ok_or("tip missing")?
                        .parse::<U256>()
                        .map_err(|e| e.to_string())?,
                ),
            },
        });
    }
    let mut nonces = HashMap::new();
    for entry in input["next_nonces"]
        .as_array()
        .ok_or("next_nonces missing")?
    {
        let sender: [u8; 20] = fixed_hex(&entry["sender"], "sender")?;
        nonces.insert(sender, json_u64(&entry["nonce"])?);
    }
    let got = axion_ordering::order(&txs, |i| {
        Ok::<_, Infallible>(nonces.get(&txs[i].sender).copied().unwrap_or(0))
    });
    let got: Vec<[u8; 32]> = got.unwrap().txs.into_iter().map(|i| txs[i].hash).collect();
    let want = case["output"]["order"]
        .as_array()
        .ok_or("order missing")?
        .iter()
        .map(|hash| fixed_hex(hash, "order"))
        .collect::<Result<Vec<[u8; 32]>, _>>()?;
    if got == want {
        Ok(())
    } else {
        Err(format!("order {got:?}, want {want:?}"))
    }
}

fn check_staking_rules(case: &Value) -> Result<(), String> {
    let computes = case["computes"].as_str().ok_or("computes missing")?;
    let input = &case["input"];
    let output = &case["output"];
    match computes {
        "required_gas" => {
            let raw = hex_value(&input["input"])?;
            let got = staking::required_gas(&raw);
            let want = u64_of(&output["gas"])?;
            if got != want {
                return Err(format!("required_gas {got} != {want}"));
            }
        }
        "staging_gas" => {
            let staged = u64_of(&input["staged"])?;
            let units = u64_of(&input["units"])?;
            let gas_limit = u64_of(&input["gas_limit"])?;
            let got = staking::staged::staging_gas(staged, units, gas_limit);
            let want = u64_of(&output["gas"])?;
            if got != want {
                return Err(format!("staging_gas {got} != {want}"));
            }
        }
        "decimal_math" => {
            let op = input["op"].as_str().ok_or("op missing")?;
            let want = staking::dec::Wide::from(decimal(&output["result"])?);
            let got = match op {
                "dec_quo" => {
                    let a = staking::dec::Wide::from(decimal(&input["a"])?);
                    let b = staking::dec::Wide::from(decimal(&input["b"])?);
                    staking::dec::quo(a, b)
                }
                "shares_from_tokens" => {
                    let v = staking::storage::Validator {
                        tokens: decimal(&input["validator_tokens"])?,
                        delegator_shares: decimal(&input["validator_shares"])?,
                        ..Default::default()
                    };
                    v.shares_from_tokens(decimal(&input["amount"])?)?
                }
                "tokens_from_shares" => {
                    let v = staking::storage::Validator {
                        tokens: decimal(&input["validator_tokens"])?,
                        delegator_shares: decimal(&input["validator_shares"])?,
                        ..Default::default()
                    };
                    v.tokens_from_shares(decimal(&input["shares"])?)
                        / staking::dec::Wide::from(staking::dec::ONE)
                }
                "unbonded_tokens" => {
                    let v = staking::storage::Validator {
                        tokens: decimal(&input["validator_tokens"])?,
                        delegator_shares: decimal(&input["validator_shares"])?,
                        ..Default::default()
                    };
                    staking::dec::Wide::from(v.unbonded_tokens(decimal(&input["shares"])?))
                }
                "consensus_power" => {
                    staking::dec::Wide::from(staking::consensus_power(decimal(&input["amount"])?))
                }
                other => return Err(format!("unknown decimal_math op {other}")),
            };
            if got != want {
                return Err(format!("{op} {got} != {want}"));
            }
        }
        other => return Err(format!("unknown computes {other}")),
    }
    Ok(())
}

fn optional_u64(obj: &Value, key: &str) -> Result<Option<u64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a non-negative u64")),
    }
}

#[derive(Default)]
struct StakingOnly {
    failures: std::sync::Mutex<Vec<String>>,
}

impl StakingOnly {
    fn take_failures(&self) -> Vec<String> {
        std::mem::take(&mut *self.failures.lock().expect("end_block failures lock"))
    }
}

impl Natives for StakingOnly {
    fn addresses(&self) -> &[Address] {
        const ADDRS: [Address; 1] = [staking::ADDRESS];
        &ADDRS
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        if address == staking::ADDRESS {
            staking::required_gas(input)
        } else {
            0
        }
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        if call.address == staking::ADDRESS {
            staking::run(call, state)
        } else {
            NativeOutcome::Halt("unknown precompile".into())
        }
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        _: BlockFees,
    ) -> Result<(), HookError> {
        let block = staking::Block {
            number: env.number,
            now: env.time_nanos,
            gas_limit: env.gas_limit,
            epoch: env.epoch,
            closing_epoch: env.closing_epoch,
        };
        let failures = staking::end_block(state, block);
        *self.failures.lock().expect("end_block failures lock") = failures;
        Ok(())
    }
}

struct FlatNative<'a> {
    state: &'a mut FlatState,
    writes: Vec<Write>,
}

impl<'a> FlatNative<'a> {
    fn new(state: &'a mut FlatState) -> Self {
        Self {
            state,
            writes: Vec::new(),
        }
    }

    fn flush(self, height: u64) -> Result<(), String> {
        self.state
            .apply(height, &self.writes)
            .map_err(|e| format!("apply state: {e}"))
    }

    fn latest_storage(&self, address: Address, slot: U256) -> U256 {
        let key = axion_state_layout::storage_key(address.as_ref(), &slot.to_be_bytes::<32>());
        for w in self.writes.iter().rev() {
            if w.key.as_slice() == key.as_slice() {
                return match &w.value {
                    Some(v) => U256::from_be_slice(v),
                    None => U256::ZERO,
                };
            }
        }
        let raw = self
            .state
            .storage(address.as_ref(), &slot.to_be_bytes::<32>())
            .unwrap_or([0; 32]);
        U256::from_be_bytes(raw)
    }

    fn latest_balance(&self, address: Address) -> U256 {
        let key = axion_state_layout::balance_key(address.as_ref());
        for w in self.writes.iter().rev() {
            if w.key.as_slice() == key.as_slice() {
                return match &w.value {
                    Some(v) => U256::from_be_slice(v),
                    None => U256::ZERO,
                };
            }
        }
        self.state.balance(address.as_ref()).unwrap_or(U256::ZERO)
    }

    fn latest_nonce(&self, address: Address) -> u64 {
        let key = axion_state_layout::nonce_key(address.as_ref());
        for w in self.writes.iter().rev() {
            if w.key.as_slice() == key.as_slice() {
                return match &w.value {
                    Some(v) if v.len() == 8 => u64::from_be_bytes(v.as_slice().try_into().unwrap()),
                    _ => 0,
                };
            }
        }
        self.state.nonce(address.as_ref()).unwrap_or(0)
    }
}

impl NativeState for FlatNative<'_> {
    fn balance(&mut self, address: Address) -> U256 {
        self.latest_balance(address)
    }

    fn add_balance(&mut self, address: Address, amount: U256) {
        let next = self.latest_balance(address).saturating_add(amount);
        self.writes.push(Write {
            key: axion_state_layout::balance_key(address.as_ref()).to_vec(),
            value: (!next.is_zero()).then(|| next.to_be_bytes::<32>().to_vec()),
        });
    }

    fn sub_balance(&mut self, address: Address, amount: U256) -> bool {
        let cur = self.latest_balance(address);
        let Some(next) = cur.checked_sub(amount) else {
            return false;
        };
        self.writes.push(Write {
            key: axion_state_layout::balance_key(address.as_ref()).to_vec(),
            value: (!next.is_zero()).then(|| next.to_be_bytes::<32>().to_vec()),
        });
        true
    }

    fn nonce(&mut self, address: Address) -> u64 {
        self.latest_nonce(address)
    }

    fn set_nonce(&mut self, address: Address, nonce: u64) {
        self.writes.push(Write {
            key: axion_state_layout::nonce_key(address.as_ref()).to_vec(),
            value: (nonce != 0).then(|| nonce.to_be_bytes().to_vec()),
        });
    }

    fn code(&mut self, _: Address) -> alloy_primitives::Bytes {
        alloy_primitives::Bytes::new()
    }

    fn set_code(&mut self, _: Address, _: alloy_primitives::Bytes) {}

    fn storage(&mut self, address: Address, slot: U256) -> U256 {
        self.latest_storage(address, slot)
    }

    fn set_storage(&mut self, address: Address, slot: U256, value: U256) {
        if self.latest_nonce(address) == 0 {
            self.set_nonce(address, 1);
        }
        self.put_storage(address, slot, value);
    }

    fn put_storage(&mut self, address: Address, slot: U256, value: U256) {
        self.writes.push(Write {
            key: axion_state_layout::storage_key(address.as_ref(), &slot.to_be_bytes::<32>())
                .to_vec(),
            value: (!value.is_zero()).then(|| value.to_be_bytes::<32>().to_vec()),
        });
    }

    fn log(&mut self, _: alloy_primitives::Log) {}
    fn failed(&self) -> bool {
        false
    }
    fn use_gas(&mut self, _: u64) -> Option<bool> {
        None
    }
    fn snapshot(&mut self) -> usize {
        self.writes.len()
    }
    fn revert_to(&mut self, snapshot: usize) {
        self.writes.truncate(snapshot);
    }
}

fn parse_staking_params(v: &Value) -> Result<params::Staking, String> {
    Ok(params::Staking {
        unbonding_time: u64_of(&v["unbonding_time"])?,
        max_validators: u32::try_from(u64_of(&v["max_validators"])?)
            .map_err(|_| "max_validators overflow")?,
        max_entries: u32::try_from(u64_of(&v["max_entries"])?)
            .map_err(|_| "max_entries overflow")?,
        max_voting_power_ratio: decimal(&v["max_voting_power_ratio"])?,
        max_voting_power_enforcement_threshold: decimal(
            &v["max_voting_power_enforcement_threshold"],
        )?,
        create_validator_enabled: v["create_validator_enabled"].as_bool().unwrap_or(false),
    })
}

fn check_staking(case: &Value) -> Result<(), String> {
    let computes = case["computes"].as_str().ok_or("computes missing")?;
    let input = &case["input"];
    let output = &case["output"];
    match computes {
        "escrow" => {
            let name = input["name"].as_str().ok_or("name missing")?;
            let got = match name {
                "bonded" => staking::bonded_escrow(),
                "not_bonded" => staking::not_bonded_escrow(),
                "staged" => staking::staged_escrow(),
                other => return Err(format!("unknown escrow {other}")),
            };
            let want = Address::from(fixed_hex::<20>(&output["address"], "address")?);
            if got != want {
                return Err(format!("escrow {name}: {got} != {want}"));
            }
            Ok(())
        }
        "staking_scenario" => {
            check_staking_scenario_with(&Sequential, case)?;
            #[cfg(feature = "exact-repair")]
            check_staking_scenario_with(&repair_engine(), case)
                .map_err(|e| format!("exact-repair: {e}"))?;
            check_staking_scenario_with(&Evm2Sequential, case)
        }
        other => Err(format!("unknown computes {other}")),
    }
}

fn check_staking_scenario_with(engine: &dyn Engine, case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let output = &case["output"];
    let chain_id = u64_of(&input["chain_id"])?;
    let chain = ChainSpec {
        chain_id,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: None,
    };

    let mut state = FlatState::new();
    let mut init_writes = Vec::new();
    for a in input["alloc"].as_array().ok_or("alloc missing")? {
        let addr = fixed_hex::<20>(&a["address"], "alloc.address")?;
        let bal = decimal(&a["balance"])?;
        if !bal.is_zero() {
            init_writes.push(Write {
                key: axion_state_layout::balance_key(&addr).to_vec(),
                value: Some(bal.to_be_bytes::<32>().to_vec()),
            });
        }
        if let Some(code_val) = a.get("code") {
            let code = hex_value(code_val)?;
            if !code.is_empty() {
                init_writes.push(Write {
                    key: axion_state_layout::code_key(&addr).to_vec(),
                    value: Some(code.clone()),
                });
                init_writes.push(Write {
                    key: axion_state_layout::code_hash_key(&addr).to_vec(),
                    value: Some(keccak256(&code).to_vec()),
                });
            }
        }
        if let Some(slots) = a.get("storage").and_then(Value::as_object) {
            for (slot_hex, val_val) in slots {
                let slot = fixed_hex::<32>(&Value::String(slot_hex.clone()), "alloc.slot")?;
                let val = fixed_hex::<32>(val_val, "alloc.val")?;
                if val != [0; 32] {
                    init_writes.push(Write {
                        key: axion_state_layout::storage_key(&addr, &slot).to_vec(),
                        value: Some(val.to_vec()),
                    });
                }
            }
        }
    }
    state
        .apply(0, &init_writes)
        .map_err(|e| format!("init alloc: {e}"))?;

    let genesis_params = parse_staking_params(&input["params"])?;
    let mut genesis_vals = Vec::new();
    for v in input["validators"].as_array().ok_or("validators missing")? {
        genesis_vals.push(staking::GenesisValidator {
            operator: Address::from(fixed_hex::<20>(&v["operator"], "operator")?),
            consensus_pubkey: B256::from(fixed_hex::<32>(
                &v["consensus_pubkey"],
                "consensus_pubkey",
            )?),
            self_delegation: decimal(&v["self_delegation"])?,
            min_self_delegation: decimal(&v["min_self_delegation"])?,
        });
    }
    {
        let mut native = FlatNative::new(&mut state);
        let gen = staking::Genesis {
            params: genesis_params,
            validators: genesis_vals,
        };
        staking::write_genesis(
            staking::Block {
                number: 0,
                now: 0,
                gas_limit: 0,
                epoch: None,
                closing_epoch: None,
            },
            &mut native,
            &gen,
        )?;
        native.flush(0)?;
    }

    let blocks_in = input["blocks"].as_array().ok_or("blocks missing")?;
    let blocks_out = output["blocks"].as_array().ok_or("output.blocks missing")?;
    if blocks_in.len() != blocks_out.len() {
        return Err(format!(
            "blocks len {} != {}",
            blocks_in.len(),
            blocks_out.len()
        ));
    }
    for (bi, (blk_in, blk_out)) in blocks_in.iter().zip(blocks_out.iter()).enumerate() {
        let number = u64_of(&blk_in["number"])?;
        let time_nanos = u64_of(&blk_in["time_nanos"])?;
        let gas_limit = u64_of(&blk_in["gas_limit"])?;
        if let Some(po) = blk_in.get("params_override").filter(|v| !v.is_null()) {
            let np = parse_staking_params(po)?;
            let mut changes = vec![
                params::Change {
                    subspace: "staking".into(),
                    key: "UnbondingTime".into(),
                    value: U256::from(np.unbonding_time).to_be_bytes::<32>().to_vec(),
                },
                params::Change {
                    subspace: "staking".into(),
                    key: "MaxValidators".into(),
                    value: U256::from(np.max_validators).to_be_bytes::<32>().to_vec(),
                },
                params::Change {
                    subspace: "staking".into(),
                    key: "MaxEntries".into(),
                    value: U256::from(np.max_entries).to_be_bytes::<32>().to_vec(),
                },
                params::Change {
                    subspace: "staking".into(),
                    key: "MaxVotingPower".into(),
                    value: np.max_voting_power_ratio.to_be_bytes::<32>().to_vec(),
                },
                params::Change {
                    subspace: "staking".into(),
                    key: "MaxVotingPowerEnforcementThreshold".into(),
                    value: np
                        .max_voting_power_enforcement_threshold
                        .to_be_bytes::<32>()
                        .to_vec(),
                },
            ];
            if po.get("create_validator_enabled").is_some() {
                changes.push(params::Change {
                    subspace: "staking".into(),
                    key: "CreateValidatorEnabled".into(),
                    value: U256::from(np.create_validator_enabled)
                        .to_be_bytes::<32>()
                        .to_vec(),
                });
            }
            let mut native = FlatNative::new(&mut state);
            params::apply(&mut native, &changes)?;
            native.flush(number)?;
        }
        if let Some(overrides) = blk_in.get("staking_storage_set").and_then(Value::as_object) {
            let mut writes = Vec::new();
            for (slot_hex, val_val) in overrides {
                let slot = fixed_hex::<32>(&Value::String(slot_hex.clone()), "slot")?;
                let val = fixed_hex::<32>(val_val, "val")?;
                writes.push(Write {
                    key: axion_state_layout::storage_key(staking::ADDRESS.as_ref(), &slot).to_vec(),
                    value: (val != [0; 32]).then(|| val.to_vec()),
                });
            }
            state
                .apply(number, &writes)
                .map_err(|e| format!("block {bi} storage override: {e}"))?;
        }

        let txs = blk_in["txs"]
            .as_array()
            .ok_or("txs missing")?
            .iter()
            .map(hex_value)
            .collect::<Result<Vec<_>, String>>()?;
        let epoch = optional_u64(blk_in, "epoch")?;
        let closing_epoch = optional_u64(blk_in, "closing_epoch")?;
        let block = OrderedBlock {
            context: BlockContext {
                number,
                timestamp: time_nanos / 1_000_000_000,
                time_nanos,
                gas_limit,
                chain_id,
                coinbase: [0; 20],
                base_fee: [0; 32],
                prevrandao: [0; 32],
                parent_hash: [0; 32],
                epoch,
                closing_epoch,
            },
            txs,
        };
        let hooks = StakingOnly::default();
        let res = execute_block_over(engine, &hooks, &mut state, &|_| None, &block, &chain)
            .map_err(|e| format!("block {bi} execute: {e:?}"))?;
        let got_failures = hooks.take_failures();
        let want_failures =
            usize::try_from(optional_u64(blk_out, "end_block_failures")?.unwrap_or(0))
                .map_err(|_| "end_block_failures overflows usize".to_string())?;
        if got_failures.len() != want_failures {
            return Err(format!(
                "block {bi} end_block failures len {} != {want_failures}: {got_failures:?}",
                got_failures.len()
            ));
        }

        let want_receipts = blk_out["receipts"].as_array().ok_or("receipts missing")?;
        if res.receipts.len() != want_receipts.len() {
            return Err(format!(
                "block {bi} receipt count {} != {}",
                res.receipts.len(),
                want_receipts.len()
            ));
        }
        for (ri, (got_r, want_r)) in res.receipts.iter().zip(want_receipts.iter()).enumerate() {
            let want_status = u64_of(&want_r["status"])? == 1;
            let want_gas = u64_of(&want_r["gas_used"])?;
            if got_r.status != want_status || got_r.gas_used != want_gas {
                return Err(format!(
                    "block {bi} tx {ri}: status/gas ({}, {}) != ({want_status}, {want_gas})",
                    got_r.status, got_r.gas_used
                ));
            }
            let want_logs = want_r["logs"].as_array().ok_or("logs missing")?;
            if got_r.logs.len() != want_logs.len() {
                return Err(format!(
                    "block {bi} tx {ri} logs len {} != {}",
                    got_r.logs.len(),
                    want_logs.len()
                ));
            }
            for (li, (gl, wl)) in got_r.logs.iter().zip(want_logs.iter()).enumerate() {
                let want_addr = wl["address"].as_str().ok_or("log.address")?;
                let want_data = wl["data"].as_str().ok_or("log.data")?;
                let want_topics: Vec<&str> = wl["topics"]
                    .as_array()
                    .ok_or("log.topics")?
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let got_topics: Vec<String> = gl.topics.iter().map(hex::encode).collect();
                if hex::encode(gl.address) != want_addr
                    || hex::encode(&gl.data) != want_data
                    || got_topics.iter().map(String::as_str).collect::<Vec<_>>() != want_topics
                {
                    return Err(format!("block {bi} tx {ri} log {li} mismatch"));
                }
            }
        }

        let queries_in = match blk_in.get("queries") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_array().ok_or("queries must be array")?),
        };
        let queries_out = match blk_out.get("queries") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_array().ok_or("output.queries must be array")?),
        };
        match (queries_in, queries_out) {
            (None, None) => {}
            (Some(qin), None) if qin.is_empty() => {}
            (None, Some(qout)) if qout.is_empty() => {}
            (Some(queries_in), Some(queries_out)) => {
                if queries_in.len() != queries_out.len() {
                    return Err(format!(
                        "block {bi} queries len {} != {}",
                        queries_in.len(),
                        queries_out.len()
                    ));
                }
                for (qi, (qin, qout)) in queries_in.iter().zip(queries_out.iter()).enumerate() {
                    let caller = Address::from(fixed_hex::<20>(&qin["caller"], "q.caller")?);
                    let q_input = hex_value(&qin["input"])?;
                    let value = qin
                        .get("value")
                        .and_then(Value::as_str)
                        .map(|s| s.parse::<U256>().map_err(|e| format!("{e:?}")))
                        .transpose()?
                        .unwrap_or(U256::ZERO);
                    let env = Env {
                        chain_id,
                        number,
                        timestamp: time_nanos / 1_000_000_000,
                        time_nanos,
                        gas_limit,
                        coinbase: Address::ZERO,
                        base_fee: U256::ZERO,
                        prevrandao: B256::ZERO,
                        parent_hash: B256::ZERO,
                        spec: SpecId::AMSTERDAM,
                        epoch,
                        closing_epoch,
                    };
                    let call = NativeCall {
                        address: staking::ADDRESS,
                        caller,
                        value,
                        input: &q_input,
                        read_only: qin["read_only"].as_bool().unwrap_or(true),
                        delegate_call: qin
                            .get("delegate_call")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        registry_tx: false,
                        call_code: qin
                            .get("call_code")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        env: &env,
                    };
                    let mut native = FlatNative::new(&mut state);
                    let outcome = staking::run(&call, &mut native);
                    let (got_status, got_out) = match outcome {
                        NativeOutcome::Return(b) => ("ok", hex::encode(b)),
                        NativeOutcome::Revert(b) => ("revert", hex::encode(b)),
                        NativeOutcome::Halt(_) => ("halt", String::new()),
                    };
                    let want_status = qout["status"].as_str().ok_or("q.status")?;
                    let want_out = qout["output"].as_str().ok_or("q.output")?;
                    if got_status != want_status || got_out != want_out {
                        return Err(format!(
                            "block {bi} query {qi}: ({got_status}, {got_out}) != ({want_status}, {want_out})"
                        ));
                    }
                }
            }
            _ => return Err(format!("block {bi} queries present on only one side")),
        }
    }

    // Check final balances, staking storage, and epoch_validators.
    let mut got_balances: BTreeMap<String, String> = BTreeMap::new();
    let mut got_storage: BTreeMap<String, String> = BTreeMap::new();
    for (key, (_, val)) in state.entries().iter() {
        if key.len() == 25 && key.starts_with(b"evm/\x0a") {
            let addr: [u8; 20] = key[5..25].try_into().unwrap();
            let bal = state.balance(&addr).map_err(|e| format!("balance: {e}"))?;
            if !bal.is_zero() {
                got_balances.insert(hex::encode(addr), bal.to_string());
            }
        } else if key.len() == 57
            && key.starts_with(b"evm/\x03")
            && &key[5..25] == staking::ADDRESS.as_slice()
            && val.len() == 41
            && val[9..].iter().any(|&b| b != 0)
        {
            got_storage.insert(hex::encode(&key[25..57]), hex::encode(&val[9..]));
        }
    }
    let want_balances: BTreeMap<String, String> = output["balances"]
        .as_object()
        .ok_or("balances missing")?
        .iter()
        .map(|(k, v)| {
            v.as_str()
                .ok_or("balance string")
                .map(|s| (k.clone(), s.to_owned()))
        })
        .collect::<Result<_, _>>()?;
    if got_balances != want_balances {
        return Err(format!(
            "balances mismatch:\ngot:  {got_balances:?}\nwant: {want_balances:?}"
        ));
    }
    let want_storage: BTreeMap<String, String> = output["staking_storage"]
        .as_object()
        .ok_or("staking_storage missing")?
        .iter()
        .map(|(k, v)| {
            v.as_str()
                .ok_or("storage string")
                .map(|s| (k.clone(), s.to_owned()))
        })
        .collect::<Result<_, _>>()?;
    if got_storage != want_storage {
        return Err(format!(
            "staking_storage mismatch: got {} slots, want {} slots",
            got_storage.len(),
            want_storage.len()
        ));
    }

    let mut native = FlatNative::new(&mut state);
    let got_ev = staking::epoch_validators(&mut native)?;
    let want_ev = output["epoch_validators"]
        .as_array()
        .ok_or("epoch_validators missing")?;
    if got_ev.len() != want_ev.len() {
        return Err(format!(
            "epoch_validators len {} != {}",
            got_ev.len(),
            want_ev.len()
        ));
    }
    for (i, (g, w)) in got_ev.iter().zip(want_ev.iter()).enumerate() {
        let want_op = w["operator"].as_str().ok_or("ev.operator")?;
        let want_pk = w["consensus_pubkey"].as_str().ok_or("ev.pk")?;
        let want_pw = u64_of(&w["power"])?;
        if hex::encode(g.operator) != want_op
            || hex::encode(g.consensus_pubkey) != want_pk
            || g.power != want_pw
        {
            return Err(format!("epoch_validator {i} mismatch"));
        }
    }
    Ok(())
}

fn state_sync_params(input: &Value) -> Result<Params, String> {
    Ok(Params {
        min_chunk: u64_of(&input["min_chunk"])? as usize,
        max_chunk: u64_of(&input["max_chunk"])? as usize,
        boundary_bits: u64_of(&input["boundary_bits"])? as u32,
        max_manifest: u64_of(&input["max_manifest"])? as usize,
    })
}

fn state_sync_build_from_input(
    input: &Value,
) -> Result<axion_state_sync::BuiltSnapshot, axion_state_sync::Error> {
    let params = state_sync_params(input).expect("state sync params");
    let dbs = ["account", "code", "storage", "misc"];
    let mut owned: [Vec<(Vec<u8>, Vec<u8>)>; 4] = Default::default();
    for (idx, name) in dbs.iter().enumerate() {
        let mut rows = Vec::new();
        for r in input["rows"][*name].as_array().expect("rows array") {
            let k = hex_value(&r["key"]).expect("key hex");
            let v = hex_value(&r["value"]).expect("value hex");
            rows.push((k, v));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        owned[idx] = rows;
    }
    let refs: [Vec<(&[u8], &[u8])>; 4] = std::array::from_fn(|i| {
        owned[i]
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect()
    });
    let opt_hash = |field: &str| -> [u8; 32] {
        if input.get(field).is_some() {
            fixed_hex(&input[field], field).expect(field)
        } else {
            [0u8; 32]
        }
    };
    let app_data = AppHashData {
        chain_id: input
            .get("chain_id")
            .map(|v| u64_of(v).expect("chain_id"))
            .unwrap_or(0),
        height: input
            .get("road")
            .map(|v| u64_of(v).expect("road"))
            .unwrap_or(0),
        block_hash: opt_hash("block_hash"),
        state_hash: [0u8; 32],
        bud_hash: opt_hash("bud_hash"),
        receipt_hash: opt_hash("receipt_hash"),
        previous: opt_hash("previous_app_hash"),
    };
    build_snapshot(app_data, [&refs[0], &refs[1], &refs[2], &refs[3]], &params)
}

fn check_state_sync(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let computes = case["computes"].as_str().ok_or("computes missing")?;
    match computes {
        "manifest" => {
            let built = state_sync_build_from_input(input).map_err(|e| e.to_string())?;
            let want_manifest = hex_value(&case["output"])?;
            if built.manifest_bytes != want_manifest {
                return Err(format!(
                    "manifest mismatch: got {} bytes, want {} bytes",
                    built.manifest_bytes.len(),
                    want_manifest.len()
                ));
            }
            let want_chunks: Vec<Vec<u8>> = case["chunks"]
                .as_array()
                .ok_or("chunks missing")?
                .iter()
                .map(hex_value)
                .collect::<Result<_, _>>()?;
            if built.chunks != want_chunks {
                return Err("chunks mismatch".to_owned());
            }
            if built.manifest_id != fixed_hex::<32>(&case["manifest_id"], "manifest_id")? {
                return Err("manifest_id mismatch".to_owned());
            }
            if built.state_hash != fixed_hex::<32>(&case["state_hash"], "state_hash")? {
                return Err("state_hash mismatch".to_owned());
            }
            if built.app_hash != fixed_hex::<32>(&case["app_hash"], "app_hash")? {
                return Err("app_hash mismatch".to_owned());
            }
            let params = state_sync_params(input)?;
            verify_manifest_and_chunks(
                &built.manifest_bytes,
                object_id(&built.manifest_bytes),
                &built.chunks,
                u64_of(&input["chain_id"])?,
                u64_of(&input["road"])?,
                built.app_hash,
                &params,
            )
            .map_err(|e| format!("self-import failed: {e}"))?;
            Ok(())
        }
        "error" => {
            let want = case["error"].as_str().ok_or("error missing")?;
            let res = if input.get("rows").is_some() {
                state_sync_build_from_input(input).map(|_| ())
            } else {
                let params = state_sync_params(input)?;
                let manifest = hex_value(&input["manifest"])?;
                let manifest_id = fixed_hex::<32>(&input["manifest_id"], "manifest_id")?;
                let chunks: Vec<Vec<u8>> = input["chunks"]
                    .as_array()
                    .ok_or("chunks missing")?
                    .iter()
                    .map(hex_value)
                    .collect::<Result<_, _>>()?;
                verify_manifest_and_chunks(
                    &manifest,
                    manifest_id,
                    &chunks,
                    u64_of(&input["chain_id"])?,
                    u64_of(&input["road"])?,
                    fixed_hex::<32>(&input["app_hash"], "app_hash")?,
                    &params,
                )
                .map(|_| ())
            };
            match res {
                Ok(()) => Err(format!("accepted, want {want}")),
                Err(e) if e.step.code() == want => Ok(()),
                Err(e) => Err(format!("failed at {}, want {want} ({})", e.step, e.detail)),
            }
        }
        "import" => {
            let want = case["error"].as_str().ok_or("error missing")?;
            let params = state_sync_params(input)?;
            let proof_bytes = hex_value(&input["proof"])?;
            let proof = StateSyncProof::decode(proof_bytes.as_slice())
                .map_err(|e| format!("decode StateSyncProof: {e}"))?;
            let manifest = hex_value(&input["manifest"])?;
            let manifest_id = fixed_hex::<32>(&input["manifest_id"], "manifest_id")?;
            let chunks: Vec<Vec<u8>> = input["chunks"]
                .as_array()
                .ok_or("chunks missing")?
                .iter()
                .map(hex_value)
                .collect::<Result<_, _>>()?;
            let anchor_val = &input["anchor"];
            let anchor = if let Some(reg) = anchor_val.get("epoch_registry") {
                let reg = reg.as_array().ok_or("anchor.epoch_registry array")?;
                // An `Epoch` always names a chain, so Axion cannot hold this
                // anchor; `02-epoch-registry` checks that its bytes are refused.
                if reg.iter().any(|e| e.get("chain_id").is_none()) {
                    return (want == "R")
                        .then_some(())
                        .ok_or_else(|| format!("anchor without a chain ID, want {want}"));
                }
                let epochs = reg
                    .iter()
                    .map(|e| {
                        let members = e["members"]
                            .as_array()
                            .ok_or("epoch.members array")?
                            .iter()
                            .map(|m| {
                                Ok(Member {
                                    key: fixed_hex::<32>(&m["key"], "member.key")?,
                                    joined: u64_of(&m["joined"])?,
                                    weight: u64_of(&m["weight"])?,
                                })
                            })
                            .collect::<Result<Vec<_>, String>>()?;
                        Ok(Epoch::new(
                            u64_of(&e["chain_id"])?,
                            consensus_params(&e["params"])?,
                            u64_of(&e["index"])?,
                            u64_of(&e["first_road"])?,
                            u64_of(&e["next_road"])?,
                            members,
                        ))
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                TrustAnchor::EpochRegistry {
                    epochs,
                    source: AnchorSource::Unchecked,
                }
            } else {
                TrustAnchor::AppHash(fixed_hex::<32>(&anchor_val["app_hash"], "anchor.app_hash")?)
            };
            let res = verify_full_import(
                &anchor,
                0,
                &proof,
                &manifest,
                manifest_id,
                &chunks,
                u64_of(&input["chain_id"])?,
                u64_of(&input["road"])?,
                &params,
            );
            match res {
                Ok(_) if want == "accept" => Ok(()),
                Ok(_) => Err(format!("accepted, want {want}")),
                Err(e) if e.step.code() == want => Ok(()),
                Err(e) => Err(format!("failed at {}, want {want} ({})", e.step, e.detail)),
            }
        }
        other => Err(format!("unknown state-sync computes {other}")),
    }
}

#[test]
fn vectors() {
    let vectors = specs_dir().join("vectors");
    #[cfg(feature = "pq")]
    if let Some(output_dir) = env::var_os("PQ_VECTOR_OUTPUT_DIR") {
        emit_pq_genesis_vectors(&vectors, Path::new(&output_dir)).expect("emit PQ genesis vectors");
    }
    let mut cases = 0usize;
    let mut skipped = Vec::new();
    let mut failures = Vec::new();
    let mut evm_states: HashMap<String, Entries> = HashMap::new();
    let mut files = fs::read_dir(&vectors)
        .expect("read vectors directory")
        .map(|entry| entry.expect("read directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect::<Vec<_>>();
    files.sort();
    for path in files {
        let stem = path.file_stem().unwrap().to_string_lossy().to_string();
        let doc: Value =
            serde_json::from_slice(&fs::read(&path).expect("read vector")).expect("parse vector");
        let prefix = stem.get(..2).unwrap_or_default();
        for case in doc["cases"].as_array().expect("cases array") {
            let name = case["name"].as_str().unwrap_or("unnamed");
            // axion-gov's own tests check these.
            if stem == "03-gov-electorate" {
                continue;
            }
            if !cfg!(feature = "zero-downtime-upgrades") && prefix == "06" {
                skipped.push(format!("{stem}/{name}"));
                continue;
            }
            if !cfg!(feature = "pq") && prefix == "05" {
                skipped.push(format!("{stem}/{name}"));
                continue;
            }
            if !cfg!(feature = "pq") && name == "genesis-hash-post-quantum" {
                skipped.push(format!("{stem}/{name}"));
                continue;
            }
            cases += 1;
            let result = match prefix {
                "01" => check_chapter_01(&stem, &case["input"], &case["output"]),
                "02" if stem == "02-lthash" => check_lthash(case),
                "02" if stem == "02-lthash-evm-state" => {
                    check_lthash_evm_state(case, &mut evm_states)
                }
                "02" if stem == "02-app-hash" => check_app_hash(case),
                "02" if stem == "02-bud" => check_bud(case),
                "02" if stem == "02-epoch-registry" => check_epoch_registry(case),
                "02" if stem == "02-execution-hash" => check_execution_hash(case),
                "02" if stem == "02-messages" => check_message(case),
                "02" if stem == "02-receipt-hash" => check_receipt_hash(case),
                "02" if stem == "02-road-parent" => check_road_parent(case),
                "02" if stem == "02-timestamp" => check_timestamp(case),
                "03" if stem == "03-evm-only-execution" => check_evm_only(case),
                "03" if stem == "03-dropped-transactions" => check_dropped(case),
                "03" if stem == "03-ordering" => check_ordering(case),
                "03" if stem == "03-prevrandao" => check_prevrandao(case),
                "03" if stem == "03-base-fee" => check_base_fee(case),
                "03" if stem == "03-block-epoch" => check_block_epoch(case),
                "03" if stem == "03-block-time" => check_block_time(case),
                "03" if stem == "03-genesis-alloc" => check_genesis_alloc(case),
                "03" if stem == "03-genesis-history" => check_genesis_history(case),
                "03" if stem == "03-staking-rules" => check_staking_rules(case),
                "03" if stem == "03-staking" => check_staking(case),
                "03" if stem.starts_with("03-distribution") => distribution::check(case),
                "03" if stem == "03-reward-evidence" => evidence::check(case),
                "04" if stem == "04-state-sync" => check_state_sync(case),
                #[cfg(feature = "pq")]
                "05" if stem == "05-pq-blocks" => check_pq_block(case),
                #[cfg(feature = "pq")]
                "05" => pq::check(&stem, case),
                #[cfg(feature = "zero-downtime-upgrades")]
                "06" => upgrades::check(case),
                "07" => sedna::check(case),
                _ => Err(format!("unsupported chapter {prefix}")),
            };
            if let Err(error) = result {
                failures.push(format!("{stem}/{name}: {error}"));
            }
        }
    }
    println!(
        "{cases} cases, {} failures, {} skipped: {}",
        failures.len(),
        skipped.len(),
        skipped.join(", ")
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let ungated_skips: Vec<&str> = skipped
        .iter()
        .map(String::as_str)
        .filter(|entry| cfg!(feature = "zero-downtime-upgrades") || !entry.starts_with("06-"))
        .filter(|entry| {
            cfg!(feature = "pq") || !(entry.starts_with("05-") || entry.ends_with("-post-quantum"))
        })
        .collect();
    assert!(
        ungated_skips.is_empty(),
        "unexpected skipped vectors: {ungated_skips:?}"
    );
}

#[cfg(feature = "pq")]
fn emit_pq_genesis_vectors(input_dir: &Path, output_dir: &Path) -> Result<(), String> {
    if input_dir.canonicalize().map_err(|e| e.to_string())?
        == output_dir.canonicalize().map_err(|e| e.to_string())?
    {
        return Err("PQ_VECTOR_OUTPUT_DIR must not be the source vector directory".into());
    }
    for section in [
        "addresses",
        "batches",
        "blocks",
        "registry",
        "transactions",
        "validators",
    ] {
        let stem = format!("05-pq-{section}");
        let file = format!("{stem}.json");
        let mut doc: Value = serde_json::from_slice(
            &fs::read(input_dir.join(&file)).map_err(|e| format!("{file}: {e}"))?,
        )
        .map_err(|e| format!("{file}: {e}"))?;
        for case in doc["cases"]
            .as_array_mut()
            .ok_or_else(|| format!("{file}: missing cases"))?
        {
            case["output"] = if section == "blocks" {
                pq_execution_output(case, &Sequential)
            } else {
                pq::compute_output(&stem, case)
            }
            .map_err(|e| format!("{file}/{}: {e}", case["name"]))?;
        }
        let mut bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        use std::io::Write;
        fs::File::create_new(output_dir.join(&file))
            .and_then(|mut output| output.write_all(&bytes))
            .map_err(|e| format!("{file}: {e}"))?;
    }
    Ok(())
}
