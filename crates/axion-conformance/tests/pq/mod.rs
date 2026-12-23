use std::collections::{BTreeMap, HashMap};

use alloy_primitives::{keccak256, Address, TxKind, B256, U256};
use axion_engine::{Env, NoNatives, SpecId};
use axion_executor::{
    pq::{registry_call, update_governance, Registry, RegistryCall, GOVERN},
    FlatState,
};
use axion_p2p::autobahn::{validator_message, validator_sign_message};
use axion_pq_auth::{
    auth::{debit, tuple_chain_matches},
    mode::Mode,
    state::{grant_slot, grant_words, Binding, Params, GRANT},
    tx::{
        batch_message, batch_root, decode_batch, encode_batch, relay_message, Batch, Tx, KECCAK_256,
    },
    REGISTRY, SOLO,
};
use axion_state_layout::{balance_key, flat::Write};
use revm::context::{result::ExecutionResult, TxEnv};
use serde_json::{json, Value};

use super::{fixed_hex, hex_value, u64_of};

pub(super) fn check(stem: &str, case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let output = &case["output"];
    let compute = case["computes"].as_str().unwrap_or_default();
    match stem {
        "05-pq-authorization" => authorization(compute, input, output),
        "05-pq-transactions" | "05-pq-batches" | "05-pq-registry" | "05-pq-addresses"
        | "05-pq-validators" => matches(compute_output(stem, case)? == *output, compute),
        "05-pq-signatures" => {
            let valid = axion_pq::account::verify(
                byte(&input["alg_id"])?,
                &hex_value(&input["public_key"])?,
                &hex_value(&input["message"])?,
                &hex_value(&input["signature"])?,
            );
            matches(output.as_bool() == Some(valid), "signature validity")
        }
        _ => Err(format!("unsupported PQ vectors {stem}")),
    }
}

pub(super) fn compute_output(stem: &str, case: &Value) -> Result<Value, String> {
    let input = &case["input"];
    let output = &case["output"];
    let compute = case["computes"].as_str().unwrap_or_default();
    match stem {
        "05-pq-transactions" => transaction(input, output),
        "05-pq-batches" => batch(compute, input),
        "05-pq-registry" if compute == "registry_gas" => registry_gas(case),
        "05-pq-registry" => registry(compute, input),
        "05-pq-addresses" => Ok(json!(hex::encode(match compute {
            "pq_address" => axion_pq_auth::pq_address(
                byte(&input["alg_id"])?,
                &hex_value(&input["public_key"])?,
            ),
            "create_address" => axion_pq_auth::create_address(
                &fixed_hex(&input["create_pop_message"], "create pop message")?,
                u64_of(&input["i"])?,
            ),
            _ => return Err(format!("unsupported address case {compute}")),
        }))),
        "05-pq-validators" => {
            let message = match compute {
                "validator_sign" => validator_sign_message(
                    u64_of(&input["chain_id"])?,
                    &hex_value(&input["msg_bytes"])?,
                ),
                "validator_rotate" | "validator_pop" => validator_message(
                    if compute == "validator_rotate" { 6 } else { 7 },
                    &[
                        &hex_value(&input["consensus_chain_id"])?.as_slice(),
                        &fixed_hex::<20>(&input["operator_address"], "operator")?.as_slice(),
                        &hex_value(&input["old_consensus_address"])?.as_slice(),
                        &u64_of(&input["validator_key_nonce"])?,
                        &byte(&input["new_alg_id"])?,
                        &hex_value(&input["new_pk_pq"])?.as_slice(),
                    ],
                ),
                _ => return Err(format!("unsupported validator case {compute}")),
            };
            matches(
                axion_pq::account::verify(
                    byte(&output["scheme"])?,
                    &hex_value(&output["public_key"])?,
                    &message,
                    &hex_value(&output["signature"])?,
                ),
                "validator signature",
            )?;
            Ok(json!({
                "message": hex::encode(message),
                "scheme": output["scheme"],
                "public_key": output["public_key"],
                "signature": output["signature"],
            }))
        }
        _ => Err(format!("unsupported PQ vectors {stem}")),
    }
}

fn authorization(compute: &str, input: &Value, output: &Value) -> Result<(), String> {
    match compute {
        "" => binding_status(input, output),
        "auth_budget" => {
            let mut left = u64_of(&input["max_auth_bytes"])?;
            let mut authorized = Vec::new();
            let mut used = Vec::new();
            for unit in array(input, "units")? {
                let bytes = u64_of(&unit["auth_bytes"])?;
                let fits = unit["checks"] == true && debit(&mut left, bytes);
                used.push(if fits { bytes } else { 0 });
                authorized.push(fits && unit["signatures"] == true);
            }
            matches(
                *output == json!({"authorized": authorized, "used": used, "left": left}),
                compute,
            )
        }
        "tuple_authorization" => {
            let chain = u64_of(&input["chain_id"])?;
            let mut checks = true;
            let mut signatures = true;
            for tuple in array(input, "tuples")? {
                let authority = &tuple["authority"];
                checks &= tuple_chain_matches(chain, u64_of(&tuple["chain_id"])?)
                    && authority["status"] == "ACTIVE"
                    && authority["alg_id"] == tuple["alg_id"];
                signatures &= tuple["signature"].as_bool().unwrap_or(true);
            }
            let used = if checks {
                u64_of(&input["auth_bytes"])?
            } else {
                0
            };
            matches(
                *output == json!({"authorized": checks && signatures, "used": used}),
                compute,
            )
        }
        _ => Err(format!("unsupported authorization case {compute}")),
    }
}

fn array<'a>(input: &'a Value, field: &str) -> Result<&'a [Value], String> {
    input[field]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing {field}"))
}

fn registry_gas(case: &Value) -> Result<Value, String> {
    let input = &case["input"];
    let name = case["name"].as_str().ok_or("missing name")?;
    let explicit_value = input.get("value");
    let valid = if explicit_value.is_some() {
        matches(input["kind"].as_str() == Some("grant"), "grant call kind")?;
        false
    } else {
        input["valid"].as_bool().ok_or("missing validity")?
    };
    let admin = Address::with_last_byte(1);
    let mut params = Params::genesis(0, 0);
    params.admin = admin;
    let mut words = Vec::new();
    let mut data = Vec::new();
    let mut value = U256::ZERO;
    match input["kind"].as_str() {
        Some("grant") => {
            if let Some(encoded) = explicit_value {
                value = U256::from_be_bytes(fixed_hex::<32>(encoded, "call value")?);
                data = hex_value(&input["call_data"])?;
                matches(data.first() == Some(&GRANT), "grant call prefix")?;
                grant_words(1, &data[1..]).ok_or("invalid grant terms")?;
            } else {
                data.push(GRANT);
            }
            if valid {
                let mut terms = [0; 101];
                terms[19] = 1;
                terms[47] = 2;
                terms[48] = 1;
                terms[84] = 3;
                terms[100] = 4;
                if name.starts_with("re-grant") {
                    let base = grant_slot(admin);
                    words.extend(
                        grant_words(1, &terms)
                            .unwrap()
                            .into_iter()
                            .enumerate()
                            .map(|(offset, word)| (base + U256::from(offset), word)),
                    );
                }
                data.extend_from_slice(&terms);
            }
        }
        Some("governance") => {
            data.push(GOVERN);
            if !input["alg_id"].is_null() {
                let alg = byte(&input["alg_id"])?;
                if !valid && name.contains("deprecated") {
                    params.deprecations.insert(alg, 100);
                }
                data.extend([3, alg]);
            } else if valid {
                data.push(2);
                data.extend_from_slice(&101u64.to_be_bytes());
                data.push(axion_pq_auth::SLH_DSA_SHAKE_192F);
            }
        }
        _ => return Err("unknown registry call kind".into()),
    }
    words.extend(params.words());
    let intrinsic = 21_000
        + data
            .iter()
            .map(|&b| if b == 0 { 4 } else { 16 })
            .sum::<u64>();
    let result = execute_registry_call(admin, words, data, value)?;
    let gas_over_intrinsic = result
        .tx_gas_used()
        .checked_sub(intrinsic)
        .ok_or("gas below intrinsic")?;
    if explicit_value.is_some() {
        let status = match result {
            ExecutionResult::Success { .. } => "success",
            ExecutionResult::Revert { .. } => "revert",
            ExecutionResult::Halt { .. } => return Err("grant call halted".into()),
        };
        return Ok(json!({"result": status, "gas_over_intrinsic": gas_over_intrinsic}));
    }
    matches(result.is_success() == valid, "registry call validity")?;
    Ok(json!(gas_over_intrinsic))
}

fn execute_registry_call(
    caller: Address,
    words: Vec<(U256, U256)>,
    data: Vec<u8>,
    value: U256,
) -> Result<ExecutionResult, String> {
    let env = Env {
        chain_id: 1,
        spec: SpecId::AMSTERDAM,
        number: 1,
        timestamp: 0,
        time_nanos: 0,
        gas_limit: 30_000_000,
        coinbase: Address::ZERO,
        base_fee: U256::ZERO,
        prevrandao: B256::ZERO,
        parent_hash: B256::ZERO,
        epoch: None,
        closing_epoch: None,
    };
    let mut state = FlatState::with_account(
        0,
        REGISTRY.into_array(),
        U256::ZERO,
        1,
        Vec::new(),
        words
            .into_iter()
            .map(|(slot, word)| (slot.to_be_bytes(), word.to_be_bytes())),
    )
    .map_err(|err| err.to_string())?;
    state
        .apply(
            0,
            &[Write {
                key: balance_key(caller.as_ref()).to_vec(),
                value: Some(U256::MAX.to_be_bytes::<32>().to_vec()),
            }],
        )
        .map_err(|err| err.to_string())?;
    axion_engine::call(
        &env,
        &state,
        &Registry::new(&NoNatives, true),
        TxEnv {
            caller,
            kind: TxKind::Call(REGISTRY),
            data: data.into(),
            value,
            gas_limit: 1_000_000,
            ..TxEnv::default()
        },
    )
    .map_err(|err| err.to_string())
}

fn grant_value(data: Vec<u8>, value: U256) -> Result<ExecutionResult, String> {
    execute_registry_call(
        Address::with_last_byte(1),
        Params::genesis(0, 0).words(),
        data,
        value,
    )
}

#[test]
fn grant_call_requires_zero_value() {
    let mut data = vec![0; 102];
    data[0] = GRANT;
    data[20] = 1;
    assert!(grant_value(data.clone(), U256::ZERO).unwrap().is_success());
    assert!(matches!(
        grant_value(data, U256::ONE).unwrap(),
        ExecutionResult::Revert { .. }
    ));
}

fn binding_status(input: &Value, output: &Value) -> Result<(), String> {
    let mut params = Params::genesis(0, 0);
    if let Some(allowed) = input["allowed"].as_array() {
        params.allowed = 0;
        for alg in allowed {
            params = params.allowing(byte(alg)?);
        }
    }
    if let Some(deprecations) = input["deprecations"].as_object() {
        for (alg, height) in deprecations {
            params.deprecations.insert(
                alg.parse::<u8>().map_err(|err| err.to_string())?,
                u64_of(height)?,
            );
        }
    }
    let binding = if input["binding"].is_null() {
        None
    } else {
        Some(Binding {
            alg: byte(&input["binding"]["alg_id"])?,
            transition_mode: SOLO,
            migration_nonce: 0,
            activate_height: 0,
            key_hash: [0; 32],
        })
    };
    let mode = Mode::at(&params, binding.as_ref(), u64_of(&input["height"])?);
    let status = if mode == Mode::PqOnly {
        "ACTIVE"
    } else {
        mode.name()
    };
    matches(output == status, "binding status")
}

fn batch(compute: &str, input: &Value) -> Result<Value, String> {
    match compute {
        "batch_root" => {
            let leaves = input["leaves"]
                .as_array()
                .ok_or("missing leaves")?
                .iter()
                .map(|leaf| fixed_hex(leaf, "leaf").map(B256::from))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!(hex::encode(batch_root(&leaves))))
        }
        "batch_message" | "relay_message" => {
            let mut txs = input["transactions"]
                .as_array()
                .ok_or("missing transactions")?
                .iter()
                .map(
                    |raw| match Tx::decode(&hex_value(raw)?).map_err(|err| err.to_string())? {
                        Tx::Auth(tx) => Ok(tx),
                        _ => Err("not a PQ authorization transaction".into()),
                    },
                )
                .collect::<Result<Vec<_>, String>>()?;
            if compute == "relay_message" {
                txs.sort_unstable_by_key(|tx| tx.relay.map(|relay| relay.index));
            } else {
                txs.sort_unstable_by_key(|tx| tx.fees.nonce);
            }
            let leaves = txs.iter().map(|tx| tx.message()).collect::<Vec<_>>();
            let lead = txs.first().ok_or("missing batch leader")?;
            let message = if compute == "relay_message" {
                relay_message(lead, &leaves)
            } else {
                batch_message(lead, &leaves)
            };
            Ok(json!(hex::encode(message.ok_or("missing batch message")?)))
        }
        "batch_submission" => {
            let txs = input["transactions"]
                .as_array()
                .ok_or("missing transactions")?
                .iter()
                .map(hex_value)
                .collect::<Result<Vec<_>, _>>()?;
            let raw = encode_batch(&txs);
            matches(decode_batch(&raw) == Some(txs), "batch submission")?;
            Ok(json!(hex::encode(raw)))
        }
        "batch_whole" => {
            let first_nonce = u64_of(&input["first_nonce"])?;
            let count = u16::try_from(u64_of(&input["count"])?).map_err(|err| err.to_string())?;
            let sender_nonce = u64_of(&input["sender_nonce"])?;
            let mut nonces = HashMap::<u64, usize>::new();
            for nonce in input["nonces"].as_array().ok_or("missing nonces")? {
                *nonces.entry(u64_of(nonce)?).or_default() += 1;
            }
            if let Some(other) = input["other_hash_id"].as_array() {
                for nonce in other {
                    let count = nonces.entry(u64_of(nonce)?).or_default();
                    *count = count.saturating_sub(1);
                }
            }
            let whole = first_nonce >= sender_nonce
                && (Batch { first_nonce, count })
                    .nonces()
                    .is_some_and(|mut range| {
                        range.all(|n| nonces.get(&n).is_some_and(|&count| count > 0))
                    });
            Ok(json!(whole))
        }
        "relay_members" => relay_members(input),
        "member_shares" => member_shares(input),
        _ => Err(format!("unsupported batch case {compute}")),
    }
}

fn relay_members(input: &Value) -> Result<Value, String> {
    let txs = array(input, "transactions")?;
    let count = u64_of(&input["count"])?;
    let mut members = BTreeMap::<u64, Vec<usize>>::new();
    let mut candidates = BTreeMap::<u64, BTreeMap<Option<&str>, usize>>::new();
    for (position, tx) in txs.iter().enumerate() {
        if tx["grant"] != true || tx["other_hash_id"] == true || tx["sender_status"] != "ACTIVE" {
            continue;
        }
        let index = u64_of(&tx["index"])?;
        if tx["in_block"] == true {
            members.entry(index).or_default().push(position);
        } else {
            let group = candidates.entry(index).or_default();
            let hash = tx["hash"].as_str();
            if hash.is_none() && group.contains_key(&None) {
                return Err("ambiguous candidate without identity".into());
            }
            group.entry(hash).or_insert(position);
        }
    }
    let mut whole = !members.is_empty() && members.values().all(|group| group.len() == 1);
    for (index, group) in candidates {
        if members.contains_key(&index) {
            continue;
        }
        if group.len() == 1 {
            members.insert(index, group.into_values().collect());
        } else {
            whole = false;
        }
    }
    whole &= members.keys().copied().eq(0..count);
    let mut positions: Vec<_> = members.into_values().flatten().collect();
    whole &= positions
        .iter()
        .all(|&position| txs[position]["stale"] != true);
    positions.sort_unstable();
    Ok(json!({"whole": whole, "members": positions}))
}

fn member_shares(input: &Value) -> Result<Value, String> {
    let base_fee = u64_of(&input["base_fee"])?;
    let coinbase = input["coinbase"].as_str().ok_or("missing coinbase")?;
    let mut balances: BTreeMap<_, u128> = input["balances"]
        .as_object()
        .ok_or("missing balances")?
        .iter()
        .map(|(address, balance)| Ok((address.as_str(), u128::from(u64_of(balance)?))))
        .collect::<Result<_, String>>()?;
    let mut paid = Vec::new();
    for batch in array(input, "batches")? {
        let members = array(batch, "members")?;
        if batch["authorized"] != true || !members.iter().any(|m| m["receipt"] == true) {
            continue;
        }
        for member in members.iter().filter(|m| m["receipt"] != true) {
            let sender = member["sender"].as_str().ok_or("missing sender")?;
            let gas = u64_of(&member["surcharge"])?.min(u64_of(&member["gas_limit"])?);
            let fee = base_fee.min(u64_of(&member["max_fee_per_gas"])?);
            let balance = balances.get(sender).copied().unwrap_or_default();
            let payment = (u128::from(gas) * u128::from(fee)).min(balance);
            if payment != 0 {
                balances.insert(sender, balance - payment);
                *balances.entry(coinbase).or_default() += payment;
            }
            paid.push(payment);
        }
    }
    Ok(json!({"paid": paid, "balances": balances}))
}

fn registry(compute: &str, input: &Value) -> Result<Value, String> {
    let got = match compute {
        "parameters" => params(input)?.words(),
        "binding" => {
            let pk = hex_value(&input["public_key"])?;
            Binding {
                alg: byte(&input["alg_id"])?,
                transition_mode: SOLO,
                migration_nonce: u64_of(&input["rotation_nonce"])?,
                activate_height: 0,
                key_hash: keccak256(&pk).0,
            }
            .words(
                Address::from(fixed_hex(&input["address"], "address")?),
                &pk,
                if input["replaces_alg_id"].is_null() {
                    None
                } else {
                    Some(byte(&input["replaces_alg_id"])?)
                },
            )
        }
        "grant" => {
            let base = grant_slot(Address::from(fixed_hex(&input["address"], "address")?));
            let version =
                u32::try_from(u64_of(&input["version"])?).map_err(|err| err.to_string())?;
            let words =
                grant_words(version, &hex_value(&input["terms"])?).ok_or("invalid grant terms")?;
            words
                .into_iter()
                .enumerate()
                .map(|(i, word)| (base + U256::from(i), word))
                .collect()
        }
        "grant_call" => {
            let terms = hex_value(&input["terms"])?;
            grant_words(1, &terms).ok_or("invalid grant call")?;
            return Ok(json!(hex::encode([&[GRANT], terms.as_slice()].concat())));
        }
        "registry_call" => {
            let raw = hex_value(&input["call_data"])?;
            let ty = fixed_hex::<1>(&input["tx_type"], "transaction type")?[0];
            let registry_tx = matches!(
                ty,
                axion_pq_auth::SET_PQ_KEY_TX_TYPE | axion_pq_auth::CREATE_PQ_ACCOUNT_TX_TYPE
            ) && ["outermost", "from_payer", "own_envelope"]
                .iter()
                .all(|field| input[field].as_bool() == Some(true));
            let disallowed_frame = ["read_only", "delegate_call"]
                .iter()
                .any(|field| input[field].as_bool() == Some(true));
            return Ok(json!(
                match registry_call(disallowed_frame, registry_tx, &raw) {
                    RegistryCall::Envelope => "envelope",
                    RegistryCall::Governance => "governance",
                    RegistryCall::Grant => "grant",
                    RegistryCall::Halt => "halt",
                }
            ));
        }
        "governance_call" => {
            let op = byte(&input["op"])?;
            let mut calldata = vec![GOVERN, op];
            if op == 2 {
                calldata.extend_from_slice(&u64_of(&input["at"])?.to_be_bytes());
            }
            calldata.push(byte(&input["alg_id"])?);
            return Ok(json!(hex::encode(calldata)));
        }
        "governance_enable" => {
            let mut params = params(input)?;
            let raw = hex_value(&input["call_data"])?;
            if update_governance(&mut params, 0, &raw).is_err() {
                return Ok(json!("revert"));
            }
            params.words()
        }
        _ => return Err(format!("unsupported registry case {compute}")),
    };
    Ok(json!(got
        .into_iter()
        .map(|(slot, value)| {
            json!({"slot": hex::encode(slot.to_be_bytes::<32>()),
                   "value": hex::encode(value.to_be_bytes::<32>())})
        })
        .collect::<Vec<_>>()))
}

fn params(input: &Value) -> Result<Params, String> {
    let mut params = Params::genesis(0, 0);
    params.admin = Address::from(fixed_hex(&input["admin"], "admin")?);
    params.deprecate_notice = u64_of(&input["deprecate_notice"])?;
    params.max_auth_bytes_per_block = u64_of(&input["max_auth_bytes_per_block"])?;
    params.max_create_probes = u64_of(&input["max_create_probes"])?;
    params.allowed = 0;
    for alg in input["allowed"].as_array().ok_or("missing schemes")? {
        params = params.allowing(byte(alg)?);
    }
    for (alg, height) in input["deprecations"]
        .as_object()
        .ok_or("missing deprecations")?
    {
        params.deprecations.insert(
            alg.parse::<u8>().map_err(|err| err.to_string())?,
            u64_of(height)?,
        );
    }
    Ok(params)
}

fn transaction(input: &Value, output: &Value) -> Result<Value, String> {
    let raw = hex_value(&input["encoding"])?;
    let decoded = Tx::decode(&raw);
    if output.get("valid").is_some() {
        let mut result = json!({"valid": decoded.is_ok()});
        if output.get("has_message").is_some() {
            let tx = decoded.map_err(|err| err.to_string())?;
            result["has_message"] = json!(tx.hash_id() == KECCAK_256);
        }
        return Ok(result);
    }
    let tx = decoded.map_err(|err| err.to_string())?;
    matches(tx.encode() == raw, "transaction encoding")?;
    let mut result = json!({"auth_bytes": tx.auth_bytes()});
    let message = match &tx {
        Tx::Auth(auth) => {
            result["surcharge"] = json!(auth.surcharge());
            let messages: Vec<_> = auth
                .pq_tuples()
                .map(|tuple| hex::encode(tuple.message()))
                .collect();
            if !messages.is_empty() {
                result["authorization_messages"] = json!(messages);
            }
            auth.message()
        }
        Tx::SetKey(tx) => {
            result["binding_message"] = json!(hex::encode(tx.binding_message()));
            result["pop_message"] = json!(hex::encode(tx.pop_message()));
            tx.message()
        }
        Tx::Create(tx) => {
            result["pop_message"] = json!(hex::encode(tx.pop_message()));
            tx.message()
        }
    };
    result["message"] = json!(hex::encode(message));
    Ok(result)
}

fn byte(value: &Value) -> Result<u8, String> {
    u8::try_from(u64_of(value)?).map_err(|e| e.to_string())
}

fn matches(equal: bool, what: &str) -> Result<(), String> {
    equal.then_some(()).ok_or_else(|| format!("{what} differs"))
}
