use std::collections::{BTreeMap, HashMap};

use alloy_primitives::{keccak256, Address, TxKind, B256, U256};
use revm::context::TxEnv;
use serde_json::{json, Value};
use seth_engine::{
    pq::{registry_call, update_governance, Registry, RegistryCall, GOVERN},
    Env, NoNatives, SpecId,
};
use seth_executor::FlatState;
use seth_p2p::autobahn::{validator_message, validator_sign_message};
use seth_sip5::{
    auth::{debit, tuple_chain_matches},
    mode::Mode,
    state::{grant_slot, grant_words, Binding, Params, GRANT},
    tx::{
        batch_message, batch_root, decode_batch, encode_batch, relay_message, Batch, Tx, KECCAK_256,
    },
    REGISTRY, SOLO,
};

use super::{fixed_hex, hex_value, u64_of};

pub(super) fn check(stem: &str, case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let output = &case["output"];
    let compute = case["computes"].as_str().unwrap_or_default();
    match stem {
        "05-pq-authorization" => authorization(compute, input, output),
        "05-pq-transactions" => transaction(input, output),
        "05-pq-batches" => batch(compute, input, output),
        "05-pq-registry" if compute == "registry_gas" => registry_gas(case),
        "05-pq-registry" => registry(compute, input, output),
        "05-pq-addresses" => {
            let address = match compute {
                "pq_address" => seth_sip5::pq_address(
                    byte(&input["alg_id"])?,
                    &hex_value(&input["public_key"])?,
                ),
                "create_address" => seth_sip5::create_address(
                    &fixed_hex(&input["create_pop_message"], "create pop message")?,
                    u64_of(&input["i"])?,
                ),
                _ => return Err(format!("unsupported address case {compute}")),
            };
            matches(address.0 .0 == fixed_hex(output, "address")?, "address")
        }
        "05-pq-signatures" => {
            let valid = seth_pq::account::verify(
                byte(&input["alg_id"])?,
                &hex_value(&input["public_key"])?,
                &hex_value(&input["message"])?,
                &hex_value(&input["signature"])?,
            );
            matches(output.as_bool() == Some(valid), "signature validity")
        }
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
                message == fixed_hex(output.get("message").ok_or("missing message")?, "message")?,
                "validator message",
            )?;
            matches(
                seth_pq::account::verify(
                    byte(&output["scheme"])?,
                    &hex_value(&output["public_key"])?,
                    &message,
                    &hex_value(&output["signature"])?,
                ),
                "validator signature",
            )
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

fn registry_gas(case: &Value) -> Result<(), String> {
    let input = &case["input"];
    let name = case["name"].as_str().ok_or("missing name")?;
    let valid = input["valid"].as_bool().ok_or("missing validity")?;
    let admin = Address::with_last_byte(1);
    let mut params = Params::genesis(0, 0);
    params.admin = admin;
    let mut words = Vec::new();
    let mut data = Vec::new();
    match input["kind"].as_str() {
        Some("grant") => {
            data.push(GRANT);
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
                data.push(seth_sip5::SLH_DSA_SHAKE_192F);
            }
        }
        _ => return Err("unknown registry call kind".into()),
    }
    words.extend(params.words());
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
    let state = FlatState::with_account(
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
    let intrinsic = 21_000
        + data
            .iter()
            .map(|&b| if b == 0 { 4 } else { 16 })
            .sum::<u64>();
    let result = seth_engine::call(
        &env,
        &state,
        &Registry::new(&NoNatives, true),
        TxEnv {
            caller: admin,
            kind: TxKind::Call(REGISTRY),
            data: data.into(),
            gas_limit: 1_000_000,
            ..TxEnv::default()
        },
    )
    .map_err(|err| err.to_string())?;
    let want = intrinsic + u64_of(&case["output"])?;
    let have = result.tx_gas_used();
    matches(
        result.is_success() == valid && have == want,
        &format!(
            "registry validity {}, gas {have}, expected {valid}/{want}",
            result.is_success()
        ),
    )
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

fn batch(compute: &str, input: &Value, output: &Value) -> Result<(), String> {
    match compute {
        "batch_root" => {
            let leaves = input["leaves"]
                .as_array()
                .ok_or("missing leaves")?
                .iter()
                .map(|leaf| fixed_hex(leaf, "leaf").map(B256::from))
                .collect::<Result<Vec<_>, _>>()?;
            matches(
                batch_root(&leaves).0 == fixed_hex(output, "batch root")?,
                "batch root",
            )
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
            matches(
                message.map(|hash| hash.0) == Some(fixed_hex(output, "batch message")?),
                compute,
            )
        }
        "batch_submission" => {
            let txs = input["transactions"]
                .as_array()
                .ok_or("missing transactions")?
                .iter()
                .map(hex_value)
                .collect::<Result<Vec<_>, _>>()?;
            let raw = hex_value(output)?;
            matches(
                encode_batch(&txs) == raw && decode_batch(&raw) == Some(txs),
                "batch submission",
            )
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
            matches(output.as_bool() == Some(whole), "whole batch")
        }
        "relay_members" => relay_members(input, output),
        "member_shares" => member_shares(input, output),
        _ => Err(format!("unsupported batch case {compute}")),
    }
}

fn relay_members(input: &Value, output: &Value) -> Result<(), String> {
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
    matches(
        *output == json!({"whole": whole, "members": positions}),
        "proposed relay membership",
    )
}

fn member_shares(input: &Value, output: &Value) -> Result<(), String> {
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
    matches(
        *output == json!({"paid": paid, "balances": balances}),
        "proposed relay share",
    )
}

fn registry(compute: &str, input: &Value, output: &Value) -> Result<(), String> {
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
            let raw = hex_value(output)?;
            return matches(
                raw.split_first() == Some((&GRANT, terms.as_slice()))
                    && grant_words(1, &terms).is_some(),
                "grant call",
            );
        }
        "registry_call" => {
            let raw = hex_value(&input["call_data"])?;
            let ty = fixed_hex::<1>(&input["tx_type"], "transaction type")?[0];
            let registry_tx = matches!(
                ty,
                seth_sip5::SET_PQ_KEY_TX_TYPE | seth_sip5::CREATE_PQ_ACCOUNT_TX_TYPE
            ) && ["outermost", "from_payer", "own_envelope"]
                .iter()
                .all(|field| input[field].as_bool() == Some(true));
            let disallowed_frame = ["read_only", "delegate_call"]
                .iter()
                .any(|field| input[field].as_bool() == Some(true));
            let dispatch = match output.as_str() {
                Some("envelope") => RegistryCall::Envelope,
                Some("governance") => RegistryCall::Governance,
                Some("grant") => RegistryCall::Grant,
                Some("halt") => RegistryCall::Halt,
                _ => return Err("unknown registry dispatch".into()),
            };
            return matches(
                registry_call(disallowed_frame, registry_tx, &raw) == dispatch,
                "registry dispatch",
            );
        }
        "governance_call" => {
            let op = byte(&input["op"])?;
            let mut calldata = vec![GOVERN, op];
            if op == 2 {
                calldata.extend_from_slice(&u64_of(&input["at"])?.to_be_bytes());
            }
            calldata.push(byte(&input["alg_id"])?);
            return matches(calldata == hex_value(output)?, "governance call data");
        }
        "governance_enable" => {
            let mut params = params(input)?;
            let raw = hex_value(&input["call_data"])?;
            let outcome = update_governance(&mut params, 0, &raw);
            if output.as_str() == Some("revert") {
                return matches(outcome.is_err(), "governance revert");
            }
            outcome?;
            params.words()
        }
        _ => return Err(format!("unsupported registry case {compute}")),
    };
    let expected = output
        .as_array()
        .ok_or("missing storage words")?
        .iter()
        .map(|word| {
            Ok((
                U256::from_be_bytes(fixed_hex::<32>(&word["slot"], "slot")?),
                U256::from_be_bytes(fixed_hex::<32>(&word["value"], "value")?),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    matches(got == expected, "storage words")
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

fn transaction(input: &Value, output: &Value) -> Result<(), String> {
    let raw = hex_value(&input["encoding"])?;
    let decoded = Tx::decode(&raw);
    if let Some(valid) = output["valid"].as_bool() {
        matches(decoded.is_ok() == valid, "transaction decoding")?;
        if let Some(has_message) = output["has_message"].as_bool() {
            let tx = decoded.map_err(|err| err.to_string())?;
            matches(
                (tx.hash_id() == KECCAK_256) == has_message,
                "message availability",
            )?;
        }
        return Ok(());
    }
    let tx = decoded.map_err(|err| err.to_string())?;
    matches(tx.encode() == raw, "transaction encoding")?;
    matches(
        tx.auth_bytes() == u64_of(&output["auth_bytes"])?,
        "authentication bytes",
    )?;
    let message = match &tx {
        Tx::Auth(auth) => {
            matches(
                auth.surcharge() == u64_of(&output["surcharge"])?,
                "surcharge",
            )?;
            if let Some(messages) = output["authorization_messages"].as_array() {
                let expected: Vec<[u8; 32]> = messages
                    .iter()
                    .map(|message| fixed_hex(message, "authorization message"))
                    .collect::<Result<_, _>>()?;
                matches(
                    auth.pq_tuples().map(|tuple| tuple.message().0).eq(expected),
                    "authorization messages",
                )?;
            }
            auth.message()
        }
        Tx::SetKey(tx) => {
            matches(
                tx.binding_message().0 == fixed_hex(&output["binding_message"], "binding message")?,
                "binding message",
            )?;
            matches(
                tx.pop_message().0
                    == fixed_hex(&output["pop_message"], "proof-of-possession message")?,
                "proof-of-possession message",
            )?;
            tx.message()
        }
        Tx::Create(tx) => {
            matches(
                tx.pop_message().0
                    == fixed_hex(&output["pop_message"], "proof-of-possession message")?,
                "proof-of-possession message",
            )?;
            tx.message()
        }
    };
    matches(
        message.0 == fixed_hex(&output["message"], "transaction message")?,
        "transaction message",
    )
}

fn byte(value: &Value) -> Result<u8, String> {
    u8::try_from(u64_of(value)?).map_err(|e| e.to_string())
}

fn matches(equal: bool, what: &str) -> Result<(), String> {
    equal.then_some(()).ok_or_else(|| format!("{what} differs"))
}
