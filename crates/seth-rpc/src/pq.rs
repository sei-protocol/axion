//! SIP-5's informational RPC, and the MAC parameters an account needs to
//! set up tag keys. They read the head state.

use alloy_primitives::{Address, U256};
use serde_json::{json, Value};
use seth_executor::StateReadError;
use seth_pq::registry::{self, Slots, REGISTRY};
use seth_pq::sip5::{Mode, ML_DSA_44_ID, NO_CUTOFF, SLH_DSA_SHA2_128S_ID};

use crate::{address, arg, data, head_state, invalid, quantity, state_failed, Chain, RpcResult};

struct Head<'a>(&'a dyn Chain);

impl Slots<StateReadError> for Head<'_> {
    fn read(&self, slot: U256) -> Result<U256, StateReadError> {
        let slot = slot.to_be_bytes();
        let value = self.0.state().storage(&REGISTRY.into_array(), &slot)?;
        Ok(U256::from_be_bytes(value))
    }
}

/// A height, or `null` for never.
fn height(height: u64) -> Value {
    match height {
        NO_CUTOFF => Value::Null,
        height => quantity(height),
    }
}

pub(crate) fn binding(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let account = Address::from(address(arg(args, 0)?)?);
    head_state(node, args.get(1))?;
    let spec = node.chain().pq;
    let found = registry::binding(&Head(node), account).map_err(state_failed)?;
    let Some(binding) = found else {
        return Ok(Value::Null);
    };
    let mac = registry::mac_account(&Head(node), account).map_err(state_failed)?;
    Ok(json!({
        "algId": quantity(binding.alg_id),
        "publicKey": data(&binding.pk),
        "migrationNonce": quantity(binding.migration_nonce),
        "activateHeight": quantity(binding.activate_height),
        "transitionMode": quantity(binding.transition_mode),
        "algorithmDisabledAt": height(spec.ml_dsa_44_disabled_at),
        "mac": mac.map(|mac| json!({
            "committeeId": data(&mac.committee_id),
            "perTxCap": quantity(mac.per_tx_cap),
            "epochCap": quantity(mac.epoch_cap),
            "spentEpoch": quantity(mac.spent_epoch),
            "spent": quantity(mac.spent),
        })),
    }))
}

pub(crate) fn mode(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let account = Address::from(address(arg(args, 0)?)?);
    head_state(node, args.get(1))?;
    let spec = node.chain().pq;
    // The mode of a transaction in the next block.
    let next = node.head().number + 1;
    if !spec.registering(next) {
        return Ok(json!("LEGACY"));
    }
    let binding = registry::binding(&Head(node), account).map_err(state_failed)?;
    let h_q = registry::h_q(&Head(node), spec.h_q).map_err(state_failed)?;
    let mode = Mode::at(binding.as_ref(), next, h_q, spec.ml_dsa_44_disabled_at);
    Ok(json!(match mode {
        Mode::Legacy => "LEGACY",
        Mode::LegacyOrDual => "LEGACY_OR_DUAL",
        Mode::LegacyOrPq => "LEGACY_OR_PQ",
        Mode::DualOnly => "DUAL_ONLY",
        Mode::PqOnly => "PQ_ONLY",
        Mode::Invalid => "INVALID",
        Mode::AlgorithmDisabled => "ALGORITHM_DISABLED",
    }))
}

pub(crate) fn parameters(node: &dyn Chain, args: &[Value]) -> RpcResult {
    head_state(node, args.first())?;
    let spec = node.chain().pq;
    let h_q = registry::h_q(&Head(node), spec.h_q).map_err(state_failed)?;
    Ok(json!({
        "hReg": height(spec.h_reg),
        "hQ": height(h_q),
        "gCutoffNotice": quantity(spec.cutoff_notice),
        "allowedPQAlgorithms": [quantity(ML_DSA_44_ID), quantity(SLH_DSA_SHA2_128S_ID)],
        "algorithmDeprecations": {
            "0x1": height(spec.ml_dsa_44_disabled_at),
            "0x2": height(NO_CUTOFF),
        },
        "maxPQAuthBytesPerBlock": quantity(spec.max_auth_bytes_per_block),
        "maxPQCreateProbes": quantity(spec.max_create_probes),
    }))
}

pub(crate) fn mac_parameters(node: &dyn Chain, _: &[Value]) -> RpcResult {
    let spec = node.chain().pq;
    if !spec.mac.enabled() {
        return Ok(Value::Null);
    }
    let validators: Vec<Value> = node
        .mac_committee()
        .iter()
        .map(|(key, kem)| json!({ "key": data(key), "kem": data(kem) }))
        .collect();
    Ok(json!({
        "committeeId": data(&spec.mac.committee_id),
        "accept": spec.mac.accept,
        "tagBits": spec.mac.tag_bits,
        "epochBlocks": quantity(spec.mac_epoch_blocks),
        "ratchetEpochs": quantity(spec.mac_ratchet_epochs),
        "epoch": quantity(spec.mac_epoch(node.head().number + 1)),
        "validators": validators,
    }))
}

/// `Session[address]`, or `null` if the account never opened one.
pub(crate) fn session(node: &dyn Chain, args: &[Value]) -> RpcResult {
    let account = Address::from(address(arg(args, 0)?)?);
    head_state(node, args.get(1))?;
    let found = seth_pq::session::session(&Head(node), account).map_err(state_failed)?;
    Ok(found.map_or(Value::Null, |session| {
        json!({
            "open": session.open,
            "sid": quantity(session.sid),
            "index": quantity(session.index),
            "end": quantity(session.end),
            "expiry": quantity(session.expiry),
            "migrationNonce": quantity(session.migration_nonce),
            "anchor": data(&session.anchor),
        })
    }))
}

/// Gives `sender` the key of its admission tags at this validator, whose
/// consensus key and that key are `keys`, if its binding signed for it.
/// PINNED: the key crosses the RPC's transport in the clear; a network
/// would encapsulate it to a key of the account's.
pub(crate) fn session_hello(
    node: &dyn Chain,
    sender: [u8; 20],
    (validator, key): ([u8; 32], [u8; 32]),
    signature: &[u8],
) -> RpcResult {
    let sender = Address::from(sender);
    let binding = registry::binding(&Head(node), sender).map_err(state_failed)?;
    let binding = binding.ok_or_else(|| crate::failed("the account has no binding"))?;
    let message = seth_pq::session::hello_message(node.chain().chain_id, sender, &validator);
    if !seth_pq::sip5::verify(binding.alg_id, &binding.pk, &message, signature) {
        return Err(crate::failed("the binding did not sign the hello"));
    }
    Ok(json!({ "validator": data(&validator), "key": data(&key) }))
}

/// For each `[address, [seq, ..]]` asked: the account's session and the
/// hashes committed to each sequence number that wait for its reveal, in
/// the order a reveal considers them.
pub(crate) fn session_pending(node: &dyn Chain, args: &[Value]) -> RpcResult {
    use seth_pq::session;
    let asked = arg(args, 0)?
        .as_array()
        .ok_or_else(|| invalid("not a list"))?;
    let mut budget = 1usize << 16;
    let mut out = Vec::with_capacity(asked.len());
    for pair in asked {
        let account = Address::from(address(&pair[0])?);
        let found = session::session(&Head(node), account).map_err(state_failed)?;
        let Some(live) = found else {
            out.push(Value::Null);
            continue;
        };
        let mut pending = Vec::new();
        for seq in pair[1].as_array().into_iter().flatten() {
            budget = budget.checked_sub(1).ok_or_else(|| invalid("too many"))?;
            let seq = seq.as_u64().unwrap_or(0) as u32;
            let entries =
                session::pending(&Head(node), account, live.sid, seq).map_err(state_failed)?;
            pending.push(entries.iter().map(|e| data(&e.h)).collect::<Vec<_>>());
        }
        out.push(
            json!({ "sid": live.sid, "index": live.index, "open": live.open, "pending": pending }),
        );
    }
    Ok(Value::Array(out))
}
