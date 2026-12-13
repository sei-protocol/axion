//! SIP-5 uses the parent registry to decide activation, then authorizes
//! against the state after begin-block and before transaction execution.
use super::*;
use seth_engine::EngineError;
use seth_sip5::state::Params;

pub(super) fn active(pre: &dyn PreState, txs: &[DecodedTx]) -> Result<bool, BlockError> {
    // A chain that never wrote the registry's parameters has no registry.
    let params = Params::read(|slot| pre.storage(REGISTRY, slot));
    let active =
        params.map_err(|e| BlockError::Engine(EngineError::State(e)))? != Params::inactive();
    // Until SIP-5 is active its transactions are of no type the chain has.
    if let Some((index, tx)) = txs.iter().enumerate().find(|(_, tx)| tx.pq.is_some()) {
        if !active {
            return Err(unsupported_type(index, tx));
        }
    }
    Ok(active)
}

pub(super) fn authorize(
    input: &mut Input<'_>,
    env: &Env,
    start: &dyn PreState,
    h_batch: Option<u64>,
    active: bool,
) -> Result<Authorization, BlockError> {
    if let Input::Cut(cut) = input {
        if active {
            cut.candidates(env.base_fee);
        }
    }
    unauthorized(
        env,
        input.txs(),
        start,
        h_batch,
        matches!(input, Input::Ordered(_)),
    )
    .map_err(BlockError::Engine)
}

/// Why SIP-5 refuses each of `txs` in the block at `env`, `None` for one it
/// permits; empty when it permits all. Every signature is checked against
/// the registry as `state` has it when the block begins, so the checks run
/// in parallel and a binding takes effect in the block after the one that
/// writes it. The registry itself checks a `SetPQKeyTx` or
/// `CreatePQAccountTx` again as it runs.
///
/// `MaxPQAuthBytesPerBlock` bounds the signature bytes the block verifies,
/// whether or not they verify: a refusal that verified nothing uses none.
fn unauthorized(
    env: &Env,
    txs: &[DecodedTx],
    state: &dyn PreState,
    h_batch: Option<u64>,
    ordered: bool,
) -> Result<Authorization, EngineError> {
    let slot = |slot| state.storage(REGISTRY, slot);
    let params = Params::read(slot).map_err(EngineError::State)?;
    if params == Params::inactive() && txs.iter().all(|tx| tx.pq.is_none()) {
        return Ok(Authorization::default());
    }
    // Each leader names its own members. A follower has no signature or
    // proof field, so its signing hash identifies its entire envelope.
    let followers =
        seth_evm_tx::Followers::new(txs, &params, env.number, slot).map_err(EngineError::State)?;
    let mut units = Vec::with_capacity(txs.len());
    for (i, tx) in txs.iter().enumerate() {
        let Some(lead) = seth_evm_tx::batch_member(tx) else {
            units.push(vec![i]);
            continue;
        };
        if !lead.leads() {
            continue;
        }
        let mut unit = vec![i];
        for j in followers.indices(lead) {
            if ordered && j <= unit[unit.len() - 1] {
                break;
            }
            unit.push(j);
        }
        units.push(unit);
    }
    // Three passes, so that a unit's signatures are verified only once its
    // bytes are counted, and the bytes of a failed signature stay counted:
    // what verifies no signature, in parallel; the budget, in block order;
    // the signatures of what fits, in parallel.
    let members: Vec<Vec<&DecodedTx>> = units
        .iter()
        .map(|unit| unit.iter().map(|&i| &txs[i]).collect())
        .collect();
    let batches = seth_evm_tx::batches_at(h_batch, env.number);
    let checks: Vec<_> = members
        .par_iter()
        .map(|members| {
            if seth_evm_tx::batch_of(members[0]).is_some() && !batches {
                return Ok(Err(seth_evm_tx::BEFORE_BATCHES));
            }
            let first = members[0];
            if first.pq.is_some() {
                let sender = state.account_without_code(Address::from(first.sender))?;
                if first.nonce() < sender.map_or(0, |account| account.nonce) {
                    return Ok(Err("transaction below its sender's nonce"));
                }
            }
            if seth_evm_tx::batch_len(members) != members.len() {
                return seth_evm_tx::check(first, &params, env.number, slot);
            }
            followers.check(members, &params, env.number, slot)
        })
        .collect();
    let mut budget = params.max_auth_bytes_per_block;
    let mut fits = Vec::with_capacity(units.len());
    // Several leaders can name one follower, which is debited once. Its
    // bytes, never zero, are saved so later leaders subtract them.
    let mut debited = vec![0; txs.len()];
    for (check, unit) in checks.into_iter().zip(&units) {
        fits.push(check.map_err(EngineError::State)?.and_then(|checked| {
            let followers = &unit[1..];
            let paid: u64 = followers.iter().map(|&i| debited[i]).sum();
            let cost = checked.auth_bytes() - paid;
            if cost > budget {
                return Err("MaxPQAuthBytesPerBlock reached");
            }
            budget -= cost;
            for &i in followers {
                if debited[i] == 0 {
                    debited[i] = txs[i]
                        .pq
                        .as_ref()
                        .expect("checked batch member")
                        .auth_bytes();
                }
            }
            Ok(checked)
        }));
    }
    let verdicts: Vec<_> = fits
        .par_iter()
        .map(|fit| match fit {
            Ok(checked) => checked.verify(&params, env.number, slot).map(Result::err),
            Err(why) => Ok(Some(*why)),
        })
        .collect();
    let mut refused = vec![Some("batched transaction outside its whole batch"); txs.len()];
    let mut whole = Vec::new();
    for (verdict, unit) in verdicts.into_iter().zip(units) {
        let why = verdict.map_err(EngineError::State)?;
        for &i in &unit {
            // Several leaders may name the same follower. A successful
            // authorization is sufficient, regardless of their order.
            if refused[i].is_some() {
                refused[i] = why;
            }
        }
        if !ordered && why.is_none() && unit.len() > 1 {
            whole.push(unit);
        }
    }
    Ok(Authorization { refused, whole })
}
