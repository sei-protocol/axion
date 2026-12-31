//! Axion PQ authorizes against the state after begin-block and before
//! transaction execution, including the registry written by genesis setup.
use super::*;
use axion_engine::EngineError;
use axion_pq_auth::state::Params;

/// Whether SIP-5 is active at `pre`. A block on such a chain is not valid with
/// a transaction that it would drop elsewhere, nor with a classical one.
pub(super) fn active(
    pre: &dyn PreState,
    txs: &[DecodedTx],
    dropped: &[Dropped],
) -> Result<bool, BlockError> {
    // A chain that never wrote the registry's parameters has no registry.
    let params = Params::read(|slot| pre.storage(REGISTRY, slot));
    let active =
        params.map_err(|e| BlockError::Engine(EngineError::State(e)))? != Params::inactive();
    if active {
        if let Some(tx) = dropped.first() {
            return Err(tx.clone().into());
        }
        if let Some((index, tx)) = txs.iter().enumerate().find(|(_, tx)| tx.pq.is_none()) {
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
    if !active {
        let mut auth = Authorization::default();
        if input.txs().iter().any(|tx| tx.pq.is_some()) {
            let why = "unsupported transaction type";
            let refused = |tx: &DecodedTx| tx.pq.is_some().then_some(why);
            auth.refused = input.txs().iter().map(refused).collect();
        }
        return Ok(auth);
    }
    if let Input::Cut(cut) = input {
        cut.candidates(env.base_fee);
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

// A Sedna coding group can contain many individually signed transactions.
// Only SIP-5 batch leaders need lists of member positions and references.
enum Unit<'a> {
    Single(usize),
    Batch {
        indices: Vec<usize>,
        members: Vec<&'a DecodedTx>,
    },
}

impl Unit<'_> {
    fn indices(&self) -> &[usize] {
        match self {
            Self::Single(i) => std::slice::from_ref(i),
            Self::Batch { indices, .. } => indices,
        }
    }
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
    // Each leader names its own members. A follower has no signature or
    // proof field, so its signing hash identifies its entire envelope.
    let followers =
        axion_evm_tx::Followers::new(txs, &params, env.number, slot).map_err(EngineError::State)?;
    let units: Vec<_> = txs
        .par_iter()
        .enumerate()
        .filter_map(|(i, tx)| {
            let Some(lead) = axion_evm_tx::batch_member(tx) else {
                return Some(Unit::Single(i));
            };
            if !lead.leads() {
                return None;
            }
            let mut unit = Vec::with_capacity(1 + lead.leaves.len() / 32);
            unit.push(i);
            for j in followers.indices(lead) {
                if ordered && j <= unit[unit.len() - 1] {
                    break;
                }
                unit.push(j);
            }
            let members = unit.iter().map(|&i| &txs[i]).collect();
            Some(Unit::Batch {
                indices: unit,
                members,
            })
        })
        .collect();
    // Three passes, so that a unit's signatures are verified only once its
    // bytes are counted, and the bytes of a failed signature stay counted:
    // what verifies no signature, in parallel; the budget, in block order;
    // the signatures of what fits, in parallel.
    let batches = axion_evm_tx::batches_at(h_batch, env.number);
    let checks: Vec<_> = units
        .par_iter()
        .map(|unit| {
            if matches!(unit, Unit::Batch { .. }) && !batches {
                return Ok(Err(axion_evm_tx::BEFORE_BATCHES));
            }
            let first = &txs[unit.indices()[0]];
            if first.pq.is_some() {
                let sender = state.account_without_code(Address::from(first.sender))?;
                if first.nonce() < sender.map_or(0, |account| account.nonce) {
                    return Ok(Err("transaction below its sender's nonce"));
                }
            }
            if let Unit::Batch { members, .. } = unit {
                if axion_evm_tx::batch_len(members) == members.len() {
                    return followers.check(members, &params, env.number, slot);
                }
            }
            axion_evm_tx::check(first, &params, env.number, slot)
        })
        .collect();
    let mut budget = params.max_auth_bytes_per_block;
    let mut fits = Vec::with_capacity(units.len());
    // Several leaders can name one follower, which is debited once. Its
    // bytes, never zero, are saved so later leaders subtract them.
    let mut debited = vec![0; txs.len()];
    for (check, unit) in checks.into_iter().zip(&units) {
        fits.push(check.map_err(EngineError::State)?.and_then(|checked| {
            let followers = &unit.indices()[1..];
            let paid: u64 = followers.iter().map(|&i| debited[i]).sum();
            let cost = checked.auth_bytes() - paid;
            if !axion_pq_auth::auth::debit(&mut budget, cost) {
                return Err("MaxPQAuthBytesPerBlock reached");
            }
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
        for &i in unit.indices() {
            // Several leaders may name the same follower. A successful
            // authorization is sufficient, regardless of their order.
            if refused[i].is_some() {
                refused[i] = why;
            }
        }
        if let Unit::Batch { indices, .. } = unit {
            if !ordered && why.is_none() && indices.len() > 1 {
                whole.push(indices);
            }
        }
    }
    Ok(Authorization { refused, whole })
}
