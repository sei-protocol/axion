//! staking's view methods, as sei-chain's `query.go` answers them.

use alloy_primitives::{Address, U256};

use super::dec::{self, Wide};
use super::delegation::{ERR_NO_DELEGATION, ERR_NO_VALIDATOR_FOUND};
use super::methods::{halt, Query, Stop, Value};
use super::staged::STAGED_DELEGATE;
use super::storage::{
    at, validator_base, Queue, StakingStore, Validator, V_COMMISSION_MAX_CHANGE,
    V_COMMISSION_MAX_RATE, V_COMMISSION_RATE, V_COMMISSION_UPDATE, V_DETAILS, V_IDENTITY,
    V_MONIKER, V_SECURITY_CONTACT, V_WEBSITE,
};
use super::{bonded_escrow, not_bonded_escrow};
use crate::abi::{encode, Token};
use crate::solstorage::{member_address, Set};

/// The most entries a page holds: x/staking's default.
const PAGE_LIMIT: u64 = 100;
/// The bytes of a page key: the big-endian index of the page's first entry.
const PAGE_KEY_LEN: usize = 8;

const ERR_INVALID_PAGE_KEY: &str = "invalid page key";
const ERR_NO_UNBONDING_DELEGATION: &str = "no unbonding delegation found";

pub(super) fn check_page_key(key: &[u8]) -> Result<(), String> {
    if !key.is_empty() && key.len() != PAGE_KEY_LEN {
        return Err(ERR_INVALID_PAGE_KEY.into());
    }
    Ok(())
}

/// The indexes `[start, end)` of the page of `[first, last)` that `key`
/// begins, and the key of the next page, empty after the last.
fn page_from(first: u64, last: u64, key: &[u8]) -> Result<(u64, u64, Vec<u8>), Stop> {
    check_page_key(key).map_err(halt)?;
    let start = match <[u8; PAGE_KEY_LEN]>::try_from(key) {
        Ok(key) => first.max(u64::from_be_bytes(key)),
        Err(_) => first,
    };
    if start > last {
        return Err(halt(ERR_INVALID_PAGE_KEY));
    }
    if last - start > PAGE_LIMIT {
        let end = start + PAGE_LIMIT;
        return Ok((start, end, end.to_be_bytes().to_vec()));
    }
    Ok((start, last, Vec::new()))
}

fn page(st: &mut StakingStore<'_>, set: Set, key: &[u8]) -> Result<(u64, u64, Vec<u8>), Stop> {
    let total = set.len(&mut st.s);
    page_from(0, total, key)
}

/// A validator as the ABI's `Validator` tuple.
struct ValidatorData {
    words: [U256; 6],
    description: [String; 5],
    tail: [U256; 7],
}

impl ValidatorData {
    fn token(&self) -> Token<'_> {
        let mut items: Vec<Token<'_>> = self.words.iter().map(|w| Token::Uint(*w)).collect();
        items.push(Token::Tuple(
            self.description.iter().map(|s| Token::String(s)).collect(),
        ));
        items.extend(self.tail.iter().map(|w| Token::Uint(*w)));
        Token::Tuple(items)
    }
}

fn validator_data(st: &mut StakingStore<'_>, op: Address, v: &Validator) -> ValidatorData {
    let base = validator_base(op);
    let mut string = |m| st.s.string(at(base, m)).unwrap_or_default();
    let description = [
        string(V_MONIKER),
        string(V_IDENTITY),
        string(V_WEBSITE),
        string(V_SECURITY_CONTACT),
        string(V_DETAILS),
    ];
    ValidatorData {
        words: [
            address_word(op),
            U256::from_be_bytes(v.consensus_pubkey.0),
            U256::from(v.jailed),
            U256::from(v.status),
            v.tokens,
            v.delegator_shares,
        ],
        description,
        tail: [
            U256::from(v.unbonding_height),
            U256::from(v.unbonding_time),
            st.s.u256(at(base, V_COMMISSION_RATE)),
            st.s.u256(at(base, V_COMMISSION_MAX_RATE)),
            st.s.u256(at(base, V_COMMISSION_MAX_CHANGE)),
            U256::from(st.s.u64(at(base, V_COMMISSION_UPDATE), V_COMMISSION_UPDATE.1)),
            v.min_self_delegation,
        ],
    }
}

fn address_word(a: Address) -> U256 {
    U256::from_be_bytes(a.into_word().0)
}

fn delegation_data(delegator: Address, op: Address, shares: U256, v: &Validator) -> [U256; 4] {
    let balance: U256 = (v.tokens_from_shares(shares) / Wide::from(dec::ONE)).wrapping_to();
    [address_word(delegator), address_word(op), shares, balance]
}

fn words(w: &[U256]) -> Token<'static> {
    Token::Tuple(w.iter().map(|w| Token::Uint(*w)).collect())
}

fn validator_of(st: &mut StakingStore<'_>, op: Address) -> Result<Validator, Stop> {
    st.validator(op)
        .ok_or_else(|| halt(format!("{ERR_NO_VALIDATOR_FOUND}: {op}")))
}

fn no_delegation(delegator: Address, op: Address) -> Stop {
    halt(format!(
        "{ERR_NO_DELEGATION}: delegator {delegator}, validator {op}"
    ))
}

fn pack_validator(st: &mut StakingStore<'_>, op: Address) -> Result<Vec<u8>, Stop> {
    let v = validator_of(st, op)?;
    Ok(encode(&[validator_data(st, op, &v).token()]))
}

fn pack_validators(set: &[ValidatorData], next: &[u8]) -> Vec<u8> {
    encode(&[
        Token::Array(set.iter().map(ValidatorData::token).collect()),
        Token::Bytes(next),
    ])
}

fn pack_delegations(set: &[[U256; 4]], next: &[u8]) -> Vec<u8> {
    encode(&[
        Token::Array(set.iter().map(|d| words(d)).collect()),
        Token::Bytes(next),
    ])
}

/// Answers query `q` with `args`.
pub(super) fn run(st: &mut StakingStore<'_>, q: Query, args: &[Value]) -> Result<Vec<u8>, Stop> {
    match q {
        Query::Delegation => {
            let (delegator, op) = (args[0].address(), args[1].address());
            let (shares, found) = st.delegation(delegator, op);
            if !found {
                return Err(no_delegation(delegator, op));
            }
            let v = validator_of(st, op)?;
            Ok(encode(&[words(&delegation_data(
                delegator, op, shares, &v,
            ))]))
        }
        Query::Validator => pack_validator(st, args[0].address()),
        Query::Validators => {
            let status = args[0].word().to::<u8>();
            let set = StakingStore::validator_set();
            let (start, end, next) = page(st, set, args[1].bytes())?;
            let mut out = Vec::new();
            for i in start..end {
                let op = member_address(set.at(&mut st.s, i));
                match st.validator(op) {
                    Some(v) if status == 0 || v.status == status => {
                        out.push(validator_data(st, op, &v))
                    }
                    _ => {}
                }
            }
            Ok(pack_validators(&out, &next))
        }
        Query::ValidatorDelegations => {
            let op = args[0].address();
            let delegators = StakingStore::delegators(op);
            let (start, end, next) = page(st, delegators, args[1].bytes())?;
            let v = st.validator(op);
            if v.is_none() && end > start {
                return Err(halt(format!("{ERR_NO_VALIDATOR_FOUND}: {op}")));
            }
            let v = v.unwrap_or_default();
            let mut out = Vec::new();
            for i in start..end {
                let delegator = member_address(delegators.at(&mut st.s, i));
                let (shares, _) = st.delegation(delegator, op);
                out.push(delegation_data(delegator, op, shares, &v));
            }
            Ok(pack_delegations(&out, &next))
        }
        Query::DelegatorDelegations => {
            let delegator = args[0].address();
            let ops = StakingStore::delegated_validators(delegator);
            let (start, end, next) = page(st, ops, args[1].bytes())?;
            let mut out = Vec::new();
            for i in start..end {
                let op = member_address(ops.at(&mut st.s, i));
                let v = validator_of(st, op)?;
                let (shares, _) = st.delegation(delegator, op);
                out.push(delegation_data(delegator, op, shares, &v));
            }
            Ok(pack_delegations(&out, &next))
        }
        Query::DelegatorValidator => {
            let (delegator, op) = (args[0].address(), args[1].address());
            if !st.delegation(delegator, op).1 {
                return Err(no_delegation(delegator, op));
            }
            pack_validator(st, op)
        }
        Query::DelegatorValidators => {
            let delegator = args[0].address();
            let ops = StakingStore::delegated_validators(delegator);
            let (start, end, next) = page(st, ops, args[1].bytes())?;
            let mut out = Vec::new();
            for i in start..end {
                let op = member_address(ops.at(&mut st.s, i));
                let v = validator_of(st, op)?;
                out.push(validator_data(st, op, &v));
            }
            Ok(pack_validators(&out, &next))
        }
        Query::UnbondingDelegation => {
            let (delegator, op) = (args[0].address(), args[1].address());
            let entries = st.unbonding_entries(delegator, op).map_err(halt)?;
            if entries.is_empty() {
                return Err(halt(format!(
                    "{ERR_NO_UNBONDING_DELEGATION}: delegator {delegator}, validator {op}"
                )));
            }
            let entries = entries
                .iter()
                .map(|e| {
                    words(&[
                        U256::from(e.creation_height),
                        U256::from(e.completion_time),
                        e.initial_balance,
                        e.balance,
                    ])
                })
                .collect();
            Ok(encode(&[Token::Tuple(vec![
                Token::Uint(address_word(delegator)),
                Token::Uint(address_word(op)),
                Token::Array(entries),
            ])]))
        }
        Query::StagedOperations => {
            let delegator = args[0].address();
            st.queue(Queue::STAGED).check().map_err(halt)?;
            let (head, tail) = (
                st.queue(Queue::STAGED).head(),
                st.queue(Queue::STAGED).tail(),
            );
            let (start, end, next) = page_from(head, tail, args[1].bytes())?;
            let mut out = Vec::new();
            for i in start..end {
                let e = st.queue(Queue::STAGED).entry(i);
                let op = st.staged_operation(e);
                if !delegator.is_zero() && op.delegator != delegator {
                    continue;
                }
                let (amount, shares) = if op.kind == STAGED_DELEGATE {
                    (op.amount, U256::ZERO)
                } else {
                    let v = validator_of(st, op.validator)?;
                    (v.unbonded_tokens(op.amount), op.amount)
                };
                out.push([
                    U256::from(op.epoch),
                    U256::from(op.kind),
                    address_word(op.delegator),
                    address_word(op.validator),
                    address_word(op.dst_validator),
                    amount,
                    shares,
                ]);
            }
            Ok(encode(&[
                Token::Array(out.iter().map(|o| words(o)).collect()),
                Token::Bytes(&next),
            ]))
        }
        Query::Pool => {
            let not_bonded = st.s.state.balance(not_bonded_escrow());
            let bonded = st.s.state.balance(bonded_escrow());
            Ok(encode(&[words(&[not_bonded, bonded])]))
        }
        Query::Params => {
            let p = st.params();
            Ok(encode(&[words(&[
                U256::from(p.unbonding_time),
                U256::from(p.max_validators),
                U256::from(p.max_entries),
                p.max_voting_power_ratio,
                p.max_voting_power_enforcement_threshold,
            ])]))
        }
    }
}
