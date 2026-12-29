//! sei-chain's gov contract at `0x1006`: proposals, deposits and votes,
//! tallied at end block over the validators' `evm_voter` addresses.

pub mod content;
mod end;
mod store;
mod strict;
mod tally;
pub mod types;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use alloy_primitives::{address, keccak256, Address, Bytes, Log, B256, U256};
use alloy_sol_types::abi::TokenSeq;
use alloy_sol_types::sol_data::{self, Array, Bool, Int, Uint};
use alloy_sol_types::SolValue;
use axion_engine::{NativeCall, NativeOutcome, NativeState};

use crate::abi;
use crate::params::{self, Gov};
use crate::solstorage::{address_key, member_address};
use crate::upgrade;
use content::Content;
pub use end::Failure;
use store::{valid_option, GovStore, Proposal, WeightedVote, DEPOSIT_QUEUE, VOTING_QUEUE};
pub use store::{
    STATUS_DEPOSIT_PERIOD, STATUS_FAILED, STATUS_PASSED, STATUS_REJECTED, STATUS_VOTING_PERIOD,
};
use strict::Strict;
use types::*;

pub const ADDRESS: Address = address!("0000000000000000000000000000000000001006");

const MAX_VOTE_OPTIONS: u64 = 4;
const MAX_DEPOSITORS: u64 = 200;
const DEC_ONE: u64 = 1_000_000_000_000_000_000;
const WEI_PER_USEI: u64 = 1_000_000_000_000;
const PAGE_LIMIT: u64 = 100;
const PAGE_KEY_LENGTH: usize = 8;

pub(crate) const UNKNOWN_METHOD_GAS: u64 = 3_000;
const TRANSACTION_GAS: u64 = 2_000;
const TRANSACTION_BYTE_GAS: u64 = 30;
const QUERY_GAS: u64 = 1_000;
const QUERY_BYTE_GAS: u64 = 3;

const AUTHZ_UNSUPPORTED: &str = "gov authorizations are not supported";

/// The account deposits are held in until a proposal settles.
pub fn escrow() -> Address {
    let mut preimage = b"sei.evmonly.escrow".to_vec();
    preimage.extend_from_slice(ADDRESS.as_slice());
    preimage.extend_from_slice(b"deposit");
    Address::from_slice(&keccak256(preimage)[12..])
}

/// The validators that vote, by `evm_voter`, each at its consensus power.
/// When `staking` is true, once staking bonds its first set, votes are weighted
/// by staking's bonded validators and delegations instead of `validators`.
#[derive(Debug, Clone, Default)]
pub struct Electorate {
    validators: Vec<(Address, U256)>,
    staking: bool,
}

impl Electorate {
    pub fn new(voters: impl IntoIterator<Item = (Address, U256)>) -> Self {
        let voters: BTreeMap<_, _> = voters.into_iter().collect();
        Self {
            validators: voters.into_iter().filter(|(_, w)| !w.is_zero()).collect(),
            staking: false,
        }
    }

    /// Switches this electorate to read staking's bonded set once staking starts,
    /// falling back to the genesis `evm_voter` set before then.
    pub fn with_staking(mut self) -> Self {
        self.staking = true;
        self
    }

    pub(crate) fn may_change(&self, closing_epoch: bool, state: &mut dyn NativeState) -> bool {
        if !self.staking {
            return false;
        }
        closing_epoch || !crate::staking::started(state)
    }

    pub(crate) fn bonded_validators(
        &self,
        state: &mut dyn NativeState,
    ) -> Result<Vec<store::ElectorateValidator>, String> {
        if self.staking && crate::staking::started(state) {
            let stakes = crate::staking::bonded_stakes(state)?;
            return Ok(stakes
                .into_iter()
                .filter(|(_, tokens, shares)| !tokens.is_zero() && !shares.is_zero())
                .map(|(operator, tokens, shares)| store::ElectorateValidator {
                    operator,
                    tokens,
                    shares,
                })
                .collect());
        }
        Ok(self
            .validators
            .iter()
            .map(|&(operator, weight)| store::ElectorateValidator {
                operator,
                tokens: weight,
                shares: weight,
            })
            .collect())
    }

    pub(crate) fn delegation_count(&self, state: &mut dyn NativeState, delegator: Address) -> u64 {
        if self.staking && crate::staking::started(state) {
            crate::staking::delegation_count(state, delegator)
        } else {
            0
        }
    }

    pub(crate) fn delegation(
        &self,
        state: &mut dyn NativeState,
        delegator: Address,
        validator: Address,
    ) -> U256 {
        if self.staking && crate::staking::started(state) {
            crate::staking::delegation_shares(state, delegator, validator)
        } else {
            U256::ZERO
        }
    }

    pub(crate) fn delegations(
        &self,
        state: &mut dyn NativeState,
        delegator: Address,
    ) -> Vec<(Address, U256)> {
        if !self.staking || !crate::staking::started(state) {
            return Vec::new();
        }
        let ops = crate::staking::delegator_validators(state, delegator);
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            let shares = crate::staking::delegation_shares(state, delegator, op);
            if !shares.is_zero() {
                out.push((op, shares));
            }
        }
        out
    }
}

/// Freezes `delegator`'s pre-change shares in `validator` for every held
/// electorate that includes `validator` and has not already frozen the pair.
pub fn freeze_delegation(state: &mut dyn NativeState, delegator: Address, validator: Address) {
    let mut g = GovStore::new(state);
    let (first, last) = g.held_electorates();
    if first > last {
        return;
    }
    let mut shares = None;
    let val_key = address_key(validator);
    let del_key = address_key(delegator);
    let mut k = first;
    while k <= last && k - first < store::MAX_HELD_ELECTORATES {
        if g.in_electorate(k, validator)
            && GovStore::frozen_validators(k, delegator)
                .add(&mut g.s, val_key)
                .is_some()
        {
            let s = *shares.get_or_insert_with(|| {
                if crate::staking::started(g.state()) {
                    crate::staking::delegation_shares(g.state(), delegator, validator)
                } else {
                    U256::ZERO
                }
            });
            g.set_frozen_shares(k, delegator, validator, s);
            GovStore::frozen_delegators(k).add(&mut g.s, del_key);
        }
        k += 1;
    }
}

/// What the chain's first block writes, from `evm_governance`.
#[derive(Debug, Clone, Default)]
pub struct Genesis {
    pub params: Gov,
    /// The first proposal's id; 0 means 1.
    pub starting_proposal_id: u64,
    pub applied_upgrades: Vec<String>,
    /// Autobahn epoch consensus parameters written into the params contract.
    pub autobahn: Option<params::Autobahn>,
}

/// Writes `genesis` into state unless gov's params are already there, and
/// writes `genesis.autobahn` when set and not yet written.
pub fn write_genesis(
    state: &mut dyn NativeState,
    genesis: &Genesis,
    number: u64,
) -> Result<(), String> {
    if !params::has_gov(state) {
        params::write_gov(state, &genesis.params)?;
        params::write_evm(state, &params::Evm::genesis())?;
        if genesis.starting_proposal_id != 0 {
            let mut g = GovStore::new(state);
            if g.last_proposal_id() != 0 {
                return Err("gov already has proposals".into());
            }
            g.set_starting_proposal_id(genesis.starting_proposal_id);
        }
        upgrade::write_genesis(state, &genesis.applied_upgrades, number)?;
    }
    if !params::has_autobahn(state) {
        if let Some(autobahn) = &genesis.autobahn {
            params::write_autobahn(state, autobahn)?;
        }
    }
    Ok(())
}

/// Runs gov's end block, returning the failures it moved past.
pub fn end_block(
    electorate: &Electorate,
    state: &mut dyn NativeState,
    number: u64,
    now: u64,
) -> Vec<Failure> {
    end::end_block(electorate, &mut GovStore::new(state), number, now)
}

/// Runs gov's end block with the active epoch and protocol version for Chapter 06 proposals.
pub fn end_block_with_protocol(
    electorate: &Electorate,
    state: &mut dyn NativeState,
    number: u64,
    now: u64,
    closing_epoch: bool,
    current_epoch: u64,
    active_version: u64,
) -> Vec<Failure> {
    end::end_block_with_protocol(
        electorate,
        &mut GovStore::new(state),
        number,
        now,
        closing_epoch,
        current_epoch,
        active_version,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Vote,
    VoteWeighted,
    Deposit,
    SubmitText,
    SubmitParamChange,
    SubmitUpgrade,
    SubmitCancel,
    #[cfg(feature = "zero-downtime-upgrades")]
    SubmitProtocolUpgrade,
    #[cfg(feature = "zero-downtime-upgrades")]
    SubmitCancelProtocolUpgrade,
    Proposal,
    Proposals,
    GetVote,
    Votes,
    Params,
    GetDeposit,
    Deposits,
    TallyResult,
    Retired(&'static str),
}

static METHODS: LazyLock<Vec<([u8; 4], Method)>> = LazyLock::new(|| {
    [
        ("vote(uint64,int32)", Method::Vote),
        ("voteWeighted(uint64,(int32,uint256)[])", Method::VoteWeighted),
        ("deposit(uint64)", Method::Deposit),
        ("submitTextProposal(string,string,bool)", Method::SubmitText),
        ("submitParamChangeProposal(string,string,bool,(string,string,bytes)[])", Method::SubmitParamChange),
        ("submitSoftwareUpgradeProposal(string,string,bool,(string,uint64,string))", Method::SubmitUpgrade),
        ("submitCancelSoftwareUpgradeProposal(string,string,bool,string)", Method::SubmitCancel),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("submitProtocolUpgradeProposal(string,string,bool,uint64,uint64,uint64,uint64)", Method::SubmitProtocolUpgrade),
        #[cfg(feature = "zero-downtime-upgrades")]
        ("submitCancelProtocolUpgradeProposal(string,string,bool,uint64)", Method::SubmitCancelProtocolUpgrade),
        ("proposal(uint64)", Method::Proposal),
        ("proposals(int32,address,address,bytes)", Method::Proposals),
        ("getVote(uint64,address)", Method::GetVote),
        ("votes(uint64,bytes)", Method::Votes),
        ("params()", Method::Params),
        ("getDeposit(uint64,address)", Method::GetDeposit),
        ("deposits(uint64,bytes)", Method::Deposits),
        ("tallyResult(uint64)", Method::TallyResult),
        ("submitProposal(string)", Method::Retired("submitProposal(string) is not supported; use submitTextProposal, submitParamChangeProposal, submitSoftwareUpgradeProposal or submitCancelSoftwareUpgradeProposal")),
        ("voteWeighted(uint64,(int32,string)[])", Method::Retired("voteWeighted with decimal string weights is not supported; use voteWeighted(uint64,(int32,uint256)[]) with 1e18-scaled weights")),
        ("grantVoteAuthorization(address,int64)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("grantProposalAuthorization(address,int64)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("revokeVoteAuthorization(address)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("revokeProposalAuthorization(address)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("voteWithAuthorization(address,uint64,int32)", Method::Retired(AUTHZ_UNSUPPORTED)),
        ("submitProposalWithAuthorization(address,string)", Method::Retired(AUTHZ_UNSUPPORTED)),
    ]
    .into_iter()
    .map(|(signature, method)| (abi::selector(signature), method))
    .collect()
});

fn method(input: &[u8]) -> Option<Method> {
    let selector: [u8; 4] = input.get(..4)?.try_into().ok()?;
    METHODS
        .iter()
        .find(|(s, _)| *s == selector)
        .map(|(_, m)| *m)
}

impl Method {
    fn is_query(self) -> bool {
        use Method::*;
        matches!(
            self,
            Proposal | Proposals | GetVote | Votes | Params | GetDeposit | Deposits | TallyResult
        )
    }

    fn is_payable(self) -> bool {
        use Method::*;
        matches!(
            self,
            Deposit | SubmitText | SubmitParamChange | SubmitUpgrade | SubmitCancel
        ) || {
            #[cfg(feature = "zero-downtime-upgrades")]
            {
                matches!(self, SubmitProtocolUpgrade | SubmitCancelProtocolUpgrade)
            }
            #[cfg(not(feature = "zero-downtime-upgrades"))]
            {
                false
            }
        }
    }
}

#[cfg(feature = "zero-downtime-upgrades")]
pub(crate) fn is_zero_downtime_method(input: &[u8]) -> bool {
    matches!(
        method(input),
        Some(Method::SubmitProtocolUpgrade | Method::SubmitCancelProtocolUpgrade)
    )
}

pub fn required_gas(input: &[u8]) -> u64 {
    let Some(method) = method(input) else {
        return UNKNOWN_METHOD_GAS;
    };
    let args = input.len() as u64 - 4;
    if method.is_query() {
        QUERY_GAS + QUERY_BYTE_GAS * args
    } else {
        TRANSACTION_GAS + TRANSACTION_BYTE_GAS * args
    }
}

enum Stop {
    Halt(String),
    Revert(String),
}

type Res<T> = Result<T, Stop>;

fn halt(message: impl Into<String>) -> Stop {
    Stop::Halt(message.into())
}

fn revert(message: impl Into<String>) -> Stop {
    Stop::Revert(message.into())
}

fn decode<T: Strict>(args: &[u8]) -> Res<T::RustType>
where
    for<'a> T::Token<'a>: TokenSeq<'a>,
{
    let token = alloy_sol_types::abi::decode_params::<T::Token<'_>>(args)
        .map_err(|e| halt(e.to_string()))?;
    T::check(&token).map_err(halt)?;
    Ok(T::detokenize(token))
}

pub fn run(
    electorate: &Electorate,
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
) -> NativeOutcome {
    let offset = crate::distribution::storage::DistributionStore::new(state).settlement_offset();
    run_with_settlement(electorate, call, state, offset)
}

pub(crate) fn run_with_settlement(
    electorate: &Electorate,
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    settlement_offset: Option<u64>,
) -> NativeOutcome {
    match dispatch(electorate, call, state, settlement_offset) {
        Ok(out) => NativeOutcome::Return(out.into()),
        Err(Stop::Halt(message)) => NativeOutcome::Halt(message),
        Err(Stop::Revert(message)) => NativeOutcome::Revert(abi::revert(&message).into()),
    }
}

struct Ctx<'a, 'c> {
    call: &'a NativeCall<'c>,
    now: u64,
}

impl Ctx<'_, '_> {
    fn nonpayable(&self) -> Res<()> {
        if self.call.value.is_zero() {
            Ok(())
        } else {
            Err(halt("sending funds to a non-payable function"))
        }
    }
}

fn dispatch(
    electorate: &Electorate,
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    settlement_offset: Option<u64>,
) -> Res<Vec<u8>> {
    if !params::has_gov(state) {
        return Err(halt("gov starts after the first block"));
    }
    if call.delegate_call || call.call_code {
        return Err(halt("cannot delegatecall gov"));
    }
    let method = method(call.input).ok_or_else(|| halt("unknown gov method"))?;
    if let Method::Retired(reason) = method {
        return Err(revert(reason));
    }
    if call.read_only && !method.is_query() {
        return Err(halt(
            "cannot call gov precompile from staticcall: write protection",
        ));
    }
    let args = &call.input[4..];
    if method == Method::SubmitParamChange {
        check_change_count(args)?;
    }
    let ctx = Ctx {
        call,
        now: call.env.time_nanos,
    };
    let after_decode = |ctx: &Ctx<'_, '_>| -> Res<()> {
        if method.is_payable() {
            Ok(())
        } else {
            ctx.nonpayable()
        }
    };
    let mut g = GovStore::new(state);
    match method {
        Method::Vote => {
            let (id, option) = decode::<(Uint<64>, Int<32>)>(args)?;
            after_decode(&ctx)?;
            check_option(option).map_err(revert)?;
            cast_vote(
                &ctx,
                &mut g,
                id,
                &[WeightedVote {
                    option,
                    weight: DEC_ONE,
                }],
            )?;
            Ok((true,).abi_encode_params())
        }
        Method::VoteWeighted => {
            let (id, raw) = decode::<(Uint<64>, Array<WeightedVoteOption>)>(args)?;
            after_decode(&ctx)?;
            check_weighted(&raw).map_err(revert)?;
            let options: Vec<_> = raw
                .iter()
                .map(|o| WeightedVote {
                    option: o.option,
                    weight: o.weight.to::<u64>(),
                })
                .collect();
            cast_vote(&ctx, &mut g, id, &options)?;
            Ok((true,).abi_encode_params())
        }
        Method::Deposit => {
            let (id,) = decode::<(Uint<64>,)>(args)?;
            let amount = deposit_amount(call.value)?;
            if amount.is_zero() {
                return Err(halt("set `value` field to non-zero to deposit fund"));
            }
            let prop = g
                .proposal(id)
                .ok_or_else(|| halt(format!("unknown proposal: {id}")))?;
            let params = g.params();
            add_deposit(&ctx, &mut g, &params, id, prop, amount)?;
            Ok((true,).abi_encode_params())
        }
        Method::SubmitText => {
            let (title, description, is_expedited) =
                decode::<(sol_data::Bytes, sol_data::Bytes, Bool)>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            submit(
                &ctx,
                &mut g,
                Content::Text(TextContent {
                    title,
                    description,
                    isExpedited: is_expedited,
                }),
            )
        }
        Method::SubmitParamChange => {
            let (title, description, is_expedited, changes) =
                decode::<(sol_data::Bytes, sol_data::Bytes, Bool, Array<ParamChange>)>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            let params = content::changes(&changes);
            if let Some(offset) = settlement_offset {
                params::check_deferred_changes(&params, offset).map_err(revert)?;
            } else {
                params::check_changes(&params).map_err(revert)?;
            }
            submit(
                &ctx,
                &mut g,
                Content::Params(ParamChangeContent {
                    title,
                    description,
                    changes,
                    isExpedited: is_expedited,
                }),
            )
        }
        Method::SubmitUpgrade => {
            let (title, description, is_expedited, plan) =
                decode::<(sol_data::Bytes, sol_data::Bytes, Bool, UpgradePlan)>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            content::plan(&plan)
                .map_err(revert)?
                .validate_basic()
                .map_err(revert)?;
            submit(
                &ctx,
                &mut g,
                Content::Upgrade(SoftwareUpgradeContent {
                    title,
                    description,
                    plan,
                    isExpedited: is_expedited,
                }),
            )
        }
        Method::SubmitCancel => {
            let (title, description, is_expedited, name) =
                decode::<(sol_data::Bytes, sol_data::Bytes, Bool, sol_data::Bytes)>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            content::upgrade_name(&name).map_err(revert)?;
            submit(
                &ctx,
                &mut g,
                Content::Cancel(CancelSoftwareUpgradeContent {
                    title,
                    description,
                    name,
                    isExpedited: is_expedited,
                }),
            )
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        Method::SubmitProtocolUpgrade => {
            let (
                title,
                description,
                is_expedited,
                version,
                earliest_epoch,
                expiry_epoch,
                min_readiness_bps,
            ) = decode::<(
                sol_data::Bytes,
                sol_data::Bytes,
                Bool,
                Uint<64>,
                Uint<64>,
                Uint<64>,
                Uint<64>,
            )>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            upgrade::validate_protocol_upgrade_basic(
                version,
                earliest_epoch,
                expiry_epoch,
                min_readiness_bps,
            )
            .map_err(revert)?;
            submit(
                &ctx,
                &mut g,
                Content::ProtocolUpgrade(ProtocolUpgradeContent {
                    title,
                    description,
                    version,
                    earliestEpoch: earliest_epoch,
                    expiryEpoch: expiry_epoch,
                    minReadinessBps: min_readiness_bps,
                    isExpedited: is_expedited,
                }),
            )
        }
        #[cfg(feature = "zero-downtime-upgrades")]
        Method::SubmitCancelProtocolUpgrade => {
            let (title, description, is_expedited, plan_id) =
                decode::<(sol_data::Bytes, sol_data::Bytes, Bool, Uint<64>)>(args)?;
            content::check_text(&title, &description).map_err(revert)?;
            submit(
                &ctx,
                &mut g,
                Content::CancelProtocolUpgrade(CancelProtocolUpgradeContent {
                    title,
                    description,
                    planId: plan_id,
                    isExpedited: is_expedited,
                }),
            )
        }
        Method::Proposal => {
            let (id,) = decode::<(Uint<64>,)>(args)?;
            after_decode(&ctx)?;
            let prop = g
                .proposal(id)
                .ok_or_else(|| halt(format!("unknown proposal: {id}")))?;
            Ok((proposal_data(&mut g, id, &prop),).abi_encode_params())
        }
        Method::Proposals => {
            let (status, voter, depositor, key) = decode::<(
                Int<32>,
                sol_data::Address,
                sol_data::Address,
                sol_data::Bytes,
            )>(args)?;
            after_decode(&ctx)?;
            if !(0..=STATUS_FAILED).contains(&status) {
                return Err(revert(format!("invalid proposal status: {status}")));
            }
            check_page_key(&key)?;
            let (first, total) = (g.starting_proposal_id(), g.proposal_id_count());
            let (start, end, next) = page(total, &key)?;
            let mut out = Vec::new();
            for i in start..end {
                let id = first + i;
                let Some(prop) = g.proposal(id) else { continue };
                if (status != 0 && prop.status != status)
                    || (voter != Address::ZERO && !g.has_member(GovStore::voters(id), voter))
                    || (depositor != Address::ZERO
                        && !g.has_member(GovStore::depositors(id), depositor))
                {
                    continue;
                }
                out.push(proposal_data(&mut g, id, &prop));
            }
            Ok((out, next).abi_encode_params())
        }
        Method::GetVote => {
            let (id, voter) = decode::<(Uint<64>, sol_data::Address)>(args)?;
            after_decode(&ctx)?;
            let options = g.vote(id, voter).map_err(halt)?;
            if options.is_empty() {
                return Err(halt(format!("vote not found: proposal {id} voter {voter}")));
            }
            Ok((vote_data(id, voter, &options),).abi_encode_params())
        }
        Method::Votes => {
            let (id, key) = decode::<(Uint<64>, sol_data::Bytes)>(args)?;
            after_decode(&ctx)?;
            check_page_key(&key)?;
            let voters = GovStore::voters(id);
            let (start, end, next) = page(voters.len(&mut g.s), &key)?;
            let mut out = Vec::new();
            for i in start..end {
                let voter = member_address(voters.at(&mut g.s, i));
                let options = g.vote(id, voter).unwrap_or_default();
                out.push(vote_data(id, voter, &options));
            }
            Ok((out, next).abi_encode_params())
        }
        Method::Params => {
            decode::<()>(args)?;
            after_decode(&ctx)?;
            let p = g.params();
            let cap = |v: U256| U256::from(v.saturating_to::<u64>());
            Ok((GovParams {
                votingPeriod: p.voting_period,
                expeditedVotingPeriod: p.expedited_voting_period,
                minDeposit: p.min_deposit,
                maxDepositPeriod: p.max_deposit_period,
                minExpeditedDeposit: p.min_expedited_deposit,
                quorum: cap(p.quorum),
                threshold: cap(p.threshold),
                vetoThreshold: cap(p.veto_threshold),
                expeditedQuorum: cap(p.expedited_quorum),
                expeditedThreshold: cap(p.expedited_threshold),
            },)
                .abi_encode_params())
        }
        Method::GetDeposit => {
            let (id, depositor) = decode::<(Uint<64>, sol_data::Address)>(args)?;
            after_decode(&ctx)?;
            let amount = g.deposit(id, depositor);
            if amount.is_zero() {
                return Err(halt(format!(
                    "deposit not found: proposal {id} depositor {depositor}"
                )));
            }
            Ok((DepositData {
                proposalId: id,
                depositor,
                amount,
            },)
                .abi_encode_params())
        }
        Method::Deposits => {
            let (id, key) = decode::<(Uint<64>, sol_data::Bytes)>(args)?;
            after_decode(&ctx)?;
            check_page_key(&key)?;
            let depositors = GovStore::depositors(id);
            let (start, end, next) = page(depositors.len(&mut g.s), &key)?;
            let mut out = Vec::new();
            for i in start..end {
                let depositor = member_address(depositors.at(&mut g.s, i));
                out.push(DepositData {
                    proposalId: id,
                    depositor,
                    amount: g.deposit(id, depositor),
                });
            }
            Ok((out, next).abi_encode_params())
        }
        Method::TallyResult => {
            let (id,) = decode::<(Uint<64>,)>(args)?;
            after_decode(&ctx)?;
            let mut prop = g
                .proposal(id)
                .ok_or_else(|| halt(format!("unknown proposal: {id}")))?;
            if prop.status == STATUS_VOTING_PERIOD {
                tally::live(electorate, &mut g, id, prop.voting_end_time)
                    .map_err(halt)?
                    .record(&mut prop);
            }
            Ok((tally_result(&prop),).abi_encode_params())
        }
        Method::Retired(_) => unreachable!("handled above"),
    }
}

/// Reverts a param change listing more changes than there are params,
/// before decoding them.
fn check_change_count(args: &[u8]) -> Res<()> {
    let word = |at: U256| -> Option<U256> {
        let at = usize::try_from(u64::try_from(at).ok()?).ok()?;
        let end = at.checked_add(32).filter(|end| *end <= args.len())?;
        Some(U256::from_be_slice(&args[at..end]))
    };
    let max = params::key_count();
    match word(U256::from(3 * 32)).and_then(word) {
        Some(n) if n > U256::from(max) => Err(revert(format!("too many param changes: max {max}"))),
        _ => Ok(()),
    }
}

fn check_option(option: i32) -> Result<(), String> {
    if valid_option(option) {
        Ok(())
    } else {
        Err(format!("invalid vote option: {option}"))
    }
}

fn check_weighted(raw: &[WeightedVoteOption]) -> Result<(), String> {
    if raw.is_empty() || raw.len() as u64 > MAX_VOTE_OPTIONS {
        return Err(format!(
            "invalid vote option: between 1 and {MAX_VOTE_OPTIONS} options required"
        ));
    }
    let mut seen = Vec::with_capacity(raw.len());
    let mut total = U256::ZERO;
    for o in raw {
        check_option(o.option)?;
        if seen.contains(&o.option) {
            return Err(format!("invalid vote option: {} repeated", o.option));
        }
        seen.push(o.option);
        if o.weight.is_zero() || o.weight > U256::from(DEC_ONE) {
            return Err(format!("invalid vote option: weight {}", o.weight));
        }
        total += o.weight;
    }
    if total != U256::from(DEC_ONE) {
        return Err(format!(
            "invalid vote option: weights sum to {total}, not 1e18"
        ));
    }
    Ok(())
}

fn check_page_key(key: &[u8]) -> Res<()> {
    if key.is_empty() || key.len() == PAGE_KEY_LENGTH {
        Ok(())
    } else {
        Err(revert("invalid page key"))
    }
}

fn page(total: u64, key: &[u8]) -> Res<(u64, u64, Bytes)> {
    let start = match key.len() {
        0 => 0,
        PAGE_KEY_LENGTH => u64::from_be_bytes(key.try_into().expect("8 bytes")),
        _ => return Err(halt("invalid page key")),
    };
    if start > total {
        return Err(halt("invalid page key"));
    }
    let end = start.wrapping_add(PAGE_LIMIT).min(total);
    let next = if end < total {
        Bytes::copy_from_slice(&end.to_be_bytes())
    } else {
        Bytes::new()
    };
    Ok((start, end, next))
}

fn tally_result(p: &Proposal) -> TallyResultData {
    let [yes, abstain, no, no_with_veto] = p.tally;
    TallyResultData {
        yes,
        abstain,
        no,
        noWithVeto: no_with_veto,
    }
}

fn proposal_data(g: &mut GovStore<'_>, id: u64, p: &Proposal) -> ProposalData {
    let (kind, content) = g.content(id);
    ProposalData {
        id,
        status: p.status,
        finalTallyResult: tally_result(p),
        submitTime: p.submit_time,
        depositEndTime: p.deposit_end_time,
        totalDeposit: p.total_deposit,
        votingStartTime: p.voting_start_time,
        votingEndTime: p.voting_end_time,
        isExpedited: p.is_expedited,
        contentType: kind,
        content: content.unwrap_or_default().into(),
    }
}

fn options(options: &[WeightedVote]) -> Vec<WeightedVoteOption> {
    options
        .iter()
        .map(|o| WeightedVoteOption {
            option: o.option,
            weight: U256::from(o.weight),
        })
        .collect()
}

fn vote_data(id: u64, voter: Address, votes: &[WeightedVote]) -> VoteData {
    VoteData {
        proposalId: id,
        voter,
        options: options(votes),
    }
}

fn emit(g: &mut GovStore<'_>, signature: &str, id: u64, who: Address, data: Vec<u8>) {
    let topics = vec![
        keccak256(signature.as_bytes()),
        B256::from(U256::from(id)),
        B256::from(address_key(who)),
    ];
    g.state()
        .log(Log::new_unchecked(ADDRESS, topics, data.into()));
}

fn voting_open(g: &mut GovStore<'_>, id: u64, p: &Proposal, now: u64) -> bool {
    p.status == STATUS_VOTING_PERIOD && now <= p.voting_end_time && !g.tally_counting(id)
}

fn cast_vote(ctx: &Ctx<'_, '_>, g: &mut GovStore<'_>, id: u64, votes: &[WeightedVote]) -> Res<()> {
    let prop = g
        .proposal(id)
        .ok_or_else(|| halt(format!("unknown proposal: {id}")))?;
    if !voting_open(g, id, &prop, ctx.now) {
        return Err(halt(format!("inactive proposal: {id}")));
    }
    let voter = ctx.call.caller;
    g.set_vote(id, voter, votes);
    GovStore::voters(id).add(&mut g.s, address_key(voter));
    let data = (options(votes),).abi_encode_params();
    emit(
        g,
        "ProposalVote(uint64,address,(int32,uint256)[])",
        id,
        voter,
        data,
    );
    Ok(())
}

fn deposit_amount(value: U256) -> Res<U256> {
    if !(value % U256::from(WEI_PER_USEI)).is_zero() {
        return Err(halt(format!(
            "selected precompile function does not allow payment with non-zero wei remainder: received {value}"
        )));
    }
    Ok(value)
}

fn min_deposit(params: &Gov, expedited: bool) -> U256 {
    if expedited {
        params.min_expedited_deposit
    } else {
        params.min_deposit
    }
}

/// The least a new depositor adds: a whole-usei share of the minimum deposit.
fn depositor_share(params: &Gov, expedited: bool) -> U256 {
    let usei = min_deposit(params, expedited) / U256::from(WEI_PER_USEI);
    (usei + U256::from(MAX_DEPOSITORS - 1)) / U256::from(MAX_DEPOSITORS) * U256::from(WEI_PER_USEI)
}

fn add_deposit(
    ctx: &Ctx<'_, '_>,
    g: &mut GovStore<'_>,
    params: &Gov,
    id: u64,
    mut prop: Proposal,
    amount: U256,
) -> Res<bool> {
    let open = (prop.status == STATUS_DEPOSIT_PERIOD && ctx.now <= prop.deposit_end_time)
        || voting_open(g, id, &prop, ctx.now);
    if !open {
        return Err(halt(format!("inactive proposal: {id}")));
    }
    let depositor = ctx.call.caller;
    let depositors = GovStore::depositors(id);
    if !g.has_member(depositors, depositor) {
        if depositors.len(&mut g.s) >= MAX_DEPOSITORS {
            return Err(halt(format!(
                "proposal has the most depositors allowed: {id}"
            )));
        }
        let share = depositor_share(params, prop.is_expedited);
        if amount < share {
            return Err(halt(format!(
                "deposit is too small: a first deposit must be at least {share} wei"
            )));
        }
    }
    if !g.state().sub_balance(ADDRESS, amount) {
        return Err(halt("insufficient balance for deposit"));
    }
    g.state().add_balance(escrow(), amount);
    prop.total_deposit = prop
        .total_deposit
        .checked_add(amount)
        .ok_or_else(|| halt("total deposit overflows"))?;
    let voting_started = prop.status == STATUS_DEPOSIT_PERIOD
        && prop.total_deposit >= min_deposit(params, prop.is_expedited);
    if voting_started {
        let period = if prop.is_expedited {
            params.expedited_voting_period
        } else {
            params.voting_period
        };
        prop.status = STATUS_VOTING_PERIOD;
        prop.voting_start_time = ctx.now;
        prop.voting_end_time = ctx.now.wrapping_add(period);
        DEPOSIT_QUEUE.remove(g, id, prop.deposit_end_time);
        VOTING_QUEUE.add(g, id, prop.voting_end_time);
    }
    g.set_proposal(id, &prop);
    let total = g.deposit(id, depositor) + amount;
    g.set_deposit(id, depositor, total);
    depositors.add(&mut g.s, address_key(depositor));
    let data = (amount, voting_started).abi_encode_params();
    emit(
        g,
        "ProposalDeposit(uint64,address,uint256,bool)",
        id,
        depositor,
        data,
    );
    Ok(voting_started)
}

fn submit(ctx: &Ctx<'_, '_>, g: &mut GovStore<'_>, content: Content) -> Res<Vec<u8>> {
    let encoded = content.encode();
    if encoded.len() > content::MAX_CONTENT_LENGTH {
        return Err(revert(format!(
            "proposal content is too long: {} bytes encoded, max {}",
            encoded.len(),
            content::MAX_CONTENT_LENGTH
        )));
    }
    content.validate(g, ctx.call.env.number).map_err(halt)?;
    let amount = deposit_amount(ctx.call.value)?;
    let params = g.params();
    let id = g.next_proposal_id().map_err(halt)?;
    let prop = Proposal {
        status: STATUS_DEPOSIT_PERIOD,
        is_expedited: content.is_expedited(),
        submit_time: ctx.now,
        deposit_end_time: ctx.now.wrapping_add(params.max_deposit_period),
        ..Proposal::default()
    };
    g.set_proposal(id, &prop);
    g.set_content(id, content.kind(), &encoded)
        .map_err(|e| halt(e.0))?;
    DEPOSIT_QUEUE.add(g, id, prop.deposit_end_time);
    let voting_started = if amount.is_zero() {
        false
    } else {
        add_deposit(ctx, g, &params, id, prop, amount)?
    };
    let data = (U256::from(content.kind()), voting_started).abi_encode_params();
    emit(
        g,
        "SubmitProposal(uint64,address,uint8,bool)",
        id,
        ctx.call.caller,
        data,
    );
    Ok((id,).abi_encode_params())
}

#[cfg(test)]
mod tests;
