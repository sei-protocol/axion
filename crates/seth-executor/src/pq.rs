//! SIP-5 and MAC authorization of a block's transactions.
//!
//! Every transaction is authorized against the registry as the block found
//! it, so a binding written in a block governs from the next one. PINNED:
//! SIP-5 does not say when in a block a binding takes effect; this keeps
//! authorization independent of how the block's transactions are scheduled.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use rayon::prelude::*;
use seth_engine::{AccountChange, Outcome, PreState, Refusal, StateReadError};
use seth_evm_tx::{fund_created, Auth, DecodedTx};
use seth_pq::mac;
pub(crate) use seth_pq::registry::REGISTRY;
use seth_pq::registry::{self, Writes, SET_CUTOFF};
use seth_pq::session;
use seth_pq::sip5::{Binding, Check, Mode, Parties, Reject};
use seth_pq::Spec;

use crate::AccountInfo;

/// What a transaction writes to the registry if it executes.
enum Effect {
    None,
    Bind(Address, Binding),
    /// A creation, with the address it was assigned.
    Create(Address, Binding),
    MacSetup,
    Cutoff(u64),
    SessionOpen(session::Open),
}

/// A block's transactions after authorization.
pub(crate) struct Authorized<'a> {
    spec: Spec,
    height: u64,
    decoded: &'a [DecodedTx],
    /// What authorization found for each transaction.
    found: Vec<Result<Effect, Reject>>,
    /// The transactions to execute when they are not all of `decoded`.
    run: Option<Vec<DecodedTx>>,
}

/// The registry as the block found it.
struct Registry<'a>(&'a dyn PreState);

impl registry::Slots<StateReadError> for Registry<'_> {
    fn read(&self, slot: U256) -> Result<U256, StateReadError> {
        self.0.storage(REGISTRY, slot)
    }
}

/// PINNED: the addresses SIP-5 calls reserved are those below 2^16, where
/// precompiles, Sei's natives and the registry live.
fn reserved(address: Address) -> bool {
    address[..18] == [0; 18]
}

fn empty(state: &dyn PreState, address: Address) -> Result<bool, StateReadError> {
    Ok(state
        .account_without_code(address)?
        .is_none_or(|info| info.is_empty()))
}

impl<'a> Authorized<'a> {
    /// Authorizes `decoded` at `height` against `state`, the block's start.
    pub(crate) fn new(
        spec: Spec,
        height: u64,
        decoded: &'a [DecodedTx],
        state: &dyn PreState,
    ) -> Result<Self, StateReadError> {
        let mut this = Self {
            spec,
            height,
            decoded,
            found: Vec::new(),
            run: None,
        };
        if !spec.registering(height) {
            // Before `H_reg` there are no bindings, so nothing to read.
            if decoded.iter().any(|tx| !matches!(tx.auth, Auth::Classical)) {
                let refuse = |tx: &DecodedTx| match tx.auth {
                    Auth::Classical => Ok(Effect::None),
                    _ => Err(Reject::NotYetValid),
                };
                this.found = decoded.iter().map(refuse).collect();
                this.filter(&BTreeMap::new());
            }
            return Ok(this);
        }
        let registry = Registry(state);
        let h_q = registry::h_q(&registry, spec.h_q)?;
        // The cheap, stateless bound on the block's authentication bytes
        // comes first, so that it also bounds the signatures verified.
        let mut auth_bytes = 0u64;
        let within: Vec<bool> = decoded
            .iter()
            .map(|tx| {
                let bytes = match &tx.auth {
                    Auth::Classical | Auth::Mac(_) | Auth::Session(..) => 0,
                    Auth::Commit(_) | Auth::Reveal(_) => 0,
                    Auth::Pq(tx) => tx.auth_bytes(),
                    Auth::SetKey(tx) => tx.auth_bytes(),
                    Auth::Create(tx) => tx.auth_bytes(),
                    Auth::MacSetup(tx) => tx.encode().len() as u64,
                };
                let total = auth_bytes.saturating_add(bytes);
                let within = total <= spec.max_auth_bytes_per_block;
                if within {
                    auth_bytes = total;
                }
                within
            })
            .collect();
        let authorize = |(tx, within): (&DecodedTx, &bool)| {
            if !within {
                return Ok(Err(Reject::AuthBytes));
            }
            this.authorize(tx, h_q, &registry, state)
        };
        let found: Result<Vec<_>, StateReadError> = if decoded.len() < crate::PARALLEL_TXS {
            decoded.iter().zip(&within).map(authorize).collect()
        } else {
            decoded.par_iter().zip(&within).map(authorize).collect()
        };
        let mut found = found?;
        // In block order: one change of a binding a block, and the caps of
        // MAC accounts over all their transactions in it.
        let mut busy = BTreeSet::new();
        let mut accounts = BTreeMap::new();
        let mut created = BTreeMap::new();
        for (position, (tx, found)) in decoded.iter().zip(&mut found).enumerate() {
            let target = match found {
                Ok(Effect::Bind(address, _)) => Some(*address),
                Ok(Effect::Create(address, _)) => {
                    created.insert(position, *address);
                    Some(*address)
                }
                Ok(Effect::MacSetup | Effect::SessionOpen(_)) => Some(Address::from(tx.sender)),
                _ => None,
            };
            if target.is_some_and(|target| !busy.insert(target)) {
                *found = Err(Reject::BindingBusy);
                created.remove(&position);
            }
            if let (Ok(_), Auth::Mac(mac)) = (&found, &tx.auth) {
                if let Err(reject) = this.spend(&mut accounts, mac, &registry)? {
                    *found = Err(Reject::Mac(reject));
                }
            }
        }
        this.found = found;
        if !created.is_empty() || this.found.iter().any(Result::is_err) {
            this.filter(&created);
        }
        Ok(this)
    }

    /// What refuses the transaction at `position`, if anything does.
    pub(crate) fn refused(&self, position: usize) -> Option<Reject> {
        self.found.get(position)?.as_ref().err().copied()
    }

    /// Keeps in `run` the transactions that were authorized, the creations
    /// among them sending their value to the addresses assigned.
    fn filter(&mut self, created: &BTreeMap<usize, Address>) {
        let run = self.decoded.iter().zip(&self.found).enumerate();
        let run = run
            .filter(|(_, (_, found))| found.is_ok())
            .map(|(position, (tx, _))| {
                let mut tx = tx.clone();
                if let Some(address) = created.get(&position) {
                    fund_created(&mut tx, *address);
                }
                tx
            });
        self.run = Some(run.collect());
    }

    /// Counts `tx` against its sender's caps, in `accounts` for the block.
    fn spend(
        &self,
        accounts: &mut BTreeMap<Address, Option<mac::Account>>,
        tx: &mac::MacTx,
        registry: &Registry<'_>,
    ) -> Result<Result<(), mac::Reject>, StateReadError> {
        let account = match accounts.entry(tx.sender) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(registry::mac_account(registry, tx.sender)?)
            }
        };
        let epoch = self.spec.mac_epoch(self.height);
        Ok(match account {
            Some(account) => account.spend(&self.spec.mac, tx, self.height, epoch),
            None => Err(mac::Reject::NotSetUp),
        })
    }

    /// Whether the registry lets `tx` run, and what it then writes there.
    fn authorize(
        &self,
        tx: &DecodedTx,
        h_q: u64,
        registry: &Registry<'_>,
        state: &dyn PreState,
    ) -> Result<Result<Effect, Reject>, StateReadError> {
        let Spec {
            ml_dsa_44_disabled_at: disabled_at,
            ..
        } = self.spec;
        let height = self.height;
        let mode = |binding: Option<&Binding>| Mode::at(binding, height, h_q, disabled_at);
        let sender = Address::from(tx.sender);
        let binding = registry::binding(registry, sender)?;
        let sender_mode = mode(binding.as_ref());
        let mut checks = Vec::new();
        let floor = |floor: u64| {
            if tx.gas_limit() < floor {
                Err(Reject::GasFloor)
            } else {
                Ok(())
            }
        };
        let verified = |checks: &[Check<'_>], effect| {
            checks.iter().try_for_each(Check::verify).map(|()| effect)
        };
        Ok(match &tx.auth {
            Auth::Classical => {
                if !sender_mode.permits_legacy() {
                    Err(Reject::Mode(sender_mode))
                } else if let Some(h_q) = self.cutoff(tx, h_q) {
                    Ok(Effect::Cutoff(h_q))
                } else {
                    Ok(Effect::None)
                }
            }
            Auth::Pq(pq) => {
                // A call of the registry that opens a session.
                let open = match tx.to() == Some(REGISTRY.into_array()) {
                    true => session::Open::decode(tx.input()),
                    false => None,
                };
                let open = open.transpose().and_then(|open| {
                    let Some(open) = open else {
                        return Ok(None);
                    };
                    open.check(&self.spec.session, height, binding.as_ref())?;
                    Ok(Some(open))
                });
                open.map_err(Reject::Session)
                    .and_then(|open| {
                        let extra = open.as_ref().map_or(0, session::Open::gas);
                        floor(pq.gas_floor().saturating_add(extra))?;
                        pq.authorize(sender_mode, binding.as_ref(), &mut checks)?;
                        Ok(open.map_or(Effect::None, Effect::SessionOpen))
                    })
                    .and_then(|effect| verified(&checks, effect))
            }
            Auth::SetKey(set) => {
                let target = if set.address == sender {
                    binding.clone()
                } else {
                    registry::binding(registry, set.address)?
                };
                let parties = Parties {
                    height,
                    h_q,
                    disabled_at,
                    payer: binding.as_ref(),
                    target: target.as_ref(),
                    target_empty: empty(state, set.address)?,
                    target_reserved: reserved(set.address),
                };
                floor(set.gas_floor(target.is_some()))
                    .and_then(|()| set.validate(&parties, &mut checks))
                    .and_then(|new| verified(&checks, Effect::Bind(set.address, new)))
            }
            Auth::Create(create) => {
                let parties = Parties {
                    height,
                    h_q,
                    disabled_at,
                    payer: binding.as_ref(),
                    target: None,
                    target_empty: true,
                    target_reserved: false,
                };
                // The first candidate that is unbound, empty and not reserved.
                let mut assigned = None;
                let mut probes = 0;
                while assigned.is_none() && probes < self.spec.max_create_probes {
                    let candidate = create.candidate(probes);
                    probes += 1;
                    let free = !reserved(candidate)
                        && registry::binding(registry, candidate)?.is_none()
                        && empty(state, candidate)?;
                    assigned = free.then_some(candidate);
                }
                floor(create.gas_floor(probes))
                    .and_then(|()| assigned.ok_or(Reject::NoCandidate))
                    .and_then(|address| {
                        let new = create.validate(&parties, &mut checks)?;
                        verified(&checks, Effect::Create(address, new))
                    })
            }
            Auth::MacSetup(setup) => floor(setup.gas_floor())
                .and_then(|()| {
                    setup.validate(&self.spec.mac, sender_mode, binding.as_ref(), &mut checks)
                })
                .and_then(|()| verified(&checks, Effect::MacSetup)),
            // The validators' reports stand in for a signature, but only
            // while the account could still sign: its binding must hold.
            Auth::Mac(mac) => match sender_mode {
                _ if !mac.tags.is_empty() => Err(Reject::Mac(mac::Reject::Uncertified)),
                Mode::Legacy | Mode::Invalid | Mode::AlgorithmDisabled => {
                    Err(Reject::Mode(sender_mode))
                }
                _ => Ok(Effect::None),
            },
            // The reveal that ran it found the session live under a
            // binding that still signs.
            Auth::Session(..) => Ok(Effect::None),
            // `session::expand` takes these out of a block before this.
            Auth::Commit(_) | Auth::Reveal(_) => Err(Reject::Session(session::Reject::Malformed)),
        })
    }

    /// The `H_Q` that `tx`, if the governor's call for it, may set.
    fn cutoff(&self, tx: &DecodedTx, h_q: u64) -> Option<u64> {
        let input = tx.input();
        if tx.sender != self.spec.governor
            || tx.to() != Some(REGISTRY.into_array())
            || input.len() != 36
            || input[..4] != SET_CUTOFF
        {
            return None;
        }
        let new = u64::try_from(U256::from_be_slice(&input[4..])).ok()?;
        registry::cutoff_allowed(h_q, new, self.height, self.spec.cutoff_notice).then_some(new)
    }

    /// The transactions to execute.
    pub(crate) fn run(&self) -> &[DecodedTx] {
        self.run.as_deref().unwrap_or(self.decoded)
    }

    /// The transaction at `position` of the block as it executed.
    pub(crate) fn executed(&self, position: usize) -> &DecodedTx {
        let Some(run) = &self.run else {
            return &self.decoded[position];
        };
        let before = self.found[..position].iter().filter(|f| f.is_ok()).count();
        &run[before]
    }

    /// The address the creation at `position` was assigned.
    pub(crate) fn created(&self, position: usize) -> Option<Address> {
        match self.found.get(position)? {
            Ok(Effect::Create(address, _)) => Some(*address),
            _ => None,
        }
    }

    /// Puts the refused transactions back among the `outcomes` of the ones
    /// that ran, and returns with them what the block writes to the
    /// registry: the effects of the transactions that succeeded.
    pub(crate) fn finish(
        &self,
        outcomes: Vec<Outcome>,
        state: &dyn PreState,
    ) -> Result<(Vec<Outcome>, Writes), StateReadError> {
        if self.found.is_empty() {
            return Ok((outcomes, Writes::new()));
        }
        let registry = Registry(state);
        let mut writes = Writes::new();
        let mut accounts = BTreeMap::new();
        let mut ran = outcomes.into_iter();
        let mut all = Vec::with_capacity(self.decoded.len());
        for (tx, found) in self.decoded.iter().zip(&self.found) {
            let effect = match found {
                Err(reject) => {
                    all.push(Outcome::Rejected(Refusal::Unauthorized(*reject)));
                    continue;
                }
                Ok(effect) => effect,
            };
            // The engine gives one outcome per transaction it was given.
            let Some(outcome) = ran.next() else { break };
            let (executed, succeeded) = match &outcome {
                Outcome::Executed(result) => (true, result.is_success()),
                Outcome::Rejected(_) => (false, false),
            };
            all.push(outcome);
            if let (true, Auth::Mac(mac)) = (executed, &tx.auth) {
                // It spends its fee even if it reverts.
                if self.spend(&mut accounts, mac, &registry)?.is_ok() {
                    if let Some(Some(account)) = accounts.get(&mac.sender) {
                        registry::set_mac_spent(&mut writes, mac.sender, account);
                    }
                }
            }
            if !succeeded {
                continue;
            }
            match (effect, &tx.auth) {
                (Effect::Bind(address, binding) | Effect::Create(address, binding), _) => {
                    registry::set_binding(&mut writes, *address, binding);
                    // The tag keys were set up under the binding replaced.
                    let none = mac::Account::default();
                    registry::set_mac_account(&mut writes, *address, &none, Default::default());
                    mac::forget(address);
                    // So was the session opened.
                    if let Some(old) = session::session(&registry, *address)? {
                        session::void(&mut writes, *address, &old);
                    }
                }
                (Effect::SessionOpen(open), _) => {
                    let sender = Address::from(tx.sender);
                    let old = session::session(&registry, sender)?;
                    session::open(&mut writes, sender, old.as_ref(), open);
                }
                (Effect::MacSetup, Auth::MacSetup(setup)) => {
                    let account = mac::Account {
                        committee_id: match setup.ciphertexts.is_empty() {
                            true => [0; 32],
                            false => setup.committee_id.0,
                        },
                        per_tx_cap: setup.per_tx_cap,
                        epoch_cap: setup.epoch_cap,
                        ..Default::default()
                    };
                    registry::set_mac_account(
                        &mut writes,
                        setup.address,
                        &account,
                        setup.keys_hash(),
                    );
                    mac::learn(setup, self.spec.mac_epoch(self.height));
                }
                (Effect::Cutoff(h_q), _) => registry::set_h_q(&mut writes, *h_q),
                _ => {}
            }
        }
        Ok((all, writes))
    }
}

/// The change `writes` make to the registry account, whose `info` is as the
/// block left it. The account is kept non-empty so that its storage stays.
pub(crate) fn change(info: Option<AccountInfo>, writes: Writes) -> AccountChange {
    let mut info = info.unwrap_or_default();
    info.nonce = info.nonce.max(1);
    AccountChange {
        info: Some(info),
        storage_reset: false,
        storage: writes,
    }
}
