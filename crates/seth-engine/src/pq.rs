//! The SIP-5 registry as a native contract at [`REGISTRY`].
//!
//! A `SetPQKeyTx` or `CreatePQAccountTx` reaches it as a call from the
//! payer whose input is the transaction's bytes. Only that call runs one:
//! the same bytes in any other call halt. Block execution has by
//! then authenticated the payer against the state the block began with; the
//! registry checks everything else, and the payer again, against the state
//! the transaction runs on. A transaction the registry refuses reverts: it
//! stays in the block and pays for the checks it ran.
//!
//! PIN: SIP-5 leaves governance of its parameters open. The account named by
//! `Params::admin` moves `H_Q` and announces deprecations with
//! `0xF0 || op || uint64_be(height) [|| alg_id]`, and enables a scheme with
//! `0xF0 || 0x03 || alg_id`.

use std::convert::Infallible;

use alloy_primitives::{b256, keccak256, Address, Bytes, Log, B256, U256};
use seth_sip5::{
    auth, create_address, gas,
    mode::{is_transition_mode, Mode},
    pq_address, reserved, scheme,
    state::{implemented, Binding, Params},
    tx::{CreatePqAccountTx, SetPqKeyTx, Tx},
    DUAL, NO_CUTOFF, REGISTRY, SOLO,
};

use crate::natives::{HookError, NativeCall, NativeOutcome, NativeState, Natives};
use crate::Env;

/// `keccak256("PQBindingSet(address,uint64)")`: topic 1 is the address,
/// the data its migration nonce.
pub const BINDING_SET: B256 =
    b256!("0x826f9ed7410c8067b43413dedaf9e0e588f128337db48e4d8b528b8c890b0416");
/// `keccak256("PQAccountCreated(address)")`: topic 1 is `createdPQAddress`.
pub const ACCOUNT_CREATED: B256 =
    b256!("0xd8985b04496fdd2c4026e916beae24f4c7127de8f0da8e9ede9bbac92a65bc1e");

/// The largest input the registry accepts: a binding that carries three
/// of the longest signature, rounded up to a power of two.
pub const MAX_REGISTRY_INPUT: usize = (3 * seth_sip5::MAX_SIGNATURE).next_power_of_two();

const GOVERN: u8 = 0xF0;
/// `GRANT || terms`: the caller's grant, see [`Grant::terms`].
pub const GRANT: u8 = 0xE0;
const SET_CUTOFF: u8 = 1;
const DEPRECATE: u8 = 2;
const ENABLE_SCHEME: u8 = 3;

/// `inner` with the registry beside it, on a chain SIP-5 is active on.
pub struct Registry<'a> {
    inner: &'a dyn Natives,
    addresses: Vec<Address>,
}

impl<'a> Registry<'a> {
    pub fn new(inner: &'a dyn Natives, active: bool) -> Self {
        let mut addresses = inner.addresses().to_vec();
        if let (true, Err(at)) = (active, addresses.binary_search(&REGISTRY)) {
            addresses.insert(at, REGISTRY);
        }
        Self { inner, addresses }
    }

    fn active(&self) -> bool {
        self.addresses.binary_search(&REGISTRY).is_ok()
    }
}

impl Natives for Registry<'_> {
    fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    fn required_gas(&self, address: Address, input: &[u8]) -> u64 {
        if address != REGISTRY || !self.active() {
            return self.inner.required_gas(address, input);
        }
        0
    }

    fn max_input(&self, address: Address) -> usize {
        if address != REGISTRY || !self.active() {
            return self.inner.max_input(address);
        }
        MAX_REGISTRY_INPUT
    }

    fn run(&self, call: &NativeCall<'_>, state: &mut dyn NativeState) -> NativeOutcome {
        if call.address != REGISTRY || !self.active() {
            return self.inner.run(call, state);
        }
        if call.delegate_call || call.read_only {
            return NativeOutcome::Halt("the registry takes plain calls only".into());
        }
        let done = match call.input.first() {
            Some(&GOVERN) => {
                let params = ok(Params::read(|slot| Ok(state.storage(REGISTRY, slot))));
                govern(call, state, params)
            }
            Some(&GRANT) => {
                let _ = ok(Params::read(|slot| Ok(state.storage(REGISTRY, slot))));
                grant(call, state)
            }
            // A payer signs for one transaction. Its bytes in any other call
            // would run again, at any depth, as often as the caller likes.
            _ if !call.registry_tx => {
                return NativeOutcome::Halt("not a registry transaction".into());
            }
            _ => match Tx::decode(call.input) {
                Ok(Tx::SetKey(tx)) => {
                    let required = payer_gas(tx.payer_alg_id, &tx.payer_pq_signature)
                        + gas::verify(tx.alg_id)
                        + gas::BINDING_READ
                        + signature_gas(&tx.auth_pq_signature)
                        + ecdsa_gas(&tx.auth_classical_signature);
                    if state.use_gas(required) == Some(false) {
                        return NativeOutcome::Halt("out of gas".into());
                    }
                    let params = ok(Params::read(|slot| Ok(state.storage(REGISTRY, slot))));
                    set_key(call, state, &params, &tx)
                }
                Ok(Tx::Create(tx)) => {
                    let required =
                        payer_gas(tx.payer_alg_id, &tx.payer_pq_signature) + gas::verify(tx.alg_id);
                    if state.use_gas(required) == Some(false) {
                        return NativeOutcome::Halt("out of gas".into());
                    }
                    let params = ok(Params::read(|slot| Ok(state.storage(REGISTRY, slot))));
                    create(call, state, &params, &tx)
                }
                _ => return NativeOutcome::Halt("not a registry transaction".into()),
            },
        };
        match done {
            _ if state.failed() => NativeOutcome::Halt("registry state access failed".into()),
            Ok(output) => NativeOutcome::Return(output),
            Err(why) => NativeOutcome::Revert(Bytes::from_static(why.as_bytes())),
        }
    }

    fn set_up(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.set_up(env, state)
    }

    fn begin_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.begin_block(env, state)
    }

    fn end_block(&self, env: &Env, state: &mut dyn NativeState) -> Result<(), HookError> {
        self.inner.end_block(env, state)
    }
}

fn ok<T>(result: Result<T, Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(never) => match never {},
    }
}

fn payer_gas(payer_alg: u8, signature: &[u8]) -> u64 {
    gas::BINDING_READ
        + if signature.is_empty() {
            0
        } else {
            gas::verify(payer_alg)
        }
}

/// `G_pq_verify` of a signature whose algorithm only state names, by the
/// algorithm of its length. No algorithm has that length: nothing verifies.
fn signature_gas(signature: &[u8]) -> u64 {
    implemented()
        .find(|alg| seth_sip5::lengths(*alg).is_some_and(|(_, len)| len == signature.len()))
        .map_or(0, gas::verify)
}

fn ecdsa_gas(signature: &[u8]) -> u64 {
    if signature.is_empty() {
        0
    } else {
        gas::ADDITIONAL_ECDSA
    }
}

type Done = Result<Bytes, &'static str>;

fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}

fn binding(state: &mut dyn NativeState, address: Address) -> Option<Binding> {
    ok(Binding::read(address, |slot| {
        Ok(state.storage(REGISTRY, slot))
    }))
}

/// Whether `address` is an EVM account that does not exist or is empty.
fn empty(state: &mut dyn NativeState, address: Address) -> bool {
    state.nonce(address) == 0 && state.balance(address).is_zero() && state.code(address).is_empty()
}

fn write(
    state: &mut dyn NativeState,
    address: Address,
    new: &Binding,
    pk: &[u8],
    old: Option<&Binding>,
) {
    for (slot, word) in new.words(address, pk, old.map(|b| b.alg)) {
        state.set_storage(REGISTRY, slot, word);
    }
    let nonce = B256::from(U256::from(new.migration_nonce));
    state.log(Log::new_unchecked(
        REGISTRY,
        vec![BINDING_SET, address.into_word()],
        nonce.0.into(),
    ));
}

/// What a payer signed and with what.
struct Payer<'a> {
    address: Address,
    alg: u8,
    message: B256,
    classical: &'a [u8],
    pq: &'a [u8],
}

impl Payer<'_> {
    /// Whether the payer, authenticated when the block began, is still
    /// authorized by the binding it has now.
    fn authorized(&self, state: &mut dyn NativeState, params: &Params, height: u64) -> bool {
        let bound = binding(state, self.address);
        if self.alg != bound.map_or(0, |b| b.alg) {
            return false;
        }
        let key = bound
            .filter(|_| !self.pq.is_empty())
            .and_then(|b| ok(b.stored_key(self.address, |slot| Ok(state.storage(REGISTRY, slot)))));
        let mode = Mode::at(params, bound.as_ref(), height);
        let bound = bound.as_ref().zip(key.as_deref());
        auth::authorized(
            mode,
            bound,
            self.address,
            &self.message,
            self.classical,
            self.pq,
            None,
        )
    }
}

fn set_key(
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    params: &Params,
    tx: &SetPqKeyTx,
) -> Done {
    let height = call.env.number;
    let cutoff = height >= params.h_q;
    require(call.caller == tx.payer, "caller is not the payer")?;
    require(call.value.is_zero(), "a binding takes no value")?;
    require(tx.fees.chain_id == call.env.chain_id, "wrong chain")?;
    require(height >= params.h_reg, "before H_reg")?;
    require(
        params.accepts_new(tx.alg_id),
        "algorithm takes no new binding",
    )?;
    require(
        is_transition_mode(tx.transition_mode),
        "unknown transition mode",
    )?;
    let payer = Payer {
        address: tx.payer,
        alg: tx.payer_alg_id,
        message: tx.message(),
        classical: &tx.payer_classical_signature,
        pq: &tx.payer_pq_signature,
    };
    require(
        payer.authorized(state, params, height),
        "payer is not authorized",
    )?;
    let no_target_auth = tx.auth_classical_signature.is_empty() && tx.auth_pq_signature.is_empty();
    let own = tx.payer == tx.address;
    require(!own || no_target_auth, "payer signs for its own binding")?;
    let old = binding(state, tx.address);
    match &old {
        None => {
            require(tx.migration_nonce == 0, "migration nonce is not zero")?;
            if cutoff {
                require(
                    tx.activate_height == params.h_q && tx.transition_mode == SOLO,
                    "a binding after the cutoff is SOLO at H_Q",
                )?;
            } else {
                require(
                    (height..=params.h_q).contains(&tx.activate_height),
                    "activation height out of range",
                )?;
            }
            if own {
                // The payer signed every binding field. After the cutoff an
                // unbound payer is INVALID and was refused above.
            } else if !no_target_auth {
                require(!cutoff, "classical authorization after the cutoff")?;
                require(tx.auth_pq_signature.is_empty(), "no key to sign with")?;
                let signer =
                    seth_sip5::tx::recover(&tx.binding_message(), &tx.auth_classical_signature);
                require(signer == Some(tx.address), "target did not authorize")?;
            } else {
                require(
                    tx.address == pq_address(tx.alg_id, &tx.pk_pq),
                    "address is not derived from the key",
                )?;
                require(!reserved(tx.address), "address is reserved")?;
                require(empty(state, tx.address), "derived address is not empty")?;
            }
        }
        Some(old) => {
            require(
                Some(tx.migration_nonce) == old.migration_nonce.checked_add(1),
                "migration nonce is not the next",
            )?;
            require(
                tx.activate_height <= old.activate_height.min(params.h_q),
                "replacement postpones activation",
            )?;
            require(
                !cutoff || tx.transition_mode == SOLO,
                "DUAL after the cutoff",
            )?;
            let mode = Mode::at(params, Some(old), height);
            require(mode != Mode::AlgorithmDisabled, "binding is disabled")?;
            if !own {
                let key = ok(old.stored_key(tx.address, |slot| Ok(state.storage(REGISTRY, slot))));
                let bound = key.as_ref().map(|key| (old, key.as_slice()));
                require(
                    auth::authorized(
                        mode,
                        bound,
                        tx.address,
                        &tx.binding_message(),
                        &tx.auth_classical_signature,
                        &tx.auth_pq_signature,
                        None,
                    ),
                    "target did not authorize",
                )?;
            }
        }
    }
    require(
        cutoff || tx.transition_mode != DUAL || tx.activate_height < params.h_q,
        "DUAL needs an activation height before H_Q",
    )?;
    require(
        auth::verify(tx.alg_id, &tx.pk_pq, &tx.pop_message(), &tx.pop),
        "no proof of possession",
    )?;
    let new = Binding {
        alg: tx.alg_id,
        transition_mode: tx.transition_mode,
        migration_nonce: tx.migration_nonce,
        activate_height: tx.activate_height,
        key_hash: keccak256(&tx.pk_pq).0,
    };
    write(state, tx.address, &new, &tx.pk_pq, old.as_ref());
    Ok(Bytes::new())
}

fn create(
    call: &NativeCall<'_>,
    state: &mut dyn NativeState,
    params: &Params,
    tx: &CreatePqAccountTx,
) -> Done {
    let height = call.env.number;
    require(call.caller == tx.payer, "caller is not the payer")?;
    require(
        call.value == tx.initial_value,
        "value is not the initial value",
    )?;
    require(tx.fees.chain_id == call.env.chain_id, "wrong chain")?;
    require(height >= params.h_reg, "before H_reg")?;
    require(
        params.accepts_new(tx.alg_id),
        "algorithm takes no new binding",
    )?;
    let payer = Payer {
        address: tx.payer,
        alg: tx.payer_alg_id,
        message: tx.message(),
        classical: &tx.payer_classical_signature,
        pq: &tx.payer_pq_signature,
    };
    require(
        payer.authorized(state, params, height),
        "payer is not authorized",
    )?;
    let message = tx.pop_message();
    let mut created = None;
    for i in 0..params.max_create_probes {
        if state.use_gas(gas::CREATE_PROBE) == Some(false) {
            return Err("out of gas");
        }
        let candidate = create_address(&message.0, i);
        if !reserved(candidate) && binding(state, candidate).is_none() && empty(state, candidate) {
            created = Some(candidate);
            break;
        }
    }
    let created = created.ok_or("no eligible address; retry with a new salt")?;
    require(
        auth::verify(tx.alg_id, &tx.pk_pq, &message, &tx.pop),
        "no proof of possession",
    )?;
    let new = Binding {
        alg: tx.alg_id,
        transition_mode: SOLO,
        migration_nonce: 0,
        activate_height: height.min(params.h_q),
        key_hash: keccak256(&tx.pk_pq).0,
    };
    write(state, created, &new, &tx.pk_pq, None);
    // The EVM has moved the value to the registry; it belongs to the account.
    if !state.sub_balance(REGISTRY, tx.initial_value) {
        return Err("value did not arrive");
    }
    state.add_balance(created, tx.initial_value);
    state.log(Log::new_unchecked(
        REGISTRY,
        vec![ACCOUNT_CREATED, created.into_word()],
        Bytes::new(),
    ));
    Ok(Bytes::copy_from_slice(created.into_word().as_slice()))
}

/// Sets the caller's grant to a relayer, replacing any it had, at the
/// version after it. A zero relayer or a past expiry revokes it. The caller
/// is an account with no code: neither a contract nor an account that runs
/// delegated code may grant.
fn grant(call: &NativeCall<'_>, state: &mut dyn NativeState) -> Done {
    use seth_sip5::state::Grant;
    require(call.value.is_zero(), "a grant takes no value")?;
    require(
        state.code(call.caller).is_empty(),
        "an account with code grants nothing",
    )?;
    let before = Grant::read(call.caller, |slot| {
        Ok::<_, std::convert::Infallible>(state.storage(REGISTRY, slot))
    });
    let Ok(before) = before;
    let version = before
        .version
        .checked_add(1)
        .ok_or("no grant version left")?;
    let grant = Grant::from_terms(&call.input[1..], version).ok_or("malformed grant")?;
    require(
        grant.relayer == Address::ZERO
            || (grant.target != Address::ZERO && grant.target != REGISTRY),
        "a grant names its target",
    )?;
    for (slot, word) in grant.words(call.caller) {
        state.set_storage(REGISTRY, slot, word);
    }
    Ok(Bytes::new())
}

fn govern(call: &NativeCall<'_>, state: &mut dyn NativeState, mut params: Params) -> Done {
    let height = call.env.number;
    require(
        call.caller == params.admin && params.admin != Address::ZERO,
        "caller does not govern",
    )?;
    require(call.value.is_zero(), "governance takes no value")?;
    match call.input {
        [GOVERN, SET_CUTOFF, at @ ..] if at.len() == 8 => {
            let at = u64::from_be_bytes(at.try_into().map_err(|_| "malformed height")?);
            require(height < params.h_q, "the cutoff has taken effect")?;
            require(
                at == NO_CUTOFF || at >= height.saturating_add(params.cutoff_notice),
                "cutoff without G_cutoff_notice",
            )?;
            params.h_q = at;
        }
        [GOVERN, DEPRECATE, at @ .., alg] if at.len() == 8 => {
            let at = u64::from_be_bytes(at.try_into().map_err(|_| "malformed height")?);
            require(params.accepts_new(*alg), "algorithm is not live")?;
            require(
                at >= height.saturating_add(params.deprecate_notice),
                "deprecation without G_deprecate",
            )?;
            require(
                implemented().any(|other| other != *alg && params.accepts_new(other)),
                "the last live algorithm",
            )?;
            params.deprecations.insert(*alg, at);
        }
        [GOVERN, ENABLE_SCHEME, alg] => {
            require(scheme(*alg).is_some(), "unknown algorithm")?;
            require(!params.allowed(*alg), "algorithm is already allowed")?;
            require(
                !params.deprecations.contains_key(alg),
                "algorithm is deprecated",
            )?;
            params.allowed |= 1 << *alg;
        }
        _ => return Err("malformed governance call"),
    }
    for (slot, word) in params.words() {
        state.set_storage(REGISTRY, slot, word);
    }
    Ok(Bytes::new())
}
