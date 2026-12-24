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

use std::convert::Infallible;

use alloy_primitives::{b256, keccak256, Address, Bytes, Log, B256, U256};
use axion_pq_auth::{
    auth, create_address, gas,
    mode::Mode,
    reserved, scheme,
    state::{grant_slot, grant_words, implemented, Binding, Params, GRANT},
    tx::{CreatePqAccountTx, SetPqKeyTx, Tx},
    REGISTRY, SOLO,
};

use axion_engine::{BlockFees, Env, HookError, NativeCall, NativeOutcome, NativeState, Natives};

/// `keccak256("PQBindingSet(address,uint64)")`: topic 1 is the address,
/// the data its migration nonce.
pub const BINDING_SET: B256 =
    b256!("0x826f9ed7410c8067b43413dedaf9e0e588f128337db48e4d8b528b8c890b0416");
/// `keccak256("PQAccountCreated(address)")`: topic 1 is `createdPQAddress`.
pub const ACCOUNT_CREATED: B256 =
    b256!("0xd8985b04496fdd2c4026e916beae24f4c7127de8f0da8e9ede9bbac92a65bc1e");

/// The largest input the registry accepts: a binding that carries three
/// of the longest signature, rounded up to a power of two.
pub const MAX_REGISTRY_INPUT: usize = (3 * axion_pq_auth::MAX_SIGNATURE).next_power_of_two();

pub const GOVERN: u8 = 0xF0;
const DEPRECATE: u8 = 2;
const ENABLE_SCHEME: u8 = 3;

#[derive(Debug, PartialEq, Eq)]
pub enum RegistryCall {
    Grant,
    Governance,
    Envelope,
    Halt,
}

pub fn registry_call(disallowed_frame: bool, registry_tx: bool, input: &[u8]) -> RegistryCall {
    if disallowed_frame {
        return RegistryCall::Halt;
    }
    match input.first().copied() {
        Some(GOVERN) => RegistryCall::Governance,
        Some(GRANT) => RegistryCall::Grant,
        Some(axion_pq_auth::SET_PQ_KEY_TX_TYPE | axion_pq_auth::CREATE_PQ_ACCOUNT_TX_TYPE)
            if registry_tx =>
        {
            RegistryCall::Envelope
        }
        _ => RegistryCall::Halt,
    }
}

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
        let disallowed_frame = call.delegate_call || call.call_code || call.read_only;
        let dispatch = registry_call(disallowed_frame, call.registry_tx, call.input);
        if disallowed_frame {
            return NativeOutcome::Halt("the registry takes plain calls only".into());
        }
        let params = ok(Params::read(|slot| Ok(state.storage(REGISTRY, slot))));
        let done = match dispatch {
            RegistryCall::Governance => govern(call, state, params),
            RegistryCall::Grant => grant(call, state),
            RegistryCall::Halt => {
                return NativeOutcome::Halt("not a registry transaction".into());
            }
            RegistryCall::Envelope => match Tx::decode(call.input) {
                Ok(tx) if tx.hash_id() != axion_pq_auth::tx::KECCAK_256 => {
                    return NativeOutcome::Halt("unsupported message hash".into());
                }
                Ok(Tx::SetKey(tx)) => {
                    let required = payer_gas(tx.payer_alg_id, &tx.payer_pq_signature)
                        + gas::verify(tx.alg_id)
                        + gas::BINDING_READ;
                    if state.use_gas(required) == Some(false) {
                        return NativeOutcome::Halt("out of gas".into());
                    }
                    set_key(call, state, &params, &tx)
                }
                Ok(Tx::Create(tx)) => {
                    let required =
                        payer_gas(tx.payer_alg_id, &tx.payer_pq_signature) + gas::verify(tx.alg_id);
                    if state.use_gas(required) == Some(false) {
                        return NativeOutcome::Halt("out of gas".into());
                    }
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

    fn needs_tip_total(&self) -> bool {
        self.inner.needs_tip_total()
    }

    fn end_block(
        &self,
        env: &Env,
        state: &mut dyn NativeState,
        fees: BlockFees,
    ) -> Result<(), HookError> {
        self.inner.end_block(env, state, fees)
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
    require(call.caller == tx.payer, "caller is not the payer")?;
    require(call.value.is_zero(), "a binding takes no value")?;
    require(tx.fees.chain_id == call.env.chain_id, "wrong chain")?;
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
    let own = tx.payer == tx.address;
    let old = binding(state, tx.address).ok_or("target has no binding")?;
    if !own && state.use_gas(gas::verify(old.alg)) == Some(false) {
        return Err("out of gas");
    }
    require(
        Some(tx.migration_nonce) == old.migration_nonce.checked_add(1),
        "rotation nonce is not the next",
    )?;
    require(!params.disabled(old.alg, height), "binding is disabled")?;
    if own {
        require(
            tx.auth_pq_signature.is_empty(),
            "payer signs for its own binding",
        )?;
    } else {
        let (_, len) = axion_pq_auth::lengths(old.alg).ok_or("unknown target scheme")?;
        require(tx.auth_pq_signature.len() == len, "target signature length")?;
        let key = ok(old.stored_key(tx.address, |slot| Ok(state.storage(REGISTRY, slot))))
            .ok_or("target public key is missing")?;
        require(
            auth::verify(old.alg, &key, &tx.binding_message(), &tx.auth_pq_signature),
            "target did not authorize",
        )?;
    }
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
    write(state, tx.address, &new, &tx.pk_pq, Some(&old));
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

fn grant(call: &NativeCall<'_>, state: &mut dyn NativeState) -> Done {
    let base = grant_slot(call.caller);
    let head = state.storage(REGISTRY, base).to_be_bytes::<32>();
    for offset in [1, 3, 2] {
        state.storage(REGISTRY, base + U256::from(offset));
    }
    require(call.value.is_zero(), "grant takes no value")?;
    require(state.code(call.caller).is_empty(), "sender has code")?;
    let version = u32::from_be_bytes(head[..4].try_into().unwrap())
        .checked_add(1)
        .ok_or("grant version has no successor")?;
    let words = grant_words(version, &call.input[1..]).ok_or("malformed grant terms")?;
    for (offset, word) in words.into_iter().enumerate() {
        state.set_storage(REGISTRY, base + U256::from(offset), word);
    }
    Ok(Bytes::new())
}

fn govern(call: &NativeCall<'_>, state: &mut dyn NativeState, mut params: Params) -> Done {
    require(
        call.caller == params.admin && params.admin != Address::ZERO,
        "caller does not govern",
    )?;
    require(call.value.is_zero(), "governance takes no value")?;
    update_governance(&mut params, call.env.number, call.input)?;
    for (slot, word) in params.words() {
        state.set_storage(REGISTRY, slot, word);
    }
    Ok(Bytes::new())
}

pub fn update_governance(
    params: &mut Params,
    height: u64,
    input: &[u8],
) -> Result<(), &'static str> {
    match input {
        [GOVERN, DEPRECATE, at @ .., alg] if at.len() == 8 => {
            let at = u64::from_be_bytes(at.try_into().map_err(|_| "malformed height")?);
            require(params.accepts_new(*alg), "algorithm is not live")?;
            require(
                at != 0 && at >= height.saturating_add(params.deprecate_notice),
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
    Ok(())
}
