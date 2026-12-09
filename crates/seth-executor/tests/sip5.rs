//! SIP-5 conformance: each test is one case of the suite the SIP's "Test
//! Requirements" name, run through block execution.

use std::num::NonZeroUsize;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use revm::state::AccountInfo;
use seth_blockstm::{BlockStm, Interpreter};
use seth_engine::{Engine, Evm2Sequential, Sequential};
use seth_executor::{
    decode_block, plan_decoded, BlockError, BlockOutput, ChainSpec, FlatState, InvalidTx,
    NoNatives, Receipt, Refusal, Rejection, SpecId,
};
use seth_pq::account::Key;
use seth_sip5::{
    create_address,
    mode::Mode,
    pq_address,
    state::{Binding, Grant, Params},
    tx::{self, CreatePqAccountTx, Fees, PqAuthTx, PqTuple, SetPqKeyTx, Tx},
    DUAL, ML_DSA_65, ML_DSA_87, NO_CUTOFF, REGISTRY, SLH_DSA_SHAKE_192F, SOLO,
};
use seth_types::{BlockContext, OrderedBlock};

const CHAIN_ID: u64 = 713_715;
const FUNDS: u64 = 1_000_000_000_000_000_000;
const ADMIN: u8 = 0xAD;

/// A chain where the classical account of every one-byte key below 0x80,
/// and of [`ADMIN`], starts with [`FUNDS`].
struct Chain {
    state: FlatState,
    height: u64,
    engine: &'static dyn Engine,
    /// The height from which the chain authorizes a batch.
    h_batch: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
enum Ran {
    Ok,
    Reverted,
    Unauthorized,
    Rejected,
}

fn classical(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
}

fn address(key: &SigningKey) -> Address {
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

fn pq(alg: u8, byte: u8) -> Key {
    Key::from_seed(alg, &[byte; 32]).unwrap()
}

/// The 65-byte `y_parity || r || s` signature of `key` over `message`.
fn ecdsa(key: &SigningKey, message: B256) -> Bytes {
    let (sig, recid) = key.sign_prehash_recoverable(message.as_slice()).unwrap();
    [&[recid.is_y_odd() as u8][..], &sig.to_bytes()]
        .concat()
        .into()
}

/// What one signature of `alg` adds to a transaction's gas.
fn surcharge(alg: u8) -> u64 {
    let scheme = seth_sip5::scheme(alg).unwrap();
    scheme.verify_gas + seth_sip5::gas::AUTH_BYTE * scheme.signature_len as u64
}

fn fees(nonce: u64, gas_limit: u64) -> Fees {
    Fees {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: 10,
        gas_limit,
    }
}

impl Chain {
    fn new() -> Self {
        Self::on(&Sequential)
    }

    fn on(engine: &'static dyn Engine) -> Self {
        Self::with(engine, |_| {})
    }

    /// A chain whose genesis allows ML-DSA-87 and whose parameters `set` changes.
    fn with(engine: &'static dyn Engine, set: impl FnOnce(&mut Params)) -> Self {
        let params = Params::genesis(0, NO_CUTOFF).allowing(ML_DSA_87);
        Self::from_params(engine, params, set)
    }

    fn genesis(engine: &'static dyn Engine) -> Self {
        Self::from_params(engine, Params::genesis(0, NO_CUTOFF), |_| {})
    }

    fn from_params(
        engine: &'static dyn Engine,
        mut params: Params,
        set: impl FnOnce(&mut Params),
    ) -> Self {
        params.admin = address(&classical(ADMIN));
        set(&mut params);
        let words = params
            .words()
            .into_iter()
            .map(|(slot, word)| (slot.to_be_bytes(), word.to_be_bytes()));
        let registry = REGISTRY.into_array();
        let state = FlatState::with_account(0, registry, U256::ZERO, 1, Vec::new(), words).unwrap();
        Self {
            state,
            height: 10,
            engine,
            h_batch: Some(0),
        }
    }

    /// Executes one block of `txs` and moves to the next height.
    fn block(&mut self, txs: Vec<Vec<u8>>) -> BlockOutput {
        self.road(txs, &[])
    }

    /// [`Chain::block`] of a road whose canonical order left `left_out` out.
    fn road(&mut self, txs: Vec<Vec<u8>>, left_out: &[Vec<u8>]) -> BlockOutput {
        self.try_road(txs, left_out).unwrap()
    }

    /// [`Self::block`], or why the block is not valid.
    fn try_block(&mut self, txs: Vec<Vec<u8>>) -> Result<BlockOutput, BlockError> {
        self.try_road(txs, &[])
    }

    /// [`Self::road`], or why the block is not valid.
    fn try_road(
        &mut self,
        txs: Vec<Vec<u8>>,
        left_out: &[Vec<u8>],
    ) -> Result<BlockOutput, BlockError> {
        let funded: Vec<_> = (1..0x80)
            .chain([ADMIN])
            .map(|b| address(&classical(b)))
            .collect();
        let absent = move |a: Address| {
            funded
                .contains(&a)
                .then(|| AccountInfo::from_balance(U256::from(FUNDS)))
        };
        let mut base_fee = [0; 32];
        base_fee[31] = 7;
        let block = OrderedBlock {
            context: BlockContext {
                number: self.height,
                timestamp: 1_700_000_000 + self.height,
                time_nanos: (1_700_000_000 + self.height) * 1_000_000_000,
                gas_limit: 60_000_000,
                chain_id: CHAIN_ID,
                coinbase: [0xd2; 20],
                base_fee,
                prevrandao: [1; 32],
                parent_hash: [2; 32],
                epoch: None,
                closing_epoch: None,
            },
            txs,
        };
        let chain = ChainSpec {
            chain_id: CHAIN_ID,
            spec: SpecId::AMSTERDAM,
            h_batch: self.h_batch,
        };
        self.height += 1;
        let decoded = decode_block(&block.txs, &chain).unwrap();
        let left_out = decode_block(left_out, &chain).unwrap();
        let planned = plan_decoded(
            self.engine,
            &NoNatives,
            self.state.view(),
            &absent,
            &block.context,
            &decoded,
            &left_out,
            &chain,
        )?;
        self.state
            .apply(block.context.number, &planned.writes)
            .unwrap();
        Ok(BlockOutput {
            receipts: planned.receipts,
            txs: planned.txs,
            gas_used: planned.gas_used,
            evm_lattice: self.state.checksum(),
            writes: planned.writes,
            rejected: planned.rejected,
        })
    }

    /// Executes `tx` alone.
    fn run(&mut self, tx: Vec<u8>) -> Ran {
        let output = self.block(vec![tx]);
        match (&output.receipts[..], &output.rejected[..]) {
            ([receipt], []) if receipt.status => Ran::Ok,
            ([_], []) => Ran::Reverted,
            ([], [rejected]) => match rejected.refusal {
                Refusal::Unauthorized(_) => Ran::Unauthorized,
                _ => Ran::Rejected,
            },
            _ => panic!("one transaction has one outcome"),
        }
    }

    fn slot(&self) -> impl FnMut(U256) -> Result<U256, std::convert::Infallible> + '_ {
        |slot| {
            let word = self
                .state
                .storage(&REGISTRY.into_array(), &slot.to_be_bytes());
            Ok(U256::from_be_bytes(word.unwrap()))
        }
    }

    fn binding(&self, address: Address) -> Option<Binding> {
        Binding::read(address, self.slot()).unwrap()
    }

    fn mode(&self, address: Address) -> Mode {
        let params = Params::read(self.slot()).unwrap();
        Mode::at(&params, self.binding(address).as_ref(), self.height)
    }

    fn balance(&self, address: Address) -> U256 {
        self.state.balance(&address.into_array()).unwrap()
    }
}

/// A classical EIP-1559 call from `key`.
fn call(key: &SigningKey, nonce: u64, to: Address, value: u64, input: Vec<u8>) -> Vec<u8> {
    call_with(key, nonce, 1_000_000, to, value, input)
}

/// [`call`] with a gas limit of `gas`.
fn call_with(
    key: &SigningKey,
    nonce: u64,
    gas: u64,
    to: Address,
    value: u64,
    input: Vec<u8>,
) -> Vec<u8> {
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: gas,
        max_fee_per_gas: 10,
        to: TxKind::Call(to),
        value: U256::from(value),
        input: input.into(),
        ..Default::default()
    };
    let sig = ecdsa(key, tx.signature_hash());
    let signature = Signature::from_bytes_and_parity(&sig[1..], sig[0] == 1);
    let mut raw = Vec::new();
    TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

/// A classical transfer of one wei.
fn transfer(key: &SigningKey, nonce: u64, to: Address) -> Vec<u8> {
    call(key, nonce, to, 1, Vec::new())
}

fn govern(nonce: u64, input: Vec<u8>) -> Vec<u8> {
    call(&classical(ADMIN), nonce, REGISTRY, 0, input)
}

fn enable_scheme(alg: u8) -> Vec<u8> {
    vec![0xF0, 3, alg]
}

/// A `PQAuthTx` transfer of one wei from `sender`, signed by `key` and, for
/// a dual authorization, by `classical` too.
fn pq_transfer(
    sender: Address,
    key: &Key,
    classical: Option<&SigningKey>,
    nonce: u64,
    to: Address,
) -> Vec<u8> {
    let mut tx = PqAuthTx {
        fees: fees(nonce, 200_000 + surcharge(key.alg())),
        to: TxKind::Call(to),
        value: U256::from(1),
        data: Bytes::new(),
        access_list: Default::default(),
        authorization_list: Vec::new(),
        sender,
        alg_id: key.alg(),
        batch: None,
        relay: None,
        proof: Default::default(),
        classical_signature: Bytes::new(),
        pq_signature: Bytes::new(),
    };
    let message = tx.message();
    tx.pq_signature = key.sign(message.as_slice()).into();
    if let Some(classical) = classical {
        tx.classical_signature = ecdsa(classical, message);
    }
    tx.encode()
}

/// `count` one-wei transfers from `sender` at nonces from `nonce`, which one
/// signature by `key` authorizes as a batch.
fn pq_batch(sender: Address, key: &Key, nonce: u64, count: u64, to: Address) -> Vec<PqAuthTx> {
    let mut txs: Vec<PqAuthTx> = (nonce..nonce + count)
        .map(|nonce| {
            let raw = pq_transfer(sender, key, None, nonce, to);
            match seth_sip5::tx::Tx::decode(&raw).unwrap() {
                seth_sip5::tx::Tx::Auth(tx) => tx,
                _ => unreachable!(),
            }
        })
        .collect();
    assert!(seth_sip5::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())));
    txs
}

/// A `SetPQKeyTx` and who authorizes it.
struct Bind<'a> {
    payer: &'a SigningKey,
    payer_nonce: u64,
    /// The payer's bound key, when it signs with that.
    payer_pq: Option<&'a Key>,
    address: Address,
    new: &'a Key,
    migration_nonce: u64,
    activate_height: u64,
    transition_mode: u8,
    /// The target's classical key, for a payer that is not the target.
    auth_classical: Option<&'a SigningKey>,
}

impl<'a> Bind<'a> {
    /// `payer` binds `new` to its own address, SOLO, active at `height`.
    fn own(payer: &'a SigningKey, payer_nonce: u64, new: &'a Key, height: u64) -> Self {
        Bind {
            payer,
            payer_nonce,
            payer_pq: None,
            address: address(payer),
            new,
            migration_nonce: 0,
            activate_height: height,
            transition_mode: SOLO,
            auth_classical: None,
        }
    }

    fn tx(&self) -> Vec<u8> {
        let mut tx = SetPqKeyTx {
            fees: fees(self.payer_nonce, 16_700_000),
            payer: address(self.payer),
            address: self.address,
            alg_id: self.new.alg(),
            pk_pq: self.new.public().into(),
            migration_nonce: self.migration_nonce,
            activate_height: self.activate_height,
            transition_mode: self.transition_mode,
            payer_alg_id: self.payer_pq.map_or(0, Key::alg),
            payer_classical_signature: Bytes::new(),
            payer_pq_signature: Bytes::new(),
            auth_classical_signature: Bytes::new(),
            auth_pq_signature: Bytes::new(),
            pop: Bytes::new(),
        };
        if let Some(key) = self.auth_classical {
            tx.auth_classical_signature = ecdsa(key, tx.binding_message());
        }
        tx.pop = self.new.sign(tx.pop_message().as_slice()).into();
        // The payer signs last: its message covers the other signatures.
        match self.payer_pq {
            Some(key) => tx.payer_pq_signature = key.sign(tx.message().as_slice()).into(),
            None => tx.payer_classical_signature = ecdsa(self.payer, tx.message()),
        }
        tx.encode()
    }
}

fn create(payer: &SigningKey, nonce: u64, new: &Key, salt: u8, value: u64) -> CreatePqAccountTx {
    let mut tx = CreatePqAccountTx {
        fees: fees(nonce, 16_700_000),
        payer: address(payer),
        alg_id: new.alg(),
        pk_pq: new.public().into(),
        creation_salt: B256::repeat_byte(salt),
        initial_value: U256::from(value),
        payer_alg_id: 0,
        payer_classical_signature: Bytes::new(),
        payer_pq_signature: Bytes::new(),
        pop: Bytes::new(),
    };
    tx.pop = new.sign(tx.pop_message().as_slice()).into();
    tx.payer_classical_signature = ecdsa(payer, tx.message());
    tx
}

#[test]
fn registers_each_profile_and_spends_with_it() {
    for alg in [ML_DSA_87, SLH_DSA_SHAKE_192F] {
        let mut chain = Chain::new();
        let (owner, key) = (classical(1), pq(alg, 1));
        let (me, other) = (address(&owner), address(&classical(2)));
        // Nothing is bound: a PQAuthTx is refused, a classical one runs.
        assert_eq!(
            chain.run(pq_transfer(me, &key, None, 0, other)),
            Ran::Unauthorized
        );
        assert_eq!(chain.run(transfer(&owner, 0, other)), Ran::Ok);
        assert_eq!(chain.mode(me), Mode::Legacy);

        assert_eq!(
            chain.run(Bind::own(&owner, 1, &key, chain.height).tx()),
            Ran::Ok
        );
        let binding = chain.binding(me).expect("bound");
        assert_eq!((binding.alg, binding.migration_nonce), (alg, 0));
        assert_eq!(binding.key_hash, keccak256(key.public()).0);
        assert_eq!(chain.mode(me), Mode::PqOnly);

        let before = chain.balance(other);
        assert_eq!(chain.run(pq_transfer(me, &key, None, 2, other)), Ran::Ok);
        assert_eq!(chain.balance(other), before + U256::from(1));
        // The account has cut over: its classical key no longer spends, and
        // neither does a PQ key that is not the bound one.
        assert_eq!(chain.run(transfer(&owner, 3, other)), Ran::Unauthorized);
        assert_eq!(
            chain.run(pq_transfer(me, &pq(alg, 9), None, 3, other)),
            Ran::Unauthorized
        );
    }
}

#[test]
fn genesis_allows_the_primary_and_backup_but_not_optional_ml_dsa_87() {
    let mut chain = Chain::genesis(&Sequential);
    let params = Params::read(chain.slot()).unwrap();
    assert!(params.allowed(ML_DSA_65));
    assert!(params.allowed(SLH_DSA_SHAKE_192F));
    assert!(!params.allowed(ML_DSA_87));

    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    assert_eq!(chain.binding(me).map(|b| b.alg), Some(ML_DSA_65));
    assert_eq!(chain.run(pq_transfer(me, &key, None, 1, other)), Ran::Ok);
}

#[test]
fn a_binding_needs_proof_of_possession_and_the_targets_consent() {
    let mut chain = Chain::new();
    let (owner, sponsor, key) = (classical(1), classical(2), pq(ML_DSA_87, 1));
    let sponsored = |nonce, auth_classical, height| Bind {
        address: address(&owner),
        auth_classical,
        ..Bind::own(&sponsor, nonce, &key, height)
    };
    // A sponsor cannot bind a key to an account that did not sign for it,
    // nor with another account's signature.
    assert_eq!(
        chain.run(sponsored(0, None, chain.height).tx()),
        Ran::Reverted
    );
    assert_eq!(
        chain.run(sponsored(1, Some(&sponsor), chain.height).tx()),
        Ran::Reverted
    );

    // A proof of possession by another key installs nothing.
    let mut forged = Tx::decode(&Bind::own(&owner, 0, &key, chain.height).tx()).unwrap();
    if let Tx::SetKey(tx) = &mut forged {
        tx.pop = pq(ML_DSA_87, 2).sign(tx.pop_message().as_slice()).into();
        tx.payer_classical_signature = ecdsa(&owner, tx.message());
    }
    assert_eq!(chain.run(forged.encode()), Ran::Reverted);
    assert_eq!(chain.binding(address(&owner)), None);

    // With the owner's signature the sponsor pays and the owner is bound.
    assert_eq!(
        chain.run(sponsored(2, Some(&owner), chain.height).tx()),
        Ran::Ok
    );
    assert_eq!(chain.mode(address(&owner)), Mode::PqOnly);
    assert_eq!(chain.mode(address(&sponsor)), Mode::Legacy);
}

#[test]
fn rotates_and_refuses_a_replay_across_the_rotation() {
    let mut chain = Chain::new();
    let owner = classical(1);
    let (me, other) = (address(&owner), address(&classical(2)));
    let (first, second) = (pq(ML_DSA_87, 1), pq(SLH_DSA_SHAKE_192F, 2));
    // A replacement may not activate later than the binding it replaces.
    let bound_at = chain.height;
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &first, bound_at).tx()),
        Ran::Ok
    );

    let rotate = |nonce, migration_nonce, signer: &Key, new: &Key, height| {
        let bind = Bind {
            payer_pq: Some(signer),
            migration_nonce,
            ..Bind::own(&owner, nonce, new, height)
        };
        bind.tx()
    };
    // Signed by the old key before the rotation, run after it.
    let stale_spend = pq_transfer(me, &first, None, 4, other);
    let stale_rotation = rotate(4, 1, &first, &pq(ML_DSA_87, 3), bound_at);

    // A rotation takes the next migration nonce and the current key.
    assert_eq!(
        chain.run(rotate(1, 0, &first, &second, bound_at)),
        Ran::Reverted
    );
    assert_eq!(
        chain.run(rotate(2, 2, &first, &second, bound_at)),
        Ran::Reverted
    );
    assert_eq!(
        chain.run(rotate(3, 1, &second, &second, bound_at)),
        Ran::Unauthorized
    );
    let rotation = rotate(3, 1, &first, &second, bound_at);
    assert_eq!(chain.run(rotation.clone()), Ran::Ok);
    let binding = chain.binding(me).unwrap();
    assert_eq!(
        (binding.alg, binding.migration_nonce),
        (SLH_DSA_SHAKE_192F, 1)
    );
    assert_eq!(binding.key_hash, keccak256(second.public()).0);

    // The old key signs nothing any more, and the rotation does not replay.
    assert_eq!(chain.run(stale_spend), Ran::Unauthorized);
    assert_eq!(chain.run(stale_rotation), Ran::Unauthorized);
    assert_eq!(chain.run(rotation), Ran::Unauthorized);
    assert_eq!(chain.run(pq_transfer(me, &second, None, 4, other)), Ran::Ok);
    assert_eq!(chain.binding(me), Some(binding));
}

#[test]
fn cuts_an_account_over_at_its_height() {
    let mut chain = Chain::new();
    let owner = classical(1);
    let (me, other) = (address(&owner), address(&classical(2)));
    let key = pq(ML_DSA_87, 1);
    let cutover = chain.height + 4;
    let bind = Bind {
        activate_height: cutover,
        transition_mode: DUAL,
        ..Bind::own(&owner, 0, &key, 0)
    };
    assert_eq!(chain.run(bind.tx()), Ran::Ok);

    // Before the height: classical alone or both keys, never PQ alone.
    assert_eq!(chain.mode(me), Mode::LegacyOrDual);
    assert_eq!(chain.run(transfer(&owner, 1, other)), Ran::Ok);
    assert_eq!(
        chain.run(pq_transfer(me, &key, None, 2, other)),
        Ran::Unauthorized
    );
    assert_eq!(
        chain.run(pq_transfer(me, &key, Some(&owner), 2, other)),
        Ran::Ok
    );
    assert_eq!(chain.height, cutover);

    // From the height on: both keys only.
    assert_eq!(chain.mode(me), Mode::DualOnly);
    assert_eq!(chain.run(transfer(&owner, 3, other)), Ran::Unauthorized);
    assert_eq!(
        chain.run(pq_transfer(me, &key, None, 3, other)),
        Ran::Unauthorized
    );
    let stranger = classical(3);
    assert_eq!(
        chain.run(pq_transfer(me, &key, Some(&stranger), 3, other)),
        Ran::Unauthorized
    );
    assert_eq!(
        chain.run(pq_transfer(me, &key, Some(&owner), 3, other)),
        Ran::Ok
    );

    // A replacement cannot postpone the cutover.
    let later = Bind {
        payer_pq: Some(&key),
        migration_nonce: 1,
        activate_height: cutover + 100,
        ..Bind::own(&owner, 4, &key, 0)
    };
    let mut tx = Tx::decode(&later.tx()).unwrap();
    if let Tx::SetKey(tx) = &mut tx {
        tx.payer_classical_signature = ecdsa(&owner, tx.message());
    }
    assert_eq!(chain.run(tx.encode()), Ran::Reverted);
    assert_eq!(chain.binding(me).unwrap().activate_height, cutover);
}

#[test]
fn the_global_cutoff_refuses_classical_senders_but_not_recipients() {
    let mut chain = Chain::new();
    let (bound, unbound) = (classical(1), classical(2));
    let key = pq(ML_DSA_87, 1);
    let late = Bind {
        activate_height: NO_CUTOFF,
        ..Bind::own(&bound, 0, &key, 0)
    };
    assert_eq!(chain.run(late.tx()), Ran::Ok);
    assert_eq!(chain.mode(address(&bound)), Mode::LegacyOrPq);

    // Governance needs the notice period, and only the admin governs.
    let cutoff = chain.height + 100 + 3;
    let set = |at: u64| [&[0xF0, 1][..], &at.to_be_bytes()].concat();
    assert_eq!(chain.run(govern(0, set(chain.height + 50))), Ran::Reverted);
    assert_eq!(
        chain.run(call(&unbound, 0, REGISTRY, 0, set(cutoff))),
        Ran::Reverted
    );
    assert_eq!(chain.run(govern(1, set(cutoff))), Ran::Ok);
    assert_eq!(Params::read(chain.slot()).unwrap().h_q, cutoff);

    chain.height = cutoff - 1;
    assert_eq!(chain.run(transfer(&unbound, 1, address(&bound))), Ran::Ok);

    // At the cutoff the unbound account is INVALID as a sender and the
    // bound one is PQ_ONLY, though its own cutover was never to come.
    assert_eq!(chain.height, cutoff);
    assert_eq!(chain.mode(address(&unbound)), Mode::Invalid);
    assert_eq!(chain.mode(address(&bound)), Mode::PqOnly);
    assert_eq!(
        chain.run(transfer(&unbound, 2, address(&bound))),
        Ran::Unauthorized
    );
    assert_eq!(
        chain.run(transfer(&bound, 1, address(&unbound))),
        Ran::Unauthorized
    );
    // Nor can it still bind a key with its classical signature.
    let key2 = pq(ML_DSA_87, 2);
    assert_eq!(
        chain.run(Bind::own(&unbound, 2, &key2, cutoff).tx()),
        Ran::Unauthorized
    );

    // The unbound account is still a transfer target, and keeps its funds.
    let before = chain.balance(address(&unbound));
    let pay = pq_transfer(address(&bound), &key, None, 1, address(&unbound));
    assert_eq!(chain.run(pay), Ran::Ok);
    assert_eq!(chain.balance(address(&unbound)), before + U256::from(1));
    // The admin is unbound too: after the cutoff it governs nothing.
    assert_eq!(chain.run(govern(2, set(NO_CUTOFF))), Ran::Unauthorized);
}

#[test]
fn governance_can_enable_a_registered_scheme() {
    let mut chain = Chain::with(&Sequential, |params| {
        params.allowed &= !(1 << ML_DSA_87);
    });
    assert!(!Params::read(chain.slot()).unwrap().allowed(ML_DSA_87));
    assert_eq!(chain.run(govern(0, enable_scheme(ML_DSA_87))), Ran::Ok);
    assert!(Params::read(chain.slot()).unwrap().allowed(ML_DSA_87));
}

#[test]
fn governance_rejects_invalid_scheme_enables() {
    let mut already_allowed = Chain::new();
    assert_eq!(
        already_allowed.run(govern(0, enable_scheme(ML_DSA_87))),
        Ran::Reverted
    );

    let mut deprecated = Chain::with(&Sequential, |params| {
        params.allowed &= !(1 << SLH_DSA_SHAKE_192F);
        params.deprecations.insert(SLH_DSA_SHAKE_192F, 100);
    });
    assert_eq!(
        deprecated.run(govern(0, enable_scheme(SLH_DSA_SHAKE_192F))),
        Ran::Reverted
    );

    let mut unknown = Chain::new();
    assert_eq!(unknown.run(govern(0, enable_scheme(0x0c))), Ran::Reverted);

    let mut non_governance = Chain::new();
    assert_eq!(
        non_governance.run(call(
            &classical(1),
            0,
            REGISTRY,
            0,
            enable_scheme(ML_DSA_87)
        )),
        Ran::Reverted
    );

    let mut nonzero_value = Chain::new();
    assert_eq!(
        nonzero_value.run(call_with(
            &classical(ADMIN),
            0,
            1_000_000,
            REGISTRY,
            1,
            enable_scheme(ML_DSA_87)
        )),
        Ran::Reverted
    );

    let mut malformed_length = Chain::new();
    assert_eq!(
        malformed_length.run(govern(0, vec![0xF0, 3, ML_DSA_87, 0])),
        Ran::Reverted
    );

    let mut unknown_operation = Chain::new();
    assert_eq!(
        unknown_operation.run(govern(0, vec![0xF0, 4, ML_DSA_87])),
        Ran::Reverted
    );
}

#[test]
fn a_sponsor_creates_a_funded_pq_account() {
    let mut chain = Chain::new();
    let (sponsor, key) = (classical(1), pq(ML_DSA_87, 7));
    let tx = create(&sponsor, 0, &key, 1, 5_000_000);
    let created = create_address(&tx.pop_message().0, 0);
    let output = chain.block(vec![tx.encode()]);
    assert!(output.receipts[0].status);
    // The receipt names the address: the last log's second topic.
    let log = output.receipts[0].logs.last().unwrap();
    assert_eq!(log.address, REGISTRY.into_array());
    assert_eq!(log.topics[1][12..], created[..]);

    let binding = chain.binding(created).expect("bound");
    assert_eq!(
        (binding.transition_mode, binding.migration_nonce),
        (SOLO, 0)
    );
    assert_eq!(chain.mode(created), Mode::PqOnly);
    assert_eq!(chain.balance(created), U256::from(5_000_000));
    assert_eq!(chain.balance(REGISTRY), U256::ZERO);

    // The new account spends with its key.
    let spend = pq_transfer(created, &key, None, 0, address(&sponsor));
    assert_eq!(chain.run(spend), Ran::Ok);

    // Without the new key's proof of possession nothing is created.
    let mut forged = create(&sponsor, 1, &key, 2, 1);
    forged.pop = pq(ML_DSA_87, 8)
        .sign(forged.pop_message().as_slice())
        .into();
    forged.payer_classical_signature = ecdsa(&sponsor, forged.message());
    let target = create_address(&forged.pop_message().0, 0);
    assert_eq!(chain.run(forged.encode()), Ran::Reverted);
    assert_eq!(
        (chain.binding(target), chain.balance(target)),
        (None, U256::ZERO)
    );
}

/// Gas enough for the registry to run any transaction.
const GAS: u64 = 16_700_000;

/// Code that passes its input and value on to the registry and reverts when
/// the registry fails.
fn forwarder() -> Vec<u8> {
    let mut code = vec![0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x34, 0x73];
    code.extend_from_slice(REGISTRY.as_slice());
    code.extend_from_slice(&[0x5a, 0xf1, 0x60, 0x26, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
    code
}

/// A call from `key` to itself, which it delegates to `code` in the same
/// transaction.
fn delegated(key: &SigningKey, nonce: u64, code: Address, value: u64, input: Vec<u8>) -> Vec<u8> {
    let authorization = Authorization {
        chain_id: U256::from(CHAIN_ID),
        address: code,
        nonce: nonce + 1,
    };
    let sig = ecdsa(key, authorization.signature_hash());
    let signature = Signature::from_bytes_and_parity(&sig[1..], sig[0] == 1);
    let tx = TxEip7702 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: GAS,
        max_fee_per_gas: 10,
        max_priority_fee_per_gas: 0,
        to: address(key),
        value: U256::from(value),
        access_list: Default::default(),
        input: input.into(),
        authorization_list: vec![authorization.into_signed(signature)],
    };
    let sig = ecdsa(key, tx.signature_hash());
    let signature = Signature::from_bytes_and_parity(&sig[1..], sig[0] == 1);
    let mut raw = Vec::new();
    TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
    raw
}

#[test]
fn the_registry_runs_a_transaction_only_as_that_transaction() {
    let plain = |nonce, value, input| call_with(&classical(1), nonce, GAS, REGISTRY, value, input);
    let stm = BlockStm {
        workers: NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    };
    let stm: &'static BlockStm = Box::leak(Box::new(stm));
    let stm2: &'static BlockStm = Box::leak(Box::new(BlockStm {
        interpreter: Interpreter::Evm2,
        ..*stm
    }));
    for engine in [
        &Sequential as &'static dyn Engine,
        &Evm2Sequential,
        stm,
        stm2,
    ] {
        let mut chain = Chain::on(engine);
        let (sponsor, key) = (classical(1), pq(ML_DSA_87, 7));
        let payer = address(&sponsor);
        let tx = create(&sponsor, 0, &key, 1, 5_000_000);
        let (pop, raw) = (tx.pop_message().0, tx.encode());
        assert_eq!(chain.run(raw.clone()), Ran::Ok);
        assert!(chain.binding(create_address(&pop, 0)).is_some());

        // The payer signed for one account. Its transaction's bytes in a
        // plain call, with the same value, make no second one.
        let output = chain.block(vec![plain(1, 5_000_000, raw.clone())]);
        let receipt = &output.receipts[0];
        assert_eq!((receipt.status, receipt.gas_used), (false, GAS));
        assert_eq!(chain.binding(create_address(&pop, 1)), None);
        assert_eq!(chain.balance(REGISTRY), U256::ZERO);

        // Nor does a transaction that was never run, or a binding.
        let unrun = create(&sponsor, 2, &key, 2, 0);
        assert_eq!(chain.run(plain(2, 0, unrun.encode())), Ran::Reverted);
        assert_eq!(
            chain.binding(create_address(&unrun.pop_message().0, 0)),
            None
        );
        let bind = Bind::own(&sponsor, 3, &key, chain.height).tx();
        assert_eq!(chain.run(plain(3, 0, bind)), Ran::Reverted);
        assert_eq!(chain.binding(payer), None);

        // Nor through code the payer delegates to, which calls as the payer.
        let mut init = vec![0x60, 0x28, 0x80, 0x60, 0x09, 0x5f, 0x39, 0x5f, 0xf3];
        init.extend(forwarder());
        let deploy = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: 4,
            gas_limit: 1_000_000,
            max_fee_per_gas: 10,
            to: TxKind::Create,
            input: init.into(),
            ..Default::default()
        };
        let sig = ecdsa(&sponsor, deploy.signature_hash());
        let signature = Signature::from_bytes_and_parity(&sig[1..], sig[0] == 1);
        let mut deploy_raw = Vec::new();
        TxEnvelope::from(deploy.into_signed(signature)).encode_2718(&mut deploy_raw);
        assert_eq!(chain.run(deploy_raw), Ran::Ok);
        let code = payer.create(4);
        assert_eq!(
            chain.run(delegated(&sponsor, 5, code, 5_000_000, raw)),
            Ran::Reverted
        );
        assert_eq!(chain.binding(create_address(&pop, 1)), None);

        // The transaction itself still runs after all of that.
        let again = create(&sponsor, 7, &key, 3, 1);
        assert_eq!(chain.run(again.encode()), Ran::Ok);
    }
}

#[test]
fn dust_bricks_a_derived_address_but_only_delays_a_created_one() {
    let mut chain = Chain::new();
    let (sponsor, griefer) = (classical(1), classical(2));

    // Derived path: the address is the key's, and needs no signature of it.
    let key = pq(ML_DSA_87, 7);
    let derived = |nonce, key: &Key, height| {
        let bind = Bind {
            address: pq_address(key.alg(), &key.public()),
            ..Bind::own(&sponsor, nonce, key, height)
        };
        bind.tx()
    };
    assert_eq!(chain.run(derived(0, &key, chain.height)), Ran::Ok);
    assert_eq!(
        chain.mode(pq_address(ML_DSA_87, &key.public())),
        Mode::PqOnly
    );

    // One wei sent first disqualifies a derived address for good.
    let victim = pq(ML_DSA_87, 8);
    let dusted = pq_address(ML_DSA_87, &victim.public());
    assert_eq!(chain.run(transfer(&griefer, 0, dusted)), Ran::Ok);
    assert_eq!(chain.run(derived(1, &victim, chain.height)), Ran::Reverted);
    assert_eq!(chain.binding(dusted), None);

    // Assigned creation skips a dusted candidate and takes the next.
    let tx = create(&sponsor, 2, &victim, 1, 9);
    let message = tx.pop_message().0;
    assert_eq!(
        chain.run(transfer(&griefer, 1, create_address(&message, 0))),
        Ran::Ok
    );
    assert_eq!(chain.run(tx.encode()), Ran::Ok);
    assert_eq!(chain.binding(create_address(&message, 0)), None);
    assert!(chain.binding(create_address(&message, 1)).is_some());
    assert_eq!(chain.balance(create_address(&message, 1)), U256::from(9));

    // With every candidate dusted the attempt fails; a new salt succeeds.
    let tx = create(&sponsor, 3, &victim, 2, 9);
    let message = tx.pop_message().0;
    let dust = (0..8).map(|i| transfer(&griefer, 2 + i, create_address(&message, i)));
    assert_eq!(chain.block(dust.collect()).receipts.len(), 8);
    assert_eq!(chain.run(tx.encode()), Ran::Reverted);
    assert_eq!(
        chain.run(create(&sponsor, 4, &victim, 3, 9).encode()),
        Ran::Ok
    );
}

#[test]
fn a_deprecated_algorithm_locks_its_accounts() {
    let mut chain = Chain::with(&Sequential, |params| {
        params.allowed &= !(1 << ML_DSA_65);
    });
    let owner = classical(1);
    let (me, other) = (address(&owner), address(&classical(2)));
    let key = pq(SLH_DSA_SHAKE_192F, 1);
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );

    let at = chain.height + 100 + 1;
    let deprecate = |alg, at: u64| [&[0xF0, 2][..], &at.to_be_bytes(), &[alg]].concat();
    assert_eq!(
        chain.run(govern(0, deprecate(SLH_DSA_SHAKE_192F, at))),
        Ran::Ok
    );
    // Announced: no new binding takes it, existing ones still sign.
    let late = pq(SLH_DSA_SHAKE_192F, 2);
    let bind = Bind::own(&owner, 0, &late, chain.height);
    assert_eq!(
        chain.run(
            Bind {
                payer: &classical(3),
                address: address(&classical(3)),
                ..bind
            }
            .tx()
        ),
        Ran::Reverted
    );
    assert_eq!(chain.run(pq_transfer(me, &key, None, 1, other)), Ran::Ok);
    // The last live algorithm cannot be deprecated.
    assert_eq!(
        chain.run(govern(1, deprecate(ML_DSA_87, at + 500))),
        Ran::Reverted
    );

    chain.height = at;
    assert_eq!(chain.mode(me), Mode::AlgorithmDisabled);
    assert_eq!(
        chain.run(pq_transfer(me, &key, None, 2, other)),
        Ran::Unauthorized
    );
    assert_eq!(chain.run(transfer(&owner, 2, other)), Ran::Unauthorized);
    assert!(chain.binding(me).is_some());
}

#[test]
fn the_slh_dsa_profile_binds_rotates_both_ways_and_outlives_the_cutoff() {
    let mut chain = Chain::new();
    let (owner, late) = (classical(1), classical(2));
    let (me, other) = (address(&owner), address(&late));
    let (slh, ml, slh2) = (
        pq(SLH_DSA_SHAKE_192F, 1),
        pq(ML_DSA_87, 2),
        pq(SLH_DSA_SHAKE_192F, 3),
    );
    let bound_at = chain.height;

    // Bind SLH-DSA with the classical key, then spend with it alone.
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &slh, bound_at).tx()),
        Ran::Ok
    );
    assert_eq!(chain.binding(me).unwrap().alg, SLH_DSA_SHAKE_192F);
    assert_eq!(chain.mode(me), Mode::PqOnly);
    assert_eq!(chain.run(transfer(&owner, 1, other)), Ran::Unauthorized);
    assert_eq!(chain.run(pq_transfer(me, &slh, None, 1, other)), Ran::Ok);
    // A signature of the other profile, or of another SLH-DSA key, is not
    // the bound key's.
    assert_eq!(
        chain.run(pq_transfer(me, &ml, None, 2, other)),
        Ran::Unauthorized
    );
    assert_eq!(
        chain.run(pq_transfer(me, &slh2, None, 2, other)),
        Ran::Unauthorized
    );

    let rotate = |nonce, migration_nonce, signer: &Key, new: &Key| {
        let bind = Bind {
            payer_pq: Some(signer),
            migration_nonce,
            ..Bind::own(&owner, nonce, new, bound_at)
        };
        bind.tx()
    };
    // SLH-DSA to ML-DSA: the SLH-DSA key signs the rotation.
    assert_eq!(chain.run(rotate(2, 1, &ml, &ml)), Ran::Unauthorized);
    assert_eq!(chain.run(rotate(2, 1, &slh, &ml)), Ran::Ok);
    assert_eq!(chain.binding(me).unwrap().alg, ML_DSA_87);
    assert_eq!(
        chain.run(pq_transfer(me, &slh, None, 3, other)),
        Ran::Unauthorized
    );
    assert_eq!(chain.run(pq_transfer(me, &ml, None, 3, other)), Ran::Ok);
    // ML-DSA back to SLH-DSA, to another key: the longer ML-DSA key leaves
    // nothing behind.
    assert_eq!(chain.run(rotate(4, 2, &ml, &slh2)), Ran::Ok);
    let binding = chain.binding(me).unwrap();
    assert_eq!(
        (binding.alg, binding.migration_nonce),
        (SLH_DSA_SHAKE_192F, 2)
    );
    assert_eq!(binding.key_hash, keccak256(slh2.public()).0);
    let word = |i| chain.slot()(seth_sip5::state::slot(me, i)).unwrap();
    let stored = [word(2), word(3)].map(|w| w.to_be_bytes::<32>()).concat();
    let len = slh2.public().len();
    assert_eq!(stored[..len], slh2.public()[..]);
    assert!(stored[len..].iter().all(|b| *b == 0) && word(4).is_zero());
    assert_eq!(
        chain.run(pq_transfer(me, &ml, None, 5, other)),
        Ran::Unauthorized
    );
    assert_eq!(
        chain.run(pq_transfer(me, &slh, None, 5, other)),
        Ran::Unauthorized
    );
    assert_eq!(chain.run(pq_transfer(me, &slh2, None, 5, other)), Ran::Ok);

    // A second account binds SLH-DSA for a height that never comes; the
    // global cutoff makes it PQ_ONLY all the same.
    let key = pq(SLH_DSA_SHAKE_192F, 4);
    let never = Bind {
        activate_height: NO_CUTOFF,
        ..Bind::own(&late, 0, &key, 0)
    };
    assert_eq!(chain.run(never.tx()), Ran::Ok);
    assert_eq!(chain.mode(other), Mode::LegacyOrPq);
    let cutoff = chain.height + 100 + 2;
    let set = [&[0xF0, 1][..], &cutoff.to_be_bytes()].concat();
    assert_eq!(chain.run(govern(0, set)), Ran::Ok);
    chain.height = cutoff;
    assert_eq!(chain.mode(other), Mode::PqOnly);
    assert_eq!(chain.mode(me), Mode::PqOnly);
    assert_eq!(chain.run(transfer(&late, 1, me)), Ran::Unauthorized);
    assert_eq!(chain.run(pq_transfer(other, &key, None, 1, me)), Ran::Ok);
    assert_eq!(chain.run(pq_transfer(me, &slh2, None, 6, other)), Ran::Ok);
}

/// Why `output` refused each of `txs` as unauthorized, if it did.
fn refused(txs: &[Vec<u8>], output: &BlockOutput) -> Vec<Option<&'static str>> {
    assert_eq!(output.receipts.len() + output.rejected.len(), txs.len());
    let why = |tx: &Vec<u8>| {
        let hash = keccak256(tx).0;
        let rejected = output.rejected.iter().find(|r| r.hash == hash)?;
        match &rejected.refusal {
            Refusal::Unauthorized(why) => Some(*why),
            other => panic!("{other}"),
        }
    };
    txs.iter().map(why).collect()
}

#[test]
fn a_block_verifies_only_the_bytes_it_has_counted() {
    const FULL: Option<&str> = Some("MaxPQAuthBytesPerBlock reached");
    const UNSIGNED: Option<&str> = Some("signatures do not authorize the sender in its mode");
    let keys: Vec<_> = (1..=3).map(|b| (classical(b), pq(ML_DSA_87, b))).collect();
    let [a, b] = [0, 1].map(|i| address(&keys[i].0));
    let lone = |i: usize, nonce| pq_transfer(address(&keys[i].0), &keys[i].1, None, nonce, a);
    let bytes = |raw: &[u8]| match Tx::decode(raw).unwrap() {
        Tx::Auth(tx) => tx.auth_bytes(),
        _ => unreachable!(),
    };
    // Two lone transfers fit a block, and so does the one binding of each
    // block below.
    let each = bytes(&lone(0, 1));
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = 2 * each;
    });
    for (owner, key) in &keys {
        let bind = Bind::own(owner, 0, key, chain.height).tx();
        assert_eq!(chain.run(bind), Ran::Ok);
    }
    let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();

    // A signature that does not verify was read all the same: its bytes are
    // spent, and the block has room for one more transfer, not two.
    let forged = pq_transfer(a, &pq(ML_DSA_87, 9), None, 1, b);
    let txs = vec![forged, lone(1, 1), lone(2, 1)];
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [UNSIGNED, None, FULL]);
    // So is a forged batch's, which counts every transaction of it.
    let forged = encode(&pq_batch(a, &pq(ML_DSA_87, 9), 1, 2, b));
    assert!(forged.iter().map(|tx| bytes(tx)).sum::<u64>() > each);
    let txs = [forged, vec![lone(1, 2), lone(2, 1)]].concat();
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [UNSIGNED, UNSIGNED, FULL, FULL]);

    // What is refused before any signature is verified spends nothing:
    // another algorithm than the binding's, a batch short of a transaction,
    // and a whole batch below its sender's nonce, which verified once.
    let other = pq_transfer(a, &pq(SLH_DSA_SHAKE_192F, 1), None, 1, b);
    let short = encode(&pq_batch(a, &keys[0].1, 1, 3, b)[..2]);
    let spent = encode(&pq_batch(b, &keys[1].1, 2, 2, a));
    assert_eq!(refused(&spent, &chain.block(spent.clone())), [None; 2]);
    let txs = [
        vec![other],
        short,
        spent,
        vec![lone(1, 4), lone(2, 1), lone(0, 1)],
    ]
    .concat();
    let output = chain.block(txs.clone());
    assert_eq!(
        refused(&txs, &output),
        [
            Some("algorithm is not the binding's"),
            Some("batched transaction outside its whole batch"),
            Some("batched transaction outside its whole batch"),
            Some("batched transaction below its sender's nonce"),
            Some("batched transaction below its sender's nonce"),
            None,
            None,
            FULL,
        ]
    );
    // A unit that does not fit is not verified, and leaves the block's
    // room to a later, smaller one.
    let batch = encode(&pq_batch(a, &keys[0].1, 1, 200, b));
    assert!(batch.iter().map(|tx| bytes(tx)).sum::<u64>() > 2 * each);
    let txs = [batch, vec![lone(1, 5), lone(2, 2)]].concat();
    let output = chain.block(txs.clone());
    let mut want = vec![FULL; 200];
    want.extend([None, None]);
    assert_eq!(refused(&txs, &output), want);
}

#[test]
fn a_batch_first_member_pays_for_verification_and_each_pays_for_its_leaf() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let bind = Bind::own(&owner, 0, &key, chain.height).tx();
    assert_eq!(chain.run(bind), Ran::Ok);
    let txs = pq_batch(me, &key, 1, 3, other);
    let decoded: Vec<_> = txs
        .iter()
        .map(|tx| seth_evm_tx::decode(&tx.encode()).unwrap())
        .collect();
    let output = chain.block(txs.iter().map(PqAuthTx::encode).collect());
    assert_eq!(output.receipts.len(), 3);
    assert_eq!(
        output.gas_used,
        output.receipts.iter().map(|r| r.gas_used).sum::<u64>()
    );
    for (index, ((auth, decoded), receipt)) in
        txs.iter().zip(&decoded).zip(&output.receipts).enumerate()
    {
        let verification = if index == 0 {
            seth_sip5::gas::verify(ML_DSA_87) + seth_sip5::gas::BINDING_READ
        } else {
            0
        };
        assert_eq!(
            auth.surcharge(),
            seth_sip5::gas::AUTH_BYTE * auth.auth_bytes()
                + seth_sip5::gas::BATCH_LEAF
                + verification
        );
        assert_eq!(
            receipt.gas_used,
            seth_engine::initial_gas(decoded, SpecId::AMSTERDAM)
                .unwrap()
                .initial_total_gas()
        );
    }
}

#[test]
fn a_batch_rejected_at_its_first_nonce_executes_no_member() {
    let stm = Box::leak(Box::new(BlockStm {
        workers: NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    }));
    let stm2 = Box::leak(Box::new(BlockStm {
        interpreter: Interpreter::Evm2,
        ..*stm
    }));
    for engine in [
        &Sequential as &'static dyn Engine,
        &Evm2Sequential,
        stm,
        stm2,
    ] {
        let mut chain = Chain::on(engine);
        let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
        let (me, other) = (address(&owner), address(&classical(2)));
        let bind = Bind::own(&owner, 0, &key, chain.height).tx();
        assert_eq!(chain.run(bind), Ran::Ok);
        let balance = chain.balance(me);
        let other_balance = chain.balance(other);
        let mut txs = pq_batch(me, &key, 1, 3, other);
        txs[0].value = balance;
        assert!(seth_sip5::tx::sign_batch(&mut txs, |message| {
            key.sign(message.as_slice())
        }));

        let mut empty = Chain {
            state: chain.state.clone(),
            height: chain.height,
            engine,
            h_batch: chain.h_batch,
        };
        let no_transaction_writes = empty.block(Vec::new()).writes;
        let output = chain.block(txs.iter().map(PqAuthTx::encode).collect());
        assert_eq!((output.receipts.len(), output.rejected.len()), (0, 3));
        assert_eq!(output.gas_used, 0);
        assert_eq!(
            output.rejected[0].refusal.reason(),
            Rejection::InsufficientFunds
        );
        assert_eq!(
            output.rejected[1..]
                .iter()
                .map(|rejected| rejected.refusal.reason())
                .collect::<Vec<_>>(),
            [Rejection::NonceTooHigh; 2]
        );
        assert_eq!(output.writes, no_transaction_writes);
        assert_eq!(chain.balance(me), balance);
        assert_eq!(chain.balance(other), other_balance);
    }
}

#[test]
fn a_payer_signs_for_the_signatures_its_transaction_carries() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let had = chain.balance(address(&owner));
    // Another proof of possession, or another target signature, is another
    // transaction, which the payer did not sign: it is not charged for it.
    let Tx::SetKey(bind) = Tx::decode(&Bind::own(&owner, 0, &key, chain.height + 5).tx()).unwrap()
    else {
        unreachable!()
    };
    let mut other = bind.clone();
    other.pop = pq(ML_DSA_87, 2).sign(bind.pop_message().as_slice()).into();
    assert_eq!(chain.run(other.encode()), Ran::Unauthorized);
    let mut other = bind.clone();
    other.auth_classical_signature = ecdsa(&classical(2), bind.binding_message());
    assert_eq!(chain.run(other.encode()), Ran::Unauthorized);
    let made = create(&owner, 0, &key, 1, 5);
    let mut other = made.clone();
    other.pop = pq(ML_DSA_87, 2).sign(made.pop_message().as_slice()).into();
    assert_eq!(chain.run(other.encode()), Ran::Unauthorized);
    assert_eq!(chain.balance(address(&owner)), had);
    assert_eq!(chain.run(bind.encode()), Ran::Ok);
}

/// Which of `txs` ran in the block of them that gave `output`: the others
/// were refused as unauthorized.
fn ran(txs: &[Vec<u8>], output: &BlockOutput) -> Vec<bool> {
    assert_eq!(output.receipts.len() + output.rejected.len(), txs.len());
    for rejected in &output.rejected {
        assert!(matches!(rejected.refusal, Refusal::Unauthorized(_)));
    }
    txs.iter()
        .map(|tx| {
            let hash = keccak256(tx).0;
            !output.rejected.iter().any(|r| r.hash == hash)
        })
        .collect()
}

#[test]
fn one_signature_authorizes_a_whole_batch_and_nothing_less() {
    for alg in [ML_DSA_87, SLH_DSA_SHAKE_192F] {
        let mut chain = Chain::new();
        let (owner, key) = (classical(1), pq(alg, 1));
        let (me, other) = (address(&owner), address(&classical(2)));
        let bind = Bind::own(&owner, 0, &key, chain.height).tx();
        assert_eq!(chain.run(bind), Ran::Ok);
        let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();

        // A batch runs among other transactions, wherever the block's order
        // puts its own, each with its receipt.
        assert_eq!(chain.run(transfer(&classical(3), 0, other)), Ran::Ok);
        let mut third = 1..;
        let before = chain.balance(other);
        let batch = pq_batch(me, &key, 1, 4, other);
        let mut txs = encode(&batch);
        txs.insert(2, transfer(&classical(3), third.next().unwrap(), other));
        txs.push(pq_transfer(me, &key, None, 5, other));
        let output = chain.block(txs.clone());
        assert_eq!(ran(&txs, &output), [true; 6]);
        assert_eq!(chain.balance(other), before + U256::from(6));
        let hashes: Vec<_> = output.receipts.iter().map(|r| r.tx_hash).collect();
        let raw: Vec<_> = txs.iter().map(|tx| keccak256(tx).0).collect();
        assert_eq!(hashes, raw);
        // Only the first member pays for verification.
        assert!(output.receipts[3].gas_used < output.receipts[5].gas_used);

        // Without one of its transactions, out of order, or with a changed
        // one, none of a batch is authorized; what follows it is.
        let batch = pq_batch(me, &key, 6, 3, other);
        let whole = encode(&batch);
        let mut changed = batch.clone();
        changed[2].value = U256::from(2);
        for broken in [
            vec![whole[0].clone(), whole[1].clone()],
            vec![whole[1].clone(), whole[2].clone()],
            vec![whole[0].clone(), whole[2].clone(), whole[1].clone()],
            vec![whole[1].clone()],
            encode(&changed),
        ] {
            let mut txs = broken.clone();
            txs.push(transfer(&classical(3), third.next().unwrap(), other));
            let output = chain.block(txs.clone());
            let mut want = vec![false; broken.len()];
            want.push(true);
            assert_eq!(ran(&txs, &output), want);
        }
        // A batch signed by another key is refused; the real one still runs,
        // and not a second time.
        let forged = pq_batch(me, &pq(alg, 9), 6, 3, other);
        let forged = encode(&forged);
        assert_eq!(ran(&forged, &chain.block(forged.clone())), [false; 3]);
        assert_eq!(ran(&whole, &chain.block(whole.clone())), [true; 3]);
        let output = chain.block(whole);
        assert_eq!(output.receipts.len(), 0);
    }
}

/// `txs` as a road holds them, in SIP-6 canonical order at the base fee of
/// [`Chain::block`] for a sender whose nonce is `next`.
fn canonical(txs: &[Vec<u8>], next: u64) -> Vec<Vec<u8>> {
    let metas: Vec<_> = txs
        .iter()
        .map(|raw| {
            let seth_sip5::tx::Tx::Auth(tx) = seth_sip5::tx::Tx::decode(raw).unwrap() else {
                unreachable!()
            };
            let headroom = tx.fees.max_fee_per_gas.checked_sub(7);
            seth_ordering::TxMeta {
                hash: keccak256(raw).0,
                sender: tx.sender.into_array(),
                nonce: tx.fees.nonce,
                tip: headroom.map(|h| U256::from(h.min(tx.fees.max_priority_fee_per_gas))),
            }
        })
        .collect();
    let order = seth_ordering::order(&metas, |_| Ok::<_, std::convert::Infallible>(next));
    let order = order.unwrap().txs;
    order.into_iter().map(|i| txs[i].clone()).collect()
}

/// [`pq_batch`] offering `tip` and `cap`.
fn priced(key: &Key, mut txs: Vec<PqAuthTx>, tip: u128, cap: u128) -> Vec<PqAuthTx> {
    for tx in &mut txs {
        tx.fees.max_priority_fee_per_gas = tip;
        tx.fees.max_fee_per_gas = cap;
    }
    assert!(seth_sip5::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())));
    txs
}

#[test]
fn a_road_with_a_batch_and_its_replacement_runs_only_one_that_outbids_every_nonce() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let bind = Bind::own(&owner, 0, &key, chain.height).tx();
    assert_eq!(chain.run(bind), Ran::Ok);
    let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();
    let ran_hashes = |output: &BlockOutput| -> Vec<[u8; 32]> {
        output.receipts.iter().map(|r| r.tx_hash).collect()
    };
    let hashes = |txs: &[Vec<u8>]| txs.iter().map(|tx| keccak256(tx).0).collect::<Vec<_>>();
    // What the transactions that ran cost: their gas and the 1 each sends.
    let spent = |output: &BlockOutput| -> U256 {
        let cost = |r: &Receipt| U256::from(u128::from(r.gas_used) * r.effective_gas_price + 1);
        output.receipts.iter().map(cost).sum()
    };

    // Two batches of the same nonces, each outbidding the other at two of
    // them: SIP-6 keeps a part of each batch, and neither is authorized.
    let mixed = |value: u8, tips: [u128; 4]| {
        let mut txs = pq_batch(me, &key, 1, 4, other);
        for (tx, tip) in txs.iter_mut().zip(tips) {
            tx.value = U256::from(value);
            tx.fees.max_priority_fee_per_gas = tip;
            tx.fees.max_fee_per_gas = 11;
        }
        assert!(seth_sip5::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())));
        encode(&txs)
    };
    let (old, same) = (mixed(1, [1, 0, 1, 0]), mixed(2, [0, 1, 0, 1]));
    let road = canonical(&[old.clone(), same.clone()].concat(), 1);
    assert!(road == [&old[0], &same[1], &old[2], &same[3]].map(Vec::clone));
    assert_eq!(chain.block(road).receipts.len(), 0);

    // A replacement outbidding every nonce wins them all, in either lane
    // order, and runs whole.
    let new = pq_batch(me, &key, 1, 4, other);
    let new = encode(&priced(&key, new, 2, 11));
    for road in [[old.clone(), new.clone()], [new.clone(), old.clone()]] {
        assert_eq!(canonical(&road.concat(), 1), new);
    }
    let output = chain.block(canonical(&[old.clone(), new.clone()].concat(), 1));
    assert_eq!(ran_hashes(&output), hashes(&new));

    // A shorter replacement cancels the tail: what is left of the old batch
    // follows it in the road, a part, and is refused at no cost.
    let old = encode(&pq_batch(me, &key, 5, 4, other));
    let short = pq_batch(me, &key, 5, 2, other);
    let short = encode(&priced(&key, short, 1, 11));
    let road = canonical(&[old.clone(), short.clone()].concat(), 5);
    assert_eq!(road, [short.clone(), old[2..].to_vec()].concat());
    let before = chain.balance(me);
    let output = chain.block(road.clone());
    assert_eq!(ran_hashes(&output), hashes(&short));
    assert_eq!(ran(&road, &output), [true, true, false, false]);
    assert_eq!(before - chain.balance(me), spent(&output));

    // One transaction signed alone at the first nonce cancels a batch.
    let old = encode(&pq_batch(me, &key, 7, 4, other));
    let mut cancel = pq_batch(me, &key, 7, 1, other);
    cancel[0].fees.max_priority_fee_per_gas = 1;
    cancel[0].fees.max_fee_per_gas = 11;
    cancel[0].batch = None;
    cancel[0].pq_signature = key.sign(cancel[0].message().as_slice()).into();
    let cancel = encode(&cancel);
    let road = canonical(&[old, cancel.clone()].concat(), 7);
    let before = chain.balance(me);
    let output = chain.block(road);
    assert_eq!(ran_hashes(&output), hashes(&cancel));
    assert_eq!(before - chain.balance(me), spent(&output));
}

/// The grant a sender gives `relayer` for the transfers of [`calls`] to
/// `target`, up to height `expiry`.
fn leave(relayer: Address, expiry: u64, target: Address) -> Grant {
    Grant {
        relayer,
        expiry,
        target,
        selector: None,
        value_cap: U256::from(1),
        fee_cap: 10,
        version: 0,
    }
}

/// The call of `key`'s account that sets its grant to `grant`.
fn grant(key: &SigningKey, nonce: u64, grant: Grant) -> Vec<u8> {
    let input = [&[0xE0][..], &grant.terms()].concat();
    call(key, nonce, REGISTRY, 0, input)
}

/// One transfer to `to` of each of `senders`, at its nonce.
fn calls(senders: &[(Address, u64)], to: Address) -> Vec<PqAuthTx> {
    senders
        .iter()
        .map(|(sender, nonce)| PqAuthTx {
            fees: fees(*nonce, 300_000),
            to: TxKind::Call(to),
            value: U256::from(1),
            data: Bytes::new(),
            access_list: Default::default(),
            authorization_list: Vec::new(),
            sender: *sender,
            alg_id: ML_DSA_87,
            batch: None,
            relay: None,
            proof: Default::default(),
            classical_signature: Bytes::new(),
            pq_signature: Bytes::new(),
        })
        .collect()
}

/// `txs` as the batch `id` that `relayer` signs once with `key`, each under
/// its sender's grant of `versions`.
fn relay(
    relayer: Address,
    key: &Key,
    id: u64,
    mut txs: Vec<PqAuthTx>,
    versions: &[u32],
) -> Vec<Vec<u8>> {
    let sign = |message: &B256| key.sign(message.as_slice());
    assert!(seth_sip5::tx::sign_relay(
        &mut txs,
        versions,
        relayer,
        key.alg(),
        id,
        sign
    ));
    txs.iter().map(PqAuthTx::encode).collect()
}

#[test]
fn a_relayer_signs_once_for_the_senders_that_granted_it_and_no_others() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..6).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let far = chain.height + 100;
    for key in &users[..3] {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    // A batch is two transactions or more: this sender's stands beside the
    // one each case below is about.
    let mate = address(&classical(7));
    assert_eq!(
        chain.run(grant(&classical(7), 0, leave(relayer, far, other))),
        Ran::Ok
    );
    // A grant names its target.
    let nowhere = leave(relayer, far, Address::ZERO);
    assert_eq!(chain.run(grant(&users[3], 0, nowhere)), Ran::Reverted);
    let at = |nonce: u64, users: &[Address]| -> Vec<(Address, u64)> {
        users.iter().map(|user| (*user, nonce)).collect()
    };
    let relayed = |id: u64, senders: &[(Address, u64)], to: Address, versions: &[u32]| {
        relay(relayer, &key, id, calls(senders, to), versions)
    };
    let refused = |chain: &mut Chain, txs: Vec<Vec<u8>>| {
        let output = chain.block(txs.clone());
        assert_eq!(ran(&txs, &output), vec![false; txs.len()]);
    };

    // Each sender pays for its own transaction, at its own nonce, and the
    // block's order may put them anywhere.
    let before: Vec<U256> = user.iter().map(|u| chain.balance(*u)).collect();
    let mut txs = relayed(0, &at(1, &user[..3]), other, &[1; 3]);
    txs.reverse();
    txs.push(pq_transfer(relayer, &key, None, 1, other));
    let output = chain.block(txs.clone());
    assert_eq!(ran(&txs, &output), [true; 4]);
    for (user, before) in user[..3].iter().zip(&before) {
        assert!(chain.balance(*user) < *before);
    }
    assert!(output.receipts[0].gas_used * 2 < output.receipts[3].gas_used);
    // A transaction pays its surcharge to the gas, on either interpreter.
    let alone = 21_000 + PqAuthTx::lone_surcharge(ML_DSA_87, false);
    assert_eq!(output.receipts[3].gas_used, alone);
    chain.engine = &seth_engine::Evm2Sequential;
    let txs = vec![pq_transfer(relayer, &key, None, 2, other)];
    assert_eq!(chain.block(txs).receipts[0].gas_used, alone);
    chain.engine = &seth_engine::Sequential;

    // A sender without a grant, a changed call, a missing member: none runs.
    refused(&mut chain, relayed(1, &at(2, &user[..4]), other, &[1; 4]));
    let whole = relayed(2, &at(2, &user[..3]), other, &[1; 3]);
    let mut changed = whole.clone();
    let Tx::Auth(mut tx) = Tx::decode(&changed[1]).unwrap() else {
        unreachable!()
    };
    tx.value = U256::ZERO;
    changed[1] = tx.encode();
    refused(&mut chain, changed);
    refused(&mut chain, whole[..2].to_vec());

    // Nor does a call outside what a sender granted: another target, more
    // value, a higher bid, a grant of another version.
    let one = [(user[0], 2), (mate, 1)];
    refused(&mut chain, relayed(3, &one, REGISTRY, &[1; 2]));
    refused(&mut chain, relayed(4, &one, user[1], &[1; 2]));
    refused(&mut chain, relayed(5, &one, other, &[0, 1]));
    refused(&mut chain, relayed(6, &one, other, &[2, 1]));
    let mut rich = calls(&one, other);
    rich[0].value = U256::from(2);
    refused(&mut chain, relay(relayer, &key, 7, rich, &[1; 2]));
    let mut dear = calls(&one, other);
    dear[0].fees.max_fee_per_gas = 11;
    refused(&mut chain, relay(relayer, &key, 8, dear, &[1; 2]));

    // A grant of a selector takes calls of it alone, and replaces the
    // grant before it.
    let narrow = Grant {
        selector: Some([1, 2, 3, 4]),
        ..leave(relayer, far, other)
    };
    assert_eq!(chain.run(grant(&users[0], 2, narrow)), Ran::Ok);
    let one = [(user[0], 3), (mate, 1)];
    refused(&mut chain, relayed(9, &one, other, &[2, 1]));
    let mut named = calls(&one, other);
    named[0].data = vec![1, 2, 3, 4, 5].into();
    refused(&mut chain, relay(relayer, &key, 10, named.clone(), &[1; 2]));
    let named = relay(relayer, &key, 11, named, &[2, 1]);
    assert_eq!(ran(&named, &chain.block(named.clone())), [true; 2]);

    // A grant is revoked, and ends at its expiry.
    let revoked = leave(Address::ZERO, 0, Address::ZERO);
    assert_eq!(chain.run(grant(&users[0], 4, revoked)), Ran::Ok);
    let mut named = calls(&[(user[0], 5), (mate, 2)], other);
    named[0].data = vec![1, 2, 3, 4].into();
    refused(&mut chain, relay(relayer, &key, 12, named, &[3, 1]));
    let brief = leave(relayer, chain.height, other);
    assert_eq!(chain.run(grant(&users[1], 2, brief)), Ran::Ok);
    refused(
        &mut chain,
        relayed(13, &[(user[1], 3), (mate, 2)], other, &[2, 1]),
    );

    // A sender that spends its nonce itself in the same block takes only its
    // own member out, whether the canonical order leaves that member out of
    // the road or the member reaches its turn stale.
    let again = leave(relayer, far, other);
    assert_eq!(chain.run(grant(&users[1], 3, again)), Ran::Ok);
    let pair = |id: u64, nonces: [u64; 2]| {
        let senders = [(user[1], nonces[0]), (user[2], nonces[1])];
        relayed(id, &senders, other, &[3, 1])
    };
    let batch = pair(14, [4, 2]);
    let road = vec![transfer(&users[2], 2, other), batch[0].clone()];
    let output = chain.road(road.clone(), &batch[1..]);
    assert_eq!(ran(&road, &output), [true; 2]);
    // The member left out twice is still one member, and one left out of
    // another batch does not complete this one.
    let (batch, stray) = (pair(15, [5, 3]), pair(16, [9, 9]));
    let road = vec![transfer(&users[2], 3, other), batch[0].clone()];
    let twice = [batch[1].clone(), batch[1].clone()];
    assert_eq!(ran(&road, &chain.road(road.clone(), &twice)), [true; 2]);
    let batch = pair(17, [6, 4]);
    let road = vec![batch[0].clone()];
    let output = chain.road(road.clone(), &stray[1..]);
    assert_eq!(ran(&road, &output), [false]);

    let mut txs = vec![transfer(&users[2], 4, other)];
    txs.extend(pair(18, [6, 4]));
    let output = chain.block(txs.clone());
    // Its member is rejected for its nonce; the other still runs, since the
    // batch was authorized whole before either ran.
    assert_eq!(output.receipts.len(), 2);
    assert!(output.receipts.iter().all(|receipt| receipt.status));
    let [stale] = &output.rejected[..] else {
        panic!("one member is stale");
    };
    assert_eq!(stale.hash, keccak256(&txs[2]).0);
    assert!(!matches!(stale.refusal, Refusal::Unauthorized(_)));
}

#[test]
fn a_relayed_batch_shares_the_cost_of_the_backup_scheme() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(SLH_DSA_SHAKE_192F, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..4).map(classical).collect();
    let far = chain.height + 100;
    for user in &users {
        assert_eq!(
            chain.run(grant(user, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    let alone = 21_000 + PqAuthTx::lone_surcharge(SLH_DSA_SHAKE_192F, false);
    let senders: Vec<(Address, u64)> = users.iter().map(|user| (address(user), 1)).collect();
    let mut members = calls(&senders, other);
    // Half of the signature's cost does not fit the limit of `calls`.
    for tx in &mut members {
        tx.fees.gas_limit = alone;
    }
    let txs = relay(relayer, &key, 0, members, &[1; 2]);
    let output = chain.block(txs.clone());
    assert_eq!(ran(&txs, &output), [true; 2]);
    let used: u64 = output.receipts.iter().map(|receipt| receipt.gas_used).sum();
    let each = 21_000 + seth_sip5::gas::RELAY_READ + seth_sip5::gas::BATCH_LEAF;
    assert!((alone..alone + 2 * each).contains(&used));
}

#[test]
fn a_grant_does_not_outlive_what_its_sender_may_do() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    // One sender stays unbound, one binds the primary scheme and one the
    // backup, each to cut over only at `H_Q`.
    let users: Vec<SigningKey> = (2..6).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let keys = [
        pq(ML_DSA_87, 3),
        pq(SLH_DSA_SHAKE_192F, 4),
        pq(ML_DSA_87, 5),
    ];
    for (payer, new) in users[1..].iter().zip(&keys) {
        let late = Bind {
            activate_height: NO_CUTOFF,
            ..Bind::own(payer, 0, new, 0)
        };
        assert_eq!(chain.run(late.tx()), Ran::Ok);
    }
    let at = chain.height + 100 + 10;
    for (i, key) in users.iter().enumerate() {
        let leave = leave(relayer, at + 100, other);
        assert_eq!(chain.run(grant(key, i.min(1) as u64, leave)), Ran::Ok);
    }
    let cutoff = [&[0xF0, 1][..], &at.to_be_bytes()].concat();
    let backup = [&[0xF0, 2][..], &at.to_be_bytes(), &[SLH_DSA_SHAKE_192F]].concat();
    assert_eq!(chain.run(govern(0, cutoff)), Ran::Ok);
    assert_eq!(chain.run(govern(1, backup)), Ran::Ok);
    let relayed = |id: u64, nonce: u64, of: &[usize]| {
        let senders: Vec<_> = of
            .iter()
            .map(|&i| (user[i], nonce + i.min(1) as u64))
            .collect();
        relay(
            relayer,
            &key,
            id,
            calls(&senders, other),
            &vec![1; of.len()],
        )
    };

    // Before the cutoff the relayer signs for all four.
    chain.height = at - 1;
    let txs = relayed(0, 1, &[0, 1, 2, 3]);
    assert_eq!(ran(&txs, &chain.block(txs.clone())), [true; 4]);

    // At it the unbound sender is INVALID and the backup scheme disabled:
    // the grants stand, and the relayer signs for neither sender.
    assert_eq!(chain.height, at);
    let modes = [
        Mode::Invalid,
        Mode::PqOnly,
        Mode::AlgorithmDisabled,
        Mode::PqOnly,
    ];
    let now: Vec<Mode> = user.iter().map(|user| chain.mode(*user)).collect();
    assert_eq!(now, modes);
    for (id, blocked) in [(1, 0), (2, 2)] {
        let txs = relayed(id, 2, &[1, blocked]);
        assert_eq!(ran(&txs, &chain.block(txs.clone())), [false; 2]);
    }
    let txs = relayed(3, 2, &[1, 3]);
    assert_eq!(ran(&txs, &chain.block(txs.clone())), [true; 2]);
}

#[test]
fn a_stranger_takes_no_place_in_a_relayed_batch() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..5).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let far = chain.height + 100;
    for key in &users[..2] {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    let pair = |id: u64, second: Address, nonce: u64| {
        let senders = [(user[0], 1 + id), (second, nonce)];
        relay(relayer, &key, id, calls(&senders, other), &[1, 1])
    };
    // A sender that gave the relayer no leave names the batch and an index
    // of it. It is refused alone, in the road or left out of it, and the
    // batch runs whole.
    let (batch, stray) = (pair(0, user[1], 1), pair(0, user[2], 0));
    let txs = vec![stray[1].clone(), batch[0].clone(), batch[1].clone()];
    assert_eq!(ran(&txs, &chain.block(txs.clone())), [false, true, true]);
    let (batch, stray) = (pair(1, user[1], 2), pair(1, user[2], 0));
    let output = chain.road(batch.clone(), &stray[1..]);
    assert_eq!(ran(&batch, &output), [true; 2]);
    // Nor does it stand in for the member the batch lacks.
    let (batch, stray) = (pair(2, user[1], 3), pair(2, user[2], 0));
    let txs = vec![batch[0].clone(), stray[1].clone()];
    assert_eq!(ran(&txs, &chain.block(txs.clone())), [false; 2]);
}

#[test]
fn a_relayed_batch_is_told_by_its_first_transaction() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..4).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let far = chain.height + 100;
    for key in &users {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    // The same calls under the same id, signed by the relayer and by a key
    // that is not its own: the transactions that follow differ only in the
    // first transaction they name.
    let pair = |id: u64, key: &Key| {
        let senders = [(user[0], 1 + id), (user[1], 1 + id)];
        relay(relayer, key, id, calls(&senders, other), &[1, 1])
    };
    let forger = pq(ML_DSA_87, 7);
    let (batch, stray) = (pair(0, &key), pair(0, &forger));
    assert_ne!(batch[1], stray[1]);
    // One that names a first transaction the block lacks takes no place in
    // the batch, in the road or left out of it.
    let txs = vec![stray[1].clone(), batch[0].clone(), batch[1].clone()];
    assert_eq!(ran(&txs, &chain.block(txs.clone())), [false, true, true]);
    let (batch, stray) = (pair(1, &key), pair(1, &forger));
    let output = chain.road(batch.clone(), &stray[1..]);
    assert_eq!(ran(&batch, &output), [true; 2]);
    // Nor does it stand in for the one the batch lacks, and a batch whose
    // first transaction the relayer did not sign is refused whole.
    let (batch, stray) = (pair(2, &key), pair(2, &forger));
    for txs in [vec![batch[0].clone(), stray[1].clone()], stray] {
        assert_eq!(ran(&txs, &chain.block(txs.clone())), [false; 2]);
    }
}

#[test]
fn a_relayed_batch_is_refused_once_a_sender_has_spent_its_nonce() {
    const STALE: Option<&str> = Some("batched transaction below its sender's nonce");
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..4).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let far = chain.height + 100;
    for key in &users {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    let pair = |id: u64, nonces: [u64; 2]| {
        let senders = [(user[0], nonces[0]), (user[1], nonces[1])];
        relay(relayer, &key, id, calls(&senders, other), &[1, 1])
    };
    // A sender that spends its nonce in the block of the batch only loses
    // its own place: the batch is whole at the start of the block.
    let batch = pair(0, [1, 1]);
    let spend = call(&users[1], 1, other, 0, Vec::new());
    let output = chain.block(vec![spend, batch[0].clone(), batch[1].clone()]);
    assert_eq!(output.receipts.len(), 2);
    let [rejected] = &output.rejected[..] else {
        panic!("{:?}", output.rejected)
    };
    assert_eq!(rejected.hash, keccak256(&batch[1]).0);
    assert!(!matches!(rejected.refusal, Refusal::Unauthorized(_)));
    // The batch that ran is not read again, whole or with the ordering
    // leaving the spent sender out.
    assert_eq!(refused(&batch, &chain.block(batch.clone())), [STALE; 2]);
    let output = chain.road(batch[1..].to_vec(), &batch[..1]);
    assert_eq!(refused(&batch[1..], &output), [STALE]);
    // Nor is one that a sender spent its nonce ahead of, in an earlier
    // block: the sender that did not is refused with it.
    let batch = pair(1, [2, 1]);
    assert_eq!(refused(&batch, &chain.block(batch.clone())), [STALE; 2]);
    let output = chain.road(batch[..1].to_vec(), &batch[1..]);
    assert_eq!(refused(&batch[..1], &output), [STALE]);
    let batch = pair(2, [2, 2]);
    assert_eq!(ran(&batch, &chain.block(batch.clone())), [true; 2]);
}

#[test]
fn a_sender_of_a_relayed_batch_that_does_not_run_pays_its_share() {
    const BASE_FEE: u64 = 7;
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    let coinbase = Address::from([0xd2; 20]);
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let users: Vec<SigningKey> = (2..5).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let far = chain.height + 100;
    for key in &users {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    let batch = |id: u64, nonces: [u64; 3]| {
        let senders: Vec<_> = user.iter().copied().zip(nonces).collect();
        relay(relayer, &key, id, calls(&senders, other), &[1; 3])
    };
    let share = |raw: &Vec<u8>| match Tx::decode(raw).unwrap() {
        Tx::Auth(tx) => U256::from(tx.surcharge() * BASE_FEE),
        _ => unreachable!(),
    };
    let balances = |chain: &Chain| -> Vec<U256> {
        let of = |a: &Address| chain.balance(*a);
        user.iter().chain([&relayer, &coinbase]).map(of).collect()
    };

    // The first runs. The second spent its nonce earlier in the block, and
    // the block's order left the third out: each owes its own share, and
    // neither the relayer nor the one that ran owes theirs.
    let txs = batch(0, [1; 3]);
    let spend = call(&users[1], 1, other, 0, Vec::new());
    let had = balances(&chain);
    let output = chain.road(vec![spend, txs[0].clone(), txs[1].clone()], &txs[2..]);
    assert_eq!((output.receipts.len(), output.rejected.len()), (2, 1));
    let fee = |i: usize| U256::from(output.receipts[i].gas_used * BASE_FEE);
    let now = balances(&chain);
    assert_eq!(now[0], had[0] - fee(1) - U256::from(1));
    assert_eq!(now[1], had[1] - fee(0) - share(&txs[1]));
    assert_eq!(now[2], had[2] - share(&txs[2]));
    assert_eq!(now[3], had[3]);
    let shares = share(&txs[1]) + share(&txs[2]);
    assert_eq!(now[4], had[4] + fee(0) + fee(1) + shares);
    assert_eq!(output.gas_used, output.receipts[1].cumulative_gas_used);

    // A batch none of which runs owes nothing.
    let txs = batch(1, [2, 2, 1]);
    let spend = call(&users[0], 2, other, 0, Vec::new());
    let had = balances(&chain);
    let output = chain.road(vec![spend, txs[0].clone()], &txs[1..]);
    assert_eq!((output.receipts.len(), output.rejected.len()), (1, 1));
    let now = balances(&chain);
    assert_eq!(now[1..4], had[1..4]);
    assert_eq!(now[4] - had[4], had[0] - now[0]);

    // One left out owes no more gas than it declared.
    let senders = [(user[0], 3), (user[1], 2), (user[2], 1)];
    let mut txs = calls(&senders, other);
    txs[2].fees.gas_limit = 10_000;
    let txs = relay(relayer, &key, 2, txs, &[1; 3]);
    let had = balances(&chain);
    let output = chain.road(txs[..2].to_vec(), &txs[2..]);
    assert_eq!((output.receipts.len(), output.rejected.len()), (2, 0));
    let owed = U256::from(10_000 * BASE_FEE);
    assert!(owed < share(&txs[2]));
    assert_eq!(balances(&chain)[2], had[2] - owed);
}

#[test]
fn a_relayed_batch_spends_its_bytes_only_once_they_are_verified() {
    const FULL: Option<&str> = Some("MaxPQAuthBytesPerBlock reached");
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (relayer, other) = (address(&owner), address(&classical(9)));
    let users: Vec<SigningKey> = (2..5).map(classical).collect();
    let user: Vec<Address> = users.iter().map(address).collect();
    let pair = |id: u64, second: usize, key: &Key| {
        let senders = [(user[0], 1), (user[second], second as u64 % 2)];
        relay(relayer, key, id, calls(&senders, other), &[1, 1])
    };
    let bytes = |txs: &[Vec<u8>]| -> u64 {
        let bytes = |raw: &Vec<u8>| match Tx::decode(raw).unwrap() {
            Tx::Auth(tx) => tx.auth_bytes(),
            _ => unreachable!(),
        };
        txs.iter().map(bytes).sum()
    };
    // A block has room for one relayed batch of two and a transfer.
    let lone = pq_transfer(relayer, &key, None, 1, other);
    let room = bytes(&pair(0, 1, &key)) + bytes(std::slice::from_ref(&lone));
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = room;
    });
    assert_eq!(
        chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
        Ran::Ok
    );
    let far = chain.height + 100;
    for key in &users[..2] {
        assert_eq!(
            chain.run(grant(key, 0, leave(relayer, far, other))),
            Ran::Ok
        );
    }
    // A batch the relayer did not sign was read all the same, and leaves
    // no room for the one it did.
    let txs = [pair(0, 1, &pq(ML_DSA_87, 7)), pair(1, 1, &key)].concat();
    let why = refused(&txs, &chain.block(txs.clone()));
    assert!(why[0].is_some() && why[0] == why[1]);
    assert_eq!(why[2..], [FULL; 2]);
    // One with a sender that gave the relayer no leave is refused before
    // its signature is read, and spends nothing.
    let txs = [pair(2, 2, &key), pair(1, 1, &key), vec![lone]].concat();
    let why = refused(&txs, &chain.block(txs.clone()));
    assert!(why[0].is_some() && why[1].is_some());
    assert_eq!(why[2..], [None; 3]);
    // One the block's order left nothing of is no batch of the block, and
    // spends nothing.
    let next = |id: u64| {
        let senders = [(user[0], 2), (user[1], 2)];
        relay(relayer, &key, id, calls(&senders, other), &[1, 1])
    };
    let lone = pq_transfer(relayer, &key, None, 2, other);
    let txs = [next(3), vec![lone]].concat();
    let output = chain.road(txs.clone(), &next(4));
    assert_eq!(refused(&txs, &output), [None; 3]);
}

#[test]
fn a_batch_is_authorized_from_the_height_its_chain_sets() {
    const EARLY: Option<&str> = Some(seth_evm_tx::BEFORE_BATCHES);
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();
    for h_batch in [None, Some(13)] {
        // A block has room for the signatures of a binding: more than one
        // transfer's, less than a batch's and a transfer's.
        let bind = Bind::own(&owner, 0, &key, 10).tx();
        let mut chain = Chain::with(&Sequential, |params| {
            params.max_auth_bytes_per_block = Tx::decode(&bind).unwrap().auth_bytes();
        });
        chain.h_batch = h_batch;
        assert_eq!(chain.run(bind), Ran::Ok);
        assert_eq!(chain.run(pq_transfer(me, &key, None, 1, other)), Ran::Ok);
        // Below the height a batch is refused with nothing verified, so the
        // transfer after it has the room: a transaction on its own does not
        // wait for the height.
        assert_eq!(chain.height, 12);
        let txs = [
            encode(&pq_batch(me, &key, 2, 2, other)),
            vec![pq_transfer(me, &key, None, 2, other)],
        ]
        .concat();
        assert_eq!(
            refused(&txs, &chain.block(txs.clone())),
            [EARLY, EARLY, None]
        );
        assert_eq!(chain.height, 13);
        let txs = encode(&pq_batch(me, &key, 3, 2, other));
        let want = if h_batch.is_some() { None } else { EARLY };
        assert_eq!(refused(&txs, &chain.block(txs.clone())), [want; 2]);
    }
}

#[test]
fn a_chain_sip5_is_not_active_on_has_no_transaction_of_its_types() {
    let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let txs = || {
        let mut txs = vec![
            Bind::own(&owner, 0, &key, 10).tx(),
            pq_transfer(me, &key, None, 1, other),
        ];
        txs.extend(pq_batch(me, &key, 2, 2, other).iter().map(PqAuthTx::encode));
        txs
    };
    let users = [4, 5].map(|byte| (address(&classical(byte)), 0));
    let relayed = || relay(me, &key, 0, calls(&users, other), &[0; 2]);
    for tx in txs().into_iter().chain(relayed()) {
        let mut chain = Chain::new();
        chain.state = FlatState::new();
        let (hash, kind) = (keccak256(&tx).0, tx[0]);
        // The block is not valid, after a transaction of another type or not.
        match chain.try_block(vec![transfer(&classical(3), 0, other), tx]) {
            Err(BlockError::InvalidTx {
                index: 1,
                tx_hash: Some(named),
                reason: InvalidTx::Decode(why),
            }) => {
                assert_eq!(named, hash);
                assert_eq!(why, format!("unsupported transaction type {kind}"));
            }
            other => panic!("type {kind:#x}: {other:?}"),
        }
    }
    // Where it is active, a block holds them all.
    let mut chain = Chain::new();
    let mut txs = txs();
    assert_eq!(chain.run(txs.remove(0)), Ran::Ok);
    let output = chain.block(txs);
    assert_eq!((output.receipts.len(), output.rejected.len()), (3, 0));
}

#[test]
fn a_grant_pays_for_the_storage_it_reads_and_writes() {
    // The registry's parameters and the four words of the grant, read cold.
    const READ: u64 = (11 + 4) * 2_100;
    let mut chain = Chain::new();
    let (user, other) = (classical(2), address(&classical(9)));
    let terms = leave(address(&classical(1)), chain.height + 100, other);
    let mut nonce = 0;
    let mut used = |to: Address, input: Vec<u8>| {
        let output = chain.block(vec![call(&user, nonce, to, 0, input)]);
        nonce += 1;
        (output.receipts[0].status, output.receipts[0].gas_used)
    };
    let input = [&[0xE0][..], &terms.terms()].concat();
    // What the transaction pays before the call: less than its floor.
    let intrinsic = 21_000
        + input
            .iter()
            .map(|&b| if b == 0 { 4 } else { 16 })
            .sum::<u64>();
    assert!(used(other, input.clone()).1 > intrinsic);
    // Four new words, then the version alone changes.
    let first = (true, intrinsic + READ + 4 * seth_engine::SSTORE_SET);
    assert_eq!(used(REGISTRY, input.clone()), first);
    assert_eq!(
        used(REGISTRY, input),
        (true, intrinsic + READ + 2_900 + 300)
    );
    // One that is malformed has read them all the same.
    assert_eq!(used(REGISTRY, vec![0xE0]), (false, 21_016 + READ));
}

/// `authority`'s authorization, signed by `key`, to run as `delegate` from
/// its nonce `nonce`.
fn pq_tuple(authority: Address, key: &Key, nonce: u64, delegate: Address) -> PqTuple {
    let mut tuple = PqTuple {
        chain_id: CHAIN_ID,
        delegate,
        nonce,
        authority,
        alg_id: key.alg(),
        pq_signature: Bytes::new(),
    };
    tuple.pq_signature = key.sign(tuple.message().as_slice()).into();
    tuple
}

/// [`pq_transfer`] carrying `list`, not yet signed.
fn delegating(sender: Address, nonce: u64, to: Address, list: Vec<tx::Authorization>) -> PqAuthTx {
    let Tx::Auth(mut tx) =
        Tx::decode(&pq_transfer(sender, &pq(ML_DSA_87, 1), None, nonce, to)).unwrap()
    else {
        unreachable!()
    };
    tx.authorization_list = list;
    tx.fees.gas_limit = 10_000_000;
    tx
}

/// [`delegating`], signed by `key`.
fn pq_delegating(
    sender: Address,
    key: &Key,
    nonce: u64,
    to: Address,
    list: Vec<tx::Authorization>,
) -> Vec<u8> {
    let mut tx = delegating(sender, nonce, to, list);
    tx.alg_id = key.alg();
    tx.pq_signature = key.sign(tx.message().as_slice()).into();
    tx.encode()
}

/// The four engines.
fn engines() -> [&'static dyn Engine; 4] {
    let stm = |interpreter| -> &'static BlockStm {
        Box::leak(Box::new(BlockStm {
            workers: NonZeroUsize::new(4).unwrap(),
            min_txs: 0,
            min_gas: 0,
            interpreter,
        }))
    };
    [
        &Sequential,
        &Evm2Sequential,
        stm(Interpreter::Revm),
        stm(Interpreter::Evm2),
    ]
}

/// The address `account` runs as, if it delegates.
fn delegate(chain: &Chain, account: Address) -> Option<Address> {
    let code = chain.state.code(&account.into_array()).unwrap();
    (!code.is_empty()).then(|| {
        assert_eq!(code[..3], [0xef, 0x01, 0x00]);
        Address::from_slice(&code[3..])
    })
}

#[test]
fn a_bound_key_delegates_its_account_after_the_cutoff() {
    use tx::Authorization::Pq;
    for engine in engines() {
        let mut chain = Chain::on(engine);
        let (owner, payer) = (classical(1), classical(2));
        let (key, payer_key) = (pq(ML_DSA_87, 1), pq(SLH_DSA_SHAKE_192F, 2));
        let (me, sponsor, other) = (address(&owner), address(&payer), address(&classical(3)));
        let [first, second] = [0x11, 0x22].map(Address::repeat_byte);
        for (owner, key) in [(&owner, &key), (&payer, &payer_key)] {
            let bind = Bind {
                activate_height: NO_CUTOFF,
                ..Bind::own(owner, 0, key, 0)
            };
            assert_eq!(chain.run(bind.tx()), Ran::Ok);
        }
        let cutoff = chain.height + 100 + 1;
        let set = [&[0xF0, 1][..], &cutoff.to_be_bytes()].concat();
        assert_eq!(chain.run(govern(0, set)), Ran::Ok);
        chain.height = cutoff;
        assert_eq!(chain.mode(me), Mode::PqOnly);
        let nonce = |chain: &Chain| chain.state.nonce(&me.into_array()).unwrap();

        // Another account's transaction sets the delegation: the authority
        // signs with its own scheme, and its nonce moves by one.
        let list = vec![Pq(pq_tuple(me, &key, 1, first))];
        let tx = pq_delegating(sponsor, &payer_key, 1, other, list);
        assert_eq!(chain.run(tx), Ran::Ok);
        assert_eq!((delegate(&chain, me), nonce(&chain)), (Some(first), 2));

        // The authority's own transaction changes it: the tuple's nonce is
        // the one after the transaction's.
        let list = vec![Pq(pq_tuple(me, &key, 3, second))];
        assert_eq!(chain.run(pq_delegating(me, &key, 2, other, list)), Ran::Ok);
        assert_eq!((delegate(&chain, me), nonce(&chain)), (Some(second), 4));

        // A tuple at another nonce is skipped as EIP-7702 skips it, and the
        // transaction runs.
        let list = vec![Pq(pq_tuple(me, &key, 9, first))];
        let tx = pq_delegating(sponsor, &payer_key, 2, other, list);
        assert_eq!(chain.run(tx), Ran::Ok);
        assert_eq!((delegate(&chain, me), nonce(&chain)), (Some(second), 4));

        // A member of a batch revokes it.
        let mut batch = vec![
            delegating(sponsor, 3, other, Vec::new()),
            delegating(
                sponsor,
                4,
                other,
                vec![Pq(pq_tuple(me, &key, 4, Address::ZERO))],
            ),
        ];
        batch.iter_mut().for_each(|tx| tx.alg_id = payer_key.alg());
        assert!(tx::sign_batch(&mut batch, |message| {
            payer_key.sign(message.as_slice())
        }));
        let txs: Vec<_> = batch.iter().map(PqAuthTx::encode).collect();
        assert_eq!(ran(&txs, &chain.block(txs.clone())), [true; 2]);
        assert_eq!((delegate(&chain, me), nonce(&chain)), (None, 5));
    }
}

#[test]
fn a_relayed_transaction_carries_a_tuple_a_bound_key_signs() {
    use tx::Authorization::Pq;
    for engine in engines() {
        let mut chain = Chain::on(engine);
        let (owner, key) = (classical(1), pq(ML_DSA_87, 1));
        let (relayer, other) = (address(&owner), address(&classical(9)));
        let code = Address::repeat_byte(0x11);
        assert_eq!(
            chain.run(Bind::own(&owner, 0, &key, chain.height).tx()),
            Ran::Ok
        );
        let users: Vec<SigningKey> = (2..4).map(classical).collect();
        let far = chain.height + 100;
        for user in &users {
            assert_eq!(
                chain.run(grant(user, 0, leave(relayer, far, other))),
                Ran::Ok
            );
        }
        let batch = |id, tuple: PqTuple| {
            let senders: Vec<_> = users.iter().map(|user| (address(user), 1)).collect();
            let mut members = calls(&senders, other);
            let (plain, bytes) = (members[1].surcharge(), members[1].auth_bytes());
            members[1].authorization_list = vec![Pq(tuple)];
            // The member pays for its tuple's bytes, verification and
            // binding read, and no other member does.
            let own = seth_sip5::gas::AUTH_BYTE * (members[1].auth_bytes() - bytes)
                + seth_sip5::gas::verify(ML_DSA_87)
                + seth_sip5::gas::BINDING_READ;
            assert_eq!(members[1].surcharge(), plain + own);
            assert_eq!(members[0].surcharge(), plain);
            members[1].fees.gas_limit = 1_000_000;
            relay(relayer, &key, id, members, &[1; 2])
        };
        // A tuple another key signs refuses the whole batch.
        let mut forged = pq_tuple(relayer, &pq(ML_DSA_87, 7), 1, code);
        let txs = batch(0, forged.clone());
        assert_eq!(ran(&txs, &chain.block(txs.clone())), [false; 2]);
        assert_eq!(delegate(&chain, relayer), None);
        forged = pq_tuple(relayer, &key, 1, code);
        let txs = batch(1, forged);
        assert_eq!(ran(&txs, &chain.block(txs.clone())), [true; 2]);
        assert_eq!(delegate(&chain, relayer), Some(code));
        assert_eq!(chain.state.nonce(&relayer.into_array()).unwrap(), 2);
    }
}

#[test]
fn a_tuple_its_authority_may_not_sign_refuses_its_transaction() {
    use tx::Authorization::{Classical, Pq};
    const SIGNATURE: Option<&str> = Some("an authorization's signature does not verify");
    const PQ: Option<&str> = Some("an authority's mode refuses a post-quantum tuple");
    const FULL: Option<&str> = Some("MaxPQAuthBytesPerBlock reached");
    let code = Address::repeat_byte(0x11);
    // Accounts 1 to 5: PQ_ONLY, LEGACY_OR_PQ, DUAL_ONLY, LEGACY (unbound)
    // and LEGACY_OR_DUAL, each of the bound with its own key.
    let owners: Vec<_> = (1..=5).map(classical).collect();
    let keys: Vec<_> = (1..=5).map(|b| pq(ML_DSA_87, b)).collect();
    let at: Vec<_> = owners.iter().map(address).collect();
    let (sender, sender_key) = (at[0], &keys[0]);
    let tuple = |i: usize, nonce| pq_tuple(at[i], &keys[i], nonce, code);
    let old = |i: usize, nonce| {
        let authorization = Authorization {
            chain_id: U256::from(CHAIN_ID),
            address: code,
            nonce,
        };
        let sig = ecdsa(&owners[i], authorization.signature_hash());
        let signature = Signature::from_bytes_and_parity(&sig[1..], sig[0] == 1);
        Classical(authorization.into_signed(signature))
    };
    // A block has room for a transaction with one tuple and one without.
    let room = delegating(sender, 1, at[1], vec![Pq(tuple(1, 1))]).auth_bytes()
        + delegating(sender, 1, at[1], Vec::new()).auth_bytes();
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = room;
    });
    let height = chain.height;
    let binds = [
        Bind::own(&owners[0], 0, &keys[0], height),
        Bind {
            activate_height: NO_CUTOFF,
            ..Bind::own(&owners[1], 0, &keys[1], 0)
        },
        Bind {
            transition_mode: DUAL,
            ..Bind::own(&owners[2], 0, &keys[2], height + 2)
        },
        Bind {
            activate_height: height + 1_000,
            transition_mode: DUAL,
            ..Bind::own(&owners[4], 0, &keys[4], 0)
        },
    ];
    for bind in &binds {
        assert_eq!(chain.run(bind.tx()), Ran::Ok);
    }
    let modes: Vec<_> = at.iter().map(|a| chain.mode(*a)).collect();
    use Mode::*;
    assert_eq!(modes, [PqOnly, LegacyOrPq, DualOnly, Legacy, LegacyOrDual]);

    let nonce_of = |chain: &Chain, i: usize| chain.state.nonce(&at[i].into_array()).unwrap();
    let send = |chain: &mut Chain, list| {
        let tx = pq_delegating(sender, sender_key, nonce_of(chain, 0), at[1], list);
        let output = chain.block(vec![tx.clone()]);
        refused(&[tx], &output)[0]
    };
    // What each mode lets its account sign a tuple with.
    let cases: Vec<(&str, tx::Authorization, Option<&str>)> = vec![
        ("LEGACY_OR_PQ, its key", Pq(tuple(1, 1)), None),
        ("LEGACY_OR_PQ, classical", old(1, 2), None),
        ("PQ_ONLY, its key", Pq(tuple(0, 4)), None),
        (
            "PQ_ONLY, classical",
            old(0, 6),
            Some("an authority's mode refuses a classical tuple"),
        ),
        ("DUAL_ONLY, its key", Pq(tuple(2, 1)), PQ),
        (
            "DUAL_ONLY, classical",
            old(2, 1),
            Some("an authority's mode refuses a classical tuple"),
        ),
        ("LEGACY, a key", Pq(tuple(3, 0)), PQ),
        ("LEGACY, classical", old(3, 0), None),
        ("LEGACY_OR_DUAL, its key", Pq(tuple(4, 1)), PQ),
        ("LEGACY_OR_DUAL, classical", old(4, 1), None),
    ];
    for (what, entry, want) in cases {
        assert_eq!(send(&mut chain, vec![entry]), want, "{what}");
    }
    for i in [0, 1, 3, 4] {
        assert_eq!(delegate(&chain, at[i]), Some(code), "account {i}");
    }
    assert_eq!(delegate(&chain, at[2]), None);

    // What is refused before a signature is verified.
    let next = nonce_of(&chain, 1);
    let changed = |change: fn(&mut PqTuple)| {
        let mut tuple = tuple(1, next);
        change(&mut tuple);
        tuple.pq_signature = keys[1].sign(tuple.message().as_slice()).into();
        Pq(tuple)
    };
    let unchecked: [(&str, tx::Authorization, &str); 3] = [
        (
            "any chain",
            changed(|t| t.chain_id = 0),
            "an authorization for another chain",
        ),
        (
            "another chain",
            changed(|t| t.chain_id += 1),
            "an authorization for another chain",
        ),
        (
            "another scheme",
            Pq(pq_tuple(at[1], &pq(SLH_DSA_SHAKE_192F, 2), next, code)),
            "an authorization's algorithm is not the binding's",
        ),
    ];
    for (what, entry, want) in unchecked {
        assert_eq!(send(&mut chain, vec![entry]), Some(want), "{what}");
    }

    // A tuple another key signed refuses the transaction with no receipt,
    // and its bytes are spent: the block has no room for a third.
    let forged = Pq(pq_tuple(at[1], &pq(ML_DSA_87, 9), next, code));
    let before = (chain.balance(sender), nonce_of(&chain, 0));
    let tx = |list| pq_delegating(sender, sender_key, before.1, at[1], list);
    let lone = |i: usize, nonce| pq_transfer(at[i], &keys[i], None, nonce, at[3]);
    let txs = vec![tx(vec![forged]), lone(1, next), lone(1, next + 1)];
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [SIGNATURE, None, FULL]);
    assert_eq!((chain.balance(sender), nonce_of(&chain, 0)), before);
    // One refused for its mode spends none.
    let txs = vec![
        tx(vec![Pq(tuple(2, 1))]),
        lone(1, next + 1),
        lone(0, before.1),
    ];
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [PQ, None, None]);
}
