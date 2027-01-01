//! SIP-5 conformance: each test is one case of the suite the SIP's "Test
//! Requirements" name, run through block execution.

use std::num::NonZeroUsize;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use axion_blockstm::{BlockStm, Interpreter};
use axion_engine::{Engine, Evm2Sequential, Sequential};
use axion_executor::{
    execute_block_over, BlockError, BlockOutput, ChainSpec, FlatState, InvalidTx, NoNatives,
    Planned, Refusal, Rejected, Rejection, SpecId,
};
use axion_pq::account::Key;
use axion_pq_auth::{
    create_address,
    mode::Mode,
    pq_address,
    state::{Binding, Params},
    tx::{self, CreatePqAccountTx, Fees, PqAuthTx, PqTuple, SetPqKeyTx, Tx},
    ML_DSA_65, ML_DSA_87, REGISTRY, SLH_DSA_SHAKE_192F, SOLO,
};
use axion_state_layout::{balance_key, flat::Write, nonce_key, storage_key};
use axion_types::{BlockContext, OrderedBlock};
use k256::ecdsa::SigningKey;
use revm::state::AccountInfo;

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
    let scheme = axion_pq_auth::scheme(alg).unwrap();
    scheme.verify_gas + axion_pq_auth::gas::AUTH_BYTE * scheme.signature_len as u64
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
        let params = Params::genesis(0, 0).allowing(ML_DSA_87);
        Self::from_params(engine, params, set)
    }

    fn genesis(engine: &'static dyn Engine) -> Self {
        Self::from_params(engine, Params::genesis(0, 0), |_| {})
    }

    fn from_params(
        engine: &'static dyn Engine,
        mut params: Params,
        set: impl FnOnce(&mut Params),
    ) -> Self {
        params.admin = address(&classical(ADMIN));
        set(&mut params);
        let admin = params.admin == address(&classical(ADMIN));
        let words = params
            .words()
            .into_iter()
            .map(|(slot, word)| (slot.to_be_bytes(), word.to_be_bytes()));
        let registry = REGISTRY.into_array();
        let state = FlatState::with_account(0, registry, U256::ZERO, 1, Vec::new(), words).unwrap();
        let mut chain = Self {
            state,
            height: 10,
            engine,
            h_batch: Some(0),
        };
        if admin && params.allowed(ML_DSA_65) {
            chain.bind_genesis(params.admin, &pq(ML_DSA_65, ADMIN), 0);
        }
        chain
    }

    /// Executes one block of `txs` and moves to the next height.
    fn block(&mut self, txs: Vec<Vec<u8>>) -> BlockOutput {
        self.try_block(txs).unwrap()
    }

    fn bind_genesis(&mut self, address: Address, key: &Key, nonce: u64) {
        let public = key.public();
        let binding = Binding {
            alg: key.alg(),
            key_hash: keccak256(&public).0,
            migration_nonce: 0,
            activate_height: 0,
            transition_mode: SOLO,
        };
        let mut writes: Vec<_> = binding
            .words(address, &public, None)
            .into_iter()
            .map(|(slot, word)| Write {
                key: storage_key(&REGISTRY.into_array(), &slot.to_be_bytes()).to_vec(),
                value: (!word.is_zero()).then(|| word.to_be_bytes::<32>().to_vec()),
            })
            .collect();
        writes.push(Write {
            key: balance_key(&address.into_array()).to_vec(),
            value: Some(U256::from(FUNDS).to_be_bytes::<32>().to_vec()),
        });
        if nonce != 0 {
            writes.push(Write {
                key: nonce_key(&address.into_array()).to_vec(),
                value: Some(nonce.to_be_bytes().to_vec()),
            });
        }
        writes.sort_by(|a, b| a.key.cmp(&b.key));
        self.state.apply(0, &writes).unwrap();
    }

    /// [`Self::block`], or why the block is not valid.
    fn try_block(&mut self, txs: Vec<Vec<u8>>) -> Result<BlockOutput, BlockError> {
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
            forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
            h_batch: self.h_batch,
        };
        self.height += 1;
        execute_block_over(
            self.engine,
            &NoNatives,
            &mut self.state,
            &absent,
            &block,
            &chain,
        )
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
    pq_call(
        address(&classical(ADMIN)),
        &pq(ML_DSA_65, ADMIN),
        nonce,
        TxKind::Call(REGISTRY),
        0,
        input,
        1_000_000,
    )
}

fn pq_call(
    sender: Address,
    key: &Key,
    nonce: u64,
    to: TxKind,
    value: u64,
    input: Vec<u8>,
    gas: u64,
) -> Vec<u8> {
    let mut tx = delegating(sender, nonce, Address::ZERO, Vec::new());
    tx.fees.gas_limit = gas;
    tx.to = to;
    tx.value = U256::from(value);
    tx.data = input.into();
    tx.alg_id = key.alg();
    tx.pq_signature = key.sign(tx.message().as_slice()).into();
    tx.encode()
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
        hash_id: tx::KECCAK_256,
        leaves: Bytes::new(),
        relay: None,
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
            match axion_pq_auth::tx::Tx::decode(&raw).unwrap() {
                axion_pq_auth::tx::Tx::Auth(tx) => tx,
                _ => unreachable!(),
            }
        })
        .collect();
    assert!(axion_pq_auth::tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())));
    txs
}

fn rotation(
    payer: Address,
    signer: &Key,
    nonce: u64,
    target: Address,
    new: &Key,
    rotation_nonce: u64,
    consent: Option<&Key>,
) -> SetPqKeyTx {
    let mut tx = SetPqKeyTx {
        hash_id: tx::KECCAK_256,
        fees: fees(nonce, GAS),
        payer,
        address: target,
        alg_id: new.alg(),
        pk_pq: new.public().into(),
        migration_nonce: rotation_nonce,
        activate_height: 0,
        transition_mode: SOLO,
        payer_alg_id: signer.alg(),
        payer_classical_signature: Bytes::new(),
        payer_pq_signature: Bytes::new(),
        auth_classical_signature: Bytes::new(),
        auth_pq_signature: Bytes::new(),
        pop: Bytes::new(),
    };
    if let Some(key) = consent {
        tx.auth_pq_signature = key.sign(tx.binding_message().as_slice()).into();
    }
    tx.pop = new.sign(tx.pop_message().as_slice()).into();
    tx.payer_pq_signature = signer.sign(tx.message().as_slice()).into();
    tx
}

fn create(payer: &SigningKey, nonce: u64, new: &Key, salt: u8, value: u64) -> CreatePqAccountTx {
    let key = pq(ML_DSA_65, 1);
    let mut tx = CreatePqAccountTx {
        hash_id: tx::KECCAK_256,
        fees: fees(nonce, 16_700_000),
        payer: address(payer),
        alg_id: new.alg(),
        pk_pq: new.public().into(),
        creation_salt: B256::repeat_byte(salt),
        initial_value: U256::from(value),
        payer_alg_id: key.alg(),
        payer_classical_signature: Bytes::new(),
        payer_pq_signature: Bytes::new(),
        pop: Bytes::new(),
    };
    tx.pop = new.sign(tx.pop_message().as_slice()).into();
    tx.payer_pq_signature = key.sign(tx.message().as_slice()).into();
    tx
}

#[test]
fn genesis_bound_accounts_spend_with_each_scheme() {
    for alg in [ML_DSA_65, ML_DSA_87, SLH_DSA_SHAKE_192F] {
        let mut chain = Chain::new();
        let key = pq(alg, 1);
        let (me, other) = (address(&classical(1)), Address::repeat_byte(0x42));
        assert_eq!(
            chain.run(pq_transfer(me, &key, None, 0, other)),
            Ran::Unauthorized
        );
        chain.bind_genesis(me, &key, 0);
        let binding = chain.binding(me).expect("bound");
        assert_eq!((binding.alg, binding.migration_nonce), (alg, 0));
        assert_eq!(binding.key_hash, keccak256(key.public()).0);
        assert_eq!(chain.mode(me), Mode::PqOnly);
        let before = chain.balance(other);
        assert_eq!(chain.run(pq_transfer(me, &key, None, 0, other)), Ran::Ok);
        assert_eq!(chain.balance(other), before + U256::from(1));
        assert_eq!(
            chain.run(pq_transfer(me, &pq(alg, 9), None, 1, other)),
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
    chain.bind_genesis(me, &key, 0);
    assert_eq!(chain.binding(me).map(|b| b.alg), Some(ML_DSA_65));
    assert_eq!(chain.run(pq_transfer(me, &key, None, 0, other)), Ran::Ok);
}

#[test]
fn a_rotation_needs_proof_of_possession_and_the_targets_consent() {
    let mut chain = Chain::new();
    let [target, sponsor, unbound] = [1, 2, 3].map(|i| address(&classical(i)));
    let (old, payer, new) = (pq(ML_DSA_65, 1), pq(ML_DSA_65, 2), pq(ML_DSA_65, 3));
    chain.bind_genesis(target, &old, 0);
    chain.bind_genesis(sponsor, &payer, 0);
    let sponsored =
        |nonce, account, consent| rotation(sponsor, &payer, nonce, account, &new, 1, consent);
    let binding = chain.binding(target);
    for (nonce, account, consent) in [
        (0, unbound, Some(&old)),
        (1, target, None),
        (2, target, Some(&payer)),
    ] {
        assert_eq!(
            chain.run(sponsored(nonce, account, consent).encode()),
            Ran::Reverted
        );
    }
    let mut forged = sponsored(3, target, Some(&old));
    forged.pop = payer.sign(forged.pop_message().as_slice()).into();
    forged.payer_pq_signature = payer.sign(forged.message().as_slice()).into();
    assert_eq!(chain.run(forged.encode()), Ran::Reverted);
    assert_eq!(chain.binding(target), binding);
    assert_eq!(chain.binding(unbound), None);
    assert_eq!(
        chain.run(sponsored(4, target, Some(&old)).encode()),
        Ran::Ok
    );
    assert_eq!(
        chain.binding(target).unwrap().key_hash,
        keccak256(new.public()).0
    );
}

#[test]
fn rotates_and_refuses_a_replay_across_the_rotation() {
    let mut chain = Chain::new();
    let owner = classical(1);
    let (me, other) = (address(&owner), address(&classical(2)));
    let (first, second) = (pq(ML_DSA_87, 1), pq(SLH_DSA_SHAKE_192F, 2));
    chain.bind_genesis(me, &first, 1);
    let rotate = |nonce, next, signer: &Key, new: &Key| {
        rotation(me, signer, nonce, me, new, next, None).encode()
    };
    // Signed by the old key before the rotation, run after it.
    let stale_spend = pq_transfer(me, &first, None, 4, other);
    let stale_rotation = rotate(4, 1, &first, &pq(ML_DSA_87, 3));

    // A rotation takes the next migration nonce and the current key.
    assert_eq!(chain.run(rotate(1, 0, &first, &second)), Ran::Reverted);
    assert_eq!(chain.run(rotate(2, 2, &first, &second)), Ran::Reverted);
    assert_eq!(chain.run(rotate(3, 1, &second, &second)), Ran::Unauthorized);
    let rotation = rotate(3, 1, &first, &second);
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
fn classical_migration_cannot_bind_an_account_on_axion_pq() {
    let mut chain = Chain::new();
    let (owner, new) = (classical(1), pq(ML_DSA_65, 1));
    let me = address(&owner);
    let mut legacy = rotation(me, &new, 0, me, &new, 1, None);
    legacy.payer_alg_id = 0;
    legacy.payer_pq_signature = Bytes::new();
    legacy.payer_classical_signature = ecdsa(&owner, legacy.message());
    assert!(matches!(
        chain.try_block(vec![legacy.encode()]),
        Err(BlockError::InvalidTx {
            reason: InvalidTx::Decode(_),
            ..
        })
    ));
    assert_eq!(chain.binding(me), None);
}

#[test]
fn axion_pq_rejects_classical_senders_and_cutoff_changes_from_genesis() {
    let mut chain = Chain::new();
    let (bound, unbound) = (classical(1), classical(2));
    let (me, other) = (address(&bound), address(&unbound));
    let key = pq(ML_DSA_65, 1);
    chain.bind_genesis(me, &key, 0);
    for (sender, target) in [(&bound, other), (&unbound, me)] {
        assert!(matches!(
            chain.try_block(vec![transfer(sender, 0, target)]),
            Err(BlockError::InvalidTx {
                reason: InvalidTx::Decode(_),
                ..
            })
        ));
    }
    let cutoff = [&[0xf0, 1][..], &(chain.height + 1_000).to_be_bytes()].concat();
    assert_eq!(chain.run(govern(0, cutoff)), Ran::Reverted);
    assert_eq!(Params::read(chain.slot()).unwrap().h_q, 0);
    assert_eq!(chain.run(pq_transfer(me, &key, None, 0, other)), Ran::Ok);
    assert_eq!(chain.balance(other), U256::from(FUNDS + 1));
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
    let sender = address(&classical(1));
    let key = pq(ML_DSA_65, 1);
    non_governance.bind_genesis(sender, &key, 0);
    assert_eq!(
        non_governance.run(pq_call(
            sender,
            &key,
            0,
            TxKind::Call(REGISTRY),
            0,
            enable_scheme(ML_DSA_87),
            GAS
        )),
        Ran::Reverted
    );

    let mut nonzero_value = Chain::new();
    assert_eq!(
        nonzero_value.run(pq_call(
            address(&classical(ADMIN)),
            &pq(ML_DSA_65, ADMIN),
            0,
            TxKind::Call(REGISTRY),
            1,
            enable_scheme(ML_DSA_87),
            GAS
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
    let payer = pq(ML_DSA_65, 1);
    chain.bind_genesis(address(&sponsor), &payer, 0);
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
    forged.payer_pq_signature = payer.sign(forged.message().as_slice()).into();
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

#[test]
fn the_registry_runs_a_transaction_only_as_that_transaction() {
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
        let payer_key = pq(ML_DSA_65, 1);
        chain.bind_genesis(payer, &payer_key, 0);
        let delegate_sender = address(&classical(2));
        let delegate_key = pq(ML_DSA_65, 2);
        chain.bind_genesis(delegate_sender, &delegate_key, 0);
        let plain = |nonce, value, input| {
            pq_call(
                payer,
                &payer_key,
                nonce,
                TxKind::Call(REGISTRY),
                value,
                input,
                GAS,
            )
        };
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
        let bind = rotation(payer, &payer_key, 3, payer, &key, 1, None).encode();
        assert_eq!(chain.run(plain(3, 0, bind)), Ran::Reverted);
        assert_eq!(chain.binding(payer).unwrap().migration_nonce, 0);

        // Nor through code the payer delegates to, which calls as the payer.
        let mut init = vec![0x60, 0x28, 0x80, 0x60, 0x09, 0x5f, 0x39, 0x5f, 0xf3];
        init.extend(forwarder());
        assert_eq!(
            chain.run(pq_call(
                payer,
                &payer_key,
                4,
                TxKind::Create,
                0,
                init,
                1_000_000
            )),
            Ran::Ok
        );
        let code = payer.create(4);
        assert_eq!(
            chain.run(pq_delegating(
                delegate_sender,
                &delegate_key,
                0,
                Address::repeat_byte(0x42),
                vec![tx::Authorization::Pq(pq_tuple(payer, &payer_key, 5, code))]
            )),
            Ran::Ok
        );
        assert_eq!(
            chain.run(pq_call(
                payer,
                &payer_key,
                6,
                TxKind::Call(payer),
                5_000_000,
                raw,
                GAS
            )),
            Ran::Reverted
        );
        assert_eq!(chain.binding(create_address(&pop, 1)), None);

        // The transaction itself still runs after all of that.
        let again = create(&sponsor, 7, &key, 3, 1);
        assert_eq!(chain.run(again.encode()), Ran::Ok);
    }
}

#[test]
fn rotation_cannot_create_a_binding_and_creation_skips_dusted_probes() {
    let mut chain = Chain::new();
    let (sponsor, griefer) = (classical(1), classical(2));

    let payer = pq(ML_DSA_65, 1);
    let griefer_key = pq(ML_DSA_65, 2);
    let (payer_address, griefer_address) = (address(&sponsor), address(&griefer));
    chain.bind_genesis(payer_address, &payer, 0);
    chain.bind_genesis(griefer_address, &griefer_key, 0);
    let victim = pq(ML_DSA_87, 8);
    let derived = pq_address(victim.alg(), &victim.public());
    let attempt = rotation(payer_address, &payer, 0, derived, &victim, 1, Some(&victim));
    assert_eq!(chain.run(attempt.encode()), Ran::Reverted);
    assert_eq!(chain.binding(derived), None);
    assert_eq!(
        chain.run(pq_transfer(griefer_address, &griefer_key, None, 0, derived)),
        Ran::Ok
    );
    let attempt = rotation(payer_address, &payer, 1, derived, &victim, 1, Some(&victim));
    assert_eq!(chain.run(attempt.encode()), Ran::Reverted);
    assert_eq!(chain.binding(derived), None);

    // Assigned creation skips a dusted candidate and takes the next.
    let tx = create(&sponsor, 2, &victim, 1, 9);
    let message = tx.pop_message().0;
    assert_eq!(
        chain.run(pq_transfer(
            griefer_address,
            &griefer_key,
            None,
            1,
            create_address(&message, 0)
        )),
        Ran::Ok
    );
    assert_eq!(chain.run(tx.encode()), Ran::Ok);
    assert_eq!(chain.binding(create_address(&message, 0)), None);
    assert!(chain.binding(create_address(&message, 1)).is_some());
    assert_eq!(chain.balance(create_address(&message, 1)), U256::from(9));

    // With every candidate dusted the attempt fails; a new salt succeeds.
    let tx = create(&sponsor, 3, &victim, 2, 9);
    let message = tx.pop_message().0;
    let dust = (0..8).map(|i| {
        pq_transfer(
            griefer_address,
            &griefer_key,
            None,
            2 + i,
            create_address(&message, i),
        )
    });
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
        params.allowed &= !(1 << ML_DSA_87);
    });
    let owner = classical(1);
    let (me, other) = (address(&owner), address(&classical(2)));
    let key = pq(SLH_DSA_SHAKE_192F, 1);
    chain.bind_genesis(me, &key, 1);

    let at = chain.height + 100 + 1;
    let deprecate = |alg, at: u64| [&[0xF0, 2][..], &at.to_be_bytes(), &[alg]].concat();
    assert_eq!(
        chain.run(govern(0, deprecate(SLH_DSA_SHAKE_192F, at))),
        Ran::Ok
    );
    // Announced: no new binding takes it, existing ones still sign.
    let late = pq(SLH_DSA_SHAKE_192F, 2);
    let sponsor = address(&classical(3));
    let sponsor_key = pq(ML_DSA_65, 3);
    chain.bind_genesis(sponsor, &sponsor_key, 0);
    assert_eq!(
        chain.run(rotation(sponsor, &sponsor_key, 0, sponsor, &late, 1, None).encode()),
        Ran::Reverted
    );
    assert_eq!(chain.run(pq_transfer(me, &key, None, 1, other)), Ran::Ok);
    // The last live algorithm cannot be deprecated.
    assert_eq!(
        chain.run(govern(1, deprecate(axion_pq_auth::ML_DSA_65, at + 500))),
        Ran::Reverted
    );

    chain.height = at;
    assert_eq!(chain.mode(me), Mode::AlgorithmDisabled);
    assert_eq!(
        chain.run(pq_transfer(me, &key, None, 2, other)),
        Ran::Unauthorized
    );
    assert!(matches!(
        chain.try_block(vec![transfer(&owner, 2, other)]),
        Err(BlockError::InvalidTx { .. })
    ));
    assert!(chain.binding(me).is_some());
}

#[test]
fn the_slh_dsa_profile_rotates_both_ways_from_genesis() {
    let mut chain = Chain::new();
    let (owner, late) = (classical(1), classical(2));
    let (me, other) = (address(&owner), address(&late));
    let (slh, ml, slh2) = (
        pq(SLH_DSA_SHAKE_192F, 1),
        pq(ML_DSA_87, 2),
        pq(SLH_DSA_SHAKE_192F, 3),
    );
    chain.bind_genesis(me, &slh, 1);
    assert_eq!(chain.binding(me).unwrap().alg, SLH_DSA_SHAKE_192F);
    assert_eq!(chain.mode(me), Mode::PqOnly);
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

    let rotate = |nonce, next, signer: &Key, new: &Key| {
        rotation(me, signer, nonce, me, new, next, None).encode()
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
    let word = |i| chain.slot()(axion_pq_auth::state::slot(me, i)).unwrap();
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
}

/// Which of `txs` ran in the block of them that gave `output`: the others
/// were refused as unauthorized.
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
    let keys: Vec<_> = (1..=3).map(|b| (classical(b), pq(ML_DSA_65, b))).collect();
    let [a, b] = [0, 1].map(|i| address(&keys[i].0));
    let lone = |i: usize, nonce| pq_transfer(address(&keys[i].0), &keys[i].1, None, nonce, a);
    let bytes = |raw: &[u8]| match Tx::decode(raw).unwrap() {
        Tx::Auth(tx) => tx.auth_bytes(),
        _ => unreachable!(),
    };
    // Two lone transfers fit a block.
    let each = bytes(&lone(0, 1));
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = 2 * each;
    });
    for (owner, key) in &keys {
        chain.bind_genesis(address(owner), key, 1);
    }
    let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();

    // A signature that does not verify was read all the same: its bytes are
    // spent, and the block has room for one more transfer, not two.
    let forged = pq_transfer(a, &pq(ML_DSA_65, 9), None, 1, b);
    let txs = vec![forged, lone(1, 1), lone(2, 1)];
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [UNSIGNED, None, FULL]);
    // So is a forged batch's, which counts every transaction of it.
    let forged = encode(&pq_batch(a, &pq(ML_DSA_65, 9), 1, 2, b));
    assert!(forged.iter().map(|tx| bytes(tx)).sum::<u64>() > each);
    let txs = [forged, vec![lone(1, 2), lone(2, 1)]].concat();
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [UNSIGNED, UNSIGNED, FULL, FULL]);

    // What is refused before any signature is verified spends nothing:
    // another algorithm than the binding's, a batch short of a transaction,
    // and both a transfer and a whole batch below the sender's nonce.
    let other = pq_transfer(a, &pq(SLH_DSA_SHAKE_192F, 1), None, 1, b);
    let short = encode(&pq_batch(a, &keys[0].1, 1, 3, b)[..2]);
    let spent = encode(&pq_batch(b, &keys[1].1, 2, 2, a));
    assert_eq!(refused(&spent, &chain.block(spent.clone())), [None; 2]);
    let txs = [
        vec![other, lone(1, 1)],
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
            Some("transaction below its sender's nonce"),
            Some("batched transaction outside its whole batch"),
            Some("batched transaction outside its whole batch"),
            Some("transaction below its sender's nonce"),
            Some("transaction below its sender's nonce"),
            None,
            None,
            FULL,
        ]
    );
    // A unit that does not fit is not verified, and leaves the block's
    // room to a later, smaller one.
    let mut tight = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = each + 100;
    });
    for (owner, key) in &keys {
        tight.bind_genesis(address(owner), key, 1);
    }
    let batch = encode(&pq_batch(
        a,
        &keys[0].1,
        1,
        u64::from(axion_pq_auth::MAX_BATCH),
        b,
    ));
    assert!(batch.iter().map(|tx| bytes(tx)).sum::<u64>() > each + 100);
    let txs = [batch, vec![lone(1, 1)]].concat();
    let output = tight.block(txs.clone());
    let mut want = vec![FULL; usize::from(axion_pq_auth::MAX_BATCH)];
    want.push(None);
    assert_eq!(refused(&txs, &output), want);
}

#[test]
fn single_transfers_agree_across_the_authorization_budget_boundary() {
    let sender = address(&classical(1));
    let to = address(&classical(2));
    let key = pq(ML_DSA_65, 1);
    let txs = vec![
        pq_transfer(sender, &key, None, 1, to),
        pq_transfer(sender, &pq(ML_DSA_65, 9), None, 2, to),
        pq_transfer(sender, &key, None, 0, to),
        pq_transfer(sender, &key, None, 2, to),
    ];
    let total: u64 = txs
        .iter()
        .map(|raw| Tx::decode(raw).unwrap().auth_bytes())
        .sum();
    let run = |budget| {
        let mut chain = Chain::with(&Sequential, |params| {
            params.max_auth_bytes_per_block = budget;
        });
        chain.bind_genesis(sender, &key, 1);
        chain.block(txs.clone())
    };

    // At one byte short the ordered checks must still admit the last transfer.
    // The bad signature consumes its bytes, but the stale nonce spends none.
    let full = run(total);
    let tight = run(total - 1);
    assert_eq!(
        refused(&txs, &full),
        [
            None,
            Some("signatures do not authorize the sender in its mode"),
            Some("transaction below its sender's nonce"),
            None,
        ]
    );
    assert_eq!(full.txs, [0, 3]);
    assert!(full.receipts.iter().all(|receipt| receipt.status));
    // The registry stores the budget, so each chain has its own EVM lattice.
    assert_eq!(tight.txs, full.txs);
    assert_eq!(tight.receipts, full.receipts);
    assert_eq!(tight.gas_used, full.gas_used);
    assert_eq!(tight.writes, full.writes);
    assert_eq!(tight.rejected, full.rejected);
}

#[test]
fn live_authorization_rejects_transactions_after_rotation_in_same_block() {
    let owner = classical(1);
    let recipient = address(&classical(2));
    let other_owner = classical(3);
    let sender = address(&owner);
    let other = address(&other_owner);
    let old_key = pq(ML_DSA_65, 1);
    let new_key = pq(ML_DSA_65, 2);
    let other_key = pq(ML_DSA_65, 3);
    let other_new_key = pq(ML_DSA_65, 4);

    let stm_revm: &'static BlockStm = Box::leak(Box::new(BlockStm {
        workers: std::num::NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Revm,
    }));
    let stm_evm2: &'static BlockStm = Box::leak(Box::new(BlockStm {
        workers: std::num::NonZeroUsize::new(4).unwrap(),
        min_txs: 0,
        min_gas: 0,
        interpreter: Interpreter::Evm2,
    }));
    let engines: [&'static dyn Engine; 4] = [&Sequential, &Evm2Sequential, stm_revm, stm_evm2];
    for engine in engines {
        // 1: rotation invalidates a later old-key transfer at the next executable nonce.
        let mut chain = Chain::with(engine, |_| {});
        chain.bind_genesis(sender, &old_key, 1);
        let rotate = rotation(sender, &old_key, 1, sender, &new_key, 1, None).encode();
        let after = pq_transfer(sender, &old_key, None, 2, recipient);
        let output = chain.block(vec![rotate.clone(), after]);
        assert_eq!(output.receipts.len(), 1);
        assert_eq!(output.receipts[0].tx_hash, keccak256(&rotate).0);
        assert!(output.receipts[0].status);
        assert_eq!(output.rejected.len(), 1);
        assert_eq!(chain.state.nonce(&sender.into_array()).unwrap(), 2);
        assert_eq!(chain.balance(recipient), U256::ZERO);

        // 3: rotation interrupts an old-key batch starting at the next executable nonce.
        let mut chain = Chain::with(engine, |_| {});
        chain.bind_genesis(sender, &old_key, 1);
        let rotate = rotation(sender, &old_key, 1, sender, &new_key, 1, None).encode();
        let batch: Vec<_> = pq_batch(sender, &old_key, 2, 3, recipient)
            .into_iter()
            .map(|tx| tx.encode())
            .collect();
        let output = chain.block([vec![rotate.clone()], batch].concat());
        assert_eq!(output.receipts.len(), 1);
        assert_eq!(output.receipts[0].tx_hash, keccak256(&rotate).0);
        assert!(output.receipts[0].status);
        assert_eq!(output.rejected.len(), 3);
        assert_eq!(chain.state.nonce(&sender.into_array()).unwrap(), 2);
        assert_eq!(chain.balance(recipient), U256::ZERO);

        // 2: rotation back to the same key bytes (migration_nonce 0 -> 1) still invalidates.
        let mut chain = Chain::with(engine, |_| {});
        chain.bind_genesis(sender, &old_key, 1);
        let same_key_rotate = rotation(sender, &old_key, 1, sender, &old_key, 1, None).encode();
        let after = pq_transfer(sender, &old_key, None, 2, recipient);
        let output = chain.block(vec![same_key_rotate.clone(), after]);
        assert_eq!(output.receipts.len(), 1);
        assert_eq!(output.receipts[0].tx_hash, keccak256(&same_key_rotate).0);
        assert_eq!(output.rejected.len(), 1);
        assert_eq!(chain.state.nonce(&sender.into_array()).unwrap(), 2);

        // 4: PQ tuple authority rotates earlier in the block.
        let mut chain = Chain::with(engine, |_| {});
        chain.bind_genesis(sender, &old_key, 1);
        chain.bind_genesis(other, &other_key, 1);
        let rotate_auth = rotation(other, &other_key, 1, other, &other_new_key, 1, None).encode();
        let tuple = pq_tuple(other, &other_key, 2, recipient);
        let mut with_tuple =
            match Tx::decode(&pq_transfer(sender, &old_key, None, 1, recipient)).unwrap() {
                Tx::Auth(tx) => tx,
                _ => unreachable!(),
            };
        with_tuple.authorization_list = vec![tx::Authorization::Pq(tuple)];
        with_tuple.pq_signature = old_key.sign(with_tuple.message().as_slice()).into();
        let output = chain.block(vec![rotate_auth.clone(), with_tuple.encode()]);
        assert_eq!(output.receipts.len(), 1);
        assert_eq!(output.receipts[0].tx_hash, keccak256(&rotate_auth).0);
        assert_eq!(output.rejected.len(), 1);
        assert_eq!(chain.state.nonce(&sender.into_array()).unwrap(), 1);
    }
}

#[test]
fn a_batch_first_member_pays_for_verification_and_each_pays_for_its_leaf() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    chain.bind_genesis(me, &key, 1);
    let txs = pq_batch(me, &key, 1, 3, other);
    let decoded: Vec<_> = txs
        .iter()
        .map(|tx| axion_evm_tx::decode(&tx.encode()).unwrap())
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
            axion_pq_auth::gas::verify(ML_DSA_65) + axion_pq_auth::gas::BINDING_READ
        } else {
            0
        };
        assert_eq!(
            auth.surcharge(),
            axion_pq_auth::gas::AUTH_BYTE * auth.auth_bytes()
                + axion_pq_auth::gas::BATCH_LEAF
                + verification
        );
        assert_eq!(
            receipt.gas_used,
            axion_engine::initial_gas(decoded, SpecId::AMSTERDAM)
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
        let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
        let (me, other) = (address(&owner), address(&classical(2)));
        chain.bind_genesis(me, &key, 1);
        let balance = chain.balance(me);
        let other_balance = chain.balance(other);
        let mut txs = pq_batch(me, &key, 1, 3, other);
        txs[0].value = balance;
        assert!(axion_pq_auth::tx::sign_batch(&mut txs, |message| {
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
            [Rejection::Other; 2]
        );
        assert_eq!(output.writes, no_transaction_writes);
        assert_eq!(chain.balance(me), balance);
        assert_eq!(chain.balance(other), other_balance);
    }
}

#[test]
fn a_delegation_before_a_batch_cannot_start_it_at_the_second_member() {
    for engine in engines() {
        let mut chain = Chain::on(engine);
        let (owner, payer) = (classical(1), classical(2));
        let (key, payer_key) = (pq(ML_DSA_65, 1), pq(ML_DSA_65, 2));
        let (me, sponsor, other) = (address(&owner), address(&payer), address(&classical(3)));
        chain.bind_genesis(me, &key, 1);
        chain.bind_genesis(sponsor, &payer_key, 1);
        let list = vec![tx::Authorization::Pq(pq_tuple(me, &key, 1, Address::ZERO))];
        let mut txs = vec![pq_delegating(sponsor, &payer_key, 1, other, list)];
        txs.extend(pq_batch(me, &key, 1, 3, other).iter().map(PqAuthTx::encode));
        let output = chain.block(txs);
        assert_eq!(output.receipts.len(), 1);
        assert_eq!(output.rejected.len(), 3);
        assert_eq!(output.rejected[0].refusal.reason(), Rejection::NonceTooLow);
        assert_eq!(chain.state.nonce(&me.into_array()).unwrap(), 2);
    }
}

#[test]
fn a_payer_signs_for_the_signatures_its_transaction_carries() {
    let mut chain = Chain::new();
    let (owner, target) = (classical(1), address(&classical(2)));
    let (payer, old, new) = (pq(ML_DSA_65, 1), pq(ML_DSA_65, 2), pq(ML_DSA_65, 3));
    let me = address(&owner);
    chain.bind_genesis(me, &payer, 0);
    chain.bind_genesis(target, &old, 0);
    let had = chain.balance(me);
    let bind = rotation(me, &payer, 0, target, &new, 1, Some(&old));
    let mut other = bind.clone();
    other.pop = payer.sign(bind.pop_message().as_slice()).into();
    assert_eq!(chain.run(other.encode()), Ran::Unauthorized);
    let mut other = bind.clone();
    other.auth_pq_signature = payer.sign(bind.binding_message().as_slice()).into();
    assert_eq!(chain.run(other.encode()), Ran::Unauthorized);
    let mut made = create(&owner, 0, &new, 1, 5);
    made.pop = payer.sign(made.pop_message().as_slice()).into();
    assert_eq!(chain.run(made.encode()), Ran::Unauthorized);
    assert_eq!(chain.balance(me), had);
    assert_eq!(chain.run(bind.encode()), Ran::Ok);
}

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
    for alg in [ML_DSA_65, SLH_DSA_SHAKE_192F] {
        let mut chain = Chain::new();
        let (owner, key) = (classical(1), pq(alg, 1));
        let (me, other) = (address(&owner), address(&classical(2)));
        chain.bind_genesis(me, &key, 1);
        let interleaved = pq(ML_DSA_65, 3);
        let third_account = address(&classical(3));
        chain.bind_genesis(third_account, &interleaved, 0);
        let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();

        // A batch runs among other transactions, wherever the block's order
        // puts its own, each with its receipt.
        assert_eq!(
            chain.run(pq_transfer(third_account, &interleaved, None, 0, other)),
            Ran::Ok
        );
        let mut third = 1..;
        let before = chain.balance(other);
        let batch = pq_batch(me, &key, 1, 4, other);
        let mut txs = encode(&batch);
        txs.insert(
            2,
            pq_transfer(
                third_account,
                &interleaved,
                None,
                third.next().unwrap(),
                other,
            ),
        );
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
            txs.push(pq_transfer(
                third_account,
                &interleaved,
                None,
                third.next().unwrap(),
                other,
            ));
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

fn plan_cut(chain: &Chain, raw: &[Vec<u8>]) -> Planned {
    plan_cut_counted(chain, raw).0
}

fn cut_context(chain: &Chain) -> (ChainSpec, BlockContext) {
    let spec = ChainSpec {
        chain_id: CHAIN_ID,
        forks: axion_executor::ForkSchedule::AMSTERDAM_AT_GENESIS,
        h_batch: Some(0),
    };
    let context = BlockContext {
        number: chain.height,
        timestamp: 1,
        time_nanos: 1_000_000_000,
        gas_limit: 60_000_000,
        chain_id: CHAIN_ID,
        coinbase: [0xd2; 20],
        base_fee: U256::from(7).to_be_bytes(),
        prevrandao: [1; 32],
        parent_hash: [2; 32],
        epoch: None,
        closing_epoch: None,
    };
    (spec, context)
}

fn plan_cut_counted(chain: &Chain, raw: &[Vec<u8>]) -> (Planned, axion_ordering::Removed) {
    let (spec, context) = cut_context(chain);
    let decoded = axion_executor::decode_block(raw, &spec);
    axion_executor::plan_cut(
        &Sequential,
        &NoNatives,
        chain.state.view(),
        &|_| None,
        &context,
        decoded,
        &spec,
    )
    .unwrap()
}

#[test]
fn ranked_nonce_gaps_exclude_denied_and_whole_batch_members() {
    let mut chain = Chain::new();
    let me = address(&classical(1));
    let other = address(&classical(2));
    let key = pq(ML_DSA_65, 1);
    chain.bind_genesis(me, &key, 1);
    let mut raw = vec![
        pq_transfer(me, &pq(ML_DSA_65, 2), None, 2, other), // wrong key, leaves a gap
        pq_transfer(me, &key, None, 6, other),
        pq_transfer(me, &key, None, 1, other),
        pq_transfer(me, &key, None, 3, other),
    ];
    raw.push(raw[1].clone());
    raw.extend(pq_batch(me, &key, 4, 2, other).iter().map(PqAuthTx::encode));
    let (spec, context) = cut_context(&chain);
    let mut prepared = axion_executor::PreparedCut::from(axion_executor::decode_block(&raw, &spec));
    prepared.rank(U256::from(7));
    let (plan, removed, gaps) = axion_executor::plan_cut_with_gaps(
        &Sequential,
        &NoNatives,
        chain.state.view(),
        &|_| None,
        &context,
        prepared,
        &spec,
    )
    .unwrap();
    assert_eq!(plan.txs, [2]);
    assert_eq!(plan.rejected.len(), 1);
    assert_eq!(removed, [0, 1, 0, 0, 4]);
    assert_eq!((plan, removed), plan_cut_counted(&chain, &raw));
    assert_eq!(
        gaps,
        [(1, 6), (3, 3)].map(|(index, nonce)| axion_executor::NonceGap {
            index,
            sender: me.into_array(),
            nonce,
            hash: keccak256(&raw[index]).0,
            gas_limit: 200_000 + surcharge(key.alg()),
        })
    );
}

#[test]
fn ranked_cut_matches_generic_order_after_a_mid_priority_refusal() {
    let (a, b) = (address(&classical(1)), address(&classical(2)));
    let (ka, kb) = (pq(ML_DSA_65, 1), pq(ML_DSA_65, 2));
    let mut chain = Chain::new();
    chain.bind_genesis(a, &ka, 1);
    chain.bind_genesis(b, &kb, 1);
    let bid = |from, key: &Key, nonce, tip| {
        let raw = pq_transfer(from, key, None, nonce, address(&classical(3)));
        let Tx::Auth(mut tx) = Tx::decode(&raw).unwrap() else {
            unreachable!()
        };
        tx.fees.max_priority_fee_per_gas = tip;
        tx.fees.max_fee_per_gas = 20;
        tx.pq_signature = key.sign(tx.message().as_slice()).into();
        tx.encode()
    };
    let mut raw = Vec::new();
    let mut metas = Vec::new();
    for (sender, key, nonce, tip) in [
        (a, &ka, 1, 2),
        (a, &ka, 2, 9),
        (a, &ka, 1, 4),
        (b, &kb, 1, 5),
        (a, &ka, 4, 3),
    ] {
        let bytes = bid(sender, key, nonce, tip);
        metas.push(axion_ordering::TxMeta {
            hash: keccak256(&bytes).0,
            sender: sender.into_array(),
            nonce,
            tip: Some(U256::from(tip)),
        });
        raw.push(bytes);
    }
    raw.push(raw[1].clone());
    metas.push(metas[1]);
    let expected = axion_ordering::order(&metas, |_| Ok::<_, ()>(1)).unwrap();
    // Wrong key. This last input ranks second and would win nonce 1.
    raw.push(bid(a, &kb, 1, 8));
    let (plan, removed) = plan_cut_counted(&chain, &raw);
    assert_eq!(plan.rejected.len(), 1);
    assert_eq!(plan.rejected[0].hash, keccak256(&raw[6]).0);
    assert_eq!(plan.txs, [3, 2, 1]);
    assert_eq!(plan.txs, expected.txs);
    assert_eq!(removed, expected.removed);
}

#[test]
fn a_cut_and_an_ordered_block_agree_on_receipts_around_a_refusal() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    chain.bind_genesis(me, &key, 1);

    // The wrong PQ key cannot spend. The PQ transfers arrive out of nonce order.
    let mut raw = vec![
        pq_transfer(me, &key, None, 2, other),
        pq_transfer(me, &pq(ML_DSA_65, 9), None, 2, other),
        pq_transfer(me, &key, None, 1, other),
    ];
    let cut = plan_cut(&chain, &raw);
    assert_eq!(cut.txs, [2, 0]);
    assert_eq!(cut.rejected.len(), 1);
    assert_eq!(cut.rejected[0].hash, keccak256(&raw[1]).0);
    assert!(matches!(cut.rejected[0].refusal, Refusal::Unauthorized(_)));
    assert_eq!(cut.receipts.len(), 2);
    let (first, second) = (&cut.receipts[0], &cut.receipts[1]);
    assert_eq!((first.tx_index, second.tx_index), (0, 1));
    assert_eq!(first.cumulative_gas_used, first.gas_used);
    assert_eq!(second.cumulative_gas_used, first.gas_used + second.gas_used);
    assert_eq!(cut.gas_used, second.cumulative_gas_used);

    // With ordered input the executor reinserts the refusal after execution.
    raw.reverse();
    let ordered = chain.block(raw);
    assert_eq!(ordered.txs, [0, 2]);
    assert_eq!(ordered.rejected, cut.rejected);
    assert_eq!(ordered.receipts, cut.receipts);
    assert_eq!(ordered.gas_used, cut.gas_used);
}

#[test]
fn a_cut_executes_only_complete_replacements() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    chain.bind_genesis(me, &key, 1);
    let batch = |tips: &[u128]| {
        let mut txs = pq_batch(me, &key, 1, tips.len() as u64, other);
        for (tx, &tip) in txs.iter_mut().zip(tips) {
            tx.fees.max_priority_fee_per_gas = tip;
            tx.fees.max_fee_per_gas = 11;
        }
        assert!(tx::sign_batch(&mut txs, |message| key.sign(message.as_slice())));
        txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>()
    };
    let old = batch(&[1, 0, 1, 0]);
    let mixed = batch(&[0, 1, 0, 1]);
    for pair in [
        [old.as_slice(), mixed.as_slice()],
        [mixed.as_slice(), old.as_slice()],
    ] {
        let output = plan_cut(&chain, &pair.concat());
        assert!(output.receipts.is_empty());
        assert_eq!(output.rejected.len(), 4);
    }
    // A shorter replacement leaves a tail that must cost nothing.
    for replacement in [batch(&[2; 4]), batch(&[2; 2])] {
        let alone = plan_cut(&chain, &replacement);
        assert_eq!(alone.receipts.len(), replacement.len());
        for pair in [
            [old.as_slice(), replacement.as_slice()],
            [replacement.as_slice(), old.as_slice()],
        ] {
            let output = plan_cut(&chain, &pair.concat());
            assert_eq!(output.receipts, alone.receipts);
            assert_eq!(output.writes, alone.writes);
            assert_eq!(output.rejected.len(), old.len() - replacement.len());
        }
    }
}

#[test]
fn a_member_that_names_another_batch_does_not_spoil_this_one() {
    let mut chain = Chain::new();
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    chain.bind_genesis(me, &key, 1);
    let batch = pq_batch(me, &key, 1, 3, other);
    // Unsigned, at a nonce the batch does not use, naming a longer batch
    // with the same sender and first nonce.
    let mut intruder = batch[1].clone();
    intruder.fees.nonce = 4;
    intruder.batch = Some(axion_pq_auth::tx::Batch {
        first_nonce: 1,
        count: 4,
    });
    let mut txs: Vec<_> = batch.iter().map(PqAuthTx::encode).collect();
    txs.insert(1, intruder.encode());
    assert_eq!(
        ran(&txs, &chain.block(txs.clone())),
        [true, false, true, true]
    );
}

#[test]
fn a_cut_orders_authorized_candidates_and_keeps_original_positions() {
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let batch = pq_batch(me, &key, 1, 3, other);
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block =
            batch.iter().map(PqAuthTx::auth_bytes).sum::<u64>() + batch[0].auth_bytes();
    });
    chain.bind_genesis(me, &key, 1);
    let plan = |raw: &[Vec<u8>]| plan_cut(&chain, raw);
    let single = pq_transfer(me, &key, None, 1, other);
    let Tx::Auth(mut alternative) = Tx::decode(&single).unwrap() else {
        unreachable!()
    };
    alternative.fees.max_priority_fee_per_gas = 2;
    let mut member = batch[1].clone();
    member.fees.max_priority_fee_per_gas = 2;
    let mut other_batch = batch.clone();
    other_batch[0].fees.max_priority_fee_per_gas = 2;
    assert!(tx::sign_batch(&mut other_batch, |_| {
        vec![0; batch[0].pq_signature.len()]
    }));
    let mut unknown = batch[1].clone();
    unknown.hash_id = 2;
    let mut changed = batch[0].clone();
    changed.leaves = Bytes::from(vec![0; changed.leaves.len()]);
    let mut repeated = batch[0].clone();
    let mut leaves = repeated.leaves.to_vec();
    leaves.copy_within(32..64, 64);
    repeated.leaves = leaves.into();
    let mut replacement = alternative.clone();
    replacement.pq_signature = key.sign(replacement.message().as_slice()).into();
    let mut replaced: Vec<_> = batch.iter().map(PqAuthTx::encode).collect();
    replaced.push(replacement.encode());
    let result = plan(&replaced);
    assert_eq!(result.txs, [3]);
    assert_eq!(result.rejected.len(), 2);
    for (valid, others) in [
        (vec![single], vec![alternative.encode()]),
        (
            batch.iter().map(PqAuthTx::encode).collect(),
            vec![
                member.encode(),
                other_batch[0].encode(),
                unknown.encode(),
                changed.encode(),
                repeated.encode(),
            ],
        ),
    ] {
        let reference = plan(&valid);
        assert_eq!(reference.receipts.len(), valid.len());
        let mut raw = [valid.clone(), others.clone(), vec![valid[0].clone()]].concat();
        for _ in 0..raw.len() {
            let output = plan(&raw);
            assert_eq!(output.receipts, reference.receipts);
            assert_eq!(output.writes, reference.writes);
            assert_eq!(output.rejected.len(), others.len());
            for rejected in &output.rejected {
                assert!(others.iter().any(|tx| keccak256(tx).0 == rejected.hash));
            }
            for (&position, tx) in output.txs.iter().zip(&valid) {
                assert_eq!(&raw[position], tx);
                assert_eq!(raw.iter().position(|raw| raw == tx), Some(position));
            }
            raw.rotate_left(1);
        }
    }
}

#[test]
fn relays_spend_no_budget_and_take_no_nonce() {
    let to = address(&classical(3));
    let keys = [1, 2].map(|i| (classical(i), pq(ML_DSA_65, i)));
    let transfers = keys
        .iter()
        .map(|(owner, key)| pq_transfer(address(owner), key, None, 1, to))
        .collect::<Vec<_>>();
    let mut chain = Chain::with(&Sequential, |params| {
        params.max_auth_bytes_per_block = transfers
            .iter()
            .map(|raw| Tx::decode(raw).unwrap().auth_bytes())
            .sum();
    });
    for (owner, key) in &keys {
        chain.bind_genesis(address(owner), key, 1);
    }

    // Put both relay members ahead of the two transfers that exactly fill
    // the budget. Each competes with its sender's transfer at the same nonce.
    let mut raw = Vec::new();
    for (i, transfer) in transfers.iter().enumerate() {
        let Tx::Auth(mut tx) = Tx::decode(transfer).unwrap() else {
            unreachable!()
        };
        tx.fees.max_priority_fee_per_gas = 1;
        tx.relay = Some(tx::Relay {
            relayer: address(&classical(4)),
            id: 1,
            count: 2,
            index: i as u16,
            grant: 1,
        });
        if i != 0 {
            tx.pq_signature = Bytes::new();
        }
        raw.push(tx.encode());
    }
    let alone = plan_cut(&chain, &transfers);
    assert_eq!(alone.receipts.len(), 2);
    raw.extend(transfers);
    let with_relays = plan_cut(&chain, &raw);
    assert_eq!(with_relays.receipts, alone.receipts);
    assert_eq!(with_relays.writes, alone.writes);
    let inactive = Some("relayed transactions are not active");
    assert_eq!(
        refused(&raw, &chain.block(raw.clone())),
        [inactive, inactive, None, None]
    );
}

#[test]
fn a_batch_is_authorized_from_the_height_its_chain_sets() {
    const EARLY: Option<&str> = Some(axion_evm_tx::BEFORE_BATCHES);
    let (owner, key) = (classical(1), pq(ML_DSA_65, 1));
    let (me, other) = (address(&owner), address(&classical(2)));
    let encode = |txs: &[PqAuthTx]| txs.iter().map(PqAuthTx::encode).collect::<Vec<_>>();
    for h_batch in [None, Some(13)] {
        let batch = encode(&pq_batch(me, &key, 2, 2, other));
        let mut chain = Chain::with(&Sequential, |params| {
            params.max_auth_bytes_per_block = batch
                .iter()
                .map(|raw| Tx::decode(raw).unwrap().auth_bytes())
                .sum();
        });
        chain.bind_genesis(me, &key, 1);
        chain.height = 11;
        chain.h_batch = h_batch;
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
            rotation(me, &key, 0, me, &key, 1, None).encode(),
            pq_transfer(me, &key, None, 1, other),
        ];
        txs.extend(pq_batch(me, &key, 2, 2, other).iter().map(PqAuthTx::encode));
        txs
    };
    for tx in txs() {
        let mut chain = Chain::new();
        chain.state = FlatState::new();
        let hash = keccak256(&tx).0;
        // The block leaves it out, as it does bytes that do not decode.
        let raw = [transfer(&classical(3), 0, other), tx, vec![0xc0]];
        let plan = plan_cut(&chain, &raw);
        let why = Refusal::Unauthorized("unsupported transaction type");
        let left_out = |tx: &Rejected| (tx.hash, &tx.refusal) == (hash, &why);
        assert!(plan.rejected.iter().any(left_out), "{:?}", plan.rejected);
        let output = chain.try_block(raw.to_vec()).unwrap();
        assert!(matches!(&output.rejected[..], [tx] if left_out(tx)));
        assert_eq!((output.receipts.len(), output.txs), (1, vec![0]));
    }
    // Where it is active, a block holds them all.
    let mut chain = Chain::new();
    chain.bind_genesis(me, &key, 0);
    let mut txs = txs();
    assert_eq!(chain.run(txs.remove(0)), Ran::Ok);
    let output = chain.block(txs);
    assert_eq!((output.receipts.len(), output.rejected.len()), (3, 0));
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
fn a_genesis_bound_key_delegates_its_account() {
    use tx::Authorization::Pq;
    for engine in engines() {
        let mut chain = Chain::on(engine);
        let (owner, payer) = (classical(1), classical(2));
        let (key, payer_key) = (pq(ML_DSA_65, 1), pq(SLH_DSA_SHAKE_192F, 2));
        let (me, sponsor, other) = (address(&owner), address(&payer), address(&classical(3)));
        let [first, second] = [0x11, 0x22].map(Address::repeat_byte);
        chain.bind_genesis(me, &key, 1);
        chain.bind_genesis(sponsor, &payer_key, 1);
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
    chain.bind_genesis(at[0], &keys[0], 1);
    chain.bind_genesis(at[1], &keys[1], 1);
    let nonce_of = |chain: &Chain, i: usize| chain.state.nonce(&at[i].into_array()).unwrap();
    let send = |chain: &mut Chain, list| {
        let tx = pq_delegating(sender, sender_key, nonce_of(chain, 0), at[1], list);
        let output = chain.block(vec![tx.clone()]);
        refused(&[tx], &output)[0]
    };
    assert_eq!(send(&mut chain, vec![Pq(tuple(1, 1))]), None);
    assert_eq!(delegate(&chain, at[1]), Some(code));
    let raw = pq_delegating(
        sender,
        sender_key,
        nonce_of(&chain, 0),
        at[1],
        vec![old(1, 2)],
    );
    assert!(matches!(
        chain.try_block(vec![raw]),
        Err(BlockError::InvalidTx {
            reason: InvalidTx::Decode(_),
            ..
        })
    ));
    assert_eq!(send(&mut chain, vec![Pq(tuple(2, 0))]), PQ);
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
        tx(vec![Pq(tuple(2, 0))]),
        lone(1, next + 1),
        lone(0, before.1),
    ];
    let output = chain.block(txs.clone());
    assert_eq!(refused(&txs, &output), [PQ, None, None]);
}
