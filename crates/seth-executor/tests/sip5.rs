//! SIP-5 conformance: blocks of SIP-5 and MAC transactions executed on a
//! state, as a follower executes a road.

use std::collections::BTreeSet;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use seth_executor::{
    execute_block_over, BlockOutput, ChainSpec, FlatState, NoNatives, Refusal, SpecId,
};
use seth_pq::mac::{self, MacSetupTx, MacTx, Profile};
use seth_pq::registry::{REGISTRY, SET_CUTOFF};
use seth_pq::session;
use seth_pq::sip5::{
    CreatePqAccountTx, Fees, Mode, NewKey, PqAuthTx, PqSigner, Reject, SetPqKeyTx, DUAL,
    ML_DSA_44_ID, SLH_DSA_SHA2_128S_ID, SOLO,
};
use seth_pq::Spec;
use seth_types::{BlockContext, OrderedBlock};

const CHAIN_ID: u64 = 713_715;
const GAS: u64 = 400_000;
const FUNDS: u128 = 1_000_000_000_000_000_000;

/// A classical account.
struct Classical(SigningKey);

impl Classical {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn address(&self) -> Address {
        let point = self.0.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
    }

    fn sign(&self, message: &B256) -> Bytes {
        let (signature, recovery) = self.0.sign_prehash_recoverable(&message.0).unwrap();
        let mut out = vec![recovery.to_byte()];
        out.extend_from_slice(&signature.to_bytes());
        out.into()
    }

    /// A classical transaction of `value` to `to` with `input`.
    fn send(&self, nonce: u64, to: Address, value: u64, input: Vec<u8>) -> Vec<u8> {
        let tx = TxEip1559 {
            chain_id: CHAIN_ID,
            nonce,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: GAS,
            to: TxKind::Call(to),
            value: U256::from(value),
            access_list: Default::default(),
            input: input.into(),
        };
        let signature = self.sign(&tx.signature_hash());
        let signature = Signature::from_bytes_and_parity(&signature[1..], signature[0] == 1);
        let mut raw = Vec::new();
        TxEnvelope::from(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }
}

fn fees(nonce: u64) -> Fees {
    Fees {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10,
        gas_limit: GAS,
    }
}

fn new_key(pq: &PqSigner) -> NewKey {
    NewKey {
        alg_id: pq.alg_id,
        pk: pq.pk.clone().into(),
    }
}

/// `owner` binds `pq` to itself, authorized by its classical key.
fn bind(owner: &Classical, pq: &PqSigner, nonce: u64, activate: u64, mode: u8) -> Vec<u8> {
    let mut tx = SetPqKeyTx {
        fees: fees(nonce),
        payer: owner.address(),
        address: owner.address(),
        key: new_key(pq),
        activate_height: activate,
        transition_mode: mode,
        ..Default::default()
    };
    tx.payer_classical_signature = owner.sign(&tx.message());
    tx.pop = pq.sign(&tx.pop_message());
    tx.encode()
}

/// `address`, bound to `old`, rotates to `new`.
fn rotate(address: Address, old: &PqSigner, new: &PqSigner, nonce: u64, migration: u64) -> Vec<u8> {
    let mut tx = SetPqKeyTx {
        fees: fees(nonce),
        payer: address,
        address,
        key: new_key(new),
        migration_nonce: migration,
        payer_alg_id: old.alg_id,
        ..Default::default()
    };
    tx.payer_pq_signature = old.sign(&tx.message());
    tx.pop = new.sign(&tx.pop_message());
    tx.encode()
}

/// `sender`, bound to `pq`, sends `value` to `to`.
fn pq_send(sender: Address, pq: &PqSigner, nonce: u64, to: Address, value: u64) -> Vec<u8> {
    let mut tx = PqAuthTx {
        fees: fees(nonce),
        to: to.into(),
        value: U256::from(value),
        sender,
        alg_id: pq.alg_id,
        ..Default::default()
    };
    tx.pq_signature = pq.sign(&tx.message());
    tx.encode()
}

/// A chain with the listed accounts funded.
struct Chain {
    state: FlatState,
    spec: ChainSpec,
    height: u64,
    funded: BTreeSet<Address>,
}

impl Chain {
    fn new(pq: Spec, funded: &[Address]) -> Self {
        Self {
            state: FlatState::new(),
            spec: ChainSpec {
                chain_id: CHAIN_ID,
                spec: SpecId::AMSTERDAM,
                pq,
            },
            height: 0,
            funded: funded.iter().copied().collect(),
        }
    }

    /// Executes `txs` as the block at `height`.
    fn block_at(&mut self, height: u64, txs: Vec<Vec<u8>>) -> BlockOutput {
        self.height = height;
        let block = OrderedBlock {
            context: BlockContext {
                number: height,
                timestamp: height,
                time_nanos: 0,
                gas_limit: 100_000_000,
                chain_id: CHAIN_ID,
                coinbase: [0xc0; 20],
                base_fee: [0; 32],
                prevrandao: [0; 32],
                parent_hash: [1; 32],
                epoch: None,
                closing_epoch: None,
            },
            txs,
        };
        let funded = self.funded.clone();
        // An account is funded until it first has a row of its own.
        let absent = move |address: Address| {
            funded
                .contains(&address)
                .then(|| seth_executor::AccountInfo {
                    balance: U256::from(FUNDS),
                    ..Default::default()
                })
        };
        let (engine, natives) = (seth_engine::Sequential, NoNatives);
        execute_block_over(
            &engine,
            &natives,
            &mut self.state,
            &absent,
            &block,
            &self.spec,
        )
        .unwrap()
    }

    /// Executes `txs` as the next block.
    fn block(&mut self, txs: Vec<Vec<u8>>) -> BlockOutput {
        self.block_at(self.height + 1, txs)
    }

    /// Executes `tx` alone and returns why it was refused, if it was.
    fn one(&mut self, tx: Vec<u8>) -> Result<(), Reject> {
        let output = self.block(vec![tx]);
        match output.rejected.first().map(|rejected| &rejected.refusal) {
            None => {
                assert!(output.receipts[0].status, "the transaction reverted");
                Ok(())
            }
            Some(Refusal::Unauthorized(reject)) => Err(*reject),
            Some(other) => panic!("refused by execution: {other}"),
        }
    }

    fn balance(&self, address: Address) -> U256 {
        self.state.balance(&address.into_array()).unwrap()
    }
}

fn spec() -> Spec {
    Spec {
        h_reg: 0,
        ..Default::default()
    }
}

fn refusals(output: &BlockOutput) -> Vec<Refusal> {
    output.rejected.iter().map(|r| r.refusal.clone()).collect()
}

#[test]
fn an_account_registers_a_key_and_then_authorizes_with_it() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let (me, to) = (owner.address(), Address::repeat_byte(9));
    let mut chain = Chain::new(spec(), &[me]);
    // Bound at once: the height of the block that binds.
    assert_eq!(chain.one(bind(&owner, &pq, 0, 1, SOLO)), Ok(()));
    assert_eq!(chain.one(pq_send(me, &pq, 1, to, 5)), Ok(()));
    assert_eq!(chain.balance(to), U256::from(5));
    // The classical key no longer authorizes, and no other key does.
    let refused = chain.one(owner.send(2, to, 5, Vec::new()));
    assert_eq!(refused, Err(Reject::Mode(Mode::PqOnly)));
    let other = PqSigner::from_seed(&[3; 32]);
    let refused = chain.one(pq_send(me, &other, 2, to, 5));
    assert_eq!(refused, Err(Reject::BadPqSignature));
    let unbound = chain.one(pq_send(Address::repeat_byte(4), &pq, 0, to, 5));
    assert_eq!(unbound, Err(Reject::Mode(Mode::Legacy)));
    assert_eq!(chain.balance(to), U256::from(5));
}

#[test]
fn sip5_is_not_valid_before_its_registration_height() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let later = Spec {
        h_reg: 3,
        ..Default::default()
    };
    let mut chain = Chain::new(later, &[owner.address()]);
    let refused = chain.one(bind(&owner, &pq, 0, 1, SOLO));
    assert_eq!(refused, Err(Reject::NotYetValid));
    let output = chain.block_at(3, vec![bind(&owner, &pq, 0, 3, SOLO)]);
    assert_eq!(output.rejected, []);
}

#[test]
fn a_binding_governs_from_the_block_after_it() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let (me, to) = (owner.address(), Address::repeat_byte(9));
    let mut chain = Chain::new(spec(), &[me]);
    let output = chain.block(vec![
        bind(&owner, &pq, 0, 1, SOLO),
        pq_send(me, &pq, 1, to, 5),
    ]);
    assert_eq!(
        refusals(&output),
        [Refusal::Unauthorized(Reject::Mode(Mode::Legacy))]
    );
    // One change of a binding a block.
    let new = PqSigner::from_seed(&[3; 32]);
    let twice = vec![rotate(me, &pq, &new, 1, 1), rotate(me, &pq, &new, 2, 1)];
    let output = chain.block(twice);
    assert_eq!(
        refusals(&output),
        [Refusal::Unauthorized(Reject::BindingBusy)]
    );
}

#[test]
fn a_rotated_key_stops_authorizing_and_nothing_replays_across_it() {
    let (owner, old, new) = (
        Classical::new(1),
        PqSigner::from_seed(&[2; 32]),
        PqSigner::from_seed(&[3; 32]),
    );
    let (me, to) = (owner.address(), Address::repeat_byte(9));
    let mut chain = Chain::new(spec(), &[me]);
    assert_eq!(chain.one(bind(&owner, &old, 0, 1, SOLO)), Ok(()));
    // Signed by the old key before the rotation, submitted after it.
    let stale = pq_send(me, &old, 2, to, 5);
    let rotation = rotate(me, &old, &new, 1, 1);
    assert_eq!(chain.one(rotation.clone()), Ok(()));
    assert_eq!(chain.one(stale), Err(Reject::BadPqSignature));
    assert_eq!(chain.one(pq_send(me, &new, 2, to, 5)), Ok(()));
    // Neither the rotation nor the first binding replays.
    assert_eq!(chain.one(rotation), Err(Reject::MigrationNonce));
    let refused = chain.one(bind(&owner, &old, 0, 1, SOLO));
    assert_eq!(refused, Err(Reject::MigrationNonce));
    // Rotating back needs the new key and the next migration nonce.
    let back = rotate(me, &old, &old, 3, 2);
    assert_eq!(chain.one(back), Err(Reject::BadPqSignature));
    assert_eq!(chain.one(rotate(me, &new, &old, 3, 2)), Ok(()));
    assert_eq!(chain.one(pq_send(me, &old, 4, to, 5)), Ok(()));
    assert_eq!(chain.balance(to), U256::from(10));
}

#[test]
fn an_account_cuts_over_at_the_height_it_chose() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let (me, to) = (owner.address(), Address::repeat_byte(9));
    for (mode, after) in [(SOLO, Mode::PqOnly), (DUAL, Mode::DualOnly)] {
        let cutoff = Spec { h_q: 20, ..spec() };
        let mut chain = Chain::new(cutoff, &[me]);
        assert_eq!(chain.one(bind(&owner, &pq, 0, 5, mode)), Ok(()));
        // Before the height the classical key still authorizes.
        assert_eq!(chain.one(owner.send(1, to, 5, Vec::new())), Ok(()));
        let signed = |nonce, classical: bool| {
            let mut tx = PqAuthTx {
                fees: fees(nonce),
                to: to.into(),
                sender: me,
                alg_id: ML_DSA_44_ID,
                ..Default::default()
            };
            tx.pq_signature = pq.sign(&tx.message());
            if classical {
                tx.classical_signature = owner.sign(&tx.message());
            }
            tx.encode()
        };
        let dual = mode == DUAL;
        let output = chain.block_at(4, vec![signed(2, dual)]);
        assert_eq!(output.rejected, [], "mode {mode} before the height");
        // From the height on it does not, alone.
        let output = chain.block_at(5, vec![owner.send(3, to, 5, Vec::new())]);
        assert_eq!(
            refusals(&output),
            [Refusal::Unauthorized(Reject::Mode(after))]
        );
        assert_eq!(chain.one(signed(3, !dual)), Err(Reject::Signatures(after)));
        assert_eq!(chain.one(signed(3, dual)), Ok(()));
    }
}

#[test]
fn classical_authorization_ends_at_the_global_cutoff() {
    let (owner, late, pq) = (
        Classical::new(1),
        Classical::new(5),
        PqSigner::from_seed(&[2; 32]),
    );
    let (me, unbound) = (owner.address(), late.address());
    let cutoff = Spec { h_q: 5, ..spec() };
    let mut chain = Chain::new(cutoff, &[me, unbound]);
    assert_eq!(chain.one(bind(&owner, &pq, 0, 4, DUAL)), Ok(()));
    let output = chain.block_at(4, vec![late.send(0, me, 1, Vec::new())]);
    assert_eq!(output.rejected, []);
    let output = chain.block_at(5, vec![late.send(1, me, 1, Vec::new())]);
    assert_eq!(
        refusals(&output),
        [Refusal::Unauthorized(Reject::Mode(Mode::Invalid))]
    );
    // Nor does an unbound account bind with its classical key now.
    let refused = chain.one(bind(&late, &PqSigner::from_seed(&[6; 32]), 1, 5, SOLO));
    assert_eq!(refused, Err(Reject::Mode(Mode::Invalid)));
    // The bound account is PQ_ONLY, whatever its transition mode was, and
    // the unbound one is still a transfer target.
    let before = chain.balance(unbound);
    assert_eq!(chain.one(pq_send(me, &pq, 1, unbound, 7)), Ok(()));
    assert_eq!(chain.balance(unbound), before + U256::from(7));
}

#[test]
fn the_governor_sets_the_cutoff_with_notice() {
    let (governor, user) = (Classical::new(7), Classical::new(1));
    let governed = Spec {
        governor: governor.address().into_array(),
        cutoff_notice: 3,
        ..spec()
    };
    let call = |h_q: u64| {
        let mut input = SET_CUTOFF.to_vec();
        input.extend_from_slice(&U256::from(h_q).to_be_bytes::<32>());
        input
    };
    let mut chain = Chain::new(governed, &[governor.address(), user.address()]);
    let to = Address::repeat_byte(9);
    // Less notice than required changes nothing, and nor does anyone else.
    chain.block_at(1, vec![governor.send(0, REGISTRY, 0, call(3))]);
    chain.block_at(2, vec![user.send(0, REGISTRY, 0, call(6))]);
    chain.block_at(3, vec![governor.send(1, REGISTRY, 0, call(6))]);
    let output = chain.block_at(5, vec![user.send(1, to, 1, Vec::new())]);
    assert_eq!(output.rejected, []);
    let invalid = [Refusal::Unauthorized(Reject::Mode(Mode::Invalid))];
    let output = chain.block_at(6, vec![user.send(2, to, 1, Vec::new())]);
    assert_eq!(refusals(&output), invalid);
    // Once in effect the cutoff does not move. The governor is itself
    // unbound, so its call is refused too.
    let output = chain.block_at(7, vec![governor.send(2, REGISTRY, 0, call(100))]);
    assert_eq!(refusals(&output), invalid);
    let output = chain.block_at(8, vec![user.send(2, to, 1, Vec::new())]);
    assert_eq!(refusals(&output), invalid);
}

/// `payer` creates an account for `pq` holding `value`.
fn create(payer: &Classical, pq: &PqSigner, nonce: u64, value: u64) -> CreatePqAccountTx {
    let mut tx = CreatePqAccountTx {
        fees: fees(nonce),
        payer: payer.address(),
        key: new_key(pq),
        creation_salt: B256::repeat_byte(1),
        initial_value: U256::from(value),
        ..Default::default()
    };
    tx.payer_classical_signature = payer.sign(&tx.message());
    tx.pop = pq.sign(&tx.pop_message());
    tx
}

#[test]
fn a_sponsor_creates_an_account_for_a_key() {
    let (sponsor, pq) = (Classical::new(5), PqSigner::from_seed(&[2; 32]));
    let mut chain = Chain::new(spec(), &[sponsor.address()]);
    let tx = create(&sponsor, &pq, 0, 1_000_000_000);
    let created = tx.candidate(0);
    let output = chain.block(vec![tx.encode()]);
    assert_eq!(output.rejected, []);
    let receipt = &output.receipts[0];
    assert!(receipt.status);
    assert_eq!(receipt.tx_type, 0x72);
    assert_eq!(receipt.contract_address, Some(created.into_array()));
    assert_eq!(chain.balance(created), U256::from(1_000_000_000));
    // The account is the key's: PQ_ONLY from creation.
    let to = Address::repeat_byte(9);
    assert_eq!(chain.one(pq_send(created, &pq, 0, to, 5)), Ok(()));
    // The proof of possession is bound to the payer and its nonce.
    let mut stolen = create(&sponsor, &pq, 1, 1);
    stolen.pop = tx.pop.clone();
    stolen.payer_classical_signature = sponsor.sign(&stolen.message());
    let refused = chain.one(stolen.encode());
    assert_eq!(refused, Err(Reject::BadProofOfPossession));
}

#[test]
fn dust_blocks_derived_registration_but_not_creation() {
    let (sponsor, attacker, pq) = (
        Classical::new(5),
        Classical::new(6),
        PqSigner::from_seed(&[2; 32]),
    );
    let derive = |nonce| {
        let mut tx = SetPqKeyTx {
            fees: fees(nonce),
            payer: sponsor.address(),
            address: pq.address(),
            key: new_key(&pq),
            activate_height: 2,
            ..Default::default()
        };
        tx.payer_classical_signature = sponsor.sign(&tx.message());
        tx.pop = pq.sign(&tx.pop_message());
        tx.encode()
    };
    // Undisturbed, a key registers at its derived address.
    let mut chain = Chain::new(spec(), &[sponsor.address()]);
    chain.block(Vec::new());
    assert_eq!(chain.one(derive(0)), Ok(()));
    let funding = sponsor.send(1, pq.address(), 100_000_000, Vec::new());
    assert_eq!(chain.one(funding), Ok(()));
    let to = Address::repeat_byte(9);
    assert_eq!(chain.one(pq_send(pq.address(), &pq, 0, to, 5)), Ok(()));

    // One wei sent there first blocks that path.
    let mut chain = Chain::new(spec(), &[sponsor.address(), attacker.address()]);
    let dust = attacker.send(0, pq.address(), 1, Vec::new());
    assert_eq!(chain.one(dust), Ok(()));
    assert_eq!(chain.one(derive(0)), Err(Reject::NotDerivable));
    // Creation is not blocked: its address depends on the payer's nonce,
    // and dust at a candidate moves it to the next.
    let tx = create(&sponsor, &pq, 0, 100);
    let dust = attacker.send(1, tx.candidate(0), 1, Vec::new());
    assert_eq!(chain.one(dust), Ok(()));
    let output = chain.block(vec![tx.encode()]);
    assert_eq!(output.rejected, []);
    let created = tx.candidate(1).into_array();
    assert_eq!(output.receipts[0].contract_address, Some(created));
    assert_eq!(chain.balance(tx.candidate(1)), U256::from(100));
    assert_eq!(chain.balance(tx.candidate(0)), U256::from(1));
}

#[test]
fn an_slh_dsa_key_binds_authorizes_roots_the_fast_path_and_rotates() {
    let profile = Profile {
        committee_id: [3; 32],
        n: 6,
        accept: 3,
        tag_bits: 96,
    };
    let account = MacAccount {
        owner: Classical::new(1),
        pq: PqSigner::slh_from_seed(&[2; 32]),
        profile,
    };
    let (me, to) = (account.owner.address(), Address::repeat_byte(9));
    let with_mac = Spec {
        mac: profile,
        mac_epoch_blocks: 100,
        ..spec()
    };
    let mut chain = Chain::new(with_mac, &[me]);
    assert_eq!(account.pq.alg_id, SLH_DSA_SHA2_128S_ID);
    assert_eq!(
        chain.one(bind(&account.owner, &account.pq, 0, 1, SOLO)),
        Ok(())
    );
    assert_eq!(chain.one(pq_send(me, &account.pq, 1, to, 5)), Ok(()));
    // Neither a signature of the other algorithm nor its identifier passes.
    let ml_dsa = PqSigner::from_seed(&[2; 32]);
    let refused = chain.one(pq_send(me, &ml_dsa, 2, to, 5));
    assert_eq!(refused, Err(Reject::Algorithm));
    let mut mixed = PqAuthTx::decode(&pq_send(me, &ml_dsa, 2, to, 5)[1..]).unwrap();
    mixed.alg_id = SLH_DSA_SHA2_128S_ID;
    assert_eq!(chain.one(mixed.encode()), Err(Reject::BadPqSignature));
    // The fast path's setup is signed by the SLH-DSA key.
    assert_eq!(
        chain.one(account.setup(2, u64::MAX, u64::MAX).encode()),
        Ok(())
    );
    assert_eq!(chain.one(account.send(3, 5, 0).encode()), Ok(()));
    // The key rotates to one of the other algorithm, which then authorizes.
    assert_eq!(chain.one(rotate(me, &account.pq, &ml_dsa, 4, 1)), Ok(()));
    assert_eq!(chain.one(pq_send(me, &ml_dsa, 5, to, 5)), Ok(()));
    let old = chain.one(pq_send(me, &account.pq, 6, to, 5));
    assert_eq!(old, Err(Reject::Algorithm));
}

struct MacAccount {
    owner: Classical,
    pq: PqSigner,
    profile: Profile,
}

impl MacAccount {
    fn setup(&self, nonce: u64, per_tx_cap: u64, epoch_cap: u64) -> MacSetupTx {
        let n = usize::from(self.profile.n);
        let mut tx = MacSetupTx {
            fees: fees(nonce),
            address: self.owner.address(),
            committee_id: self.profile.committee_id.into(),
            per_tx_cap: U256::from(per_tx_cap),
            epoch_cap: U256::from(epoch_cap),
            ciphertexts: vec![vec![7; mac::CIPHERTEXT_LEN].into(); n],
            alg_id: self.pq.alg_id,
            ..Default::default()
        };
        tx.pq_signature = self.pq.sign(&tx.message());
        tx
    }

    /// A MAC transaction as a bundle hands it to execution: without tags.
    fn send(&self, nonce: u64, value: u64, epoch: u64) -> MacTx {
        MacTx {
            fees: fees(nonce),
            to: Address::repeat_byte(9).into(),
            value: U256::from(value),
            sender: self.owner.address(),
            epoch,
            valid_until: 1_000,
            ..Default::default()
        }
    }
}

#[test]
fn a_mac_account_spends_within_its_caps_until_its_key_or_committee_changes() {
    let profile = Profile {
        committee_id: [3; 32],
        n: 6,
        accept: 3,
        tag_bits: 96,
    };
    let account = MacAccount {
        owner: Classical::new(1),
        pq: PqSigner::from_seed(&[2; 32]),
        profile,
    };
    let me = account.owner.address();
    let with_mac = Spec {
        mac: profile,
        mac_epoch_blocks: 100,
        ..spec()
    };
    let fee = GAS * 10;
    let (per_tx, per_epoch) = (fee + 5, 2 * fee + 10);
    let mut chain = Chain::new(with_mac, &[me]);
    let mac = |reject| Err(Reject::Mac(reject));
    // The fast path needs a binding and a setup signed by it.
    let unbound = chain.one(account.setup(0, per_tx, per_epoch).encode());
    assert_eq!(unbound, Err(Reject::Mode(Mode::Legacy)));
    let binding = bind(&account.owner, &account.pq, 0, 2, SOLO);
    assert_eq!(chain.one(binding), Ok(()));
    let not_set_up = chain.one(account.send(1, 5, 0).encode());
    assert_eq!(not_set_up, mac(mac::Reject::NotSetUp));
    let mut forged = account.setup(1, per_tx, per_epoch);
    forged.per_tx_cap = U256::MAX;
    assert_eq!(chain.one(forged.encode()), Err(Reject::BadPqSignature));
    let setup = account.setup(1, per_tx, per_epoch).encode();
    assert_eq!(chain.one(setup), Ok(()));

    // Certified transactions spend up to the caps.
    assert_eq!(chain.one(account.send(2, 5, 0).encode()), Ok(()));
    let over = chain.one(account.send(3, 6, 0).encode());
    assert_eq!(over, mac(mac::Reject::OverTxCap));
    // One with tags was not certified: it did not come out of a bundle.
    let tagged = account.send(3, 5, 0).tagged(&[[1; 32]; 6], 96);
    let uncertified = chain.one(tagged.encode());
    assert_eq!(uncertified, mac(mac::Reject::Uncertified));
    let other_epoch = chain.one(account.send(3, 5, 1).encode());
    assert_eq!(other_epoch, mac(mac::Reject::Expired));
    // The cap for the epoch holds within a block and across blocks.
    let both = vec![
        account.send(3, 5, 0).encode(),
        account.send(4, 5, 0).encode(),
    ];
    let output = chain.block(both);
    let over_epoch = Refusal::Unauthorized(Reject::Mac(mac::Reject::OverEpochCap));
    assert_eq!(refusals(&output), [over_epoch]);
    let again = chain.one(account.send(4, 5, 0).encode());
    assert_eq!(again, mac(mac::Reject::OverEpochCap));
    // A new epoch has a new budget.
    let output = chain.block_at(100, vec![account.send(4, 5, 1).encode()]);
    assert_eq!(output.rejected, []);
    // The signed fallback keeps working beside the fast path.
    let to = Address::repeat_byte(9);
    assert_eq!(chain.one(pq_send(me, &account.pq, 5, to, 5)), Ok(()));

    // A new committee holds none of the account's keys.
    let mut changed = chain.spec;
    changed.pq.mac.committee_id = [4; 32];
    let old = std::mem::replace(&mut chain.spec, changed);
    let stale = chain.one(account.send(6, 1, 1).encode());
    assert_eq!(stale, mac(mac::Reject::NotSetUp));
    let stale_setup = chain.one(account.setup(6, per_tx, per_epoch).encode());
    assert_eq!(stale_setup, mac(mac::Reject::Committee));
    chain.spec = old;
    // Rotating the key ends the setup made under the old one.
    let new = PqSigner::from_seed(&[4; 32]);
    assert_eq!(chain.one(rotate(me, &account.pq, &new, 6, 1)), Ok(()));
    let rotated = chain.one(account.send(7, 1, 1).encode());
    assert_eq!(rotated, mac(mac::Reject::NotSetUp));
}

#[test]
fn a_block_bounds_its_authentication_bytes() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let (me, to) = (owner.address(), Address::repeat_byte(9));
    let mut chain = Chain::new(spec(), &[me]);
    assert_eq!(chain.one(bind(&owner, &pq, 0, 1, SOLO)), Ok(()));
    chain.spec.pq.max_auth_bytes_per_block = 2 * 2_446;
    let txs = (1..4).map(|nonce| pq_send(me, &pq, nonce, to, 1)).collect();
    let output = chain.block(txs);
    assert_eq!(output.receipts.len(), 2);
    assert_eq!(
        refusals(&output),
        [Refusal::Unauthorized(Reject::AuthBytes)]
    );
}

/// A wallet with a session: its account, its SIP-5 key and its chain.
struct Wallet {
    owner: Classical,
    pq: PqSigner,
    me: Address,
    keys: session::Chain,
}

impl Wallet {
    /// Binds a funded account and opens its first session, in blocks 1 and 2.
    fn new(chain: &mut Chain) -> Self {
        let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
        let me = owner.address();
        chain.funded.insert(me);
        chain.one(bind(&owner, &pq, 0, 1, SOLO)).unwrap();
        let mut wallet = Self {
            keys: Self::keys(me, 1, 7),
            owner,
            pq,
            me,
        };
        chain.one(wallet.open(1, 1, 7, 0)).unwrap();
        wallet.keys = Self::keys(me, 1, 7);
        wallet
    }

    fn keys(me: Address, sid: u32, seed: u8) -> session::Chain {
        let domain = session::Domain {
            chain_id: CHAIN_ID,
            sender: me,
            sid,
        };
        session::Chain::new(session::Hash::Blake3, domain, [seed; 32], 32, 8)
    }

    /// The transaction that opens session `sid` under `seed`.
    fn open(&self, nonce: u64, sid: u32, seed: u8, migration_nonce: u64) -> Vec<u8> {
        let open = session::Open {
            anchor: Self::keys(self.me, sid, seed).anchor(),
            length: 32,
            expiry: 10_000,
            migration_nonce,
        };
        let mut tx = PqAuthTx {
            fees: Fees {
                gas_limit: GAS + open.gas(),
                ..fees(nonce)
            },
            to: REGISTRY.into(),
            data: open.encode().into(),
            sender: self.me,
            alg_id: self.pq.alg_id,
            ..Default::default()
        };
        tx.pq_signature = self.pq.sign(&tx.message());
        tx.encode()
    }

    /// The body that sends `value` to `to`.
    fn body(nonce: u64, to: Address, value: u64) -> Bytes {
        let body = session::Body {
            fees: fees(nonce),
            to: to.into(),
            value: U256::from(value),
            ..Default::default()
        };
        body.encode().into()
    }

    fn reveal(&self, m: u32, bodies: &[(u32, Bytes)]) -> Vec<u8> {
        let reveal = session::Reveal {
            sender: self.me,
            m,
            key: self.keys.key(m),
            bodies: bodies.to_vec(),
        };
        reveal.encode()
    }
}

fn session_of(chain: &Chain, address: Address) -> session::Session {
    let read = |slot: U256| {
        let word = chain
            .state
            .storage(&REGISTRY.into_array(), &slot.to_be_bytes());
        word.map(U256::from_be_bytes)
    };
    session::session(&read, address).unwrap().unwrap()
}

#[test]
fn a_session_runs_what_it_committed_once_revealed() {
    let mut chain = Chain::new(spec(), &[]);
    let wallet = Wallet::new(&mut chain);
    let to = Address::repeat_byte(9);
    let bodies = [(1, Wallet::body(2, to, 5)), (2, Wallet::body(3, to, 6))];
    let commits = bodies
        .iter()
        .map(|(seq, body)| wallet.keys.commit(*seq, body).encode());
    // The commitments run nothing, and are in the state the block hashes.
    let before = chain.state.checksum();
    let output = chain.block(commits.collect());
    assert!(output.receipts.is_empty() && output.rejected.is_empty());
    assert_ne!(output.evm_lattice, before);
    assert_eq!(chain.balance(to), U256::ZERO);
    // A classical transaction rides with the reveal, and the bodies are
    // the block's transactions after it.
    let other = Classical::new(5);
    chain.funded.insert(other.address());
    let reveal = wallet.reveal(2, &bodies);
    let mut txs = vec![reveal, other.send(0, to, 1, vec![])];
    let mut output = chain.block(txs.clone());
    assert_eq!(output.txs, [1, 2, 3]);
    assert!(output.receipts.iter().all(|receipt| receipt.status));
    assert_eq!(chain.balance(to), U256::from(12));
    let executed = output.take_executed(&mut txs);
    let first = session::executed(wallet.me, 1, 1, &bodies[0].1);
    assert_eq!(executed[1], first);
    assert_eq!(output.receipts[1].tx_hash, keccak256(&first).0);
    assert_eq!(output.receipts[1].sender, wallet.me.into_array());
    let session = session_of(&chain, wallet.me);
    assert_eq!((session.index, session.anchor), (2, wallet.keys.key(2)));
    // Neither the reveal again nor a body a lane carries runs anything.
    let forged = session::executed(wallet.me, 1, 3, &Wallet::body(4, to, 500));
    let output = chain.block(vec![wallet.reveal(2, &bodies), forged]);
    assert!(output.receipts.is_empty());
    assert_eq!(chain.balance(to), U256::from(12));
}

#[test]
fn a_valid_reveal_advances_the_anchor_whatever_its_bodies_do() {
    let mut chain = Chain::new(spec(), &[]);
    let wallet = Wallet::new(&mut chain);
    let to = Address::repeat_byte(9);
    // A nonce the account is not at, more than it has, bytes that are no
    // transaction, a transaction of another chain, and a no-op.
    let mut elsewhere = session::Body {
        fees: fees(2),
        to: to.into(),
        ..Default::default()
    };
    elsewhere.fees.chain_id = 1;
    let bodies = [
        (1, Wallet::body(7, to, 5)),
        (2, Wallet::body(2, to, u64::MAX)),
        (3, Bytes::from_static(b"not a transaction")),
        (4, Bytes::from(elsewhere.encode())),
        (5, Bytes::new()),
    ];
    let commits = bodies
        .iter()
        .map(|(seq, body)| wallet.keys.commit(*seq, body).encode());
    chain.block(commits.collect());
    let output = chain.block(vec![wallet.reveal(5, &bodies)]);
    assert_eq!(chain.balance(to), U256::ZERO);
    assert_eq!(output.receipts.iter().filter(|r| r.status).count(), 0);
    assert_eq!(session_of(&chain, wallet.me).index, 5);
    // None of them can be revealed again once the account could pay.
    let output = chain.block(vec![wallet.reveal(5, &bodies)]);
    assert!(output.receipts.is_empty());
    assert_eq!(chain.state.nonce(&wallet.me.into_array()).unwrap(), 2);
}

#[test]
fn opening_a_session_takes_the_binding_and_its_gas() {
    let mut chain = Chain::new(spec(), &[]);
    let wallet = Wallet::new(&mut chain);
    // Signed for another migration nonce than the binding's.
    let stale = chain.one(wallet.open(2, 2, 8, 1));
    assert_eq!(stale, Err(Reject::Session(session::Reject::MigrationNonce)));
    let open = session::Open {
        anchor: [1; 32],
        length: 32,
        expiry: 10_000,
        migration_nonce: 0,
    };
    let sign = |data: Vec<u8>, gas_limit: u64| {
        let mut tx = PqAuthTx {
            fees: Fees {
                gas_limit,
                ..fees(2)
            },
            to: REGISTRY.into(),
            data: data.into(),
            sender: wallet.me,
            alg_id: wallet.pq.alg_id,
            ..Default::default()
        };
        tx.pq_signature = wallet.pq.sign(&tx.message());
        tx.encode()
    };
    let cheap = chain.one(sign(open.encode(), 40_000));
    assert_eq!(cheap, Err(Reject::GasFloor));
    let long = session::Open {
        length: spec().session.max_len + 1,
        ..open
    };
    let refused = chain.one(sign(long.encode(), 100_000_000));
    assert_eq!(refused, Err(Reject::Session(session::Reject::Open)));
    let short = chain.one(sign(open.encode()[..40].to_vec(), GAS));
    assert_eq!(short, Err(Reject::Session(session::Reject::Malformed)));
    assert_eq!(session_of(&chain, wallet.me).sid, 1);
    // One whose transaction is not the account's signs nothing.
    let other = Classical::new(5);
    chain.funded.insert(other.address());
    chain.block(vec![other.send(0, REGISTRY, 0, open.encode())]);
    assert_eq!(session_of(&chain, wallet.me).sid, 1);
}

#[test]
fn a_rotation_voids_the_session() {
    let mut chain = Chain::new(spec(), &[]);
    let wallet = Wallet::new(&mut chain);
    let to = Address::repeat_byte(9);
    let bodies = [(1, Wallet::body(3, to, 5))];
    chain.block(vec![wallet.keys.commit(1, &bodies[0].1).encode()]);
    let new = PqSigner::from_seed(&[3; 32]);
    // The reveal in the block of the rotation is still the old binding's.
    chain
        .one(rotate(wallet.me, &wallet.pq, &new, 2, 1))
        .unwrap();
    let session = session_of(&chain, wallet.me);
    assert!(!session.open && session.anchor == [0; 32]);
    let output = chain.block(vec![wallet.reveal(1, &bodies)]);
    assert!(output.receipts.is_empty());
    assert_eq!(chain.balance(to), U256::ZERO);
    // The old key opens nothing either; the new one does.
    let old = chain.one(wallet.open(3, 2, 8, 0));
    assert_eq!(old, Err(Reject::Session(session::Reject::MigrationNonce)));
    let rotated = Wallet {
        pq: new,
        owner: Classical::new(1),
        me: wallet.me,
        keys: Wallet::keys(wallet.me, 2, 8),
    };
    assert_eq!(rotated.owner.address(), wallet.me);
    chain.one(rotated.open(3, 2, 8, 1)).unwrap();
    assert!(session_of(&chain, wallet.me).open);
}

/// Re-anchoring races what is in flight: a reveal ordered in the block of
/// the new anchor still runs, a commitment in it and everything after is
/// the old window's and never runs, and the old seed spends nothing.
#[test]
fn a_new_anchor_cuts_the_old_window_off() {
    let mut chain = Chain::new(spec(), &[]);
    let mut wallet = Wallet::new(&mut chain);
    let to = Address::repeat_byte(9);
    let bodies = [
        (1, Wallet::body(3, to, 5)),
        (2, Wallet::body(4, to, 6)),
        (3, Wallet::body(4, to, 7)),
    ];
    let commit =
        |wallet: &Wallet, at: usize| wallet.keys.commit(bodies[at].0, &bodies[at].1).encode();
    chain.block(vec![commit(&wallet, 0), commit(&wallet, 1)]);
    // The new anchor, the reveal of 1 and the commitment of 3 in one block.
    let output = chain.block(vec![
        commit(&wallet, 2),
        wallet.open(2, 2, 8, 0),
        wallet.reveal(1, &bodies[..1]),
    ]);
    assert_eq!(output.receipts.len(), 2);
    assert_eq!(chain.balance(to), U256::from(5));
    let session = session_of(&chain, wallet.me);
    assert_eq!((session.sid, session.index), (2, 0));
    // The old seed is leaked: its reveals of what was in flight, and of
    // anything forged with it, are refused.
    let forged = (3, Wallet::body(4, to, 500));
    chain.block(vec![wallet.keys.commit(3, &forged.1).encode()]);
    for reveal in [wallet.reveal(2, &bodies[..2]), wallet.reveal(3, &[forged])] {
        assert!(chain.block(vec![reveal]).receipts.is_empty());
    }
    assert_eq!(chain.balance(to), U256::from(5));
    // The wallet commits what was in flight again under the new anchor.
    wallet.keys = Wallet::keys(wallet.me, 2, 8);
    chain.block(vec![wallet.keys.commit(1, &bodies[1].1).encode()]);
    chain.block(vec![wallet.reveal(1, &[(1, bodies[1].1.clone())])]);
    assert_eq!(chain.balance(to), U256::from(11));
}
