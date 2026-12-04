//! SIP-5's messages, modes and binding validation.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use seth_pq::sip5::{
    self, pq_address, recover, Binding, Check, CreatePqAccountTx, Fees, Mode, NewKey, Parties,
    PqAuthTx, PqSigner, Reject, SetPqKeyTx, DUAL, ML_DSA_44_ID, NO_CUTOFF, SLH_DSA_SHA2_128S_ID,
    SOLO,
};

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
}

fn parties<'a>(height: u64, h_q: u64, target: Option<&'a Binding>) -> Parties<'a> {
    Parties {
        height,
        h_q,
        disabled_at: NO_CUTOFF,
        payer: target,
        target,
        target_empty: true,
        target_reserved: false,
    }
}

fn verified(result: Result<Binding, Reject>, checks: &[Check<'_>]) -> Result<Binding, Reject> {
    let binding = result?;
    checks.iter().try_for_each(Check::verify)?;
    Ok(binding)
}

/// A self-paid binding of `pq`'s key to `owner`'s address.
fn set_key(owner: &Classical, pq: &PqSigner, nonce: u64, activate: u64, mode: u8) -> SetPqKeyTx {
    let mut tx = SetPqKeyTx {
        fees: Fees {
            chain_id: 1,
            gas_limit: 200_000,
            ..Default::default()
        },
        payer: owner.address(),
        address: owner.address(),
        key: NewKey {
            alg_id: ML_DSA_44_ID,
            pk: pq.pk.clone().into(),
        },
        migration_nonce: nonce,
        activate_height: activate,
        transition_mode: mode,
        ..Default::default()
    };
    tx.pop = pq.sign(&tx.pop_message());
    tx
}

#[test]
fn the_mode_table_takes_its_first_matching_row() {
    let binding = |activate, mode| Binding {
        alg_id: ML_DSA_44_ID,
        pk: Vec::new(),
        migration_nonce: 0,
        activate_height: activate,
        transition_mode: mode,
    };
    let at = |b: Option<&Binding>, h, h_q, off| Mode::at(b, h, h_q, off);
    assert_eq!(at(None, 5, 10, NO_CUTOFF), Mode::Legacy);
    assert_eq!(at(None, 10, 10, NO_CUTOFF), Mode::Invalid);
    assert_eq!(
        at(Some(&binding(8, DUAL)), 5, 10, NO_CUTOFF),
        Mode::LegacyOrDual
    );
    assert_eq!(
        at(Some(&binding(8, SOLO)), 5, 10, NO_CUTOFF),
        Mode::LegacyOrPq
    );
    assert_eq!(
        at(Some(&binding(8, DUAL)), 8, 10, NO_CUTOFF),
        Mode::DualOnly
    );
    assert_eq!(at(Some(&binding(8, SOLO)), 8, 10, NO_CUTOFF), Mode::PqOnly);
    // The cutoff and a disabled algorithm come before the activation height.
    assert_eq!(
        at(Some(&binding(20, DUAL)), 10, 10, NO_CUTOFF),
        Mode::PqOnly
    );
    assert_eq!(
        at(Some(&binding(20, DUAL)), 10, 10, 9),
        Mode::AlgorithmDisabled
    );
    assert!(Mode::LegacyOrPq.permits_legacy() && !Mode::DualOnly.permits_legacy());
}

#[test]
fn transactions_round_trip() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let mut auth = PqAuthTx {
        fees: Fees {
            chain_id: 1,
            nonce: 3,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 120_000,
        },
        to: Address::repeat_byte(9).into(),
        value: U256::from(7),
        sender: owner.address(),
        alg_id: ML_DSA_44_ID,
        ..Default::default()
    };
    auth.pq_signature = pq.sign(&auth.message());
    // SIP-5's example: 2,446 authentication bytes and a 112,236 gas floor.
    assert_eq!(auth.auth_bytes(), 2_446);
    assert_eq!(auth.gas_floor(), 112_236);
    assert_eq!(PqAuthTx::decode(&auth.encode()[1..]), Ok(auth.clone()));
    auth.classical_signature = owner.sign(&auth.message());
    assert_eq!(auth.gas_floor(), 116_292);
    assert_eq!(PqAuthTx::decode(&auth.encode()[1..]), Ok(auth.clone()));
    assert_eq!(
        recover(&auth.message(), &auth.classical_signature),
        Some(owner.address())
    );
    let mut trailing = auth.encode();
    trailing.push(0);
    assert_eq!(PqAuthTx::decode(&trailing[1..]), Err(Reject::Malformed));

    let set = set_key(&owner, &pq, 0, 5, SOLO);
    assert_eq!(SetPqKeyTx::decode(&set.encode()[1..]), Ok(set));
    let mut create = CreatePqAccountTx {
        payer: owner.address(),
        key: NewKey {
            alg_id: ML_DSA_44_ID,
            pk: pq.pk.clone().into(),
        },
        ..Default::default()
    };
    create.pop = pq.sign(&create.pop_message());
    assert_eq!(CreatePqAccountTx::decode(&create.encode()[1..]), Ok(create));
}

#[test]
fn an_ordinary_transaction_needs_the_signatures_of_its_mode() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let binding = Binding {
        alg_id: ML_DSA_44_ID,
        pk: pq.pk.clone(),
        migration_nonce: 0,
        activate_height: 5,
        transition_mode: SOLO,
    };
    let mut tx = PqAuthTx {
        sender: owner.address(),
        alg_id: ML_DSA_44_ID,
        ..Default::default()
    };
    tx.pq_signature = pq.sign(&tx.message());
    let authorize = |tx: &PqAuthTx, mode| {
        let mut checks = Vec::new();
        tx.authorize(mode, Some(&binding), &mut checks)?;
        checks.iter().try_for_each(Check::verify)
    };
    assert_eq!(authorize(&tx, Mode::PqOnly), Ok(()));
    assert_eq!(authorize(&tx, Mode::LegacyOrPq), Ok(()));
    assert_eq!(
        authorize(&tx, Mode::DualOnly),
        Err(Reject::Signatures(Mode::DualOnly))
    );
    assert_eq!(
        authorize(&tx, Mode::Legacy),
        Err(Reject::Mode(Mode::Legacy))
    );
    assert_eq!(
        authorize(&tx, Mode::Invalid),
        Err(Reject::Mode(Mode::Invalid))
    );
    let mut dual = tx.clone();
    dual.classical_signature = owner.sign(&dual.message());
    assert_eq!(authorize(&dual, Mode::DualOnly), Ok(()));
    assert_eq!(authorize(&dual, Mode::LegacyOrDual), Ok(()));
    assert_eq!(
        authorize(&dual, Mode::PqOnly),
        Err(Reject::Signatures(Mode::PqOnly))
    );
    dual.classical_signature = Classical::new(8).sign(&dual.message());
    assert_eq!(
        authorize(&dual, Mode::LegacyOrPq),
        Err(Reject::BadClassicalSignature)
    );
    // A signature by another key, or over another transaction, is refused.
    let mut other = tx.clone();
    other.pq_signature = PqSigner::from_seed(&[4; 32]).sign(&other.message());
    assert_eq!(authorize(&other, Mode::PqOnly), Err(Reject::BadPqSignature));
    let mut replayed = tx.clone();
    replayed.fees.nonce = 1;
    assert_eq!(
        authorize(&replayed, Mode::PqOnly),
        Err(Reject::BadPqSignature)
    );
    let mut wrong = tx;
    wrong.alg_id = 2;
    assert_eq!(authorize(&wrong, Mode::PqOnly), Err(Reject::Algorithm));
}

#[test]
fn a_binding_is_registered_rotated_and_never_postponed() {
    let (owner, pq) = (Classical::new(1), PqSigner::from_seed(&[2; 32]));
    let validate = |tx: &SetPqKeyTx, parties: &Parties<'_>| {
        let mut checks = Vec::new();
        let result = tx.validate(parties, &mut checks);
        verified(result, &checks)
    };
    // An initial binding is authorized by the classical key.
    let mut tx = set_key(&owner, &pq, 0, 8, SOLO);
    let unsigned = validate(&tx, &parties(5, 10, None));
    assert_eq!(unsigned, Err(Reject::Signatures(Mode::Legacy)));
    tx.payer_classical_signature = owner.sign(&tx.message());
    let bound = validate(&tx, &parties(5, 10, None)).unwrap();
    assert_eq!((bound.migration_nonce, bound.activate_height), (0, 8));
    // Its height is from the current one to the cutoff, earlier for DUAL.
    for (activate, mode) in [(4, SOLO), (11, SOLO), (10, DUAL)] {
        let mut tx = set_key(&owner, &pq, 0, activate, mode);
        tx.payer_classical_signature = owner.sign(&tx.message());
        let refused = validate(&tx, &parties(5, 10, None));
        assert_eq!(refused, Err(Reject::ActivationHeight));
    }
    let mut stolen = set_key(&owner, &pq, 0, 8, SOLO);
    stolen.payer_classical_signature = Classical::new(8).sign(&stolen.message());
    let refused = validate(&stolen, &parties(5, 10, None));
    assert_eq!(refused, Err(Reject::BadClassicalSignature));
    let mut unproved = tx.clone();
    unproved.pop = PqSigner::from_seed(&[4; 32]).sign(&unproved.pop_message());
    let refused = validate(&unproved, &parties(5, 10, None));
    assert_eq!(refused, Err(Reject::BadProofOfPossession));

    // Past activation the account is PQ_ONLY: a rotation is signed by the
    // bound key, proves the new one, and increments the migration nonce.
    let new = PqSigner::from_seed(&[3; 32]);
    let rotate = |nonce, activate, signer: &PqSigner| {
        let mut tx = set_key(&owner, &new, nonce, activate, SOLO);
        tx.payer_alg_id = ML_DSA_44_ID;
        tx.payer_pq_signature = signer.sign(&tx.message());
        tx
    };
    let rotated = validate(&rotate(1, 8, &pq), &parties(9, 10, Some(&bound))).unwrap();
    assert_eq!((rotated.migration_nonce, &rotated.pk), (1, &new.pk));
    for nonce in [0, 2] {
        let refused = validate(&rotate(nonce, 8, &pq), &parties(9, 10, Some(&bound)));
        assert_eq!(refused, Err(Reject::MigrationNonce));
    }
    let postponed = validate(&rotate(1, 9, &pq), &parties(9, 10, Some(&bound)));
    assert_eq!(postponed, Err(Reject::ActivationHeight));
    let by_new_key = validate(&rotate(1, 8, &new), &parties(9, 10, Some(&bound)));
    assert_eq!(by_new_key, Err(Reject::BadPqSignature));
    // The classical key no longer changes the binding.
    let mut classical = set_key(&owner, &new, 1, 8, SOLO);
    classical.payer_alg_id = ML_DSA_44_ID;
    classical.payer_classical_signature = owner.sign(&classical.message());
    let refused = validate(&classical, &parties(9, 10, Some(&bound)));
    assert_eq!(refused, Err(Reject::Signatures(Mode::PqOnly)));
    // The rotation replays against neither the old binding nor the new.
    let replay = validate(&rotate(1, 8, &pq), &parties(9, 10, Some(&rotated)));
    assert_eq!(replay, Err(Reject::MigrationNonce));
}

#[test]
fn a_sponsor_pays_for_a_binding_it_cannot_choose() {
    let (owner, sponsor) = (Classical::new(1), Classical::new(5));
    let pq = PqSigner::from_seed(&[2; 32]);
    let mut tx = set_key(&owner, &pq, 0, 8, SOLO);
    tx.payer = sponsor.address();
    tx.payer_classical_signature = sponsor.sign(&tx.message());
    let validate = |tx: &SetPqKeyTx, parties: &Parties<'_>| {
        let mut checks = Vec::new();
        let result = tx.validate(parties, &mut checks);
        verified(result, &checks)
    };
    let alone = validate(&tx, &parties(5, 10, None));
    assert_eq!(alone, Err(Reject::Signatures(Mode::Legacy)));
    tx.auth_classical_signature = owner.sign(&tx.binding_message());
    assert!(validate(&tx, &parties(5, 10, None)).is_ok());
    tx.auth_classical_signature = sponsor.sign(&tx.binding_message());
    let forged = validate(&tx, &parties(5, 10, None));
    assert_eq!(forged, Err(Reject::BadClassicalSignature));
}

#[test]
fn a_key_registers_at_its_derived_address_even_after_the_cutoff() {
    let (sponsor, pq) = (Classical::new(5), PqSigner::from_seed(&[2; 32]));
    let sponsor_pq = PqSigner::from_seed(&[6; 32]);
    let sponsor_binding = Binding {
        alg_id: ML_DSA_44_ID,
        pk: sponsor_pq.pk.clone(),
        migration_nonce: 0,
        activate_height: 10,
        transition_mode: SOLO,
    };
    assert_eq!(pq.address(), pq_address(ML_DSA_44_ID, &pq.pk));
    let derived = |address, activate| {
        let mut tx = SetPqKeyTx {
            fees: Fees {
                chain_id: 1,
                ..Default::default()
            },
            payer: sponsor.address(),
            address,
            key: NewKey {
                alg_id: ML_DSA_44_ID,
                pk: pq.pk.clone().into(),
            },
            activate_height: activate,
            payer_alg_id: ML_DSA_44_ID,
            ..Default::default()
        };
        tx.payer_pq_signature = sponsor_pq.sign(&tx.message());
        tx.pop = pq.sign(&tx.pop_message());
        tx
    };
    let after_cutoff = |empty| Parties {
        payer: Some(&sponsor_binding),
        target_empty: empty,
        ..parties(12, 10, None)
    };
    let validate = |tx: &SetPqKeyTx, parties: &Parties<'_>| {
        let mut checks = Vec::new();
        let result = tx.validate(parties, &mut checks);
        verified(result, &checks)
    };
    let bound = validate(&derived(pq.address(), 10), &after_cutoff(true)).unwrap();
    assert_eq!(Mode::at(Some(&bound), 12, 10, NO_CUTOFF), Mode::PqOnly);
    // After the cutoff the height is the cutoff's, and no other address binds.
    let late = validate(&derived(pq.address(), 12), &after_cutoff(true));
    assert_eq!(late, Err(Reject::ActivationHeight));
    let elsewhere = validate(&derived(Address::repeat_byte(1), 10), &after_cutoff(true));
    assert_eq!(elsewhere, Err(Reject::Mode(Mode::Invalid)));
    // Dust at the derived address blocks this path; creation probes past it.
    let dusted = validate(&derived(pq.address(), 10), &after_cutoff(false));
    assert_eq!(dusted, Err(Reject::NotDerivable));
}

#[test]
fn a_creation_proves_its_key_and_derives_distinct_candidates() {
    let (payer, pq) = (Classical::new(5), PqSigner::from_seed(&[2; 32]));
    let mut tx = CreatePqAccountTx {
        fees: Fees {
            chain_id: 1,
            ..Default::default()
        },
        payer: payer.address(),
        key: NewKey {
            alg_id: ML_DSA_44_ID,
            pk: pq.pk.clone().into(),
        },
        creation_salt: B256::repeat_byte(1),
        initial_value: U256::from(10),
        ..Default::default()
    };
    tx.payer_classical_signature = payer.sign(&tx.message());
    tx.pop = pq.sign(&tx.pop_message());
    assert_ne!(tx.candidate(0), tx.candidate(1));
    let mut checks = Vec::new();
    let result = tx.validate(&parties(12, NO_CUTOFF, None), &mut checks);
    let bound = verified(result, &checks).unwrap();
    assert_eq!((bound.activate_height, bound.transition_mode), (12, SOLO));
    // A new salt gives new candidates and needs a new proof.
    let mut salted = tx.clone();
    salted.creation_salt = B256::repeat_byte(2);
    assert_ne!(salted.candidate(0), tx.candidate(0));
    salted.payer_classical_signature = payer.sign(&salted.message());
    let mut checks = Vec::new();
    let result = salted.validate(&parties(12, NO_CUTOFF, None), &mut checks);
    assert_eq!(verified(result, &checks), Err(Reject::BadProofOfPossession));
}

#[test]
fn an_slh_dsa_key_signs_under_its_own_identifier() {
    let (slh, ml_dsa) = (
        PqSigner::slh_from_seed(&[2; 32]),
        PqSigner::from_seed(&[2; 32]),
    );
    assert_eq!((slh.alg_id, slh.pk.len()), (SLH_DSA_SHA2_128S_ID, 32));
    assert_eq!(slh.pk, PqSigner::slh_from_seed(&[2; 32]).pk);
    assert_eq!(slh.address(), pq_address(SLH_DSA_SHA2_128S_ID, &slh.pk));
    let message = B256::repeat_byte(7);
    let signature = slh.sign(&message);
    assert_eq!(signature.len(), 7_856);
    assert!(sip5::verify(slh.alg_id, &slh.pk, &message, &signature));
    assert!(!sip5::verify(
        slh.alg_id,
        &slh.pk,
        &B256::repeat_byte(8),
        &signature
    ));
    // Neither algorithm takes the other's keys or signatures.
    assert!(!sip5::verify(ML_DSA_44_ID, &slh.pk, &message, &signature));
    assert!(!sip5::verify(
        slh.alg_id,
        &slh.pk,
        &message,
        &ml_dsa.sign(&message)
    ));
    assert!(!sip5::verify(0x03, &slh.pk, &message, &signature));
    // A transaction carries a signature of either length and no other.
    let mut tx = PqAuthTx {
        sender: slh.address(),
        alg_id: slh.alg_id,
        ..Default::default()
    };
    tx.pq_signature = slh.sign(&tx.message());
    let raw = tx.encode();
    assert_eq!(PqAuthTx::decode(&raw[1..]).unwrap(), tx);
    tx.pq_signature = vec![0; 7_855].into();
    assert!(PqAuthTx::decode(&tx.encode()[1..]).is_err());
}
