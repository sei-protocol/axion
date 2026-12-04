//! The MAC fast path's tags, reports and bundles.

use alloy_primitives::{Address, U256};
use seth_pq::mac::{
    batch_root, committee_id, encapsulate, pack, tag, tags_equal, unpack, Account, Bundle, KemKey,
    MacTx, Profile, Reject, Report, Validator,
};
use seth_pq::sip5::Fees;

struct Committee {
    seeds: Vec<[u8; 32]>,
    keys: Vec<[u8; 32]>,
    profile: Profile,
    /// The account's tag key with each validator, as the validator has it.
    tag_keys: Vec<[u8; 32]>,
}

fn committee(n: u16, accept: u16, tag_bits: u16) -> Committee {
    let seeds: Vec<[u8; 32]> = (0..n).map(|i| [i as u8 + 1; 32]).collect();
    let validators: Vec<_> = seeds
        .iter()
        .map(|seed| Validator {
            key: ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes(),
            kem: KemKey::from_validator_seed(seed).public(),
        })
        .collect();
    let tag_keys = seeds
        .iter()
        .zip(&validators)
        .map(|(seed, validator)| {
            let (ciphertext, key) = encapsulate(&validator.kem, &[9; 32]).unwrap();
            let theirs = KemKey::from_validator_seed(seed).decapsulate(&ciphertext);
            assert_eq!(theirs, Some(key));
            key
        })
        .collect();
    Committee {
        profile: Profile {
            committee_id: committee_id(&validators),
            n,
            accept,
            tag_bits,
        },
        keys: validators.iter().map(|v| v.key).collect(),
        seeds,
        tag_keys,
    }
}

fn tx(nonce: u64) -> MacTx {
    MacTx {
        fees: Fees {
            chain_id: 1,
            nonce,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
        },
        to: Address::repeat_byte(7).into(),
        value: U256::from(5),
        sender: Address::repeat_byte(3),
        epoch: 2,
        valid_until: 100,
        ..Default::default()
    }
}

/// What validator `i` reports of `txs`, checking its own tag of each, or
/// rejecting everything if `lies`.
fn report(c: &Committee, i: usize, txs: &[MacTx], lies: bool) -> Report {
    let bits = c.profile.tag_bits;
    let rejected = txs
        .iter()
        .enumerate()
        .filter(|(_, tx)| {
            let want = tag(&c.tag_keys[i], &tx.transcript(), bits);
            lies || !unpack(&tx.tags, i, bits).is_some_and(|got| tags_equal(&got, &want))
        })
        .map(|(position, _)| position as u16)
        .collect();
    let root = batch_root(txs.iter().map(MacTx::transcript));
    Report::sign(
        &c.seeds[i],
        i as u16,
        &c.profile,
        2,
        &c.keys[0],
        &root,
        rejected,
    )
}

fn bundle(c: &Committee, txs: &[MacTx], reports: Vec<Report>) -> Bundle {
    let bare = |tx: &MacTx| MacTx {
        tags: Default::default(),
        ..tx.clone()
    };
    let bundle = Bundle {
        epoch: 2,
        proposer: c.keys[0],
        txs: txs.iter().map(bare).collect(),
        reports,
    };
    let encoded = bundle.encode();
    assert_eq!(encoded[0], seth_pq::mac::MAC_BUNDLE_TYPE);
    let decoded = Bundle::decode(&encoded[1..]).unwrap();
    assert_eq!(decoded, bundle);
    decoded
}

#[test]
fn tags_pack_and_unpack_at_any_length() {
    for bits in [1, 7, 8, 43, 96, 196, 256] {
        let tags: Vec<_> = (0..25u8)
            .map(|i| tag(&[i; 32], &[i; 32].into(), bits))
            .collect();
        let row = pack(&tags, bits);
        assert_eq!(row.len(), (25 * usize::from(bits)).div_ceil(8));
        for (i, want) in tags.iter().enumerate() {
            assert_eq!(unpack(&row, i, bits).as_ref(), Some(want));
        }
        assert_eq!(unpack(&row, row.len() * 8 / usize::from(bits), bits), None);
    }
}

#[test]
fn a_transaction_round_trips_and_its_hash_ignores_the_tags() {
    let c = committee(6, 3, 96);
    let bare = tx(0);
    let tagged = bare.clone().tagged(&c.tag_keys, 96);
    assert_eq!(tagged.tags.len(), 72);
    assert_eq!(tagged.transcript(), bare.transcript());
    assert_eq!(MacTx::decode(&tagged.encode()[1..]), Ok(tagged));
    assert_ne!(tx(1).transcript(), bare.transcript());
}

#[test]
fn a_bundle_accepts_what_enough_validators_accepted() {
    let c = committee(6, 3, 96);
    let good = tx(0).tagged(&c.tag_keys, 96);
    // A wrong tag for every validator: the keys are not the account's.
    let forged = tx(1).tagged(&[[0xee; 32]; 6], 96);
    let txs = [good.clone(), forged];
    let reports = (0..3).map(|i| report(&c, i, &txs, false)).collect();
    let accepted = bundle(&c, &txs, reports).accepted(&c.profile, &c.keys);
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].transcript(), good.transcript());

    // One report short of the threshold accepts nothing.
    let reports = (0..2).map(|i| report(&c, i, &txs, false)).collect();
    assert!(bundle(&c, &txs, reports)
        .accepted(&c.profile, &c.keys)
        .is_empty());
}

#[test]
fn a_forger_needs_the_tags_of_the_threshold() {
    // Two colluding validators know their own keys and guess the rest.
    let c = committee(6, 3, 96);
    let mut keys = [[0xee; 32]; 6];
    keys[..2].copy_from_slice(&c.tag_keys[..2]);
    let txs = [tx(0).tagged(&keys, 96)];
    let reports = (0..6).map(|i| report(&c, i, &txs, false)).collect();
    assert!(bundle(&c, &txs, reports)
        .accepted(&c.profile, &c.keys)
        .is_empty());
    // With a third key the committee members hold, the forgery passes: the
    // residual risk the caps bound.
    keys[2] = c.tag_keys[2];
    let txs = [tx(0).tagged(&keys, 96)];
    let reports = (0..6).map(|i| report(&c, i, &txs, false)).collect();
    assert_eq!(
        bundle(&c, &txs, reports)
            .accepted(&c.profile, &c.keys)
            .len(),
        1
    );
}

#[test]
fn validators_that_falsely_reject_do_not_stop_an_honest_transaction() {
    for (n, accept, bits, liars) in [(6, 3, 96, 1), (25, 9, 43, 4), (25, 9, 196, 8)] {
        let c = committee(n, accept, bits);
        let txs = [tx(0).tagged(&c.tag_keys, bits)];
        let reports = (0..usize::from(n))
            .map(|i| report(&c, i, &txs, i < liars))
            .collect();
        assert_eq!(
            bundle(&c, &txs, reports)
                .accepted(&c.profile, &c.keys)
                .len(),
            1
        );
    }
}

#[test]
fn a_report_counts_once_and_only_for_its_batch() {
    let c = committee(6, 3, 96);
    let txs = [tx(0).tagged(&c.tag_keys, 96)];
    let one = report(&c, 1, &txs, false);
    let repeated = vec![one.clone(), one.clone(), one.clone()];
    assert!(bundle(&c, &txs, repeated)
        .accepted(&c.profile, &c.keys)
        .is_empty());

    // Reports for another batch, proposer, epoch or committee do not verify.
    let other = [tx(5).tagged(&c.tag_keys, 96)];
    let reports: Vec<_> = (0..3).map(|i| report(&c, i, &other, false)).collect();
    assert!(bundle(&c, &txs, reports)
        .accepted(&c.profile, &c.keys)
        .is_empty());
    let reports: Vec<_> = (0..3).map(|i| report(&c, i, &txs, false)).collect();
    let mut moved = bundle(&c, &txs, reports.clone());
    moved.proposer = c.keys[1];
    assert!(moved.accepted(&c.profile, &c.keys).is_empty());
    let mut later = bundle(&c, &txs, reports.clone());
    later.epoch = 3;
    assert!(later.accepted(&c.profile, &c.keys).is_empty());
    let changed = Profile {
        committee_id: [1; 32],
        ..c.profile
    };
    assert!(bundle(&c, &txs, reports)
        .accepted(&changed, &c.keys)
        .is_empty());
}

#[test]
fn an_account_spends_within_its_caps_and_committee() {
    let c = committee(6, 3, 96);
    let mut account = Account {
        committee_id: c.profile.committee_id,
        per_tx_cap: U256::from(210_005),
        epoch_cap: U256::from(420_010),
        ..Default::default()
    };
    let spend = |account: &mut Account, tx: &MacTx, height, epoch| {
        account.spend(&c.profile, tx, height, epoch)
    };
    assert_eq!(spend(&mut account, &tx(0), 100, 2), Ok(()));
    assert_eq!(spend(&mut account, &tx(1), 101, 2), Err(Reject::Expired));
    assert_eq!(spend(&mut account, &tx(1), 100, 3), Err(Reject::Expired));
    let mut big = tx(1);
    big.value = U256::from(6);
    assert_eq!(spend(&mut account, &big, 100, 2), Err(Reject::OverTxCap));
    assert_eq!(spend(&mut account, &tx(1), 100, 2), Ok(()));
    assert_eq!(
        spend(&mut account, &tx(2), 100, 2),
        Err(Reject::OverEpochCap)
    );
    // The budget is per epoch.
    let mut next = tx(2);
    next.epoch = 3;
    assert_eq!(spend(&mut account, &next, 100, 3), Ok(()));
    // A new committee has none of the account's keys.
    let changed = Profile {
        committee_id: [1; 32],
        ..c.profile
    };
    assert_eq!(
        account.spend(&changed, &next, 100, 3),
        Err(Reject::NotSetUp)
    );
}

#[test]
fn a_road_executes_only_what_a_bundle_certifies() {
    let c = committee(6, 3, 96);
    let good = tx(0).tagged(&c.tag_keys, 96);
    let forged = tx(1).tagged(&[[0xee; 32]; 6], 96);
    let txs = [good.clone(), forged];
    let reports = (0..6).map(|i| report(&c, i, &txs, false)).collect();
    let bundle = bundle(&c, &txs, reports).encode();
    let classical = vec![0x02, 0xc0];
    let road = vec![
        classical.clone(),
        // Tagged or not, a MAC transaction outside a bundle is uncertified.
        good.encode(),
        tx(2).encode(),
        bundle,
        vec![0x75, 0xff],
        vec![0x70, 0xc0],
    ];
    let expanded = seth_pq::mac::expand(road, &c.profile, &c.keys);
    assert_eq!(expanded, [classical, tx(0).encode()]);
}
