//! Tag keys that ratchet each epoch and mix in a key exchange every few.

use alloy_primitives::{Address, B256};
use seth_pq::mac::{
    self, encapsulate, tag, transcript, Column, KemKey, MacSetupTx, Profile, Ratchet,
};

const K: u64 = 4;

#[test]
fn a_leaked_key_serves_until_the_next_key_exchange_and_never_after() {
    let mut honest = Ratchet::mix(None, &[1; 32], 10, K);
    let before = honest.key(10, K).unwrap();
    let at_leak = honest.key(11, K).unwrap();
    // The state of epoch 11 leaks. It says nothing of epoch 10.
    let mut leaked = honest;
    assert_ne!(at_leak, before);
    assert_eq!(leaked.key(10, K), None);
    // It gives the keys of the epochs left before the exchange.
    assert_eq!(leaked.key(13, K), honest.key(13, K));
    assert_eq!(honest.due(K), 14);
    assert_eq!(honest.key(14, K), None);
    // The exchange's secret is not the thief's, whose ratchet, stepped on
    // regardless, then gives another key.
    let mut honest = Ratchet::mix(Some(&honest), &[2; 32], 14, K);
    assert_eq!(leaked.key(14, K), None);
    let (new, stale) = (
        honest.key(14, K).unwrap(),
        leaked.key(14, u64::MAX).unwrap(),
    );
    assert_ne!(new, stale);
    // With the secret, though, the thief keeps up: an exchange heals a
    // leak of tag keys, not one of the secrets exchanged.
    assert_ne!(
        Some(new),
        Ratchet::mix(Some(&leaked), &[0; 32], 14, K).key(14, K)
    );
    assert_eq!(
        Some(new),
        Ratchet::mix(Some(&leaked), &[2; 32], 14, K).key(14, K)
    );
    // Nor is the secret enough without the ratchet it was mixed into.
    assert_ne!(Some(new), Ratchet::mix(None, &[2; 32], 14, K).key(14, K));
}

#[test]
fn a_key_that_does_not_ratchet_is_the_secret_exchanged() {
    let mut fixed = Ratchet::mix(None, &[1; 32], 3, 0);
    assert_eq!(fixed.key(0, 0), Some([1; 32]));
    assert_eq!(fixed.key(1_000, 0), Some([1; 32]));
    assert_eq!(fixed.due(0), u64::MAX);
}

/// A validator's report on one transaction tagged under `key` in `epoch`:
/// whether it found the tag right.
fn accepts(profile: &Profile, account: Address, key: Option<[u8; 32]>, epoch: u64) -> bool {
    let inner = B256::repeat_byte(epoch as u8);
    let claimed = tag(
        &key.unwrap_or_default(),
        &transcript(&account, &inner),
        profile.tag_bits,
    );
    let column = Column {
        epoch,
        entries: vec![(account, inner, claimed)],
    };
    let report = column.report(&[7; 32], 0, profile, &[0; 32], |_, _| false);
    report.rejected.is_empty()
}

#[test]
fn a_validator_refuses_a_leaked_key_after_the_next_key_exchange() {
    let kem = KemKey::from_validator_seed(&[7; 32]);
    let public = kem.public();
    mac::hold_keys(kem, 0, K);
    let profile = Profile {
        committee_id: [5; 32],
        n: 1,
        accept: 1,
        tag_bits: 96,
    };
    let account = Address::repeat_byte(3);
    let setup = |m: u8| {
        let (ciphertext, shared) = encapsulate(&public, &[m; 32]).unwrap();
        let setup = MacSetupTx {
            address: account,
            committee_id: profile.committee_id.into(),
            ciphertexts: vec![ciphertext.into()],
            ..Default::default()
        };
        (setup, shared)
    };
    let (first, shared) = setup(1);
    mac::learn(&first, 10);
    let mut mine = Ratchet::mix(None, &shared, 10, K);
    assert!(accepts(&profile, account, mine.key(11, K), 11));
    let mut leaked = mine;
    // An epoch left is refused, and so is one the exchange was due by.
    assert!(!accepts(&profile, account, Some([0; 32]), 10));
    assert!(accepts(&profile, account, leaked.key(13, K), 13));
    assert!(!accepts(&profile, account, leaked.key(14, u64::MAX), 14));
    let (second, shared) = setup(2);
    mac::learn(&second, 14);
    let mut mine = Ratchet::mix(Some(&mine), &shared, 14, K);
    assert!(accepts(&profile, account, mine.key(15, K), 15));
    assert!(!accepts(&profile, account, leaked.key(15, u64::MAX), 15));
    // Another committee's exchange starts from nothing.
    let other = MacSetupTx {
        committee_id: [6; 32].into(),
        ..second
    };
    mac::learn(&other, 15);
    let other = Profile {
        committee_id: [6; 32],
        ..profile
    };
    assert!(!accepts(&other, account, mine.key(15, K), 15));
    let fresh = Ratchet::mix(None, &shared, 15, K).key(15, K);
    assert!(accepts(&other, account, fresh, 15));
}
