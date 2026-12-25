//! A separate process because the committee is installed once.
#![cfg(feature = "pq")]

use std::collections::HashMap;

use axion_p2p::ed25519;
use axion_p2p::hot::{self, Cert, Schedule};
use axion_pq::hot::{Key, Scheme};
use axion_pq::root;

#[test]
fn independent_hot_key_signs_votes_and_both_validator_handshakes() {
    let seed = [1; 32];
    let validator = ed25519::public(&seed);
    let root = root::Key::from_seed(&[2; 32]);
    let scheme = Scheme::MlDsa65;
    let independent = || Key::from_seed(scheme, &[3; 32]);
    let primary = || HashMap::from([(scheme, independent())]);
    assert!(hot::install_signer(&seed, primary()).is_err());

    let first = Cert::issue(&root, &seed, scheme, 1);
    let next = Cert::certify(&root, &validator, scheme, 2, independent().public());
    let selected = Cert::newest([&first, &next], &root.public(), &validator, scheme).unwrap();
    let backup = Cert::issue(&root, &seed, Scheme::Shake192f, 1)
        .verify(&root.public(), &validator)
        .unwrap();
    hot::install(
        1,
        Schedule::new(vec![(0, scheme)]).unwrap(),
        [(validator, selected), (validator, backup)],
    )
    .unwrap();

    assert!(hot::install_signer(&seed, HashMap::new()).is_err());
    let mut unused = primary();
    unused.insert(Scheme::MlDsa44, Key::from_seed(Scheme::MlDsa44, &[4; 32]));
    assert!(hot::install_signer(&seed, unused).is_err());

    // A bad backup must not publish the otherwise valid primary.
    let mut bad = primary();
    bad.insert(
        Scheme::Shake192f,
        Key::from_seed(Scheme::Shake192f, &[5; 32]),
    );
    assert!(hot::install_signer(&seed, bad).is_err());
    assert!(hot::check_signer(&seed).is_err());
    let msg = b"vote";
    let sig = hot::sign(0, &seed, msg);
    assert!(!hot::verify(0, &validator, msg, &sig));

    // Only the primary has an override. The backup is still seed-derived.
    hot::install_signer(&seed, primary()).unwrap();
    hot::check_signer(&seed).unwrap();
    let sig = hot::sign(0, &seed, msg);
    assert!(hot::verify(0, &validator, msg, &sig));
    let tag = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V1";
    let sig = hot::sign_tagged(0, &seed, tag, msg);
    assert!(hot::verify_tagged(0, &validator, tag, msg, &sig));
    let ctx = b"SEI_GIGA_VALIDATOR_HANDSHAKE_V2";
    let sig = hot::sign_context(u64::MAX, &seed, ctx, msg);
    assert!(hot::verify_context(u64::MAX, &validator, ctx, msg, &sig));
}
