//! Committee signatures once hot keys are installed. Installing is
//! process-wide, so these checks have a test binary of their own.

use seth_p2p::hot::{self, Cert};
use seth_p2p::verify::TAG;
use seth_p2p::{ed25519, secret::SecretConnection};
use seth_pq::hot::Scheme;
use seth_pq::root;

#[tokio::test]
async fn an_installed_committee_signs_and_agrees_post_quantum() {
    let seeds = [[1u8; 32], [2; 32]];
    let [a, b] = seeds.map(|seed| ed25519::public(&seed));
    let msg = [9u8; 32];
    let classical = hot::sign(&seeds[0], &msg);
    assert!(hot::verify(&a, &msg, &classical));

    let root = root::Key::from_seed(&[3; 32]);
    let certified = seeds.map(|seed| {
        let cert = Cert::issue(&root, &seed, Scheme::MlDsa87, 0);
        let validator = ed25519::public(&seed);
        (validator, cert.verify(&root.public(), &validator).unwrap())
    });
    // Only `a` is installed.
    hot::install(Scheme::MlDsa87, certified.into_iter().take(1));

    let sig = hot::sign(&seeds[0], &msg);
    assert_eq!(sig.len(), Scheme::MlDsa87.signature_len());
    assert!(hot::verify(&a, &msg, &sig));
    assert!(
        hot::verify(&a, &msg, &sig),
        "a remembered signature verifies"
    );
    assert!(!hot::verify(&a, &[8; 32], &sig));
    assert!(!hot::verify_tagged(&a, b"other", &msg, &sig));
    assert!(!hot::verify(&a, &msg, &sig[1..]));
    assert!(
        !hot::verify(&a, &msg, &classical),
        "ed25519 no longer signs"
    );
    assert!(ed25519::verify(
        &a,
        Some(TAG),
        &msg,
        &classical.try_into().unwrap()
    ));
    let other = hot::sign(&seeds[1], &msg);
    assert!(!hot::verify(&b, &msg, &other), "b has no hot key");
    assert!(!hot::verify(&a, &msg, &other));

    // Connections of this process are now hybrid, and refuse a classical peer.
    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::agree(y, true));
    assert_eq!(x.unwrap().challenge, y.unwrap().challenge);
    let (x, y) = tokio::io::duplex(4096);
    let (x, y) = tokio::join!(SecretConnection::new(x), SecretConnection::agree(y, false));
    assert!(x.is_err() && y.is_err());
}
