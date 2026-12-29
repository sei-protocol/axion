//! Byte-exact parity test comparing `axion-bud` against `sei-chain`'s
//! `giga/apphash/bud` output produced by `parity/sei-chain/budparity`.

use axion_bud::{bud_hash, AppHashData, BudProof, BudStateProof, BudTree, OwnedBudlet};
use serde::Deserialize;

#[derive(Deserialize)]
struct BudletCase {
    key: String,
    value: String,
    previous: String,
    not_modified_since: u64,
}

#[derive(Deserialize)]
struct AppHashDataCase {
    chain_id: u64,
    height: u64,
    block_hash: String,
    state_hash: String,
    bud_hash: String,
    receipt_hash: String,
    previous: String,
}

#[derive(Deserialize)]
struct ProofCase {
    key: String,
    bud_proof: String,
    bud_state_proof: String,
}

#[derive(Deserialize)]
struct BlockCase {
    budlets: Vec<BudletCase>,
    bud_hash: String,
    app_hash: String,
    app_hash_data: AppHashDataCase,
    #[serde(default)]
    proofs: Vec<ProofCase>,
}

#[derive(Deserialize)]
struct InvalidCase {
    kind: String,
    bytes: String,
}

#[derive(Deserialize)]
struct ParityOutput {
    blocks: Vec<BlockCase>,
    invalid: Vec<InvalidCase>,
}

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

#[test]
#[ignore = "requires BUD_PARITY from parity/run.sh"]
fn bud_matches_sei_chain() {
    let path = std::env::var("BUD_PARITY").expect("BUD_PARITY env var must be set");
    let raw = std::fs::read_to_string(&path).expect("read BUD_PARITY file");
    let data: ParityOutput = serde_json::from_str(&raw).expect("parse BUD_PARITY json");
    assert!(!data.blocks.is_empty(), "expected non-empty parity blocks");

    let mut total_proofs = 0usize;
    for (i, block) in data.blocks.iter().enumerate() {
        let owned: Vec<OwnedBudlet> = block
            .budlets
            .iter()
            .map(|b| OwnedBudlet {
                key: hex::decode(&b.key).expect("key hex"),
                value: hex::decode(&b.value).expect("value hex"),
                previous: hex::decode(&b.previous).expect("previous hex"),
                not_modified_since: b.not_modified_since,
            })
            .collect();
        let refs: Vec<_> = owned.iter().map(OwnedBudlet::as_budlet).collect();
        let want_bud_hash = hex32(&block.bud_hash);

        let got_hash = bud_hash(&refs).expect("bud_hash");
        assert_eq!(got_hash, want_bud_hash, "block {i} bud_hash mismatch");

        let tree = BudTree::from_owned(&owned).expect("BudTree::from_owned");
        assert_eq!(
            tree.bud_hash(),
            want_bud_hash,
            "block {i} BudTree::bud_hash mismatch"
        );

        let ah = AppHashData {
            chain_id: block.app_hash_data.chain_id,
            height: block.app_hash_data.height,
            block_hash: hex32(&block.app_hash_data.block_hash),
            state_hash: hex32(&block.app_hash_data.state_hash),
            bud_hash: hex32(&block.app_hash_data.bud_hash),
            receipt_hash: hex32(&block.app_hash_data.receipt_hash),
            previous: hex32(&block.app_hash_data.previous),
        };

        let want_app_hash = hex32(&block.app_hash);
        assert_eq!(ah.hash(), want_app_hash, "block {i} app_hash mismatch");

        for pc in &block.proofs {
            total_proofs += 1;
            let key = hex::decode(&pc.key).expect("proof key hex");
            let want_proof = hex::decode(&pc.bud_proof).expect("bud_proof hex");
            let want_state_proof = hex::decode(&pc.bud_state_proof).expect("bud_state_proof hex");

            let proof = tree
                .prove_owned(&owned, &key)
                .expect("prove_owned")
                .expect("key present");
            let got_proof = proof.serialize().expect("serialize bud proof");
            assert_eq!(
                got_proof, want_proof,
                "block {i} bud proof bytes mismatch for key {}",
                pc.key
            );

            let dec_proof = BudProof::deserialize(&got_proof).expect("deserialize bud proof");
            assert_eq!(dec_proof, proof, "block {i} bud proof round-trip");
            assert_eq!(dec_proof.verify(&want_bud_hash), Ok(true));
            let mut wrong_bud_hash = want_bud_hash;
            wrong_bud_hash[0] ^= 1;
            assert_eq!(dec_proof.verify(&wrong_bud_hash), Ok(false));

            let sp = BudStateProof::new(ah, proof).expect("BudStateProof::new");
            let got_sp = sp.serialize().expect("serialize bud state proof");
            assert_eq!(
                got_sp, want_state_proof,
                "block {i} bud state proof bytes mismatch for key {}",
                pc.key
            );

            let dec_sp = BudStateProof::deserialize(&got_sp).expect("deserialize bud state proof");
            assert_eq!(dec_sp, sp, "block {i} bud state proof round-trip");
            assert!(dec_sp.verify(&want_app_hash, ah.chain_id));
            let mut wrong_app_hash = want_app_hash;
            wrong_app_hash[0] ^= 1;
            assert!(!dec_sp.verify(&wrong_app_hash, ah.chain_id));
            assert!(!dec_sp.verify(&want_app_hash, ah.chain_id ^ 1));
        }
    }

    assert!(total_proofs > 0, "expected at least one proof case");
    assert!(!data.invalid.is_empty(), "expected invalid cases");

    for (i, inv) in data.invalid.iter().enumerate() {
        let raw = hex::decode(&inv.bytes).expect("invalid bytes hex");
        match inv.kind.as_str() {
            "bud_proof" => assert!(
                BudProof::deserialize(&raw).is_err(),
                "invalid case {i}: accepted malformed bud_proof"
            ),
            "bud_state_proof" => assert!(
                BudStateProof::deserialize(&raw).is_err(),
                "invalid case {i}: accepted malformed bud_state_proof"
            ),
            other => panic!("unknown invalid kind {other}"),
        }
    }
}
