#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(proof) = axion_bud::BudProof::deserialize(raw) {
        let reencoded = proof.serialize().expect("decoded proof must serialize");
        assert_eq!(reencoded, raw, "bud proof round-trip bytes must match");
        let hash = proof
            .compute_bud_hash()
            .expect("decoded proof must compute BUD hash");
        assert_eq!(proof.verify(&hash), Ok(true));
    }
});
