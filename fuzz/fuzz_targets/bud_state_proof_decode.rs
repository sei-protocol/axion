#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(sp) = axion_bud::BudStateProof::deserialize(raw) {
        let reencoded = sp.serialize().expect("decoded state proof must serialize");
        assert_eq!(
            reencoded, raw,
            "bud state proof round-trip bytes must match"
        );
        let app_hash = sp.app_hash();
        assert!(sp.verify(&app_hash, sp.app_hash_data().chain_id));
        let _ = sp.value_at(sp.app_hash_data().height);
    }
});
