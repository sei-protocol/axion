#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(budlet) = axion_bud::OwnedBudlet::deserialize(raw) {
        let reencoded = budlet.serialize().expect("decoded budlet must serialize");
        assert_eq!(reencoded, raw, "budlet round-trip bytes must match");
        let reparsed =
            axion_bud::OwnedBudlet::deserialize(&reencoded).expect("reencoded budlet must decode");
        assert_eq!(reparsed, budlet, "budlet round-trip value must match");
    }
});
