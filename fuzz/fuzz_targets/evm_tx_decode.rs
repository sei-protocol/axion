#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(tx) = axion_evm_tx::decode(raw) {
        let _ = axion_evm_tx::check_chain_id(&tx, 1329);
    }
});
