#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(tx) = seth_evm_tx::decode(raw) {
        let _ = seth_evm_tx::check_admission(&tx, 1329);
    }
});
