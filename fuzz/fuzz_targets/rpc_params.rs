#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Value::Array(params) = value else {
        return;
    };
    for param in params {
        match param {
            Value::Object(object) => {
                let _ = object.get("from");
                let _ = object.get("to");
                let _ = object.get("blockHash");
                let _ = object.get("blockNumber");
                let _ = object.get("topics");
                let _ = object.get("address");
            }
            Value::String(tag) => {
                let _ = tag.as_str();
            }
            _ => {}
        }
    }
});
