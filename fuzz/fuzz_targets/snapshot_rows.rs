#![no_main]

use libfuzzer_sys::fuzz_target;
use axion_state_layout::snapshot::{Manifest, RowReader};

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    if which % 2 == 0 {
        drop(Manifest::parse(data));
        return;
    }
    let (mut chunk, mut rows) = (data, RowReader::default());
    while !chunk.is_empty() && rows.row(&mut chunk).is_ok() {}
});
