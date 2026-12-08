#![no_main]

use std::io::{Cursor, Read};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use seth_state_layout::snapshot::{chunk_name, put_uvarint, Manifest, RowReader, FORMAT};

#[derive(Arbitrary, Debug)]
struct Snapshot {
    rows: Vec<Row>,
}

#[derive(Arbitrary, Debug)]
struct Row {
    key: Vec<u8>,
    value: Vec<u8>,
}

fn archive(input: Snapshot) -> Vec<u8> {
    let mut rows = input.rows;
    rows.truncate(32);
    for row in &mut rows {
        row.key.truncate(64);
        row.value.truncate(256);
    }
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    rows.dedup_by(|a, b| a.key == b.key);
    let row_count = rows.len();

    let mut chunk = Vec::new();
    for row in rows {
        put_uvarint(&mut chunk, row.key.len() as u64);
        chunk.extend_from_slice(&row.key);
        put_uvarint(&mut chunk, row.value.len() as u64);
        chunk.extend_from_slice(&row.value);
    }
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format_version": FORMAT,
        "chain_id": "fuzz",
        "checkpoint_height": 0,
        "created_at": "1970-01-01T00:00:00Z",
        "producer_version": "fuzz",
        "row_count": row_count,
        "state_bytes": chunk.len(),
        "state_hash": ""
    }))
    .unwrap();

    let mut compressed = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    {
        let mut tar = tar::Builder::new(&mut compressed);
        append(&mut tar, b"manifest.json", &manifest);
        append(&mut tar, chunk_name(0).as_bytes(), &chunk);
        tar.finish().unwrap();
    }
    compressed.finish().unwrap()
}

fn append(tar: &mut tar::Builder<&mut zstd::Encoder<'_, Vec<u8>>>, name: &[u8], data: &[u8]) {
    let mut header = tar::Header::new_ustar();
    header.set_size(data.len() as u64);
    header.set_path(std::str::from_utf8(name).unwrap()).unwrap();
    header.set_cksum();
    tar.append(&header, data).unwrap();
}

fuzz_target!(|input: Snapshot| {
    let data = archive(input);
    let decoder = zstd::stream::read::Decoder::new(Cursor::new(data)).unwrap();
    let mut archive = tar::Archive::new(decoder);
    for mut entry in archive.entries().unwrap().flatten() {
        let mut file = Vec::new();
        if entry.read_to_end(&mut file).is_err() {
            continue;
        }
        if entry.path_bytes().as_ref() == b"manifest.json" {
            drop(Manifest::parse(&file));
        } else {
            let (mut chunk, mut rows) = (&file[..], RowReader::default());
            while !chunk.is_empty() && rows.row(&mut chunk).is_ok() {}
        }
    }
});
