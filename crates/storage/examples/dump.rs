//! Dumps raw on-disk records as hex for building golden byte vectors.
//!
//! ```text
//! cargo run -p seth-storage --example dump -- <data-root> account <addr-hex>
//! cargo run -p seth-storage --example dump -- <data-root> receipt <txhash-hex>
//! cargo run -p seth-storage --example dump -- <data-root> block-hash <number>
//! cargo run -p seth-storage --example dump -- <data-root> meta
//! ```
//!
//! `<data-root>` uses the reference node layout (see `seth_storage::layout`).

use std::path::Path;

use seth_storage::blocks::BlockTable;
use seth_storage::engine::litt::LittTable;
use seth_storage::engine::pebble::PebbleDb;
use seth_storage::keys::account_key;
use seth_storage::layout::DataDirs;
use seth_storage::receipts::ReceiptTable;
use seth_storage::state::StateReader;
use seth_storage::KvReader;

fn hex(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn unhex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim_start_matches("0x")).expect("hex")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dirs = DataDirs::from_reference_root(Path::new(&args[1])).unwrap();
    match args[2].as_str() {
        "account" => {
            let snap = dirs.state;
            let addr: [u8; 20] = unhex(&args[3]).try_into().unwrap();
            let key = account_key(&addr);
            let db = PebbleDb::open(&snap.join("account"), true).unwrap();
            let raw = db.get(&key).unwrap();
            println!("snapshot={}", snap.display());
            println!("key={}", hex(&key));
            println!("value={}", raw.as_deref().map(hex).unwrap_or_default());
            let kv = StateReader::open(&snap).unwrap();
            println!("decoded={:?}", kv.account(&addr).unwrap());
        }
        "receipt" => {
            let table = LittTable::open(&dirs.receipts.table).unwrap();
            let key = unhex(&args[3]);
            let raw = table.get(&key).unwrap();
            println!("key={}", hex(&key));
            println!("value={}", raw.as_deref().map(hex).unwrap_or_default());
        }
        "block-hash" => {
            let db = BlockTable::open(&dirs.blocks).unwrap();
            let n: u64 = args[3].parse().unwrap();
            println!(
                "hash={}",
                db.hash_by_number(n)
                    .unwrap()
                    .map(|h| hex(&h))
                    .unwrap_or_default()
            );
        }
        "meta" => {
            let receipts = ReceiptTable::open(&dirs.receipts).unwrap();
            println!(
                "receipt_retention_floor={}",
                receipts.retention_floor().unwrap()
            );
            let db = BlockTable::open(&dirs.blocks).unwrap();
            println!("block_latest={:?}", db.latest_number().unwrap());
            println!(
                "state_height={}",
                StateReader::open(&dirs.state).unwrap().height()
            );
        }
        other => panic!("unknown subcommand {other}"),
    }
}
