//! Dumps raw on-disk records as hex for building golden byte vectors.
//!
//! ```text
//! cargo run -p seth-storage --example dump -- <autobahn-root> account <addr-hex>
//! cargo run -p seth-storage --example dump -- <autobahn-root> receipt <txhash-hex>
//! cargo run -p seth-storage --example dump -- <autobahn-root> block-hash <number>
//! ```

use std::path::Path;

use seth_storage::blockdb::BlockDb;
use seth_storage::flatkv::{current_snapshot_dir, FlatKv};
use seth_storage::keys::account_key;
use seth_storage::litt::LittTable;
use seth_storage::pebble::PebbleDb;
use seth_storage::KvReader;

fn hex(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn unhex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim_start_matches("0x")).expect("hex")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = Path::new(&args[1]);
    match args[2].as_str() {
        "account" => {
            let snap = current_snapshot_dir(&root.join("data/state_commit/flatkv")).unwrap();
            let addr: [u8; 20] = unhex(&args[3]).try_into().unwrap();
            let key = account_key(&addr);
            let db = PebbleDb::open(&snap.join("account"), true).unwrap();
            let raw = db.get(&key).unwrap();
            println!("snapshot={}", snap.display());
            println!("key={}", hex(&key));
            println!("value={}", raw.as_deref().map(hex).unwrap_or_default());
            let kv = FlatKv::open(&snap).unwrap();
            println!("decoded={:?}", kv.account(&addr).unwrap());
        }
        "receipt" => {
            let table =
                LittTable::open(&root.join("data/ledger/receipt/littidx/littdb/receipts")).unwrap();
            let key = unhex(&args[3]);
            let raw = table.get(&key).unwrap();
            println!("key={}", hex(&key));
            println!("value={}", raw.as_deref().map(hex).unwrap_or_default());
        }
        "block-hash" => {
            let db = BlockDb::open(&root.join("blockdb")).unwrap();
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
            let receipts = seth_storage::receipt::ReceiptStore::open(
                &root.join("data/ledger/receipt/littidx"),
            )
            .unwrap();
            println!("receipt_earliest={}", receipts.earliest_version().unwrap());
            let db = BlockDb::open(&root.join("blockdb")).unwrap();
            println!("block_latest={:?}", db.latest_number().unwrap());
            let snap = current_snapshot_dir(&root.join("data/state_commit/flatkv")).unwrap();
            println!("state_height={}", FlatKv::open(&snap).unwrap().height());
        }
        other => panic!("unknown subcommand {other}"),
    }
}
