//! `seth-node --genesis <file> --data <dir> [--block-time <ms>]`

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use seth_node::Node;

fn main() -> ExitCode {
    let mut genesis = None;
    let mut data = PathBuf::from("seth-data");
    let mut block_time = 500u64;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--genesis", Some(path)) => genesis = Some(path),
            ("--data", Some(dir)) => data = dir.into(),
            ("--block-time", Some(ms)) => match ms.parse() {
                Ok(ms) => block_time = ms,
                Err(_) => return usage(),
            },
            _ => return usage(),
        }
    }
    let Some(genesis) = genesis else {
        return usage();
    };
    let genesis = match std::fs::read(&genesis)
        .map_err(|e| e.to_string())
        .and_then(|raw| serde_json::from_slice(&raw).map_err(|e| e.to_string()))
    {
        Ok(genesis) => genesis,
        Err(error) => {
            eprintln!("{genesis}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut node = match Node::open(&genesis, &data) {
        Ok(node) => node,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "chain {} at block {}, state {}",
        node.chain().chain_id,
        node.head().number,
        hex::encode(node.state().checksum())
    );
    loop {
        std::thread::sleep(Duration::from_millis(block_time));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        match node.produce(now) {
            Ok(output) => println!(
                "block {} txs {} gas {} state {}",
                node.head().number,
                output.receipts.len(),
                output.gas_used,
                hex::encode(output.evm_lattice)
            ),
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: seth-node --genesis <file> --data <dir> [--block-time <ms>]");
    ExitCode::from(2)
}
