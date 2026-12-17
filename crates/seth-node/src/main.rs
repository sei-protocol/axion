//! `seth-node --genesis <file> --data <dir> [--block-time <ms>] [--rpc <addr>] [--ws <addr>]`

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use seth_node::Node;
use seth_rpc::{self as rpc, Chain, Rpc};

/// Runs a single-node devnet without Autobahn consensus.
fn main() -> ExitCode {
    let mut genesis = None;
    let mut data = PathBuf::from("seth-data");
    let mut block_time = 500u64;
    let mut rpc_addr = SocketAddr::from(([127, 0, 0, 1], 8545));
    let mut ws_addr = SocketAddr::from(([127, 0, 0, 1], 8546));
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.next()) {
            ("--genesis", Some(path)) => genesis = Some(path),
            ("--data", Some(dir)) => data = dir.into(),
            ("--block-time", Some(ms)) => match ms.parse() {
                Ok(ms) => block_time = ms,
                Err(_) => return usage(),
            },
            ("--rpc", Some(addr)) => match addr.parse() {
                Ok(addr) => rpc_addr = addr,
                Err(_) => return usage(),
            },
            ("--ws", Some(addr)) => match addr.parse() {
                Ok(addr) => ws_addr = addr,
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
    let node = match Node::open(&genesis, &data) {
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
    let rpc = Rpc::new(node);
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let mut servers = Vec::new();
    for (scheme, addr) in [("http", rpc_addr), ("ws", ws_addr)] {
        match runtime.block_on(rpc::serve(rpc.clone(), addr)) {
            Ok((addr, server)) => {
                println!("rpc on {scheme}://{addr}");
                servers.push((scheme, server));
            }
            Err(error) => {
                eprintln!("rpc {addr}: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    loop {
        std::thread::sleep(Duration::from_millis(block_time));
        if let Some((scheme, _)) = servers.iter().find(|(_, s)| s.is_stopped()) {
            eprintln!("the {scheme} rpc server stopped");
            return ExitCode::FAILURE;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let produced = rpc.chain_mut().produce(now);
        if produced.is_ok() {
            rpc.announce();
        }
        match produced {
            Ok(output) => println!(
                "block {} txs {} gas {} state {}",
                rpc.chain().head().number,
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
    eprintln!(
        "usage: seth-node --genesis <file> --data <dir> [--block-time <ms>] [--rpc <addr>] [--ws <addr>]"
    );
    ExitCode::from(2)
}
