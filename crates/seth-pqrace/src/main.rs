//! Sets up a local Seth network and loads it with classical, SIP-5 or MAC
//! transactions, to compare what each costs.

mod account;
mod d2;
mod net;
mod run;

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: seth-pqrace init|run --dir DIR --n N --base-port PORT --accounts K \
    --mode classical|pq|mac|d2 [--alg ml-dsa|slh-dsa] [--hash blake3|sha3] [init: --accept A --tag-bits BITS --epoch-blocks E --ratchet-epochs K --genesis-time RFC3339] \
    [run: --workload noop|erc20|clob --rate TXS --step-secs S --secs S --pids PID,.. \
    --reanchor-txs N --reanchor-secs T --batch B --junk-rate TXS --junk-accounts K]";

/// The flags after the command, each with its value.
fn flags(args: &[String]) -> Result<HashMap<&str, &str>, String> {
    let mut flags = HashMap::new();
    for pair in args.chunks(2) {
        match pair {
            [flag, value] if flag.starts_with("--") => flags.insert(&flag[2..], value.as_str()),
            _ => return Err(format!("{} takes a value", pair[0])),
        };
    }
    Ok(flags)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match start(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn start(args: &[String]) -> Result<(), String> {
    let (command, rest) = args.split_first().ok_or(USAGE)?;
    let flags = flags(rest)?;
    let text = |name: &str| flags.get(name).copied().ok_or(format!("missing --{name}"));
    let number = |name: &str, default: Option<u64>| match (flags.get(name), default) {
        (Some(value), _) => value
            .parse()
            .map_err(|_| format!("--{name} takes a number")),
        (None, Some(default)) => Ok(default),
        (None, None) => Err(format!("missing --{name}")),
    };
    let dir = PathBuf::from(text("dir")?);
    let n = number("n", None)? as u16;
    let base_port = number("base-port", None)? as u16;
    let accounts = number("accounts", None)?;
    let mode = net::Mode::parse(text("mode")?)?;
    let hash = flags.get("hash").copied().unwrap_or("blake3");
    match command.as_str() {
        "init" => net::init(&net::Init {
            dir: &dir,
            n,
            base_port,
            accounts,
            mode,
            accept: number("accept", Some(0))? as u16,
            tag_bits: number("tag-bits", Some(0))? as u16,
            epoch_blocks: number("epoch-blocks", Some(0))?,
            ratchet_epochs: number("ratchet-epochs", Some(0))?,
            genesis_time: text("genesis-time")?,
            hash,
        }),
        "run" => {
            let pids = text("pids")?.split(',').map(str::parse);
            let load = run::Load {
                n,
                base_port,
                accounts,
                mode,
                slh: match flags.get("alg").copied() {
                    None | Some("ml-dsa") => false,
                    Some("slh-dsa") => true,
                    Some(other) => return Err(format!("unknown algorithm {other}")),
                },
                workload: run::Workload::parse(text("workload")?)?,
                rate: number("rate", None)?,
                step_secs: number("step-secs", Some(20))?,
                secs: number("secs", Some(120))?,
                pids: pids
                    .collect::<Result<_, _>>()
                    .map_err(|_| "--pids takes numbers")?,
                d2: match mode {
                    net::Mode::D2 => Some(d2::Opts {
                        hash: match hash {
                            "blake3" => seth_pq::session::Hash::Blake3,
                            "sha3" => seth_pq::session::Hash::Sha3,
                            other => return Err(format!("unknown hash {other}")),
                        },
                        reanchor_txs: number("reanchor-txs", Some(4096))? as u32,
                        reanchor_secs: number("reanchor-secs", Some(0))?,
                        batch: number("batch", Some(1))? as u32,
                        junk_rate: number("junk-rate", Some(0))?,
                        junk_accounts: number("junk-accounts", Some(200))?,
                    }),
                    _ => None,
                },
            };
            let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let report = runtime.block_on(run::run(load))?;
            println!("{report:#}");
            Ok(())
        }
        _ => Err(format!("unknown command {command}")),
    }
}
