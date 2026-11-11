//! Follows giga-testnet-0 from genesis: syncs every road from a committee
//! validator, executes it in the compatibility mode and checks the app hashes
//! the committee signs in AppQCs.

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Read, Result};
use std::time::{Duration, Instant};
use std::{env, fs, process::ExitCode};

use serde_json::Value;
use seth_blockstm::BlockStm;
use seth_engine::{Engine, Sequential};
use seth_executor::FlatState;
use seth_giga::apphash::Hash;
use seth_giga::block::{execute, Block, Network, Tip};
use seth_p2p::autobahn::AppQc;
use seth_p2p::follow::{Epochs, Follower, Genesis, RoadBlock, EPOCH_LENGTH};
use seth_p2p::giga::{client_config, stream_app_qcs};
use seth_p2p::handshake::handshake;
use seth_p2p::mux::Mux;
use seth_p2p::verify::{verify_app_qc, Committee, Epoch, Member};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{self, error::TryRecvError};

const USAGE: &str = "usage: seth-follow <autobahn.json> [--peer host:port] [--first-road N] \
                     [--gas-limit GAS] [--sequential]";
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const RECONNECT: Duration = Duration::from_secs(1);
/// How long a peer may go without finalising a road before trying another.
const STALL: Duration = Duration::from_secs(60);
/// Roads whose hashes are kept to check AppQCs that arrive after them.
const KEEP: u64 = 4096;
const LOG_INTERVAL: Duration = Duration::from_secs(10);

fn invalid(e: impl ToString) -> Error {
    Error::new(ErrorKind::InvalidData, e.to_string())
}

struct Peer {
    node_key: [u8; 32],
    address: String,
}

/// The hashes Seth computed for one road, to explain a divergence.
struct Computed {
    app: Hash,
    state: Hash,
    bud: Hash,
    receipts: Hash,
}

/// Why following stopped for good, as opposed to a peer failing.
enum Halt {
    Diverged(String),
    Peer(Error),
}

impl From<Error> for Halt {
    fn from(e: Error) -> Self {
        Halt::Peer(e)
    }
}

/// Without EVM governance the validators never change, so every epoch keeps
/// the genesis committee and its lanes.
#[derive(Clone)]
struct Ungoverned(Genesis);

impl Epochs for Ungoverned {
    fn epoch(&self, road: u64) -> Option<Epoch> {
        let Genesis {
            committee,
            first_road,
        } = &self.0;
        let index = road.checked_sub(*first_road)? / EPOCH_LENGTH;
        let first_road = first_road + index * EPOCH_LENGTH;
        Some(Epoch {
            index,
            first_road,
            next_road: first_road.checked_add(EPOCH_LENGTH)?,
            committee: committee.clone(),
        })
    }
}

struct Chain {
    engine: Box<dyn Engine>,
    network: Network,
    epochs: Ungoverned,
    state: FlatState,
    tip: Tip,
    next: u64,
    computed: BTreeMap<u64, Computed>,
    checked: u64,
}

impl Chain {
    fn apply(&mut self, road: RoadBlock) -> std::result::Result<(), Halt> {
        let index = road.road.index();
        let timestamp = road
            .road
            .header
            .timestamp
            .as_ref()
            .and_then(|t| u64::try_from(t.seconds?).ok())
            .ok_or_else(|| invalid(format!("road {index} has no timestamp")))?;
        let txs = road
            .blocks
            .into_iter()
            .flat_map(|b| b.payload.map(|p| p.txs).unwrap_or_default())
            .collect();
        let block = Block {
            height: index,
            timestamp,
            hash: road.road.hash,
            txs,
        };
        let executed = execute(
            &*self.engine,
            &mut self.state,
            &self.network,
            &self.tip,
            block,
        )
        .map_err(|e| Halt::Diverged(format!("road {index} does not execute: {e:?}")))?;
        self.tip = executed.tip;
        self.computed.insert(
            index,
            Computed {
                app: executed.tip.app_hash,
                state: executed.state_hash,
                bud: executed.bud_hash,
                receipts: executed.receipt_hash,
            },
        );
        while self.computed.len() as u64 > KEEP {
            self.computed.pop_first();
        }
        self.next = index + 1;
        Ok(())
    }

    /// Compares an AppQC with the road it certifies, already executed.
    fn check(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        let Some(c) = self.computed.get(&road) else {
            return Ok(());
        };
        if c.app != signed {
            return Err(Halt::Diverged(format!(
                "road {road}: committee signed app hash {}, Seth computed {} \
                 (state {}, BUD {}, receipts {})",
                hex::encode(signed),
                hex::encode(c.app),
                hex::encode(c.state),
                hex::encode(c.bud),
                hex::encode(c.receipts),
            )));
        }
        self.checked = road;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(never) => match never {},
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> std::result::Result<std::convert::Infallible, String> {
    let mut args = env::args().skip(1);
    let config = args.next().ok_or(USAGE)?;
    let (mut peer, mut first_road, mut gas_limit, mut sequential) =
        (None, 1, 30_000_000_000, false);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(USAGE);
        match arg.as_str() {
            "--peer" => peer = Some(value()?),
            "--first-road" => first_road = value()?.parse().map_err(|_| USAGE)?,
            "--gas-limit" => gas_limit = value()?.parse().map_err(|_| USAGE)?,
            "--sequential" => sequential = true,
            _ => return Err(USAGE.into()),
        }
    }
    let (committee, mut peers) = load(&config).map_err(|e| format!("{config}: {e}"))?;
    if let Some(address) = peer {
        peers.retain(|p| p.address == address);
        if peers.is_empty() {
            return Err(format!("{address} is not a validator in {config}"));
        }
    }
    let mut chain = Chain {
        engine: if sequential {
            Box::new(Sequential)
        } else {
            Box::new(BlockStm::default())
        },
        network: Network::giga_testnet_0(gas_limit),
        epochs: Ungoverned(Genesis {
            committee,
            first_road,
        }),
        state: FlatState::new(),
        tip: Tip::default(),
        next: first_road,
        computed: BTreeMap::new(),
        checked: 0,
    };
    let seed = seed().map_err(|e| format!("node key: {e}"))?;
    for peer in peers.iter().cycle() {
        match follow(&mut chain, peer, &seed).await {
            Halt::Diverged(why) => return Err(why),
            Halt::Peer(e) => eprintln!("{}: {e}; trying the next validator", peer.address),
        }
        tokio::time::sleep(RECONNECT).await;
    }
    unreachable!("peers is not empty")
}

/// The genesis committee and its addresses, from the network's autobahn.json.
/// Every genesis validator has weight 1.
fn load(path: &str) -> Result<(Committee, Vec<Peer>)> {
    let config: Value = serde_json::from_slice(&fs::read(path)?).map_err(invalid)?;
    if !config["evm_governance"].is_null() {
        return Err(invalid("EVM governance is not supported"));
    }
    let validators = config["validators"]
        .as_array()
        .ok_or_else(|| invalid("no validators"))?;
    let mut members = Vec::new();
    let mut peers = Vec::new();
    for v in validators {
        members.push(Member {
            key: key(&v["validator_key"], "validator:ed25519:public:")?,
            joined: 0,
            weight: 1,
        });
        peers.push(Peer {
            node_key: key(&v["node_key"], "node:ed25519:public:")?,
            address: v["address"]
                .as_str()
                .ok_or_else(|| invalid("validator without address"))?
                .to_owned(),
        });
    }
    Ok((Committee::new(members).map_err(invalid)?, peers))
}

fn key(v: &Value, prefix: &str) -> Result<[u8; 32]> {
    let hex = v
        .as_str()
        .and_then(|s| s.strip_prefix(prefix))
        .ok_or_else(|| invalid(format!("want a {prefix}<hex> key, got {v}")))?;
    let mut key = [0; 32];
    hex::decode_to_slice(hex, &mut key).map_err(invalid)?;
    Ok(key)
}

/// A fresh node key: a follower needs no identity across restarts.
fn seed() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}

async fn connect(peer: &Peer, seed: &[u8; 32]) -> Result<Mux> {
    let io = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(&peer.address))
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "dial timed out"))??;
    let (conn, remote) = handshake(io, seed, None).await?;
    if remote.node_key != peer.node_key {
        return Err(invalid("peer has a different node key"));
    }
    let mux = Mux::new(client_config());
    let run = mux.clone();
    tokio::spawn(async move { run.run(conn.reader, conn.writer).await });
    Ok(mux)
}

/// Follows one peer until it fails or the chain diverges.
async fn follow(chain: &mut Chain, peer: &Peer, seed: &[u8; 32]) -> Halt {
    let mux = match connect(peer, seed).await {
        Ok(mux) => mux,
        Err(e) => return e.into(),
    };
    let (tx, mut rx) = mpsc::channel::<Result<(u64, Hash)>>(1);
    let epochs = chain.epochs.clone();
    let from = chain.next;
    let app_qcs = tokio::spawn({
        let mux = mux.clone();
        async move {
            let item = async {
                let qcs = stream_app_qcs(&mux, from).await?;
                loop {
                    let qc = qcs.recv_msg::<AppQc>().await?;
                    let road = qc.vote.as_ref().and_then(|v| v.road_index);
                    let road = road.ok_or_else(|| invalid("AppQC without road index"))?;
                    let epoch = epochs
                        .epoch(road)
                        .ok_or_else(|| invalid(format!("no committee for road {road}")))?;
                    let vote = verify_app_qc(&qc, &epoch).map_err(invalid)?;
                    let hash = vote.app_hash.unwrap_or_default().try_into();
                    let hash: Hash = hash.map_err(|_| invalid("app hash is not 32 bytes"))?;
                    if tx.send(Ok((road, hash))).await.is_err() {
                        return Ok::<_, Error>(());
                    }
                }
            };
            if let Err(e) = item.await {
                let _ = tx.send(Err(e)).await;
            }
        }
    });
    let halt: std::result::Result<std::convert::Infallible, Halt> = async {
        let mut follower = Follower::new(mux, chain.epochs.clone(), chain.next).await?;
        let mut pending = None;
        let (mut logged, mut logged_road) = (Instant::now(), chain.next);
        loop {
            let road = tokio::time::timeout(STALL, follower.next())
                .await
                .map_err(|_| Error::new(ErrorKind::TimedOut, "no road for a minute"))??;
            chain.apply(road)?;
            loop {
                let (road, hash) = match pending {
                    Some(qc) => qc,
                    None => match rx.try_recv() {
                        Ok(qc) => qc?,
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => {
                            return Err(invalid("AppQC stream ended").into())
                        }
                    },
                };
                if road >= chain.next {
                    pending = Some((road, hash));
                    break;
                }
                pending = None;
                chain.check(road, hash)?;
            }
            if chain.next - chain.checked > KEEP {
                return Err(invalid(format!("no AppQC since road {}", chain.checked)).into());
            }
            if logged.elapsed() >= LOG_INTERVAL {
                let rate = (chain.next - logged_road) as f64 / logged.elapsed().as_secs_f64();
                println!(
                    "road {}: app hash matches the committee up to road {} ({rate:.0} roads/s)",
                    chain.next - 1,
                    chain.checked
                );
                (logged, logged_road) = (Instant::now(), chain.next);
            }
        }
    }
    .await;
    app_qcs.abort();
    match halt {
        Ok(never) => match never {},
        Err(h) => h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_epoch_keeps_the_genesis_committee() {
        let member = Member {
            key: [1; 32],
            joined: 0,
            weight: 1,
        };
        let epochs = Ungoverned(Genesis {
            committee: Committee::new(vec![member]).unwrap(),
            first_road: 5,
        });
        assert!(epochs.epoch(4).is_none());
        let e = epochs.epoch(5 + 3 * EPOCH_LENGTH + 7).unwrap();
        assert_eq!(
            (e.index, e.first_road, e.next_road),
            (3, 5 + 3 * EPOCH_LENGTH, 5 + 4 * EPOCH_LENGTH)
        );
        assert_eq!(e.committee.members()[0].key, [1; 32]);
        assert!(epochs.epoch(u64::MAX).is_none());
    }

    #[test]
    fn keys_need_their_prefix() {
        let k = Value::from(format!("node:ed25519:public:{}", "ab".repeat(32)));
        assert_eq!(key(&k, "node:ed25519:public:").unwrap(), [0xab; 32]);
        assert!(key(&k, "validator:ed25519:public:").is_err());
        assert!(key(
            &Value::from("node:ed25519:public:ab"),
            "node:ed25519:public:"
        )
        .is_err());
    }
}
