//! A single-node Axion devnet: a genesis state, a mempool, and blocks produced
//! in SIP-6 canonical order and executed with Block-STM. Blocks are appended
//! to a log in the data directory and replayed on restart.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use alloy_primitives::{keccak256, U256};
use axion_blockstm::BlockStm;
use axion_evm_tx::{check_chain_id, decode, DecodedTx};
use axion_executor::{
    execute_block_with, BlockOutput, ChainSpec, FlatState, ForkSchedule, StateReadError,
};
use axion_ordering::{order, TxMeta};
use axion_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key};
use axion_types::{BlockContext, OrderedBlock};
use serde_json::{json, Value};

/// The most transactions the mempool holds.
pub const MAX_PENDING: usize = 100_000;

pub use axion_rpc::{Block, Chain, Head};

/// Transactions waiting for a block, with their hashes.
#[derive(Default)]
struct Pool {
    txs: Vec<(Vec<u8>, DecodedTx)>,
    hashes: HashSet<[u8; 32]>,
}

pub struct Node {
    chain: ChainSpec,
    gas_limit: u64,
    state: FlatState,
    head: Head,
    pool: Mutex<Pool>,
    log: File,
    engine: BlockStm,
    blocks: Vec<Block>,
    block_index: HashMap<[u8; 32], u64>,
    tx_index: HashMap<[u8; 32], (u64, usize)>,
}

impl Node {
    /// Builds the genesis state and replays the block log in `data`.
    pub fn open(genesis: &Value, data: &Path) -> Result<Self, String> {
        #[cfg(not(feature = "pq"))]
        if !genesis["h_batch"].is_null()
            || !genesis["pq_consensus"].is_null()
            || !genesis["pq_consensus_schedule"].is_null()
        {
            return Err("post-quantum genesis requires --features pq".into());
        }
        let field = |name: &str| {
            genesis[name]
                .as_u64()
                .ok_or_else(|| format!("genesis {name} missing"))
        };
        let fork_time = |name: &str| -> Result<Option<u64>, String> {
            match genesis.get(name) {
                None => Ok(Some(0)),
                Some(Value::Null) => Ok(None),
                Some(v) => match v.as_i64() {
                    Some(t) if t < 0 => Ok(None),
                    Some(t) => Ok(Some(t as u64)),
                    None => v
                        .as_u64()
                        .map(Some)
                        .ok_or_else(|| format!("genesis {name} must be an integer")),
                },
            }
        };
        let forks = ForkSchedule {
            osaka_time: fork_time("osaka_time")?,
            sei_amsterdam_time: fork_time("sei_amsterdam_time")?,
        };
        forks.validate().map_err(str::to_owned)?;
        let chain = ChainSpec {
            chain_id: field("chain_id")?,
            forks,
            h_batch: genesis["h_batch"].as_u64(),
        };
        let gas_limit = field("gas_limit")?;
        let mut writes = Vec::new();
        for account in genesis["alloc"].as_array().ok_or("genesis alloc missing")? {
            writes.extend(alloc_writes(account)?);
        }
        let mut state = FlatState::new();
        state.apply(0, &writes).map_err(|e| e.to_string())?;
        fs::create_dir_all(data).map_err(|e| e.to_string())?;
        let path = data.join("blocks.jsonl");
        let checksum = state.checksum();
        let mut node = Self {
            chain,
            gas_limit,
            state,
            head: Head {
                number: 0,
                hash: keccak256(genesis.to_string()).0,
                timestamp: field("timestamp").unwrap_or(0),
                time_nanos: field("timestamp").unwrap_or(0).wrapping_mul(1_000_000_000),
            },
            pool: Mutex::default(),
            log: OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| e.to_string())?,
            engine: BlockStm::default(),
            blocks: Vec::new(),
            block_index: HashMap::new(),
            tx_index: HashMap::new(),
        };
        node.block_index.insert(node.head.hash, 0);
        node.blocks.push(Block {
            number: 0,
            hash: node.head.hash,
            parent_hash: [0; 32],
            timestamp: node.head.timestamp,
            time_nanos: node.head.time_nanos,
            mix_hash: [0; 32],
            gas_limit,
            gas_used: 0,
            state_root: checksum,
            base_fees: Vec::new(),
            txs: Vec::new(),
            receipts: Vec::new(),
        });
        let genesis_hash = hex::encode(node.head.hash);
        let mut replay = BufReader::new(File::open(&path).map_err(|e| e.to_string())?);
        let (mut line, mut offset, mut first) = (String::new(), 0, true);
        loop {
            line.clear();
            let read = replay.read_line(&mut line).map_err(|e| e.to_string())?;
            if read == 0 {
                break;
            }
            if !line.ends_with('\n') {
                // A crash during an append leaves a torn final record.
                node.log.set_len(offset).map_err(|e| e.to_string())?;
                break;
            }
            offset += read as u64;
            let entry: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            if first {
                if entry["genesis"].as_str() != Some(&genesis_hash) {
                    return Err("block log belongs to a different genesis".to_owned());
                }
                first = false;
                continue;
            }
            let txs = entry["txs"]
                .as_array()
                .ok_or("log entry without txs")?
                .iter()
                .map(|tx| {
                    hex::decode(tx.as_str().ok_or("log entry tx is not a string")?)
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let timestamp = entry["timestamp"]
                .as_u64()
                .ok_or("log entry without timestamp")?;
            node.execute(timestamp, txs)?;
        }
        if first {
            writeln!(node.log, "{}", json!({ "genesis": genesis_hash }))
                .and_then(|()| node.log.sync_data())
                .map_err(|e| e.to_string())?;
        }
        Ok(node)
    }

    pub fn pending(&self) -> usize {
        self.pool().txs.len()
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Executes the longest SIP-6 ordered prefix of the mempool that fits the
    /// block gas limit as the next block, and logs it.
    pub fn produce(&mut self, timestamp: u64) -> Result<BlockOutput, String> {
        let pool = self.pool.get_mut().unwrap_or_else(PoisonError::into_inner);
        let metas = pool
            .txs
            .iter()
            .map(|(_, tx)| TxMeta {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                tip: Some({
                    let cap = tx.fee_cap();
                    tx.tip_cap().map_or(cap, |tip| tip.min(cap))
                }),
            })
            .collect::<Vec<_>>();
        let state = &self.state;
        let mut picked = order(&metas, |i| state.nonce(&metas[i].sender))
            .map_err(|error| error.to_string())?
            .txs;
        let mut gas = 0u64;
        let fits = picked
            .iter()
            .take_while(|&&index| {
                gas = gas.saturating_add(pool.txs[index].1.gas_limit());
                gas <= self.gas_limit
            })
            .count();
        picked.truncate(fits);
        let txs = picked
            .iter()
            .map(|&index| pool.txs[index].0.clone())
            .collect::<Vec<_>>();
        let timestamp = timestamp.max(self.head.timestamp + 1);
        let output = self.execute(timestamp, txs.clone())?;
        let entry = json!({
            "timestamp": timestamp,
            "txs": txs.iter().map(hex::encode).collect::<Vec<_>>(),
        });
        writeln!(self.log, "{entry}")
            .and_then(|()| self.log.sync_data())
            .map_err(|e| e.to_string())?;
        let pool = self.pool.get_mut().unwrap_or_else(PoisonError::into_inner);
        let mut included = vec![false; pool.txs.len()];
        for index in picked {
            included[index] = true;
        }
        let state = &self.state;
        for ((_, tx), remove) in pool.txs.iter().zip(&mut included) {
            if !*remove {
                *remove = tx.nonce() < state.nonce(&tx.sender).map_err(|e| e.to_string())?;
            }
        }
        let mut remove = included.into_iter();
        let hashes = &mut pool.hashes;
        pool.txs.retain(|(_, tx)| {
            let keep = !remove.next().unwrap_or(false);
            if !keep {
                hashes.remove(&tx.hash);
            }
            keep
        });
        Ok(output)
    }

    fn execute(&mut self, timestamp: u64, txs: Vec<Vec<u8>>) -> Result<BlockOutput, String> {
        let number = self.head.number + 1;
        let block = OrderedBlock {
            context: BlockContext {
                number,
                timestamp,
                time_nanos: timestamp.wrapping_mul(1_000_000_000),
                gas_limit: self.gas_limit,
                chain_id: self.chain.chain_id,
                coinbase: [0; 20],
                base_fee: [0; 32],
                prevrandao: keccak256(timestamp.to_be_bytes()).0,
                parent_hash: self.head.hash,
                epoch: None,
                closing_epoch: None,
            },
            txs,
        };
        let output = execute_block_with(&self.engine, &mut self.state, &block, &self.chain)
            .map_err(|e| format!("block {number}: {e:?}"))?;
        let mut header = Vec::new();
        header.extend_from_slice(&self.head.hash);
        header.extend_from_slice(&number.to_be_bytes());
        header.extend_from_slice(&timestamp.to_be_bytes());
        header.extend_from_slice(&output.evm_lattice);
        for receipt in &output.receipts {
            header.extend_from_slice(&receipt.tx_hash);
        }
        let parent_hash = self.head.hash;
        let mix_hash = block.context.prevrandao;
        self.head = Head {
            number,
            hash: keccak256(&header).0,
            timestamp,
            time_nanos: block.context.time_nanos,
        };
        self.block_index.insert(self.head.hash, number);
        // Only the executed transactions are in the block.
        let mut txs = block.txs;
        let txs = output.take_executed(&mut txs);
        for (index, receipt) in output.receipts.iter().enumerate() {
            self.tx_index.insert(receipt.tx_hash, (number, index));
        }
        let receipts = output.receipts.clone();
        self.blocks.push(Block {
            number,
            hash: self.head.hash,
            parent_hash,
            timestamp,
            time_nanos: self.head.time_nanos,
            mix_hash,
            gas_limit: self.gas_limit,
            gas_used: output.gas_used,
            state_root: output.evm_lattice,
            base_fees: Vec::new(),
            txs,
            receipts,
        });
        Ok(output)
    }
}

impl Chain for Node {
    fn head(&self) -> Head {
        self.head
    }

    fn state(&self) -> &FlatState {
        &self.state
    }

    fn chain_id(&self) -> u64 {
        self.chain.chain_id
    }

    fn forks(&self) -> ForkSchedule {
        self.chain.forks
    }

    /// Admits a raw transaction to the mempool and returns its hash.
    fn submit(&self, raw: Vec<u8>) -> Result<[u8; 32], String> {
        let tx = decode(&raw).map_err(|e| e.to_string())?;
        check_chain_id(&tx, self.chain.chain_id).map_err(|e| e.to_string())?;
        if tx.nonce()
            < self
                .state
                .nonce(&tx.sender)
                .map_err(|_| "reading the state database")?
        {
            return Err("nonce too low".to_owned());
        }
        if tx.gas_limit() > self.gas_limit {
            return Err("gas limit above block gas limit".to_owned());
        }
        let balance = self
            .state
            .balance(&tx.sender)
            .map_err(|_| "reading the state database")?;
        let cost = tx.cost().ok_or("transaction cost overflow")?;
        if cost > balance {
            return Err("insufficient balance".to_owned());
        }
        let hash = tx.hash;
        let mut pool = self.pool();
        if pool.hashes.contains(&hash) {
            return Ok(hash);
        }
        if pool.txs.len() >= MAX_PENDING {
            return Err("mempool full".to_owned());
        }
        pool.hashes.insert(hash);
        pool.txs.push((raw, tx));
        Ok(hash)
    }

    /// The nonce after the sender's mempool transactions that follow its state nonce.
    fn pending_nonce(&self, sender: &[u8; 20]) -> Result<u64, StateReadError> {
        let pooled = self
            .pool()
            .txs
            .iter()
            .filter(|(_, tx)| tx.sender == *sender)
            .map(|(_, tx)| tx.nonce())
            .collect::<HashSet<_>>();
        let mut nonce = self.state.nonce(sender)?;
        while pooled.contains(&nonce) {
            nonce += 1;
        }
        Ok(nonce)
    }

    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    fn block(&self, number: u64) -> Option<axion_rpc::BlockRef<'_>> {
        let block = self.blocks.get(usize::try_from(number).ok()?)?;
        Some(axion_rpc::BlockRef::Borrowed(block))
    }

    fn block_by_hash(&self, hash: &[u8; 32]) -> Option<axion_rpc::BlockRef<'_>> {
        self.block(*self.block_index.get(hash)?)
    }

    /// The block holding a transaction and its index in that block.
    fn transaction(&self, hash: &[u8; 32]) -> axion_rpc::Transaction<'_> {
        Ok(self
            .tx_index
            .get(hash)
            .and_then(|&(number, index)| Some((self.block(number)?, index))))
    }

    /// The raw bytes of a pooled transaction.
    fn pending_tx(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        let pool = self.pool();
        if !pool.hashes.contains(hash) {
            return None;
        }
        let (raw, _) = pool.txs.iter().find(|(_, tx)| tx.hash == *hash)?;
        Some(raw.clone())
    }
}

fn alloc_writes(account: &Value) -> Result<Vec<flat::Write>, String> {
    let hex_field = |name: &str| {
        hex::decode(
            account[name]
                .as_str()
                .unwrap_or_default()
                .trim_start_matches("0x"),
        )
        .map_err(|e| format!("{name}: {e}"))
    };
    let address: [u8; 20] = hex_field("address")?
        .try_into()
        .map_err(|_| "address must be 20 bytes".to_owned())?;
    let balance = account["balance"]
        .as_str()
        .map(|text| U256::from_str_radix(text, 10).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let code = hex_field("code")?;
    let mut writes = Vec::new();
    if !balance.is_zero() {
        writes.push(flat::Write {
            key: balance_key(&address).to_vec(),
            value: Some(balance.to_be_bytes::<32>().to_vec()),
        });
    }
    if nonce != 0 {
        writes.push(flat::Write {
            key: nonce_key(&address).to_vec(),
            value: Some(nonce.to_be_bytes().to_vec()),
        });
    }
    if !code.is_empty() {
        writes.push(flat::Write {
            key: code_hash_key(&address).to_vec(),
            value: Some(keccak256(&code).to_vec()),
        });
        writes.push(flat::Write {
            key: code_key(&address).to_vec(),
            value: Some(code),
        });
    }
    Ok(writes)
}
