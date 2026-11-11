//! A single-node Seth devnet: a genesis state, a mempool, and blocks produced
//! in SIP-6 canonical order and executed with Block-STM. Blocks are appended
//! to a log in the data directory and replayed on restart.

pub mod rpc;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;

use alloy_primitives::{keccak256, Address, B256, U256};
use revm::context::result::ExecutionResult;
use revm::context::TxEnv;
use revm::state::{AccountInfo, Bytecode};
use serde_json::{json, Value};
use seth_blockstm::BlockStm;
use seth_engine::{call, Env, PreState};
use seth_evm_tx::{check_admission, decode, DecodedTx};
use seth_executor::{execute_block_with, BlockOutput, ChainSpec, FlatState, Receipt, SpecId};
use seth_ordering::{order, TxMeta};
use seth_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key};
use seth_types::{BlockContext, OrderedBlock};

/// The most transactions the mempool holds.
pub const MAX_PENDING: usize = 100_000;

/// The head of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub number: u64,
    pub hash: [u8; 32],
    pub timestamp: u64,
}

/// A block the node produced, kept for RPC queries.
#[derive(Debug, Clone)]
pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub state_root: [u8; 32],
    pub txs: Vec<Vec<u8>>,
    pub receipts: Vec<Receipt>,
}

pub struct Node {
    chain: ChainSpec,
    gas_limit: u64,
    state: FlatState,
    head: Head,
    pool: Vec<(Vec<u8>, DecodedTx)>,
    pooled: HashSet<[u8; 32]>,
    log: File,
    engine: BlockStm,
    blocks: Vec<Block>,
    block_index: HashMap<[u8; 32], u64>,
    tx_index: HashMap<[u8; 32], (u64, usize)>,
}

impl Node {
    /// Builds the genesis state and replays the block log in `data`.
    pub fn open(genesis: &Value, data: &Path) -> Result<Self, String> {
        let field = |name: &str| {
            genesis[name]
                .as_u64()
                .ok_or_else(|| format!("genesis {name} missing"))
        };
        let chain = ChainSpec {
            chain_id: field("chain_id")?,
            spec: SpecId::PRAGUE,
            min_gas_price: 0,
            missing_account_balance: U256::ZERO,
        };
        let gas_limit = field("gas_limit")?;
        let mut writes = Vec::new();
        for account in genesis["alloc"].as_array().ok_or("genesis alloc missing")? {
            writes.extend(alloc_writes(account)?);
        }
        let mut state = FlatState::new();
        state.apply(0, &writes)?;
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
            },
            pool: Vec::new(),
            pooled: HashSet::new(),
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
            gas_limit,
            gas_used: 0,
            state_root: checksum,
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

    pub fn head(&self) -> Head {
        self.head
    }

    pub fn state(&self) -> &FlatState {
        &self.state
    }

    pub fn chain(&self) -> &ChainSpec {
        &self.chain
    }

    /// Admits a raw transaction to the mempool and returns its hash.
    pub fn submit(&mut self, raw: Vec<u8>) -> Result<[u8; 32], String> {
        let tx = decode(&raw).map_err(|e| e.to_string())?;
        check_admission(&tx, self.chain.chain_id).map_err(|e| e.to_string())?;
        if tx.nonce() < self.state.nonce(&tx.sender) {
            return Err("nonce too low".to_owned());
        }
        if tx.gas_limit() > self.gas_limit {
            return Err("gas limit above block gas limit".to_owned());
        }
        let hash = tx.hash;
        if self.pooled.contains(&hash) {
            return Ok(hash);
        }
        if self.pool.len() >= MAX_PENDING {
            return Err("mempool full".to_owned());
        }
        self.pooled.insert(hash);
        self.pool.push((raw, tx));
        Ok(hash)
    }

    pub fn pending(&self) -> usize {
        self.pool.len()
    }

    /// The nonce after the sender's mempool transactions that follow its state nonce.
    pub fn pending_nonce(&self, sender: &[u8; 20]) -> u64 {
        let pooled = self
            .pool
            .iter()
            .filter(|(_, tx)| tx.sender == *sender)
            .map(|(_, tx)| tx.nonce())
            .collect::<HashSet<_>>();
        let mut nonce = self.state.nonce(sender);
        while pooled.contains(&nonce) {
            nonce += 1;
        }
        nonce
    }

    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub fn block(&self, number: u64) -> Option<&Block> {
        usize::try_from(number)
            .ok()
            .and_then(|index| self.blocks.get(index))
    }

    pub fn block_by_hash(&self, hash: &[u8; 32]) -> Option<&Block> {
        self.block(*self.block_index.get(hash)?)
    }

    /// The block holding a transaction and its index in that block.
    pub fn transaction(&self, hash: &[u8; 32]) -> Option<(&Block, usize)> {
        let &(number, index) = self.tx_index.get(hash)?;
        Some((self.block(number)?, index))
    }

    /// The raw bytes of a pooled transaction.
    pub fn pending_tx(&self, hash: &[u8; 32]) -> Option<&[u8]> {
        if !self.pooled.contains(hash) {
            return None;
        }
        let (raw, _) = self.pool.iter().find(|(_, tx)| tx.hash == *hash)?;
        Some(raw)
    }

    /// Runs `tx` on the head state as if in the next block, without keeping its effects.
    /// `balances` replace the balances of the given accounts.
    pub fn call(
        &self,
        tx: TxEnv,
        balances: &HashMap<Address, U256>,
    ) -> Result<ExecutionResult, String> {
        let env = Env {
            chain_id: self.chain.chain_id,
            spec: self.chain.spec,
            number: self.head.number + 1,
            timestamp: self.head.timestamp + 1,
            gas_limit: self.gas_limit,
            coinbase: Address::ZERO,
            base_fee: 0,
            prevrandao: keccak256((self.head.timestamp + 1).to_be_bytes()),
            parent_hash: B256::from(self.head.hash),
        };
        let state = Overridden {
            state: &self.state,
            balances,
        };
        call(&env, &state, tx).map_err(|error| error.0)
    }

    /// Executes the longest SIP-6 ordered prefix of the mempool that fits the
    /// block gas limit as the next block, and logs it.
    pub fn produce(&mut self, timestamp: u64) -> Result<BlockOutput, String> {
        let metas = self
            .pool
            .iter()
            .map(|(_, tx)| TxMeta {
                hash: tx.hash,
                sender: tx.sender,
                nonce: tx.nonce(),
                tip: U256::from(
                    tx.max_priority_fee_per_gas()
                        .map_or(tx.max_fee_per_gas(), |tip| tip.min(tx.max_fee_per_gas())),
                ),
            })
            .collect::<Vec<_>>();
        let state = &self.state;
        let mut picked =
            order(&metas, |sender| Some(state.nonce(sender))).map_err(|e| format!("{e:?}"))?;
        let mut gas = 0u64;
        let fits = picked
            .iter()
            .take_while(|&&index| {
                gas = gas.saturating_add(self.pool[index].1.gas_limit());
                gas <= self.gas_limit
            })
            .count();
        picked.truncate(fits);
        let txs = picked
            .iter()
            .map(|&index| self.pool[index].0.clone())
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
        let mut included = vec![false; self.pool.len()];
        for index in picked {
            included[index] = true;
        }
        let state = &self.state;
        let mut included = included.into_iter();
        let pooled = &mut self.pooled;
        self.pool.retain(|(_, tx)| {
            let keep = !included.next().unwrap_or(false) && tx.nonce() >= state.nonce(&tx.sender);
            if !keep {
                pooled.remove(&tx.hash);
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
                gas_limit: self.gas_limit,
                chain_id: self.chain.chain_id,
                coinbase: [0; 20],
                base_fee: [0; 32],
                prevrandao: keccak256(timestamp.to_be_bytes()).0,
                parent_hash: self.head.hash,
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
        self.head = Head {
            number,
            hash: keccak256(&header).0,
            timestamp,
        };
        self.block_index.insert(self.head.hash, number);
        for (index, receipt) in output.receipts.iter().enumerate() {
            self.tx_index.insert(receipt.tx_hash, (number, index));
        }
        self.blocks.push(Block {
            number,
            hash: self.head.hash,
            parent_hash,
            timestamp,
            gas_limit: self.gas_limit,
            gas_used: output.gas_used,
            state_root: output.evm_lattice,
            txs: block.txs,
            receipts: output.receipts.clone(),
        });
        Ok(output)
    }
}

struct Overridden<'a> {
    state: &'a FlatState,
    balances: &'a HashMap<Address, U256>,
}

impl PreState for Overridden<'_> {
    fn account(&self, address: Address) -> Option<AccountInfo> {
        let info = self.state.account(address);
        match self.balances.get(&address) {
            Some(&balance) => Some(AccountInfo {
                balance,
                ..info.unwrap_or_default()
            }),
            None => info,
        }
    }

    fn storage(&self, address: Address, slot: U256) -> U256 {
        PreState::storage(self.state, address, slot)
    }

    fn code_by_hash(&self, hash: B256) -> Bytecode {
        self.state.code_by_hash(hash)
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
