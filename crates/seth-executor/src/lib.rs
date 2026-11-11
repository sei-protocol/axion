//! Executes one ordered road block of raw Ethereum transactions against the
//! FlatKV state and produces the receipts and the state hash (chapter 03,
//! TARGET [Giga]).

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::ops::Bound::{Included, Unbounded};

use alloy_primitives::{keccak256, Address, Bloom, Bytes, TxKind, B256, U256};
use rayon::prelude::*;
use revm::{
    context::{result::EVMError, BlockEnv, CfgEnv, Context, JournalTr, TxEnv},
    context_interface::block::BlobExcessGasAndPrice,
    database::{AccountState, CacheDB},
    primitives::{StorageKey, StorageValue},
    state::{AccountInfo, Bytecode},
    Database, DatabaseRef, ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext,
};
use seth_evm_tx::{check_chain_id, decode, DecodedTx, TxError};
use seth_lthash::LtHash;
use seth_state_layout::{balance_key, code_hash_key, code_key, flat, nonce_key, storage_key};
use seth_types::OrderedBlock;

pub use revm::primitives::hardfork::SpecId;

// Below these sizes, sender recovery and lattice hashing stay on the
// calling thread, where they cost less than waking the thread pool.
const PARALLEL_TXS: usize = 2;
const PARALLEL_WRITES: usize = 32;

/// Executor configuration for the Giga EVM-only state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSpec {
    pub chain_id: u64,
    pub spec: SpecId,
    /// Minimum effective gas price in wei; a transaction below it invalidates the block.
    pub min_gas_price: u128,
}

/// FlatKV state and its incremental lattice commitment.
#[derive(Debug, Clone, Default)]
pub struct FlatState {
    entries: flat::Entries,
    lattice: LtHash,
    code_by_hash: BTreeMap<[u8; 32], Vec<u8>>,
}

impl FlatState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: flat::Entries) -> Self {
        let mut lattice = LtHash::new();
        for (key, (_, value)) in &entries {
            lattice.update(key, None, Some(value));
        }
        let code_by_hash = code_index(&entries);
        Self {
            entries,
            lattice,
            code_by_hash,
        }
    }

    pub fn entries(&self) -> &flat::Entries {
        &self.entries
    }

    pub fn checksum(&self) -> [u8; 32] {
        self.lattice.checksum()
    }

    pub fn balance(&self, addr: &[u8; 20]) -> U256 {
        self.account_row(addr)
            .map(|row| U256::from_be_slice(&row.balance))
            .unwrap_or(U256::ZERO)
    }

    pub fn nonce(&self, addr: &[u8; 20]) -> u64 {
        self.account_row(addr)
            .map(|row| u64::from_be_bytes(row.nonce))
            .unwrap_or(0)
    }

    pub fn code(&self, addr: &[u8; 20]) -> Vec<u8> {
        self.entries
            .get(&flat::physical_key("evm", &code_key(addr)).1)
            .and_then(|(_, value)| value.get(9..).map(ToOwned::to_owned))
            .unwrap_or_default()
    }

    pub fn code_hash(&self, addr: &[u8; 20]) -> Option<[u8; 32]> {
        self.account_row(addr)
            .map(|row| row.code_hash)
            .filter(|hash| *hash != [0; 32])
    }

    pub fn storage(&self, addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 32] {
        self.entries
            .get(&flat::physical_key("evm", &storage_key(addr, slot)).1)
            .and_then(|(_, value)| value.get(9..))
            .and_then(|value| value.try_into().ok())
            .unwrap_or([0; 32])
    }

    /// Applies one block of writes. On error the state is unchanged.
    pub fn apply(&mut self, height: u64, writes: &[flat::Write]) -> Result<(), String> {
        let before = writes
            .iter()
            .map(|write| flat::physical_key("evm", &write.key).1)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|key| {
                let old = self.entries.get(&key).cloned();
                (key, old)
            })
            .collect::<Vec<_>>();
        if let Err(err) = flat::apply_block(&mut self.entries, "evm", height, writes) {
            for (key, old) in before {
                match old {
                    Some(entry) => self.entries.insert(key, entry),
                    None => self.entries.remove(&key),
                };
            }
            return Err(err);
        }
        let entries = &self.entries;
        let add_delta =
            |mut delta: LtHash, (key, old): &(Vec<u8>, Option<(flat::Database, Vec<u8>)>)| {
                let old = old.as_ref().map(|(_, value)| value.as_slice());
                let new = entries.get(key).map(|(_, value)| value.as_slice());
                if old != new {
                    delta.update(key, old, new);
                }
                delta
            };
        let delta = if before.len() < PARALLEL_WRITES {
            before.iter().fold(LtHash::new(), add_delta)
        } else {
            before
                .par_iter()
                .fold(LtHash::new, add_delta)
                .reduce(LtHash::new, |mut left, right| {
                    left.merge(&right);
                    left
                })
        };
        self.lattice.merge(&delta);
        let code_replaced = before.iter().any(|(key, old)| {
            key.starts_with(b"evm/\x07")
                && matches!(
                    old,
                    Some((_, value)) if self.entries.get(key).map(|(_, new)| new) != Some(value)
                )
        });
        if code_replaced {
            self.code_by_hash = code_index(&self.entries);
        } else {
            for (key, _) in &before {
                if let Some((hash, code)) = self
                    .entries
                    .get(key)
                    .and_then(|(_, value)| code_entry(key, value))
                {
                    self.code_by_hash.entry(hash).or_insert(code);
                }
            }
        }
        Ok(())
    }

    pub fn with_account(
        height: u64,
        addr: [u8; 20],
        balance: U256,
        nonce: u64,
        code: Vec<u8>,
        storage: impl IntoIterator<Item = ([u8; 32], [u8; 32])>,
    ) -> Result<Self, String> {
        let mut state = Self::new();
        let mut balance_bytes = [0u8; 32];
        balance.to_be_bytes::<32>().clone_into(&mut balance_bytes);
        let mut writes = vec![
            flat::Write {
                key: balance_key(&addr).to_vec(),
                value: if balance.is_zero() {
                    None
                } else {
                    Some(balance_bytes.to_vec())
                },
            },
            flat::Write {
                key: nonce_key(&addr).to_vec(),
                value: if nonce == 0 {
                    None
                } else {
                    Some(nonce.to_be_bytes().to_vec())
                },
            },
            flat::Write {
                key: code_key(&addr).to_vec(),
                value: if code.is_empty() {
                    None
                } else {
                    Some(code.clone())
                },
            },
            flat::Write {
                key: code_hash_key(&addr).to_vec(),
                value: if code.is_empty() {
                    None
                } else {
                    Some(keccak256(&code).to_vec())
                },
            },
        ];
        writes.extend(storage.into_iter().map(|(slot, value)| flat::Write {
            key: storage_key(&addr, &slot).to_vec(),
            value: if value == [0; 32] {
                None
            } else {
                Some(value.to_vec())
            },
        }));
        state.apply(height, &writes)?;
        Ok(state)
    }

    fn account_row(&self, addr: &[u8; 20]) -> Option<flat::AccountRow> {
        let key = flat::physical_key("evm", &nonce_key(addr)).1;
        self.entries
            .get(&key)
            .and_then(|(_, value)| flat::AccountRow::parse(value))
    }
}

#[derive(Debug, Clone)]
struct BlockDb<'a> {
    state: &'a FlatState,
    number: u64,
    parent_hash: B256,
}

impl DatabaseRef for BlockDb<'_> {
    type Error = Infallible;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let addr = address.into_array();
        let row = self.state.account_row(&addr);
        let code = self.state.code(&addr);
        if row.is_none() && code.is_empty() {
            return Ok(None);
        }
        let row = row.unwrap_or_default();
        let code_hash = B256::from(row.code_hash);
        let code = if code.is_empty() {
            None
        } else {
            Some(Bytecode::new_raw(Bytes::from(code)))
        };
        Ok(Some(AccountInfo {
            balance: U256::from_be_slice(&row.balance),
            nonce: u64::from_be_bytes(row.nonce),
            code_hash: if code_hash.is_zero() {
                revm::primitives::KECCAK_EMPTY
            } else {
                code_hash
            },
            code,
            account_id: None,
        }))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        let code_hash: [u8; 32] = code_hash.into();
        Ok(self
            .state
            .code_by_hash
            .get(&code_hash)
            .cloned()
            .map(|code| Bytecode::new_raw(Bytes::from(code)))
            .unwrap_or_default())
    }

    fn storage_ref(
        &self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        Ok(U256::from_be_slice(
            &self
                .state
                .storage(&address.into_array(), &index.to_be_bytes()),
        ))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        Ok(if number + 1 == self.number {
            self.parent_hash
        } else {
            B256::ZERO
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub tx_type: u8,
    pub status: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub effective_gas_price: u128,
    pub logs: Vec<Log>,
    pub bloom: [u8; 256],
    pub tx_hash: [u8; 32],
    pub tx_index: u64,
    pub sender: [u8; 20],
    pub contract_address: Option<[u8; 20]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutput {
    pub receipts: Vec<Receipt>,
    pub gas_used: u64,
    pub writes: Vec<flat::Write>,
    pub evm_lattice: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidTx {
    Decode(String),
    WrongChainId { have: u64, want: u64 },
    GasPriceBelowMinimum { effective: u128, minimum: u128 },
    Ethereum(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    ZeroGasLimit,
    InvalidTx {
        index: usize,
        tx_hash: Option<[u8; 32]>,
        reason: InvalidTx,
    },
    Internal(String),
}

pub fn execute_block(
    state: &mut FlatState,
    block: &OrderedBlock,
    chain: &ChainSpec,
) -> Result<BlockOutput, BlockError> {
    if block.context.gas_limit == 0 {
        return Err(BlockError::ZeroGasLimit);
    }
    let decode_one = |(index, raw): (usize, &Vec<u8>)| {
        decode(raw)
            .map_err(|error| BlockError::InvalidTx {
                index,
                tx_hash: None,
                reason: InvalidTx::Decode(error.to_string()),
            })
            .and_then(|tx| validate_decoded(index, tx, chain))
    };
    let decoded = if block.txs.len() < PARALLEL_TXS {
        block
            .txs
            .iter()
            .enumerate()
            .map(decode_one)
            .collect::<Vec<_>>()
    } else {
        block.txs.par_iter().enumerate().map(decode_one).collect()
    }
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;

    let cache = CacheDB::new(BlockDb {
        state,
        number: block.context.number,
        parent_hash: B256::from(block.context.parent_hash),
    });
    let mut cfg = CfgEnv::new_with_spec(chain.spec);
    cfg.chain_id = chain.chain_id;
    cfg.tx_chain_id_check = false;
    let block_env = BlockEnv {
        number: U256::from(block.context.number),
        timestamp: U256::from(block.context.timestamp),
        gas_limit: block.context.gas_limit,
        beneficiary: Address::from(block.context.coinbase),
        basefee: u64::try_from(U256::from_be_slice(&block.context.base_fee))
            .map_err(|_| BlockError::Internal("base fee exceeds u64".to_owned()))?,
        difficulty: U256::ZERO,
        prevrandao: Some(B256::from(block.context.prevrandao)),
        blob_excess_gas_and_price: Some(BlobExcessGasAndPrice {
            excess_blob_gas: 0,
            blob_gasprice: 0,
        }),
        slot_num: 0,
    };
    let mut evm = Context::mainnet()
        .with_db(cache)
        .with_cfg(cfg)
        .with_block(block_env)
        .build_mainnet();
    let base_fee = U256::from_be_slice(&block.context.base_fee);
    let mut remaining = block.context.gas_limit;
    let mut cumulative = 0u64;
    let mut receipts = Vec::with_capacity(decoded.len());

    for (index, tx) in decoded.iter().enumerate() {
        let effective = effective_gas_price(tx, base_fee);
        if effective < chain.min_gas_price {
            return Err(invalid(
                index,
                tx,
                InvalidTx::GasPriceBelowMinimum {
                    effective,
                    minimum: chain.min_gas_price,
                },
            ));
        }
        if tx.gas_limit() > remaining {
            receipts.push(rejected(tx, index as u64, cumulative, effective));
            continue;
        }
        let outcome = match evm.transact(tx_env(tx)) {
            Ok(outcome) => outcome,
            Err(EVMError::Transaction(_)) => {
                receipts.push(rejected(tx, index as u64, cumulative, effective));
                continue;
            }
            Err(other) => return Err(BlockError::Internal(format!("{other:?}"))),
        };
        let gas_used = outcome.result.tx_gas_used();
        remaining = remaining.saturating_sub(gas_used);
        cumulative = cumulative.saturating_add(gas_used);
        evm.commit(outcome.state);
        let base_fee_reward = base_fee
            .checked_mul(U256::from(gas_used))
            .ok_or_else(|| BlockError::Internal("coinbase fee overflow".to_owned()))?;
        if !base_fee_reward.is_zero() {
            let db = evm.ctx.journaled_state.db_mut();
            let address = Address::from(block.context.coinbase);
            let mut info = db
                .basic(address)
                .map_err(|error| BlockError::Internal(format!("{error:?}")))?
                .unwrap_or_default();
            info.balance += base_fee_reward;
            db.insert_account_info(address, info);
        }
        receipts.push(receipt(
            tx,
            index as u64,
            cumulative,
            effective,
            &outcome.result,
        ));
    }

    let writes = {
        let cache = evm.ctx.journaled_state.db();
        diff_writes(state, cache)?
    };
    drop(evm);
    state
        .apply(block.context.number, &writes)
        .map_err(BlockError::Internal)?;
    Ok(BlockOutput {
        receipts,
        gas_used: cumulative,
        evm_lattice: state.checksum(),
        writes,
    })
}

fn validate_decoded(
    index: usize,
    tx: DecodedTx,
    chain: &ChainSpec,
) -> Result<DecodedTx, BlockError> {
    if let Err(error) = check_chain_id(&tx, chain.chain_id) {
        return Err(invalid(
            index,
            &tx,
            match error {
                TxError::ChainIdMismatch { actual, .. } => InvalidTx::WrongChainId {
                    have: actual,
                    want: chain.chain_id,
                },
                other => InvalidTx::Decode(other.to_string()),
            },
        ));
    }
    if !matches!(tx.tx_type(), 0 | 1 | 2 | 4) {
        return Err(invalid(
            index,
            &tx,
            InvalidTx::Decode(format!("unsupported transaction type {}", tx.tx_type())),
        ));
    }
    Ok(tx)
}

fn invalid(index: usize, tx: &DecodedTx, reason: InvalidTx) -> BlockError {
    BlockError::InvalidTx {
        index,
        tx_hash: Some(tx.hash),
        reason,
    }
}

/// Geth's effective gas price: `min(fee_cap, base_fee + tip)`, or the gas price of a legacy tx.
fn effective_gas_price(tx: &DecodedTx, base_fee: U256) -> u128 {
    let fee_cap = tx.max_fee_per_gas();
    match tx.max_priority_fee_per_gas() {
        Some(tip) => u128::try_from(base_fee)
            .unwrap_or(u128::MAX)
            .saturating_add(tip)
            .min(fee_cap),
        None => fee_cap,
    }
}

fn tx_env(tx: &DecodedTx) -> TxEnv {
    let mut env = TxEnv {
        tx_type: tx.tx_type(),
        caller: Address::from(tx.sender),
        gas_limit: tx.gas_limit(),
        gas_price: tx.max_fee_per_gas(),
        kind: tx
            .to()
            .map(Address::from)
            .map(TxKind::Call)
            .unwrap_or(TxKind::Create),
        value: tx.value(),
        data: Bytes::copy_from_slice(tx.input()),
        nonce: tx.nonce(),
        chain_id: tx.chain_id(),
        access_list: tx.access_list().cloned().unwrap_or_default(),
        gas_priority_fee: tx.max_priority_fee_per_gas(),
        blob_hashes: Vec::new(),
        max_fee_per_blob_gas: 0,
        authorization_list: Vec::new(),
    };
    if let Some(auth) = tx.authorization_list() {
        env.set_signed_authorization(auth.to_vec());
    }
    env
}

/// The receipt of a transaction that cannot be applied: status 0, no gas, no state change.
fn rejected(tx: &DecodedTx, index: u64, cumulative: u64, effective: u128) -> Receipt {
    Receipt {
        tx_type: tx.tx_type(),
        status: false,
        gas_used: 0,
        cumulative_gas_used: cumulative,
        effective_gas_price: effective,
        logs: Vec::new(),
        bloom: [0; 256],
        tx_hash: tx.hash,
        tx_index: index,
        sender: tx.sender,
        contract_address: None,
    }
}

fn receipt(
    tx: &DecodedTx,
    index: u64,
    cumulative: u64,
    effective: u128,
    result: &revm::context::result::ExecutionResult,
) -> Receipt {
    let logs = result
        .logs()
        .iter()
        .map(|log| Log {
            address: log.address.into_array(),
            topics: log.topics().iter().map(|topic| topic.0).collect(),
            data: log.data.data.to_vec(),
        })
        .collect::<Vec<_>>();
    let mut bloom = Bloom::ZERO;
    for log in result.logs() {
        bloom.accrue_log(log);
    }
    Receipt {
        tx_type: tx.tx_type(),
        status: result.is_success(),
        gas_used: result.tx_gas_used(),
        cumulative_gas_used: cumulative,
        effective_gas_price: effective,
        logs,
        bloom: *bloom.0,
        tx_hash: tx.hash,
        tx_index: index,
        sender: tx.sender,
        contract_address: result.created_address().map(|address| address.into_array()),
    }
}

fn diff_writes(
    original: &FlatState,
    cache: &CacheDB<BlockDb<'_>>,
) -> Result<Vec<flat::Write>, BlockError> {
    let mut writes = Vec::new();
    for addr in cache
        .cache
        .accounts
        .keys()
        .map(|address| address.into_array())
    {
        let old_balance = original.balance(&addr);
        let old_nonce = original.nonce(&addr);
        let old_code = original.code(&addr);
        let account = cache
            .cache
            .accounts
            .get(&Address::from(addr))
            .ok_or_else(|| BlockError::Internal("cached account disappeared".to_owned()))?;
        let info = account.info().unwrap_or_default();
        let new_code =
            if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
                Vec::new()
            } else if let Some(code) = cache.cache.contracts.get(&info.code_hash) {
                code.original_byte_slice().to_vec()
            } else if keccak256(&old_code) == info.code_hash {
                old_code.clone()
            } else {
                return Err(BlockError::Internal(format!(
                    "code for hash {} not found",
                    info.code_hash
                )));
            };
        let new_balance = info.balance;
        let new_nonce = info.nonce;
        let account_state = account.account_state.clone();
        let storage = &account.storage;
        if new_balance != old_balance {
            writes.push(flat::Write {
                key: balance_key(&addr).to_vec(),
                value: if new_balance.is_zero() {
                    None
                } else {
                    Some(new_balance.to_be_bytes::<32>().to_vec())
                },
            });
        }
        if new_nonce != old_nonce {
            writes.push(flat::Write {
                key: nonce_key(&addr).to_vec(),
                value: if new_nonce == 0 {
                    None
                } else {
                    Some(new_nonce.to_be_bytes().to_vec())
                },
            });
        }
        if new_code != old_code {
            writes.push(flat::Write {
                key: code_key(&addr).to_vec(),
                value: if new_code.is_empty() {
                    None
                } else {
                    Some(new_code.clone())
                },
            });
            writes.push(flat::Write {
                key: code_hash_key(&addr).to_vec(),
                value: if new_code.is_empty() {
                    None
                } else {
                    Some(keccak256(&new_code).to_vec())
                },
            });
        }
        let mut slots = BTreeSet::new();
        slots.extend(storage.keys().map(|key| key.to_be_bytes()));
        if matches!(
            &account_state,
            AccountState::StorageCleared | AccountState::NotExisting
        ) {
            slots.extend(original.storage_slots(&addr));
        }
        for slot in slots {
            let old = original.storage(&addr, &slot);
            let new = match &account_state {
                AccountState::StorageCleared => storage
                    .get(&StorageKey::from(U256::from_be_slice(&slot)))
                    .map(|value| value.to_be_bytes::<32>())
                    .unwrap_or([0; 32]),
                AccountState::NotExisting => [0; 32],
                _ => storage
                    .get(&StorageKey::from(U256::from_be_slice(&slot)))
                    .map(|value| value.to_be_bytes::<32>())
                    .unwrap_or(old),
            };
            if old != new {
                writes.push(flat::Write {
                    key: storage_key(&addr, &slot).to_vec(),
                    value: if new == [0; 32] {
                        None
                    } else {
                        Some(new.to_vec())
                    },
                });
            }
        }
    }
    writes.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(writes)
}

impl FlatState {
    fn storage_slots(&self, addr: &[u8; 20]) -> BTreeSet<[u8; 32]> {
        let prefix = [&b"evm/\x03"[..], addr].concat();
        self.entries
            .range::<[u8], _>((Included(prefix.as_slice()), Unbounded))
            .map(|(key, _)| key)
            .take_while(|key| key.starts_with(&prefix))
            .filter_map(|key| key.get(25..).and_then(|slot| slot.try_into().ok()))
            .collect()
    }
}

fn code_index(entries: &flat::Entries) -> BTreeMap<[u8; 32], Vec<u8>> {
    entries
        .iter()
        .filter_map(|(key, (_, value))| code_entry(key, value))
        .collect()
}

fn code_entry(key: &[u8], value: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    if key.len() == 25 && key.starts_with(b"evm/\x07") {
        let code = value.get(9..)?;
        Some((keccak256(code).0, code.to_vec()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
    use alloy_eips::{eip2718::Encodable2718, eip7702::Authorization};
    use alloy_primitives::{address, Signature, TxKind};
    use k256::ecdsa::SigningKey;

    #[test]
    fn failed_apply_leaves_state_unchanged() {
        let mut state = FlatState::new();
        let writes = [
            flat::Write {
                key: balance_key(&[1; 20]).to_vec(),
                value: Some(vec![1; 32]),
            },
            flat::Write {
                key: nonce_key(&[2; 20]).to_vec(),
                value: Some(vec![1; 3]),
            },
        ];
        assert!(state.apply(1, &writes).is_err());
        assert!(state.entries().is_empty());
        assert_eq!(state.checksum(), FlatState::new().checksum());
    }

    #[test]
    fn parallel_lattice_update_matches_recomputed_checksum() {
        let mut state = FlatState::new();
        let balance = |seed: u8| flat::Write {
            key: balance_key(&[seed; 20]).to_vec(),
            value: Some(vec![seed; 32]),
        };
        let writes = (1..=PARALLEL_WRITES as u8 * 2)
            .map(balance)
            .collect::<Vec<_>>();
        state.apply(1, &writes).expect("insert");
        let updates = writes
            .iter()
            .enumerate()
            .map(|(index, write)| flat::Write {
                key: write.key.clone(),
                value: (index % 2 == 0).then(|| vec![0xee; 32]),
            })
            .collect::<Vec<_>>();
        state.apply(2, &updates).expect("update and delete");
        let recomputed = FlatState::from_entries(state.entries().clone());
        assert_eq!(state.checksum(), recomputed.checksum());
    }

    fn block(txs: Vec<Vec<u8>>) -> OrderedBlock {
        OrderedBlock {
            context: seth_types::BlockContext {
                number: 5,
                timestamp: 1_700_000_000,
                gas_limit: 30_000_000,
                chain_id: 713_715,
                coinbase: [0xd2; 20],
                base_fee: {
                    let mut value = [0; 32];
                    value[31] = 7;
                    value
                },
                prevrandao: [1; 32],
                parent_hash: [2; 32],
            },
            txs,
        }
    }

    fn signed_transfer() -> (Vec<u8>, [u8; 20]) {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
        let tx = TxEip1559 {
            chain_id: 713_715,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: TxKind::Call(address!("1111111111111111111111111111111111111111")),
            value: U256::from(100u64),
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let hash = tx.signature_hash();
        let (sig, recid) = signer
            .sign_prehash_recoverable(hash.as_slice())
            .expect("signature");
        let signature = Signature::new(
            U256::from_be_slice(&sig.to_bytes()[..32]),
            U256::from_be_slice(&sig.to_bytes()[32..]),
            recid.is_y_odd(),
        );
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
        let sender = decode(&raw).expect("decode").sender;
        (raw, sender)
    }

    #[test]
    fn eip7702_zero_authorization_clears_delegation_code() {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
        let authority = SigningKey::from_slice(&[2; 32]).expect("authority");
        let public_key = authority.verifying_key().to_encoded_point(false);
        let authority_address: [u8; 20] = keccak256(&public_key.as_bytes()[1..])[12..]
            .try_into()
            .expect("address");
        let designator = {
            let mut code = vec![0xef, 0x01, 0x00];
            code.extend_from_slice(&[0x11; 20]);
            code
        };
        let authorization = Authorization {
            chain_id: U256::from(713_715),
            address: Address::ZERO,
            nonce: 0,
        }
        .into_signed({
            let hash = Authorization {
                chain_id: U256::from(713_715),
                address: Address::ZERO,
                nonce: 0,
            }
            .signature_hash();
            let (sig, recid) = authority
                .sign_prehash_recoverable(hash.as_slice())
                .expect("authorization signature");
            Signature::new(
                U256::from_be_slice(&sig.to_bytes()[..32]),
                U256::from_be_slice(&sig.to_bytes()[32..]),
                recid.is_y_odd(),
            )
        });
        let tx = TxEip7702 {
            chain_id: 713_715,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: address!("1111111111111111111111111111111111111111"),
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::new(),
            authorization_list: vec![authorization],
        };
        let hash = tx.signature_hash();
        let (sig, recid) = signer
            .sign_prehash_recoverable(hash.as_slice())
            .expect("transaction signature");
        let mut raw = Vec::new();
        TxEnvelope::Eip7702(tx.into_signed(Signature::new(
            U256::from_be_slice(&sig.to_bytes()[..32]),
            U256::from_be_slice(&sig.to_bytes()[32..]),
            recid.is_y_odd(),
        )))
        .encode_2718(&mut raw);
        let sender = decode(&raw).expect("decode").sender;
        let mut state =
            FlatState::with_account(0, sender, U256::from(2_000_000u64), 0, Vec::new(), [])
                .expect("sender state");
        state
            .apply(
                0,
                &[
                    flat::Write {
                        key: code_key(&authority_address).to_vec(),
                        value: Some(designator),
                    },
                    flat::Write {
                        key: code_hash_key(&authority_address).to_vec(),
                        value: Some(
                            keccak256({
                                let mut code = vec![0xef, 0x01, 0x00];
                                code.extend_from_slice(&[0x11; 20]);
                                code
                            })
                            .to_vec(),
                        ),
                    },
                ],
            )
            .expect("authority state");
        let output = execute_block(
            &mut state,
            &block(vec![raw]),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::PRAGUE,
                min_gas_price: 0,
            },
        )
        .expect("clear delegation");
        assert!(state.code(&authority_address).is_empty());
        assert_eq!(state.code_hash(&authority_address), None);
        assert!(output
            .writes
            .iter()
            .any(|write| write.key == code_key(&authority_address) && write.value.is_none()));
        assert!(output.writes.iter().any(|write| {
            write.key == code_hash_key(&authority_address) && write.value.is_none()
        }));
    }

    #[test]
    fn empty_state_has_stable_checksum() {
        assert_eq!(FlatState::new().checksum(), LtHash::new().checksum());
    }

    #[test]
    fn empty_block_succeeds_without_mutating_state() {
        let mut state = FlatState::new();
        let before = state.clone();
        let output = execute_block(
            &mut state,
            &block(Vec::new()),
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::PRAGUE,
                min_gas_price: 0,
            },
        )
        .expect("empty block");
        assert!(output.receipts.is_empty());
        assert_eq!(output.gas_used, 0);
        assert!(output.writes.is_empty());
        assert_eq!(state.entries(), before.entries());
        assert_eq!(state.checksum(), before.checksum());
    }

    #[test]
    fn block_db_exposes_only_parent_block_hash() {
        let parent_hash = B256::from([9; 32]);
        let state = FlatState::new();
        let db = BlockDb {
            state: &state,
            number: 5,
            parent_hash,
        };
        assert_eq!(db.block_hash_ref(4).expect("hash"), parent_hash);
        assert_eq!(db.block_hash_ref(3).expect("hash"), B256::ZERO);
    }

    #[test]
    fn replayed_transaction_is_rejected_without_gas() {
        let (raw, sender) = signed_transfer();
        let mut state =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
                .expect("state");
        let block = block(vec![raw.clone(), raw]);
        let output = execute_block(
            &mut state,
            &block,
            &ChainSpec {
                chain_id: 713_715,
                spec: SpecId::PRAGUE,
                min_gas_price: 0,
            },
        )
        .expect("transfer");
        assert_eq!(output.receipts.len(), 2);
        assert!(output.receipts[0].status);
        assert!(!output.receipts[1].status);
        assert_eq!(output.receipts[1].gas_used, 0);
        assert_eq!(output.gas_used, output.receipts[0].gas_used);
        assert!(output
            .writes
            .windows(2)
            .all(|writes| writes[0].key <= writes[1].key));
        assert!(output
            .writes
            .iter()
            .all(|write| !matches!(write.value.as_deref(), Some(value) if value.is_empty())));
        assert_eq!(state.nonce(&sender), 1);
        assert_eq!(
            state.balance(&address!("1111111111111111111111111111111111111111").into_array()),
            U256::from(100)
        );
        assert_eq!(
            state.balance(&[0xd2; 20]),
            U256::from(output.receipts[0].gas_used as u128 * 8)
        );
    }

    #[test]
    fn executing_from_the_same_pre_state_is_deterministic() {
        let (raw, sender) = signed_transfer();
        let initial =
            FlatState::with_account(0, sender, U256::from(1_000_000u64), 0, Vec::new(), [])
                .expect("state");
        let block = block(vec![raw]);
        let chain = ChainSpec {
            chain_id: 713_715,
            spec: SpecId::PRAGUE,
            min_gas_price: 0,
        };
        let mut first_state = initial.clone();
        let mut second_state = initial;
        let first = execute_block(&mut first_state, &block, &chain).expect("first");
        let second = execute_block(&mut second_state, &block, &chain).expect("second");
        assert_eq!(first, second);
        assert_eq!(first_state.entries(), second_state.entries());
        assert_eq!(first_state.checksum(), second_state.checksum());
    }
}
