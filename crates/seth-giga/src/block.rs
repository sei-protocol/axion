//! Executes one giga-testnet-0 block the way sei-chain's EVM-only app does,
//! and computes the app hash its validators vote on.

use alloy_primitives::{keccak256, U256};
use seth_engine::Engine;
use seth_executor::{execute_block_with, BlockError, BlockOutput, ChainSpec, FlatState};
use seth_state_layout::flat::Write;
use seth_types::{BlockContext, OrderedBlock};

use crate::apphash::{bud_hash, bud_payload, receipt_hash, AppHashData, Budlet, Hash, Receipt};
use crate::cursor::{cursor_value, legacy_hash, CURSOR_KEY, CURSOR_STORE};

/// The minimum gas price giga-testnet-0 accepts, in wei.
pub const MIN_GAS_PRICE: u128 = 1_000_000_000;

/// The balance an account with no state reads as on giga-testnet-0.
pub fn missing_account_balance() -> U256 {
    U256::from(1) << 200
}

/// What a network fixes for every block.
#[derive(Debug, Clone)]
pub struct Network {
    pub evm: ChainSpec,
    /// The chain ID the app hash commits to, which the live network leaves at 0.
    pub app_chain_id: u64,
    pub gas_limit: u64,
}

/// The hashes a block builds on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tip {
    pub app_hash: Hash,
    /// The internal hash chain kept in the cursor row.
    pub legacy_hash: Hash,
    pub block_hash: Hash,
}

/// A finalized road block, its transactions in lane-header order.
#[derive(Debug, Clone)]
pub struct Block {
    pub height: u64,
    /// Unix seconds.
    pub timestamp: u64,
    pub hash: Hash,
    pub txs: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Executed {
    pub output: BlockOutput,
    pub state_hash: Hash,
    pub bud_hash: Hash,
    pub receipt_hash: Hash,
    pub tip: Tip,
}

/// Executes `block` on `state` and writes its cursor row. If execution fails
/// the state is unchanged.
pub fn execute(
    engine: &dyn Engine,
    state: &mut FlatState,
    network: &Network,
    tip: &Tip,
    block: Block,
) -> Result<Executed, BlockError> {
    let ordered = OrderedBlock {
        context: BlockContext {
            number: block.height,
            timestamp: block.timestamp,
            gas_limit: network.gas_limit,
            chain_id: network.evm.chain_id,
            coinbase: [0; 20],
            base_fee: [0; 32],
            prevrandao: keccak256(block.timestamp.to_be_bytes()).0,
            parent_hash: tip.block_hash,
        },
        txs: block.txs,
    };
    let mut output = execute_block_with(engine, state, &ordered, &network.evm)?;
    let legacy = legacy_hash(
        &tip.legacy_hash,
        block.height,
        &block.hash,
        output.gas_used,
        &output.writes,
    );
    let cursor = Write {
        key: CURSOR_KEY.to_vec(),
        value: Some(cursor_value(block.height, &legacy, &block.hash, network.gas_limit).to_vec()),
    };
    let mut prior = state
        .apply_store(CURSOR_STORE, block.height, &[cursor])
        .map_err(BlockError::Internal)?;
    prior.append(&mut output.prior);
    prior.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let bud_hash = budlets_hash(state, &prior)?;
    let receipts: Vec<Receipt> = output
        .receipts
        .iter()
        // Only a rejected transaction uses no gas, and it gets no receipt.
        .filter(|r| r.gas_used != 0)
        .map(|r| Receipt {
            success: r.status,
            tx_hash: r.tx_hash,
            block_index: r.tx_index,
            gas_used: r.gas_used,
            logs: &r.logs,
        })
        .collect();
    let receipt_hash = receipt_hash(&receipts);
    let state_hash = state.checksum();
    let app_hash = AppHashData {
        chain_id: network.app_chain_id,
        height: block.height,
        block_hash: block.hash,
        state_hash,
        bud_hash,
        receipt_hash,
        previous: tip.app_hash,
    }
    .hash();
    Ok(Executed {
        output,
        state_hash,
        bud_hash,
        receipt_hash,
        tip: Tip {
            app_hash,
            legacy_hash: legacy,
            block_hash: block.hash,
        },
    })
}

/// The BUD hash of the physical keys a block wrote, given their previous
/// stored values sorted by key.
fn budlets_hash(
    state: &FlatState,
    prior: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Hash, BlockError> {
    let malformed =
        |key: &[u8]| BlockError::Internal(format!("malformed stored value at {}", hex(key)));
    let payloads = prior
        .iter()
        .map(|(key, old)| {
            let value = match state.entries().get(key) {
                Some((_, stored)) => bud_payload(stored).ok_or_else(|| malformed(key))?.0,
                None => Vec::new(),
            };
            let (previous, since) = match old {
                Some(stored) => bud_payload(stored).ok_or_else(|| malformed(key))?,
                None => (Vec::new(), 0),
            };
            Ok((key, value, previous, since))
        })
        .collect::<Result<Vec<_>, BlockError>>()?;
    let budlets: Vec<Budlet> = payloads
        .iter()
        .map(|(key, value, previous, since)| Budlet {
            key,
            value,
            previous,
            not_modified_since: *since,
        })
        .collect();
    bud_hash(&budlets).map_err(|e| BlockError::Internal(e.to_owned()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{Bytes, Signature, TxKind};
    use k256::ecdsa::SigningKey;
    use seth_engine::Sequential;
    use seth_executor::SpecId;

    const GAS_LIMIT: u64 = 30_000_000;

    fn transfer(nonce: u64) -> Vec<u8> {
        let signer = SigningKey::from_slice(&[1; 32]).expect("signer");
        let tx = TxEip1559 {
            chain_id: 713_715,
            nonce,
            max_priority_fee_per_gas: MIN_GAS_PRICE,
            max_fee_per_gas: 2 * MIN_GAS_PRICE,
            gas_limit: 21_000,
            to: TxKind::Call([0x11; 20].into()),
            value: U256::from(100),
            access_list: Default::default(),
            input: Bytes::new(),
        };
        let (sig, recid) = signer
            .sign_prehash_recoverable(tx.signature_hash().as_slice())
            .expect("signature");
        let bytes = sig.to_bytes();
        let signature = Signature::new(
            U256::from_be_slice(&bytes[..32]),
            U256::from_be_slice(&bytes[32..]),
            recid.is_y_odd(),
        );
        let mut raw = Vec::new();
        TxEnvelope::Eip1559(tx.into_signed(signature)).encode_2718(&mut raw);
        raw
    }

    fn network() -> Network {
        Network {
            evm: ChainSpec {
                chain_id: 713_715,
                spec: SpecId::PRAGUE,
                min_gas_price: MIN_GAS_PRICE,
                missing_account_balance: missing_account_balance(),
            },
            app_chain_id: 0,
            gas_limit: GAS_LIMIT,
        }
    }

    fn block(height: u64, txs: Vec<Vec<u8>>) -> Block {
        Block {
            height,
            timestamp: 1_700_000_000 + height,
            hash: [height as u8; 32],
            txs,
        }
    }

    #[test]
    fn runs_in_header_order_from_funded_accounts() {
        let mut state = FlatState::new();
        let first = execute(
            &Sequential,
            &mut state,
            &network(),
            &Tip::default(),
            block(1, vec![transfer(1), transfer(0)]),
        )
        .expect("block 1");
        let receipts = &first.output.receipts;
        assert_eq!((receipts[0].gas_used, receipts[1].gas_used), (0, 21_000));
        let fee = U256::from(21_000 * MIN_GAS_PRICE);
        let funded = missing_account_balance();
        assert_eq!(
            state.balance(&receipts[1].sender),
            funded - fee - U256::from(100)
        );
        assert_eq!(state.balance(&[0x11; 20]), funded + U256::from(100));
        assert_eq!(state.balance(&[0; 20]), funded + fee);

        let (_, cursor) = &state.entries()[b"evmonly/cursor".as_slice()];
        assert_eq!(
            cursor[9..],
            cursor_value(1, &first.tip.legacy_hash, &[1; 32], GAS_LIMIT)
        );
        let executed = Receipt {
            success: true,
            tx_hash: receipts[1].tx_hash,
            block_index: 1,
            gas_used: 21_000,
            logs: &[],
        };
        assert_eq!(first.receipt_hash, receipt_hash(&[executed]));
        assert_eq!(first.state_hash, state.checksum());

        let mut again = state.clone();
        let second = execute(
            &Sequential,
            &mut state,
            &network(),
            &first.tip,
            block(2, vec![transfer(1)]),
        )
        .expect("block 2");
        assert_eq!(second.output.receipts[0].gas_used, 21_000);
        let other = execute(
            &Sequential,
            &mut again,
            &network(),
            &Tip::default(),
            block(2, vec![transfer(1)]),
        )
        .expect("block 2 on another tip");
        // The cursor row carries the previous internal hash, so state differs too.
        assert_ne!(second.state_hash, other.state_hash);
        assert_ne!(second.tip.app_hash, other.tip.app_hash);
    }
}
