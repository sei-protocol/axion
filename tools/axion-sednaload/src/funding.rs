//! One sponsor can sign several independent, consecutive deposits under SIP-8.
use super::{Account, Signer, SIGN_WINDOW};
use alloy_primitives::{keccak256, Address, Bytes, B256};
use axion_pq_auth::tx::{encode_batch, sign_batch, Batch, Fees, PqAuthTx};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(super) struct Deposit {
    pub nonce: u64,
    pub payer: Address,
    pub amount: u128,
}

pub(super) struct Submission {
    pub wire: Vec<u8>,
    pub hashes: Vec<B256>,
    pub amount: u128,
    pub gas: u64,
}

fn sign(sponsor: &Account, deposits: &[Deposit], price: u128) -> Result<Submission, String> {
    if let &[Deposit {
        nonce,
        payer,
        amount,
    }] = deposits
    {
        let gas = sponsor.transfer_gas();
        let wire = sponsor.sign(nonce, price, gas, payer, amount, Bytes::new());
        return Ok(Submission {
            hashes: vec![keccak256(&wire)],
            wire,
            amount,
            gas,
        });
    }
    let Signer::Pq(_, key) = &sponsor.signer else {
        return Err("SIP-8 funding requires a PQ sponsor".into());
    };
    let count = u16::try_from(deposits.len()).map_err(|_| "too many deposits")?;
    let batch = Batch {
        first_nonce: deposits.first().ok_or("empty deposit list")?.nonce,
        count,
    };
    batch.nonces().ok_or("invalid funding batch nonce range")?;
    let (_, sig_len) = axion_pq_auth::lengths(key.alg()).ok_or("unknown sponsor algorithm")?;
    let mut txs = Vec::with_capacity(deposits.len());
    let mut amount = 0u128;
    let mut gas = 0;
    for deposit in deposits {
        let fees = Fees {
            chain_id: sponsor.chain_id,
            nonce: deposit.nonce,
            max_priority_fee_per_gas: price.min(1_000_000_000),
            max_fee_per_gas: price,
            gas_limit: 0,
        };
        let mut tx = sponsor.pq_tx(key, fees, deposit.payer, deposit.amount, Bytes::new());
        // Gas is signed. Give the canonical surcharge calculator the exact
        // encoded lengths up front. sign_batch replaces both placeholders.
        tx.batch = Some(batch);
        if tx.leads() {
            tx.pq_signature = vec![0; sig_len].into();
            tx.leaves = vec![0; deposits.len() * 32].into();
        }
        tx.fees.gas_limit = 21_000 + tx.surcharge();
        gas += tx.fees.gas_limit;
        amount = amount
            .checked_add(deposit.amount)
            .ok_or("deposit total overflow")?;
        txs.push(tx);
    }
    if !sign_batch(&mut txs, |msg| key.sign(msg.as_slice())) {
        return Err("invalid sponsor batch".into());
    }
    let members: Vec<_> = txs.iter().map(PqAuthTx::encode).collect();
    Ok(Submission {
        wire: encode_batch(&members),
        hashes: members.iter().map(keccak256).collect(),
        amount,
        gas,
    })
}

/// A wave has at most one deposit per distinct devnet seed. Finish signing
/// before checking the sponsor's total balance so we reserve the exact gas.
pub(super) async fn prepare(
    sponsor: &Arc<Account>,
    deposits: &[Deposit],
    price: u128,
    size: u16,
) -> Result<Vec<Submission>, String> {
    let mut groups = deposits.chunks(usize::from(size));
    let mut pending = VecDeque::new();
    let mut signed = Vec::with_capacity(groups.len());
    loop {
        for group in groups.by_ref().take(SIGN_WINDOW - pending.len()) {
            let signer = Arc::clone(sponsor);
            let group = group.to_vec();
            pending.push_back(tokio::task::spawn_blocking(move || {
                sign(&signer, &group, price)
            }));
        }
        let Some(job) = pending.pop_front() else {
            break;
        };
        signed.push(
            job.await
                .map_err(|e| format!("deposit signing failed ({e})"))??,
        );
    }
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthChoice;
    use axion_pq_auth::tx::{batch_message, decode_batch, Tx};
    use axion_pq_auth::MAX_BATCH;

    #[test]
    fn full_batches_cover_each_transfer_and_price_the_signed_gas() {
        for auth in [AuthChoice::Mldsa44, AuthChoice::Mldsa65] {
            let sponsor = Account::new(2, 1328, auth).unwrap();
            let Signer::Pq(_, key) = &sponsor.signer else {
                unreachable!()
            };
            // Exercise the RLP boundary in first_nonce, which affects every member.
            for first in [127, 128, 65_536] {
                let deposits: Vec<_> = (0..MAX_BATCH)
                    .map(|i| Deposit {
                        nonce: first + u64::from(i),
                        payer: Address::repeat_byte(i as u8),
                        amount: 10 + u128::from(i),
                    })
                    .collect();
                let signed = sign(&sponsor, &deposits, 2_000_000_000).unwrap();
                let encoded = decode_batch(&signed.wire).unwrap();
                assert_eq!(encoded.len(), deposits.len());
                let mut txs = Vec::new();
                for (i, raw) in encoded.iter().enumerate() {
                    let Tx::Auth(tx) = Tx::decode(raw).unwrap() else {
                        unreachable!()
                    };
                    assert_eq!(signed.hashes[i], keccak256(raw));
                    assert_eq!(tx.fees.gas_limit, 21_000 + tx.surcharge());
                    assert_eq!(tx.fees.nonce, deposits[i].nonce);
                    assert_eq!(tx.to.to(), Some(&deposits[i].payer));
                    assert_eq!(tx.value, alloy_primitives::U256::from(deposits[i].amount));
                    assert_eq!(tx.pq_signature.is_empty(), i > 0);
                    txs.push(tx);
                }
                assert_eq!(
                    signed.gas,
                    txs.iter().map(|t| t.fees.gas_limit).sum::<u64>()
                );
                assert_eq!(
                    signed.amount,
                    deposits.iter().map(|d| d.amount).sum::<u128>()
                );
                let leaves: Vec<_> = txs.iter().map(|tx| tx.message()).collect();
                let message = batch_message(&txs[0], &leaves).unwrap();
                assert!(axion_pq_auth::auth::verify(
                    key.alg(),
                    &key.public(),
                    &message,
                    &txs[0].pq_signature
                ));
            }
        }
    }
}
