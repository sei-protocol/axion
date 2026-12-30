//! RPC observations shared by plain payloads, coded payloads and funding transfers.
use std::time::Duration;

use alloy_primitives::{keccak256, Address, B256, U256};
use axion_sednaload::client::{receipt_status_pooled, send_plain_tx_pooled};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::core::traits::ToRpcParams;
use jsonrpsee::http_client::HttpClient;
use jsonrpsee::rpc_params;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

pub const POLL: Duration = Duration::from_millis(50);

async fn quantity(
    rpc: &HttpClient,
    method: &str,
    params: impl ToRpcParams + Send,
) -> Result<U256, String> {
    let value: String = rpc
        .request(method, params)
        .await
        .map_err(|e| format!("{method} failed ({e})"))?;
    value
        .parse()
        .map_err(|_| format!("invalid {method} result"))
}

pub async fn number(rpc: &HttpClient, method: &str) -> Result<u64, String> {
    quantity(rpc, method, rpc_params![])
        .await?
        .try_into()
        .map_err(|_| format!("{method} overflow"))
}

pub async fn nonce(rpc: &HttpClient, account: Address, tag: &str) -> Result<u64, String> {
    quantity(
        rpc,
        "eth_getTransactionCount",
        [format!("{account:#x}"), tag.into()],
    )
    .await?
    .try_into()
    .map_err(|_| "nonce overflow".into())
}

pub async fn balance(rpc: &HttpClient, account: Address) -> Result<U256, String> {
    quantity(
        rpc,
        "eth_getBalance",
        [format!("{account:#x}"), "latest".into()],
    )
    .await
}

/// Query independent balances concurrently, returning them in request order.
/// A failed read must never become a zero balance and trigger a top-up.
pub async fn balances(
    rpc: &HttpClient,
    accounts: impl Iterator<Item = Address>,
) -> Result<Vec<U256>, String> {
    const MAX_READS: usize = 16;
    let mut accounts = accounts.enumerate();
    let mut pending = JoinSet::new();
    let mut replies = Vec::new();
    loop {
        for (index, account) in accounts.by_ref().take(MAX_READS - pending.len()) {
            let rpc = rpc.clone();
            pending.spawn(async move { (index, balance(&rpc, account).await) });
        }
        let Some(reply) = pending.join_next().await else {
            break;
        };
        replies.push(reply.map_err(|e| e.to_string())?);
    }
    replies.sort_unstable_by_key(|(index, _)| *index);
    replies.into_iter().map(|(_, balance)| balance).collect()
}

pub async fn send(rpc: &HttpClient, raw: &[u8]) -> Result<B256, String> {
    send_checked(rpc, raw, keccak256(raw)).await
}

/// A SIP-8 envelope is acknowledged by the first member's hash.
pub async fn send_checked(rpc: &HttpClient, raw: &[u8], hash: B256) -> Result<B256, String> {
    let ack = send_plain_tx_pooled(rpc, raw).await?;
    if ack.parse::<B256>() != Ok(hash) {
        return Err("eth_sendRawTransaction returned a different hash".into());
    }
    Ok(hash)
}

/// Poll the whole batch concurrently. A null result is pending, never a success.
#[derive(Default)]
pub struct Receipts {
    pub succeeded: usize,
    pub reverted: usize,
    pub timed_out: usize,
    pub errors: usize,
    pub failure: Option<String>,
}

pub async fn receipts(rpc: &HttpClient, hashes: Vec<B256>, limit: Duration) -> Receipts {
    let mut tasks = JoinSet::new();
    for hash in hashes {
        let rpc = rpc.clone();
        tasks.spawn(async move {
            let result = timeout(limit, async {
                loop {
                    match receipt_status_pooled(&rpc, hash.0).await? {
                        Some(status) => return Ok::<_, String>(status),
                        None => sleep(POLL).await,
                    }
                }
            })
            .await;
            (hash, result)
        });
    }
    let mut out = Receipts::default();
    while let Some(result) = tasks.join_next().await {
        let reason = match result {
            Ok((_, Ok(Ok(true)))) => {
                out.succeeded += 1;
                continue;
            }
            Ok((hash, Ok(Ok(false)))) => {
                out.reverted += 1;
                format!("{hash:#x} reverted")
            }
            Ok((hash, Err(_))) => {
                out.timed_out += 1;
                format!("receipt timeout for {hash:#x}")
            }
            Ok((hash, Ok(Err(err)))) => {
                out.errors += 1;
                format!("receipt error for {hash:#x} ({err})")
            }
            Err(err) => {
                out.errors += 1;
                err.to_string()
            }
        };
        out.failure.get_or_insert(reason);
    }
    out
}

pub const DEPOSIT_PAGE: usize = 64;

/// Bind each reported amount to the queried deposit. Never turn a missing
/// or reordered response into a shortfall that would trigger a transfer.
pub async fn deposits(rpc: &HttpClient, accounts: &[Address]) -> Result<Vec<U256>, String> {
    let addresses: Vec<_> = accounts.iter().map(|a| format!("{a:#x}")).collect();
    let rows: Vec<(String, String)> = rpc
        .request("sedna_getDeposits", rpc_params![addresses])
        .await
        .map_err(|e| format!("sedna_getDeposits failed ({e})"))?;
    parse_deposits(accounts, rows)
}

fn parse_deposits(accounts: &[Address], rows: Vec<(String, String)>) -> Result<Vec<U256>, String> {
    if rows.len() != accounts.len() {
        return Err("wrong number of Sedna deposit balances".into());
    }
    accounts
        .iter()
        .zip(rows)
        .map(|(expected, (address, value))| {
            if address.parse::<Address>() != Ok(*expected) {
                return Err("unexpected Sedna deposit address".into());
            }
            let hex = value
                .strip_prefix("0x")
                .ok_or("invalid Sedna deposit balance")?;
            if hex.is_empty() || hex.len() > 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid Sedna deposit balance".into());
            }
            U256::from_str_radix(hex, 16).map_err(|_| "invalid Sedna deposit balance".into())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deposit_answers_must_match_each_requested_address() {
        let accounts = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let rows: Vec<_> = accounts
            .iter()
            .map(|a| (format!("{a:#x}"), "0x2a".to_owned()))
            .collect();
        assert_eq!(
            parse_deposits(&accounts, rows.clone()).unwrap(),
            [U256::from(42); 2]
        );
        assert!(parse_deposits(&accounts, rows[..1].to_vec()).is_err());
        assert!(parse_deposits(&accounts[..1], rows.clone()).is_err());
        assert!(parse_deposits(&accounts, rows.iter().rev().cloned().collect()).is_err());
        for value in ["0x", "0xgg", "", "42"] {
            let mut bad = rows.clone();
            bad[0].1 = value.to_owned();
            assert!(parse_deposits(&accounts, bad).is_err());
        }
    }
}
