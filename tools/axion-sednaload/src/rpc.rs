//! RPC observations shared by plain and coded payloads.
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use axion_sednaload::client::{receipt_status_pooled, send_plain_tx_pooled};
use jsonrpsee::core::client::ClientT;
use jsonrpsee::core::traits::ToRpcParams;
use jsonrpsee::http_client::HttpClient;
use jsonrpsee::rpc_params;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, timeout_at, Instant};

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

pub async fn send(rpc: &HttpClient, raw: &[u8], hash: B256) -> Result<(), String> {
    let ack = send_plain_tx_pooled(rpc, raw).await?;
    if ack.parse::<B256>() != Ok(hash) {
        return Err("eth_sendRawTransaction returned a different hash".into());
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockReceipt {
    transaction_hash: String,
    block_number: String,
    status: String,
}

/// Validate the complete block before crediting any requested transaction.
fn statuses(height: &str, rows: Vec<BlockReceipt>) -> Result<HashMap<B256, bool>, String> {
    let mut results = HashMap::with_capacity(rows.len());
    for row in rows {
        if row.block_number != height || !row.transaction_hash.starts_with("0x") {
            return Err("invalid block receipt identity".into());
        }
        let hash = row
            .transaction_hash
            .parse::<B256>()
            .map_err(|_| "invalid receipt hash")?;
        let success = match row.status.as_str() {
            "0x1" => true,
            "0x0" => false,
            _ => return Err("invalid block receipt status".into()),
        };
        if results.insert(hash, success).is_some() {
            return Err("duplicate transaction in block receipts".into());
        }
    }
    Ok(results)
}

/// A subscription starts before dispatch, so a fast block cannot outrun a
/// slower lane's response. Only the original transaction hash can earn credit.
struct Watch {
    sender: usize,
    deadline: Option<Instant>,
    early: Option<bool>,
}

pub enum Status {
    Executed,
    Reverted,
    Timeout,
    Error(String),
}

impl From<bool> for Status {
    fn from(success: bool) -> Self {
        if success {
            Self::Executed
        } else {
            Self::Reverted
        }
    }
}

pub struct Receipt {
    pub sender: usize,
    pub hash: B256,
    pub status: Status,
}

enum Observation {
    Hash(B256, Status),
    Block(Result<(u64, HashMap<B256, bool>), String>),
}

pub struct Receipts {
    rpc: HttpClient,
    limit: Duration,
    head: Option<u64>,
    watches: HashMap<B256, Watch>,
    deadlines: BTreeSet<(Instant, B256)>,
    tasks: JoinSet<Observation>,
    completed: VecDeque<Receipt>,
    failure: Option<String>,
}

impl Receipts {
    pub fn new(rpc: HttpClient, limit: Duration, head: Option<u64>) -> Self {
        Self {
            rpc,
            limit,
            head,
            watches: HashMap::new(),
            deadlines: BTreeSet::new(),
            tasks: JoinSet::new(),
            completed: VecDeque::new(),
            failure: None,
        }
    }

    /// Advance only across an idle gap. Even unacknowledged watches can
    /// already have receipts in earlier blocks.
    pub fn advance_idle_head(&mut self, head: u64) {
        if self.is_empty() {
            if let Some(cursor) = &mut self.head {
                *cursor = (*cursor).max(head);
            }
        }
    }

    pub fn watch(&mut self, hash: B256, sender: usize) {
        let old = self.watches.insert(
            hash,
            Watch {
                sender,
                deadline: None,
                early: None,
            },
        );
        // Distinct funded senders with at most one outstanding nonce each.
        assert!(old.is_none(), "duplicate transaction under observation");
    }

    /// An RPC error can hide a successful enqueue. Wait for a receipt even
    /// when the reply is missing or the shard threshold was not acknowledged.
    pub fn submission_finished(&mut self, hash: B256) {
        let watch = self.watches.get_mut(&hash).unwrap();
        if let Some(success) = watch.early {
            self.complete(hash, success.into());
        } else if let Some(error) = &self.failure {
            self.complete(hash, Status::Error(error.clone()));
        } else {
            let deadline = Instant::now() + self.limit;
            watch.deadline = Some(deadline);
            self.deadlines.insert((deadline, hash));
            if self.head.is_some() {
                return;
            }
            let rpc = self.rpc.clone();
            let limit = self.limit;
            self.tasks.spawn(async move {
                let poll = async {
                    loop {
                        match receipt_status_pooled(&rpc, hash.0).await? {
                            Some(status) => return Ok::<_, String>(status),
                            None => sleep(POLL).await,
                        }
                    }
                };
                let result = match timeout(limit, poll).await {
                    Ok(Ok(status)) => status.into(),
                    Ok(Err(err)) => Status::Error(err),
                    Err(_) => Status::Timeout,
                };
                Observation::Hash(hash, result)
            });
        }
    }

    fn complete(&mut self, hash: B256, status: Status) {
        let watch = self.watches.remove(&hash).unwrap();
        if let Some(deadline) = watch.deadline {
            self.deadlines.remove(&(deadline, hash));
        }
        self.completed.push_back(Receipt {
            sender: watch.sender,
            hash,
            status,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.watches.is_empty() && self.completed.is_empty()
    }

    // Only the JoinSet and the timer are polled across select! cancellation
    // points. There is at most one RPC in flight per block height.
    pub async fn next(&mut self) -> Receipt {
        loop {
            if let Some(item) = self.completed.pop_front() {
                return item;
            }
            let joined = if self.deadlines.is_empty() {
                // All remaining watches are waiting for RPC completion.
                std::future::pending().await
            } else if self.head.is_none() {
                self.tasks.join_next().await
            } else {
                let &(deadline, hash) = self.deadlines.first().unwrap();
                if self.tasks.is_empty() {
                    let head = self.head.unwrap();
                    let rpc = self.rpc.clone();
                    self.tasks
                        .spawn(async move { Observation::Block(next_block(&rpc, head).await) });
                }
                match timeout_at(deadline, self.tasks.join_next()).await {
                    Ok(joined) => joined,
                    Err(_) => {
                        self.complete(hash, Status::Timeout);
                        continue;
                    }
                }
            };
            match joined.unwrap() {
                Ok(Observation::Hash(hash, status)) => self.complete(hash, status),
                Ok(Observation::Block(Ok((height, results)))) => {
                    self.head = Some(height);
                    for (hash, success) in results {
                        if let Some(watch) = self.watches.get_mut(&hash) {
                            if watch.deadline.is_some() {
                                self.complete(hash, success.into());
                            } else {
                                watch.early = Some(success);
                            }
                        }
                    }
                }
                Ok(Observation::Block(Err(err))) => self.fail(err),
                Err(err) => self.fail(err.to_string()),
            }
        }
    }

    fn fail(&mut self, err: String) {
        self.tasks = JoinSet::new();
        self.failure = Some(err.clone());
        // Preserve in-flight requests until their RPC outcomes
        // arrive. A failed scanner cannot vouch for later blocks.
        while let Some(&(_, hash)) = self.deadlines.first() {
            self.complete(hash, Status::Error(err.clone()));
        }
    }
}

/// A missing block is still pending. Never skip forward to the latest block.
async fn next_block(rpc: &HttpClient, head: u64) -> Result<(u64, HashMap<B256, bool>), String> {
    let next = head.checked_add(1).ok_or("receipt height overflow")?;
    let height = format!("{next:#x}");
    loop {
        let rows: Option<Vec<BlockReceipt>> = rpc
            .request("eth_getBlockReceipts", [&height])
            .await
            .map_err(|e| format!("eth_getBlockReceipts failed ({e})"))?;
        if let Some(rows) = rows {
            return Ok((next, statuses(&height, rows)?));
        }
        sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_refresh_never_skips_an_unanswered_submission_or_rewinds() {
        let timeout = Duration::from_secs(1);
        let rpc =
            axion_sednaload::client::build_rpc_client("http://127.0.0.1:9000", timeout).unwrap();
        let mut receipts = Receipts::new(rpc, timeout, Some(10));
        receipts.advance_idle_head(90);
        receipts.advance_idle_head(80);
        assert_eq!(receipts.head, Some(90));
        receipts.watch(B256::ZERO, 0);
        receipts.advance_idle_head(100);
        assert_eq!(receipts.head, Some(90));
    }

    #[test]
    fn block_receipts_reject_conflicts_and_malformed_rows() {
        let row = |status: &str| BlockReceipt {
            transaction_hash: format!("{:#x}", B256::ZERO),
            block_number: "0xc".into(),
            status: status.into(),
        };
        assert!(statuses("0xc", vec![row("0x1"), row("0x0")]).is_err());
        assert!(statuses("0xc", vec![row("1")]).is_err());
        assert!(statuses("0xd", vec![row("0x1")]).is_err());
        let mut bad = row("0x1");
        bad.transaction_hash = "0x00".into();
        assert!(statuses("0xc", vec![bad]).is_err());
    }
}
