//! WebSocket `eth_subscribe` / `eth_unsubscribe` handlers and head announcer.
//!
//! Owns the bounded head-announcement thread ([`announcer`]) and subscription
//! streams for `newHeads` and `newPendingTransactions`.
//!
//! Lock-order invariant: the announcer thread reads only immutable `Arc<Block>`
//! values from its bounded channel and never takes the chain lock; lagged
//! subscribers drop missed notifications without blocking block announcement.

use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;

use jsonrpsee::core::RegisterMethodError;
use jsonrpsee::RpcModule;
use serde_json::Value;
use tokio::sync::broadcast;

use crate::encoding::{block_json, data, invalid};
use crate::{Block, Calls, Chain, Rpc, CALLS};

/// The most head blocks waiting for the announcer thread.
pub(crate) const ANNOUNCED: usize = 4;

/// Starts the thread that publishes announced heads to `heads`, in order,
/// until the [`Rpc`] holding the returned sender is dropped.
pub(crate) fn announcer(heads: broadcast::Sender<Arc<Value>>) -> SyncSender<Arc<Block>> {
    let (announced, blocks) = sync_channel::<Arc<Block>>(ANNOUNCED);
    std::thread::Builder::new()
        .name("axion-announcer".into())
        .spawn(move || {
            for block in blocks {
                if heads.receiver_count() > 0 {
                    let _ = heads.send(Arc::new(block_json(&block, false)));
                }
            }
        })
        .expect("spawn the announcer thread");
    announced
}

pub(crate) fn register<C: Chain>(
    module: &mut RpcModule<Rpc<C>>,
) -> Result<(), RegisterMethodError> {
    module.register_subscription(
        "eth_subscribe",
        "eth_subscription",
        "eth_unsubscribe",
        |params, pending, rpc, _| async move {
            let mut given = params.sequence();
            let kind = given.next::<String>().ok();
            if kind.as_deref() == Some("newPendingTransactions") {
                if given.optional_next::<bool>().ok().flatten() == Some(true) {
                    let only = "newPendingTransactions sends hashes only";
                    pending.reject(invalid(only)).await;
                    return Ok(());
                }
                let mut sent = rpc.sent.subscribe();
                let sink = pending.accept().await?;
                let _live = CALLS.get().map(Calls::subscribed);
                loop {
                    tokio::select! {
                        () = sink.closed() => return Ok(()),
                        hash = sent.recv() => match hash {
                            Ok(hash) => {
                                sink.send(serde_json::value::to_raw_value(&data(&hash))?).await?
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {}
                            Err(broadcast::error::RecvError::Closed) => return Ok(()),
                        },
                    }
                }
            }
            if kind.as_deref() != Some("newHeads") {
                let only = "only newHeads and newPendingTransactions are supported";
                pending.reject(invalid(only)).await;
                return Ok(());
            }
            let mut heads = rpc.heads.subscribe();
            let sink = pending.accept().await?;
            let _live = CALLS.get().map(Calls::subscribed);
            loop {
                tokio::select! {
                    () = sink.closed() => return Ok(()),
                    head = heads.recv() => match head {
                        Ok(head) => sink.send(serde_json::value::to_raw_value(head.as_ref())?).await?,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    },
                }
            }
        },
    )?;
    Ok(())
}
