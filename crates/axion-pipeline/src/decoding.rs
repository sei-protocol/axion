//! Turns verified roads into ordered, decoded blocks using bounded queues.
//! Read-ahead clones saved rows under their lock, then reads without it;
//! snapshot proofs are handed off under the chain write lock.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axion_executor::{Dropped, Rows};
use axion_giga::block::{prevrandao, unix_nanos, Block, Decoded, Network};
use axion_p2p::autobahn::{LaneId, LaneRange};
use axion_p2p::follow::{Epochs, Follower, RoadBlock};
use axion_rpc::Rpc;
use rayon::ThreadPool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::chain::Chain;
use crate::failure::invalid;
use crate::metrics::{Metrics, Stage, METRICS};
use crate::pools::decode_apart;
use axion_admission::Senders;

/// How long a peer may go without finalising a road before trying another.
pub(super) const STALL: Duration = Duration::from_secs(60);

/// Roads decoded ahead of the one executing.
pub(super) const DECODED_AHEAD: usize = 4;

/// Roads fetched and verified ahead of transaction decoding, so lane-block
/// fetches overlap sender recovery on high-latency links.
const FETCHED_AHEAD: usize = 4;

/// A verified header lists lanes in key order. Advancing a lane counts once,
/// even for several blocks or a block with no transactions. An unchanged
/// frontier counts for nothing, regardless of who signed the CommitQC.
pub(super) fn producer_keys(ranges: &[LaneRange]) -> Result<Vec<[u8; 32]>> {
    let mut keys = Vec::with_capacity(ranges.len());
    for range in ranges {
        match (range.first, range.next) {
            (Some(first), Some(next)) if first == next => continue,
            (Some(first), Some(next)) if first < next => {}
            _ => return Err(invalid("invalid production lane range")),
        }
        let key = range
            .lane_id
            .as_ref()
            .and_then(|lane| lane.validator.as_ref())
            .and_then(|key| key.ed25519.as_deref())
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| invalid("invalid production lane key"))?;
        keys.push(key);
    }
    keys.dedup();
    Ok(keys)
}

/// The block a road orders, its lanes' transactions in order.
pub(super) fn road_block(road: RoadBlock) -> Result<Block> {
    let index = road.road.index();
    let t = road.road.header.timestamp.as_ref();
    let (seconds, nanos) = t
        .and_then(|t| t.seconds.zip(t.nanos))
        .ok_or_else(|| invalid(format!("road {index} has no timestamp")))?;
    let (timestamp, nanos) = u64::try_from(seconds)
        .ok()
        .zip(u32::try_from(nanos).ok().filter(|&n| n < 1_000_000_000))
        .ok_or_else(|| {
            invalid(format!(
                "road {index} timestamp {seconds}s {nanos}ns out of range"
            ))
        })?;
    let txs = road
        .blocks
        .into_iter()
        .flat_map(|b| b.payload.map(|p| p.txs).unwrap_or_default())
        .collect();
    Ok(Block {
        height: index,
        timestamp,
        time_nanos: unix_nanos(timestamp, nanos),
        prevrandao: prevrandao(timestamp, nanos),
        hash: road.road.hash,
        txs,
    })
}

/// The lane each of a road's lane blocks extends and how many transactions the
/// block has, in the order [`road_block`] takes them.
pub(super) fn lane_txs(road: &RoadBlock) -> Vec<(LaneId, usize)> {
    let lane = |b: &axion_p2p::autobahn::Block| {
        let lane = b.header.as_ref().and_then(|h| h.lane_id.clone());
        let txs = b.payload.as_ref().map_or(0, |p| p.txs.len());
        (lane.unwrap_or_default(), txs)
    };
    road.blocks.iter().map(lane).collect()
}

/// Upper bound on deferred gas from declared lane totals. The payload hash
/// commits to them but does not certify their accuracy. Missing totals leave
/// no headroom.
#[cfg(feature = "sedna")]
pub fn sedna_headroom(limit: u64, blocks: &[axion_p2p::autobahn::Block]) -> u64 {
    let reserved = blocks.iter().try_fold(0u64, |sum, block| {
        let p = block.payload.as_ref()?;
        Some(sum.saturating_add(p.total_gas_wanted?.max(p.total_gas_estimated?)))
    });
    limit.saturating_sub(reserved.unwrap_or(u64::MAX))
}

/// Bound headroom independently of lane estimates. Use the same EIP-2718
/// parser as axion-evm-tx without recovering senders. Unsupported encodings
/// (including wide fees) defer older work without changing normal execution.
#[cfg(feature = "sedna")]
fn content_headroom(mut gas: u64, block: &Block, lanes: &[(LaneId, usize)]) -> Option<u64> {
    use alloy_consensus::{Transaction, TxEnvelope};
    use alloy_eips::eip2718::Decodable2718;

    let mut txs = block.txs.as_slice();
    for (lane, count) in lanes {
        let key = sedna_lane_key(lane)?;
        let (current, rest) = txs.split_at_checked(*count)?;
        txs = rest;
        for raw in current {
            let limit = if axion_sedna::is_sedna_bundle(raw) {
                // Count every reservation. The accumulator verifies signatures
                // and with_sedna checks the reconstructed transaction's limit.
                let bundle = axion_sedna::Bundle::decode(raw).ok()?;
                if bundle.lane != key {
                    return None;
                }
                bundle.header.pre.gas_limit
            } else {
                let mut bytes = raw.as_slice();
                let tx = TxEnvelope::decode_2718(&mut bytes).ok()?;
                if !bytes.is_empty() || matches!(tx, TxEnvelope::Eip4844(_)) {
                    return None;
                }
                tx.gas_limit()
            };
            gas = gas.checked_sub(limit)?;
            if gas == 0 {
                return Some(0);
            }
        }
    }
    txs.is_empty().then_some(gas)
}

/// The lane that committed transaction `index` of a road whose [`lane_txs`] are
/// `lanes`, as `<validator key>@e<epoch it joined>`.
pub(super) fn lane_of(lanes: &[(LaneId, usize)], mut index: usize) -> String {
    for (lane, txs) in lanes {
        if index < *txs {
            let key = lane.validator.as_ref().and_then(|k| k.ed25519.as_deref());
            let joined = lane.joined.unwrap_or_default();
            return format!("{}@e{joined}", hex::encode(key.unwrap_or_default()));
        }
        index -= txs;
    }
    String::new()
}

/// Counts and logs the transactions a road drops because they do not decode,
/// each of them at debug level, with the lane that committed it.
pub(super) fn report_dropped(road: u64, dropped: &[Dropped], lanes: &[(LaneId, usize)]) {
    let Some(first) = dropped.first() else {
        return;
    };
    METRICS
        .dropped
        .fetch_add(dropped.len() as u64, Ordering::Relaxed);
    tracing::warn!(
        target: "axion::dropped",
        road,
        dropped = dropped.len(),
        first_index = first.index,
        first_lane = lane_of(lanes, first.index),
        first_error = ?first.reason,
        "road dropped transactions that do not decode"
    );
    if tracing::enabled!(target: "axion::dropped", tracing::Level::DEBUG) {
        for tx in dropped {
            tracing::debug!(
                target: "axion::dropped",
                road,
                index = tx.index,
                lane = lane_of(lanes, tx.index),
                error = ?tx.reason,
                "road dropped a transaction that does not decode"
            );
        }
    }
}

/// When each of a road's lane blocks was created, since the Unix epoch.
pub(super) fn lane_created(road: &RoadBlock) -> Vec<Duration> {
    let created = |b: &axion_p2p::autobahn::Block| {
        let t = b.payload.as_ref()?.created_at.as_ref()?;
        Some(Duration::new(
            t.seconds?.try_into().ok()?,
            t.nanos?.try_into().ok()?,
        ))
    };
    road.blocks.iter().filter_map(created).collect()
}

/// The FullCommitQC and lane blocks of a road, to prove a snapshot with.
pub(super) type Proving = (
    axion_p2p::autobahn::FullCommitQc,
    Vec<axion_p2p::autobahn::Block>,
);

/// A decoded road, what proves it, when its lane blocks were created, and when it arrived.
pub(super) type Fetched = (Decoded, Option<Proving>, Vec<Duration>, Instant);

/// Hands the producer of snapshots what proves `road`, if it came with it,
/// and queues when its lane blocks were created and when the road arrived.
pub(super) fn keep_proving(
    rpc: &Rpc<Chain>,
    (road, proving, created, received): Fetched,
    executing: &mut VecDeque<(u64, Vec<Duration>, Instant)>,
) -> Decoded {
    executing.push_back((road.block().height, created, received));
    if let Some((qc, blocks)) = proving {
        let mut guard = rpc.chain_mut();
        let chain = &mut *guard;
        let height = road.block().height;
        match (&mut chain.snapshots, &mut chain.state_sync) {
            (Some(s), Some(ss)) => {
                s.verified(height, qc.clone(), blocks.clone());
                ss.verified(height, qc, blocks);
            }
            (Some(s), None) => s.verified(height, qc, blocks),
            (None, Some(ss)) => ss.verified(height, qc, blocks),
            (None, None) => {}
        }
    }
    road
}

/// Fetches roads from `follower` and decodes their transactions ahead of
/// execution, until `roads` closes or a road fails to arrive. Those of every
/// `snapshot_every`th road come with what proves them.
#[cfg_attr(feature = "sedna", allow(clippy::too_many_arguments))]
pub(super) async fn decode_roads<E: Epochs + Send + Sync + 'static>(
    mut follower: Follower<E>,
    network: Network,
    #[cfg(feature = "sedna")] accumulator: axion_sedna::Accumulator,
    snapshot_every: Option<u64>,
    senders: Arc<Senders>,
    recoverer: Arc<ThreadPool>,
    saved_rows: SavedRows,
    roads: mpsc::Sender<Result<Fetched>>,
) {
    let (fetched_tx, mut fetched_rx) = mpsc::channel(FETCHED_AHEAD);
    #[cfg(feature = "sedna")]
    let (activation, gas_limit) = (network.sedna_height, network.gas_limit);
    let track_production = network.production_window().is_some();
    let _fetching = Aborting(tokio::spawn(async move {
        loop {
            let started = Instant::now();
            let fetched = tokio::time::timeout(STALL, follower.next()).await;
            let arrived = follower.arrived().unwrap_or(started);
            Metrics::add_nanos(&METRICS.decode_road_wait_nanos, arrived - started);
            Metrics::add_nanos(&METRICS.decode_blocks_wait_nanos, arrived.elapsed());
            let block = match fetched {
                Ok(road) => road.and_then(|road| {
                    let received = Instant::now();
                    let now = SystemTime::now().duration_since(UNIX_EPOCH);
                    let index = road.road.index();
                    let span = tracing::debug_span!(
                        target: "axion_follow",
                        "road",
                        stage = "decode",
                        road = index,
                        epoch = road.road.header.epoch_index
                    );
                    let created = lane_created(&road);
                    if let Ok(now) = now {
                        METRICS.receive_latency.observe(&created, now);
                    }
                    let snapshotted = snapshot_every.is_some_and(|e| index.is_multiple_of(e));
                    let proving = snapshotted.then(|| (road.qc.clone(), road.blocks.clone()));
                    let lanes = lane_txs(&road);
                    #[cfg(feature = "sedna")]
                    let lanes = {
                        let headroom = if activation.is_some_and(|start| index >= start) {
                            sedna_headroom(gas_limit, &road.blocks)
                        } else {
                            0
                        };
                        (lanes, headroom)
                    };
                    let producers = track_production
                        .then(|| producer_keys(&road.road.header.lane_ranges))
                        .transpose()?;
                    Ok((
                        road_block(road)?,
                        lanes,
                        producers,
                        proving,
                        created,
                        received,
                        span,
                    ))
                }),
                Err(_) => Err(Error::new(ErrorKind::TimedOut, "no road for a minute")),
            };
            let failed = block.is_err();
            if fetched_tx.send(block).await.is_err() || failed {
                return;
            }
        }
    }));
    #[cfg(feature = "sedna")]
    let sedna = Arc::new(Mutex::new(accumulator));
    while let Some(block) = fetched_rx.recv().await {
        let decoded = match block {
            Ok((block, lanes, producers, proving, created, received, span)) => {
                let (network, senders) = (network.clone(), senders.clone());
                let (recoverer, saved_rows) = (recoverer.clone(), saved_rows.clone());
                let queue = roads.clone();
                #[cfg(feature = "sedna")]
                let sedna_acc = Arc::clone(&sedna);
                let decoded = tokio::task::spawn_blocking(move || {
                    let _span = span.entered();
                    let started = Instant::now();
                    let take = |hash: &[u8; 32]| senders.take(hash);
                    #[cfg(feature = "sedna")]
                    let (lanes, headroom) = lanes;
                    #[cfg(feature = "sedna")]
                    let (mut decoded, lanes) = if network.sedna_active(block.height) {
                        let mut lanes = lanes;
                        let decoded = recoverer.install(|| {
                            let mut acc = sedna_acc.lock().unwrap_or_else(PoisonError::into_inner);
                            decode_sedna(&network, block, &mut lanes, &mut acc, headroom, &take)
                        });
                        (decoded, lanes)
                    } else {
                        (decode_apart(&recoverer, &network, block, &take), lanes)
                    };
                    #[cfg(not(feature = "sedna"))]
                    let mut decoded = decode_apart(&recoverer, &network, block, &take);
                    if let Some(keys) = producers {
                        decoded = decoded.with_producers(keys);
                    }
                    report_dropped(decoded.block().height, decoded.dropped(), &lanes);
                    // With no decoded road queued, execution waits on decoding,
                    // so reading ahead would only take recovering threads from
                    // the next road.
                    let ahead = queue.capacity() < queue.max_capacity();
                    let saved = saved_rows
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                        .filter(|_| ahead);
                    if let Some(rows) = saved {
                        read_ahead(&recoverer, &*rows, &decoded);
                    }
                    let elapsed = started.elapsed();
                    Metrics::add_nanos(&METRICS.decode_nanos, elapsed);
                    METRICS.observe_stage(Stage::Decode, elapsed);
                    decoded
                });
                decoded
                    .await
                    .map(|d| (d, proving, created, received))
                    .map_err(invalid)
            }
            Err(e) => Err(e),
        };
        let failed = decoded.is_err();
        let started = Instant::now();
        let sent = roads.send(decoded).await;
        Metrics::add_nanos(&METRICS.decode_room_wait_nanos, started.elapsed());
        if sent.is_err() || failed {
            return;
        }
    }
}

/// Read only the applied head. Each connection owns its speculative changes,
/// so dropping a peer also discards any decoded but unapplied roads.
#[cfg(feature = "sedna")]
pub fn restore_sedna(
    network: &Network,
    state: &axion_executor::FlatState,
    next: u64,
) -> std::result::Result<axion_sedna::Accumulator, String> {
    use axion_giga::block::SEDNA_STORE;
    use axion_state_layout::flat;
    network.check_sedna_state(state, next)?;
    if !network.sedna_active(next.saturating_sub(1)) {
        return Ok(axion_sedna::Accumulator::new(0));
    }
    axion_sedna::Accumulator::restore(0, next, |key| {
        let physical = flat::physical_key(SEDNA_STORE, key).1;
        let row = state.row(&physical).map_err(|e| e.to_string())?;
        row.map(|row| {
            row.1
                .get(flat::value_header(0).len()..)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| "truncated Sedna row".to_owned())
        })
        .transpose()
    })
}

/// Keep the accumulator delta with the decoded road through pipelined planning,
/// sealing and applying. Never publish speculative state through RPC or saves.
/// Pass [`sedna_headroom`] from the original lane blocks before flattening.
#[cfg(feature = "sedna")]
pub fn decode_sedna(
    network: &Network,
    mut block: Block,
    lanes: &mut Vec<(LaneId, usize)>,
    acc: &mut axion_sedna::Accumulator,
    headroom: u64,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> Decoded {
    use axion_state_layout::flat::Write;
    if !network.sedna_active(block.height) {
        return axion_giga::block::decode_with(network, block, known);
    }
    let headroom = if headroom > 0 && acc.has_deferred() {
        headroom.min(content_headroom(network.gas_limit, &block, lanes).unwrap_or(0))
    } else {
        headroom
    };
    let outcome = resolve_sedna_road(acc, &mut block, lanes, headroom);
    let changes = acc
        .take_changes()
        .into_iter()
        .map(|row| Write {
            key: row.key,
            value: row.value,
        })
        .collect();
    let gas: Vec<_> = outcome.decoded.iter().map(|tx| tx.gas_limit).collect();
    axion_giga::block::decode_with(network, block, known).with_sedna(changes, &gas)
}

/// Partitions `block.txs` into plain EVM transactions and `0x7e`-prefixed
/// Sedna bundles, ingests the bundles into `acc` in finalized `(lane, pos)`
/// order, updates `lanes` counts for dropped-tx attribution, and appends newly
/// reconstructed EVM payloads back into `block.txs` so they flow into Axion's
/// standard SIP-6 `Cut::order`.
#[cfg(feature = "sedna")]
pub fn resolve_sedna_road(
    acc: &mut axion_sedna::Accumulator,
    block: &mut Block,
    lanes: &mut Vec<(LaneId, usize)>,
    headroom: u64,
) -> axion_sedna::RoadOutcome {
    if !acc.has_deferred()
        && !block
            .txs
            .iter()
            .any(|raw| axion_sedna::is_sedna_bundle(raw))
    {
        return axion_sedna::RoadOutcome {
            expired: acc.prune_expired(block.height),
            ..Default::default()
        };
    }

    // Each verified lane header owns exactly its original range. A missing
    // header or a short range must never transfer a bundle to another lane.
    let mut txs = block.txs.iter();
    let mut bundles = Vec::new();
    let mut invalid = 0;
    for (lane, count) in lanes.iter_mut() {
        let key = sedna_lane_key(lane);
        for raw in txs.by_ref().take(std::mem::take(count)) {
            if !axion_sedna::is_sedna_bundle(raw) {
                *count += 1;
            } else if let Some(key) = key {
                bundles.push((key, raw.as_slice()));
            } else {
                invalid += 1;
            }
        }
    }
    let mut unmapped_plain = 0;
    for raw in txs {
        if axion_sedna::is_sedna_bundle(raw) {
            invalid += 1;
        } else {
            unmapped_plain += 1;
        }
    }
    if unmapped_plain > 0 {
        lanes.push((LaneId::default(), unmapped_plain));
    }
    let mut outcome = acc.ingest_road_with_headroom(block.height, &bundles, headroom);
    outcome.dropped_invalid += invalid;
    block.txs.retain(|raw| !axion_sedna::is_sedna_bundle(raw));
    block
        .txs
        .extend(outcome.decoded.iter().map(|tx| tx.payload.clone()));
    if !outcome.decoded.is_empty() {
        lanes.push((LaneId::default(), outcome.decoded.len()));
    }
    outcome
}

#[cfg(feature = "sedna")]
fn sedna_lane_key(lane: &LaneId) -> Option<axion_sedna::LaneKey> {
    lane.joined?;
    lane.validator.as_ref()?.ed25519.as_deref()?.try_into().ok()
}

/// Aborts a task when dropped.
pub(super) struct Aborting<T>(pub(super) JoinHandle<T>);

impl<T> Drop for Aborting<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The saved rows a state reads through, once a save or a restart has put
/// them under it.
pub type SavedRows = Arc<Mutex<Option<Arc<dyn Rows>>>>;

/// Reads the account and code rows of `road`'s senders and recipients from
/// `rows` on `recoverer`, so the saved rows keep them in memory before the
/// road executes and its execution does not wait on the disk for them.
pub(super) fn read_ahead(recoverer: &ThreadPool, rows: &dyn Rows, road: &Decoded) {
    use axion_state_layout::flat::{account_row_key, code_row_key};
    use rayon::prelude::*;
    recoverer.install(|| {
        road.txs().par_iter().for_each(|tx| {
            for address in std::iter::once(tx.sender).chain(tx.to()) {
                // A row that fails to read here fails again when execution reads it.
                let _ = rows.get(&account_row_key(&address));
                let _ = rows.get(&code_row_key(&address));
            }
        })
    });
}
