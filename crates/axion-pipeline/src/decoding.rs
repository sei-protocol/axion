//! Turns verified roads into ordered, decoded blocks using bounded queues.
//! Read-ahead clones saved rows under their lock, then reads without it;
//! snapshot proofs are handed off under the chain write lock.

use std::collections::VecDeque;
use std::io::{Error, Result};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axion_executor::{Dropped, Rows};
pub use axion_giga::block::RoadGas;
#[cfg(feature = "sedna")]
use axion_giga::block::{gas_after_retries, GasTurn};
use axion_giga::block::{prevrandao, unix_nanos, Block, Decoded, Network};
use axion_p2p::autobahn::{LaneId, LaneRange};
use axion_p2p::follow::{Epochs, Follower, RoadBlock};
use axion_p2p::rewards::{Evidence, MAX_LANE_BYTES, MAX_LANE_RECORDS};
use axion_rpc::Rpc;
use rayon::ThreadPool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::chain::Chain;
use crate::failure::invalid;
use crate::metrics::{Metrics, Stage, METRICS};
use crate::pools::decode_apart;
use axion_admission::Senders;

/// Initial no-progress timeout before trying another peer when alternatives exist.
pub(super) const MIN_STALL: Duration = Duration::from_secs(8);

/// Maximum wait without a road or AppQC before trying another peer.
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

/// Give every advancing lane an independent budget on each road. Lane
/// blocks arrive in the verified header's lane and prefix order. Multiple
/// blocks by one producer cannot consume another lane's verification quota.
pub fn committed_evidence(
    blocks: &mut [axion_p2p::autobahn::Block],
    enabled: bool,
) -> Result<Option<Vec<Vec<u8>>>> {
    let mut selected = Vec::new();
    let mut previous = None;
    let (mut records, mut bytes) = (0, 0);
    for block in blocks {
        let Some(payload) = &mut block.payload else {
            continue;
        };
        if payload.reward_evidence.is_empty() {
            continue;
        }
        if !enabled {
            return Err(invalid("reward evidence on a chain without participation"));
        }
        let lane = block
            .header
            .as_ref()
            .and_then(|h| h.lane_id.as_ref())
            .ok_or_else(|| invalid("reward evidence without a lane"))?;
        if previous != Some(lane) {
            previous = Some(lane);
            records = 0;
            bytes = 0;
        }
        for record in std::mem::take(&mut payload.reward_evidence) {
            if records == MAX_LANE_RECORDS || bytes + record.len() > MAX_LANE_BYTES {
                // Stop at the first record that does not fit, including
                // when this lane advances several blocks in one cut.
                records = MAX_LANE_RECORDS;
                break;
            }
            records += 1;
            bytes += record.len();
            selected.push(record);
        }
    }
    Ok(enabled.then_some(selected))
}

/// Use the same verified lane data before and after Sedna activation.
/// Decode individual records on the blocking worker, outside the fetch task.
fn with_activity(
    mut decoded: Decoded,
    producers: Option<Vec<[u8; 32]>>,
    evidence: Option<Vec<Vec<u8>>>,
) -> Decoded {
    if let Some(keys) = producers {
        decoded = decoded.with_producers(keys);
    }
    if let Some(records) = evidence {
        decoded = decoded.with_reward_evidence(
            records
                .iter()
                .filter_map(|b| Evidence::from_bytes(b))
                .collect(),
        );
    }
    decoded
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
        let height = road.block().height;
        if let Some(ss) = &mut guard.state_sync {
            ss.verified(height, qc, blocks);
        }
    }
    road
}

type LaneCounts = Vec<(LaneId, usize)>;

enum DecodeInput {
    Raw(Block, LaneCounts),
    #[cfg(feature = "sedna")]
    Prepared(Box<PreparedSedna>, Duration),
    #[cfg(feature = "sedna")]
    Folded(Box<FoldedSedna>, Duration),
}

struct Incoming {
    input: DecodeInput,
    producers: Option<Vec<[u8; 32]>>,
    evidence: Option<Vec<Vec<u8>>>,
    proving: Option<Proving>,
    created: Vec<Duration>,
    received: Instant,
    span: tracing::Span,
}

/// Reserve the one output slot *before* taking the next input. This
/// bounds the work in flight, not just the number of completed results.
#[cfg(feature = "sedna")]
async fn prepare_ahead<T, F>(
    mut raw: mpsc::Receiver<Result<T>>,
    prepared: mpsc::Sender<Result<T>>,
    mut prepare: impl FnMut(T) -> F,
) where
    F: std::future::Future<Output = Result<T>>,
{
    while let Ok(slot) = prepared.reserve().await {
        let next = match raw.recv().await {
            Some(Ok(item)) => prepare(item).await,
            Some(Err(e)) => Err(e),
            None => return,
        };
        let failed = next.is_err();
        slot.send(next);
        if failed {
            return;
        }
    }
}

/// Fetches roads from `follower` and decodes their transactions ahead of
/// execution, until `roads` closes or a road fails to arrive. Those of every
/// `snapshot_every`th road come with what proves them.
#[cfg_attr(feature = "sedna", allow(clippy::too_many_arguments))]
pub(super) async fn decode_roads<E: Epochs + Send + Sync + 'static>(
    mut follower: Follower<E>,
    network: Network,
    #[cfg(feature = "sedna")] accumulator: axion_sedna::Accumulator,
    #[cfg(feature = "sedna")] ledger: Arc<Rpc<Chain>>,
    #[cfg(feature = "sedna")] mut applied: tokio::sync::watch::Receiver<u64>,
    snapshot_every: Option<u64>,
    senders: Arc<Senders>,
    recoverer: Arc<ThreadPool>,
    saved_rows: SavedRows,
    roads: mpsc::Sender<Result<Fetched>>,
) {
    // With only one recovery worker, preparing the next cut can only
    // delay ingestion on a busy pool. Keep all four fetch slots then.
    #[cfg(feature = "sedna")]
    let overlap = network.sedna_height.is_some() && recoverer.current_num_threads() > 1;
    #[cfg(feature = "sedna")]
    let fetch_slots = FETCHED_AHEAD - usize::from(overlap);
    #[cfg(not(feature = "sedna"))]
    let fetch_slots = FETCHED_AHEAD;
    let (fetched_tx, mut fetched_rx) = mpsc::channel(fetch_slots);
    let track_production = network.production_window().is_some();
    let score = network.participation().is_some();
    let _fetching = Aborting(tokio::spawn(async move {
        loop {
            let started = Instant::now();
            let fetched = follower.next().await;
            let arrived = follower.arrived().unwrap_or(started);
            Metrics::add_nanos(&METRICS.decode_road_wait_nanos, arrived - started);
            Metrics::add_nanos(&METRICS.decode_blocks_wait_nanos, arrived.elapsed());
            let block = fetched.and_then(|mut road| {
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
                // Keep the proof intact before moving records out of the cut.
                let evidence = committed_evidence(&mut road.blocks, score)?;
                let lanes = lane_txs(&road);
                let producers = track_production
                    .then(|| producer_keys(&road.road.header.lane_ranges))
                    .transpose()?;
                Ok(Incoming {
                    input: DecodeInput::Raw(road_block(road)?, lanes),
                    producers,
                    evidence,
                    proving,
                    created,
                    received,
                    span,
                })
            });
            let failed = block.is_err();
            if fetched_tx.send(block).await.is_err() || failed {
                return;
            }
        }
    }));
    #[cfg(feature = "sedna")]
    let ingress = Arc::clone(&ledger.chain().sedna_ingress);
    #[cfg(feature = "sedna")]
    let sedna = Arc::new(Mutex::new(
        accumulator.with_ingress_cache(Arc::clone(&ingress)),
    ));
    #[cfg(feature = "sedna")]
    let mut inline = network.sedna_height.map(|_| {
        let network = network.clone();
        let senders = Arc::clone(&senders);
        let recoverer = Arc::clone(&recoverer);
        // Keep only stateless work here. The consumer still owns every
        // parent read, budget decision and accumulator update in road order.
        move |mut road: Incoming| {
            let network = network.clone();
            let ingress = Arc::clone(&ingress);
            let senders = Arc::clone(&senders);
            let recoverer = Arc::clone(&recoverer);
            async move {
                if let DecodeInput::Raw(block, lanes) = road.input {
                    if !network.sedna_active(block.height) {
                        road.input = DecodeInput::Raw(block, lanes);
                        return Ok(road);
                    }
                    let span = road.span.clone();
                    road.input = tokio::task::spawn_blocking(move || {
                        let _span = span.entered();
                        let started = Instant::now();
                        let prepared = recoverer.install(|| {
                            prepare_sedna(&network, block, lanes, &ingress, &|hash| {
                                senders.take(hash)
                            })
                        });
                        DecodeInput::Prepared(Box::new(prepared), started.elapsed())
                    })
                    .await
                    .map_err(invalid)?;
                }
                Ok(road)
            }
        }
    });
    #[cfg(feature = "sedna")]
    let _preparing = if overlap {
        inline.take().map(|prepare| {
            let (tx, rx) = mpsc::channel(1);
            let raw = std::mem::replace(&mut fetched_rx, rx);
            Aborting(tokio::spawn(prepare_ahead(raw, tx, prepare)))
        })
    } else {
        None
    };
    while let Some(block) = fetched_rx.recv().await {
        #[cfg(feature = "sedna")]
        let block = match (&inline, block) {
            (Some(prepare), Ok(road)) => prepare(road).await,
            (_, block) => block,
        };
        #[cfg(feature = "sedna")]
        let block = match block {
            Ok(road) => {
                match wait_for_sedna_parent(road, &sedna, &mut applied, &recoverer, &network).await
                {
                    Ok(Some(road)) => Ok(road),
                    Ok(None) => return,
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        };
        let decoded = match block {
            Ok(Incoming {
                input,
                producers,
                evidence,
                proving,
                created,
                received,
                span,
            }) => {
                let (network, senders) = (network.clone(), senders.clone());
                let (recoverer, saved_rows) = (recoverer.clone(), saved_rows.clone());
                let queue = roads.clone();
                #[cfg(feature = "sedna")]
                let (sedna, ledger) = (Arc::clone(&sedna), Arc::clone(&ledger));
                tokio::task::spawn_blocking(move || {
                    let _span = span.entered();
                    let started = Instant::now();
                    let take = |hash: &[u8; 32]| senders.take(hash);
                    let (decoded, lanes, prep_elapsed) = match input {
                        DecodeInput::Raw(block, lanes) => (
                            decode_apart(&recoverer, &network, block, &take),
                            lanes,
                            Duration::ZERO,
                        ),
                        #[cfg(feature = "sedna")]
                        DecodeInput::Prepared(prepared, elapsed) => {
                            let (decoded, lanes) = recoverer
                                .install(|| {
                                    let mut acc =
                                        sedna.lock().unwrap_or_else(PoisonError::into_inner);
                                    prepared.finish_inner(
                                        &network,
                                        &mut acc,
                                        ledger.as_ref(),
                                        &take,
                                        true,
                                    )
                                })
                                .map_err(invalid)?;
                            (decoded, lanes, elapsed)
                        }
                        #[cfg(feature = "sedna")]
                        DecodeInput::Folded(folded, elapsed) => {
                            let (decoded, lanes, acc) = recoverer
                                .install(|| {
                                    folded.finish_inner(&network, ledger.as_ref(), &take, true)
                                })
                                .map_err(invalid)?;
                            *sedna.lock().unwrap_or_else(PoisonError::into_inner) = acc;
                            (decoded, lanes, elapsed)
                        }
                    };
                    let decoded = with_activity(decoded, producers, evidence);
                    report_dropped(decoded.block().height, decoded.dropped(), &lanes);
                    // When execution waits on decoding, leave recovery threads
                    // free for the next road instead of reading ahead.
                    let ahead = queue.capacity() < queue.max_capacity();
                    let saved = saved_rows
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                        .filter(|_| ahead);
                    if let Some(rows) = saved {
                        read_ahead(&recoverer, &*rows, &decoded);
                    }
                    let elapsed = prep_elapsed + started.elapsed();
                    Metrics::add_nanos(&METRICS.decode_nanos, elapsed);
                    METRICS.observe_stage(Stage::Decode, elapsed);
                    Ok::<_, Error>((decoded, proving, created, received))
                })
                .await
                .map_err(invalid)
                .and_then(|r| r)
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
    network.check_sedna_state(state, next)?;
    if !network.sedna_active(next.saturating_sub(1)) {
        return Ok(axion_sedna::Accumulator::new());
    }
    axion_sedna::Accumulator::restore(next, |key| read_sedna_row(state, key))
}

#[cfg(feature = "sedna")]
pub(super) fn read_sedna_row(
    state: &axion_executor::FlatState,
    key: &[u8],
) -> std::result::Result<Option<Vec<u8>>, String> {
    use axion_giga::block::SEDNA_STORE;
    use axion_state_layout::flat;
    let physical = flat::physical_key(SEDNA_STORE, key).1;
    let row = state
        .view()
        .shared_row(&physical)
        .map_err(|e| e.to_string())?;
    row.map(|row| {
        row.value()
            .get(flat::value_header(0).len()..)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "truncated Sedna row".to_owned())
    })
    .transpose()
}

/// Read ordinary gas scheduling inputs from an applied parent without holding a chain lock over
/// signature verification, EVM decoding or elimination.
#[cfg(feature = "sedna")]
pub trait SednaLedger {
    fn read_parent<T>(
        &self,
        height: u64,
        read: impl FnOnce(&axion_executor::FlatState) -> std::result::Result<T, String>,
    ) -> std::result::Result<T, String>;
}

#[cfg(feature = "sedna")]
impl SednaLedger for axion_executor::FlatState {
    fn read_parent<T>(
        &self,
        _: u64,
        read: impl FnOnce(&Self) -> std::result::Result<T, String>,
    ) -> std::result::Result<T, String> {
        read(self)
    }
}

#[cfg(feature = "sedna")]
impl SednaLedger for Rpc<Chain> {
    fn read_parent<T>(
        &self,
        height: u64,
        read: impl FnOnce(&axion_executor::FlatState) -> std::result::Result<T, String>,
    ) -> std::result::Result<T, String> {
        let chain = self.chain();
        if chain.next != height {
            return Err("Sedna gas ledger is not the applied parent".into());
        }
        read(&chain.state)
    }
}

/// Keep the accumulator delta with the decoded road through pipelined planning,
/// sealing and applying. Never publish speculative state through RPC or saves.
#[cfg(feature = "sedna")]
pub fn decode_sedna(
    network: &Network,
    block: Block,
    lanes: &mut Vec<(LaneId, usize)>,
    acc: &mut axion_sedna::Accumulator,
    ledger: &impl SednaLedger,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> std::result::Result<Decoded, String> {
    if !network.sedna_active(block.height) {
        return Ok(axion_giga::block::decode_with(network, block, known));
    }
    let (plain, outcome) = resolve_sedna_road(network, block, lanes, acc, ledger, known)?;
    Ok(attach_sedna(
        network, plain, lanes, acc, outcome, known, false,
    ))
}

/// Keep one ID, commitment and set of pivotal shares per coded payload.
/// Only the EVM suffix expands, in payload ID order then member wire order.
#[cfg(feature = "sedna")]
fn attach_sedna(
    network: &Network,
    plain: Decoded,
    lanes: &mut Vec<(LaneId, usize)>,
    acc: &mut axion_sedna::Accumulator,
    mut outcome: axion_sedna::RoadOutcome,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
    live: bool,
) -> Decoded {
    use axion_state_layout::flat::Write;
    let changes = acc
        .take_changes()
        .into_iter()
        .map(|row| Write {
            key: row.key,
            value: row.value,
        })
        .collect();
    let limit = network.epochs.as_ref().map_or(network.gas_limit, |e| {
        network
            .gas_limit
            .min(e.params.max_gas_wanted)
            .min(e.params.max_gas)
    });
    let mut members = Vec::new();
    if !outcome.decoded.is_empty() {
        use rayon::prelude::*;

        // The indexed chunks keep payload ID order. Release each frame on
        // its worker once its members own their bytes, before EVM decoding.
        let expand = |chunk: &mut [axion_sedna::DecodedPayload]| {
            let mut rows = Vec::with_capacity(chunk.len());
            let mut invalid = 0;
            for tx in chunk {
                let payload = std::mem::take(&mut tx.payload);
                match axion_sedna::decode_microbatch(&payload, tx.gas_limit) {
                    Ok(None) if tx.gas_limit <= limit => {
                        rows.push((payload, tx.gas_limit, tx.expiry));
                    }
                    Ok(Some(items)) if items.iter().all(|(_, gas)| *gas <= limit) => {
                        rows.extend(
                            items
                                .into_iter()
                                .map(|(raw, gas)| (raw.to_vec(), gas, tx.expiry)),
                        );
                    }
                    // Never publish the valid prefix of a failed frame.
                    _ => invalid += 1,
                }
            }
            (rows, invalid)
        };
        // Singletons already own their bytes. Only schedule parallel copies
        // when there are at least two chunks' worth of tagged frames.
        const CHUNK: usize = 4;
        const MIN_FRAMES: usize = 2 * CHUNK;
        let frames = outcome
            .decoded
            .iter()
            .filter(|tx| axion_sedna::has_microbatch_tag(&tx.payload))
            .take(MIN_FRAMES)
            .count();
        if frames < MIN_FRAMES {
            let (rows, invalid) = expand(&mut outcome.decoded);
            members = rows;
            outcome.dropped_invalid += invalid;
        } else {
            let chunks: Vec<_> = outcome.decoded.par_chunks_mut(CHUNK).map(expand).collect();
            members.reserve(chunks.iter().map(|(rows, _)| rows.len()).sum());
            for (rows, invalid) in chunks {
                members.extend(rows);
                outcome.dropped_invalid += invalid;
            }
        }
        // Replace the envelope count with the exact number of raw EVM positions.
        lanes.pop();
        if !members.is_empty() {
            lanes.push((LaneId::default(), members.len()));
        }
    }
    if live {
        METRICS.record_sedna(&outcome);
    }
    plain.with_sedna_members(
        network,
        known,
        changes,
        members.into_iter(),
        outcome.remaining_gas,
    )
}

/// Partition plain transactions from `0x7e` Sedna candidates without touching
/// parent execution state.
#[cfg(feature = "sedna")]
fn split_sedna_block(
    mut block: Block,
    lanes: &mut Vec<(LaneId, usize)>,
) -> (Block, axion_sedna::PreparedRoad, usize) {
    if !block
        .txs
        .iter()
        .any(|raw| axion_sedna::is_sedna_bundle(raw))
    {
        let empty = axion_sedna::PreparedRoad::new(block.height, &[]);
        return (block, empty, 0);
    }

    // Borrow shards in place until preparation finishes. Only plain rows
    // need to move into the block that continues through execution.
    let mut original = std::mem::take(&mut block.txs);
    let mut txs = original.iter_mut();
    let mut refs = Vec::new();
    let mut invalid = 0;
    // Consume each original range separately so missing headers or short
    // ranges cannot attribute a bundle to the next validator.
    for (lane, count) in lanes.iter_mut() {
        let key = sedna_lane_key(lane);
        for raw in txs.by_ref().take(std::mem::take(count)) {
            if !axion_sedna::is_sedna_bundle(raw) {
                *count += 1;
                block.txs.push(std::mem::take(raw));
            } else if let Some(key) = key {
                refs.push((key, raw.as_slice()));
            } else {
                invalid += 1;
            }
        }
    }
    let mapped = block.txs.len();
    for raw in txs {
        if axion_sedna::is_sedna_bundle(raw) {
            invalid += 1;
        } else {
            block.txs.push(std::mem::take(raw));
        }
    }
    if block.txs.len() > mapped {
        lanes.push((LaneId::default(), block.txs.len() - mapped));
    }
    // Parse, deduplicate and bind IDs on the recovery pool while the
    // previous road is applying. Preserve the finalized lane order.
    let mut prepared = axion_sedna::PreparedRoad::new(block.height, &refs);
    // Both the applied-parent wait and the later gas calculation use
    // is_empty(). A road of structural rejects needs neither unless an
    // earlier payload is already waiting to be decoded.
    invalid += prepared.discard_if_all_rejected();
    (block, prepared, invalid)
}

/// The ordered consumer is the sole owner of this connection's accumulator.
/// While a parent is outstanding, fold the authenticated rows and preview
/// eligible payloads. Release the worker before waiting for the parent.
/// Cancellation discards the entire partial road.
#[cfg(feature = "sedna")]
async fn wait_for_sedna_parent(
    mut road: Incoming,
    sedna: &Mutex<axion_sedna::Accumulator>,
    applied: &mut tokio::sync::watch::Receiver<u64>,
    recoverer: &Arc<ThreadPool>,
    network: &Network,
) -> Result<Option<Incoming>> {
    let DecodeInput::Prepared(prepared, elapsed) = road.input else {
        return Ok(Some(road));
    };
    let height = prepared.plain.block().height;
    let plain = prepared.plain.txs().len();
    let bundles = prepared.has_bundles();
    let deferred = !bundles
        && sedna
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .has_deferred();
    let early =
        bundles && parent_required(height, bundles, plain, deferred) && *applied.borrow() < height;
    road.input = if early {
        let acc = std::mem::take(&mut *sedna.lock().unwrap_or_else(PoisonError::into_inner));
        let pool = Arc::clone(recoverer);
        let network = network.clone();
        let span = road.span.clone();
        tokio::task::spawn_blocking(move || {
            let _span = span.entered();
            let started = Instant::now();
            let folded = pool.install(|| {
                let mut folded = prepared.fold(acc);
                folded.predecode(&network);
                folded
            });
            DecodeInput::Folded(Box::new(folded), elapsed + started.elapsed())
        })
        .await
        .map_err(invalid)?
    } else {
        DecodeInput::Prepared(prepared, elapsed)
    };
    let ready = sedna_parent_ready(applied, height, bundles, plain, deferred).await;
    Ok(ready.then_some(road))
}

/// Payload-first roads need no parent reads. Retry-first solves must
/// budget against the applied parent's nonce queue even on shard-only roads.
#[cfg(feature = "sedna")]
fn parent_required(height: u64, has_bundles: bool, plain: usize, deferred: bool) -> bool {
    if !has_bundles && !deferred {
        return false;
    }
    match GasTurn::at(height) {
        GasTurn::Ordinary => plain != 0,
        GasTurn::Payloads => false,
        GasTurn::Retries => true,
    }
}

#[cfg(feature = "sedna")]
async fn sedna_parent_ready(
    applied: &mut tokio::sync::watch::Receiver<u64>,
    height: u64,
    has_bundles: bool,
    plain: usize,
    deferred: bool,
) -> bool {
    if !parent_required(height, has_bundles, plain, deferred) {
        return true;
    }
    let started = Instant::now();
    let ready = applied.wait_for(|&next| next >= height).await.is_ok();
    Metrics::add_nanos(&METRICS.sedna_parent_wait_nanos, started.elapsed());
    ready
}

#[cfg(feature = "sedna")]
fn finish_sedna_road(
    network: &Network,
    plain: Decoded,
    lanes: &mut Vec<(LaneId, usize)>,
    bundles: axion_sedna::PreparedRoad,
    invalid: usize,
    acc: &mut axion_sedna::Accumulator,
    ledger: &impl SednaLedger,
) -> std::result::Result<(Decoded, axion_sedna::RoadOutcome), String> {
    let height = plain.block().height;
    if bundles.is_empty() && !acc.has_deferred() {
        let outcome = axion_sedna::RoadOutcome {
            dropped_invalid: invalid,
            expired: acc.prune_expired(height),
            retained_ids: acc.retained_ids(),
            retained_symbol_bytes: acc.retained_symbol_bytes(),
            ..Default::default()
        };
        return Ok((plain, outcome));
    }
    let budget = sedna_budget(network, &plain, ledger)?;
    let mut outcome = acc.ingest_prepared_road(bundles, budget);
    record_suffix(lanes, &mut outcome, invalid);
    Ok((plain, outcome))
}

#[cfg(feature = "sedna")]
fn record_suffix(lanes: &mut LaneCounts, outcome: &mut axion_sedna::RoadOutcome, invalid: usize) {
    outcome.dropped_invalid += invalid;
    if !outcome.decoded.is_empty() {
        lanes.push((LaneId::default(), outcome.decoded.len()));
    }
}

#[cfg(feature = "sedna")]
fn sedna_budget(
    network: &Network,
    plain: &Decoded,
    ledger: &impl SednaLedger,
) -> std::result::Result<u64, String> {
    let height = plain.block().height;
    let budget = match GasTurn::at(height) {
        GasTurn::Payloads => network.gas_limit,
        GasTurn::Retries => ledger.read_parent(height, |state| {
            gas_after_retries(state.view(), height, network.gas_limit)
                .map_err(|e| format!("Sedna retry gas reservation failed: {e:?}"))
        })?,
        GasTurn::Ordinary if plain.txs().is_empty() => network.gas_limit,
        GasTurn::Ordinary => {
            let gas = ledger.read_parent(height, |state| {
                let schedule = axion_giga::block::scheduled_base_fees(state.view())
                    .map_err(|e| format!("Sedna base fee read failed: {e:?}"))?;
                let pq_active = network
                    .pq_active(state.view(), height)
                    .map_err(|e| format!("Sedna registry read failed: {e:?}"))?;
                Ok(RoadGas {
                    limit: network.gas_limit,
                    base_fee: schedule[1],
                    pq_active,
                })
            })?;
            gas.after_plain(plain.txs(), |sender| {
                ledger.read_parent(height, |state| {
                    state.nonce(&sender).map_err(|e| e.to_string())
                })
            })?
        }
    };
    Ok(budget)
}

/// A stateless decode ready for ordered ingestion against the applied parent.
#[cfg(feature = "sedna")]
pub struct PreparedSedna {
    plain: Decoded,
    lanes: LaneCounts,
    shards: Option<(axion_sedna::PreparedRoad, usize)>,
}

/// Decode ordinary transactions and authenticate each distinct shard before
/// the parent wait. No gas budget or checkpoint state is consumed here.
#[cfg(feature = "sedna")]
pub fn prepare_sedna(
    network: &Network,
    block: Block,
    mut lanes: Vec<(LaneId, usize)>,
    ingress: &axion_sedna::IngressCache,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> PreparedSedna {
    let (block, shards) = if network.sedna_active(block.height) {
        let (plain, mut bundles, invalid) = split_sedna_block(block, &mut lanes);
        bundles.authenticate(ingress);
        (plain, Some((bundles, invalid)))
    } else {
        (block, None)
    };
    PreparedSedna {
        plain: axion_giga::block::decode_with(network, block, known),
        lanes,
        shards,
    }
}

#[cfg(feature = "sedna")]
impl PreparedSedna {
    fn has_bundles(&self) -> bool {
        self.shards
            .as_ref()
            .is_some_and(|(bundles, _)| !bundles.is_empty())
    }

    /// Whether this road must read the applied parent to reserve solve gas.
    pub fn needs_parent(&self, acc: &axion_sedna::Accumulator) -> bool {
        self.shards.is_some()
            && parent_required(
                self.plain.block().height,
                self.has_bundles(),
                self.plain.txs().len(),
                acc.has_deferred(),
            )
    }

    /// Accept verified rows in finalized order before waiting for the
    /// applied parent. Use only with a disposable, connection-local accumulator.
    pub fn fold(mut self, accumulator: axion_sedna::Accumulator) -> FoldedSedna {
        let state = if self.has_bundles() {
            let (bundles, invalid) = self.shards.take().expect("nonempty shard list");
            Waiting::Folded(Box::new(accumulator.fold_road(bundles)), invalid)
        } else {
            Waiting::Unchanged(Box::new(accumulator))
        };
        FoldedSedna {
            prepared: self,
            state,
        }
    }

    /// Finish on the same network, in finalized order. Plain-only networks
    /// return the ordinary decode without touching accumulator state.
    pub fn finish(
        self,
        network: &Network,
        acc: &mut axion_sedna::Accumulator,
        ledger: &impl SednaLedger,
        known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
    ) -> std::result::Result<Decoded, String> {
        self.finish_inner(network, acc, ledger, known, false)
            .map(|(decoded, _)| decoded)
    }

    fn finish_inner(
        self,
        network: &Network,
        acc: &mut axion_sedna::Accumulator,
        ledger: &impl SednaLedger,
        known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
        live: bool,
    ) -> std::result::Result<(Decoded, LaneCounts), String> {
        let Self {
            plain,
            mut lanes,
            shards,
        } = self;
        let Some((bundles, invalid)) = shards else {
            return Ok((plain, lanes));
        };
        let started = Instant::now();
        let (plain, outcome) =
            finish_sedna_road(network, plain, &mut lanes, bundles, invalid, acc, ledger)?;
        let decoded = attach_sedna(network, plain, &mut lanes, acc, outcome, known, live);
        if live {
            METRICS.observe_sedna_decode(started.elapsed());
        }
        Ok((decoded, lanes))
    }
}

/// A speculative road which must be discarded on cancellation or parent error.
#[cfg(feature = "sedna")]
#[must_use]
pub struct FoldedSedna {
    prepared: PreparedSedna,
    state: Waiting,
}

#[cfg(feature = "sedna")]
enum Waiting {
    Folded(Box<axion_sedna::FoldedRoad>, usize),
    Unchanged(Box<axion_sedna::Accumulator>),
}

#[cfg(feature = "sedna")]
impl FoldedSedna {
    /// Overlap bounded reconstruction with parent execution. The results
    /// remain private until the actual gas reservation is known.
    pub fn predecode(&mut self, network: &Network) {
        if let Waiting::Folded(rows, _) = &mut self.state {
            let plain = &mut self.prepared.plain;
            let gas = match GasTurn::at(plain.block().height) {
                // Only the applied parent tells us which retries are due.
                // They can take the entire budget, so stop after folding.
                GasTurn::Retries => return,
                // Ordinary priority can charge at most this whole prefix.
                GasTurn::Ordinary => plain.txs().iter().fold(network.gas_limit, |left, tx| {
                    left.saturating_sub(tx.gas_limit())
                }),
                GasTurn::Payloads => network.gas_limit,
            };
            rows.predecode(gas);
            #[cfg(feature = "pq")]
            plain.preview_sedna(network, rows.preview_payloads());
        }
    }

    /// Resolve gas against the applied parent before releasing any payload.
    pub fn finish(
        self,
        network: &Network,
        ledger: &impl SednaLedger,
        known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
    ) -> std::result::Result<(Decoded, axion_sedna::Accumulator), String> {
        self.finish_inner(network, ledger, known, false)
            .map(|(decoded, _, acc)| (decoded, acc))
    }

    fn finish_inner(
        self,
        network: &Network,
        ledger: &impl SednaLedger,
        known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
        live: bool,
    ) -> std::result::Result<(Decoded, LaneCounts, axion_sedna::Accumulator), String> {
        match self.state {
            Waiting::Unchanged(mut acc) => {
                let (decoded, lanes) = self
                    .prepared
                    .finish_inner(network, &mut acc, ledger, known, live)?;
                Ok((decoded, lanes, *acc))
            }
            Waiting::Folded(rows, invalid) => {
                let PreparedSedna {
                    plain, mut lanes, ..
                } = self.prepared;
                let started = Instant::now();
                let budget = sedna_budget(network, &plain, ledger)?;
                let (mut acc, mut outcome) = rows.solve(budget);
                record_suffix(&mut lanes, &mut outcome, invalid);
                let decoded =
                    attach_sedna(network, plain, &mut lanes, &mut acc, outcome, known, live);
                if live {
                    METRICS.observe_sedna_decode(started.elapsed());
                }
                Ok((decoded, lanes, acc))
            }
        }
    }
}

/// Decode the plain prefix once and budget reconstruction for this
/// road's turn. Keep the resulting suffix separate until its signed
/// limits can be checked against the recovered EVM transactions.
#[cfg(feature = "sedna")]
pub fn resolve_sedna_road(
    network: &Network,
    block: Block,
    lanes: &mut Vec<(LaneId, usize)>,
    acc: &mut axion_sedna::Accumulator,
    ledger: &impl SednaLedger,
    known: &(dyn Fn(&[u8; 32]) -> Option<[u8; 20]> + Sync),
) -> std::result::Result<(Decoded, axion_sedna::RoadOutcome), String> {
    let (plain_block, bundles, invalid) = split_sedna_block(block, lanes);
    let plain = axion_giga::block::decode_with(network, plain_block, known);
    finish_sedna_road(network, plain, lanes, bundles, invalid, acc, ledger)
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
        // Token transfers often all call one contract. Let the first
        // transaction prefetch its address for the road, without building
        // a set or serialising lookups when all destinations differ.
        let first = road.txs().first().and_then(|tx| tx.to());
        let prefetch = |address| {
            // Execution still reads these rows and handles any errors.
            let _ = rows.get_shared(&account_row_key(&address));
            let _ = rows.get_shared(&code_row_key(&address));
        };
        road.txs().par_iter().enumerate().for_each(|(i, tx)| {
            prefetch(tx.sender);
            if let Some(to) = tx.to() {
                if to != tx.sender && (i == 0 || Some(to) != first) {
                    prefetch(to);
                }
            }
        })
    });
}

#[cfg(all(test, feature = "sedna"))]
#[test]
fn retry_priority_folds_rows_without_previewing_fresh_payloads() {
    use axion_sedna::{build_bundles, Accumulator, PreparedRoad, SendParams, Variant};

    let network = Network::giga_testnet_0(21_000);
    let signer = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let params = SendParams {
        variant: Variant::Rateless,
        nonce: 0,
        expiry: 9,
        fee_per_byte: 0,
        gas_limit: 21_000,
        bounty: 0,
        symbol_len: 64,
        decode_threshold: 1,
        symbols_per_lane: 1,
        lanes: &[[1; 32]],
        sigma: [7; 32],
    };
    let (_, bundles) = build_bundles(&signer, &params, b"fresh").unwrap();
    let wire = bundles[0].encode();
    for (height, previews) in [(1, 1), (4, 1), (8, 0)] {
        let block = Block {
            height,
            timestamp: height,
            time_nanos: height * 1_000_000_000,
            prevrandao: [0; 32],
            hash: [0; 32],
            txs: vec![],
        };
        let prepared = PreparedSedna {
            plain: axion_giga::block::decode(&network, block),
            lanes: vec![],
            shards: Some((PreparedRoad::new(height, &[(bundles[0].lane, &wire)]), 0)),
        };
        let mut folded = prepared.fold(Accumulator::new());
        folded.predecode(&network);
        let Waiting::Folded(rows, _) = folded.state else {
            panic!("expected a folded road");
        };
        assert_eq!(rows.preview_payloads().count(), previews, "height {height}");
        let (_, outcome) = rows.solve(network.gas_limit);
        assert_eq!(outcome.decoded[0].payload, b"fresh");
    }
}

#[cfg(all(test, feature = "sedna"))]
#[tokio::test]
async fn empty_deferred_road_can_run_ahead_of_the_applied_parent() {
    // A closed, lagging watch fails any attempt to wait for the parent.
    let (sender, mut applied) = tokio::sync::watch::channel(1);
    drop(sender);
    assert!(sedna_parent_ready(&mut applied, 2, false, 0, true).await);
    assert!(sedna_parent_ready(&mut applied, 2, false, 1, false).await);
    assert!(!sedna_parent_ready(&mut applied, 2, false, 1, true).await);
    assert!(sedna_parent_ready(&mut applied, 2, true, 0, false).await);
    assert!(!sedna_parent_ready(&mut applied, 2, true, 1, false).await);
    assert!(sedna_parent_ready(&mut applied, 4, true, 1, true).await);
    assert!(sedna_parent_ready(&mut applied, 8, false, 1, false).await);
    assert!(!sedna_parent_ready(&mut applied, 8, true, 0, false).await);
    assert!(!sedna_parent_ready(&mut applied, 8, false, 0, true).await);
}

#[cfg(all(test, feature = "sedna"))]
#[tokio::test]
async fn preparation_only_runs_one_road_ahead_and_forwards_the_first_failure() {
    for fail_in_prepare in [false, true] {
        let (raw, input) = mpsc::channel(4);
        let (prepared, mut output) = mpsc::channel(1);
        let (started, mut starts) = mpsc::unbounded_channel();
        raw.send(Ok(1)).await.unwrap();
        raw.send(Ok(2)).await.unwrap();
        raw.send(if fail_in_prepare {
            Ok(3)
        } else {
            Err(invalid("fetch"))
        })
        .await
        .unwrap();
        raw.send(Ok(4)).await.unwrap();
        drop(raw);
        let worker = tokio::spawn(prepare_ahead(input, prepared, move |road| {
            started.send(road).unwrap();
            std::future::ready(if road == 3 {
                Err(invalid("prepare"))
            } else {
                Ok(road)
            })
        }));

        for road in [1, 2] {
            assert_eq!(starts.recv().await, Some(road));
            tokio::task::yield_now().await;
            assert!(starts.is_empty(), "prepared more than one future road");
            assert_eq!(output.recv().await.unwrap().unwrap(), road);
        }
        let failure = output.recv().await.unwrap().unwrap_err();
        assert_eq!(
            failure.to_string(),
            if fail_in_prepare { "prepare" } else { "fetch" }
        );
        worker.await.unwrap();
        if fail_in_prepare {
            assert_eq!(starts.recv().await, Some(3));
        }
        assert!(starts.recv().await.is_none());
        assert!(output.recv().await.is_none());
    }
}
