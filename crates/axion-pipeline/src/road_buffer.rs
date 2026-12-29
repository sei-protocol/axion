//! Bounded concurrent live-road and AppQC buffer during snapshot import.
//!
//! While a large chapter 04 snapshot at road `S` is being imported into storage,
//! live consensus continues producing roads `S+1, S+2, ...`. Buffering those
//! verified roads and AppQCs concurrently under a hard memory cap lets the node
//! drain the contiguous prefix immediately once import finishes and resume live
//! following from `K+1` without waiting for sequential catch-up or losing early
//! lane blocks to peer pruning.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;

use axion_giga::apphash::Hash;
use axion_p2p::autobahn::AppQc;
use axion_p2p::follow::RoadBlock;
use prost::Message;
use tokio::sync::mpsc;

/// Default hard memory budget for buffered roads and AppQCs during import (512 MiB).
pub const DEFAULT_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Default maximum number of contiguous roads buffered during import.
pub const DEFAULT_MAX_ROADS: usize = 10_000;

/// Default maximum number of AppQCs buffered during import.
pub const DEFAULT_MAX_APP_QCS: usize = 10_000;

/// Bounds for [`RoadBuffer`].
///
/// `max_bytes` caps the estimated retained heap footprint (wire bytes plus
/// `Vec`/struct overhead) across buffered roads and AppQCs combined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoadBufferConfig {
    pub max_bytes: usize,
    pub max_roads: usize,
    pub max_app_qcs: usize,
}

impl Default for RoadBufferConfig {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_roads: DEFAULT_MAX_ROADS,
            max_app_qcs: DEFAULT_MAX_APP_QCS,
        }
    }
}

/// A verified AppQC buffered alongside its road height and certified app hash.
#[derive(Debug, Clone)]
pub struct BufferedAppQc {
    pub road: u64,
    pub app_hash: Hash,
    pub qc: AppQc,
}

/// Outcome of attempting to buffer one incoming road or AppQC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushStatus {
    /// Accepted into the buffer.
    Buffered,
    /// Already buffered or below `start_road`.
    Ignored,
    /// Non-contiguous road height (gap before this road).
    OutOfOrder,
    /// Rejected because the configured byte or count cap would be exceeded.
    Capped,
}

/// Bounded in-memory buffer holding a contiguous prefix of roads starting at
/// `start_road` (`S + 1`) plus verified AppQCs at or above `start_road`.
#[derive(Debug)]
pub struct RoadBuffer {
    start_road: u64,
    config: RoadBufferConfig,
    roads: VecDeque<(RoadBlock, usize)>,
    app_qcs: BTreeMap<u64, (BufferedAppQc, usize)>,
    bytes_used: usize,
    capped: bool,
    road_stream_error: Option<String>,
    qc_stream_error: Option<String>,
}

impl RoadBuffer {
    /// Creates an empty buffer expecting its first road at `start_road` (`S + 1`).
    pub fn new(start_road: u64, config: RoadBufferConfig) -> Self {
        Self {
            start_road,
            config,
            roads: VecDeque::new(),
            app_qcs: BTreeMap::new(),
            bytes_used: 0,
            capped: false,
            road_stream_error: None,
            qc_stream_error: None,
        }
    }

    pub fn start_road(&self) -> u64 {
        self.start_road
    }

    /// Next contiguous road height to fetch once buffered roads are drained.
    pub fn next_road(&self) -> u64 {
        self.start_road.saturating_add(self.roads.len() as u64)
    }

    pub fn roads_len(&self) -> usize {
        self.roads.len()
    }

    pub fn app_qcs_len(&self) -> usize {
        self.app_qcs.len()
    }

    pub fn bytes_used(&self) -> usize {
        self.bytes_used
    }

    pub fn is_capped(&self) -> bool {
        self.capped
    }

    pub fn road_stream_error(&self) -> Option<&str> {
        self.road_stream_error.as_deref()
    }

    pub fn qc_stream_error(&self) -> Option<&str> {
        self.qc_stream_error.as_deref()
    }

    /// Buffers the next contiguous verified `RoadBlock`.
    pub fn push_road(&mut self, road: RoadBlock) -> PushStatus {
        let index = road.road.index();
        let expected = self.next_road();
        if index < expected {
            return PushStatus::Ignored;
        }
        if index > expected {
            return PushStatus::OutOfOrder;
        }
        let size = road_block_bytes(&road);
        if self.roads.len() >= self.config.max_roads
            || self.bytes_used.saturating_add(size) > self.config.max_bytes
        {
            self.capped = true;
            return PushStatus::Capped;
        }
        self.bytes_used = self.bytes_used.saturating_add(size);
        self.roads.push_back((road, size));
        PushStatus::Buffered
    }

    /// Buffers a verified `AppQc` for road height `>= start_road`.
    pub fn push_app_qc(&mut self, cert: BufferedAppQc) -> PushStatus {
        if cert.road < self.start_road || self.app_qcs.contains_key(&cert.road) {
            return PushStatus::Ignored;
        }
        let size = app_qc_bytes(&cert);
        if self.app_qcs.len() >= self.config.max_app_qcs
            || self.bytes_used.saturating_add(size) > self.config.max_bytes
        {
            self.capped = true;
            return PushStatus::Capped;
        }
        self.bytes_used = self.bytes_used.saturating_add(size);
        self.app_qcs.insert(cert.road, (cert, size));
        PushStatus::Buffered
    }

    /// Pops the oldest buffered road in strict contiguous order.
    pub fn pop_road(&mut self) -> Option<RoadBlock> {
        let (road, size) = self.roads.pop_front()?;
        self.bytes_used = self.bytes_used.saturating_sub(size);
        self.start_road = self.start_road.saturating_add(1);
        Some(road)
    }

    /// Removes and returns the buffered AppQC for `road`, if present.
    pub fn take_app_qc(&mut self, road: u64) -> Option<BufferedAppQc> {
        let (cert, size) = self.app_qcs.remove(&road)?;
        self.bytes_used = self.bytes_used.saturating_sub(size);
        Some(cert)
    }

    /// Drains all buffered roads and AppQCs in ascending road order.
    pub fn into_parts(self) -> (VecDeque<RoadBlock>, VecDeque<BufferedAppQc>) {
        let roads = self.roads.into_iter().map(|(r, _)| r).collect();
        let app_qcs = self.app_qcs.into_values().map(|(c, _)| c).collect();
        (roads, app_qcs)
    }
}

/// Runs `import_fut` concurrently with live road and AppQC buffering starting at
/// `start_road` (`S + 1`).
///
/// Peer disconnects, stream errors, or hitting the buffer's memory/count cap
/// stop buffering cleanly without failing the snapshot import. Once `import_fut`
/// completes, returns its result along with whatever contiguous prefix was
/// buffered so the caller can replay `start_road..buffer.next_road()` before
/// resuming live following.
pub async fn buffer_during_import<T, E, F>(
    start_road: u64,
    config: RoadBufferConfig,
    import_fut: F,
    road_rx: mpsc::Receiver<io::Result<RoadBlock>>,
    qc_rx: mpsc::Receiver<io::Result<BufferedAppQc>>,
) -> Result<(T, RoadBuffer), E>
where
    F: Future<Output = Result<T, E>>,
{
    let mut buffer = RoadBuffer::new(start_road, config);
    let mut road_rx = Some(road_rx);
    let mut qc_rx = Some(qc_rx);

    tokio::pin!(import_fut);

    loop {
        tokio::select! {
            biased;
            res = &mut import_fut => {
                return res.map(|val| (val, buffer));
            }
            () = async {
                tokio::select! {
                    maybe_road = async { road_rx.as_mut().expect("guarded by is_some").recv().await }, if road_rx.is_some() => {
                        match maybe_road {
                            Some(Ok(road)) => {
                                if matches!(
                                    buffer.push_road(road),
                                    PushStatus::Capped | PushStatus::OutOfOrder
                                ) {
                                    road_rx = None;
                                }
                            }
                            Some(Err(e)) => {
                                buffer.road_stream_error = Some(e.to_string());
                                road_rx = None;
                            }
                            None => {
                                road_rx = None;
                            }
                        }
                    }
                    maybe_qc = async { qc_rx.as_mut().expect("guarded by is_some").recv().await }, if qc_rx.is_some() => {
                        match maybe_qc {
                            Some(Ok(cert)) => {
                                if buffer.push_app_qc(cert) == PushStatus::Capped {
                                    qc_rx = None;
                                }
                            }
                            Some(Err(e)) => {
                                buffer.qc_stream_error = Some(e.to_string());
                                qc_rx = None;
                            }
                            None => {
                                qc_rx = None;
                            }
                        }
                    }
                }
            }, if road_rx.is_some() || qc_rx.is_some() => {}
        }
    }
}

fn road_block_bytes(road: &RoadBlock) -> usize {
    let mut total = std::mem::size_of::<(RoadBlock, usize)>()
        .saturating_add(road.road.header.encoded_len())
        .saturating_add(road.road.header_hashes.capacity().saturating_mul(32))
        .saturating_add(road.qc.encoded_len())
        .saturating_add(
            road.blocks
                .capacity()
                .saturating_mul(std::mem::size_of::<axion_p2p::autobahn::Block>()),
        );
    for block in &road.blocks {
        total = total.saturating_add(block.encoded_len());
        if let Some(payload) = &block.payload {
            total = total.saturating_add(
                payload
                    .txs
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Vec<u8>>()),
            );
            for tx in &payload.txs {
                total = total.saturating_add(tx.capacity().saturating_sub(tx.len()));
            }
        }
    }
    total
}

fn app_qc_bytes(cert: &BufferedAppQc) -> usize {
    // Include BTreeMap entry and approximate node overhead.
    std::mem::size_of::<(u64, BufferedAppQc, usize)>()
        .saturating_add(64)
        .saturating_add(cert.qc.encoded_len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_p2p::autobahn::{Block, FullCommitQc, Payload, RoadBlockHeader};
    use axion_p2p::verify::Road;

    fn fake_road(index: u64, payload_bytes: usize) -> RoadBlock {
        let block = Block {
            payload: Some(Payload {
                txs: vec![vec![0xAB; payload_bytes]],
                ..Default::default()
            }),
            ..Default::default()
        };
        RoadBlock {
            road: Road {
                header: RoadBlockHeader {
                    index: Some(index),
                    ..Default::default()
                },
                hash: [index as u8; 32],
                header_hashes: vec![[1u8; 32]],
            },
            qc: FullCommitQc::default(),
            blocks: vec![block],
        }
    }

    fn fake_app_qc(road: u64) -> BufferedAppQc {
        BufferedAppQc {
            road,
            app_hash: [road as u8; 32],
            qc: AppQc::default(),
        }
    }

    #[test]
    fn enforces_contiguous_order_and_memory_cap() {
        let small = fake_road(11, 256);
        let one_size = road_block_bytes(&small);
        let config = RoadBufferConfig {
            max_bytes: one_size * 2 + 64,
            max_roads: 10,
            max_app_qcs: 10,
        };
        let mut buf = RoadBuffer::new(11, config);

        // Below start_road is ignored.
        assert_eq!(buf.push_road(fake_road(10, 256)), PushStatus::Ignored);
        // Gap is rejected without advancing next_road.
        assert_eq!(buf.push_road(fake_road(12, 256)), PushStatus::OutOfOrder);
        assert_eq!(buf.next_road(), 11);

        // Contiguous roads 11 and 12 fit within max_bytes.
        assert_eq!(buf.push_road(fake_road(11, 256)), PushStatus::Buffered);
        assert_eq!(buf.push_road(fake_road(11, 256)), PushStatus::Ignored);
        assert_eq!(buf.push_road(fake_road(12, 256)), PushStatus::Buffered);
        assert_eq!(buf.next_road(), 13);
        assert!(!buf.is_capped());

        // Road 13 exceeds max_bytes; contiguous prefix 11..=12 is preserved.
        assert_eq!(buf.push_road(fake_road(13, 256)), PushStatus::Capped);
        assert!(buf.is_capped());
        assert_eq!(buf.roads_len(), 2);
        assert_eq!(buf.next_road(), 13);

        // Draining pops in strict order and releases accounted bytes.
        assert_eq!(buf.pop_road().unwrap().road.index(), 11);
        assert_eq!(buf.pop_road().unwrap().road.index(), 12);
        assert!(buf.pop_road().is_none());
        assert_eq!(buf.bytes_used(), 0);
        assert_eq!(buf.next_road(), 13);
    }

    #[tokio::test]
    async fn buffers_live_roads_and_app_qcs_concurrently_with_import() {
        let (road_tx, road_rx) = mpsc::channel(16);
        let (qc_tx, qc_rx) = mpsc::channel(16);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let producer = tokio::spawn(async move {
            for r in 101..=105 {
                road_tx.send(Ok(fake_road(r, 128))).await.unwrap();
                qc_tx.send(Ok(fake_app_qc(r))).await.unwrap();
            }
            drop(road_tx);
            drop(qc_tx);
            // Yield until buffer_during_import drains both closed channels.
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
            let _ = done_tx.send(());
        });

        let import_fut = async {
            done_rx.await.unwrap();
            Ok::<&str, &str>("imported")
        };

        let (result, mut buffer) =
            buffer_during_import(101, RoadBufferConfig::default(), import_fut, road_rx, qc_rx)
                .await
                .expect("import should succeed");

        producer.await.unwrap();
        assert_eq!(result, "imported");
        assert_eq!(buffer.roads_len(), 5);
        assert_eq!(buffer.app_qcs_len(), 5);
        assert_eq!(buffer.next_road(), 106);
        assert!(buffer.road_stream_error().is_none());
        assert!(buffer.qc_stream_error().is_none());

        for expected in 101..=105 {
            let road = buffer.pop_road().expect("buffered road");
            assert_eq!(road.road.index(), expected);
            let cert = buffer.take_app_qc(expected).expect("buffered AppQC");
            assert_eq!(cert.road, expected);
        }
        assert_eq!(buffer.bytes_used(), 0);
    }

    #[tokio::test]
    async fn peer_disconnect_during_import_preserves_prefix_and_succeeds() {
        let (road_tx, road_rx) = mpsc::channel(16);
        let (qc_tx, qc_rx) = mpsc::channel(16);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let producer = tokio::spawn(async move {
            road_tx.send(Ok(fake_road(51, 64))).await.unwrap();
            road_tx.send(Ok(fake_road(52, 64))).await.unwrap();
            road_tx
                .send(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "peer reset",
                )))
                .await
                .unwrap();
            drop(qc_tx);
            // Wait until the receiver is dropped upon observing the error.
            road_tx.closed().await;
            let _ = done_tx.send(());
        });

        let import_fut = async {
            done_rx.await.unwrap();
            Ok::<u64, &str>(50)
        };

        let (snapshot_road, buffer) =
            buffer_during_import(51, RoadBufferConfig::default(), import_fut, road_rx, qc_rx)
                .await
                .expect("peer error must not fail snapshot import");

        producer.await.unwrap();
        assert_eq!(snapshot_road, 50);
        assert_eq!(buffer.roads_len(), 2);
        assert_eq!(buffer.next_road(), 53);
        assert!(buffer
            .road_stream_error()
            .unwrap_or_default()
            .contains("peer reset"));
    }

    #[tokio::test]
    async fn drops_road_receiver_when_capped_so_producer_unblocks() {
        let (road_tx, road_rx) = mpsc::channel(2);
        let (_qc_tx, qc_rx) = mpsc::channel(2);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let config = RoadBufferConfig {
            max_bytes: DEFAULT_MAX_BYTES,
            max_roads: 1,
            max_app_qcs: 10,
        };

        let producer = tokio::spawn(async move {
            road_tx.send(Ok(fake_road(1, 64))).await.unwrap();
            road_tx.send(Ok(fake_road(2, 64))).await.unwrap();
            road_tx.closed().await;
            let closed = road_tx.send(Ok(fake_road(3, 64))).await.is_err();
            let _ = done_tx.send(());
            closed
        });

        let import_fut = async {
            done_rx.await.unwrap();
            Ok::<(), &str>(())
        };

        let ((), buffer) = buffer_during_import(1, config, import_fut, road_rx, qc_rx)
            .await
            .unwrap();

        assert!(
            producer.await.unwrap(),
            "road_tx should observe closed receiver once capped"
        );
        assert!(buffer.is_capped());
        assert_eq!(buffer.roads_len(), 1);
    }

    #[tokio::test]
    async fn import_failure_propagates_immediately() {
        let (_road_tx, road_rx) = mpsc::channel(4);
        let (_qc_tx, qc_rx) = mpsc::channel(4);

        let res = buffer_during_import(
            1,
            RoadBufferConfig::default(),
            async { Err::<(), &str>("bad snapshot") },
            road_rx,
            qc_rx,
        )
        .await;

        assert_eq!(res.unwrap_err(), "bad snapshot");
    }
}
