//! Prometheus metrics in the text format, served on `--metrics ADDR`.

use std::num::NonZero;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use seth_validator::node::Node;

use crate::recorder::Recorder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Handle;

/// The commit this binary was built from, which image builds pass in
/// `GIT_SHA`.
const COMMIT: &str = match option_env!("GIT_SHA") {
    Some(sha) => sha,
    None => "unknown",
};

pub struct Metrics {
    pub next_road: AtomicU64,
    pub checked_road: AtomicU64,
    pub roads: AtomicU64,
    pub execute_nanos: AtomicU64,
    pub saves: AtomicU64,
    pub save_nanos: AtomicU64,
    pub record_nanos: AtomicU64,
    pub record_roads: AtomicU64,
    pub record_bytes: AtomicU64,
    pub record_syncs: AtomicU64,
    pub record_sync_nanos: AtomicU64,
    /// Time pushing roads waited for room in the recorder's queue.
    pub record_wait_nanos: AtomicU64,
    pub commit_nanos: AtomicU64,
    /// Time executing, sealing and applying roads, each stage on its own.
    pub plan_nanos: AtomicU64,
    pub seal_nanos: AtomicU64,
    pub apply_nanos: AtomicU64,
    pub peer_switches: AtomicU64,
    /// AppQCs received for roads not executed yet.
    pub app_qcs_queued: AtomicU64,
    /// The threads in the pool that seals roads.
    pub seal_threads: AtomicU64,
    /// Submitted transactions refused, and the time spent checking them.
    pub refused: AtomicU64,
    pub refuse_nanos: AtomicU64,
    /// The committee member, when the follower runs as one.
    pub validator: OnceLock<Arc<Node>>,
    /// The history recorder, when the follower keeps one.
    pub recorder: OnceLock<Weak<Recorder>>,
}

pub static METRICS: Metrics = Metrics {
    next_road: AtomicU64::new(0),
    checked_road: AtomicU64::new(0),
    roads: AtomicU64::new(0),
    execute_nanos: AtomicU64::new(0),
    saves: AtomicU64::new(0),
    save_nanos: AtomicU64::new(0),
    record_nanos: AtomicU64::new(0),
    record_roads: AtomicU64::new(0),
    record_bytes: AtomicU64::new(0),
    record_syncs: AtomicU64::new(0),
    record_sync_nanos: AtomicU64::new(0),
    record_wait_nanos: AtomicU64::new(0),
    commit_nanos: AtomicU64::new(0),
    plan_nanos: AtomicU64::new(0),
    seal_nanos: AtomicU64::new(0),
    apply_nanos: AtomicU64::new(0),
    peer_switches: AtomicU64::new(0),
    app_qcs_queued: AtomicU64::new(0),
    seal_threads: AtomicU64::new(0),
    refused: AtomicU64::new(0),
    refuse_nanos: AtomicU64::new(0),
    validator: OnceLock::new(),
    recorder: OnceLock::new(),
};

impl Metrics {
    pub fn add_nanos(counter: &AtomicU64, d: Duration) {
        counter.fetch_add(d.as_nanos().try_into().unwrap_or(u64::MAX), Relaxed);
    }

    /// Counts a transaction submitted at `started` and refused.
    pub fn refused(&self, started: Instant) {
        self.refused.fetch_add(1, Relaxed);
        Self::add_nanos(&self.refuse_nanos, started.elapsed());
    }

    fn render(&self) -> String {
        let seconds = |c: &AtomicU64| c.load(Relaxed) as f64 / 1e9;
        let rows: [(&str, &str, &str, f64); 20] = [
            (
                "next_road",
                "gauge",
                "The next road to execute.",
                self.next_road.load(Relaxed) as f64,
            ),
            (
                "checked_road",
                "gauge",
                "The last road whose app hash an AppQC confirmed.",
                self.checked_road.load(Relaxed) as f64,
            ),
            (
                "roads_total",
                "counter",
                "Roads executed.",
                self.roads.load(Relaxed) as f64,
            ),
            (
                "execute_seconds_total",
                "counter",
                "Time spent executing roads.",
                seconds(&self.execute_nanos),
            ),
            (
                "saves_total",
                "counter",
                "Saves of the state to --data.",
                self.saves.load(Relaxed) as f64,
            ),
            (
                "save_seconds_total",
                "counter",
                "Time spent saving the state, beside execution.",
                seconds(&self.save_nanos),
            ),
            (
                "record_seconds_total",
                "counter",
                "Time spent recording executed roads for the RPC.",
                seconds(&self.record_nanos),
            ),
            (
                "record_roads_total",
                "counter",
                "Roads recorded into the history.",
                self.record_roads.load(Relaxed) as f64,
            ),
            (
                "record_bytes_total",
                "counter",
                "Encoded bytes of the roads recorded into the history.",
                self.record_bytes.load(Relaxed) as f64,
            ),
            (
                "record_syncs_total",
                "counter",
                "Times the recorder made the history durable.",
                self.record_syncs.load(Relaxed) as f64,
            ),
            (
                "record_sync_seconds_total",
                "counter",
                "Time spent making recorded roads durable.",
                seconds(&self.record_sync_nanos),
            ),
            (
                "record_wait_seconds_total",
                "counter",
                "Time execution waited for room in the recorder's queue.",
                seconds(&self.record_wait_nanos),
            ),
            (
                "commit_seconds_total",
                "counter",
                "Time spent applying executed roads to the state and hashing it.",
                seconds(&self.commit_nanos),
            ),
            (
                "plan_seconds_total",
                "counter",
                "Time executing roads' transactions, before sealing.",
                seconds(&self.plan_nanos),
            ),
            (
                "seal_seconds_total",
                "counter",
                "Time hashing executed roads, which overlaps the next road's execution.",
                seconds(&self.seal_nanos),
            ),
            (
                "apply_seconds_total",
                "counter",
                "Time applying sealed roads to the state.",
                seconds(&self.apply_nanos),
            ),
            (
                "app_qcs_queued",
                "gauge",
                "AppQCs received for roads not executed yet.",
                self.app_qcs_queued.load(Relaxed) as f64,
            ),
            (
                "peer_switches_total",
                "counter",
                "Times the follower left a validator for the next one.",
                self.peer_switches.load(Relaxed) as f64,
            ),
            (
                "refused_total",
                "counter",
                "Submitted transactions refused.",
                self.refused.load(Relaxed) as f64,
            ),
            (
                "refuse_seconds_total",
                "counter",
                "Time from taking a submitted transaction, decoding included, to refusing it.",
                seconds(&self.refuse_nanos),
            ),
        ];
        let mut out = String::new();
        for (name, kind, help, value) in rows {
            out += &format!(
                "# HELP seth_follow_{name} {help}\n# TYPE seth_follow_{name} {kind}\nseth_follow_{name} {value}\n"
            );
        }
        out += &format!(
            "# HELP seth_follow_build_info The build of this binary, in its labels.\n\
             # TYPE seth_follow_build_info gauge\n\
             seth_follow_build_info{{version=\"{}\",commit=\"{COMMIT}\"}} 1\n",
            env!("CARGO_PKG_VERSION"),
        );
        out += &self.thread_rows();
        if let Some(recorder) = self.recorder.get().and_then(Weak::upgrade) {
            out += &recorder_rows(&recorder);
        }
        if let Some(node) = self.validator.get() {
            out += &validator_rows(node);
        }
        out
    }

    /// The CPUs the process may use against the threads that compete for them.
    fn thread_rows(&self) -> String {
        let cpus = thread::available_parallelism().map_or(0, NonZero::get);
        let tokio = Handle::try_current().map_or(0, |h| h.metrics().num_workers());
        let mut out = format!(
            "# HELP seth_follow_cpus CPUs the process may use, the fewer of its \
             affinity and its cgroup's CPU quota.\n\
             # TYPE seth_follow_cpus gauge\nseth_follow_cpus {cpus}\n\
             # HELP seth_follow_threads Threads in each pool.\n\
             # TYPE seth_follow_threads gauge\n"
        );
        for (pool, threads) in [
            ("exec", rayon::current_num_threads()),
            ("seal", self.seal_threads.load(Relaxed) as usize),
            ("tokio", tokio),
        ] {
            out += &format!("seth_follow_threads{{pool=\"{pool}\"}} {threads}\n");
        }
        if let Some(threads) = process_threads() {
            out += &format!(
                "# HELP seth_follow_process_threads Threads in the process.\n\
                 # TYPE seth_follow_process_threads gauge\nseth_follow_process_threads {threads}\n"
            );
        }
        out
    }
}

/// The threads in this process, where `/proc` says.
fn process_threads() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Threads:"))?;
    line.trim().parse().ok()
}

fn recorder_rows(recorder: &Recorder) -> String {
    let (waiting, failed) = recorder.status();
    format!(
        "# HELP seth_follow_record_queue Roads waiting for the recorder to write them.\n\
         # TYPE seth_follow_record_queue gauge\n\
         seth_follow_record_queue {waiting}\n\
         # HELP seth_follow_record_failed Whether recording into the history failed.\n\
         # TYPE seth_follow_record_failed gauge\n\
         seth_follow_record_failed {}\n",
        u8::from(failed)
    )
}

/// The committee member's own work, as `seth_validator_*` series.
pub(crate) fn validator_rows(node: &Node) -> String {
    let s = node.stats();
    let n = |c: &AtomicU64| c.load(Relaxed) as f64;
    let (waiting, admitted) = node.mempool_counts();
    let (unserved, unserved_bytes) = node.unserved();
    let (epoch, view_road, view) = node.view();
    let rows: [(&str, &str, &str, f64); 20] = [
        ("road", "gauge", "The last road finalised.", n(&s.road)),
        ("epoch", "gauge", "The epoch consensus is in.", epoch as f64),
        (
            "view_road",
            "gauge",
            "The road consensus is deciding.",
            view_road as f64,
        ),
        (
            "view",
            "gauge",
            "The view number consensus is in for its road, 0 until a timeout.",
            view as f64,
        ),
        (
            "mempool_txs",
            "gauge",
            "Transactions waiting in this member's mempool.",
            waiting as f64,
        ),
        (
            "admitted_total",
            "counter",
            "Transactions this member's mempool has taken.",
            admitted as f64,
        ),
        ("roads_total", "counter", "Roads finalised.", n(&s.roads)),
        (
            "proposals_total",
            "counter",
            "Proposals made as a view's leader.",
            n(&s.proposals),
        ),
        (
            "prepare_votes_total",
            "counter",
            "Prepare votes sent.",
            n(&s.prepare_votes),
        ),
        (
            "commit_votes_total",
            "counter",
            "Commit votes sent.",
            n(&s.commit_votes),
        ),
        (
            "timeout_votes_total",
            "counter",
            "Timeout votes sent.",
            n(&s.timeout_votes),
        ),
        (
            "lane_blocks_total",
            "counter",
            "Blocks produced on this member's lane.",
            n(&s.lane_blocks),
        ),
        (
            "lane_blocks_final_total",
            "counter",
            "Blocks of this member's lane that a CommitQC finalised.",
            n(&s.lane_blocks_final),
        ),
        (
            "unserved_roads",
            "gauge",
            "Finalised roads waiting for their lane blocks to be served.",
            unserved as f64,
        ),
        (
            "unserved_bytes",
            "gauge",
            "Encoded size of the lane blocks unserved roads hold.",
            unserved_bytes as f64,
        ),
        (
            "block_fetches_total",
            "counter",
            "Lane blocks asked of peers.",
            n(&s.fetches),
        ),
        (
            "block_fetch_seconds_total",
            "counter",
            "Time waiting for peers to answer for lane blocks.",
            n(&s.fetch_nanos) / 1e9,
        ),
        (
            "block_fetch_misses_total",
            "counter",
            "Asked lane blocks a peer did not have, or sent unlike their headers.",
            n(&s.fetch_misses),
        ),
        (
            "block_fetch_failures_total",
            "counter",
            "Asked lane blocks that timed out or failed on the connection.",
            n(&s.fetch_failures),
        ),
        (
            "lane_final_seconds_total",
            "counter",
            "Time from producing each finalised lane block to its CommitQC.",
            n(&s.lane_final_nanos) / 1e9,
        ),
    ];
    let mut out = String::new();
    for (name, kind, help, value) in rows {
        out += &format!(
            "# HELP seth_validator_{name} {help}\n# TYPE seth_validator_{name} {kind}\nseth_validator_{name} {value}\n"
        );
    }
    out
}

/// Answers every HTTP request on `listener` with the metrics.
pub async fn serve(listener: TcpListener) {
    loop {
        let Ok((mut conn, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        tokio::spawn(async move {
            let mut request = [0; 1024];
            let read = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut request));
            if !matches!(read.await, Ok(Ok(n)) if n > 0) {
                return;
            }
            let body = METRICS.render();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.shutdown().await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_the_build() {
        let row = format!(
            "seth_follow_build_info{{version=\"{}\",commit=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION"),
            option_env!("GIT_SHA").unwrap_or("unknown"),
        );
        assert!(METRICS.render().contains(&row), "{row}");
    }

    #[test]
    fn exports_threads_against_cpus() {
        let rows = METRICS.thread_rows();
        let cpus = thread::available_parallelism().unwrap();
        let exec = rayon::current_num_threads();
        for row in [
            format!("seth_follow_cpus {cpus}\n"),
            format!("seth_follow_threads{{pool=\"exec\"}} {exec}\n"),
            // Outside a runtime there are no tokio workers.
            "seth_follow_threads{pool=\"tokio\"} 0\n".into(),
        ] {
            assert!(rows.contains(&row), "{row} in {rows}");
        }
        let process = rows.contains("seth_follow_process_threads ");
        assert_eq!(process, process_threads().is_some(), "{rows}");
    }
}
