//! CPU time of the process's threads, by pool.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// Clock ticks per second in `/proc`'s `stat` files: `USER_HZ`, which Linux
/// fixes at 100.
const TICKS: f64 = 100.0;

/// The most threads one sample reads.
const MAX_THREADS: usize = 4096;

/// The pools threads' CPU time is counted under.
pub const POOLS: [&str; 12] = [
    "exec",
    "seal",
    "tokio",
    "persist",
    "served",
    "recorder",
    "admission",
    "save",
    "snapshot",
    "disk",
    "main",
    "other",
];

/// The index in [`POOLS`] of a thread named `name`, as `/proc` shows it: cut
/// to 15 bytes.
fn pool(name: &str) -> usize {
    let pool = match name {
        n if n.starts_with("exec-") => "exec",
        n if n.starts_with("seal-") => "seal",
        n if n.starts_with("tokio-") => "tokio",
        "seth-persist" => "persist",
        "served-log" => "served",
        "recorder" => "recorder",
        n if n.starts_with("seth-admission") => "admission",
        "save" | "drop-layer" => "save",
        "snapshot" => "snapshot",
        "disk" => "disk",
        "seth-follow" => "main",
        _ => "other",
    };
    POOLS
        .iter()
        .position(|p| *p == pool)
        .unwrap_or(POOLS.len() - 1)
}

/// Each thread's id, pool and CPU ticks in the task directory `tasks`, for
/// at most [`MAX_THREADS`] threads.
fn read(tasks: &Path) -> Vec<(u32, usize, u64)> {
    let Ok(dir) = fs::read_dir(tasks) else {
        return Vec::new();
    };
    dir.flatten()
        .take(MAX_THREADS)
        .filter_map(|task| {
            let tid = task.file_name().to_str()?.parse().ok()?;
            let stat = fs::read_to_string(task.path().join("stat")).ok()?;
            // The name sits in parentheses and may hold any byte, ")" included.
            let (name, rest) = stat.split_once(" (")?.1.rsplit_once(") ")?;
            let mut times = rest.split_whitespace().skip(11);
            let user: u64 = times.next()?.parse().ok()?;
            let system: u64 = times.next()?.parse().ok()?;
            Some((tid, pool(name), user + system))
        })
        .collect()
}

/// CPU seconds the process's threads have run, by pool, counting each thread
/// up to the last sample that saw it.
pub struct ThreadCpu {
    counted: Mutex<Counted>,
}

struct Counted {
    seen: BTreeMap<u32, u64>,
    ticks: [u64; POOLS.len()],
}

impl ThreadCpu {
    pub const fn new() -> Self {
        Self {
            counted: Mutex::new(Counted {
                seen: BTreeMap::new(),
                ticks: [0; POOLS.len()],
            }),
        }
    }

    /// Reads the threads in `tasks` and returns the seconds counted for each
    /// pool in [`POOLS`].
    pub fn sample(&self, tasks: &Path) -> [f64; POOLS.len()] {
        let mut counted = self.counted.lock().unwrap_or_else(PoisonError::into_inner);
        let mut seen = BTreeMap::new();
        for (tid, pool, ticks) in read(tasks) {
            let before = counted.seen.get(&tid).copied().unwrap_or(0);
            counted.ticks[pool] += ticks.saturating_sub(before);
            seen.insert(tid, ticks);
        }
        counted.seen = seen;
        counted.ticks.map(|ticks| ticks as f64 / TICKS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(dir: &Path, tid: u32, name: &str, user: u64, system: u64) {
        let task = dir.join(tid.to_string());
        fs::create_dir_all(&task).unwrap();
        let stat = format!("{tid} ({name}) R 1 1 1 0 -1 0 0 0 0 0 {user} {system} 0 0 20 0 1 0");
        fs::write(task.join("stat"), stat).unwrap();
    }

    fn seconds(sampled: [f64; POOLS.len()], pool: &str) -> f64 {
        sampled[POOLS.iter().position(|p| *p == pool).unwrap()]
    }

    #[test]
    fn counts_threads_by_pool() {
        let dir = tempfile::tempdir().unwrap();
        task(dir.path(), 10, "seth-follow", 100, 0);
        task(dir.path(), 11, "exec-0", 150, 50);
        task(dir.path(), 12, "exec-15", 100, 0);
        task(dir.path(), 13, "tokio-runtime-w", 20, 30);
        task(dir.path(), 14, "seth-admission-", 10, 0);
        task(dir.path(), 15, "a) b", 7, 0);
        let cpu = ThreadCpu::new();
        let first = cpu.sample(dir.path());
        assert_eq!(seconds(first, "main"), 1.0);
        assert_eq!(seconds(first, "exec"), 3.0);
        assert_eq!(seconds(first, "tokio"), 0.5);
        assert_eq!(seconds(first, "admission"), 0.1);
        assert_eq!(seconds(first, "other"), 0.07);

        // A thread that ends keeps what was counted for it.
        fs::remove_dir_all(dir.path().join("12")).unwrap();
        task(dir.path(), 11, "exec-0", 250, 50);
        let second = cpu.sample(dir.path());
        assert_eq!(seconds(second, "exec"), 4.0);
        assert_eq!(seconds(second, "main"), 1.0);
    }
}
