//! CPU time of the process's threads, by pool.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// Clock ticks per second in `/proc`'s `stat` files: `USER_HZ`, which Linux
/// fixes at 100.
const TICKS: f64 = 100.0;

/// The most threads whose `stat` one sample reads.
const MAX_THREADS: usize = 4096;

/// The pools threads' CPU time is counted under.
pub const POOLS: [&str; 13] = [
    "exec",
    "seal",
    "recover",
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

/// The pool of a thread by its name from `/proc` (cut to 15 bytes).
fn pool(name: &str, leader: bool) -> usize {
    let pool = match name {
        n if n.starts_with("exec-") => "exec",
        n if n.starts_with("seal-") => "seal",
        n if n.starts_with("recover-") => "recover",
        n if n.starts_with("tokio-") => "tokio",
        "axion-persist" => "persist",
        "served-log" => "served",
        "recorder" => "recorder",
        n if n.starts_with("axion-admission") => "admission",
        "save" | "drop-layer" => "save",
        "snapshot" => "snapshot",
        "disk" => "disk",
        // Unnamed workers can inherit the executable name.
        "axion" | "axion-follow" if leader => "main",
        _ => "other",
    };
    POOLS
        .iter()
        .position(|p| *p == pool)
        .unwrap_or(POOLS.len() - 1)
}

/// The ids of the threads in the task directory `tasks`, or `None` when it
/// cannot be listed.
fn listed(tasks: &Path) -> Option<Vec<u32>> {
    let dir = fs::read_dir(tasks).ok()?;
    Some(
        dir.flatten()
            .filter_map(|task| task.file_name().to_str()?.parse().ok())
            .collect(),
    )
}

/// The numeric ID at the end of a procfs link target.
fn link_id(link: &Path) -> Option<u32> {
    let target = fs::read_link(link).ok()?;
    target.file_name()?.to_str()?.parse().ok()
}

/// When a thread started, its pool, and its CPU ticks, from its `stat` file.
fn stat(task: &Path, leader: bool) -> Option<(u64, usize, u64)> {
    let stat = fs::read(task.join("stat")).ok()?;
    // The name may contain arbitrary bytes, including ") ". Only the
    // fields after the final delimiter need to be valid UTF-8.
    let start = stat.windows(2).position(|w| w == b" (")? + 2;
    let end = stat.windows(2).rposition(|w| w == b") ")?;
    let name = String::from_utf8_lossy(stat.get(start..end)?);
    let rest = std::str::from_utf8(&stat[end + 2..]).ok()?;
    // The suffix starts at field 3. Read utime (14), stime (15) and starttime (22).
    let mut fields = rest.split_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?;
    let system = fields.next()?.parse::<u64>().ok()?;
    let start_time = fields.nth(6)?.parse::<u64>().ok()?;
    Some((start_time, pool(&name, leader), user + system))
}

/// CPU seconds the process's threads have run, by pool, counting each thread
/// up to the last sample that read it, or to its end for a thread started by
/// [`crate::priority::spawn`].
pub struct ThreadCpu {
    counted: Mutex<Counted>,
}

struct Counted {
    /// Each listed thread's start and the ticks counted for it, by id.
    seen: BTreeMap<u32, (u64, u64)>,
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
        // A thread keeps what was counted for it while it is listed, read or
        // not, so it is never counted twice.
        if let Some(tids) = listed(tasks) {
            // /proc/self and the task directory use the mount's PID namespace,
            // which may differ from the one that reports std::process::id().
            let pid = tasks.parent().and_then(link_id);
            for &tid in tids.iter().take(MAX_THREADS) {
                let task = tasks.join(tid.to_string());
                if let Some((start, pool, ticks)) = stat(&task, Some(tid) == pid) {
                    counted.count(tid, start, pool, ticks);
                }
            }
            counted.keep(tids);
        }
        counted.ticks.map(|ticks| ticks as f64 / TICKS)
    }

    /// Counts the calling thread up to now, as it ends.
    pub fn ending(&self) {
        self.ended(Path::new("/proc/thread-self"), Path::new("/proc/self/task"));
    }

    /// Counts the thread whose task directory `task` links to, one of those in
    /// `tasks`.
    fn ended(&self, task: &Path, tasks: &Path) {
        let Some(tid) = link_id(task) else {
            return;
        };
        let pid = tasks.parent().and_then(link_id);
        if let Some((start, pool, ticks)) = stat(task, Some(tid) == pid) {
            let mut counted = self.counted.lock().unwrap_or_else(PoisonError::into_inner);
            counted.count(tid, start, pool, ticks);
            // Without scrapes, nothing else forgets threads that have ended.
            if counted.seen.len() > MAX_THREADS {
                if let Some(tids) = listed(tasks) {
                    counted.keep(tids);
                }
            }
        }
    }
}

impl Counted {
    /// Adds what thread `tid` has run since it was last counted.
    fn count(&mut self, tid: u32, start: u64, pool: usize, ticks: u64) {
        // An id the kernel reused names a new thread.
        let before = self
            .seen
            .get(&tid)
            .filter(|b| b.0 == start)
            .map_or(0, |b| b.1);
        self.ticks[pool] += ticks.saturating_sub(before);
        self.seen.insert(tid, (start, ticks.max(before)));
    }

    /// Forgets the threads not in `tids`.
    fn keep(&mut self, tids: Vec<u32>) {
        let tids: BTreeSet<u32> = tids.into_iter().collect();
        self.seen.retain(|tid, _| tids.contains(tid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(dir: &Path, tid: u32, name: &str, user: u64, system: u64) {
        started(dir, tid, name.as_bytes(), user, system, 1);
    }

    fn started(dir: &Path, tid: u32, name: &[u8], user: u64, system: u64, start: u64) {
        let task = dir.join(tid.to_string());
        fs::create_dir_all(&task).unwrap();
        let prefix = format!("{tid} (");
        let rest = format!(") R 1 1 1 0 -1 0 0 0 0 0 {user} {system} 0 0 20 0 1 0 {start} 0");
        let stat = [prefix.as_bytes(), name, rest.as_bytes()].concat();
        fs::write(task.join("stat"), stat).unwrap();
    }

    fn seconds(sampled: [f64; POOLS.len()], pool: &str) -> f64 {
        sampled[POOLS.iter().position(|p| *p == pool).unwrap()]
    }

    #[test]
    fn identifies_the_main_thread_in_the_procfs_pid_namespace() {
        // A worker can have the same ID in procfs as the leader has locally.
        let worker = std::process::id();
        let leader = worker + 1;
        for name in ["axion", "axion-follow"] {
            let dir = tempfile::tempdir().unwrap();
            let proc_self = dir.path().join("self");
            std::os::unix::fs::symlink(leader.to_string(), &proc_self).unwrap();
            let tasks = dir.path().join(leader.to_string()).join("task");
            task(&tasks, leader, name, 100, 0);
            task(&tasks, worker, name, 30, 0);
            let cpu = ThreadCpu::new();
            let tasks = proc_self.join("task");
            let sample = cpu.sample(&tasks);
            assert_eq!(seconds(sample, "main"), 1.0, "{name}");
            assert_eq!(seconds(sample, "other"), 0.3, "{name}");
            let thread_self = dir.path().join("thread-self");
            std::os::unix::fs::symlink(format!("{leader}/task/{worker}"), &thread_self).unwrap();
            task(&tasks, worker, name, 50, 0);
            cpu.ended(&thread_self, &tasks);
            fs::remove_dir_all(tasks.join(worker.to_string())).unwrap();
            let sample = cpu.sample(&tasks);
            assert_eq!(seconds(sample, "main"), 1.0, "{name}");
            assert_eq!(seconds(sample, "other"), 0.5, "{name}");
        }
    }

    #[test]
    fn counts_threads_by_pool() {
        let dir = tempfile::tempdir().unwrap();
        task(dir.path(), 11, "exec-0", 150, 50);
        task(dir.path(), 12, "exec-15", 100, 0);
        task(dir.path(), 13, "tokio-runtime-w", 20, 30);
        task(dir.path(), 14, "axion-admission-", 10, 0);
        task(dir.path(), 15, "a) b", 7, 0);
        let cpu = ThreadCpu::new();
        let first = cpu.sample(dir.path());
        assert_eq!(seconds(first, "exec"), 3.0);
        assert_eq!(seconds(first, "tokio"), 0.5);
        assert_eq!(seconds(first, "admission"), 0.1);
        assert_eq!(seconds(first, "other"), 0.07);

        // A thread that ends keeps what was counted for it.
        fs::remove_dir_all(dir.path().join("12")).unwrap();
        task(dir.path(), 11, "exec-0", 250, 50);
        let second = cpu.sample(dir.path());
        assert_eq!(seconds(second, "exec"), 4.0);
    }

    #[test]
    fn counts_non_utf8_names_at_sample_and_exit() {
        for (name, pool) in [(b"exec-a) b\xff".as_slice(), "exec"), (b"x\xff", "other")] {
            let dir = tempfile::tempdir().unwrap();
            let tasks = dir.path().join("task");
            let link = dir.path().join("thread-self");
            started(&tasks, 10, name, 75, 25, 1);
            let cpu = ThreadCpu::new();
            assert_eq!(seconds(cpu.sample(&tasks), pool), 1.0);
            started(&tasks, 10, name, 125, 25, 1);
            std::os::unix::fs::symlink(tasks.join("10"), &link).unwrap();
            cpu.ended(&link, &tasks);
            fs::remove_dir_all(tasks.join("10")).unwrap();
            assert_eq!(seconds(cpu.sample(&tasks), pool), 1.5);
        }
    }

    #[test]
    fn counts_a_thread_once_across_failed_reads() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = dir.path().join("task");
        task(&tasks, 10, "exec-0", 100, 0);
        let cpu = ThreadCpu::new();
        assert_eq!(seconds(cpu.sample(&tasks), "exec"), 1.0);

        // Neither an unlisted directory nor an unread stat drops what was counted.
        let away = dir.path().join("away");
        fs::rename(&tasks, &away).unwrap();
        assert_eq!(seconds(cpu.sample(&tasks), "exec"), 1.0);
        fs::rename(&away, &tasks).unwrap();
        let stat = tasks.join("10/stat");
        fs::rename(&stat, dir.path().join("stat")).unwrap();
        assert_eq!(seconds(cpu.sample(&tasks), "exec"), 1.0);
        fs::rename(dir.path().join("stat"), &stat).unwrap();
        task(&tasks, 10, "exec-0", 150, 0);
        assert_eq!(seconds(cpu.sample(&tasks), "exec"), 1.5);
    }

    #[test]
    fn counts_a_thread_up_to_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = dir.path().join("task");
        let link = dir.path().join("thread-self");
        task(&tasks, 20, "save", 100, 0);
        let cpu = ThreadCpu::new();
        assert_eq!(seconds(cpu.sample(&tasks), "save"), 1.0);
        task(&tasks, 20, "save", 250, 50);
        std::os::unix::fs::symlink(tasks.join("20"), &link).unwrap();
        cpu.ended(&link, &tasks);
        assert_eq!(seconds(cpu.sample(&tasks), "save"), 3.0);
        fs::remove_dir_all(tasks.join("20")).unwrap();
        assert_eq!(seconds(cpu.sample(&tasks), "save"), 3.0);

        // A thread no sample saw.
        task(&tasks, 21, "snapshot", 40, 0);
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(tasks.join("21"), &link).unwrap();
        cpu.ended(&link, &tasks);
        fs::remove_dir_all(tasks.join("21")).unwrap();
        assert_eq!(seconds(cpu.sample(&tasks), "snapshot"), 0.4);
    }

    #[test]
    fn forgets_ended_threads_without_scrapes() {
        let dir = tempfile::tempdir().unwrap();
        let tasks = dir.path().join("task");
        let ended = dir.path().join("ended");
        fs::create_dir_all(&tasks).unwrap();
        let link = dir.path().join("thread-self");
        let cpu = ThreadCpu::new();
        for tid in 1..=MAX_THREADS as u32 + 1 {
            task(&ended, tid, "save", 1, 0);
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(ended.join(tid.to_string()), &link).unwrap();
            cpu.ended(&link, &tasks);
        }
        assert!(cpu.counted.lock().unwrap().seen.is_empty());
        assert_eq!(seconds(cpu.sample(&tasks), "save"), 40.97);
    }

    #[test]
    fn counts_a_reused_id_as_a_new_thread() {
        let dir = tempfile::tempdir().unwrap();
        task(dir.path(), 10, "exec-0", 500, 0);
        let cpu = ThreadCpu::new();
        cpu.sample(dir.path());
        started(dir.path(), 10, b"seal-0", 30, 0, 2);
        let sampled = cpu.sample(dir.path());
        assert_eq!(seconds(sampled, "exec"), 5.0);
        assert_eq!(seconds(sampled, "seal"), 0.3);
    }
}
