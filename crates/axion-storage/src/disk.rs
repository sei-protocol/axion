//! What the follower's stores hold on disk, sampled on a bulk thread so
//! nothing on the road path walks a directory.

use crate::metrics::METRICS;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// Free space on the `--data` volume below which the follower warns at
/// startup, unless `--min-free-gib` sets another; 0 turns the warning off.
pub const MIN_FREE_GIB: u64 = 10;

/// How often the stores are measured.
const EVERY: Duration = Duration::from_secs(30);

/// The stores under `--data`, by the name they are exported under. The
/// importing ones are written while a dump or snapshot is restored, before
/// they take the place of the others.
const STORES: [(&str, &str); 12] = [
    ("state", crate::store::FILE),
    ("history", crate::store::HISTORY),
    ("history_index", crate::store::HISTORY_INDEX),
    ("changelog", crate::changelog::DIR),
    ("importing_state", crate::store::IMPORTING),
    ("importing_history", crate::store::IMPORTING_HISTORY),
    (
        "importing_history_index",
        crate::store::IMPORTING_HISTORY_INDEX,
    ),
    ("importing_changelog", crate::changelog::IMPORTING),
    ("validator_lanes", "validator/lanes"),
    ("validator_commits", "validator/commits"),
    ("validator_consensus", "validator/consensus"),
    ("validator_served", "validator/served"),
];

/// Warns if the `--data` volume has less than `min_free` bytes free, then
/// measures the stores under `data`, and `snapshots` if set, every [`EVERY`]
/// until the process ends.
pub fn watch(data: PathBuf, snapshots: Option<PathBuf>, min_free: u64) {
    if let Some((free, _)) = space(&data).filter(|(free, _)| *free < min_free) {
        tracing::warn!(
            dir = %data.display(),
            free_gib = free >> 30,
            min_free_gib = min_free >> 30,
            "the data volume is low on space"
        );
    }
    std::thread::Builder::new()
        .name("disk".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _ = rustix::process::setpriority_process(None, 19);
            loop {
                sample(&data, snapshots.as_deref());
                std::thread::sleep(EVERY);
            }
        })
        .expect("a thread starts");
}

fn sample(data: &Path, snapshots: Option<&Path>) {
    let mut sizes: Vec<_> = STORES
        .iter()
        .filter_map(|(name, path)| Some((*name, bytes(&data.join(path))?)))
        .collect();
    if let Some(bytes) = snapshots.and_then(bytes) {
        sizes.push(("snapshots", bytes));
    }
    #[cfg(feature = "bud-proofs")]
    if let Some(bytes) = bytes(&data.join(crate::bud::FILE)) {
        sizes.push(("bud", bytes));
    }
    *METRICS.disk.lock().unwrap_or_else(|e| e.into_inner()) = sizes;
    if let Some((free, size)) = space(data) {
        METRICS.disk_free.store(free, Relaxed);
        METRICS.disk_size.store(size, Relaxed);
    }
}

/// The bytes of the files at or under `path`, or `None` if it is absent or
/// cannot be read, so a missing store is not exported as an empty one.
fn bytes(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_dir() {
        return Some(meta.len());
    }
    let mut sum = 0;
    for entry in fs::read_dir(path).ok()? {
        sum += bytes(&entry.ok()?.path())?;
    }
    Some(sum)
}

/// The bytes free to this process, and in all, on the volume holding `path`.
#[cfg(target_os = "linux")]
fn space(path: &Path) -> Option<(u64, u64)> {
    let s = rustix::fs::statvfs(path).ok()?;
    Some((s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize))
}

#[cfg(not(target_os = "linux"))]
fn space(_: &Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_the_files_under_each_store() {
        let dir = std::env::temp_dir().join(format!("axion-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("validator/lanes/a")).unwrap();
        fs::write(dir.join(crate::store::FILE), [0; 10]).unwrap();
        fs::write(dir.join("validator/lanes/x"), [0; 3]).unwrap();
        fs::write(dir.join("validator/lanes/a/y"), [0; 4]).unwrap();
        assert_eq!(bytes(&dir.join(crate::store::FILE)), Some(10));
        assert_eq!(bytes(&dir.join("validator/lanes")), Some(7));
        assert_eq!(bytes(&dir.join("validator/commits")), None);
        #[cfg(target_os = "linux")]
        assert!(space(&dir).is_some_and(|(free, size)| free <= size));
        fs::remove_dir_all(&dir).unwrap();
    }
}
