//! What the follower's stores hold on disk, sampled on a bulk thread so
//! nothing on the road path walks a directory.

use crate::metrics::METRICS;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

/// How often the stores are measured.
const EVERY: Duration = Duration::from_secs(30);

/// The stores under `--data`, by the name they are exported under.
const STORES: [(&str, &str); 7] = [
    ("state", crate::store::FILE),
    ("history", crate::store::HISTORY),
    ("changelog", crate::changelog::DIR),
    ("validator_lanes", "validator/lanes"),
    ("validator_commits", "validator/commits"),
    ("validator_consensus", "validator/consensus"),
    ("validator_served", "validator/served"),
];

/// Measures the stores under `data`, and `snapshots` if set, every
/// [`EVERY`] until the process ends.
pub fn watch(data: PathBuf, snapshots: Option<PathBuf>) {
    crate::priority::spawn("disk", move || loop {
        sample(&data, snapshots.as_deref());
        std::thread::sleep(EVERY);
    });
}

fn sample(data: &Path, snapshots: Option<&Path>) {
    let mut sizes: Vec<_> = STORES
        .iter()
        .map(|(name, path)| (*name, bytes(&data.join(path))))
        .collect();
    if let Some(dir) = snapshots {
        sizes.push(("snapshots", bytes(dir)));
    }
    *METRICS.disk.lock().unwrap_or_else(|e| e.into_inner()) = sizes;
    if let Some((free, size)) = space(data) {
        METRICS.disk_free.store(free, Relaxed);
        METRICS.disk_size.store(size, Relaxed);
    }
}

/// The bytes of the files at or under `path`, 0 if there are none.
fn bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    fs::read_dir(path).map_or(0, |entries| {
        entries.flatten().map(|e| bytes(&e.path())).sum()
    })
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
        let dir = std::env::temp_dir().join(format!("seth-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("validator/lanes/a")).unwrap();
        fs::write(dir.join(crate::store::FILE), [0; 10]).unwrap();
        fs::write(dir.join("validator/lanes/x"), [0; 3]).unwrap();
        fs::write(dir.join("validator/lanes/a/y"), [0; 4]).unwrap();
        assert_eq!(bytes(&dir.join(crate::store::FILE)), 10);
        assert_eq!(bytes(&dir.join("validator/lanes")), 7);
        assert_eq!(bytes(&dir.join("validator/commits")), 0);
        #[cfg(target_os = "linux")]
        assert!(space(&dir).is_some_and(|(free, size)| 0 < free && free <= size));
        fs::remove_dir_all(&dir).unwrap();
    }
}
