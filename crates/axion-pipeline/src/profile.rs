//! CPU profiles taken on request: every thread sampled for a while, and
//! returned as folded stacks, one `thread;outer;..;inner count` line per
//! stack, which flamegraph.pl, inferno and speedscope read. Unwinding walks
//! frame pointers so `SIGPROF` never calls `_Unwind_Backtrace`; build with
//! `--profile profiling` and
//! `RUSTFLAGS="-C force-frame-pointers=yes" CFLAGS="-fno-omit-frame-pointer"`
//! for fuller stacks.

use std::fmt::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

/// The longest profile one request may take.
pub const MAX_SECONDS: u64 = 60;

/// Samples per second, off the beat of anything that runs on a timer.
const FREQUENCY: i32 = 99;

/// Whether a profile is being taken.
static TAKING: AtomicBool = AtomicBool::new(false);

/// Why a profile was not taken.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Busy,
    Failed(String),
}

/// Samples every thread for `seconds`, capped at [`MAX_SECONDS`], unless
/// another profile is being taken.
pub async fn cpu(seconds: u64) -> Result<String, Refused> {
    if TAKING.swap(true, SeqCst) {
        return Err(Refused::Busy);
    }
    let _taking = Taking;
    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(FREQUENCY)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .map_err(|e| {
            Refused::Failed(
                check_temp_dir(&std::env::temp_dir())
                    .err()
                    .unwrap_or(e.to_string()),
            )
        })?;
    tokio::time::sleep(Duration::from_secs(seconds.min(MAX_SECONDS))).await;
    let report = tokio::task::spawn_blocking(move || guard.report().build());
    let report = report.await.map_err(|e| Refused::Failed(e.to_string()))?;
    let report = report.map_err(|e| Refused::Failed(e.to_string()))?;
    Ok(folded(&report))
}

/// Checks that `dir` takes the file the profiler keeps samples in. The
/// profiler makes it in the temp directory when the first profile is taken,
/// and fails every profile after if it cannot.
pub fn check_temp_dir(dir: &Path) -> Result<(), String> {
    match tempfile::NamedTempFile::new_in(dir) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "--cpu-profile needs a writable temp directory, {} from TMPDIR: {e}",
            dir.display()
        )),
    }
}

struct Taking;

impl Drop for Taking {
    fn drop(&mut self) {
        TAKING.store(false, SeqCst);
    }
}

fn folded(report: &pprof::Report) -> String {
    let mut out = String::new();
    for (frames, count) in &report.data {
        // `;` separates frames, and names such as `<[u8; 32]>::f` hold one.
        out += &frames.thread_name_or_id().replace(';', ",");
        for symbol in frames.frames.iter().rev().flat_map(|f| f.iter().rev()) {
            let _ = write!(out, ";{}", symbol.name().replace(';', ","));
        }
        let _ = writeln!(out, " {count}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises tests that take a CPU profile, since [`TAKING`] allows one
    /// at a time per process.
    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn needs_a_writable_temp_dir() {
        check_temp_dir(&std::env::temp_dir()).unwrap();
        let missing = std::env::temp_dir().join("axion-no-such-dir");
        let why = check_temp_dir(&missing).unwrap_err();
        assert!(why.contains("axion-no-such-dir from TMPDIR"), "{why}");
    }

    #[tokio::test]
    async fn takes_one_profile_at_a_time() {
        let _guard = TEST_LOCK.lock().await;
        let first = tokio::spawn(cpu(1));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(cpu(1).await, Err(Refused::Busy));
        let busy = std::thread::spawn(|| (0..50_000_000u64).fold(0, |a, b| a ^ b.wrapping_mul(31)));
        let stacks = first.await.unwrap().unwrap();
        busy.join().unwrap();
        assert!(stacks.lines().all(|l| l
            .rsplit_once(' ')
            .is_some_and(|(_, n)| n.parse::<u64>().is_ok())));
        assert!(
            cpu(0).await.is_ok(),
            "the next profile is taken once one ends"
        );
    }

    #[cfg(feature = "pq")]
    #[tokio::test]
    async fn profiles_while_signing_ml_dsa_65() {
        use std::sync::atomic::Ordering::Relaxed;
        use std::sync::Arc;

        let _guard = TEST_LOCK.lock().await;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        // aws-lc picks Keccak x4 by CPU features, so some CPUs miss the crashing routine.
        let signer = std::thread::Builder::new()
            .name("mldsa-signer".into())
            .spawn(move || {
                let key = axion_pq::hot::Key::from_seed(axion_pq::hot::Scheme::MlDsa65, &[7; 32]);
                let mut count = 0u64;
                while !flag.load(Relaxed) {
                    let sig = key.sign(b"profile-test", &count.to_le_bytes());
                    std::hint::black_box(sig);
                    count += 1;
                }
                count
            })
            .unwrap();
        let result = cpu(2).await;
        stop.store(true, Relaxed);
        let signed = signer.join().unwrap();
        let stacks = result.unwrap();
        assert!(signed > 0);
        assert!(stacks.lines().all(|l| l
            .rsplit_once(' ')
            .is_some_and(|(_, n)| n.parse::<u64>().is_ok())));
        assert!(
            stacks.lines().any(|l| l.starts_with("mldsa-signer")),
            "{stacks}"
        );
    }
}
