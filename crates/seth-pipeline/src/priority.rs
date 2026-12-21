//! Bulk work (execution, sealing, saving, history) runs below the default
//! priority, so the validator's consensus and networking threads get a CPU
//! first when the process has fewer than it has busy threads. Lowering a
//! thread's own priority needs no privilege, and it only matters while
//! threads wait for a CPU.

use std::thread::{self, JoinHandle};

/// The nice level bulk threads run at, the lowest Linux has: with fewer, a
/// busy executor still delays consensus by milliseconds.
const BULK_NICE: i32 = 19;

/// Lowers the calling thread to bulk priority. A thread it cannot lower runs
/// on as it was.
pub fn bulk() {
    #[cfg(target_os = "linux")]
    {
        // On Linux this acts on the calling thread, not the whole process.
        let _ = rustix::process::setpriority_process(None, BULK_NICE);
    }
}

/// Starts a thread named `name` that runs `f` at bulk priority, panicking if
/// it cannot, as `thread::spawn` does.
pub fn spawn<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    spawn_at(name, true, f)
}

/// Starts a thread named `name` that runs `f`, at bulk priority if `bulk`.
pub fn spawn_at<T: Send + 'static>(
    name: &str,
    bulk: bool,
    f: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            if bulk {
                self::bulk();
            }
            let _ending = Ending;
            f()
        })
        .expect("a thread starts")
}

/// Counts its thread's CPU time when dropped, as the thread ends.
struct Ending;

impl Drop for Ending {
    fn drop(&mut self) {
        crate::metrics::METRICS.thread_cpu.ending();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rustix::process::getpriority_process;

    #[test]
    fn lowers_only_the_bulk_thread() {
        let before = getpriority_process(None).unwrap();
        let (name, nice) = spawn("bulk-test", || {
            let t = thread::current();
            (
                t.name().map(String::from),
                getpriority_process(None).unwrap(),
            )
        })
        .join()
        .unwrap();
        assert_eq!(name.as_deref(), Some("bulk-test"));
        assert_eq!(nice, BULK_NICE);
        assert_eq!(getpriority_process(None).unwrap(), before);
    }

    #[test]
    fn leaves_a_thread_not_bulk_as_it_was() {
        let before = getpriority_process(None).unwrap();
        let nice = spawn_at("normal-test", false, || getpriority_process(None).unwrap())
            .join()
            .unwrap();
        assert_eq!(nice, before);
    }
}
