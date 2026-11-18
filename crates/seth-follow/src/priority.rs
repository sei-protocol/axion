//! Bulk work (execution, sealing, saving, history) runs below the default
//! priority, so the validator's consensus and networking threads get a CPU
//! first when the process has fewer than it has busy threads. Lowering a
//! thread's own priority needs no privilege.

use std::thread::{self, JoinHandle};

/// How many nice levels bulk threads run below the thread that starts them.
const BULK_NICE: i32 = 10;
/// The lowest priority Linux has.
const MAX_NICE: i32 = 19;

/// Lowers the calling thread to bulk priority. A thread it cannot lower runs
/// on as it was.
pub fn bulk() {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{getpriority_process, setpriority_process};
        // On Linux these act on the calling thread, not the whole process.
        if let Ok(nice) = getpriority_process(None) {
            let _ = setpriority_process(None, (nice + BULK_NICE).min(MAX_NICE));
        }
    }
}

/// Starts a thread named `name` that runs `f` at bulk priority, panicking if
/// it cannot, as `thread::spawn` does.
pub fn spawn<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            bulk();
            f()
        })
        .expect("a thread starts")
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
        assert_eq!(nice, (before + BULK_NICE).min(MAX_NICE));
        assert_eq!(getpriority_process(None).unwrap(), before);
    }
}
