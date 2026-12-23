//! The CPUs the follower sizes its thread pools from.

use std::env;
use std::num::NonZero;
use std::sync::OnceLock;
use std::thread;

static BUDGET: OnceLock<usize> = OnceLock::new();

/// Sets the process-wide CPU budget before `budget()` is first queried.
pub fn set_budget(cpus: usize) {
    if cpus > 0 {
        let _ = BUDGET.set(cpus);
    }
}

/// `AXION_CPUS` when set, for a pod whose CPU request is below the CPUs it can
/// see; otherwise the fewer of the process's affinity and its cgroup's CPU
/// quota.
pub fn budget() -> usize {
    *BUDGET.get_or_init(|| parse(env::var("AXION_CPUS").ok().as_deref()))
}

fn parse(set: Option<&str>) -> usize {
    match set.map(str::parse::<NonZero<usize>>) {
        Some(Ok(n)) => n.get(),
        Some(Err(e)) => {
            tracing::warn!(error = %e, "AXION_CPUS is not a positive integer, so it is ignored");
            thread::available_parallelism().map_or(1, NonZero::get)
        }
        None => thread::available_parallelism().map_or(1, NonZero::get),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_a_positive_count_and_ignores_anything_else() {
        let seen = thread::available_parallelism().map_or(1, NonZero::get);
        assert_eq!(parse(Some("3")), 3);
        assert_eq!(parse(None), seen);
        assert_eq!(parse(Some("0")), seen);
        assert_eq!(parse(Some("x")), seen);
    }
}
