//! CPU placement for Axion binaries, before they start their worker pools.

#[cfg(target_os = "linux")]
use rustix::{
    io::Errno,
    thread::{sched_getaffinity, sched_setaffinity, CpuSet},
};

/// Restrict this thread and the workers it subsequently creates to a list of
/// logical CPUs. Never widen a mask inherited from a launcher or container.
#[cfg(target_os = "linux")]
pub fn apply(list: &str) -> Result<(), String> {
    let get = || {
        sched_getaffinity(None).map_err(|e| match e {
            Errno::INVAL => format!(
                "cannot read CPU affinity: the kernel may require a mask wider than {} CPUs",
                CpuSet::MAX_CPU
            ),
            _ => format!("cannot read CPU affinity: {e}"),
        })
    };
    let requested = requested_mask(list, get)?;
    sched_setaffinity(None, &requested).map_err(|e| format!("cannot set CPU affinity: {e}"))?;
    // Linux may silently intersect the requested set with cpuset restrictions.
    if get()? != requested {
        return Err(format!("kernel did not apply the full CPU affinity {list}"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply(_: &str) -> Result<(), String> {
    Err("--cpu-affinity requires Linux".into())
}

#[cfg(target_os = "linux")]
fn requested_mask(
    list: &str,
    inherited: impl FnOnce() -> Result<CpuSet, String>,
) -> Result<CpuSet, String> {
    let id = |s: &str| {
        s.parse::<usize>()
            .ok()
            .filter(|&n| !s.starts_with('+') && n < CpuSet::MAX_CPU)
            .ok_or_else(|| format!("invalid CPU ID {s:?} in --cpu-affinity"))
    };
    let mut mask = CpuSet::new();
    for part in list.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last) = (id(first)?, id(last)?);
        if first > last {
            return Err(format!("reversed CPU range {part:?} in --cpu-affinity"));
        }
        for cpu in first..=last {
            mask.set(cpu);
        }
    }
    // Report syntax errors even on hosts where the kernel needs a wider mask.
    let allowed = inherited()?;
    for cpu in 0..CpuSet::MAX_CPU {
        if mask.is_set(cpu) && !allowed.is_set(cpu) {
            return Err(format!("CPU {cpu} is outside the inherited CPU affinity"));
        }
    }
    Ok(mask)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn unexpected_read() -> Result<CpuSet, String> {
        panic!("unexpected affinity read")
    }

    #[test]
    fn lists_and_ranges_use_logical_ids() {
        let mut allowed = CpuSet::new();
        for cpu in [1, 4, 5, 6] {
            allowed.set(cpu);
        }
        let inherited = || Ok(allowed);
        assert_eq!(requested_mask("1,4-6", inherited).unwrap(), allowed);
        assert!(requested_mask("1-6", inherited).is_err());
        assert!(requested_mask("0", inherited).is_err());
    }

    #[test]
    fn validate_the_whole_list_before_reading_affinity() {
        let err = requested_mask("0,3-1", unexpected_read).unwrap_err();
        assert!(err.contains("reversed CPU range"));
    }

    #[test]
    fn reject_invalid_ids_before_indexing_the_mask() {
        for bad in [
            "", "0,", "1-0", "0--1", "-1", "0-", "+1", "x", "0, 1", "0-1-2",
        ] {
            assert!(requested_mask(bad, unexpected_read).is_err(), "{bad:?}");
        }
        assert!(requested_mask(&CpuSet::MAX_CPU.to_string(), unexpected_read).is_err());
        assert!(requested_mask(&format!("0-{}0", usize::MAX), unexpected_read).is_err());
    }

    #[test]
    fn new_workers_inherit_the_restriction() {
        let original = match sched_getaffinity(None) {
            Err(Errno::INVAL) => {
                assert!(apply("0").unwrap_err().contains("wider"));
                return;
            }
            result => result.unwrap(),
        };
        let cpu = (0..CpuSet::MAX_CPU).find(|&n| original.is_set(n)).unwrap();
        // Keep the test runner's affinity intact, even on assertion failure.
        std::thread::spawn(move || {
            apply(&cpu.to_string()).unwrap();
            let worker = std::thread::spawn(|| sched_getaffinity(None).unwrap());
            let mut expected = CpuSet::new();
            expected.set(cpu);
            assert_eq!(worker.join().unwrap(), expected);
        })
        .join()
        .unwrap();
        assert_eq!(sched_getaffinity(None).unwrap(), original);
    }
}
