//! Execution and AppQCs advance independently, even across peer changes.
use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use seth_giga::apphash::Hash;
use seth_p2p::autobahn::AppQc;

use crate::chain::{Chain, Computed};
use crate::failure::Halt;
use crate::metrics::METRICS;

#[derive(Default)]
pub(super) struct AppHashTracker {
    pub(super) computed: BTreeMap<u64, Computed>,
    /// Last road whose computed AppHash matches the committee.
    pub(super) checked: u64,
    /// AppQCs for roads not executed yet. They outlive the peer that sent
    /// them, and a stream is read only while fewer than
    /// [`QUEUED_APP_QCS`](crate::following::QUEUED_APP_QCS)
    /// are queued.
    pub(super) signed: BTreeMap<u64, Hash>,
}

impl AppHashTracker {
    pub(super) fn record(&mut self, road: u64, hashes: Computed) {
        self.computed.insert(road, hashes);
        while self.computed.len() as u64 > KEEP {
            self.computed.pop_first();
        }
    }

    fn queue(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        let replaced = self.signed.insert(road, signed);
        METRICS
            .app_qcs_queued
            .store(self.signed.len() as u64, Relaxed);
        match replaced {
            Some(other) if other != signed => Err(Halt::Fatal(format!(
                "road {road}: the committee signed both app hash {} and {}",
                hex::encode(other),
                hex::encode(signed)
            ))),
            _ => Ok(()),
        }
    }

    /// Compares an AppQC with the road it certifies, already executed.
    /// Each app hash chains its predecessor, so a match also confirms every
    /// earlier road; an AppQC at or below the checked road adds nothing.
    /// Returns whether snapshot producers can advance.
    fn check(&mut self, road: u64, signed: Hash) -> std::result::Result<bool, Halt> {
        let Some(c) = self.computed.get(&road) else {
            if road <= self.checked {
                return Ok(false);
            }
            return Err(Halt::Fatal(format!(
                "road {road}: AppQC for a road whose hashes are no longer kept"
            )));
        };
        if c.app != signed {
            return Err(Halt::Fatal(format!(
                "road {road}: committee signed app hash {}, Seth computed {} \
                 (state {}, BUD {}, receipts {})",
                hex::encode(signed),
                hex::encode(c.app),
                hex::encode(c.state),
                hex::encode(c.bud),
                hex::encode(c.receipts),
            )));
        }
        if road <= self.checked {
            return Ok(false);
        }
        self.checked = road;
        METRICS.checked_road.store(road, Relaxed);
        Ok(true)
    }
}

impl Chain {
    /// Checks an AppQC against the computed app hash, or queues it until its
    /// road executes.
    pub(super) fn receive_qc(
        &mut self,
        road: u64,
        signed: Hash,
        qc: &AppQc,
    ) -> std::result::Result<(), Halt> {
        if let Some(s) = &mut self.snapshots {
            s.signed(road, qc);
        }
        if let Some(s) = &mut self.state_sync {
            s.signed(road, qc);
        }
        self.receive(road, signed)
    }

    pub(super) fn receive(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        if road < self.next {
            return self.check(road, signed);
        }
        self.hashes.queue(road, signed)
    }

    /// How many executed roads no AppQC has confirmed yet.
    pub(super) fn unchecked(&self) -> u64 {
        self.next - self.hashes.checked - 1
    }

    /// Whether to wait for an AppQC before executing more roads: half of
    /// [`KEEP`] roads are unchecked and none queued will check once they run.
    pub(super) fn awaits_app_qc(&self) -> bool {
        self.unchecked() >= KEEP / 2 && self.hashes.signed.range(self.next..).next().is_none()
    }

    /// Checks the queued AppQCs whose roads have executed.
    pub(super) fn settle(&mut self) -> std::result::Result<(), Halt> {
        while let Some((road, signed)) = self.hashes.signed.pop_first() {
            if road >= self.next {
                self.hashes.signed.insert(road, signed);
                break;
            }
            self.check(road, signed)?;
        }
        METRICS
            .app_qcs_queued
            .store(self.hashes.signed.len() as u64, Relaxed);
        Ok(())
    }

    fn check(&mut self, road: u64, signed: Hash) -> std::result::Result<(), Halt> {
        if self.hashes.check(road, signed)? {
            if let Some(s) = &mut self.snapshots {
                s.poll(road);
            }
            if let Some(s) = &mut self.state_sync {
                s.poll(road);
            }
        }
        Ok(())
    }
}
/// Roads whose hashes are kept to check AppQCs that arrive after them.
pub(super) const KEEP: u64 = 4096;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{chain, computed};

    #[test]
    fn a_queued_mismatch_halts_when_the_road_executes() {
        let mut c = chain();
        c.receive(9, [0; 32]).unwrap();
        c.hashes.record(9, computed(9));
        c.next = 10;
        assert!(matches!(c.settle(), Err(Halt::Fatal(_))));
        assert_eq!(c.hashes.checked, 6);
    }

    #[test]
    fn app_qcs_are_checked_in_road_order_whatever_order_they_arrive_in() {
        let mut c = chain();
        c.receive(10, [10; 32]).unwrap();
        c.receive(10, [10; 32]).unwrap();
        c.receive(8, [8; 32]).unwrap();
        c.receive(7, [7; 32]).unwrap();
        c.receive(5, [0; 32]).unwrap();
        assert_eq!((c.hashes.checked, c.hashes.signed.len()), (8, 1));
        c.settle().unwrap();
        assert_eq!(c.hashes.checked, 8);
        c.hashes
            .computed
            .extend([(9, computed(9)), (10, computed(10))]);
        c.next = 11;
        c.settle().unwrap();
        assert_eq!((c.hashes.checked, c.hashes.signed.len()), (10, 0));
    }

    #[test]
    fn awaits_an_app_qc_only_when_none_queued_will_check() {
        let mut c = chain();
        assert!(!c.awaits_app_qc());
        c.next = c.hashes.checked + 1 + KEEP / 2;
        assert!(c.awaits_app_qc());
        c.receive(c.next + 10, [0; 32]).unwrap();
        assert!(!c.awaits_app_qc());
    }

    #[test]
    fn halts_on_app_qcs_it_cannot_agree_with() {
        let fatal = |r: std::result::Result<(), Halt>| matches!(r, Err(Halt::Fatal(_)));
        assert!(fatal(chain().receive(7, [0; 32])));
        let mut c = chain();
        c.receive(8, [8; 32]).unwrap();
        assert!(
            fatal(c.receive(7, [0; 32])),
            "conflicts with a checked road"
        );
        let mut c = chain();
        c.receive(10, [10; 32]).unwrap();
        assert!(fatal(c.receive(10, [0; 32])), "two hashes for one road");
        let mut c = chain();
        c.hashes.computed.remove(&7);
        assert!(fatal(c.receive(7, [7; 32])), "hashes no longer kept");
    }
}
