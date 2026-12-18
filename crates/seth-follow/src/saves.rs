//! A save covers a particular executed head and the AppQCs durable with it.
use super::*;

#[derive(Default)]
pub(super) struct SaveState {
    /// Last executed road on disk.
    pub(super) saved: u64,
    /// The checked road of the last finished save.
    pub(super) checked: u64,
    pub(super) running: Option<Saving>,
    /// A save frozen at a snapshot's road while another ran, which starts
    /// as that one finishes.
    pub(super) queued: Option<Frozen>,
}

impl SaveState {
    fn take_running(&mut self, wait: bool) -> Option<Saving> {
        if wait || self.running.as_ref().is_some_and(|s| s.done.is_finished()) {
            self.running.take()
        } else {
            None
        }
    }
    /// Advance durability only after the new base is visible to readers.
    fn completed(&mut self, road: u64, checked: u64, layer: Arc<Layer>) -> Option<Frozen> {
        self.saved = road;
        self.checked = checked;
        // Dropping every row the save wrote could hold the chain for tens of milliseconds.
        priority::spawn("drop-layer", move || drop(layer));
        self.queued.take()
    }

    pub(super) fn writing(&self) -> bool {
        self.running.as_ref().is_some_and(|s| !s.done.is_finished())
    }
}

impl Chain {
    /// Whether enough roads have executed since the last save to save again.
    pub(super) fn save_due(&self) -> bool {
        self.store.is_some() && self.next > self.saves.saved + SAVE_EVERY
    }

    /// Whether the last road executed is to be snapshotted and not saved yet.
    pub(super) fn snapshot_due(&self) -> bool {
        let road = self.next - 1;
        self.saves.saved < road
            && (self.snapshots.as_ref().is_some_and(|s| s.wants(road))
                || self.state_sync.as_ref().is_some_and(|s| s.wants(road)))
    }

    /// Starts saving the state to `--data`, if set, with the roads not yet
    /// checked, unless a save is running. Execution goes on meanwhile.
    pub(super) fn start_save(&mut self) {
        if self.saves.running.is_none() {
            if let Some(frozen) = self.freeze_save() {
                self.spawn_save(frozen);
            }
        }
    }

    /// Saves the state as it is now, at once or as soon as the running save
    /// finishes, so a snapshot of this road never waits for that save.
    pub(super) fn start_snapshot_save(&mut self) {
        match self.saves.running {
            None => self.start_save(),
            Some(_) => self.saves.queued = self.freeze_save(),
        }
    }

    /// Freezes the state for a save, if the chain has a store.
    fn freeze_save(&mut self) -> Option<Frozen> {
        self.store.as_ref()?;
        // A validator may save as checked only the roads whose AppQCs it has
        // on disk, as a restart re-votes only the roads after the checked one.
        // Roads before the hashes kept can't be voted again, so stay checked.
        let kept = self
            .hashes
            .computed
            .keys()
            .next()
            .map_or(self.hashes.checked, |r| r - 1);
        let floor = if self.validator.is_some() {
            kept.min(self.hashes.checked)
        } else {
            self.hashes.checked
        };
        let unchecked = self.hashes.computed.range(floor + 1..);
        let unchecked = unchecked
            .map(|(road, c)| (*road, c.clone()))
            .collect::<Vec<_>>();
        let lattice = self.state.lattice().clone();
        let layer = self.state.freeze();
        self.published.reset(&self.state, self.next);
        Some(Frozen {
            layer,
            at: (self.next, self.hashes.checked, self.tip),
            floor,
            unchecked,
            lattice,
        })
    }

    /// Starts writing `frozen` beside execution. A frozen layer reads
    /// through the one frozen before it, so it starts only once that one's
    /// save finished.
    fn spawn_save(&mut self, frozen: Frozen) {
        let Some(store) = self.store.clone() else {
            return;
        };
        let (recorder, validator) = (self.recorder.clone(), self.validator.clone());
        let Frozen {
            layer,
            at,
            floor,
            unchecked,
            lattice,
        } = frozen;
        let road = at.0 - 1;
        let frozen = layer.clone();
        let done = priority::spawn("save", move || {
            let (next, mut checked, tip) = at;
            if let Some(recorder) = recorder {
                recorder.wait_recorded()?;
            }
            if let Some(v) = validator {
                let synced = v.sync_app_qcs(floor + 1).inspect_err(|e| {
                    warn!(error = %e, "saving every road kept as unchecked");
                });
                checked = synced.map_or(floor, |gap| checked.min(gap.saturating_sub(1)));
                checked = checked.max(floor);
            }
            let unchecked = unchecked.iter().filter(|(road, _)| *road > checked);
            let mut unchecked = unchecked.map(|(road, c)| (road, c));
            let mut changes = frozen.changes();
            let base = store.save(
                (next, checked, &tip),
                &mut unchecked,
                &mut changes,
                &lattice,
            )?;
            Ok((base, checked))
        });
        self.saves.running = Some(Saving {
            layer,
            road,
            started: Instant::now(),
            done,
        });
    }

    /// Moves the state onto the rows a finished save wrote, first waiting
    /// for a running one if `wait`, then starts the save queued behind it.
    pub(super) fn finish_save(&mut self, wait: bool) -> std::result::Result<(), Halt> {
        let Some(saving) = self.saves.take_running(wait) else {
            return Ok(());
        };
        let (base, checked) = saving
            .done
            .join()
            .map_err(|_| Halt::Fatal("saving the state panicked".into()))?
            .map_err(|e| Halt::Fatal(format!("saving the state: {e}")))?;
        if let Some(s) = &mut self.snapshots {
            s.saved(saving.road, &base);
            s.poll(self.hashes.checked);
        }
        if let Some(s) = &mut self.state_sync {
            s.saved(saving.road, &base);
            s.poll(self.hashes.checked);
        }
        *self
            .saved_rows
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(base.clone());
        self.published.unfreeze(&saving.layer, base.clone());
        self.state.unfreeze(&saving.layer, base);
        Metrics::add_nanos(&METRICS.save_nanos, saving.started.elapsed());
        METRICS.saves.fetch_add(1, Relaxed);
        if let Some(frozen) = self.saves.completed(saving.road, checked, saving.layer) {
            self.spawn_save(frozen);
        }
        Ok(())
    }

    /// Saves the state and waits for the save.
    #[cfg(test)]
    pub(super) fn save(&mut self) -> std::result::Result<(), Halt> {
        self.finish_save(true)?;
        self.start_save();
        self.finish_save(true)
    }
}

/// The state frozen for a save: the rows changed since the save before it,
/// the head as of the freeze, and the roads not yet checked then.
pub(super) struct Frozen {
    layer: Arc<Layer>,
    at: (u64, u64, Tip),
    floor: u64,
    unchecked: Vec<(u64, Computed)>,
    lattice: LtHash,
}

/// A save of the state up to `road`, writing `layer` beside execution.
pub(super) struct Saving {
    layer: Arc<Layer>,
    road: u64,
    started: Instant,
    /// The rows saved and the road saved as checked.
    done: thread::JoinHandle<storage::Result<(Arc<dyn Rows>, u64)>>,
}
