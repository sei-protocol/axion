//! A save covers a particular executed head and the AppQCs durable with it.
//! Stop waits for writes without holding the chain lock, and only a finished
//! save moves the restart cursor.
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use axion_executor::{Layer, Rows};
use axion_giga::{block::Tip, governance};
use axion_gov::upgrade;
use axion_lthash::LtHash;
use axion_rpc::Rpc;
use tracing::{error, warn};

use axion_storage::{self as storage, Computed};

use crate::chain::Chain;
use crate::failure::Halt;
use crate::metrics::{Metrics, Stage, METRICS};
use crate::priority;

#[derive(Default)]
pub struct SaveState {
    /// Last executed road on disk.
    pub saved: u64,
    /// The checked road of the last finished save.
    pub checked: u64,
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
        self.saves.saved < road && self.state_sync.as_ref().is_some_and(|s| s.wants(road))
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
            Some(_) => {
                self.saves.queued = self.freeze_save();
                self.update_save_queue_metric();
            }
        }
    }

    fn update_save_queue_metric(&self) {
        let depth =
            u64::from(self.saves.running.is_some()) + u64::from(self.saves.queued.is_some());
        METRICS.save_queue.store(depth, Relaxed);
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
        self.published
            .set_timestamp(self.head.as_ref().map_or(0, |road| road.timestamp));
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
        #[cfg(feature = "bud-proofs")]
        let (bud_recorder, bud_store) = (self.bud_recorder.clone(), self.bud_store.clone());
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
            #[cfg(feature = "bud-proofs")]
            if let Some(bud_recorder) = bud_recorder {
                if let Err(e) = bud_recorder.wait_recorded() {
                    warn!(error = %e, "waiting for BUD recorder before save failed");
                } else if let Some(bud_store) = bud_store {
                    if let Err(e) = bud_store.sync() {
                        warn!(error = %e, "syncing bud.redb before save failed");
                    }
                }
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
        self.update_save_queue_metric();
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
        let elapsed = saving.started.elapsed();
        Metrics::add_nanos(&METRICS.save_nanos, elapsed);
        METRICS.observe_stage(Stage::Save, elapsed);
        METRICS.saves.fetch_add(1, Relaxed);
        if let Some(frozen) = self.saves.completed(saving.road, checked, saving.layer) {
            self.spawn_save(frozen);
        } else {
            self.update_save_queue_metric();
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

/// Checked roads between saves of the state to `--data`.
const SAVE_EVERY: u64 = 1000;
/// How often the follow loop looks whether a save it waits for finished.
pub(super) const SAVE_POLL: Duration = Duration::from_millis(10);
/// How long after a graceful stop begins the save of the head may run,
/// under the 30 s Kubernetes gives a pod to stop by default.
pub const STOP_SAVE_WITHIN: Duration = Duration::from_secs(25);
/// Roads between two snapshots without `--snapshot-every`.
pub const SNAPSHOT_EVERY: u64 = 10 * SAVE_EVERY;

/// Writes the upgrade-info.json of a halt at road `block` for `plan` into
/// `data`, if set, and returns the line sei-chain prints for the halt.
pub(super) fn halt_for_upgrade(data: Option<&Path>, plan: &upgrade::Plan, block: u64) -> String {
    let needed = upgrade::Halt::Needed {
        plan: plan.clone(),
        block,
    }
    .to_string();
    match data.map(|dir| governance::write_upgrade_info(dir, plan, block)) {
        Some(Err(e)) => format!("{needed}\nwriting {}: {e}", governance::UPGRADE_INFO_FILE),
        _ => needed,
    }
}

/// Saves the head if `head`, else waits for a running save, then records
/// the roads queued and syncs this member's AppQCs, giving up on what is
/// not done by `deadline`.
pub async fn save_for_stop(
    rpc: &Rpc<Chain>,
    head: bool,
    deadline: Instant,
) -> std::result::Result<(), String> {
    let saved = match head {
        true => save_head(rpc, Some(deadline)).await,
        false => finish_saving(rpc, Some(deadline)).await,
    };
    let recorder = rpc.chain().recorder.clone();
    let recorded = recorder.map_or(Ok(true), |r| r.wait_recorded_until(deadline));
    if recorded.as_ref().is_ok_and(|done| !done) {
        warn!(target: "axion_follow", "stopping before the roads queued were recorded, out of time");
    }
    let recorded = recorded.map(drop);
    // Otherwise the AppQCs formed since the last road reach disk only with
    // the next one, and the restart votes again for their roads.
    let validator = rpc.chain().validator.clone();
    if let Some(v) = validator {
        let synced = done_by(deadline, move || v.sync_app_qcs(0)).await;
        if !synced.is_some_and(|s| s.is_ok()) {
            warn!(target: "axion_follow", "stopping before the AppQCs kept were synced");
        }
    }
    saved
        .map_err(|h| format!("{h:?}"))
        .and(recorded.map_err(|e| format!("recording roads: {e}")))
}

/// Runs `f` on a thread of its own and returns its result, or `None` if it
/// is not done by `deadline`. Unlike a blocking task, which the runtime
/// waits for as it shuts down, the thread is left for the exit to end.
pub(super) async fn done_by<T: Send + 'static>(
    deadline: Instant,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    thread::Builder::new()
        .name("stop-sync".into())
        .spawn(move || drop(tx.send(f())))
        .ok()?;
    tokio::time::timeout_at(deadline.into(), rx)
        .await
        .ok()?
        .ok()
}

/// Saves the head once a running save is done, so a restart resumes from
/// it. A save still running at `deadline`, if any, is left for the exit to
/// cut short, as a kill would, and none starts past it; the restart then
/// resumes from the last save that finished.
pub(super) async fn save_head(
    rpc: &Rpc<Chain>,
    deadline: Option<Instant>,
) -> std::result::Result<(), Halt> {
    while rpc.chain().saves.running.is_some() {
        if !save_done(rpc, deadline).await {
            let road = rpc.chain().next - 1;
            warn!(target: "axion_follow", road, "stopping before the running save finished");
            return Ok(());
        }
        rpc.chain_mut().finish_save(true)?;
    }
    {
        let mut chain = rpc.chain_mut();
        if chain.store.is_none() || chain.next <= chain.saves.saved + 1 {
            return Ok(());
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            let road = chain.next - 1;
            warn!(target: "axion_follow", road, "stopping without saving the head, out of time");
            return Ok(());
        }
        chain.start_save();
    }
    if !save_done(rpc, deadline).await {
        let road = rpc.chain().next - 1;
        warn!(target: "axion_follow", road, "stopping before the save of the head finished");
        return Ok(());
    }
    rpc.chain_mut().finish_save(true)
}

/// Saves the chain before a halt at a road that does not execute, so a
/// restart resumes from that road, without holding the chain from RPC
/// readers while the save runs.
pub(super) async fn save_and_halt(rpc: &Rpc<Chain>, halt: Halt) -> Halt {
    if !rpc.chain().save_before_halt {
        return halt;
    }
    let saved = save_head(rpc, None).await;
    rpc.chain_mut().save_before_halt = false;
    saved.err().unwrap_or(halt)
}

/// Returns `halted` once a running save is done.
pub async fn after_saving<T>(rpc: &Rpc<Chain>, halted: T) -> T {
    if let Err(saving) = finish_saving(rpc, None).await {
        error!(target: "axion_follow", error = ?saving, "saving");
    }
    halted
}

/// Moves the state onto the rows written by the running and queued saves,
/// leaving any save still writing at `deadline` for the exit to cut short.
async fn finish_saving(
    rpc: &Rpc<Chain>,
    deadline: Option<Instant>,
) -> std::result::Result<(), Halt> {
    while rpc.chain().saves.running.is_some() {
        if !save_done(rpc, deadline).await {
            let road = rpc.chain().next - 1;
            warn!(target: "axion_follow", road, "stopping before the running save finished");
            break;
        }
        rpc.chain_mut().finish_save(true)?;
    }
    Ok(())
}

/// Waits for a running save to finish, or until `deadline`, without holding
/// the chain from RPC readers, so that joining it then takes no time.
async fn save_done(rpc: &Rpc<Chain>, deadline: Option<Instant>) -> bool {
    while rpc.chain().saves.writing() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return false;
        }
        tokio::time::sleep(SAVE_POLL).await;
    }
    true
}

/// Why the follower stopped, given why it began to and how its stop went,
/// keeping both reasons when both failed.
pub fn stop_outcome(
    stopped: std::result::Result<(), String>,
    done: std::result::Result<(), String>,
) -> std::result::Result<(), String> {
    match (stopped, done) {
        (Err(why), Err(e)) => Err(format!("{why}; then {e}")),
        (stopped, done) => done.and(stopped),
    }
}
