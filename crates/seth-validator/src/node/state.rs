/// The consensus state, locked, timing how long it is held when its
/// acquisition was sampled.
struct Locked<'a> {
    state: MutexGuard<'a, State>,
    since: Option<Instant>,
    times: &'a LockTimes,
}

impl std::ops::Deref for Locked<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl std::ops::DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        if let Some(since) = self.since {
            self.times.held(since.elapsed());
        }
    }
}

struct State {
    /// The epoch of the road being decided.
    epoch: Epoch,
    consensus: Consensus,
    commits: Log,
    /// The road before which every CommitQC is on disk.
    synced: u64,
    /// What each CommitQC not yet on disk prunes, by road, applied once it is.
    unpruned: VecDeque<(u64, Vec<Prune>)>,
    /// The latest CommitQCs, oldest first.
    qcs: VecDeque<CommitQc>,
    lanes: Lanes,
    tally: Tally,
    app: AppVotes,
    /// The last road finalised when the member opened.
    opened: u64,
    /// Finalised roads not yet handed to `served`, oldest first.
    unserved: VecDeque<Unserved>,
    /// The encoded size of the lane blocks `unserved` holds.
    unserved_bytes: usize,
    /// The lane blocks waiting in `unserved` encode to at most this many bytes.
    max_unserved_bytes: usize,
    /// This member's votes for the lane blocks it holds, and the LaneQCs of
    /// its own lane that it sends every member.
    lane_votes: Vec<LaneVote>,
    /// When this member signed each vote it sent to the lane's owner alone,
    /// by lane and block number, oldest first.
    unsettled: VecDeque<(Instant, LaneVote)>,
    /// The blocks, by lane and number, whose vote went to every member
    /// because no LaneQC came within a view timeout.
    overdue: HashSet<([u8; 32], u64)>,
    /// The lane and block number of each LaneQC sent to every member.
    sent_qcs: HashSet<([u8; 32], u64)>,
    /// This member's votes for the roads without an AppQC, to serve peers
    /// that connect.
    app_votes: VecDeque<SignedAppVote>,
    /// Own lane blocks not yet finalised, by number, with when each was made.
    produced: VecDeque<(u64, Instant)>,
    /// The last road with an AppQC when the lanes held were last set.
    anchor: u64,
    /// The first road after the epoch of `anchor`.
    anchor_next: u64,
    /// The own lane block written but not yet synced, which is not served.
    unsynced: Option<u64>,
    /// Per peer lane, ends when the last block written to it is synced. A sync
    /// waits for the one before it, so a failed sync fails the next.
    syncing: HashMap<[u8; 32], oneshot::Receiver<()>>,
    /// Peers' messages this epoch's consensus refused, oldest first. Some
    /// may be for the next epoch, which peers can reach first.
    refused: VecDeque<([u8; 32], ConsensusMsg)>,
    /// By peer, the consensus messages heard and connections open.
    heard: HashMap<[u8; 32], Heard>,
    pace: Pace,
    /// When consensus may take up the road it moved to, if not yet.
    held: Option<Instant>,
    /// Peers' messages that came while consensus was held, oldest first.
    waiting: VecDeque<([u8; 32], ConsensusMsg)>,
    /// Peers' lane votes for the next epoch, oldest first.
    early_votes: VecDeque<LaneVote>,
    /// By lane, the LaneQC of the next epoch for the highest block a peer
    /// sent one for. Not verified until this member enters that epoch.
    early_qcs: HashMap<[u8; 32], LaneQc>,
    /// The tip votes of a post-quantum committee.
    tips: Tips,
}

impl Node {
    fn lock(&self) -> Locked<'_> {
        let times = &self.stats.state_lock;
        let asked = times.sample().then(Instant::now);
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let since = asked.map(|asked| {
            let now = Instant::now();
            times.waited(now - asked);
            now
        });
        Locked {
            state,
            since,
            times,
        }
    }

    fn lock_served(&self) -> MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_mempool(&self) -> MutexGuard<'_, Mempool> {
        self.mempool.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_blocks(&self) -> MutexGuard<'_, Blocks> {
        self.blocks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The committee of the road being decided.
    fn committee(&self) -> Arc<Committee> {
        self.committee
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Wakes what waits on the state, and what waits on this member's lane
    /// only once it moved.
    fn bump(&self, st: &State) {
        self.changed.send_modify(|n| *n += 1);
        let own = (st.lanes.next(&self.key), st.unsynced);
        self.own_lane
            .send_if_modified(|was| std::mem::replace(was, own) != own);
        let front = st.unserved.front().map(|u| (u.index, u.complete()));
        self.unserved_front
            .send_if_modified(|was| std::mem::replace(was, front) != front);
        let view = Some(st.consensus.view());
        self.view
            .send_if_modified(|was| std::mem::replace(was, view) != view);
    }
}
