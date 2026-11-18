#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use prost::Message;
use seth_p2p::autobahn::*;
use seth_p2p::ed25519;
use seth_p2p::verify::*;

static EPOCH: LazyLock<Epoch> = LazyLock::new(|| Epoch {
    index: 1,
    first_road: 100,
    next_road: 200,
    committee: Committee::new(
        (1..=4)
            .map(|i| Member {
                key: ed25519::public(&[i; 32]),
                joined: 0,
                weight: u64::from(i),
            })
            .collect(),
    )
    .unwrap(),
});

fn check<M: Message + Default>(data: &[u8], verify: impl FnOnce(&M)) {
    if let Ok(m) = M::decode(data) {
        verify(&m);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    let ep = &*EPOCH;
    match which % 13 {
        0 => check(data, |m: &CommitQc| drop(verify_commit_qc(m, ep))),
        1 => check(data, |m: &FullCommitQc| drop(verify_full_commit_qc(m, ep))),
        2 => check(data, |m: &AppQc| drop(verify_app_qc(m, ep))),
        3 => check(data, |m: &StateSyncProof| {
            drop(verify_state_sync_proof(m, ep))
        }),
        4 => check(data, |m: &SignedAppVote| drop(verify_app_vote(m, ep))),
        5 => check(data, |m: &LaneQc| drop(verify_lane_qc(m, ep))),
        6 => check(data, |m: &SignedBlockHeader| {
            drop(verify_lane_vote(m, &ep.committee))
        }),
        7 => check(data, |m: &SignedLaneVote| drop(verify_lane_vote_v2(m, ep))),
        8 => check(data, |m: &SignedPrepareVote| {
            drop(verify_prepare_vote(m, ep))
        }),
        9 => check(data, |m: &SignedCommitVote| drop(verify_commit_vote(m, ep))),
        10 => check(data, |m: &PrepareQc| drop(verify_prepare_qc(m, ep))),
        11 => check(data, |m: &FullTimeoutVote| {
            drop(verify_full_timeout_vote(m, ep))
        }),
        _ => check(data, |m: &ConsensusMsg| match &m.t {
            Some(Consensus::Proposal(p)) => {
                let genesis = Timestamp {
                    seconds: Some(1_700_000_000),
                    nanos: Some(0),
                };
                let view = seth_p2p::verify::View {
                    epoch: 1,
                    index: 100,
                    number: 0,
                };
                let vs = ViewSpec {
                    epoch: ep,
                    committed: None,
                    genesis: &genesis,
                    view,
                    timeout: None,
                    view_timeout: Duration::from_secs(1),
                };
                drop(verify_full_proposal(p, &vs));
            }
            Some(Consensus::TimeoutQc(q)) => drop(verify_timeout_qc(q, ep, 100)),
            _ => {}
        }),
    }
});
