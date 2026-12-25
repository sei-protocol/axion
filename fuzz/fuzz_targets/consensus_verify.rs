#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use prost::Message;
use axion_p2p::autobahn::*;
use axion_p2p::ed25519;
use axion_p2p::verify::*;
use axion_validator::app;

/// The seeds of the committee members, as `EPOCH` keys them.
const SEEDS: [[u8; 32]; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

static EPOCH: LazyLock<Epoch> = LazyLock::new(|| Epoch {
    index: 1,
    first_road: 100,
    next_road: 200,
    committee: Committee::new(
        713715, SEEDS
            .iter()
            .zip(1..)
            .map(|(seed, weight)| Member {
                key: ed25519::public(seed),
                joined: 0,
                weight,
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
    match which % 14 {
        0 => check(data, |m: &CommitQc| drop(verify_commit_qc(m, ep))),
        1 => check(data, |m: &FullCommitQc| drop(verify_full_commit_qc(m, ep))),
        2 => check(data, |m: &AppQc| drop(verify_app_qc(m, ep))),
        3 => check(data, |m: &StateSyncProof| {
            drop(verify_state_sync_proof(m, ep))
        }),
        4 => check(data, |m: &SignedAppVote| drop(verify_app_vote(m, ep))),
        5 => check(data, |m: &LaneQc| drop(verify_lane_qc(m, ep))),
        6 => check(data, |m: &SignedLaneVote| drop(verify_lane_vote(m, ep))),
        7 => check(data, |m: &SignedLaneVote| {
            drop(lane_vote_signer(m, &ep.committee))
        }),
        8 => check(data, |m: &SignedPrepareVote| {
            drop(verify_prepare_vote(m, ep))
        }),
        9 => check(data, |m: &SignedCommitVote| drop(verify_commit_vote(m, ep))),
        10 => check(data, |m: &PrepareQc| drop(verify_prepare_qc(m, ep))),
        11 => check(data, |m: &FullTimeoutVote| {
            drop(verify_full_timeout_vote(m, ep))
        }),
        12 => {
            let Some((&signers, data)) = data.split_first() else {
                return;
            };
            check(data, |p: &AppProposal| {
                signed_app_votes(p, signers, ep);
            });
        }
        _ => check(data, |m: &ConsensusMsg| match &m.t {
            Some(Consensus::Proposal(p)) => {
                let genesis = Timestamp {
                    seconds: Some(1_700_000_000),
                    nanos: Some(0),
                };
                let view = axion_p2p::verify::View {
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
            Some(Consensus::TimeoutQc(q)) => drop(verify_timeout_qc(q, ep, None)),
            _ => {}
        }),
    }
});

/// Has the members `signers` picks (bit `i` is member `i % 4`) vote for `p`
/// as validators do, and checks each vote and the AppQC they form.
fn signed_app_votes(p: &AppProposal, signers: u8, ep: &Epoch) {
    let Ok(app_hash) = p.app_hash.as_deref().unwrap_or_default().try_into() else {
        return;
    };
    let (epoch, road) = (
        p.epoch_index.unwrap_or_default(),
        p.road_index.unwrap_or_default(),
    );
    let mut qc = AppQc::default();
    for i in (0..8).filter(|i| signers >> i & 1 == 1) {
        let vote = app::vote(&SEEDS[i % 4], ep.committee.chain_id(), epoch, road, app_hash);
        drop(verify_app_vote(&vote, ep));
        qc.vote = vote.msg;
        qc.sigs.extend(vote.sig);
    }
    drop(verify_app_qc(&qc, ep));
}
