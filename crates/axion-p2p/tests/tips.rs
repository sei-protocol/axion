//! Tip votes in a proposal of a post-quantum committee. Installing hot
//! keys is process-wide, so these checks have a test binary of their own.

use axion_p2p::autobahn::{
    BlockHeader, FullProposal, LaneId, LaneQc, LaneVote, PublicKey, Signature, SignedTipVote, Tip,
    TipVote,
};
use axion_p2p::verify::{
    block_header_hash, tip_vote_hash, Committee, Epoch, Member, TipVotes, MAX_TIP_CHAIN,
};
use axion_p2p::{ed25519, hot};
use axion_pq::hot::{Public, Scheme};

const SEEDS: [[u8; 32]; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];

fn epoch() -> Epoch {
    let scheme = Scheme::MlDsa65;
    hot::install(
        1,
        hot::Schedule::new(vec![(0, scheme)]).unwrap(),
        SEEDS.into_iter().flat_map(|seed| {
            [scheme, Scheme::Shake192f].map(|scheme| {
                let hot = hot::hot_key(scheme, &seed).public();
                (ed25519::public(&seed), Public::new(scheme, &hot).unwrap())
            })
        }),
    )
    .unwrap();
    let member = |seed| Member {
        key: ed25519::public(&seed),
        joined: 0,
        weight: 1,
    };
    Epoch {
        index: 7,
        first_road: 0,
        next_road: 100,
        committee: Committee::new(713715, SEEDS.map(member).to_vec()).unwrap(),
    }
}

/// Blocks 1 to `n` of `lane`, each on the one before; `fork` salts the
/// payload hash of the last.
fn chain(lane: &[u8; 32], n: u64, fork: u8) -> Vec<BlockHeader> {
    let mut headers: Vec<BlockHeader> = Vec::new();
    for number in 1..=n {
        let parent = headers
            .last()
            .map(|h| block_header_hash(h).unwrap().to_vec());
        headers.push(BlockHeader {
            chain_id: Some(713715),
            lane_id: Some(LaneId {
                validator: Some(PublicKey {
                    ed25519: Some(lane.to_vec()),
                }),
                joined: Some(0),
            }),
            block_number: Some(number),
            parent_hash: Some(parent.unwrap_or(vec![0; 32])),
            payload_hash: Some(vec![if number == n { fork } else { 0 }; 32]),
        });
    }
    headers
}

/// The vote of `seed` in `epoch` whose tip on lane `lane` is `tip`.
fn vote(seed: &[u8; 32], epoch: u64, lane: usize, tip: Option<&BlockHeader>) -> SignedTipVote {
    let mut tips = vec![Tip::default(); SEEDS.len()];
    if let Some(header) = tip {
        tips[lane] = Tip {
            number: header.block_number,
            hash: Some(block_header_hash(header).unwrap().to_vec()),
        };
    }
    let msg = TipVote {
        epoch_index: Some(epoch),
        seq: Some(1),
        tips,
        chain_id: Some(713715),
    };
    SignedTipVote {
        sig: Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(ed25519::public(seed).to_vec()),
            }),
            sig: Some(hot::sign(epoch, seed, &tip_vote_hash(&msg))),
        }),
        msg: Some(msg),
    }
}

/// The hash `p`'s tip votes certify for `cut` on `m`'s lane with `headers`.
fn certified(
    p: &FullProposal,
    ep: &Epoch,
    cut: &LaneQc,
    m: &Member,
    mut headers: &[BlockHeader],
) -> axion_p2p::verify::Result<[u8; 32]> {
    let certified = TipVotes::verify(p, ep)?.certify(cut, m, &mut headers)?;
    assert!(headers.is_empty(), "the lane's headers are taken");
    Ok(certified)
}

#[test]
fn tip_votes_certify_a_lane_block_as_a_lane_qc_does() {
    let ep = epoch();
    let members = ep.committee.members().to_vec();
    // The lane of the first member in committee order; any member signs.
    let (lane, m) = (0, members[0]);
    let blocks = chain(&m.key, 5, 0);
    let qc = |header: &BlockHeader, sigs| LaneQc {
        sigs,
        vote: Some(LaneVote {
            epoch_index: Some(ep.index),
            header: Some(header.clone()),
        }),
    };
    let proposal = |tip_votes: Vec<SignedTipVote>| FullProposal {
        tip_votes,
        ..Default::default()
    };
    let certify = |p: &FullProposal, cut: &LaneQc, headers: &[BlockHeader]| {
        certified(p, &ep, cut, &m, headers)
    };
    let why = |p: &FullProposal, cut: &LaneQc, headers: &[BlockHeader]| {
        certify(p, cut, headers).unwrap_err().to_string()
    };
    let at = |seed: &[u8; 32], n: usize| vote(seed, ep.index, lane, Some(&blocks[n - 1]));
    let cut = qc(&blocks[2], Vec::new());
    let hash = block_header_hash(&blocks[2]).unwrap();

    // Faulty + 1 = 2 of 4: one tip at the block, one past it by headers.
    let p = proposal(vec![at(&SEEDS[0], 3), at(&SEEDS[1], 5)]);
    assert_eq!(certify(&p, &cut, &blocks[3..]).unwrap(), hash);

    // A tip past the block counts only with the headers that chain it back.
    assert!(why(&p, &cut, &[]).contains("below the lane quorum"));
    // A tip before the block does not say its signer holds the block.
    let p = proposal(vec![at(&SEEDS[0], 3), at(&SEEDS[1], 2)]);
    assert!(why(&p, &cut, &blocks[3..]).contains("below the lane quorum"));
    // A member without a tip on the lane does not count.
    let p = proposal(vec![
        at(&SEEDS[0], 3),
        vote(&SEEDS[1], ep.index, lane, None),
    ]);
    assert!(why(&p, &cut, &[]).contains("below the lane quorum"));

    // Votes for two blocks at one height do not add up.
    let fork = chain(&m.key, 3, 9);
    let on_fork = vote(&SEEDS[1], ep.index, lane, Some(&fork[2]));
    let p = proposal(vec![at(&SEEDS[0], 3), on_fork.clone()]);
    assert!(why(&p, &cut, &[]).contains("below the lane quorum"));
    // Nor does a header chain that leaves the block's.
    let p = proposal(vec![at(&SEEDS[0], 3), at(&SEEDS[1], 5)]);
    let mut broken = blocks[3..].to_vec();
    broken[0].parent_hash = Some(block_header_hash(&fork[2]).unwrap().to_vec());
    assert!(why(&p, &cut, &broken).contains("does not extend its lane"));
    let skipping = [blocks[4].clone()];
    assert!(why(&p, &cut, &skipping).contains("does not extend its lane"));

    // One member's votes count once.
    let p = proposal(vec![at(&SEEDS[0], 3), at(&SEEDS[0], 3)]);
    assert_eq!(why(&p, &cut, &[]), "duplicate tip vote");
    // A vote of another epoch, a forged one and a short one are refused.
    let p = proposal(vec![
        at(&SEEDS[0], 3),
        vote(&SEEDS[1], ep.index + 1, lane, None),
    ]);
    assert!(why(&p, &cut, &[]).contains("epoch_index"));
    let mut forged = at(&SEEDS[1], 3);
    forged.msg.as_mut().unwrap().seq = Some(2);
    let p = proposal(vec![at(&SEEDS[0], 3), forged]);
    assert!(TipVotes::verify(&p, &ep).is_err_and(|e| e.is_bad_signature()));
    let mut short = at(&SEEDS[1], 3);
    short.msg.as_mut().unwrap().tips.pop();
    let p = proposal(vec![at(&SEEDS[0], 3), short]);
    assert!(why(&p, &cut, &[]).contains("3 tips for 4 lanes"));

    // A vote of another chain is refused before its signature is checked.
    for (chain_id, reason) in [
        (Some(713716), "wrong chain ID: got 713716, want 713715"),
        (None, "chain_id: missing"),
    ] {
        let mut foreign = at(&SEEDS[1], 3);
        foreign.msg.as_mut().unwrap().chain_id = chain_id;
        foreign.sig = None;
        let p = proposal(vec![at(&SEEDS[0], 3), foreign]);
        assert!(why(&p, &cut, &[]).contains(reason), "{chain_id:?}");
    }

    let mut padded = TipVote {
        epoch_index: Some(ep.index),
        seq: Some(1),
        tips: vec![Tip::default(); SEEDS.len()],
        chain_id: Some(713715),
    };
    padded.tips[lane].hash = Some(vec![0; 4096]);
    let padded = SignedTipVote {
        sig: Some(Signature {
            key: Some(PublicKey {
                ed25519: Some(ed25519::public(&SEEDS[1]).to_vec()),
            }),
            sig: Some(hot::sign(ep.index, &SEEDS[1], &tip_vote_hash(&padded))),
        }),
        msg: Some(padded),
    };
    let p = proposal(vec![at(&SEEDS[0], 3), padded]);
    assert!(why(&p, &cut, &[]).contains("not a block number and a hash"));

    // A LaneQC keeps no signatures beside tip votes, and a lane's header
    // chain is bounded.
    let p = proposal(vec![at(&SEEDS[0], 3), at(&SEEDS[1], 3)]);
    let signed = qc(&blocks[2], vec![Signature::default()]);
    assert!(why(&p, &signed, &[]).contains("signatures beside tip votes"));
    let long = chain(&m.key, 3 + MAX_TIP_CHAIN as u64 + 1, 0);
    assert!(why(&p, &cut, &long[3..]).contains("tip headers on a lane"));
}
