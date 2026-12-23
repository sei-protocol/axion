#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use axion_p2p::autobahn::{
    AppQc, Block, ConsensusMsg, FullCommitQc, FullTimeoutVote, GetBlockReq, GetBlockResp, LaneQc,
    StateSyncProof, StreamQcsReq,
};
use axion_p2p::giga::{AppVote, LaneProposal, LaneVote, StreamLaneProposalsReq};

fn decode<M: Message + Default>(data: &[u8]) {
    let _ = M::decode(data);
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    match which % 14 {
        0 => decode::<StreamLaneProposalsReq>(data),
        1 => decode::<LaneProposal>(data),
        2 => decode::<LaneVote>(data),
        3 => decode::<AppVote>(data),
        4 => decode::<StreamQcsReq>(data),
        5 => decode::<GetBlockReq>(data),
        6 => decode::<GetBlockResp>(data),
        7 => decode::<ConsensusMsg>(data),
        8 => decode::<Block>(data),
        9 => decode::<FullCommitQc>(data),
        10 => decode::<StateSyncProof>(data),
        11 => decode::<LaneQc>(data),
        12 => decode::<AppQc>(data),
        _ => decode::<FullTimeoutVote>(data),
    }
});
