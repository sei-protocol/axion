//! The server side of the Giga RPCs: those every node offers (ping, the
//! streams of FullCommitQCs and AppQCs, lane blocks by position) and those a
//! committee member offers the other members (consensus messages, its lane's
//! blocks, its lane and app votes, CommitQCs).

use std::fmt;
use std::future::Future;
use std::io::{Error, Result};
use std::sync::Arc;
use std::time::Duration;

use prost::bytes::Bytes;
use prost::Message;
use tokio::sync::broadcast;
use tokio::task::JoinSet;

use crate::autobahn::{
    AppQc, Block, CommitQc, ConsensusMsg, FullCommitQc, GetBlockReq, GetBlockResp, LaneBlockPos,
    LaneId, SignedAppVote, SignedBlock, StreamQcsReq,
};
use crate::giga::{
    AppVote, Empty, LaneProposal, LaneVote, PingReq, PingResp, Rpc, StreamLaneProposalsReq,
    CONSENSUS, GET_BLOCK, PING, STREAM_APP_QCS, STREAM_APP_VOTES, STREAM_COMMIT_QCS,
    STREAM_FULL_COMMIT_QCS, STREAM_LANE_PROPOSALS, STREAM_LANE_VOTES,
};
use crate::mux::{Mux, Stream};

/// The finalized data a node serves to its peers.
pub trait Data: Send + Sync + 'static {
    /// Waits for the FullCommitQC of road `next`, or of the first road still
    /// held if `next` was pruned.
    fn full_commit_qc(&self, next: u64) -> impl Future<Output = Result<FullCommitQc>> + Send;

    /// Waits for the AppQC of road `next`, or of the first road still held if
    /// `next` was pruned.
    fn app_qc(&self, next: u64) -> impl Future<Output = Result<AppQc>> + Send;

    /// The lane block at `pos`, or `None` if it is not held.
    fn block(&self, pos: &LaneBlockPos) -> impl Future<Output = Result<Option<Block>>> + Send;
}

/// Serves `data` on a server mux until the connection closes.
pub async fn serve<D: Data>(mux: &Mux, data: Arc<D>) -> Result<()> {
    tokio::try_join!(
        each(&PING, mux, &data, ping),
        each(&STREAM_FULL_COMMIT_QCS, mux, &data, full_commit_qcs),
        each(&STREAM_APP_QCS, mux, &data, app_qcs),
        each(&GET_BLOCK, mux, &data, block),
    )?;
    Ok(())
}

/// Why a handler stopped taking a peer's messages.
#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// The error a handler fails with to close the connection it serves, for
/// a peer it no longer takes messages from. Other failures end only their
/// stream.
pub fn refused(why: String) -> Error {
    Error::other(Refused(why))
}

/// Whether `e` came from `refused`.
pub fn is_refused(e: &Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<Refused>())
}

/// Offers up to `rpc.concurrent` streams to the client in parallel, handling
/// each call on its own worker so high-RTT links are not serialised to one
/// stream offer per RTT. Workers are aborted once this returns or is dropped.
async fn each<D, F, Fut>(rpc: &Rpc, mux: &Mux, data: &Arc<D>, handle: F) -> Result<()>
where
    D: Send + Sync + 'static,
    F: Fn(Stream, Arc<D>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let rpc = *rpc;
    let handle = Arc::new(handle);
    let mut tasks = JoinSet::new();
    for _ in 0..rpc.concurrent.max(1) {
        let (mux, data, handle) = (mux.clone(), data.clone(), handle.clone());
        tasks.spawn(async move {
            loop {
                let stream = rpc.serve(&mux).await?;
                let mut call = JoinSet::new();
                call.spawn(handle(stream, data.clone()));
                if let Some(Ok(Err(e))) = call.join_next().await {
                    if is_refused(&e) {
                        return Err(e);
                    }
                }
            }
        });
    }
    match tasks.join_next().await {
        Some(Ok(r)) => r,
        Some(Err(e)) => Err(Error::other(e)),
        None => Ok(()),
    }
}

async fn ping<T>(s: Stream, _: Arc<T>) -> Result<()> {
    s.recv_msg::<PingReq>().await?;
    s.send_msg(&PingResp {}).await
}

async fn full_commit_qcs<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let mut next = s.recv_msg::<StreamQcsReq>().await?.next_block;
    loop {
        let qc = data.full_commit_qc(next).await?;
        next = road(
            qc.qc
                .as_ref()
                .and_then(|qc| qc.vote.as_ref()?.header.as_ref()?.index),
        )? + 1;
        s.send_msg(&qc).await?;
    }
}

async fn app_qcs<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let mut next = s.recv_msg::<StreamQcsReq>().await?.next_block;
    loop {
        let qc = data.app_qc(next).await?;
        next = road(qc.vote.as_ref().and_then(|v| v.road_index))? + 1;
        s.send_msg(&qc).await?;
    }
}

async fn block<D: Data>(s: Stream, data: Arc<D>) -> Result<()> {
    let req = s.recv_msg::<GetBlockReq>().await?;
    let pos = req
        .pos
        .ok_or_else(|| invalid("GetBlockReq without a position"))?;
    s.send_msg(&GetBlockResp {
        block: data.block(&pos).await?,
    })
    .await
}

/// Votes a validator serves to a peer: those it holds, then the new ones.
/// `new` is subscribed before `held` is read, so no vote falls between them.
pub struct Votes<T> {
    pub held: Vec<T>,
    pub new: broadcast::Receiver<T>,
}

/// A lane vote message and the member it goes to alone, or `None` when it
/// goes to every member.
pub type Routed = (LaneVote, Option<[u8; 32]>);

/// Encodes the same envelope for a cached proposal and a one-off response.
pub fn encode_lane_proposal(block: SignedBlock) -> Bytes {
    LaneProposal::from_block(block).encode_to_vec().into()
}

/// The consensus and availability state a committee member serves to the
/// other members, besides the finalised data it serves every node.
pub trait Validator: Data {
    /// Waits for block `number` of this validator's lane `lane`, or returns
    /// `None` once that lane is closed or is not this validator's.
    fn lane_proposal(
        &self,
        lane: &LaneId,
        number: u64,
    ) -> impl Future<Output = Result<Option<SignedBlock>>> + Send;

    /// Implementations that retain their own proposals can share the encoding.
    fn encoded_lane_proposal(
        &self,
        lane: &LaneId,
        number: u64,
    ) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        let block = self.lane_proposal(lane, number);
        async move { Ok(block.await?.map(encode_lane_proposal)) }
    }

    /// The lane votes and LaneQCs this validator holds for its peers, and
    /// those it signs or forms from now on.
    fn lane_votes(&self) -> Votes<Routed>;

    /// The app votes this validator holds, and those it signs from now on.
    fn app_votes(&self) -> Votes<SignedAppVote>;

    /// Waits for the CommitQC of road `next`, or of the first road still held
    /// if `next` was pruned.
    fn commit_qc(&self, next: u64) -> impl Future<Output = Result<CommitQc>> + Send;

    /// Takes a consensus message the committee member `from` sent.
    fn push(&self, from: [u8; 32], msg: ConsensusMsg) -> impl Future<Output = Result<()>> + Send;
}

/// Serves the committee member `from` on a server mux until the connection
/// closes.
pub async fn serve_validator<V: Validator>(mux: &Mux, from: [u8; 32], v: Arc<V>) -> Result<()> {
    tokio::try_join!(
        each(&PING, mux, &v, ping),
        each(&CONSENSUS, mux, &v, move |s, v| consensus(s, v, from)),
        each(&STREAM_LANE_PROPOSALS, mux, &v, lane_proposals),
        each(&STREAM_LANE_VOTES, mux, &v, move |s, v: Arc<V>| {
            let votes = v.lane_votes();
            feed(s, votes, move |(v, to)| {
                to.is_none_or(|to| to == from).then_some(v)
            })
        }),
        each(&STREAM_APP_VOTES, mux, &v, |s, v: Arc<V>| {
            let votes = v.app_votes();
            feed(s, votes, |v| Some(AppVote { app_vote: Some(v) }))
        }),
        each(&STREAM_COMMIT_QCS, mux, &v, commit_qcs),
        each(&STREAM_FULL_COMMIT_QCS, mux, &v, full_commit_qcs),
        each(&STREAM_APP_QCS, mux, &v, app_qcs),
        each(&GET_BLOCK, mux, &v, block),
    )?;
    Ok(())
}

async fn consensus<V: Validator>(s: Stream, v: Arc<V>, from: [u8; 32]) -> Result<()> {
    loop {
        v.push(from, s.recv_msg::<ConsensusMsg>().await?).await?;
    }
}

async fn lane_proposals<V: Validator>(s: Stream, v: Arc<V>) -> Result<()> {
    let req = s.recv_msg::<StreamLaneProposalsReq>().await?;
    let lane = req
        .lane_id
        .ok_or_else(|| invalid("StreamLaneProposalsReq without a lane"))?;
    for number in req.first_block_number.. {
        let Some(wire) = v.encoded_lane_proposal(&lane, number).await? else {
            break;
        };
        s.send_bytes(wire).await?;
    }
    s.close();
    Ok(())
}

async fn feed<T: Clone, M: prost::Message>(
    s: Stream,
    votes: Votes<T>,
    wrap: impl Fn(T) -> Option<M>,
) -> Result<()> {
    let Votes { held, mut new } = votes;
    s.recv_msg::<Empty>().await?;
    for item in held.into_iter().filter_map(&wrap) {
        s.send_msg(&item).await?;
    }
    loop {
        match new.recv().await {
            Ok(item) => {
                if let Some(item) = wrap(item) {
                    s.send_msg(&item).await?;
                }
            }
            Err(broadcast::error::RecvError::Lagged(n)) => {
                return Err(Error::other(format!("fell {n} votes behind")));
            }
            Err(broadcast::error::RecvError::Closed) => return Ok(()),
        }
    }
}

/// How often a member of a post-quantum committee sends a peer a CommitQC.
const COMMIT_QC_PACE: Duration = Duration::from_secs(1);

/// Sends a member the CommitQCs this validator holds. A member forms each
/// CommitQC from the votes it hears, and takes one from a peer only to
/// catch up, to any later road. A post-quantum CommitQC is some fifty times
/// the size of a classical one, so of those a peer gets the newest at each
/// `COMMIT_QC_PACE`, not every one.
async fn commit_qcs<V: Validator>(s: Stream, v: Arc<V>) -> Result<()> {
    s.recv_msg::<Empty>().await?;
    let road_of = |qc: &CommitQc| road(qc.vote.as_ref().and_then(|v| v.header.as_ref()?.index));
    let mut next = 0;
    loop {
        let mut qc = v.commit_qc(next).await?;
        next = road_of(&qc)? + 1;
        if crate::hot::enabled() {
            tokio::time::sleep(COMMIT_QC_PACE).await;
            // Those formed meanwhile are held, and come at the first poll.
            while let Ok(newer) = tokio::time::timeout(Duration::ZERO, v.commit_qc(next)).await {
                qc = newer?;
                next = road_of(&qc)? + 1;
            }
        }
        s.send_msg(&qc).await?;
    }
}

fn road(index: Option<u64>) -> Result<u64> {
    index.ok_or_else(|| invalid("a held QC has no road index"))
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autobahn::{AppProposal, CommitQc, CommitVote, Consensus, Payload, RoadBlockHeader};
    use crate::giga::{
        client_config, get_block, server_config, stream_app_qcs, stream_full_commit_qcs,
        tests::pair,
    };
    use crate::secret::SecretConnection;

    struct Held;

    const FIRST: u64 = 10;

    impl Data for Held {
        async fn full_commit_qc(&self, next: u64) -> Result<FullCommitQc> {
            let header = RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(next.max(FIRST)),
                ..Default::default()
            };
            let vote = CommitVote {
                header: Some(header),
                ..Default::default()
            };
            Ok(FullCommitQc {
                qc: Some(CommitQc {
                    vote: Some(vote),
                    sigs: vec![],
                }),
                headers: vec![],
            })
        }

        async fn app_qc(&self, next: u64) -> Result<AppQc> {
            let vote = AppProposal {
                chain_id: Some(713715),
                road_index: Some(next.max(FIRST)),
                ..Default::default()
            };
            Ok(AppQc {
                vote: Some(vote),
                sigs: vec![],
            })
        }

        async fn block(&self, pos: &LaneBlockPos) -> Result<Option<Block>> {
            Ok((pos.offset == Some(0)).then(|| Block {
                payload: Some(Payload::default()),
                ..Default::default()
            }))
        }
    }

    struct Member {
        lane_votes: broadcast::Sender<Routed>,
        app_votes: broadcast::Sender<SignedAppVote>,
        pushed: tokio::sync::mpsc::UnboundedSender<([u8; 32], ConsensusMsg)>,
    }

    impl Data for Member {
        async fn full_commit_qc(&self, _: u64) -> Result<FullCommitQc> {
            std::future::pending().await
        }

        async fn app_qc(&self, _: u64) -> Result<AppQc> {
            std::future::pending().await
        }

        async fn block(&self, _: &LaneBlockPos) -> Result<Option<Block>> {
            Ok(None)
        }
    }

    impl Validator for Member {
        async fn lane_proposal(&self, _: &LaneId, number: u64) -> Result<Option<SignedBlock>> {
            Ok((number < 3).then(SignedBlock::default))
        }

        fn lane_votes(&self) -> Votes<Routed> {
            Votes {
                new: self.lane_votes.subscribe(),
                held: vec![],
            }
        }

        fn app_votes(&self) -> Votes<SignedAppVote> {
            Votes {
                new: self.app_votes.subscribe(),
                held: vec![],
            }
        }

        async fn commit_qc(&self, next: u64) -> Result<CommitQc> {
            if next >= FIRST + 2 {
                std::future::pending::<()>().await;
            }
            let header = RoadBlockHeader {
                chain_id: Some(713715),
                index: Some(next.max(FIRST)),
                ..Default::default()
            };
            Ok(CommitQc {
                vote: Some(CommitVote {
                    header: Some(header),
                    ..Default::default()
                }),
                sigs: vec![],
            })
        }

        async fn push(&self, from: [u8; 32], msg: ConsensusMsg) -> Result<()> {
            let refuse = msg.t.is_some();
            self.pushed.send((from, msg)).unwrap();
            if refuse {
                return Err(refused("refused".into()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn serves_a_committee_member() {
        let (server, client) = pair().await;
        let (pushed, mut received) = tokio::sync::mpsc::unbounded_channel();
        let member = Arc::new(Member {
            lane_votes: broadcast::channel(8).0,
            app_votes: broadcast::channel(8).0,
            pushed,
        });
        tokio::spawn({
            let member = member.clone();
            async move { serve_validator(&server, [9; 32], member).await }
        });

        let s = CONSENSUS.call(&client).await.unwrap();
        s.send_msg(&ConsensusMsg::default()).await.unwrap();
        assert_eq!(
            received.recv().await.unwrap(),
            ([9; 32], ConsensusMsg::default())
        );

        let s = STREAM_LANE_PROPOSALS.call(&client).await.unwrap();
        s.send_msg(&StreamLaneProposalsReq {
            first_block_number: 1,
            lane_id: Some(LaneId::default()),
        })
        .await
        .unwrap();
        for _ in 1..3 {
            assert!(s
                .recv_msg::<LaneProposal>()
                .await
                .unwrap()
                .lane_proposal
                .is_some());
        }
        assert!(s.recv_msg::<LaneProposal>().await.is_err());

        let s = STREAM_LANE_VOTES.call(&client).await.unwrap();
        s.send_msg(&Empty {}).await.unwrap();
        let a = STREAM_APP_VOTES.call(&client).await.unwrap();
        a.send_msg(&Empty {}).await.unwrap();
        while member.lane_votes.receiver_count() == 0 || member.app_votes.receiver_count() == 0 {
            tokio::task::yield_now().await;
        }
        let vote = LaneVote {
            lane_vote: Some(crate::autobahn::SignedLaneVote::default()),
            lane_qc: None,
            tip_vote: None,
        };
        let qc = LaneVote {
            lane_vote: None,
            lane_qc: Some(crate::autobahn::LaneQc::default()),
            tip_vote: None,
        };
        // The peer is member 9: what goes to member 8 alone is not sent.
        for routed in [
            (qc.clone(), Some([8; 32])),
            (vote, Some([9; 32])),
            (qc, None),
        ] {
            member.lane_votes.send(routed).unwrap();
        }
        member.app_votes.send(SignedAppVote::default()).unwrap();
        assert!(s.recv_msg::<LaneVote>().await.unwrap().lane_vote.is_some());
        assert!(s.recv_msg::<LaneVote>().await.unwrap().lane_qc.is_some());
        assert!(a.recv_msg::<AppVote>().await.unwrap().app_vote.is_some());

        let s = STREAM_COMMIT_QCS.call(&client).await.unwrap();
        s.send_msg(&Empty {}).await.unwrap();
        for want in FIRST..FIRST + 2 {
            let qc = s.recv_msg::<CommitQc>().await.unwrap();
            assert_eq!(qc.vote.unwrap().header.unwrap().index, Some(want));
        }
    }

    #[tokio::test]
    async fn a_refused_message_ends_serving_the_connection() {
        let (server, client) = pair().await;
        let (pushed, mut received) = tokio::sync::mpsc::unbounded_channel();
        let member = Arc::new(Member {
            lane_votes: broadcast::channel(8).0,
            app_votes: broadcast::channel(8).0,
            pushed,
        });
        let served = tokio::spawn(async move { serve_validator(&server, [9; 32], member).await });
        let s = CONSENSUS.call(&client).await.unwrap();
        s.send_msg(&ConsensusMsg::default()).await.unwrap();
        received.recv().await.unwrap();
        assert!(!served.is_finished());
        s.send_msg(&ConsensusMsg {
            t: Some(Consensus::TimeoutQc(Default::default())),
        })
        .await
        .unwrap();
        let served = tokio::time::timeout(std::time::Duration::from_secs(10), served);
        let e = served.await.unwrap().unwrap().unwrap_err();
        assert!(is_refused(&e));
        assert!(!is_refused(&Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }

    #[tokio::test]
    async fn ends_its_handlers_with_the_connection() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (server, client) = (Mux::new(server_config()), Mux::new(client_config()));
        tokio::spawn({
            let m = server.clone();
            async move { m.run(a.reader, a.writer).await }
        });
        let link = tokio::spawn({
            let m = client.clone();
            async move { m.run(b.reader, b.writer).await }
        });
        let (pushed, _received) = tokio::sync::mpsc::unbounded_channel();
        let member = Arc::new(Member {
            lane_votes: broadcast::channel(8).0,
            app_votes: broadcast::channel(8).0,
            pushed,
        });
        let served = tokio::spawn({
            let member = member.clone();
            async move { serve_validator(&server, [9; 32], member).await }
        });

        let s = STREAM_COMMIT_QCS.call(&client).await.unwrap();
        s.send_msg(&Empty {}).await.unwrap();
        for _ in 0..2 {
            s.recv_msg::<CommitQc>().await.unwrap();
        }
        assert!(Arc::strong_count(&member) > 2);

        link.abort();
        assert!(served.await.unwrap().is_err());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while Arc::strong_count(&member) > 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the parked handler is dropped");
    }

    #[tokio::test]
    async fn serves_qcs_from_the_first_held_road_and_blocks() {
        let (server, client) = pair().await;
        tokio::spawn(async move { serve(&server, Arc::new(Held)).await });

        let s = stream_full_commit_qcs(&client, 3).await.unwrap();
        for want in FIRST..FIRST + 3 {
            let qc = s.recv_msg::<FullCommitQc>().await.unwrap();
            assert_eq!(
                qc.qc.unwrap().vote.unwrap().header.unwrap().index,
                Some(want)
            );
        }
        let s = stream_app_qcs(&client, 12).await.unwrap();
        for want in 12..15 {
            let qc = s.recv_msg::<AppQc>().await.unwrap();
            assert_eq!(qc.vote.unwrap().road_index, Some(want));
        }
        assert!(get_block(&client, 1, 0, false).await.unwrap().is_some());
        assert!(get_block(&client, 1, 1, false).await.unwrap().is_none());
        let s = PING.call(&client).await.unwrap();
        s.send_msg(&PingReq {}).await.unwrap();
        s.recv_msg::<PingResp>().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn offers_concurrent_get_block_streams_in_parallel() {
        // Delay each chunk by 40ms from its own arrival timestamp (80ms RTT).
        // Opening 10 concurrent GET_BLOCK streams takes ~1 RTT (~80ms) with
        // parallel workers vs >= 10 RTTs (~800ms) with a serial accept loop.
        let delay = Duration::from_millis(40);
        let (a_side, a_wire) = tokio::io::duplex(1 << 20);
        let (b_side, b_wire) = tokio::io::duplex(1 << 20);
        let (a_rx, a_tx) = tokio::io::split(a_wire);
        let (b_rx, b_tx) = tokio::io::split(b_wire);
        let pipe = |mut r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
                    mut w: tokio::io::WriteHalf<tokio::io::DuplexStream>| {
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tx
                        .send((tokio::time::Instant::now() + delay, buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                while let Some((at, chunk)) = rx.recv().await {
                    tokio::time::sleep_until(at).await;
                    if w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
        };
        pipe(a_rx, b_tx);
        pipe(b_rx, a_tx);
        let (a, b) = tokio::join!(SecretConnection::new(a_side), SecretConnection::new(b_side));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (server, client) = (Mux::new(server_config()), Mux::new(client_config()));
        tokio::spawn({
            let m = server.clone();
            async move { m.run(a.reader, a.writer).await }
        });
        tokio::spawn({
            let m = client.clone();
            async move { m.run(b.reader, b.writer).await }
        });
        tokio::spawn(async move { serve(&server, Arc::new(Held)).await });

        let started = tokio::time::Instant::now();
        let mut opens = JoinSet::new();
        for _ in 0..GET_BLOCK.concurrent {
            let client = client.clone();
            opens.spawn(async move { GET_BLOCK.call(&client).await.unwrap() });
        }
        let mut streams = Vec::new();
        while let Some(s) = opens.join_next().await {
            streams.push(s.unwrap());
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < delay * GET_BLOCK.concurrent as u32,
            "opening {} GET_BLOCK streams took {elapsed:?} (expected parallel offers)",
            GET_BLOCK.concurrent
        );
        for s in streams {
            s.send_msg(&GetBlockReq {
                pos: Some(LaneBlockPos {
                    index: Some(1),
                    offset: Some(0),
                }),
            })
            .await
            .unwrap();
            let resp = s.recv_msg::<GetBlockResp>().await.unwrap();
            assert!(resp.block.is_some());
        }
    }
}
