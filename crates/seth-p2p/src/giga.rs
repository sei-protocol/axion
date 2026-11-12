//! The Giga RPCs, each a stream kind on the multiplexer. The server opens
//! every RPC stream and the client accepts it, so a client's concurrency is
//! bounded by what it accepts.

use std::collections::BTreeMap;
use std::io::Result;

use prost::Message;

use crate::mux::{Config, Kind, KindConfig, Mux, Stream};

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const FRAME_SIZE: usize = 10 * 1024;

/// The largest message and the number of messages buffered in one direction.
#[derive(Debug, Clone, Copy)]
pub struct Msg {
    pub size: u64,
    pub window: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Rpc {
    pub kind: Kind,
    pub concurrent: u64,
    pub req: Msg,
    pub resp: Msg,
}

const fn rpc(kind: Kind, concurrent: u64, req: (u64, u64), resp: (u64, u64)) -> Rpc {
    Rpc {
        kind,
        concurrent,
        req: Msg {
            size: req.0,
            window: req.1,
        },
        resp: Msg {
            size: resp.0,
            window: resp.1,
        },
    }
}

pub const PING: Rpc = rpc(0, 2, (KB, 1), (KB, 1));
pub const STREAM_LANE_PROPOSALS: Rpc = rpc(1, 1, (KB, 1), (2 * MB, 5));
pub const STREAM_LANE_VOTES: Rpc = rpc(2, 1, (KB, 1), (10 * KB, 100));
pub const STREAM_COMMIT_QCS: Rpc = rpc(3, 1, (KB, 1), (25 * KB, 20));
pub const STREAM_APP_VOTES: Rpc = rpc(4, 1, (KB, 1), (10 * KB, 100));
pub const STREAM_APP_QCS: Rpc = rpc(5, 1, (KB, 1), (30 * KB, 20));
pub const CONSENSUS: Rpc = rpc(6, 10, (1200 * KB, 1), (KB, 1));
pub const STREAM_FULL_COMMIT_QCS: Rpc = rpc(7, 1, (KB, 1), (300 * KB, 20));
pub const GET_BLOCK: Rpc = rpc(8, 10, (10 * KB, 1), (2 * MB, 1));

const ALL: [Rpc; 9] = [
    PING,
    STREAM_LANE_PROPOSALS,
    STREAM_LANE_VOTES,
    STREAM_COMMIT_QCS,
    STREAM_APP_VOTES,
    STREAM_APP_QCS,
    CONSENSUS,
    STREAM_FULL_COMMIT_QCS,
    GET_BLOCK,
];

fn config(kind: impl Fn(&Rpc) -> KindConfig) -> Config {
    Config {
        frame_size: FRAME_SIZE,
        kinds: ALL
            .iter()
            .map(|r| (r.kind, kind(r)))
            .collect::<BTreeMap<_, _>>(),
    }
}

/// The multiplexer configuration of the side that calls RPCs.
pub fn client_config() -> Config {
    config(|r| KindConfig {
        max_connects: 0,
        max_accepts: r.concurrent,
    })
}

/// The multiplexer configuration of the side that serves RPCs.
pub fn server_config() -> Config {
    config(|r| KindConfig {
        max_connects: r.concurrent,
        max_accepts: 0,
    })
}

impl Rpc {
    /// Starts a call, once the server offers a stream for it.
    pub async fn call(&self, mux: &Mux) -> Result<Stream> {
        mux.accept(self.kind, self.resp.size, self.resp.window)
            .await
    }

    /// Offers a stream for one call to the client.
    pub async fn serve(&self, mux: &Mux) -> Result<Stream> {
        mux.connect(self.kind, self.req.size, self.req.window).await
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct PingReq {}

#[derive(Clone, PartialEq, Message)]
pub struct PingResp {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretConnection;

    #[tokio::test]
    async fn client_calls_server() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(SecretConnection::new(a), SecretConnection::new(b));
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
        tokio::spawn(async move {
            loop {
                let s = PING.serve(&server).await.unwrap();
                s.recv_msg::<PingReq>().await.unwrap();
                s.send_msg(&PingResp {}).await.unwrap();
            }
        });
        for _ in 0..5 {
            let s = PING.call(&client).await.unwrap();
            s.send_msg(&PingReq {}).await.unwrap();
            s.recv_msg::<PingResp>().await.unwrap();
        }
    }
}
