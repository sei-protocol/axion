use std::io::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use seth_p2p::giga::{client_config, server_config, STREAM_LANE_PROPOSALS, STREAM_LANE_VOTES};
use seth_p2p::handshake::handshake;
use seth_p2p::mux::Mux;
use seth_p2p::tcp;
use tokio::net::TcpListener;
use tokio::sync::Notify;

pub async fn bench_handshake(iters: usize) -> Result<Vec<Duration>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_seed = [1u8; 32];
    let cli_seed = [2u8; 32];

    let server = tokio::spawn(async move {
        for _ in 0..iters {
            let (io, _) = tcp::accept(&listener).await?;
            let (conn, _peer) = handshake(io, &srv_seed, None).await?;
            let mux = Mux::new(server_config());
            let m = mux.clone();
            let run = tokio::spawn(async move { m.run(conn.reader, conn.writer).await });
            let s = STREAM_LANE_VOTES.serve(&mux).await?;
            let _ = s.recv().await?;
            s.send(&[1u8; 8]).await?;
            // Wait until client closes the stream/connection after reading response.
            let _ = s.recv().await;
            drop(s);
            run.abort();
        }
        Ok::<_, std::io::Error>(())
    });

    let mut latencies = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let io = tcp::dial(addr).await?;
        let (conn, _peer) = handshake(io, &cli_seed, None).await?;
        let mux = Mux::new(client_config());
        let m = mux.clone();
        let run = tokio::spawn(async move { m.run(conn.reader, conn.writer).await });
        let s = STREAM_LANE_VOTES.call(&mux).await?;
        s.send(&[0u8; 8]).await?;
        let _ = s.recv().await?;
        latencies.push(t0.elapsed());
        drop(s);
        run.abort();
    }
    server.await.unwrap()?;
    Ok(latencies)
}

pub async fn bench_hol(
    block_size: usize,
    votes: usize,
    vote_interval: Duration,
) -> Result<(Vec<Duration>, usize, Duration)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_seed = [1u8; 32];
    let cli_seed = [2u8; 32];
    let epoch = Instant::now();
    let stop_bulk = Arc::new(Notify::new());
    let stop_bulk_srv = stop_bulk.clone();

    let server = tokio::spawn(async move {
        let (io, _) = tcp::accept(&listener).await?;
        let (conn, _) = handshake(io, &srv_seed, None).await?;
        let mux = Mux::new(server_config());
        let m = mux.clone();
        let run = tokio::spawn(async move { m.run(conn.reader, conn.writer).await });

        let (bulk_s, vote_s) = tokio::try_join!(
            STREAM_LANE_PROPOSALS.serve(&mux),
            STREAM_LANE_VOTES.serve(&mux)
        )?;

        let bulk_payload = vec![0xABu8; block_size];
        let bulk_task = tokio::spawn(async move {
            while bulk_s.send(&bulk_payload).await.is_ok() {}
        });

        let mut vote_buf = vec![0u8; 200];
        let vote_task = tokio::spawn(async move {
            // Let bulk ramp up slightly before sending votes.
            tokio::time::sleep(Duration::from_millis(50)).await;
            for seq in 0..votes {
                let ts_ns = epoch.elapsed().as_nanos() as u64;
                vote_buf[0..8].copy_from_slice(&ts_ns.to_le_bytes());
                vote_buf[8..16].copy_from_slice(&(seq as u64).to_le_bytes());
                vote_s.send(&vote_buf).await?;
                tokio::time::sleep(vote_interval).await;
            }
            Ok::<_, std::io::Error>(())
        });

        vote_task.await.unwrap()?;
        stop_bulk_srv.notified().await;
        bulk_task.abort();
        run.abort();
        Ok::<_, std::io::Error>(0)
    });

    let io = tcp::dial(addr).await?;
    let (conn, _) = handshake(io, &cli_seed, None).await?;
    let mux = Mux::new(client_config());
    let m = mux.clone();
    let run = tokio::spawn(async move { m.run(conn.reader, conn.writer).await });

    let (bulk_s, vote_s) = tokio::try_join!(
        STREAM_LANE_PROPOSALS.call(&mux),
        STREAM_LANE_VOTES.call(&mux)
    )?;

    let bulk_recv = tokio::spawn(async move {
        let mut count = 0usize;
        while bulk_s.recv().await.is_ok() {
            count += 1;
        }
        count
    });

    let t0 = Instant::now();
    let mut latencies = Vec::with_capacity(votes);
    for _ in 0..votes {
        let msg = vote_s.recv().await?;
        let now_ns = epoch.elapsed().as_nanos() as u64;
        let sent_ns = u64::from_le_bytes(msg[0..8].try_into().unwrap());
        latencies.push(Duration::from_nanos(now_ns.saturating_sub(sent_ns)));
    }
    let elapsed = t0.elapsed();
    stop_bulk.notify_one();
    bulk_recv.abort();
    run.abort();
    let _ = server.await;
    Ok((latencies, 0, elapsed))
}

pub async fn bench_fanout(peers: usize, block_size: usize, blocks: usize) -> Result<(u64, Duration)> {
    let mut addrs: Vec<SocketAddr> = Vec::with_capacity(peers);
    let mut server_tasks = Vec::with_capacity(peers);

    for p in 0..peers {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        addrs.push(listener.local_addr()?);
        let srv_seed = [(p as u8).wrapping_add(10); 32];
        server_tasks.push(tokio::spawn(async move {
            let (io, _) = tcp::accept(&listener).await?;
            let (conn, _) = handshake(io, &srv_seed, None).await?;
            let mux = Mux::new(client_config());
            let m = mux.clone();
            let run = tokio::spawn(async move { m.run(conn.reader, conn.writer).await });
            let s = STREAM_LANE_PROPOSALS.call(&mux).await?;
            let mut total = 0u64;
            for _ in 0..blocks {
                let msg = s.recv().await?;
                total += msg.len() as u64;
            }
            run.abort();
            Ok::<_, std::io::Error>(total)
        }));
    }

    let payload = Arc::new(vec![0xCDu8; block_size]);
    let mut streams = Vec::with_capacity(peers);
    let mut runners = Vec::with_capacity(peers);
    let cli_seed = [1u8; 32];

    for addr in addrs {
        let io = tcp::dial(addr).await?;
        let (conn, _) = handshake(io, &cli_seed, None).await?;
        let mux = Mux::new(server_config());
        let m = mux.clone();
        runners.push(tokio::spawn(async move { m.run(conn.reader, conn.writer).await }));
        streams.push(STREAM_LANE_PROPOSALS.serve(&mux).await?);
    }

    let t0 = Instant::now();
    let mut senders = Vec::with_capacity(peers);
    for s in streams {
        let payload = payload.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..blocks {
                s.send(&payload).await?;
            }
            Ok::<_, std::io::Error>(())
        }));
    }
    for j in senders {
        j.await.unwrap()?;
    }
    let mut total_bytes = 0u64;
    for j in server_tasks {
        total_bytes += j.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    for r in runners {
        r.abort();
    }
    Ok((total_bytes, elapsed))
}
