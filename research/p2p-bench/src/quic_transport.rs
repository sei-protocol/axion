use std::io::{Error, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig, VarInt};
use tokio::sync::Notify;

use crate::tls::{make_client_config, make_server_config, Identity};

const ALPN: &[u8] = b"seth-quic/1";

#[derive(Clone, Copy)]
pub enum QuicMode {
    Cubic,
    Bbr,
    DatagramBbr,
}

fn transport_config(mode: QuicMode) -> Arc<TransportConfig> {
    let mut tc = TransportConfig::default();
    tc.max_concurrent_uni_streams(VarInt::from_u32(64));
    tc.max_concurrent_bidi_streams(VarInt::from_u32(64));
    tc.stream_receive_window(VarInt::from_u32(16 * 1024 * 1024));
    tc.receive_window(VarInt::from_u32(64 * 1024 * 1024));
    tc.send_window(64 * 1024 * 1024);
    tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    tc.datagram_send_buffer_size(4 * 1024 * 1024);
    tc.keep_alive_interval(Some(Duration::from_secs(5)));
    match mode {
        QuicMode::Cubic => {}
        QuicMode::Bbr | QuicMode::DatagramBbr => {
            tc.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
    }
    Arc::new(tc)
}

fn make_endpoints(
    srv_id: &Identity,
    cli_id: &Identity,
    mode: QuicMode,
) -> Result<(Endpoint, Endpoint, SocketAddr)> {
    let tc = transport_config(mode);

    let srv_tls = make_server_config(srv_id, Some(cli_id.pubkey), ALPN);
    let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).map_err(Error::other)?,
    ));
    srv_cfg.transport_config(tc.clone());

    let cli_tls = make_client_config(cli_id, Some(srv_id.pubkey), ALPN);
    let mut cli_cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cli_tls).map_err(Error::other)?,
    ));
    cli_cfg.transport_config(tc);

    let server = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap())?;
    let addr = server.local_addr()?;
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap())?;
    client.set_default_client_config(cli_cfg);
    Ok((server, client, addr))
}

pub async fn bench_handshake(iters: usize, mode: QuicMode) -> Result<Vec<Duration>> {
    let srv_id = Identity::from_seed([1u8; 32]);
    let cli_id = Identity::from_seed([2u8; 32]);
    let (server, client, addr) = make_endpoints(&srv_id, &cli_id, mode)?;

    let srv_task = tokio::spawn(async move {
        for _ in 0..iters {
            let incoming = server.accept().await.ok_or_else(|| Error::other("closed"))?;
            let conn = incoming.await.map_err(Error::other)?;
            let (mut send, mut recv) = conn.accept_bi().await.map_err(Error::other)?;
            let mut buf = [0u8; 8];
            recv.read_exact(&mut buf).await.map_err(Error::other)?;
            send.write_all(&buf).await.map_err(Error::other)?;
            send.finish().map_err(Error::other)?;
            let _ = conn.closed().await;
        }
        Ok::<_, Error>(())
    });

    let mut latencies = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let conn = client
            .connect(addr, "seth-p2p")
            .map_err(Error::other)?
            .await
            .map_err(Error::other)?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(Error::other)?;
        send.write_all(&[1u8; 8]).await.map_err(Error::other)?;
        send.finish().map_err(Error::other)?;
        let mut buf = [0u8; 8];
        recv.read_exact(&mut buf).await.map_err(Error::other)?;
        latencies.push(t0.elapsed());
        conn.close(VarInt::from_u32(0), b"done");
    }
    srv_task.await.unwrap()?;
    Ok(latencies)
}

pub async fn bench_hol(
    block_size: usize,
    votes: usize,
    vote_interval: Duration,
    mode: QuicMode,
) -> Result<(Vec<Duration>, usize, Duration)> {
    let srv_id = Identity::from_seed([1u8; 32]);
    let cli_id = Identity::from_seed([2u8; 32]);
    let (server, client, addr) = make_endpoints(&srv_id, &cli_id, mode)?;
    let epoch = Instant::now();
    let stop_bulk = Arc::new(Notify::new());
    let stop_bulk_srv = stop_bulk.clone();
    let use_datagram = matches!(mode, QuicMode::DatagramBbr);

    let srv_task = tokio::spawn(async move {
        let incoming = server.accept().await.ok_or_else(|| Error::other("closed"))?;
        let conn = incoming.await.map_err(Error::other)?;

        // Bulk stream (low priority = 0)
        let mut bulk_s = conn.open_uni().await.map_err(Error::other)?;
        let _ = bulk_s.set_priority(0);
        bulk_s.write_all(&[1u8]).await.map_err(Error::other)?; // tag 1 = bulk

        let mut frame = vec![0xABu8; 4 + block_size];
        frame[0..4].copy_from_slice(&(block_size as u32).to_le_bytes());

        let bulk_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_bulk_srv.notified() => break,
                    res = bulk_s.write_all(&frame) => {
                        if res.is_err() { break; }
                    }
                }
            }
        });

        if use_datagram {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut msg = vec![0u8; 200];
            for seq in 0..votes {
                let ts_ns = epoch.elapsed().as_nanos() as u64;
                msg[0..8].copy_from_slice(&ts_ns.to_le_bytes());
                msg[8..16].copy_from_slice(&(seq as u64).to_le_bytes());
                let _ = conn.send_datagram(Bytes::copy_from_slice(&msg));
                tokio::time::sleep(vote_interval).await;
            }
            // Send an end sentinel on a reliable uni stream so receiver stops cleanly under loss.
            let mut done = conn.open_uni().await.map_err(Error::other)?;
            let _ = done.set_priority(10);
            done.write_all(&[2u8]).await.map_err(Error::other)?;
            let _ = done.finish();
        } else {
            let mut vote_s = conn.open_uni().await.map_err(Error::other)?;
            let _ = vote_s.set_priority(10); // High priority for consensus votes
            vote_s.write_all(&[0u8]).await.map_err(Error::other)?; // tag 0 = votes
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut msg = vec![0u8; 204];
            msg[0..4].copy_from_slice(&(200u32).to_le_bytes());
            for seq in 0..votes {
                let ts_ns = epoch.elapsed().as_nanos() as u64;
                msg[4..12].copy_from_slice(&ts_ns.to_le_bytes());
                msg[12..20].copy_from_slice(&(seq as u64).to_le_bytes());
                vote_s.write_all(&msg).await.map_err(Error::other)?;
                tokio::time::sleep(vote_interval).await;
            }
            let _ = vote_s.finish();
        }
        let _ = bulk_task.await;
        Ok::<_, Error>(())
    });

    let conn = client
        .connect(addr, "seth-p2p")
        .map_err(Error::other)?
        .await
        .map_err(Error::other)?;

    let t0 = Instant::now();
    let mut latencies = Vec::with_capacity(votes);

    if use_datagram {
        let conn_bulk = conn.clone();
        let bulk_recv = tokio::spawn(async move {
            let Ok(mut s) = conn_bulk.accept_uni().await else {
                return 0;
            };
            let mut tag = [0u8; 1];
            if s.read_exact(&mut tag).await.is_err() {
                return 0;
            }
            let mut len_buf = [0u8; 4];
            let mut buf = vec![0u8; block_size];
            let mut count = 0usize;
            while s.read_exact(&mut len_buf).await.is_ok() {
                let len = u32::from_le_bytes(len_buf) as usize;
                if s.read_exact(&mut buf[..len]).await.is_err() {
                    break;
                }
                count += 1;
            }
            count
        });
        let conn_done = conn.clone();
        let done_notify = Arc::new(Notify::new());
        let dn = done_notify.clone();
        // Wait for the sentinel stream (tag=2) after bulk stream (tag=1).
        let sentinel = tokio::spawn(async move {
            loop {
                if let Ok(mut s) = conn_done.accept_uni().await {
                    let mut tag = [0u8; 1];
                    if s.read_exact(&mut tag).await.is_ok() && tag[0] == 2 {
                        // Brief grace period for in-flight datagrams.
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        dn.notify_one();
                        break;
                    }
                } else {
                    break;
                }
            }
        });
        loop {
            tokio::select! {
                biased;
                _ = done_notify.notified() => break,
                dg = conn.read_datagram() => {
                    let Ok(bytes) = dg else { break; };
                    if bytes.len() >= 16 {
                        let now_ns = epoch.elapsed().as_nanos() as u64;
                        let sent_ns = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
                        latencies.push(Duration::from_nanos(now_ns.saturating_sub(sent_ns)));
                    }
                }
            }
        }
        let elapsed = t0.elapsed();
        stop_bulk.notify_one();
        conn.close(VarInt::from_u32(0), b"done");
        bulk_recv.abort();
        sentinel.abort();
        let _ = srv_task.await;
        return Ok((latencies, 0, elapsed));
    }

    // Reliable stream mode: accept 2 uni streams (bulk tag=1, vote tag=0).
    let mut vote_stream = None;
    let mut bulk_stream = None;
    for _ in 0..2 {
        let mut s = conn.accept_uni().await.map_err(Error::other)?;
        let mut tag = [0u8; 1];
        s.read_exact(&mut tag).await.map_err(Error::other)?;
        if tag[0] == 0 {
            vote_stream = Some(s);
        } else {
            bulk_stream = Some(s);
        }
    }
    let mut vote_s = vote_stream.unwrap();
    let mut bulk_s = bulk_stream.unwrap();

    let bulk_recv = tokio::spawn(async move {
        let mut len_buf = [0u8; 4];
        let mut buf = vec![0u8; block_size];
        let mut count = 0usize;
        while bulk_s.read_exact(&mut len_buf).await.is_ok() {
            let len = u32::from_le_bytes(len_buf) as usize;
            if bulk_s.read_exact(&mut buf[..len]).await.is_err() {
                break;
            }
            count += 1;
        }
        count
    });

    let mut msg = vec![0u8; 204];
    for _ in 0..votes {
        vote_s.read_exact(&mut msg).await.map_err(Error::other)?;
        let now_ns = epoch.elapsed().as_nanos() as u64;
        let sent_ns = u64::from_le_bytes(msg[4..12].try_into().unwrap());
        latencies.push(Duration::from_nanos(now_ns.saturating_sub(sent_ns)));
    }
    let elapsed = t0.elapsed();
    stop_bulk.notify_one();
    conn.close(VarInt::from_u32(0), b"done");
    bulk_recv.abort();
    let _ = srv_task.await;
    Ok((latencies, 0, elapsed))
}

pub async fn bench_fanout(
    peers: usize,
    block_size: usize,
    blocks: usize,
    mode: QuicMode,
) -> Result<(u64, Duration)> {
    let producer_id = Identity::from_seed([1u8; 32]);
    let tc = transport_config(mode);
    let mut addrs = Vec::with_capacity(peers);
    let mut peer_pubkeys = Vec::with_capacity(peers);
    let mut server_tasks = Vec::with_capacity(peers);

    for p in 0..peers {
        let peer_id = Identity::from_seed([(p as u8).wrapping_add(10); 32]);
        peer_pubkeys.push(peer_id.pubkey);
        let srv_tls = make_server_config(&peer_id, Some(producer_id.pubkey), ALPN);
        let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).map_err(Error::other)?,
        ));
        srv_cfg.transport_config(tc.clone());
        let ep = Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap())?;
        addrs.push(ep.local_addr()?);

        server_tasks.push(tokio::spawn(async move {
            let incoming = ep.accept().await.ok_or_else(|| Error::other("closed"))?;
            let conn = incoming.await.map_err(Error::other)?;
            let mut s = conn.accept_uni().await.map_err(Error::other)?;
            let mut len_buf = [0u8; 4];
            let mut buf = vec![0u8; block_size];
            let mut total = 0u64;
            for _ in 0..blocks {
                s.read_exact(&mut len_buf).await.map_err(Error::other)?;
                let len = u32::from_le_bytes(len_buf) as usize;
                s.read_exact(&mut buf[..len]).await.map_err(Error::other)?;
                total += len as u64;
            }
            conn.close(VarInt::from_u32(0), b"done");
            Ok::<_, Error>(total)
        }));
    }

    let mut frame = vec![0xCDu8; 4 + block_size];
    frame[0..4].copy_from_slice(&(block_size as u32).to_le_bytes());
    let frame = Bytes::from(frame);

    let client = Endpoint::client("127.0.0.1:0".parse().unwrap())?;
    let mut streams = Vec::with_capacity(peers);
    for (addr, pk) in addrs.into_iter().zip(peer_pubkeys.into_iter()) {
        let cli_tls = make_client_config(&producer_id, Some(pk), ALPN);
        let mut cli_cfg = ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(cli_tls).map_err(Error::other)?,
        ));
        cli_cfg.transport_config(tc.clone());
        let conn = client
            .connect_with(cli_cfg, addr, "seth-p2p")
            .map_err(Error::other)?
            .await
            .map_err(Error::other)?;
        let s = conn.open_uni().await.map_err(Error::other)?;
        streams.push((conn, s));
    }

    let t0 = Instant::now();
    let mut senders = Vec::with_capacity(peers);
    for (conn, mut s) in streams {
        let frame = frame.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..blocks {
                s.write_chunk(frame.clone()).await.map_err(Error::other)?;
            }
            s.finish().map_err(Error::other)?;
            let _ = s.stopped().await;
            drop(conn);
            Ok::<_, Error>(())
        }));
    }
    for j in senders {
        j.await.unwrap()?;
    }
    let mut total_bytes = 0u64;
    for srv in server_tasks {
        total_bytes += srv.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    Ok((total_bytes, elapsed))
}
