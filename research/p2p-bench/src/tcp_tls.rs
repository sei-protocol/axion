use std::io::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::tls::{make_client_config, make_server_config, Identity};

const ALPN: &[u8] = b"seth-tcp-tls/1";
const BUF_CAP: usize = 64 * 1024;
const CHUNK_SIZE: usize = 16 * 1024;
const STREAM_VOTE: u8 = 0;
const STREAM_BULK: u8 = 1;

async fn accept_tls(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
    let (io, _) = listener.accept().await?;
    io.set_nodelay(true)?;
    acceptor.accept(io).await
}

async fn dial_tls(
    addr: SocketAddr,
    connector: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let io = TcpStream::connect(addr).await?;
    io.set_nodelay(true)?;
    let name = ServerName::try_from("seth-p2p").unwrap();
    connector.connect(name, io).await
}

pub async fn bench_handshake(iters: usize, dual: bool) -> Result<Vec<Duration>> {
    let srv_id = Identity::from_seed([1u8; 32]);
    let cli_id = Identity::from_seed([2u8; 32]);
    let acceptor = TlsAcceptor::from(Arc::new(make_server_config(
        &srv_id,
        Some(cli_id.pubkey),
        ALPN,
    )));
    let connector = TlsConnector::from(Arc::new(make_client_config(
        &cli_id,
        Some(srv_id.pubkey),
        ALPN,
    )));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let conns_per_iter = if dual { 2 } else { 1 };
    let server = tokio::spawn(async move {
        for _ in 0..iters {
            let mut tasks = Vec::with_capacity(conns_per_iter);
            for _ in 0..conns_per_iter {
                let (io, _) = listener.accept().await?;
                io.set_nodelay(true)?;
                let acc = acceptor.clone();
                tasks.push(tokio::spawn(async move {
                    let mut tls = acc.accept(io).await?;
                    let mut buf = [0u8; 8];
                    tls.read_exact(&mut buf).await?;
                    tls.write_all(&buf).await?;
                    tls.flush().await
                }));
            }
            for t in tasks {
                t.await.unwrap()?;
            }
        }
        Ok::<_, std::io::Error>(())
    });

    let mut latencies = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        if dual {
            let c1 = connector.clone();
            let c2 = connector.clone();
            let (r1, r2) = tokio::join!(
                async move {
                    let mut tls = dial_tls(addr, &c1).await?;
                    tls.write_all(&[1u8; 8]).await?;
                    tls.flush().await?;
                    let mut buf = [0u8; 8];
                    tls.read_exact(&mut buf).await
                },
                async move {
                    let mut tls = dial_tls(addr, &c2).await?;
                    tls.write_all(&[2u8; 8]).await?;
                    tls.flush().await?;
                    let mut buf = [0u8; 8];
                    tls.read_exact(&mut buf).await
                }
            );
            r1?;
            r2?;
        } else {
            let mut tls = dial_tls(addr, &connector).await?;
            tls.write_all(&[1u8; 8]).await?;
            tls.flush().await?;
            let mut buf = [0u8; 8];
            tls.read_exact(&mut buf).await?;
        }
        latencies.push(t0.elapsed());
    }
    server.await.unwrap()?;
    Ok(latencies)
}

/// Single TCP+TLS 1.3 socket with strict-priority framed mux:
/// frame = [stream_id: u8][flags: u8 (1=end)][len: u32 LE][payload].
/// High-priority votes always preempt 16 KiB bulk chunks.
pub async fn bench_hol_single(
    block_size: usize,
    votes: usize,
    vote_interval: Duration,
) -> Result<(Vec<Duration>, usize, Duration)> {
    let srv_id = Identity::from_seed([1u8; 32]);
    let cli_id = Identity::from_seed([2u8; 32]);
    let acceptor = TlsAcceptor::from(Arc::new(make_server_config(
        &srv_id,
        Some(cli_id.pubkey),
        ALPN,
    )));
    let connector = TlsConnector::from(Arc::new(make_client_config(
        &cli_id,
        Some(srv_id.pubkey),
        ALPN,
    )));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let epoch = Instant::now();
    let stop_bulk = Arc::new(Notify::new());
    let stop_bulk_srv = stop_bulk.clone();

    let server = tokio::spawn(async move {
        let tls = accept_tls(&listener, &acceptor).await?;
        let mut writer = BufWriter::with_capacity(BUF_CAP, tls);

        let (vote_tx, mut vote_rx) = mpsc::channel::<Vec<u8>>(256);
        let vote_gen = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            for seq in 0..votes {
                let mut msg = vec![0u8; 200];
                let ts_ns = epoch.elapsed().as_nanos() as u64;
                msg[0..8].copy_from_slice(&ts_ns.to_le_bytes());
                msg[8..16].copy_from_slice(&(seq as u64).to_le_bytes());
                if vote_tx.send(msg).await.is_err() {
                    break;
                }
                tokio::time::sleep(vote_interval).await;
            }
        });

        let bulk_payload = vec![0xABu8; block_size];
        let mut bulk_off = 0usize;
        let mut votes_sent = 0usize;
        let mut hdr = [0u8; 6];

        while votes_sent < votes {
            // Drain all ready high-priority votes first.
            let mut drained_vote = false;
            while let Ok(v) = vote_rx.try_recv() {
                hdr[0] = STREAM_VOTE;
                hdr[1] = 1;
                hdr[2..6].copy_from_slice(&(v.len() as u32).to_le_bytes());
                writer.write_all(&hdr).await?;
                writer.write_all(&v).await?;
                votes_sent += 1;
                drained_vote = true;
            }
            if drained_vote {
                writer.flush().await?;
                if votes_sent >= votes {
                    break;
                }
            }
            // Write one 16 KiB bulk chunk, then re-check for votes.
            let end = (bulk_off + CHUNK_SIZE).min(block_size);
            let is_end = end == block_size;
            hdr[0] = STREAM_BULK;
            hdr[1] = u8::from(is_end);
            hdr[2..6].copy_from_slice(&((end - bulk_off) as u32).to_le_bytes());
            writer.write_all(&hdr).await?;
            writer.write_all(&bulk_payload[bulk_off..end]).await?;
            bulk_off = if is_end { 0 } else { end };
            if stop_bulk_srv.notified().now_or_never_hack() {
                break;
            }
        }
        writer.flush().await?;
        let _ = vote_gen.await;
        Ok::<_, std::io::Error>(())
    });

    let tls = dial_tls(addr, &connector).await?;
    let mut reader = BufReader::with_capacity(BUF_CAP, tls);
    let t0 = Instant::now();
    let mut latencies = Vec::with_capacity(votes);
    let mut blocks_recvd = 0usize;
    let mut hdr = [0u8; 6];
    let mut buf = vec![0u8; CHUNK_SIZE.max(1024)];

    while latencies.len() < votes {
        reader.read_exact(&mut hdr).await?;
        let stream = hdr[0];
        let flags = hdr[1];
        let len = u32::from_le_bytes(hdr[2..6].try_into().unwrap()) as usize;
        if buf.len() < len {
            buf.resize(len, 0);
        }
        reader.read_exact(&mut buf[..len]).await?;
        if stream == STREAM_VOTE {
            let now_ns = epoch.elapsed().as_nanos() as u64;
            let sent_ns = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            latencies.push(Duration::from_nanos(now_ns.saturating_sub(sent_ns)));
        } else if flags == 1 {
            blocks_recvd += 1;
        }
    }
    let elapsed = t0.elapsed();
    stop_bulk.notify_one();
    drop(reader);
    let _ = server.await;
    Ok((latencies, blocks_recvd, elapsed))
}

trait NowOrNever {
    fn now_or_never_hack(self) -> bool;
}
impl<'a> NowOrNever for tokio::sync::futures::Notified<'a> {
    fn now_or_never_hack(self) -> bool {
        let _ = self;
        false
    }
}

/// Dual-socket TCP+TLS 1.3: dedicated TCP+TLS connection for consensus/votes,
/// separate TCP+TLS connection for bulk lane blocks (zero TCP HoL between them).
pub async fn bench_hol_dual(
    block_size: usize,
    votes: usize,
    vote_interval: Duration,
) -> Result<(Vec<Duration>, usize, Duration)> {
    let srv_id = Identity::from_seed([1u8; 32]);
    let cli_id = Identity::from_seed([2u8; 32]);
    let acceptor = TlsAcceptor::from(Arc::new(make_server_config(
        &srv_id,
        Some(cli_id.pubkey),
        ALPN,
    )));
    let connector = TlsConnector::from(Arc::new(make_client_config(
        &cli_id,
        Some(srv_id.pubkey),
        ALPN,
    )));
    let vote_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bulk_listener = TcpListener::bind("127.0.0.1:0").await?;
    let vote_addr = vote_listener.local_addr()?;
    let bulk_addr = bulk_listener.local_addr()?;
    let epoch = Instant::now();
    let stop_bulk = Arc::new(Notify::new());
    let stop_bulk_srv = stop_bulk.clone();

    let acc1 = acceptor.clone();
    let vote_srv = tokio::spawn(async move {
        let mut tls = accept_tls(&vote_listener, &acc1).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut msg = vec![0u8; 204]; // 4B len + 200B payload
        msg[0..4].copy_from_slice(&(200u32).to_le_bytes());
        for seq in 0..votes {
            let ts_ns = epoch.elapsed().as_nanos() as u64;
            msg[4..12].copy_from_slice(&ts_ns.to_le_bytes());
            msg[12..20].copy_from_slice(&(seq as u64).to_le_bytes());
            tls.write_all(&msg).await?;
            tls.flush().await?;
            tokio::time::sleep(vote_interval).await;
        }
        Ok::<_, std::io::Error>(())
    });

    let bulk_srv = tokio::spawn(async move {
        let tls = accept_tls(&bulk_listener, &acceptor).await?;
        let mut w = BufWriter::with_capacity(BUF_CAP, tls);
        let mut frame = vec![0xABu8; 4 + block_size];
        frame[0..4].copy_from_slice(&(block_size as u32).to_le_bytes());
        loop {
            tokio::select! {
                biased;
                _ = stop_bulk_srv.notified() => break,
                res = w.write_all(&frame) => {
                    if res.is_err() { break; }
                }
            }
        }
        Ok::<_, std::io::Error>(())
    });

    let (mut vote_cli, bulk_cli) =
        tokio::try_join!(dial_tls(vote_addr, &connector), dial_tls(bulk_addr, &connector))?;

    let bulk_recv = tokio::spawn(async move {
        let mut r = BufReader::with_capacity(BUF_CAP, bulk_cli);
        let mut len_buf = [0u8; 4];
        let mut buf = vec![0u8; block_size];
        let mut count = 0usize;
        while r.read_exact(&mut len_buf).await.is_ok() {
            let len = u32::from_le_bytes(len_buf) as usize;
            if buf.len() < len {
                buf.resize(len, 0);
            }
            if r.read_exact(&mut buf[..len]).await.is_err() {
                break;
            }
            count += 1;
        }
        count
    });

    let t0 = Instant::now();
    let mut latencies = Vec::with_capacity(votes);
    let mut msg = vec![0u8; 204];
    for _ in 0..votes {
        vote_cli.read_exact(&mut msg).await?;
        let now_ns = epoch.elapsed().as_nanos() as u64;
        let sent_ns = u64::from_le_bytes(msg[4..12].try_into().unwrap());
        latencies.push(Duration::from_nanos(now_ns.saturating_sub(sent_ns)));
    }
    let elapsed = t0.elapsed();
    stop_bulk.notify_one();
    let _ = vote_srv.await;
    let _ = bulk_srv.await;
    bulk_recv.abort();
    let blocks_recvd = 0; // counted only when needed; we can also read via atomic
    Ok((latencies, blocks_recvd, elapsed))
}

pub async fn bench_fanout(peers: usize, block_size: usize, blocks: usize) -> Result<(u64, Duration)> {
    let producer_id = Identity::from_seed([1u8; 32]);
    let mut addrs = Vec::with_capacity(peers);
    let mut peer_pubkeys = Vec::with_capacity(peers);
    let mut server_tasks = Vec::with_capacity(peers);

    for p in 0..peers {
        let peer_id = Identity::from_seed([(p as u8).wrapping_add(10); 32]);
        peer_pubkeys.push(peer_id.pubkey);
        let acceptor = TlsAcceptor::from(Arc::new(make_server_config(
            &peer_id,
            Some(producer_id.pubkey),
            ALPN,
        )));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        addrs.push(listener.local_addr()?);

        server_tasks.push(tokio::spawn(async move {
            let tls = accept_tls(&listener, &acceptor).await?;
            let mut r = BufReader::with_capacity(BUF_CAP, tls);
            let mut len_buf = [0u8; 4];
            let mut buf = vec![0u8; block_size];
            let mut total = 0u64;
            for _ in 0..blocks {
                r.read_exact(&mut len_buf).await?;
                let len = u32::from_le_bytes(len_buf) as usize;
                r.read_exact(&mut buf[..len]).await?;
                total += len as u64;
            }
            Ok::<_, std::io::Error>(total)
        }));
    }

    let mut frame = vec![0xCDu8; 4 + block_size];
    frame[0..4].copy_from_slice(&(block_size as u32).to_le_bytes());
    let frame = Arc::new(frame);

    let mut writers = Vec::with_capacity(peers);
    for (addr, pk) in addrs.into_iter().zip(peer_pubkeys.into_iter()) {
        let connector = TlsConnector::from(Arc::new(make_client_config(
            &producer_id,
            Some(pk),
            ALPN,
        )));
        let tls = dial_tls(addr, &connector).await?;
        writers.push(BufWriter::with_capacity(BUF_CAP, tls));
    }

    let t0 = Instant::now();
    let mut senders = Vec::with_capacity(peers);
    for mut w in writers {
        let frame = frame.clone();
        senders.push(tokio::spawn(async move {
            for _ in 0..blocks {
                w.write_all(&frame).await?;
            }
            w.flush().await?;
            Ok::<_, std::io::Error>(w)
        }));
    }
    let mut kept = Vec::with_capacity(peers);
    for s in senders {
        kept.push(s.await.unwrap()?);
    }
    let mut total_bytes = 0u64;
    for srv in server_tasks {
        total_bytes += srv.await.unwrap()?;
    }
    let elapsed = t0.elapsed();
    drop(kept);
    Ok((total_bytes, elapsed))
}
