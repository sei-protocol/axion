mod pqc;
mod quic_transport;
mod seth_transport;
mod tcp_tls;
mod tls;

use std::time::Duration;

use clap::{Parser, ValueEnum};
use pqc::PqcProfile;
use quic_transport::QuicMode;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Transport {
    Seth,
    TcpTlsSingle,
    TcpTlsDual,
    QuicCubic,
    QuicBbr,
    QuicDatagram,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Bench {
    Handshake,
    Hol,
    Fanout,
    PqcHandshake,
    PqcStorm,
    PqcFanout,
}

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, value_enum)]
    transport: Transport,
    #[arg(long, value_enum)]
    bench: Bench,
    #[arg(long, value_enum, default_value_t = PqcProfile::Classical)]
    pqc_profile: PqcProfile,
    #[arg(long, default_value_t = 7)]
    peers: usize,
    #[arg(long, default_value_t = 524_288)]
    block_size: usize,
    #[arg(long, default_value_t = 100)]
    blocks: usize,
    #[arg(long, default_value_t = 150)]
    votes: usize,
    #[arg(long, default_value_t = 5)]
    vote_interval_ms: u64,
    #[arg(long, default_value_t = 20)]
    handshake_iters: usize,
    #[arg(long, default_value_t = 3)]
    repeats: usize,
}

#[derive(Clone, Copy)]
struct CpuUsage {
    user_us: u64,
    sys_us: u64,
}

fn get_cpu_usage() -> CpuUsage {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe {
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
    }
    let user_us =
        (usage.ru_utime.tv_sec as u64) * 1_000_000 + (usage.ru_utime.tv_usec as u64);
    let sys_us =
        (usage.ru_stime.tv_sec as u64) * 1_000_000 + (usage.ru_stime.tv_usec as u64);
    CpuUsage { user_us, sys_us }
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    for r in 0..args.repeats {
        let cpu0 = get_cpu_usage();
        match args.bench {
            Bench::Handshake => {
                let mut lats = match args.transport {
                    Transport::Seth => seth_transport::bench_handshake(args.handshake_iters).await?,
                    Transport::TcpTlsSingle => {
                        tcp_tls::bench_handshake(args.handshake_iters, false).await?
                    }
                    Transport::TcpTlsDual => {
                        tcp_tls::bench_handshake(args.handshake_iters, true).await?
                    }
                    Transport::QuicCubic => {
                        quic_transport::bench_handshake(args.handshake_iters, QuicMode::Cubic)
                            .await?
                    }
                    Transport::QuicBbr => {
                        quic_transport::bench_handshake(args.handshake_iters, QuicMode::Bbr).await?
                    }
                    Transport::QuicDatagram => {
                        quic_transport::bench_handshake(args.handshake_iters, QuicMode::DatagramBbr)
                            .await?
                    }
                };
                lats.sort();
                println!(
                    "transport={:?} bench=handshake run={} n={} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} max_ms={:.3}",
                    args.transport,
                    r + 1,
                    lats.len(),
                    percentile(&lats, 0.50),
                    percentile(&lats, 0.95),
                    percentile(&lats, 0.99),
                    percentile(&lats, 1.00),
                );
            }
            Bench::Hol => {
                let interval = Duration::from_millis(args.vote_interval_ms);
                let (mut lats, _blocks, elapsed) = match args.transport {
                    Transport::Seth => {
                        seth_transport::bench_hol(args.block_size, args.votes, interval).await?
                    }
                    Transport::TcpTlsSingle => {
                        tcp_tls::bench_hol_single(args.block_size, args.votes, interval).await?
                    }
                    Transport::TcpTlsDual => {
                        tcp_tls::bench_hol_dual(args.block_size, args.votes, interval).await?
                    }
                    Transport::QuicCubic => {
                        quic_transport::bench_hol(
                            args.block_size,
                            args.votes,
                            interval,
                            QuicMode::Cubic,
                        )
                        .await?
                    }
                    Transport::QuicBbr => {
                        quic_transport::bench_hol(
                            args.block_size,
                            args.votes,
                            interval,
                            QuicMode::Bbr,
                        )
                        .await?
                    }
                    Transport::QuicDatagram => {
                        quic_transport::bench_hol(
                            args.block_size,
                            args.votes,
                            interval,
                            QuicMode::DatagramBbr,
                        )
                        .await?
                    }
                };
                lats.sort();
                let delivered_pct = (lats.len() as f64 / args.votes as f64) * 100.0;
                println!(
                    "transport={:?} bench=hol run={} delivered={}/{} ({:.1}%) p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} max_ms={:.3} wall_s={:.2}",
                    args.transport,
                    r + 1,
                    lats.len(),
                    args.votes,
                    delivered_pct,
                    percentile(&lats, 0.50),
                    percentile(&lats, 0.95),
                    percentile(&lats, 0.99),
                    percentile(&lats, 1.00),
                    elapsed.as_secs_f64(),
                );
            }
            Bench::Fanout => {
                let (bytes, elapsed) = match args.transport {
                    Transport::Seth => {
                        seth_transport::bench_fanout(args.peers, args.block_size, args.blocks)
                            .await?
                    }
                    Transport::TcpTlsSingle | Transport::TcpTlsDual => {
                        tcp_tls::bench_fanout(args.peers, args.block_size, args.blocks).await?
                    }
                    Transport::QuicCubic => {
                        quic_transport::bench_fanout(
                            args.peers,
                            args.block_size,
                            args.blocks,
                            QuicMode::Cubic,
                        )
                        .await?
                    }
                    Transport::QuicBbr | Transport::QuicDatagram => {
                        quic_transport::bench_fanout(
                            args.peers,
                            args.block_size,
                            args.blocks,
                            QuicMode::Bbr,
                        )
                        .await?
                    }
                };
                let cpu1 = get_cpu_usage();
                let user_ms = (cpu1.user_us - cpu0.user_us) as f64 / 1000.0;
                let sys_ms = (cpu1.sys_us - cpu0.sys_us) as f64 / 1000.0;
                let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let mb_s = (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
                println!(
                    "transport={:?} bench=fanout run={} peers={} mb={:.1} wall_s={:.3} mb_s={:.1} user_ms_gb={:.1} sys_ms_gb={:.1} total_cpu_ms_gb={:.1}",
                    args.transport,
                    r + 1,
                    args.peers,
                    bytes as f64 / (1024.0 * 1024.0),
                    elapsed.as_secs_f64(),
                    mb_s,
                    user_ms / gb,
                    sys_ms / gb,
                    (user_ms + sys_ms) / gb,
                );
            }
            Bench::PqcHandshake => {
                let mut stats = match args.transport {
                    Transport::TcpTlsSingle | Transport::TcpTlsDual => {
                        pqc::bench_tcp_handshake(args.pqc_profile, args.handshake_iters).await?
                    }
                    Transport::QuicCubic | Transport::QuicBbr | Transport::QuicDatagram => {
                        pqc::bench_quic_handshake(args.pqc_profile, args.handshake_iters).await?
                    }
                    Transport::Seth => {
                        return Err(std::io::Error::other("pqc-handshake not applicable to seth"));
                    }
                };
                stats.latencies.sort();
                println!(
                    "transport={:?} bench=pqc-handshake profile={} run={} n={} cert_b={} tx_b={} rx_b={} total_b={} p50_ms={:.3} p99_ms={:.3} cpu_ms_per_hs={:.3}",
                    args.transport,
                    args.pqc_profile.name(),
                    r + 1,
                    stats.latencies.len(),
                    stats.cert_bytes,
                    stats.wire_tx_bytes,
                    stats.wire_rx_bytes,
                    stats.wire_tx_bytes + stats.wire_rx_bytes,
                    percentile(&stats.latencies, 0.50),
                    percentile(&stats.latencies, 0.99),
                    stats.cpu_ms_per_hs,
                );
            }
            Bench::PqcStorm => {
                let elapsed = match args.transport {
                    Transport::TcpTlsSingle | Transport::TcpTlsDual => {
                        pqc::bench_tcp_storm(args.pqc_profile, args.peers).await?
                    }
                    Transport::QuicCubic | Transport::QuicBbr | Transport::QuicDatagram => {
                        pqc::bench_quic_storm(args.pqc_profile, args.peers).await?
                    }
                    Transport::Seth => {
                        return Err(std::io::Error::other("pqc-storm not applicable to seth"));
                    }
                };
                let cpu1 = get_cpu_usage();
                let user_ms = (cpu1.user_us - cpu0.user_us) as f64 / 1000.0;
                let sys_ms = (cpu1.sys_us - cpu0.sys_us) as f64 / 1000.0;
                println!(
                    "transport={:?} bench=pqc-storm profile={} run={} peers={} wall_ms={:.1} user_ms={:.1} sys_ms={:.1} total_cpu_ms={:.1} cpu_ms_per_peer={:.2}",
                    args.transport,
                    args.pqc_profile.name(),
                    r + 1,
                    args.peers,
                    elapsed.as_secs_f64() * 1000.0,
                    user_ms,
                    sys_ms,
                    user_ms + sys_ms,
                    (user_ms + sys_ms) / args.peers.max(1) as f64,
                );
            }
            Bench::PqcFanout => {
                let (bytes, elapsed) = pqc::bench_tcp_fanout(
                    args.pqc_profile,
                    args.peers,
                    args.block_size,
                    args.blocks,
                )
                .await?;
                let cpu1 = get_cpu_usage();
                let user_ms = (cpu1.user_us - cpu0.user_us) as f64 / 1000.0;
                let sys_ms = (cpu1.sys_us - cpu0.sys_us) as f64 / 1000.0;
                let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                let mb_s = (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
                println!(
                    "transport={:?} bench=pqc-fanout profile={} run={} peers={} mb={:.1} wall_s={:.3} mb_s={:.1} total_cpu_ms_gb={:.1}",
                    args.transport,
                    args.pqc_profile.name(),
                    r + 1,
                    args.peers,
                    bytes as f64 / (1024.0 * 1024.0),
                    elapsed.as_secs_f64(),
                    mb_s,
                    (user_ms + sys_ms) / gb,
                );
            }
        }
    }
    Ok(())
}
