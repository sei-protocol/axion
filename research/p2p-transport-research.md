# Seth P2P Transport Research: QUIC & Production-Ready Alternatives

## 1. Executive Summary & Recommendation

**Verdict:** Replace Seth's current `SecretConnection` + single-socket `Mux` with **Dual-Plane TCP + TLS 1.3 (`rustls` + `aws-lc-rs`, mTLS with Ed25519 key pinning, 0-RTT disabled) + per-socket Linux TCP BBR** as the primary production transport. Keep **QUIC (`quinn` + `rustls`, BBR)** as the strong runner-up if single-socket per-lane stream isolation or 1-RTT WAN reconnects outweigh validator CPU efficiency.

Why this beats both current Seth and QUIC for Seth's 100k+ tx/s validator workload (where Tokio/CPU is already the bottleneck):

| Metric (PoC median of 3 runs) | Current Seth (TCP + SecretConn + Mux) | Recommended: Dual-Plane TCP + TLS 1.3 + BBR | Runner-Up: QUIC (`quinn` + BBR) |
| --- | --- | --- | --- |
| **Loopback 7-peer fanout** (350 MiB, 512 KiB blocks) | 279 MB/s | **2,927 MB/s** (**10.5x**) | 803 MB/s (1,151 MB/s CUBIC) |
| **CPU cost (loopback)** | 14,195 ms/GiB | **1,428 ms/GiB** (**9.9x less CPU**) | 4,936 ms/GiB (3,520 CUBIC) |
| **Syscalls (105 MiB, 7 peers)** | 218,689 | **9,453** (**23.1x fewer**) | 32,642 (14,977 CUBIC) |
| **WAN fanout (50 ms RTT, 0.5% loss)** | 4.3 MB/s | **58.6 MB/s** (**13.6x**) | 46.8 MB/s |
| **WAN fanout (50 ms RTT, 1.0% loss)** | 2.8 MB/s | **53.7 MB/s** (**19.2x**) | 44.9 MB/s |
| **WAN CPU cost (50 ms RTT, 1.0% loss)** | 13,856 ms/GiB | **2,241 ms/GiB** (**6.2x less**) | 9,751 ms/GiB |
| **Vote HoL p99 (50 ms RTT, 0.5% loss)** | 1,270 ms (up to 3.3 s) | **25.2 ms** (**50x faster**, physics floor) | 60.5 ms (40.2 ms CUBIC) |
| **Vote HoL p99 (100 ms RTT, 1.0% loss)** | 3,534 ms (up to 9.9 s) | **166.9 ms** (**21x faster**) | 139.7 ms (112.0 ms CUBIC) |
| **Handshake (50 ms RTT, to 1st app byte)** | 201 ms (4 RTT) | 151 ms (3 RTT) | **101 ms (2 RTT)** |

**Key empirical discovery:** Most of the assumed "QUIC throughput win" on lossy WAN links comes from **BBR vs. CUBIC** (not UDP vs. TCP), and most of the assumed "QUIC CPU win" vs. Seth comes from **replacing 1,024-byte unbuffered `SecretConnection` frames with 16 KiB `aws-lc-rs` AES-256-GCM records** (not QUIC itself). Separating Control (votes/consensus/QCs) and Bulk (lane blocks/catch-up) onto two TCP+TLS 1.3 sockets eliminates cross-class HoL while using **2.5–3.5x less CPU** than `quinn` QUIC.

---

## 2. Current Transport Audit (`seth-p2p` & Mirrored `sei-chain`)

All facts below are verified directly in `sei-protocol/seth/crates/seth-p2p/src/` and `sei-protocol/sei-chain/sei-tendermint/internal/p2p/`.

### Wire Stack & Framing
- **TCP (`seth-p2p/src/tcp.rs`):** Sets `TCP_NODELAY = true` on dial and accept. No `BufReader`/`BufWriter`, no socket buffer sizing, no `TCP_CONGESTION` configuration (uses OS default CUBIC).
- **Encryption (`seth-p2p/src/secret.rs`, `sei-tendermint/internal/p2p/conn/secret_connection.go`):**
  - Ephemeral X25519 DH + HKDF-SHA256 + Merlin transcript + ChaCha20-Poly1305.
  - **Hardwired 1,024-byte plaintext frame cap** (`LEN_SIZE = 4`, `DATA_MAX = 1024`, `TAG = 16`, `SEALED = 1044`). Every 512 KiB lane block is sliced into **512 encrypted frames**.
  - Because `SecretConnection` wraps the raw `TcpStream` without buffering, every 1,044-byte frame issues a `sendto`/`recvfrom` syscall. Measured cost: **218,689 syscalls** (`107,989 sendto` + `108,818 recvfrom`) to fan out 105 MiB across 7 peers, burning **14.2 CPU-seconds/GiB** (~8.0 s user ChaCha20 + ~6.2 s kernel syscall overhead).
- **Handshake & Identity (`seth-p2p/src/handshake.rs`, `sei-tendermint/internal/p2p/handshake.go`):**
  - 4 sequential round trips before application data flows: (1) TCP SYN/SYN-ACK, (2) SecretConnection ephemeral X25519 exchange, (3) Ed25519 signature over the SecretConnection challenge + optional validator claim signed with domain tag `SEI_GIGA_VALIDATOR_HANDSHAKE_V1` (1 MiB cap, `MAX_PEX_ADDRS = 100`), (4) Mux handshake (10 KiB cap in Go).
  - Measured at 50 ms RTT: **201 ms (4 RTT)**.
- **Multiplexing & Flow Control (`seth-p2p/src/mux.rs`, `sei-tendermint/internal/p2p/mux/mux.go`):**
  - Custom application mux: `[header_len: u8][protobuf Header][payload]`, 10 KiB max mux frame (`frame_size`), per-stream message-count windows (`window`), and per-stream max message size.
  - `run_send` round-robins queued frames across streams onto a single TCP writer; `run_recv` reads sequentially.
  - **Critical HoL defect:** Although Go comments describe the mux as avoiding HoL blocking, all 8 Giga RPC kinds share **one TCP byte stream**. A single dropped bulk packet stalls TCP delivery of all subsequent votes until retransmitted. Measured vote p99 under 512 KiB bulk transfer jumps from **25 ms to 1,270 ms (up to 3.3 s)** at 50 ms RTT / 0.5% loss, and **3,534 ms (up to 9.9 s)** at 100 ms RTT / 1.0% loss.
- **No Priority Scheduling:** `seth-p2p/src/mux.rs` schedules streams in `BTreeMap` order with equal weight — `LaneVotes` and `Consensus` have no strict priority over `LaneProposals` or `GetBlock`.

### Current Giga Message Classes & DoS Limits (Verified in Code)
From `seth-p2p/src/giga.rs`, `serve.rs`, `follow.rs`, `ed25519.rs`, `verify.rs`, and `sei-chain/sei-tendermint/internal/p2p/giga/api.go`:

| Stream / RPC | Req Max | Resp Max | Window / Concurrency | Priority Class |
| --- | --- | --- | --- | --- |
| `Ping` | 1 KiB | 1 KiB | conc 2 | Control |
| `LaneVotes` | — | 10 KiB | win 100 | **Consensus-critical** |
| `AppVotes` | — | 10 KiB | win 100 | **Consensus-critical** |
| `CommitQCs` | — | 25 KiB | win 20 | **Consensus-critical** |
| `FullCommitQCs` | — | 300 KiB | win 20 | **Consensus-critical** |
| `Consensus` | 1,200 KiB | 1 KiB | conc 10 | **Consensus-critical** |
| `LaneProposals` | 1 KiB | 2 MiB | win 5 | Bulk (high-rate) |
| `GetBlock` | 10 KiB | 2 MiB | conc 10 (Go rate 200/s) | Bulk (catch-up) |

Existing DoS bounds in Seth: max 64 outsiders, max 8 simultaneous handshakes/host, handshake timeout = `DIAL_TIMEOUT`, max 100 validators, max 2,000 txs/block (`2,000 * 1024` tx bytes), ZIP-215 Ed25519 verification with 4,096-entry valid-sig cache, connection drop on bad-signature burst within 1 s, follower prefetch = 16 roads (`ASK_OTHER = 2 s`, `STALL_COOLDOWN = 10 s`). Go router caps inbound full nodes at 10,000.

---

## 3. Candidate Comparison

Every credible production-ready alternative evaluated on maturity, security/audits, PoC performance/CPU, operability, and future-proofing:

| Candidate | Maturity & Production Use | Security & Audit Status | CPU & Performance (PoC / Verified) | Operability | Future-Proofing | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| **Dual-Plane TCP + TLS 1.3 (`rustls` + `aws-lc-rs`) + TCP BBR** | Highest. Powers virtually all internet/cloud infrastructure. `rustls` is production-proven (Cloudflare, AWS, curl, hyper). | **Strongest.** `rustls` has multiple independent audits (Cure53, Trail of Bits, Radically Open Security); `aws-lc-rs` wraps AWS-LC (FIPS 140-3 validated, hardware AES-GCM). | **Best CPU & throughput:** 1.4 s/GiB clean, 2.2–2.5 s/GiB WAN; 2.9 GB/s loopback, 54–59 MB/s WAN; 25 ms vote p99 at 50 ms/0.5% loss. | **Best.** Works through every firewall, LB, DDoS scrubber; standard `ss`/`tcpdump`; hardware TSO/GRO/kTLS. | **Excellent.** Drop-in `X25519MLKEM768` PQ hybrid in `rustls` + `aws-lc-rs`; future `kTLS` / `io_uring` without wire changes. | **Recommended (Primary)** |
| **QUIC (`quinn` + `rustls`, BBR)** | High. RFC 9000/9001/9221. `quinn` is the de facto Rust QUIC stack (used by Solana, Iroh, h3, Cloudflare tools). | **Strong.** Uses `rustls` for TLS 1.3 handshake/crypto; `quinn-proto` is pure safe Rust (`#![forbid(unsafe_code)]` in proto). Smaller formal audit surface than kernel TCP, but widely fuzzed/battle-tested. | **Good, 2.5–3.5x more CPU than TCP+TLS:** 3.5–4.9 s/GiB clean, 7.1–9.8 s/GiB WAN; 45–47 MB/s WAN; best 2-RTT handshake (101 ms); best 1% loss vote p99 (112–140 ms). | **Moderate.** UDP often rate-limited/blocked by cloud DDoS scrubbers; needs `rmem_max`/`wmem_max` >= 8 MiB, GSO/GRO, retry tokens. | **Excellent.** Native multi-stream isolation, RFC 9221 datagrams, `rustls` PQ hybrids, zero OS CC dependency. | **Runner-Up (Strong alternative)** |
| **QUIC (`s2n-quic` / `msquic`)** | High (AWS CloudFront/S3 for `s2n-quic`; Microsoft HTTP/3 & SMB-over-QUIC for `msquic`). | **Strong.** `s2n-quic` is pure Rust (AWS-maintained, formally verified components, `s2n-tls`/rustls). `msquic` is C (memory-safety risk via FFI). | Comparable to `quinn` in userspace UDP/crypto cost; `s2n-quic` lacks exposed stream-priority APIs as flexible as `quinn` and has smaller non-AWS Rust ecosystem. | Same UDP/firewall caveats as `quinn`; `msquic` adds C build/FFI complexity. | Good, but `quinn` is more idiomatic for Rust/Tokio. | **Skip** (`quinn` preferred if choosing QUIC) |
| **Single-Socket TCP + TLS 1.3 + Prioritized Mux (or Noise)** | High (`rustls` or `snow`/Noise). | Strong (`rustls` preferred over custom Noise because of FIPS/PQ/tooling; Noise lacks standardized PQ hybrid & standard certs). | **Fails HoL requirement:** PoC shows vote p99 of **246–1,058 ms** (50 ms/0.5%) and **1,330–2,343 ms** (100 ms/1.0%) — application priority cannot bypass TCP HoL under loss. | Same as TCP. | Limited by single-stream HoL. | **Reject** (HoL under loss) |
| **`libp2p` (QUIC / TCP+Noise+yamux)** | High in public permissionless chains (Ethereum CL, Filecoin, Polkadot). | Good (audited Noise/yamux/QUIC), large dependency & protocol surface (multistream-select, identify, gossipsub). | Adds framing, multistream negotiation, and swarm/behaviour abstraction overhead over raw `quinn` or TCP+TLS. No benefit for Seth's small 4–8 validator committee + direct Autobahn RPCs. | Heavier debugging & upgrade surface. | Good for public DHT meshes, overkill for Seth. | **Reject** (unnecessary complexity) |
| **HTTP/2 (`h2`)** | Very high. | Strong. | Runs over single TCP stream -> **same TCP HoL failure** as `TcpTlsSingle` under loss, plus HPACK/HTTP header overhead. | Easy (port 443). | Superseded by HTTP/3/QUIC for HoL. | **Reject** (TCP HoL + HTTP overhead) |
| **`io_uring` (`tokio-uring` / `glommio`)** | Medium-high in Linux storage/networking; `tokio-uring` is still pre-1.0 and uses a single-threaded `!Send` runtime model. | Kernel `io_uring` has had multiple Linux CVEs (often disabled by default in hardened cloud/seccomp profiles). | **Implementation optimization, not a wire protocol.** With TCP+TLS 1.3 already down to **9,453 syscalls / 105 MiB** (0.45 s sys CPU/GiB), syscall batching yields diminishing returns vs. runtime rewrite cost. | Requires recent kernel + seccomp allowlist; incompatible with Seth's multi-threaded Tokio `Send` tasks. | Adopt later only if syscalls re-emerge as a bottleneck. | **Defer** (orthogonal optimization) |
| **RDMA / AWS EFA** | High in HPC/AI training; niche in blockchain. | L2/VPC-scoped; no built-in WAN encryption (requires IPsec/TLS overlay). | Sub-10 us latency & kernel bypass inside a single AWS placement group. | **Unrealistic for decentralized validators:** requires homogeneous AWS EFA instances in the same AZ/VPC; cannot traverse public WAN or heterogeneous bare-metal operators. | Only viable for internal cluster/sequencer links, not P2P. | **Reject** (not viable for decentralized validators) |

---

## 4. Reproducible PoC Benchmarks

### Environment & Methodology
- **Hardware / OS:** AWS x86_64 VM, 8 vCPU Intel Xeon, Linux `6.8.0-1060-aws` (Ubuntu 22.04), `rustc 1.100.1` (`cargo build --release`).
- **Crate versions:** `quinn 0.11`, `rustls 0.23` (`aws_lc_rs`), `tokio-rustls 0.26`, `tokio 1.53`, `seth-p2p` (current workspace).
- **Impairment:** Isolated Linux network namespace (`ip netns`) with `lo` set to `mtu 1500`, `tc qdisc add dev lo root netem delay <D> loss <L> limit 20000` (where RTT = `2 * D`, e.g. `delay 25ms` = 50 ms RTT). All tests run with **3 repeats**; tables report the **median** (with min–max range where variance is material).
- **Exact reproduction commands:**
  ```bash
  cd research/p2p-bench
  cargo build --release
  ./run_benchmarks.sh
  ```
- **Note on TCP BBR test:** `sudo modprobe tcp_bbr` was loaded and `sysctl net.ipv4.tcp_congestion_control=bbr` applied inside the isolated netns to separate congestion control (BBR vs. CUBIC) from transport (TCP vs. QUIC).

### 4.1 Handshake / Reconnect Latency (to First Authenticated App Byte)
`--bench handshake` (loopback: 3 × 20 iters; 50 ms RTT: 3 × 10 iters; MTU 1500):

| Transport | Loopback p50 | 50 ms RTT p50 | Wire Round Trips |
| --- | --- | --- | --- |
| `Seth` (TCP + SecretConn + Ed25519 + Mux) | 0.41 ms | **201.4 ms** | **4 RTT** |
| `TcpTlsSingle` (TCP + TLS 1.3 mTLS) | **0.34 ms** | 150.9 ms | 3 RTT |
| `TcpTlsDual` (2× parallel TCP + TLS 1.3 mTLS) | 0.44 ms | 150.8 ms | 3 RTT (dialed in parallel) |
| `QuicBbr` (QUIC + TLS 1.3 mTLS, 0-RTT off) | 0.76 ms | **101.1 ms** | **2 RTT** (1 RTT handshake + 1 RTT app byte) |

*Note: First-iteration `p99` on run 1 (~37 ms) reflects one-time `aws-lc-rs` / key-gen cold-start initialization; runs 2–3 are sub-1.3 ms on loopback.*

### 4.2 Small-Message Vote Latency Under Concurrent Bulk Lane Blocks (HoL)
`--bench hol --block-size 524288 --votes 100 --vote-interval-ms 10 --repeats 3` (200-byte votes every 10 ms while saturating the bulk channel with continuous 512 KiB lane blocks):

| Network Profile (one-way physics floor) | `Seth` (p50 / p99) | `TcpTlsSingle` (p50 / p99) | `TcpTlsDual` (p50 / p99) | `QuicCubic` (p50 / p99) | `QuicBbr` (p50 / p99) | `QuicDatagram` (p50 / p99 / deliv) |
| --- | --- | --- | --- | --- | --- | --- |
| **Loopback** (0 ms, 0%) | 0.08 / 2.76 ms | 0.97 / 2.70 ms | **0.05 / 0.28 ms** | 1.32 / 7.42 ms | 0.99 / 7.84 ms | 0.06 / 0.37 ms (100%) |
| **20 ms RTT, 0.1% loss** (10 ms) | 37.2 / 66.8 ms | 70.1 / 224.2 ms | **10.06 / 10.32 ms** | 10.16 / 13.27 ms | 10.78 / 29.14 ms | 10.06 / 10.17 ms (100%) |
| **50 ms RTT, 0.5% loss** (25 ms) | 866 / **1,270 ms** *(max 3,322 ms)* | 121.7 / 246.3 ms *(max 1,069 ms)* | **25.05 / 25.23 ms** | 25.12 / 40.18 ms | 25.16 / 60.51 ms | 25.07 / 58.49 ms (**99–100%**) |
| **100 ms RTT, 1.0% loss** (50 ms) | 1,742 / **3,534 ms** *(max 9,943 ms)* | 821.7 / 1,330 ms *(max 2,354 ms)* | **50.16 / 166.9 ms** | 50.36 / **112.0 ms** | 50.81 / 139.7 ms | 50.16 / 102.2 ms (**98–100%**) |

**Takeaways:**
1. **Single-socket TCP (`Seth` and `TcpTlsSingle`) suffers catastrophic HoL under loss** — vote p99 hits 1.3–3.5 s (up to 9.9 s in Seth), which would stall Autobahn consensus rounds.
2. **Both `TcpTlsDual` and `QUIC` keep vote p50 glued to the one-way physics floor** (10 ms / 25 ms / 50 ms) regardless of bulk load.
3. **At 1% loss, `QuicCubic` p99 (112 ms) slightly edges out `TcpTlsDual` p99 (167 ms)** because QUIC's tail-loss probe recovers a lost vote packet faster than Linux TCP's minimum RTO (~200 ms).
4. **QUIC DATAGRAM drops 1–2% of votes at 0.5–1% loss** with negligible p50 gain over reliable streams (~0.1–0.2 ms) -> **do not use datagrams for votes**.

### 4.3 7-Peer Lane-Block Fanout Throughput & CPU Efficiency
512 KiB blocks (representative of ~100k tx/s lane blocks: e.g. 500–2,000 txs × ~250–500 B at ~50–100 ms block cadence) fanned out concurrently to 7 peers (8-validator committee). CPU is measured via `getrusage(RUSAGE_SELF)` across both sender and all 7 receivers in-process, normalized to **CPU-ms per GiB transferred**.

| Profile & Volume | Transport | Throughput (MB/s) | User CPU (ms/GiB) | Sys CPU (ms/GiB) | Total CPU (ms/GiB) | vs. Seth |
| --- | --- | --- | --- | --- | --- | --- |
| **Loopback** (MTU 65536, 350 MiB) | `Seth` | 279 | 7,992 | 6,176 | 14,195 | 1.0x |
| | **`TcpTlsSingle`** | **2,927** | **877** | **551** | **1,428** | **10.5x BW / 9.9x less CPU** |
| | `QuicCubic` | 1,151 | 2,767 | 719 | 3,520 | 4.1x BW / 4.0x less CPU |
| | `QuicBbr` | 803 | 3,750 | 1,228 | 4,936 | 2.9x BW / 2.9x less CPU |
| **20 ms RTT, 0.1% loss** (MTU 1500, 70 MiB) | `Seth` | 36.2 | 9,802 | 7,498 | 17,549 | 1.0x |
| | **`TcpTlsSingle` (CUBIC)** | **237.9** | **1,321** | **946** | **2,393** | **6.6x BW / 7.3x less CPU** |
| | `QuicCubic` | 68.0 | 5,894 | 3,098 | 8,992 | 1.9x BW / 2.0x less CPU |
| | `QuicBbr` | 140.3 | 5,127 | 2,731 | 7,631 | 3.9x BW / 2.3x less CPU |
| **50 ms RTT, 0.5% loss** (MTU 1500, 35 MiB) | `Seth` | 4.3 | 12,185 | 5,632 | 17,871 | 1.0x |
| | `TcpTlsSingle` (CUBIC) | 3.8 | 2,349 | 1,214 | 3,563 | 0.9x BW / 5.0x less CPU |
| | **`TcpTlsSingle` (BBR)** | **58.6** | **1,843** | **913** | **2,586** | **13.6x BW / 6.9x less CPU** |
| | `QuicCubic` | 8.4 | 5,582 | 3,496 | 8,916 | 2.0x BW / 2.0x less CPU |
| | `QuicBbr` | 46.8 | 4,594 | 2,880 | 7,143 | 10.9x BW / 2.5x less CPU |
| **50 ms RTT, 1.0% loss** (MTU 1500, 35 MiB) | `Seth` | 2.8 | 9,578 | 4,293 | 13,856 | 1.0x |
| | `TcpTlsSingle` (CUBIC) | 3.4 | 2,342 | 1,513 | 3,855 | 1.2x BW / 3.6x less CPU |
| | **`TcpTlsSingle` (BBR)** | **53.7** | **1,386** | **979** | **2,241** | **19.2x BW / 6.2x less CPU** |
| | `QuicCubic` | 4.7 | 10,002 | 5,319 | 15,320 | 1.7x BW / 0.9x CPU |
| | `QuicBbr` | 44.9 | 6,326 | 3,199 | 9,751 | 16.0x BW / 1.4x less CPU |

### 4.4 Syscall Breakdown (`strace -f -c`, 105 MiB, 7 Peers, Loopback)

| Transport | Total Syscalls | Dominant I/O Syscalls | Reduction vs. Seth |
| --- | --- | --- | --- |
| `Seth` | **218,689** | `107,989 sendto`, `108,818 recvfrom` | 1.0x |
| **`TcpTlsSingle`** | **9,453** | `1,954 writev`, `6,797 recvfrom` | **23.1x fewer** |
| `QuicCubic` | 14,977 | `9,813 sendmsg` (GSO), `2,689 recvmmsg` (GRO) | 14.6x fewer |
| `QuicBbr` | 32,642 | `13,583 sendmsg`, `8,146 recvmmsg` (tighter pacing) | 6.7x fewer |

---

## 5. Proposed Architecture

### 5.1 Primary Design: Dual-Plane TCP + TLS 1.3 + BBR

1. **TLS 1.3 Identity Binding (replaces `SecretConnection` + `handshake.rs` auth):**
   - Each node derives a deterministic self-signed X.509 certificate (or RFC 7250 Raw Public Key) directly from its existing Ed25519 node identity key.
   - Custom `rustls::client::danger::ServerCertVerifier` and `ServerCertVerifier`/`ClientCertVerifier` extract the 32-byte Ed25519 SPKI key and pin/authenticate peers directly during the TLS 1.3 handshake (mTLS). No CA, no DNS checks, no extra Ed25519 challenge RTT.
   - **TLS 1.3 only**, `max_early_data_size = 0` / `enable_early_data = false` (**0-RTT disabled**).
   - **Validator binding:** Exchange the existing `SEI_GIGA_VALIDATOR_HANDSHAKE_V1` signed claim + protocol capabilities as the first frame on the Control plane (or embed the validator signature as a custom X.509 extension in the self-signed cert to eliminate even that 1-RTT exchange).
   - **ALPN:** `seth-ctrl/1` for the Control plane, `seth-bulk/1` for the Bulk plane, `seth-sync/1` for follower catch-up.

2. **Traffic Plane Separation (eliminates HoL with 2–3 sockets/peer):**
   - **Control Connection (`seth-ctrl/1`):** `Ping`, `LaneVotes`, `AppVotes`, `CommitQCs`, `FullCommitQCs`, `Consensus`. Sets `TCP_NODELAY = true`, `IP_TOS = CS4/EF` (optional DSCP), small bounded `BufWriter` (16 KiB, flushed immediately per message), strict per-message size caps (10 KiB–1.2 MiB).
   - **Bulk Connection (`seth-bulk/1`):** `LaneProposals` (up to 2 MiB). Uses 64–256 KiB `BufReader`/`BufWriter` (coalescing writes into full 16 KiB TLS records -> ~23x fewer syscalls) and `setsockopt(IPPROTO_TCP, TCP_CONGESTION, "bbr")` (graceful fallback to CUBIC if `tcp_bbr` is unavailable).
   - **Catch-Up Plane (`seth-sync/1`, separate listener/port or ALPN):** `GetBlock` / served-roads catch-up for followers and lagging validators. Separate connection pool, separate Tokio task/semaphore budget, and lower bandwidth/concurrency quota so a flood of syncing followers can never contend with validator consensus or lane dissemination.

3. **Simple Length-Prefixed Framing on Each Plane:**
   - Replace `seth-p2p/src/mux.rs` on Control and Bulk planes with `[msg_type: u8][stream_or_req_id: u32][len: u32][payload]` + per-class semaphore/credit caps.
   - Because Control and Bulk are physically separate TCP sockets, a dropped lane-block packet can **never** block a vote.

4. **Congestion Control & Socket Tuning:**
   - **WAN / cross-AZ validators:** `TCP_CONGESTION = "bbr"` + host `net.core.default_qdisc = fq` (13–19x throughput gain under 0.5–1% loss vs. CUBIC).
   - **Single-DC / zero-loss LAN:** Both CUBIC and BBR saturate 10–25 Gbps; BBR avoids bufferbloat-induced latency spikes.
   - Socket buffers: `SO_SNDBUF`/`SO_RCVBUF` auto-tuned by Linux (`net.ipv4.tcp_rmem` / `tcp_wmem` max >= 16 MiB for high-BDP WAN links).

### 5.2 Runner-Up Design: QUIC (`quinn` + `rustls` + BBR)

If Seth later requires **per-lane stream isolation** (e.g., 8 concurrent validator lanes + 16 follower catch-up streams on a single socket without intra-bulk HoL) or **1-RTT reconnects** over lossy public networks:

- **Stack:** `quinn 0.11` + `rustls 0.23` (`aws-lc-rs`), TLS 1.3 only, same Ed25519 self-signed cert pinning, ALPN `seth-quic/1`.
- **Stream Layout & Priorities (using `SendStream::set_priority`):**
  - Priority `100` (highest): Unidirectional/bidirectional reliable streams for `LaneVotes`, `AppVotes`, `CommitQCs`, `Consensus`, `Ping`.
  - Priority `50`: One dedicated unidirectional stream per validator lane for `LaneProposals` (isolates each lane's loss recovery).
  - Priority `10` (lowest): Catch-up `GetBlock` streams (or separate QUIC endpoint/port for followers).
- **Datagrams vs. Streams for Votes:** **Use reliable streams, not RFC 9221 datagrams.** PoC shows datagrams drop 1–2% of votes at 0.5–1% loss while saving < 0.2 ms p50; reliable QUIC streams already avoid cross-stream HoL and auto-retransmit lost votes in 1 RTT without app-level retransmission logic.
- **0-RTT:** **Disable** (`max_early_data_size = 0`). Consensus votes, proposals, and state-changing RPCs are replay-sensitive.
- **Connection Migration:** **Disable for validators** (`allow_migration(false)`). Validators have static IPs/endpoints; disabling migration eliminates IP-spoofing/path-validation amplification and preserves IP-based rate limiting and firewall rules.
- **Congestion Control:** **BBR** (`quinn::congestion::BbrConfig`) for WAN validators (10–16x throughput over CUBIC under 0.5–1% loss). Note: on clean loopback/LAN, CUBIC used ~30% less CPU than BBR due to coarser pacing.
- **Kernel & UDP Tuning:** Enable Linux UDP GSO/GRO (automatic in `quinn-udp` on kernel >= 5.0; verified in `strace` via `sendmsg`/`recvmmsg` batching) and raise `net.core.rmem_max` / `wmem_max` to >= 8–16 MiB (default 212 KiB causes silent UDP drops under bursty 7-peer fanout).
- **Amplification Defense:** Enforce QUIC's 3x unvalidated-address amplification limit and enable `Retry` token validation (`ServerConfig::retry`) under handshake pressure.

---

## 6. Security Review

| Surface | Assessment & Required Mitigations |
| --- | --- |
| **Authentication & Validator Identity Binding** | Pin the 32-byte Ed25519 public key inside `rustls` mTLS cert verification (both directions). Bind validator status via the existing `SEI_GIGA_VALIDATOR_HANDSHAKE_V1` signature over `(node_pubkey, chain_id, validator_pubkey)` — verify against the active validator set before promoting a peer to committee quotas. Keep ZIP-215 canonical Ed25519 verification (`seth-p2p/src/ed25519.rs`) for consensus signatures. |
| **Replay & 0-RTT** | **Disable TLS 1.3 0-RTT completely** (`max_early_data_size = 0`, `enable_early_data = false`). Every connection uses fresh ephemeral X25519 keys in TLS 1.3 (forward secrecy), preventing cross-connection replay. Within a connection, TLS 1.3 / QUIC AEAD sequence numbers prevent packet replay. |
| **DoS Surfaces** | **TCP+TLS:** Kernel SYN cookies handle SYN floods; cap concurrent handshakes per IP (keep existing 8/host limit) and total outsider connections (64, or separate listener for validators vs. followers); enforce strict handshake timeout (`DIAL_TIMEOUT`) so slowloris TLS clients cannot pin tasks. **QUIC:** Enable stateless Retry tokens on overload to prevent spoofed-IP handshake CPU exhaustion and enforce 3x amplification limit; disable connection migration on validator endpoints. **Application layer:** Keep bad-signature rate-limiting disconnect and per-kind message caps before deserializing protobufs. |
| **Memory Bounds** | Never allocate from untrusted length prefixes before validating against per-kind caps (`10 KiB` votes, `2 MiB` blocks). **TCP+TLS:** Bound per-connection read/write buffers (16 KiB Control, 128 KiB Bulk) and per-peer in-flight message semaphores. **QUIC:** Set strict `max_concurrent_bidi_streams`, `max_concurrent_uni_streams`, `stream_receive_window` (e.g., 4 MiB), `receive_window` (e.g., 16 MiB), and global `max_incoming` connection caps. |
| **Crypto Agility & Post-Quantum Readiness (Observation Only)** | `SecretConnection` hardcodes X25519 + ChaCha20-Poly1305 with no cipher negotiation. Moving to `rustls` + `aws-lc-rs` gives standards-based TLS 1.3 cipher agility (AES-256-GCM with AES-NI / ARMv8 Crypto acceleration, ChaCha20 fallback) and **immediate post-quantum hybrid key exchange readiness (`X25519MLKEM768`)** already shipped in `rustls`/`aws-lc-rs` — toggleable via config when needed, with zero custom cryptography. (PQ is not implemented in the PoC.) |

---

## 7. Expected Efficiency Gains, Risks & Limitations

### Expected Efficiency Gains at 100k+ tx/s
- **Validator P2P CPU:** **~6–10x reduction** in P2P encryption + syscall CPU per GiB (from ~14–18 CPU-s/GiB down to ~1.4–2.5 CPU-s/GiB). At 100k tx/s (~50 MB/s raw lane data × 7 peers = ~350 MB/s aggregate egress), current Seth burns **~4.8 full CPU cores** on P2P transport alone (inferred from measured 14.2 CPU-s/GiB); Dual-Plane TCP + TLS 1.3 drops that to **~0.5 CPU cores** (~1.2–1.7 cores for QUIC).
- **Consensus Tail Latency:** **20–50x lower vote p99** under WAN packet loss (25 ms vs. 1,270 ms at 50 ms RTT / 0.5% loss), directly preventing false view-change/stall timeouts.
- **WAN Fanout Headroom:** **13–19x higher sustained fanout throughput** under 0.5–1.0% packet loss when BBR is enabled.

### Risks & Limitations
- **Wire Compatibility:** Breaking change vs. `sei-chain`'s `SecretConnection` + Go `mux` (explicitly permitted for this research). Production rollout would require either a dual-stack migration window or porting the same Dual-Plane TCP+TLS 1.3 protocol to `sei-chain` (trivial in Go's `crypto/tls` stdlib!).
- **TCP BBR Host Dependency:** `setsockopt(TCP_CONGESTION, "bbr")` requires the `tcp_bbr` kernel module on validator hosts (standard on all modern AWS/Linux kernels >= 4.9) and works best with `fq` qdisc. Without BBR, TCP CUBIC collapses under >= 0.5% WAN loss (4 MB/s), whereas QUIC BBR works in userspace with zero host tuning.
- **Intra-Bulk HoL in Dual-Plane TCP:** While votes are 100% isolated from bulk traffic, a packet drop on the Bulk socket still briefly stalls subsequent lane blocks on that same peer link (acceptable for 4–8 validators where each lane's proposer fans out directly; if multi-lane relaying over one link becomes common, add per-lane sockets or switch to QUIC).
- **PoC Scope:** Benchmarks ran on a single 8-vCPU VM using `lo` + `netem` (both sender and 7 receivers sharing the same CPU pool). Multi-host AWS cross-AZ/cross-region runs should be executed before finalizing buffer sizes and BBR vs. CUBIC defaults for production.
