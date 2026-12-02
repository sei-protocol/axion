#!/usr/bin/env bash
set -euo pipefail

BIN="$(cd "$(dirname "$0")" && pwd)/target/release/p2p-bench"
NS="seth_p2p_bench_ns"

cleanup() {
    sudo ip netns del "$NS" 2>/dev/null || true
}
trap cleanup EXIT

run_in_netns() {
    local delay="$1"   # one-way delay (RTT = 2 * delay)
    local loss="$2"    # one-way loss % (round-trip ~ 2 * loss)
    local rmem="${3:-8388608}"
    shift 3

    sudo ip netns del "$NS" 2>/dev/null || true
    sudo ip netns add "$NS"
    sudo ip netns exec "$NS" ip link set lo up
    sudo ip netns exec "$NS" ip link set lo mtu 1500
    sudo ip netns exec "$NS" sysctl -qw net.core.rmem_max="$rmem" net.core.wmem_max="$rmem" 2>/dev/null || true
    if [[ "$delay" != "0ms" || "$loss" != "0%" ]]; then
        sudo ip netns exec "$NS" tc qdisc add dev lo root netem delay "$delay" loss "$loss" limit 20000
    fi
    sudo ip netns exec "$NS" "$@"
}

echo "=== ENVIRONMENT ==="
uname -a
lscpu | grep -E "Model name|CPU\(s\):"
rustc --version
sysctl net.core.rmem_max net.core.wmem_max

echo ""
echo "=== 1. HANDSHAKE LATENCY: CLEAN LOOPBACK (MTU 1500, 3 repeats x 20 iters) ==="
for t in seth tcp-tls-single tcp-tls-dual quic-bbr; do
    run_in_netns 0ms 0% 8388608 "$BIN" --transport "$t" --bench handshake --handshake-iters 20 --repeats 3
done

echo ""
echo "=== 2. HANDSHAKE LATENCY: 50ms RTT (25ms each way), 0% loss (3 repeats x 10 iters) ==="
for t in seth tcp-tls-single tcp-tls-dual quic-bbr; do
    run_in_netns 25ms 0% 8388608 "$BIN" --transport "$t" --bench handshake --handshake-iters 10 --repeats 3
done

echo ""
echo "=== 3. HEAD-OF-LINE VOTE LATENCY UNDER BULK 512KiB LANE BLOCKS ==="
for profile in "0ms:0%:loopback" "10ms:0.1%:20ms_0.1pct" "25ms:0.5%:50ms_0.5pct" "50ms:1.0%:100ms_1.0pct"; do
    IFS=: read -r delay loss label <<< "$profile"
    echo "--- Profile: $label (one-way delay=$delay, one-way loss=$loss) ---"
    for t in seth tcp-tls-single tcp-tls-dual quic-cubic quic-bbr quic-datagram; do
        timeout 90 bash -c "$(declare -f run_in_netns); NS='$NS'; run_in_netns '$delay' '$loss' 8388608 '$BIN' --transport '$t' --bench hol --block-size 524288 --votes 100 --vote-interval-ms 10 --repeats 3" || echo "TIMEOUT transport=$t profile=$label"
    done
done

echo ""
echo "=== 4. 7-PEER FANOUT THROUGHPUT & CPU/GB (512KiB blocks) ==="
echo "--- Clean loopback (MTU 65536, 100 blocks x 7 peers = 350 MiB) ---"
for t in seth tcp-tls-single quic-cubic quic-bbr; do
    "$BIN" --transport "$t" --bench fanout --peers 7 --block-size 524288 --blocks 100 --repeats 3
done

echo "--- 20ms RTT, 0.1% loss (MTU 1500, 20 blocks x 7 peers = 70 MiB) ---"
for t in seth tcp-tls-single quic-cubic quic-bbr; do
    timeout 90 bash -c "$(declare -f run_in_netns); NS='$NS'; run_in_netns 10ms 0.1% 8388608 '$BIN' --transport '$t' --bench fanout --peers 7 --block-size 524288 --blocks 20 --repeats 3" || echo "TIMEOUT transport=$t"
done

echo "--- 50ms RTT, 0.5% loss (MTU 1500, 10 blocks x 7 peers = 35 MiB) ---"
for t in seth tcp-tls-single quic-cubic quic-bbr; do
    timeout 90 bash -c "$(declare -f run_in_netns); NS='$NS'; run_in_netns 25ms 0.5% 8388608 '$BIN' --transport '$t' --bench fanout --peers 7 --block-size 524288 --blocks 10 --repeats 3" || echo "TIMEOUT transport=$t"
done

echo "--- 50ms RTT, 1.0% loss (MTU 1500, 10 blocks x 7 peers = 35 MiB) ---"
for t in seth tcp-tls-single quic-cubic quic-bbr; do
    timeout 90 bash -c "$(declare -f run_in_netns); NS='$NS'; run_in_netns 25ms 1.0% 8388608 '$BIN' --transport '$t' --bench fanout --peers 7 --block-size 524288 --blocks 10 --repeats 3" || echo "TIMEOUT transport=$t"
done

echo ""
echo "=== 5. SYSCALL COUNTS (7 peers, 512KiB x 30 blocks = 105 MiB on loopback) ==="
for t in seth tcp-tls-single quic-cubic quic-bbr; do
    echo "--- strace -f -c transport=$t ---"
    strace -f -c "$BIN" --transport "$t" --bench fanout --peers 7 --block-size 524288 --blocks 30 --repeats 1 2>&1 | tail -n 20
done
