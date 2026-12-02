#!/usr/bin/env bash
set -euo pipefail

BIN="$(cd "$(dirname "$0")" && pwd)/target/release/p2p-bench"
NS="seth_pqc_bench_ns"

cleanup() {
    sudo ip netns del "$NS" 2>/dev/null || true
}
trap cleanup EXIT

run_in_netns() {
    local delay="$1"
    shift
    sudo ip netns del "$NS" 2>/dev/null || true
    sudo ip netns add "$NS"
    sudo ip netns exec "$NS" ip link set lo up
    sudo ip netns exec "$NS" ip link set lo mtu 1500
    if [[ "$delay" != "0ms" ]]; then
        sudo ip netns exec "$NS" tc qdisc add dev lo root netem delay "$delay" limit 20000
    fi
    sudo ip netns exec "$NS" "$@"
}

PROFILES="classical hybrid-kx pq-kx cnsa2-rpk cnsa2-x509"

echo "=== 1. PQC HANDSHAKE: 0ms RTT (MTU 1500, 3 repeats x 30 iters) ==="
for tr in tcp-tls-single quic-bbr; do
    for p in $PROFILES; do
        run_in_netns 0ms "$BIN" --transport "$tr" --bench pqc-handshake --pqc-profile "$p" --handshake-iters 30 --repeats 3
    done
done

echo ""
echo "=== 2. PQC HANDSHAKE: 50ms RTT (25ms each way, MTU 1500, 3 repeats x 10 iters) ==="
for tr in tcp-tls-single quic-bbr; do
    for p in $PROFILES; do
        run_in_netns 25ms "$BIN" --transport "$tr" --bench pqc-handshake --pqc-profile "$p" --handshake-iters 10 --repeats 3
    done
done

echo ""
echo "=== 3. PQC HANDSHAKE: 100ms RTT (50ms each way, MTU 1500, 3 repeats x 10 iters) ==="
for tr in tcp-tls-single quic-bbr; do
    for p in $PROFILES; do
        run_in_netns 50ms "$BIN" --transport "$tr" --bench pqc-handshake --pqc-profile "$p" --handshake-iters 10 --repeats 3
    done
done

echo ""
echo "=== 4. PQC RECONNECT STORM: 100 CONCURRENT PEERS (0ms RTT, 3 repeats) ==="
for tr in tcp-tls-single quic-bbr; do
    for p in $PROFILES; do
        run_in_netns 0ms "$BIN" --transport "$tr" --bench pqc-storm --pqc-profile "$p" --peers 100 --repeats 3
    done
done

echo ""
echo "=== 5. PQC RECONNECT STORM: 100 CONCURRENT PEERS (50ms RTT, 3 repeats) ==="
for tr in tcp-tls-single quic-bbr; do
    for p in $PROFILES; do
        run_in_netns 25ms "$BIN" --transport "$tr" --bench pqc-storm --pqc-profile "$p" --peers 100 --repeats 3
    done
done

echo ""
echo "=== 6. PQC STEADY-STATE FANOUT (7 peers, 512KiB x 50 = 175 MiB, loopback, 3 repeats) ==="
for p in classical hybrid-kx cnsa2-rpk cnsa2-x509; do
    "$BIN" --transport tcp-tls-single --bench pqc-fanout --pqc-profile "$p" --peers 7 --block-size 524288 --blocks 50 --repeats 3
done
