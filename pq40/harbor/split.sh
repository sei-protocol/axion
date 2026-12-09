#!/usr/bin/env bash
# Runs on the load pod: one network per cell. Publishes the network at
# /data/ctl for the node pods, waits for it to start, drives the load and
# stops the network.
#
#   split.sh NAME N AUTH CONSENSUS WORKLOAD RATES [KEY=VALUE ...] [-- pqload flags]
#
# Like cell.sh, but SPLIT loaders (default 2) each send RATES/SPLIT from
# their own accounts at once, to tell a loader limit from a network one.
# Results go to /data/results/NAME-<k>.json.
#
# KEY=VALUE pairs are the nodes' environment (SETH_TRANSPORT=tls, ...).
# Results go to /data/results/NAME.json; a cell with a result is skipped.
set -euo pipefail
name=$1 n=$2 auth=$3 consensus=$4 workload=$5 rates=$6
[ "$n" -le 40 ] || { echo "at most 40 validators, not $n" >&2; exit 1; }
shift 6
envs=() extra=()
while [ $# -gt 0 ]; do
    if [ "$1" = -- ]; then shift; extra=("$@"); break; fi
    envs+=("$1"); shift
done
step_secs=${STEP_SECS:-120} accounts=${ACCOUNTS:-2000} split=${SPLIT:-2}
# BIN holds the binaries; NET_FLAGS are more flags for `seth-pqload net`.
bin=${BIN:-/data/bin}
P=$(hostname); P=${P%-load-0}
read -r -a net_flags <<<"${NET_FLAGS:-}"
ctl=/data/ctl out=/data/results/$name.json
mkdir -p "$ctl/bin" /data/results /data/presigned
[ -f "${out%.json}-0.json" ] && { echo "$name: already measured"; exit 0; }
# Every cell has the same keys, so nodes still on the last cell would join
# this one and halt it on their AppHash: stop them first and on any exit.
# Nodes keep their logs under /data/logs/<cell id>.log until told otherwise.
stop() { echo "ID=stop" >"$ctl/cell.tmp"; mv "$ctl/cell.tmp" "$ctl/cell.env"; sleep 5; }
stop; trap stop EXIT
pgrep -f "http.server 8000" >/dev/null || (cd "$ctl" && nohup python3 -m http.server 8000 >/data/http.log 2>&1 &)
steps=$(awk -F, '{print NF}' <<<"$rates")
cp $bin/seth-follow "$ctl/bin/seth-follow"
rm -rf "$ctl/net"
$bin/seth-pqload net --dir "$ctl/net" --validators "$n" --accounts $((1 + split * steps * accounts)) \
    --auth "$auth" --consensus "$consensus" --base-port 26000 \
    --hosts "$P-v-{i}.$P" --follower-host "$P-f-0.$P" "${net_flags[@]}"
{ echo "ID=$name-$(date +%s)"; printf '%s\n' "${envs[@]}"; } >"$ctl/cell.tmp"
mv "$ctl/cell.tmp" "$ctl/cell.env"
# The nodes poll cell.env every second; let the last cell's nodes stop.
sleep 5
rpc() { curl -s -m 2 -H 'content-type: application/json' "http://$1:26001" \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p'; }
# A node refuses SIP-5 transactions until it has executed a road, and one
# refused transaction strands every later nonce of its sender, so the load
# waits for every node's RPC to serve executed roads.
up=0
for _ in $(seq 180); do
    up=1
    for host in "$P-f-0.$P" $(seq -f "$P-v-%g.$P" 0 $((n - 1))); do
        head=$(rpc "$host" || true)
        [ $((${head:-0x0})) -ge 10 ] || { up=0; break; }
    done
    [ $up = 1 ] && break
    sleep 1
done
if [ $up = 0 ]; then echo "$name: the network did not start" >&2; exit 1; fi
status=0 pids=()
part=$(tr , '\n' <<<"$rates" | awk -v k="$split" '{printf "%s%d", (NR > 1 ? "," : ""), $1 / k}')
for k in $(seq 0 $((split - 1))); do
    mkdir -p "/data/presigned/$k"
    $bin/seth-pqload run --dir "$ctl/net" --workload "$workload" --auth "$auth" --rates "$part" \
        --step-secs "$step_secs" --first-account $((1 + k * steps * accounts)) --accounts "$accounts" \
        --presigned "/data/presigned/$k" --out "${out%.json}-$k.json" "${extra[@]}" \
        2>"/data/results/$name-$k.log" &
    pids+=($!)
done
for pid in "${pids[@]}"; do wait "$pid" || status=$?; done
tail -n 3 /data/results/$name-*.log
exit $status
