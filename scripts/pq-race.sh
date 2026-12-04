#!/usr/bin/env bash
# Races this branch's post-quantum accounts against classical Seth on local
# networks and writes pq-race.json at the repository root.
#
# For each network size it starts that many validators and one follower,
# sends each workload open-loop at stepped rates, and records what the
# network included. It does so twice: for BASELINE_REF built from a
# worktree with classical secp256k1 accounts, and for this tree with SIP-5
# accounts.
#
# Environment:
#   SIZES        validators per network             (default "6 25")
#   WORKLOADS    workloads to send                  (default "noop erc20 clob")
#   VARIANTS     baseline, pq, or both              (default "baseline pq")
#   RATES        offered tx/s of each step          (default "1000 2000 4000 8000 16000")
#   RATES_<n>    the same for networks of <n> validators (default RATES;
#                RATES_25 defaults to "50 100 200 400 800")
#   STEP_SECS    seconds per step                   (default 30)
#   ACCOUNTS     sending accounts per step          (default 2000)
#   PQ_AUTH      account profile: mldsa44, slh128s  (default mldsa44)
#   PQ_CONSENSUS committee signatures: mldsa87, mldsa65, classical (default mldsa87)
#   BASELINE_REF the classical baseline             (default origin/main)
#   PQ_RACE_DIR  where networks and logs go         (default target/pq-race)
#
# Counting the bytes validators exchange needs passwordless sudo for
# iptables; without it those two fields are null.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${PQ_RACE_DIR:-$root/target/pq-race}
sizes=${SIZES:-6 25}
workloads=${WORKLOADS:-noop erc20 clob}
variants=${VARIANTS:-baseline pq}
RATES=${RATES:-1000 2000 4000 8000 16000}
# Twenty-five validators and a follower share this machine's cores, which
# they saturate at a fraction of what six do.
RATES_25=${RATES_25:-50 100 200 400 800}
step_secs=${STEP_SECS:-30}
accounts=${ACCOUNTS:-2000}
pq_auth=${PQ_AUTH:-mldsa44}
pq_consensus=${PQ_CONSENSUS:-mldsa87}
baseline_ref=${BASELINE_REF:-origin/main}
chain=PQRACE

mkdir -p "$work/results"
cd "$root"
cargo build --release --locked -p seth-follow -p seth-pqload
load=$root/target/release/seth-pqload

stop() {
    [ -f "$work/pids" ] && awk '{print $2}' "$work/pids" | xargs -r kill 2>/dev/null || true
    rm -f "$work/pids"
    sudo -n iptables -D OUTPUT -o lo -p tcp -j $chain 2>/dev/null || true
    sudo -n iptables -F $chain 2>/dev/null || true
    sudo -n iptables -X $chain 2>/dev/null || true
}
trap stop EXIT

# start NODE_BINARY NET_DIR: runs every node of the network in NET_DIR.
start() {
    local node=$1 net=$2 name p2p rpc metrics
    stop
    sudo -n iptables -N $chain 2>/dev/null && sudo -n iptables -A OUTPUT -o lo -p tcp -j $chain || true
    while IFS=$'\t' read -r name p2p rpc metrics; do
        local args=("$net/autobahn.json" --genesis "$net/genesis.json" --data "$net/$name/data"
            --rpc "127.0.0.1:$rpc" --metrics "127.0.0.1:$metrics")
        if [ "$name" != follower ]; then
            args+=(--validator-key "$net/$name/priv_validator_key.json" --node-key "$net/$name/node_key.json"
                --validator-listen "127.0.0.1:$p2p" --validator-addr "127.0.0.1:$p2p"
                --evm-rpc "http://127.0.0.1:$rpc" --mempool-txs 200000)
            sudo -n iptables -A $chain -p tcp --dport "$p2p" 2>/dev/null || true
            sudo -n iptables -A $chain -p tcp --sport "$p2p" 2>/dev/null || true
        fi
        "$node" "${args[@]}" >"$net/$name/log" 2>&1 &
        echo "$name $!" >>"$work/pids"
    done <"$net/nodes.tsv"
    # The network is up once the follower's head moves.
    local rpc_port head=0x0
    rpc_port=$(awk -F'\t' '$1=="follower"{print $3}' "$net/nodes.tsv")
    for _ in $(seq 120); do
        head=$(curl -s -m 2 -H 'content-type: application/json' "http://127.0.0.1:$rpc_port" \
            -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' |
            sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p') || true
        [ $((${head:-0x0})) -ge 3 ] && return 0
        sleep 1
    done
    echo "the network in $net did not start; see its logs" >&2
    return 1
}

read -r -a names <<<"$workloads"
for variant in $variants; do
    if [ "$variant" = baseline ]; then
        auth=classical consensus=classical
        [ -d "$work/baseline" ] || git worktree add --detach "$work/baseline" "$baseline_ref"
        (cd "$work/baseline" && CARGO_TARGET_DIR=$work/baseline-target cargo build --release --locked -p seth-follow)
        node=$work/baseline-target/release/seth-follow
    else
        auth=$pq_auth consensus=$pq_consensus
        node=$root/target/release/seth-follow
    fi
    for n in $sizes; do
        size_rates=RATES_$n
        read -r -a rates <<<"${!size_rates:-$RATES}"
        total=$((1 + ${#rates[@]} * accounts))
        net=$work/$variant-$n
        for i in "${!names[@]}"; do
            out=$work/results/$variant-$n-${names[$i]}.json
            # A result already there is kept: remove it, or PQ_RACE_DIR, to
            # measure again.
            [ -f "$out" ] && continue
            # Each workload has a network of its own, whose chain data goes
            # once it is measured: a run writes tens of gigabytes.
            rm -rf "$net"
            "$load" net --dir "$net" --validators "$n" --accounts "$total" --auth "$auth" --consensus "$consensus"
            start "$node" "$net"
            "$load" run --dir "$net" --workload "${names[$i]}" --auth "$auth" \
                --rates "$(IFS=,; echo "${rates[*]}")" --step-secs "$step_secs" \
                --first-account 1 --accounts "$accounts" \
                --pids "$work/pids" --out "$out"
            stop
            rm -rf "$net"/*/data
        done
    done
done

python3 - "$work" "$root/pq-race.json" <<'PY'
import glob, json, os, sys
work, out = sys.argv[1:]
race = {}
for path in sorted(glob.glob(f"{work}/results/*.json")):
    variant, n, _ = os.path.basename(path).split("-")
    run = json.load(open(path))
    race.setdefault(variant, {}).setdefault(f"n{n}", {})[run["workload"]] = run
json.dump(race, open(out, "w"), indent=2)
print(f"wrote {out}")
PY
