#!/usr/bin/env bash
# Races this branch's post-quantum Seth against classical Seth on local
# networks and writes pq-race.json at the repository root.
#
# For each network size it starts that many validators and one follower,
# sends each workload open-loop at stepped rates, and records what the
# network included. It does so for three variants:
#   classical  BASELINE_REF built from a worktree: secp256k1 accounts and an
#              ed25519 committee
#   sip5       this tree: SIP-5 ML-DSA-44 accounts and a post-quantum
#              committee
#   sip5-slh   this tree: SIP-5 SLH-DSA-SHA2-128s accounts and the same
#              committee
#   sip5-fn    this tree: SIP-5 FN-DSA-512 accounts and the same committee
#   sip5-87, sip5-slh192f
#              this tree: ML-DSA-87 and SLH-DSA-SHA2-192f accounts
#   sip5-batch, sip5-slh-batch, sip5-87-batch, sip5-slh192f-batch
#              those whose makers sign what they send in each BATCH_MS
#              under one signature
#   sip5-87-relay, sip5-slh192f-relay
#              those whose accounts all let one relayer sign what each lane's
#              send in each RELAY_MS under its one signature
#
# Environment:
#   SIZES         validators per network            (default "6 25")
#   WORKLOADS     workloads to send                 (default "noop erc20 clob")
#   VARIANTS      which of the three variants       (default all)
#   RATES         offered tx/s of each step         (default "1000 2000 4000 8000 16000")
#   RATES_<n>     the same for networks of <n> validators (default RATES;
#                 RATES_25 defaults to "50 100 200 400 800")
#   SLH_RATES     offered tx/s of sip5-slh          (default "50 100 200 400 800")
#   SLH_RATES_<n> the same for <n> validators       (default SLH_RATES;
#                 SLH_RATES_25 defaults to "25 50 100 200 400")
#   STEP_SECS     seconds per step                  (default 30)
#   ACCOUNTS      sending accounts per step         (default 2000)
#   MAKER_SHARE   percentage of each step sent by makers (default 0)
#   MAKER_RATE    tx/s each maker sends             (default 200)
#   BATCH_MS      how long a maker gathers a batch  (default 100)
#   RELAY_MS      how long the relayer gathers a batch (default 100)
#   PQ_CONSENSUS  committee signatures of the SIP-5 variants: mldsa87,
#                 mldsa65, classical                (default mldsa87)
#   BASELINE_REF  the classical baseline            (default origin/main)
#   PQ_RACE_DIR   where networks and logs go        (default target/pq-race)
#   PQ_RACE_OUT   where the combined results go     (default pq-race.json)
#
# An SLH-DSA-SHA2-128s signature takes a core half a second, so the first
# sip5-slh run signs for some two and a half hours on eight cores. The signed
# transactions are kept in PQ_RACE_DIR/presigned and a later run, of any
# network size, sends them again.
#
# Counting the bytes validators exchange needs passwordless sudo for
# iptables; without it those two fields are null.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${PQ_RACE_DIR:-$root/target/pq-race}
sizes=${SIZES:-6 25}
workloads=${WORKLOADS:-noop erc20 clob}
variants=${VARIANTS:-classical sip5 sip5-slh}
RATES=${RATES:-1000 2000 4000 8000 16000}
# Twenty-five validators and a follower share this machine's cores, which
# they saturate at a fraction of what six do.
RATES_25=${RATES_25:-50 100 200 400 800}
# What signing ahead of each step allows.
SLH_RATES=${SLH_RATES:-50 100 200 400 800}
SLH_RATES_25=${SLH_RATES_25:-25 50 100 200 400}
step_secs=${STEP_SECS:-30}
accounts=${ACCOUNTS:-2000}
pq_consensus=${PQ_CONSENSUS:-mldsa87}
maker_share=${MAKER_SHARE:-0}
maker_rate=${MAKER_RATE:-200}
batch_ms=${BATCH_MS:-100}
relay_ms=${RELAY_MS:-100}
baseline_ref=${BASELINE_REF:-origin/main}
chain=PQRACE

mkdir -p "$work/results"
cd "$root"
cargo build --release --locked -p seth-follow -p seth-pqload
load=$root/target/release/seth-pqload

stop() {
    local pid
    for pid in $([ -f "$work/pids" ] && awk '{print $2}' "$work/pids"); do
        kill "$pid" 2>/dev/null || true
    done
    # A node writes until it has exited.
    for pid in $([ -f "$work/pids" ] && awk '{print $2}' "$work/pids"); do
        while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
    done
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
        env SETH_WIRE_STATS="$net/$name/wire" "$node" "${args[@]}" >"$net/$name/log" 2>&1 &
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
    batch=() relayed=()
    if [ "$variant" = classical ]; then
        auth=classical consensus=classical prefix=RATES
        [ -d "$work/baseline" ] || git worktree add --detach "$work/baseline" "$baseline_ref"
        (cd "$work/baseline" && CARGO_TARGET_DIR=$work/baseline-target cargo build --release --locked -p seth-follow)
        node=$work/baseline-target/release/seth-follow
    else
        case $variant in
        sip5) auth=mldsa44 prefix=RATES ;;
        sip5-slh) auth=slh128s prefix=SLH_RATES ;;
        sip5-batch) auth=mldsa44 prefix=RATES batch=(--batch-ms "$batch_ms") ;;
        sip5-slh-batch) auth=slh128s prefix=SLH_RATES batch=(--batch-ms "$batch_ms") ;;
        sip5-fn) auth=fndsa512 prefix=RATES ;;
        sip5-87) auth=mldsa87 prefix=RATES ;;
        sip5-87-batch) auth=mldsa87 prefix=RATES batch=(--batch-ms "$batch_ms") ;;
        sip5-slh192f) auth=slh192f prefix=SLH_RATES ;;
        sip5-slh192f-batch) auth=slh192f prefix=SLH_RATES batch=(--batch-ms "$batch_ms") ;;
        sip5-87-relay) auth=mldsa87 prefix=RATES batch=(--relay-ms "$relay_ms") relayed=(--relayed 1) ;;
        sip5-slh192f-relay) auth=slh192f prefix=SLH_RATES batch=(--relay-ms "$relay_ms") relayed=(--relayed 1) ;;
        *) echo "unknown variant $variant" >&2; exit 1 ;;
        esac
        consensus=$pq_consensus
        node=$root/target/release/seth-follow
    fi
    for n in $sizes; do
        size_rates=${prefix}_$n
        read -r -a rates <<<"${!size_rates:-${!prefix}}"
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
            "$load" net --dir "$net" --validators "$n" --accounts "$total" --auth "$auth" --consensus "$consensus" "${relayed[@]}"
            start "$node" "$net"
            "$load" run --dir "$net" --workload "${names[$i]}" --auth "$auth" \
                --rates "$(IFS=,; echo "${rates[*]}")" --step-secs "$step_secs" \
                --first-account 1 --accounts "$accounts" \
                --maker-share "$maker_share" --maker-rate "$maker_rate" "${batch[@]}" \
                --pids "$work/pids" --presigned "$work/presigned" --out "$out"
            # What each node sent on each stream kind, where the node counts it.
            for wire in "$net"/*/wire; do
                [ -f "$wire" ] && sed "s|^|$(basename "$(dirname "$wire")") |" "$wire"
            done >"${out%.json}.wire"
            stop
            rm -rf "$net"/*/data
        done
    done
done

python3 - "$work" "${PQ_RACE_OUT:-$root/pq-race.json}" <<'PY'
import glob, json, os, subprocess, sys
work, out = sys.argv[1:]
race = {}
for path in sorted(glob.glob(f"{work}/results/*.json")):
    variant, n, _ = os.path.basename(path).rsplit("-", 2)
    run = json.load(open(path))
    race.setdefault(variant, {}).setdefault(f"n{n}", {})[run["workload"]] = run
head = lambda *ref: subprocess.check_output(["git", "rev-parse", *ref], text=True).strip()
race["commit"] = head("HEAD")
json.dump(race, open(out, "w"), indent=2)
print(f"wrote {out}")
PY
