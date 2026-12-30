#!/usr/bin/env bash
# Races this branch's post-quantum Axion against classical Axion on local
# networks and writes pq-race.json at the repository root.
#
# For each network size it starts that many validators and one follower,
# sends each workload open-loop at stepped rates, and records what the
# network included. It does so for three variants:
#   classical  BASELINE_REF built from a worktree: secp256k1 accounts and an
#              ed25519 committee
#   sip5       this tree: SIP-5 ML-DSA-65 accounts and a post-quantum
#              committee
#   sip5-slh   this tree: SIP-5 SLH-DSA-SHAKE-192f accounts and the same
#              committee
#   sip5-44    this tree: SIP-5 ML-DSA-44 accounts allowed at genesis
#   sip5-65    alias for sip5 (ML-DSA-65 accounts)
#   sip5-87    this tree: SIP-5 ML-DSA-87 accounts allowed at genesis
#   sip5-batch, sip5-44-batch, sip5-65-batch, sip5-87-batch, sip5-slh-batch
#              batched variants whose makers sign what they send in each
#              BATCH_MS under one signature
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
#   PQ_CONSENSUS  committee signatures of the SIP-5 variants: mldsa65,
#                 mldsa44, mldsa87, classical       (default mldsa65)
#   BASELINE_REF  the classical baseline, must include the `axion` CLI binary
#                 with native genesis/PEM support   (default origin/main)
#   PQ_RACE_DIR   where networks and logs go        (default target/pq-race)
#   PQ_RACE_OUT   where the combined results go     (default pq-race.json)
#
# An SLH-DSA-SHAKE-192f signature takes a core a tenth of a second, so the first
# sip5-slh run signs for some minutes before it sends. The signed
# transactions are kept in PQ_RACE_DIR/presigned/<harness_commit> and a later
# run of the same revision, at any network size, sends them again.
#
# Every result records the harness commit and load arguments. Classical results
# also record the node's baseline_commit. Use a fresh PQ_RACE_DIR when switching
# revisions, changing a cached workload's settings or upgrading an old cache.
# Commit changes to the harness and build inputs before measuring.
#
# Counting the bytes validators exchange needs passwordless sudo for
# iptables; without it those two fields are null.
set -euo pipefail
unset CDPATH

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
pq_consensus=${PQ_CONSENSUS:-mldsa65}
maker_share=${MAKER_SHARE:-0}
maker_rate=${MAKER_RATE:-200}
batch_ms=${BATCH_MS:-100}
baseline_ref=${BASELINE_REF:-origin/main}
chain=PQRACE

mkdir -p "$work/results"
work=$(cd "$work" && pwd -P)
cd "$root"
harness_commit=$(git rev-parse --verify HEAD)
check_harness() {
    local changes
    changes=$(git status --porcelain -- Cargo.toml Cargo.lock .cargo crates tools \
        rust-toolchain rust-toolchain.toml scripts/pq-race.sh)
    if [ -n "$changes" ] || [ "$(git rev-parse --verify HEAD)" != "$harness_commit" ]; then
        echo "Benchmark sources differ from $harness_commit. Commit changes before running pq-race." >&2
        exit 1
    fi
}

# Pin even a fully cached classical run, without building its worktree.
baseline_commit=
for variant in $variants; do
    if [ "$variant" = classical ]; then
        baseline_commit=$(git rev-parse --verify --quiet --end-of-options "${baseline_ref}^{commit}") || {
            echo "Cannot resolve BASELINE_REF=$baseline_ref to a commit." >&2
            exit 1
        }
        break
    fi
done

# The report includes earlier workloads too. Check the cache before spending
# time on a run, then check the actual inputs again when writing the report.
report() {
    python3 - "$work/results" "$harness_commit" "$baseline_commit" "${1:-}" <<'PY'
import json, re, sys
from pathlib import Path

results, harness, baseline, out = sys.argv[1:]
race = {}
for path in sorted(Path(results).glob("*.json")):
    variant, n, workload = path.stem.rsplit("-", 2)
    run = json.loads(path.read_text())
    if run.get("harness_commit") != harness:
        raise SystemExit(f"{path} does not match harness {harness}. Use a fresh PQ_RACE_DIR.")
    if (run.get("variant"), run.get("validators"), run.get("workload")) != (variant, int(n), workload):
        raise SystemExit(f"{path} does not match its filename. Use a fresh PQ_RACE_DIR.")
    if variant == "classical":
        commit = run.get("baseline_commit")
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
            raise SystemExit(f"{path} has no valid baseline_commit. Use a fresh PQ_RACE_DIR.")
        if baseline and commit != baseline:
            raise SystemExit(f"{path} used baseline {commit}, expected {baseline}. Use a fresh PQ_RACE_DIR.")
        baseline = commit
    race.setdefault(variant, {}).setdefault(f"n{n}", {})[run["workload"]] = run
if out:
    race["commit"] = harness
    if "classical" in race:
        race["baseline_commit"] = baseline
    with open(out, "w") as report:
        json.dump(race, report, indent=2)
    print(f"wrote {out}")
PY
}

# Compare exactly the options sent to pqload, including per-size rate overrides.
# The report also carries previously measured workloads that weren't requested.
result() {
    local mode=$1 path=$2
    shift 2
    python3 - "$mode" "$path" "$harness_commit" "$baseline_commit" "$variant" "$@" <<'PY'
import json, sys
from pathlib import Path

mode, filename, harness, baseline, variant, *args = sys.argv[1:]
path = Path(filename)
run = json.loads(path.read_text())
metadata = {
    "harness_commit": harness,
    "variant": variant,
    "parameters": dict(zip(args[::2], args[1::2])),
}
if variant == "classical":
    metadata["baseline_commit"] = baseline
if mode == "check":
    for key, value in metadata.items():
        if run.get(key) != value:
            raise SystemExit(f"{path} has different {key}. Use a fresh PQ_RACE_DIR.")
else:
    run.update(metadata)
    path.write_text(json.dumps(run, indent=2) + "\n")
PY
}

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

# start NODE_BINARY NET_DIR: runs every node of the network in NET_DIR.
start() {
    local node=$1 net=$2 name p2p rpc metrics
    stop
    sudo -n iptables -N $chain 2>/dev/null && sudo -n iptables -A OUTPUT -o lo -p tcp -j $chain || true
    while IFS=$'\t' read -r name p2p rpc metrics; do
        local args=(node --config "$net/$name/axion.toml" --genesis "$net/genesis.json" --data "$net/$name/data"
            --rpc "127.0.0.1:$rpc" --metrics "127.0.0.1:$metrics")
        if [ "$name" != follower ]; then
            args+=(--role validator --mempool-txs 200000)
            sudo -n iptables -A $chain -p tcp --dport "$p2p" 2>/dev/null || true
            sudo -n iptables -A $chain -p tcp --sport "$p2p" 2>/dev/null || true
        else
            args+=(--role rpc)
        fi
        env AXION_WIRE_STATS="$net/$name/wire" "$node" "${args[@]}" >"$net/$name/log" 2>&1 &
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

build_baseline() {
    local commit=$1 changes
    if [ ! -d "$work/baseline" ]; then
        git worktree add --detach "$work/baseline" "$commit"
    elif [ ! -e "$work/baseline/.git" ] || [ "$(git -C "$work/baseline" rev-parse HEAD)" != "$commit" ]; then
        echo "$work/baseline does not match BASELINE_REF=$baseline_ref ($commit). Use a fresh PQ_RACE_DIR." >&2
        exit 1
    fi
    changes=$(git -C "$work/baseline" status --porcelain --untracked-files=no)
    if [ -n "$changes" ]; then
        echo "$work/baseline has local changes to tracked files. Use a fresh PQ_RACE_DIR." >&2
        exit 1
    fi
    (cd "$work/baseline" && CARGO_TARGET_DIR=$work/baseline-target cargo build --release --locked -p axion-follow)
    node=$work/baseline-target/release/axion
    if [ ! -x "$node" ]; then
        echo "BASELINE_REF=$baseline_ref did not build the axion CLI binary ($node); use a ref with native config support" >&2
        exit 1
    fi
}

# Validate every requested cache hit before starting any build or measurement.
# The second pass uses the same arguments and checks each hit again at reuse.
workloads_for_run() {
    local phase=$1
    read -r -a names <<<"$workloads"
    for variant in $variants; do
        batch=()
        if [ "$variant" = classical ]; then
            auth=classical consensus=classical prefix=RATES
            node=
        else
            case $variant in
            sip5|sip5-65) auth=mldsa65 prefix=RATES ;;
            sip5-44) auth=mldsa44 prefix=RATES ;;
            sip5-87) auth=mldsa87 prefix=RATES ;;
            sip5-slh) auth=shake192f prefix=SLH_RATES ;;
            sip5-batch|sip5-65-batch) auth=mldsa65 prefix=RATES batch=(--batch-ms "$batch_ms") ;;
            sip5-44-batch) auth=mldsa44 prefix=RATES batch=(--batch-ms "$batch_ms") ;;
            sip5-87-batch) auth=mldsa87 prefix=RATES batch=(--batch-ms "$batch_ms") ;;
            sip5-slh-batch) auth=shake192f prefix=SLH_RATES batch=(--batch-ms "$batch_ms") ;;
            *) echo "unknown variant $variant" >&2; exit 1 ;;
            esac
            consensus=$pq_consensus
            node=$root/target/release/axion
        fi
        for n in $sizes; do
            size_rates=${prefix}_$n
            read -r -a rates <<<"${!size_rates:-${!prefix}}"
            total=$((1 + ${#rates[@]} * accounts))
            net=$work/$variant-$n
            for i in "${!names[@]}"; do
                out=$work/results/$variant-$n-${names[$i]}.json
                run_args=(--workload "${names[$i]}" --auth "$auth"
                    --rates "$(IFS=,; echo "${rates[*]}")" --step-secs "$step_secs"
                    --first-account 1 --accounts "$accounts"
                    --maker-share "$maker_share" --maker-rate "$maker_rate" "${batch[@]}")
                params=(--validators "$n" --consensus "$consensus" "${run_args[@]}")
                if [ -f "$out" ]; then
                    result check "$out" "${params[@]}"
                    continue
                fi
                if [ "$phase" = check ]; then
                    continue
                fi
                if [ "$variant" = classical ] && [ -z "$node" ]; then
                    build_baseline "$baseline_commit"
                fi
                # Each workload has a network of its own, whose chain data goes
                # once it is measured: a run writes tens of gigabytes.
                rm -rf "$net"
                "$load" net --dir "$net" --validators "$n" --accounts "$total" --auth "$auth" --consensus "$consensus"
                start "$node" "$net"
                "$load" run --dir "$net" "${run_args[@]}" \
                    --pids "$work/pids" --presigned "$work/presigned/$harness_commit" --out "$out.tmp"
                result stamp "$out.tmp" "${params[@]}"
                mv "$out.tmp" "$out"
                # What each node sent on each stream kind, where the node counts it.
                for wire in "$net"/*/wire; do
                    [ -f "$wire" ] && sed "s|^|$(basename "$(dirname "$wire")") |" "$wire"
                done >"${out%.json}.wire"
                stop
                rm -rf "$net"/*/data
            done
        done
    done
}

check_harness
report
workloads_for_run check
CARGO_TARGET_DIR="$root/target" cargo build --release --locked --features pq -p axion-follow -p axion-pqload
check_harness
load=$root/target/release/axion-pqload
trap stop EXIT
workloads_for_run measure
report "${PQ_RACE_OUT:-$root/pq-race.json}"
