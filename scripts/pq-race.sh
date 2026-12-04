#!/usr/bin/env bash
# Races classical, SIP-5, MAC and session (d2) transactions on local networks and writes
# pq-race.json. The classical baseline runs the binaries of origin/main,
# loaded by this branch's load generator.
#
#   RACE_NS="6 25"                    committee sizes
#   RACE_VARIANTS="classical sip5 sip5-slh mac-short mac-wide mac-short-slh d2 d2-reanchor"
#                                     -slh: SLH-DSA-SHA2-128s keys, not ML-DSA-44
#   RACE_WORKLOADS="noop erc20 clob"
#   RACE_SECS=120                     the sustained run at saturation
#   RACE_STEP_SECS=20                 each step of the climb to saturation
#   RACE_RATE=500                     the first step's tx/s
#   RACE_ACCOUNTS=2000
#   RACE_RATCHET_EPOCH_BLOCKS=1500 RACE_RATCHET_EPOCHS=4   mac-ratchet: an epoch, and the epochs a key exchange serves
#   RACE_SLH_SECS=30 RACE_SLH_STEP_SECS=4 RACE_SLH_RATE=450 RACE_SLH_NS=6
#                                     the same for sip5-slh, whose load costs
#                                     about a core-second to sign per tx
#   RACE_BASELINE=origin/main
#   RACE_HASH=blake3                  the hash of d2's sessions, or sha3
#   RACE_BATCH=1                      the fewest commitments a d2 reveal waits for
#   RACE_JUNK_RATE=0                  commitments to nothing a second, under d2
#   RACE_REANCHOR_TXS=256 RACE_REANCHOR_SECS=60
#                                     d2-reanchor opens a new session after
#                                     either; d2 after 4096 transactions
#   RACE_TAG=                         appended to the name of each run
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
ns=${RACE_NS:-"6 25"}
variants=${RACE_VARIANTS:-"classical sip5 sip5-slh mac-short mac-wide mac-short-slh mac-ratchet d2 d2-reanchor"}
workloads=${RACE_WORKLOADS:-"noop erc20 clob"}
secs=${RACE_SECS:-120}
step_secs=${RACE_STEP_SECS:-20}
rate=${RACE_RATE:-500}
accounts=${RACE_ACCOUNTS:-2000}
slh_secs=${RACE_SLH_SECS:-30}
slh_step_secs=${RACE_SLH_STEP_SECS:-4}
slh_rate=${RACE_SLH_RATE:-450}
slh_ns=${RACE_SLH_NS:-6}
ratchet_epoch_blocks=${RACE_RATCHET_EPOCH_BLOCKS:-1500}
ratchet_epochs=${RACE_RATCHET_EPOCHS:-4}
baseline=${RACE_BASELINE:-origin/main}
hash=${RACE_HASH:-blake3}
batch=${RACE_BATCH:-1}
junk_rate=${RACE_JUNK_RATE:-0}
reanchor_txs=${RACE_REANCHOR_TXS:-256}
reanchor_secs=${RACE_REANCHOR_SECS:-60}
tag=${RACE_TAG:-}
work=$root/target/pq-race
out=${RACE_OUT:-$root/pq-race.json}
base_port=${RACE_BASE_PORT:-21000}

cargo build --release -p seth-follow -p seth-pqrace
mkdir -p "$work"
if [[ " $variants " == *" classical "* ]]; then
    if [[ ! -d $work/main ]]; then
        git worktree add --detach "$work/main" "$baseline"
    fi
    git -C "$work/main" checkout --quiet --detach "$baseline"
    (cd "$work/main" && CARGO_TARGET_DIR=$work/main-target cargo build --release -p seth-follow)
fi
race=$root/target/release/seth-pqrace

pids=()
stop() {
    if ((${#pids[@]})); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
    pids=()
}
trap stop EXIT

# The MAC profile of a variant and committee size: reports to accept, tag bits.
profile() {
    case "$1-$2" in
    mac-short-6) echo 3 96 ;;
    mac-short-25) echo 9 43 ;;
    mac-wide-6) echo 4 196 ;;
    mac-wide-25) echo 9 196 ;;
    mac-short-*) echo $((2 * (($2 - 1) / 5) + 1)) 64 ;;
    mac-wide-*) echo $(($2 - 2 * (($2 - 1) / 3))) 200 ;;
    *) echo 0 0 ;;
    esac
}

# run VARIANT N WORKLOAD: a fresh network, loaded, its result in a file.
run() {
    local variant=$1 n=$2 workload=$3 mode=classical bin=$root/target/release/seth-follow
    local dir=$work/net/$variant$tag-$n-$workload pq=() alg=ml-dsa shape=${variant%-slh} epochs=(0 0) session=()
    case $variant in
    classical) bin=$work/main-target/release/seth-follow ;;
    sip5*) mode=pq ;;
    mac-*) mode=mac ;;
    d2) mode=d2 session=(--reanchor-txs 4096 --reanchor-secs 0) ;;
    d2-reanchor) mode=d2 session=(--reanchor-txs "$reanchor_txs" --reanchor-secs "$reanchor_secs") ;;
    esac
    [[ $mode != d2 ]] || session+=(--hash "$hash" --batch "$batch" --junk-rate "$junk_rate")
    [[ $variant == *-slh ]] && alg=slh-dsa
    # Short tags under keys that ratchet each epoch.
    [[ $variant == mac-ratchet ]] && shape=mac-short epochs=("$ratchet_epoch_blocks" "$ratchet_epochs")
    read -r accept tag_bits < <(profile "$shape" "$n")
    rm -rf "$dir"
    mkdir -p "$dir"
    "$race" init --dir "$dir" --n "$n" --base-port "$base_port" --accounts "$accounts" \
        --mode "$mode" --accept "$accept" --tag-bits "$tag_bits" --epoch-blocks "${epochs[0]}" --ratchet-epochs "${epochs[1]}" --hash "$hash" \
        --genesis-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    [[ $mode == classical ]] || pq=(--pq "$dir/pq.json")
    local validators=()
    for ((i = 0; i < n; i++)); do
        "$bin" "$dir/autobahn.json" --genesis "$dir/genesis.json" --data "$dir/v$i/data" \
            --validator-key "$dir/v$i/priv_validator_key.json" --node-key "$dir/v$i/node_key.json" \
            --validator-listen "127.0.0.1:$((base_port + i))" \
            --validator-addr "127.0.0.1:$((base_port + i))" \
            --evm-rpc "http://127.0.0.1:$((base_port + 100 + i))" \
            --rpc "127.0.0.1:$((base_port + 100 + i))" --mempool-txs 200000 \
            "${pq[@]}" >"$dir/v$i/log" 2>&1 &
        pids+=($!)
        validators+=($!)
    done
    mkdir -p "$dir/follower"
    "$bin" "$dir/autobahn.json" --genesis "$dir/genesis.json" --data "$dir/follower/data" \
        --rpc "127.0.0.1:$((base_port + 199))" "${pq[@]}" >"$dir/follower/log" 2>&1 &
    pids+=($!)
    # Loaded once the follower has executed a road.
    for _ in $(seq 120); do
        height=$(curl -s -m 2 -H 'content-type: application/json' \
            -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' \
            "http://127.0.0.1:$((base_port + 199))" | sed -n 's/.*"result":"0x\([0-9a-f]*\)".*/\1/p' || true)
        [[ -n $height && $((16#$height)) -gt 1 ]] && break
        sleep 1
    done
    local ok=true
    "$race" run --dir "$dir" --n "$n" --base-port "$base_port" --accounts "$accounts" \
        --mode "$mode" --alg "$alg" --workload "$workload" --rate "$rate" --step-secs "$step_secs" \
        --secs "$secs" --pids "$(IFS=,; echo "${validators[*]}")" "${session[@]}" \
        >"$dir/result.json" 2>"$dir/loadgen.log" || ok=false
    stop
    # A node's data is of no use once it stops, and a run writes gigabytes.
    rm -rf "$dir"/v*/data "$dir/follower/data"
    if ! $ok; then
        echo "{\"error\": $(tail -n 3 "$dir/loadgen.log" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')}" >"$dir/result.json"
    fi
    echo "$variant n=$n $workload: $(tail -n 1 "$dir/loadgen.log")" >&2
}

for n in $ns; do
    for variant in $variants; do
        for workload in $workloads; do
            case $variant in
            sip5-slh)
                [[ " $slh_ns " == *" $n "* ]] || continue
                secs=$slh_secs step_secs=$slh_step_secs rate=$slh_rate run "$variant" "$n" "$workload"
                ;;
            # SLH-DSA signs the setup alone, whatever the workload.
            mac-short-slh) [[ $workload != noop ]] || run "$variant" "$n" "$workload" ;;
            *) run "$variant" "$n" "$workload" ;;
            esac
        done
    done
done

python3 - "$work/net" "$out" "$baseline" "$(git rev-parse HEAD)" "$(git rev-parse "$baseline")" <<'PY'
import json, os, sys
net, out, baseline, head, base = sys.argv[1:]
runs = {}
for name in sorted(os.listdir(net)):
    path = os.path.join(net, name, "result.json")
    if os.path.exists(path):
        variant, n, workload = name.rsplit("-", 2)
        runs.setdefault(f"n={n}", {}).setdefault(workload, {})[variant] = json.load(open(path))
json.dump({
    "commit": head,
    "baseline": {"ref": baseline, "commit": base},
    "machine": {"cores": os.cpu_count()},
    "note": "verify_cores_modelled is tx/s times a single-core microbenchmark; everything else is measured",
    "runs": runs,
}, open(out, "w"), indent=1)
PY
echo "wrote $out"
