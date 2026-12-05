# local.sh DIR N AUTH CONSENSUS RATES SECS [net flags...]
set -euo pipefail
dir=$1 n=$2 auth=$3 cons=$4 rates=$5 secs=$6; shift 6
B=$HOME/repos/seth/target/release
pkill -x seth-follow || true; sleep 1; rm -rf "$dir"
$B/seth-pqload net --dir "$dir" --validators "$n" --accounts 1201 --auth "$auth" --consensus "$cons" "$@"
while IFS=$'\t' read -r name p2p rpc metrics _h; do
  args=("$dir/autobahn.json" --genesis "$dir/genesis.json" --data "$dir/$name/data" --rpc "127.0.0.1:$rpc" --metrics "127.0.0.1:$metrics")
  [ "$name" != follower ] && args+=(--validator-key "$dir/$name/priv_validator_key.json" --node-key "$dir/$name/node_key.json" --validator-listen "127.0.0.1:$p2p" --validator-addr "127.0.0.1:$p2p" --evm-rpc "http://127.0.0.1:$rpc" --mempool-txs 200000)
  $B/seth-follow "${args[@]}" >"$dir/$name/log" 2>&1 &
done <"$dir/nodes.tsv"
sleep 8
$B/seth-pqload run --dir "$dir" --workload noop --auth "$auth" --rates "$rates" --step-secs "$secs" --first-account 1 --accounts 400 --out "$dir/out.json" 2>&1 | tail -5
pkill -x seth-follow || true
