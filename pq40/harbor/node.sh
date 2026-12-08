#!/usr/bin/env bash
# Runs in every validator and follower pod. Follows the cell the load pod
# publishes at $CTL/cell.env: when its ID changes, stops the node, wipes its
# data, fetches the binary and the network files, and starts it again.
host=$(hostname)
i=${host##*-}
role=${host%-*}
P=${role%-*}
CTL=http://$P-load-0.$P:8000
case $role in *-f) name=follower ;; *) name=v$i ;; esac
fqdn=$host.$P
cpus=$(nproc)
cur=
while true; do
    if curl -sf -m 5 "$CTL/cell.env" -o /tmp/cell.new; then
        id=$(sed -n 's/^ID=//p' /tmp/cell.new)
        if [ -n "$id" ] && [ "$id" != "$cur" ]; then
            pkill -x seth-follow; while pgrep -x seth-follow >/dev/null; do sleep 0.2; done
            # The log of the cell before is kept until the next one starts.
            mkdir -p /data/logs; [ -f /data/log ] && mv /data/log "/data/logs/$cur.log"
            rm -rf /data/node /data/net; mkdir -p /data/node /data/net
            cur=$id
            if [ "$id" != stop ]; then
                ok=1
                curl -sf "$CTL/bin/seth-follow" -o /data/seth-follow.new && chmod +x /data/seth-follow.new && mv /data/seth-follow.new /data/seth-follow || ok=0
                for f in autobahn.json genesis.json; do curl -sf "$CTL/net/$f" -o "/data/net/$f" || ok=0; done
                args=(/data/net/autobahn.json --genesis /data/net/genesis.json --data /data/node
                    --rpc 0.0.0.0:26001 --metrics 0.0.0.0:26002 --cpu-profile)
                if [ "$name" != follower ]; then
                    for f in priv_validator_key.json node_key.json; do curl -sf "$CTL/net/$name/$f" -o "/data/net/$f" || ok=0; done
                    args+=(--validator-key /data/net/priv_validator_key.json --node-key /data/net/node_key.json
                        --validator-listen 0.0.0.0:26000 --validator-addr "$fqdn:26000"
                        --evm-rpc "http://$fqdn:26001" --mempool-txs 400000)
                fi
                if [ $ok = 1 ]; then
                    (set -a; . /tmp/cell.new; set +a; SETH_CPUS=$cpus TMPDIR=/data exec /data/seth-follow "${args[@]}") >/data/log 2>&1 &
                else
                    echo "fetch failed for cell $id" >/data/log; cur=
                fi
            fi
        fi
    fi
    sleep 1
done
