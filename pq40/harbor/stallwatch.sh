#!/bin/bash
# When the follower head stops for 15 s past road 50, dump every node's metrics once per head.
P=devin-pq40; last=; same=0; dumped=
while true; do
  h=$(kubectl -n eng-masih exec $P-load-0 -- curl -s -m 2 -H 'content-type: application/json' http://$P-f-0.$P:26001 \
      -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' 2>/dev/null | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p')
  h=$((${h:-0x0}))
  if [ "$h" = "$last" ]; then same=$((same+1)); else same=0; last=$h; fi
  if [ $same -ge 3 ] && [ $h -gt 50 ] && [ "$dumped" != "$h" ]; then
    dumped=$h; f=~/pq40-runs/stalls/$(date -u +%H%M%S)-road$h.prom.gz
    kubectl -n eng-masih exec $P-load-0 -- sh -c "for n in f-0 \$(seq -f v-%g 0 39); do echo \"## \$n\"; curl -s -m 3 http://$P-\$n.$P:26002/metrics | grep -v '^#'; done" | gzip > $f
    echo "$(date -u +%T) stall at $h -> $f"
  fi
  sleep 5
done
