#!/bin/bash
# start the tput.py sink on every validator (idempotent) and report how many are listening
P=devin-pq40
for i in $(seq 0 39); do
  kubectl -n eng-masih exec $P-v-$i -- sh -c 'pgrep -f "^python3 /data/[t]put.py serve" >/dev/null || setsid -f python3 /data/tput.py serve 5299 >/dev/null 2>&1; sleep 0.5; pgrep -f "^python3 /data/[t]put.py serve" >/dev/null && echo up || echo down' &
done | sort | uniq -c
wait
