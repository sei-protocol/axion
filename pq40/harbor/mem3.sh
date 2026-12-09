#!/bin/bash
# cgroup anon and file memory (MiB) of a few nodes every 15 s.
while true; do
  for p in v-0 v-3 v-17 f-0; do
    m=$(kubectl -n eng-masih exec devin-pq40-$p -- sh -c 'grep -E "^(anon|file) " /sys/fs/cgroup/memory.stat' 2>/dev/null | awk '{printf "%s=%d ",$1,$2/1048576}')
    echo "$(date -u +%T) $p $m"
  done
  sleep 15
done
