#!/bin/bash
# usage: calib.sh OUTDIR  -- each of v-0, v-10, v-20, v-30 in turn pushes to all 39 peers at once for 20 s
set -u; out=$1; mkdir -p $out; P=devin-pq40
for src in 0 10 20 30; do
  peers=$(for i in $(seq 0 39); do [ $i -ne $src ] && echo -n "$P-v-$i.$P "; done)
  kubectl -n eng-masih exec $P-v-$src -- timeout 120 python3 /data/tput.py push 5299 20 $peers > $out/push-from-v-$src.json
  python3 - $out/push-from-v-$src.json $src <<'PY'
import json, sys, statistics as st
d = json.load(open(sys.argv[1])); src = int(sys.argv[2])
by = {}
for h, r in d['peers'].items():
    g = int(h.split('-v-')[1].split('.')[0]) // 10
    by.setdefault(g, []).append(r)
print(f"from v-{src} (region {src // 10}): total {d['total_mb_s']:.1f} MB/s")
for g in sorted(by):
    rs = by[g]
    print(f"  to region {g}: {len(rs)} peers, connect rtt median {st.median(min(r['rtt_ms']) for r in rs):.1f} ms, "
          f"per-peer MB/s min {min(r['mb_s'] for r in rs):.1f} median {st.median(r['mb_s'] for r in rs):.1f}, sum {sum(r['mb_s'] for r in rs):.1f}")
PY
done
