#!/bin/bash
# rttmx.sh OUT: from every validator, min TCP connect RTT (of 3) to every other validator's tput sink
P=devin-pq40; out=$1
for s in $(seq 0 39); do
  kubectl -n eng-masih exec $P-v-$s -- python3 -c "
import socket,time,json
r={}
for i in range(40):
    if i==$s: continue
    h='$P-v-%d.$P'%i; b=1e9
    for _ in range(3):
        t=time.perf_counter()
        try:
            with socket.create_connection((h,5299),timeout=3): pass
            b=min(b,(time.perf_counter()-t)*1e3)
        except Exception: pass
    r[i]=round(b,1)
print(json.dumps({'src':$s,'rtt':r}))" &
done > $out
wait
