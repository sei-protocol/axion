import json, sys
# expected RTT = one-way(a->b) + one-way(b->a); B_MS from chaos.py
sys.path.insert(0, '/home/ubuntu/pq40-runs/wan')
from chaos import B_MS
bad = 0; n = 0
for l in open(sys.argv[1]):
    d = json.loads(l); s = d['src']
    for t, v in d['rtt'].items():
        t = int(t); g, h = s // 10, t // 10
        exp = 0 if g == h else B_MS[g][h] + B_MS[h][g]
        n += 1
        if abs(v - exp) > 15 + (2 if g == h else 0):
            bad += 1
            if bad <= 15: print(f'v-{s} -> v-{t}: {v} ms, expected ~{exp}')
print(f'{bad} of {n} pairs off by >15 ms')
