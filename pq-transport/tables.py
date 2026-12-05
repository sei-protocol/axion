#!/usr/bin/env python3
"""Prints every Harbor cell under raw/harbor as Markdown tables.

One row a step. Every value is measured by seth-pqload on that step.
"""
import glob
import json
import os

KINDS = ["ping", "lane proposals", "lane votes", "commit QCs", "app votes",
         "app QCs", "consensus", "full commit QCs", "get block"]
root = os.path.join(os.path.dirname(__file__), "raw", "harbor")


def num(v, d=0):
    if not isinstance(v, (int, float)):
        return "-"
    return f"{v:,.{d}f}"


def cells():
    for path in sorted(glob.glob(os.path.join(root, "*", "*.json"))):
        yield json.load(open(path))


def env(r):
    e = " ".join(x.replace("SETH_", "") for x in r.get("node_env") or [])
    return " ".join(x for x in [e, r.get("net_flags") or ""] if x)


print("| cell | commit | N | accounts | committee | workload | settings | "
      "offered tx/s | included tx/s | p50 ms | p99 ms | AppHash agrees | "
      "follower keeps up | roads | written B/tx | MB/s per validator "
      "(mean) | validator cores (all) | committee sign ms | signs/s per "
      "validator | committee verify ms | tx per signature | refused |")
print("|" + "---|" * 22)
for r in cells():
    mix = ""
    if r.get("maker_share_pct"):
        mix = f" {r['maker_share_pct']}% makers"
    for s in r["steps"]:
        roads = s.get("roads") or [0, 0]
        mb = s.get("written_mb_per_sec_per_validator") or [None]
        print("| " + " | ".join([
            r.get("cell", "?"), (r.get("commit") or "")[:7],
            str(r.get("validators")), (r.get("auth") or "") + mix,
            r.get("consensus") or "", r.get("workload") or "", env(r),
            num(s.get("offered_per_sec")), num(s.get("included_per_sec")),
            num(s.get("finality_p50_ms")), num(s.get("finality_p99_ms")),
            "yes" if s.get("app_hash_agreement") else "NO",
            "yes" if s.get("follower_keeps_up") else "NO",
            str(roads[1] - roads[0]), num(s.get("written_bytes_per_tx")),
            num(mb[0], 1), num(s.get("validator_cores"), 1),
            num(s.get("committee_sign_ms"), 2),
            num(s.get("committee_signs_per_sec_per_validator"), 1),
            num(s.get("committee_verify_ms"), 2),
            num(s.get("txs_per_signature"), 1),
            num(s.get("refused_by_rpc")),
        ]) + " |")

print()
print("Written bytes per included transaction by stream kind, last step "
      "of each cell.")
print()
print("| cell | " + " | ".join(KINDS[1:]) + " |")
print("|" + "---|" * len(KINDS))
for r in cells():
    kinds = r["steps"][-1].get("sent_by_stream_kind") or {}
    row = [num((kinds.get(str(k)) or {}).get("bytes_per_tx"))
           for k in range(1, len(KINDS))]
    print(f"| {r.get('cell')} | " + " | ".join(row) + " |")
