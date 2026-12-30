"""Audit signed schedules before reporting paired wall and engine ratios."""
import csv
from pathlib import Path
from statistics import median
import sys

from adaptive_report import checked
from report import compare


def summary(out, label, rows, base, candidate):
    wall = compare(rows, base, candidate, "wall")
    engine = compare(rows, base, candidate, "engine")
    totals = [sum(r[key] for r in rows if r["arm"] == a)
              for key in ("ordered", "retried", "verified", "reruns", "fallback")
              for a in (base, candidate)]
    out.writerow([label, base, candidate, len(wall),
                  *(f"{v:.4f}" for v in (median(wall), min(wall), max(wall),
                                          median(engine), min(engine), max(engine))),
                  sum(t > 1 for t in wall), *totals])


def main(root):
    controls = {"flow-holdout": 32}
    orders = {"flow-tail": 40, "flow-zipf": 40}
    all_flows = {**orders, **controls}
    components = dict.fromkeys(("c-tail-32-8-1234", "c-tail-32-4-3456", "c-tail-32-8-7654"), 12)
    changes = {**components, "c-flip-64-8-2143": 12,
               **{f"c-{p}-64-8-5491": 12 for p in ("switch", "blend", "decoy", "depth")}}
    specs = [
        ("control", controls, 500, (44, 45, 46, 1), 4),
        ("synthetic", components, 256, (44, 45), 4),
        ("orders", orders, 500, (44, 45, 46, 1), 4),
        ("final", dict(reversed(list(all_flows.items()))), 500, (44, 45, 47), 6),
        ("raw", all_flows, 500, (45, 46, 47), 1),
        ("raw-components", changes, 256, (47,), 1),
        ("raw-repairs", dict.fromkeys(("nonlinear", "quartic", "pair"), 3), 256, (47,), 1),
    ]
    table = []
    repeated = []
    with_stock = []
    timed = raw = 0
    for name, profiles, n, arms, reps in specs:
        rows = checked(root / f"{name}.csv", arms, {n: sum(profiles.values())}, reps)
        schedule = [(r["name"], r["road"]) for r in rows
                    if r["rep"] == 0 and r["arm"] == arms[0]]
        if schedule != [(p, i) for p, count in profiles.items() for i in range(count)]:
            raise ValueError(f"Unexpected schedule in {name}")
        if name.startswith("raw"):
            raw += n * len(rows)
            continue
        timed += n * len(rows)
        if 1 in arms:
            with_stock.extend(rows)
        if name in ("control", "orders", "final"):
            offset = 4 if name == "final" else 0
            repeated.extend(dict(r, rep=r["rep"] + offset) for r in rows if r["arm"] in (44, 45))
        groups = [(p, [r for r in rows if r["name"] == p]) for p in profiles]
        if len(profiles) > 1:
            groups.append(("pooled", rows))
        for p, group in groups:
            for a in arms:
                if a not in (1, 44):
                    table.append((f"{name}/{p}", group, 44, a))
            if 45 in arms and 47 in arms:
                table.append((f"{name}/{p}", group, 45, 47))
            if 1 in arms:
                table.append((f"{name}/{p}", group, 1, 44))
    table.append(("signed-with-stock", with_stock, 1, 45))
    # Both experiments include modes 44 and 45. Count every paired
    # pass once, regardless of which other modes were in the rotation.
    table.append(("all-signed", repeated, 44, 45))
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("suite base candidate passes wall low high engine engine_low engine_high wall_wins "
                 "base_ordered ordered base_retries retries base_verified verified "
                 "base_reruns reruns base_fallback fallback".split())
    for args in table:
        summary(out, *args)
    print(f"{timed} timed calls and {raw} calls with CHECK_OUTPUT across arms", file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
