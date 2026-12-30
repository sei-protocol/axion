"""Audit signed schedules before reporting speedups and phase costs."""
import csv
from pathlib import Path
from statistics import median
import sys

from adaptive_report import checked

MIXED = {"flow-holdout": 32, "flow-zipf": 40, "flow-tail": 40}
MARKETS = {"clob-2": 40, "clob-4": 40, "clob-8": 40}


def audit(root, name, profiles, arms, passes):
    rows = checked(root / f"{name}.csv", arms, {500: sum(profiles.values())}, passes)
    schedule = [(r["name"], r["road"]) for r in rows if r["rep"] == 0 and r["arm"] == arms[0]]
    if schedule != [(p, i) for p, count in profiles.items() for i in range(count)]:
        raise ValueError(f"Unexpected schedule in {name}")
    for r in rows:
        if r["route"] in (50, 51, 52):
            if (r["ordered"] + r["verified"] != r["n"] or r["verified"] != r["accepted"]
                    or r["retried"] or r["discarded"]):
                raise ValueError(f"Inconsistent private result in {name}")
        if "decode_ns" in r:
            if r["decode_ns"] + r["plan_ns"] + r["commit_ns"] != r["wall"] or r["plan_ns"] < r["engine"]:
                raise ValueError(f"Inconsistent phase timing in {name}")
    return rows


def summary(out, label, rows, baseline, candidate):
    def ratios(key):
        def total(rep, arm):
            return sum(r[key] for r in rows if r["rep"] == rep and r["arm"] == arm)
        return [sum(total(i, a) for a in baseline) / (len(baseline) * total(i, candidate))
                for i in sorted({r["rep"] for r in rows})]

    engine, wall = ratios("engine"), ratios("wall")
    sample = [r for r in rows if r["arm"] == candidate]
    times = (median(engine), min(engine), max(engine), median(wall), min(wall), max(wall))
    phases = []
    if "decode_ns" in sample[0]:
        def mean(key):
            return sum(r[key] for r in sample) / (1e6 * len(sample))
        phases = [mean("decode_ns"), mean("engine"), mean("plan_ns") - mean("engine"), mean("commit_ns")]
    out.writerow([label, "+".join(map(str, baseline)), candidate, len(wall),
                  *(f"{v:.4f}" for v in times), sum(t > 1 for t in wall), len(sample),
                  sum(r["route"] in (50, 51, 52) for r in sample),
                  *(sum(r[key] for r in sample) for key in ("ordered", "retried", "discarded", "reruns")),
                  *([f"{v:.3f}" for v in phases] or [""] * 4)])


def main(root):
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("suite reference candidate passes engine low_engine high_engine wall low_wall high_wall "
                 "wall_wins batches private ordered retries discarded reruns decode_ms engine_ms "
                 "other_plan_ms commit_ms".split())
    for name, profiles, arms, comparisons in [
        ("first", MIXED, (1, 45, 49, 50), [((1,), 50), ((45,), 49), ((45,), 50)]),
        ("lean", MIXED, (1, 45, 50, 51), [((1,), 51), ((45,), 51), ((50,), 51)]),
        ("markets", MARKETS, (1, 51, 52, 17), [((1,), 17), ((1, 17), 51), ((1, 17), 52), ((51,), 52)]),
    ]:
        rows = audit(root, name, profiles, arms, 4)
        for label in [*profiles, "all"]:
            subset = rows if label == "all" else [r for r in rows if r["name"] == label]
            for base, candidate in comparisons:
                summary(out, f"{name}/{label}", subset, base, candidate)
    for name, profiles, arm in [("quick", MIXED, 51), ("market-check", MARKETS, 52)]:
        rows = audit(root, name, profiles, (arm,), 1)
        print(f"{name} checked {sum(r['n'] for r in rows)} raw outcomes", file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
