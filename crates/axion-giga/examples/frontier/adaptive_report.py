"""Summarize paired strategy choices, sparse fits, work and elapsed times."""
from collections import Counter
from pathlib import Path
from statistics import median
import sys

from report import compare, load

# Each cell has one complete ordered replay in every arm.
DISPATCH = (1, 26, 32, 33)
SPARSE = (1, 26, 33, 34)
GRID = {
    "orders": (DISPATCH, {500: 32}),
    "changes": (DISPATCH, {256: 48}),
    "wide": (DISPATCH, {2304: 8}),
    "blend": (SPARSE, {256: 36}),
    "control": (SPARSE, {256: 36}),
    "cold": (SPARSE, {256: 16}),
    "early": ((1, 33, 34, 35), {256: 16}),
    "raw-early": ((33, 34, 35), {256: 16}),
    "raw-35-small": ((35,), {256: 72}),
    "raw-35-wide": ((35,), {2304: 8}),
    "raw-35-orders": ((35,), {500: 112}),
    "raw-cold": ((33, 34), {256: 16}),
    "raw-small": ((33, 34), {256: 72}),
    "raw-wide": ((33, 34), {2304: 8}),
    "raw-orders": ((33, 34), {500: 112}),
}


def checked(path, arms, counts, passes):
    rows = load(path)
    keys = {(r["name"], r["rep"], r["arm"], r["road"]) for r in rows}
    if len(keys) != len(rows) or any(r["failed"] for r in rows):
        raise ValueError(f"Duplicate row or failed receipt in {path}")
    if {r["rep"] for r in rows} != set(range(passes)) or {r["arm"] for r in rows} != set(arms):
        raise ValueError(f"Unexpected passes or arms in {path}")
    reference = None
    for arm in arms:
        for i in range(passes):
            sample = [r for r in rows if (r["rep"], r["arm"]) == (i, arm)]
            schedule = [(r["name"], r["road"], r["n"], r["gas"]) for r in sample]
            if reference is None:
                reference = schedule
            if schedule != reference or Counter(r["n"] for r in sample) != counts:
                raise ValueError(f"Missing or unpaired data in {path}")
    return rows


def describe(label, rows, arm):
    sample = [r for r in rows if r["arm"] == arm]
    baseline = arm - 1 if arm >= 34 else (1 if label == "early" else 26)
    speed = compare(rows, 1, arm, "wall")
    rel = compare(rows, baseline, arm, "wall")
    times = (median(speed), min(speed), max(speed), median(compare(rows, 1, arm, "engine")),
             median(rel), min(rel), max(rel), median(compare(rows, baseline, arm, "engine")))
    routes = Counter(r["route"] for r in sample)
    counts = [sum(r.get(k, 0) for r in sample) for k in ("sparse", "ordered", "retried", "n")]
    stm = [r for r in rows if r["arm"] == 1]
    print(label, arm, baseline, *(f"{v:.3f}" for v in times),
          routes[26], routes[32], *counts, sum(r["reruns"] for r in stm),
          sum(r["fallback"] for r in stm), sep=",")


def contention(rows):
    # Descriptive strata from the fixture generator, never inputs to the engine.
    groups = {}
    for row in rows:
        _, profile, ops, keys, _ = row["name"].split("-")
        if ops != "64" or row["n"] != 256 or row["road"] >= 12:
            raise ValueError("Unexpected contention experiment")
        if profile == "blend":
            share = (25, 50, 75, 50)[row["road"] % 4]
        elif profile == "burst":
            share = 100 if 4 <= row["road"] < 8 else 0
        elif profile == "random":
            share = 0
        elif profile == "switch":
            share = 100
        else:
            raise ValueError(profile)
        groups.setdefault((share, int(keys)), []).append(row)
    for (pct, keys), sample in sorted(groups.items()):
        for arm in SPARSE[1:]:
            describe(f"share-{pct}-keys-{keys}", sample, arm)


def main(root):
    print("workload,arm,reference,wall_stm,low,high,engine_stm,wall_ref,ref_low,ref_high,"
          "engine_ref,route26,route32,eliminations,ordered,retries,transactions,stm_reruns,stm_fallbacks")
    raw = 0
    for name, (arms, counts) in GRID.items():
        check = name.startswith("raw-")
        rows = checked(root / f"{name}.csv", arms, counts, 1 if check else 4)
        if check:
            raw += sum(r["n"] for r in rows)
            if name in {"raw-small", "raw-cold"} and not any(r["sparse"] for r in rows if r["arm"] == 34):
                raise ValueError("No sparse fits exercised")
            if name == "raw-early" and not any(
                r["sparse"] and r["ordered"] < 20 for r in rows if r["arm"] == 35
            ):
                raise ValueError("No shortened cold prefixes")
            if name in {"raw-orders", "raw-35-orders"}:
                for arm in arms:
                    order_paths = {r["route"] for r in rows
                                   if r["arm"] == arm and r["name"] == "flow-holdout"}
                    if not {26, 32} <= order_paths:
                        raise ValueError(f"Missing order-book path for {arm}")
            continue
        for arm in arms[1:]:
            describe(name, rows, arm)
        if name in {"blend", "control"}:
            contention(rows)
        if name == "orders":
            # Use only the selector's pre-execution decision to define the strata.
            for route in (26, 32):
                active = {(r["rep"], r["road"]) for r in rows
                          if r["arm"] == 33 and r["route"] == route}
                subset = [r for r in rows if (r["rep"], r["road"]) in active]
                if subset:
                    for arm in (32, 33):
                        describe(f"orders-via-{route}", subset, arm)
        elif name in {"cold", "early"}:
            # Pair within each seed as well. This limits the influence
            # of long scheduling stalls in a few individual batches.
            seeds = sorted({r["name"] for r in rows})
            candidate = arms[-1]
            for reference in arms[:-1]:
                for metric in ("wall", "engine"):
                    totals = Counter()
                    for row in rows:
                        totals[row["name"], row["arm"]] += row[metric]
                    ratios = [totals[key, reference] / totals[key, candidate] for key in seeds]
                    wins = sum(r > 1 for r in ratios)
                    print(f"{name} {metric} {candidate} vs {reference} median {median(ratios):.3f} "
                          f"wins {wins}/{len(seeds)} seeds", file=sys.stderr)
        else:
            for fixture in dict.fromkeys(r["name"] for r in rows):
                describe(fixture, [r for r in rows if r["name"] == fixture], arms[-1])
    print(f"Checked {raw} raw transaction outcomes counting repeated inputs", file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
