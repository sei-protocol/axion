"""Paired replay checks. Summarise the exploratory and confirmation sets separately."""
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys

from adaptive_report import checked
from report import compare


def summary(label, rows, baseline, candidate):
    def ratio(metric):
        times = compare(rows, baseline, candidate, metric)
        if baseline == 1:  # Both independent stock controls are present.
            other = compare(rows, 17, candidate, metric)
            times = [(x + y) / 2 for x, y in zip(times, other, strict=True)]
        return times

    def total(arm, metric):
        return sum(r[metric] for r in rows if r["arm"] == arm)

    wall, engine = ratio("wall"), ratio("engine")
    cols = (median(wall), min(wall), max(wall), median(engine), min(engine), max(engine))
    print(label, baseline, candidate, *(f"{v:.3f}" for v in cols),
          total(baseline, "ordered"), total(candidate, "ordered"),
          total(baseline, "prefix_ns"), total(candidate, "prefix_ns"),
          total(candidate, "address_fit") // 20 if candidate == 42 else 0,
          total(candidate, "priority"),
          total(candidate, "retried"), total(candidate, "reruns"), sep=",")


def main(root):
    print("suite,base,candidate,wall,min_wall,max_wall,engine,min_engine,max_engine,"
          "base_ordered,ordered,base_prefix_ns,prefix_ns,address_batches,priority_edges,"
          "publisher_retries,stm_reruns")
    timed = raw = 0
    for name in ("pilot", "phases", "cold", "confirm", "warm", "confirm-warm", "orders"):
        search = name in ("pilot", "phases")
        cold = name in ("cold", "confirm")
        arms = (38, 39, 40, 41) if search else (1, 17, 38, 42) if cold else (38, 42)
        counts = {500: 32} if name == "orders" else {256: 32 if cold else 48}
        rows = checked(root / f"{name}.csv", arms, counts, 4)
        timed += sum(r["n"] for r in rows)
        groups = defaultdict(list)
        by_seed = defaultdict(lambda: defaultdict(int))
        for r in rows:
            if r.get("priority") and (r["arm"] != 41 or r["route"] != 1):
                raise ValueError(f"Unexpected priority path in {name}")
            if r.get("address_fit") and (r["arm"] != 42 or r["address_fit"] != 20
                                         or r["route"] not in (26, 32)):
                raise ValueError(f"Unexpected address fit in {name}")
            if name != "orders":
                groups[r["name"].split("-")[1]].append(r)
            by_seed[r["name"]][r["arm"]] += r["wall"]
        if cold:
            if len(by_seed) != 32 or any(r["road"] for r in rows):
                raise ValueError("Expected 32 independent single-batch cold starts")
            wins = sum(d[38] > d[42] for d in by_seed.values())
            print(f"{name} won {wins}/32 cold seeds vs 38", file=sys.stderr)
        comparisons = [(38, 40), (39, 41), (38, 41)] if search else [(38, 42)]
        if cold:
            comparisons.extend([(1, 42), (1, 17)])
        for base, arm in comparisons:
            # For A/A use stock arm 1 alone as the denominator's comparator.
            if arm == 17:
                control = compare(rows, 1, 17, "wall")
                print(f"{name} stock/stock {median(control):.3f}", file=sys.stderr)
                continue
            summary(name, rows, base, arm)
            for profile, subset in groups.items():
                summary(f"{name}-{profile}", subset, base, arm)
    for name, arms, counts in [("raw", (40, 41, 42), {256: 64}),
                               ("raw-orders", (42,), {500: 32}),
                               ("raw-repairs", (42,), {256: 9})]:
        rows = checked(root / f"{name}.csv", arms, counts, 1)
        raw += sum(r["n"] for r in rows)
    print(f"{timed} timed calls and {raw} raw checks including repetitions", file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
