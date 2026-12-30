"""Paired comparisons of cold and warm sparse routing with address witnesses."""
import argparse
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys

from adaptive_report import checked
from report import compare


def summary(label, rows, base, arm):
    wall = compare(rows, base, arm, "wall")
    engine = compare(rows, base, arm, "engine")
    elapsed = defaultdict(lambda: defaultdict(int))
    for r in rows:
        elapsed[r["name"]][r["arm"]] += r["wall"]
    wins = sum(d[arm] < d[base] for d in elapsed.values())

    def total(a, key):
        return sum(r[key] for r in rows if r["arm"] == a)

    ratios = (median(wall), min(wall), max(wall), median(engine))
    print(label, base, arm, *(f"{v:.3f}" for v in ratios), wins, len(elapsed),
          total(base, "reruns"), total(arm, "reruns"),
          total(base, "fallback"), total(arm, "fallback"),
          total(base, "retried"), total(arm, "retried"),
          total(arm, "veto"), total(arm, "address_fit") // 20, sep=",")


def main(root, orders):
    print("suite,base,candidate,wall,low,high,engine,wins,fixtures,"
          "base_reruns,reruns,base_fallbacks,fallbacks,base_retries,retries,veto,static_batches")
    timed = raw = 0
    suites = ["challenge", "repeat", "guard", "flip"]
    checks = {"raw": {256: 40}, "raw-repairs": {256: 9}}
    if orders:
        suites.append("orders")
        checks["raw-orders"] = {500: 32}
    for name in suites:
        arms = (1, 38, 42, 43) if name in ("challenge", "repeat") else (38, 44)
        rows = checked(root / f"{name}.csv", arms, {500 if name == "orders" else 256: 32}, 4)
        timed += sum(r["n"] for r in rows)
        for r in rows:
            if r["veto"] and (r["arm"] not in (43, 44) or r["route"] == 1):
                raise ValueError(f"Inconsistent veto in {name}")
            if r["arm"] == 44 and r["address_fit"] and not r["veto"]:
                raise ValueError("Unchallenged bypass of empirical training")
        if name in ("flip", "orders"):
            summary(name, rows, 38, 44)
            if name == "flip":
                # Phase membership is fixed by the generator. Selecting
                # batches by the observed veto would bias this measure.
                for label, phases in (("private", {0, 1}), ("onset", {2}), ("hot", {3})):
                    subset = [r for r in rows if r["road"] % 4 in phases]
                    summary(f"flip-{label}", subset, 38, 44)
            continue
        groups = defaultdict(list)
        for r in rows:
            if r["road"]:
                raise ValueError("Expected independent cold starts")
            groups[r["name"].split("-")[1]].append(r)
        if set(groups) != {"decoy", "depth"}:
            raise ValueError(f"Missing control in {name}")
        seeds = [{r["name"].split("-", 2)[2] for r in part} for part in groups.values()]
        if seeds[0] != seeds[1] or len(seeds[0]) != 16:
            raise ValueError(f"Unmatched seeds in {name}")
        for base in arms[:-1]:
            for profile, part in groups.items():
                summary(f"{name}-{profile}", part, base, arms[-1])
            summary(name, rows, base, arms[-1])
    # Repeat the older phase schedule with two independent stock lanes.
    rows = checked(root / "broad.csv", (1, 17, 38, 44), {256: 48}, 4)
    timed += sum(r["n"] for r in rows)
    summary("broad", rows, 38, 44)
    for profile in sorted({r["name"] for r in rows}):
        summary(profile, [r for r in rows if r["name"] == profile], 38, 44)
    for metric in ("wall", "engine"):
        a = compare(rows, 1, 44, metric)
        b = compare(rows, 17, 44, metric)
        ratio = [(x + y) / 2 for x, y in zip(a, b, strict=True)]
        noise = compare(rows, 1, 17, metric)
        print(f"Broad {metric} vs mean stock {median(ratio):.3f} "
              f"[{min(ratio):.3f}, {max(ratio):.3f}], stock/stock {median(noise):.3f}",
              file=sys.stderr)
    # Fresh permutations, one transition per fixture. Report all the
    # profiles, including the 16-key case near the dispatch threshold.
    rows = checked(root / "transition.csv", (38, 44), {256: 48}, 4)
    timed += sum(r["n"] for r in rows)
    if len({r["name"] for r in rows}) != 12 or any(r["road"] >= 4 for r in rows):
        raise ValueError("Expected 12 four-batch replays")
    summary("transition", rows, 38, 44)
    summary("transition-private", [r for r in rows if r["road"] < 2], 38, 44)
    summary("transition-onset", [r for r in rows if r["road"] == 2], 38, 44)
    for k in (4, 8, 16):
        subset = [r for r in rows if r["name"].startswith(f"c-flip-64-{k}-")]
        summary(f"transition-{k}", subset, 38, 44)
        summary(f"onset-{k}", [r for r in subset if r["road"] == 2], 38, 44)
    rows = checked(root / "paired-broad.csv", (38, 44), {256: 48}, 4)
    timed += sum(r["n"] for r in rows)
    summary("paired-broad", rows, 38, 44)
    raw_transition = checked(root / "raw-transition.csv", (44,), {256: 48}, 1)
    raw += sum(r["n"] for r in raw_transition)
    for name, counts in checks.items():
        rows = checked(root / f"{name}.csv", (43, 44), counts, 1)
        raw += sum(r["n"] for r in rows)
    print(f"{timed} timed calls and {raw} raw checks including repetitions", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--orders", action="store_true")
    args = parser.parse_args()
    main(args.root, args.orders)
