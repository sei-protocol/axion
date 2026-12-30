"""Measure the cost of the engine actually dispatched, including model updates."""
from collections import Counter
from pathlib import Path
from statistics import median
import sys

from adaptive_report import checked
from report import compare


# Timed arms, raw validation arms, number of complete batches per replay.
GRID = {
    "park": ((1, 37, 38, 39), (36, 37, 38, 39), {256: 48}),
    "first": ((1, 17, 37, 38), (38, 39), {256: 16}),
    "retest": ((1, 17, 35, 38), (38,), {256: 16}),
    "fresh": ((1, 26, 38, 39), (38, 39), {256: 36}),
    "repair": ((1, 17, 26, 38), (38, 39), {256: 18}),
    "orders": ((1, 17, 32, 38), (38,), {500: 32}),
}


def report(name, rows, arms):
    # Arm 17 is a second instance of unmodified STM. The reference
    # averages both times within each pass whenever it is present.
    def speed(arm, metric):
        ratio = compare(rows, 1, arm, metric)
        if 17 in arms and arm not in (1, 17):
            control = compare(rows, 17, arm, metric)
            ratio = [(x + y) / 2 for x, y in zip(ratio, control, strict=True)]
        return ratio

    for arm in arms:
        sample = [r for r in rows if r["arm"] == arm]
        wall = speed(arm, "wall")
        engine = speed(arm, "engine")
        versus = median(compare(rows, 37, arm, "wall")) if 37 in arms else ""
        counts = Counter()
        for row in sample:
            for field in ("n", "reruns", "fallback", "parked", "joined", "retried",
                          "repaired", "poly", "ordered", "planning_ns"):
                counts[field] += row[field]
        choices = Counter(r["route"] for r in sample)
        times = (median(wall), min(wall), max(wall), median(engine))
        print(name, arm, *(f"{v:.3f}" for v in times),
              f"{versus:.3f}" if versus != "" else "",
              choices[1], choices[26], choices[32],
              sum(r["route"] == 0 and r["admission"] == 9 and r["chains"] == 1
                  for r in sample),
              *(counts[field] for field in ("n", "reruns", "fallback", "parked", "joined",
                                            "retried", "repaired", "poly", "ordered")),
              round(counts["planning_ns"] / counts["n"]), sep=",")


def verify(rows, name):
    for r in rows:
        if r["parked"] and (r["parked"] >= r["n"] or r["arm"] < 38 or r["route"] != 1):
            raise ValueError(f"Unexpected handoff in {name}")
        if r["joined"] and (r["route"] != 1 or r["joined"] != 20 or r["arm"] < 37):
            raise ValueError(f"Unexpected STM training in {name}")
        if r["route"] == 1 and (r["samples"] or r["prefix_ns"] or r["ordered"]):
            raise ValueError(f"Extra diagnostic work on bypass in {name}")
    if name == "park":
        for arm in (38, 39):
            traces = [r for r in rows if r["arm"] == arm]
            if not any(r["parked"] and r["joined"] for r in traces):
                raise ValueError(f"No hints or feedback in arm {arm}")
            if not any(r["admission"] == 9 and r["ordered"] == r["n"] for r in traces):
                raise ValueError(f"No single-chain continuation in arm {arm}")


def main(root):
    print("workload,arm,wall,low,high,engine,wall_vs37,stm_dispatches,lanes26,lanes32,"
          "one_chain,transactions,stm_reruns,stm_fallbacks,handoffs,joined_footprints,"
          "lane_retries,repaired,polynomial,ordered,planning_ns_per_tx")
    timed = raw = 0
    stock = Counter()
    candidate = Counter()
    for name, (arms, raw_arms, counts) in GRID.items():
        rows = checked(root / f"{name}.csv", arms, counts, 4)
        verify(rows, name)
        timed += sum(r["n"] for r in rows)
        for row in rows:
            if row["arm"] in (1, 17):
                stock[row["rep"]] += row["wall"] / (2 if 17 in arms else 1)
            elif row["arm"] == 38:
                candidate[row["rep"]] += row["wall"]
        report(name, rows, arms)
        if name in {"first", "retest"}:
            for arm in arms[2:]:
                wins = 0
                seeds = sorted({r["name"] for r in rows})
                for seed in seeds:
                    by_arm = Counter()
                    for r in rows:
                        if r["name"] == seed:
                            by_arm[r["arm"]] += r["wall"]
                    wins += 2 * by_arm[arm] < by_arm[1] + by_arm[17]
                print(f"{name} arm {arm} won {wins}/{len(seeds)} cold seeds", file=sys.stderr)
        elif name != "orders":
            for fixture in dict.fromkeys(r["name"] for r in rows):
                subset = [r for r in rows if r["name"] == fixture]
                report(fixture, subset, arms)
        raw_counts = {500: 112} if name == "orders" else counts
        runs = checked(root / f"raw-{name}.csv", raw_arms, raw_counts, 1)
        verify(runs, name)
        raw += sum(r["n"] for r in runs)
    pool = [stock[i] / candidate[i] for i in range(4)]
    print(f"Time-weighted hybrid vs STM {median(pool):.3f} "
          f"[{min(pool):.3f}, {max(pool):.3f}]", file=sys.stderr)
    print(f"Timed {timed} transactions and checked {raw} raw outcomes including repeats",
          file=sys.stderr)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
