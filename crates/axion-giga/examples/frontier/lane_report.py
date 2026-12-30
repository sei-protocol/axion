"""Paired wall times, executor times, and work counts from lanes.sh."""
from pathlib import Path
from statistics import median
import sys

from report import compare, load


def describe(experiment, label, rows):
    arms = {r["arm"] for r in rows}
    for arm in sorted(arms - {1, 17}):
        selected = [r for r in rows if r["arm"] == arm]

        def speed(key):
            first = compare(rows, 1, arm, key)
            if 17 not in arms:
                return first
            second = compare(rows, 17, arm, key)
            return [(x + y) / 2 for x, y in zip(first, second, strict=True)]

        def vs26(key):
            return median(compare(rows, 26, arm, key))

        wall = speed("wall")
        control = median(compare(rows, 1, 17, "wall")) if 17 in arms else float("nan")
        ratios = (median(wall), min(wall), max(wall), median(speed("engine")),
                  vs26("wall"), vs26("engine"), control)
        counts = [sum(r.get(k, 0) for r in selected) for k in (
            "n", "certified", "detached", "restores", "retried", "reruns", "fallback"
        )]
        print(experiment, label, arm, len(wall), *(f"{v:.3f}" for v in ratios), *counts, sep=",")


def check(paths):
    # The harness checks all raw outcomes. Also ensure that the intended
    # paths are actually exercised, including rollback on a sparse mixture.
    total = 0
    for path, roads, txs, arms in zip(paths, (192, 16, 160), (256, 4352, 500),
                                      ((29, 30, 31, 32), (29, 30, 31, 32), (32,)), strict=True):
        rows = load(Path(path))
        keys = {(r["name"], r["road"], r["arm"]) for r in rows}
        if (len(rows) != roads or len(keys) != roads or {r["arm"] for r in rows} != set(arms)
                or any(r["n"] != txs or r["failed"] for r in rows)):
            raise ValueError(f"Unexpected replay grid or failed call in {path}")
        for arm in arms:
            compare(rows, 32, arm, "wall")
        hot = [r for r in rows if r["arm"] == 32 and r["admission"] == 9]
        if not any(r["detached"] and r["certified"] for r in hot):
            raise ValueError(f"Missing sender and lane shortcuts in {path}")
        if txs == 4352 and not any(r["restores"] for r in rows):
            raise ValueError(f"Missing withdrawal in {path}")
        total += sum(r["n"] for r in rows)
    print(f"Checked {total} raw transaction outcomes, including repeated inputs", file=sys.stderr)


def main(paths):
    if paths and paths[0] == "--check":
        return check(paths[1:])
    print("experiment,fixture,arm,passes,wall,low,high,engine,wall_vs26,engine_vs26,"
          "stm1_over_stm17,transactions,certified,detached,restores,retries,stm_reruns,stm_fallbacks")
    for path in paths:
        rows = load(Path(path))
        if not rows:
            raise ValueError(f"Empty timing file {path}")
        for name in dict.fromkeys(r["name"] for r in rows):
            describe(Path(path).stem, name, [r for r in rows if r["name"] == name])
        describe(Path(path).stem, "pooled", rows)


if __name__ == "__main__":
    main(sys.argv[1:])
