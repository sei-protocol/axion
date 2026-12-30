"""Paired ratios of complete passes. Supply timing CSVs from inference.sh."""
from pathlib import Path
from statistics import median
import sys

from report import compare, load


def report(experiment, rows):
    arms = {r["arm"] for r in rows}
    baseline = 1 if 1 in arms else 22
    double = 17 in arms
    reference = "1+17" if double else str(baseline)
    for arm in sorted(arms - {1, 17}):
        times = compare(rows, baseline, arm, "wall")
        if double:
            other = compare(rows, 17, arm, "wall")
            times = [(x + y) / 2 for x, y in zip(times, other, strict=True)]
        selected = [r for r in rows if r["arm"] == arm]
        totals = [sum(r[k] for r in selected) for k in (
            "n", "samples", "refit", "disagreement", "retried", "reruns", "fallback"
        )]
        relative = median(compare(rows, 22, arm, "wall")) if 22 in arms else float("nan")
        print(experiment, rows[0]["name"], reference, arm, len(times),
              f"{median(times):.3f}", f"{min(times):.3f}", f"{max(times):.3f}",
              f"{relative:.3f}", *totals, sep=",")


def check(paths):
    # The Rust harness checks output equality. Also require the intended
    # paths to be exercised so a silent STM fallback cannot pass this test.
    if len(paths) != 4:
        raise ValueError("Supply the raw, window, long and signed CSVs")
    total = 0
    for path, expected in zip(paths, (252, 2, 2, 240), strict=True):
        rows = load(Path(path))
        if len(rows) != expected or any(r["failed"] for r in rows):
            raise ValueError(f"Incomplete or unsuccessful execution in {path}")
        actual = [r for r in rows if r["arm"] == 26]
        if not actual or any(r["admission"] != 9 or r["samples"] for r in actual):
            raise ValueError(f"Retained prefix was bypassed in {path}")
        for r in actual:
            if r["name"].startswith("c-switch-"):
                mask = 1 if 4 <= r["road"] < 8 else 2
                if r["projection"] != mask:
                    raise ValueError(f"Missing argument switch at road {r['road']}")
            if r["n"] > 2048:
                if r["chains"] != r["n"] // 64 or r["verified"] != r["n"] - 64:
                    raise ValueError(f"Long-road chain or prefix mismatch in {path}")
        total += sum(r["n"] for r in rows)
    print(f"Checked {total} transaction outcomes including repeated inputs", file=sys.stderr)


def main(paths):
    if paths and paths[0] == "--check":
        return check(paths[1:])
    print("experiment,workload,reference,arm,passes,median,low,high,vs22,transactions,"
          "sample_calls,refits,disagreements,retries,stm_reruns,stm_fallbacks")
    for path in paths:
        rows = load(Path(path))
        if not rows:
            raise ValueError(f"No data in {path}")
        for name in dict.fromkeys(r["name"] for r in rows):
            report(Path(path).stem, [r for r in rows if r["name"] == name])


if __name__ == "__main__":
    main(sys.argv[1:])
