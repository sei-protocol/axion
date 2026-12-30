"""Summarize paired executions. Pass paths to CSV files produced by run.sh."""
import csv
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import sys


def load(path):
    with path.open() as src:
        return [
            {k: v if k == "name" else int(v) for k, v in row.items()}
            for row in csv.DictReader(src)
        ]


def compare(rows, baseline, candidate, field):
    # Pool elapsed times, with each pass starting with an empty learner.
    elapsed = defaultdict(int)
    schedules = defaultdict(list)
    for row in rows:
        key = row["rep"], row["arm"]
        elapsed[key] += row[field]
        schedules[key].append((row["name"], row["road"], row["n"], row["gas"]))
    ratios = []
    for rep in sorted({r["rep"] for r in rows}):
        left = rep, baseline
        right = rep, candidate
        if not schedules[left] or schedules[left] != schedules[right]:
            raise ValueError(f"Unpaired measurements in pass {rep}")
        ratios.append(elapsed[left] / elapsed[right])
    return ratios


def report(label, rows):
    actions = Counter()
    for arm in sorted({r["arm"] for r in rows} - {1}):
        wall = compare(rows, 1, arm, "wall")
        engine = compare(rows, 1, arm, "engine")
        sample = [r for r in rows if r["arm"] == arm]
        actions = Counter(r["action"] for r in sample)
        probes = sum(r["probe"] for r in sample)
        print(f"{label:19} {arm:2d} {median(wall):6.3f} {min(wall):6.3f} "
              f"{max(wall):6.3f} {median(engine):6.3f} "
              f"{actions[0]:5d} {actions[1]:5d} {actions[2]:5d} {probes:5d}")


def main(path):
    rows = load(path)
    print(path, sum(r["n"] for r in rows), "transactions across timed arms",
          sum(r["failed"] for r in rows), "failed receipts")
    print("workload            arm   wall    min    max engine   seq   stm   fix probe")
    groups = defaultdict(list)
    for row in rows:
        groups[row["name"]].append(row)
    for name, sample in groups.items():
        report(name, sample)
    if {"transfer", "erc20-transfer", "clob"} <= set(groups):
        report("stock-pooled", [r for r in rows if r["name"] in
                                {"transfer", "erc20-transfer", "clob"}])


if __name__ == "__main__":
    for raw in sys.argv[1:]:
        main(Path(raw))
