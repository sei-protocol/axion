"""Median ratios against matched Block-STM control lanes, with routing counts."""
from collections import Counter
from pathlib import Path
from statistics import median
import sys

from report import compare, load


def group(label, rows, candidate=13, previous=12):
    # Reference cost is the arithmetic mean of both unmodified STM timings
    # within each repeat. A/A compares one reference lane to the other.
    def gain(field):
        a = compare(rows, 1, candidate, field)
        b = compare(rows, 17, candidate, field)
        return [(x + y) / 2 for x, y in zip(a, b, strict=True)]

    wall = gain("wall")
    against_learner = compare(rows, previous, candidate, "wall")
    aa = compare(rows, 1, 17, "wall")
    forecasts = [r for r in rows if r["arm"] == candidate]
    count = Counter(r["action"] for r in forecasts)
    overhead = sum(r["planning_ns"] for r in forecasts) / sum(r["wall"] for r in forecasts)
    print(f"{label:21} {len(wall):3} {median(wall):6.3f} {min(wall):6.3f} "
          f"{max(wall):6.3f} {median(gain('engine')):6.3f} "
          f"{median(against_learner):6.3f} {median(aa):6.3f} "
          f"{count[0]:4} {count[1]:4} {count[2]:4} {overhead:6.2%}")


def main(root):
    print("workload              rep   wall    min    max engine vs-old    A/A  seq  stm  fix   plan")
    for kind in ("stock-aa", "mixed-aa", "blend", "holdout"):
        if kind == "holdout":
            folder = root / "holdout"
            path = folder / "test.csv"
            if not path.exists():
                continue
            arms = (16, 13)
        else:
            folder, path, arms = root, root / f"{kind}.csv", (13, 12)
        rows = load(path)
        group(kind, rows, *arms)
        for name in dict.fromkeys(r["name"] for r in rows):
            sample = [r for r in rows if r["name"] == name]
            group(name, sample, *arms)
            if kind in ("blend", "holdout"):
                levels = (folder / name / "percent.txt").read_text().split()
                for level in sorted(set(levels), key=int):
                    group(f"  {level}% shared", [
                        r for r in sample if levels[r["road"]] == level
                    ], *arms)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
