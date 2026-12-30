"""Paired wall/engine speedups and actual dispatch on component workloads."""
from pathlib import Path
from statistics import median
import sys
from report import compare, load


def group(label, rows):
    arms = {row["arm"] for row in rows}
    arm = 20 if 20 in arms else 18

    def ratio(field):
        base = compare(rows, 1, arm, field)
        if 17 in arms:
            other = compare(rows, 17, arm, field)
            return [(x + y) / 2 for x, y in zip(base, other, strict=True)]
        return base

    def versus(ref):
        if ref == arm or ref not in arms:
            return float("nan")
        return median(compare(rows, ref, arm, "wall"))

    wall = ratio("wall")
    aa = median(compare(rows, 1, 17, "wall")) if 17 in arms else float("nan")
    runs = [r for r in rows if r["arm"] == arm]
    ns = sum(r["wall"] for r in runs)
    planning = sum(r["planning_ns"] for r in runs) / ns
    n = sum(r["n"] for r in runs)

    def pct(field):
        return sum(r[field] for r in runs) / n

    print(f"{label:21} {len(wall):3} {median(wall):6.3f} {min(wall):6.3f} "
          f"{max(wall):6.3f} {median(ratio('engine')):6.3f} {versus(13):6.3f} "
          f"{versus(18):6.3f} {versus(19):6.3f} {versus(21):6.3f} {versus(0):6.3f} {aa:6.3f} "
          f"{median(r['chains'] for r in runs):5.1f} "
          f"{pct('linked'):5.1%} {pct('repaired'):5.1%} {pct('retried'):9.1%} "
          f"{pct('reruns'):8.1%} {planning:6.2%}")


def main(path):
    rows = load(path)
    if not rows:
        raise ValueError(f"No data in {path}")
    template = [(r["name"], r["road"], r["n"], r["gas"]) for r in rows
                if r["rep"] == 0 and r["arm"] == 1]
    for rep in range(1 + max(r["rep"] for r in rows)):
        for arm in {r["arm"] for r in rows}:
            schedule = [(r["name"], r["road"], r["n"], r["gas"]) for r in rows
                        if r["rep"] == rep and r["arm"] == arm]
            if not template or schedule != template:
                raise ValueError(f"Incomplete pass {rep} for arm {arm}")
    print(path)
    print("workload              rep   wall    min    max engine  vs-13  vs-18  vs-19  vs-21 vs-seq    A/A lanes chain   fix pub_retry stm_redo   plan")
    for name in dict.fromkeys(r["name"] for r in rows):
        sample = [r for r in rows if r["name"] == name]
        group(name, sample)
        levels = path.parent / "fresh" / name / "percent.txt"
        if path.name == "holdout.csv" and levels.exists():
            shares = levels.read_text().split()
            for share in sorted(set(shares), key=int):
                group(f"  {share}% shared", [
                    r for r in sample if shares[r["road"]] == share
                ])
    group("pooled", rows)


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        main(Path(arg))
