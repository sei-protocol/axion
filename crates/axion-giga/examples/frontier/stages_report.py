"""Summarise verified road pairs without dropping slow samples."""
import csv
import sys
from collections import defaultdict
from statistics import median


def read_pairs(path):
    pairs = defaultdict(dict)
    with open(path, newline="") as stream:
        for record in csv.DictReader(stream):
            name = record.pop("name")
            build = record.pop("build")
            r = {key: int(value) for key, value in record.items()}
            key = name, r["arm"], r["rep"], r["road"]
            if build in pairs[key]:
                raise ValueError(f"duplicate {build} in {key}")
            if (r["wall"] != r["decode_ns"] + r["plan_ns"] + r["commit_ns"]
                    or r["commit_ns"] != r["seal_ns"] + r["apply_ns"]):
                raise ValueError(f"phase accounting in {key}")
            r["pre_engine_ns"] = r["plan_ns"] - r["engine"] - r["post_engine_ns"]
            if r["pre_engine_ns"] < 0:
                raise ValueError(f"invalid engine interval in {key}")
            pairs[key][build] = r
    if not pairs:
        raise ValueError("no samples")
    for key, pair in pairs.items():
        a, b = pair["base"], pair["candidate"]
        first = (a["rep"] + a["road"]) % 2
        if a["position"] != first or b["position"] != 1 - first:
            raise ValueError(f"unexpected order in {key}")
        for field in ("n", "failed", "gas"):
            if a[field] != b[field]:
                raise ValueError(f"mismatched {field} in {key}")
        yield key[0], a, b


def report(rows, group, out):
    reps = sorted({a["rep"] for a, _ in rows})
    for rep in reps:
        if [(a["road"], a["arm"], a["n"]) for a, _ in rows if a["rep"] == rep] != [
                (a["road"], a["arm"], a["n"]) for a, _ in rows if a["rep"] == reps[0]]:
            raise ValueError(f"unequal passes in {group}")
    for field in ("decode_ns", "pre_engine_ns", "engine", "post_engine_ns",
                  "seal_ns", "apply_ns", "commit_ns", "wall"):
        samples = [(a[field], b[field]) for a, b in rows]
        if any(min(a, b) == 0 for a, b in samples):
            continue
        def total_ratio(pairs):
            return sum(a for a, _ in pairs) / sum(b for _, b in pairs)
        passes = [total_ratio([(a[field], b[field]) for a, b in rows if a["rep"] == rep])
                  for rep in reps]
        out.writerow([group, field, len(rows), sum(a["n"] for a, _ in rows),
                      sum(a > b for a, b in samples),
                      *(f"{v:.4f}" for v in (median(a / b for a, b in samples),
                                             total_ratio(samples), median(passes),
                                             min(passes), max(passes)))])


if __name__ == "__main__":
    groups = defaultdict(list)
    for name, a, b in read_pairs(sys.argv[1]):
        groups[name].append((a, b))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("suite phase pairs tx wins median_pair total median_pass low_pass high_pass".split())
    for name, rows in groups.items():
        report(rows, name, writer)
    report([r for group in groups.values() for r in group], "all", writer)
