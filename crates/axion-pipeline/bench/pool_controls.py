"""Repeat the 9/8/8 vs 6/8/2 cached follower check with duplicate processes.

Set AXION_FOLLOW_BENCH to signed fixtures of 20,000 distinct inputs each.
Run on Linux with the signed_overlap test binary and a new output directory.
"""
import argparse
import csv
import os
from pathlib import Path

from overlap import read_log
from paired import read_oracles, run_workers


def order(rep, fixture):
    # Every process occupies each position once and follows every other
    # process once in each four-pass cycle.
    start = (rep + fixture) % 4
    return [(start + shift) % 4 for shift in (0, 1, 3, 2)]


def run(binary, directory, env, reverse):
    fixtures = env["AXION_FOLLOW_BENCH"].split(",")
    labels = ["base1", "test1", "base2", "test2"]
    if reverse:
        fixtures.reverse()
        labels.reverse()
    names = [Path(p).name for p in fixtures]
    if not all(names) or len(set(names)) != len(names):
        raise ValueError("use distinct fixture names")
    settings = dict(env, AXION_FOLLOW_BENCH=",".join(fixtures), ENGINE="1", ROAD="500",
                    AXION_FOLLOW_ORACLE="1", AXION_FOLLOW_ENGINE_TIME="1",
                    AXION_FOLLOW_STEP="1", AXION_FOLLOW_CPU_TIME="1", AXION_FOLLOW_BULK="1",
                    PROFILES="100", PASSES="4", AXION_RECOVER_THREADS="8")
    arms = []
    for label in labels:
        base = label.startswith("base")
        config = dict(settings, RAYON_NUM_THREADS="9" if base else "6",
                      AXION_SEAL_THREADS="8" if base else "2")
        arms.append((label, binary, config))
    directory.mkdir()
    run_workers(arms, directory, lambda name, rep, _: order(rep, names.index(name)))

    roads = {(name, i) for name in names for i in range(40)}
    samples = {(name, "1", rep) for name in names for rep in range(4)}
    oracle, data = None, {}
    for label in labels:
        path = directory / (label + ".log")
        actual = read_oracles(path, roads)
        if oracle is not None and actual != oracle:
            raise ValueError(f"different sequential references in {path}")
        oracle = actual
        groups = read_log(path, time_engine=True, time_cpu=True)
        if groups.keys() != {"100"} or groups["100"].keys() != samples:
            raise ValueError(f"unmatched samples in {path}")
        data[label] = groups["100"]

    for i, name in enumerate(names):
        for rep in range(4):
            sequence = order(rep, i)
            row = dict(direction="reverse" if reverse else "forward", workload=name, rep=rep)
            for label in sorted(labels):
                sample = data[label][name, "1", rep]
                if sample["hits"] != 20000 or sample["roads"] != 40:
                    raise ValueError("expected 20,000 cached inputs")
                row[label + "_position"] = sequence.index(labels.index(label))
                for key in ("wall", "cpu", "engine", "plan", "seal", "apply"):
                    row[f"{label}_{key}_ns"] = sample[key]
            yield row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True)
    rows = []
    for reverse in (False, True):
        dest = args.directory / ("rev" if reverse else "fwd")
        rows.extend(run(args.binary.resolve(), dest, os.environ, reverse))
    with (args.directory / "samples.csv").open("x", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
