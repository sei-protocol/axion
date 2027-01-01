"""Compare follower pools or builds with duplicate processes.

Set AXION_FOLLOW_BENCH to signed fixtures of 20,000 distinct inputs each.
Run on Linux with the signed_overlap test binary and a new output directory.
By default the same build runs at 9/8/8 and 6/8/2 with a full sender cache.
Pass --seal-only N to change just the sealing width for the second arm.
Pass --seal-first to finish sealing before planning at fixed widths.
"""
import argparse
import csv
import os
from pathlib import Path

from overlap import POOL_TIMERS, read_log
from paired import read_oracles, run_workers


def order(rep, fixture):
    # Every process occupies each position once and follows every other
    # process once in each four-pass cycle.
    start = (rep + fixture) % 4
    return [(start + shift) % 4 for shift in (0, 1, 3, 2)]


def run(binary, directory, env, reverse, *, candidate_binary=None, cache_pct=100,
        seal_only=None, seal_first=False):
    if seal_first and (seal_only is not None or candidate_binary is not None):
        raise ValueError("seal-first needs one build at fixed width")
    if seal_only is not None and (seal_only < 1 or candidate_binary is not None):
        raise ValueError("seal-only needs a positive width and one binary")
    profile = str(cache_pct)
    time_overlap = env.get("AXION_FOLLOW_OVERLAP_TIME") == "1"
    time_seal = seal_first or env.get("AXION_FOLLOW_SEAL_TIME") == "1"
    time_pool = env.get("AXION_FOLLOW_POOL_TIME") == "1"
    timers = ("wall", "cpu", "engine", "plan", "seal", "apply",
              "wait_seal", "wait_plan", "first", "empty", "full")
    if time_overlap:
        timers += ("decode", "engine_decode")
    if time_seal:
        timers += ("engine_seal",)
    if time_pool:
        timers += POOL_TIMERS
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
                    AXION_FOLLOW_SEAL_TIME=str(int(time_seal)), AXION_FOLLOW_SEAL_FIRST="0",
                    PROFILES=profile, PASSES="4", AXION_RECOVER_THREADS="8",
                    RAYON_NUM_THREADS="9", AXION_SEAL_THREADS="8")
    arms = []
    for label in labels:
        if label.startswith("base"):
            arms.append((label, binary, settings))
        elif seal_first:
            arms.append((label, binary, dict(settings, AXION_FOLLOW_SEAL_FIRST="1")))
        elif seal_only is not None:
            arms.append((label, binary, dict(settings, AXION_SEAL_THREADS=str(seal_only))))
        elif candidate_binary is not None:
            arms.append((label, candidate_binary, settings))
        else:
            arms.append((label, binary, dict(settings, RAYON_NUM_THREADS="6", AXION_SEAL_THREADS="2")))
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
        groups = read_log(path, time_engine=True, time_cpu=True,
                          time_overlap=time_overlap, time_pool=time_pool, time_seal=time_seal)
        if groups.keys() != {profile} or groups[profile].keys() != samples:
            raise ValueError(f"unmatched samples in {path}")
        data[label] = groups[profile]

    hits = 20000 * cache_pct // 100
    for i, name in enumerate(names):
        for rep in range(4):
            sequence = order(rep, i)
            row = dict(direction="reverse" if reverse else "forward", workload=name, rep=rep)
            for label in sorted(labels):
                sample = data[label][name, "1", rep]
                if (sample["hits"], sample["misses"], sample["roads"]) != (hits, 20000 - hits, 40):
                    raise ValueError(f"expected 20,000 inputs at {profile}% coverage over 40 roads")
                if seal_first and label.startswith("test") and sample["engine_seal"]:
                    raise ValueError(f"seal-first still overlaps the engine in {label}")
                row[label + "_position"] = sequence.index(labels.index(label))
                for key in timers:
                    row[f"{label}_{key}_ns"] = sample[key]
            yield row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("directory", type=Path)
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--seal-first", action="store_true",
                            help="finish sealing before planning in the second arm at 9/8/8")
    comparison.add_argument("--seal-only", type=int, metavar="N",
                            help="compare 9/8/8 and 9/8/N on the same build")
    comparison.add_argument("--candidate-binary", type=Path, help="compare two builds at 9/8/8")
    parser.add_argument("--cache-pct", type=int, choices=range(101), default=100, metavar="PERCENT",
                        help="sender cache coverage from 0 to 100 (default 100)")
    args = parser.parse_args()
    if args.seal_only is not None and args.seal_only < 1:
        parser.error("--seal-only must be positive")
    candidate = args.candidate_binary.resolve() if args.candidate_binary else None
    args.directory.mkdir(parents=True)
    rows = []
    for reverse in (False, True):
        dest = args.directory / ("rev" if reverse else "fwd")
        rows.extend(run(args.binary.resolve(), dest, os.environ, reverse,
                        candidate_binary=candidate, cache_pct=args.cache_pct,
                        seal_only=args.seal_only, seal_first=args.seal_first))
    with (args.directory / "samples.csv").open("x", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
