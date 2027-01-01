"""Alternate two signed_overlap test binaries on each fixture, pass and profile.

Set AXION_FOLLOW_BENCH and pool sizes as in the follower replay. For example,
PASSES=4 PROFILES=0,100 python3 paired.py BASE CANDIDATE NEW_LOG_DIR
"""
import argparse
import csv
import json
import os
import subprocess
import sys
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

from overlap import POOL_TIMERS, TIMERS, read_log


TIME_FIELDS = {*TIMERS, *POOL_TIMERS, "cpu", "engine", "plan_minus_engine", "engine_decode", "engine_seal"}


def pool_size(arg):
    key, _, value = arg.partition("=")
    pools = ("AXION_SEAL_THREADS", "AXION_RECOVER_THREADS", "RAYON_NUM_THREADS")
    if key not in pools or int(value) < 1:
        raise argparse.ArgumentTypeError("expected a positive worker count, e.g. AXION_SEAL_THREADS=4")
    return key, str(int(value))


def steps(proc, log):
    """Yield only at the ready barrier. Resuming runs one timed replay plus the next setup."""
    pending = None
    for line in proc.stdout:
        log.write(line)
        if "ready," in line:
            if pending is not None:
                raise ValueError(f"missing result for {pending}")
            pending = line.partition("ready,")[2].strip()
            name, mode, rep, profile = pending.split(",")
            yield name, mode, int(rep), profile
            print("go", file=proc.stdin, flush=True)
        elif "overlap," in line:
            sample = line.partition("overlap,")[2]
            if pending is None or not sample.startswith(pending + ","):
                raise ValueError(f"unexpected sample {line}")
            pending = None
    if proc.wait():
        raise RuntimeError(f"replay failed, see {log.name}")
    if pending is not None:
        raise ValueError(f"missing final result for {pending}")


def first_arm(names, profiles, name, rep, profile):
    return (rep + names.index(name) + profiles.index(profile)) % 2


def run_workers(arms, directory, order):
    """Release one process at a time and wait for its next ready barrier."""
    with ExitStack() as stack:
        workers = []
        for label, binary, settings in arms:
            log = stack.enter_context((directory / f"{label}.log").open("x", buffering=1))
            proc = stack.enter_context(subprocess.Popen(
                [binary, "--exact", "bench::overlap::signed_overlap", "--ignored",
                 "--nocapture", "--test-threads=1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, env=settings,
            ))
            # Kill a waiting peer on errors before Popen.__exit__ waits for it.
            stack.callback(proc.kill)
            workers.append(steps(proc, log))
        ready = [next(worker, None) for worker in workers]
        while any(ready):
            if len(set(ready)) != 1:
                raise ValueError(f"workers out of step {ready}")
            name, _, rep, profile = ready[0]
            for i in order(name, rep, profile):
                # Stop at the next barrier (or exit) before releasing the peer.
                ready[i] = next(workers[i], None)


def totals_by_pass(path, groups, profiles, expected, road, sizes):
    """Pool fixtures by pass after checking all inputs against the first observed size."""
    if groups.keys() != set(profiles):
        raise ValueError(f"unmatched profiles in {path}")
    totals = {}
    for profile, data in groups.items():
        if data.keys() != expected:
            raise ValueError(f"unmatched samples in {path} profile {profile}")
        totals[profile] = {}
        for (name, _, rep), row in data.items():
            n = row["hits"] + row["misses"]
            if n != sizes.setdefault(name, n) or row["roads"] != (n + road - 1) // road:
                raise ValueError(f"workload changed for {name} in {path}")
            if not row["wall"] or min(row.values()) < 0:
                raise ValueError(f"invalid counts or timings in {path}")
            row["eligible"] = 0 if profile == "inline" else row["roads"] - 1
            totals[profile].setdefault(rep, Counter()).update(row)
    return totals


def write_samples(out, names, profiles, base, candidate):
    """Keep the original pairing and launch order for per-fixture analysis."""
    writer = csv.writer(out, lineterminator="\n")
    fields = list(next(iter(base[profiles[0]].values())))
    writer.writerow(["fixture", "mode", "pass", "profile", "first"] + [
        f"{label}_{key}" + ("_ns" if key in TIME_FIELDS else "")
        for key in fields for label in ("base", "candidate")
    ])
    for profile in profiles:
        for sample, a in base[profile].items():
            name, mode, rep = sample
            b = candidate[profile][sample]
            first = first_arm(names, profiles, name, rep, profile)
            writer.writerow([name, mode, rep, profile, ("base", "candidate")[first]]
                            + [row[key] for key in fields for row in (a, b)])


def read_oracles(path, expected):
    """Require one sequential gas value and five 32-byte hashes per fixture road."""
    seen = {}
    with path.open() as stream:
        for line in stream:
            _, marker, payload = line.partition("oracle,")
            if not marker:
                continue
            name, index, gas, raw = payload.split(",", 3)
            key = name, int(index)
            if key not in expected or key in seen:
                raise ValueError(f"unexpected or duplicate oracle for {key} in {path}")
            hashes = json.loads(f"[{raw}]")
            if (not gas.isdecimal() or len(hashes) != 5
                    or any(not isinstance(h, list) or len(h) != 32
                           or any(type(b) is not int or not 0 <= b < 256 for b in h)
                           for h in hashes)):
                raise ValueError(f"invalid oracle for {key} in {path}")
            seen[key] = int(gas), tuple(map(bytes, hashes))
    missing = expected.difference(seen)
    if missing:
        raise ValueError(f"missing oracle for {min(missing)} in {path}")
    return seen


def check_oracles(directory, sizes, road):
    expected = {(name, i) for name, n in sizes.items() for i in range((n + road - 1) // road)}
    base = read_oracles(directory / "base.log", expected)
    candidate = read_oracles(directory / "candidate.log", expected)
    for key in base:
        if base[key] != candidate[key]:
            raise ValueError(f"sequential gas or hash mismatch for {key}")


def compare(base, candidate, directory, env, overrides, *, samples=False):
    fixtures = env.get("AXION_FOLLOW_BENCH", "").split(",")
    names = [p.rsplit("/", 1)[-1] for p in fixtures]
    profiles = env.get("PROFILES", "0").split(",")
    passes, road = int(env.get("PASSES", 4)), int(env.get("ROAD", 500))
    if passes < 2 or passes % 2 or road < 1:
        raise ValueError("use even PASSES >= 2 and ROAD >= 1")
    if not all(names) or len(set(names)) != len(names):
        raise ValueError("set AXION_FOLLOW_BENCH to fixture paths with distinct final names")
    if not all(profiles) or len(set(profiles)) != len(profiles):
        raise ValueError("use distinct profiles")
    time_engine = env.get("AXION_FOLLOW_ENGINE_TIME") == "1"
    time_cpu = env.get("AXION_FOLLOW_CPU_TIME") == "1"
    time_overlap = env.get("AXION_FOLLOW_OVERLAP_TIME") == "1"
    time_seal = env.get("AXION_FOLLOW_SEAL_TIME") == "1"
    time_pool = env.get("AXION_FOLLOW_POOL_TIME") == "1"
    if (time_overlap or time_seal) and not time_engine:
        flag = "AXION_FOLLOW_SEAL_TIME" if time_seal else "AXION_FOLLOW_OVERLAP_TIME"
        raise ValueError(f"{flag}=1 requires AXION_FOLLOW_ENGINE_TIME=1")
    env = dict(env, PROFILES=",".join(profiles), PASSES=str(passes), AXION_FOLLOW_STEP="1")
    directory.mkdir(parents=True)

    def order(name, rep, profile):
        first = first_arm(names, profiles, name, rep, profile)
        return first, 1 - first

    arms = [("base", base, env), ("candidate", candidate, {**env, **overrides})]
    run_workers(arms, directory, order)
    expected = {(name, env.get("ENGINE", "51"), rep) for name in names for rep in range(passes)}
    sizes = {}
    paths = [directory / name for name in ("base.log", "candidate.log")]
    groups = [read_log(path, time_engine=time_engine, time_cpu=time_cpu,
                       time_overlap=time_overlap, time_pool=time_pool, time_seal=time_seal)
              for path in paths]
    a, b = [totals_by_pass(path, data, profiles, expected, road, sizes)
            for path, data in zip(paths, groups)]
    if env.get("AXION_FOLLOW_ORACLE") == "1":
        check_oracles(directory, sizes, road)
    if samples:
        with (directory / "samples.csv").open("x", newline="") as out:
            write_samples(out, names, profiles, *groups)
    return {p: [(a[p][rep], b[p][rep]) for rep in range(passes)] for p in profiles}


def report(runs, out):
    """Changes use totals. Removing each pair in turn measures sensitivity to outliers."""
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(("profile field base candidate change_pct lower_pairs pairs "
                     "omit_one_low_pct omit_one_high_pct").split())
    for profile, rows in runs.items():
        for key in rows[0][0]:
            pairs = [(a[key], b[key]) for a, b in rows]
            old, new = map(sum, zip(*pairs))
            if key not in TIME_FIELDS:
                writer.writerow([profile, key, old, new, "", "", len(rows), "", ""])
                continue
            # A zero baseline is common for input stalls. Keep the times and omit undefined ratios.
            changes = [100 * ((new - b) / (old - a) - 1) for a, b in pairs if old > a]
            writer.writerow([profile, key + "_s", f"{old / 1e9:.6f}", f"{new / 1e9:.6f}",
                             f"{100 * (new / old - 1):.2f}" if old else "",
                             sum(a > b for a, b in pairs), len(rows),
                             f"{min(changes):.2f}" if len(changes) == len(rows) else "",
                             f"{max(changes):.2f}" if len(changes) == len(rows) else ""])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--candidate-env", type=pool_size, action="append", default=[], metavar="POOL=SIZE")
    parser.add_argument("--samples", action="store_true", help="write each checked pair to directory/samples.csv")
    args = parser.parse_args()
    report(compare(args.base.resolve(), args.candidate.resolve(), args.directory,
                   os.environ, dict(args.candidate_env), samples=args.samples), sys.stdout)
