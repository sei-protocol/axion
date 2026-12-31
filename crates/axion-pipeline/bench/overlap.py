"""Summarise the signed_overlap test log. Run the test in isolation."""
import csv
import sys
from collections import defaultdict
from statistics import median


TIMERS = "wall first empty decode full plan seal apply wait_seal wait_plan".split()


def read_log(path, *, time_engine=None):
    """Auto-detect engine timing, or require the specified setting on every replay."""
    groups = defaultdict(dict)
    engines = {}
    fields = "roads hits misses ready stalls".split() + TIMERS
    with open(path) as stream:
        text = stream.read()
    for line in text.splitlines():
        _, marker, payload = line.partition("engine_time,")
        if marker:
            name, mode, rep, profile, calls, nanos = payload.split(",")
            sample = profile, (name, mode, int(rep))
            if sample in engines:
                raise ValueError(f"duplicate engine time {line}")
            engines[sample] = int(calls), int(nanos)
            continue
        _, marker, payload = line.partition("overlap,")
        if not marker:
            continue
        name, mode, rep, profile, *values = payload.split(",")
        key = name, mode, int(rep)
        if key in groups[profile] or len(values) != len(fields):
            raise ValueError(f"duplicate or malformed sample {line}")
        row = dict(zip(fields, map(int, values)))
        if row["ready"] + row["stalls"] >= row["roads"]:
            raise ValueError(f"invalid lookahead count {line}")
        percent = 0 if profile == "inline" else int(profile)
        if row["hits"] != (row["hits"] + row["misses"]) * percent // 100:
            raise ValueError(f"wrong cache coverage {line}")
        groups[profile][key] = row
    if "test result: ok. 1 passed" not in text or not groups:
        raise ValueError("missing completed replay")
    if time_engine is not None and bool(engines) != time_engine:
        raise ValueError(f"engine timing does not match AXION_FOLLOW_ENGINE_TIME in {path}")
    if engines:
        if engines.keys() != {(profile, key) for profile, data in groups.items() for key in data}:
            raise ValueError(f"unmatched engine times in {path}")
        for (profile, key), (calls, nanos) in engines.items():
            row = groups[profile][key]
            if calls <= 0 or calls != row["roads"] or not 0 < nanos <= row["plan"] <= row["wall"]:
                raise ValueError(f"invalid engine calls or timing for {key} profile {profile}")
            row.update(engine_calls=calls, engine=nanos, plan_minus_engine=row["plan"] - nanos)
    return groups


def combine(paths):
    """Treat separate invocations with the same settings as successive passes."""
    groups = defaultdict(dict)
    for run, path in enumerate(paths):
        for profile, data in read_log(path).items():
            for (name, mode, rep), row in data.items():
                groups[profile][name, mode, (run, rep)] = row
    return groups


def report(groups):
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("profile roads hits recovered ready eligible stalls".split()
                 + [f"{timer}_s" for timer in TIMERS]
                 + "speed_vs_cold median_pass low high".split())
    if "0" not in groups:
        raise ValueError("include the cold profile (0) for paired results")
    cold = groups["0"]
    passes = sorted({key[2] for key in cold})
    if len({key[1] for key in cold}) != 1:
        raise ValueError("use one engine per report")
    for rep in passes:
        inputs = {name: (r["roads"], r["misses"]) for (name, _, k), r in cold.items() if k == rep}
        if rep == passes[0]:
            reference = inputs
        elif inputs != reference:
            raise ValueError(f"unequal inputs in pass {rep}")
    for profile, data in groups.items():
        if data.keys() != cold.keys():
            raise ValueError(f"unpaired profile {profile}")
        for key, row in data.items():
            if (row["roads"] != cold[key]["roads"]
                    or row["hits"] + row["misses"] != cold[key]["misses"]):
                raise ValueError(f"workload changed at {key}")

        def total(field):
            return sum(r[field] for r in data.values())

        def wall(group, rep):
            return sum(r["wall"] for k, r in group.items() if k[2] == rep)

        ratios = [wall(cold, p) / wall(data, p) for p in passes]
        relative = sum(r["wall"] for r in cold.values()) / total("wall")
        out.writerow([profile, total("roads"), total("hits"), total("misses"), total("ready"),
                      0 if profile == "inline" else total("roads") - len(data), total("stalls"),
                      *(f"{total(f)/1e9:.4f}" for f in TIMERS),
                      *(f"{v:.4f}" for v in (relative, median(ratios), min(ratios), max(ratios)))])


if __name__ == "__main__":
    report(combine(sys.argv[1:]))
