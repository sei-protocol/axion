"""Summarise the signed_overlap test log. Run the test in isolation."""
import csv
import re
import sys
from collections import defaultdict
from statistics import median


TIMERS = "wall first empty decode full plan seal apply wait_seal wait_plan".split()
POOL_TIMERS = ("exec_cpu", "exec_wait", "recover_cpu", "recover_wait", "seal_cpu", "seal_wait")
RECORD = re.compile(r"(?:^|\s)(cpu_time|engine_time|engine_decode_ns|engine_seal_ns|pool_time|overlap),")


def read_log(path, *, time_engine=None, time_cpu=None, time_overlap=None, time_pool=None,
             time_seal=None):
    """Auto-detect optional timers, or require a setting on every replay."""
    groups = defaultdict(dict)
    engines = {}
    cpu = {}
    intersections = {"engine_decode_ns": {}, "engine_seal_ns": {}}
    pools = {}
    fields = "roads hits misses ready stalls".split() + TIMERS
    with open(path) as stream:
        text = stream.read()
    for line in text.splitlines():
        # The test runner can prefix a record. A fixture name can also
        # match a timer name, so only recognise a marker at a word start.
        match = RECORD.search(line)
        if not match:
            continue
        marker, payload = match[1], line[match.end():]
        if marker == "pool_time":
            name, mode, rep, profile, *values = payload.split(",")
            sample = profile, (name, mode, int(rep))
            # Both CPU and run-queue delay sum over workers and can exceed wall time.
            if (sample in pools or len(values) != len(POOL_TIMERS)
                    or not all(v.isdecimal() for v in values)):
                raise ValueError(f"duplicate or invalid pool timing {line}")
            pools[sample] = dict(zip(POOL_TIMERS, map(int, values)))
            continue
        if marker in intersections:
            name, mode, rep, profile, nanos = payload.split(",")
            sample = profile, (name, mode, int(rep))
            if sample in intersections[marker] or not nanos.isdecimal():
                raise ValueError(f"duplicate or invalid overlap {line}")
            intersections[marker][sample] = int(nanos)
            continue
        if marker == "cpu_time":
            name, mode, rep, profile, nanos = payload.split(",")
            sample = profile, (name, mode, int(rep))
            if sample in cpu or int(nanos) <= 0:
                raise ValueError(f"duplicate or invalid CPU time {line}")
            cpu[sample] = int(nanos)
            continue
        if marker == "engine_time":
            name, mode, rep, profile, calls, nanos = payload.split(",")
            sample = profile, (name, mode, int(rep))
            if sample in engines:
                raise ValueError(f"duplicate engine time {line}")
            engines[sample] = int(calls), int(nanos)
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
    samples = {(profile, key) for profile, data in groups.items() for key in data}
    if time_cpu is not None and bool(cpu) != time_cpu:
        raise ValueError(f"CPU timing does not match AXION_FOLLOW_CPU_TIME in {path}")
    if cpu:
        if cpu.keys() != samples:
            raise ValueError(f"unmatched CPU times in {path}")
        for (profile, key), nanos in cpu.items():
            # CPU time sums work across threads and can exceed wall time.
            groups[profile][key]["cpu"] = nanos
    if time_engine is not None and bool(engines) != time_engine:
        raise ValueError(f"engine timing does not match AXION_FOLLOW_ENGINE_TIME in {path}")
    if engines:
        if engines.keys() != samples:
            raise ValueError(f"unmatched engine times in {path}")
        for (profile, key), (calls, nanos) in engines.items():
            row = groups[profile][key]
            if calls <= 0 or calls != row["roads"] or not 0 < nanos <= row["plan"] <= row["wall"]:
                raise ValueError(f"invalid engine calls or timing for {key} profile {profile}")
            row.update(engine_calls=calls, engine=nanos, plan_minus_engine=row["plan"] - nanos)
    for stage, required, flag in (("decode", time_overlap, "AXION_FOLLOW_OVERLAP_TIME"),
                                  ("seal", time_seal, "AXION_FOLLOW_SEAL_TIME")):
        times = intersections[f"engine_{stage}_ns"]
        if required is not None and bool(times) != required:
            raise ValueError(f"engine/{stage} overlap timing does not match {flag} in {path}")
        if times and (not engines or times.keys() != samples):
            raise ValueError(f"unmatched engine/{stage} overlap in {path}")
        for (profile, key), nanos in times.items():
            row = groups[profile][key]
            inline_decode = stage == "decode" and profile == "inline"
            if not 0 <= nanos <= min(row["engine"], row[stage]) or (inline_decode and nanos):
                raise ValueError(f"invalid engine/{stage} overlap for {key} profile {profile}")
            row[f"engine_{stage}"] = nanos
    if time_pool is not None and bool(pools) != time_pool:
        raise ValueError(f"pool timing does not match AXION_FOLLOW_POOL_TIME in {path}")
    if pools:
        if pools.keys() != samples:
            raise ValueError(f"unmatched pool times in {path}")
        for (profile, key), counters in pools.items():
            groups[profile][key].update(counters)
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
    timers = TIMERS.copy()
    for fields, label in ((("cpu",), "CPU"), (("engine_decode",), "engine/decode overlap"),
                          (("engine_seal",), "engine/seal overlap"), (POOL_TIMERS, "pool")):
        settings = {fields[0] in row for data in groups.values() for row in data.values()}
        if len(settings) > 1:
            raise ValueError(f"cannot combine replays with and without {label} timing")
        if True in settings:
            timers.extend(fields)
    out = csv.writer(sys.stdout, lineterminator="\n")
    out.writerow("profile roads hits recovered ready eligible stalls".split()
                 + [f"{timer}_s" for timer in timers]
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
                      *(f"{total(f)/1e9:.4f}" for f in timers),
                      *(f"{v:.4f}" for v in (relative, median(ratios), min(ratios), max(ratios)))])


if __name__ == "__main__":
    report(combine(sys.argv[1:]))
