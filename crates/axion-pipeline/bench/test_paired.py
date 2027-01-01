"""Run with python3 -B -m unittest discover -s crates/axion-pipeline/bench."""
import csv
import io
import unittest
from contextlib import redirect_stdout
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import overlap
import pool_controls
from paired import compare, report


class PairedTests(unittest.TestCase):
    def test_duplicate_pool_orders_balance_positions_and_neighbours(self):
        for fixture in range(6):
            orders = [pool_controls.order(rep, fixture) for rep in range(4)]
            for sequence in [*orders, *zip(*orders)]:
                self.assertEqual(sorted(sequence), list(range(4)))
            adjacent = [pair for row in orders for pair in zip(row, row[1:])]
            self.assertCountEqual(adjacent, permutations(range(4), 2))
            for row in orders:
                # Each setting occupies either the outer or the inner pair.
                self.assertEqual(row[0] % 2, row[3] % 2)

    def run_controls(self, count=20000, time_overlap=False, time_pool=False, time_seal=False,
                     ignore_seal_first=False, **options):
        env = dict(AXION_FOLLOW_BENCH="loads/zipf")
        if time_overlap:
            env["AXION_FOLLOW_OVERLAP_TIME"] = "1"
        if time_seal:
            env["AXION_FOLLOW_SEAL_TIME"] = "1"
        if time_pool:
            env["AXION_FOLLOW_POOL_TIME"] = "1"
        launches = {}

        def replay(arms, directory, order):
            for label, binary, config in arms:
                profile = config["PROFILES"]
                launches[label] = (binary, config["RAYON_NUM_THREADS"], config["AXION_RECOVER_THREADS"],
                                   config["AXION_SEAL_THREADS"], profile)
                hits = count * int(profile) // 100
                with (directory / (label + ".log")).open("w") as log:
                    for rep in range(4):
                        key = f"zipf,1,{rep},{profile}"
                        log.write(f"cpu_time,{key},200\nengine_time,{key},40,40\n")
                        if config.get("AXION_FOLLOW_OVERLAP_TIME") == "1":
                            log.write(f"engine_decode_ns,{key},2\n")
                        if config.get("AXION_FOLLOW_SEAL_TIME") == "1":
                            serial = config["AXION_FOLLOW_SEAL_FIRST"] == "1" and not ignore_seal_first
                            log.write(f"engine_seal_ns,{key},{0 if serial else 6}\n")
                        if config.get("AXION_FOLLOW_POOL_TIME") == "1":
                            log.write(f"pool_time,{key},100,200,30,40,0,60\n")
                        log.write(f"overlap,{key},40,{hits},{count-hits},39,0,100,1,0,3,4,50,6,7,8,9\n")
                    log.write("test result: ok. 1 passed\n")

        with TemporaryDirectory() as work, patch("pool_controls.run_workers", replay), \
                patch("pool_controls.read_oracles", return_value={}):
            rows = list(pool_controls.run("a", Path(work) / "logs", env, **options))
        return launches, rows

    def test_pool_controls_compare_builds_at_fixed_width(self):
        default, before = self.run_controls(reverse=False)
        builds, after = self.run_controls(reverse=True, candidate_binary="b", cache_pct=37)
        self.assertEqual(list(builds), list(reversed(default)))
        for label in default:
            base = label.startswith("base")
            self.assertEqual(default[label], ("a", "9" if base else "6", "8", "8" if base else "2", "100"))
            self.assertEqual(builds[label], ("a" if base else "b", "9", "8", "8", "37"))
        self.assertEqual(len(after), 4)
        self.assertEqual(list(before[0]), list(after[0]))
        self.assertEqual(after[0]["direction"], "reverse")

    def test_seal_only_keeps_execution_width_and_exports_waits(self):
        for reverse in (False, True):
            launches, rows = self.run_controls(reverse=reverse, seal_only=3)
            for label, config in launches.items():
                width = "8" if label.startswith("base") else "3"
                self.assertEqual(config, ("a", "9", "8", width, "100"))
                for row in rows:
                    self.assertEqual([row[f"{label}_{t}_ns"] for t in
                                      ("wait_seal", "wait_plan", "first", "empty", "full")],
                                     [8, 9, 1, 0, 4])
        for bad in (dict(seal_only=0), dict(seal_only=2, candidate_binary="b")):
            with self.assertRaisesRegex(ValueError, "seal-only"):
                self.run_controls(reverse=False, **bad)

    def test_pool_controls_report_optional_decode_overlap(self):
        launches, rows = self.run_controls(reverse=False, time_overlap=True, time_pool=True)
        for row in rows:
            for label in launches:
                self.assertEqual(row[label + "_engine_decode_ns"], 2)
                self.assertEqual(row[label + "_decode_ns"], 3)
                self.assertEqual([row[f"{label}_{t}_ns"] for t in overlap.POOL_TIMERS],
                                 [100, 200, 30, 40, 0, 60])

    def test_pool_controls_export_seal_overlap_independently(self):
        for decode in (False, True):
            launches, rows = self.run_controls(reverse=False, time_seal=True, time_overlap=decode)
            for row in rows:
                for label in launches:
                    self.assertEqual(row[label + "_engine_seal_ns"], 6)
                    self.assertEqual(label + "_engine_decode_ns" in row, decode)

    def test_seal_first_checks_disjoint_execution_at_fixed_width(self):
        launches, rows = self.run_controls(reverse=True, seal_first=True)
        for label, config in launches.items():
            self.assertEqual(config, ("a", "9", "8", "8", "100"))
            for row in rows:
                self.assertEqual(row[label + "_engine_seal_ns"], 6 if label.startswith("base") else 0)
        with self.assertRaisesRegex(ValueError, "still overlaps"):
            self.run_controls(reverse=False, seal_first=True, ignore_seal_first=True)
        with self.assertRaisesRegex(ValueError, "fixed width"):
            self.run_controls(reverse=False, seal_first=True, seal_only=2)

    def test_pool_controls_validate_input_count_even_on_cache_misses(self):
        for pct in (0, 37, 100):
            with self.subTest(pct=pct), self.assertRaisesRegex(ValueError, "20,000"):
                self.run_controls(reverse=False, cache_pct=pct, count=19999)

    def run_logs(self, profiles="0,100", fault=None, passes=2, time_engine=False,
                 oracle=False, time_cpu=False, samples=False, time_overlap=False, time_pool=False,
                 time_seal=False):
        env = dict(AXION_FOLLOW_BENCH="loads/orders,loads/zipf", ROAD="5",
                   AXION_SEAL_THREADS="8", PROFILES=profiles, PASSES=str(passes))
        if time_engine:
            env["AXION_FOLLOW_ENGINE_TIME"] = "1"
        if time_cpu:
            env["AXION_FOLLOW_CPU_TIME"] = "1"
        if time_overlap:
            env["AXION_FOLLOW_OVERLAP_TIME"] = "1"
        if time_seal:
            env["AXION_FOLLOW_SEAL_TIME"] = "1"
        if time_pool:
            env["AXION_FOLLOW_POOL_TIME"] = "1"
        if oracle:
            env["AXION_FOLLOW_ORACLE"] = "1"
        launches, order, waiting = [], {}, set()

        def replay(arm, stdin):
            yield "running 1 test\n"
            for name in ("orders", "zipf"):
                if oracle and fault != "no oracles":
                    for index in range(2):
                        change = fault if (arm, name, index) == ("b", "zipf", 1) else None
                        if change == "missing road":
                            continue
                        hashes = [[i] * 32 for i in range(5)]
                        if change == "different receipt":
                            hashes[-1][-1] += 1
                        if change == "short hash":
                            hashes[0].pop()
                        if change == "invalid byte":
                            hashes[2][0] = 256
                        gas = 43 if change == "different gas" else 42
                        raw = ",".join(map(str, hashes))
                        line = f"test ... oracle,{name},{index},{gas},{raw}\n"
                        yield line
                        if change == "duplicate road":
                            yield line
                for rep in range(passes):
                    for profile in profiles.split(","):
                        key = f"{name},51,{rep},{profile}"
                        if arm == "b" and fault == "out of step":
                            key = f"other,51,{rep},{profile}"
                        waiting.add(arm)
                        yield f"test bench::overlap::signed_overlap ... ready,{key}\n"
                        self.assertEqual(waiting, {"a", "b"})
                        self.assertEqual(stdin.getvalue(), "go\n")
                        stdin.seek(0)
                        stdin.truncate()
                        waiting.remove(arm)
                        order.setdefault((name, profile, rep), []).append(arm)
                        if arm == "b" and fault == "missing":
                            continue
                        n = 9 if arm == "b" and fault == "changed" else 10
                        hits = 0 if profile == "inline" else int(profile) * n // 100
                        wall = {"a": [10, 20], "b": [9, 22]}[arm][rep]
                        if time_pool or fault == "unexpected pool":
                            timing = f"pool_time,{key},0,30000000000,40000000000,3,4,5\n"
                            if fault == "duplicate pool":
                                yield timing
                            if not ((fault == "partial pool" and rep == 0)
                                    or (fault == "one pool arm" and arm == "a")):
                                yield timing
                        if time_cpu or fault == "unexpected CPU":
                            nanos = (40 if arm == "a" else 30) * 10**9
                            if fault == "zero CPU":
                                nanos = 0
                            timing = f"cpu_time,{key},{nanos}\n"
                            if fault == "duplicate CPU":
                                yield timing
                            if not ((fault == "partial CPU" and rep == 0)
                                    or (fault == "one CPU arm" and arm == "a")):
                                yield timing
                        if time_engine and fault != "no timing":
                            calls = 1 if fault == "wrong calls" else 2
                            engine = 3 if arm == "a" else 2
                            if fault == "over plan":
                                engine = 6
                            timing = f"engine_time,{key},{calls},{engine * 10**9}\n"
                            if fault == "duplicate":
                                yield timing
                            skip = (fault == "partial" and rep == 0) or (fault == "one arm" and arm == "b")
                            if not skip:
                                yield timing
                        if time_overlap or fault == "unexpected overlap":
                            nanos = 0 if profile == "inline" else 10**9
                            timing = f"engine_decode_ns,{key},{nanos}\n"
                            if fault == "duplicate overlap":
                                yield timing
                            if not ((fault == "partial overlap" and rep == 0)
                                    or (fault == "one overlap arm" and arm == "a")):
                                yield timing
                        if time_seal or fault == "unexpected seal":
                            timing = f"engine_seal_ns,{key},{2 * 10**9}\n"
                            if fault == "duplicate seal":
                                yield timing
                            if not ((fault == "partial seal" and rep == 0)
                                    or (fault == "one seal arm" and arm == "a")):
                                yield timing
                        yield (f"overlap,{key},2,{hits},{n-hits},1,0,{wall * 10**9},"
                               f"1,0,{3 * 10**9},4,{5 * 10**9},{2 * 10**9},7,8,9\n")
            waiting.add(arm)  # Exited workers are idle too.
            if fault != "incomplete":
                yield "test result: ok. 1 passed\n"

        def fake_process(cmd, env, **kwargs):
            self.assertEqual(env["AXION_FOLLOW_STEP"], "1")
            launches.append((cmd[0], env["AXION_SEAL_THREADS"]))
            proc = MagicMock()
            proc.__enter__.return_value = proc
            proc.wait.return_value = 0
            proc.stdin = io.StringIO()
            proc.stdout = replay(cmd[0], proc.stdin)
            return proc

        with TemporaryDirectory() as work, patch("paired.subprocess.Popen", fake_process):
            logs = Path(work) / "logs"
            try:
                runs = compare("a", "b", logs, env, {"AXION_SEAL_THREADS": "4"}, samples=samples)
            except ValueError:
                self.assertFalse((logs / "samples.csv").exists())
                raise
            self.assertEqual(len(list(logs.glob("*.log"))), 2)
            self.assertEqual((logs / "samples.csv").exists(), samples)
            if samples:
                with (logs / "samples.csv").open() as out:
                    pairs = list(csv.DictReader(out))
                self.assertEqual(len(pairs), len(order))
                for pair in pairs:
                    key = pair["fixture"], pair["profile"], int(pair["pass"])
                    label = {"a": "base", "b": "candidate"}[order[key][0]]
                    self.assertEqual(pair["first"], label)
                    self.assertEqual(pair["base_wall_ns"], str((10, 20)[key[2]] * 10**9))
                    self.assertEqual(pair["candidate_wall_ns"], str((9, 22)[key[2]] * 10**9))
                    self.assertEqual(pair.get("base_cpu_ns"), str(40 * 10**9) if time_cpu else None)
                    self.assertEqual(pair.get("candidate_engine_ns"), str(2 * 10**9) if time_engine else None)
                    expected = "0" if pair["profile"] == "inline" else str(10**9)
                    self.assertEqual(pair.get("base_engine_decode_ns"), expected if time_overlap else None)
                    for arm in ("base", "candidate"):
                        self.assertEqual(pair.get(arm + "_engine_seal_ns"), "2000000000" if time_seal else None)
                        self.assertEqual(pair.get(arm + "_recover_cpu_ns"), "40000000000" if time_pool else None)
        self.assertEqual(launches, [("a", "8"), ("b", "4")])
        for name in ("orders", "zipf"):
            for profile in profiles.split(","):
                self.assertEqual(order[name, profile, 0], order[name, profile, 1][::-1])
        stream = io.StringIO()
        report(runs, stream)
        return {(r["profile"], r["field"]): r for r in csv.DictReader(stream.getvalue().splitlines())}

    def test_matched_totals_keep_slower_pass(self):
        rows = self.run_logs()
        wall = rows["0", "wall_s"]
        self.assertEqual((wall["change_pct"], wall["lower_pairs"], wall["pairs"]), ("3.33", "1", "2"))
        self.assertEqual((wall["omit_one_low_pct"], wall["omit_one_high_pct"]), ("-10.00", "10.00"))
        self.assertEqual(rows["100", "hits"]["candidate"], "40")
        self.assertEqual(rows["0", "empty_s"]["change_pct"], "")
        self.assertNotIn(("0", "engine_s"), rows)
        self.assertNotIn(("0", "cpu_s"), rows)
        self.assertNotIn(("0", "exec_cpu_s"), rows)

    def test_worker_times_are_independent_and_can_exceed_wall_time(self):
        rows = self.run_logs(time_pool=True, samples=True)
        self.assertEqual(rows["0", "exec_cpu_s"]["base"], "0.000000")
        self.assertEqual(rows["0", "exec_wait_s"]["candidate"], "120.000000")
        self.assertEqual(rows["100", "recover_cpu_s"]["base"], "160.000000")
        for fault in ("duplicate pool", "partial pool", "one pool arm", "unexpected pool"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "pool"):
                self.run_logs(fault=fault, time_pool=fault != "unexpected pool", samples=True)

    def test_standalone_worker_times_require_all_six_counters(self):
        with TemporaryDirectory() as work:
            old, new = (Path(work) / name for name in ("old.log", "new.log"))
            key = "pool_time,1,0,0"
            sample = (f"overlap,{key},2,0,10,1,0,100,1,0,3,4,50,6,7,8,9\n"
                      "test result: ok. 1 passed\n")
            old.write_text(sample)
            new.write_text(f"test ... pool_time,{key},1,2,3,4,5,6000000000\n" + sample)
            with redirect_stdout(io.StringIO()) as output:
                overlap.report(overlap.combine([new]))
            self.assertEqual(next(csv.DictReader(output.getvalue().splitlines()))["seal_wait_s"], "6.0000")
            with self.assertRaisesRegex(ValueError, "pool"):
                overlap.report(overlap.combine([old, new]))
            for counters in ("1,2,3,4,5", "1,2,3,4,5,6,7", "1,2,-3,4,5,6", "1,2,3,4,x,6"):
                new.write_text(f"pool_time,{key},{counters}\n" + sample)
                with self.subTest(counters=counters), self.assertRaisesRegex(ValueError, "pool"):
                    overlap.read_log(new)

    def test_cpu_time_can_exceed_wall_time(self):
        for engine in (False, True):
            rows = self.run_logs(time_cpu=True, time_engine=engine)
            cpu = rows["100", "cpu_s"]
            self.assertEqual((cpu["base"], cpu["candidate"]), ("160.000000", "120.000000"))
            self.assertEqual((cpu["change_pct"], cpu["lower_pairs"]), ("-25.00", "2"))

    def test_sample_file_preserves_pairs_and_requires_successful_checks(self):
        self.run_logs(samples=True)
        self.run_logs("100,0", time_engine=True, time_cpu=True, samples=True, oracle=True)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.run_logs(samples=True, oracle=True, fault="different receipt")

    def test_reject_incomplete_or_invalid_cpu_times(self):
        for fault in ("duplicate CPU", "zero CPU", "partial CPU", "one CPU arm", "unexpected CPU"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "CPU"):
                self.run_logs(fault=fault, time_cpu=fault != "unexpected CPU")

    def test_overlap_auto_detects_cpu_and_rejects_mixed_coverage(self):
        with TemporaryDirectory() as work:
            old, new = (Path(work) / name for name in ("old.log", "new.log"))
            # A fixture named after a timer is still an ordinary fixture.
            raw = ("overlap,cpu_time,1,0,0,2,0,10,1,0,100,1,0,3,4,50,6,7,8,9\n"
                   "test result: ok. 1 passed\n")
            old.write_text(raw)
            new.write_text("test ... cpu_time,cpu_time,1,0,0,2000000000\n" + raw)
            for path in (old, new):
                with redirect_stdout(io.StringIO()) as output:
                    overlap.report(overlap.combine([path]))
                row = next(csv.DictReader(output.getvalue().splitlines()))
                self.assertEqual(row.get("cpu_s"), "2.0000" if path == new else None)
            with self.assertRaisesRegex(ValueError, "CPU"):
                overlap.report(overlap.combine([old, new]))

    def test_engine_times(self):
        rows = self.run_logs(time_engine=True)
        self.assertEqual(rows["0", "engine_calls"]["candidate"], "8")
        self.assertEqual(rows["100", "engine_s"]["base"], "12.000000")
        self.assertEqual(rows["100", "engine_s"]["change_pct"], "-33.33")
        self.assertEqual(rows["100", "plan_minus_engine_s"]["candidate"], "12.000000")

    def test_reject_incomplete_or_invalid_engine_times(self):
        for fault in ("no timing", "partial", "one arm", "duplicate", "wrong calls", "over plan"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.run_logs(fault=fault, time_engine=True)

    def test_paired_engine_decode_overlap(self):
        rows = self.run_logs("0,inline", time_engine=True, time_cpu=True, time_overlap=True, samples=True)
        self.assertEqual(rows["0", "engine_decode_s"]["candidate"], "4.000000")
        self.assertEqual(rows["inline", "engine_decode_s"]["base"], "0.000000")
        with self.assertRaisesRegex(ValueError, "requires AXION_FOLLOW_ENGINE_TIME"):
            self.run_logs(time_overlap=True)
        for fault in ("duplicate overlap", "partial overlap", "one overlap arm", "unexpected overlap"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "overlap"):
                self.run_logs(time_engine=True, time_overlap=fault != "unexpected overlap", fault=fault)

    def test_paired_engine_seal_overlap(self):
        for decode in (False, True):
            rows = self.run_logs("0,inline", time_engine=True, time_seal=True, time_overlap=decode, samples=True)
            self.assertEqual(rows["inline", "engine_seal_s"]["candidate"], "8.000000")
            self.assertEqual(("0", "engine_decode_s") in rows, decode)
        with self.assertRaisesRegex(ValueError, "AXION_FOLLOW_SEAL_TIME=1 requires AXION_FOLLOW_ENGINE_TIME"):
            self.run_logs(time_seal=True)
        for fault in ("duplicate seal", "partial seal", "one seal arm", "unexpected seal"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "overlap"):
                self.run_logs(time_engine=True, time_seal=fault != "unexpected seal", fault=fault, samples=True)

    def test_standalone_seal_checks_both_intervals_and_mixed_logs(self):
        with TemporaryDirectory() as work:
            old, new = (Path(work) / name for name in ("old.log", "new.log"))
            key = "engine_seal_ns,1,0,0"
            sample = (f"overlap,{key},2,0,10,1,0,5000000000,1,0,3,4,3000000000,2000000000,7,8,9\n"
                      "test result: ok. 1 passed\n")
            engine = f"engine_time,{key},2,1000000000\n"
            timing = f"test ... engine_seal_ns,{key},1000000000\n"
            old.write_text(engine + sample)
            new.write_text(timing + engine + sample)
            with redirect_stdout(io.StringIO()) as output:
                overlap.report(overlap.combine([new]))
            self.assertEqual(next(csv.DictReader(output.getvalue().splitlines()))["engine_seal_s"], "1.0000")
            with self.assertRaisesRegex(ValueError, "engine/seal"):
                overlap.report(overlap.combine([old, new]))
            for invalid in (timing + sample, timing + engine + sample.replace("2000000000", "1"),
                            timing + engine.replace("1000000000", "1") + sample,
                            timing.replace("1000000000", "-1") + engine + sample):
                new.write_text(invalid)
                with self.assertRaisesRegex(ValueError, "overlap"):
                    overlap.read_log(new)

    def test_standalone_overlap_checks_both_intervals_and_profile(self):
        with TemporaryDirectory() as work:
            old, new = (Path(work) / name for name in ("old.log", "new.log"))
            key = "a,1,0,0"
            sample = (f"overlap,{key},2,0,10,1,0,5000000000,1,0,2000000000,4,3000000000,6,7,8,9\n"
                      "test result: ok. 1 passed\n")
            engine = f"engine_time,{key},2,1000000000\n"
            timing = f"test ... engine_decode_ns,{key},1000000000\n"
            old.write_text(engine + sample)
            new.write_text(timing + engine + sample)
            with redirect_stdout(io.StringIO()) as output:
                overlap.report(overlap.combine([new]))
            self.assertEqual(next(csv.DictReader(output.getvalue().splitlines()))["engine_decode_s"], "1.0000")
            with self.assertRaisesRegex(ValueError, "overlap"):
                overlap.report(overlap.combine([old, new]))
            for invalid in (timing + sample, timing + engine + sample.replace("2000000000", "1"),
                            timing + engine.replace("1000000000", "1") + sample,
                            timing.replace("1000000000", "-1") + engine + sample,
                            (timing + engine + sample).replace(key, "a,1,0,inline")):
                new.write_text(invalid)
                with self.assertRaisesRegex(ValueError, "overlap"):
                    overlap.read_log(new)

    def test_warm_only(self):
        self.assertEqual(self.run_logs("100")["100", "misses"]["base"], "0")

    def test_sequential_oracles_checked_once_per_road(self):
        self.assertEqual(self.run_logs(oracle=True, time_engine=True),
                         self.run_logs(time_engine=True))

    def test_reject_incomplete_or_different_sequential_oracles(self):
        for fault in ("no oracles", "missing road", "duplicate road", "different gas",
                      "different receipt", "short hash", "invalid byte"):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, "oracle|mismatch"):
                self.run_logs(fault=fault, oracle=True)

    def test_reject_incomplete_or_changed_inputs(self):
        for fault in ("out of step", "missing", "changed", "incomplete"):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.run_logs(fault=fault)

    def test_require_even_passes(self):
        with self.assertRaises(ValueError):
            self.run_logs(passes=3)
