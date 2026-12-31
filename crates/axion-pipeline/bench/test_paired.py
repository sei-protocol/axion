"""Run with python3 -B -m unittest discover -s crates/axion-pipeline/bench."""
import csv
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from paired import compare, report


class PairedTests(unittest.TestCase):
    def run_logs(self, profiles="0,100", fault=None, passes=2, time_engine=False, oracle=False):
        env = dict(AXION_FOLLOW_BENCH="loads/orders,loads/zipf", ROAD="5",
                   AXION_SEAL_THREADS="8", PROFILES=profiles, PASSES=str(passes))
        if time_engine:
            env["AXION_FOLLOW_ENGINE_TIME"] = "1"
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
                        hits = int(profile) * n // 100
                        wall = {"a": [10, 20], "b": [9, 22]}[arm][rep]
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
                        yield (f"overlap,{key},2,{hits},{n-hits},1,0,{wall * 10**9},"
                               f"1,0,3,4,{5 * 10**9},6,7,8,9\n")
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
            runs = compare("a", "b", logs, env, {"AXION_SEAL_THREADS": "4"})
            self.assertEqual(len(list(logs.glob("*.log"))), 2)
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
