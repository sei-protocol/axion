"""Alternate two instrumented frontier builds, one road at a time."""
import csv
import os
import re
import subprocess
import sys
from contextlib import ExitStack


def compare(binaries, args):
    env = dict(os.environ, FRONTIER_STEP="1", PAIRED="1")
    env.pop("RECOVERY_ONLY", None)
    with ExitStack() as stack:
        workers = []
        for binary in binaries:
            proc = subprocess.Popen(
                [binary, *args], env=env, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, text=True,
            )
            workers.append(stack.enter_context(proc))
            # Kill a waiting peer on errors before Popen.__exit__ waits for it.
            stack.callback(proc.kill)
        headers = [worker.stdout.readline().strip() for worker in workers]
        if headers[0] != headers[1] or not headers[0].startswith("name,rep,arm,road,"):
            raise ValueError(f"mismatched headers {headers}")
        writer = csv.writer(sys.stdout, lineterminator="\n")
        header = headers[0].split(",")
        writer.writerow(["build", "position", *header])
        ready = [worker.stdout.readline() for worker in workers]
        count = 0
        while any(ready):
            if ready[0] != ready[1] or not ready[0].startswith("ready,"):
                raise ValueError(f"workers out of step {ready}")
            previous = None
            _, rep, road = ready[0].strip().split(",")
            first = (int(rep) + int(road)) % 2
            for pos, index in enumerate((first, 1 - first)):
                worker = workers[index]
                print("go", file=worker.stdin, flush=True)
                row = worker.stdout.readline().strip().split(",")
                check = worker.stdout.readline().strip()
                if (len(row) != len(header) or row[1:4] != [rep, args[-1], road]
                        or not re.fullmatch(r"check(,[0-9a-f]{64}){5}", check)):
                    raise ValueError(f"bad response {row} {check}")
                # Workload, pass, arm, height, receipt counts, gas and five hashes.
                identity = (row[:7], check)
                if previous is not None and identity != previous:
                    raise ValueError(f"divergence {previous} vs {identity}")
                previous = identity
                writer.writerow([("base", "candidate")[index], pos, *row])
                # Wait until this build is idle before starting the other one.
                ready[index] = worker.stdout.readline()
            count += 1
        for worker in workers:
            if worker.wait():
                raise RuntimeError(f"worker failed {worker.args}")
        if not count:
            raise ValueError("no samples")


if __name__ == "__main__":
    if len(sys.argv) != 9 or "," in sys.argv[-1]:
        sys.exit("stages.py BASE CANDIDATE FIXTURES N ROAD THREADS PASSES ARM")
    compare(sys.argv[1:3], sys.argv[3:])
