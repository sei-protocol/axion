#!/usr/bin/env python3
"""Build a held-out CLOBv1 traffic schedule from the two pinned flow.py fixtures.

    python3 -B holdout.py /path/to/loads

The schedule is new. The signed calls are reused. The pinned sei-load generator
derives each nonce-zero sender from its index, independently of the workload.
Take just one frame per index in increasing order and emit no phase metadata.
"""
import argparse
import hashlib
from pathlib import Path
import random

from flow import EXPECTED, schedule
from reproduce import COUNT, ROAD, signed

# Percentage of flow-shift calls within each 500-call road. Skip the first
# eight roads, where the sources share market 1. Remaining shared books are
# disjoint, so unused credits from the other source cannot fund placeNext.
PERCENT = (
    10, 10, 10, 10, 85, 85, 85, 85,
    15, 90, 25, 75, 95, 95, 95, 95,
    98, 98, 98, 98, 10, 10, 80, 20,
    96, 96, 96, 96, 10, 90, 20, 80,
)
OUTPUT = {
    "genesis.txt": "71bd3ace232c22ba08737c5d64b0ca517d0c78690d1899889dc98b1a1f855966",
    "txs.bin": "37d6c0d3232a4b2f03d2627dcf77238418da9e83dc7101bdde0a7a1466a6b121",
}


def source(root, name):
    path = root / name
    state = (path / "genesis.txt").read_bytes()
    frames = signed(path)
    if (hashlib.sha256(state).hexdigest(),
            hashlib.sha256(b"".join(frames)).hexdigest()) != EXPECTED[name]:
        raise ValueError(f"Unpinned input {name}")
    rows = state.splitlines(keepends=True)
    accounts = [row for row in rows if row.startswith(b"A ")]
    credits = [row for row in rows if row.startswith(b"S ")]
    if len(accounts) != COUNT + 1 or len(rows) != len(accounts) + len(credits):
        raise ValueError(f"Unexpected genesis layout for {name}")
    return accounts, credits, frames


def generate(root):
    accounts, shared, cross = source(root, "flow-cross")
    other, changing, shift = source(root, "flow-shift")
    if accounts != other:
        raise ValueError("Contract or sender balances differ")
    credits = sorted(set(shared + changing))
    if len({tuple(row.split()[1:3]) for row in credits}) != len(credits):
        raise ValueError("Conflicting storage values")

    rng = random.Random(920673)
    a, b = schedule(False), schedule(True)
    selected = []
    for road, percent in enumerate(PERCENT, start=8):
        count = ROAD * percent // 100
        flags = [True] * count + [False] * (ROAD - count)
        rng.shuffle(flags)
        for i, use_shift in enumerate(flags, start=road * ROAD):
            if a[2 * i] == b[2 * i]:
                raise ValueError(f"Overlapping source markets at sender index {i}")
            selected.append(shift[i] if use_shift else cross[i])
    if len(selected) != COUNT - 8 * ROAD or len(set(selected)) != len(selected):
        raise ValueError("Unexpected count or duplicate signed frame")

    dest = root / "flow-holdout"
    parts = {"genesis.txt": b"".join(accounts + credits), "txs.bin": b"".join(selected)}
    for name, data in parts.items():
        if hashlib.sha256(data).hexdigest() != OUTPUT[name]:
            raise ValueError(f"Unexpected output content or order for {name}")
        target = dest / name
        if target.exists() and target.read_bytes() != data:
            raise FileExistsError(target)
    dest.mkdir(exist_ok=True)
    for name, data in parts.items():
        target = dest / name
        if not target.exists():
            with target.open("xb") as file:
                file.write(data)
        if target.read_bytes() != data:
            raise ValueError(f"Output verification failed for {target}")
        print(OUTPUT[name], target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    generate(parser.parse_args().fixtures)
