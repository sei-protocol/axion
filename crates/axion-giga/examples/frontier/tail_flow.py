#!/usr/bin/env python3
"""Generate two signed CLOBv1 order streams with the pinned flow.py tooling.

    python3 -B tail_flow.py /path/to/sei-load /path/to/loads

Each stream uses the same 20,000 nonce-zero senders. Markets are nonzero.
The first schedule fixes the number of short queues in every 500 orders.
The second samples markets and actions independently, without conditioning
on queue lengths. Only genesis and signed calls reach the executor.
"""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tempfile

from flow import generator
from reproduce import COUNT, ROAD, signed

EXPECTED = {
    "flow-tail": (
        "2870f2350a1c3703b6b69bacd61260015f7959a770461632e4de0d28a8b49dd8",
        "dd0a183dc42f0e90057caa127558414b52204b7ec1054a2bfe7c7e4377b68363",
    ),
    "flow-zipf": (
        "ee1b027886a731d5ae97a69a52468c83c9e35ad8790a2113db64a9a20658b14e",
        "471ca36b728be8530ce4443e71093da89cca94b90223d0ebf22c809730c33e70",
    ),
}


def tail():
    rng = random.Random(831417)
    for road in range(COUNT // ROAD):
        # Rotate the extra calls between markets. Each repeated market
        # contains both placeNext and place before shuffling senders.
        calls = []
        for market in range(1, 89):
            if market <= 8:
                depth = 37 + (market + road) % 2
            else:
                depth = 2 + (market + road) % 2
            offset = rng.randrange(4)
            for i in range(depth):
                action = (0, 1, 0, 2)[(i + offset) % 4]
                calls.append((market, action))
        if len(calls) != ROAD:
            raise ValueError("Unexpected order count per road")
        rng.shuffle(calls)
        yield from calls


def zipf():
    rng = random.Random(903761)
    ranks = range(1, 101)
    markets = rng.choices(ranks, weights=[1 / rank for rank in ranks], k=COUNT)
    for market in markets:
        yield market, rng.choice((0, 0, 1, 2))


def generate(src, dest, tmp):
    binary = generator(src, tmp)
    pending = []
    for name, calls in (("flow-tail", tail()), ("flow-zipf", zipf())):
        stream = bytes(value for pair in calls for value in pair)
        if len(stream) != 2 * COUNT or 0 in stream[::2]:
            raise ValueError(f"Invalid order schedule for {name}")
        (tmp / "calls.bin").write_bytes(stream)
        subprocess.run([binary, "-kind", "clob", "-senders", str(COUNT),
                        "-out", tmp / name], cwd=tmp, check=True)
        signed(tmp / name)
        for part, digest in zip(("genesis.txt", "txs.bin"), EXPECTED[name], strict=True):
            data = (tmp / name / part).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"Unexpected digest for {name}/{part}")
            target = dest / name / part
            if target.exists() and target.read_bytes() != data:
                raise FileExistsError(target)
            pending.append((target, data, digest))
    for target, data, digest in pending:
        target.parent.mkdir(exist_ok=True, parents=True)
        if not target.exists():
            with target.open("xb") as f:
                f.write(data)
        print(digest, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    version = subprocess.check_output(["go", "version"], text=True).split()
    if len(version) < 3 or version[2] != "go1.27.5":
        raise RuntimeError("Use Go 1.27.5")
    with tempfile.TemporaryDirectory() as work:
        generate(args.checkout.resolve(), args.output.resolve(), Path(work))
