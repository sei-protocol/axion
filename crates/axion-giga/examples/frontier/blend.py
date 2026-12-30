"""Mix shared and private signed inputs *within* roads at five load levels."""
import argparse
import hashlib
from pathlib import Path
import random

from reproduce import HASHES, ROAD, signed


def generate(fixtures, dest, holdout):
    rng = random.Random(5467 if holdout else 3861)
    levels = ([5, 15, 35, 60, 85] if holdout else [10, 25, 50, 75, 90]) * 8
    rng.shuffle(levels)
    flags = []
    for percent in levels:
        count = ROAD * percent // 100
        selection = [True] * count + [False] * (ROAD - count)
        rng.shuffle(selection)
        flags.extend(selection)
    for left, right, name in [
        ("erc20-disjoint", "erc20-shared", "blend-erc20"),
        ("clob", "clob-shared", "blend-clob"),
    ]:
        for folder in (left, right):
            for file in ("genesis.txt", "txs.bin"):
                data = (fixtures / folder / file).read_bytes()
                if hashlib.sha256(data).hexdigest() != HASHES[f"{folder}/{file}"]:
                    raise ValueError(f"Unexpected fixture {folder}/{file}")
        state = (fixtures / left / "genesis.txt").read_bytes()
        if state != (fixtures / right / "genesis.txt").read_bytes():
            raise ValueError("Genesis mismatch")
        private, shared = signed(fixtures / left), signed(fixtures / right)
        raw = b"".join(b if mix else a for a, b, mix in zip(private, shared, flags, strict=True))
        out = dest / name
        out.mkdir(parents=True, exist_ok=True)
        for part, data in [("genesis.txt", state), ("txs.bin", raw),
                           ("percent.txt", (" ".join(map(str, levels)) + "\n").encode())]:
            file = out / part
            if file.exists():
                if data != file.read_bytes():
                    raise FileExistsError(file)
            else:
                with file.open("xb") as target:
                    target.write(data)
        signed(out)
    print("Shared percentages by road", *levels)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--holdout", action="store_true")
    args = parser.parse_args()
    generate(args.fixtures, args.dest, args.holdout)
