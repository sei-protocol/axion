#!/usr/bin/env python3
"""Signed, multiple-market CLOB controls for the Axion frontier experiment.

Run after setting up the same pinned sei-load checkout and Go 1.27.5 as
reproduce.py. No prior fixture generation is required.

    python3 markets.py /path/to/sei-load /path/to/loads

clob-2, clob-4 and clob-8 preserve the sender order, funding, contract and gas
of the signed reference CLOB fixture. Each sender places one order in one of
k shared markets, numbered 1..k (market 0 is private). One seeded permutation
of the 20,000 sender indices determines all three schedules. Taking each
rank modulo k keeps each market equally loaded across the full sequence
and makes the smaller schedules exact merges of the larger ones. Local
per-road counts fluctuate. No market labels are passed to the scheduler.
"""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tempfile

from reproduce import COUNT, HASHES, build, signed, source_copy

SEED = 681321
EXPECTED = {
    2: "a378299d48797ee13a327ce37666c62643b2dfa03d7ef39b6d746c663bb3b95e",
    4: "a617491a4d6fbfa366a9ae957bd4169d88179b64d420d9e028fadfbb41d2bdce",
    8: "684e1ec1c1872a2be56a1bd3a5ec20a68c7f1b758f1a957176014bee7732c870",
}


def generator(src, tmp):
    source_copy(src, tmp)
    main = tmp / "cmd/offline-inputs/main.go"
    s = main.read_text()
    # The temporary binary reads one byte per sender from its working directory.
    start = "return func(key *ecdsa.PrivateKey, _ common.Address)"
    place = "return s.BuildPlace(key, 0, 0)"
    if s.count(start) != 1 or s.count(place) != 1:
        raise ValueError("Unexpected CLOB generator")
    s = s.replace(start, '''markets, err := os.ReadFile("markets.bin")
        if err != nil { return nil, err }
        i := 0
        ''' + start)
    s = s.replace(place, '''market := markets[i]
            i++
            return s.BuildPlace(key, 0, uint64(market))''')
    main.write_text(s)
    return build(tmp, "markets")


def generate(src, dest, tmp):
    binary = generator(src, tmp)
    ranks = list(range(COUNT))
    random.Random(SEED).shuffle(ranks)
    pending = []
    for k, expected in EXPECTED.items():
        name = f"clob-{k}"
        ids = bytes(1 + rank % k for rank in ranks)
        (tmp / "markets.bin").write_bytes(ids)
        subprocess.run([binary, "-kind", "clob", "-senders", str(COUNT),
                        "-out", tmp / name], cwd=tmp, check=True)
        signed(tmp / name)
        for part, digest in (("genesis.txt", HASHES["clob/genesis.txt"]), ("txs.bin", expected)):
            source = tmp / name / part
            target = dest / name / part
            data = source.read_bytes()
            actual = hashlib.sha256(data).hexdigest()
            if actual != digest:
                raise ValueError(f"Unexpected digest for {source}")
            if target.exists() and target.read_bytes() != data:
                raise FileExistsError(target)
            pending.append((target, data, actual))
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
