#!/usr/bin/env python3
"""Signed cross-selector order flow on the pinned sei-load CLOBv1 runtime.

Run with Go 1.27.5, the checkout used for reproduce.py and a fixture root.
    python3 -B flow.py /path/to/sei-load /path/to/loads

Each sender appears once with nonce zero. The first 4-byte selector varies
within each shared book, so selector plus market splits real dependencies.
placeNext receives the normal automatic funding. Explicit place calls need
available balances, seeded through the contract's balance layout at genesis.
They bid 90 or ask 100 for one unit. No runtime or ABI changes are made.

flow-cross has four shared books in each 500-transaction road. flow-shift
uses fresh market IDs every eight roads and adds private placeNext orders.
All scheduling phases are implicit in the ordered signed calls.
"""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tempfile

from reproduce import COUNT, ROAD, build, signed, source_copy

# (shared books, private calls per road). Zero denotes sender-private markets.
PHASES = ((1, 100), (4, 180), (8, 36), (4, 260), (1, 20))
EXPECTED = {
    "flow-cross": (
        "749723444367a857aa82aa907f8f5d26e1b10053664e98e0e74c04a06fd6658b",
        "c3ac56e2efe706b9395de5023f5db90f3a5d71229e784db601a294ffddaaf822",
    ),
    "flow-shift": (
        "7f944abb88b27b48f6c7fd6eaa1769a5674fc40c7998bcce5404e0e300403de3",
        "5b08628f82d3156e2b78ec9e57aadb557db4bdc3afb73208a008fd19a3e93dd0",
    ),
}


def schedule(shift):
    rng = random.Random(573211 if shift else 644828)
    stream = bytearray()
    for road in range(COUNT // ROAD):
        phase = road // 8
        books, private = PHASES[phase] if shift else (4, 0)
        first = 1 + (phase * 8 if shift else 0)
        calls = [(0, 0)] * private
        for i in range(ROAD - private):
            turn, book = divmod(i, books)
            # Alternate selectors in each book, then shuffle the entire road.
            explicit = (turn + book + road) % 2
            side = (turn // 2 + book + road) % 2
            calls.append((first + book, 1 + side if explicit else 0))
        rng.shuffle(calls)
        for market, action in calls:
            stream.extend((market, action))
    if len(stream) != 2 * COUNT:
        raise ValueError("Unexpected call count")
    return stream


def replace(path, changes):
    text = path.read_text()
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError(f"Unexpected source for {path.name}")
        text = text.replace(old, new)
    path.write_text(text)


def generator(src, tmp):
    source_copy(src, tmp)
    replace(tmp / "cmd/offline-inputs/main.go", [
        ("return func(key *ecdsa.PrivateKey, _ common.Address)", '''calls, err := os.ReadFile("calls.bin")
        if err != nil { return nil, err }
        return func(key *ecdsa.PrivateKey, _ common.Address)'''),
        ("return s.BuildPlace(key, 0, 0)", '''market, action := uint64(calls[0]), calls[1]
            calls = calls[2:]
            if action != 0 {
                base, quote := offline.CLOBBalanceSlots(market, crypto.PubkeyToAddress(key.PublicKey))
                credit := common.BigToHash(big.NewInt(1000000))
                state.SetState(cfg.CLOBContract, base, credit)
                state.SetState(cfg.CLOBContract, quote, credit)
            }
            return s.BuildPlace(key, 0, market, action)'''),
    ])
    replace(tmp / "generator/offline/clob.go", [
        ("nonce uint64, market uint64)", "nonce uint64, market uint64, action byte)"),
        ('data, err := s.contract.Pack("placeNext", new(big.Int).SetUint64(market))',
         '''id := new(big.Int).SetUint64(market)
    var data []byte
    var err error
    if action == 0 {
        data, err = s.contract.Pack("placeNext", id)
    } else {
        price := int64(90)
        if action == 2 { price = 100 }
        data, err = s.contract.Pack("place", id, action == 1, big.NewInt(price), big.NewInt(1))
    }'''),
    ])
    return build(tmp, "flow")


def generate(src, dest, tmp):
    binary = generator(src, tmp)
    pending = []
    for name, hashes in EXPECTED.items():
        (tmp / "calls.bin").write_bytes(schedule(name == "flow-shift"))
        subprocess.run([binary, "-kind", "clob", "-senders", str(COUNT),
                        "-out", tmp / name], cwd=tmp, check=True)
        signed(tmp / name)
        for part, digest in zip(("genesis.txt", "txs.bin"), hashes, strict=True):
            target = dest / name / part
            data = (tmp / name / part).read_bytes()
            actual = hashlib.sha256(data).hexdigest()
            if actual != digest:
                raise ValueError(f"Unexpected digest for {name}/{part}")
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
