"""Extend reproduce.py's signed ERC-20 fixtures with eight recipient schedules."""
import argparse
import hashlib
from pathlib import Path
import random
import tempfile

from reproduce import COUNT, HASHES, ROAD, build, generate, signed, source_copy


TX_HASHES = {
    "multi-quarter": "f7c5f8813a163be3509310f6e65c4009c59f5b09866785408fa200b824671e3c",
    "multi-burst": "fcefa3eebb4db3cc9c89c514e74b295de90b560e32fbd030aa0098e8561201da",
    "multi-late": "aaa48e157072a69901729a32eb884c1c485fa9cb061ee4f97be0f9243a266d21",
    "multi-2": "24600cc4e413566eec461424c79271239fa60c3507ec6aafccd9b329e899fede",
    "multi-8": "1dae00c032b17ccba523220108799d786e68b4aab914744397fdd0fd533cac0b",
    "multi-16": "796678cf650a054600072bd5f50c0c884b506ff611c53e80a15dc39c1d155a8a",
    "skew-2": "31f71095600f6a21aa0b7e78a665c2b621095770def65283eeba7fbad5bf3211",
    "skew-8": "e6f89a2a945c0e6f84615957ff8c365403ff98c4fbf2cef5ac59cce62f7dfad3",
}


def mixtures(shared, distinct):
    """Keep 125, 425 or 400 calls on one recipient in each road of 500."""
    rng = random.Random(487319)
    quarter, burst, late = [], [], []
    for start in range(0, COUNT, ROAD):
        indices = list(range(start, start + ROAD))
        quarter.extend(shared[i] if j % 4 == 0 else distinct[i] for j, i in enumerate(indices))
        runs, gaps = [160, 16, 92, 55, 102], [7, 21, 13, 29, 5]
        rng.shuffle(runs)
        rng.shuffle(gaps)
        flags = [flag for a, b in zip(runs, gaps) for flag in [True] * a + [False] * b]
        burst.extend(shared[i] if hot else distinct[i] for i, hot in zip(indices, flags, strict=True))
        # Sender zero pays the shared recipient in both fixtures. Move it
        # past the first 100 calls so the opening is genuinely disjoint.
        indices[0], indices[100] = indices[100], indices[0]
        late.extend(distinct[i] if j < 100 else shared[i] for j, i in enumerate(indices))
    return {"multi-quarter": quarter, "multi-burst": burst, "multi-late": late}


def shuffled(txs, recipients):
    rng = random.Random(571932 + recipients)
    for start in range(0, COUNT, ROAD):
        road = txs[start:start + ROAD]
        rng.shuffle(road)
        yield from road


def schedules(checkout, loads, tmp):
    for name in ("erc20-shared", "erc20-disjoint"):
        for part in ("genesis.txt", "txs.bin"):
            path = loads / name / part
            if hashlib.sha256(path.read_bytes()).hexdigest() != HASHES[f"{name}/{part}"]:
                raise ValueError(f"Unexpected input {path}")
    genesis = (loads / "erc20-shared/genesis.txt").read_bytes()
    shared = signed(loads / "erc20-shared")
    outputs = mixtures(shared, signed(loads / "erc20-disjoint"))

    source_copy(checkout, tmp)
    main = tmp / "cmd/offline-inputs/main.go"
    source = main.read_text().replace("TransferValue: new(big.Int),", "TransferValue: big.NewInt(1),")
    for k in (2, 8, 16):
        main.write_text(source.replace("0x10000+i", f"0x10000+i%{k}"))
        generate(build(tmp, "sign"), tmp, "erc20-transfer", "signed")
        if (tmp / "signed/genesis.txt").read_bytes() != genesis:
            raise ValueError(f"Genesis mismatch for {k} recipients")
        fan = signed(tmp / "signed")
        outputs[f"multi-{k}"] = list(shuffled(fan, k))

    # Collapse the other recipients of the 16-way fan onto recipient zero.
    # Use exactly the same permutation as the corresponding balanced road.
    for k in (2, 8):
        skew = [tx if i % 16 < k else shared[i] for i, tx in enumerate(fan)]
        outputs[f"skew-{k}"] = list(shuffled(skew, k))
    return genesis, outputs


def write(loads, genesis, outputs):
    # Check every schedule and existing file before publishing any results.
    pending = {}
    for name, digest in TX_HASHES.items():
        raw = b"".join(outputs[name])
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"Unexpected transaction checksum for {name}")
        for part, data in (("genesis.txt", genesis), ("txs.bin", raw)):
            path = loads / name / part
            if not path.exists():
                pending[path] = data
            elif path.read_bytes() != data:
                raise FileExistsError(f"Existing fixture differs: {path}")
    for path, data in pending.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as target:
            target.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("loads", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        write(args.loads, *schedules(args.checkout, args.loads, Path(work).resolve()))
