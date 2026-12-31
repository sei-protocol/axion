#!/usr/bin/env python3
"""Generate the signed Axion comparison fixtures from a pinned, authorized sei-load checkout.

Usage
  python3 reproduce.py /path/to/sei-load /path/to/loads

Requires git, Python 3.10+, Go 1.27.5 and a C toolchain. All source edits and
builds happen in a temporary directory. The supplied checkout stays read only.
The target can contain other fixtures, but conflicting files are never replaced.
"""
import argparse
import hashlib
from pathlib import Path
import random
import shutil
import subprocess
import tempfile

REV = "d0506ff4477d1f32ac3ad712a10f2eafdb7c75de"
BLOBS = {
    "go.mod": "20804bc29d727d2f4504284be23eb6280482e17d",
    "cmd/offline-inputs/main.go": "22c6905a42fb593d04be04e81e31dfa4534543c5",
    "generator/offline/clob.go": "a413579e51c110521e295e238a8e0a2ddb5d6778",
    "generator/offline/scenario.go": "cf0cee21387099075f9c2cfe06bbc7ec2c249907",
    "go.sum": "3fe85b7b77140060c3e3673dfedea950c352179b",
    "generator/bindings/ERC20.go": "ef11fecb9c5854ae32bc6c72c72f7c4300a63930",
    "generator/offline/transfer.go": "bd32af8c7277672fa0acfc549d57072d6775dfb0",
    "generator/bindings/CLOBv1.go": "562b3fa6096d6f44aea81cea050c171bfc3a2eda",
    "generator/offline/erc20_transfer.go": "b21b23e2d068c37ca4066d040ba316acd3035780"
}
HASHES = {
    "clob/genesis.txt": "f206322ae0293d5e4ad2b2093a212cc07fe8d2595a003c3556a7768dc42667fd",
    "clob/txs.bin": "4c32dc99d0141785484f5eb15b2566f200dcbe03dc6729d6ba45cd6587e55807",
    "clob-shared/genesis.txt": "f206322ae0293d5e4ad2b2093a212cc07fe8d2595a003c3556a7768dc42667fd",
    "clob-shared/txs.bin": "41ae600a170b3fce9886ff0c0ae6726cfeaf657a20aec42a5e870216544a4323",
    "erc20-disjoint/genesis.txt": "d3933f404a23c7a6641226b4ce99f3167246e27d74e0ffdae39df13f5575ac42",
    "erc20-disjoint/txs.bin": "06b23684d08e282e2aac53817242760a809ec377b36f86fb99462ffb9bb21813",
    "erc20-shared/genesis.txt": "d3933f404a23c7a6641226b4ce99f3167246e27d74e0ffdae39df13f5575ac42",
    "erc20-shared/txs.bin": "59bf234047636dee4a9389a559a19fa848cbd2a1b4f41b0c0cff820cc923d813",
    "erc20-switch/genesis.txt": "d3933f404a23c7a6641226b4ce99f3167246e27d74e0ffdae39df13f5575ac42",
    "erc20-switch/txs.bin": "8676389de35935241b3f251b4e4ab4e3a889ec9220a67b652040f74cdd353427",
    "erc20-transfer/genesis.txt": "25390790d7b8a1c7f774cadfeb009b79af6118b4c52755ec37119d7cdb8a8798",
    "erc20-transfer/txs.bin": "4b8f589f89c797b2751a139fe1ad24c0619afeb2f8434e6b2236923e4813f5fd",
    "mix-clob/genesis.txt": "f206322ae0293d5e4ad2b2093a212cc07fe8d2595a003c3556a7768dc42667fd",
    "mix-clob/txs.bin": "361576f3f627d23a2ea7e939dd5a54ac9fb3d4436748d3f74ae04e3e03480242",
    "mix-erc20/genesis.txt": "d3933f404a23c7a6641226b4ce99f3167246e27d74e0ffdae39df13f5575ac42",
    "mix-erc20/txs.bin": "7f7e337b9f92d0cfc4975fb11b0218e99bfacfc57b9dc49e6b669a8f88ca2871",
    "transfer/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer/txs.bin": "d7bc085fd6d702ada34d9544636b101e106cdb9ff41e03335d0cdbfadf1aae9e",
    "transfer-one/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer-one/txs.bin": "a36867db2ea09f224966d8a38a6394be48940ca604aecb17a10d7f17c1ab1f15",
    "transfer-tight/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer-tight/txs.bin": "94116d250c74bf92004d70d7855fdec18f57124dd5bc770d09cf0a937a459704",
    "transfer-fan/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer-fan/txs.bin": "713c995f73c81ecc8d4eb8d9597f7b059cc41019a651ff5456fa8ce3d36f5c0b",
    "transfer-hub/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer-hub/txs.bin": "648bcc43262eeb8cc7047a5dfca07a55648235385e7fea6ddc57e62df7d3409f",
    "transfer-hub-wide/genesis.txt": "c767db8996d8587fd315cae7cecb69ed7ad4196578f5de796be749ac5662fddb",
    "transfer-hub-wide/txs.bin": "5201a625615207948764f2a939b842a9b7afdea08c4da351640dae841ac5289c"
}
COUNT = 20_000
ROAD = 500
SEED = 2865


def source_copy(src: Path, tmp: Path):
    # The input closure is pinned byte-for-byte, also when a checkout has local edits.
    for rel, expected in BLOBS.items():
        local = tmp / rel
        local.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src / rel, local)
        digest = subprocess.check_output(["git", "hash-object", local], text=True).strip()
        if digest != expected:
            raise ValueError(f"{rel} is not the expected version at {REV}")


def build(tmp: Path, name: str):
    binary = tmp / name
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", binary,
                    "./cmd/offline-inputs"], cwd=tmp, check=True)
    return binary


def generate(binary: Path, output: Path, kind: str, fixture: str, gas: int = 0):
    subprocess.run([binary, "-kind", kind, "-senders", str(COUNT),
                    "-gas", str(gas), "-out", output / fixture], check=True)


def signed(path: Path):
    buf = (path / "txs.bin").read_bytes()
    txs = []
    pos = 0
    while pos < len(buf):
        length = int.from_bytes(buf[pos:pos + 4], "big")
        end = pos + 4 + length
        if length == 0 or end > len(buf):
            raise ValueError(f"Truncated or empty transaction in {path.name}")
        txs.append(buf[pos:end])
        pos = end
    if len(txs) != COUNT or len(set(txs)) != COUNT:
        raise ValueError(f"Wrong count or duplicated signed transactions in {path.name}")
    return txs


def mix(output: Path, left: str, right: str, name: str, stream: list[int]):
    a = signed(output / left)
    b = signed(output / right)
    state = (output / left / "genesis.txt").read_bytes()
    if state != (output / right / "genesis.txt").read_bytes():
        raise ValueError("Mixed inputs have different initial state")
    dest = output / name
    dest.mkdir()
    (dest / "genesis.txt").write_bytes(state)
    (dest / "txs.bin").write_bytes(b"".join((a, b)[stream[i // ROAD]][i] for i in range(COUNT)))


def workloads(src: Path, tmp: Path):
    source_copy(src, tmp)
    output = tmp / "signed"
    output.mkdir()
    upstream = build(tmp, "upstream")
    for kind in ("transfer", "erc20-transfer", "clob"):
        generate(upstream, output, kind, kind)

    # Line addresses are specific to the verified command blob.
    main = tmp / "cmd/offline-inputs/main.go"
    lines = main.read_text().splitlines(keepends=True)
    # The upstream native transfer moves zero wei. Use the same senders and
    # recipients for one wei with the default 200,000 and exact 21,000 gas limits.
    lines[79] = lines[79].partition(":")[0] + ": big.NewInt(1),\n"
    main.write_text("".join(lines))
    one = build(tmp, "one")
    generate(one, output, "transfer", "transfer-one")
    generate(one, output, "transfer", "transfer-tight", gas=21_000)
    # The ERC-20 generator also funds each sender with one token unit.
    generate(one, output, "erc20-transfer", "erc20-disjoint")

    # Keep the one-wei value and sender sequence. Cycle over the first 16
    # recipients, then send all payments to the first recipient.
    recipient = lines[95]
    lines[95] = recipient.replace("+i", "+i%16")
    main.write_text("".join(lines))
    fan = build(tmp, "fan")
    generate(fan, output, "transfer", "transfer-fan", gas=21_000)

    # Fix transfer recipient to the first recipient. Change the order-book
    # market argument to one, so all senders use the same order book.
    lines[95] = recipient.replace("+i", "")
    lines[128] = "1".join(lines[128].rsplit("0", 1))
    main.write_text("".join(lines))
    shared = build(tmp, "shared")
    generate(shared, output, "transfer", "transfer-hub", gas=21_000)
    generate(shared, output, "transfer", "transfer-hub-wide", gas=200_000)
    generate(shared, output, "erc20-transfer", "erc20-shared")
    generate(shared, output, "clob", "clob-shared")

    stream = [i % 2 for i in range(COUNT // ROAD)]
    random.Random(SEED).shuffle(stream)
    mix(output, "erc20-disjoint", "erc20-shared", "mix-erc20", stream)
    mix(output, "clob", "clob-shared", "mix-clob", stream)
    mix(output, "erc20-disjoint", "erc20-shared", "erc20-switch",
        [0] * 12 + [1] * 16 + [0] * 12)
    return output


def verify_and_copy(generated: Path, output: Path):
    checksums = {}
    for folder in sorted(generated.iterdir()):
        signed(folder)
        for file in ("genesis.txt", "txs.bin"):
            rel = folder.name + "/" + file
            digest = hashlib.sha256((generated / rel).read_bytes()).hexdigest()
            checksums[rel] = digest
            if (output / rel).exists() and digest != hashlib.sha256((output / rel).read_bytes()).hexdigest():
                raise FileExistsError(f"Existing fixture differs: {rel}")
    if checksums != HASHES:
        raise ValueError("Unexpected workload checksums")
    for rel, digest in checksums.items():
        dest = output / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            with dest.open("xb") as target, (generated / rel).open("rb") as source:
                shutil.copyfileobj(source, target)
        print(digest, " " + rel)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("checkout", type=Path)
    args.add_argument("output", type=Path)
    opts = args.parse_args()
    version = subprocess.check_output(["go", "version"], text=True).split()
    if len(version) < 3 or version[2] != "go1.27.5":
        raise RuntimeError("Use Go 1.27.5")
    with tempfile.TemporaryDirectory() as work:
        verify_and_copy(workloads(opts.checkout.resolve(), Path(work)), opts.output.resolve())
