#!/usr/bin/env python3
"""Fetches blocks from a giga-testnet-0 EVM RPC for axion-giga-replay: each
block with its transactions, receipts and prestate traces, one file per block.

usage: fetch.py <rpc url> <first block> <last block> <out dir>
"""

import json
import os
import sys
import urllib.request


def call(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    req = urllib.request.Request(url, body.encode(), {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        reply = json.load(resp)
    if "error" in reply:
        raise RuntimeError(f"{method}: {reply['error']}")
    return reply["result"]


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__.strip())
    url, first, last, out = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    os.makedirs(out, exist_ok=True)
    for n in range(first, last + 1):
        tag = hex(n)
        block = {
            "block": call(url, "eth_getBlockByNumber", [tag, True]),
            "receipts": call(url, "eth_getBlockReceipts", [tag]),
            "prestate": call(url, "debug_traceBlockByNumber", [tag, {"tracer": "prestateTracer"}]),
            "diff": call(url, "debug_traceBlockByNumber",
                         [tag, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}]),
        }
        with open(os.path.join(out, f"{n}.json"), "w") as f:
            json.dump(block, f)


if __name__ == "__main__":
    main()
