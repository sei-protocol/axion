#!/usr/bin/env python3
"""Convert a legacy seid Ed25519 JSON key (priv_validator_key.json or node_key.json) to PKCS#8 PEM."""

import base64
import json
import os
import sys

# RFC 8410 Ed25519 PKCS#8 DER prefix before the 32-byte seed.
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def convert(src_path: str) -> str:
    with open(src_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    priv = doc.get("priv_key")
    if not isinstance(priv, dict) or priv.get("type") != "tendermint/PrivKeyEd25519":
        raise SystemExit(f"{src_path}: expected priv_key of type tendermint/PrivKeyEd25519")
    raw = base64.b64decode(priv["value"])
    if len(raw) != 64:
        raise SystemExit(f"{src_path}: expected 64-byte Ed25519 private key, got {len(raw)}")
    pub = doc.get("pub_key")
    if pub is not None:
        if not isinstance(pub, dict) or pub.get("type") != "tendermint/PubKeyEd25519":
            raise SystemExit(f"{src_path}: unexpected pub_key type")
        if base64.b64decode(pub["value"]) != raw[32:]:
            raise SystemExit(f"{src_path}: pub_key does not match priv_key")
    der = ED25519_PKCS8_PREFIX + raw[:32]
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"


def main() -> None:
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: seid-key-to-pem.py <seid-key.json> [out.pem]")
    pem = convert(sys.argv[1])
    if len(sys.argv) == 3:
        fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(pem)
    else:
        sys.stdout.write(pem)


if __name__ == "__main__":
    main()
