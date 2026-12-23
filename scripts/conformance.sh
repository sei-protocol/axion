#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
specs=${SPECS_DIR:-"$root/../specs"}
SPECS_DIR="$specs" cargo test --manifest-path "$root/Cargo.toml" -p axion-conformance "$@" -- --nocapture
