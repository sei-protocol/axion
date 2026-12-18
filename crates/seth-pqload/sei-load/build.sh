#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    printf 'Usage: bash %s SEI_LOAD_CLONE BUILD_DIR\n' "$0" >&2
    exit 2
fi
adapter=$(realpath "$(dirname "$0")")
source=$(realpath "$1")
mkdir "$2"
cd "$2"
export GOTOOLCHAIN=go1.27.5
if [[ $(go env GOVERSION) != "$GOTOOLCHAIN" ]]; then
    printf 'The PQ adapter requires %s\n' "$GOTOOLCHAIN" >&2
    exit 1
fi
git -C "$source" archive bb241618213467ec5e11651a9510977d60755850 | tar -x
cp "$adapter"/pq_signer*.go sender/
python3 "$adapter/patch.py"
gofmt -w sender/{eth_client,sharded_sender,pq_signer,pq_signer_test}.go types/scenario.go stats/outcome_tracker.go
PQLOAD_TEST_VECTORS="$PWD/generated-parity-vectors.txt" go test -count=1 ./sender ./stats
cmp generated-parity-vectors.txt "$adapter/parity-vectors.txt"
go build -o seiload-pq .
