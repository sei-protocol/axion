#!/bin/sh
# Run the original relay experiment outside the node workspace.
set -eu
unset CDPATH
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
rev=735edba7314a3635ca2cc1c677c97f511013df3b
if ! git -C "$root" cat-file -e "$rev^{commit}" 2>/dev/null; then
    echo "Missing relay prototype. Run git fetch origin $rev first." >&2
    exit 1
fi

dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
git -C "$root" archive --format=tar -o "$dir/source.tar" "$rev"
tar -xf "$dir/source.tar" -C "$dir"
(
    cd "$dir"
    export CARGO_TARGET_DIR="$PWD/target"
    cargo test --locked -p seth-executor --test sip5 -- relay grant
    cargo test --locked -p seth-validator --lib -- relay
    cargo test --locked -p seth-node --test rpc -- a_follower_names_and_serves_every_transaction_of_a_batch
)
