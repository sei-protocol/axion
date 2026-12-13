#!/bin/sh
# Run the original relay experiment outside the node workspace.
set -eu
unset CDPATH
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
case "$#:${1-}" in
    0:) rev=735edba7314a3635ca2cc1c677c97f511013df3b ;;
    1:--member-proofs) rev=d0e8f4ce6816c037adc34224683892f00983dde0 ;;
    *) echo "usage: $0 [--member-proofs]" >&2; exit 2 ;;
esac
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
    if [ "$#" -eq 1 ]; then
        cargo test --locked -p seth-sip5 --lib -- a_relayed_batch_names_its_transactions_and_shares_their_cost
    fi
    cargo test --locked -p seth-executor --test sip5 -- relay grant
    cargo test --locked -p seth-validator --lib -- relay
    cargo test --locked -p seth-node --test rpc -- a_follower_names_and_serves_every_transaction_of_a_batch
)
