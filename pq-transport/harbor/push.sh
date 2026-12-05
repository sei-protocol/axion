#!/usr/bin/env bash
# Copies the release binaries and cell.sh to the load pod.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
pod=${P:-devin-pqt}-load-0
dir=${1:-/data/bin}
kubectl exec $pod -- mkdir -p $dir
for f in target/release/seth-follow target/release/seth-pqload pq-transport/harbor/cell.sh; do
    b=$(basename $f)
    for _ in 1 2 3; do
        kubectl exec -i $pod -- sh -c "cat > $dir/$b.new && chmod +x $dir/$b.new" <"$root/$f"
        want=$(sha256sum "$root/$f" | cut -d' ' -f1)
        got=$(kubectl exec $pod -- sha256sum $dir/$b.new | cut -d' ' -f1)
        [ "$want" = "$got" ] && { kubectl exec $pod -- mv $dir/$b.new $dir/$b; break; }
        echo "retrying $b"
    done
done
git -C "$root" rev-parse HEAD | kubectl exec -i $pod -- sh -c "cat > $dir/COMMIT"
kubectl exec $pod -- ls -la $dir
