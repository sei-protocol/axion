#!/usr/bin/env bash
# Copies the release binaries and cell.sh to the load pod.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
pod=devin-pqt-load-0
kubectl exec $pod -- mkdir -p /data/bin
for f in target/release/seth-follow target/release/seth-pqload pq-transport/harbor/cell.sh; do
    b=$(basename $f)
    for _ in 1 2 3; do
        kubectl exec -i $pod -- sh -c "cat > /data/bin/$b.new && chmod +x /data/bin/$b.new" <"$root/$f"
        want=$(sha256sum "$root/$f" | cut -d' ' -f1)
        got=$(kubectl exec $pod -- sha256sum /data/bin/$b.new | cut -d' ' -f1)
        [ "$want" = "$got" ] && { kubectl exec $pod -- mv /data/bin/$b.new /data/bin/$b; break; }
        echo "retrying $b"
    done
done
git -C "$root" rev-parse HEAD | kubectl exec -i $pod -- sh -c 'cat > /data/bin/COMMIT'
kubectl exec $pod -- ls -la /data/bin
