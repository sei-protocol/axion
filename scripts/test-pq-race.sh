#!/usr/bin/env bash
# Exercise the real cache and report with no Rust build, network or sudo.
set -euo pipefail
unset CDPATH
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/scripts" "$dir/bin"
cp "$(dirname "$0")/pq-race.sh" "$dir/scripts/"
cd "$dir"

# Keep the test repository independent of the caller's Git settings.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export HOME=$dir GIT_CONFIG_NOSYSTEM=1
git init -q
git config user.name Test
git config user.email test@example.invalid
git commit -qm baseline --allow-empty
baseline=$(git rev-parse HEAD)
git add scripts/pq-race.sh
git commit -qm harness
harness=$(git rev-parse HEAD)

cat > bin/cargo <<'SH'
#!/bin/sh
set -eu
echo build >> "$HOME/builds"
target=${CARGO_TARGET_DIR:-target}/release
mkdir -p "$target"
cp /bin/true "$target/axion"
cp "$HOME/bin/pqload" "$target/axion-pqload"
SH
cat > bin/pqload <<'PY'
#!/usr/bin/env python3
import json, sys
from pathlib import Path

command, *args = sys.argv[1:]
options = dict(zip(args[::2], args[1::2]))
net = Path(options["--dir"])
if command == "net":
    net.mkdir()
    (net / "nodes.tsv").touch()
    (net / "validators").write_text(options["--validators"])
else:
    with open("runs", "a") as runs:
        print(options["--presigned"], file=runs)
    Path(options["--out"]).write_text(json.dumps({
        "workload": options["--workload"],
        "validators": int((net / "validators").read_text()),
        "step_secs": int(options["--step-secs"]),
    }))
PY
printf '%s\n' '#!/bin/sh' 'exit 1' > bin/sudo
cat > bin/curl <<'SH'
#!/bin/sh
echo '{"result":"0x3"}'
SH
chmod +x bin/*

race() {
    env -i CDPATH=. HOME="$dir" PATH="$dir/bin:$PATH" GIT_CONFIG_NOSYSTEM=1 \
        BASELINE_REF="$baseline" PQ_RACE_DIR="target/test race" CARGO_TARGET_DIR=elsewhere \
        SIZES=6 WORKLOADS=noop VARIANTS="classical sip5" RATES_6="10 20" \
        "$@" bash scripts/pq-race.sh
}
reject() {
    local reason=$1
    shift
    if race "$@" > log 2>&1 || ! grep -Fq "$reason" log; then
        cat log >&2
        echo "expected rejection for $reason" >&2
        exit 1
    fi
}

race
python3 - "$harness" "$baseline" <<'PY'
import json, sys
from pathlib import Path

report = json.loads(Path("pq-race.json").read_text())
assert report["commit"] == sys.argv[1]
assert report["baseline_commit"] == sys.argv[2]
presigned = Path.cwd() / "target/test race/presigned" / sys.argv[1]
assert Path("runs").read_text().splitlines() == [str(presigned)] * 2
for variant in ("classical", "sip5"):
    row = report[variant]["n6"]["noop"]
    assert row["variant"] == variant
    assert row["harness_commit"] == report["commit"]
    assert row["parameters"]["--rates"] == "10,20"
    assert row["parameters"]["--auth"] == ("classical" if variant == "classical" else "mldsa65")
    assert row["parameters"]["--consensus"] == ("classical" if variant == "classical" else "mldsa65")
    assert row.get("baseline_commit") == (sys.argv[2] if variant == "classical" else None)
PY

# RATES_6 takes precedence. Only changes that affect this workload count.
race RATES=99
reject parameters VARIANTS=sip5 STEP_SECS=45
reject parameters VARIANTS=sip5 RATES_6=30
reject parameters VARIANTS=sip5 PQ_CONSENSUS=mldsa44
reject "used baseline" BASELINE_REF=HEAD
[ "$(wc -l <runs)" -eq 2 ]

# A later mismatch must not build or publish the earlier, missing workload.
classical="target/test race/results/classical-6-noop.json"
mv "$classical" saved-classical
before=$(wc -l <builds)
reject parameters STEP_SECS=45
[ ! -e "$classical" ]
[ "$(wc -l <builds)" -eq "$before" ]
mv saved-classical "$classical"

# Local changes to benchmark inputs cannot use the clean revision's cache.
echo "# local edit" >> scripts/pq-race.sh
reject "Benchmark sources differ"
git restore scripts/pq-race.sh
mkdir tools
touch tools/build.rs
reject "Benchmark sources differ"
rm tools/build.rs

# Earlier workloads are included in the report even when not requested.
row="target/test race/results/sip5-6-noop.json"
cp "$row" "target/test race/results/sip5-65-6-noop.json"
reject "does not match its filename" VARIANTS=classical
rm "target/test race/results/sip5-65-6-noop.json"
mv "$row" saved
echo '{"workload":"noop","validators":6}' > "$row"
reject "does not match harness" VARIANTS=classical
mv saved "$row"
git commit --allow-empty -qm next
reject "does not match harness" VARIANTS=sip5
