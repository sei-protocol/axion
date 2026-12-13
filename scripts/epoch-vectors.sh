#!/usr/bin/env bash
set -eu
src=$1/vectors
dst=$2/vectors
cp "$src"/{02-epoch-registry,02-genesis-autobahn,02-road-parent,03-*,04-state-sync,05-pq-blocks}.json "$dst/"

# Keep the pinned challenge and lane proposal formats until the wire port.
jq -es '
  [.[1].cases[] | select(.input.message == "autobahn.Epoch")] as $epochs
  | if ($epochs | length) == 0 then error("no epoch vectors") else
      .[0] | .cases = ([.cases[] | select(.input.message != "autobahn.Epoch")] + $epochs)
    end
' "$dst/02-messages.json" "$src/02-messages.json" > "$dst/02-messages.tmp"
mv "$dst/02-messages.tmp" "$dst/02-messages.json"
