#!/usr/bin/env bash
set -eu
src=$1/vectors
dst=$2/vectors
cp "$src"/{02-epoch-registry,02-genesis-autobahn,02-road-parent,03-*,04-state-sync,05-pq-*}.json "$dst/"

# Keep the pinned challenge format until its wire port.
jq -es '
  [.[1].cases[] | select(.input.message == "autobahn.Epoch")] as $epochs
  | [.[1].cases[] | select(.input.field == "lane_proposal_v3" or
      (.input.value.lane_proposal_v4? != null))] as $lanes
  | if ($epochs | length) == 0 then error("no epoch vectors") else
      .[0] | .cases = ([.cases[] | select(.input.message != "autobahn.Epoch" and
        .input.field != "lane_proposal_v3" and (.input.value.lane_proposal_v4? == null))]
        + $epochs + $lanes)
    end
' "$dst/02-messages.json" "$src/02-messages.json" > "$dst/02-messages.tmp"
mv "$dst/02-messages.tmp" "$dst/02-messages.json"
