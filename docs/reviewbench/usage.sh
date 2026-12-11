#!/usr/bin/env bash
# Usage: usage.sh <tag>...
# Writes $RB_RUNS/<tag>/usage.txt with the Amp cost of each review thread in the
# run's logs. Amp rate-limits usage reads (about 60 an hour), so wait and rerun
# later; unless every thread reports a cost, the previous usage.txt stays.
set -euo pipefail
for t in "$@"; do
  run=${RB_RUNS:-/tmp/rbruns}/$t
  ids=$(grep -ohE 'thread T-[0-9a-f-]+' "$run"/w*.log | awk '{print $2}' | sort -u)
  # A thread counts only when its usage lookup exits successfully with a Cost line.
  # shellcheck disable=SC2086 # one argument per thread ID
  docker run --rm -e AMP_API_KEY --entrypoint sh amp-review-bench -c \
    'for i in "$@"; do out=$(amp threads usage "$i" 2>&1) && c=$(printf "%s\n" "$out" | grep -m1 "^Cost:") && echo "$i $c"; done' sh $ids > "$run/usage.txt.new" || true
  if [ "$(wc -l < "$run/usage.txt.new")" -ne "$(echo $ids | wc -w)" ]; then
    echo "$t: costs for $(wc -l < "$run/usage.txt.new") of $(echo $ids | wc -w) threads; usage.txt unchanged" >&2
    rm -f "$run/usage.txt.new"; exit 1
  fi
  mv "$run/usage.txt.new" "$run/usage.txt"
  echo "$t threads=$(echo $ids | wc -w) costed=$(wc -l < "$run/usage.txt") total=\$$(awk '{gsub(/\$/,"",$3); s+=$3} END{printf "%.2f", s}' "$run/usage.txt")"
done
