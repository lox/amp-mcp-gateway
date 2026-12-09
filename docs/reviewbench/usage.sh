#!/usr/bin/env bash
# Usage: usage.sh <tag>...
# Writes $RB_RUNS/<tag>/usage.txt with the Amp cost of each review thread in the
# run's logs. Amp rate-limits usage reads (about 60 an hour), so wait and rerun
# if lines are missing.
set -uo pipefail
for t in "$@"; do
  run=${RB_RUNS:-/tmp/rbruns}/$t
  ids=$(grep -ohE 'thread T-[0-9a-f-]+' "$run"/w*.log | awk '{print $2}' | sort -u)
  docker run --rm -e AMP_API_KEY --entrypoint sh amp-review-bench -c \
    "for i in $(echo $ids); do amp threads usage \$i 2>&1 | grep -m1 '^Cost:' | sed \"s/^/\$i /\"; done" > "$run/usage.txt"
  echo "$t threads=$(echo $ids | wc -w) total=\$$(awk '{gsub(/\$/,"",$3); s+=$3} END{printf "%.2f", s}' "$run/usage.txt")"
done
