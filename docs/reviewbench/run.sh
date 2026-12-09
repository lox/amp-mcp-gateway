#!/usr/bin/env bash
# Usage: run.sh <tag> [workers]
# Reviews the 25 ReviewBench test PRs with amp-review-bench:<tag> into
# $RB_RUNS/<tag>/findings, skipping PRs that already have findings, then judges
# them with claude-sonnet-5. Needs RB_SRC (a ReviewBench clone with its judge
# configured in $RB_SRC/.judge), AMP_API_KEY, and the judge's Anthropic key.
# Spends Amp credits.
set -uo pipefail
tag=$1 workers=${2:-4}
: "${RB_SRC:?set RB_SRC to a ReviewBench clone}"
run=${RB_RUNS:-/tmp/rbruns}/$tag; mkdir -p "$run/findings"; cd "$run"
start=$(date +%s)
for w in $(seq 0 $((workers-1))); do
  ( for i in $(seq 0 24); do
      [ $((i % workers)) -eq $w ] || continue
      key=$(jq -r ".[$i] | (.repo | sub(\"https://github.com/\";\"\") | gsub(\"/\";\"_\")) + \"_\" + (.pr_number|tostring) + \"-\" + .head[0:8]" "$RB_SRC/corpus/test/test.json")
      [ -s "$run/findings/$key.json" ] && continue
      t0=$(date +%s)
      TRY_AGENT_WORK=$run/.work-$w "$RB_SRC/scripts/try-agent.sh" "amp-review-bench:$tag" --pr "$i" -e AMP_API_KEY >> "$run/w$w.log" 2>&1
      # One line per attempt: PR index, exit code, seconds. scoreboard.py keeps the last.
      echo "$i $? $(( $(date +%s) - t0 ))" >> "$run/timing.txt"
    done ) &
done
wait
echo "reviews done in $(( $(date +%s) - start ))s" >> "$run/timing.txt"
# The judge's default timeout can stall a run for hours on one PR.
cd "$RB_SRC" && export REVIEW_BENCH_JUDGE_TIMEOUT_MS=${REVIEW_BENCH_JUDGE_TIMEOUT_MS:-300000}
for c in 4 1; do # the second pass retries PRs the concurrent pass failed
  PI_CODING_AGENT_DIR=$RB_SRC/.judge npm run -s judge -- --candidate "$run/findings" --provider anthropic \
    --model claude-sonnet-5 --output "$run/scoring/results.json" --concurrency $c >> "$run/judge.log" 2>&1
done
echo judged >> "$run/timing.txt"
