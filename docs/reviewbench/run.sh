#!/usr/bin/env bash
# Usage: run.sh <tag> [workers]
# Reviews the 25 ReviewBench test PRs with amp-review-bench:<tag> into
# $RB_RUNS/<tag>/findings, skipping PRs that already have findings, then judges
# them with claude-sonnet-5. Needs RB_SRC (a ReviewBench clone with its judge
# configured in $RB_SRC/.judge), AMP_API_KEY, and the judge's Anthropic key.
# Spends Amp credits.
set -euo pipefail
tag=$1 workers=${2:-4}
: "${RB_SRC:?set RB_SRC to a ReviewBench clone}"
src=$(cd "$RB_SRC" && pwd)
runs=${RB_RUNS:-/tmp/rbruns}
mkdir -p "$runs/$tag/findings"
run=$(cd "$runs/$tag" && pwd)
start=$(date +%s)
for w in $(seq 0 $((workers-1))); do
  ( set +e
    for i in $(seq 0 24); do
      [ $((i % workers)) -eq $w ] || continue
      key=$(jq -r ".[$i] | (.repo | sub(\"https://github.com/\";\"\") | gsub(\"/\";\"_\")) + \"_\" + (.pr_number|tostring) + \"-\" + .head[0:8]" "$src/corpus/test/test.json")
      [ -s "$run/findings/$key.json" ] && continue
      t0=$(date +%s)
      (cd "$run" && TRY_AGENT_WORK=$run/.work-$w "$src/scripts/try-agent.sh" "amp-review-bench:$tag" --pr "$i" -e AMP_API_KEY) >> "$run/w$w.log" 2>&1
      # One line per attempt: PR index, exit code, seconds. scoreboard.py keeps the last.
      echo "$i $? $(( $(date +%s) - t0 ))" >> "$run/timing.txt"
    done ) &
done
wait
echo "reviews done in $(( $(date +%s) - start ))s" >> "$run/timing.txt"
# Judge only a complete run: the judge scores whatever findings exist, so a
# failed review would silently shrink the set. To score a review that keeps
# failing as zero findings, write it an empty findings file and rerun.
missing=$(jq -r '.[] | (.repo | sub("https://github.com/";"") | gsub("/";"_")) + "_" + (.pr_number|tostring) + "-" + .head[0:8] + " " + .head' "$src/corpus/test/test.json" |
  while read -r key head; do
    jq -e --arg head "$head" '.pr.head == $head and (.findings | type) == "array"' "$run/findings/$key.json" >/dev/null 2>&1 || echo "$key"
  done)
if [ -n "$missing" ]; then
  echo "not judging: no valid findings for:" >&2; echo "$missing" >&2; exit 1
fi
# Judge against the golden sets saved with the scoreboard, so stored golden
# indices keep meaning the same issues if ReviewBench edits its copies.
golden=$(cd "$(dirname "$0")/data/golden" && pwd)
if head -c 40 "$golden"/*.json | grep -q 'git-lfs'; then
  echo "golden sets are LFS pointers; run: git lfs pull --include=\"docs/reviewbench/data/**\" --exclude=\"\"" >&2; exit 1
fi
# The judge's default timeout can stall a run for hours on one PR.
export REVIEW_BENCH_JUDGE_TIMEOUT_MS=${REVIEW_BENCH_JUDGE_TIMEOUT_MS:-300000}
judge() {
  (cd "$src" && PI_CODING_AGENT_DIR=$src/.judge npm run -s judge -- --candidate "$run/findings" --golden "$golden" --provider anthropic \
    --model claude-sonnet-5 --output "$run/scoring/results.json" --concurrency "$1") >> "$run/judge.log" 2>&1
}
# Retry one at a time only if the concurrent pass failed; a successful pass
# deletes the judge's checkpoint, so rerunning would rejudge everything.
judge 4 || judge 1
echo judged >> "$run/timing.txt"
