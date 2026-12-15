#!/usr/bin/env bash
# Usage: run.sh <tag> [workers] [test|full]
# Reviews the 25 ReviewBench test PRs (or all 219 with full) with amp-review-bench:<tag> into
# $RB_RUNS/<tag>/findings, skipping PRs that already have valid findings, then
# judges them with claude-sonnet-5. Needs RB_SRC (a ReviewBench clone with its
# judge configured in $RB_SRC/.judge), AMP_API_KEY, and the judge's Anthropic key.
# Set RB_CONFIG_MODE=reviewbot-v2 to add the production second reviewer.
# Spends Amp credits.
set -euo pipefail
tag=$1 workers=${2:-4} set=${3:-test}
: "${RB_SRC:?set RB_SRC to a ReviewBench clone}"
src=$(cd "$RB_SRC" && pwd)
golden=$(cd "$(dirname "$0")/data/golden" && pwd)
runs=${RB_RUNS:-/tmp/rbruns}
mode=${RB_CONFIG_MODE:-reviewbot-v1}
mkdir -p "$runs/$tag/findings"
run=$(cd "$runs/$tag" && pwd)
# A resume reuses saved findings, so never mix modes in one run. Runs from
# before modes existed are reviewbot-v1.
have=$(cat "$run/mode" 2>/dev/null || echo reviewbot-v1)
if [ "$have" != "$mode" ] && [ -n "$(ls -A "$run/findings")" ]; then
  echo "$run holds $have findings; use another tag for $mode" >&2; exit 2
fi
echo "$mode" > "$run/mode"
# One "<pr key> <head>" line per test PR, in manifest order.
case $set in
  test) manifest=corpus/test/test.json ;;
  full) manifest=corpus/manifest.json ;;
  *) echo "set must be test or full" >&2; exit 2 ;;
esac
prs=$(jq -r '.[] | (.repo | sub("https://github.com/";"") | gsub("/";"_")) + "_" + (.pr_number|tostring) + "-" + .head[0:8] + " " + .head' "$src/$manifest")

# Judge against the golden sets saved with the scoreboard, so stored golden
# indices keep meaning the same issues if ReviewBench edits its copies. Check
# them before any paid review runs.
while read -r key _; do
  if ! jq -e '.findings | type == "array"' "$golden/$key.json" >/dev/null 2>&1; then
    echo "no usable saved golden set for $key; if data/ holds LFS pointers, run:" >&2
    echo "  git lfs pull --include=\"docs/reviewbench/data/**\" --exclude=\"\"" >&2
    exit 1
  fi
done <<< "$prs"

# valid <key> <head>: the findings file passes the same checks as try-agent.sh,
# so the judge accepts it. A file that fails counts as missing and is redone.
valid() {
  jq -e --arg head "$2" '.pr.head == $head and (.findings | type) == "array"
    and all(.findings[]; (.file | type) == "string" and (.start_line | type) == "number"
      and (.end_line | type) == "number" and (.message | type) == "string"
      and ((.file | startswith("./") or startswith("/")) | not))' "$run/findings/$1.json" >/dev/null 2>&1
}

start=$(date +%s)
pids=()
for w in $(seq 0 $((workers-1))); do
  ( set +e
    log="$run/w$w.log"
    work="$run/.work-$w"
    mkdir -p "$work/findings" || exit 1
    : >> "$log" || exit 1
    : >> "$run/timing.txt" || exit 1
    i=-1
    while read -r key head; do
      i=$((i+1))
      [ $((i % workers)) -eq $w ] || continue
      valid "$key" "$head" && continue
      rm -f "$work/findings/$key.json" "$run/findings/$key.json" || exit 1
      t0=$(date +%s)
      (cd "$work" && TRY_AGENT_WORK=$work "$src/scripts/try-agent.sh" "amp-review-bench:$tag" --set "$set" --pr "$i" -e AMP_API_KEY -e RB_CONFIG_MODE) 2>&1 |
        tee -a "$log" |
        awk -v i="$i" -v want="mode=$mode" '
          /^agent: mode=/ && $2 != want {bad = 1}
          /^agent: reviewbot-v1(-escalate)? retries transient=[012] repair=(true|false) success=(true|false)$/ {print "retries", i, $2, $4, $5, $6}
          END {exit bad ? 3 : 0}' >> "$run/timing.txt"
      status=("${PIPESTATUS[@]}")
      # An image from before modes existed ignores RB_CONFIG_MODE.
      if (( status[2] == 3 )); then
        echo "PR $i did not run as $mode; rebuild amp-review-bench:$tag" >&2
        exit 1
      fi
      # A resume must not reuse findings whose logs or timing were lost.
      if (( status[1] || status[2] )) || ! echo "$i ${status[0]} $(( $(date +%s) - t0 ))" >> "$run/timing.txt"; then
        echo "could not record worker $w logs for PR $i; not judging" >&2
        exit 1
      fi
      if (( status[0] == 0 )); then
        mv "$work/findings/$key.json" "$run/findings/" || exit 1
      fi
      # The full set clones 187 repositories; keep only one at a time per worker.
      rm -rf "$work/repos"
    done <<< "$prs" ) &
  pids+=("$!")
done
failed=0
for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
if (( failed )); then exit 1; fi
echo "reviews done in $(( $(date +%s) - start ))s" >> "$run/timing.txt"

# Judge only a complete run: the judge scores whatever findings exist, so a
# failed review would silently shrink the set. To score a review that keeps
# failing as zero findings, write it an empty findings file and rerun.
missing=$(while read -r key head; do valid "$key" "$head" || echo "$key"; done <<< "$prs")
if [ -n "$missing" ]; then
  echo "not judging: no valid findings for:" >&2; echo "$missing" >&2; exit 1
fi
# The judge's default timeout can stall a run for hours on one PR.
export REVIEW_BENCH_JUDGE_TIMEOUT_MS=${REVIEW_BENCH_JUDGE_TIMEOUT_MS:-300000}
judge() {
  (cd "$src" && PI_CODING_AGENT_DIR=$src/.judge npm run -s judge -- --candidate "$run/findings" --golden "$golden" --provider anthropic \
    --model claude-sonnet-5 --output "$run/scoring/results.json" --concurrency "$1") >> "$run/judge.log" 2>&1
}
# Retry one at a time only if the concurrent pass failed; a successful pass
# deletes the judge's checkpoint, so rerunning would rejudge everything.
# Higher concurrency trips Anthropic's connection limit on most keys.
judge "${RB_JUDGE_CONCURRENCY:-2}" || judge 1
echo judged >> "$run/timing.txt"
