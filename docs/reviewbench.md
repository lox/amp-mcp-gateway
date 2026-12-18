# ReviewBench submission

[ReviewBench](https://review-bench.ai/) scores reviewers on 219 frozen public PRs.
A vendor supplies a `linux/amd64` image on `ghcr.io`, pinned by digest, that
follows its [agent contract](https://github.com/review-bench/ReviewBench/blob/main/AGENT_CONTRACT.md):
one container per PR, checkout at `/work/repo`, findings JSON at `$RB_OUT`, and
egress only to declared hosts. There is no GitHub App or API access.

[`cmd/reviewbench-agent`](../cmd/reviewbench-agent) benchmarks the reviewer extracted to
[Quince](https://github.com/lox/quince): the `reviewbot-v1` mode from [pinned-models.js](reviews/pinned-models.js),
the embedded methodology and severity rubric, `ParseResult` validation and
changed-line anchoring. Differences from production: the Amp CLI runs locally in
the container rather than in an orb (there is nothing to clone from), and the
prompt says the checkout is already at head. It fails the PR unless the thread
records plugin mode `reviewbot-v1` (locally run plugin modes report their base
mode, `medium`, in the stream, so the stream's label is not checked). Each finding's message is
`[severity] title: message Suggested fix: suggestion`.

The `mode` configuration label picks the reviewer. `reviewbot-v1` (the default)
is the first reviewer alone. `reviewbot-v2` is what production runs: when the
first review finds two or more high or critical issues on changed lines, the
`reviewbot-v1-escalate` mode reviews the PR again, and its findings that don't
overlap the first review's lines are added. It starts and stops as production's
would, with the container's limit standing in for the job timeout. If the second
reviewer fails or stalls, the first review is kept. Unlike production, the second
reviewer never starts early on large diffs, so v2 runs take longer. `run.sh`
passes `RB_CONFIG_MODE` through, keeps one mode per tag, and stops if an image
ignores the mode. Set `RB_AMP_LOG_FILE` to keep
the Amp CLI's log, for example when a run hangs.

## Build and try

```sh
docker build --platform linux/amd64 -f cmd/reviewbench-agent/Dockerfile -t amp-review-bench .
# from a ReviewBench clone; spends Amp credits
scripts/try-agent.sh amp-review-bench --pr 0 -e AMP_API_KEY
```

The key must belong to an account that may run `reviewbot-v1` threads. The agent
keeps the thread private and archives it after the last attempt. It shares
Quince's limit of three calls in one thread under one deadline. It retries
explicit transient failures after 5 then 20 seconds. If a completed answer fails
validation and a call remains, it asks once for corrected JSON without another
review. It never retries a truncated stream or accepts a different thread.

To score locally, follow ReviewBench's
[offline evaluation](https://github.com/review-bench/ReviewBench/blob/main/docs/OFFLINE_EVAL.md)
with judge `claude-sonnet-5`. Its `models.json` example also needs
`"compat": { "forceAdaptiveThinking": true }` and `"maxTokens": 8192` (as in its
Harbor export); otherwise Anthropic rejects every judge call and the matcher
reports invalid JSON. Use `--concurrency 1` unless the Anthropic key allows more
concurrent connections.

## Buildkite publishing

Buildkite builds the amd64 adapter on PRs that change its source, Go dependencies,
model pins or build configuration. After gateway checks pass, non-PR `main`
webhook builds look up the hash of those inputs on GHCR in parallel with deploy.
If the image is missing, Buildkite publishes it to
`ghcr.io/lox/amp-mcp-gateway-reviewbench` with both the input hash and full
commit SHA as tags. This catches changes missed by an earlier failed build.
Copy the `@sha256:…` reference from the build summary into ReviewBench when
choosing a new version. Publishing neither updates the registration nor starts a run.

Keep GitHub tag builds disabled on this pipeline: a tag named `main` can match
the branch policy. Create `AMP_MCP_GATEWAY_GHCR_PUSH` in Buildkite under **Agents →
Hosted → Secrets**. Use a dedicated GitHub classic token for `lox` with
[`write:packages`](https://github.com/settings/tokens/new?scopes=write:packages)
and no `repo` or `delete:packages` scope. Restrict agent access to the
[same policy as the Fly deploy secret](dev.md#buildkite-ci-and-deployment).
The adapter image needs no Amp or judge credentials at build time.

## Compare models

[`reviewbench/`](reviewbench) compares `reviewbot-v1` models on the 25 test PRs
with the same image, prompt and judge. `data/` holds the judge output, timings
and credits of every run so far, plus ReviewBench's golden sets for these PRs;
`scoreboard.py` prints the comparison tables from it. `data/` is stored in Git LFS
and ordinary clones skip it (`.lfsconfig`), so CI and review checkouts stay small.
To add a model (spends Amp credits):

```sh
git lfs pull --include="docs/reviewbench/data/**" --exclude=""
docs/reviewbench/build.sh <tag> <provider/model> <effort>
RB_SRC=<ReviewBench clone> docs/reviewbench/run.sh <tag> 4
docs/reviewbench/usage.sh <tag>
# add a RUNS line in scoreboard.py, then
python3 -I docs/reviewbench/scoreboard.py snapshot && python3 -I docs/reviewbench/scoreboard.py
```

One round of 25 PRs has 35 high and 128 medium golden issues, so high-severity
recall differences below about 15 points are noise.

`run.sh` saves the agent's retry summary in `timing.txt` alongside each timed
run, one line per reviewer. For example,
`retries 7 reviewbot-v1 transient=1 repair=true success=true` means PR index 7's
first reviewer needed one transient retry and one JSON resend before it returned
valid findings; a `reviewbot-v1-escalate` line follows when a v2 run escalated. Count `repair=true success=true` for successful repairs. A
fresh container run adds a separate record. Older images and interrupted runs
may have no summary, which is different from zero retries.

`run.sh <tag> <workers> full` reviews all 219 PRs instead; add those runs to
`FULL_RUNS`. One round of a production-priced model is roughly 9 times a 25-PR
run in credits and time, and checkouts are removed after each review to bound disk.

`run.sh` judges only when every PR in the set has valid findings, and judges against
the saved golden sets in `data/golden` (all 219, copied from ReviewBench at
`4055596`). To score a review that keeps failing as zero
findings, give it an empty findings file and rerun.

Known gap: `try-agent.sh` does not enforce the portal's egress allowlist, so a
local reviewer could reach the PRs' public discussion. Every scoreboard run so far
ran this way, so compare them with each other, not with leaderboard entries. Even
under the portal, Amp's own web tools run server-side behind the allowed
`ampcode.com` host. Run a scored model under a provider-only egress policy before
comparing it with the leaderboard.

## Register

Known gap: the adapter runs the Amp CLI, with tools allowed, in the untrusted
checkout while `AMP_API_KEY` is in its environment, so a repository could steer the
reviewer into printing the key into the transcript or findings. Before submitting,
keep the key in a separate process (for example a local proxy that adds the
`Authorization` header) and run the CLI as a user that holds only a placeholder.
Until then, use a dedicated low-limit key.

Push the image to `ghcr.io` and register it at <https://review-bench.ai/submit/>
(GitHub sign-in). The portal opens the manifest PR; a maintainer merging it is
the approval. The package is public, so ReviewBench pulls it anonymously.
Then enter `AMP_API_KEY` in the portal's credentials form. Expected manifest:

```json
{
  "name": "amp-review",
  "display_name": "Amp Review",
  "provider": "Amp",
  "image": "ghcr.io/lox/amp-mcp-gateway-reviewbench@sha256:<digest>",
  "image_visibility": "public",
  "configuration": [{ "key": "mode", "value": "reviewbot-v1" }],
  "secrets": { "env": ["AMP_API_KEY"] },
  "model_api_url": "https://ampcode.com",
  "contacts": ["lox"]
}
```

A portal test run covers the 25 test PRs; a final run is three rounds of all 219
(about 680 reviews). If the first PR fails on a refused host, add that host to
`egress`.
