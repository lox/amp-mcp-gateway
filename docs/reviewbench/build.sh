#!/usr/bin/env bash
# Usage: build.sh <tag> <provider/model> <effort>
# Builds amp-review-bench:<tag> from amp-review-bench (see ../reviewbench.md)
# with reviewbot-v1 pinned to another model and effort.
set -euo pipefail
tag=$1 model=$2 effort=$3
dir=$(mktemp -d)
sed -e "s#^const model = \".*\"#const model = \"$model\"#" \
    -e "0,/reasoningEffort: \"medium\"/s##reasoningEffort: \"$effort\"#" \
    "$(dirname "$0")/../reviews/pinned-models.js" > "$dir/pinned-models.js"
grep -q "\"$model\"" "$dir/pinned-models.js"
printf 'FROM amp-review-bench\nCOPY pinned-models.js /root/.config/amp/plugins/pinned-models.js\n' > "$dir/Dockerfile"
docker build -q -t "amp-review-bench:$tag" "$dir"
