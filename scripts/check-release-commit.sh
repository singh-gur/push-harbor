#!/usr/bin/env bash
# Fails unless <commit> is on main and a CI workflow run passed for it. Used by the release
# workflow's preflight job and by `just release-tag`; needs gh (in Actions: GH_TOKEN, GH_REPO).
set -euo pipefail
sha=$(git rev-parse "${1:?usage: check-release-commit.sh <commit>}^{commit}")
# compare main...sha is "behind" or "identical" exactly when sha is an ancestor of main.
status=$(gh api "repos/{owner}/{repo}/compare/main...$sha" --jq .status) ||
  { echo "$sha is not on GitHub"; exit 1; }
case "$status" in
  behind | identical) ;;
  *) echo "$sha is not on main (compare: $status)"; exit 1 ;;
esac
passed=$(gh api "repos/{owner}/{repo}/actions/workflows/ci.yml/runs?head_sha=$sha&status=success" --jq .total_count)
[ "$passed" -gt 0 ] || { echo "no passing CI run for $sha yet; wait for CI on main, then re-run"; exit 1; }
echo "$sha is on main and passed CI"
