#!/usr/bin/env bash
# Runs what CI checks on this machine, with what it leaves to a release, and tells GitHub with
# https://github.com/basecamp/gh-signoff, so that CI skips it: `scripts/signoff.sh [job…]`, then push. GitHub has to
# know a commit to take a word about it, hence the ref `refs/signoff/head`, which is no branch and starts no CI.
set -euo pipefail
cd "$(dirname "$0")/.."

[ $# -gt 0 ] || set -- lint test app full
clean() { [ -z "$(git status --porcelain)" ] || { echo "commit first: what is signed off is a commit" >&2; exit 1; }; }
clean
commit=$(git rev-parse HEAD)
for job in "$@"; do scripts/ci.sh "$job"; done
clean
[ "$(git rev-parse HEAD)" = "$commit" ] || { echo "HEAD moved meanwhile" >&2; exit 1; }

git push --quiet --force origin "$commit:refs/signoff/head"
gh signoff -f --commit "$commit" "$@"
