#!/usr/bin/env bash
# Builds Umber, measures it next to Supabase and writes the results into the documents: `scripts/bench.sh`, or a
# part of it, as docs/benchmarks.md has it.
set -euo pipefail
cd "$(dirname "$0")/.."

scripts/build-release.sh -p umber-server -p umber-bench
scripts/fetch-oha.sh
pnpm install --frozen-lockfile
node bench/run.ts "$@"
