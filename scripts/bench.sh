#!/usr/bin/env bash
# Builds Ferrumbase, measures it next to Supabase and writes the results into the documents: `scripts/bench.sh`, or a
# part of it, as docs/benchmarks.md has it.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -p ferrumbase-server
scripts/fetch-oha.sh
pnpm install --frozen-lockfile
node bench/run.ts "$@"
