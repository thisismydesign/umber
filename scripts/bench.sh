#!/usr/bin/env bash
# Builds Ferrumbase, measures it next to Supabase and writes the results into the documents: `scripts/bench.sh`, or
# `scripts/bench.sh ferrumbase` to try one of bench/report.ts's targets and write nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -p ferrumbase-server
scripts/fetch-oha.sh
pnpm install --frozen-lockfile
node bench/run.ts "$@"
