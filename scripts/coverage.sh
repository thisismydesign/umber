#!/usr/bin/env bash
# Runs every Rust test and fails when a line of the product did not run. `--html` writes a report to look at instead.
# Counts lines, not regions: a `?` whose error never happens leaves its line covered.
set -euo pipefail
cd "$(dirname "$0")/.."

# Tests wait more than they compute, but PostgreSQL shares the machine, and CI's has two cores.
cores=$(nproc)
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-$((cores < 4 ? cores * 2 : 8))}"
ignore='/\.cargo/|/vendor/|/tests/|/rustlib/|/ferrumbase-testing/|examples/minimal/|examples/.*/main\.rs'
if [ "${1:-}" = --html ]; then
  exec cargo llvm-cov --workspace --no-default-ignore-filename-regex --ignore-filename-regex "$ignore" --html
fi
cargo llvm-cov --workspace --no-default-ignore-filename-regex --ignore-filename-regex "$ignore" \
  --show-missing-lines --fail-uncovered-lines 0
