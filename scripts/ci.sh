#!/usr/bin/env bash
# What CI checks, one job at a time: `scripts/ci.sh lint|test|app`. Needs TEST_DATABASE_URL but for `lint`.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
lint)
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  pnpm install --frozen-lockfile
  pnpm run lint
  pnpm run typecheck
  ;;
test) # Unit and integration tests; every line must run.
  scripts/coverage.sh
  ;;
app) # Supabase's own client asks the server, then people use the example application and the dashboard in a browser.
  # Optimised less than a release, which takes several times as long to build and behaves the same.
  export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_OPT_LEVEL=1
  cargo build --release -p ferrumbase-server -p huddle
  scripts/fetch-services.sh
  pnpm install --frozen-lockfile
  pnpm run compat native
  for suite in auth restart differential huddle studio; do pnpm run "compat:$suite"; done
  ;;
*)
  echo "usage: scripts/ci.sh lint|test|app" >&2
  exit 2
  ;;
esac
