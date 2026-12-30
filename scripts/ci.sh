#!/usr/bin/env bash
# What is checked before a push, one job at a time: `scripts/ci.sh lint|test|app|full`. Needs TEST_DATABASE_URL but for
# `lint`. CI runs `full` for a release only.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
lint)
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  # The library as others get it, with Postrust as published.
  cargo publish --dry-run --locked -p umber-backend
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
  cargo build --release -p umber-server -p huddle
  scripts/fetch-services.sh
  pnpm install --frozen-lockfile
  pnpm run compat native
  for suite in auth restart differential huddle studio; do pnpm run "compat:$suite"; done
  ;;
full) # The same tests on Supabase itself and on a machine with nothing else, and a move from there to here.
  # Its containers have one name on a machine, so whoever comes second waits.
  exec 9> /tmp/umber-reference.lock
  flock -n 9 || { echo "waiting for another run to end" >&2; flock 9; }
  export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_OPT_LEVEL=1
  cargo build --release -p umber-server
  scripts/fetch-services.sh
  pnpm install --frozen-lockfile
  beside=$(mktemp)
  ended() { rm -f "$beside"; supabase stop --workdir compat --no-backup || true; }
  trap ended EXIT
  supabase stop --workdir compat --no-backup
  (scripts/clean-machine.sh && pnpm run compat:graphql && pnpm run compat:meta) > "$beside" 2>&1 &
  pnpm run compat supabase
  pnpm run compat:import
  wait $! || { cat "$beside"; exit 1; }
  ;;
*)
  echo "usage: scripts/ci.sh lint|test|app|full" >&2
  exit 2
  ;;
esac
