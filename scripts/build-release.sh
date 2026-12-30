#!/usr/bin/env bash
# Builds what is released, into target/release: once to record what typical requests run, and again with that in hand.
# `scripts/build-release.sh`, or with `-p` for each package. Needs Docker, Node and Deno; docs/technical.md says why.
set -euo pipefail
cd "$(dirname "$0")/.."

[ $# -gt 0 ] || set -- -p umber-server
out=$PWD/target/recorded
library=$(rustc --print target-libdir)
tools=$library/../bin
postgres=umber-build-release-$$
port=${PORT:-26700}
trap 'docker rm -fv "$postgres" >/dev/null' EXIT

# Cargo does not build dependencies again when what was recorded has changed.
rm -rf "$out/profile" "$out/second"
mkdir -p "$out/profile"
# Both builds need the same functions of the same names, for one to fit the other, and a crate's settings are part of
# those. The limit is for the second: a task with a large frame would become part of the loop that each of the
# runtime's threads runs.
export CARGO_PROFILE_RELEASE_STRIP=false
frames=-Cllvm-args=-inline-max-stacksize=8192
RUSTFLAGS="-Cprofile-generate=$out/profile/tests $frames" \
  cargo build --release --locked -p umber-server --target-dir "$out/first"
# What build scripts and macros ran, which are built alike.
rm -rf "$out/profile/tests"

pnpm install --frozen-lockfile
docker run -d --name "$postgres" --shm-size 256m -p "127.0.0.1:$port:5432" -e POSTGRES_PASSWORD=postgres \
  pgvector/pgvector:pg17 -c wal_level=logical -c max_connections=200 -c max_replication_slots=50 -c fsync=off >/dev/null
export TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:$port/postgres
export COMPAT_BINARY=$out/first/release/umber
# The image's first server listens on its socket only, so an answer over TCP is the lasting one's.
timeout 60 bash -c 'until docker exec "$0" pg_isready -q -h 127.0.0.1; do sleep 0.2; done' "$postgres"
node compat/typical.ts "$out/profile"
# So that nothing the server does passes for something it never does.
node compat/run.ts native

ran() { "$tools/llvm-profdata" show --all-functions --counts "$1" | awk '
  /^  [^ ].*:$/ { name = $1; sub(/:$/, "", name); sub(/.*;/, "", name) }
  /^    Block counts: .*[1-9]/ { print name }'; }
"$tools/llvm-profdata" merge -o "$out/all.profdata" "$out"/profile/*.profraw "$out/profile/tests"
# By what an application comes to need, so that a server keeps in memory what its own does: what every server runs, with
# Rust's own library, of which nothing is recorded, and then what each further part adds.
{
  ran "$out/profile/start.profraw"
  "$tools/llvm-nm" --defined-only --format=just-symbols "$library"/lib{std,core,alloc}-*.rlib 2>/dev/null | grep '^_[RZ]'
  for part in accounts rows files everything; do ran "$out/profile/$part.profraw"; done
} | awk '!seen[$0]++' > "$out/order"

# LLD can lay functions out in an order, and is not every platform's linker.
lld="-Clink-arg=-fuse-ld=lld -Clink-arg=-B$tools/gcc-ld"
order="-Clink-arg=-Wl,-z,keep-text-section-prefix,--symbol-ordering-file=$out/order,--no-warn-symbol-ordering"
RUSTFLAGS="-Cprofile-use=$out/all.profdata $frames $lld $order" \
  cargo build --release --locked "$@" --target-dir "$out/second"
mkdir -p target/release
for each in $(find "$out/second/release" -maxdepth 1 -type f -executable); do
  # The compiler does not say when a recording fits nothing.
  hot=$("$tools/llvm-size" -A "$each" | awk '$1 == ".text.hot" { print $2 }')
  [ "${hot:-0}" -gt 500000 ] || { echo "$each was built without what was recorded" >&2; exit 1; }
  "$tools/llvm-strip" -o "target/release/$(basename "$each")" "$each"
done
