#!/usr/bin/env bash
# Huddle on this machine: its own PostgreSQL in Docker, or the one ADMIN_DATABASE_URL names. Keys stay in .huddle.env and .signing_keys.json.
set -euo pipefail
cd "$(dirname "$0")/../.."

[ -d node_modules ] || pnpm install --frozen-lockfile
if [ -z "${ADMIN_DATABASE_URL:-}" ]; then
  docker start huddle-pg 2>/dev/null || docker run -d --name huddle-pg \
    -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:26432:5432 postgres:17 -c wal_level=logical
  until docker exec huddle-pg pg_isready -qh 127.0.0.1; do sleep 0.5; done
  # From before changes to tables were watched.
  if [ "$(docker exec huddle-pg psql -U postgres -tAc 'show wal_level')" != logical ]; then
    docker exec huddle-pg psql -U postgres -qc 'alter system set wal_level = logical'
    docker restart huddle-pg
    until docker exec huddle-pg pg_isready -qh 127.0.0.1; do sleep 0.5; done
  fi
  export ADMIN_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:26432/postgres
fi
cargo build --release -p umber-server -p huddle
env=examples/huddle/.huddle.env
[ -f $env ] || {
  (umask 077 && target/release/umber keys > $env)
  echo "DATABASE_PASSWORD=$(openssl rand -hex 16)" >> $env
}
# From before there was one.
grep -q S3_ACCESS_KEY_ID $env || target/release/umber keys | grep S3_ >> $env
keys=examples/huddle/.signing_keys.json
[ -f $keys ] || (umask 077 && target/release/umber keys signing > $keys)
grep -q ENCRYPTION_KEYS $env || echo "UMBER_ENCRYPTION_KEYS=huddle=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d =)" >> $env
set -a
. $env
UMBER_JWT_KEYS=$keys
UMBER_HOOK_CUSTOM_ACCESS_TOKEN=pg-functions://postgres/public/name_in_token
DATABASE_URL="postgres://authenticator:$DATABASE_PASSWORD@${ADMIN_DATABASE_URL##*@}"
UMBER_MFA_RECOVERY_CODES_ENROLL=true
UMBER_MFA_RECOVERY_CODES_VERIFY=true
UMBER_OAUTH_SERVER_ENABLED=true
UMBER_OAUTH_SERVER_AUTHORIZATION_PATH=/consent
UMBER_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION=true
UMBER_ENABLE_SIGNUP=${UMBER_ENABLE_SIGNUP:-true}
UMBER_ENABLE_ANONYMOUS=${UMBER_ENABLE_ANONYMOUS:-true}
UMBER_ENABLE_MANUAL_LINKING=${UMBER_ENABLE_MANUAL_LINKING:-true}
UMBER_STORAGE_DIR=${UMBER_STORAGE_DIR:-examples/huddle/storage}
UMBER_LISTEN=${UMBER_LISTEN:-127.0.0.1:8000}
# Passkeys belong to a name, which an IP address is not.
UMBER_PUBLIC_URL=${UMBER_PUBLIC_URL:-http://localhost:${UMBER_LISTEN##*:}}
UMBER_SITE_URL=${UMBER_SITE_URL:-$UMBER_PUBLIC_URL}
case $UMBER_SITE_URL in
  https://* | http://localhost*) UMBER_ENABLE_PASSKEYS=${UMBER_ENABLE_PASSKEYS:-true} ;;
esac
if command -v deno > /dev/null; then
  UMBER_FUNCTIONS_DIR=examples/huddle/supabase/functions
  # Itself, not a version manager's stand-in.
  UMBER_DENO=$(deno eval 'console.log(Deno.execPath())')
else
  echo "Without Deno the digest of a list is the one in Rust"
fi
MALLOC_TRIM_THRESHOLD_=${MALLOC_TRIM_THRESHOLD_:-131072}
target/release/umber migrate examples/huddle/migrations
unset ADMIN_DATABASE_URL
echo "Huddle is at $UMBER_PUBLIC_URL"
exec target/release/huddle
