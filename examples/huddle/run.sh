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
cargo build --release -p ferrumbase-server -p huddle
env=examples/huddle/.huddle.env
[ -f $env ] || {
  (umask 077 && target/release/ferrumbase keys > $env)
  echo "DATABASE_PASSWORD=$(openssl rand -hex 16)" >> $env
}
# From before there was one.
grep -q S3_ACCESS_KEY_ID $env || target/release/ferrumbase keys | grep S3_ >> $env
keys=examples/huddle/.signing_keys.json
[ -f $keys ] || (umask 077 && target/release/ferrumbase keys signing > $keys)
grep -q ENCRYPTION_KEYS $env || echo "FERRUMBASE_ENCRYPTION_KEYS=huddle=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d =)" >> $env
set -a
. $env
FERRUMBASE_JWT_KEYS=$keys
FERRUMBASE_HOOK_CUSTOM_ACCESS_TOKEN=pg-functions://postgres/public/name_in_token
DATABASE_URL="postgres://authenticator:$DATABASE_PASSWORD@${ADMIN_DATABASE_URL##*@}"
FERRUMBASE_MFA_RECOVERY_CODES_ENROLL=true
FERRUMBASE_MFA_RECOVERY_CODES_VERIFY=true
FERRUMBASE_OAUTH_SERVER_ENABLED=true
FERRUMBASE_OAUTH_SERVER_AUTHORIZATION_PATH=/consent
FERRUMBASE_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION=true
FERRUMBASE_ENABLE_SIGNUP=${FERRUMBASE_ENABLE_SIGNUP:-true}
FERRUMBASE_ENABLE_ANONYMOUS=${FERRUMBASE_ENABLE_ANONYMOUS:-true}
FERRUMBASE_ENABLE_MANUAL_LINKING=${FERRUMBASE_ENABLE_MANUAL_LINKING:-true}
FERRUMBASE_STORAGE_DIR=${FERRUMBASE_STORAGE_DIR:-examples/huddle/storage}
FERRUMBASE_LISTEN=${FERRUMBASE_LISTEN:-127.0.0.1:8000}
# Passkeys belong to a name, which an IP address is not.
FERRUMBASE_PUBLIC_URL=${FERRUMBASE_PUBLIC_URL:-http://localhost:${FERRUMBASE_LISTEN##*:}}
FERRUMBASE_SITE_URL=${FERRUMBASE_SITE_URL:-$FERRUMBASE_PUBLIC_URL}
case $FERRUMBASE_SITE_URL in
  https://* | http://localhost*) FERRUMBASE_ENABLE_PASSKEYS=${FERRUMBASE_ENABLE_PASSKEYS:-true} ;;
esac
if command -v deno > /dev/null; then
  FERRUMBASE_FUNCTIONS_DIR=examples/huddle/supabase/functions
  # Itself, not a version manager's stand-in.
  FERRUMBASE_DENO=$(deno eval 'console.log(Deno.execPath())')
else
  echo "Without Deno there is no digest of a list: its button is left out"
fi
MALLOC_TRIM_THRESHOLD_=${MALLOC_TRIM_THRESHOLD_:-131072}
target/release/ferrumbase migrate examples/huddle/migrations
unset ADMIN_DATABASE_URL
echo "Huddle is at $FERRUMBASE_PUBLIC_URL"
exec target/release/huddle
