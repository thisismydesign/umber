#!/usr/bin/env bash
# Runs the black-box suite against a machine that has PostgreSQL and the release binary, and nothing else:
# the official postgres image with one file added. `scripts/clean-machine.sh [binary]`
set -euo pipefail
binary=$(realpath "${1:-$(dirname "$0")/../target/release/ferrumbase}")
cd "$(dirname "$0")/.."

name=ferrumbase-clean-machine
port=${PORT:-26600}
export COMPAT_URL=http://127.0.0.1:$port COMPAT_INSIDE_URL=http://127.0.0.1:8000
export COMPAT_PUBLISHABLE_KEY=sb_publishable_clean COMPAT_SECRET_KEY=sb_secret_clean
trap 'docker rm -f "$name" >/dev/null' EXIT

docker run -d --name "$name" -p "127.0.0.1:$port:8000" -e POSTGRES_PASSWORD=postgres \
  -v "$binary:/usr/local/bin/ferrumbase:ro" -v "$PWD/compat/supabase/migrations:/migrations:ro" \
  -e ADMIN_DATABASE_URL=postgres://postgres:postgres@127.0.0.1/postgres \
  -e DATABASE_URL=postgres://authenticator:clean@127.0.0.1/postgres \
  -e FERRUMBASE_LISTEN=0.0.0.0:8000 -e FERRUMBASE_PUBLIC_URL="$COMPAT_URL" \
  -e FERRUMBASE_REDIRECT_URLS='http://localhost:4000/*' \
  -e FERRUMBASE_JWT_SECRET=only-for-the-clean-machine-and-long-enough \
  -e FERRUMBASE_PUBLISHABLE_KEYS="$COMPAT_PUBLISHABLE_KEY" -e FERRUMBASE_SECRET_KEYS="$COMPAT_SECRET_KEY" \
  -e FERRUMBASE_S3_ACCESS_KEY_ID=625729a08b95bf1b7ff351a663f3a23c \
  -e FERRUMBASE_S3_SECRET_ACCESS_KEY=850181e4652dd023b7a98c58ae0d2d34bd487ee0cc3254aed6eda37307425907 \
  -e FERRUMBASE_SCHEMAS=public,pgmq_public -e FERRUMBASE_STORAGE_DIR=/var/lib/ferrumbase -e FERRUMBASE_REFRESH_REUSE_INTERVAL=1 \
  -e FERRUMBASE_AUTH_RATE_LIMIT=0 postgres:17 -c wal_level=logical >/dev/null
# The image's first server listens on its socket only, so an answer over TCP is the lasting one's.
until docker exec "$name" pg_isready -q -h 127.0.0.1; do sleep 0.2; done
docker exec "$name" ferrumbase migrate /migrations
docker exec -d "$name" ferrumbase serve
until curl -fs "$COMPAT_URL/healthz" >/dev/null; do sleep 0.1; done

docker top "$name" -eo pid,comm | awk 'NR > 1 { print $2 }' | sort | uniq -c
node compat/run.ts external
