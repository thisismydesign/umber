#!/usr/bin/env bash
# Runs the black-box suite against a machine that has PostgreSQL and the release binary, and nothing else:
# the official postgres image with pgvector and one file added. `scripts/clean-machine.sh [binary]`
set -euo pipefail
binary=$(realpath "${1:-$(dirname "$0")/../target/release/umber}")
cd "$(dirname "$0")/.."

name=umber-clean-machine
port=${PORT:-26600}
export COMPAT_URL=http://127.0.0.1:$port COMPAT_INSIDE_URL=http://127.0.0.1:8000
export COMPAT_PUBLISHABLE_KEY=sb_publishable_clean COMPAT_SECRET_KEY=sb_secret_clean
trap 'docker rm -f "$name" >/dev/null' EXIT

docker run -d --name "$name" -p "127.0.0.1:$port:8000" -e POSTGRES_PASSWORD=postgres \
  -v "$binary:/usr/local/bin/umber:ro" -v "$PWD/compat/supabase/migrations:/migrations:ro" \
  -e ADMIN_DATABASE_URL=postgres://postgres:postgres@127.0.0.1/postgres \
  -e DATABASE_URL=postgres://authenticator:clean@127.0.0.1/postgres \
  -e UMBER_LISTEN=0.0.0.0:8000 -e UMBER_PUBLIC_URL="$COMPAT_URL" \
  -e UMBER_REDIRECT_URLS='http://localhost:4000/*' \
  -e UMBER_JWT_SECRET=only-for-the-clean-machine-and-long-enough \
  -e UMBER_PUBLISHABLE_KEYS="$COMPAT_PUBLISHABLE_KEY" -e UMBER_SECRET_KEYS="$COMPAT_SECRET_KEY" \
  -e UMBER_S3_ACCESS_KEY_ID=625729a08b95bf1b7ff351a663f3a23c \
  -e UMBER_S3_SECRET_ACCESS_KEY=850181e4652dd023b7a98c58ae0d2d34bd487ee0cc3254aed6eda37307425907 \
  -e UMBER_SCHEMAS=public,pgmq_public -e UMBER_STORAGE_DIR=/var/lib/umber -e UMBER_REFRESH_REUSE_INTERVAL=1 \
  -e UMBER_AUTH_RATE_LIMIT=0 -e UMBER_REALTIME_PERSIST=true pgvector/pgvector:pg17 -c wal_level=logical >/dev/null
# The image's first server listens on its socket only, so an answer over TCP is the lasting one's.
answers() { timeout 60 bash -c 'until "$@" > /dev/null 2>&1; do sleep 0.2; done' - "$@"; }
answers docker exec "$name" pg_isready -q -h 127.0.0.1 || { docker logs "$name" >&2; exit 1; }
docker exec "$name" umber migrate /migrations
docker exec -d "$name" sh -c 'exec umber serve > /tmp/umber.log 2>&1'
answers curl -fs "$COMPAT_URL/healthz" || { docker exec "$name" cat /tmp/umber.log >&2; exit 1; }

docker top "$name" -eo pid,comm | awk 'NR > 1 { print $2 }' | sort | uniq -c
node compat/run.ts external
