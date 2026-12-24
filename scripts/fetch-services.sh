#!/usr/bin/env bash
# Downloads the pinned reference services as native binaries into .bin/.
set -euo pipefail
cd "$(dirname "$0")/.."

GOTRUE=v2.197.0
POSTGREST=v16.5

mkdir -p .bin/gotrue
if [ "$(cat .bin/versions 2>/dev/null)" = "$GOTRUE $POSTGREST" ]; then exit 0; fi
curl -fsSL "https://github.com/supabase/auth/releases/download/$GOTRUE/auth-$GOTRUE-amd64.tar.xz" | tar xJ -C .bin/gotrue
curl -fsSL "https://github.com/PostgREST/postgrest/releases/download/$POSTGREST/postgrest-$POSTGREST-linux-static-x86-64.tar.xz" | tar xJ -C .bin
echo "$GOTRUE $POSTGREST" > .bin/versions
