#!/usr/bin/env bash
# Downloads the pinned load generator the benchmarks use into .bin/.
set -euo pipefail
cd "$(dirname "$0")/.."
OHA=1.17.0

mkdir -p .bin
if [ "$(.bin/oha --version 2>/dev/null)" = "oha $OHA" ]; then exit 0; fi
curl -fsSL "https://github.com/hatoo/oha/releases/download/v$OHA/oha-linux-amd64" -o .bin/oha
chmod +x .bin/oha
