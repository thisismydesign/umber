#!/usr/bin/env bash
# Downloads the pinned load generator the benchmarks use into .bin/.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .bin
curl -fsSL https://github.com/hatoo/oha/releases/download/v1.17.0/oha-linux-amd64 -o .bin/oha
chmod +x .bin/oha
