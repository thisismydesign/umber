#!/usr/bin/env bash
# Regenerates crates/ferrumbase/tests/it/zoo.json: PostgREST's own description of the schema in compat/zoo.
# Needs TEST_DATABASE_URL and a release build.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/fetch-services.sh
node --input-type=module -e '
  import { writeFileSync } from "node:fs";
  import { start } from "./compat/lib/stack.ts";
  const stack = await start("postgrest", { migrations: "compat/zoo" });
  try {
    const response = await fetch(`${stack.url}/rest/v1/`, { headers: { apikey: stack.secretKey } });
    writeFileSync("crates/ferrumbase/tests/it/zoo.json", JSON.stringify(await response.json()) + "\n");
  } finally {
    await stack.stop();
  }
'
