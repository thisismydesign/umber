// Runs the suite against one backend: `node compat/run.ts native`, or `external` for whatever COMPAT_URL,
// COMPAT_PUBLISHABLE_KEY and COMPAT_SECRET_KEY point at, prepared with the fixture.

import { spawn } from "node:child_process";
import { globSync } from "node:fs";
import { resolve } from "node:path";
import { BACKENDS, type Backend, ENCRYPTION_KEYS, start } from "./lib/stack.ts";

const [backend, ...patterns] = process.argv.slice(2);
const external = backend === "external";
if (!backend || !(external || backend in BACKENDS)) {
  const names = [...Object.keys(BACKENDS), "external"].join("|");
  console.error(`Usage: node compat/run.ts <${names}> [test files]`);
  process.exit(2);
}

const functions = resolve(import.meta.dirname, "supabase/functions");
const env = {
  FERRUMBASE_SCHEMAS: "public,pgmq_public",
  // GoTrue would need them as well.
  ...(backend === "native" && { FERRUMBASE_ENCRYPTION_KEYS: ENCRYPTION_KEYS }),
};
const stack = external ? undefined : await start(backend as Backend, { functions, env });
const files = patterns.length ? patterns : globSync("compat/tests/*.test.ts").sort();
const tests = spawn(process.execPath, ["--test", "--test-force-exit", ...files], {
  stdio: "inherit",
  env: {
    ...process.env,
    COMPAT_BACKEND: backend,
    ...(stack && {
      COMPAT_URL: stack.url,
      COMPAT_PUBLISHABLE_KEY: stack.publishableKey,
      COMPAT_SECRET_KEY: stack.secretKey,
      COMPAT_ANON_KEY: stack.anonKey,
      COMPAT_DATABASE_URL: stack.databaseUrl,
    }),
  },
});
const code = await new Promise<number>((done) => tests.once("exit", (code) => done(code ?? 1)));
await stack?.stop();
process.exit(code);
