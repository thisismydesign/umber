// Runs the suite against one backend: `node compat/run.ts native`, or `external` for whatever COMPAT_URL,
// COMPAT_PUBLISHABLE_KEY and COMPAT_SECRET_KEY point at, prepared with the fixture.

import { spawn } from "node:child_process";
import { globSync } from "node:fs";
import { availableParallelism } from "node:os";
import { resolve } from "node:path";
import { ENCRYPTION_KEYS, start } from "./lib/stack.ts";

const [backend, ...patterns] = process.argv.slice(2);
if (backend !== "supabase" && backend !== "native" && backend !== "external") {
  console.error("Usage: node compat/run.ts <supabase|native|external> [test files]");
  process.exit(2);
}

const functions = resolve(import.meta.dirname, "supabase/functions");
const env = { UMBER_SCHEMAS: "public,pgmq_public", UMBER_ENCRYPTION_KEYS: ENCRYPTION_KEYS };
const stack = backend === "external" ? undefined : await start(backend, { functions, env });
const files = patterns.length ? patterns : globSync("compat/tests/*.test.ts").sort();
// Supabase's gateway holds 512 connections, and drops some that are in use when many files ask at once.
const most = Math.min(4, Math.max(1, availableParallelism() - 1));
const few = backend === "supabase" ? [`--test-concurrency=${most}`] : [];
const tests = spawn(process.execPath, ["--test", "--test-force-exit", ...few, ...files], {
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
