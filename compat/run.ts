// Runs the suite against one backend: `node compat/run.ts native`.

import { spawn } from "node:child_process";
import { globSync } from "node:fs";
import { BACKENDS, type Backend, start } from "./lib/stack.ts";

const [backend, ...patterns] = process.argv.slice(2);
if (!backend || !(backend in BACKENDS)) {
  console.error(`Usage: node compat/run.ts <${Object.keys(BACKENDS).join("|")}> [test files]`);
  process.exit(2);
}

const stack = await start(backend as Backend);
const files = patterns.length ? patterns : globSync("compat/tests/*.test.ts").sort();
const tests = spawn(process.execPath, ["--test", ...files], {
  stdio: "inherit",
  env: {
    ...process.env,
    COMPAT_BACKEND: backend,
    COMPAT_URL: stack.url,
    COMPAT_PUBLISHABLE_KEY: stack.publishableKey,
    COMPAT_SECRET_KEY: stack.secretKey,
    COMPAT_DATABASE_URL: stack.databaseUrl,
  },
});
const code = await new Promise<number>((done) => tests.once("exit", (code) => done(code ?? 1)));
await stack.stop();
process.exit(code);
