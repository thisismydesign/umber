// Runs Stash's own Playwright specs, untouched, against the Stash example: `node compat/stash.ts native`.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { BACKENDS, type Backend, start } from "./lib/stack.ts";

const REPOSITORY = "https://github.com/thisismydesign/stash";
const REVISION = "dc5c736f7b7ebdb551f179f3318174bdd0343ce7";

const [backend, ...specs] = process.argv.slice(2);
if (!backend || !BACKENDS[backend as Backend]) {
  console.error("Usage: node compat/stash.ts <gotrue_postgrest|postgrest|native> [specs]");
  process.exit(2);
}
const root = resolve(import.meta.dirname, "..");
const checkout = join(root, ".bin/stash");
const run = (command: string, ...args: string[]) =>
  execFileSync(command, args, { cwd: checkout, stdio: "inherit" });

if (!existsSync(checkout)) execFileSync("git", ["clone", "-q", REPOSITORY, checkout]);
run("git", "checkout", "-q", REVISION);
run("pnpm", "install", "--frozen-lockfile", "--silent");

const stack = await start(backend as Backend, {
  binary: join(root, "target/release/stash"),
  migrate: join(root, "target/release/ferrumbase"),
  migrations: join(checkout, "supabase/migrations"),
  env: { FERRUMBASE_SITE_URL: "http://localhost:4199" },
});
const { status } = spawnSync("pnpm", ["exec", "playwright", "test", ...specs], {
  cwd: checkout,
  stdio: "inherit",
  env: {
    ...process.env,
    SUPABASE_URL: stack.url,
    SUPABASE_SECRET_KEY: stack.secretKey,
    VITE_SUPABASE_URL: stack.url,
    VITE_SUPABASE_KEY: stack.publishableKey,
  },
});
await stack.stop();
process.exit(status ?? 1);
