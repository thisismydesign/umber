// Runs an application's own Playwright specs, untouched, against this server: `node compat/app.ts stash native`.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { BACKENDS, type Backend, type Options, start } from "./lib/stack.ts";

type App = {
  repository: string;
  revision: string;
  /** Where the specs serve the app. */
  site: string;
  options: Options;
  /** What its Edge Functions need beside what every one gets; without it they are left alone. */
  secrets?: Record<string, string>;
  /** Data the specs count on. */
  seed?: string;
};

const root = resolve(import.meta.dirname, "..");
const APPS: Record<string, App> = {
  // Its Edge Function is Rust here; see examples/stash.
  stash: {
    repository: "https://github.com/thisismydesign/stash",
    revision: "dc5c736f7b7ebdb551f179f3318174bdd0343ce7",
    site: "http://localhost:4199",
    options: {
      binary: join(root, "target/release/stash"),
      migrate: join(root, "target/release/ferrumbase"),
    },
  },
  // Its Edge Functions run as they are, on Deno.
  vantage: {
    repository: "https://github.com/thisismydesign/vantage",
    revision: "1b53f1c9f6426dc1a2e8eba246655ab6687fdc1e",
    site: "http://localhost:4199",
    options: {},
    secrets: { VANTAGE_SITE_URL: "http://localhost:4199" },
    seed: "supabase/seed/00_template.sql",
  },
};

const [name, backend, ...specs] = process.argv.slice(2);
const app = APPS[name];
if (!app || !BACKENDS[backend as Backend]) {
  console.error("Usage: node compat/app.ts <stash|vantage> <gotrue_postgrest|postgrest|native>");
  process.exit(2);
}
const checkout = join(root, ".bin", name);
const run = (command: string, ...args: string[]) =>
  execFileSync(command, args, { cwd: checkout, stdio: "inherit" });
if (!existsSync(checkout)) execFileSync("git", ["clone", "-q", app.repository, checkout]);
run("git", "checkout", "-q", app.revision);
run("pnpm", "install", "--frozen-lockfile", "--silent");

const secrets = join(tmpdir(), `${name}-${process.pid}.env`);
const pairs = Object.entries(app.secrets ?? {}).map(([key, value]) => `${key}=${value}\n`);
writeFileSync(secrets, pairs.join(""));
const stack = await start(backend as Backend, {
  ...app.options,
  migrations: join(checkout, "supabase/migrations"),
  functions: app.secrets && join(checkout, "supabase/functions"),
  seed: app.seed && join(checkout, app.seed),
  env: { FERRUMBASE_SITE_URL: app.site, FERRUMBASE_FUNCTIONS_ENV_FILE: secrets },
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
rmSync(secrets);
process.exit(status ?? 1);
