// Runs an application's own Playwright specs, untouched, against this server: `node compat/app.ts stash native`.

import { type ChildProcess, execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { BACKENDS, type Backend, type Options, type Stack, freePort, start } from "./lib/stack.ts";

type App = {
  repository: string;
  revision: string;
  /** Where the specs serve the app. */
  site: string;
  options: Options;
  /** Edge Functions that stay on Deno, by name: the port each gets is known before the server starts. */
  functions: string[];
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
    functions: [],
  },
  // Its Edge Functions run as they are, each a Deno process behind this server.
  vantage: {
    repository: "https://github.com/thisismydesign/vantage",
    revision: "1b53f1c9f6426dc1a2e8eba246655ab6687fdc1e",
    site: "http://localhost:4199",
    options: {},
    functions: ["vantage", "watchlist"],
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

const ports: Record<string, number> = {};
for (const each of app.functions) ports[each] = await freePort();
const upstreams = Object.entries(ports).map(([each, port]) => `${each}=http://127.0.0.1:${port}`);
const stack = await start(backend as Backend, {
  ...app.options,
  migrations: join(checkout, "supabase/migrations"),
  seed: app.seed && join(checkout, app.seed),
  env: { FERRUMBASE_SITE_URL: app.site, FERRUMBASE_FUNCTIONS: upstreams.join(",") },
});
const functions = Object.entries(ports).map(([each, port]) => serve(stack, each, port));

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
for (const each of functions) each.kill();
await stack.stop();
process.exit(status ?? 1);

function serve(stack: Stack, each: string, port: number): ChildProcess {
  const entry = join(checkout, "supabase/functions", each, "index.ts");
  return spawn("deno", ["run", "-A", entry], {
    cwd: checkout,
    stdio: ["ignore", process.env.COMPAT_LOGS ? "inherit" : "ignore", "inherit"],
    env: {
      ...process.env,
      DENO_SERVE_ADDRESS: `tcp:127.0.0.1:${port}`,
      SUPABASE_URL: stack.url,
      SUPABASE_PUBLISHABLE_KEYS: JSON.stringify({ default: stack.publishableKey }),
      SUPABASE_SECRET_KEYS: JSON.stringify({ default: stack.secretKey }),
      VANTAGE_SITE_URL: app.site,
    },
  });
}
