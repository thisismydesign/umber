// Starts one of the backends the suite compares, on a disposable database, and stops it again.

import { type ChildProcess, execFile, execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import type { Server } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import pg from "pg";
import { startGateway } from "./gateway.ts";

const run = promisify(execFile);
const ROOT = resolve(import.meta.dirname, "../..");

/**
 * What answers: Supabase as its CLI starts it, this server, or GoTrue and PostgREST on a database this server prepared,
 * with this server for everything else.
 */
export type Backend = "supabase" | "native" | "gotrue_postgrest";

export type Stack = {
  url: string;
  publishableKey: string;
  secretKey: string;
  /** The publishable key's predecessor, which is what the reference's S3 protocol knows. */
  anonKey?: string;
  /** A superuser on the backend's own database. */
  databaseUrl: string;
  /** Where this server keeps files; the reference keeps them in a Docker volume. */
  storageDir?: string;
  /** By name, for measuring. */
  processes: Record<string, number>;
  stop: () => Promise<void>;
  /** Stops every process and starts another backend on the same database and files. */
  restart: (backend: Backend, env?: Record<string, string>, gotrue?: object) => Promise<void>;
};

export type Options = {
  migrations?: string;
  /** Defaults to COMPAT_BINARY, and that to the release build of the server. */
  binary?: string;
  /** What prepares the database, when `binary` only serves. */
  migrate?: string;
  /** Edge Functions, for Deno to run. */
  functions?: string;
  env?: Record<string, string>;
  /** The same for GoTrue, where it answers. */
  gotrue?: Record<string, string>;
  /** Instead of the secret, a key set for PostgREST to verify tokens with. */
  jwks?: string;
  /** Lets `/pg` run SQL and change the schema, as the superuser. */
  sql?: boolean;
  /** Serve here rather than on a free port. */
  port?: number;
};

export const JWT_SECRET = "super-secret-jwt-token-with-at-least-32-characters-long";
const PUBLISHABLE_KEY = "sb_publishable_ACJWlzQHlZjBrEguHvfOxg_3BJgxAaH";
const SECRET_KEY = "sb_secret_N7UND0UgjKTVK-Uodkm0Hg_xSvEMPvz";
/** What the Supabase CLI gives every local stack. */
export const S3_KEY = {
  accessKeyId: "625729a08b95bf1b7ff351a663f3a23c",
  secretAccessKey: "850181e4652dd023b7a98c58ae0d2d34bd487ee0cc3254aed6eda37307425907",
};
/** Opens the vault, and what Auth seals. */
export const ENCRYPTION_KEYS = `compat=${Buffer.alloc(32, 7).toString("base64url")}`;
const SERVICE_PASSWORD = "disposable";

export async function start(backend: Backend, options: Options = {}): Promise<Stack> {
  return backend === "supabase" ? startReference() : startUmber(backend, options);
}

async function startReference(): Promise<Stack> {
  const cli = (...args: string[]) =>
    run("supabase", [...args, "--workdir", "compat"], { cwd: ROOT, maxBuffer: 1 << 26 });
  await cli("start", "-x", "studio,logflare,vector,supavisor,mailpit");
  await Promise.all([withVersions(), withKeptBroadcasts()]);
  const { stdout } = await cli("status", "-o", "json");
  const status = JSON.parse(stdout) as Record<string, string>;
  return {
    url: status.API_URL,
    publishableKey: status.PUBLISHABLE_KEY,
    secretKey: status.SECRET_KEY,
    anonKey: status.ANON_KEY,
    databaseUrl: status.DB_URL,
    processes: {},
    stop: async () => void (await cli("stop", "--no-backup")),
    restart: () => Promise.reject(new Error("Supabase keeps its own database")),
  };
}

/** Supabase's storage has these, and its CLI no way to turn them on. */
async function withVersions() {
  const name = "supabase_storage_umber-reference";
  const flags = "STORAGE_VERSIONING_ENABLED=true\nSTORAGE_LIFECYCLE_ENABLED=true\n";
  await run("docker", ["exec", name, "sh", "-c", `printf '${flags}' > /app/.env`]);
  await healthy(name);
}

/** Once it has started again. */
async function healthy(name: string) {
  await run("docker", ["restart", name]);
  const health = ["inspect", "-f", "{{.State.Health.Status}}", name];
  while ((await run("docker", health)).stdout.trim() !== "healthy") {
    await new Promise((done) => setTimeout(done, 500));
  }
}

/** Supabase's realtime keeps broadcasts of projects that its operators chose. */
async function withKeptBroadcasts() {
  const enable = `insert into _realtime.feature_flags (id, name, enabled, inserted_at, updated_at)
    values (gen_random_uuid(), 'broadcast_persistence', true, now(), now())
    on conflict (name) do update set enabled = true`;
  const psql = ["psql", "-U", "supabase_admin", "postgres", "-c", enable];
  await run("docker", ["exec", "supabase_db_umber-reference", ...psql]);
  await healthy("supabase_realtime_umber-reference");
}

let taken = 0;

/**
 * Each test process has a hundred ports of its own, or another may take one before it is used. They lie below those the
 * system hands out by itself, and above the last that `fetch` refuses.
 */
export async function freePort(): Promise<number> {
  const port = 11_000 + (process.pid % 200) * 100 + (taken++ % 100);
  const server = createServer();
  const free = await new Promise<boolean>((done) => {
    server.once("error", () => done(false));
    server.listen(port, "127.0.0.1", () => server.close(() => done(true)));
  });
  return free ? port : freePort();
}

async function answers(url: string, child: ChildProcess) {
  for (let attempt = 0; attempt < 200; attempt++) {
    if (child.exitCode !== null) throw new Error(`${child.spawnfile} exited: ${child.exitCode}`);
    const response = await fetch(url).catch(() => undefined);
    if (response?.ok) return;
    await new Promise((done) => setTimeout(done, 50));
  }
  throw new Error(`${child.spawnfile} never answered at ${url}`);
}

async function startUmber(backend: Backend, options: Options): Promise<Stack> {
  const adminUrl = process.env.TEST_DATABASE_URL;
  if (!adminUrl) throw new Error("Set TEST_DATABASE_URL to a PostgreSQL superuser's URL");
  const binary = options.binary ?? process.env.COMPAT_BINARY ?? join(ROOT, "target/release/umber");
  const database = `compat_${randomUUID().replaceAll("-", "")}`;
  const as = (user: string, password: string) => {
    const url = new URL(adminUrl);
    [url.username, url.password, url.pathname] = [user, password, `/${database}`];
    return url.href;
  };
  const { username, password } = new URL(adminUrl);
  const databaseUrl = as(username, password);
  const storage = await mkdtemp(join(tmpdir(), "umber-storage-"));
  const port = options.port ?? (await freePort());
  const url = `http://127.0.0.1:${port}`;
  const processes: Record<string, number> = {};
  let children: ChildProcess[] = [];
  let gateway: Server | undefined;

  const query = async (url: string, sql: string) => {
    const client = new pg.Client(url);
    await client.connect();
    await client.query(sql).finally(() => client.end());
  };
  const admin = (sql: string) => query(adminUrl, sql);
  const quit = async () => {
    gateway?.close();
    gateway?.closeAllConnections();
    gateway = undefined;
    for (const child of children.toReversed()) {
      if (child.exitCode !== null) continue;
      const gone = new Promise((done) => child.once("exit", done));
      child.kill("SIGTERM");
      await gone;
    }
    children = [];
    for (const name of Object.keys(processes)) delete processes[name];
  };
  const stop = async () => {
    await quit();
    // Not even by force, while PostgreSQL has not noticed yet that whoever had a replication slot is gone.
    const slots = `from pg_replication_slots where database = '${database}'`;
    await admin(`select count(pg_terminate_backend(active_pid, 10000)) ${slots}`);
    await admin(`drop database if exists ${database} with (force)`);
    await rm(storage, { recursive: true, force: true });
  };
  const launch = async (command: string, args: string[], env: object, health: string) => {
    const loud = process.env.COMPAT_LOGS !== undefined;
    const child = spawn(command, args, {
      env: { PATH: process.env.PATH, ...env },
      stdio: ["ignore", loud ? "inherit" : "ignore", loud ? "inherit" : "pipe"],
    });
    children.push(child);
    let last = "";
    child.stderr?.on("data", (said) => (last = (last + said).slice(-500)));
    await answers(health, child).catch((error) => {
      throw new Error(`${error.message}\n${last}`);
    });
    return child.pid!;
  };

  const env = {
    ...process.env,
    ADMIN_DATABASE_URL: databaseUrl,
    DATABASE_URL: as("authenticator", SERVICE_PASSWORD),
  };
  const serve = async (backend: Backend, extra = {}, gotrue = {}) => {
    const own = backend === "native" ? port : await freePort();
    if (backend === "gotrue_postgrest") {
      const [auth, rest, restAdmin] = [await freePort(), await freePort(), await freePort()];
      processes.gotrue = await launch(
        join(ROOT, ".bin/gotrue/auth"),
        ["serve"],
        {
          ...gotrueEnv(auth, url, as("supabase_auth_admin", SERVICE_PASSWORD)),
          ...options.gotrue,
          ...gotrue,
        },
        `http://127.0.0.1:${auth}/health`,
      );
      processes.postgrest = await launch(
        join(ROOT, ".bin/postgrest"),
        [],
        {
          PGRST_DB_URI: env.DATABASE_URL,
          PGRST_DB_SCHEMAS: options.env?.UMBER_SCHEMAS ?? "public",
          PGRST_DB_EXTRA_SEARCH_PATH: "public,extensions",
          PGRST_DB_MAX_ROWS: "1000",
          PGRST_DB_ANON_ROLE: "anon",
          PGRST_JWT_SECRET: options.jwks ?? JWT_SECRET,
          PGRST_SERVER_HOST: "127.0.0.1",
          PGRST_SERVER_PORT: String(rest),
          PGRST_ADMIN_SERVER_PORT: String(restAdmin),
        },
        `http://127.0.0.1:${restAdmin}/ready`,
      );
      gateway = await startGateway({
        port,
        routes: [
          { path: "/auth/v1", to: auth, stripped: true },
          { path: "/rest/v1", to: rest, stripped: true },
          { path: "/", to: own },
        ],
        keys: { [PUBLISHABLE_KEY]: "anon", [SECRET_KEY]: "service_role" },
        secret: JWT_SECRET,
      });
    }
    processes.umber = await launch(
      binary,
      ["serve"],
      {
        DATABASE_URL: env.DATABASE_URL,
        UMBER_LISTEN: `127.0.0.1:${own}`,
        UMBER_PUBLIC_URL: url,
        UMBER_SITE_URL: "http://localhost:3000",
        UMBER_REDIRECT_URLS: "http://localhost:4000/*",
        UMBER_JWT_SECRET: JWT_SECRET,
        UMBER_PUBLISHABLE_KEYS: PUBLISHABLE_KEY,
        UMBER_SECRET_KEYS: SECRET_KEY,
        UMBER_STORAGE_DIR: storage,
        UMBER_S3_ACCESS_KEY_ID: S3_KEY.accessKeyId,
        UMBER_S3_SECRET_ACCESS_KEY: S3_KEY.secretAccessKey,
        UMBER_REFRESH_REUSE_INTERVAL: "1",
        UMBER_AUTH_RATE_LIMIT: "0",
        UMBER_REALTIME_PERSIST: "true",
        ...(options.functions && {
          UMBER_FUNCTIONS_DIR: options.functions,
          UMBER_DENO: deno(),
          HOME: process.env.HOME,
        }),
        ...(options.sql && { UMBER_META_DATABASE_URL: databaseUrl }),
        ...options.env,
        ...extra,
      },
      `http://127.0.0.1:${own}/healthz`,
    );
  };

  try {
    await admin(`create database ${database}`);
    const migrations = options.migrations ?? join(ROOT, "compat/supabase/migrations");
    await run(options.migrate ?? binary, ["migrate", migrations], { env });
    await serve(backend);
    return {
      url,
      publishableKey: PUBLISHABLE_KEY,
      secretKey: SECRET_KEY,
      databaseUrl,
      storageDir: storage,
      processes,
      stop,
      restart: async (backend, extra, gotrue) => {
        if (backend === "supabase") throw new Error("Supabase keeps its own database");
        await quit();
        await serve(backend, extra, gotrue);
      },
    };
  } catch (error) {
    await stop();
    throw error;
  }
}

/** Itself, not what a version manager puts in its place, which needs an environment functions do not get. */
export const deno = () =>
  execFileSync("deno", ["eval", "console.log(Deno.execPath())"], { cwd: ROOT }).toString().trim();

const gotrueEnv = (port: number, publicUrl: string, databaseUrl: string) => ({
  GOTRUE_DB_DRIVER: "postgres",
  DATABASE_URL: databaseUrl,
  GOTRUE_DB_MIGRATIONS_PATH: join(ROOT, ".bin/gotrue/migrations"),
  GOTRUE_API_HOST: "127.0.0.1",
  PORT: String(port),
  API_EXTERNAL_URL: `${publicUrl}/auth/v1`,
  GOTRUE_SITE_URL: "http://localhost:3000",
  GOTRUE_URI_ALLOW_LIST: "http://localhost:4000/**",
  GOTRUE_DISABLE_SIGNUP: "true",
  GOTRUE_EXTERNAL_EMAIL_ENABLED: "true",
  GOTRUE_MAILER_AUTOCONFIRM: "true",
  GOTRUE_MAILER_URLPATHS_CONFIRMATION: `${publicUrl}/auth/v1/verify`,
  GOTRUE_MAILER_URLPATHS_INVITE: `${publicUrl}/auth/v1/verify`,
  GOTRUE_MAILER_URLPATHS_RECOVERY: `${publicUrl}/auth/v1/verify`,
  GOTRUE_MAILER_URLPATHS_EMAIL_CHANGE: `${publicUrl}/auth/v1/verify`,
  GOTRUE_PASSWORD_MIN_LENGTH: "8",
  GOTRUE_JWT_SECRET: JWT_SECRET,
  GOTRUE_JWT_ISSUER: `${publicUrl}/auth/v1`,
  GOTRUE_JWT_AUD: "authenticated",
  GOTRUE_JWT_DEFAULT_GROUP_NAME: "authenticated",
  GOTRUE_JWT_ADMIN_ROLES: "service_role",
  GOTRUE_JWT_EXP: "3600",
  GOTRUE_SECURITY_REFRESH_TOKEN_ROTATION_ENABLED: "true",
  GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL: "1",
  GOTRUE_LOG_LEVEL: "warn",
});
