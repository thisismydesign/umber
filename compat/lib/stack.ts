// Starts one of the backends the suite compares, on a disposable database, and stops it again.

import { type ChildProcess, execFile, execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import pg from "pg";

const run = promisify(execFile);
const ROOT = resolve(import.meta.dirname, "../..");

/** What answers `/auth/v1` and `/rest/v1`; `supabase` is the reference itself. */
export const BACKENDS = {
  supabase: undefined,
  gotrue_postgrest: { auth: "gotrue", rest: "postgrest" },
  postgrest: { auth: "native", rest: "postgrest" },
  native: { auth: "native", rest: "native" },
} as const;
export type Backend = keyof typeof BACKENDS;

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
  /** Stops every process and starts another combination on the same database and files. */
  restart: (backend: Backend, env?: Record<string, string>, gotrue?: object) => Promise<void>;
};

export type Options = {
  migrations?: string;
  /** Defaults to the release build of the server. */
  binary?: string;
  /** What prepares the database, when `binary` only serves. */
  migrate?: string;
  /** SQL to run once the migrations have. */
  seed?: string;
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
  const services = BACKENDS[backend];
  return services ? startFerrumbase(services, options) : startReference();
}

async function startReference(): Promise<Stack> {
  const cli = (...args: string[]) =>
    run("supabase", [...args, "--workdir", "compat"], { cwd: ROOT, maxBuffer: 1 << 26 });
  await cli("start", "-x", "studio,logflare,vector,supavisor,mailpit");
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
    restart: () => Promise.reject(new Error("The reference has only one combination")),
  };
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

async function startFerrumbase(
  services: { auth: string; rest: string },
  options: Options,
): Promise<Stack> {
  const adminUrl = process.env.TEST_DATABASE_URL;
  if (!adminUrl) throw new Error("Set TEST_DATABASE_URL to a PostgreSQL superuser's URL");
  const binary = options.binary ?? join(ROOT, "target/release/ferrumbase");
  const database = `compat_${randomUUID().replaceAll("-", "")}`;
  const as = (user: string, password: string) => {
    const url = new URL(adminUrl);
    [url.username, url.password, url.pathname] = [user, password, `/${database}`];
    return url.href;
  };
  const { username, password } = new URL(adminUrl);
  const databaseUrl = as(username, password);
  const storage = await mkdtemp(join(tmpdir(), "ferrumbase-storage-"));
  const port = options.port ?? (await freePort());
  const url = `http://127.0.0.1:${port}`;
  const processes: Record<string, number> = {};
  let children: ChildProcess[] = [];

  const query = async (url: string, sql: string) => {
    const client = new pg.Client(url);
    await client.connect();
    await client.query(sql).finally(() => client.end());
  };
  const admin = (sql: string) => query(adminUrl, sql);
  const quit = async () => {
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
  const serve = async (services: { auth: string; rest: string }, extra = {}, gotrue = {}) => {
    const upstream: Record<string, string> = {};
    if (services.auth === "gotrue") {
      const at = await freePort();
      processes.gotrue = await launch(
        join(ROOT, ".bin/gotrue/auth"),
        ["serve"],
        {
          ...gotrueEnv(at, url, as("supabase_auth_admin", SERVICE_PASSWORD)),
          ...options.gotrue,
          ...gotrue,
        },
        `http://127.0.0.1:${at}/health`,
      );
      upstream.FERRUMBASE_AUTH_URL = `http://127.0.0.1:${at}`;
    }
    if (services.rest === "postgrest") {
      const [at, adminAt] = [await freePort(), await freePort()];
      processes.postgrest = await launch(
        join(ROOT, ".bin/postgrest"),
        [],
        {
          PGRST_DB_URI: env.DATABASE_URL,
          PGRST_DB_SCHEMAS: options.env?.FERRUMBASE_SCHEMAS ?? "public",
          PGRST_DB_EXTRA_SEARCH_PATH: "public,extensions",
          PGRST_DB_MAX_ROWS: "1000",
          PGRST_DB_ANON_ROLE: "anon",
          PGRST_JWT_SECRET: options.jwks ?? JWT_SECRET,
          PGRST_SERVER_HOST: "127.0.0.1",
          PGRST_SERVER_PORT: String(at),
          PGRST_ADMIN_SERVER_PORT: String(adminAt),
        },
        `http://127.0.0.1:${adminAt}/ready`,
      );
      upstream.FERRUMBASE_REST_URL = `http://127.0.0.1:${at}`;
    }
    processes.ferrumbase = await launch(
      binary,
      ["serve"],
      {
        DATABASE_URL: env.DATABASE_URL,
        FERRUMBASE_LISTEN: `127.0.0.1:${port}`,
        FERRUMBASE_PUBLIC_URL: url,
        FERRUMBASE_SITE_URL: "http://localhost:3000",
        FERRUMBASE_REDIRECT_URLS: "http://localhost:4000/*",
        FERRUMBASE_JWT_SECRET: JWT_SECRET,
        FERRUMBASE_PUBLISHABLE_KEYS: PUBLISHABLE_KEY,
        FERRUMBASE_SECRET_KEYS: SECRET_KEY,
        FERRUMBASE_STORAGE_DIR: storage,
        FERRUMBASE_S3_ACCESS_KEY_ID: S3_KEY.accessKeyId,
        FERRUMBASE_S3_SECRET_ACCESS_KEY: S3_KEY.secretAccessKey,
        FERRUMBASE_REFRESH_REUSE_INTERVAL: "1",
        FERRUMBASE_AUTH_RATE_LIMIT: "0",
        ...(options.functions && {
          FERRUMBASE_FUNCTIONS_DIR: options.functions,
          FERRUMBASE_DENO: deno(),
          HOME: process.env.HOME,
        }),
        ...(options.sql && { FERRUMBASE_META_DATABASE_URL: databaseUrl }),
        ...upstream,
        ...options.env,
        ...extra,
      },
      `${url}/healthz`,
    );
  };

  try {
    await admin(`create database ${database}`);
    const migrations = options.migrations ?? join(ROOT, "compat/supabase/migrations");
    await run(options.migrate ?? binary, ["migrate", migrations], { env });
    if (options.seed) await query(databaseUrl, await readFile(options.seed, "utf8"));
    await serve(services);
    return {
      url,
      publishableKey: PUBLISHABLE_KEY,
      secretKey: SECRET_KEY,
      databaseUrl,
      storageDir: storage,
      processes,
      stop,
      restart: async (backend, extra, gotrue) => {
        const services = BACKENDS[backend];
        if (!services) throw new Error("Only this server's own combinations share a database");
        await quit();
        await serve(services, extra, gotrue);
      },
    };
  } catch (error) {
    await stop();
    throw error;
  }
}

/** Itself, not what a version manager puts in its place, which needs an environment functions do not get. */
const deno = () =>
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
