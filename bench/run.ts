// Measures Supabase and each combination of backends on one machine: `node bench/run.ts [target…]`.
// Writes bench/results.json. Needs Docker, the Supabase CLI, a release build and, for Supabase's targets, sudo to read
// other users' memory.

import { execFile, execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { createClient } from "@supabase/supabase-js";
import pg from "pg";
import { type Backend, type Stack, start } from "../compat/lib/stack.ts";

const ROOT = resolve(import.meta.dirname, "..");
const OUT = join(import.meta.dirname, "results.json");
const TARGETS = ["supabase_full", "supabase_trimmed", "gotrue_postgrest", "postgrest", "native"];
const POSTGRES = "postgres:17";
const SECONDS = Number(process.env.BENCH_SECONDS ?? 10);
const CONCURRENCY = 16;
const ROWS = 1000;
const IMAGE_BYTES = 100_000;

const sh = (command: string, ...args: string[]) =>
  execFileSync(command, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 26 }).trim();
const run = promisify(execFile);
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const mib = (bytes: number) => Math.round((bytes / 1024 / 1024) * 10) / 10;

/** Shares of memory, counting what processes share with others in proportion. */
const pss = (rollups: string) =>
  [...rollups.matchAll(/^Pss:\s+(\d+)/gm)].reduce((sum, [, kib]) => sum + Number(kib) * 1024, 0);
const memoryOf = (pids: number[], ...as: string[]) => {
  const [command, ...args] = [...as, "cat", "--"];
  const files = pids.map((pid) => `/proc/${pid}/smaps_rollup`);
  // One may have ended meanwhile, which is no reason to leave out the others.
  const { stdout } = spawnSync(command, [...args, ...files], { encoding: "utf8" });
  return pss(stdout);
};
/** Of another user's processes. */
const containerMemory = (name: string) =>
  memoryOf(sh("docker", "top", name, "-eo", "pid").split("\n").slice(1).map(Number), "sudo", "-n");
/** PostgreSQL's, as its own user in its container. */
const postgresMemory = (name: string) =>
  pss(sh("docker", "exec", "-u", "postgres", name, "sh", "-c",
    "cat /proc/[0-9]*/smaps_rollup 2>/dev/null || true")); // prettier-ignore

type Target = {
  stack: Stack;
  startSeconds: number;
  /** Bytes in memory by part; `postgres` is reported apart. */
  memory: () => Record<string, number>;
  download: Record<string, number>;
  installed: Record<string, number>;
  stop: () => Promise<void>;
};

async function firstAnswer(stack: Stack, since: number) {
  for (;;) {
    const headers = { apikey: stack.publishableKey };
    const answer = await fetch(`${stack.url}/rest/v1/rpc/whoami`, { headers }).catch(() => null);
    if (answer?.ok) return (performance.now() - since) / 1000;
    await sleep(5);
  }
}

const imageSizes = (images: string[]) => {
  const download: Record<string, number> = {};
  const installed: Record<string, number> = {};
  // Some images hold nothing but a binary, so neither can be measured from inside.
  const count = (command: string) => Number(sh("sh", "-c", command));
  for (const image of images) {
    const name = image.replace(/^.*\//, "");
    // Saved as they are stored: compressed layers, which is what a pull fetches.
    download[name] = count(`docker save ${image} | wc -c`);
    installed[name] = count(
      `id=$(docker create ${image} none); docker export $id | wc -c; docker rm $id >/dev/null`,
    );
  }
  return { download, installed };
};

async function supabase(full: boolean): Promise<Target> {
  const workdir = mkdtempSync(join(tmpdir(), "bench-supabase-"));
  cpSync(join(ROOT, "compat/supabase"), join(workdir, "supabase"), { recursive: true });
  const config = join(workdir, "supabase/config.toml");
  let text = readFileSync(config, "utf8").replace("ferrumbase-reference", "ferrumbase-bench");
  if (full) {
    const ports = { studio: 26423, local_smtp: 26424, analytics: 26427 };
    text = text.replace(/\[(studio|local_smtp|analytics)\]\nenabled = false/g, (_, name) => {
      return `[${name}]\nenabled = true\nport = ${ports[name as keyof typeof ports]}`;
    });
  } else {
    const extras = /\[(realtime|edge_runtime|storage\.image_transformation)\]\nenabled = true/g;
    text = text.replace(extras, "[$1]\nenabled = false");
  }
  writeFileSync(config, text);
  const cli = (...args: string[]) => run("supabase", [...args, "--workdir", workdir]);
  // Once to pull what is missing, so that the second start measures starting.
  await cli("start");
  await cli("stop", "--no-backup");
  const since = performance.now();
  await cli("start");
  const status = JSON.parse((await cli("status", "-o", "json")).stdout) as Record<string, string>;
  const stack: Stack = {
    url: status.API_URL,
    publishableKey: status.PUBLISHABLE_KEY,
    secretKey: status.SECRET_KEY,
    databaseUrl: status.DB_URL,
    processes: {},
    stop: async () => undefined,
    restart: async () => undefined,
  };
  const startSeconds = await firstAnswer(stack, since);
  const containers = sh("docker", "ps", "--format", "{{.Names}} {{.Image}}")
    .split("\n")
    .map((line) => line.split(" "))
    .filter(([name]) => name.endsWith("_ferrumbase-bench"));
  const part = (name: string) =>
    name.replace(/^supabase_|_ferrumbase-bench$/g, "").replace(/^db$/, "postgres");
  return {
    stack,
    startSeconds,
    memory: () =>
      Object.fromEntries(containers.map(([name]) => [part(name), containerMemory(name)])),
    ...imageSizes(containers.map(([, image]) => image)),
    stop: async () => void (await cli("stop", "--no-backup")),
  };
}

async function ferrumbase(backend: Backend): Promise<Target> {
  const container = "ferrumbase-bench-postgres";
  sh("docker", "run", "-d", "--name", container, "-p", "127.0.0.1:26500:5432",
    "-e", "POSTGRES_PASSWORD=postgres", POSTGRES, "-c", "wal_level=logical"); // prettier-ignore
  process.env.TEST_DATABASE_URL = "postgres://postgres:postgres@127.0.0.1:26500/postgres";
  // The image starts the server twice, so only the TCP port says it is the lasting one.
  const ready = async () => {
    const client = new pg.Client(process.env.TEST_DATABASE_URL);
    await client.connect();
    await client.end();
    return true;
  };
  while (!(await ready().catch(() => false))) await sleep(100);
  const stack = await start(backend);
  // Again, now that the database is prepared, to measure starting alone.
  const since = performance.now();
  await stack.restart(backend);
  const startSeconds = await firstAnswer(stack, since);
  const files: Record<string, string> = {
    ferrumbase: "target/release/ferrumbase",
    gotrue: ".bin/gotrue/auth",
    postgrest: ".bin/postgrest",
  };
  const postgres = imageSizes([POSTGRES]);
  const sizes = Object.keys(stack.processes).map((name) => {
    return [name, statSync(join(ROOT, files[name])).size] as const;
  });
  const packed = sizes.map(([name]) => {
    const compressed = execFileSync("xz", ["-6", "-c", join(ROOT, files[name])], {
      maxBuffer: 1 << 28,
    });
    return [name, compressed.length] as const;
  });
  return {
    stack,
    startSeconds,
    memory: () => ({
      ...Object.fromEntries(
        Object.entries(stack.processes).map(([name, pid]) => [name, memoryOf([pid])]),
      ),
      postgres: postgresMemory(container),
    }),
    download: { ...Object.fromEntries(packed), ...postgres.download },
    installed: { ...Object.fromEntries(sizes), ...postgres.installed },
    stop: async () => {
      await stack.stop();
      sh("docker", "rm", "-f", container);
    },
  };
}

type Load = {
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  concurrency?: number;
};

async function measure(url: string, load: Load, seconds: number) {
  const args = ["-z", `${seconds}s`, "-c", String(load.concurrency ?? CONCURRENCY)];
  args.push("--no-tui", "--output-format", "json", "-m", load.method ?? "GET");
  for (const [name, value] of Object.entries(load.headers ?? {}))
    args.push("-H", `${name}: ${value}`);
  if (load.body) args.push("-d", load.body);
  const url_ = load.path.startsWith("http") ? load.path : url + load.path;
  const { stdout } = await run(join(ROOT, ".bin/oha"), [...args, url_], { maxBuffer: 1 << 26 });
  const result = JSON.parse(stdout);
  const statuses = result.statusCodeDistribution as Record<string, number>;
  const failed = Object.keys(statuses).filter((status) => !status.startsWith("2"));
  if (failed.length || !Object.keys(statuses).length)
    throw new Error(`${load.path}: ${JSON.stringify([statuses, result.errorDistribution])}`);
  const ms = (value: number) => Math.round(value * 100_000) / 100;
  return {
    perSecond: Math.round(result.summary.requestsPerSec),
    p50: ms(result.latencyPercentiles.p50),
    p95: ms(result.latencyPercentiles.p95),
  };
}

async function workloads(stack: Stack): Promise<Record<string, Load>> {
  const options = { auth: { persistSession: false, autoRefreshToken: false } };
  const admin = createClient(stack.url, stack.secretKey, options);
  const [email, password] = [`bench-${Date.now()}@example.test`, "a long password"];
  await admin.auth.admin.createUser({ email, password, email_confirm: true });
  const db = createClient(stack.url, stack.publishableKey, options);
  const { data } = await db.auth.signInWithPassword({ email, password });
  const list = (await db.from("lists").insert({ title: "Bench" }).select().single()).data!.id;
  const rows = Array.from({ length: ROWS }, (_, n) => ({
    list_id: list,
    external_id: `row-${n}`,
    amount: n / 4,
    due: "2026-01-01",
    data: { category: n % 2 ? "Travel" : "Food", description: "A row like any other", amount: n },
  }));
  const made = await db.from("items").insert(rows).select("id");
  if (made.error) throw made.error;
  const picture = `${data.user!.id}/bench.png`;
  await admin.storage.updateBucket("images", { public: false, fileSizeLimit: 1_000_000 });
  const image = new Blob([randomBytes(IMAGE_BYTES)], { type: "image/png" });
  const uploaded = await db.storage.from("images").upload(picture, image);
  if (uploaded.error) throw uploaded.error;
  const signed = await db.storage.from("images").createSignedUrl(picture, 3600);

  const headers = {
    apikey: stack.publishableKey,
    Authorization: `Bearer ${data.session!.access_token}`,
    "Content-Type": "application/json",
  };
  return {
    "read one row": { path: `/rest/v1/items?id=eq.${made.data![500].id}`, headers },
    "read 100 rows": { path: `/rest/v1/items?list_id=eq.${list}&order=id&limit=100`, headers },
    "add a row": {
      path: "/rest/v1/items",
      method: "POST",
      headers,
      body: JSON.stringify({ list_id: list, data: { category: "Travel", amount: 1 } }),
    },
    "read an image": { path: signed.data!.signedUrl },
    "sign in": {
      path: "/auth/v1/token?grant_type=password",
      method: "POST",
      headers: { apikey: stack.publishableKey, "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
      concurrency: 4,
    },
  };
}

async function bench(name: string) {
  const target = await (name.startsWith("supabase")
    ? supabase(name === "supabase_full")
    : ferrumbase(name as Backend));
  try {
    const loads = await workloads(target.stack);
    await sleep(15_000);
    const idle = target.memory();
    const peak: Record<string, number> = {};
    let loading = true;
    const watching = (async () => {
      while (loading) {
        for (const [part, bytes] of Object.entries(target.memory()))
          peak[part] = Math.max(peak[part] ?? 0, bytes);
        await sleep(500);
      }
    })();
    const load: Record<string, object> = {};
    for (const [what, each] of Object.entries(loads)) {
      await measure(target.stack.url, each, 2);
      load[what] = await measure(target.stack.url, each, SECONDS);
      console.log(name, what, load[what]);
    }
    loading = false;
    await watching;
    const inMib = (sizes: Record<string, number>) =>
      Object.fromEntries(Object.entries(sizes).map(([part, bytes]) => [part, mib(bytes)]));
    return {
      startSeconds: Math.round(target.startSeconds * 1000) / 1000,
      idle: inMib(idle),
      peak: inMib(peak),
      download: inMib(target.download),
      installed: inMib(target.installed),
      load,
    };
  } finally {
    await target.stop();
  }
}

if (!existsSync(join(ROOT, ".bin/oha"))) throw new Error("Run scripts/fetch-oha.sh first");
const wanted = process.argv.slice(2);
const results = existsSync(OUT) ? JSON.parse(readFileSync(OUT, "utf8")) : {};
results.machine = {
  cpu: /model name\s*:\s*(.*)/.exec(readFileSync("/proc/cpuinfo", "utf8"))![1],
  cores: Number(sh("nproc")),
  memoryGib: Math.round(
    Number(/MemTotal:\s+(\d+)/.exec(readFileSync("/proc/meminfo", "utf8"))![1]) / 1048576,
  ),
  kernel: sh("uname", "-r"),
  date: new Date().toISOString().slice(0, 10),
  concurrency: CONCURRENCY,
  seconds: SECONDS,
};
for (const name of wanted.length ? wanted : TARGETS) {
  results[name] = await bench(name);
  writeFileSync(OUT, JSON.stringify(results, null, 2) + "\n");
}
