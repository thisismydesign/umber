// Measures Umber and Supabase with the same features on this machine, and writes bench/results.json and the tables
// in the documents. `scripts/bench.sh` brings what it needs; docs/benchmarks.md has the arguments.

import { execFile, execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs, promisify } from "node:util";
import { createClient } from "@supabase/supabase-js";
import pg from "pg";
import sharp from "sharp";
import { type Stack, start } from "../compat/lib/stack.ts";
import {
  type Around,
  type Measured,
  type Results,
  TARGETS,
  type Target,
  before,
  replace,
  report,
} from "./report.ts";

const ROOT = resolve(import.meta.dirname, "..");
const POSTGRES = "postgres:17.12";
const DATABASE = "umber-bench-postgres";
const READER = "umber-bench-reader";
const SECONDS = 5;
const ROUNDS = 3;
/** How far these may lie apart. */
const AGREE = 0.1;
const CONCURRENCY = 16;
const ROWS = 1000;
/** Percent of the processors, and of the time the disk takes, that others may have; 100 waits for nobody. */
const BUSY = Number(process.env.BENCH_BUSY ?? 5);

const sh = (command: string, ...args: string[]) =>
  execFileSync(command, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 1 << 26 }).trim();
const run = promisify(execFile);
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const mib = (bytes: number) => Math.round((bytes / 1024 / 1024) * 10) / 10;
const median = (values: number[]) =>
  values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)];
type Sizes = Record<string, number>;
type Size = { download: number; installed: number };
/** What does not change is worked out once. */
const once = (work: (of: string) => Promise<Size>) => {
  const known = new Map<string, Promise<Size>>();
  return (of: string) => known.get(of) ?? known.set(of, work(of)).get(of)!;
};

/** Percent of a second that the processors were in use, or that somebody waited for the disk, whichever is more. */
async function busy() {
  const read = () => {
    const times = readFileSync("/proc/stat", "utf8").split("\n")[0].split(/\s+/).slice(1, 9);
    const all = times.map(Number);
    const stalled = /^some .*total=(\d+)/.exec(readFileSync("/proc/pressure/io", "utf8"))![1];
    return {
      at: performance.now(),
      idle: all[3] + all[4],
      total: all.reduce((sum, each) => sum + each),
      stalled: Number(stalled) / 1000,
    };
  };
  const before = read();
  await sleep(1000);
  const after = read();
  const working = 1 - (after.idle - before.idle) / (after.total - before.total);
  const waiting = (after.stalled - before.stalled) / (after.at - before.at);
  return Math.max(working, waiting) * 100;
}

/** Waits until the machine has had nothing else to do for so many seconds. */
async function quiet(seconds: number) {
  let told = false;
  for (let calm = 0; calm < seconds;) {
    const share = await busy();
    calm = share <= BUSY ? calm + 1 : 0;
    if (calm || told) continue;
    console.log(`waiting: the machine is ${share.toFixed()}% busy`);
    told = true;
  }
}

type Running = {
  stack: Stack;
  startSeconds: number;
  /** Processes by part; `postgres` is reported apart. */
  processes: () => Record<string, number[]>;
  stop: () => Promise<void>;
};

const running = () =>
  readdirSync("/proc")
    .filter((name) => /^\d+$/.test(name))
    .map(Number);
/** One may have ended meanwhile. */
const about = (pid: number, file: string) => {
  try {
    return readFileSync(`/proc/${pid}/${file}`, "utf8");
  } catch {
    return "";
  }
};
const inContainer = (id: string) => running().filter((pid) => about(pid, "cgroup").includes(id));

/** As after a restart. What was just built or unpacked is in memory in larger pieces, which count whole once read from. */
const forgetFiles = () =>
  sh("docker", "exec", READER, "sh", "-c", "sync; echo 1 > /proc/sys/vm/drop_caches");

/** Shares of memory, counting what processes share with others in proportion. A container reads them for any user. */
function memory(processes: Record<string, number[]>): Sizes {
  const files = Object.values(processes).flatMap((pids) =>
    pids.map((pid) => `/proc/${pid}/smaps_rollup`),
  );
  const { stdout } = spawnSync("docker", ["exec", READER, "grep", "-H", "^Pss:", ...files], {
    encoding: "utf8",
  });
  const shares = new Map(
    [...stdout.matchAll(/^\/proc\/(\d+)\/.*:\s+(\d+) kB$/gm)].map(([, pid, kib]) => [
      Number(pid),
      Number(kib) * 1024,
    ]),
  );
  if (!shares.size) throw new Error("No process's memory could be read");
  const sum = (pids: number[]) => pids.reduce((sum, pid) => sum + (shares.get(pid) ?? 0), 0);
  return Object.fromEntries(Object.entries(processes).map(([part, pids]) => [part, sum(pids)]));
}

async function firstAnswer(stack: Stack, since: number) {
  for (;;) {
    const headers = { apikey: stack.publishableKey };
    const answer = await fetch(`${stack.url}/rest/v1/rpc/whoami`, { headers }).catch(() => null);
    if (answer?.ok) return (performance.now() - since) / 1000;
    await sleep(5);
  }
}

let asked: Promise<unknown> = Promise.resolve();
/** One at a time and more than once, since registries throttle whoever asks much. */
const manifests = (image: string) => {
  const ask = async (left: number): Promise<string> => {
    const options = { maxBuffer: 1 << 26 };
    const answer = run("docker", ["manifest", "inspect", "-v", image], options);
    return answer.then(
      ({ stdout }) => stdout,
      async (error) => {
        if (!left) throw error;
        await sleep(5000);
        return ask(left - 1);
      },
    );
  };
  const answer = asked.then(() => ask(10));
  asked = answer.catch(() => undefined);
  return answer;
};

/** What a pull fetches, and what it unpacks to. */
const imageSize = once(async (image) => {
  const stdout = await manifests(image);
  const architecture = sh("docker", "version", "--format", "{{.Server.Arch}}");
  const manifest = [JSON.parse(stdout)]
    .flat()
    .find(({ Descriptor }) => Descriptor.platform.architecture === architecture);
  const { layers } = manifest.OCIManifest ?? manifest.SchemaV2Manifest;
  const download = layers.reduce((sum: number, { size }: { size: number }) => sum + size, 0);
  // Some images hold nothing but a binary, so it cannot be measured from inside.
  const unpacked = `id=$(docker create "$0" none); docker export $id | wc -c; docker rm $id >/dev/null`;
  const installed = Number((await run("sh", ["-c", unpacked, image])).stdout);
  return { download, installed };
});

const fileSize = once(async (path) => {
  const packed = await run("sh", ["-c", `xz -6 -T0 -c "$0" | wc -c`, path]);
  return { download: Number(packed.stdout), installed: statSync(path).size };
});

/** Of nothing, when only some loads are measured. */
const names = async (parts: Record<string, () => Promise<Size>>) => {
  const sizes = await Promise.all(
    Object.entries(only.length ? {} : parts).map(
      async ([part, size]) => [part, await size()] as const,
    ),
  );
  const of = (which: "download" | "installed") =>
    Object.fromEntries(sizes.map(([part, size]) => [part, mib(size[which])]));
  return { download: of("download"), installed: of("installed") };
};

const SUPABASE = "umber-bench";
/** The project that both serve. Without `all`, what needs no more than Auth, REST and Storage. */
function project(all: boolean) {
  const workdir = mkdtempSync(join(tmpdir(), "bench-supabase-"));
  process.once("exit", () => rmSync(workdir, { recursive: true, force: true }));
  const supabase = join(workdir, "supabase");
  cpSync(join(ROOT, "compat/supabase"), supabase, { recursive: true });
  const migrations = join(supabase, "migrations");
  const more = readdirSync(migrations).filter((name) => !name.endsWith("_fixture.sql"));
  if (!all) for (const name of more) rmSync(join(migrations, name));
  return { workdir, migrations };
}

function supabaseCli(all: boolean) {
  const { workdir } = project(all);
  const config = join(workdir, "supabase/config.toml");
  const text = readFileSync(config, "utf8").replace("umber-reference", SUPABASE);
  const extras = /\[(realtime|edge_runtime|storage\.image_transformation)\]\nenabled = true/g;
  writeFileSync(
    config,
    all
      ? text.replace("[studio]\nenabled = false", "[studio]\nenabled = true\nport = 26423")
      : text.replace(extras, "[$1]\nenabled = false").replace(', "pgmq_public"', ""),
  );
  return (...args: string[]) => run("supabase", [...args, "--workdir", workdir]);
}

const supabaseContainers = () => {
  const named = `name=_${SUPABASE}$`;
  const format = "{{.Names}} {{.ID}} {{.Image}}";
  return sh("docker", "ps", "--no-trunc", "--filter", named, "--format", format)
    .split("\n")
    .map((line) => {
      const [name, id, image] = line.split(" ");
      const part = name.replace(/^supabase_/, "").replace(`_${SUPABASE}`, "");
      return { part: part === "db" ? "postgres" : part, id, image };
    });
};

async function supabase(all: boolean): Promise<Running & { sizes: ReturnType<typeof names> }> {
  const cli = supabaseCli(all);
  const stop = async () => void (await cli("stop", "--no-backup"));
  // Once to pull what is missing, so that the second start measures starting.
  await stop();
  await cli("start");
  const containers = supabaseContainers();
  const sizes = names(
    Object.fromEntries(containers.map(({ part, image }) => [part, () => imageSize(image)])),
  );
  await sizes;
  await stop();
  forgetFiles();
  await quiet(3);
  const since = performance.now();
  await cli("start");
  const status = JSON.parse((await cli("status", "-o", "json")).stdout) as Record<string, string>;
  const stack: Stack = {
    url: status.API_URL,
    publishableKey: status.PUBLISHABLE_KEY,
    secretKey: status.SECRET_KEY,
    databaseUrl: status.DB_URL,
    processes: {},
    stop,
    restart: async () => undefined,
  };
  const startSeconds = await firstAnswer(stack, since);
  const started = supabaseContainers();
  const processes = () =>
    Object.fromEntries(started.map(({ part, id }) => [part, inContainer(id)]));
  return { stack, startSeconds, processes, sizes, stop };
}

async function umber(all: boolean): Promise<Running & { sizes: ReturnType<typeof names> }> {
  // With all features, a server that also has the function; it migrates nothing.
  const binary = join(ROOT, "target/release", all ? "umber-bench" : "umber");
  const sizes = names({
    umber: () => fileSize(binary),
    postgres: () => imageSize(POSTGRES),
  });
  await sizes;
  forgetFiles();
  await quiet(3);
  const since = performance.now();
  const id = sh("docker", "run", "-d", "--name", DATABASE, "-p", "127.0.0.1:26500:5432",
    "-e", "POSTGRES_PASSWORD=postgres", POSTGRES, "-c", "wal_level=logical"); // prettier-ignore
  const databaseUrl = "postgres://postgres:postgres@127.0.0.1:26500/postgres";
  process.env.TEST_DATABASE_URL = databaseUrl;
  // The image starts the server twice, so only the TCP port says it is the lasting one.
  const ready = async () => {
    const client = new pg.Client(databaseUrl);
    await client.connect();
    await client.end();
    return true;
  };
  while (!(await ready().catch(() => false))) await sleep(20);
  const migrate = join(ROOT, "target/release/umber");
  // `umber serve` sees to the first by itself.
  const env: Record<string, string> = all
    ? { MALLOC_TRIM_THRESHOLD_: "131072", UMBER_STUDIO: "true" }
    : { UMBER_REALTIME_MAX_CONNECTIONS: "0" };
  const stack = await start("native", {
    binary,
    migrate,
    env,
    ...(!all && { migrations: project(all).migrations }),
  });
  const startSeconds = await firstAnswer(stack, since);
  const { umber } = stack.processes;
  return {
    stack,
    startSeconds,
    processes: () => ({
      umber: [umber],
      postgres: inContainer(id),
    }),
    sizes,
    stop: () => stack.stop(),
  };
}

type Load = {
  path: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  concurrency?: number;
};

async function ask(url: string, load: Load, seconds: number) {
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
  const { requestsPerSec } = result.summary;
  const { p50, p95 } = result.latencyPercentiles;
  return { perSecond: requestsPerSec as number, p50: p50 * 1000, p95: p95 * 1000 };
}

const spreadOf = (values: number[]) => (Math.max(...values) - Math.min(...values)) / median(values);

/** The median of rounds that agree, none of which shared the machine as it began or ended. */
async function measure(url: string, load: Load): Promise<Measured["load"][string]> {
  await quiet(2);
  await ask(url, load, 1);
  let rounds: Awaited<ReturnType<typeof ask>>[] = [];
  const of = (which: "perSecond" | "p50" | "p95") => rounds.map((round) => round[which]);
  for (let tries = 0; tries < 10;) {
    await quiet(1);
    const round = await ask(url, load, SECONDS);
    await sleep(200);
    if ((await busy()) > BUSY) continue;
    tries++;
    rounds = [...rounds, round].slice(-ROUNDS);
    if (rounds.length === ROUNDS && spreadOf(of("perSecond")) <= AGREE) break;
  }
  return {
    perSecond: Math.round(median(of("perSecond"))),
    p50: Math.round(median(of("p50")) * 100) / 100,
    p95: Math.round(median(of("p95")) * 100) / 100,
    spreadPercent: Math.round(spreadOf(of("perSecond")) * 100),
  };
}

/** A photograph's size and roughly its detail, the same each time. */
const photo = () => {
  const [width, height] = [1600, 1200];
  const pixels = Uint8Array.from({ length: width * height * 3 }, (_, n) => {
    const [x, y] = [Math.floor(n / 3) % width, Math.floor(n / 3 / width)];
    return 128 + 90 * Math.sin(x / 37 + (n % 3)) * Math.cos(y / 23) + ((n * 7919) % 31);
  });
  return sharp(pixels, { raw: { width, height, channels: 3 } })
    .jpeg({ quality: 85 })
    .toBuffer();
};

async function workloads(stack: Stack, all: boolean): Promise<Record<string, Load>> {
  const options = { auth: { persistSession: false, autoRefreshToken: false } };
  const admin = createClient(stack.url, stack.secretKey, options);
  const [email, password] = ["bench@example.test", "a long password"];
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
  // Or PostgreSQL does so by itself, sometime while it is measured.
  const owner = new pg.Client(stack.databaseUrl);
  await owner.connect();
  await owner.query("vacuum analyze public.lists, public.items");
  await owner.end();

  await admin.storage.updateBucket("images", { public: false, fileSizeLimit: 5_000_000 });
  const images = db.storage.from("images");
  const signed = async (name: string, contents: Uint8Array<ArrayBuffer>, signing = {}) => {
    const path = `${data.user!.id}/${name}`;
    const image = new Blob([contents], { type: "image/jpeg" });
    const uploaded = await images.upload(path, image, { contentType: "image/jpeg" });
    if (uploaded.error) throw uploaded.error;
    return { path: (await images.createSignedUrl(path, 3600, signing)).data!.signedUrl };
  };
  const smaller = { transform: { width: 400, height: 300 } };

  const headers = {
    apikey: stack.publishableKey,
    Authorization: `Bearer ${data.session!.access_token}`,
    "Content-Type": "application/json",
  };
  const query = `{ itemsCollection(first: 30) { edges { node { id data amount due } } } }`;
  return {
    "Read one row": { path: `/rest/v1/items?id=eq.${made.data![500].id}`, headers },
    "Read 100 rows": { path: `/rest/v1/items?list_id=eq.${list}&order=id&limit=100`, headers },
    "Read 30 rows over GraphQL": {
      path: "/graphql/v1",
      method: "POST",
      headers,
      body: JSON.stringify({ query }),
    },
    "Sign in": {
      path: "/auth/v1/token?grant_type=password",
      method: "POST",
      headers: { apikey: stack.publishableKey, "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
      concurrency: 4,
    },
    "Read a file of 100 kB": await signed("file.jpg", new Uint8Array(randomBytes(100_000))),
    ...(all && {
      "Shrink a photo": {
        ...(await signed("photo.jpg", new Uint8Array(await photo()), smaller)),
        concurrency: 4,
      },
      "Call an Edge Function": { path: "/functions/v1/open/method" },
    }),
    // Last, since the table grows by it.
    "Add a row": {
      path: "/rest/v1/items",
      method: "POST",
      headers,
      body: JSON.stringify({ list_id: list, data: { category: "Travel", amount: 1 } }),
    },
  };
}

const {
  values: { load: only = [], write = false },
  positionals,
} = parseArgs({
  allowPositionals: true,
  options: { load: { type: "string", multiple: true }, write: { type: "boolean" } },
});
const chosen = (what: string) =>
  !only.length || only.some((part) => what.toLowerCase().includes(part.toLowerCase()));

async function bench(name: Target): Promise<Measured> {
  const all = !name.endsWith("_basic");
  const target = await (name.startsWith("supabase") ? supabase(all) : umber(all));
  try {
    const loads = Object.entries(await workloads(target.stack, all));
    const wanted = loads.filter(([what]) => chosen(what));
    if (!wanted.length) throw new Error(`${name} has only ${loads.map(([what]) => what)}`);
    // For what it takes when idle.
    if (!only.length) await sleep(15_000);
    const idle = memory(target.processes());
    const peak: Sizes = {};
    let loading = true;
    const watching = (async () => {
      while (loading) {
        for (const [part, bytes] of Object.entries(memory(target.processes())))
          peak[part] = Math.max(peak[part] ?? 0, bytes);
        await sleep(500);
      }
    })();
    const load: Measured["load"] = {};
    try {
      for (const [what, each] of wanted) {
        load[what] = await measure(target.stack.url, each);
        console.log(name, what, JSON.stringify(load[what]));
      }
    } finally {
      loading = false;
      await watching;
    }
    const inMib = (sizes: Sizes) =>
      Object.fromEntries(Object.entries(sizes).map(([part, bytes]) => [part, mib(bytes)]));
    return {
      startSeconds: Math.round(target.startSeconds * 10) / 10,
      idle: inMib(idle),
      peak: inMib(peak),
      ...(await target.sizes),
      load,
    };
  } finally {
    await target.stop();
    clean();
  }
}

/** Also what a run that was interrupted left. */
const clean = () => void spawnSync("docker", ["rm", "-fv", DATABASE]);

/** What the tables say of all figures. */
const around = (): Around => {
  const processor = readFileSync("/proc/cpuinfo", "utf8");
  const total = /MemTotal:\s+(\d+)/.exec(readFileSync("/proc/meminfo", "utf8"))![1];
  return {
    machine: {
      processor: /model name\s*:\s*(.*)/.exec(processor)?.[1] ?? sh("uname", "-m"),
      threads: Number(sh("nproc")),
      memoryGib: Math.round(Number(total) / 1024 / 1024),
      kernel: sh("uname", "-r"),
    },
    versions: {
      supabase: sh("supabase", "--version"),
      postgres: sh("docker", "run", "--rm", POSTGRES, "postgres", "--version").split(" ")[2],
      oha: sh(join(ROOT, ".bin/oha"), "--version").split(" ")[1],
    },
    method: { rounds: ROUNDS, seconds: SECONDS, concurrency: CONCURRENCY },
  };
};

const wanted = positionals as Target[];
const unknown = wanted.filter((name) => !(name in TARGETS));
if (unknown.length) throw new Error(`No ${unknown}; there are ${Object.keys(TARGETS)}`);
const everything = !wanted.length && !only.length;
if (write && !only.length)
  throw new Error("--write is for some loads; without arguments all is written");
const previous = write ? before(around()) : undefined;
clean();
spawnSync("docker", ["rm", "-f", READER]);
sh("docker", "run", "-d", "--rm", "--init", "--name", READER, "--privileged", "--pid", "host", "--network", "none",
  POSTGRES, "sleep", "infinity"); // prettier-ignore
try {
  if (!only.length) await quiet(30);
  const measured: Partial<Results["targets"]> = {};
  for (const name of wanted.length ? wanted : (Object.keys(TARGETS) as Target[]))
    measured[name] = await bench(name);
  const date = new Date().toISOString().slice(0, 10);
  const release = /^version = "(.*)"/m.exec(readFileSync(join(ROOT, "Cargo.toml"), "utf8"))![1];
  if (everything) report({ date, release, ...around(), targets: measured as Results["targets"] });
  else if (previous) report(replace(previous, measured, date));
  else if (only.length) console.log("written nowhere, for want of --write");
  else console.log(JSON.stringify(measured, null, 2));
} finally {
  spawnSync("docker", ["rm", "-f", READER]);
  clean();
  await supabaseCli(true)("stop", "--no-backup");
}
