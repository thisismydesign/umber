// Asks postgres-meta and this server's `/pg` the same things, and has the Supabase CLI and `umber gen types` write
// the types of the same databases: `pnpm run compat:meta`. Needs Docker and the CLI. With RECORD set, the CLI's types
// become what the Rust tests expect.

import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { after, before, describe, test } from "node:test";
import { promisify } from "node:util";
import { type Stack, start } from "../lib/stack.ts";

const ROOT = resolve(import.meta.dirname, "../..");
const registry = process.env.SUPABASE_INTERNAL_IMAGE_REGISTRY ?? "public.ecr.aws";
const IMAGE = `${registry}/supabase/postgres-meta:v0.100.0`;
const docker = (...args: string[]) => execFileSync("docker", args).toString().trim();
const run = promisify(execFile);

type Answer = { status: number; body: any };
type Side = {
  ask: (method: string, path: string, body?: unknown) => Promise<Answer>;
  stack: Stack;
  stop: () => Promise<void>;
};

async function call(url: string, method: string, headers: Record<string, string>, body?: unknown) {
  const response = await fetch(url, {
    method,
    headers: { ...headers, ...(body !== undefined && { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  const json = response.headers.get("content-type")?.startsWith("application/json");
  return { status: response.status, body: json ? JSON.parse(text) : text };
}

/** This server, on a database of its own. */
async function ours(migrations: string): Promise<Side> {
  const stack = await start("native", { migrations: join(ROOT, migrations), sql: true });
  const ask: Side["ask"] = (method, path, body) =>
    call(`${stack.url}/pg${path}`, method, { apikey: stack.secretKey }, body);
  return { ask, stack, stop: stack.stop };
}

/** postgres-meta on the database of `stack`. */
async function theirs(stack: Stack): Promise<Side> {
  // It takes the next one too. Below those the system hands out, so that neither is taken meanwhile.
  const port = 20_000 + 2 * Math.floor(Math.random() * 5_000);
  const container = docker(
    ...["run", "-d", "--network", "host"],
    ...["-e", `PG_META_DB_URL=${stack.databaseUrl}`, "-e", `PG_META_PORT=${port}`, IMAGE],
  );
  const url = `http://127.0.0.1:${port}`;
  const ask: Side["ask"] = (method, path, body) => call(`${url}${path}`, method, {}, body);
  const stop = async () => void docker("rm", "-f", container);
  for (let attempt = 0; attempt < 120; attempt++) {
    if ((await fetch(`${url}/health`).catch(() => undefined))?.ok) return { ask, stack, stop };
    await new Promise((done) => setTimeout(done, 250));
  }
  await stop();
  throw new Error("postgres-meta never answered");
}

/** What differs from one moment or connection to the next. */
const PASSING = ["active_connections", "live_rows_estimate", "dead_rows_estimate", "bytes", "size"];
const SESSION =
  /^(application_name|client_encoding|DateStyle|extra_float_digits|statement_timeout|TimeZone|client_min_messages)$/;
/** Lists come in the order the database happens to find things in. */
const settle = (value: any): any => {
  if (Array.isArray(value))
    value = value.filter((each) => !String(each?.name).startsWith("postgres_fdw."));
  // It looks up an index's columns by their numbers in the table, and so leaves most indexes out.
  if (value?.index_attributes) value = { ...value, index_attributes: undefined };
  if (value?.events) value = { ...value, events: value.events.toSorted() };
  if (Array.isArray(value)) {
    const items = value.map(settle);
    if (!items.some((item) => item && typeof item === "object")) return items;
    return items.sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  }
  if (!value || typeof value !== "object") return value;
  const own = Object.keys(value).filter((key) => !PASSING.includes(key));
  if (SESSION.test(value.name) && "vartype" in value) return value.name;
  return Object.fromEntries(own.sort().map((key) => [key, settle(value[key])]));
};

/** The CLI leaves Swift to a tool for supabase-swift 3; postgres-meta writes what goes with 2. */
const LANGUAGES: [name: string, options?: string[], asked?: string][] = [
  ["typescript"],
  ["go"],
  ["python"],
  ["swift"],
  ["swift", ["--swift-access-control", "public"], "&access_control=public"],
];

describe("types", () => {
  const databases = {
    fixture: ["compat/supabase/migrations", "public", "public,storage,auth", "nosuch"],
    zoo: ["compat/zoo", "public", "offstage,public", "offstage"],
    awkward: ["compat/meta/awkward", "public", "other,public", "other"],
    shop: ["compat/graphql/shop", "public"],
    huddle: ["examples/huddle/migrations", "public"],
  };
  for (const [name, [migrations, ...lists]] of Object.entries(databases)) {
    describe(name, () => {
      let side: Side;
      let reference: Side;
      before(async () => {
        side = await ours(migrations);
        reference = await theirs(side.stack);
      });
      after(async () => {
        await reference?.stop();
        await side?.stop();
      });
      const wanted = async (language: string, schemas: string, asked: string) => {
        if (language === "swift")
          return (
            await reference.ask("GET", `/generators/swift?included_schemas=${schemas}${asked}`)
          ).body;
        const url = `${side.stack.databaseUrl}?sslmode=disable`;
        const cli = ["gen", "types", "--lang", language, "--db-url", url, "--schema", schemas];
        return (await run("supabase", cli, { cwd: ROOT })).stdout;
      };
      for (const schemas of lists) {
        for (const [language, options = [], asked = ""] of LANGUAGES)
          test(`${schemas} in ${[language, ...options].join(" ")}`, async () => {
            const expected = await wanted(language, schemas, asked);
            const env = { ...process.env, ADMIN_DATABASE_URL: side.stack.databaseUrl };
            const own = ["gen", "types", language, "--schema", schemas, ...options];
            const written = await run(join(ROOT, "target/release/umber"), own, { env });
            assert.equal(written.stdout, expected);
            const query = `included_schemas=${schemas}&detect_one_to_one_relationships=true${asked}`;
            const served = await side.ask("GET", `/generators/${language}?${query}`);
            assert.equal(served.body, expected);
            const kept = join(ROOT, `crates/umber/tests/it/types/${name}.${language}.txt`);
            const keeps = lists[0] === schemas && ["zoo", "awkward"].includes(name) && !asked;
            if (process.env.RECORD && keeps) await writeFile(kept, expected);
          });
      }
    });
  }
});

const KINDS = [
  "schemas",
  "tables",
  "columns",
  "views",
  "materialized-views",
  "foreign-tables",
  "functions",
  "policies",
  "triggers",
  "indexes",
  "publications",
  "extensions",
  "roles",
  "types",
  "table-privileges",
  "column-privileges",
  "config",
];

for (const migrations of ["compat/supabase/migrations", "compat/zoo", "compat/meta/awkward"])
  describe(`reads ${migrations}`, () => {
    let own: Side;
    let reference: Side;
    before(async () => {
      own = await ours(migrations);
      reference = await theirs(own.stack);
    });
    after(async () => {
      await reference?.stop();
      await own?.stop();
    });
    const same = async (method: string, path: string, body?: unknown) => {
      const wanted = await reference.ask(method, path, body);
      const got = await own.ask(method, path, body);
      if (path.startsWith("/indexes") && Array.isArray(got.body)) {
        // It gives one the definitions of all with its name, and leaves out most.
        const own = (index: any) => index.index_definition.includes(` ON ${index.schema}.`);
        wanted.body = wanted.body.filter(own);
        const ids = wanted.body.map((index: any) => index.id);
        got.body = got.body.filter((index: any) => ids.includes(index.id));
      }
      assert.deepEqual([got.status, settle(got.body)], [wanted.status, settle(wanted.body)], path);
      return wanted.body;
    };
    for (const kind of KINDS)
      test(kind, async () => {
        const all = await same("GET", `/${kind}`);
        assert.equal(
          (await own.ask("GET", `/${kind}?limit=2&offset=1`)).body.length,
          Math.max(0, Math.min(2, all.length - 1)),
        );
        if (!["roles", "extensions", "publications", "config"].includes(kind))
          await same("GET", `/${kind}?include_system_schemas=true`);
        if (
          !["schemas", "roles", "extensions", "publications", "config", "foreign-tables"].includes(
            kind,
          )
        ) {
          await same("GET", `/${kind}?included_schemas=public,other`);
          await same("GET", `/${kind}?excluded_schemas=public,auth`);
        }
        if (["tables", "views", "materialized-views", "foreign-tables"].includes(kind))
          await same("GET", `/${kind}?include_columns=false`);
        const key = kind === "extensions" ? "name" : "id";
        if (kind.endsWith("privileges") || ["config", "types"].includes(kind)) return;
        for (const each of all.slice(0, 40)) await same("GET", `/${kind}/${each[key]}`);
        const none = kind === "extensions" ? "none" : kind === "columns" ? "1.1" : "4000000000";
        // It finds a foreign table by any number.
        if (!["columns", "foreign-tables"].includes(kind)) await same("GET", `/${kind}/${none}`);
        await same("GET", `/${kind}/1.x`);
      });
    test("more", async () => {
      await same("GET", "/roles?include_default_roles=true");
      await same("GET", "/types?include_array_types=true");
      await same("GET", "/config/version");
      await same("GET", "/nothing");
    });
  });

describe("runs SQL", () => {
  let own: Side;
  let reference: Side;
  before(async () => {
    own = await ours("compat/zoo");
    reference = await theirs(own.stack);
  });
  after(async () => {
    await reference?.stop();
    await own?.stop();
  });
  const asks: [string, unknown[]?][] = [
    ["select 1 as a, 2 as b, 3 as a"],
    ["select 1; select 2 where false"],
    ["create temp table t (a int); insert into t values (1), (2); select a from t order by a"],
    ["select"],
    ["select 1 where false"],
    ["-- nothing"],
    [""],
    [
      `select 't'::bool, 'f'::bool as f, 1::int2 as i2, 1::int4 as i4, 9007199254740991::int8 as safe, 9007199254740992::int8 as big,
        -5::int8 as minus, 1::oid as o, 1.5::real as r, 'nan'::float8 as nan, 'infinity'::float8 as inf, 1e30::float8 as large,
        1.50::numeric as n, null::int as nothing, '{"b": 1, "a": [null]}'::jsonb as jb, '{"b": 1, "a": 2}'::json as j,
        '\\xdeadbeef'::bytea as bytes, '2026-01-02'::date as d, '2026-01-02 03:04:05'::timestamp as ts,
        '2026-01-02 03:04:05+00'::timestamptz as tz, '1 day'::interval as iv, '(1,2)'::point as p, 'a'::"char" as c,
        '[1,3)'::int4range as range, 'happy'::mood as mood, '10.0.0.1'::inet as ip, '{1}'::int4multirange as multi`.replace(
        `, '{1}'::int4multirange as multi`,
        "",
      ),
    ],
    [
      `select '{t,f,NULL}'::bool[] as b, '{1,2}'::int2[] as i2, '{{1,2},{3,4}}'::int[] as i4, '{1,9007199254740993}'::int8[] as i8,
        '{1.5}'::real[] as r, '{1.50,2}'::numeric[] as n, array['a,b', 'c"d', 'e\\f', '', 'NULL', null, ' g '] as t, '{}'::text[] as none,
        array['{"a": 1}'::jsonb, null] as jb, array['\\x01'::bytea] as bytes, '{2026-01-02}'::date[] as d, '{happy}'::mood[] as moods,
        '{1}'::oid[] as o, '[2:3]={1,2}'::int[] as bounds, '{2026-01-02 03:04:05}'::timestamp[] as ts, '{a}'::varchar[] as v,
        array['00000000-0000-4000-8000-000000000000'::uuid] as u`,
    ],
    ["selec 1"],
    ["select 1,\n  nope\nfrom animals"],
    ["insert into public.keepers (id) values (1)"],
    ["insert into public.nothing_unique select 1 / 0"],
    [
      "do $$ begin raise exception 'no' using detail = 'more', hint = 'less', errcode = 'P0042'; end $$",
    ],
    ["select public.fails('code')"],
    [
      "select $1::int + 1 as n, $2 as t, $3::jsonb as j, $4::int[] as l, $5::bool as b, $6::text as nothing",
      [1, "it's \\ 'x'", { a: 1 }, [1, 2, null], true, null],
    ],
    ["select * from public.animals where name = $1", ["Rex' or true --"]],
    ["select $1::text[] as list", [["a,b", 'c"d', "\\", "", null]]],
    ["select $1::int", ["x"]],
    ["select $1", []],
    ["set search_path to offstage; select current_setting('search_path') as path"],
    ["select current_setting('search_path') as path"],
    [
      "begin; create table public.kept (a int); rollback; select to_regclass('public.kept') as kept",
    ],
    ["select count(*)::int from public.animals"],
  ];
  for (const [query, parameters] of asks)
    test(query.slice(0, 70), async () => {
      const body = { query, parameters };
      const wanted = await reference.ask("POST", "/query", body);
      const got = await own.ask("POST", "/query", body);
      // It names the parameter, by a name of its own.
      if (wanted.body.where?.startsWith("unnamed portal parameter")) {
        delete wanted.body.where;
        for (const each of ["error", "formattedError"])
          wanted.body[each] = wanted.body[each].replace(/CONTEXT:.*\n$/, "");
      }
      // The bytes of the message it came in.
      if (wanted.status !== 200) delete wanted.body.length;
      assert.deepEqual(got, wanted);
    });
  test("gives up in time", async () => {
    for (const limit of ["statementTimeoutSecs=1", "queryTimeoutSecs=1"]) {
      const slow = { query: "select pg_sleep(20)" };
      const wanted = await reference.ask("POST", `/query?${limit}`, slow);
      const got = await own.ask("POST", `/query?${limit}`, slow);
      if (wanted.status !== 200) delete wanted.body.length;
      assert.deepEqual(got, wanted);
    }
  });
});

/** Numbers the two databases have given out. */
const NUMBERS =
  /^(id|table_id|relation_id|column_id|return_type_id|return_type_relation_id|type_id|bytes|size)$/;
const blank = (value: any, key = ""): any => {
  if (NUMBERS.test(key)) return typeof value;
  if (Array.isArray(value)) return value.map((each) => blank(each));
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).map(([key, each]) => [key, blank(each, key)]));
};

describe("changes the schema", () => {
  let own: Side;
  let reference: Side;
  let more: Stack;
  before(async () => {
    own = await ours("compat/zoo");
    more = (await ours("compat/zoo")).stack;
    reference = await theirs(more);
  });
  after(async () => {
    await reference?.stop();
    await more?.stop();
    await own?.stop();
  });

  type Made = Record<string, any>;
  /** The two share their roles. */
  const roleOf = (who: string) => `compat_${who}_${process.pid}`;
  /** What each side has made so far, by name. */
  const made = new Map<string, Made>();
  type Step = [
    name: string,
    method: string,
    path: string | ((made: Made) => string),
    body?: unknown | ((made: Made) => unknown),
  ];
  const at = (kind: string, name: string) => (made: Made) => `/${kind}/${made[name].id}`;
  const steps: Step[] = [
    ["schema", "POST", "/schemas", { name: "new Place", owner: "postgres" }],
    ["schema", "PATCH", at("schemas", "schema"), { name: "place" }],
    ["none", "POST", "/schemas", { name: "place", owner: "postgres" }],

    ["table", "POST", "/tables", { name: "first", schema: "place", comment: "It's \\ one" }],
    ["bare", "POST", "/tables", { name: "bare_one" }],
    [
      "id",
      "POST",
      "/columns",
      ({ table }: Made) => ({
        table_id: table.id,
        name: "id",
        type: "int8",
        is_identity: true,
        is_primary_key: true,
      }),
    ],
    [
      "a",
      "POST",
      "/columns",
      ({ table }: Made) => ({
        table_id: table.id,
        name: "ab",
        type: "text",
        default_value: "it's",
        is_nullable: false,
        comment: "C's",
        check: 'length("ab") > 1',
      }),
    ],
    [
      "n",
      "POST",
      "/columns",
      ({ table }: Made) => ({
        table_id: table.id,
        name: "n",
        type: "int4",
        default_value: "1 + 1",
        default_value_format: "expression",
        is_unique: true,
      }),
    ],
    [
      "tags",
      "POST",
      "/columns",
      ({ table }: Made) => ({ table_id: table.id, name: "tags", type: "text[]" }),
    ],
    [
      "mood",
      "POST",
      "/columns",
      ({ table }: Made) => ({ table_id: table.id, name: "mood", type: "public.mood" }),
    ],
    [
      "none",
      "POST",
      "/columns",
      ({ table }: Made) => ({ table_id: table.id, name: "n", type: "int4" }),
    ],
    ["none", "POST", "/columns", () => ({ table_id: 4000000000, name: "n", type: "int4" })],
    [
      "a",
      "PATCH",
      at("columns", "a"),
      {
        name: "a",
        type: "varchar",
        is_nullable: true,
        is_unique: true,
        drop_default: true,
        comment: "D",
        check: "a <> ''".replace("a ", '"ab" '),
      },
    ],
    ["a", "PATCH", at("columns", "a"), { is_unique: false, check: null, default_value: 5 }],
    [
      "n",
      "PATCH",
      at("columns", "n"),
      { is_nullable: false, default_value: "2 + 2", default_value_format: "expression" },
    ],
    ["none", "PATCH", at("columns", "n"), { type: "nope" }],
    ["id", "PATCH", at("columns", "id"), { identity_generation: "ALWAYS" }],
    ["id", "PATCH", at("columns", "id"), { is_identity: false }],
    ["id", "PATCH", at("columns", "id"), { is_identity: true }],

    [
      "table",
      "PATCH",
      at("tables", "table"),
      {
        rls_enabled: true,
        rls_forced: true,
        replica_identity: "FULL",
        primary_keys: [{ name: "id" }, { name: "n" }],
        comment: "Two",
      },
    ],
    [
      "table",
      "PATCH",
      at("tables", "table"),
      { name: "one", schema: "public", replica_identity: "NOTHING", rls_forced: false },
    ],
    ["none", "PATCH", at("tables", "table"), { primary_keys: [] }],
    ["none", "PATCH", "/tables/4000000000", { name: "x" }],

    [
      "policy",
      "POST",
      "/policies",
      {
        name: "p's",
        table: "one",
        definition: "n > 1",
        check: "n > 2",
        command: "UPDATE",
        action: "RESTRICTIVE",
        roles: ["anon", "authenticated"],
      },
    ],
    [
      "policy",
      "PATCH",
      at("policies", "policy"),
      { name: "q", definition: "n > 3", check: "true", roles: ["public"] },
    ],
    ["none", "POST", "/policies", { name: "q", table: "one" }],
    ["none", "POST", "/policies", { name: "r", table: "nowhere" }],

    [
      "function",
      "POST",
      "/functions",
      {
        name: "twice",
        args: ["integer", "text"],
        definition: "select $1 * 2",
        return_type: "integer",
        language: "sql",
        behavior: "STABLE",
        security_definer: true,
        config_params: { search_path: "public" },
      },
    ],
    ["function", "PATCH", at("functions", "function"), { definition: "select $1 * 3" }],
    ["function", "PATCH", at("functions", "function"), { name: "thrice", schema: "place" }],
    ["none", "POST", "/functions", { name: "broken", definition: "selec" }],
    [
      "touch",
      "POST",
      "/functions",
      {
        name: "touch",
        definition: "begin return new; end",
        return_type: "trigger",
        language: "plpgsql",
      },
    ],

    [
      "trigger",
      "POST",
      "/triggers",
      {
        name: "t's",
        table: "one",
        function_name: "touch",
        activation: "BEFORE",
        events: ["INSERT", "UPDATE"],
        orientation: "ROW",
        condition: "new.n > 1",
        function_args: ["it's", "b"],
      },
    ],
    ["trigger", "PATCH", at("triggers", "trigger"), { name: "u", enabled_mode: "REPLICA" }],
    ["trigger", "PATCH", at("triggers", "trigger"), { enabled_mode: "DISABLED" }],
    ["trigger", "PATCH", at("triggers", "trigger"), { enabled_mode: "ORIGIN" }],

    [
      "publication",
      "POST",
      "/publications",
      { name: "p 1", publish_insert: true, publish_update: true, tables: ["one", "offstage.vets"] },
    ],
    [
      "publication",
      "PATCH",
      at("publications", "publication"),
      { name: "p2", publish_delete: true, publish_insert: false, tables: ["public.keepers"] },
    ],
    ["publication", "PATCH", at("publications", "publication"), { tables: [] }],
    ["publication", "PATCH", at("publications", "publication"), { tables: null }],
    [
      "publication",
      "PATCH",
      at("publications", "publication"),
      { tables: ["one"], owner: "postgres" },
    ],
    ["whole", "POST", "/publications", { name: "whole", publish_truncate: true }],

    [
      "role",
      "POST",
      "/roles",
      ({ who }: Made) => ({
        name: roleOf(who),
        can_login: true,
        password: "it's",
        connection_limit: 5,
        valid_until: "2030-01-01 00:00:00+00",
        inherit_role: false,
        member_of: ["anon"],
        config: { search_path: "public, extensions", statement_timeout: "5s" },
      }),
    ],
    [
      "role",
      "PATCH",
      at("roles", "role"),
      {
        can_create_db: true,
        can_login: false,
        connection_limit: 6,
        config: [
          { op: "remove", path: "search_path" },
          { op: "replace", path: "statement_timeout", value: "6s" },
        ],
      },
    ],
    ["none", "POST", "/roles", ({ who }: Made) => ({ name: roleOf(who) })],

    [
      "grant",
      "POST",
      "/table-privileges",
      ({ table }: Made) => [
        { relation_id: table.id, grantee: "anon", privilege_type: "SELECT", is_grantable: true },
        { relation_id: table.id, grantee: "PUBLIC", privilege_type: "ALL" },
      ],
    ],
    [
      "revoke",
      "DELETE",
      "/table-privileges",
      ({ table }: Made) => [{ relation_id: table.id, grantee: "anon", privilege_type: "ALL" }],
    ],
    [
      "grant",
      "POST",
      "/column-privileges",
      ({ n }: Made) => [{ column_id: n.id, grantee: "anon", privilege_type: "UPDATE" }],
    ],
    [
      "revoke",
      "DELETE",
      "/column-privileges",
      ({ n }: Made) => [{ column_id: n.id, grantee: "anon", privilege_type: "ALL" }],
    ],

    ["extension", "POST", "/extensions", { name: "hstore", schema: "place", cascade: true }],
    ["extension", "PATCH", "/extensions/hstore", { schema: "public", update: true }],
    ["none", "POST", "/extensions", { name: "nope" }],
    ["none", "DELETE", "/extensions/hstore?cascade=true"],

    ["none", "DELETE", at("roles", "role")],
    ["none", "DELETE", at("publications", "publication")],
    ["none", "DELETE", at("publications", "whole")],
    ["none", "DELETE", at("triggers", "trigger")],
    ["none", "DELETE", at("policies", "policy")],
    ["none", "DELETE", at("columns", "n")],
    ["none", "DELETE", at("functions", "touch")],
    ["none", "DELETE", at("tables", "bare")],
    ["none", "DELETE", at("schemas", "schema")],
    ["none", "DELETE", (made) => `/schemas/${made.schema.id}?cascade=true`],
    ["none", "DELETE", at("schemas", "schema")],
  ];
  for (const [name, method, path, body] of steps)
    test(`${method} ${typeof path === "string" ? path : name} ${JSON.stringify(body)?.slice(0, 60) ?? ""}`, async () => {
      const answers = [];
      for (const [who, side] of Object.entries({ reference, own })) {
        const before = made.get(who) ?? { who };
        const answer = await side.ask(
          method,
          typeof path === "string" ? path : path(before),
          typeof body === "function" ? body(before) : body,
        );
        made.set(who, answer.status === 200 ? { ...before, [name]: answer.body } : before);
        const { status, body: got } = answer;
        const said = JSON.stringify(blank(got))
          .replaceAll(roleOf(who), "it")
          .replace(/ID \d+/, "ID");
        answers.push([status, settle(JSON.parse(said))]);
      }
      const [wanted, got] = answers;
      assert.deepEqual(got, wanted);
    });
});

describe("takes nothing for something else", () => {
  const sides = {} as Record<"own" | "reference", Side>;
  let more: Stack;
  before(async () => {
    sides.own = await ours("compat/zoo");
    more = (await ours("compat/zoo")).stack;
    sides.reference = await theirs(more);
  });
  after(async () => {
    await sides.reference?.stop();
    await more?.stop();
    await sides.own?.stop();
  });

  /** A body that is taken, and what else a change may say. */
  const kinds: Record<string, [object, ...string[]]> = {
    schemas: [{ name: "it", owner: "postgres" }],
    tables: [
      { name: "it", schema: "public", comment: "c" },
      ...[
        "rls_enabled",
        "rls_forced",
        "replica_identity",
        "replica_identity_index",
        "primary_keys",
      ],
    ],
    columns: [
      { name: "it", type: "int4", default_value: 1, is_nullable: true, is_primary_key: false },
      ...["is_unique", "comment", "check", "default_value_format", "is_identity"],
      ...["identity_generation", "drop_default"],
    ],
    functions: [
      { name: "it", schema: "public", args: [], definition: "select 1", return_type: "int4" },
      ...["language", "behavior", "security_definer", "config_params"],
    ],
    policies: [
      { name: "it", table: "keepers", schema: "public", roles: ["anon"], definition: "true" },
      ...["check", "action", "command"],
    ],
    triggers: [
      {
        ...{ name: "it", table: "keepers", schema: "public", function_name: "touch" },
        ...{ activation: "BEFORE", events: ["INSERT"], orientation: "ROW", condition: "true" },
      },
      ...["function_schema", "function_args", "enabled_mode"],
    ],
    publications: [
      { name: "it", publish_insert: true, tables: ["keepers"] },
      ...["publish_update", "publish_delete", "publish_truncate", "owner"],
    ],
    roles: [
      { name: "it", can_login: true, password: "p", connection_limit: 3, inherit_role: true },
      ...["is_superuser", "can_create_db", "can_create_role", "is_replication_role"],
      ...["can_bypass_rls", "valid_until", "member_of", "members", "admins", "config"],
    ],
    extensions: [{ name: "hstore", schema: "public", cascade: true }, ...["version", "update"]],
  };
  const touch = {
    ...{ name: "touch", definition: "begin return new; end" },
    ...{ return_type: "trigger", language: "plpgsql" },
  };

  /** Asks both; what is refused there is refused here, and what is not the same is refused by name. */
  async function compare(
    what: string,
    field: string,
    asked: (side: Side, who: string) => Promise<Answer>,
  ) {
    const [own, reference] = [
      await asked(sides.own, "own"),
      await asked(sides.reference, "reference"),
    ];
    const shown = ({ status, body }: Answer) => `${status} ${JSON.stringify(body).slice(0, 300)}`;
    const both = `${what}\n  here:  ${shown(own)}\n  there: ${shown(reference)}`;
    if (own.status === 200) {
      assert.equal(reference.status, 200, both);
      const plain = ({ body }: Answer) =>
        settle(
          JSON.parse(
            JSON.stringify(blank({ ...body, ordinal_position: 0 })).replaceAll(
              /it_(own|reference)/g,
              "it",
            ),
          ),
        );
      assert.deepEqual(plain(own), plain(reference), both);
    } else if (reference.status === 200) {
      assert.match(own.body.error, new RegExp(`^body/${field} `), both);
    }
  }

  for (const [kind, [base, ...others]] of Object.entries(kinds))
    test(kind, async () => {
      const table = new Map<Side, number>();
      for (const side of Object.values(sides)) {
        await side.ask("POST", "/functions", touch);
        const all = await side.ask("GET", "/tables");
        table.set(side, all.body.find((each: any) => each.name === "keepers").id);
      }
      const whole = (side: Side, who: string) => ({
        ...base,
        ...(kind === "columns" && { table_id: table.get(side) }),
        // They share their roles.
        ...(kind === "roles" && { name: `it_${who}` }),
      });
      /** Also what was made and then not found again. */
      const clear = async (side: Side) => {
        const { body } = await side.ask("GET", `/${kind}`);
        const mine = (each: any) =>
          kind === "extensions"
            ? each.name === "hstore" && each.installed_version
            : /^it(_own|_reference)?$/.test(each.name);
        for (const each of body.filter(mine))
          await side.ask("DELETE", `/${kind}/${each.id ?? each.name}?cascade=true`);
      };
      for (const field of [...Object.keys(base), ...others])
        for (const nothing of [null, [], [null], [{}]]) {
          const said = JSON.stringify({ [field]: nothing });
          await compare(`POST /${kind} ${said}`, field, async (side, who) => {
            const made = await side.ask("POST", `/${kind}`, {
              ...whole(side, who),
              [field]: nothing,
            });
            await clear(side);
            return made;
          });
          await compare(`PATCH /${kind} ${said}`, field, async (side, who) => {
            const made = await side.ask("POST", `/${kind}`, whole(side, who));
            assert.equal(made.status, 200, JSON.stringify(made.body));
            const key = kind === "extensions" ? "hstore" : made.body.id;
            const changed = await side.ask("PATCH", `/${kind}/${key}`, { [field]: nothing });
            await clear(side);
            return changed;
          });
        }
    });

  for (const kind of ["table-privileges", "column-privileges"])
    test(kind, async () => {
      const id = kind === "table-privileges" ? "relation_id" : "column_id";
      const good = { grantee: "anon", privilege_type: "SELECT", is_grantable: false };
      const key = async (side: Side) => {
        const { body } = await side.ask("GET", `/${kind}`);
        return body.find((each: any) => (each.name ?? each.relation_name) === "keepers")[id];
      };
      const cases: [string, (key: any) => unknown][] = [
        ...["grantee", "privilege_type", "is_grantable", id].flatMap((field) =>
          [null, []].map(
            (nothing) =>
              [field, (key: any) => [{ ...good, [id]: key, [field]: nothing }]] as [
                string,
                (key: any) => unknown,
              ],
          ),
        ),
        // One that is there, and one that is not.
        [id, (key) => [good, good].map((each, at) => ({ ...each, [id]: at ? gone : key }))],
        [id, (key) => [{ ...good, [id]: key }, good]],
      ];
      const gone = kind === "table-privileges" ? 4000000000 : "4000000000.1";
      for (const method of ["POST", "DELETE"])
        for (const [field, body] of cases)
          await compare(`${method} /${kind} ${JSON.stringify(body("it"))}`, field, async (side) =>
            side.ask(method, `/${kind}`, body(await key(side))),
          );
    });
});
