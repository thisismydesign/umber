// Asks PostgREST and this server the same things about the same database, and compares the answers whole:
// `node --test compat/differential.test.ts`. Requests that write run on both, in order.

import assert from "node:assert/strict";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { type Stack, start } from "./lib/stack.ts";

const migrations = join(import.meta.dirname, "zoo");
let reference: Stack;
let ours: Stack;

before(async () => {
  [reference, ours] = await Promise.all([
    start("postgrest", { migrations }),
    start("native", { migrations }),
  ]);
});
after(() => Promise.all([reference?.stop(), ours?.stop()]));

type Ask = {
  path: string;
  /** The words of a refusal differ, for the reason given; its status and code do not. */
  wording?: string;
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
};
/** The headers that are part of an answer. */
const TELLING = ["content-type", "content-range", "location", "preference-applied"];

async function ask(stack: Stack, { path, method, headers, body }: Ask) {
  const response = await fetch(`${stack.url}/rest/v1${path}`, {
    method: method ?? (body === undefined ? "GET" : "POST"),
    headers: { apikey: stack.secretKey, "Content-Type": "application/json", ...headers },
    body: body === undefined || typeof body === "string" ? body : JSON.stringify(body),
  });
  const text = await response.text();
  const json = /json/.test(response.headers.get("content-type") ?? "") && text;
  return {
    status: response.status,
    headers: Object.fromEntries(TELLING.map((name) => [name, response.headers.get(name)])),
    body: json ? JSON.parse(text) : text,
  };
}

function compare(name: string, asks: (string | Ask)[]) {
  test(name, async (t) => {
    for (const each of asks) {
      const what: Ask = typeof each === "string" ? { path: each } : each;
      const method = what.method ?? (what.body === undefined ? "GET" : "POST");
      await t.test(`${method} ${what.path}`, async () => {
        const [theirs, mine] = [await ask(reference, what), await ask(ours, what)];
        if (what.wording) {
          assert.notDeepEqual(mine, theirs, "The wording agrees now; drop the exception");
          for (const answer of [mine, theirs]) answer.body = answer.body.code;
        }
        assert.deepEqual(mine, theirs);
      });
    }
  });
}

test("describes the schema in the same words", async () => {
  const described = async (stack: Stack) => {
    const { body } = await ask(stack, { path: "/" });
    // Where each runs, and nothing else, may differ.
    return { ...body, host: "", basePath: "", schemes: [] };
  };
  assert.deepEqual(await described(ours), await described(reference));
});

compare("reads", [
  "/animals?order=id",
  "/animals?select=*&id=eq.1",
  "/animals?select=id,name&order=id.desc",
  "/animals?select=key:id,legs::text,data->diet->>main,toy:data->toys->1&order=id",
  "/animals?select=data->n,data->>n&order=id",
  '/animals?select="odd Name",id&order=id',
  '/animals?select=id&"odd Name"=eq.x',
  "/animals?select=id,full_name&order=id",
  "/keepers?select=id,name&order=name.desc",
  "/tame_animals?select=id,name&order=id",
  "/census",
  "/legs_by_keeper?order=keeper_id",
  "/nothing_unique?order=a,b.nullsfirst",
  "/animals?select=",
  "/keepers?select=count()",
]);

compare("filters", [
  "/underscored?_id=eq.1",
  "/underscored?_id=in.(1,2)&_data->>k=eq.b&select=_id",
  "/underscored?or=(_id.eq.2,plain.eq.z)",
  "/animals?select=id&legs=eq.4&order=id",
  "/animals?select=id&legs=neq.4",
  "/animals?select=id&weight=gt.1&weight=lt.10",
  "/animals?select=id&name=like.*om",
  "/animals?select=id&name=ilike.r*",
  "/animals?select=id&name=match.^R",
  "/animals?select=id&name=imatch.^r",
  "/animals?select=id&name=like(any).{R*,T*}&order=id",
  "/animals?select=id&id=in.(1,3)&order=id",
  '/animals?select=id&name=in.("Bird, \\"Tweety\\"",Tom)&order=id',
  "/animals?select=id&id=in.()",
  "/animals?select=id&tame=is.true&order=id",
  "/animals?select=id&mood=is.null",
  "/animals?select=id&mood=not.is.null&order=id",
  "/animals?select=id&mood=isdistinct.happy&order=id",
  "/animals?select=id&tags=cs.{small}&order=id",
  "/animals?select=id&tags=cd.{small,loud,big}&order=id",
  "/animals?select=id&tags=ov.{big,small}&order=id",
  '/animals?select=id&data=cs.{"n":5}',
  "/animals?select=id&data->>n=eq.5",
  "/animals?select=id&data->n=gt.5",
  "/animals?select=id&data->diet->>main=eq.fish",
  "/animals?select=id&stay=ov.[2026-01-15,2026-01-16)",
  "/animals?select=id&stay=sl.[2026-02-15,2026-02-16)",
  "/animals?select=id&search=fts(english).dog",
  "/animals?select=id&search=plfts.cat",
  "/animals?select=id&or=(id.eq.1,and(legs.eq.2,tame.is.true))&order=id",
  "/animals?select=id&not.and=(legs.eq.4,tame.is.true)&order=id",
  "/animals?select=id&not.or=(id.eq.1,id.eq.2)",
  "/animals?select=id&name=eq.",
  "/animals?select=id&born=gte.2020-01-01",
]);

// Values that try to leave the place they are given.
const ESCAPES = [
  "' or true --",
  "\\' or true --",
  "$1",
  "%'); drop table notes; --",
  '"',
  "\\",
].map(encodeURIComponent);
compare(
  "keeps values out of the SQL",
  ESCAPES.flatMap((value) => [
    `/animals?select=id&name=eq.${value}`,
    `/animals?select=id&name=like.${value}*`,
    `/animals?select=id&name=in.("${value === "%22" || value === "%5C" ? "x" : value}")`,
    `/rpc/legs_table?min=1&name=eq.${value}`,
  ]),
);

test("keeps names out of the SQL", async () => {
  for (const name of ESCAPES) {
    for (const path of [
      `/animals?select=id&data->>${name}=eq.1`,
      `/animals?select=data->${name}&id=eq.1`,
      `/animals?select=id&order=data->>${name},id`,
      `/animals?select=id&search=fts(${name}).x`,
      `/animals?select=id::${name}`,
      `/animals?select=${name}`,
      `/animals?${name}=eq.1`,
      `/animals?order=${name}`,
      `/${name}`,
      `/rpc/${name}`,
      `/rpc/feed?${name}=1`,
      `/keepers?on_conflict=${name}`,
    ]) {
      const method = path.includes("on_conflict") ? "POST" : "GET";
      const body = method === "POST" ? { id: 1, name: "Ada" } : undefined;
      const headers = { Prefer: "resolution=merge-duplicates" };
      const { status, body: answer } = await ask(ours, { path, method, body, headers });
      assert.ok([200, 400, 404, 405].includes(status), `${path}: ${status}`);
      // A syntax error would mean the name reached the statement as more than a name.
      assert.notEqual(answer.code, "42601", `${path}: ${answer.message}`);
    }
  }
  const { body } = await ask(ours, { path: "/notes?select=line&order=line" });
  assert.deepEqual(body, [{ line: 1 }, { line: 2 }]);
});

compare("orders and pages", [
  "/animals?select=id&order=mood.asc.nullsfirst,id",
  "/animals?select=id&order=mood.desc.nullslast,id.desc",
  "/animals?select=id&order=data->diet->>main,id",
  "/animals?select=id&order=id&limit=2",
  "/animals?select=id&order=id&limit=2&offset=2",
  "/animals?select=id&order=id&offset=1",
  "/animals?select=id&limit=0",
  { path: "/animals?select=id&order=id", headers: { Range: "1-1", "Range-Unit": "items" } },
  { path: "/animals?select=id&order=id", headers: { Range: "0-1", Prefer: "count=exact" } },
  { path: "/animals?select=id&legs=eq.4&order=id", headers: { Prefer: "count=exact" } },
  { path: "/animals?select=id&offset=9", headers: { Prefer: "count=exact" } },
  { path: "/animals?select=id&order=id", method: "HEAD", headers: { Prefer: "count=exact" } },
  { path: "/animals?select=id&order=id&limit=1", headers: { Prefer: "count=planned" } },
]);

compare("embeds", [
  "/animals?select=id,keepers!animals_keeper_id_fkey(name)&order=id",
  "/animals?select=id,keeper:keeper_id(name),deputy:deputy_id(name)&order=id",
  "/animals?select=id,keepers(name)",
  "/animals?select=id,visits(day,visitors)&order=id&visits.order=day.desc",
  "/animals?select=id,visits(day)&order=id&visits.limit=1&visits.order=day",
  "/animals?select=id,visits!inner(day)&visits.visitors=gt.4",
  "/animals?select=id,visits(day)&visits.visitors=gt.4&order=id",
  "/animals?select=id,visits()&visits=not.is.null&order=id",
  "/animals?select=id,visits(count)&order=id",
  "/visits?select=day,notes(line,body),animals(name)&order=animal_id,day",
  "/visits?select=day,...animals(name)&order=animal_id,day",
  "/keepers?select=name,animals!animals_deputy_fkey(name)&order=id",
  "/keepers?select=name,nothing_unique(a)",
  "/tame_animals?select=id,keepers(name)&order=id",
  "/animals?select=id,deputy_of(name)&order=id",
]);

const ONE = { Accept: "application/vnd.pgrst.object+json" };
compare("answers one row, or none", [
  { path: "/animals?select=id&id=eq.1", headers: ONE },
  { path: "/animals?select=id", headers: ONE },
  { path: "/animals?select=id&id=eq.99", headers: ONE },
  { path: "/animals?select=id,name&order=id", headers: { Accept: "text/csv" } },
  {
    path: "/animals?select=id,mood&order=id",
    headers: { Accept: "application/vnd.pgrst.array+json;nulls=stripped" },
  },
  { path: "/animals?select=id", headers: { Accept: "image/png" } },
]);

compare("calls functions", [
  { path: "/rpc/feed", body: { animal: 1 }, headers: { Accept: "application/json" } },
  { path: "/rpc/feed", body: { animal: 1 } },
  { path: "/rpc/feed", body: { animal: 1, food: "oats" } },
  { path: "/rpc/feed", body: {} },
  { path: "/rpc/feed", body: { animal: 1, nope: 2 } },
  "/rpc/sum_of?numbers=1&numbers=2",
  { path: "/rpc/sum_of", body: { numbers: [1, 2, 3] } },
  "/rpc/of_mood?wanted=happy&select=id,name",
  { path: "/rpc/of_mood?select=id,keeper:keeper_id(name)", body: { wanted: "sad" } },
  "/rpc/bounds",
  "/rpc/now_ish",
  "/rpc/overloaded?a=1",
  "/rpc/overloaded?a=1&b=2",
  "/rpc/legs_table?min=3&legs=eq.4&order=name&limit=1",
  { path: "/rpc/legs_table?min=1", headers: { Prefer: "count=exact" } },
  { path: "/rpc/legs_table?min=3&limit=1", headers: ONE },
  { path: "/rpc/echo", body: { any: ["thing"] } },
  { path: "/rpc/fails", body: { code: "teapot" } },
  "/rpc/feed?animal=1",
  "/rpc/none",
  { path: "/rpc/trigger_only", body: {} },
]);

const BACK = { Prefer: "return=representation" };
compare("writes", [
  {
    path: "/underscored?_id=eq.1&select=_id",
    method: "DELETE",
    headers: { Prefer: "return=representation" },
  },
  "/underscored",
  { path: "/keepers", body: { id: 10, name: "Zed" } },
  { path: "/keepers", body: { id: 10, name: "Zed" } },
  { path: "/keepers", body: { nope: 1 } },
  { path: "/keepers", body: [], headers: { Prefer: "count=exact" } },
  { path: "/keepers?select=name", body: { id: 50 }, headers: { Prefer: "return=minimal" } },
  { path: "/keepers?select=name,animals(id)", body: { id: 51 } },
  { path: "/keepers?on_conflict=id", body: { id: 52 } },
  { path: "/keepers", body: [{ id: 53 }, { id: 54 }], headers: { Prefer: "count=exact" } },
  { path: "/keepers", body: { id: 55 }, headers: { Prefer: "return=minimal, missing=default" } },
  { path: "/keepers", body: { id: 56 }, headers: { Accept: "text/csv" } },
  { path: "/keepers?id=gte.50", method: "DELETE" },
  { path: "/keepers", body: { id: 11 }, headers: { Prefer: "return=headers-only" } },
  {
    path: "/keepers?select=id,name",
    body: [
      { id: 12, name: "Yan" },
      { id: 13, name: "Xiu" },
    ],
    headers: BACK,
  },
  {
    path: '/keepers?columns="id","name"&select=id,name',
    body: [{ id: 14, name: "Wes", extra: "ignored" }],
    headers: BACK,
  },
  { path: '/keepers?columns="id","name"', body: [{ id: 15, name: "Vic" }, { id: 16 }] },
  {
    path: '/keepers?columns="id","name"&select=id,name',
    body: [{ id: 15, name: "Vic" }, { id: 16 }],
    headers: { Prefer: "return=representation,missing=default" },
  },
  {
    path: '/animals?columns="keeper_id","odd Name"&select=keeper_id,"odd Name"',
    body: [{ keeper_id: 1, "odd Name": "odd" }],
    headers: BACK,
  },
  {
    path: "/keepers?select=id,name",
    body: [
      { id: 10, name: "Zoe" },
      { id: 17, name: "Uma" },
    ],
    headers: { Prefer: "return=representation,resolution=merge-duplicates" },
  },
  {
    path: "/keepers?select=id,name&on_conflict=id",
    body: [
      { id: 10, name: "Zac" },
      { id: 18, name: "Tia" },
    ],
    headers: { Prefer: "return=representation,resolution=ignore-duplicates" },
  },
  {
    path: "/keepers?id=eq.10&select=name",
    method: "PATCH",
    body: { name: "Zia" },
    headers: { Prefer: "return=representation,count=exact" },
  },
  { path: "/keepers?id=eq.10", method: "PATCH", body: { name: "Zia" } },
  { path: "/keepers?id=eq.99", method: "PATCH", body: { name: "No" } },
  {
    path: "/keepers?id=eq.99",
    method: "PATCH",
    body: { name: "No" },
    headers: { ...ONE, ...BACK },
  },
  { path: "/keepers?id=eq.10", method: "PATCH", body: {} },
  { path: "/keepers?id=eq.19", method: "PUT", body: { id: 19, name: "Sam" } },
  { path: "/keepers?id=eq.19", method: "PUT", body: { id: 20, name: "Sam" } },
  {
    path: "/keepers?id=gte.10&id=lte.12&select=id&order=id",
    method: "DELETE",
    headers: BACK,
  },
  { path: "/keepers?id=eq.99", method: "DELETE" },
  {
    path: "/animals?select=id,tags,data,scores",
    body: { keeper_id: 1, tags: ["a", "b"], scores: [1], data: { a: [1, null] } },
    headers: BACK,
  },
  "/keepers?id=gte.10&order=id",
]);

compare("refuses", [
  "/nothing_here",
  "/keeper",
  "/animals?select=nope",
  { path: "/animals?nope=eq.1", wording: "names the column without its table" },
  { path: "/animals?order=nope", wording: "names the column without its table" },
  "/animals?legs=eq.four",
  "/animals?legs=bogus.4",
  "/animals?legs=4",
  { path: "/animals?order=id.sideways", wording: "lists other expectations" },
  { path: "/animals?or=(id.eq.1", wording: "does not say where parsing stopped" },
  { path: "/animals", headers: { "Accept-Profile": "auth" } },
  { path: "/keepers", body: "{" },
  { path: "/keepers", body: "" },
  { path: "/keepers", body: { id: "x" } },
  { path: "/keepers", body: { id: 1 } },
  { path: "/keepers", body: { name: "no id" } },
  { path: "/keepers", body: { id: 50, nope: 1 } },
  { path: "/keepers", body: [{ id: 51 }, { id: 52, name: "x" }] },
  { path: "/animals", body: { keeper_id: 99 } },
  { path: "/animals", body: { keeper_id: 1, rank: -1 } },
  { path: "/read_only", body: { id: 2 } },
  { path: "/keepers?id=eq.1", method: "DELETE" },
  {
    path: "/keepers",
    headers: { Authorization: "Bearer nonsense" },
    wording: "calls every bad token a bad key",
  },
  {
    path: "/keepers",
    headers: { Authorization: "Bearer a.b.c" },
    wording: "calls every bad token a bad key",
  },
]);
