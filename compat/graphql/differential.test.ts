// Asks pg_graphql, on the PostgreSQL that Supabase ships, and this server the same things about the same database, and
// compares the answers whole: `pnpm run compat:graphql`. Needs Docker. With RECORD set, the
// answers become what the Rust tests expect.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import pg from "pg";
import { type Stack, start } from "../lib/stack.ts";

const registry = process.env.SUPABASE_INTERNAL_IMAGE_REGISTRY ?? "public.ecr.aws";
const IMAGE = `${registry}/supabase/postgres:17.11.0.006`;
const JWT_SECRET = "super-secret-jwt-token-with-at-least-32-characters-long";
const docker = (...args: string[]) => execFileSync("docker", args).toString().trim();

let container: string;
let server: string;
before(async () => {
  container = docker(
    "run",
    "-d",
    "-e",
    "POSTGRES_PASSWORD=postgres",
    "-p",
    "127.0.0.1::5432",
    IMAGE,
  );
  const address = docker("port", container, "5432").split("\n")[0];
  server = `postgres://supabase_admin:postgres@${address}`;
  // Its first server, which prepares the database, takes no connections from outside.
  for (let attempt = 0; attempt < 120; attempt++) {
    const answered = await sql(`${server}/postgres`, "select 1").catch(() => undefined);
    if (answered) return;
    await new Promise((done) => setTimeout(done, 500));
  }
  throw new Error("The reference never answered");
});
after(() => void (container && docker("rm", "-f", container)));

async function sql(url: string, text: string, values?: unknown[]) {
  const client = new pg.Client(url);
  await client.connect();
  return client.query(text, values).finally(() => client.end());
}

type Ask = {
  query: string;
  variables?: unknown;
  operationName?: string;
  role?: string;
  /** Why the words of a refusal differ. */
  wording?: string;
};
type Answer = { data?: any; errors?: { message: string }[] };

const claims = (role: string) => ({ role, sub: "ada", exp: 4102444800 });
function token(role: string) {
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signed = `${part({ alg: "HS256", typ: "JWT" })}.${part(claims(role))}`;
  return `${signed}.${createHmac("sha256", JWT_SECRET).update(signed).digest("base64url")}`;
}

/** Lists that come in the order the database happens to keep them. */
const UNORDERED = ["fields", "types", "inputFields", "possibleTypes"];
const settle = (value: any, name = ""): any => {
  if (Array.isArray(value)) {
    const items = value.map((item) => settle(item));
    const text = (item: unknown) => JSON.stringify(item);
    return UNORDERED.includes(name) ? items.sort((a, b) => (text(a) < text(b) ? -1 : 1)) : items;
  }
  if (!value || typeof value !== "object") return value;
  const entries = Object.keys(value).sort();
  return Object.fromEntries(entries.map((key) => [key, settle(value[key], key)]));
};

/** The same schema in both, and what is asked of it in order. */
function on(name: string, migrations: string, asks: () => void) {
  describe(name, () => {
    before(async () => {
      [schema, recorded[name]] = [name, []];
      await sql(`${server}/postgres`, `create database ${name}`);
      theirs = `${server}/${name}`;
      await sql(
        theirs,
        `create extension pg_graphql; create schema if not exists extensions;
         grant usage on schema graphql, extensions to anon, authenticated, service_role`,
      );
      for (const file of await readdir(migrations))
        await sql(theirs, await readFile(join(migrations, file), "utf8"));
      ours = await start("native", { migrations });
    });
    after(() => ours?.stop());
    asks();
  });
}
let schema: string;
let theirs: string;
let ours: Stack;
const recorded: Record<string, (Ask & { answer: Answer })[]> = {};
after(async () => {
  const file = join(import.meta.dirname, "../../crates/ferrumbase/tests/it/graphql.json");
  if (process.env.RECORD) await writeFile(file, `${JSON.stringify(recorded, null, 1)}\n`);
});

async function askReference({ query, variables, operationName, role }: Ask): Promise<Answer> {
  const client = new pg.Client(theirs);
  await client.connect();
  try {
    await client.query("begin; set local search_path to public, extensions");
    const set = "select set_config('request.jwt.claims', $1, true), set_config('role', $2, true)";
    await client.query(set, [JSON.stringify(claims(role!)), role]);
    const ask = "select graphql.resolve($1, $2::jsonb, $3) as answer";
    const { rows } = await client.query(ask, [
      query,
      JSON.stringify(variables ?? {}),
      operationName,
    ]);
    await client.query("commit");
    return rows[0].answer;
  } finally {
    await client.end();
  }
}

async function askOurs({ query, variables, operationName, role }: Ask): Promise<Answer> {
  const response = await fetch(`${ours.url}/graphql/v1`, {
    method: "POST",
    headers: {
      apikey: ours.publishableKey,
      Authorization: `Bearer ${token(role!)}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ query, variables, operationName }),
  });
  assert.equal(response.status, 200);
  return response.json();
}

const ADA = "00000000-0000-4000-8000-000000000001";
const id = (...parts: unknown[]) => Buffer.from(JSON.stringify(parts)).toString("base64");

async function compare(each: string | Ask): Promise<Answer> {
  const ask: Ask = { role: "service_role", ...(typeof each === "string" ? { query: each } : each) };
  const [reference, mine] = [settle(await askReference(ask)), settle(await askOurs(ask))];
  if (ask.wording) {
    assert.notDeepEqual(mine, reference, "The wording agrees now; drop the exception");
    assert.ok(reference.errors && mine.errors);
    delete reference.errors;
    delete mine.errors;
  }
  assert.deepEqual(mine, reference);
  // Whole introspections are only compared here.
  if (JSON.stringify(mine).length < 40_000) recorded[schema].push({ ...ask, answer: mine });
  return mine;
}
function agree(name: string, asks: (string | Ask)[]) {
  test(name, async (t) => {
    for (const each of asks) {
      const query = typeof each === "string" ? each : each.query;
      const name = query.trim().replace(/\s+/g, " ").slice(0, 100);
      await t.test(name || "nothing", async () => void (await compare(each)));
    }
  });
}

const TYPE = `kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }`;
const DIRECTIVES = `directives { name description locations isRepeatable args { name description defaultValue type { ${TYPE} } } }`;
const INTROSPECTION = `query Everything {
  __schema {
    description
    queryType { name } mutationType { name } subscriptionType { name }
    types {
      kind name description
      fields(includeDeprecated: true) {
        name description isDeprecated deprecationReason type { ${TYPE} }
        args { name description defaultValue isDeprecated deprecationReason type { ${TYPE} } }
      }
      inputFields { name description defaultValue type { ${TYPE} } }
      interfaces { name kind }
      enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
      possibleTypes { name }
    }
    ${DIRECTIVES}
  }
}`;
const DESCRIPTION = `query ($name: String!) { __type(name: $name) {
  kind name description
  fields { name description isDeprecated deprecationReason type { ${TYPE} } args { name description defaultValue isDeprecated deprecationReason type { ${TYPE} } } }
  inputFields { name description type { ${TYPE} } }
  interfaces { name } possibleTypes { name }
  enumValues { name description isDeprecated deprecationReason }
} }`;
const customers = (rest: string, fields = "id") =>
  `{ customerAccountCollection${rest} { edges { node { ${fields} } } } }`;
const filtered = (filter: string) =>
  customers(`(filter: {${filter}}, orderBy: [{id: AscNullsLast}])`);

on("shop", join(import.meta.dirname, "shop"), () => {
  agree("describes itself", [
    INTROSPECTION,
    { query: INTROSPECTION, role: "authenticated" },
    { query: INTROSPECTION, role: "anon" },
    `{ __type(name: "Purchase") { name kind interfaces { name } fields { name } } }`,
    ...[
      "Purchase",
      "ActiveCustomer",
      "ActiveCustomerConnection",
      "PurchaseEdge",
      "OrderLineAggregate",
      "CustomerAccountSumAggregateResult",
      "CustomerAccountMinAggregateResult",
      "PurchaseInsertInput",
      "PurchaseInsertResponse",
      "PurchaseUpdateInput",
      "PurchaseDeleteResponse",
      "PurchaseFilter",
      "PurchaseOrderBy",
      "CustomerAccountFilter",
      "State",
      "StateFilter",
      "StringFilter",
      "StringListFilter",
      "Node",
      "PageInfo",
      "__TypeKind",
      "__Field",
    ].map((name) => ({ query: DESCRIPTION, variables: { name } })),
    `{ __schema { queryType { fields { name args { name defaultValue } } } } }`,
    `{ __schema { description types { name kind } mutationType { name } subscriptionType { name } ${DIRECTIVES} } }`,
    `{ query: __type(name: "Query") { description } mutation: __type(name: "Mutation") { description } }`,
    `{ __schema { mutationType { fields { name args { name type { name } } } } } }`,
    `{ __schema { queryType { name } } __type(name: "State") { kind enumValues { name } } other: __type(name: "Query") { name } }`,
    `{ __type(name: "None") { name } }`,
    `query ($name: String!) { __type(name: $name) { name } }`,
    `{ __schema { queryType { fields { name args { name type { name } } } } } }`,
    `{ __schema { nothing } }`,
    `{ __type(name: "Query") { nothing } }`,
    `{ __type(name: "Query") { fields { nothing } } }`,
    `{ __type(name: "Query") { fields { args { nothing } } } }`,
    `{ __type(name: "State") { enumValues { nothing } } }`,
    `{ __schema { directives { nothing } } }`,
  ]);

  agree("reads every kind of column", [
    customers(
      "",
      `nodeId id email nickname balance visits score ratio active born wakes seen settled settings raw tags counts bigs
       sums docs sizes size home invitedById secret doubled fullName visitsTwice bigList __typename`,
    ),
    `{ purchaseCollection { edges { cursor node { id state placedAt note } } } }`,
    `{ serialNumberCollection { edges { node { nodeId code and Hidden } } } }`,
    `{ purchaseCollection(first: 1) { a: edges { n: node { x: id y: id } } b: edges { cursor __typename } __typename } }`,
    { query: `{ whoo: who who }`, role: "authenticated" },
  ]);

  agree("follows references both ways", [
    customers(
      "(orderBy: [{email: AscNullsLast}])",
      `invitedBy { email } customerAccountCollection(orderBy: [{email: DescNullsLast}]) { edges { node { email } } totalCount }
       purchases(first: 2) { edges { node { id receipt { id body } orderLineCollection { edges { node { line product } } pageInfo { hasNextPage } } } } }`,
    ),
    `{ purchaseCollection { edges { node { buyer { email lastOrder { id buyer { email } } } } } } }`,
    `{ receiptCollection { edges { node { order { id state } } } } }`,
    customers(
      "",
      "paidOrders(first: 1, orderBy: [{id: DescNullsLast}]) { edges { node { id } } pageInfo { hasNextPage hasPreviousPage startCursor endCursor } }",
    ),
    `{ giftCollection { edges { node { id giver giver: giver } } } }`,
    `{ customerAccountCollection { edges { node { giftCollection { edges { node { id } } } } } } }`,
    `{ activeCustomerCollection { edges { node { id account { email } } } } }`,
    customers("", "activeCustomers { id visits }"),
    customers("", "noted { email visits __typename }"),
  ]);

  const page =
    "edges { node { id } } pageInfo { startCursor endCursor hasNextPage hasPreviousPage __typename }";
  agree("pages", [
    `{ purchaseCollection { ${page} } }`,
    `{ purchaseCollection(first: 2) { ${page} } }`,
    `{ purchaseCollection(last: 2) { ${page} } }`,
    `{ purchaseCollection(first: 0) { ${page} } }`,
    `{ purchaseCollection(first: 100) { ${page} } }`,
    `{ purchaseCollection(first: 2, offset: 3) { ${page} } }`,
    `{ purchaseCollection(offset: 100) { ${page} } }`,
    `{ purchaseCollection(first: 2, after: "${btoa("[2]")}") { ${page} } }`,
    `{ purchaseCollection(last: 2, before: "${btoa("[5]")}") { ${page} } }`,
    `{ purchaseCollection(before: "${btoa("[1]")}") { ${page} } }`,
    `{ purchaseCollection(after: null, filter: {id: {gt: 100}}) { ${page} } }`,
    `{ purchaseCollection(orderBy: [{note: AscNullsFirst}], after: "${btoa("[null, 2]")}") { ${page} } }`,
    `{ purchaseCollection(orderBy: [{note: DescNullsLast}, {id: DescNullsFirst}], after: "${btoa('["first", 1, 1]')}") { ${page} } }`,
    `{ purchaseCollection(orderBy: [{note: AscNullsLast}], before: "${btoa("[null, 4]")}") { ${page} } }`,
    `{ purchaseCollection(orderBy: [{state: DescNullsLast}, {id: DescNullsLast}]) { ${page} } }`,
    `{ orderLineCollection { edges { node { orderId line } } pageInfo { hasNextPage } } }`,
    `{ purchaseCollection(first: -1) { ${page} } }`,
    `{ purchaseCollection(last: -1) { ${page} } }`,
    `{ purchaseCollection(offset: -1) { ${page} } }`,
    `{ purchaseCollection(first: 1, last: 1) { ${page} } }`,
    `{ purchaseCollection(before: "WzFd", after: "WzFd") { ${page} } }`,
    `{ purchaseCollection(first: 1, before: "WzFd") { ${page} } }`,
    `{ purchaseCollection(last: 1, after: "WzFd") { ${page} } }`,
    `{ purchaseCollection(last: 1, offset: 1) { ${page} } }`,
    ...["%%%", btoa("\xff"), btoa("nope"), btoa("{}"), btoa("[1, 2, 3]"), btoa("[]")].map(
      (cursor) => `{ purchaseCollection(after: "${cursor}") { ${page} } }`,
    ),
  ]);

  agree("filters", [
    ...[
      `id: {eq: "${ADA}"}`,
      `id: {in: ["${ADA}"]}`,
      `id: {in: "${ADA}"}`,
      `id: {in: []}`,
      `id: {neq: "${ADA}"}`,
      `email: {eq: "bo@x.test"}`,
      `email: {like: "%x.test"}`,
      `email: {ilike: "ADA%"}`,
      `email: {startsWith: "a"}`,
      `email: {regex: "^[ab]"}`,
      `email: {iregex: "^[AB]"}`,
      `email: {gt: "b", lt: "c"}`,
      `nickname: {is: NULL}`,
      `nickname: {is: NOT_NULL}`,
      `nickname: {eq: "ada"}`,
      `nickname: {eq: null}`,
      `nickname: null`,
      `balance: {gte: "0"}`,
      `visits: {lte: 2}`,
      `visits: {eq: "9007199254740993"}`,
      `score: {gt: 1}`,
      `ratio: {gt: 0.05}`,
      `active: {eq: false}`,
      `born: {lt: "2000-01-01"}`,
      `wakes: {gt: "08:00"}`,
      `seen: {gt: "2026-01-02"}`,
      `size: {eq: S}`,
      `size: {in: [S, M]}`,
      `size: {neq: S}`,
      `tags: {contains: ["b"]}`,
      `tags: {containedBy: ["a", "b"]}`,
      `tags: {overlaps: "a"}`,
      `tags: {eq: ["a", "b"]}`,
      `counts: {is: NULL}`,
      `counts: {contains: 1}`,
      `home: {eq: "10.0.0.1"}`,
      `nodeId: {eq: "${id("public", "customer_account", ADA)}"}`,
      `nodeId: {eq: "${id("public", "order", 1)}"}`,
      `nodeId: {eq: "${id("public", "customer_account", ADA, 1)}"}`,
      `and: [{email: {like: "%x%"}}, {visits: {lt: 5}}]`,
      `or: [{email: {eq: "ada@x.test"}, active: {eq: false}}, {visits: {eq: 2}}]`,
      `or: {visits: {eq: 2}}`,
      `not: {email: {like: "%x%"}}`,
      `not: {not: {active: {eq: true}}, or: []}`,
      `and: [], not: {}`,
      `email: {eq: 1}`,
      `active: {eq: "yes"}`,
      `visits: {eq: true}`,
      `score: {eq: "1"}`,
      `balance: {eq: 1}`,
      `size: {eq: L}`,
      `size: {eq: 1}`,
      `nickname: {is: MAYBE}`,
      `nickname: {is: null}`,
      `nodeId: {eq: null}`,
      `home: {eq: {a: 1}}`,
      `home: {eq: [[1]]}`,
      `id: {eq: "nope"}`,
      `email: {matches: "x"}`,
      `settings: {eq: "{}"}`,
      `sizes: {eq: [S]}`,
      `none: {eq: 1}`,
      `email: "x"`,
    ].map(filtered),
    `{ purchaseCollection(filter: {state: {eq: IN_TRANSIT}}) { edges { node { id state } } } }`,
    `{ purchaseCollection(filter: {state: {in: [NEW, paid]}}) { edges { node { id state } } } }`,
    `{ purchaseCollection(filter: {note: {eq: "it's \\"quoted\\" \\\\ and % _"}}) { edges { node { id } } } }`,
    `{ serialNumberCollection(filter: {and: {eq: "x"}, code: {eq: "abc"}}) { edges { node { code } } } }`,
    customers(`(orderBy: [{email: Sideways}])`),
    customers(`(orderBy: [{none: AscNullsLast}])`),
    customers(`(orderBy: {email: DescNullsLast})`),
    customers(`(orderBy: [{email: null}])`),
    customers(`(orderBy: [{email: null}, null])`),
    customers(`(top: 3)`),
  ]);

  agree("counts and adds up", [
    `{ customerAccountCollection(filter: {active: {eq: true}}, first: 1) { totalCount } }`,
    `{ customerAccountCollection { aggregate {
        __typename count sum { balance visits score ratio } avg { visits balance score } min { email visits born seen active wakes balance } max { nickname: email x: visits cash }
      } } }`,
    `{ purchaseCollection { edges { node { id orderLineCollection { aggregate { count sum { price amount } } } } } } }`,
    `{ customerAccountCollection(filter: {active: {is: NULL}}) { totalCount aggregate { count max { visits } } } }`,
    `{ purchaseCollection { totalCount } }`,
    `{ purchaseCollection { aggregate { count } } }`,
    `{ customerAccountCollection { aggregate { nothing } } }`,
    `{ customerAccountCollection { aggregate { sum { email } } } }`,
    `{ customerAccountCollection { nothing } }`,
    `{ customerAccountCollection { edges { nothing } } }`,
    `{ customerAccountCollection { edges { node(id: 1) { id } } } }`,
    `{ customerAccountCollection { edges { node { purchases(id: 1) { __typename } } } } }`,
    `{ customerAccountCollection { edges { node { invitedBy(id: 1) { id } } } } }`,
    `{ customerAccountCollection { edges { node { lastOrder(id: 1) { id } } } } }`,
    `{ customerAccountCollection { pageInfo { nothing } } }`,
  ]);

  agree("finds one record", [
    `{ purchaseByPk(id: 1) { id nodeId buyer { email } orderLineCollection(first: 1) { edges { node { product } } } } }`,
    `{ purchaseByPk(id: 99) { id } }`,
    `{ orderLineByPk(orderId: 1, line: 2) { product __typename } }`,
    `{ orderLineByPk(orderId: 1) { product } }`,
    `{ orderLineByPk { product } }`,
    {
      query: `query ($id: UUID!) { customerAccountByPk(id: $id) { email } }`,
      variables: { id: ADA },
    },
    `query ($id: UUID!) { customerAccountByPk(id: $id) { email } }`,
    `{ node(nodeId: "${id("public", "order_line", 1, 1)}") { __typename nodeId ... on OrderLine { product } ... on Purchase { id } } }`,
    `{ node(nodeId: "${id("public", "nothing", 1)}") { __typename } }`,
    `{ node(nodeId: "${id("public", "order", 1, 2)}") { __typename } }`,
    ...[
      "%",
      btoa("\xff"),
      btoa("nope"),
      btoa("{}"),
      btoa("[1]"),
      id(1, "order", 1),
      id("public", 1, 1),
    ].map((nodeId) => `{ node(nodeId: "${nodeId}") { nodeId } }`),
    `{ node { nodeId } }`,
    `{ node(nodeId: "${id("public", "seat", 1, 2)}") { nodeId ... on Seat { row number } } }`,
    `{ seatByPk(row: 1, number: 2) { nodeId b1 b2 label beside { row number } } }`,
    `{ seatCollection(first: 2) { pageInfo { endCursor } edges { cursor node { label beside { b1 } } } } }`,
    `{ seatCollection(after: "${id(1, 2)}") { edges { node { row number b1 b2 } } } }`,
    `{ bestSeat { nodeId b1 b2 label beside { row } } }`,
    `mutation { updateSeatCollection(set: {b2: "taken"}, filter: {nodeId: {eq: "${id("public", "seat", 2, 1)}"}}) { records { row number label } } }`,
    `mutation { deleteFromSeatCollection(filter: {nodeId: {eq: "${id("public", "seat", 1, 2)}"}}) { records { row number b1 } } }`,
    `{ purchaseByPk(id: 1) { id nothing: id } }`,
    {
      query: `{ purchaseByPk(id: 1) { nothing } }`,
      wording: "one refusal for every unknown field",
    },
  ]);

  agree("calls functions", [
    `{ addUp(a: 1) }`,
    `{ addUp(a: 1, b: 5) }`,
    `{ addUp }`,
    `{ addUp(a: 1, c: 2) }`,
    `{ words(someWords: ["a", "b"], flag: false, big: 5) }`,
    `{ words(someWords: "a", note: null) }`,
    `{ scale(b: 4) }`,
    {
      query: `query ($a: Float, $flag: Boolean) { scale(a: $a) words(someWords: [], flag: $flag) }`,
      variables: { a: 0.5, flag: false },
    },
    `{ document }`,
    { query: `{ document }`, role: "authenticated" },
    `{ findCustomer(wanted: "ada@x.test") { email purchases { edges { node { id } } } } }`,
    `{ findCustomer(wanted: "nobody") { email } }`,
    `{ customersLike(pattern: "%x.test", first: 1, orderBy: [{email: DescNullsLast}]) { totalCount edges { node { email fullName } } pageInfo { hasNextPage } } }`,
    `{ fails(why: "for a reason") }`,
    `{ addUp(a: 1) fails(why: "all of it") }`,
    `{ ofState(wanted: NEW) }`,
    `{ touch(who: "${ADA}") { id } }`,
  ]);

  agree("changes rows", [
    `mutation { insertIntoCustomerAccountCollection(objects: [
        {id: "00000000-0000-4000-8000-000000000004", email: "di@x.test", settings: "{\\"a\\": 1}", tags: ["x", null], size: M, visits: "7", balance: "1.5", counts: 3},
        {id: "00000000-0000-4000-8000-000000000005", email: "ed@x.test", active: false}
      ]) { affectedCount __typename records { nodeId email settings tags size visits visitsTwice balance counts active purchases { edges { node { id } } } } } }`,
    `mutation { insertIntoPurchaseCollection(objects: {customerId: "${ADA}", state: IN_TRANSIT}) { records { id state buyer { email } } } }`,
    {
      query: `mutation ($rows: [PurchaseInsertInput!]!) { insertIntoPurchaseCollection(objects: $rows) { affectedCount records { id note } } }`,
      variables: { rows: [{ customerId: ADA, note: "from a variable" }, { customerId: ADA }] },
    },
    {
      query: `mutation ($note: String) { insertIntoPurchaseCollection(objects: [{customerId: "${ADA}", note: $note}]) { records { note } } }`,
    },
    `mutation { updatePurchaseCollection(set: {note: "changed", state: paid}, filter: {id: {eq: 3}}) { affectedCount records { id note state } } }`,
    `mutation { updatePurchaseCollection(set: {note: null}, filter: {id: {eq: 3}}) { records { note } } }`,
    `mutation { updatePurchaseCollection(set: {note: "too many"}) { affectedCount } }`,
    `mutation { updatePurchaseCollection(set: {note: "just enough"}, filter: {id: {lte: 2}}, atMost: 2) { affectedCount } }`,
    `mutation { updatePurchaseCollection(set: {note: "none"}, filter: {id: {eq: 1000}}) { affectedCount records { id } } }`,
    `mutation { updatePurchaseCollection(set: {}) { affectedCount } }`,
    `mutation { updatePurchaseCollection(filter: {id: {eq: 1}}) { affectedCount } }`,
    `mutation { deleteFromOrderLineCollection(filter: {orderId: {eq: 1}}) { affectedCount } }`,
    `mutation { deleteFromOrderLineCollection(filter: {orderId: {eq: 1}, line: {eq: 3}}) { affectedCount records { product order { id } } } }`,
    `mutation { deleteFromOrderLineCollection(filter: {orderId: {eq: 1000}}, atMost: 0) { affectedCount records { product } } }`,
    `mutation { touch(who: "${ADA}", by: 3) { email visits } }`,
    `mutation { a: touch(who: "${ADA}") { visits } b: touch(who: "${ADA}") { visits } __typename }`,
    `mutation { touch(who: "${ADA}") { visits } insertIntoOrderLineCollection(objects: {orderId: 1, line: 9, product: "x", amount: 0}) { affectedCount } }`,
    `{ customerAccountByPk(id: "${ADA}") { visits } }`,
    `mutation { insertIntoOrderLineCollection(objects: []) { affectedCount } }`,
    `mutation { insertIntoOrderLineCollection(objects: [{}]) { affectedCount } }`,
    `mutation { insertIntoCustomerAccountCollection(objects: [{id: "${ADA}", email: "far too long an address"}]) { affectedCount } }`,
    `mutation { insertIntoCustomerAccountCollection(objects: [{id: "${ADA}", email: "again"}]) { affectedCount } }`,
    `mutation { insertIntoPurchaseCollection(objects: [{none: 1}]) { affectedCount } }`,
    `mutation { insertIntoPurchaseCollection(objects: [{customerId: "${ADA}"}]) { nothing } }`,
    `mutation { updatePurchaseCollection(set: {note: "x"}) { nothing } }`,
    `mutation { deleteFromPurchaseCollection { nothing } }`,
    `mutation { nothing }`,
    `mutation { a: voidLike @nothing }`,
    `mutation { voidLike }`,
  ]);

  const as = (role: string, query: string): Ask => ({ role, query });
  agree("shows a role what it may reach", [
    as("authenticated", customers("", "id email visits")),
    as("authenticated", customers("", "secret")),
    as("authenticated", customers("", "fullName")),
    as("authenticated", `{ unreachableCollection { edges { node { id } } } }`),
    as("authenticated", `{ privateNoteCollection { edges { node { id body } } } }`),
    as("service_role", `{ privateNoteCollection { edges { node { id body } } } }`),
    as(
      "authenticated",
      `mutation { insertIntoPrivateNoteCollection(objects: {id: 3, owner: "bo"}) { affectedCount } }`,
    ),
    as(
      "authenticated",
      `mutation { insertIntoPrivateNoteCollection(objects: {id: 3, owner: "ada"}) { affectedCount } }`,
    ),
    as(
      "authenticated",
      `mutation { updatePrivateNoteCollection(set: {body: "x"}, atMost: 9) { affectedCount } }`,
    ),
    as(
      "authenticated",
      `mutation { insertIntoReceiptCollection(objects: {orderId: 3}) { affectedCount } }`,
    ),
    as("anon", `{ receiptCollection { edges { node { id order { id } } } } }`),
    as("anon", `{ receiptCollection { edges { node { id } } } }`),
    as("anon", `mutation { touch(who: "${ADA}") { visits } }`),
  ]);
});

on("reader", join(import.meta.dirname, "reader"), () => {
  agree("describes types it can say little about", [
    INTROSPECTION,
    { query: INTROSPECTION, role: "anon" },
    { query: `mutation { nothing }`, role: "anon" },
    { query: `{ __schema { types { name } mutationType { name } } }`, role: "anon" },
    ...["WordAggregate", "WordMaxAggregateResult", "Oddity"].map((name) => ({
      query: DESCRIPTION,
      variables: { name },
    })),
    `{ oddityCollection { edges { node { id word mood moods hidden } } } }`,
    `{ oddityCollection(filter: {word: {eq: "WORD"}, mood: {eq: "sad"}}) { edges { node { id } } } }`,
  ]);
});

on("zoo", join(import.meta.dirname, "../zoo"), () => {
  // One like it keeps pg_graphql from reading the schema.
  before(() => sql(theirs, "drop table public.bare"));

  agree("reads a schema that was not made for it", [
    `{ __schema { types { name } } }`,
    `{ __typename }`,
    `{ keepersCollection { edges { node { id name code } } } }`,
    `{ keepersByPk(id: 1) { name animalsCollection { edges { node { name } } } } }`,
    `{ animalsCollection { edges { node { id name weight height speed legs tame mood moods tags scores grid born woke feeds nap data raw photo home stay nick rank token search flags label docs quoted slashed blank big doubled full_name deputy_of { name } keepers { name } } } } }`,
    `{ visitsCollection(filter: {animal_id: {eq: 1}, day: {gt: "2026-01-01"}}) { edges { node { visitors animals { name } notesCollection { edges { node { line body } } } } } } }`,
    `{ visitsByPk(animal_id: 1, day: "2026-01-01") { visitors } }`,
    `{ underscoredCollection { edges { node { _id _data plain } } } }`,
    `{ tame_animalsCollection { edges { node { id } } } }`,
    `{ of_mood(wanted: happy) { edges { node { id } } } }`,
    `{ now_ish sum_of(numbers: [1, 2]) }`,
    `{ now_ish: now_ish overloaded(a: 1) }`,
    { query: `{ hiddenCollection { edges { node { id } } } }` },
    `mutation { feed(animal: 1, food: "oats", amounts: [1, 2], extra: "{}") }`,
    `mutation { updateanimalsCollection(set: {stay: "[2026-01-01,2026-01-05)", flags: "1010", nap: "1 hour"}, filter: {id: {eq: 1}}) { records { stay flags nap } } }`,
  ]);

  const names = (selection: string) => `{ keepersCollection(first: 1) { ${selection} } }`;
  agree("understands a request", [
    { query: `query A { __typename } query B { b: __typename }`, operationName: "B" },
    { query: `query A { __typename } query B { b: __typename }` },
    { query: `query A { __typename } query B { b: __typename }`, operationName: "C" },
    { query: `query A { __typename }`, operationName: "B" },
    `query A { __typename } query A { __typename }`,
    `{ __typename } query A { __typename }`,
    `subscription { __typename }`,
    `fragment A on Query { __typename }`,
    ``,
    `{`,
    `{ nothing }`,
    `{ nothing __typename }`,
    { query: `{ __typename }`, variables: [1] },
    `query { ...A } fragment A on Query { ...B } fragment B on Query { a: __typename }`,
    `query { ...A } fragment A on Query { ...A }`,
    `query { ...A } fragment A on Mutation { __typename }`,
    `query { ...None }`,
    names(
      `edges { ...E } ... on keepersConnection { __typename } ... on Query { nothing } ... { pageInfo { hasNextPage } }`,
    ) + ` fragment E on keepersEdge { node { id } node { name } }`,
    names(`edges { node { id } } edges { node { name } } edges: pageInfo { hasNextPage }`),
    names(`edges { node { x: id } node { x: name } }`),
    `{ a: keepersCollection(first: 1) { __typename } a: keepersCollection(first: 2) { __typename } }`,
    `{ a: keepersCollection(first: 1, offset: 1) { edges { node { id } } } a: keepersCollection(offset: 1, first: 1) { __typename } }`,
    ...["true", "false", "$yes", "$no", "$none", `"x"`].flatMap((value) =>
      ["skip", "include"].map((name) => ({
        query: `query ($yes: Boolean, $no: Boolean) { __typename x: __typename @${name}(if: ${value}) }`,
        variables: { yes: true, no: false },
      })),
    ),
    `{ __typename @skip }`,
    `{ __typename @include }`,
    `{ __typename @skip(when: true) }`,
    `{ __typename @include(when: true) }`,
    `{ __typename @nothing }`,
    {
      query: `query ($first: Int = 1, $filter: keepersFilter) { keepersCollection(first: $first, filter: $filter) { edges { node { id } } } }`,
      variables: { filter: { id: { in: [2, 3] }, name: null } },
    },
    `query ($first: Int = 1) { keepersCollection(first: $first, filter: {id: {eq: $none}}) { edges { node { id } } } }`,
    `{ keepersCollection(first: 99999999999999999999) { __typename } }`,
    `{ keepersCollection(first: 1.5) { __typename } }`,
    "{ keepersCollection { edges { node { animalsCollection { edges { node { keepers ".repeat(6) +
      "{ id } " +
      "} } } } } } } ".repeat(6),
  ]);

  test("goes on from a cursor it gave", async () => {
    const page = (after: string | null) =>
      compare({
        query: `query ($after: Cursor) { animalsCollection(first: 1, after: $after, orderBy: [{born: DescNullsFirst}]) { edges { node { id } } pageInfo { endCursor hasNextPage } } }`,
        variables: { after },
      });
    const seen: number[] = [];
    for (let after: string | null = null, more = true; more;) {
      const answer: Answer = await page(after);
      const { edges, pageInfo } = answer.data.animalsCollection;
      seen.push(edges[0].node.id);
      [after, more] = [pageInfo.endCursor, pageInfo.hasNextPage];
    }
    assert.deepEqual(seen, ["3", "2", "1"]);
  });
});
