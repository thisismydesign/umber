import assert from "node:assert/strict";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import pg from "pg";
import { PUBLISHABLE_KEY, SECRET_KEY, http, newUser } from "../lib/client.ts";

const ask = (query: string, init: { variables?: object; token?: string; key?: string } = {}) => {
  const { variables, ...rest } = init;
  return http("/graphql/v1", { ...rest, json: { query, variables } });
};

test("reads and writes as the caller", async () => {
  const [ada, bo] = [await newUser(), await newUser()];
  const add = `mutation ($title: String!, $mood: mood) {
    insertIntolistsCollection(objects: [{ title: $title, tags: ["a"], mood: $mood }]) {
      affectedCount
      records { id title owner tags mood }
    }
  }`;
  const token = ada.session.access_token;
  const added = await ask(add, { token, variables: { title: "Ada's", mood: "happy" } });
  const { affectedCount, records } = added.body.data.insertIntolistsCollection;
  const [{ id, ...rest }] = records;
  assert.deepEqual(
    [added.status, affectedCount, rest],
    [200, 1, { title: "Ada's", owner: ada.id, tags: ["a"], mood: "happy" }],
  );
  assert.match(added.headers.get("content-type") ?? "", /^application\/json/);

  const made = await ada.db.from("items").insert({ list_id: id, data: { n: 1 }, amount: "4.50" });
  assert.equal(made.error, null);
  const lists = `{ listsCollection { edges { node { title itemsCollection { edges { node { data amount lists { title } } } } } } } }`;
  const seen = async (token?: string) => {
    const { edges } = (await ask(lists, { token })).body.data.listsCollection;
    return edges.map(({ node }: any) => [node.title, node.itemsCollection.edges]);
  };
  const item = { data: '{"n": 1}', amount: "4.50", lists: { title: "Ada's" } };
  assert.deepEqual(await seen(token), [["Ada's", [{ node: item }]]]);
  assert.deepEqual(await seen(bo.session.access_token), []);

  const rename = `mutation ($id: UUID!) { updatelistsCollection(set: { title: "Mine" }, filter: { id: { eq: $id } }) { affectedCount } }`;
  const renamed = async (token: string) =>
    (await ask(rename, { token, variables: { id } })).body.data.updatelistsCollection;
  assert.deepEqual(await renamed(bo.session.access_token), { affectedCount: 0 });
  assert.deepEqual(await renamed(token), { affectedCount: 1 });
});

test("offers a role what it may use", async () => {
  const anonymous = await ask(`{ listsCollection { edges { node { id } } } }`);
  const message = `Unknown field "listsCollection" on type Query`;
  assert.deepEqual(anonymous.body, { data: null, errors: [{ message }] });
  assert.deepEqual((await ask(`{ whoami }`)).body.data.whoami.includes(`"user": "anon"`), true);
  const secret = await ask(
    `{ ledgerCollection(filter: { caller: { eq: "nobody" } }) { edges { node { id } } } }`,
    { key: SECRET_KEY },
  );
  assert.deepEqual(secret.body, { data: { ledgerCollection: { edges: [] } } });
  // Until a comment on the schema allows it.
  const schema = await ask(`{ __schema { queryType { name } } }`, { key: SECRET_KEY });
  assert.match(schema.body.errors[0].message, /Unknown field "__schema"/);
});

test("undoes a mutation that fails half way", async () => {
  const { db, session } = await newUser();
  const query = `mutation {
    insertIntolistsCollection(objects: [{ title: "First" }]) { affectedCount }
    refuse(reason: "no more")
  }`;
  const refused = await ask(query, { token: session.access_token });
  assert.deepEqual(
    [refused.status, refused.body],
    [200, { data: null, errors: [{ message: "no more" }] }],
  );
  assert.deepEqual((await db.from("lists").select()).data, []);
});

test("is a function of the database too", async () => {
  const { db, session } = await newUser();
  const over = (db as any).schema("graphql_public").rpc("graphql", { query: `{ __typename }` });
  assert.deepEqual((await over).data, { data: { __typename: "Query" } });
  const named = await http("/rest/v1/rpc/graphql", {
    token: session.access_token,
    headers: { "Content-Profile": "graphql_public" },
    json: { query: `query A { a: __typename } query B { b: __typename }`, operationName: "B" },
  });
  assert.deepEqual(named.body, { data: { b: "Query" } });
  const read = async (query: string, more = {}) =>
    await (db as any).schema("graphql_public").rpc("graphql", { query, ...more }, { get: true });
  const reads = `query A($a: Int) { a: __typename } query B($a: Int) { b: __typename }`;
  const answer = await read(reads, { operationName: "B", variables: '{"a":1}' });
  assert.deepEqual(answer.data, { data: { b: "Query" } });
  const change = `mutation { insertIntolistsCollection(objects: [{ title: "x" }]) { affectedCount } }`;
  assert.match((await read(change)).data.errors[0].message, /in a read-only transaction$/);
  assert.ok((await read(reads, { more: 1 })).error);
  const broken = await read(reads, { variables: { a: 1 } });
  assert.deepEqual([broken.status, broken.error.code], [400, "22P02"]);
  const at = (db as any).schema("graphql_public");
  const head = await at.rpc("graphql", { query: change }, { head: true });
  assert.deepEqual([head.status, head.error], [200, null]);
  assert.deepEqual((await db.from("lists").select()).data, []);
});

test("refuses what it cannot read", async () => {
  const headers = { "Content-Type": "application/json" };
  const broken = await http("/graphql/v1", { method: "POST", body: "{", headers });
  assert.deepEqual([broken.status, broken.body.code], [400, "PGRST102"]);
  const stranger = await ask(`{ __typename }`, { token: "a.b.c", key: PUBLISHABLE_KEY });
  assert.equal(stranger.status, 401);
  const unread = await ask(`{`);
  assert.deepEqual([unread.status, Object.keys(unread.body)], [200, ["errors"]]);
  assert.match(unread.body.errors[0].message, /^query parse error/);
});

const databaseUrl = process.env.COMPAT_DATABASE_URL;
test(
  "applies what a role has set, and a change of it once told",
  { skip: !databaseUrl && "needs the database" },
  async () => {
    const owner = new pg.Client(databaseUrl);
    await owner.connect();
    const has = async () => (await ask("{ workMem }")).body.data?.workMem;
    const until = async (value: string) => {
      for (let tries = 0; (await has()) !== value; tries++) {
        assert.ok(tries < 100, `it never became ${value}`);
        await sleep(100);
      }
    };
    try {
      await owner.query(`
        create function public."workMem"() returns text language sql stable as $$ select current_setting('work_mem') $$;
        grant execute on function public."workMem"() to anon;
        alter role anon set work_mem = '7MB'; notify pgrst, 'reload config'`);
      await until("7MB");
      await owner.query("alter role anon set work_mem = '9MB'; notify pgrst, 'reload config'");
      await until("9MB");
    } finally {
      await owner.query(
        `alter role anon reset work_mem; drop function if exists public."workMem"(); notify pgrst, 'reload config'`,
      );
      await owner.end();
    }
  },
);
