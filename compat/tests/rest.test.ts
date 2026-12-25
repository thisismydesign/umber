import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { before, describe, test } from "node:test";
import { promisify } from "node:util";
import { PUBLISHABLE_KEY, SECRET_KEY, URL_, admin, client, http, newUser } from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
let user: User;
let list: string;
let token: string;

const ENTRIES = [
  { external_id: "a", data: { category: "Travel", cost: 12.5 }, amount: 12.5, due: "2026-01-01" },
  { external_id: "b", data: { category: "Food", cost: 3 }, amount: 3, due: "2026-02-01" },
  { external_id: "c", data: { category: "Travel", cost: 100 }, amount: 100, due: null },
];

before(async () => {
  user = await newUser();
  token = user.session.access_token;
  const made = await user.db
    .from("lists")
    .insert({ title: "Trip", tags: ["travel", "a,b"], mood: "happy" })
    .select("id")
    .single();
  list = made.data!.id;
  const rows = ENTRIES.map((entry) => ({ ...entry, list_id: list }));
  assert.equal((await user.db.from("items").insert(rows)).error, null);
});

const ids = (data: { external_id: string }[] | null) => data?.map((row) => row.external_id);
const items = (columns = "external_id") => user.db.from("items").select(columns).order("id") as any;

describe("reading", () => {
  test("projects, renames and casts columns, and reads JSON paths", async () => {
    const { data } = await user.db
      .from("items")
      .select("key:external_id,data->>category,cost:data->cost,amount::text")
      .order("id")
      .limit(1)
      .single();
    assert.deepEqual(data, { key: "a", category: "Travel", cost: 12.5, amount: "12.5" });
  });

  test("filters", async () => {
    const cases: [string, any][] = [
      ["a", items().eq("external_id", "a")],
      ["bc", items().neq("external_id", "a")],
      ["c", items().gt("amount", 12.5)],
      ["ac", items().gte("amount", 12.5)],
      ["b", items().lt("amount", 12.5)],
      ["ab", items().lte("amount", 12.5)],
      ["ab", items().in("external_id", ["a", "b", 'x"y,z'])],
      ["c", items().is("due", null)],
      ["ab", items().not("due", "is", null)],
      ["ac", items().eq("data->>category", "Travel")],
      ["c", items().gt("data->cost", 12.5)],
      ["ac", items().like("data->>category", "T%")],
      ["b", items().ilike("data->>category", "%OO%")],
      ["bc", items().or("external_id.eq.b,and(amount.gt.50,due.is.null)")],
      ["ac", items().contains("data", { category: "Travel" })],
      ["a", items().match({ external_id: "a", amount: 12.5 })],
      ["a", items().gte("due", "2026-01-01").lt("due", "2026-02-01")],
    ];
    for (const [expected, query] of cases) {
      const { data, error } = await query;
      assert.equal(error, null);
      assert.deepEqual(ids(data)?.join(""), expected);
    }
    const tagged = async (tag: string) =>
      (await user.db.from("lists").select("id").contains("tags", [tag])).data?.length;
    assert.deepEqual([await tagged("travel"), await tagged("b")], [1, 0]);
  });

  test("orders by columns and JSON paths, nulls where asked", async () => {
    const by = async (order: string) =>
      ids((await http(`/rest/v1/items?select=external_id&order=${order}`, { token })).body)?.join(
        "",
      );
    assert.equal(await by("amount.desc"), "cab");
    assert.equal(await by("data->>category.asc,amount.desc"), "bca");
    assert.equal(await by("data->cost.desc"), "cab");
    assert.equal(await by("due.desc.nullslast"), "bac");
    assert.equal(await by("due.asc.nullsfirst"), "cab");
  });

  test("pages with limit and offset, and counts", async () => {
    const page = await items().range(1, 2);
    assert.deepEqual(ids(page.data), ["b", "c"]);
    const counted = await user.db
      .from("items")
      .select("external_id", { count: "exact" })
      .order("id")
      .range(0, 0);
    assert.deepEqual([counted.count, counted.data?.length, counted.status], [3, 1, 206]);
    const head = await user.db.from("items").select("id", { count: "exact", head: true });
    assert.deepEqual([head.count, head.data], [3, null]);
    const past = await http("/rest/v1/items?offset=10", {
      token,
      headers: { Prefer: "count=exact" },
    });
    assert.deepEqual([past.status, past.body.code], [416, "PGRST103"]);
    const ranged = await http("/rest/v1/items?select=external_id&order=id", {
      token,
      headers: { Range: "0-1", "Range-Unit": "items" },
    });
    assert.equal(ranged.headers.get("content-range"), "0-1/*");
    assert.equal(ranged.body.length, 2);
  });

  test("embeds children and parents along foreign keys", async () => {
    const children = await user.db
      .from("lists")
      .select("title,entries:items(external_id,amount)")
      .eq("items.external_id", "b")
      .maybeSingle();
    assert.deepEqual(children.data, {
      title: "Trip",
      entries: [{ external_id: "b", amount: 3 }],
    });
    const parent = await user.db
      .from("items")
      .select("external_id,lists!inner(title)")
      .eq("lists.title", "Trip")
      .order("id")
      .limit(1);
    assert.deepEqual(parent.data, [{ external_id: "a", lists: { title: "Trip" } }]);
    const none = await user.db.from("lists").select("ledger(id)");
    assert.equal(none.error?.code, "PGRST200");
  });

  test("tells one row from none and several", async () => {
    const one = await items().eq("external_id", "a").single();
    assert.deepEqual(one.data, { external_id: "a" });
    for (const query of [items(), items().eq("external_id", "zzz")]) {
      const { data, error, status } = await query.single();
      assert.deepEqual([data, error?.code, status], [null, "PGRST116", 406]);
    }
    const maybe = await items().eq("external_id", "zzz").maybeSingle();
    assert.deepEqual([maybe.data, maybe.error], [null, null]);
    assert.equal((await items().maybeSingle()).error?.code, "PGRST116");
  });

  test("answers in CSV", async () => {
    const { data } = await user.db.from("items").select("external_id,amount").order("id").csv();
    assert.equal(data, "external_id,amount\na,12.5\nb,3\nc,100");
  });

  test("takes URLs unencoded, as curl sends them", async () => {
    // One connection, to show that a later request is no different from the first.
    const url = `${URL_}/rest/v1/items?list_id=eq.${list}&data->>category=eq.Travel&select=external_id&order=id`;
    const headers = [`apikey: ${PUBLISHABLE_KEY}`, `Authorization: Bearer ${token}`];
    const options = ["-sSg", ...headers.flatMap((header) => ["-H", header])];
    const { stdout } = await promisify(execFile)("curl", [...options, url, url]);
    const rows = '[{"external_id":"a"}, \n {"external_id":"c"}]';
    assert.equal(stdout.replace(/\s/g, ""), rows.replace(/\s/g, "").repeat(2));
  });

  test("lets agents ask with plain URLs", async () => {
    const path = `/rest/v1/items?list_id=eq.${list}&data->>category=eq.Travel&select=external_id&order=id`;
    const answer = await http(path, { token });
    assert.deepEqual([answer.status, ids(answer.body)], [200, ["a", "c"]]);
  });
});

describe("writing", () => {
  test("returns what it wrote only when asked", async () => {
    const minimal = await http("/rest/v1/items", {
      token,
      json: { list_id: list, external_id: "w1" },
    });
    assert.deepEqual([minimal.status, minimal.text], [201, ""]);
    const full = await http("/rest/v1/items?select=external_id,amount", {
      token,
      json: { list_id: list, external_id: "w2", amount: 1 },
      headers: { Prefer: "return=representation" },
    });
    assert.deepEqual([full.status, full.body], [201, [{ external_id: "w2", amount: 1 }]]);
    const patched = await http("/rest/v1/items?external_id=eq.w2", {
      method: "PATCH",
      token,
      json: { amount: 2 },
    });
    assert.deepEqual([patched.status, patched.text], [204, ""]);
    const gone = await http("/rest/v1/items?external_id=in.(w1,w2)&select=amount&order=id", {
      method: "DELETE",
      token,
      headers: { Prefer: "return=representation" },
    });
    assert.deepEqual([gone.status, gone.body], [200, [{ amount: null }, { amount: 2 }]]);
  });

  test("takes what people may write but not read", async () => {
    const body = randomUUID();
    const anyone = client().from("suggestions");
    for (const rows of [{ body }, [{ body }, { body }]]) {
      const left = await anyone.insert(rows, { count: "exact" });
      assert.deepEqual([left.error, left.status, left.count], [null, 201, [rows].flat().length]);
    }
    const asked = await anyone.insert({ body }).select();
    assert.deepEqual([asked.status, asked.error?.code], [401, "42501"]);
    const keyed = await http("/rest/v1/suggestions", {
      json: { body },
      headers: { Prefer: "return=headers-only" },
    });
    assert.deepEqual([keyed.status, keyed.body.code], [401, "42501"]);
    const refused = await anyone.insert({ body: "" });
    assert.deepEqual([refused.status, refused.error?.code], [401, "42501"]);
    const kept = await admin.from("suggestions").select("id").eq("body", body);
    assert.equal(kept.data?.length, 3);
  });

  test("upserts on the columns named, and on the primary key by default", async () => {
    const write = (amount: number) =>
      user.db
        .from("items")
        .upsert({ list_id: list, external_id: "u", amount }, { onConflict: "owner,external_id" })
        .select("id,amount")
        .single();
    const [first, second] = [await write(1), await write(2)];
    assert.deepEqual([first.data?.id, second.data?.amount], [second.data?.id, 2]);
    const ignored = await user.db
      .from("items")
      .upsert(
        { list_id: list, external_id: "u", amount: 3 },
        { onConflict: "owner,external_id", ignoreDuplicates: true },
      )
      .select();
    assert.deepEqual(ignored.data, []);
    const entry = await admin.from("ledger").insert({ caller: "x" }).select().single();
    const renamed = await admin.from("ledger").upsert({ id: entry.data.id, caller: "y" }).select();
    // An identity column that is always generated takes no value, whoever asks.
    assert.equal(renamed.error?.code, "428C9");
    await user.db.from("items").delete().eq("external_id", "u");
  });

  test("passes on what the database refuses", async () => {
    const insert = (row: object) => user.db.from("items").insert(row);
    const cases: [any, string, number][] = [
      [insert({ list_id: list, data: [] }), "23514", 400],
      [insert({ list_id: list, external_id: "a" }), "23505", 409],
      [insert({ list_id: crypto.randomUUID() }), "23503", 409],
      [insert({ data: {} }), "23502", 400],
      [insert({ list_id: "x" }), "22P02", 400],
      [insert({ list_id: list, nope: 1 }), "PGRST204", 400],
      [user.db.from("lists").insert({ title: "x", share_token: "mine" }), "42501", 403],
      [user.db.from("lists").insert({ title: "x", mood: "bored" }), "22P02", 400],
      [user.db.from("ledger").select(), "42501", 403],
      [client().from("lists").select(), "42501", 401],
      [user.db.from("nothing").select(), "PGRST205", 404],
      [user.db.from("items").select("nope"), "42703", 400],
      [user.db.from("items").select().eq("amount", "x"), "22P02", 400],
    ];
    for (const [query, code, status] of cases) {
      const answer = await query;
      assert.deepEqual([answer.error?.code, answer.status], [code, status], answer.error?.message);
    }
  });

  test("reports malformed requests", async () => {
    const body = await http("/rest/v1/items", {
      method: "POST",
      token,
      body: "{nope",
      headers: { "Content-Type": "application/json" },
    });
    assert.deepEqual([body.status, body.body.code], [400, "PGRST102"]);
    const filter = await http("/rest/v1/items?amount=nope.1", { token });
    assert.deepEqual([filter.status, filter.body.code], [400, "PGRST100"]);
    const schema = await http("/rest/v1/items", { token, headers: { "Accept-Profile": "auth" } });
    assert.deepEqual([schema.status, schema.body.code], [406, "PGRST106"]);
  });

  test("changes and removes rows by a word from a list, a time or a list", async () => {
    const lists = user.db.from("lists");
    const title = randomUUID();
    const rows = [
      { title, mood: "happy", tags: ["a"] },
      { title, mood: "sad", tags: ["b"] },
      { title, mood: null, tags: [] },
    ];
    const made = await lists.insert(rows).select("id,created_at");
    const mine = () => user.db.from("lists");
    const at = made.data![0].created_at;
    const titles = async (change: PromiseLike<{ data: unknown; error: unknown }>) => {
      const { data, error } = await change;
      assert.equal(error, null);
      return (data as unknown[]).length;
    };
    const pinned = { pinned: true };
    assert.equal(
      await titles(mine().update(pinned).eq("title", title).eq("mood", "sad").select()),
      1,
    );
    assert.equal(
      await titles(mine().update(pinned).eq("title", title).in("mood", ["sad", "happy"]).select()),
      2,
    );
    assert.equal(
      await titles(mine().update(pinned).eq("title", title).eq("tags", "{a}").select()),
      1,
    );
    assert.equal(
      await titles(mine().update(pinned).eq("title", title).gte("created_at", at).select()),
      3,
    );
    assert.equal(await titles(mine().delete().eq("title", title).lt("created_at", at).select()), 0);
    assert.equal(
      await titles(mine().delete().eq("title", title).lte("created_at", at).select()),
      3,
    );
  });

  test("refuses to change every row at once", async () => {
    for (const [method, verb] of [
      ["DELETE", "DELETE"],
      ["PATCH", "UPDATE"],
    ]) {
      const answer = await http("/rest/v1/items", { method, token, json: { amount: 0 } });
      assert.deepEqual(
        [answer.status, answer.body.code, answer.body.message],
        [400, "21000", `${verb} requires a WHERE clause`],
      );
    }
    // A filter on what is embedded in the answer is none on what is deleted.
    const embedded = await http("/rest/v1/lists?select=id,items(id)&items.amount=eq.1", {
      method: "DELETE",
      token,
      headers: { Prefer: "return=representation" },
    });
    assert.deepEqual([embedded.status, embedded.body.code], [400, "21000"]);
  });
});

describe("functions", () => {
  test("calls them by POST and GET, with defaults", async () => {
    assert.equal((await client().rpc("add", { a: 1, b: 2 })).data, 3);
    assert.equal((await client().rpc("add", { a: 1 })).data, 2);
    assert.equal((await http("/rest/v1/rpc/add?a=2&b=3")).body, 5);
  });

  test("answers rows from a set, and one when asked", async () => {
    const shared = await http("/rest/v1/rpc/share_list", { token, json: { list_id: list } });
    assert.equal(shared.status, 200);
    const share = shared.body[0].share_token;
    assert.match(share, /^[0-9a-f]{32}$/);
    const found = await client().rpc("shared_list", { token: share });
    assert.deepEqual(found.data, [{ id: list, title: "Trip", tags: ["travel", "a,b"] }]);
    const one = await client().rpc("shared_list", { token: share }).maybeSingle();
    assert.equal((one.data as { id: string } | null)?.id, list);
    assert.deepEqual((await http("/rest/v1/rpc/shared_list?token=none")).body, []);
    const filtered = await client().rpc("shared_list", { token: share }).select("title");
    assert.deepEqual(filtered.data, [{ title: "Trip" }]);
  });

  test("answers nothing from a void one, which may write", async () => {
    const args = { list, entries: [{ n: 1 }, { n: 2 }] };
    const answer = await http("/rest/v1/rpc/put_items", { token, json: args });
    assert.deepEqual([answer.status, answer.text], [204, ""]);
    const written = await user.db.from("items").delete().not("data->n", "is", null).select("data");
    assert.equal(written.data?.length, 2);
  });

  test("passes on what they raise, and who may call them", async () => {
    const raised = await client().rpc("refuse", { reason: "No." });
    assert.deepEqual(
      [raised.status, raised.error?.code, raised.error?.message, raised.error?.hint],
      [400, "23514", "No.", "Try again"],
    );
    const anon = await client().rpc("share_list", { list_id: list });
    assert.deepEqual([anon.status, anon.error?.code], [401, "42501"]);
    const missing = await client().rpc("add", { a: 1, z: 2 });
    assert.deepEqual([missing.status, missing.error?.code], [404, "PGRST202"]);
  });
});

test("describes tables and functions as agents read them", async () => {
  const { body } = await http("/rest/v1/", { key: SECRET_KEY });
  assert.ok(body.paths["/lists"].get && body.paths["/lists"].post && body.paths["/lists"].patch);
  assert.ok(body.paths["/lists"].delete && body.paths["/rpc/share_list"].post);
  const { lists } = body.definitions;
  assert.equal(lists.description, "Lists people keep.");
  assert.equal(lists.type, "object");
  assert.ok(lists.required.includes("title"));
  assert.match(lists.properties.title.description, /^Shown on the tile/);
  assert.deepEqual(lists.properties.mood.enum, ["happy", "sad"]);
  assert.equal(lists.properties.id.format, "uuid");
  assert.match(lists.properties.id.description, /<pk\/>/);
  assert.match(
    body.definitions.items.properties.list_id.description,
    /<fk table='lists' column='id'\/>/,
  );
  const share = body.paths["/rpc/share_list"].post.parameters[0];
  assert.deepEqual(share.schema.required, ["list_id"]);
  assert.equal(share.schema.properties.list_id.format, "uuid");
});
