// Somebody looks after a project with /studio/, whose people have stored what would be markup, on a disposable database.

import assert from "node:assert/strict";
import { mkdir, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import pg from "pg";
import { type Browser, type Locator, type Page, chromium } from "playwright-core";
import { createClient } from "@supabase/supabase-js";
import sharp from "sharp";
import { startMail } from "./lib/mail.ts";
import { type Stack, start } from "./lib/stack.ts";

const root = resolve(import.meta.dirname, "..");
const shots = join(root, ".bin/studio");
let stack: Stack;
let mail: Awaited<ReturnType<typeof startMail>>;
let browser: Browser;
let page: Page;
const problems: string[] = [];
/** What the page has asked to be sure. */
const asked: string[] = [];

/** Must stay text, wherever it is kept. */
const MARKUP = `<img src=x onerror="document.title='run'">`;
const query = async (sql: string, values?: unknown[]) => {
  const client = new pg.Client(stack.databaseUrl);
  await client.connect();
  return client.query(sql, values).finally(() => client.end());
};

before(async () => {
  mail = await startMail();
  stack = await start("native", {
    migrations: join(root, "compat/zoo"),
    sql: true,
    env: {
      UMBER_STUDIO: "true",
      // Fewer than a page would have.
      UMBER_MAX_ROWS: "40",
      UMBER_SMTP_URL: `smtp://127.0.0.1:${mail.port}?tls=none`,
      UMBER_MAIL_FROM: "Zoo <zoo@example.test>",
    },
  });
  await query(`
    insert into public.keepers (id, name) select n, 'Keeper ' || n from generate_series(10, 129) n;
    create policy "p ${MARKUP.replaceAll('"', '""')}" on public.keepers using (id > 0);
    alter table public.keepers enable row level security;
    create table public."odd ${MARKUP.replaceAll('"', '""')}" (id bigint primary key, "a.b,c" text, note text);
    insert into public."odd ${MARKUP.replaceAll('"', '""')}" values (9007199254740993, 'one', '${MARKUP.replaceAll("'", "''")}');
    create table public.steps (tenant int, "on_conflict" int, "offset" int, "order" int, at json, same int default 1,
      primary key (tenant, "on_conflict", "offset"));
    insert into public.steps select 1, n, n, n % 10, '{}' from generate_series(1, 60) n;
    create table public.stamps ("Order Id" timestamptz primary key, "Its Name" text);
    insert into public.stamps values ('2026-01-02 03:04:05.678901+00', 'x'), ('2025-01-02', 'y');
    create table public.points ("x->y" int primary key, note text);
    insert into public.points values (1, 'north'), (2, 'south');
    create table public.papers (id int primary key, doc jsonb, ids int8[], word jsonb, note text);
    insert into public.papers values
      (1, '{"id": 9007199254740993, "note": "a", "price": 1.10}', '{1}', '"5"', '50% off'),
      (2, null, null, null, '50 euro'), (3, null, null, null, null);
    create table public.parents (id int primary key, name text);
    create table public.children () inherits (public.parents);
    insert into public.parents values (1, 'old');
    insert into public.children values (1, 'young');
    create table public.locked (id int primary key);
    grant all on all tables in schema public to service_role;
    revoke all on public.locked from service_role;
    notify pgrst, 'reload schema'`);
  const db = createClient(stack.url, stack.secretKey);
  const person = { email: "ada@example.test", password: "a long password", email_confirm: true };
  const made = await db.auth.admin.createUser({ ...person, user_metadata: { name: MARKUP } });
  assert.equal(made.error, null);
  await db.storage.createBucket("photos", { public: true });
  const image = await sharp({
    create: { width: 300, height: 200, channels: 3, background: "teal" },
  })
    .png()
    .toBuffer();
  const put = async (name: string, body: Buffer | string, contentType: string) =>
    assert.equal((await db.storage.from("photos").upload(name, body, { contentType })).error, null);
  await put("trips/rome.png", image, "image/png");
  await put("trips/page.html", `<script>top.document.title = "run"</script>${MARKUP}`, "text/html");
  await put(
    "trips/drawing.svg",
    `<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80"><script>top.document.title = "run"</script><circle r="40" cx="40" cy="40"/></svg>`,
    "image/svg+xml",
  );

  // Runners ship Chrome.
  browser = await chromium.launch({ channel: process.env.CI ? "chrome" : undefined });
  await mkdir(shots, { recursive: true });
  page = await visit();
});
after(async () => {
  await browser?.close();
  await stack?.stop();
  await mail?.stop();
});

async function visit(options: Parameters<Browser["newContext"]>[0] = {}) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, ...options });
  const page = await context.newPage();
  page.setDefaultTimeout(60_000);
  page.on("dialog", (dialog) => (asked.push(dialog.message()), dialog.accept()));
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (line) => line.type() === "error" && problems.push(line.text()));
  page.on("request", (request) => {
    if (!request.url().startsWith(stack.url)) problems.push(`asked ${request.url()}`);
  });
  await page.goto(`${stack.url}/studio`);
  return page;
}
async function enter(page: Page, key = stack.secretKey) {
  await page.getByLabel("Secret key").fill(key);
  await page.getByRole("button", { name: "Open" }).click();
}
const shot = async (name: string, from = page) => {
  // What is nothing is not written out.
  assert.doesNotMatch(await from.locator("body").innerText(), /undefined|\[object/, name);
  return from.screenshot({ path: join(shots, `${name}.png`) });
};
const section = (name: string) => page.locator("nav").getByRole("link", { name }).click();
const dialog = () => page.locator("dialog");
/** Takes away what the page said last, so that waiting for the like of it waits for the next. */
const hush = () => page.evaluate(() => void (document.getElementById("toast")!.textContent = ""));
const row = (text: string) => page.locator("tbody tr").filter({ hasText: text });

test("asks for a secret key, and takes no other", async () => {
  await shot("enter");
  await enter(page, stack.publishableKey);
  await page.getByText("You cannot consume this service").waitFor();
  await enter(page, "nonsense");
  await page.getByText("Invalid API key").waitFor();
  // The browser says so itself.
  assert.equal(problems.splice(0).filter((line) => !/status of 40[13]/.test(line)).length, 0);
  await enter(page);
  await page.getByText("Choose a table.").waitFor();
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 1]);
  await page.reload();
  await page.getByText("Choose a table.").waitFor();
});

test("pages, sorts and filters rows", async () => {
  await page.locator("aside").getByRole("link", { name: "keepers", exact: true }).click();
  await page.getByText("123 rows").waitFor();
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByText("page 2 of 4").waitFor();
  await page.getByRole("button", { name: "id", exact: true }).click();
  await page.getByRole("button", { name: "id ↑" }).click();
  await page.getByRole("button", { name: "id ↓" }).waitFor();
  assert.match(await page.locator("tbody tr").first().innerText(), /129\s+Keeper 129/);
  await page.getByLabel("Column").selectOption("name");
  await page.getByLabel("Test").selectOption("contains");
  await page.getByLabel("Value").fill("keeper 12");
  await page.getByRole("button", { name: "Filter" }).click();
  await page.getByText("11 rows").waitFor();
  await shot("rows");
  await page.getByRole("button", { name: "name contains keeper 12 ×" }).click();
  await page.getByText("123 rows").waitFor();
});

test("adds, changes and deletes a row", async () => {
  await page.getByRole("button", { name: "Add a row" }).click();
  await dialog().getByLabel("id · int2").fill("9");
  await dialog().getByLabel("name · varchar").fill("Grace");
  await shot("add");
  await dialog().getByRole("button", { name: "Save" }).click();
  await page.getByText("124 rows").waitFor();
  const made = async () =>
    (await query("select name, code from public.keepers where id = 9")).rows[0];
  assert.deepEqual(await made(), { name: "Grace", code: "abc" });

  await page.getByLabel("Value").fill("9");
  await page.getByRole("button", { name: "Filter" }).click();
  await row("Grace").getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("name · varchar").fill(MARKUP.slice(0, 40));
  await dialog().getByLabel("code is NULL").check();
  await dialog().getByRole("button", { name: "Save" }).click();
  await row("<img").waitFor();
  assert.deepEqual(await made(), { name: MARKUP.slice(0, 40), code: null });
  // What PostgreSQL refuses is said, and leaves the form open.
  await row("<img").getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("id · int2").fill("many");
  await dialog().getByRole("button", { name: "Save" }).click();
  await page.getByText("invalid input syntax for type smallint").waitFor();
  problems.splice(0);
  await dialog().getByRole("button", { name: "Cancel" }).click();
  await row("<img").getByRole("button", { name: "Delete" }).click();
  await page.getByText("Nothing matches.").waitFor();
  assert.equal(await made(), undefined);
});

test("keeps what is stored as text, and numbers as they are", async () => {
  await page.locator("aside a").filter({ hasText: "odd <img" }).click();
  await page.getByText("1 row", { exact: true }).waitFor();
  const only = page.locator("tbody tr");
  assert.match(await only.innerText(), /9007199254740993/);
  assert.ok((await only.innerText()).includes(MARKUP));
  await only.getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("a.b,c · text").fill("two");
  await dialog().getByRole("button", { name: "Save" }).click();
  await row("two").waitFor();
  await page.getByLabel("Column").selectOption("a.b,c");
  await page.getByLabel("Value").fill("one");
  await page.getByRole("button", { name: "Filter" }).click();
  await page.getByText("Nothing matches.").waitFor();
  assert.equal(await page.locator("main img").count(), 0);
});

test("takes lists, JSON and choices as they are shown", async () => {
  await page.goto(`${stack.url}/studio/#/tables/public/animals`);
  await row("Rex").getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("tags · _text").fill('["big", "a,b"]');
  await dialog().getByLabel("scores · _int4").fill("{7,8}");
  await dialog().getByLabel("data · jsonb").fill("nope");
  await dialog().getByRole("button", { name: "Save" }).click();
  await page.getByText("data is not JSON").waitFor();
  await dialog().getByLabel("data · jsonb").fill('{"diet": ["fish"]}');
  await dialog().getByLabel("mood · mood").selectOption("");
  await dialog().getByLabel("tame · bool").selectOption("false");
  await dialog().getByRole("button", { name: "Save" }).click();
  await row("Rex").getByText('["big","a,b"]').waitFor();
  // Where it was.
  assert.match(await page.locator("tbody tr").first().innerText(), /Rex/);
  const { rows } = await query("select tags, scores, data, mood, tame from animals where id = 1");
  const data = { diet: ["fish"] };
  assert.deepEqual(rows, [{ tags: ["big", "a,b"], scores: [7, 8], data, mood: null, tame: false }]);
});

test("shows what a table is made of", async () => {
  await page.goto(`${stack.url}/studio/#/tables/public/animals/columns`);
  await row("mood").first().waitFor();
  await row("odd Name").getByText("'it''s'::text").waitFor();
  await shot("columns");
  await page.getByRole("link", { name: "Indexes" }).click();
  await page.getByText("CREATE UNIQUE INDEX animals_pkey").waitFor();
  await page.goto(`${stack.url}/studio/#/tables/public/keepers/policies`);
  await page.getByText("Row security is on").waitFor();
  await row("p <img").getByText("(id > 0)").waitFor();
  await shot("policies");
});

test("makes tables, and says who may do what with them", async () => {
  // As a database that comes from Supabase may have it.
  const byItself = "alter default privileges in schema public";
  await query(`${byItself} grant all on tables to anon, authenticated, service_role`);
  await page.goto(`${stack.url}/studio/#/tables/public`);
  await page.getByRole("button", { name: "New table" }).click();
  await dialog().getByLabel("Name", { exact: true }).fill('my "own" list');
  await dialog().getByLabel("Column name").nth(2).fill("Its text");
  await dialog().getByRole("button", { name: "One more column" }).click();
  await dialog().getByLabel("Column name").nth(3).fill("done");
  await dialog().getByLabel("Type").nth(3).fill("boolean");
  await dialog().getByLabel("Default").nth(3).fill("maybe");
  await dialog().getByLabel("NULL").nth(3).uncheck();
  await shot("new-table");
  const make = () => dialog().getByRole("button", { name: "Make it" }).click();
  await make();
  await said("cannot use column reference in DEFAULT expression").waitFor();
  problems.splice(0);
  await dialog().getByLabel("Default").nth(3).fill("false");
  await make();
  await page.getByRole("heading", { name: 'my "own" list' }).waitFor();
  await row("Its text").getByText("text", { exact: true }).waitFor();
  const list = `public."my ""own"" list"`;
  await query(`insert into ${list} ("Its text") values ('milk')`);
  const kept = `select id::int, created_at is not null as at, "Its text", done from ${list}`;
  assert.deepEqual(await all(kept), [{ id: 1, at: true, "Its text": "milk", done: false }]);

  await page.getByRole("button", { name: "Add a column" }).click();
  await dialog().getByLabel("Column name").fill("due");
  await dialog().getByLabel("Type").fill("date");
  await dialog().getByRole("button", { name: "Add" }).click();
  await row("due").getByText("date").waitFor();
  await row("due").getByRole("button", { name: "Drop" }).click();
  await row("due").waitFor({ state: "detached" });
  assert.equal(asked.pop(), "Drop the column due, with all that is in it?");

  await page.getByRole("link", { name: "Policies" }).click();
  await page.getByText("Row security is on").waitFor();
  await page.getByRole("button", { name: "New policy" }).click();
  await dialog().getByLabel("Name").fill("open ones");
  await dialog().getByLabel("For").selectOption("select");
  await dialog().getByLabel("Roles").fill("anon, authenticated");
  await dialog().getByLabel("Sees rows where").fill("not done");
  await make();
  await row("open ones").getByText("(NOT done)").waitFor();
  const roles = `select polroles::regrole[]::text as roles from pg_policy where polrelid = '${list}'::regclass`;
  assert.deepEqual(await all(roles), [{ roles: "{anon,authenticated}" }]);
  const may = page.getByLabel("anon may select");
  assert.equal(await may.isChecked(), false);
  assert.equal(await page.getByLabel("authenticated may delete").isChecked(), true);
  // As for a login that does not own the table, of which PostgreSQL only warns.
  await page.route("**/pg/query", (route) =>
    route.request().postData()!.includes("grant select")
      ? route.fulfill({ json: [] })
      : route.continue(),
  );
  await may.click();
  await page.getByText("Nothing changed: ").waitFor();
  problems.splice(0);
  await page.unroute("**/pg/query");
  await page.reload();
  await may.click();
  await page.locator("[aria-label='anon may select']:checked").waitFor();
  await shot("grants");
  const db = createClient(stack.url, stack.publishableKey);
  const read = async () => (await db.from('my "own" list').select("done")).data;
  while (!(await read())) await new Promise((done) => setTimeout(done, 100));
  assert.deepEqual(await read(), [{ done: false }]);
  await query(`grant select on ${list} to public`);
  await may.click();
  await page.getByText("Nothing changed: ").waitFor();
  problems.splice(0);
  await query(`revoke select on ${list} from public; grant select on ${list} to anon`);
  await may.click();
  await page.locator("[aria-label='anon may select']:not(:checked)").waitFor();

  await row("open ones").getByRole("button", { name: "Drop" }).click();
  await page.getByText("No policies.").waitFor();
  await page.getByRole("button", { name: "Switch row security off" }).click();
  await page.getByText("Row security is off").waitFor();
  assert.match(asked.pop()!, /then sees and changes all of it/);
  await shot("made");
  await page.getByRole("link", { name: "Columns" }).click();
  await page.getByRole("button", { name: "Drop the table" }).click();
  await page.getByText("Choose a table.").waitFor();
  assert.deepEqual(await all(`select to_regclass('${list}') as there`), [{ there: null }]);
  // A view is changed in SQL.
  await query("create view public.looks as select 1 as one");
  await page.goto(`${stack.url}/studio/#/tables/public/looks/columns`);
  await row("one").waitFor();
  assert.equal(await page.getByRole("button", { name: "Drop the table" }).count(), 0);
  await query("drop view public.looks");
  await query(`${byItself} revoke all on tables from anon, authenticated, service_role`);
});

const open = async (name: string) => {
  await page.goto(`${stack.url}/studio/#/tables/public/${name}`);
  await page.getByRole("heading", { name, exact: true }).waitFor();
};
const save = () => dialog().getByRole("button", { name: "Save" }).click();
const said = (text: string) => dialog().getByRole("alert").getByText(text);
const filter = async (column: string, test: string, value = "") => {
  await page.getByLabel("Column").selectOption(column);
  await page.getByLabel("Test").selectOption(test);
  await page.getByLabel("Value").fill(value);
  await page.getByRole("button", { name: "Filter", exact: true }).click();
};
const all = async (sql: string) => (await query(sql)).rows;

test("changes the one row it is about, whatever its columns are called", async () => {
  await open("steps");
  await filter("order", "is", "3");
  await page.getByText("6 rows").waitFor();
  await page.getByRole("button", { name: "order is 3 ×" }).click();
  await page.getByText("60 rows").waitFor();
  await filter("offset", "is", "7");
  await page.getByText("1 row", { exact: true }).waitFor();
  const only = page.locator("tbody tr");
  await only.getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("same · int4").fill("2");
  await save();
  await only.locator("td").filter({ hasText: /^2$/ }).waitFor();
  assert.deepEqual(await all('select "offset" from steps where same = 2'), [{ offset: 7 }]);
  await only.getByRole("button", { name: "Delete" }).click();
  await page.getByText("Nothing matches.").waitFor();
  assert.deepEqual(await all("select count(*)::int as n from steps"), [{ n: 59 }]);

  await open("stamps");
  await row("y").waitFor();
  assert.match(await page.locator("tbody tr").first().innerText(), /y/);
  await page.getByRole("button", { name: "Its Name", exact: true }).click();
  await page.getByRole("button", { name: "Its Name ↑" }).waitFor();
  assert.match(await page.locator("tbody tr").first().innerText(), /x/);
  assert.equal(await page.locator("main").getByRole("alert").count(), 0);
  await row("x").getByRole("button", { name: "Delete" }).click();
  await page.getByText("1 row", { exact: true }).waitFor();

  // A parent's key says nothing of the tables that inherit from it.
  await open("parents");
  await row("old").getByRole("button", { name: "Edit" }).click();
  await dialog().getByLabel("name · text").fill("both");
  await save();
  await said("max-affected").waitFor();
  problems.splice(0);
  await dialog().getByRole("button", { name: "Cancel" }).click();
  assert.deepEqual(await all("select name from parents where name = 'both'"), []);
});

test("goes on when the database refuses to sort or compare", async () => {
  await open("steps");
  await page.getByRole("button", { name: "offset is 7 ×" }).click();
  await page.getByText("59 rows").waitFor();
  await page.getByRole("button", { name: "at", exact: true }).click();
  await page.locator("main").getByRole("alert").getByText("ordering operator").waitFor();
  await page.getByText("59 rows").waitFor();
  await filter("same", "is", "abc");
  await page.locator("main").getByRole("alert").getByText("invalid input syntax").waitFor();
  problems.splice(0);
  await page.getByRole("button", { name: "same", exact: true }).click();
  await page.getByRole("button", { name: "same ↑" }).waitFor();
  assert.equal(await page.locator("main").getByRole("alert").count(), 0);
  // It is gone when the table is asked again.
  await query("alter table steps rename same to other");
  const db = createClient(stack.url, stack.secretKey);
  // REST takes a moment to notice.
  while ((await db.from("steps").select("other").limit(1)).error)
    await new Promise((done) => setTimeout(done, 50));
  await page.getByRole("link", { name: "Columns" }).click();
  await row("other").waitFor();
  await page.getByRole("link", { name: "Rows" }).click();
  await page.getByText(/same"? does not exist/).waitFor();
  await page.getByText("59 rows").waitFor();
  problems.splice(0);
  // The others are still within reach of one that cannot be read at all.
  await open("locked");
  await page.locator("main").getByRole("alert").getByText("Could not find the table").waitFor();
  problems.splice(0);
  await page.locator("aside").getByRole("link", { name: "steps" }).click();
  await page.getByText("59 rows").waitFor();
  await page.goto(`${stack.url}/studio/#/tables/%`);
  await page.getByText("Choose a table.").waitFor();
});

test("shows each row on one page, and the last page there is", async () => {
  await open("steps");
  await page.getByRole("button", { name: "tenant", exact: true }).click();
  await page.getByRole("button", { name: "tenant ↑" }).waitFor();
  const seen = async () =>
    page.locator("tbody tr").evaluateAll((rows) => rows.map((row) => row.children[2].textContent));
  const first = await seen();
  await query('update steps set other = 3 where "offset" < 30');
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByText("page 2 of 2").waitFor();
  assert.equal(new Set([...first, ...(await seen())]).size, 59);
  // Whoever uses a keyboard goes on from where they were.
  const at = () => page.evaluate(() => document.activeElement?.className);
  assert.equal(await at(), "scroll");
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await page.getByText("page 1 of 2").waitFor();
  await page.getByRole("button", { name: "offset", exact: true }).click();
  await page.getByRole("button", { name: "offset ↑" }).waitFor();
  const focused = () => page.evaluate(() => document.activeElement?.textContent);
  assert.equal(await focused(), "offset ↑");
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByText("page 2 of 2").waitFor();
  await query('delete from steps where "offset" > 40');
  await page.getByRole("button", { name: "offset ↑" }).waitFor();
  await page.getByRole("link", { name: "Columns" }).click();
  await row("tenant").waitFor();
  await page.getByRole("link", { name: "Rows" }).click();
  await page.getByText("39 rows").waitFor();
  assert.equal(await page.locator("tbody tr").count(), 39);
  problems.splice(0);
});

test("gives JSON back digit for digit", async () => {
  await open("papers");
  const paper = row("50% off");
  await paper.getByRole("button", { name: "Edit" }).click();
  const doc = dialog().getByLabel("doc · jsonb");
  assert.equal(await doc.inputValue(), '{"id":9007199254740993,"note":"a","price":1.10}');
  await doc.fill((await doc.inputValue()).replace('"a"', '"b"'));
  await dialog().getByLabel("ids · _int8").fill("[9007199254740993, 9007199254740995]");
  const word = dialog().getByLabel("word · jsonb");
  assert.equal(await word.inputValue(), '"5"');
  await word.fill("");
  await save();
  await said("word is not JSON").waitFor();
  await word.fill('"6"');
  await save();
  await row('"b"').waitFor();
  const kept = await all("select doc::text, ids::text, word::text from papers where id = 1");
  const text = '{"id": 9007199254740993, "note": "b", "price": 1.10}';
  assert.deepEqual(kept, [{ doc: text, ids: "{9007199254740993,9007199254740995}", word: '"6"' }]);

  const old = await browser.newPage();
  await old.addInitScript(() => delete (JSON as any).rawJSON);
  await old.goto(`${stack.url}/studio`);
  await old.getByText("takes a newer browser").waitFor();
  await old.close();
});

test("finds what is asked for, and nothing beside it", async () => {
  await open("papers");
  await filter("note", "contains", "50%");
  await page.getByText("1 row", { exact: true }).waitFor();
  await page.getByRole("button", { name: "note contains 50% ×" }).click();
  await page.getByText("3 rows").waitFor();
  await filter("note", "is not", "50 euro");
  await page.getByText("2 rows").waitFor();
  await page.getByRole("button", { name: "note is not 50 euro ×" }).click();
  await page.getByText("3 rows").waitFor();
});

test("says when somebody else was faster", async () => {
  await open("papers");
  await row("50 euro").getByRole("button", { name: "Edit" }).click();
  await query("update papers set note = 'by the app' where id = 2");
  await dialog().getByLabel("note · text").fill("mine");
  await save();
  await said("Somebody changed note meanwhile, to by the app").waitFor();
  await shot("meanwhile");
  assert.deepEqual(await all("select note from papers where id = 2"), [{ note: "by the app" }]);
  await save();
  await row("mine").waitFor();
  assert.deepEqual(await all("select note from papers where id = 2"), [{ note: "mine" }]);

  // NULL is not the text.
  await page.locator("tbody tr").last().getByRole("button", { name: "Edit" }).click();
  await query("update papers set note = 'null' where id = 3");
  await dialog().getByLabel("note · text").fill("mine too");
  await save();
  await said("Somebody changed note meanwhile, to null").waitFor();
  await dialog().getByRole("button", { name: "Cancel" }).click();
});

test("leaves another dialog alone when a slow save comes through, or does not", async () => {
  await open("points");
  // Its key is no name that `order` takes everywhere, which nobody asked for.
  await row("south").waitFor();
  assert.equal(await page.locator("main").getByRole("alert").count(), 0);
  for (const refused of [false, true]) {
    const held = Promise.withResolvers<void>();
    await page.route("**/rest/v1/points**", async (route) => {
      if (route.request().method() === "PATCH") await held.promise;
      await route.continue();
    });
    await row("north").getByRole("button", { name: "Edit" }).click();
    const field = dialog().getByLabel(refused ? "x->y · int4" : "note · text");
    await field.fill(refused ? "many" : "north again");
    const sent = page.waitForRequest((request) => request.method() === "PATCH");
    await save();
    await sent;
    await page.keyboard.press("Escape");
    await row("south").getByRole("button", { name: "Edit" }).click();
    await dialog().getByLabel("note · text").fill("not yet");
    await hush();
    held.resolve();
    const told = refused ? "invalid input syntax" : "Saved";
    await page.locator("#toast.shown").getByText(told).waitFor();
    assert.equal(await dialog().getByLabel("note · text").inputValue(), "not yet");
    assert.equal(await dialog().getByRole("alert").innerText(), "");
    await dialog().getByRole("button", { name: "Cancel" }).click();
    await page.unroute("**/rest/v1/points**");
  }
  problems.splice(0);
  const kept = await all('select note from points order by "x->y"');
  assert.deepEqual(kept, [{ note: "north again" }, { note: "south" }]);
});

test("runs SQL", async () => {
  await section("SQL");
  const run = async (sql: string) => {
    await page.getByLabel("SQL", { exact: true }).fill(sql);
    await page.getByLabel("SQL", { exact: true }).press("Control+Enter");
  };
  await run(
    `select name, legs, '${MARKUP.replaceAll("'", "''")}' as "<b>" from animals order by id`,
  );
  await row("Rex").waitFor();
  assert.equal(await page.locator("tbody tr").count(), 3);
  await shot("sql");
  await run("select nope\nfrom animals");
  await page.getByText('column "nope" does not exist').waitFor();
  await page.getByText("LINE 1: select nope").waitFor();
  problems.splice(0);
  // Once, however it is asked for.
  await query("create table public.ticks (at timestamptz default clock_timestamp())");
  await run("insert into ticks select from pg_sleep(1)");
  await page.getByRole("button", { name: "Run" }).click({ force: true, noWaitAfter: true });
  await page.getByText("Done; no rows.").waitFor();
  assert.deepEqual(await all("select count(*)::int as n from ticks"), [{ n: 1 }]);
  await page.getByLabel("Earlier").selectOption({ index: 3 });
  assert.match(await page.getByLabel("SQL", { exact: true }).inputValue(), /^select name, legs/);
});

test("looks after people", async () => {
  await section("Users");
  await page.getByRole("button", { name: "ada@example.test" }).click();
  await dialog().getByText("<img src=x").waitFor();
  await shot("person");
  await dialog().getByRole("button", { name: "Ban" }).click();
  await dialog().getByRole("button", { name: "Lift the ban" }).waitFor();
  const signIn = () =>
    createClient(stack.url, stack.publishableKey).auth.signInWithPassword({
      email: "ada@example.test",
      password: "a long password",
    });
  assert.match((await signIn()).error!.message, /banned/);
  await dialog().getByRole("button", { name: "Lift the ban" }).click();
  await dialog().getByRole("button", { name: "Ban", exact: true }).waitFor();
  const { data } = await signIn();
  assert.ok(data.session);

  const own = createClient(stack.url, stack.publishableKey);
  await own.auth.setSession(data.session);
  assert.equal(
    (await own.auth.mfa.enroll({ factorType: "totp", friendlyName: MARKUP })).error,
    null,
  );
  await dialog().getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: "ada@example.test" }).click();
  await dialog().getByRole("button", { name: "Remove" }).click();
  await dialog().getByText("None.").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();

  await page.getByRole("button", { name: "Invite by mail" }).click();
  await dialog().getByLabel("Email").fill("grace@example.test");
  await dialog().getByRole("button", { name: "Send" }).click();
  await row("grace@example.test").getByText("unconfirmed").waitFor();
  await page.getByRole("button", { name: "Add somebody" }).click();
  await dialog().getByLabel("Email").fill("bo@example.test");
  await dialog().getByLabel("Password").fill("another long one");
  await dialog().getByRole("button", { name: "Add" }).click();
  await page.getByText("3 people").waitFor();
  await shot("users");
  await page.getByLabel("Search").fill("grace");
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByText("1 person").waitFor();
  await page.getByRole("button", { name: "grace@example.test" }).click();
  await dialog().getByRole("button", { name: "Delete" }).click();
  await page.getByText("Nobody by that address.").waitFor();
});

test("looks into buckets", async () => {
  await section("Files");
  await page.locator("aside").getByRole("link", { name: "photos" }).click();
  await page.getByRole("link", { name: "trips/" }).click();
  await page.getByRole("button", { name: "rome.png" }).click();
  const drawn = () =>
    dialog()
      .locator("img")
      .evaluate(async (image: HTMLImageElement) => (await image.decode(), image.naturalWidth));
  assert.equal(await drawn(), 300);
  await shot("file");
  const download = page.waitForEvent("download");
  await dialog().getByRole("button", { name: "Download" }).click();
  assert.equal((await readFile(await (await download).path())).subarray(1, 4).toString(), "PNG");
  await dialog().getByRole("button", { name: "Close" }).click();
  // Neither is a page here.
  await page.getByRole("button", { name: "page.html" }).click();
  await dialog().locator("pre").getByText("<script>top.document.title").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: "drawing.svg" }).click();
  assert.equal(await drawn(), 80);
  await dialog().getByRole("button", { name: "Delete" }).click();
  await row("drawing.svg").waitFor({ state: "detached" });

  await page.locator("input[type=file]").setInputFiles([
    { name: "note's (b) & co.txt", mimeType: "text/plain", buffer: Buffer.from("hello") },
    { name: "empty", mimeType: "", buffer: Buffer.alloc(0) },
  ]);
  await page.getByText("2 files uploaded").waitFor();
  // What is there already is said of the one it is about, and keeps none of the others back.
  const [first, second, third] = ["n1", "empty", "n2"].map((name) => ({
    ...{ name, mimeType: "text/plain", buffer: Buffer.from(name) },
  }));
  await page.locator("input[type=file]").setInputFiles([first, second, third]);
  await page.getByText("2 files uploaded. empty: ").waitFor();
  problems.splice(0);
  await page.getByRole("button", { name: "n2" }).waitFor();
  await shot("files");
  await page.getByRole("button", { name: "note's (b) & co.txt" }).click();
  await dialog().getByText("hello").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  // Files may be kept by browsers for an hour; what is shown here is what is there.
  const db = createClient(stack.url, stack.secretKey);
  const again = { contentType: "text/plain", upsert: true };
  await db.storage.from("photos").upload("trips/n1", "newer", again);
  await page.getByRole("button", { name: "n1" }).click();
  await dialog().getByText("newer").waitFor();
  await db.storage.from("photos").upload("trips/n1", "newest", again);
  await dialog().getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: "n1" }).click();
  await dialog().getByText("newest").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();

  await db.storage.createBucket("full");
  const names = Array.from({ length: 101 }, (_, n) => `f${String(n).padStart(3, "0")}`);
  const fill = (name: string) => db.storage.from("full").upload(name, "x");
  await Promise.all(names.slice(0, 100).map(fill));
  await page.goto(`${stack.url}/studio/#/files/full`);
  await row("f099").waitFor();
  assert.equal(await page.getByRole("button", { name: "More" }).count(), 0);
  await fill(names[100]);
  await page.reload();
  await page.getByRole("button", { name: "More" }).click();
  await row("f100").waitFor();
  assert.equal(await page.getByRole("button", { name: "More" }).count(), 0);

  await page.getByRole("button", { name: "New bucket" }).click();
  await dialog().getByLabel("Name").fill("letters");
  await dialog().getByRole("button", { name: "Make it" }).click();
  await page.getByText("Nothing in here.").waitFor();
  await page.getByRole("button", { name: "Delete the bucket" }).click();
  await page.locator("aside").getByRole("link", { name: "letters" }).waitFor({ state: "detached" });
});

/** Asks again until it is there: what the server does by itself takes its time. */
async function until(found: Locator) {
  for (let attempt = 0; attempt < 240 && !(await found.count()); attempt++) {
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.waitForTimeout(250);
  }
  await found.first().waitFor();
}

test("schedules jobs, and shows how they went", async () => {
  await section("Jobs");
  await page.getByText("No jobs yet.").waitFor();
  const job = async (name: string, when: string, sql: string) => {
    await page.getByRole("button", { name: "New job" }).click();
    await dialog().getByLabel("Name").fill(name);
    await dialog().getByLabel("When").fill(when);
    await dialog().getByLabel("SQL").fill(sql);
    await dialog().getByRole("button", { name: "Schedule" }).click();
  };
  await job("tidy", "1 second", `select '${MARKUP.replaceAll("'", "''")}'`);
  await until(row("tidy").getByText("succeeded"));
  await job("tidy", "1 second", "select 1");
  await said("There is a job named tidy.").waitFor();
  await dialog().getByLabel("Name").fill(MARKUP);
  await dialog().getByLabel("When").fill("now and then");
  await dialog().getByRole("button", { name: "Schedule" }).click();
  await said("invalid schedule").waitFor();
  problems.splice(0);
  await dialog().getByLabel("When").fill("1 second");
  await dialog().getByLabel("SQL").fill("select 1 / 0");
  await dialog().getByRole("button", { name: "Schedule" }).click();
  const broken = page.locator("main tbody tr").filter({ hasText: "1 / 0" });
  await until(broken.getByText("failed"));
  await shot("jobs");
  await broken.getByRole("button", { name: MARKUP }).click();
  await dialog().getByText("division by zero").first().waitFor();
  await shot("runs");
  await dialog().getByRole("button", { name: "Close" }).click();

  const active = async () =>
    (await query("select active from cron.job where jobname = 'tidy'")).rows.map(
      (job) => job.active,
    );
  await row("tidy").getByRole("button", { name: "Switch off" }).click();
  await row("tidy").getByRole("button", { name: "Switch on" }).waitFor();
  await row("tidy").getByText("off", { exact: true }).waitFor();
  assert.deepEqual(await active(), [false]);
  await row("tidy").getByRole("button", { name: "Switch on" }).click();
  await row("tidy").getByRole("button", { name: "Switch off" }).waitFor();
  assert.deepEqual(await active(), [true]);
  for (const one of [row("tidy"), broken]) {
    await one.getByRole("button", { name: "Unschedule" }).click();
    await one.waitFor({ state: "detached" });
  }
  await page.getByText("No jobs yet.").waitFor();
  assert.deepEqual((await query("select from cron.job")).rows, []);

  // One that somebody else has made meanwhile stays as it is.
  const long = `select '${"x".repeat(300)} the end'`;
  await query(`select cron.schedule('nightly', '0 3 * * *', $1)`, [long]);
  await job("nightly", "0 4 * * *", "select 2");
  await said("There is a job named nightly.").waitFor();
  await dialog().getByRole("button", { name: "Cancel" }).click();
  await query(`insert into cron.job_run_details (jobid, status, start_time, end_time)
    select jobid, 'succeeded', now(), now() + interval '2 seconds' from cron.job`);
  await page.getByRole("button", { name: "Refresh" }).click();
  await row("nightly").getByText("0 3 * * *").waitFor();
  assert.doesNotMatch(await row("nightly").innerText(), /the end/);
  await row("nightly").getByRole("button", { name: "nightly" }).click();
  await dialog().getByText("the end").waitFor();
  await dialog().getByText("2 s", { exact: true }).waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  await query("select cron.unschedule('nightly')");
});

test("shows webhooks, and what was answered", async () => {
  const other = createServer((_, response) => response.end(MARKUP));
  await new Promise<void>((done) => other.listen(0, "127.0.0.1", done));
  const { port } = other.address() as { port: number };
  const hook = (name: string, at: string) =>
    `create trigger "${name}" after insert on public.points for each row execute function
       supabase_functions.http_request('http://127.0.0.1:${at}/hook', 'POST', '{"Authorization": "Bearer hush"}', '{}', '5000');`;
  try {
    // Nobody is behind the second.
    await query(`${hook("tell them", String(port))} ${hook("tell nobody", "1")}`);
    await query(`insert into public.points values (3, 'new')`);
    await section("Webhooks");
    await row("tell them").getByText(`POST http://127.0.0.1:${port}/hook`).waitFor();
    await row("tell them").getByText("Authorization").first().waitFor();
    assert.doesNotMatch(await page.locator("main").innerText(), /hush/);
    await until(row("tell them on points").getByText("200"));
    await until(row("tell nobody on points"));
    await shot("webhooks");
    await row("tell them on points").getByRole("button").click();
    await dialog().getByText(MARKUP).waitFor();
    await dialog().getByRole("button", { name: "Close" }).click();

    await row("tell nobody").first().getByRole("button", { name: "Switch off" }).click();
    await row("tell nobody").first().getByText("off", { exact: true }).waitFor();
    await row("tell nobody").first().getByRole("button", { name: "Drop" }).click();
    await page.getByRole("button", { name: "Drop" }).nth(1).waitFor({ state: "detached" });
    await page.getByRole("button", { name: "New webhook" }).click();
    await dialog().getByLabel("Name").fill("tell nobody");
    await dialog().getByLabel("Table").selectOption("public.points");
    await dialog().getByLabel("delete").check();
    await dialog().getByLabel("URL").fill("http://127.0.0.1:1/it's");
    for (const wrong of ["nope", "[]", "{x}"]) {
      await dialog().getByLabel("Headers").fill(wrong);
      await dialog().getByRole("button", { name: "Make it" }).click();
      await said("The headers are not a JSON object.").waitFor();
    }
    await dialog().getByLabel("Headers").fill('{"X-By": "studio"}');
    await shot("new-webhook");
    await dialog().getByRole("button", { name: "Make it" }).click();
    await row("X-By")
      .getByText("DELETE, INSERT")
      .or(row("X-By").getByText("INSERT, DELETE"))
      .waitFor();

    // Together more than one query may answer.
    await query(`insert into net._http_response (id, status_code, content, created)
      select 900 + n, 200, 'begun ' || repeat('x', 5000000) || ' done', now() from generate_series(1, 7) n`);
    await query(`create trigger "tell them" after insert on public.parents for each row execute function
      supabase_functions.http_request('http://127.0.0.1:1/hook', 'POST', 'Bearer hush', '{}', '5000')`);
    await page.getByRole("button", { name: "Refresh" }).click();
    await row("public.parents").getByText("not JSON").waitFor();
    assert.doesNotMatch(await page.locator("main").innerText(), /hush/);
    assert.equal(await row("begun xxx").count(), 7);
    await query("update net._http_response set content = 'the whole of it' where id = 907");
    await page.getByRole("button", { name: "907" }).click();
    await dialog().getByText("the whole of it").waitFor();
    await dialog().getByRole("button", { name: "Close" }).click();
    await query("delete from net._http_response where id > 900");
    await page.getByRole("button", { name: "906" }).click();
    await page.getByText("The answer is no longer there.").waitFor();
  } finally {
    other.close();
    await query(
      `drop trigger "tell them" on public.points; drop trigger "tell nobody" on public.points;
       drop trigger if exists "tell them" on public.parents`,
    );
  }
});

test("looks after queues", async () => {
  await section("Queues");
  await page.getByText("No queues yet.").waitFor();
  const make = async (name: string) => {
    await page.getByRole("button", { name: "New queue" }).click();
    await dialog().getByLabel("Name").fill(name);
    await dialog().getByRole("button", { name: "Make it" }).click();
  };
  await make("it's; odd");
  await said("invalid characters").waitFor();
  problems.splice(0);
  await dialog().getByRole("button", { name: "Cancel" }).click();
  // In the table's name these would be something else unless they are quoted.
  await make('My "odd" queue');
  await page.getByRole("heading", { name: 'My "odd" queue' }).waitFor();
  await page.getByText("It is empty.").waitFor();
  const send = async (message: string, delay = "0") => {
    await page.getByRole("button", { name: "Send a message" }).click();
    await dialog().getByLabel("JSON").fill(message);
    await dialog().getByLabel("Seconds until").fill(delay);
    await dialog().getByRole("button", { name: "Send", exact: true }).click();
  };
  await send("nope");
  await said("invalid input syntax for type json").waitFor();
  problems.splice(0);
  await dialog().getByRole("button", { name: "Cancel" }).click();
  await send(`{"id": 9007199254740993, "note": ${JSON.stringify(MARKUP)}}`);
  await page.getByText("1 message", { exact: true }).waitFor();
  await send('"later"', "3600");
  await page.getByText("2 sent so far, 1 to be read now.").waitFor();
  await shot("queue");
  await page.getByRole("button", { name: /9007199254740993/ }).click();
  await dialog().getByText("9007199254740993").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  const count = async (table: string) =>
    (await query(`select count(*)::int as n from pgmq."${table}_my ""odd"" queue"`)).rows[0].n;
  // Looking at one leaves it to whoever reads it.
  assert.equal((await query(`select * from pgmq.read('My "odd" queue', 0, 5)`)).rows.length, 1);
  await row("9007199254740993").getByRole("button", { name: "Archive" }).click();
  await page.getByText("1 message", { exact: true }).waitFor();
  assert.deepEqual([await count("q"), await count("a")], [1, 1]);
  await query(`select pgmq.delete('My "odd" queue', 2)`);
  await row("later").getByRole("button", { name: "Delete" }).click();
  await page.getByText("The message is no longer there.").waitFor();
  await query(`select pgmq.send('My "odd" queue', to_jsonb(n)) from generate_series(1, 60) n`);
  await until(page.getByText("60 messages"));
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByText("page 2 of 2").waitFor();
  assert.equal(await page.locator("tbody tr").count(), 10);
  await page.getByRole("button", { name: "Purge" }).click();
  await page.getByText("It is empty.").waitFor();
  await page.getByRole("button", { name: "Drop the queue" }).click();
  await page.getByText("No queues yet.").waitFor();
  assert.deepEqual((await query("select from pgmq.meta")).rows, []);
});

test("says which queues are one, and shows what it can of the others", async () => {
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  const chosen = (name: string, from = page) => from.locator(`aside a[href="#/queues/${name}"]`);
  const long = "й".repeat(30);
  await query(`select pgmq.create('orders'); select pgmq.create('lost'); select pgmq.create('large');
    select pgmq.send('orders', '"old"'); drop table pgmq.q_lost;
    select pgmq.create('${long}');
    select pgmq.send('large', to_jsonb('begun ' || repeat('x', 1000000) || ' done')) from generate_series(1, 40)`);
  await section("Queues");
  await click("New queue");
  await dialog().getByLabel("Name").fill("Orders");
  await click("Make it");
  await said("There is a queue of this name").waitFor();
  // Few enough letters for pgmq, and too many bytes for PostgreSQL.
  await dialog().getByLabel("Name").fill(long);
  await click("Make it");
  await said("The name is too long").waitFor();
  await dialog().getByRole("button", { name: "Cancel" }).click();

  // An application can make one, and it is dropped while somebody looks.
  await chosen(encodeURIComponent(long)).click();
  await page.getByText("its name is too long for pgmq").waitFor();
  await query(`delete from pgmq.meta where queue_name = '${long}'`);
  await click("Drop the queue");
  await page.getByText("The queue is no longer there.").waitFor();
  problems.splice(0);

  // An application can make it all the same.
  await chosen("orders").click();
  await row("old").waitFor();
  await query(`select pgmq.create('Orders')`);
  await click("Purge");
  await page.getByText("The same messages are in Orders").waitFor();
  assert.match(
    asked.at(-1)!,
    /^Delete every message in .*(Orders and orders|orders and Orders)\?$/,
  );
  await query(`select pgmq.send('orders', '"new"')`);
  await click("Refresh");
  await row("new").waitFor();
  // This one has the number of another by now.
  await query("update pgmq.q_orders set enqueued_at = enqueued_at + interval '1 microsecond'");
  await hush();
  await row("new").getByRole("button", { name: "Delete" }).click();
  await page.getByText("The message is no longer there.").waitFor();
  assert.equal((await query("select from pgmq.q_orders")).rows.length, 1);
  await shot("queues-together");

  // Whoever may see one queue is told of the others.
  // Roles are shared by every database.
  const role = `few_${crypto.randomUUID().slice(0, 8)}`;
  await query(`create role ${role}; grant usage on schema pgmq, net, cron to ${role};
    grant select on pgmq.meta, pgmq.q_orders, pgmq.q_large to ${role};
    grant select on sequence pgmq.q_large_msg_id_seq to ${role}`);
  const few = await visit();
  try {
    await few.route("**/pg/query", async (route) => {
      const { query: sql, parameters } = route.request().postDataJSON();
      const client = new pg.Client(stack.databaseUrl);
      await client.connect();
      await client.query(`set role ${role}`);
      const json = (await client.query(sql, parameters).finally(() => client.end())).rows;
      await route.fulfill({ json });
    });
    await enter(few);
    await few.locator("nav").getByRole("link", { name: "Queues" }).click();
    await few.locator("aside").getByText("large40").waitFor();
    await chosen("orders", few).click();
    await few.getByText("The login may not look into it").waitFor();
    await few.context().close();
  } finally {
    await query(`drop owned by ${role}; drop role ${role}`);
  }

  await click("Drop the queue");
  await chosen("orders").waitFor({ state: "detached" });
  assert.match(asked.at(-1)!, /^Drop (Orders and orders|orders and Orders), with all/);
  assert.equal(await chosen("Orders").count(), 0);
  await chosen("large").click();
  await page.getByText("40 messages").waitFor();
  assert.equal(await row("begun xxx").count(), 40);
  await query(`update pgmq.q_large set message = '{"the": "whole of it"}' where msg_id = 1`);
  await page.locator("tbody button").first().click();
  await dialog().getByText('"whole of it"').waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  await click("Drop the queue");
  await chosen("large").waitFor({ state: "detached" });
  await chosen("lost").click();
  await page.getByText("Its table is gone.").waitFor();
  await click("Drop the queue");
  await page.getByText("No queues yet.").waitFor();
});

test("leaves people where they went while something was made", async () => {
  for (const [name, asks, sign] of [
    ["Queues", "**/pg/query", "pgmq.create"],
    ["Files", "**/storage/v1/bucket", '"id"'],
  ] as const) {
    const held = Promise.withResolvers<void>();
    const isIt = (data: string | null) => !!data?.includes(sign);
    await page.route(asks, async (route) => {
      if (isIt(route.request().postData())) await held.promise;
      await route.continue();
    });
    for (const elsewhere of [true, false]) {
      await section(name);
      await page.getByRole("button", { name: /^New (queue|bucket)$/ }).click();
      await dialog()
        .getByLabel("Name")
        .fill(`slow${elsewhere ? "" : "er"}`);
      const sent = page.waitForRequest((request) => isIt(request.postData()));
      const done = page.waitForResponse((answer) => isIt(answer.request().postData()));
      await dialog().getByRole("button", { name: "Make it" }).click();
      await sent;
      await page.keyboard.press("Escape");
      if (elsewhere) await section("Users");
      const again = elsewhere ? "Add somebody" : /^New (queue|bucket)$/;
      await page.getByRole("button", { name: again }).click();
      const field = dialog().locator("input").first();
      await field.fill("not yet");
      held.resolve();
      await done;
      // The list has it, or would by the time it is asked for.
      if (!elsewhere) await page.locator("aside").getByRole("link", { name: "slower" }).waitFor();
      else await page.evaluate(() => new Promise((done) => setTimeout(done)));
      assert.equal(await field.inputValue(), "not yet");
      await dialog().getByRole("button", { name: "Cancel" }).click();
    }
    await page.unroute(asks);
  }
  await query("select pgmq.drop_queue(name) from unnest(array['slow', 'slower']) name");
});

test("tells who did what", async () => {
  await section("Audit log");
  await row("user_deleted").getByText("grace@example.test").waitFor();
  await shot("audit");
  assert.doesNotMatch(await page.locator("main").innerText(), /false/);
  await page.getByLabel("Search in").selectOption("Who");
  await page.getByLabel("Search", { exact: true }).fill("ada@");
  await page.getByRole("button", { name: "Search" }).click();
  await row("user_deleted").first().waitFor({ state: "detached" });
  await row("ada@example.test").first().getByRole("button").click();
  await dialog().getByText('"log_type"').waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
});

test("offers only what is there", async () => {
  const less = await browser.newPage();
  await less.route("**/studio/server", async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ json: { ...(await answer.json()), sql: false } });
  });
  await less.goto(`${stack.url}/studio/#/jobs`);
  await enter(less);
  await less.getByText("Choose a table.").waitFor();
  const names = await less.locator("nav a").allInnerTexts();
  assert.deepEqual(names.filter((name) => ["Jobs", "Queues", "Webhooks"].includes(name)), ["Webhooks"]); // prettier-ignore
  await less.locator("nav").getByRole("link", { name: "Webhooks" }).click();
  await less.getByText("supabase_functions.http_request is one").waitFor();
  assert.equal(await less.getByRole("heading", { name: "Answers" }).count(), 0);
  await less.close();
});

test("tells what is served and how", async () => {
  await section("Functions");
  await page.getByRole("button", { name: "public.feed" }).click();
  await dialog().getByText("CREATE OR REPLACE FUNCTION public.feed").waitFor();
  await dialog().getByRole("button", { name: "Close" }).click();
  await section("Server");
  await row("UMBER_SMTP_URL").getByText("set", { exact: true }).waitFor();
  await shot("server");
  const all = await page.content();
  const secrets = [stack.secretKey, "disposable", "super-secret-jwt-token"];
  assert.deepEqual(
    secrets.filter((secret) => all.includes(secret)),
    [],
  );
});

test("is as good in the dark and on a narrow window", async () => {
  const dark = await visit({ colorScheme: "dark", viewport: { width: 390, height: 780 } });
  await enter(dark);
  await dark.getByText("Choose a table.").waitFor();
  await shot("narrow-dark", dark);
  await dark.goto(`${stack.url}/studio/#/tables/public/animals`);
  await dark.getByText("3 rows").waitFor();
  await shot("narrow-dark-rows", dark);
  const wide = await dark.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  assert.ok(wide <= 0, `${wide} px too wide`);
  await dark.setViewportSize({ width: 1280, height: 800 });
  await shot("dark", dark);
  await dark.getByRole("button", { name: "Edit" }).first().click();
  await shot("dark-edit", dark);
  await dark.context().close();
});

test("forgets the key when told", async () => {
  await page.getByRole("button", { name: "Forget the key" }).click();
  await page.getByLabel("Secret key").waitFor();
  assert.equal(await page.evaluate(() => sessionStorage.length), 0);
});

test("ran nothing that was stored, and asked nobody else", async () => {
  // Nor could it have: the browser itself refuses to make markup of text.
  const markup = page.evaluate(() => void (document.body.innerHTML = "<b>bold</b>"));
  await assert.rejects(markup, /TrustedHTML/);
  problems.splice(0, problems.length, ...problems.filter((line) => !line.includes("TrustedHTML")));
  assert.equal(await page.title().then((title) => title.includes("run")), false);
  assert.deepEqual(problems, []);
});
