// Two people use Huddle in a browser, against a disposable database.

import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { promisify } from "node:util";
import { crc32, deflateSync } from "node:zlib";
import { createClient } from "@supabase/supabase-js";
import pg from "pg";
import sharp from "sharp";
import { type Browser, type Locator, type Page, chromium } from "playwright-core";
import { format, resolveConfig } from "prettier";
import { Authenticator } from "./lib/authenticator.ts";
import { startMail } from "./lib/mail.ts";
import { CLIENT, SECRET, startProvider } from "./lib/provider.ts";
import { ENCRYPTION_KEYS, type Options, S3_KEY, type Stack, freePort, start } from "./lib/stack.ts";

const run = promisify(execFile);
const root = resolve(import.meta.dirname, "..");
const shots = join(root, ".bin/huddle");
let stack: Stack;
let browser: Browser;
let ada: Page;
let bo: Page;
const problems: string[] = [];

const make = ["keys", "signing"];
const signing = execFileSync(join(root, "target/release/ferrumbase"), make).toString();
const huddle = (env: Record<string, string> = {}, options: Options = {}) =>
  start("native", {
    ...options,
    binary: join(root, "target/release/huddle"),
    migrate: join(root, "target/release/ferrumbase"),
    migrations: join(root, "examples/huddle/migrations"),
    env: {
      FERRUMBASE_ENABLE_SIGNUP: "true",
      FERRUMBASE_ENABLE_ANONYMOUS: "true",
      FERRUMBASE_HOOK_CUSTOM_ACCESS_TOKEN: "pg-functions://postgres/public/name_in_token",
      FERRUMBASE_JWT_KEYS: signing,
      FERRUMBASE_MFA_RECOVERY_CODES_ENROLL: "true",
      FERRUMBASE_MFA_RECOVERY_CODES_VERIFY: "true",
      FERRUMBASE_ENCRYPTION_KEYS: ENCRYPTION_KEYS,
      FERRUMBASE_OAUTH_SERVER_ENABLED: "true",
      FERRUMBASE_OAUTH_SERVER_AUTHORIZATION_PATH: "/consent",
      FERRUMBASE_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION: "true",
      ...env,
    },
  });

before(async () => {
  stack = await huddle({}, { functions: join(root, "examples/huddle/supabase/functions") });
  // Runners ship Chrome.
  browser = await chromium.launch({ channel: process.env.CI ? "chrome" : undefined });
  await mkdir(shots, { recursive: true });
  [ada, bo] = [await visit("Ada"), await visit("Bo")];
});
after(async () => {
  await browser?.close();
  await stack?.stop();
});

async function visit(name: string, url = stack.url) {
  const context = await browser.newContext({ viewport: { width: 1360, height: 800 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: url });
  const page = await context.newPage();
  page.on("dialog", (dialog) => dialog.accept());
  page.setDefaultTimeout(10_000);
  page.on("pageerror", (error) => problems.push(`${name}: ${error.message}`));
  page.on("console", (line) => {
    if (line.type() === "error") problems.push(`${name}: ${line.text()} ${line.location().url}`);
  });
  await page.goto(url);
  return page;
}

async function signUp(page: Page, name: string) {
  await page.getByLabel("Your name").fill(name);
  await page.getByLabel("Email").fill(`${name.toLowerCase()}@example.test`);
  await page.getByLabel("Password").fill("a long password");
  await page.getByRole("button", { name: "Create account" }).click();
}

const task = (page: Page, title: string) => page.locator(".tasks li").filter({ hasText: title });
const counted = (page: Page, count: string) => page.locator("nav").getByText(count).waitFor();
/** What a button that copies puts on the clipboard. */
const copied = async (page: Page, button: "Invite" | "Calendar" | "Digest") => {
  await page.getByRole("button", { name: button }).click();
  const what = { Invite: "Invitation", Calendar: "Calendar address", Digest: "Digest" }[button];
  await page.getByText(`${what} copied`).waitFor();
  return page.evaluate(() => navigator.clipboard.readText());
};
/** The toast, which slides in from below the window. */
const shown = (page: Page) =>
  page.waitForFunction(
    () => document.getElementById("toast")!.getBoundingClientRect().bottom < innerHeight,
  );
const sizeOf = (image: Locator) =>
  image.evaluate(async (image: HTMLImageElement) => {
    await image.decode();
    return [image.naturalWidth, image.naturalHeight];
  });
const shot = (page: Page, name: string) => page.screenshot({ path: join(shots, `${name}.png`) });

/** Must stay text. */
const MARKUP = "Pack <img src=x onerror=document.title=1>";

test("starts a list and puts tasks on it", async () => {
  await signUp(ada, "Ada");
  await ada.getByText("Hello, Ada").waitFor();
  await ada.getByLabel("New list").fill("Trip to Rome");
  await ada.getByLabel("New list").press("Enter");
  await ada.getByLabel("New list").press("Enter");
  await ada.getByRole("heading", { name: "Trip to Rome" }).waitFor();
  for (const title of ["Book a train", "Find a flat near Testaccio", MARKUP]) {
    await ada.getByLabel("New task").fill(title);
    await ada.getByRole("button", { name: "Add", exact: true }).click();
    await task(ada, title).waitFor();
  }
  await counted(ada, "0/3");
});

test("gives a task notes, a day, somebody and a photo", async () => {
  await ada.getByRole("button", { name: "Book a train" }).click();
  await ada
    .getByLabel("Photo")
    .setInputFiles({ name: "map.png", mimeType: "image/png", buffer: png(600, 400) });
  await ada.getByText("Photo added").waitFor();
  await ada.getByLabel("Notes").fill("Before the prices go up");
  await ada.getByLabel("Due").fill("2027-03-01");
  await ada.getByRole("combobox", { name: "For" }).selectOption("Ada");
  await ada.getByRole("button", { name: "Save" }).click();
  await task(ada, "Book a train").getByText("2027-03-01").waitFor();
  // A square cut to size on the list, and the picture as it is in the task.
  assert.deepEqual(await sizeOf(task(ada, "Book a train").locator("img")), [96, 96]);
  await ada.getByRole("button", { name: "Book a train" }).click();
  const whole = ada.getByRole("link", { name: "The whole photo" });
  assert.deepEqual(await sizeOf(whole.locator("img")), [600, 400]);
  await shot(ada, "photo");
  await ada.getByRole("button", { name: "Cancel" }).click();
  await ada.getByRole("button", { name: "Mine" }).click();
  await task(ada, "Find a flat").waitFor({ state: "detached" });
  assert.equal(await ada.locator('.tasks li .avatar[title="Ada"]').count(), 1);
  await ada.getByRole("button", { name: "Open" }).click();
  await task(ada, "Find a flat").waitFor();
});

test("goes on with a large photo where it was interrupted", async () => {
  const directory = await mkdtemp(join(tmpdir(), "huddle-"));
  const file = join(directory, "wall.png");
  await writeFile(file, await noise(2000, 1500));
  const { size } = await stat(file);
  assert.ok(size > 6 * MIB && size < 25e6, `${size}`);
  const sent: string[] = [];
  ada.on("request", (request) => {
    if (!request.url().includes("/upload/resumable")) return;
    sent.push(`${request.method()} ${request.headers()["upload-offset"] ?? ""}`.trim());
  });
  const choose = async () => {
    await ada.getByRole("button", { name: "Find a flat" }).click();
    // Not the one of the dialog before, which is still there though closed.
    await ada.getByRole("dialog").getByLabel("Photo").setInputFiles(file);
  };
  // The first piece arrives, and then the connection is gone.
  const pieces = "**/upload/resumable/*";
  await ada.route(pieces, (route) => route.abort());
  await choose();
  const progress = ada.getByLabel("Sent so far");
  await ada.waitForFunction(() => (document.querySelector("progress")?.value ?? 0) > 0.5);
  await progress.waitFor();
  await shot(ada, "sending");
  await ada.reload();
  await ada.unroute(pieces);
  assert.equal(sent[0], "POST");
  sent.length = 0;
  problems.splice(0, problems.length, ...problems.filter((line) => !/ERR_FAILED/.test(line)));

  await choose();
  await ada.getByText("Photo added").waitFor();
  assert.deepEqual(sent, ["HEAD", `PATCH ${6 * MIB}`]);
  assert.equal(await progress.isVisible(), false);
  await ada.getByRole("button", { name: "Cancel" }).click();
  assert.deepEqual(await sizeOf(task(ada, "Find a flat").locator("img")), [96, 96]);
  // The dialog has a field of the same name, which had the focus.
  assert.equal(await ada.getByLabel("New task").inputValue(), "");
  await shot(ada, "sent");
  await rm(directory, { recursive: true });
});

test("has its photos backed up over S3, each once", async () => {
  const directory = await mkdtemp(join(tmpdir(), "huddle-backup-"));
  const backUp = async () => {
    const env = {
      ...process.env,
      FERRUMBASE_PUBLIC_URL: stack.url,
      FERRUMBASE_S3_ACCESS_KEY_ID: S3_KEY.accessKeyId,
      FERRUMBASE_S3_SECRET_ACCESS_KEY: S3_KEY.secretAccessKey,
    };
    const script = join(root, "examples/huddle/backup.ts");
    const { stdout } = await promisify(execFile)(process.execPath, [script, directory], { env });
    return stdout.trim();
  };
  assert.deepEqual([await backUp(), await backUp()], ["2 photos copied", "0 photos copied"]);
  const files = await readdir(directory, { recursive: true, withFileTypes: true });
  const photos = files.filter((file) => file.isFile());
  const sizes = photos.map(async ({ parentPath, name }) => {
    const { width, height } = await sharp(join(parentPath, name)).metadata();
    return `${width}x${height}`;
  });
  assert.deepEqual((await Promise.all(sizes)).sort(), ["2000x1500", "600x400"]);
  await rm(directory, { recursive: true });
});

test("lets somebody in by invitation, and nobody without one", async () => {
  await signUp(bo, "Bo");
  await bo.getByRole("heading", { name: "Start a list" }).waitFor();
  assert.equal(await bo.locator("nav .list").count(), 0);
  await bo.goto(`${stack.url}/#join=${"0".repeat(32)}`);
  await bo.getByText("no longer good").waitFor();
  await bo.goto(await copied(ada, "Invite"));
  await task(bo, "Book a train").locator("img").waitFor();
  assert.equal(await bo.locator(".people .avatar").count(), 2);
});

test("shows one what the other did", async () => {
  await task(bo, "Find a flat").getByRole("checkbox").check();
  await counted(bo, "1/3");
  await bo.getByRole("button", { name: MARKUP }).click();
  await bo.getByLabel("Comment").fill("One bag each?");
  await bo.getByLabel("Comment").press("Enter");
  await bo.getByRole("button", { name: "Cancel" }).click();
  // Nobody reloads anything.
  await counted(ada, "1/3");
  assert.equal(await task(ada, "Find a flat").count(), 0);
  await task(ada, MARKUP).getByText("1 comment").waitFor();
  await ada.getByRole("button", { name: MARKUP }).click();
  await ada.getByText("One bag each?").waitFor();
  for (const change of ["UPDATE tasks", "INSERT comments"])
    await ada.getByText(change, { exact: true }).first().waitFor();
  // The page redraws behind the dialog, and leaves alone what is typed in either.
  await ada.getByLabel("Task", { exact: true }).fill("Half a title");
  await task(bo, "Book a train").getByRole("checkbox").check();
  await counted(ada, "2/3");
  await task(bo, "Book a train").waitFor({ state: "detached" });
  await bo.getByRole("button", { name: "All" }).click();
  await task(bo, "Book a train").getByRole("checkbox").uncheck();
  await counted(ada, "1/3");
  await bo.getByRole("button", { name: "Open" }).click();
  assert.equal(await ada.getByLabel("New task").inputValue(), "");
  assert.equal(await ada.getByLabel("Task", { exact: true }).inputValue(), "Half a title");
  await ada.getByRole("button", { name: "Cancel" }).click();
  await shot(ada, "list");
});

test("shows who is here and who is typing", async () => {
  const here = (page: Page) => page.locator(".people .avatar:not(.away)");
  await here(ada).nth(1).waitFor();
  await here(bo).nth(1).waitFor();
  await ada.getByLabel("New list").fill("Half a na");
  await bo.getByLabel("New task").pressSequentially("Ice");
  await ada.getByText("Bo typing…").waitFor();
  await shot(ada, "live");
  await task(bo, "Book a train").getByRole("checkbox").check();
  await counted(ada, "2/3");
  await task(bo, "Book a train").waitFor({ state: "detached" });
  await bo.getByRole("button", { name: "All" }).click();
  await task(bo, "Book a train").getByRole("checkbox").uncheck();
  await counted(ada, "1/3");
  assert.equal(await ada.getByLabel("New list").inputValue(), "Half a na");
  await ada.getByText("Bo typing…").waitFor({ state: "detached" });
  await bo.goto("about:blank");
  await ada.locator(".people .avatar.away").waitFor();
  assert.equal(await here(ada).count(), 1);
  await bo.goto(stack.url);
  await here(ada).nth(1).waitFor();
});

test("searches, and hands the list to a calendar", async () => {
  await ada.getByLabel("Search").fill("prices");
  await task(ada, MARKUP).waitFor({ state: "detached" });
  assert.equal(await ada.locator(".tasks li").count(), 1);
  const feed = await fetch(await copied(ada, "Calendar"));
  assert.match(await feed.text(), /DTSTART;VALUE=DATE:20270301\r\nSUMMARY:Book a train/);
  const saving = ada.waitForEvent("download");
  await ada.getByRole("button", { name: "CSV" }).click();
  const csv = await readFile(await (await saving).path(), "utf8");
  assert.match(csv, /^title,notes,done,due\nBook a train,Before the prices go up,f,2027-03-01\n/);
});

test("shows what is next on every list, in one request", async () => {
  await ada.getByLabel("Search").fill("");
  await task(ada, MARKUP).waitFor();
  await ada.getByLabel("New list").fill("Garden");
  await ada.getByLabel("New list").press("Enter");
  await ada.getByRole("heading", { name: "Garden" }).waitFor();
  await ada.getByLabel("New task").fill("Prune the roses");
  await ada.getByLabel("New task").press("Enter");
  await task(ada, "Prune the roses").waitFor();
  await ada.getByRole("button", { name: "Overview" }).click();
  const card = (list: string) => ada.locator("article").filter({ hasText: list });
  await card("Garden").getByText("1 to do, 0 for you").waitFor();
  await card("Trip to Rome").getByText("2 to do, 1 for you").waitFor();
  const next = ["Book a train 2027-03-01", MARKUP];
  assert.deepEqual(await card("Trip to Rome").locator("li").allInnerTexts(), next);
  assert.equal(await card("Trip to Rome").locator(".avatar").count(), 2);
  assert.equal(await ada.locator("#calls li").filter({ hasText: "Overview" }).count(), 1);
  await shot(ada, "overview");
  await card("Trip to Rome").getByRole("button").click();
  await task(ada, "Book a train").waitFor();
});

/** Somebody at the channels without the page. */
async function listener(name: string) {
  const db = createClient(stack.url, stack.publishableKey, { auth: { persistSession: false } });
  const user = { email: `${name}@example.test`, password: "a long password" };
  if ((await db.auth.signInWithPassword(user)).error) {
    assert.equal((await db.auth.signUp(user)).error, null);
  }
  const heard: string[] = [];
  const join = (room: string) =>
    new Promise<void>((done, fail) => {
      const channel = db.channel(room, { config: { private: true } });
      channel.on("broadcast", { event: "*" }, ({ event }) => void heard.push(event));
      channel.subscribe((status, error) => {
        if (status === "SUBSCRIBED") done();
        if (status !== "CHANNEL_ERROR") return;
        void channel.unsubscribe();
        fail(error);
      });
    });
  return { join, heard, leave: () => db.realtime.disconnect() };
}

test("puts somebody out for good", async () => {
  const admin = createClient(stack.url, stack.secretKey, { auth: { persistSession: false } });
  const room = async () =>
    `list:${(await admin.from("lists").select("room").eq("name", "Trip to Rome").single()).data!.room}`;
  const refused = /You do not have permissions to read/;
  const [inside, outside] = [await listener("bo"), await listener("eve")];
  const old = await room();
  await inside.join(old);
  await assert.rejects(outside.join(old), refused);

  const invitation = await copied(ada, "Invite");
  // Bo's page is told of the new invitation and of the removal, at once, and must find out though it cannot look yet.
  const lists = "**/rest/v1/lists?*";
  await bo.route(lists, (route) => route.fulfill({ status: 500, json: {} }), { times: 2 });
  await ada.getByRole("button", { name: "Remove Bo" }).click();
  await bo.getByRole("heading", { name: "Start a list" }).waitFor();
  problems.splice(0, problems.length, ...problems.filter((line) => !/ 500 .*lists/.test(line)));
  await bo.goto(invitation);
  await bo.getByText("no longer good").waitFor();
  assert.equal(await bo.locator("nav .list").count(), 0);
  // Still in the old channel, under a token good for an hour, but nothing is said there any more.
  await ada.getByRole("button", { name: "Remove Bo" }).waitFor({ state: "detached" });
  await ada.locator(".people .avatar:not(.away)").waitFor();
  assert.deepEqual([...new Set(inside.heard.splice(0))], ["changed"]);
  await ada.getByLabel("New task").fill("Buy sun cream");
  await ada.getByRole("button", { name: "Add", exact: true }).click();
  await task(ada, "Buy sun cream").waitFor();
  assert.notEqual(await room(), old);
  await assert.rejects(inside.join(await room()), refused);
  assert.deepEqual(inside.heard, []);
  await Promise.all([inside.leave(), outside.leave()]);
  await admin.from("tasks").delete().eq("title", "Buy sun cream");
  await task(ada, "Buy sun cream").waitFor({ state: "detached" });

  // What Bo said is still there to read.
  await ada.getByRole("button", { name: MARKUP }).click();
  await ada.getByText("One bag each?").waitFor();
  await ada.getByRole("button", { name: "Cancel" }).click();
  assert.equal(await ada.title(), "Huddle");
});

test("sums a list up for a chat, for its members only", async () => {
  // Fetching what the function imports can take the first call a while.
  ada.setDefaultTimeout(60_000);
  const digest = await copied(ada, "Digest");
  ada.setDefaultTimeout(10_000);
  const [summary, ...parts] = digest.split("\n");
  assert.equal(summary, "Trip to Rome: 2 to do");
  const late = new Date().toISOString().slice(0, 10) > "2027-03-01";
  const train = [late ? "Late:" : "Next:", "- Book a train, 2027-03-01, Ada"];
  const pack = ["Nobody's yet:", `- ${MARKUP}`];
  assert.deepEqual(parts, late ? [...train, ...pack] : [...pack, ...train]);
  await shown(ada);
  await shot(ada, "digest");

  const token = (page: Page) =>
    page.evaluate(() => {
      const key = Object.keys(localStorage).find((key) => key.endsWith("-auth-token"))!;
      return JSON.parse(localStorage.getItem(key)!).access_token as string;
    });
  const ask = async (path: string, page: Page, init: RequestInit = {}) => {
    const headers = { apikey: stack.publishableKey, Authorization: `Bearer ${await token(page)}` };
    return fetch(`${stack.url}${path}`, { ...init, headers });
  };
  const [{ id }] = await (await ask("/rest/v1/lists?select=id&name=like.Trip*", ada)).json();
  const body = JSON.stringify({ list: id });
  assert.equal((await ask("/functions/v1/digest", ada, { method: "POST", body })).status, 200);
  const refused = await ask("/functions/v1/digest", bo, { method: "POST", body });
  assert.deepEqual([refused.status, await refused.json()], [404, { message: "No such list" }]);
});

test("clears away at night what was done long ago", async () => {
  await ada.getByRole("button", { name: "All" }).click();
  await ada.getByLabel("New task").fill("Old news");
  await ada.getByRole("button", { name: "Add", exact: true }).click();
  await ada.getByRole("button", { name: "Old news" }).click();
  const photo = { name: "news.png", mimeType: "image/png", buffer: png(60, 40) };
  await ada.getByRole("dialog").getByLabel("Photo").setInputFiles(photo);
  await ada.getByText("Photo added").waitFor();
  await ada.getByRole("button", { name: "Cancel" }).click();
  await task(ada, "Old news").getByRole("checkbox").check();
  await ada.locator(".tasks li.done", { hasText: "Old news" }).waitFor();
  const database = new pg.Client(stack.databaseUrl);
  await database.connect();
  await database.query(`
    set session_replication_role = replica;
    update public.tasks set done_at = now() - interval '91 days' where title = 'Old news';
    set session_replication_role = default;
    select cron.alter_job(jobid, schedule := '1 seconds') from cron.job where jobname = 'tidy'`);
  const count = async (table: string) =>
    (await database.query(`select count(*)::int n from ${table}`)).rows[0].n as number;
  const photos = await count("storage.objects");
  while ((await count("pgmq.q_photos")) === 0) await new Promise((done) => setTimeout(done, 100));
  // Its photo goes next, and is not asked for again.
  await database.query(`
    select cron.alter_job(jobid, schedule := '1 seconds') from cron.job where jobname = 'photos'`);
  while ((await count("storage.objects")) === photos)
    await new Promise((done) => setTimeout(done, 100));
  assert.equal(await count("storage.objects"), photos - 1);
  await database.end();
  await ada.reload();
  await ada.getByRole("button", { name: "All" }).click();
  await task(ada, "Find a flat").waitFor();
  assert.equal(await task(ada, "Old news").count(), 0);
  await ada.getByRole("button", { name: "Open" }).click();
});

test("signs out, and in again", async () => {
  await ada.getByRole("button", { name: "Sign out" }).click();
  await ada.getByLabel("Email").fill("ada@example.test");
  assert.deepEqual(problems.splice(0), []);
  await ada.getByLabel("Password").fill("not it at all");
  await ada.getByRole("button", { name: "Sign in" }).click();
  await ada.getByText("Invalid login credentials").waitFor();
  const [refusal, ...others] = problems.splice(0);
  assert.match(refusal, /status of 400/);
  assert.deepEqual(others, []);
  await ada.getByLabel("Password").fill("a long password");
  await ada.getByRole("button", { name: "Sign in" }).click();
  await task(ada, "Book a train").waitFor();
});

/** Somebody who follows an invitation as a guest, and then asks to keep the account. */
async function guest(page: Page, name: string, invitation: string, list: string, by?: string) {
  await page.goto(invitation);
  await page.getByLabel("Your name").fill(name);
  await page.getByRole("button", { name: "Look around as a guest" }).click();
  await page.getByRole("heading", { name: list }).waitFor();
  assert.equal(await page.getByRole("button", { name: /^Remove / }).count(), 0);
  await page.getByRole("button", { name: "Keep this account" }).click();
  if (by) {
    await shot(page, `guest-${name.toLowerCase()}`);
    return page.getByRole("button", { name: `Keep it with ${by}` }).click();
  }
  await page.getByLabel("Email").fill(`${name.toLowerCase()}@example.test`);
  await page.getByLabel("Password").fill("a long password");
  await shot(page, `guest-${name.toLowerCase()}`);
  await page.getByRole("button", { name: "Keep it", exact: true }).click();
}

test("lets a guest follow an invitation, and stay", async () => {
  const di = await visit("Di");
  await guest(di, "Di", await copied(ada, "Invite"), "Trip to Rome");
  await di.getByText("The account is yours.").waitFor();
  assert.equal(await di.getByRole("button", { name: "Keep this account" }).count(), 0);
  await di.getByLabel("New task").fill("Learn some Italian");
  await di.getByRole("button", { name: "Add", exact: true }).click();
  await task(ada, "Learn some Italian").waitFor();
  await di.getByRole("button", { name: "Sign out" }).click();
  await di.getByLabel("Email").fill("di@example.test");
  await di.getByLabel("Password").fill("a long password");
  await di.getByRole("button", { name: "Sign in" }).click();
  await task(di, "Learn some Italian").waitFor();
  await di.locator('.people .avatar[title="Di"]').waitFor();
});

test("asks whoever has an authenticator for its code", async () => {
  const flo = await visit("Flo");
  await signUp(flo, "Flo");
  await flo.getByLabel("New list").fill("Birthday");
  await flo.getByRole("button", { name: "Add list" }).click();
  await flo.getByRole("heading", { name: "Birthday" }).waitFor();
  const phone = await visit("Flo's phone");
  await phone.getByLabel("Email").fill("flo@example.test");
  await phone.getByLabel("Password").fill("a long password");
  await phone.getByRole("button", { name: "Sign in" }).click();
  await phone.getByRole("heading", { name: "Birthday" }).waitFor();
  await flo.getByRole("button", { name: "Account" }).click();
  await flo.getByRole("button", { name: "Set one up" }).click();
  const picture = flo.getByAltText("QR code");
  await picture.waitFor();
  assert.ok(await picture.evaluate((image: HTMLImageElement) => image.decode().then(() => image.naturalWidth > 100))); // prettier-ignore
  const app = new Authenticator((await flo.locator(".secret").textContent())!);
  await flo.getByLabel("Code").fill(await app.code());
  await shot(flo, "authenticator");
  await flo.getByRole("button", { name: "Turn it on" }).click();
  await flo.getByText("signing in takes a code").waitFor();
  await flo.getByRole("heading", { name: "Recovery codes" }).waitFor();
  const codes = await flo.locator(".codes code").allTextContents();
  assert.equal(new Set(codes).size, 10);
  await shot(flo, "recovery");
  await flo.getByRole("button", { name: "I have them" }).click();
  // Its session has ended, and it says so rather than show nothing.
  assert.deepEqual(problems.splice(0), []);
  await phone.reload();
  await phone.getByRole("button", { name: "Sign in" }).waitFor();
  await phone.context().close();
  assert.deepEqual(
    problems.splice(0).filter((line) => !line.includes("status of 403")),
    [],
  );

  const signIn = async () => {
    await flo.getByRole("button", { name: "Sign out" }).click();
    await flo.getByLabel("Email").fill("flo@example.test");
    await flo.getByLabel("Password").fill("a long password");
    await flo.getByRole("button", { name: "Sign in" }).click();
  };
  await signIn();
  await flo.getByText("Your authenticator shows a code").waitFor();
  await shot(flo, "code");
  assert.equal(await flo.locator("nav").count(), 0);
  assert.deepEqual(problems.splice(0), []);
  await flo.getByLabel("Code").fill(app.wrong());
  await flo.getByRole("button", { name: "Go on" }).click();
  await flo.getByText("Invalid TOTP code entered").waitFor();
  const [refusal, ...others] = problems.splice(0);
  assert.match(refusal, /status of 422/);
  assert.deepEqual(
    others.filter((line) => !line.includes("Invalid TOTP code")),
    [],
  );
  await flo.getByLabel("Code").fill(await app.code());
  await flo.getByRole("button", { name: "Go on" }).click();
  await flo.getByRole("heading", { name: "Birthday" }).waitFor();

  // Without it, a code she wrote down, spaces and all.
  await signIn();
  await flo.getByLabel("Code").fill(codes[0].replace(/(.{4})/g, "$1 "));
  await flo.getByRole("button", { name: "Go on" }).click();
  await flo.getByRole("heading", { name: "Birthday" }).waitFor();

  await flo.getByRole("button", { name: "Account" }).click();
  await flo.getByText("You have 9 recovery codes left.").waitFor();
  const off = flo.getByRole("button", { name: "Turn it off" });
  await off.waitFor();
  await shot(flo, "account");
  await off.click();
  await flo.getByText("takes your password alone").waitFor();
  await signIn();
  await flo.getByRole("heading", { name: "Birthday" }).waitFor();
});

test("lets somebody in with a passkey", async () => {
  const port = await freePort();
  // Browsers have none for an address without a name.
  const site = `http://localhost:${port}`;
  const env = { FERRUMBASE_PUBLIC_URL: site, FERRUMBASE_SITE_URL: site };
  const other = await huddle({ ...env, FERRUMBASE_ENABLE_PASSKEYS: "true" }, { port });
  try {
    const eve = await visit("Eve", site);
    const devtools = await eve.context().newCDPSession(eve);
    await devtools.send("WebAuthn.enable");
    const { authenticatorId } = await devtools.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        ...{ protocol: "ctap2", transport: "internal", automaticPresenceSimulation: true },
        ...{ hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
      },
    });
    await signUp(eve, "Eve");
    await eve.getByLabel("New list").fill("Plants");
    await eve.getByRole("button", { name: "Add list" }).click();
    await eve.getByRole("heading", { name: "Plants" }).waitFor();
    await eve.getByRole("button", { name: "Account" }).click();
    await eve.getByRole("button", { name: "Add a passkey" }).click();
    await eve.getByRole("button", { name: "Remove Passkey" }).waitFor();
    await shot(eve, "passkeys");
    const { credentials } = await devtools.send("WebAuthn.getCredentials", { authenticatorId });
    assert.deepEqual([credentials.length, credentials[0].rpId], [1, "localhost"]);
    await eve.getByRole("button", { name: "Close" }).click();
    await eve.getByRole("button", { name: "Sign out" }).click();
    await eve.getByRole("button", { name: "Sign in with a passkey" }).waitFor();
    await shot(eve, "sign-in-passkey");

    // Whoever holds the device and is not its owner gets nowhere.
    assert.deepEqual(problems.splice(0), []);
    const known = (isUserVerified: boolean) =>
      devtools.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified });
    await known(false);
    await eve.getByRole("button", { name: "Sign in with a passkey" }).click();
    await eve.getByText(/not allowed/).waitFor();
    assert.equal(await eve.locator("nav").count(), 0);
    problems.splice(0);
    await known(true);
    await eve.getByRole("button", { name: "Sign in with a passkey" }).click();
    await eve.getByRole("heading", { name: "Plants" }).waitFor();

    await eve.getByRole("button", { name: "Account" }).click();
    await eve.getByRole("button", { name: "Remove Passkey" }).click();
    await eve.getByRole("button", { name: "Remove Passkey" }).waitFor({ state: "detached" });
    await eve.context().close();
  } finally {
    await other.stop();
  }
});

test("lets somebody in by mail alone", async () => {
  const mail = await startMail();
  const port = await freePort();
  const site = `http://127.0.0.1:${port}`;
  const mailing = {
    FERRUMBASE_SITE_URL: site,
    FERRUMBASE_SMTP_URL: `smtp://127.0.0.1:${mail.port}?tls=none`,
    FERRUMBASE_MAIL_FROM: "Huddle <huddle@example.test>",
  };
  const other = await huddle(mailing, { port });
  try {
    const cy = await visit("Cy", site);
    const welcome = cy.getByRole("heading", { name: "Start a list" });
    await signUp(cy, "Cy");
    await cy.getByText("Check your mail to confirm the address.").waitFor();
    await shown(cy);
    assert.equal(await welcome.count(), 0);
    await shot(cy, "mail");
    const confirmation = await mail.next("cy@example.test");
    assert.equal(confirmation.subject, "Confirm your email address");
    await cy.goto(confirmation.link.href);
    await welcome.waitFor();

    await cy.getByRole("button", { name: "Sign out" }).click();
    await cy.getByLabel("Email").fill("cy@example.test");
    await cy.getByRole("button", { name: "Mail me a link" }).click();
    await cy.getByText("Check your mail for the link.").waitFor();
    const link = await mail.next("cy@example.test", 2);
    assert.equal(link.subject, "Your sign-in link");
    await cy.goto(link.link.href);
    await cy.getByLabel("New list").fill("Groceries");
    await cy.getByRole("button", { name: "Add list" }).click();
    await cy.getByRole("heading", { name: "Groceries" }).waitFor();
    // Named as at sign-up, so the account is the same.
    await cy.locator('.people .avatar[title="Cy"]').waitFor();
    // This server has no Deno, so the digest is the one in Rust.
    await cy.getByLabel("New task").fill("Milk");
    await cy.getByRole("button", { name: "Add", exact: true }).click();
    await task(cy, "Milk").waitFor();
    const digest = "Groceries: 1 to do\nNobody's yet:\n- Milk";
    assert.equal(await copied(cy, "Digest"), digest);
    await shot(cy, "mailed");

    const ed = await visit("Ed", site);
    await guest(ed, "Ed", await copied(cy, "Invite"), "Groceries");
    await ed.getByText("Check your mail to confirm the address.").waitFor();
    const keep = ed.getByRole("button", { name: "Keep this account" });
    assert.equal(await keep.count(), 1);
    await ed.goto((await mail.next("ed@example.test")).link.href);
    await ed.getByRole("heading", { name: "Groceries" }).waitFor();
    await keep.waitFor({ state: "detached" });
    await shot(ed, "member");
    // Left open, they would look for a server that is gone.
    await Promise.all([cy, ed].map((page) => page.context().close()));
  } finally {
    await other.stop();
    await mail.stop();
  }
});

test("lets somebody in whom another provider knows", async () => {
  const provider = await startProvider();
  const port = await freePort();
  const site = `http://127.0.0.1:${port}`;
  const other = await huddle(
    {
      FERRUMBASE_SITE_URL: site,
      FERRUMBASE_ENABLE_MANUAL_LINKING: "true",
      FERRUMBASE_OAUTH_PROVIDERS: "github",
      FERRUMBASE_OAUTH_GITHUB_CLIENT_ID: CLIENT,
      FERRUMBASE_OAUTH_GITHUB_CLIENT_SECRET: SECRET,
      FERRUMBASE_OAUTH_GITHUB_URL: `${provider.url}/github`,
    },
    { port },
  );
  try {
    provider.add({ name: "Gil" });
    provider.add({ name: "Hal" });
    provider.add({ name: "Nobody", email: undefined });
    const gil = await visit("Gil", site);
    const button = gil.getByRole("button", { name: "Sign in with GitHub" });
    await button.waitFor();
    await shot(gil, "provider");
    await button.click();
    await gil.getByRole("link", { name: "Continue as Nobody" }).click();
    await gil.getByText("Error getting user email from external provider").waitFor();
    await button.click();
    await gil.getByRole("link", { name: "Continue as Gil" }).click();
    await gil.getByLabel("New list").fill("Picnic");
    await gil.getByRole("button", { name: "Add list" }).click();
    await gil.getByRole("heading", { name: "Picnic" }).waitFor();
    await gil.locator('.people .avatar[title="Gil"]').waitFor();
    // Neither the session nor the provider's token stays in the address.
    assert.doesNotMatch(gil.url(), /token/);
    await shot(gil, "provided");

    // The same button is there for a guest who stays.
    const hal = await visit("Hal", site);
    await guest(hal, "Hal", await copied(gil, "Invite"), "Picnic", "GitHub");
    await hal.getByRole("link", { name: "Continue as Hal" }).click();
    await hal.getByRole("heading", { name: "Picnic" }).waitFor();
    const keep = hal.getByRole("button", { name: "Keep this account" });
    await keep.waitFor({ state: "detached" });
    await Promise.all([gil, hal].map((page) => page.context().close()));
  } finally {
    await other.stop();
    provider.stop();
  }
});

test("lets another application read somebody's lists, once they agree", async () => {
  const port = await freePort();
  const site = `http://127.0.0.1:${port}`;
  const home = await freePort();
  const other = await huddle({ FERRUMBASE_SITE_URL: `http://127.0.0.1:${home}` }, { port: home });
  const env = { ...process.env, PORT: String(port) };
  const script = join(root, "examples/huddle/postcard.ts");
  const postcard = spawn(process.execPath, [script, other.url], {
    env,
    stdio: ["ignore", "pipe", "inherit"],
  });
  try {
    await once(postcard.stdout, "data");
    const ivy = await visit("Ivy", site);
    await ivy.getByRole("link", { name: "Sign in with Huddle" }).click();
    // First she has to come in herself.
    await signUp(ivy, "Ivy");
    await ivy.getByRole("heading", { name: "Let Postcard in?" }).waitFor();
    await ivy.getByText("all on them and your account").waitFor();
    await shot(ivy, "consent");
    await ivy.getByRole("button", { name: "No" }).click();
    await ivy.getByText("User denied the request").waitFor();
    assert.deepEqual(
      problems.splice(0).filter((line) => !line.includes("status of 400")),
      [],
    );

    await ivy.goto(other.url);
    await ivy.getByLabel("New list").fill("Garden");
    await ivy.getByRole("button", { name: "Add list" }).click();
    await ivy.getByRole("heading", { name: "Garden" }).waitFor();
    await ivy.getByLabel("New task").fill("Water <b>the</b> roses");
    await ivy.getByRole("button", { name: "Add", exact: true }).click();
    await task(ivy, "roses").waitFor();
    await ivy.goto(site);
    await ivy.getByRole("link", { name: "Sign in with Huddle" }).click();
    await ivy.getByRole("button", { name: "Let it in" }).click();
    await ivy.getByText("Dear Ivy,").waitFor();
    await ivy.getByText("Water <b>the</b> roses, for Garden").waitFor();
    await shot(ivy, "postcard");

    await ivy.goto(other.url);
    await ivy.getByRole("button", { name: "Account" }).click();
    await ivy.getByText("Postcard, since").waitFor();
    await shot(ivy, "applications");
    await ivy.getByRole("button", { name: "Shut out" }).click();
    await ivy.getByText("Postcard is shut out.").waitFor();
    assert.equal(await ivy.getByText("Postcard, since").count(), 0);
    await ivy.context().close();
  } finally {
    postcard.kill();
    await other.stop();
  }
});

test("has the types of its database", async () => {
  const env = { ...process.env, ADMIN_DATABASE_URL: stack.databaseUrl };
  const types = ["gen", "types", "typescript"];
  const { stdout } = await run(join(root, "target/release/ferrumbase"), types, { env });
  const file = join(root, "examples/huddle/supabase/database.types.ts");
  const current = await format(stdout, { ...(await resolveConfig(file)), parser: "typescript" });
  if (process.env.RECORD) await writeFile(file, current);
  assert.equal(await readFile(file, "utf8"), current, "RECORD=1 pnpm run compat:huddle writes it");
});

test("asks for nothing that fails", () => assert.deepEqual(problems, []));

const MIB = 1024 * 1024;

/** A picture that does not compress. */
function noise(width: number, height: number) {
  const pixels = Buffer.alloc(width * height * 3);
  for (let i = 0; i < pixels.length; i++) {
    const across = ((i / 3) % width) / width;
    pixels[i] = (i % 3 === 0 ? across * 160 : 60) + Math.random() * 90;
  }
  return sharp(pixels, { raw: { width, height, channels: 3 } })
    .png()
    .toBuffer();
}

/** A picture of a gradient. */
function png(width: number, height: number): Buffer {
  const rows = Buffer.alloc((width * 3 + 1) * height);
  for (let y = 0; y < height; y++)
    for (let x = 0; x < width; x++)
      rows.set([(x * 255) / width, (y * 255) / height, 140], y * (width * 3 + 1) + 1 + x * 3);
  const head = Buffer.alloc(13);
  head.writeUInt32BE(width);
  head.writeUInt32BE(height, 4);
  head.set([8, 2, 0, 0, 0], 8);
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const parts = [
    part("IHDR", head),
    part("IDAT", deflateSync(rows)),
    part("IEND", Buffer.alloc(0)),
  ];
  return Buffer.concat([signature, ...parts]);
}
function part(kind: string, data: Buffer): Buffer {
  const body = Buffer.concat([Buffer.from(kind), data]);
  const [length, sum] = [Buffer.alloc(4), Buffer.alloc(4)];
  length.writeUInt32BE(data.length);
  sum.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, sum]);
}
