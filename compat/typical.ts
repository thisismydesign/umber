// What an application's users typically do, for `scripts/build-release.sh` to record: people sign in to Huddle, read
// their lists, change a few things and hear of what others change. `node compat/typical.ts <directory>`
//
// The shares are a judgement, not anybody's traffic. They only need to tell what is busy from what is not. The requests
// are Huddle's and not those of `bench/`, or the benchmarks would measure how well they were learnt.

import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { createClient } from "@supabase/supabase-js";
import sharp from "sharp";
import { ENCRYPTION_KEYS, type Stack, start } from "./lib/stack.ts";
import { EthereumWallet } from "./lib/wallet.ts";

const HUDDLE = resolve(import.meta.dirname, "../examples/huddle");
const PEOPLE = 12;
const TASKS = 40;
const SECONDS = 20;
const SMALL = { transform: { width: 96, height: 96, resize: "cover" as const } };
const OVERVIEW = `query Overview($me: UUID!) {
  listsCollection(orderBy: [{ created_at: AscNullsLast }]) {
    edges { node {
      id name
      open: tasksCollection(first: 3, filter: { done: { eq: false } }, orderBy: [{ due: AscNullsLast }]) {
        totalCount edges { node { id title due } }
      }
      mine: tasksCollection(filter: { done: { eq: false }, assignee: { eq: $me } }) { totalCount }
    } }
  }
}`;

const [directory] = parseArgs({ allowPositionals: true }).positionals;
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

type Answer = { data: unknown; error: unknown };
async function ok<A extends Answer>(asked: PromiseLike<A>) {
  const { data, error } = await asked;
  if (error) throw error;
  return data as NonNullable<Extract<A, { error: null }>["data"]>;
}

async function fetched(address: string, init?: RequestInit) {
  const response = await fetch(address, init);
  if (!response.ok) throw new Error(`${address}: ${response.status} ${await response.text()}`);
  return response.arrayBuffer();
}

const photo =
  await sharp({
  create: { width: 1600, height: 1200, channels: 3, background: "teal", noise: { type: "gaussian", mean: 128, sigma: 30 } },
}) // prettier-ignore
    .jpeg({ quality: 80 })
    .toBuffer();
const file = new Blob([new Uint8Array(photo)], { type: "image/jpeg" });

/** In the order in which an application comes to need them; each is recorded with those before it. */
const PARTS = ["start", "accounts", "rows", "files", "everything"] as const;
type Part = (typeof PARTS)[number];

/** Somebody who does as much as `most` says, with a list and a photo of their own; and how to have them do it again. */
async function person(stack: Stack, number: number, most: Part) {
  const does = (part: Part) => PARTS.indexOf(part) <= PARTS.indexOf(most);
  const auth = { persistSession: false, autoRefreshToken: false };
  const db = createClient(stack.url, stack.publishableKey, { auth });
  const login = { email: `person-${number}@example.test`, password: "a long password" };
  const { user } = await ok(db.auth.signUp({ ...login, options: { data: { name: "Ada" } } }));
  const me = user!.id;
  const accounts = async (count: number) => {
    await ok(db.auth.refreshSession());
    if (count % 4 === 0) await ok(db.auth.signInWithPassword(login));
  };
  if (!does("rows")) return { visit: accounts, leave: async () => {} };

  const list = await ok(
    db
      .from("lists")
      .insert({ name: `List ${number}` })
      .select()
      .single(),
  );
  const titles = Array.from({ length: TASKS }, (_, n) => ({
    list_id: list.id,
    title: `Task ${n}`,
    notes: "Something to remember, as long as such things are.",
    due: n % 3 ? "2027-01-01" : null,
    assignee: n % 2 ? me : null,
  }));
  const tasks = await ok(db.from("tasks").insert(titles).select("id"));
  const page = () =>
    Promise.all([
      ok(
        db
          .from("tasks")
          .select("*,assigned:profiles!assignee(name),comments(count)")
          .eq("list_id", list.id)
          .order("done")
          .order("due", { nullsFirst: false })
          .order("created_at"),
      ),
      ok(db.from("members").select("user_id,profile:profiles(name)").eq("list_id", list.id)),
    ]);
  const keys = "...list_keys(invite_code,calendar_token)";
  const rows = async (count: number) => {
    await ok(db.from("lists").select(`id,name,owner,room,progress,${keys}`).order("created_at"));
    for (let n = 0; n < 6; n++) {
      const { id } = tasks[(count * 6 + n) % tasks.length];
      await page();
      await ok(db.from("tasks").select().eq("id", id).single());
      if (n % 2) continue;
      await ok(db.from("comments").select("id,body,by:profiles(name)").eq("task_id", id));
    }
    const { id } = tasks[count % tasks.length];
    await ok(
      db
        .from("tasks")
        .update({ done: count % 2 === 0 })
        .eq("id", id)
        .select(),
    );
    await ok(db.from("comments").insert({ task_id: id, body: "Done, or not." }).select());
    const added = { list_id: list.id, title: "One more" };
    const { id: extra } = await ok(db.from("tasks").insert(added).select("id").single());
    await ok(db.from("tasks").delete().eq("id", extra).select());
    await ok(db.rpc("is_member", { list: list.id }));
  };

  const photos = db.storage.from("photos");
  const name = `${list.id}/photo.jpg`;
  if (does("files")) await ok(photos.upload(name, file));
  const files = async (count: number) => {
    const { signedUrl } = await ok(photos.createSignedUrl(name, 3600));
    await fetched(signedUrl);
    await fetched(signedUrl);
    if (count % 4 === 0) await ok(photos.upload(`${list.id}/${count}.jpg`, file));
  };

  const heard = { typing: 0, changes: 0 };
  const follow = async () => {
    const config = { private: true, presence: { key: me }, broadcast: { self: true } };
    const room = db.channel(`list:${list.room}`, { config });
    const watched = { schema: "public", table: "tasks", filter: `list_id=eq.${list.id}` };
    room
      .on("broadcast", { event: "typing" }, () => heard.typing++)
      .on("postgres_changes", { event: "*", ...watched }, () => heard.changes++);
    await db.realtime.setAuth();
    await new Promise<void>((done, failed) =>
      room
        // Changes are told from then on.
        .on("system", { event: "*" }, ({ extension, status }) => {
          if (extension === "postgres_changes" && status === "ok") done();
        })
        .subscribe((_, error) => error && failed(error)),
    );
    await room.track({ name: "Ada" });
    return room;
  };
  const room = does("everything") ? await follow() : undefined;
  const rest = async (count: number) => {
    await room!.send({ type: "broadcast", event: "typing", payload: { who: me } });
    if (count % 4) return;
    const { session } = await ok(db.auth.getSession());
    await fetched(`${stack.url}/graphql/v1`, {
      method: "POST",
      headers: {
        apikey: stack.publishableKey,
        Authorization: `Bearer ${session!.access_token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query: OVERVIEW, variables: { me } }),
    });
    const { signedUrl } = await ok(photos.createSignedUrl(name, 3600, SMALL));
    await fetched(signedUrl);
    await fetched(signedUrl, { headers: { Accept: "image/webp" } });
    await ok(db.functions.invoke("digest", { body: { list: list.id } }));
  };

  const visit = async (count: number) => {
    await accounts(count);
    await rows(count);
    if (does("files")) await files(count);
    if (does("everything")) await rest(count);
  };
  const leave = async () => {
    if (!room) return;
    if (!heard.typing || !heard.changes) throw new Error(`heard only ${JSON.stringify(heard)}`);
    await db.removeAllChannels();
  };
  return { visit, leave };
}

/** Rare, but slow where it was compiled as if nobody ever did it: a password hashed elsewhere, and a wallet. */
async function enterOtherwise(stack: Stack) {
  const auth = { persistSession: false, autoRefreshToken: false };
  const client = () => createClient(stack.url, stack.publishableKey, { auth });
  const admin = createClient(stack.url, stack.secretKey, { auth }).auth.admin;
  const hashes = {
    mytestpassword:
      "$fbscrypt$v=1,n=14,r=8,p=1,ss=Bw==,sk=ou9tdYTGyYm8kuR6Dt0Bp0kDuAYoXrK16mbZO4yGwAn3oLspjnN0/c41v8xZnO1n14J3MjKj1b2g6AUCAlFwMw==$C0sHCg9ek77hsg==$zKVTMvnWVw5BBOZNUdnsalx4c4c7y/w7IS5p6Ut2+CfEFFlz37J9huyQfov4iizN8dbjvEJlM5tQaJP84+hfTw==",
    test: "$argon2id$v=19$m=32,t=3,p=2$SFVpOWJ0eXhjRzVkdGN1RQ$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk",
  };
  for (const [password, password_hash] of Object.entries(hashes)) {
    const email = `${password}@example.test`;
    await ok(admin.createUser({ email, password_hash, email_confirm: true }));
    await ok(client().auth.signInWithPassword({ email, password }));
  }
  const options = { url: "http://localhost:4000/enter" };
  const wallet = new EthereumWallet() as never;
  await ok(
    client().auth.signInWithWeb3({ chain: "ethereum", wallet, statement: "Hello", options }),
  );
}

/** Records in a file of its own what a server runs that does so much, for as many people and as long. */
async function record(part: Part, people: number, seconds: number) {
  const stack = await start("native", {
    migrations: join(HUDDLE, "migrations"),
    functions: join(HUDDLE, "supabase/functions"),
    env: {
      LLVM_PROFILE_FILE: join(directory, `${part}.profraw`),
      UMBER_ENABLE_SIGNUP: "true",
      UMBER_HOOK_CUSTOM_ACCESS_TOKEN: "pg-functions://postgres/public/name_in_token",
      UMBER_ENCRYPTION_KEYS: ENCRYPTION_KEYS,
      UMBER_STUDIO: "true",
      UMBER_WALLETS: "ethereum",
    },
  });
  try {
    const all = await Promise.all(Array.from({ length: people }, (_, n) => person(stack, n, part)));
    if (part === "everything") await enterOtherwise(stack);
    const until = performance.now() + seconds * 1000;
    const visits = all.map(async ({ visit }) => {
      let count = 0;
      do await visit(count++);
      while (performance.now() < until);
      return count;
    });
    const counts = await Promise.all(visits);
    // What a server does once it is left alone.
    await pause(3000);
    await Promise.all(all.map(({ leave }) => leave()));
    console.log(`${part}: ${counts.reduce((sum, each) => sum + each, 0)} visits`);
  } finally {
    await stack.stop();
  }
}

await Promise.all([
  record("start", 0, 0),
  record("accounts", 1, 0),
  record("rows", 1, 0),
  record("files", 1, 0),
]);
await record("everything", PEOPLE, SECONDS);
process.exit(0);
