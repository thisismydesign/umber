// pgmq, as SQL and through what Supabase puts before it for clients; and secrets in the vault.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { before, describe, test } from "node:test";
import { BACKEND, admin, newUser, onSupabase } from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
const ours = async (call: PromiseLike<{ data: any; error: any }>) => {
  const { data, error } = await call;
  if (error) throw error;
  return data;
};
const anyName = () => `queue ${randomUUID().slice(0, 8)}`;
const queue = (command: string, name: string, details = {}) =>
  ours(admin.rpc("queue", { command, name, details }));

describe("queues in SQL", () => {
  test("hand each message to one reader at a time", async () => {
    const name = anyName();
    await queue("create", name);
    const [listed] = await queue("list", name);
    assert.partialDeepStrictEqual(listed, { is_partitioned: false, is_unlogged: false });
    const [first] = await queue("send", name, { message: { n: 1 }, headers: { from: "ada" } });
    const [second] = await queue("send", name, { message: { n: 2 } });
    assert.deepEqual([first, second], [1, 2]);
    const read = await queue("read", name, { where: { n: 1 } });
    assert.partialDeepStrictEqual(read, [
      { msg_id: 1, read_ct: 1, message: { n: 1 }, headers: { from: "ada" } },
    ]);
    assert.partialDeepStrictEqual(await queue("read", name), [{ msg_id: 2, headers: null }]);
    assert.equal(await queue("read", name), null);
    const [again] = await queue("set_vt", name, { id: 1, vt: 0 });
    assert.equal(again.msg_id, 1);
    assert.partialDeepStrictEqual(await queue("poll", name), [{ msg_id: 1, read_ct: 2 }]);

    assert.partialDeepStrictEqual(await queue("metrics", name), {
      ...{ queue_name: name, queue_length: 2, queue_visible_length: 0, total_messages: 2 },
    });
    assert.deepEqual(await queue("archive", name, { id: 1 }), [1]);
    assert.deepEqual(await queue("delete", name, { id: 2 }), [2]);
    assert.equal((await queue("metrics", name)).queue_length, 0);
    await queue("send", name, { message: {} });
    assert.equal(await queue("purge", name), 1);
    assert.equal(await queue("drop", name), true);
    assert.equal(await queue("list", name), null);
  });

  test("hand no message to two who read at once", async () => {
    const name = anyName();
    await queue("create", name);
    const all = Array.from({ length: 60 }, (_, n) => n + 1);
    for (const n of all) await queue("send", name, { message: { n } });
    // Each asks for more than there are for it, so they meet at the same messages.
    const readers = Array.from({ length: 12 }, () => queue("read", name));
    const read: any[] = (await Promise.all(readers)).flatMap((some) => some ?? []);
    const ids = read.map((message) => message.msg_id).sort((a, b) => a - b);
    assert.deepEqual(ids, all);
    await queue("drop", name);
  });

  test("come unlogged, and say what they may not be called", async () => {
    const name = anyName();
    await queue("create_unlogged", name);
    assert.equal((await queue("list", name))[0].is_unlogged, true);
    await queue("drop", name);
    await assert.rejects(queue("create", "x".repeat(48)), { message: /^queue name is too long/ });
    await assert.rejects(queue("create", "a;b"), { message: /contains invalid characters/ });
    await assert.rejects(queue("create_partitioned", name), { message: /^pg_partman is required/ });
    await assert.rejects(queue("send", name, { message: {} }), { code: "42P01" });
  });
});

describe("queues for clients", () => {
  let ada: User;
  let bob: User;
  const chores = (user: User) => {
    const schema = user.db.schema("pgmq_public" as "public");
    return (name: string, more = {}) =>
      ours(schema.rpc(name, { queue_name: "chores", ...more }) as any);
  };
  before(async () => {
    [ada, bob] = [await newUser(), await newUser()];
  });

  test("show everyone their own messages", async () => {
    const [mine, theirs] = [chores(ada), chores(bob)];
    const chore = (user: User, what: string) => ({ for: user.id, what });
    const [id] = await mine("send", { message: chore(ada, "dishes") });
    const more = [chore(ada, "beds"), chore(ada, "later")];
    const ids = await mine("send_batch", { messages: more });
    assert.equal(ids.length, 2);
    await assert.rejects(theirs("send", { message: chore(ada, "a trick") }), { code: "42501" });
    assert.deepEqual(await theirs("read", { sleep_seconds: 30, n: 10 }), []);

    const [read] = await mine("read", { sleep_seconds: 30, n: 1 });
    assert.partialDeepStrictEqual(read, {
      msg_id: id,
      read_ct: 1,
      message: { what: "dishes" },
    });
    assert.equal(await theirs("delete", { message_id: id }), false);
    assert.equal(await mine("archive", { message_id: id }), true);
    const [popped] = await mine("pop");
    assert.equal(popped.message.what, "beds");
    assert.equal(await mine("delete", { message_id: ids[1] }), true);
    assert.deepEqual(await mine("pop"), []);
  });
});

// With PostgREST in place of this server's own, its connections have no key.
describe("the vault", { skip: !onSupabase && BACKEND !== "native" }, () => {
  test("keeps secrets sealed, and opens them for whoever may ask", async () => {
    const name = `secret ${randomUUID()}`;
    const args = { name, secret: "s3cret ü", description: "about it" };
    const id = await ours(admin.rpc("keep_secret", args));
    const kept = await ours(admin.rpc("secret", { name }));
    assert.partialDeepStrictEqual(kept, {
      ...{ id, name, description: "about it", decrypted_secret: "s3cret ü", key_id: null },
    });
    assert.ok(kept.nonce && !kept.secret.includes("s3cret"));
    await ours(admin.rpc("change_secret", { name, secret: "another" }));
    const changed = await ours(admin.rpc("secret", { name }));
    assert.equal(changed.decrypted_secret, "another");
    assert.notEqual(changed.secret, kept.secret);
    await assert.rejects(ours(admin.rpc("keep_secret", args)), { code: "23505" });
    const { db } = await newUser();
    await assert.rejects(ours(db.rpc("secret", { name })), { code: "42501" });
  });
});
