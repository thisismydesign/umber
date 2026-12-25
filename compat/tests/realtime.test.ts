import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, before, describe, test } from "node:test";
import { type RealtimeChannel, createClient } from "@supabase/supabase-js";
import {
  PUBLISHABLE_KEY,
  SECRET_KEY,
  URL_,
  admin,
  client,
  http,
  newUser,
  onSupabase,
} from "../lib/client.ts";

const clients: ReturnType<typeof client>[] = [];
const online = (vsn = "2.0.0") => {
  const db = createClient(URL_, PUBLISHABLE_KEY, {
    auth: { persistSession: false },
    realtime: { vsn },
  });
  clients.push(db);
  return db;
};
after(async () => {
  for (const db of clients) await db.realtime.disconnect();
});

const anyRoom = () => `room-${randomUUID()}`;
const joined = (channel: RealtimeChannel) =>
  new Promise<RealtimeChannel>((done, fail) => {
    let first = true;
    channel.subscribe((status, error) => {
      if (status === "SUBSCRIBED") done(channel);
      if (status === "CHANNEL_ERROR" && first) {
        // It would try again, and the reference makes the whole socket wait for each refusal.
        void channel.unsubscribe();
        fail(error);
      }
      first = false;
    });
  });

/** Collects what arrives, and hands it over in order. */
function mailbox<T>() {
  const come: T[] = [];
  let wake = () => {};
  const next = async () => {
    const patience = AbortSignal.timeout(5000);
    while (!come.length) {
      await new Promise<void>((done, fail) => {
        wake = done;
        patience.onabort = () => fail(new Error("nothing came"));
      });
    }
    return come.shift()!;
  };
  return { put: (one: T) => (come.push(one), wake()), next };
}

type Raw = [string | null, string | null, string, string, any];

/** The protocol itself, without the client library. */
async function raw(query = `apikey=${PUBLISHABLE_KEY}&vsn=2.0.0`) {
  const socket = new WebSocket(`${URL_.replace("http", "ws")}/realtime/v1/websocket?${query}`);
  const { put, next } = mailbox<Raw>();
  socket.onmessage = ({ data }) => put(JSON.parse(data));
  await new Promise((done, fail) => {
    socket.onopen = done;
    socket.onerror = () => fail(new Error("not connected"));
  });
  return { say: (...frame: Raw) => socket.send(JSON.stringify(frame)), next, socket };
}

describe("broadcast", () => {
  test("reaches the others, whatever their protocol", async () => {
    const room = anyRoom();
    const heard = [mailbox<any>(), mailbox<any>()];
    const listeners = [online(), online("1.0.0")].map((db, at) =>
      db.channel(room).on("broadcast", { event: "*" }, heard[at].put),
    );
    const speaker = online().channel(room);
    await Promise.all([...listeners, speaker].map(joined));

    const payload = { text: "héllo", at: [1, 2.5, null] };
    assert.equal(await speaker.send({ type: "broadcast", event: "sáy", payload }), "ok");
    for (const { next } of heard) {
      const { type, event, payload: got } = await next();
      assert.deepEqual([type, event, got], ["broadcast", "sáy", payload]);
    }
    await listeners[1].send({ type: "broadcast", event: "back", payload });
    assert.equal((await heard[0].next()).event, "back");

    const bytes = new Uint8Array([0, 1, 255]).buffer;
    await speaker.send({ type: "broadcast", event: "bytes", payload: bytes });
    assert.deepEqual(new Uint8Array((await heard[0].next()).payload), new Uint8Array(bytes));
  });

  test("comes back and is acknowledged when asked for", async () => {
    const { put, next } = mailbox<any>();
    const config = { broadcast: { self: true, ack: true } };
    const channel = online().channel(anyRoom(), { config });
    await joined(channel.on("broadcast", { event: "a" }, put));
    await channel.send({ type: "broadcast", event: "b", payload: {} });
    assert.equal(await channel.send({ type: "broadcast", event: "a", payload: { n: 1 } }), "ok");
    assert.deepEqual((await next()).payload, { n: 1 });
  });

  test("works over HTTP, one at a time or several", async () => {
    const room = anyRoom();
    const { put, next } = mailbox<any>();
    await joined(online().channel(room).on("broadcast", { event: "*" }, put));
    const sender = online().channel(room);
    assert.deepEqual(await sender.httpSend("one two", { n: 1 }), { success: true });
    const first = await next();
    assert.deepEqual([first.event, first.payload], ["one two", { n: 1 }]);
    await sender.httpSend("bytes", new Uint8Array([7]).buffer);
    assert.deepEqual(new Uint8Array((await next()).payload), new Uint8Array([7]));

    const message = { topic: room, event: "m", payload: { n: 2 } };
    const path = "/realtime/v1/api/broadcast";
    const sent = await http(path, { key: SECRET_KEY, json: { messages: [message, message] } });
    assert.equal(sent.status, 202);
    assert.deepEqual([(await next()).payload, (await next()).payload], [{ n: 2 }, { n: 2 }]);

    const refused = await http(path, { json: { messages: [message, { topic: room, event: 4 }] } });
    assert.equal(refused.status, 422);
    const problems = { event: ["is invalid"], payload: ["can't be blank"] };
    assert.deepEqual(refused.body, { errors: { messages: [{}, problems] } });
    const one = `${path}/${room}/events/e`;
    assert.equal((await http(one, { json: [1] })).status, 422);
    const text = { method: "POST", headers: { "Content-Type": "text/plain" }, body: "x" };
    assert.equal((await http(one, text)).status, 415);
    assert.equal((await http(path, { json: {}, token: "garbage" })).status, 401);
    assert.equal((await http(path, { json: {}, key: null })).status, 401);
  });
});

test("presence follows who comes, changes and goes", async () => {
  const room = anyRoom();
  const present = (key: string) => {
    const heard = mailbox<any>();
    const channel = online().channel(room, { config: { presence: { key } } });
    for (const event of ["join", "leave"] as const) {
      channel.on("presence", { event } as { event: "join" }, (change) => heard.put(change));
    }
    return { channel, ...heard };
  };
  const [ada, bob] = [present("ada"), present("bob")];
  await joined(ada.channel);
  assert.equal(await ada.channel.track({ typing: false }), "ok");
  const came = await ada.next();
  assert.deepEqual([came.event, came.key, came.newPresences[0].typing], ["join", "ada", false]);

  await joined(bob.channel);
  assert.equal((await bob.next()).key, "ada");
  assert.deepEqual(Object.keys(bob.channel.presenceState()), ["ada"]);
  await bob.channel.track({ typing: true });
  assert.equal((await ada.next()).key, "bob");
  assert.deepEqual(Object.keys(ada.channel.presenceState()).sort(), ["ada", "bob"]);

  await bob.channel.untrack();
  const left = await ada.next();
  assert.deepEqual([left.event, left.key, left.leftPresences[0].typing], ["leave", "bob", true]);
  await bob.next();
  await bob.next();
  await ada.channel.unsubscribe();
  assert.equal((await bob.next()).event, "leave");
  assert.deepEqual(bob.channel.presenceState(), {});
});

test("someone who comes back sees nobody leave who did not", async () => {
  const room = anyRoom();
  const people = Array.from({ length: 30 }, (_, at) => `person-${at}`);
  for (const key of people) {
    const channel = await joined(online().channel(room, { config: { presence: { key } } }));
    assert.equal(await channel.track({ bio: "x".repeat(2000) }), "ok");
  }
  const watcher = online();
  const heard: string[] = [];
  const { put, next } = mailbox<number>();
  const channel = watcher.channel(room);
  channel.on("presence", { event: "sync" }, () => put(Object.keys(channel.presenceState()).length));
  channel.on("presence", { event: "join" }, ({ key }) => void heard.push(`+${key}`));
  channel.on("presence", { event: "leave" }, ({ key }) => void heard.push(`-${key}`));
  await joined(channel);
  assert.equal(await next(), people.length);
  assert.equal(heard.splice(0).length, people.length);
  // As when a network goes away: the library joins again by itself.
  (watcher.realtime as any).socketAdapter.socket.conn.close();
  assert.equal(await next(), people.length);
  assert.deepEqual(heard, []);
});

test("a signed-in client joins and leaves", async () => {
  const { db } = await newUser();
  const channel = await joined(db.channel(anyRoom()));
  assert.equal(await channel.unsubscribe(), "ok");
  await db.realtime.disconnect();
});

describe("the protocol", () => {
  test("answers as Phoenix does", async () => {
    const { say, next, socket } = await raw();
    const topic = `realtime:${anyRoom()}`;
    const config = { presence: { key: "k", enabled: true } };
    say(null, "1", "phoenix", "heartbeat", {});
    assert.deepEqual(await next(), [null, "1", "phoenix", "phx_reply", ok({})]);
    say("2", "2", topic, "phx_join", { config });
    assert.deepEqual(await next(), ["2", "2", topic, "phx_reply", ok({ postgres_changes: [] })]);
    assert.deepEqual(await next(), ["2", null, topic, "presence_state", {}]);
    const update = async (payload: object) => {
      say("2", "3", topic, "presence", { type: "presence", event: "track", payload });
      const both = [await next(), await next()];
      const change = both.find(([, , , event]) => event === "presence_diff")!;
      assert.deepEqual(change.slice(0, 3), [null, null, topic]);
      return change[4];
    };
    const [first] = (await update({ n: 1 })).joins.k.metas;
    const { joins, leaves } = await update({ n: 2 });
    assert.deepEqual(leaves.k.metas, [first]);
    assert.deepEqual([joins.k.metas[0].n, joins.k.metas[0].phx_ref_prev], [2, first.phx_ref]);
    say("2", "4", topic, "presence", { event: "track", payload: [1] });
    const reason = "Presence track payload must be a map";
    assert.deepEqual((await next())[4], { status: "error", response: { reason } });
    say("1", "0", topic, "phx_leave", {}); // Of an earlier stay, so it goes unanswered.
    say("2", "5", topic, "phx_leave", {});
    assert.deepEqual(await next(), ["2", "5", topic, "phx_reply", ok({})]);
    assert.deepEqual(await next(), ["2", "2", topic, "phx_close", {}]);
    say("2", "6", topic, "broadcast", { event: "x" });
    assert.deepEqual((await next())[4].response, { reason: "unmatched topic" });
    socket.close();
  });

  test("ends a channel when its token is no good", async () => {
    const { say, next, socket } = await raw();
    const name = anyRoom();
    const topic = `realtime:${name}`;
    say("1", "1", topic, "phx_join", { config: {} });
    assert.equal((await next())[4].status, "ok");
    say("1", "2", topic, "access_token", { access_token: "garbage" });
    const message = "The token provided is not a valid JWT";
    const system = { extension: "system", status: "error", channel: name, message };
    assert.deepEqual(await next(), ["1", null, topic, "system", system]);
    assert.deepEqual(await next(), ["1", "1", topic, "phx_close", {}]);
    socket.close();
  });

  test("needs a key", async () => {
    await assert.rejects(raw("vsn=2.0.0"));
    await assert.rejects(raw("vsn=2.0.0&apikey=nonsense"));
    await assert.rejects(raw(`vsn=9.0.0&apikey=${PUBLISHABLE_KEY}`));
  });
});

const ok = (response: object) => ({ status: "ok", response });

describe("private channels", () => {
  const topic = (may: string) => `may:${may}:${randomUUID()}`;
  type Config = NonNullable<Parameters<typeof admin.channel>[1]>["config"];
  /** Joined, and sure to be told what the database says from here on. */
  const ready = async (db: typeof admin, name: string, config: Config = {}) => {
    const { put, next } = mailbox<any>();
    const system = mailbox<any>();
    const broadcast = { ...config.broadcast, replication_ready: true };
    const channel = db.channel(name, { config: { private: true, ...config, broadcast } });
    channel.on("broadcast", { event: "*" }, put).on("system", {}, system.put);
    await joined(channel);
    assert.equal((await system.next()).message, "Replication connection established");
    return { channel, next };
  };
  let db: typeof admin;
  let me: string;
  before(async () => {
    ({ db, id: me } = await newUser());
    clients.push(db, admin);
  });

  test("let in who the policies let in", async () => {
    const refused = /You do not have permissions to read/;
    const join = (client: typeof db, name: string, config: Config = {}) =>
      joined(client.channel(name, { config: { private: true, ...config } }));
    await join(db, topic("b"));
    await join(db, topic("p"), { presence: { enabled: true } });
    await assert.rejects(join(db, topic("p")), refused);
    await assert.rejects(join(db, topic("BP")), refused);
    await assert.rejects(join(online(), topic("b")), refused);
    await join(db, `own:${me}`);
    await assert.rejects(join(db, `own:${randomUUID()}`), refused);
  });

  test("let speak who the policies let speak", async () => {
    const [quiet, loud] = [topic("bp"), topic("bBpP")];
    const config = { private: true, broadcast: { ack: true }, presence: { key: "me" } };
    const send = { type: "broadcast", event: "e", payload: { n: 1 } } as const;
    const muted = await joined(db.channel(quiet, { config }));
    assert.deepEqual([await muted.send(send), await muted.track({})], ["error", "error"]);
    const other = await ready(admin, loud);
    const channel = await joined(db.channel(loud, { config }));
    assert.deepEqual([await channel.send(send), await channel.track({})], ["ok", "ok"]);
    assert.deepEqual((await other.next()).payload, { n: 1 });
    // The same name without the policies is another channel.
    const open = online().channel(loud);
    await joined(open);
    await open.send(send);
    await channel.send({ ...send, event: "after" });
    assert.equal((await other.next()).event, "after");

    await assert.rejects(muted.httpSend("h", {}), /Unauthorized/);
    assert.deepEqual(await channel.httpSend("h", {}), { success: true });
    assert.equal((await other.next()).event, "h");
    const messages = [quiet, loud].map((topic) => {
      return { topic, event: "both", payload: {}, private: true };
    });
    const token = (await db.auth.getSession()).data.session!.access_token;
    const sent = await http("/realtime/v1/api/broadcast", { token, json: { messages } });
    assert.equal(sent.status, 202);
    assert.equal((await other.next()).event, "both");
  });

  test("tell of what the database does", async () => {
    const name = topic("b");
    const { next } = await ready(db, name);
    const note = async (change: PromiseLike<{ error: unknown }>) => {
      assert.equal((await change).error, null);
      const { event, payload, meta } = await next();
      assert.equal(payload.id, meta.id);
      return { event, ...payload, id: undefined };
    };
    const notes = () => admin.from("notes");
    const [made, changed, removed] = [
      await note(notes().insert({ topic: name, body: "a" })),
      await note(notes().update({ body: "b" }).eq("topic", name)),
      await note(notes().delete().eq("topic", name)),
    ];
    const table = { table: "notes", schema: "public", id: undefined };
    const row = (body: string) => ({ id: made.record.id, topic: name, body });
    const [a, b] = [row("a"), row("b")];
    const change = (operation: string, old_record: unknown, record: unknown) => {
      return { event: operation, operation, old_record, record, ...table };
    };
    assert.deepEqual(made, change("INSERT", null, a));
    assert.deepEqual(changed, change("UPDATE", a, b));
    assert.deepEqual(removed, change("DELETE", b, null));

    const announce = (event: string, payload: unknown, secret = true) =>
      admin.rpc("announce", { topic: name, event, payload, private: secret });
    await announce("open", {}, false);
    await announce("not an object", [1]);
    await admin.rpc("announce_bytes", { topic: name, event: "bytes", payload: "\\x0007" });
    const bytes = await next();
    assert.deepEqual(
      [bytes.event, new Uint8Array(bytes.payload)],
      ["bytes", new Uint8Array([0, 7])],
    );
    await announce("own id", { id: 5 });
    assert.deepEqual((await next()).payload, { id: 5 });
  });

  test("tell again what was said before", async () => {
    const name = topic("b");
    for (const n of [1, 2, 3]) {
      const payload = { n };
      await admin.rpc("announce", { topic: name, event: "e", payload, private: true });
    }
    const since = Date.now() - 60_000;
    const replaying = (replay: object) =>
      ready(db, name, { broadcast: { replay: replay as { since: number } } });
    const { next, channel } = await replaying({ since, limit: 2 });
    for (const n of [2, 3]) {
      const { payload, meta } = await next();
      assert.deepEqual([payload.n, meta.replayed], [n, true]);
    }
    // Nothing comes twice.
    await admin.rpc("announce", { topic: name, event: "e", payload: { n: 4 }, private: true });
    const { payload, meta } = await next();
    assert.deepEqual([payload.n, meta.replayed], [4, undefined]);
    await channel.unsubscribe();
    await assert.rejects(replaying({ since: "yesterday" }), /Replay params are not valid/);
  });

  test("shut out whom a new token no longer lets in", async () => {
    const other = await newUser();
    const token = (await db.auth.getSession()).data.session!.access_token;
    const { say, next, socket } = await raw();
    const mine = `realtime:own:${me}`;
    say("1", "1", mine, "phx_join", { config: { private: true }, access_token: token });
    assert.equal((await next())[4].status, "ok");
    say("1", "2", mine, "access_token", { access_token: other.session.access_token });
    const system = await next();
    assert.match(system[4].message, /You do not have permissions to read/);
    assert.equal((await next())[3], "phx_close");
    socket.close();
    await other.db.realtime.disconnect();
  });
});

test("says what it does not do", { skip: onSupabase }, async () => {
  const anything = { event: "*", schema: "public" } as const;
  const watching = online()
    .channel(anyRoom())
    .on("postgres_changes", anything, () => {});
  await assert.rejects(joined(watching), /not supported/);
});
