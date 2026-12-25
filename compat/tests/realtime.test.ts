import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, describe, test } from "node:test";
import { type RealtimeChannel, createClient } from "@supabase/supabase-js";
import {
  PUBLISHABLE_KEY,
  SECRET_KEY,
  URL_,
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
    channel.subscribe((status, error) => {
      if (status === "SUBSCRIBED") done(channel);
      if (status === "CHANNEL_ERROR") fail(error);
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

test("says what it does not do", { skip: onSupabase }, async () => {
  const anything = { event: "*", schema: "public" } as const;
  const watching = online()
    .channel(anyRoom())
    .on("postgres_changes", anything, () => {});
  const secret = online().channel(anyRoom(), { config: { private: true } });
  for (const channel of [watching, secret]) await assert.rejects(joined(channel), /not supported/);
  await assert.rejects(secret.httpSend("x", {}), /not supported/);
});
