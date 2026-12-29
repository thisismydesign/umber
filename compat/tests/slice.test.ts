// The first working slice: sign in, read an owner's rows, and keep a second user out, all through one URL.

import assert from "node:assert/strict";
import { test } from "node:test";
import { http, newUser } from "../lib/client.ts";

test("a second user can neither read nor change the first user's rows", async () => {
  const [ada, bob] = [await newUser(), await newUser()];
  const made = await ada.db.from("lists").insert({ title: "Ada's" }).select().single();
  assert.equal(made.error, null);
  assert.equal(made.data.owner, ada.id);
  const { id } = made.data;

  const own = await ada.db.from("lists").select("*");
  assert.deepEqual(
    own.data?.map((list) => list.id),
    [id],
  );

  // Through the client.
  assert.deepEqual((await bob.db.from("lists").select("*")).data, []);
  const changed = await bob.db.from("lists").update({ title: "Bob's" }).eq("id", id).select();
  assert.deepEqual(changed.data, []);
  assert.deepEqual((await bob.db.from("lists").delete().eq("id", id).select()).data, []);
  const joined = await bob.db.from("items").insert({ list_id: id, owner: ada.id });
  assert.equal(joined.error?.code, "42501");

  // Through raw HTTP.
  const token = bob.session.access_token;
  assert.deepEqual((await http(`/rest/v1/lists?id=eq.${id}`, { token })).body, []);
  const patched = await http(`/rest/v1/lists?id=eq.${id}`, {
    method: "PATCH",
    token,
    json: { title: "Bob's" },
    headers: { Prefer: "return=representation" },
  });
  assert.deepEqual([patched.status, patched.body], [200, []]);

  const after = await ada.db.from("lists").select("title").eq("id", id).single();
  assert.equal(after.data?.title, "Ada's");
});

test("callers taking turns on pooled connections each see themselves", async () => {
  const users = await Promise.all(Array.from({ length: 4 }, newUser));
  // Far more than the pool has. Supabase's gateway holds 512 connections, two for each of these, and drops some past that.
  const turns = Array.from({ length: 100 }, async (_, turn) => {
    const user = users[turn % (users.length + 1)];
    const answer = await http("/rest/v1/rpc/whoami", { token: user?.session.access_token });
    assert.equal(answer.status, 200);
    assert.equal(answer.body.uid, user?.id ?? null);
    assert.equal(answer.body.user, user ? "authenticated" : "anon");
  });
  await Promise.all(turns);
});
