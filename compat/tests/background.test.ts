// What the database does by itself: pg_net, database webhooks and pg_cron, or what stands in for them.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, describe, test } from "node:test";
import { INSIDE_URL, SECRET_KEY, admin, newUser } from "../lib/client.ts";

const REST = `${INSIDE_URL}/rest/v1`;
const HEADERS = { apikey: SECRET_KEY, authorization: `Bearer ${SECRET_KEY}` };

async function until<T>(look: () => Promise<T | null | undefined | false>, seconds = 20) {
  for (let attempt = 0; attempt < seconds * 10; attempt++) {
    const found = await look();
    if (found) return found;
    await new Promise((done) => setTimeout(done, 100));
  }
  return assert.fail(`nothing came in ${seconds} seconds`);
}
const rpc = async (name: string, args: object, db = admin) => {
  const { data, error } = await db.rpc(name, args);
  if (error) throw error;
  return data;
};
const ask = async (method: string, url: string, more: object = {}, db = admin) => {
  const usual = { params: {}, headers: {}, body: null, patience: 5000 };
  return rpc("ask", { method, url, ...usual, ...more }, db);
};
const answer = (request: number) => until(() => rpc("answer", { request }));
const signals = async (name: string) => {
  const { data, error } = await admin.from("signals").select().eq("name", name).order("id");
  if (error) throw error;
  return data;
};

describe("requests from SQL", () => {
  test("go out, and their answers are kept", async () => {
    const name = `a b&ü ${randomUUID()}`;
    const posted = await ask("POST", `${REST}/signals`, { headers: HEADERS, body: { name } });
    const made = await answer(posted);
    assert.partialDeepStrictEqual(made, { status_code: 201, timed_out: false, error_msg: null });
    const params = { name: `eq.${name}`, select: "name" };
    const got = await answer(await ask("GET", `${REST}/signals`, { params, headers: HEADERS }));
    assert.deepEqual([got.status_code, JSON.parse(got.content)], [200, [{ name }]]);
    assert.match(got.content_type, /^application\/json/);
    await answer(await ask("DELETE", `${REST}/signals`, { params, headers: HEADERS }));
    assert.deepEqual(await signals(name), []);
  });

  test("say what went wrong", async () => {
    const refused = await answer(await ask("GET", "http://127.0.0.1:1/"));
    assert.equal(refused.status_code, null);
    assert.match(refused.error_msg, /^Couldn't connect to server/);
    const lost = await answer(await ask("GET", "http://nowhere.invalid/"));
    assert.match(lost.error_msg, /^Couldn't resolve host name/);
    const odd = await answer(await ask("GET", "ftp://127.0.0.1/"));
    assert.match(odd.error_msg, /^Unsupported protocol/);
    const denied = await answer(await ask("GET", `${REST}/signals`));
    assert.equal(denied.status_code, 401);
    await assert.rejects(ask("GET", "nowhere"), { message: /^invalid URL "nowhere"/ });
    const text = { headers: { "content-type": "text/plain" } };
    await assert.rejects(ask("POST", REST, text), { message: /must be "application\/json"/ });
  });

  test("are for whoever is signed in too", async () => {
    const { db } = await newUser();
    const id = await ask("GET", `${REST}/signals`, { headers: HEADERS }, db);
    assert.equal((await answer(id)).status_code, 200);
    const { error } = await db
      .schema("net" as "public")
      .from("_http_response")
      .select();
    assert.ok(error);
  });
});

test("a webhook tells of each change to a row", async () => {
  const headers = JSON.stringify({ ...HEADERS, "Content-Type": "application/json" });
  await rpc("hook", { url: `${REST}/rpc/hear`, method: "POST", headers });
  const before = (await signals("hook")).length;
  const id = Math.floor(Math.random() * 2 ** 31);
  const told = async (count: number) => {
    const all = await until(async () => {
      const heard = (await signals("hook")).slice(before);
      return heard.length >= count && heard;
    });
    return all[count - 1].details;
  };
  const about = { table: "hooked", schema: "public" };
  await admin.from("hooked").insert({ id, body: "a" });
  assert.deepEqual(await told(1), { ...about, type: "INSERT", old: null, new: { id, body: "a" } });
  await admin.from("hooked").update({ body: "b" }).eq("id", id);
  const both = { old: { id, body: "a" }, new: { id, body: "b" } };
  assert.deepEqual(await told(2), { ...about, type: "UPDATE", ...both });
  await admin.from("hooked").delete().eq("id", id);
  assert.deepEqual(await told(3), { ...about, type: "DELETE", old: { id, body: "b" }, new: null });
});

describe("scheduled jobs", () => {
  const names: string[] = [];
  const schedule = async (schedule: string, command: string, name = `job ${randomUUID()}`) => {
    names.push(name);
    return { name, id: await rpc("schedule", { name, schedule, command }) };
  };
  after(async () => {
    for (const name of names) await admin.rpc("unschedule", { name });
  });

  test("run by the second, and leave a record", async () => {
    const mark = randomUUID();
    const insert = `insert into public.signals (name) values ('${mark}'), ('${mark}')`;
    const { name, id } = await schedule("1 seconds", insert);
    await until(async () => (await signals(mark)).length >= 4);
    await rpc("pause", { name, active: false });
    const [run] = await rpc("runs", { job: id });
    const { database, username } = await rpc("job", { name });
    const said = { jobid: id, status: "succeeded", return_message: "INSERT 0 2", command: insert };
    assert.partialDeepStrictEqual(run, { ...said, database, username });
    assert.ok(run.job_pid && Date.parse(run.start_time) <= Date.parse(run.end_time));
    const { length } = await signals(mark);
    await new Promise((done) => setTimeout(done, 2500));
    assert.ok((await signals(mark)).length <= length + 2);
  });

  test("leave nothing of what failed", async () => {
    const mark = randomUUID();
    const failing = `insert into public.signals (name) values ('${mark}'); select 1/0`;
    const { id } = await schedule("1 seconds", failing);
    const run = await until(async () => {
      const runs = await rpc("runs", { job: id });
      return runs.find((run: any) => /^ERROR: {2}division by zero\n/.test(run.return_message));
    });
    assert.equal(run.status, "failed");
    assert.deepEqual(await signals(mark), []);
  });

  test("do not run beside themselves", async () => {
    const { id } = await schedule("1 seconds", "select pg_sleep(2.5)");
    const runs = await until(async () => {
      const runs = await rpc("runs", { job: id });
      return runs[0]?.end_time && runs[1]?.start_time && runs;
    });
    assert.ok(Date.parse(runs[1].start_time) >= Date.parse(runs[0].end_time));
    assert.equal(runs[0].return_message, "1 row");
  });

  test("have one place for each name", async () => {
    const first = await schedule("5 4 * * *", "select 1");
    const again = await schedule("@daily", "select 2", first.name);
    assert.equal(again.id, first.id);
    const job = await rpc("job", { name: first.name });
    assert.partialDeepStrictEqual(job, { schedule: "@daily", command: "select 2", active: true });
    assert.equal(await rpc("unschedule", { name: first.name }), true);
    const none = `could not find valid entry for job '${first.name}'`;
    await assert.rejects(rpc("unschedule", { name: first.name }), { message: none });
  });

  test("take cron's own way of saying when", async () => {
    const good = [
      ...[
        "* * * * *",
        "*/5 0,12 1-7 jan-mar mon-fri",
        "0 0 $ * *",
        "0 0 31 2 *",
        " 1-9/2 * * * 7 ",
      ],
      ...["@hourly", "@weekly", "@monthly", "@yearly", "59 seconds", "1 Second"],
    ];
    const bad = [
      ...["", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8"],
      ...["*/0 * * * *", "5/15 * * * *", "? * * * *", "$ * * * *", "* * * foo *", "@never"],
      ...["0 seconds", "60 seconds", "5 minutes"],
    ];
    const name = `job ${randomUUID()}`;
    for (const when of good) await schedule(when, "select 1", name);
    for (const when of bad) {
      const message = `invalid schedule: ${when}`;
      await assert.rejects(schedule(when, "select 1", name), { message }, when);
    }
  });
});
