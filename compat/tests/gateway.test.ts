import assert from "node:assert/strict";
import { connect } from "node:net";
import { test } from "node:test";
import {
  BACKEND,
  PUBLISHABLE_KEY,
  SECRET_KEY,
  URL_,
  http,
  newUser,
  onSupabase,
} from "../lib/client.ts";

const whoami = "/rest/v1/rpc/whoami";

test("a key stands for its role until a session replaces it", async () => {
  const { session, id } = await newUser();
  const user = async (init: object) => (await http(whoami, init)).body;
  assert.equal((await user({})).user, "anon");
  assert.equal((await user({ key: SECRET_KEY })).user, "service_role");
  assert.equal((await user({ token: PUBLISHABLE_KEY })).user, "anon");
  assert.equal((await user({ key: SECRET_KEY, token: SECRET_KEY })).user, "service_role");
  const token = session.access_token;
  assert.deepEqual(
    [(await user({ token })).user, (await user({ token })).uid],
    ["authenticated", id],
  );
  assert.equal((await user({ key: SECRET_KEY, token })).user, "authenticated");
});

test("refuses a missing or unknown key", { skip: onSupabase }, async () => {
  for (const path of [whoami, "/auth/v1/user", "/storage/v1/bucket"]) {
    assert.equal((await http(path, { key: null })).status, 401);
    const unknown = await http(path, { key: "sb_secret_guess" });
    assert.deepEqual([unknown.status, unknown.body.message], [401, "Invalid API key"]);
  }
});

test("refuses a bearer credential that is not a session", async () => {
  const answer = await http(whoami, { token: "sk_an-agent-key" });
  assert.equal(answer.status, 401);
  assert.equal(answer.body.code, "PGRST301");
});

test("answers any origin and its preflight", async () => {
  const headers = { Origin: "https://app.example" };
  const answer = await http(whoami, { headers });
  assert.equal(answer.headers.get("access-control-allow-origin"), "*");
  assert.match(answer.headers.get("access-control-expose-headers") ?? "", /content-range/i);
  for (const path of ["/rest/v1/lists", "/auth/v1/token", "/storage/v1/object/images/a"]) {
    const preflight = await fetch(`${URL_}${path}`, {
      method: "OPTIONS",
      headers: {
        ...headers,
        "Access-Control-Request-Method": "PATCH",
        "Access-Control-Request-Headers": "apikey,authorization,prefer",
      },
    });
    assert.equal(preflight.ok, true);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "*");
    assert.match(preflight.headers.get("access-control-allow-methods") ?? "", /PATCH/);
    assert.match(preflight.headers.get("access-control-allow-headers") ?? "", /prefer/i);
  }
});

test("keeps requests on one connection apart", { skip: onSupabase }, async () => {
  const { hostname, port } = new URL(URL_);
  const socket = connect(Number(port), hostname);
  const body = JSON.stringify({ a: 1, b: 2 });
  const post = [
    "POST /rest/v1/rpc/add HTTP/1.1",
    "Host: x",
    `apikey: ${PUBLISHABLE_KEY}`,
    "Content-Type: application/json",
    `Content-Length: ${body.length}`,
  ];
  // As long as the preflight's body would have to be for the next one to pass for a new request.
  const pad = (head: string[], length: number) => {
    const bare = [...head, "X-Pad: ", "", ""].join("\r\n").length;
    return [...head, `X-Pad: ${"p".repeat(length - bare)}`, "", ""].join("\r\n");
  };
  const preflight = ["OPTIONS /rest/v1/x HTTP/1.1", "Host: x", "Origin: http://a"];
  preflight.push("Access-Control-Request-Method: POST");
  let seen = "";
  socket.on("data", (chunk) => (seen += chunk));
  const answers = async (count: number) => {
    for (let n = 0; n < 200 && seen.split("HTTP/1.1 ").length <= count; n++)
      await new Promise((done) => setTimeout(done, 10));
    assert.equal(seen.split("HTTP/1.1 ").length - 1, count, seen);
  };
  socket.write(pad(preflight, 400));
  await answers(1);
  socket.write(pad(post, 400 - body.length));
  await new Promise((done) => setTimeout(done, 100));
  socket.write(body);
  await answers(2);
  assert.match(seen, /\r\n\r\n3$/);
  socket.destroy();
});

test("describes the schema to a secret key only", async () => {
  const answer = await http("/rest/v1/", { key: SECRET_KEY });
  assert.equal(answer.status, 200);
  assert.equal(answer.body.swagger, "2.0");
  if (!onSupabase) assert.equal((await http("/rest/v1/")).status, 401);
});

test("says so when there is no such route", async () => {
  assert.equal((await http("/nothing")).status, 404);
  if (!onSupabase) assert.equal((await http("/functions/v1/nothing")).status, 404);
});

test("reports its health", { skip: onSupabase }, async () => {
  assert.deepEqual((await http("/healthz", { key: null })).body, { status: "ok" }, BACKEND);
});
