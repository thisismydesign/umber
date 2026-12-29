import assert from "node:assert/strict";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, test } from "node:test";
import {
  BACKEND,
  PUBLISHABLE_KEY,
  SECRET_KEY,
  URL_,
  client,
  http,
  newUser,
  onSupabase,
} from "../lib/client.ts";

const call = (path: string, init = {}) => http(`/functions/v1/${path}`, { key: null, ...init });

// A machine without Deno has none of these.
describe("Edge Functions", { skip: BACKEND === "external" }, () => {
  test("get the request, their imports and their environment", async () => {
    const answer = await call("inspect/deep/er?a=1&b=%20", {
      key: PUBLISHABLE_KEY,
      method: "PUT",
      body: "sent",
      headers: { "x-mine": "yes" },
    });
    const { headers, environment, ...rest } = answer.body;
    assert.deepEqual(rest, {
      greeting: "Hello you",
      method: "PUT",
      path: "/inspect/deep/er?a=1&b=%20",
      body: "sent",
      main: true,
    });
    assert.equal(headers["x-mine"], "yes");
    assert.equal(headers.apikey, PUBLISHABLE_KEY);
    assert.equal(headers.authorization, undefined);
    assert.equal(environment.GREETING, "from the configuration");
    assert.equal(environment.SUPABASE_FUNCTION_SLUG, "inspect");
    assert.deepEqual(JSON.parse(environment.SUPABASE_PUBLISHABLE_KEYS), {
      default: PUBLISHABLE_KEY,
    });
    assert.deepEqual(JSON.parse(environment.SUPABASE_SECRET_KEYS), { default: SECRET_KEY });
    assert.ok(Array.isArray(JSON.parse(environment.SUPABASE_JWKS).keys));
    for (const name of [
      "SUPABASE_URL",
      "SUPABASE_ANON_KEY",
      "SUPABASE_SERVICE_ROLE_KEY",
      "SUPABASE_DB_URL",
      "SB_EXECUTION_ID",
    ]) {
      assert.ok(environment[name], name);
    }
    for (const name of ["DATABASE_URL", "UMBER_JWT_SECRET", "UMBER_SECRET_KEYS"]) {
      assert.equal(environment[name], undefined, name);
    }
  });

  test("are for callers with a token or a key, unless they say otherwise", async () => {
    const { session } = await newUser();
    const status = async (init: object) => {
      const { status, body } = await call("inspect", init);
      return [status, body.code];
    };
    assert.deepEqual(await status({ token: session.access_token }), [200, undefined]);
    assert.deepEqual(await status({ key: SECRET_KEY }), [200, undefined]);
    assert.deepEqual(await status({ key: PUBLISHABLE_KEY, token: PUBLISHABLE_KEY }), [
      200,
      undefined,
    ]);
    assert.deepEqual(await status({ method: "OPTIONS" }), [200, undefined]);
    assert.deepEqual(await status({}), [401, "UNAUTHORIZED_NO_AUTH_HEADER"]);
    const malformed = [401, "UNAUTHORIZED_INVALID_JWT_FORMAT"];
    assert.deepEqual(await status({ key: "sb_secret_guess" }), malformed);
    assert.deepEqual(await status({ token: "garbage" }), malformed);
    assert.deepEqual(await status({ token: PUBLISHABLE_KEY }), malformed);
    assert.deepEqual(await status({ headers: { Authorization: "Basic x" } }), malformed);
    const [head, body] = session.access_token.split(".");
    const forged = `${head}.${body}.${"A".repeat(43)}`;
    if (!onSupabase) {
      assert.deepEqual(await status({ token: forged }), [401, "UNAUTHORIZED_JWT"]);
    }
    assert.equal((await status({ token: forged }))[0], 401);
    assert.equal((await call("open")).body, "open");
  });

  test("reach the database for the caller and for the project", async () => {
    const { db, id } = await newUser();
    const { data, error } = await db.functions.invoke("database");
    assert.equal(error, null);
    assert.deepEqual([data.caller.user, data.caller.uid], ["authenticated", id]);
    assert.equal(data.project.user, "service_role");
    assert.equal(typeof data.count, "number");
    const anonymous = await client().functions.invoke("database");
    assert.equal(anonymous.data.caller.user, "anon");
  });

  test("may be written the old way or export a handler", async () => {
    assert.equal((await call("legacy", { body: "body" })).body, "legacy POST body");
    assert.equal((await call("plain/below")).body, "plain /plain/below");
    assert.equal((await call("plain/")).body, "plain /plain/");
  });

  test("may be written for Node, with packages that read their own files", async () => {
    assert.deepEqual((await call("express/echo", { json: { a: 1 } })).body, { sent: { a: 1 } });
    assert.match((await call("express/pdf")).text, /^%PDF-/);
  });

  test("have their own packages, which a package.json names", async () => {
    const packages = join(import.meta.dirname, "../supabase/functions/packed/node_modules");
    const files = {
      "package.json": `{ "name": "greeting", "version": "1.0.0", "main": "index.js", "types": "index.d.ts" }`,
      "index.js": `exports.greeting = "packed";`,
      "index.d.ts": "export const greeting: string;",
    };
    await mkdir(join(packages, "greeting"), { recursive: true });
    for (const [name, text] of Object.entries(files)) {
      await writeFile(join(packages, "greeting", name), text);
    }
    const { status, body } = await call("packed", { key: PUBLISHABLE_KEY });
    await rm(packages, { recursive: true });
    assert.deepEqual([status, body], [200, "packed"]);
  });

  test("answer other sites themselves, but for the preflight", async () => {
    const Origin = "https://app.example";
    const answer = await call("open/method", { headers: { Origin } });
    assert.equal(answer.headers.get("access-control-expose-headers"), "x-mine");
    assert.equal(answer.headers.get("access-control-allow-origin"), "*");
    const options = { method: "OPTIONS", headers: { Origin } };
    assert.equal((await call("open/method", options)).body, "OPTIONS");
    const asks = { Origin, "Access-Control-Request-Method": "PATCH" };
    const preflight = await call("open/method", { method: "OPTIONS", headers: asks });
    assert.deepEqual([preflight.status, preflight.body], [200, ""]);
  });

  test("end when they only compute, and start again", async () => {
    const spinning = await call("open/spin");
    // On a slow machine the reference ends the worker before it can say why.
    if (!(onSupabase && spinning.status === 503)) {
      assert.deepEqual([spinning.status, spinning.body.code], [546, "WORKER_LIMIT"]);
    }
    assert.equal((await call("open")).body, "open");
  });

  test("stream their answers", async () => {
    const response = await fetch(`${URL_}/functions/v1/open/stream`);
    const parts: string[] = [];
    const reader = response.body!.getReader();
    for (let part = await reader.read(); !part.done; part = await reader.read()) {
      parts.push(new TextDecoder().decode(part.value));
    }
    assert.equal(parts.join(""), "one two three");
    assert.ok(parts.length > 1, "it came in parts");
  });

  test("hold WebSockets", async () => {
    const socket = new WebSocket(`${URL_.replace("http", "ws")}/functions/v1/open/socket`);
    const answer = await new Promise((done, failed) => {
      socket.onopen = () => socket.send("this");
      socket.onmessage = ({ data }) => done(data);
      socket.onerror = failed;
    });
    assert.equal(answer, "echo this");
    socket.close();
  });

  test("finish in the background what they began", async () => {
    assert.equal((await call("open/background")).body, "started");
    await new Promise((done) => setTimeout(done, 500));
    assert.equal((await call("open/finished")).body, 1);
  });

  test("read their own files and nobody else's", { skip: onSupabase }, async () => {
    assert.equal((await call("open/note")).body, "A static file.\n");
    assert.equal((await call("open/scratch")).body, "kept");
    assert.deepEqual((await call("open/forbidden")).body, [
      "NotCapable",
      "NotCapable",
      "NotCapable",
    ]);
  });

  test("fail alone and say so", async () => {
    const thrown = await call("open/throw");
    assert.deepEqual([thrown.status, thrown.body], [500, "Internal Server Error"]);
    assert.equal((await call("open")).status, 200);
    const broken = await call("broken", { key: PUBLISHABLE_KEY });
    assert.deepEqual([broken.status, broken.body.code], [503, "BOOT_ERROR"]);
    const failing = await call("failing", { key: PUBLISHABLE_KEY });
    assert.equal(failing.status, onSupabase ? 500 : 503);
    for (const name of ["none", "off", "_shared"]) {
      assert.equal((await call(name, { key: PUBLISHABLE_KEY })).status, 404, name);
    }
  });
});
