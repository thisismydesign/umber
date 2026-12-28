// Sessions signed with a key of their own, whose public half is for everybody.

import assert from "node:assert/strict";
import { createHmac, createPublicKey, generateKeyPairSync, randomUUID, verify } from "node:crypto";
import { test } from "node:test";
import { type Bench, onBoth } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";

type Algorithm = "ES256" | "RS256" | "RS512" | "EdDSA";
/** Those the client library can verify. */
const KNOWN: Algorithm[] = ["ES256", "RS256"];

/** As `supabase gen signing-key` makes them. */
function key(alg: Algorithm, key_ops = ["sign", "verify"]) {
  const pair = {
    ES256: () => generateKeyPairSync("ec", { namedCurve: "P-256" }),
    EdDSA: () => generateKeyPairSync("ed25519"),
    RS256: () => generateKeyPairSync("rsa", { modulusLength: 2048 }),
    RS512: () => generateKeyPairSync("rsa", { modulusLength: 2048 }),
  };
  const { privateKey } = pair[alg]();
  return { ...privateKey.export({ format: "jwk" }), kid: randomUUID(), use: "sig", key_ops, alg, ext: true }; // prettier-ignore
}
const head = (token: string) =>
  JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString());

async function member(bench: Bench) {
  const email = bench.anyEmail();
  await bench.admin.createUser({ email, password, email_confirm: true });
  const db = bench.client();
  const { data, error } = await db.auth.signInWithPassword({ email, password });
  assert.equal(error, null);
  return { db, email, session: data.session! };
}

for (const alg of ["ES256", "RS256", "RS512", "EdDSA"] as const) {
  const [signing, standby] = [key(alg), key("ES256", ["verify"])];
  onBoth(`sessions signed by ${alg}`, { keys: [standby, signing] }, (bench) => {
    test("are signed with the one key that signs", async () => {
      const { session } = await member(bench);
      assert.deepEqual(head(session.access_token), { alg, kid: signing.kid, typ: "JWT" });
    });

    test("can be verified by anybody", async () => {
      const response = await fetch(`${bench.stack.url}/auth/v1/.well-known/jwks.json`);
      assert.equal(response.headers.get("cache-control"), "public, max-age=600");
      const { keys }: any = await response.json();
      const open = ({ d, p, q, dp, dq, qi, ...rest }: any) => ({ ...rest, key_ops: ["verify"] });
      const sorted = (keys: any[]) => keys.toSorted((a, b) => a.kid.localeCompare(b.kid));
      assert.deepEqual(sorted(keys), sorted([open(signing), open(standby)]));

      const { db, email, session } = await member(bench);
      const [head, body, signature] = session.access_token.split(".");
      const known = createPublicKey({ key: keys.find((one: any) => one.kid === signing.kid), format: "jwk" }); // prettier-ignore
      const digest = { ES256: "sha256", RS256: "sha256", RS512: "sha512", EdDSA: null }[alg];
      const encoded = { key: known, dsaEncoding: "ieee-p1363" as const };
      const [signed, by] = [Buffer.from(`${head}.${body}`), Buffer.from(signature, "base64url")];
      assert.ok(verify(digest, signed, encoded, by));
      if (!KNOWN.includes(alg)) return;
      const asked: string[] = [];
      const real = globalThis.fetch;
      globalThis.fetch = (input, init) => {
        asked.push(new URL(String(input instanceof Request ? input.url : input)).pathname);
        return real(input, init);
      };
      const { data, error } = await db.auth.getClaims().finally(() => (globalThis.fetch = real));
      assert.equal(error, null);
      assert.equal(data!.claims.email, email);
      assert.equal(data!.header.alg, alg);
      // It looked at the signature itself, and asked nobody about the user.
      assert.ok(!asked.includes("/auth/v1/user"));
    });

    test("and by nothing that everybody knows", async () => {
      const { session } = await member(bench);
      const { keys }: any = await (await fetch(`${bench.stack.url}/auth/v1/.well-known/jwks.json`)).json(); // prettier-ignore
      const [, body] = session.access_token.split(".");
      const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const known = keys.find((one: any) => one.kid === signing.kid);
      for (const secret of [JSON.stringify(known), known.x ?? known.n]) {
        const signed = `${encode({ alg: "HS256", kid: known.kid, typ: "JWT" })}.${body}`;
        const mac = createHmac("sha256", secret).update(signed).digest("base64url");
        const { error } = await bench.client().auth.getUser(`${signed}.${mac}`);
        assert.deepEqual([error?.status, error?.code], [403, "bad_jwt"]);
      }
      const { error } = await bench.client().auth.getUser(`${encode({ alg: "none" })}.${body}.`);
      assert.deepEqual([error?.status, error?.code], [403, "bad_jwt"]);
    });

    test("go on being refreshed, and count at every service", async () => {
      const { db, session } = await member(bench);
      const { data, error } = await db.auth.refreshSession();
      assert.equal(error, null);
      assert.equal(claims(data.session!.access_token).session_id, claims(session.access_token).session_id); // prettier-ignore
      const list = await db.from("lists").insert({ title: "Mine", tags: [] }).select().single();
      assert.equal(list.error, null);
      const { data: stored, error: problem } = await db.storage.from("images").list();
      assert.equal(problem, null);
      assert.deepEqual(stored, []);
      const joined = new Promise((done) => db.channel("room").subscribe((status) => done(status)));
      assert.equal(await joined, "SUBSCRIBED");
      await db.removeAllChannels();
    });
  });
}
