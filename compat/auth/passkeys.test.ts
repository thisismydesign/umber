// Passkeys to sign in with, and as a second factor.

import assert from "node:assert/strict";
import { test } from "node:test";
import { Bench, onBoth } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";
import { type Algorithm, FLAGS, type Lies, Passkey } from "../lib/passkey.ts";

const HOME = "http://localhost:3000";
const password = "a long password";
const { PRESENT, VERIFIED, SYNCED, ATTESTED } = FLAGS;
type Client = ReturnType<Bench["client"]>;

const party = { ID: "localhost", ORIGINS: HOME };
const settings = {
  signup: true,
  anonymous: true,
  gotrue: {
    GOTRUE_PASSKEY_ENABLED: "true",
    GOTRUE_PASSKEY_MAX_PASSKEYS_PER_USER: "3",
    GOTRUE_MFA_WEB_AUTHN_ENROLL_ENABLED: "true",
    GOTRUE_MFA_WEB_AUTHN_VERIFY_ENABLED: "true",
    GOTRUE_WEBAUTHN_RP_ID: party.ID,
    GOTRUE_WEBAUTHN_RP_DISPLAY_NAME: "Compat",
    GOTRUE_WEBAUTHN_RP_ORIGINS: party.ORIGINS,
    GOTRUE_RATE_LIMIT_PASSKEY: "1000",
    GOTRUE_MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY: "1000",
    GOTRUE_MFA_RECOVERY_CODES_ENROLL_ENABLED: "true",
    GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED: "true",
  },
  ferrumbase: {
    FERRUMBASE_ENABLE_PASSKEYS: "true",
    FERRUMBASE_MAX_PASSKEYS: "3",
    FERRUMBASE_MFA_WEBAUTHN_ENROLL: "true",
    FERRUMBASE_MFA_WEBAUTHN_VERIFY: "true",
    FERRUMBASE_MFA_RECOVERY_CODES_ENROLL: "true",
    FERRUMBASE_MFA_RECOVERY_CODES_VERIFY: "true",
    FERRUMBASE_WEBAUTHN_RP_ID: party.ID,
    FERRUMBASE_WEBAUTHN_RP_NAME: "Compat",
    FERRUMBASE_WEBAUTHN_RP_ORIGINS: party.ORIGINS,
  },
};

async function member(bench: Bench, data = {}) {
  const email = bench.anyEmail();
  const made = await bench.admin.createUser({
    ...{ email, password, email_confirm: true, user_metadata: data },
  });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return { id: made.data.user!.id, email, db };
}
async function register(db: Client, key: Passkey, lies: Lies = {}) {
  const { data, error } = await db.auth.passkey.startRegistration();
  if (error) return { data: null, error };
  const credential = key.create(data!.options as any, lies);
  return db.auth.passkey.verifyRegistration({ challengeId: data!.challenge_id, credential });
}
async function signIn(bench: Bench, key: Passkey, lies: Lies = {}) {
  const db = bench.client();
  const { data } = await db.auth.passkey.startAuthentication();
  const credential = key.get(data!.options as any, lies);
  const answer = await db.auth.passkey.verifyAuthentication({
    ...{ challengeId: data!.challenge_id, credential },
  });
  return { ...answer, db };
}
const said = (token: string) => {
  const { aal, amr } = claims(token);
  return [aal, amr.map((entry: any) => entry.method).sort()];
};
const refusal = (error: { status?: unknown; code?: string } | null) => [error?.status, error?.code];
const FAILED = [400, "webauthn_verification_failed"];
/** Who did what since it was last asked: with whose name, which details, and an address or none. */
async function record(bench: Bench) {
  const { rows } = await bench.sql("delete from auth.audit_log_entries returning *");
  rows.sort((a, b) => a.created_at - b.created_at);
  return rows.map(({ payload, ip_address }) => {
    const { actor_username, action, log_type, traits } = payload;
    const who = actor_username === "service_role" ? "admin" : "owner";
    return [who, action, log_type, Object.keys(traits ?? {}).sort(), ip_address !== ""];
  });
}

onBoth("passkeys", settings, (bench) => {
  test("are asked for as browsers want it", async () => {
    const { id, email, db } = await member(bench, { name: "Ada" });
    const begun = (await db.auth.passkey.startRegistration()).data!;
    const { challenge, pubKeyCredParams, authenticatorSelection, ...options } =
      begun.options as any;
    assert.match(challenge, /^[\w-]{43}$/);
    const user = { id: Buffer.from(id).toString("base64url"), name: email, displayName: "Ada" };
    const rp = { name: "Compat", id: "localhost" };
    assert.deepEqual(options, { rp, user, timeout: 300_000, attestation: "none" });
    assert.equal(authenticatorSelection.residentKey, "required");
    const known = pubKeyCredParams.map(({ alg }: any) => alg);
    assert.deepEqual(known.slice(0, 2), [-7, -35]);
    assert.ok([-257, -8].every((alg) => known.includes(alg)));
    assert.ok(Math.abs(begun.expires_at - Date.now() / 1000 - 300) < 10);

    const key = new Passkey(HOME);
    const made = await register(db, key);
    assert.equal(made.error, null);
    assert.deepEqual(Object.keys(made.data!).sort(), ["created_at", "friendly_name", "id"]);
    assert.equal(made.data!.friendly_name, "Passkey");
    const again = (await db.auth.passkey.startRegistration()).data!.options as any;
    const listed = { type: "public-key", id: key.id.toString("base64url") };
    assert.deepEqual(again.excludeCredentials, [listed]);

    const asked = (await bench.client().auth.passkey.startAuthentication()).data!;
    const { challenge: other, userVerification, ...rest } = asked.options as any;
    assert.notEqual(other, challenge);
    assert.deepEqual(rest, { timeout: 300_000, rpId: "localhost" });
    const { passkeys_enabled } = await (
      await fetch(`${bench.stack.url}/auth/v1/settings`, {
        headers: { apikey: bench.stack.publishableKey },
      })
    ).json();
    assert.equal(passkeys_enabled, true);
  });

  for (const algorithm of ["ES256", "ES384", "EdDSA", "RS256"] as Algorithm[])
    test(`let somebody in, with ${algorithm}`, async () => {
      const { id, db } = await member(bench);
      const key = new Passkey(HOME, algorithm);
      assert.equal((await register(db, key)).error, null);
      const { data, error, db: other } = await signIn(bench, key);
      assert.equal(error, null);
      assert.equal(data!.user!.id, id);
      assert.deepEqual(said(data!.session!.access_token), ["aal1", ["passkey"]]);
      assert.equal((await other.auth.refreshSession()).error, null);
      assert.ok((await db.auth.passkey.list()).data![0].last_used_at);
    });

  test("believe nobody who is not who they say", async () => {
    const { db } = await member(bench);
    const key = new Passkey(HOME);
    const lies: Lies[] = [
      { origin: "https://localhost.evil.test" },
      { origin: "http://localhost:3001" },
      { type: "webauthn.get" },
      { challenge: Buffer.alloc(32).toString("base64url") },
      { site: "evil.test" },
      { flags: VERIFIED | ATTESTED },
    ];
    for (const lie of lies)
      assert.deepEqual(refusal((await register(db, key, lie)).error), FAILED, JSON.stringify(lie));
    assert.equal((await register(db, key)).error, null);
    const other = await member(bench);
    for (const lie of [
      ...lies.slice(0, 2),
      { type: "webauthn.create" },
      ...lies.slice(3, 5),
      { flags: VERIFIED | SYNCED },
      // It cannot be copied all of a sudden.
      { flags: PRESENT | VERIFIED },
      { userHandle: Buffer.from(other.id).toString("base64url") },
      { userHandle: "" },
    ])
      assert.deepEqual(refusal((await signIn(bench, key, lie)).error), FAILED, JSON.stringify(lie));
    const stranger = new Passkey(HOME);
    stranger.id = key.id;
    stranger.create({ challenge: "", rp: { id: "" }, user: { id: "" } });
    const userHandle = Buffer.from((await db.auth.getUser()).data.user!.id).toString("base64url");
    assert.deepEqual(refusal((await signIn(bench, stranger, { userHandle })).error), FAILED);
    assert.equal((await signIn(bench, key)).error, null);
  });

  test("answer a challenge once, and their own", async () => {
    const { db } = await member(bench);
    const key = new Passkey(HOME);
    const begun = (await db.auth.passkey.startRegistration()).data!;
    const [challengeId, credential] = [begun.challenge_id, key.create(begun.options as any)];
    const verify = (who: Client) =>
      who.auth.passkey.verifyRegistration({ challengeId, credential });
    const UNKNOWN = [400, "webauthn_challenge_not_found"];
    const other = await member(bench);
    assert.deepEqual(refusal((await verify(other.db)).error), UNKNOWN);
    const both = await Promise.all([verify(db), verify(db)]);
    const errors = both.map(({ error }) => error).sort((a) => (a ? 1 : -1));
    assert.equal(errors[0], null);
    assert.deepEqual(refusal(errors[1]), UNKNOWN);

    const asked = (await db.auth.passkey.startAuthentication()).data!;
    const answer = { challengeId: asked.challenge_id, credential: key.get(asked.options as any) };
    const enter = () => bench.client().auth.passkey.verifyAuthentication(answer);
    assert.deepEqual(refusal((await db.auth.passkey.verifyRegistration(answer)).error), UNKNOWN);
    assert.equal((await enter()).error, null);
    assert.deepEqual(refusal((await enter()).error), UNKNOWN);

    const late = (await db.auth.passkey.startAuthentication()).data!;
    await bench.sql(
      "update auth.webauthn_challenges set expires_at = now() - interval '1 second' where id = $1",
      late.challenge_id,
    );
    const over = await bench.client().auth.passkey.verifyAuthentication({
      ...{ challengeId: late.challenge_id, credential: key.get(late.options as any) },
    });
    assert.deepEqual(refusal(over.error), [400, "webauthn_challenge_expired"]);
  });

  test("are looked after by their owner and by an administrator", async () => {
    const { id, db } = await member(bench);
    const keys = [new Passkey(HOME), new Passkey(HOME), new Passkey(HOME)];
    keys[0].model = Buffer.from("fbfc3007154e4ecc8c0b6e020557d7bd", "hex");
    for (const key of keys) assert.equal((await register(db, key)).error, null);
    const known = (await db.auth.passkey.list()).data!;
    assert.deepEqual(
      known.map((key) => key.friendly_name),
      ["Apple Passwords", "Passkey", "Passkey"],
    );
    assert.deepEqual(Object.keys(known[0]).sort(), ["created_at", "friendly_name", "id"]);
    assert.deepEqual(refusal((await register(db, new Passkey(HOME))).error), [
      422,
      "too_many_passkeys",
    ]);

    const [passkeyId, second, third] = known.map((key) => key.id);
    const update = (friendlyName: string, who = db) =>
      who.auth.passkey.update({ passkeyId, friendlyName });
    assert.equal((await update("My phone")).data!.friendly_name, "My phone");
    assert.deepEqual(refusal((await update("")).error), [400, "validation_failed"]);
    assert.deepEqual(refusal((await update("x".repeat(121))).error), [400, "validation_failed"]);
    const other = await member(bench);
    const NOT_FOUND = [404, "validation_failed"];
    assert.deepEqual(refusal((await update("mine", other.db)).error), NOT_FOUND);
    assert.deepEqual(refusal((await other.db.auth.passkey.delete({ passkeyId })).error), NOT_FOUND);
    assert.equal((await db.auth.passkey.delete({ passkeyId })).error, null);
    assert.deepEqual(refusal((await db.auth.passkey.delete({ passkeyId })).error), NOT_FOUND);
    assert.deepEqual(refusal((await signIn(bench, keys[0])).error), FAILED);

    // Somebody else's cannot be taken over.
    const taken = await register(other.db, keys[1]);
    // GoTrue means to say the same, and trips over its own check.
    const wanted = bench.onGotrue ? [500, undefined] : [422, "webauthn_credential_exists"];
    assert.deepEqual(refusal(taken.error), wanted);

    const { passkey } = bench.admin;
    const listed = await passkey.listPasskeys({ userId: id });
    assert.deepEqual(
      listed.data!.map((key) => key.id),
      [second, third],
    );
    assert.equal((await passkey.deletePasskey({ userId: id, passkeyId: second })).error, null);
    const wrong = await passkey.deletePasskey({ userId: other.id, passkeyId: third });
    assert.deepEqual(refusal(wrong.error), NOT_FOUND);
    const nobody = crypto.randomUUID();
    assert.deepEqual(refusal((await passkey.listPasskeys({ userId: nobody })).error), [
      404,
      "user_not_found",
    ]);
  });

  test("are on record", async () => {
    const { id, db } = await member(bench);
    await record(bench);
    const key = new Passkey(HOME);
    const compare = async (...expected: unknown[]) =>
      assert.deepEqual(await record(bench), [expected]);
    const passkeyId = (await register(db, key)).data!.id;
    await compare("owner", "passkey_created", "user", ["passkey_id"], true);
    await signIn(bench, key);
    await compare("owner", "login", "account", ["passkey_id"], true);
    await db.auth.passkey.update({ passkeyId, friendlyName: "Phone" });
    await compare("owner", "passkey_updated", "user", ["passkey_id"], true);
    await signIn(bench, key, { origin: "https://evil.test" });
    assert.deepEqual(await record(bench), []);
    await db.auth.passkey.delete({ passkeyId });
    await compare("owner", "passkey_deleted", "user", ["passkey_id"], true);
    const other = (await register(db, key)).data!.id;
    await record(bench);
    await bench.admin.passkey.deletePasskey({ userId: id, passkeyId: other });
    await compare("admin", "passkey_deleted", "user", ["passkey_id", "user_id"], true);
  });

  test("are named after a phone where there is no address", async () => {
    const phone = `1555${String(Date.now()).slice(-7)}`;
    const made = await bench.admin.createUser({ phone, password, phone_confirm: true });
    const db = bench.client();
    await bench.sql("update auth.users set email = null where id = $1", made.data.user!.id);
    const address = bench.anyEmail();
    const link = await bench.admin.updateUserById(made.data.user!.id, {
      ...{ email: address, email_confirm: true },
    });
    assert.equal(link.error, null);
    await db.auth.signInWithPassword({ email: address, password });
    await bench.sql("update auth.users set email = null where id = $1", made.data.user!.id);
    const { user } = (await db.auth.passkey.startRegistration()).data!.options as any;
    assert.deepEqual([user.name, user.displayName], [phone, phone]);
  });

  test("do not get around a ban, a mail nobody opened, or being a guest", async () => {
    const { id, db } = await member(bench);
    const key = new Passkey(HOME);
    assert.equal((await register(db, key)).error, null);
    await bench.admin.updateUserById(id, { ban_duration: "1h" });
    assert.deepEqual(refusal((await signIn(bench, key)).error), [403, "user_banned"]);
    await bench.admin.updateUserById(id, { ban_duration: "none" });
    await bench.sql("update auth.users set email_confirmed_at = null where id = $1", id);
    assert.deepEqual(refusal((await signIn(bench, key)).error), [403, "email_not_confirmed"]);
    const phone = `1555${String(Date.now()).slice(-7)}`;
    const wait = "update auth.users set email_confirmed_at = now(), phone = $2 where id = $1";
    await bench.sql(wait, id, phone);
    assert.deepEqual(refusal((await signIn(bench, key)).error), [403, "phone_not_confirmed"]);

    const guest = bench.client();
    assert.equal((await guest.auth.signInAnonymously()).error, null);
    assert.deepEqual(refusal((await register(guest, new Passkey(HOME))).error), [
      403,
      "no_authorization",
    ]);
    assert.deepEqual((await guest.auth.passkey.list()).data, []);
  });

  test("say what is wrong with a request", async () => {
    const { db } = await member(bench);
    const token = (await db.auth.getSession()).data.session!.access_token;
    const authorization = `Bearer ${token}`;
    for (const ceremony of ["registration", "authentication"]) {
      const ask = async (body: object) => {
        const answer = await bench.post(`/passkeys/${ceremony}/verify`, body, { authorization });
        return [answer.status, answer.body.error_code, answer.body.msg];
      };
      const invalid = (message: string) => [400, "validation_failed", message];
      assert.deepEqual(await ask({}), invalid("challenge_id is required"));
      const challenge_id = crypto.randomUUID();
      assert.deepEqual(await ask({ challenge_id }), invalid("credential is required"));
      const credential = {};
      assert.deepEqual(
        await ask({ challenge_id: "x", credential }),
        invalid("challenge_id must be a valid UUID"),
      );
      const begun = await bench.post(`/passkeys/${ceremony}/options`, {}, { authorization });
      const unread = await ask({ challenge_id: begun.body.challenge_id, credential });
      assert.deepEqual(unread, [...FAILED, "Invalid credential response"]);
    }
  });
});

async function enroll(db: Client, friendlyName = "key") {
  const { data, error } = await db.auth.mfa.enroll({ factorType: "webauthn", friendlyName });
  if (error) throw error;
  return data!.id;
}
/** From the challenge to the answer, through the client library as a browser would. */
async function use(db: Client, factorId: string, key: Passkey, lies: Lies = {}, as?: "create") {
  const webauthn = { rpId: "localhost", rpOrigins: [HOME] };
  const begun = await db.auth.mfa.challenge({ factorId, webauthn });
  if (begun.error) return begun;
  return answer(db, factorId, begun.data as any, key, lies, as);
}
async function answer(
  db: Client,
  factorId: string,
  begun: any,
  key: Passkey,
  lies: Lies = {},
  as?: "create",
) {
  const { type, credential_options } = begun.webauthn;
  const { challenge, ...options } = credential_options.publicKey;
  const text = (bytes: any) =>
    typeof bytes === "string" ? bytes : Buffer.from(bytes).toString("base64url");
  const asked = {
    ...options,
    challenge: text(challenge),
    ...(options.user && { user: { id: text(options.user.id) } }),
    ...(as && { rp: { id: "localhost" }, user: { id: "x" } }),
  };
  const kind = as ?? type;
  const credential = kind === "create" ? key.create(asked, lies) : key.get(asked, lies);
  const credential_response = { ...credential, toJSON: () => credential };
  const webauthn = { type: kind, rpId: "localhost", credential_response } as any;
  return db.auth.mfa.verify({ factorId, challengeId: begun.id, webauthn });
}
const token = async (db: Client) => (await db.auth.getSession()).data.session!.access_token;

onBoth("security keys", settings, (bench) => {
  test("raise a session, and are asked for in the next", async () => {
    const { id, email, db } = await member(bench);
    const factorId = await enroll(db);
    const begun = await bench.post(
      `/factors/${factorId}/challenge`,
      {},
      { authorization: `Bearer ${await token(db)}` },
    );
    const { publicKey } = begun.body.webauthn.credential_options;
    const { challenge, pubKeyCredParams, ...options } = publicKey;
    assert.deepEqual(options, {
      rp: { name: "Compat", id: "localhost" },
      user: { id: Buffer.from(id).toString("base64url"), name: email, displayName: email },
      ...{ timeout: 300_000, authenticatorSelection: {} },
    });
    assert.deepEqual([begun.body.type, begun.body.webauthn.type], ["webauthn", "create"]);

    const key = new Passkey(HOME);
    assert.equal((await use(db, factorId, key)).error, null);
    assert.deepEqual(said(await token(db)), ["aal2", ["mfa/webauthn", "password"]]);
    const { all } = (await db.auth.mfa.listFactors()).data!;
    assert.deepEqual([all[0].status, all[0].factor_type], ["verified", "webauthn"]);

    const next = bench.client();
    await next.auth.signInWithPassword({ email, password });
    const level = (await next.auth.mfa.getAuthenticatorAssuranceLevel()).data!;
    assert.deepEqual([level.currentLevel, level.nextLevel], ["aal1", "aal2"]);
    const asked = await bench.post(
      `/factors/${factorId}/challenge`,
      {},
      { authorization: `Bearer ${await token(next)}` },
    );
    const { credential_options, type } = asked.body.webauthn;
    assert.equal(type, "request");
    const { challenge: _, ...request } = credential_options.publicKey;
    const transports = ["internal", "hybrid"];
    const own = { type: "public-key", id: key.id.toString("base64url"), transports };
    assert.deepEqual(request, { timeout: 300_000, rpId: "localhost", allowCredentials: [own] });
    key.count = 7;
    assert.equal((await use(next, factorId, key)).error, null);
    assert.deepEqual(said(await token(next)), ["aal2", ["mfa/webauthn", "password"]]);
    assert.equal((await next.auth.mfa.unenroll({ factorId })).error, null);
  });

  test("are on record, and entitle to codes to recover with", async () => {
    const { email, db } = await member(bench);
    await record(bench);
    const factorId = await enroll(db);
    const key = new Passkey(HOME);
    assert.equal((await use(db, factorId, key)).error, null);
    const known = (await record(bench)).map(([, action, kind, traits]) => [action, kind, traits]);
    const expected = [
      ["factor_in_progress", "factor", ["factor_id", "factor_type"]],
      ["challenge_created", "factor", ["factor_id", "factor_status"]],
      ["verification_attempted", "factor", ["challenge_id", "factor_id", "factor_type"]],
      ["token_revoked", "token", []],
    ];
    // GoTrue forgets the challenge of this kind alone.
    assert.deepEqual(known, bench.onGotrue ? expected.toSpliced(1, 1) : expected);

    const ask = async (who: Client, path: string, body: object) =>
      bench.post(`/factors/recovery-codes${path}`, body, {
        authorization: `Bearer ${await token(who)}`,
      });
    const { codes } = (await ask(db, "", {})).body;
    const next = bench.client();
    await next.auth.signInWithPassword({ email, password });
    const raised = await ask(next, "/verify", { code: codes[0] });
    assert.equal(raised.status, 200, JSON.stringify(raised.body));
    assert.equal(claims(raised.body.access_token).aal, "aal2");
  });

  test("let nobody by who has another, or none", async () => {
    const { email, db } = await member(bench);
    const factorId = await enroll(db);
    const key = new Passkey(HOME);
    const refused = async (attempt: ReturnType<typeof use>) => {
      const { error } = await attempt;
      assert.ok(error!.status! >= 400, JSON.stringify(error));
    };
    await refused(use(db, factorId, key, { origin: "https://evil.test" }));
    await refused(use(db, factorId, key, { site: "evil.test" }));
    assert.equal((await use(db, factorId, key)).error, null);

    const thief = bench.client();
    await thief.auth.signInWithPassword({ email, password });
    await refused(use(thief, factorId, new Passkey(HOME)));
    // Nor by making one now.
    await refused(use(thief, factorId, new Passkey(HOME), {}, "create"));
    assert.deepEqual(said(await token(thief)), ["aal1", ["password"]]);
    const removed = await thief.auth.mfa.unenroll({ factorId });
    assert.deepEqual(refusal(removed.error), [422, "insufficient_aal"]);
    assert.deepEqual(refusal((await register(thief, new Passkey(HOME))).error), [
      403,
      "insufficient_aal",
    ]);

    const webauthn = { rpId: "localhost" };
    const begun = (await thief.auth.mfa.challenge({ factorId, webauthn })).data as any;
    assert.equal((await answer(thief, factorId, begun, key)).error, null);
    await refused(answer(thief, factorId, begun, key) as any);
  });

  test("say what is wrong with a request", async () => {
    const { db } = await member(bench);
    const factorId = await enroll(db);
    const again = await db.auth.mfa.enroll({ factorType: "webauthn", friendlyName: "key" });
    assert.deepEqual(refusal(again.error), [422, "mfa_factor_name_conflict"]);
    const authorization = `Bearer ${await token(db)}`;
    const begun = await bench.post(`/factors/${factorId}/challenge`, {}, { authorization });
    for (const [webauthn, message] of [
      [undefined, "WebAuthn config required"],
      [{ type: "make", credential_response: {} }, "WebAuthn type must be create or request"],
      [{ type: "create" }, "credential_response required"],
      [{ type: "create", credential_response: {} }, "Invalid credential_response"],
    ] as const) {
      const body = { challenge_id: begun.body.id, webauthn };
      const answer = await bench.post(`/factors/${factorId}/verify`, body, { authorization });
      assert.deepEqual([answer.status, answer.body.msg], [400, message]);
    }
  });
});

onBoth("passkeys nobody asked for", { signup: true }, (bench) => {
  test("are off", async () => {
    const { db } = await member(bench);
    const OFF = [404, "passkey_disabled"];
    assert.deepEqual(refusal((await db.auth.passkey.startAuthentication()).error), OFF);
    assert.deepEqual(refusal((await db.auth.passkey.startRegistration()).error), OFF);
    assert.deepEqual(refusal((await db.auth.passkey.list()).error), OFF);
    await assert.rejects(enroll(db), { status: 422, code: "mfa_webauthn_enroll_not_enabled" });
  });
});
