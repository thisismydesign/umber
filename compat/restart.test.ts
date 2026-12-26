// What survives a restart, and a change of backend: `node --test compat/restart.test.ts`.

import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { after, before, test } from "node:test";
import { type SupabaseClient, createClient } from "@supabase/supabase-js";
import { Upload } from "tus-js-client";
import { letIn, settings } from "./lib/application.ts";
import { Authenticator } from "./lib/authenticator.ts";
import { Passkey } from "./lib/passkey.ts";
import { type Backend, JWT_SECRET, type Stack, start } from "./lib/stack.ts";

const BACKEND: Backend = "native";
const options = { auth: { persistSession: false, autoRefreshToken: false } };
const password = "a long password";
const PNG = new Blob(["png"], { type: "image/png" });
let stack: Stack;
const client = () => createClient(stack.url, stack.publishableKey, options);

const gotrue = {
  ...{ GOTRUE_PASSKEY_ENABLED: "true", GOTRUE_MFA_WEB_AUTHN_ENROLL_ENABLED: "true" },
  ...{ GOTRUE_MFA_WEB_AUTHN_VERIFY_ENABLED: "true", GOTRUE_WEBAUTHN_RP_ID: "localhost" },
  GOTRUE_WEBAUTHN_RP_DISPLAY_NAME: "Compat",
  GOTRUE_WEBAUTHN_RP_ORIGINS: "http://localhost:3000",
};

before(async () => void (stack = await start(BACKEND, { gotrue })));
after(() => stack.stop());

/** An account with a session, a row and a file. */
async function settle() {
  const admin = createClient(stack.url, stack.secretKey, options);
  const email = `${randomUUID()}@example.test`;
  const made = await admin.auth.admin.createUser({ email, password, email_confirm: true });
  const id = made.data.user!.id;
  const db = client();
  const { data } = await db.auth.signInWithPassword({ email, password });
  assert.equal((await db.from("lists").insert({ title: "Kept" })).error, null);
  const path = `${id}/kept.png`;
  assert.equal((await db.storage.from("images").upload(path, PNG)).error, null);
  const link = await db.storage.from("images").createSignedUrl(path, 600);
  return { id, email, path, session: data.session!, link: link.data!.signedUrl };
}

/** Everything of theirs still works, the session first. */
async function check(account: Awaited<ReturnType<typeof settle>>) {
  const db = client();
  const restored = await db.auth.setSession(account.session);
  assert.equal(restored.error, null);
  assert.equal((await db.auth.getUser()).data.user?.id, account.id);
  await hasEverything(db, account);
  const refreshed = await db.auth.refreshSession();
  assert.equal(refreshed.error, null);
  account.session = refreshed.data.session!;
  const again = client();
  const { email } = account;
  assert.equal((await again.auth.signInWithPassword({ email, password })).error, null);
  await hasEverything(again, account);
  assert.equal((await fetch(account.link)).status, 200);
}

async function hasEverything(db: SupabaseClient, { path }: { path: string }) {
  assert.equal((await db.from("lists").select("title")).data?.[0].title, "Kept");
  assert.equal((await db.storage.from("images").download(path)).data?.size, PNG.size);
}

test("accounts, sessions, rows, files and links outlive the process", async () => {
  const account = await settle();
  await stack.restart(BACKEND);
  await check(account);
});

test("an upload goes on where the process stopped", async () => {
  const headers = { apikey: stack.secretKey, authorization: `Bearer ${stack.secretKey}` };
  const file = Buffer.alloc(100_000, "piece");
  const metadata = { bucketName: "open", objectName: `${randomUUID()}.txt` };
  const endpoint = `${stack.url}/storage/v1/upload/resumable`;
  const options = { endpoint, headers, metadata, chunkSize: 60_000, retryDelays: null };
  const send = (more: object, stop = false) =>
    new Promise<Upload>((done, onError) => {
      const onSuccess = () => done(upload);
      const onChunkComplete = () => void (stop && upload.abort().then(onSuccess));
      const upload = new Upload(file, { ...options, onSuccess, onError, onChunkComplete, ...more });
      upload.start();
    });
  const { url: uploadUrl } = await send({}, true);
  await stack.restart(BACKEND);
  const reached: number[] = [];
  await send({ uploadUrl, onProgress: (sent: number) => void reached.push(sent) });
  assert.equal(reached[0], 60_000);
  const { storage } = createClient(stack.url, stack.secretKey);
  const { data } = await storage.from("open").download(metadata.objectName);
  assert.ok(file.equals(Buffer.from(await data!.arrayBuffer())));
});

test("GoTrue and PostgREST take over the database, and hand it back", async () => {
  const ours = await settle();
  await stack.restart("gotrue_postgrest");
  await check(ours);
  const theirs = await settle();
  await stack.restart(BACKEND);
  await check(ours);
  await check(theirs);
});

test("passkeys and security keys work wherever they were made", async () => {
  const [id, name, origins] = ["localhost", "Compat", "http://localhost:3000"];
  const env = {
    ...{ FERRUMBASE_ENABLE_PASSKEYS: "true", FERRUMBASE_MFA_WEBAUTHN_ENROLL: "true" },
    ...{ FERRUMBASE_MFA_WEBAUTHN_VERIFY: "true", FERRUMBASE_WEBAUTHN_RP_NAME: name },
  };
  const made: { email: string; passkey: Passkey; key: Passkey; factorId: string }[] = [];
  const webauthn = { rpId: id, rpOrigins: [origins] };
  const answer = async (db: SupabaseClient, factorId: string, key: Passkey) => {
    const { data } = await db.auth.mfa.challenge({ factorId, webauthn });
    const { type, credential_options } = data!.webauthn as any;
    const { challenge, user } = credential_options.publicKey;
    const text = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
    const asked = {
      challenge: text(challenge),
      rpId: id,
      rp: { id },
      user: { id: user && text(user.id) },
    };
    key.count++;
    const credential = type === "create" ? key.create(asked) : key.get(asked);
    const credential_response = { ...credential, toJSON: () => credential };
    const given = { type, rpId: id, credential_response } as any;
    return db.auth.mfa.verify({ factorId, challengeId: data!.id, webauthn: given });
  };
  for (const backend of [BACKEND, "gotrue_postgrest", BACKEND] as const) {
    await stack.restart(backend, env);
    for (const { email, passkey, key, factorId } of made) {
      const db = client();
      const { data } = await db.auth.passkey.startAuthentication();
      const credential = passkey.get(data!.options as any);
      const challengeId = data!.challenge_id;
      const entered = await db.auth.passkey.verifyAuthentication({ challengeId, credential });
      assert.equal(entered.data?.user?.email, email, entered.error?.message);
      assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
      assert.equal((await answer(db, factorId, key)).error, null);
    }
    const { email } = await settle();
    const db = client();
    assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
    const [passkey, key] = [new Passkey(origins), new Passkey(origins)];
    const { data } = await db.auth.passkey.startRegistration();
    const credential = passkey.create(data!.options as any);
    const kept = { challengeId: data!.challenge_id, credential };
    assert.equal((await db.auth.passkey.verifyRegistration(kept)).error, null);
    const enrolled = await db.auth.mfa.enroll({ factorType: "webauthn", friendlyName: "key" });
    const factorId = enrolled.data!.id;
    assert.equal((await answer(db, factorId, key)).error, null);
    made.push({ email, passkey, key, factorId });
  }
});

test("a code made here opens in GoTrue, and only once", async () => {
  await stack.restart(BACKEND);
  const { auth } = createClient(stack.url, stack.secretKey, options);
  const { email } = await settle();
  const code = async () => {
    const { data } = await auth.admin.generateLink({ type: "magiclink", email });
    return { type: "email" as const, email, token: data.properties!.email_otp };
  };
  const spent = await code();
  assert.equal((await client().auth.verifyOtp(spent)).error, null);
  await stack.restart("gotrue_postgrest");
  assert.equal((await client().auth.verifyOtp(spent)).error?.code, "otp_expired");
  await stack.restart(BACKEND);
  const kept = await code();
  await stack.restart("gotrue_postgrest");
  assert.equal((await client().auth.verifyOtp(kept)).error, null);
});

test("GoTrue reads every kind of second factor made here", async () => {
  await stack.restart(BACKEND, {
    FERRUMBASE_MFA_PHONE_ENROLL: "true",
    FERRUMBASE_MFA_RECOVERY_CODES_ENROLL: "true",
  });
  const { email } = await settle();
  const auth = { ...options.auth, experimental: { recoveryCodes: true } };
  const db = createClient(stack.url, stack.publishableKey, { auth });
  await db.auth.signInWithPassword({ email, password });
  const { data } = await db.auth.mfa.enroll({ factorType: "totp", friendlyName: "app" });
  const code = await new Authenticator(data!.totp.secret).code();
  const raised = await db.auth.mfa.challengeAndVerify({ factorId: data!.id, code });
  assert.equal(raised.error, null);
  const phone = await db.auth.mfa.enroll({ factorType: "phone", friendlyName: "phone", phone: "+15550100001" }); // prettier-ignore
  assert.equal(phone.error, null);
  const { codes } = (await db.auth.mfa.recoveryCodes.generate()).data!;
  const gotrue = { GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED: "true" };
  await stack.restart("gotrue_postgrest", {}, gotrue);
  const there = createClient(stack.url, stack.publishableKey, { auth });
  const again = await there.auth.signInWithPassword({ email, password });
  assert.equal(again.error, null);
  const kinds = again.data.user!.factors!.map(({ factor_type }) => factor_type).toSorted();
  assert.deepEqual(kinds, ["phone", "recovery_code", "totp"]);
  assert.equal((await there.auth.mfa.recoveryCodes.verify({ code: codes[0] })).error, null);
  await stack.restart(BACKEND);
});

test("an application goes on with GoTrue, and comes back", async () => {
  await stack.restart(BACKEND, settings("FERRUMBASE"));
  const { email } = await settle();
  const db = client();
  await db.auth.signInWithPassword({ email, password });
  const application = await letIn(stack, db);
  await stack.restart("gotrue_postgrest", {}, settings("GOTRUE"));
  await application.go(stack.url);
  assert.equal((await db.auth.oauth.listGrants()).data![0].client.id, application.id);
  await stack.restart(BACKEND, settings("FERRUMBASE"));
  await application.go(stack.url);
});

test("signing keys come, change and go without anybody being refused", async () => {
  const key = (kid: string) => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    return { ...privateKey.export({ format: "jwk" }), kid, alg: "ES256" };
  };
  const [first, second] = [key("first"), key("second")];
  const k = Buffer.from(JWT_SECRET).toString("base64url");
  const secret = { kty: "oct", alg: "HS256", kid: "secret", k };
  const [signs, stays] = [["sign", "verify"], ["verify"]];
  const lists = [
    [{ ...first, key_ops: signs }],
    [{ ...first, key_ops: signs }, { ...second, key_ops: stays }], // prettier-ignore
    [{ ...first, key_ops: stays }, { ...second, key_ops: signs }], // prettier-ignore
    [{ ...second, key_ops: signs }],
    [{ ...second, key_ops: signs }, { ...secret, key_ops: stays }], // prettier-ignore
    [{ ...second, key_ops: stays }, { ...secret, key_ops: signs }], // prettier-ignore
    undefined,
  ];
  const { email } = await settle();
  const db = client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  for (const [step, keys] of lists.entries()) {
    await stack.restart(BACKEND, keys && { FERRUMBASE_JWT_KEYS: JSON.stringify(keys) });
    // With the token from before, as clients have it until its hour is over, and with the next.
    for (const refreshed of [false, true]) {
      if (refreshed) assert.equal((await db.auth.refreshSession()).error, null);
      const answers = [
        (await db.auth.getUser()).error,
        (await db.from("lists").select()).error,
        (await db.storage.from("images").list()).error,
      ];
      assert.deepEqual(answers, [null, null, null], `step ${step}, refreshed: ${refreshed}`);
    }
  }
});

test("a new signing secret leaves sessions and links alone until they expire", async () => {
  const account = await settle();
  await stack.restart(BACKEND, {
    FERRUMBASE_JWT_SECRET: "another-secret-that-is-just-as-long-as-the-first",
    FERRUMBASE_PREVIOUS_JWT_SECRETS: "super-secret-jwt-token-with-at-least-32-characters-long",
  });
  await check(account);
  await stack.restart(BACKEND, {
    FERRUMBASE_JWT_SECRET: "another-secret-that-is-just-as-long-as-the-first",
  });
  assert.equal((await fetch(account.link)).status, 400);
});

test("a key taken off the list stops working", async () => {
  const { url, publishableKey, secretKey } = stack;
  const status = async (key: string) =>
    (await fetch(`${url}/rest/v1/rpc/whoami`, { headers: { apikey: key } })).status;
  await stack.restart(BACKEND, {
    FERRUMBASE_PUBLISHABLE_KEYS: `sb_publishable_new,${publishableKey}`,
    FERRUMBASE_SECRET_KEYS: "sb_secret_new",
  });
  assert.deepEqual([await status(publishableKey), await status("sb_publishable_new")], [200, 200]);
  assert.deepEqual([await status(secretKey), await status("sb_secret_new")], [401, 200]);
});
