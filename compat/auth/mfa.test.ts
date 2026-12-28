// A second factor from an authenticator app, and what it lets a session do.

import assert from "node:assert/strict";
import { test } from "node:test";
import { Authenticator } from "../lib/authenticator.ts";
import { Bench, onBoth, refusal } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";
import { start } from "../lib/stack.ts";

const password = "a long password";
type Client = ReturnType<Bench["client"]>;

async function member(bench: Bench) {
  const email = bench.anyEmail();
  const made = await bench.admin.createUser({ email, password, email_confirm: true });
  return { id: made.data.user!.id, email, db: await signIn(bench, email) };
}
async function signIn(bench: Bench, email: string) {
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return db;
}
async function enroll(db: Client, friendlyName = "phone") {
  const { data, error } = await db.auth.mfa.enroll({ factorType: "totp", friendlyName });
  assert.equal(error, null);
  return { id: data!.id, app: new Authenticator(data!.totp.secret), shown: data! };
}
const verify = async (db: Client, factorId: string, code: string) =>
  db.auth.mfa.challengeAndVerify({ factorId, code });
/** Somebody with an authenticator, in a session that has used it. */
async function guarded(bench: Bench) {
  const person = await member(bench);
  const { id: factor, app } = await enroll(person.db);
  assert.equal((await verify(person.db, factor, await app.code())).error, null);
  return { ...person, factor, app };
}
const token = async (db: Client) => (await db.auth.getSession()).data.session!.access_token;
const level = async (db: Client) => {
  const { data } = await db.auth.mfa.getAuthenticatorAssuranceLevel();
  return [data!.currentLevel, data!.nextLevel];
};
/** Sorted, since GoTrue's order is no order within a second. */
const methods = async (db: Client) =>
  claims(await token(db))
    .amr.map((entry: any) => entry.method)
    .sort();

onBoth(
  "an authenticator",
  { signup: true, anonymous: true, securePasswordChange: false },
  (bench) => {
    // prettier-ignore
    test("is shown once, and counts once it has been used", async () => {
    const { db, email } = await member(bench);
    const { id, app, shown } = await enroll(db);
    assert.deepEqual([shown.type, shown.friendly_name], ["totp", "phone"]);
    const { secret, uri, qr_code } = shown.totp;
    assert.match(secret, /^[A-Z2-7]{32}$/);
    const address = new URL(uri);
    assert.equal(address.protocol + address.host, "otpauth:totp");
    assert.equal(decodeURIComponent(address.pathname), `/localhost:3000:${email}`);
    assert.deepEqual(Object.fromEntries(address.searchParams), {
      ...{ algorithm: "SHA1", digits: "6", period: "30" },
      ...{ issuer: "localhost:3000", secret },
    });
    assert.match(qr_code, /^data:image\/svg\+xml;utf-8,<\?xml[^>]*>[\s\S]*<svg [\s\S]*<\/svg>\s*$/);
    assert.ok(!qr_code.includes("#"));

    const listed = await db.auth.mfa.listFactors();
    assert.deepEqual([listed.data?.all.length, listed.data?.totp.length], [1, 0]);
    assert.equal(listed.data?.all[0].status, "unverified");
    assert.deepEqual(await level(db), ["aal1", "aal1"]);
    const wrong = await verify(db, id, app.wrong());
    assert.deepEqual(refusal(wrong.error), [422, "mfa_verification_failed"]);

    const before = (await db.auth.getSession()).data.session!;
    const { data, error } = await verify(db, id, await app.code());
    assert.equal(error, null);
    assert.equal(data!.token_type, "bearer");
    assert.notEqual(data!.refresh_token, before.refresh_token);
    assert.equal(data!.user.id, before.user.id);
    assert.deepEqual(await level(db), ["aal2", "aal2"]);
    assert.deepEqual(await methods(db), ["password", "totp"]);
    assert.equal(claims(await token(db)).session_id, claims(before.access_token).session_id);
    const [factor] = (await db.auth.getUser()).data.user!.factors!;
    const { created_at, updated_at, ...rest } = factor;
    assert.ok(created_at && updated_at);
    assert.ok((rest as any).last_challenged_at);
    delete (rest as any).last_challenged_at;
    assert.deepEqual(rest, { id, friendly_name: "phone", factor_type: "totp", status: "verified", phone: "" }); // prettier-ignore
  });

    test("is asked for in every new session, which stays below until then", async () => {
      const { email, factor, app, db } = await guarded(bench);
      const later = await signIn(bench, email);
      assert.deepEqual(await level(later), ["aal1", "aal2"]);
      assert.equal((await verify(later, factor, await app.code())).error, null);
      assert.deepEqual(await level(later), ["aal2", "aal2"]);
      assert.equal((await later.auth.refreshSession()).error, null);
      assert.deepEqual(await level(later), ["aal2", "aal2"]);
      assert.deepEqual(await methods(later), ["password", "totp"]);
      assert.equal((await db.auth.getUser()).error, null);
    });

    test("ends the user's sessions that have not used one", async () => {
      const { email, db } = await member(bench);
      const [other, raised] = [await signIn(bench, email), await enroll(db)];
      await verify(db, raised.id, await raised.app.code());
      assert.equal((await other.auth.getUser()).error?.name, "AuthSessionMissingError");
      assert.equal((await db.auth.getUser()).error, null);
    });

    test("decides what policies let a session do", async () => {
      const { email, factor, app, db } = await guarded(bench);
      await bench.sql(`create table if not exists public.vaulted (id int);
      insert into public.vaulted values (1);
      alter table public.vaulted enable row level security;
      grant select on public.vaulted to authenticated;
      create policy "second factor" on public.vaulted for select to authenticated
        using ((select auth.jwt() ->> 'aal') = 'aal2');
      notify pgrst, 'reload schema'`);
      const seen = async (db: Client) => {
        for (;;) {
          const { data, error } = await db.from("vaulted").select("id");
          if (!error) return data!.length;
          assert.equal(error.code, "PGRST205");
          await new Promise((done) => setTimeout(done, 50));
        }
      };
      const later = await signIn(bench, email);
      assert.deepEqual([await seen(db), await seen(later)], [1, 0]);
      await verify(later, factor, await app.code());
      assert.equal(await seen(later), 1);
    });

    test("is needed to change what guards the account", async () => {
      const { email, factor, app } = await guarded(bench);
      const db = await signIn(bench, email);
      for (const change of [{ password: "another password" }, { email: bench.anyEmail() }]) {
        const { error } = await db.auth.updateUser(change);
        assert.deepEqual(refusal(error), [401, "insufficient_aal"]);
      }
      assert.equal((await db.auth.updateUser({ data: { a: 1 } })).error, null);
      const taken = await db.auth.mfa.unenroll({ factorId: factor });
      assert.deepEqual(refusal(taken.error), [422, "insufficient_aal"]);
      const another = await db.auth.mfa.enroll({ factorType: "totp", friendlyName: "second" });
      assert.deepEqual(refusal(another.error), [403, "insufficient_aal"]);
      await verify(db, factor, await app.code());
      assert.equal((await db.auth.updateUser({ password: "another password" })).error, null);
    });

    test("goes, and takes its sessions back down", async () => {
      const { db, factor } = await guarded(bench);
      const { data, error } = await db.auth.mfa.unenroll({ factorId: factor });
      assert.equal(error, null);
      assert.deepEqual(data, { id: factor });
      assert.deepEqual(await level(db), ["aal2", "aal2"]);
      await db.auth.refreshSession();
      assert.deepEqual(await level(db), ["aal1", "aal1"]);
      assert.deepEqual(await methods(db), ["password"]);
      assert.equal((await db.auth.getUser()).data.user!.factors, undefined);
      const again = await db.auth.mfa.unenroll({ factorId: factor });
      assert.deepEqual(refusal(again.error), [404, "mfa_factor_not_found"]);
    });

    test("may be one of several, each by its own name", async () => {
      const { db, id } = await guarded(bench);
      const same = await db.auth.mfa.enroll({ factorType: "totp", friendlyName: "phone" });
      assert.deepEqual(refusal(same.error), [422, "mfa_factor_name_conflict"]);
      const tablet = await enroll(db, "tablet");
      await enroll(db, "never used");
      assert.equal((await verify(db, tablet.id, await tablet.app.code())).error, null);
      const names = (await db.auth.mfa.listFactors()).data!.all.map(
        (factor) => factor.friendly_name,
      );
      assert.deepEqual(names.sort(), ["phone", "tablet"]);
      for (let n = 0; n < 8; n++) await enroll(db, `spare ${n}`);
      const more = await db.auth.mfa.enroll({ factorType: "totp", friendlyName: "one more" });
      assert.deepEqual(refusal(more.error), [422, "too_many_enrolled_mfa_factors"]);
      assert.equal((await bench.admin.mfa.listFactors({ userId: id })).data?.factors.length, 10);
    });

    test("is an administrator's to take away", async () => {
      const { id: userId, db, factor: id } = await guarded(bench);
      const { data } = await bench.admin.mfa.listFactors({ userId });
      assert.deepEqual(data?.factors.map(({ id, status }) => [id, status]), [[id, "verified"]]); // prettier-ignore
      assert.equal((await bench.admin.getUserById(userId)).data.user?.factors?.length, 1);
      const gone = await bench.admin.mfa.deleteFactor({ userId, id });
      assert.equal(gone.error, null);
      await db.auth.refreshSession();
      assert.deepEqual(await level(db), ["aal1", "aal1"]);
      const missing = await bench.admin.mfa.deleteFactor({ userId, id });
      assert.deepEqual(refusal(missing.error), [404, "mfa_factor_not_found"]);
    });

    test("is an administrator's to rename", async () => {
      const { id: userId, factor: id, db } = await guarded(bench);
      const change = (body: object, factor = id) => bench.changeFactor(userId, factor, body);
      const { status, body } = await change({ friendly_name: "tablet", phone: "+15550002222" });
      assert.equal(status, 200);
      const { data } = await bench.admin.mfa.listFactors({ userId });
      assert.deepEqual(body, data!.factors[0]);
      assert.deepEqual([body.id, body.friendly_name, body.status], [id, "tablet", "verified"]);
      assert.deepEqual(await level(db), ["aal2", "aal2"]);
      assert.equal((await change({})).body.friendly_name, "tablet");
      const missing = await change({ friendly_name: "x" }, crypto.randomUUID());
      assert.deepEqual([missing.status, missing.body.error_code], [404, "mfa_factor_not_found"]);
    });

    test("answers a challenge of its own, once, and in time", async () => {
      const { db, factor: factorId, app } = await guarded(bench);
      const challenge = async (factorId: string) => {
        const { data, error } = await db.auth.mfa.challenge({ factorId });
        assert.equal(error, null);
        return data!;
      };
      const { id: challengeId, type, expires_at } = await challenge(factorId);
      assert.equal(type, "totp");
      assert.ok(Math.abs(expires_at - Date.now() / 1000 - 300) < 5);
      const answer = (factorId: string, challengeId: string, code: string) =>
        db.auth.mfa.verify({ factorId, challengeId, code });
      assert.equal((await answer(factorId, challengeId, await app.code())).error, null);
      const twice = await answer(factorId, challengeId, app.again());
      assert.deepEqual(refusal(twice.error), [422, "mfa_ip_address_mismatch"]);
      const other = await enroll(db, "tablet");
      const mixed = await answer(factorId, (await challenge(other.id)).id, app.again());
      assert.deepEqual(refusal(mixed.error), [422, "mfa_factor_not_found"]);
      const late = await challenge(factorId);
      const old = "update auth.mfa_challenges set created_at = created_at - interval '6 minutes'";
      await bench.sql(`${old} where id = $1`, late.id);
      const expired = await answer(factorId, late.id, app.again());
      assert.deepEqual(refusal(expired.error), [422, "mfa_challenge_expired"]);
      const empty = await answer(factorId, (await challenge(factorId)).id, "");
      assert.deepEqual(refusal(empty.error), [400, "validation_failed"]);
      // GoTrue takes a code as often as it is given while it lasts.
      const replayed = await verify(db, factorId, app.again());
      const refused = [422, "mfa_verification_failed"];
      assert.deepEqual(refusal(replayed.error), bench.onGotrue ? [undefined, undefined] : refused);
    });

    test("belongs to who enrolled it, and not to guests", async () => {
      const [ada, bo] = [await guarded(bench), await member(bench)];
      const stolen = await bo.db.auth.mfa.challenge({ factorId: ada.factor });
      assert.deepEqual(refusal(stolen.error), [404, "mfa_factor_not_found"]);
      const guest = bench.client();
      await guest.auth.signInAnonymously();
      const { error } = await guest.auth.mfa.enroll({ factorType: "totp" });
      assert.deepEqual(refusal(error), [403, "no_authorization"]);
      const odd = await bo.db.auth.mfa.enroll({ factorType: "smoke" as "totp" });
      assert.deepEqual(refusal(odd.error), [400, "validation_failed"]);
    });
  },
);

for (const [what, enrolls] of [
  ["enrolment", false],
  ["use", true],
] as const) {
  onBoth(`${what} switched off`, { totp: { enroll: enrolls, verify: false } }, (bench) => {
    test("is refused", async () => {
      const { db } = await member(bench);
      const { data, error } = await db.auth.mfa.enroll({ factorType: "totp" });
      if (!enrolls) return assert.deepEqual(refusal(error), [422, "mfa_totp_enroll_not_enabled"]);
      const { error: refused } = await db.auth.mfa.challenge({ factorId: data!.id });
      assert.deepEqual(refusal(refused), [422, "mfa_totp_verify_not_enabled"]);
    });
  });
}

test("secrets sealed by one server open in the other", async () => {
  const [old, now] = [7, 9].map((byte) => Buffer.alloc(32, byte).toString("base64url"));
  const bench = new Bench("native");
  bench.stack = await start("native", {
    env: { UMBER_ENCRYPTION_KEYS: `now=${now},old=${old}` },
    gotrue: {
      GOTRUE_SECURITY_DB_ENCRYPTION_ENCRYPT: "true",
      GOTRUE_SECURITY_DB_ENCRYPTION_ENCRYPTION_KEY_ID: "old",
      GOTRUE_SECURITY_DB_ENCRYPTION_ENCRYPTION_KEY: old,
      GOTRUE_SECURITY_DB_ENCRYPTION_DECRYPTION_KEYS: `old:${old},now:${now}`,
    },
  });
  try {
    const sealed = async (from: string) =>
      Object.values((await bench.sql(`select ${from}`)).rows[0])[0] as string;
    const secret = "secret from auth.mfa_factors";
    const { email, factor, app } = await guarded(bench);
    assert.equal(JSON.parse(await sealed(secret)).key_id, "now");
    await bench.stack.restart("gotrue_postgrest");
    const theirs = await signIn(bench, email);
    assert.equal((await verify(theirs, factor, await app.code())).error, null);
    assert.equal(JSON.parse(await sealed(secret)).key_id, "old");
    assert.equal(JSON.parse(await sealed("encrypted_password from auth.users")).key_id, "old");
    await bench.stack.restart("native");
    const ours = await signIn(bench, email);
    assert.equal((await verify(ours, factor, await app.code())).error, null);
    assert.equal(JSON.parse(await sealed(secret)).key_id, "now");
  } finally {
    await bench.stack.stop();
  }
});
