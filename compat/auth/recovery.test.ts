// Codes to write down, for when an authenticator is lost.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { Authenticator } from "../lib/authenticator.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";
const experimental = { experimental: { recoveryCodes: true } };

/** Somebody with an authenticator, whose session has used it. */
async function member(bench: Bench) {
  const email = bench.anyEmail();
  await bench.admin.createUser({ email, password, email_confirm: true });
  const db = bench.client(experimental);
  await db.auth.signInWithPassword({ email, password });
  const { data } = await db.auth.mfa.enroll({ factorType: "totp", friendlyName: "phone" });
  const app = new Authenticator(data!.totp.secret);
  const factorId = data!.id;
  const raised = await db.auth.mfa.challengeAndVerify({ factorId, code: await app.code() });
  assert.equal(raised.error, null);
  /** Another session of theirs, by password alone. */
  const low = async () => {
    const other = bench.client(experimental);
    assert.equal((await other.auth.signInWithPassword({ email, password })).error, null);
    return other;
  };
  return { db, email, factorId, low };
}

const ON = { ENROLL: "true", VERIFY: "true" };
onBoth(
  "recovery codes",
  {
    anonymous: true,
    signup: true,
    ferrumbase: {
      FERRUMBASE_MFA_RECOVERY_CODES_ENROLL: ON.ENROLL,
      FERRUMBASE_MFA_RECOVERY_CODES_VERIFY: ON.VERIFY,
      FERRUMBASE_MFA_RECOVERY_CODES_COUNT: "4",
      FERRUMBASE_MFA_RECOVERY_CODES_LENGTH: "20",
      FERRUMBASE_MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS: "3",
    },
    gotrue: {
      GOTRUE_MFA_RECOVERY_CODES_ENROLL_ENABLED: ON.ENROLL,
      GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED: ON.VERIFY,
      GOTRUE_MFA_RECOVERY_CODES_COUNT: "4",
      GOTRUE_MFA_RECOVERY_CODES_CODE_LENGTH: "20",
      GOTRUE_MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS: "3",
    },
  },
  (bench) => {
    test("are told once, and each opens once", async () => {
      const { db, low } = await member(bench);
      const none = await db.auth.mfa.recoveryCodes.getStatus();
      assert.deepEqual(refusal(none.error), [404, "mfa_factor_not_found"]);
      const { data: made, error } = await db.auth.mfa.recoveryCodes.generate();
      assert.equal(error, null);
      const { id, codes, ...rest } = made as any;
      assert.deepEqual(rest, { type: "recovery_code", friendly_name: "Recovery codes", total: 4 });
      assert.ok(codes.length === 4 && codes.every((code: string) => /^[a-z2-7]{20}$/.test(code)));
      const again = await db.auth.mfa.recoveryCodes.generate();
      assert.deepEqual(refusal(again.error), [422, "mfa_verified_factor_exists"]);

      const lost = await low();
      const typed = codes[0].toUpperCase().replace(/(.{5})/g, "$1- ");
      const { data, error: refused } = await lost.auth.mfa.recoveryCodes.verify({ code: typed });
      assert.equal(refused, null);
      const { aal, amr } = claims((data as any).access_token);
      const methods = amr.map(({ method }: any) => method).toSorted();
      assert.deepEqual([aal, methods], ["aal2", ["mfa/recovery_code", "password"]]);
      const { data: status } = await lost.auth.mfa.recoveryCodes.getStatus();
      assert.deepEqual(status, { id, type: "recovery_code", total: 4, remaining: 3 });
      const { data: factors } = await lost.auth.mfa.listFactors();
      assert.ok(factors!.all.some((factor) => factor.factor_type === "recovery_code"));
      const spent = await (await low()).auth.mfa.recoveryCodes.verify({ code: codes[0] });
      assert.deepEqual(refusal(spent.error), [422, "mfa_verification_failed"]);

      const { data: renewed } = await lost.auth.mfa.recoveryCodes.regenerate();
      assert.equal((renewed as any).id, id);
      const old = await (await low()).auth.mfa.recoveryCodes.verify({ code: codes[1] });
      assert.deepEqual(refusal(old.error), [422, "mfa_verification_failed"]);
      const [fresh] = (renewed as any).codes;
      const other = await low();
      assert.equal((await other.auth.mfa.recoveryCodes.verify({ code: fresh })).error, null);

      const { data: gone, error: kept } = await other.auth.mfa.recoveryCodes.unenroll();
      assert.deepEqual([gone, kept], [{ id }, null]);
      // The code it was raised by counts for nothing now.
      const { data: after } = await other.auth.refreshSession();
      assert.equal(claims(after.session!.access_token).aal, "aal1");
    });

    test("are for those who have used another factor", async () => {
      const email = bench.anyEmail();
      await bench.admin.createUser({ email, password, email_confirm: true });
      const plain = bench.client(experimental);
      await plain.auth.signInWithPassword({ email, password });
      for (const refused of [
        await plain.auth.mfa.recoveryCodes.generate(),
        await plain.auth.mfa.recoveryCodes.regenerate(),
        await plain.auth.mfa.recoveryCodes.unenroll(),
      ])
        assert.deepEqual(refusal(refused.error), [403, "insufficient_aal"]);
      const guest = bench.client(experimental);
      await guest.auth.signInAnonymously();
      const { error } = await guest.auth.mfa.recoveryCodes.getStatus();
      assert.deepEqual(refusal(error), [403, "no_authorization"]);

      const { db, factorId, low } = await member(bench);
      const named = await db.auth.mfa.recoveryCodes.generate({ friendlyName: "phone" });
      assert.deepEqual(refusal(named.error), [422, "mfa_factor_name_conflict"]);
      const early = await (await low()).auth.mfa.recoveryCodes.generate();
      assert.deepEqual(refusal(early.error), [403, "insufficient_aal"]);
      const { data } = await db.auth.mfa.recoveryCodes.generate({ friendlyName: "paper" });
      assert.equal((data as any).friendly_name, "paper");
      const id = (data as any).id;
      const odd = await db.auth.mfa.challenge({ factorId: id } as any);
      assert.deepEqual(refusal(odd.error), [400, "validation_failed"]);
      // They outlast the authenticator.
      assert.equal((await db.auth.mfa.unenroll({ factorId })).error, null);
      const [code] = (data as any).codes;
      assert.equal((await (await low()).auth.mfa.recoveryCodes.verify({ code })).error, null);
    });

    test("cannot be tried for long", async () => {
      const { db, low, email } = await member(bench);
      const [code] = ((await db.auth.mfa.recoveryCodes.generate()).data as any).codes;
      const thief = await low();
      const empty = await thief.auth.mfa.recoveryCodes.verify({ code: " - " });
      assert.deepEqual(refusal(empty.error), [400, "validation_failed"]);
      const attempt = async (code: string) =>
        refusal((await thief.auth.mfa.recoveryCodes.verify({ code })).error);
      for (const _ of [1, 2, 3])
        assert.deepEqual(await attempt("wrong"), [422, "mfa_verification_failed"]);
      assert.deepEqual(await attempt(code), [429, "mfa_recovery_codes_locked"]);
      const sets = `auth.mfa_recovery_code_sets where user_id = (select id from auth.users where email = $1)`;
      const { rows } = await bench.sql(`select failed_verification_count as failed, verification_locked_until > now() + interval '14 minutes' as locked from ${sets}`, email); // prettier-ignore
      assert.deepEqual(rows, [{ failed: 3, locked: true }]);
      await bench.sql(`update auth.mfa_recovery_code_sets set verification_locked_until = now() where user_id = (select id from auth.users where email = $1)`, email); // prettier-ignore
      assert.deepEqual(await attempt("wrong"), [422, "mfa_verification_failed"]);
      assert.equal((await bench.sql(`select failed_verification_count as failed from ${sets}`, email)).rows[0].failed, 1); // prettier-ignore
      assert.equal((await thief.auth.mfa.recoveryCodes.verify({ code })).error, null);
      assert.equal((await bench.sql(`select failed_verification_count as failed from ${sets}`, email)).rows[0].failed, 0); // prettier-ignore
    });
  },
);

onBoth("recovery codes nobody asked for", {}, (bench) => {
  test("are off", async () => {
    const { db } = await member(bench);
    const made = await db.auth.mfa.recoveryCodes.generate();
    assert.deepEqual(refusal(made.error), [422, "mfa_recovery_codes_enroll_not_enabled"]);
    const used = await db.auth.mfa.recoveryCodes.verify({ code: "x" });
    assert.deepEqual(refusal(used.error), [422, "mfa_recovery_codes_verify_not_enabled"]);
  });
});
