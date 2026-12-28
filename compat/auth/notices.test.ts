// What people hear by mail of what changed about their account.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, NOTICES, onBoth, open } from "../lib/auth.ts";
import { Authenticator } from "../lib/authenticator.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";
const hop = async (address: string) =>
  (await fetch(address, { redirect: "manual" })).headers.get("location")!;

async function member(bench: Bench) {
  const email = bench.anyEmail();
  const user_metadata = { name: "Ada" };
  await bench.admin.createUser({ email, password, email_confirm: true, user_metadata });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return { db, email };
}

/** Every value that one of them has; what it has not is empty. */
const body = [
  ...["Data.name", "Email", "OldEmail", "Phone", "OldPhone", "Provider", "FactorType", "SiteURL"],
]
  .map((name) => `${name}={{ .${name} }};`)
  .join("");
const said = (html: string) =>
  Object.fromEntries([...html.matchAll(/([\w.]+)=(.*?);/g)].map(([, name, value]) => [name, value]).filter(([, value]) => value)); // prettier-ignore
const own = (email: string) => ({
  "Data.name": "Ada",
  Email: email,
  SiteURL: "http://localhost:3000",
});
const templates = Object.fromEntries(
  NOTICES.map((name) => [`${name}_notification`, { subject: `${name} {{ .Email }}`, body }]),
);

onBoth(
  "notices",
  {
    ...{ signup: true, linking: true, providers: ["github"], sms: { by: "twilio", frequency: 0 } },
    mail: { frequency: 0, notices: true, templates },
    umber: { UMBER_MFA_RECOVERY_CODES_ENROLL: "true", UMBER_MFA_RECOVERY_CODES_VERIFY: "true" },
    gotrue: {
      GOTRUE_MFA_RECOVERY_CODES_ENROLL_ENABLED: "true",
      GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED: "true",
    },
  },
  (bench) => {
    test("of a new password", async () => {
      const { db, email } = await member(bench);
      await db.auth.updateUser({ data: { name: "Ada" } });
      assert.equal((await db.auth.updateUser({ password: "another password" })).error, null);
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, `password_changed ${email}`);
      assert.deepEqual(said(mail.html), own(email));
      assert.equal(bench.mail.to(email).length, 1);
    });

    test("of a new address, at the old one", async () => {
      const { db, email } = await member(bench);
      const to = bench.anyEmail("eve");
      assert.equal((await db.auth.updateUser({ email: to })).error, null);
      await open((await bench.mail.next(email)).link);
      assert.equal(bench.mail.to(email).length, 1);
      await open((await bench.mail.next(to)).link);
      const mail = await bench.mail.next(email, 2);
      assert.equal(mail.subject, `email_changed ${to}`);
      assert.deepEqual(said(mail.html), { ...own(to), OldEmail: email });
      assert.equal(bench.mail.to(to).length, 1);
    });

    test("of a number, and another", async () => {
      const { db, email } = await member(bench);
      const change = async (phone: string) => {
        assert.equal((await db.auth.updateUser({ phone })).error, null);
        const { code: token } = await bench.sms.next(phone);
        const { error } = await db.auth.verifyOtp({ type: "phone_change", phone, token });
        assert.equal(error, null);
      };
      const [first, second] = [bench.anyPhone(), bench.anyPhone()];
      await change(first);
      const linked = await bench.mail.next(email);
      assert.equal(linked.subject, `identity_linked ${email}`);
      assert.deepEqual(said(linked.html), { ...own(email), Provider: "phone" });
      await change(second);
      const mail = await bench.mail.next(email, 2);
      assert.equal(mail.subject, `phone_changed ${email}`);
      assert.deepEqual(said(mail.html), { ...own(email), Phone: second, OldPhone: first });
      assert.equal(bench.mail.to(email).length, 2);
    });

    test("of a provider that comes and goes", async () => {
      const { db, email } = await member(bench);
      const person = bench.provider.add({ email: bench.anyEmail() });
      const options = { queryParams: { login_hint: person.id } };
      const { data } = await db.auth.linkIdentity({ provider: "github", options });
      await hop(await hop(data!.url!));
      const linked = await bench.mail.next(email);
      assert.equal(linked.subject, `identity_linked ${email}`);
      assert.deepEqual(said(linked.html), { ...own(email), Provider: "github" });

      // The address they had when it went, though another takes its place.
      const { identities } = (await db.auth.getUserIdentities()).data!;
      assert.equal((await db.auth.unlinkIdentity(identities[0])).error, null);
      const gone = await bench.mail.next(email, 2);
      assert.equal(gone.subject, `identity_unlinked ${email}`);
      assert.deepEqual(said(gone.html), { ...own(email), Provider: "email" });
    });

    test("of a second factor", async () => {
      const { email } = await member(bench);
      const db = bench.client({ experimental: { recoveryCodes: true } });
      await db.auth.signInWithPassword({ email, password });
      const { data } = await db.auth.mfa.enroll({ factorType: "totp" });
      const { id: factorId, totp } = data as { id: string; totp: { secret: string } };
      assert.deepEqual(bench.mail.to(email), []);
      const code = await new Authenticator(totp.secret).code();
      assert.equal((await db.auth.mfa.challengeAndVerify({ factorId, code })).error, null);
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, `mfa_factor_enrolled ${email}`);
      assert.deepEqual(said(mail.html), { ...own(email), FactorType: "totp" });

      const { access_token } = (await db.auth.getSession()).data.session!;
      assert.equal(claims(access_token).aal, "aal2");
      const headers = { authorization: `Bearer ${access_token}` };
      const codes = await bench.post("/factors/recovery-codes", {}, headers);
      assert.equal(codes.status, 200);
      const written = await bench.mail.next(email, 2);
      assert.deepEqual(said(written.html), { ...own(email), FactorType: "recovery_code" });
      const own_codes = `${bench.stack.url}/auth/v1/factors/recovery-codes`;
      const key = { apikey: bench.stack.publishableKey, ...headers };
      assert.equal((await fetch(own_codes, { method: "DELETE", headers: key })).status, 200);
      const removed = await bench.mail.next(email, 3);
      assert.equal(removed.subject, `mfa_factor_unenrolled ${email}`);

      assert.equal((await db.auth.mfa.unenroll({ factorId })).error, null);
      const gone = await bench.mail.next(email, 4);
      assert.equal(gone.subject, `mfa_factor_unenrolled ${email}`);
      assert.deepEqual(said(gone.html), { ...own(email), FactorType: "totp" });
    });

    test("and the change stands if the mail does not go", async () => {
      const email = bench.anyEmail("refused");
      await bench.admin.createUser({ email, password, email_confirm: true });
      const db = bench.client();
      await db.auth.signInWithPassword({ email, password });
      const other = "another password";
      assert.equal((await db.auth.updateUser({ password: other })).error, null);
      const again = await bench.client().auth.signInWithPassword({ email, password: other });
      assert.equal(again.error, null);
    });
  },
);

onBoth(
  "notices through a hook",
  { signup: true, mail: { frequency: 0, notices: true }, hooks: { send_email: "http" } },
  (bench) => {
    test("say what changed", async () => {
      const { db, email } = await member(bench);
      await db.auth.updateUser({ password: "another password" });
      const [{ body: heard, signed }] = bench.hooks.take("send_email");
      assert.ok(signed);
      assert.equal(heard.user.email, email);
      assert.deepEqual(heard.email_data, {
        email_action_type: "password_changed_notification",
        ...{ redirect_to: "http://localhost:3000", site_url: `${bench.stack.url}/auth/v1` },
        ...{ token: "", token_hash: "", token_new: "", token_hash_new: "" },
        ...{ old_email: "", old_phone: "", provider: "", factor_type: "" },
      });
    });
  },
);
