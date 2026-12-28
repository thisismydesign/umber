// Accounts by phone, through every service that sends text messages; one server here plays them all.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";
import { GATEWAYS } from "../lib/sms.ts";

const password = "a long password";
const wrong = "000000";

/** Somebody with a phone alone, signed in. */
async function member(bench: Bench) {
  const phone = bench.anyPhone();
  const { data } = await bench.admin.createUser({ phone, password, phone_confirm: true });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ phone, password })).error, null);
  return { db, phone, id: data.user!.id };
}
const told = ({ status, body }: { status: number; body: any }) => [status, body.error_code];

for (const by of GATEWAYS) {
  onBoth(`texts through ${by}`, { signup: true, sms: { by, frequency: 0 } }, (bench) => {
    test("bring a code to sign in with", async () => {
      const phone = bench.anyPhone();
      const db = bench.client();
      assert.equal((await db.auth.signInWithOtp({ phone: `+${phone}` })).error, null);
      const { code, channel, text } = await bench.sms.next(phone);
      if (by !== "twilio_verify") assert.equal(text, `Your code is ${code}`);
      assert.equal(channel, "sms");
      const bad = await db.auth.verifyOtp({ type: "sms", phone, token: wrong });
      assert.deepEqual(refusal(bad.error), [403, "otp_expired"]);
      const { data, error } = await db.auth.verifyOtp({ type: "sms", phone, token: code });
      assert.equal(error, null);
      assert.equal(data.user!.phone, phone);
      const again = await db.auth.verifyOtp({ type: "sms", phone, token: code });
      assert.deepEqual(refusal(again.error), [403, "otp_expired"]);
    });

    test("say when they did not go", async () => {
      bench.sms.refuse(true);
      const phone = bench.anyPhone();
      const answer = await bench.post("/otp", { phone });
      bench.sms.refuse(false);
      assert.deepEqual(told(answer), [422, "sms_send_failed"]);
      assert.match(answer.body.msg, /^Error sending confirmation OTP to provider/);
      const { rows } = await bench.sql("select 1 from auth.users where phone = $1", phone);
      assert.deepEqual(rows, []);
    });

    test("go by WhatsApp where that is to be had", async () => {
      const phone = bench.anyPhone();
      const answer = await bench.post("/otp", { phone, channel: "whatsapp" });
      if (by.startsWith("twilio")) {
        assert.equal(answer.status, 200);
        assert.equal((await bench.sms.next(phone)).channel, "whatsapp");
      } else assert.deepEqual(told(answer), [400, "validation_failed"]);
      const odd = await bench.post("/otp", { phone, channel: "fax" });
      assert.deepEqual(told(odd), [400, "validation_failed"]);
    });
  });
}

onBoth(
  "accounts by phone",
  {
    ...{ signup: true, anonymous: true, linking: true, mail: { frequency: 0 } },
    sms: {
      ...{ by: "twilio", frequency: 0, factor: true, template: "Hi {{ .Code }}, für dich!" },
      test: { "15550001111": "123456" },
    },
  },
  (bench) => {
    test("take numbers in E.164 only", async () => {
      for (const phone of ["0555", "abc", "+", "1555123456789012", "+44 20-7946"]) {
        const answer = await bench.post("/otp", { phone });
        assert.deepEqual(told(answer), [400, "validation_failed"]);
        assert.equal(answer.body.msg, "Invalid phone number format (E.164 required)");
      }
      const spaced = bench.anyPhone();
      const answer = await bench.post("/otp", { phone: `+1 ${spaced.slice(1, 4)} ${spaced.slice(4)}` }); // prettier-ignore
      assert.equal(answer.status, 200);
      await bench.sms.next(spaced);
    });

    test("signing up", async () => {
      const phone = bench.anyPhone();
      const db = bench.client();
      const { data, error } = await db.auth.signUp({
        phone,
        password,
        options: { data: { n: 1 } },
      });
      assert.equal(error, null);
      assert.equal(data.session, null);
      const user = data.user!;
      const own = { sub: user.id, n: 1, email_verified: false, phone_verified: false };
      assert.deepEqual(user.user_metadata, own);
      assert.deepEqual(user.app_metadata, { provider: "phone", providers: ["phone"] });
      const [identity] = user.identities!;
      assert.deepEqual([identity.provider, identity.identity_data], ["phone", own]);
      assert.deepEqual([user.phone, user.email, user.phone_confirmed_at], [phone, "", undefined]);
      assert.ok(user.confirmation_sent_at);
      const early = await db.auth.signInWithPassword({ phone, password });
      assert.deepEqual(refusal(early.error), [400, "phone_not_confirmed"]);

      const { code, text } = await bench.sms.next(phone);
      assert.equal(text, `Hi ${code}, für dich!`);
      const verified = await db.auth.verifyOtp({ type: "sms", phone, token: code });
      assert.equal(verified.error, null);
      assert.ok(verified.data.user!.phone_confirmed_at);
      const session = claims(verified.data.session!.access_token);
      assert.deepEqual([session.phone, session.email, session.is_anonymous], [phone, "", false]);
      assert.equal(session.amr[0].method, "otp");
      assert.equal((await db.auth.signInWithPassword({ phone: `+${phone}`, password })).error, null); // prettier-ignore

      // Taken, which it does not say.
      const other = await bench.post("/signup", { phone, password: "another password" });
      assert.deepEqual([other.status, other.body.phone, other.body.role], [200, phone, ""]);
      assert.notEqual(other.body.id, user.id);
      assert.deepEqual(other.body.identities, []);
    });

    test("signing up as nobody may", async () => {
      const phone = bench.anyPhone();
      const email = bench.anyEmail();
      const pkce = { code_challenge: "a".repeat(43), code_challenge_method: "s256" };
      for (const [path, body] of [
        ["/signup", { phone, email, password }],
        ["/signup", { phone, password, ...pkce }],
        ["/otp", { phone, email }],
        ["/token?grant_type=password", { phone, email, password }],
        ["/resend", { type: "sms", phone, email }],
        ["/resend", { type: "sms" }],
        ["/verify", { type: "sms", token_hash: "x" }],
      ] as const)
        assert.deepEqual(told(await bench.post(path, body)), [400, "validation_failed"], path);
      const known = await bench.post("/otp", { phone, create_user: false });
      assert.deepEqual(told(known), [422, "otp_disabled"]);
      const stranger = await bench.post("/token?grant_type=password", { phone, password });
      assert.deepEqual(told(stranger), [400, "invalid_credentials"]);
    });

    test("another code", async () => {
      const phone = bench.anyPhone();
      await bench.post("/otp", { phone });
      assert.equal((await bench.post("/resend", { type: "sms", phone })).status, 200);
      const [first, second] = [await bench.sms.next(phone), await bench.sms.next(phone, 2)];
      const verify = (token: string) => bench.post("/verify", { type: "sms", phone, token });
      if (first.code !== second.code)
        assert.deepEqual(told(await verify(first.code)), [403, "otp_expired"]);
      assert.equal((await verify(second.code)).status, 200);
      // Whoever has confirmed theirs gets none, and nobody hears about it.
      assert.equal((await bench.post("/resend", { type: "sms", phone })).status, 200);
      const nobody = await bench.post("/resend", { type: "sms", phone: bench.anyPhone() });
      assert.deepEqual([nobody.status, nobody.body], [200, {}]);
      assert.equal(bench.sms.texts.filter(({ to }) => to === phone).length, 2);
    });

    test("too late", async () => {
      const phone = bench.anyPhone();
      await bench.post("/otp", { phone });
      const { code } = await bench.sms.next(phone);
      const late = "created_at = created_at - interval '61 seconds'";
      await bench.sql(`update auth.one_time_tokens set ${late} where relates_to = $1`, phone);
      const sent = "confirmation_sent_at = confirmation_sent_at - interval '61 seconds'";
      await bench.sql(`update auth.users set ${sent} where phone = $1`, phone);
      const answer = await bench.post("/verify", { type: "sms", phone, token: code });
      assert.deepEqual(told(answer), [403, "otp_expired"]);
    });

    test("changing the number", async () => {
      const { db, phone, id } = await member(bench);
      const to = bench.anyPhone();
      const { data, error } = await db.auth.updateUser({ phone: `+${to}` });
      assert.equal(error, null);
      const asked = data.user as any;
      assert.deepEqual([asked.phone, asked.new_phone], [phone, to]);
      assert.ok(asked.phone_change_sent_at);
      const { code } = await bench.sms.next(to);
      const changed = await db.auth.verifyOtp({ type: "phone_change", phone: to, token: code });
      assert.equal(changed.error, null);
      const user = changed.data.user as any;
      assert.deepEqual([user.id, user.phone, user.new_phone], [id, to, undefined]);
      const { phone: noted, phone_verified } = user.identities[0].identity_data;
      assert.deepEqual([noted, phone_verified], [to, true]);

      const other = await member(bench);
      const taken = await other.db.auth.updateUser({ phone: to });
      assert.deepEqual(refusal(taken.error), [422, "phone_exists"]);
    });

    test("a guest who stays", async () => {
      const db = bench.client();
      const guest = (await db.auth.signInAnonymously()).data.user!;
      const phone = bench.anyPhone();
      assert.equal((await db.auth.updateUser({ phone })).error, null);
      const { code } = await bench.sms.next(phone);
      const { data } = await db.auth.verifyOtp({ type: "phone_change", phone, token: code });
      const { id, is_anonymous, app_metadata } = data.user!;
      assert.deepEqual([id, is_anonymous], [guest.id, false]);
      assert.deepEqual(app_metadata, { provider: "phone", providers: ["phone"] });
    });

    test("beside an address, and away again", async () => {
      const email = bench.anyEmail();
      await bench.admin.createUser({ email, password, email_confirm: true });
      const db = bench.client();
      await db.auth.signInWithPassword({ email, password });
      const phone = bench.anyPhone();
      await db.auth.updateUser({ phone });
      const { code } = await bench.sms.next(phone);
      const { data } = await db.auth.verifyOtp({ type: "phone_change", phone, token: code });
      assert.deepEqual(data.user!.app_metadata, {
        provider: "email",
        providers: ["email", "phone"],
      });
      const identity = data.user!.identities!.find(({ provider }) => provider === "phone")!;
      assert.equal((await db.auth.unlinkIdentity(identity)).error, null);
      const { user } = (await db.auth.getUser()).data;
      assert.deepEqual(
        [user!.phone, user!.phone_confirmed_at, user!.email],
        ["", undefined, email],
      );
      assert.deepEqual(user!.app_metadata, { provider: "email", providers: ["email"] });
      const { error } = await bench.client().auth.signInWithPassword({ phone, password });
      assert.deepEqual(refusal(error), [400, "invalid_credentials"]);
    });

    test("instead of an address", async () => {
      const [phone, email] = [bench.anyPhone(), bench.anyEmail()];
      const both = { phone, email, password, phone_confirm: true, email_confirm: true };
      await bench.admin.createUser(both);
      const db = bench.client();
      const { data } = await db.auth.signInWithPassword({ email, password });
      const identity = data.user!.identities!.find(({ provider }) => provider === "email")!;
      assert.equal((await db.auth.unlinkIdentity(identity)).error, null);
      const { user } = (await db.auth.getUser()).data;
      assert.deepEqual([user!.email, user!.phone], ["", phone]);
      const { error } = await bench.client().auth.signInWithPassword({ phone, password });
      assert.equal(error, null);
    });

    test("a number for tests, which gets no message", async () => {
      const phone = "15550001111";
      assert.equal((await bench.post("/otp", { phone })).status, 200);
      const verified = await bench.post("/verify", { type: "sms", phone, token: "123456" });
      assert.equal(verified.status, 200);
      assert.equal(bench.sms.texts.filter(({ to }) => to === phone).length, 0);
    });

    test("made and changed by an administrator", async () => {
      const [phone, email] = [bench.anyPhone(), bench.anyEmail()];
      const { data } = await bench.admin.createUser({ phone: `+${phone}`, email, password });
      const made = data.user!;
      assert.deepEqual(
        [made.phone, made.email, made.phone_confirmed_at],
        [phone, email, undefined],
      );
      assert.deepEqual(made.app_metadata, { provider: "email", providers: ["email", "phone"] });
      const own = made.identities!.find(({ provider }) => provider === "phone")!.identity_data!;
      assert.deepEqual(own, { sub: made.id, phone, phone_verified: false, email_verified: false });
      const to = bench.anyPhone();
      const change = { phone: to, phone_confirm: true };
      const changed = (await bench.admin.updateUserById(made.id, change)).data.user!;
      assert.equal(changed.phone, to);
      assert.ok(changed.phone_confirmed_at);
      const dup = await bench.admin.createUser({ phone: to });
      assert.deepEqual(refusal(dup.error), [422, "phone_exists"]);
      const bad = await bench.admin.createUser({ phone: "x" });
      assert.deepEqual(refusal(bad.error), [400, "validation_failed"]);
    });

    test("a phone as a second factor", async () => {
      const { db, id } = await member(bench);
      const phone = `+${bench.anyPhone()}`;
      const enroll = async (friendlyName: string, more: object = { phone }) =>
        db.auth.mfa.enroll({ factorType: "phone", friendlyName, ...more } as any);
      const none = await enroll("none", {});
      assert.deepEqual(refusal(none.error), [400, "validation_failed"]);
      const { data: factor, error } = await enroll("mine");
      assert.equal(error, null);
      assert.deepEqual(factor, { id: factor!.id, type: "phone", friendly_name: "mine", phone });

      const factorId = factor!.id;
      const { data: challenge } = await db.auth.mfa.challenge({ factorId });
      assert.equal(challenge!.type, "phone");
      const { code, text } = await bench.sms.next(phone);
      assert.equal(text, `Your code is ${code}`);
      const verify = (code: string) =>
        db.auth.mfa.verify({ factorId, challengeId: challenge!.id, code });
      assert.deepEqual(refusal((await verify(wrong)).error), [422, "mfa_verification_failed"]);
      const { data, error: refused } = await verify(code);
      assert.equal(refused, null);
      const session = claims(data!.access_token);
      const methods = session.amr.map(({ method }: { method: string }) => method);
      assert.deepEqual([session.aal, methods.toSorted()], ["aal2", ["mfa/phone", "password"]]);
      const [{ factor_type, status, phone: number }] = data!.user.factors as any[];
      assert.deepEqual([factor_type, status, `+${number}`], ["phone", "verified", phone]);
      assert.deepEqual(refusal((await enroll("other")).error), [422, "mfa_verified_factor_exists"]);
      assert.equal((await db.auth.getUser()).data.user!.id, id);

      const next = bench.anyPhone();
      const changed = await bench.changeFactor(id, factorId, { phone: `+${next}` });
      const { friendly_name, phone: now, status: still } = changed.body;
      assert.deepEqual([friendly_name, now, still], ["mine", next, "verified"]);
      const bad = await bench.changeFactor(id, factorId, { phone: "x" });
      assert.deepEqual(told(bad), [400, "validation_failed"]);
      assert.equal(bad.body.msg, "Invalid phone number format (E.164 required)");
      assert.equal((await db.auth.mfa.unenroll({ factorId })).error, null);
    });

    test("what there is", async () => {
      const response = await fetch(`${bench.stack.url}/auth/v1/settings`, {
        headers: { apikey: bench.stack.publishableKey },
      });
      const { external, phone_autoconfirm, sms_provider }: any = await response.json();
      assert.deepEqual([external.phone, phone_autoconfirm, sms_provider], [true, false, "twilio"]);
    });
  },
);

onBoth("phones nobody confirms", { signup: true, sms: { autoconfirm: true } }, (bench) => {
  test("count at once", async () => {
    const phone = bench.anyPhone();
    const { status, body } = await bench.post("/signup", { phone, password });
    assert.equal(status, 200);
    assert.ok(body.access_token && body.user.phone_confirmed_at);
    const taken = await bench.post("/signup", { phone, password });
    assert.deepEqual(told(taken), [422, "user_already_exists"]);
    const db = bench.client();
    assert.equal((await db.auth.signInWithPassword({ phone, password })).error, null);
    const to = bench.anyPhone();
    assert.equal((await db.auth.updateUser({ phone: to })).data.user!.phone, to);
  });
});

onBoth(
  "a hook for texts",
  {
    ...{ signup: true, hooks: { send_sms: "http" } },
    sms: { frequency: 60, perHour: 3, factor: true },
  },
  (bench) => {
    test("sends them, and no more than are allowed", async () => {
      const phone = bench.anyPhone();
      assert.equal((await bench.post("/otp", { phone })).status, 200);
      const [{ signed, body }] = bench.hooks.take("send_sms");
      assert.ok(signed);
      assert.equal(body.metadata.name, "send-sms");
      assert.deepEqual([body.user.phone, body.sms.phone], [phone, phone]);
      const verified = await bench.post("/verify", { type: "sms", phone, token: body.sms.otp });
      assert.equal(verified.status, 200);
      const soon = await bench.post("/otp", { phone });
      assert.deepEqual(told(soon), [429, "over_sms_send_rate_limit"]);
      assert.match(soon.body.msg, /^For security purposes, you can only request this after 5/);
      for (const expected of [200, 200, 429])
        assert.equal((await bench.post("/otp", { phone: bench.anyPhone() })).status, expected);
    });
  },
);

onBoth("no phones", { signup: true }, (bench) => {
  test("is what everybody hears", async () => {
    const phone = bench.anyPhone();
    for (const [path, body, status] of [
      ["/otp", { phone }, 400],
      ["/signup", { phone, password }, 400],
      ["/token?grant_type=password", { phone, password }, 422],
      ["/resend", { type: "sms", phone }, 400],
    ] as const)
      assert.deepEqual(told(await bench.post(path, body)), [status, "phone_provider_disabled"]);
    const answer = await bench.post("/verify", { type: "sms", phone, token: "123456" });
    assert.deepEqual(told(answer), [403, "otp_expired"]);
    // An administrator may note one all the same.
    assert.equal((await bench.admin.createUser({ phone })).error, null);
  });
});
