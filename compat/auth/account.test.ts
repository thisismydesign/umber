// People who change who they are: guests who become members, addresses, and passwords after a while.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type Bench, onBoth, open, refusal } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";

async function member(bench: Bench) {
  const email = bench.anyEmail();
  await bench.admin.createUser({ email, password, email_confirm: true });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return { db, email };
}
const me = async (db: ReturnType<Bench["client"]>) => (await db.auth.getUser()).data.user!;

const settings = { signup: true, anonymous: true, mail: { frequency: 0 } };
onBoth("guests", settings, (bench) => {
  test("look around without an address", async () => {
    const db = bench.client();
    const { data, error } = await db.auth.signInAnonymously({ options: { data: { name: "G" } } });
    assert.equal(error, null);
    const { user, session } = data;
    const { email, phone, role, is_anonymous, identities, app_metadata, user_metadata } = user!;
    assert.deepEqual([email, phone, role, is_anonymous], ["", "", "authenticated", true]);
    assert.deepEqual([identities, app_metadata, user_metadata], [[], {}, { name: "G" }]);
    const token = claims(session!.access_token);
    assert.deepEqual([token.is_anonymous, token.amr[0].method], [true, "anonymous"]);
    const seen = await db.rpc("whoami");
    assert.deepEqual([seen.data.uid, seen.data.role], [user!.id, "authenticated"]);
    assert.equal((await db.auth.refreshSession()).data.user?.is_anonymous, true);
    const found = await bench.admin.getUserById(user!.id);
    assert.equal(found.data.user?.is_anonymous, true);
  });

  test("become members once their address is confirmed", async () => {
    const db = bench.client();
    const guest = (await db.auth.signInAnonymously({ options: { data: { name: "G" } } })).data
      .user!;
    const alone = await db.auth.updateUser({ password });
    assert.deepEqual(refusal(alone.error), [422, "validation_failed"]);
    const email = bench.anyEmail();
    const asked = await db.auth.updateUser({ email, password });
    assert.equal(asked.error, null);
    assert.deepEqual([asked.data.user?.email, asked.data.user?.new_email], ["", email]);
    assert.equal(asked.data.user?.is_anonymous, true);
    const early = await bench.client().auth.signInWithPassword({ email, password });
    assert.deepEqual(refusal(early.error), [400, "invalid_credentials"]);

    const mail = await bench.mail.next(email);
    assert.equal(mail.subject, "Confirm your new email address");
    assert.ok(mail.html.includes(`to confirm ${email} as your new email address.`));
    assert.equal((await open(mail.link)).told.type, "email_change");
    const user = await me(db);
    assert.deepEqual([user.id, user.email, user.is_anonymous], [guest.id, email, false]);
    assert.ok(user.email_confirmed_at && !user.new_email);
    assert.deepEqual(user.app_metadata, { provider: "email", providers: ["email"] });
    assert.deepEqual(user.user_metadata, { name: "G", email_verified: true });
    const identity = { sub: guest.id, email, email_verified: true, phone_verified: false };
    assert.deepEqual(user.identities?.[0].identity_data, identity);
    const refreshed = await db.auth.refreshSession();
    assert.equal(claims(refreshed.data.session!.access_token).is_anonymous, false);
    const back = await bench.client().auth.signInWithPassword({ email, password });
    assert.equal(back.data.user?.id, guest.id);
  });
});

onBoth("a banned person", { signup: true, mail: { frequency: 0 } }, (bench) => {
  test("does nothing with a session from before", async () => {
    const { db, email } = await member(bench);
    const { data } = await db.auth.getUser();
    await bench.admin.updateUserById(data.user!.id, { ban_duration: "1h" });
    const banned = [403, "user_banned"];
    assert.deepEqual(refusal((await db.auth.getUser()).error), banned);
    for (const change of [{ password: "another password" }, { email: bench.anyEmail() }])
      assert.deepEqual(refusal((await db.auth.updateUser(change)).error), banned);
    assert.deepEqual(refusal((await db.auth.reauthenticate()).error), banned);
    assert.deepEqual(bench.mail.to(email), []);
  });
});

const auto = { signup: true, anonymous: true, mail: { frequency: 0, autoconfirm: true } };
onBoth("guests where addresses confirm themselves", auto, (bench) => {
  test("become members at once", async () => {
    const db = bench.client();
    await db.auth.signInAnonymously();
    const email = bench.anyEmail();
    const { data, error } = await db.auth.updateUser({ email, password });
    assert.equal(error, null);
    assert.deepEqual([data.user?.email, data.user?.is_anonymous], [email, false]);
    assert.deepEqual(bench.mail.to(email), []);
    assert.equal((await bench.client().auth.signInWithPassword({ email, password })).error, null);
  });
});

onBoth("no guests", { signup: true, mail: {} }, (bench) => {
  test("are refused unless asked for", async () => {
    const { error } = await bench.client().auth.signInAnonymously();
    assert.deepEqual(refusal(error), [422, "anonymous_provider_disabled"]);
  });
});

onBoth("an address", { signup: true, mail: { frequency: 0 } }, (bench) => {
  test("changes once both the old and the new one agree", async () => {
    for (const newFirst of [true, false]) {
      const { db, email } = await member(bench);
      const next = bench.anyEmail();
      const asked = await db.auth.updateUser({ email: next });
      assert.deepEqual([asked.data.user?.email, asked.data.user?.new_email], [email, next]);
      assert.ok(asked.data.user?.email_change_sent_at);
      const links = [(await bench.mail.next(next)).link, (await bench.mail.next(email)).link];
      const [first, second] = newFirst ? links : links.toReversed();
      const half = await open(first);
      assert.equal(
        half.told.message,
        "Confirmation link accepted. Please proceed to confirm link sent to the other email",
      );
      assert.equal((await open(first)).told.error_code, "otp_expired");
      assert.equal((await me(db)).email, email);
      const { told } = await open(second);
      assert.equal(claims(told.access_token).email, next);
      const user = await me(db);
      assert.deepEqual([user.email, user.new_email], [next, undefined]);
      assert.equal(user.identities?.[0].identity_data?.email, next);
      assert.equal((await bench.client().auth.signInWithPassword({ email: next, password })).error, null); // prettier-ignore
    }
  });

  test("agrees only to the change it was asked about", async () => {
    const { db, email } = await member(bench);
    const [wrong, right] = [bench.anyEmail(), bench.anyEmail()];
    await db.auth.updateUser({ email: wrong });
    await db.auth.updateUser({ email: right });
    const [before, after] = bench.mail.to(email);
    assert.equal((await open(before.link)).told.error_code, "otp_expired");
    assert.equal((await open((await bench.mail.next(wrong)).link)).told.error_code, "otp_expired");
    await open(after.link);
    await open((await bench.mail.next(right)).link);
    assert.equal((await me(db)).email, right);
  });

  test("is asked for again", async () => {
    const { db, email } = await member(bench);
    const next = bench.anyEmail();
    assert.equal((await bench.client().auth.resend({ type: "email_change", email })).error, null);
    assert.deepEqual(bench.mail.to(email), []);
    await db.auth.updateUser({ email: next });
    assert.equal((await bench.client().auth.resend({ type: "email_change", email })).error, null);
    const [mine, theirs] = [await bench.mail.next(email, 2), await bench.mail.next(next, 2)];
    await open(mine.link);
    assert.ok((await open(theirs.link)).told.access_token);
  });

  test("cannot be somebody else's", async () => {
    const [ada, bo] = [await member(bench), await member(bench)];
    const taken = await ada.db.auth.updateUser({ email: bo.email });
    assert.deepEqual(refusal(taken.error), [422, "email_exists"]);
    assert.equal((await ada.db.auth.updateUser({ email: ada.email.toUpperCase() })).error, null);
    assert.deepEqual(bench.mail.to(ada.email), []);
  });

  test("changes by links an administrator hands out", async () => {
    const { db, email } = await member(bench);
    const newEmail = bench.anyEmail();
    const make = (type: "email_change_current" | "email_change_new", from = email) =>
      bench.admin.generateLink({ type, email: from, newEmail });
    const [current, next] = [await make("email_change_current"), await make("email_change_new")];
    assert.equal(current.data.properties?.verification_type, "email_change_current");
    assert.equal(next.data.user?.new_email, newEmail);
    const { hashed_token: token_hash } = current.data.properties!;
    const agreed = await bench.post("/verify", { type: "email_change", token_hash });
    assert.equal(agreed.body.code, "200");
    assert.match(agreed.body.msg, /^Confirmation link accepted/);
    const token = next.data.properties!.email_otp;
    const done = await bench
      .client()
      .auth.verifyOtp({ type: "email_change", email: newEmail, token });
    assert.equal(done.error, null);
    assert.equal((await me(db)).email, newEmail);
    const nobody = await make("email_change_new", bench.anyEmail());
    assert.deepEqual(refusal(nobody.error), [404, "user_not_found"]);
    const taken = await bench.admin.generateLink({
      type: "email_change_new",
      email: newEmail,
      newEmail: (await member(bench)).email,
    });
    assert.deepEqual(refusal(taken.error), [422, "email_exists"]);
  });
});

const single = { signup: true, mail: { frequency: 0, doubleConfirm: false } };
onBoth("an address that needs one confirmation", single, (bench) => {
  test("changes once the new one agrees", async () => {
    const { db, email } = await member(bench);
    const next = bench.anyEmail();
    await db.auth.updateUser({ email: next });
    assert.ok((await open((await bench.mail.next(next)).link)).told.access_token);
    assert.equal((await me(db)).email, next);
    assert.deepEqual(bench.mail.to(email), []);
    const link = { type: "email_change_current" as const, email: next, newEmail: email };
    const refused = await bench.admin.generateLink(link);
    assert.deepEqual(refusal(refused.error), [400, "validation_failed"]);
  });
});

const guarded = { signup: true, securePasswordChange: true, mail: { frequency: 0 } };
onBoth("a password in an old session", guarded, (bench) => {
  test("changes with a code from the mail", async () => {
    const { db, email } = await member(bench);
    const change = (password: string, nonce?: string) => db.auth.updateUser({ password, nonce });
    assert.equal((await change("the second password")).error, null);
    await bench.sql("update auth.sessions set created_at = now() - interval '25 hours'");
    const next = "the third password";
    assert.deepEqual(refusal((await change(next)).error), [400, "reauthentication_needed"]);
    assert.equal((await db.auth.reauthenticate()).error, null);
    const mail = await bench.mail.next(email);
    const code = /^(\d{6}) is your verification code$/.exec(mail.subject)![1];
    assert.ok(mail.html.includes(`<p>${code}</p>`));
    const wrong = await change(next, code === "000000" ? "111111" : "000000");
    assert.deepEqual(refusal(wrong.error), [422, "reauthentication_not_valid"]);
    assert.equal((await change(next, code)).error, null);
    const again = await change("the fourth password", code);
    assert.deepEqual(refusal(again.error), [422, "reauthentication_not_valid"]);
    assert.equal((await bench.client().auth.signInWithPassword({ email, password: next })).error, null); // prettier-ignore
  });

  describe("a code", () => {
    test("is for people who are signed in", async () => {
      const { error } = await bench.client().auth.reauthenticate();
      assert.ok(error);
    });
  });
});

const asking = {
  ...{ signup: true, mail: { frequency: 0 } },
  umber: { UMBER_REQUIRE_CURRENT_PASSWORD: "true" },
  gotrue: { GOTRUE_SECURITY_UPDATE_PASSWORD_REQUIRE_CURRENT_PASSWORD: "true" },
};
onBoth("a password that is asked for before it changes", asking, (bench) => {
  test("is asked of whoever has one, unless they came in by mail", async () => {
    const { db, email } = await member(bench);
    const change = async (next: string, current_password?: string) =>
      refusal((await db.auth.updateUser({ password: next, current_password })).error);
    const next = "the second password";
    for (const none of [undefined, ""])
      assert.deepEqual(await change(next, none), [400, "current_password_required"]);
    assert.deepEqual(await change(next, "not mine"), [400, "current_password_invalid"]);
    assert.deepEqual(await change("short", "not mine"), [422, "weak_password"]);
    assert.deepEqual(await change(password, password), [422, "same_password"]);
    assert.equal((await db.auth.updateUser({ data: { name: "A" } })).error, null);
    assert.equal((await db.auth.updateUser({ password: next, current_password: password })).error, null); // prettier-ignore

    const forgot = bench.client();
    assert.equal((await forgot.auth.resetPasswordForEmail(email)).error, null);
    const mail = await bench.mail.next(email);
    const token_hash = new URL(mail.link).searchParams.get("token")!;
    assert.equal((await forgot.auth.verifyOtp({ token_hash, type: "recovery" })).error, null);
    assert.equal((await forgot.auth.updateUser({ password: "the third password" })).error, null);
  });
});

onBoth("a refusal", { signup: true }, (bench) => {
  const ask = async (body: object, version: string) => {
    const headers = { "x-supabase-api-version": version };
    const answer = await bench.post("/token?grant_type=password", body, headers);
    return [answer.headers.get("x-supabase-api-version"), answer.body];
  };
  const wrong = { email: "nobody@example.test", password };

  test("has the shape of the version that was asked for", async () => {
    const message = "Invalid login credentials";
    const older = { code: 400, error_code: "invalid_credentials", msg: message };
    const newer = { code: "invalid_credentials", message };
    for (const version of ["2024-01-01", "2030-12-31"])
      assert.deepEqual(await ask(wrong, version), ["2024-01-01", newer]);
    for (const version of ["2023-12-31", "yesterday", "2024-02-30"])
      assert.deepEqual(await ask(wrong, version), [null, older], version);
    const headers = { "x-supabase-api-version": "2024-01-01" };
    const weak = await bench.post("/signup", { email: bench.anyEmail(), password: "short" }, headers); // prettier-ignore
    const { code, weak_password } = weak.body;
    assert.deepEqual([code, weak_password], ["weak_password", { reasons: ["length"] }]);
  });
});

onBoth("a request that asks for more", { signup: true, mail: { frequency: 0 } }, (bench) => {
  const told = ({ status, body }: Awaited<ReturnType<Bench["post"]>>) => [status, body.error_code];

  test("is refused, not done in part", async () => {
    const email = bench.anyEmail();
    const byText = await bench.post("/otp", { email, channel: "sms" });
    assert.deepEqual(told(byText), [400, "validation_failed"]);
    for (const wrong of [
      { email: 1, password },
      { email, password, data: "x" },
    ])
      assert.deepEqual(told(await bench.post("/signup", wrong)), [400, "bad_json"]);
    const { db } = await member(bench);
    const promoted = await db.auth.updateUser({ app_metadata: { role: "admin" } } as object);
    assert.ok(promoted.error);
    assert.equal((await me(db)).app_metadata.role, undefined);
    const twice = { email, password, password_hash: "$2y$10$" + "a".repeat(53) };
    assert.deepEqual(refusal((await bench.admin.createUser(twice)).error), [400, "validation_failed"]); // prettier-ignore
  });

  test("gets people in the order it names", async () => {
    for (const word of ["b", "a"]) await bench.admin.createUser({ email: bench.anyEmail(word) });
    const listed = async (sort: string) => {
      const url = `${bench.stack.url}/auth/v1/admin/users?sort=${encodeURIComponent(sort)}`;
      const answer = await fetch(url, { headers: { apikey: bench.stack.secretKey } });
      const { users } = (await answer.json()) as { users: { created_at: string }[] };
      return users.map((user) => user.created_at);
    };
    const oldest = await listed("created_at asc");
    assert.deepEqual(oldest, oldest.toSorted());
    assert.deepEqual(await listed("created_at desc"), oldest.toReversed());
  });
});
