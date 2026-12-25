// What Auth sends and what it brings: `node --test compat/auth/mail.test.ts`, on GoTrue and on this server.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type AuthError } from "@supabase/supabase-js";
import { claims } from "../lib/claims.ts";
import { type Bench, onBoth } from "../lib/auth.ts";

const password = "a long password";
const SITE = "http://localhost:3000";
const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));
const refusal = (error: AuthError | null) => [error?.status, error?.code];
/** Opens a link as a browser does, and reads what it is told on the way back. */
async function open(link: URL) {
  const { status, headers } = await fetch(link, { redirect: "manual" });
  assert.equal(status, 303);
  const [address, fragment] = headers.get("location")!.split("#");
  return { address, told: Object.fromEntries(new URLSearchParams(fragment)) };
}
/** The code in a mail made from the template below. */
const code = (html: string) => /code (\d+)/.exec(html)![1];

const entities: Record<string, string> = { amp: "&", lt: "<", gt: ">", "#34": '"', "#39": "'", "#43": "+" }; // prettier-ignore
const unescaped = (html: string) => html.replace(/&(#?\w+);/g, (_, name) => entities[name]);

async function signUp(bench: Bench, email: string, options = {}) {
  return bench.client().auth.signUp({ email, password, options });
}

onBoth("mail", { signup: true, mail: {} }, (bench) => {
  describe("signing up", () => {
    test("waits for the address to be confirmed by the link", async () => {
      const email = bench.anyEmail();
      const made = await signUp(bench, email, { data: { name: "Ada" } });
      assert.equal(made.error, null);
      assert.equal(made.data.session, null);
      assert.equal(made.data.user?.email, email);
      assert.ok(made.data.user?.confirmation_sent_at && !made.data.user.email_confirmed_at);
      const own = {
        ...{ name: "Ada", email, sub: made.data.user!.id },
        ...{ email_verified: false, phone_verified: false },
      };
      assert.deepEqual(made.data.user!.user_metadata, own);
      assert.deepEqual(made.data.user!.identities?.[0].identity_data, own);
      const early = await bench.client().auth.signInWithPassword({ email, password });
      assert.deepEqual(refusal(early.error), [400, "email_not_confirmed"]);

      const mail = await bench.mail.next(email);
      assert.equal(mail.from, "Compat Ünit <noreply@example.test>");
      assert.equal(mail.subject, "Confirm your email address");
      assert.match(mail.html, /^<h2>Confirm your email address<\/h2>\n\n<p>Follow the link below/);
      assert.equal(mail.link.origin + mail.link.pathname, `${bench.stack.url}/auth/v1/verify`);
      assert.equal(mail.link.searchParams.get("type"), "signup");
      assert.equal(mail.link.searchParams.get("redirect_to"), SITE);
      const { address, told } = await open(mail.link);
      assert.equal(address, SITE);
      assert.equal(told.type, "signup");
      assert.equal(claims(told.access_token).email, email);
      assert.equal(claims(told.access_token).amr[0].method, "otp");
      const { data } = await bench.client().auth.getUser(told.access_token);
      assert.equal(data.user?.user_metadata.email_verified, true);
      assert.equal(data.user?.identities?.[0].identity_data?.email_verified, true);
      const again = await open(mail.link);
      assert.equal(again.told.error_code, "otp_expired");
      assert.equal((await bench.client().auth.signInWithPassword({ email, password })).error, null);
    });

    test("does not say that an address is taken", async () => {
      const email = bench.anyEmail();
      const user = await bench.admin.createUser({ email, password, email_confirm: true });
      const repeated = await signUp(bench, email, { data: { a: 1 } });
      assert.equal(repeated.error, null);
      const { id, ...shown } = repeated.data.user!;
      assert.notEqual(id, user.data.user!.id);
      assert.ok(shown.confirmation_sent_at && shown.created_at && shown.updated_at);
      const { role, identities, user_metadata, app_metadata, phone, aud } = shown;
      assert.deepEqual([role, identities, user_metadata, phone], ["", [], { a: 1 }, ""]);
      assert.deepEqual([aud, app_metadata.providers], ["authenticated", ["email"]]);
      assert.deepEqual(bench.mail.to(email), []);
    });

    test("sends another mail to whoever asks again, and spends the first", async () => {
      const email = bench.anyEmail();
      await signUp(bench, email);
      const first = await bench.mail.next(email);
      const hurried = await signUp(bench, email);
      assert.deepEqual(refusal(hurried.error), [429, "over_email_send_rate_limit"]);
      assert.match(
        hurried.error!.message,
        /^For security purposes, you can only request this after/,
      );
      await wait(1100);
      const other = { email, password: "another password" };
      assert.equal((await bench.client().auth.signUp(other)).error, null);
      await wait(1100);
      const resent = await bench.client().auth.resend({
        type: "signup",
        email,
        options: { emailRedirectTo: "http://localhost:4000/welcome?a=b&c=d" },
      });
      assert.equal(resent.error, null);
      const last = await bench.mail.next(email, 3);
      assert.equal((await open(first.link)).told.error_code, "otp_expired");
      assert.equal((await open(last.link)).address, "http://localhost:4000/welcome?a=b&c=d");
      // The second try did not change the password of the first.
      const signedIn = await bench.client().auth.signInWithPassword({ email, password });
      assert.equal(signedIn.error, null);
    });

    test("leaves nothing behind when the mail does not go", async () => {
      const email = bench.anyEmail("refused");
      const { status, body } = await bench.post("/signup", { email, password });
      assert.deepEqual([status, body.error_code], [500, "unexpected_failure"]);
      assert.equal(body.msg, "Error sending confirmation email");
      const { data } = await bench.admin.listUsers({ perPage: 1000 });
      assert.ok(!data.users.some((user) => user.email === email));
    });
  });

  describe("signing in without a password", () => {
    test("by link or code, for someone new", async () => {
      const email = bench.anyEmail();
      const options = { data: { name: "Eve" } };
      assert.equal((await bench.client().auth.signInWithOtp({ email, options })).error, null);
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, "Confirm your email address");
      const token_hash = mail.link.searchParams.get("token")!;
      const { data, error } = await bench.client().auth.verifyOtp({ type: "email", token_hash });
      assert.equal(error, null);
      assert.equal(data.user?.user_metadata.name, "Eve");
    });

    test("by link, for someone known", async () => {
      const email = bench.anyEmail();
      const user = await bench.admin.createUser({ email, email_confirm: true });
      const options = { shouldCreateUser: false };
      assert.equal((await bench.client().auth.signInWithOtp({ email, options })).error, null);
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, "Your sign-in link");
      assert.match(mail.html, /^<h2>Your sign-in link<\/h2>/);
      const { told } = await open(mail.link);
      assert.equal(told.type, "magiclink");
      assert.equal(claims(told.access_token).sub, user.data.user!.id);
    });

    test("not for strangers when the application does not want them", async () => {
      const { error } = await bench.client().auth.signInWithOtp({
        email: bench.anyEmail(),
        options: { shouldCreateUser: false },
      });
      assert.deepEqual(refusal(error), [422, "otp_disabled"]);
      assert.equal(error!.message, "Signups not allowed for otp");
    });
  });

  describe("a forgotten password", () => {
    test("is replaced after the link in the mail", async () => {
      const email = bench.anyEmail();
      await bench.admin.createUser({ email, password, email_confirm: true });
      const redirectTo = "http://localhost:4000/reset";
      const asked = await bench.client().auth.resetPasswordForEmail(email, { redirectTo });
      assert.equal(asked.error, null);
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, "Reset your password");
      assert.match(mail.html, /Follow the link below to choose a new one\.<\/p>/);
      const { address, told } = await open(mail.link);
      assert.deepEqual([address, told.type], [redirectTo, "recovery"]);
      const db = bench.client();
      const { access_token, refresh_token } = told as { access_token: string; refresh_token: string }; // prettier-ignore
      await db.auth.setSession({ access_token, refresh_token });
      assert.equal((await db.auth.updateUser({ password: "a new password" })).error, null);
      const next = { email, password: "a new password" };
      assert.equal((await bench.client().auth.signInWithPassword(next)).error, null);
    });

    test("does not say who has an account", async () => {
      const email = bench.anyEmail();
      assert.equal((await bench.client().auth.resetPasswordForEmail(email)).error, null);
      assert.equal((await bench.client().auth.resend({ type: "signup", email })).error, null);
      assert.deepEqual(bench.mail.to(email), []);
    });
  });

  test("leaves no other way in once a link has opened", async () => {
    const email = bench.anyEmail();
    await signUp(bench, email);
    const confirmation = await bench.mail.next(email);
    await bench.client().auth.resetPasswordForEmail(email);
    const recovery = await bench.mail.next(email, 2);
    assert.ok((await open(recovery.link)).told.access_token);
    assert.equal((await open(confirmation.link)).told.error_code, "otp_expired");
  });

  test("tells the application of a link that does not open", async () => {
    const email = bench.anyEmail();
    const user = await bench.admin.createUser({ email, email_confirm: true });
    await bench.client().auth.signInWithOtp({ email });
    const { link } = await bench.mail.next(email);
    await bench.admin.updateUserById(user.data.user!.id, { ban_duration: "1h" });
    const { address, told } = await open(link);
    assert.deepEqual(
      [address, told.error, told.error_code],
      [SITE, "access_denied", "user_banned"],
    );
    const token_hash = link.searchParams.get("token")!;
    const { error } = await bench.client().auth.verifyOtp({ type: "email", token_hash });
    assert.deepEqual(refusal(error), [403, "user_banned"]);
    const unknown = new URL(link);
    unknown.searchParams.set("type", "nothing");
    assert.equal((await open(unknown)).told.error_code, "validation_failed");
  });

  describe("an invitation", () => {
    test("makes the account and brings the way in", async () => {
      const email = bench.anyEmail();
      const { data, error } = await bench.admin.inviteUserByEmail(email, { data: { team: "a" } });
      assert.equal(error, null);
      assert.ok(data.user?.invited_at);
      assert.deepEqual(data.user.user_metadata, { team: "a" });
      const mail = await bench.mail.next(email);
      assert.equal(mail.subject, "You've been invited");
      assert.match(mail.html, />Accept invitation<\/a>/);
      // Whoever only knows the address learns nothing of what is known about them.
      await wait(1100);
      const guess = await signUp(bench, email);
      assert.deepEqual([guess.data.user?.user_metadata, guess.data.user?.identities], [{}, []]);
      // An administrator may ask again at once.
      assert.equal((await bench.admin.inviteUserByEmail(email)).error, null);
      const last = await bench.mail.next(email, 3);
      const { told } = await open(last.link);
      assert.equal(told.type, "invite");
      const repeated = await bench.admin.inviteUserByEmail(email);
      assert.deepEqual(refusal(repeated.error), [422, "email_exists"]);
    });

    test("is for administrators to send", async () => {
      const { error } = await bench.client().auth.admin.inviteUserByEmail(bench.anyEmail());
      assert.ok([401, 403].includes(error!.status!));
    });
  });

  test("goes back only where it may", async () => {
    const visit = async (query: string, headers: Record<string, string> = {}) => {
      const email = bench.anyEmail();
      await bench.post(`/otp${query}`, { email }, headers);
      return (await bench.mail.next(email)).link.searchParams.get("redirect_to");
    };
    assert.equal(await visit("?redirect_to=https%3A%2F%2Fevil.test"), SITE);
    assert.equal(await visit("", { referer: "http://localhost:4000/from" }), "http://localhost:4000/from"); // prettier-ignore
    assert.equal(await visit("", { referer: "https://evil.test/" }), SITE);
  });

  test("reports requests it cannot use", async () => {
    const cases: [string, unknown, number][] = [
      ["/otp", {}, 400],
      ["/otp", { email: "nobody" }, 400],
      ["/recover", {}, 400],
      ["/resend", { type: "signup" }, 400],
      ["/resend", { type: "none", email: "a@example.test" }, 400],
    ];
    for (const [path, body, status] of cases) {
      const answer = await bench.post(path, body);
      assert.deepEqual([answer.status, answer.body.error_code], [status, "validation_failed"]);
    }
    const settings = await fetch(`${bench.stack.url}/auth/v1/settings`, {
      headers: { apikey: bench.stack.publishableKey },
    });
    assert.equal(((await settings.json()) as any).mailer_autoconfirm, false);
  });
});

const page = `<!-- not {{ .Data.name }} -->
<p title="{{ .Data.name }}">{{ .Data.name }}, code {{ .Token }} [{{ .Data.nobody }}] {{ .Data.n }}{{- if eq .Data.lang "de" }} hallo{{ else }} hello{{ end }}</p>
<a href="{{ .SiteURL }}/confirm?token_hash={{ .TokenHash }}&next={{ .RedirectTo }}">Confirm</a>
<a href="{{ .Data.site }}">site</a> {{ .Email }}
<a href="myapp://confirm/{{ .Token }}">app</a>`;
const own = { subject: "{{ .Token }} for you", body: page };

onBoth("templates", { signup: true, mail: { templates: { confirmation: own } } }, (bench) => {
  test("say what the application wants, with values made safe", async () => {
    const email = bench.anyEmail();
    const data = { name: `O'B <b>"&+`, n: 5, lang: "de", site: "javascript:alert(1)" };
    const emailRedirectTo = "http://localhost:4000/a?b=c&d=e";
    await signUp(bench, email, { data, emailRedirectTo });
    const mail = await bench.mail.next(email);
    const token = code(mail.html);
    assert.equal(mail.subject, `${token} for you`);
    assert.ok(!mail.html.includes("<b>") && !mail.html.includes("not "));
    const [paragraph, , site, app] = unescaped(mail.html).split("\n");
    assert.equal(paragraph, `<p title="${data.name}">${data.name}, code ${token} [] 5 hallo</p>`);
    assert.equal(site, `<a href="#ZgotmplZ">site</a> ${email}`);
    assert.equal(app, `<a href="myapp://confirm/${token}">app</a>`);
    assert.equal(mail.link.pathname, "/confirm");
    assert.equal(mail.link.searchParams.get("next"), emailRedirectTo);

    const wrong = await bench.client().auth.verifyOtp({ type: "email", email, token: "000000" });
    assert.deepEqual(refusal(wrong.error), [403, "otp_expired"]);
    const { data: opened } = await bench.client().auth.verifyOtp({ type: "email", email, token });
    assert.equal(opened.user?.email, email);
    const token_hash = mail.link.searchParams.get("token_hash")!;
    const spent = await bench.client().auth.verifyOtp({ type: "email", token_hash });
    assert.deepEqual(refusal(spent.error), [403, "otp_expired"]);
  });
});

onBoth("autoconfirm", { signup: true, mail: { autoconfirm: true } }, (bench) => {
  test("opens a session at sign-up, and still sends links", async () => {
    const email = bench.anyEmail();
    const made = await signUp(bench, email);
    assert.ok(made.data.session);
    assert.deepEqual(bench.mail.to(email), []);
    assert.deepEqual(refusal((await signUp(bench, email)).error), [422, "user_already_exists"]);
    for (const address of [email, bench.anyEmail()]) {
      assert.equal((await bench.client().auth.signInWithOtp({ email: address })).error, null);
      const mail = await bench.mail.next(address);
      assert.equal(mail.link.searchParams.get("type"), "magiclink");
    }
  });
});

onBoth("closed to strangers", { signup: false, mail: { perHour: 2, frequency: 0 } }, (bench) => {
  test("sends to those who have an account, and only so much", async () => {
    const stranger = await bench.client().auth.signInWithOtp({ email: bench.anyEmail() });
    assert.deepEqual(refusal(stranger.error), [422, "signup_disabled"]);
    const email = bench.anyEmail();
    await bench.admin.createUser({ email, password, email_confirm: true });
    for (let sent = 0; sent < 2; sent++) {
      const invited = await bench.admin.inviteUserByEmail(bench.anyEmail());
      assert.equal(invited.error, null);
    }
    const { error } = await bench.client().auth.resetPasswordForEmail(email);
    assert.deepEqual(refusal(error), [429, "over_email_send_rate_limit"]);
    assert.equal(error!.message, "email rate limit exceeded");
  });
});
