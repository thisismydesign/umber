// Links that bring a code only the client that asked can use, as `@supabase/ssr` has them.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type Bench, onBoth, open } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";
const CALLBACK = "http://localhost:4000/callback?next=%2Fhome";

/** A client that keeps its secrets as a server does in cookies. */
function browser(bench: Bench) {
  const kept = new Map<string, string>();
  const storage = {
    getItem: (key: string) => kept.get(key) ?? null,
    setItem: (key: string, value: string) => void kept.set(key, value),
    removeItem: (key: string) => void kept.delete(key),
  };
  return bench.client({ flowType: "pkce", storage });
}
const trade = (bench: Bench, auth_code: unknown, code_verifier: unknown) =>
  bench.post("/token?grant_type=pkce", { auth_code, code_verifier });
const reason = ({ status, body }: { status: number; body: any }) => [status, body.error_code];

onBoth("codes for links", { signup: true, mail: { frequency: 0 } }, (bench) => {
  /** Follows a link to a session, and says how that was opened. */
  async function follow(db: ReturnType<typeof browser>, link: URL) {
    const { asked, told } = await open(link);
    assert.deepEqual(told, {});
    const { data, error } = await db.auth.exchangeCodeForSession(asked.code);
    assert.equal(error, null);
    return { asked, method: claims(data.session!.access_token).amr[0].method, data };
  }

  test("signing up, in, and a forgotten password", async () => {
    const email = bench.anyEmail();
    const db = browser(bench);
    const options = { emailRedirectTo: CALLBACK };
    assert.equal((await db.auth.signUp({ email, password, options })).error, null);
    const { link } = await bench.mail.next(email);
    assert.match(link.searchParams.get("token")!, /^pkce_[0-9a-f]{56}$/);
    const signedUp = await follow(db, link);
    assert.equal(signedUp.asked.next, "/home");
    assert.equal(signedUp.method, "email/signup");
    assert.equal(signedUp.data.user?.email, email);

    assert.equal((await db.auth.signInWithOtp({ email, options })).error, null);
    const signIn = await bench.mail.next(email, 2);
    assert.equal((await follow(db, signIn.link)).method, "magiclink");

    const redirectTo = CALLBACK;
    assert.equal((await db.auth.resetPasswordForEmail(email, { redirectTo })).error, null);
    const recovered = await follow(db, (await bench.mail.next(email, 3)).link);
    assert.equal(recovered.method, "recovery");
  });

  test("resending a confirmation, and changing an address", async () => {
    const email = bench.anyEmail();
    const db = browser(bench);
    await db.auth.signUp({ email, password });
    assert.equal((await db.auth.resend({ type: "signup", email })).error, null);
    const confirmation = await bench.mail.next(email, 2);
    assert.equal((await follow(db, confirmation.link)).method, "email/signup");

    const next = bench.anyEmail();
    assert.equal((await db.auth.updateUser({ email: next })).error, null);
    const half = await open((await bench.mail.next(email, 3)).link);
    assert.match(half.asked.message, /^Confirmation link accepted/);
    assert.equal(half.told.message, half.asked.message);
    const changed = await follow(db, (await bench.mail.next(next)).link);
    assert.deepEqual([changed.method, changed.data.user?.email], ["email_change", next]);
  });

  test("a code works once, soon, and with its secret", async () => {
    const email = bench.anyEmail();
    await bench.admin.createUser({ email, email_confirm: true });
    const secret = "s".repeat(43);
    const ask = { email, code_challenge: secret, code_challenge_method: "plain" };
    const code = async (count: number) => {
      assert.equal((await bench.post("/otp", ask)).status, 200);
      return (await open((await bench.mail.next(email, count)).link)).asked.code;
    };
    const first = await code(1);
    assert.deepEqual(reason(await trade(bench, first, "x".repeat(43))), [400, "bad_code_verifier"]);
    const opened = await trade(bench, first, secret);
    assert.equal(opened.body.user.email, email);
    assert.deepEqual(reason(await trade(bench, first, secret)), [404, "flow_state_not_found"]);
    const late = await code(2);
    await bench.sql(
      "update auth.flow_state set created_at = now() - interval '6 minutes', auth_code_issued_at = now() - interval '6 minutes' where auth_code = $1",
      late,
    );
    assert.deepEqual(reason(await trade(bench, late, secret)), [422, "flow_state_expired"]);
    assert.deepEqual(reason(await trade(bench, "none", secret)), [404, "flow_state_not_found"]);
    assert.deepEqual(reason(await trade(bench, late, undefined)), [400, "validation_failed"]);
  });

  test("the code or hash in the mail opens a session itself", async () => {
    const email = bench.anyEmail();
    const db = browser(bench);
    await db.auth.signUp({ email, password });
    const { link } = await bench.mail.next(email);
    const token_hash = link.searchParams.get("token")!;
    const { data, error } = await bench.client().auth.verifyOtp({ type: "email", token_hash });
    assert.equal(error, null);
    assert.equal(data.user?.email, email);
    const spent = await open(link);
    assert.equal(spent.asked.error_code, "otp_expired");
    assert.equal(spent.told.error_code, "otp_expired");
  });

  test("a challenge it cannot use is refused", async () => {
    const email = bench.anyEmail();
    for (const challenge of [
      { code_challenge: "short", code_challenge_method: "s256" },
      { code_challenge: "/".repeat(43), code_challenge_method: "s256" },
      { code_challenge: "x".repeat(43) },
      { code_challenge_method: "s256" },
    ]) {
      const answer = await bench.post("/otp", { email, ...challenge });
      assert.deepEqual(reason(answer), [400, "validation_failed"], JSON.stringify(challenge));
    }
  });
});

const own = { subject: "{{ .Token }}", body: '<a href="{{ .ConfirmationURL }}">in</a>' };
const typed = { signup: true, mail: { templates: { confirmation: own } } };
onBoth("codes to type", typed, (bench) => {
  describe("beside a link that brings a code", () => {
    test("open a session", async () => {
      const email = bench.anyEmail();
      const db = browser(bench);
      await db.auth.signUp({ email, password });
      const token = (await bench.mail.next(email)).subject;
      const { data, error } = await db.auth.verifyOtp({ type: "email", email, token });
      assert.equal(error, null);
      assert.equal(claims(data.session!.access_token).amr[0].method, "otp");
    });
  });
});
