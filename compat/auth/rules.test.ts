// What passwords and sessions are held to, what is left of a user who is deleted, and what is on record.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { Authenticator } from "../lib/authenticator.ts";
import { LOST } from "../lib/sms.ts";

const password = "a long password";
const SETS = "abcdefghijklmnopqrstuvwxyz:ABCDEFGHIJKLMNOPQRSTUVWXYZ:0123456789:!@#$%^&*()_+-=[]{};'\\\\:\"|<>?,./`~"; // prettier-ignore

async function member(bench: Bench, more: object = {}) {
  const email = bench.anyEmail();
  const { data } = await bench.admin.createUser({ email, password, email_confirm: true, ...more });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return { db, email, id: data.user!.id };
}
const told = ({ status, body }: { status: number; body: any }) => [status, body.error_code];

onBoth(
  "passwords",
  {
    ...{ signup: true, leaks: "open" },
    ferrumbase: { FERRUMBASE_PASSWORD_REQUIREMENTS: "lower_upper_letters_digits_symbols" },
    gotrue: { GOTRUE_PASSWORD_REQUIRED_CHARACTERS: SETS },
  },
  (bench) => {
    test("must have some of each, and be nobody's", async () => {
      for (const [weak, reasons] of [
        ["short", ["length", "characters"]],
        ["a long password", ["characters"]],
        ["A long password 1", ["characters"]],
        [LOST, ["pwned"]],
      ] as const) {
        const { body, status } = await bench.post("/signup", { email: bench.anyEmail(), password: weak }); // prettier-ignore
        assert.deepEqual([status, body.error_code], [422, "weak_password"], weak);
        assert.deepEqual(body.weak_password.reasons, reasons);
        if (weak !== "short") assert.match(body.msg, /^Password (should contain at least one character of each: abc.*, ABC.*, 0123456789, !@#\$%\^&\*\(\)_\+-=\[\]\{\};'\\+:"\|<>\?,\.\/`~\.$|is known to be weak and easy)/); // prettier-ignore
      }
      const { error } = await bench.client().auth.signUp({ email: bench.anyEmail(), password: "Found by nobody 1!" }); // prettier-ignore
      assert.equal(error, null);
      // Of a password five digits of its hash are told.
      assert.ok(bench.sms.ranges.every((range) => /^[0-9A-F]{5}$/i.test(range)));
    });

    test("are looked at when they are used, too", async () => {
      const email = bench.anyEmail();
      const hash = "$2a$10$srNl09aPtc2qr.0Vl.NtjekJRt/NxRxYQm3qd3OvfcKsJgVnr6.Ve";
      await bench.admin.createUser({ email, password_hash: hash, email_confirm: true });
      const { data, error } = await bench.client().auth.signInWithPassword({ email, password: "test" }); // prettier-ignore
      assert.equal(error, null);
      assert.deepEqual(data.weakPassword!.reasons, ["length", "characters"]);
    });

    test("pass while nobody can say", async () => {
      bench.sms.refuse(true);
      const { status } = await bench.post("/signup", { email: bench.anyEmail(), password: LOST });
      bench.sms.refuse(false);
      assert.equal(status, 200);
    });
  },
);

onBoth("passwords nobody can vouch for", { signup: true, leaks: "closed" }, (bench) => {
  test("are refused", async () => {
    bench.sms.refuse(true);
    const { status, body } = await bench.post("/signup", { email: bench.anyEmail(), password });
    assert.deepEqual([status, body.error_code], [500, "unexpected_failure"]);
    bench.sms.refuse(false);
    assert.equal((await bench.post("/signup", { email: bench.anyEmail(), password })).status, 200);
  });
});

onBoth("hashes from elsewhere", {}, (bench) => {
  const FIREBASE = "$fbscrypt$v=1,n=14,r=8,p=1,ss=Bw==,sk=ou9tdYTGyYm8kuR6Dt0Bp0kDuAYoXrK16mbZO4yGwAn3oLspjnN0/c41v8xZnO1n14J3MjKj1b2g6AUCAlFwMw==$C0sHCg9ek77hsg==$zKVTMvnWVw5BBOZNUdnsalx4c4c7y/w7IS5p6Ut2+CfEFFlz37J9huyQfov4iizN8dbjvEJlM5tQaJP84+hfTw=="; // prettier-ignore

  test("open what they opened there", async () => {
    for (const [password_hash, right] of [
      [FIREBASE, "mytestpassword"],
      ["$argon2id$v=19$m=32,t=3,p=2$SFVpOWJ0eXhjRzVkdGN1RQ$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk", "test"], // prettier-ignore
      ["$argon2i$v=19$m=16,t=2,p=1$bGJRWThNOHJJTVBSdHl2dQ$NfEnUOuUpb7F2fQkgFUG4g", "test"],
      ["$2y$04$mIJxfrCaEI3GukZe11CiXublhEFanu5.ododkll1WphfSp6pn4zIu", "test"],
    ]) {
      const email = bench.anyEmail();
      const made = await bench.admin.createUser({ email, password_hash, email_confirm: true });
      assert.equal(made.error, null);
      // Twice, since the first may leave another.
      for (const _ of [1, 2]) {
        const { error } = await bench.client().auth.signInWithPassword({ email, password: right });
        assert.equal(error, null, password_hash);
        const wrong = await bench.client().auth.signInWithPassword({ email, password: "wrong" });
        assert.deepEqual(refusal(wrong.error), [400, "invalid_credentials"]);
      }
    }
    for (const password_hash of ["$argon2d$v=19$m=16,t=2,p=1$bGJRWThNOHJJTVBSdHl2dQ$NfEn", "x"]) {
      const { error } = await bench.admin.createUser({ email: bench.anyEmail(), password_hash });
      assert.ok(error!.status! >= 400);
    }
  });
});

const seconds = (names: Record<string, string>, unit = "") =>
  Object.fromEntries(Object.entries(names).map(([name, value]) => [name, value + unit]));
const older = (what: string, by: string) =>
  `update auth.sessions set ${what} = ${what} - interval '${by}' where user_id = $1`;

for (const [name, { ours, theirs, age, message }] of Object.entries({
  "a timebox": {
    ours: "TIMEBOX",
    theirs: "TIMEBOX",
    age: (id: string, bench: Bench) => bench.sql(older("created_at", "2 hours"), id),
    message: "Invalid Refresh Token: Session Expired",
  },
  "rest for so long": {
    ours: "INACTIVITY_TIMEOUT",
    theirs: "INACTIVITY_TIMEOUT",
    age: (id: string, bench: Bench) => bench.sql(older("refreshed_at", "2 hours"), id),
    message: "Invalid Refresh Token: Session Expired (Inactivity)",
  },
}))
  onBoth(
    `sessions with ${name}`,
    {
      ferrumbase: seconds({ [`FERRUMBASE_SESSION_${ours}`]: "3600" }),
      gotrue: seconds({ [`GOTRUE_SESSIONS_${theirs}`]: "3600" }, "s"),
    },
    (bench) => {
      test("end", async () => {
        const { db, id } = await member(bench);
        assert.equal((await db.auth.refreshSession()).error, null);
        await age(id, bench);
        const { error } = await db.auth.refreshSession();
        assert.deepEqual([...refusal(error), error!.message], [400, "session_expired", message]);
      });
    },
  );

onBoth(
  "one session for each",
  {
    ferrumbase: { FERRUMBASE_SESSION_SINGLE_PER_USER: "true", FERRUMBASE_SESSION_ALLOW_LOW_AAL: "3600" }, // prettier-ignore
    gotrue: { GOTRUE_SESSIONS_SINGLE_PER_USER: "true", GOTRUE_SESSIONS_ALLOW_LOW_AAL: "3600s" },
  },
  (bench) => {
    test("is the one used last", async () => {
      const { db, email } = await member(bench);
      const other = bench.client();
      await other.auth.signInWithPassword({ email, password });
      const { error } = await db.auth.refreshSession();
      const revoked = "Invalid Refresh Token: Session Expired (Revoked by Newer Login)";
      assert.deepEqual([...refusal(error), error!.message], [400, "session_expired", revoked]);
      assert.equal((await other.auth.refreshSession()).error, null);
    });

    test("has used the second factor", async () => {
      const { db, id, email } = await member(bench);
      const { data } = await db.auth.mfa.enroll({ factorType: "totp" });
      const code = await new Authenticator(data!.totp.secret).code();
      const factorId = data!.id;
      assert.equal((await db.auth.mfa.challengeAndVerify({ factorId, code })).error, null);
      const low = bench.client();
      await low.auth.signInWithPassword({ email, password });
      assert.equal((await low.auth.refreshSession()).error, null);
      await bench.sql(older("created_at", "2 hours"), id);
      const { error } = await low.auth.refreshSession();
      assert.match(error!.message, /Session Expired \(Low AAL: User Needs MFA Verification\)$/);
      // Which does not count against the other.
      assert.equal((await db.auth.refreshSession()).error, null);
    });
  },
);

onBoth("a user deleted softly", {}, (bench) => {
  test("leaves a trace of nobody", async () => {
    const { db, id, email } = await member(bench, { user_metadata: { n: 1 } });
    await db.auth.mfa.enroll({ factorType: "totp" });
    const held = (await db.auth.getSession()).data.session!.access_token;
    assert.equal((await bench.admin.deleteUser(id, true)).error, null);
    const users = "select email, phone, email_change, phone_change, encrypted_password, raw_app_meta_data, raw_user_meta_data, deleted_at is not null as gone from auth.users where id = $1"; // prettier-ignore
    const identities = "select provider, provider_id, identity_data, email from auth.identities where user_id = $1"; // prettier-ignore
    const hidden = "select translate(encode(sha256(convert_to($1::text || $2, 'utf8')), 'base64'), '+/=', '-_') as text"; // prettier-ignore
    const hide = async (text: string) => (await bench.sql(hidden, id, text)).rows[0].text;
    const empty = { raw_app_meta_data: {}, raw_user_meta_data: {} };
    const [none, address] = [await hide(""), await hide(email)];
    assert.deepEqual((await bench.sql(users, id)).rows, [
      { email: address, phone: none.slice(0, 15), email_change: none, phone_change: none.slice(0, 15), encrypted_password: null, ...empty, gone: true }, // prettier-ignore
    ]);
    const provider_id = await hide(`email:${id}`);
    assert.deepEqual((await bench.sql(identities, id)).rows, [
      { provider: "email", provider_id, identity_data: {}, email: null },
    ]);
    const seen = await bench.client().auth.getUser(held);
    assert.equal(seen.error!.name, "AuthSessionMissingError");
    assert.deepEqual(refusal((await db.auth.refreshSession()).error), [400, "refresh_token_not_found"]); // prettier-ignore
    const back = await bench.client().auth.signInWithPassword({ email, password });
    assert.deepEqual(refusal(back.error), [400, "invalid_credentials"]);
    const left = "select (select count(*) from auth.mfa_factors where user_id = $1)::int + (select count(*) from auth.sessions where user_id = $1)::int as n"; // prettier-ignore
    assert.equal((await bench.sql(left, id)).rows[0].n, 0);

    // An administrator still finds the trace, may delete it once more, and the address is free.
    const { data } = await bench.admin.getUserById(id);
    assert.ok((data.user as any).deleted_at);
    assert.equal((await bench.admin.deleteUser(id, true)).error, null);
    assert.equal((await bench.sql(users, id)).rows[0].email, address);
    assert.equal((await bench.admin.createUser({ email })).error, null);
    assert.equal((await bench.admin.deleteUser(id)).error, null);
    assert.equal((await bench.sql(users, id)).rows.length, 0);
  });
});

onBoth(
  "what is on record",
  {
    signup: true,
    mail: { frequency: 0 },
    linking: true,
    sms: { by: "twilio", frequency: 0, factor: true },
  },
  (bench) => {
    // prettier-ignore
    test("says who did what", async () => {
    const [email, invited] = [bench.anyEmail(), bench.anyEmail()];
    const db = bench.client();
    const record = async () => {
      const { rows } = await bench.sql("select payload, ip_address from auth.audit_log_entries order by created_at"); // prettier-ignore
      await bench.sql("truncate auth.audit_log_entries");
      return rows.map(({ payload, ip_address }) => {
        const { actor_id, actor_username, action, log_type, traits, actor_via_sso, ...rest } = payload; // prettier-ignore
        assert.equal(actor_via_sso, false);
        const kinds = traits && Object.fromEntries(Object.entries(traits).map(([name, value]) => [name, /^(provider|provider_type|channel|count|remaining|factor_type|factor_status)$/.test(name) ? value : typeof value])); // prettier-ignore
        const who = actor_username === "service_role" ? "admin" : actor_username === email ? "ada" : "other"; // prettier-ignore
        return [who, action, log_type, kinds ?? null, rest, ip_address !== ""];
      });
    };
    const compare = async (what: string, expected: unknown[][]) =>
      assert.deepEqual(await record(), expected, what);
    await record();

    const data = { full_name: "Ada" };
    const named = { actor_name: "Ada" };
    await db.auth.signUp({ email, password, options: { data } });
    await compare("signing up", [
      ["ada", "user_confirmation_requested", "user", { provider: "email" }, named, false],
    ]);
    const token = async (nth = 1) =>
      (await bench.mail.next(email, nth)).link.searchParams.get("token")!;
    await db.auth.verifyOtp({ type: "signup", token_hash: await token() });
    await compare("confirming", [["ada", "user_signedup", "team", { provider: "email" }, named, false]]); // prettier-ignore
    await db.auth.signUp({ email, password });
    await compare("again", [["ada", "user_repeated_signup", "user", { provider: "email" }, named, false]]); // prettier-ignore
    await db.auth.signInWithPassword({ email, password });
    await compare("signing in", [["ada", "login", "account", { provider: "email" }, named, false]]);
    await db.auth.refreshSession();
    await compare("refreshing", [
      ["ada", "token_refreshed", "token", null, named, false],
      ["ada", "token_revoked", "token", null, named, false],
    ]);
    await db.auth.signInWithOtp({ email });
    await compare("a link", [["ada", "user_recovery_requested", "user", null, named, false]]);
    await db.auth.verifyOtp({ type: "email", token_hash: await token(2) });
    await compare("opening it", [["ada", "login", "account", null, named, false]]);
    await db.auth.reauthenticate();
    await compare("reauthenticating", [["ada", "user_reauthenticate_requested", "user", null, named, false]]); // prettier-ignore
    await db.auth.updateUser({ password: "another password" });
    await compare("a password", [
      ["ada", "user_updated_password", "user", null, named, false],
      ["ada", "user_modified", "user", null, named, false],
    ]);

    const { data: factor } = await db.auth.mfa.enroll({ factorType: "totp" });
    const app = new Authenticator(factor!.totp.secret);
    const factorId = factor!.id;
    const id = { factor_id: "string" };
    await compare("enrolling", [["ada", "factor_in_progress", "factor", id, named, true]]);
    await db.auth.mfa.challengeAndVerify({ factorId, code: await app.code() });
    await compare("a code", [
      ["ada", "challenge_created", "factor", { ...id, factor_status: "unverified" }, named, true],
      ["ada", "verification_attempted", "factor", { ...id, challenge_id: "string", factor_type: "totp" }, named, true], // prettier-ignore
      ["ada", "token_revoked", "token", null, named, false],
    ]);
    await db.auth.mfa.unenroll({ factorId });
    await compare("unenrolling", [["ada", "factor_unenrolled", "factor", { ...id, factor_status: "verified", session_id: "string" }, named, true]]); // prettier-ignore
    await db.auth.signOut();
    await compare("leaving", [["ada", "logout", "account", null, named, false]]);

    const whom = { user_id: "string", user_email: "string", user_phone: "string" };
    const phone = bench.anyPhone();
    const { data: made } = await bench.admin.createUser({ phone, password, phone_confirm: true });
    await compare("creating", [["admin", "user_signedup", "team", { ...whom, provider: "phone" }, {}, false]]); // prettier-ignore
    await bench.client().auth.signInWithOtp({ phone });
    await compare("a text", [["other", "user_recovery_requested", "user", { channel: "sms" }, {}, false]]); // prettier-ignore
    await bench.admin.updateUserById(made.user!.id, { user_metadata: { a: 1 } });
    await compare("changing", [["admin", "user_modified", "user", whom, {}, false]]);
    await bench.admin.deleteUser(made.user!.id);
    await compare("deleting", [["admin", "user_deleted", "team", whom, {}, false]]);
    await bench.admin.inviteUserByEmail(invited);
    await compare("inviting", [["admin", "user_invited", "team", { user_id: "string", user_email: "string" }, {}, false]]); // prettier-ignore
  });

    test("and tells administrators", async () => {
      const { email } = await member(bench);
      const ask = async (query: string, key = bench.stack.secretKey) => {
        const headers = { apikey: key, authorization: `Bearer ${key}` };
        const answer = await fetch(`${bench.stack.url}/auth/v1/admin/audit${query}`, { headers });
        const body: any = await answer.json().catch(() => undefined);
        return { status: answer.status, body, total: answer.headers.get("x-total-count") };
      };
      const { status, body, total } = await ask(`?query=author:${encodeURIComponent(email)}`);
      assert.deepEqual([status, body.length, total], [200, 1, "1"]);
      const [{ id, payload, created_at, ip_address, ...rest }] = body;
      assert.ok(id && Date.parse(created_at));
      assert.deepEqual([payload.action, ip_address, rest], ["login", "", {}]);
      for (const query of ["?query=type:account&per_page=1", "?query=action:log&page=1&per_page=1"])
        assert.equal((await ask(query)).body.length, 1);
      assert.deepEqual(told(await ask("?query=nonsense")), [400, "validation_failed"]);
      assert.ok((await ask("", bench.stack.publishableKey)).status >= 401);
    });
  },
);
