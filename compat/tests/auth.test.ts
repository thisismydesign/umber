import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { describe, test } from "node:test";
import { createClient } from "@supabase/supabase-js";
import {
  PASSWORD,
  PUBLISHABLE_KEY,
  SECRET_KEY,
  URL_,
  admin,
  claims,
  client,
  http,
  newUser,
} from "../lib/client.ts";

const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));
const anyEmail = () => `${randomUUID()}@example.test`;
const magicLink = async (email: string, options?: { redirectTo: string }) => {
  const link = await admin.auth.admin.generateLink({ type: "magiclink", email, options });
  if (link.error) throw link.error;
  return link.data.properties;
};
const refresh = (refresh_token: string) =>
  http("/auth/v1/token?grant_type=refresh_token", { json: { refresh_token } });

describe("signing in", () => {
  test("gives a session whose claims policies can read", async () => {
    const { id, email, session } = await newUser();
    assert.equal(session.token_type, "bearer");
    assert.equal(session.expires_in, 3600);
    const token = claims(session.access_token);
    assert.equal(token.sub, id);
    assert.equal(token.email, email);
    assert.equal(token.role, "authenticated");
    assert.equal(token.aud, "authenticated");
    assert.equal(token.aal, "aal1");
    assert.equal(token.is_anonymous, false);
    assert.equal(token.exp - token.iat, 3600);
    assert.equal(token.amr[0].method, "password");
    assert.match(token.session_id, /^[0-9a-f-]{36}$/);
    assert.deepEqual(token.app_metadata, { provider: "email", providers: ["email"] });
    assert.equal(token.iss, `${URL_}/auth/v1`);
  });

  test("does not say whether the address or the password was wrong", async () => {
    const { email } = await newUser();
    for (const attempt of [
      { email, password: "not it at all" },
      { email: anyEmail(), password: PASSWORD },
    ]) {
      const { error } = await client().auth.signInWithPassword(attempt);
      assert.deepEqual(
        [error?.status, error?.code, error?.message],
        [400, "invalid_credentials", "Invalid login credentials"],
      );
    }
  });

  test("takes the address in any case", async () => {
    const { email } = await newUser();
    const again = await client().auth.signInWithPassword({
      email: email.toUpperCase(),
      password: PASSWORD,
    });
    assert.equal(again.data.user?.email, email);
  });

  test("restores a session the client stored", async () => {
    const { id, session } = await newUser();
    const kept = new Map<string, string>();
    const storage = {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => void kept.set(key, value),
      removeItem: (key: string) => void kept.delete(key),
    };
    const browser = () =>
      createClient(URL_, PUBLISHABLE_KEY, { auth: { storage, autoRefreshToken: false } });
    assert.equal((await browser().auth.setSession(session)).error, null);
    const later = browser();
    assert.equal((await later.auth.getSession()).data.session?.user.id, id);
    assert.equal((await later.auth.getUser()).data.user?.id, id);
  });

  test("refuses public sign-up while it is off", async () => {
    const { error } = await client().auth.signUp({ email: anyEmail(), password: PASSWORD });
    assert.deepEqual([error?.status, error?.code], [422, "signup_disabled"]);
  });

  test("reports malformed requests", async () => {
    const cases: [string, unknown, number, string][] = [
      ["/auth/v1/token?grant_type=password", {}, 400, "validation_failed"],
      ["/auth/v1/token?grant_type=none", {}, 400, "invalid_credentials"],
      ["/auth/v1/verify", { type: "email" }, 400, "validation_failed"],
    ];
    for (const [path, json, status, code] of cases) {
      const answer = await http(path, { json });
      assert.deepEqual([answer.status, answer.body.error_code], [status, code], path);
    }
    const body = await http("/auth/v1/token?grant_type=password", { method: "POST", body: "{" });
    assert.deepEqual([body.status, body.body.error_code], [400, "bad_json"]);
    assert.equal((await http("/auth/v1/nothing")).status, 404);
  });
});

describe("refreshing", () => {
  test("rotates the token and keeps the session", async () => {
    const { session, id } = await newUser();
    const next = await client().auth.refreshSession(session);
    assert.equal(next.error, null);
    assert.equal(next.data.user?.id, id);
    assert.notEqual(next.data.session?.refresh_token, session.refresh_token);
    const [before, after] = [session, next.data.session!].map((s) => claims(s.access_token));
    assert.equal(after.session_id, before.session_id);
    assert.equal(after.amr[0].method, "password");
  });

  test("answers a repeated request with the same token for a moment", async () => {
    const { session } = await newUser();
    const [first, second] = [
      await refresh(session.refresh_token),
      await refresh(session.refresh_token),
    ];
    assert.deepEqual([first.status, second.status], [200, 200]);
    assert.equal(second.body.refresh_token, first.body.refresh_token);
  });

  test("ends the session when an old token comes back later", async () => {
    const { session } = await newUser();
    const second = (await refresh(session.refresh_token)).body.refresh_token;
    const third = (await refresh(second)).body.refresh_token;
    await wait(2100);
    const replayed = await refresh(session.refresh_token);
    assert.deepEqual(
      [replayed.status, replayed.body.error_code],
      [400, "refresh_token_already_used"],
    );
    // GoTrue lets even a revoked token answer once more within the interval.
    await wait(2100);
    assert.equal((await refresh(third)).status, 400);
  });

  test("refuses a token it never gave", async () => {
    const unknown = await refresh("abcdefghijkl");
    assert.deepEqual([unknown.status, unknown.body.error_code], [400, "refresh_token_not_found"]);
  });
});

describe("the signed-in user", () => {
  test("is who the token says, and nobody without one", async () => {
    const { id, email, session } = await newUser();
    const me = await http("/auth/v1/user", { token: session.access_token });
    assert.deepEqual([me.body.id, me.body.email, me.body.role], [id, email, "authenticated"]);
    assert.equal(me.body.identities[0].provider, "email");
    assert.equal(me.body.encrypted_password, undefined);
    for (const token of [undefined, "garbage", `${session.access_token}x`]) {
      const answer = await http("/auth/v1/user", { token });
      assert.deepEqual([answer.status, answer.body.error_code], [403, "bad_jwt"]);
    }
  });

  test("changes their password and data", async () => {
    const { email, db } = await newUser();
    const updated = await db.auth.updateUser({
      password: "another password",
      data: { theme: "dark" },
    });
    assert.equal(updated.error, null);
    assert.equal(updated.data.user?.user_metadata.theme, "dark");
    const same = await db.auth.updateUser({ password: "another password" });
    assert.equal(same.error?.code, "same_password");
    const short = await db.auth.updateUser({ password: "short" });
    assert.deepEqual([short.error?.status, short.error?.code], [422, "weak_password"]);
    const signIn = (password: string) => client().auth.signInWithPassword({ email, password });
    assert.equal((await signIn(PASSWORD)).error?.code, "invalid_credentials");
    assert.equal((await signIn("another password")).error, null);
  });

  test("ends their other sessions with a new password", async () => {
    const { email, db, session } = await newUser();
    const other = await client().auth.signInWithPassword({ email, password: PASSWORD });
    assert.equal((await db.auth.updateUser({ password: "another password" })).error, null);
    const status = async (token: string) => (await http("/auth/v1/user", { token })).status;
    assert.equal(await status(session.access_token), 200);
    assert.equal(await status(other.data.session!.access_token), 403);
  });

  test("is signed out here, elsewhere or everywhere", async () => {
    const { email, db, session } = await newUser();
    const other = client();
    const second = await other.auth.signInWithPassword({ email, password: PASSWORD });
    const alive = async (token: string) => (await http("/auth/v1/user", { token })).status === 200;
    const tokens = [session.access_token, second.data.session!.access_token];

    await db.auth.signOut({ scope: "others" });
    assert.deepEqual([await alive(tokens[0]), await alive(tokens[1])], [true, false]);

    const third = await other.auth.signInWithPassword({ email, password: PASSWORD });
    await other.auth.signOut({ scope: "local" });
    assert.equal(await alive(tokens[0]), true);
    assert.equal(await alive(third.data.session!.access_token), false);

    await db.auth.signOut();
    const gone = await http("/auth/v1/user", { token: tokens[0] });
    assert.deepEqual([gone.status, gone.body.error_code], [403, "session_not_found"]);
    assert.equal((await refresh(session.refresh_token)).status, 400);
  });
});

describe("administration", () => {
  test("needs a secret key", async () => {
    const { session } = await newUser();
    for (const token of [undefined, session.access_token]) {
      for (const [method, path] of [
        ["GET", "/auth/v1/admin/users"],
        ["POST", "/auth/v1/admin/users"],
        ["POST", "/auth/v1/admin/generate_link"],
        ["DELETE", `/auth/v1/admin/users/${randomUUID()}`],
      ]) {
        const answer = await http(path, {
          method,
          token,
          body: method === "POST" ? "{}" : undefined,
        });
        assert.deepEqual([answer.status, answer.body.error_code], [403, "not_admin"], path);
      }
    }
  });

  test("shows a trigger on new users what they came with", async () => {
    const made = await admin.auth.admin.createUser({
      email: anyEmail(),
      user_metadata: { name: "Ada" },
      app_metadata: { plan: "pro" },
    });
    const seen = await admin.from("arrivals").select().eq("id", made.data.user!.id).single();
    assert.deepEqual(seen.data.user_metadata, { name: "Ada" });
    // These come after the row, on Supabase too.
    assert.deepEqual(seen.data.app_metadata, { provider: "email", providers: ["email"] });
  });

  test("creates, reads, changes and deletes users", async () => {
    const email = anyEmail();
    const made = await admin.auth.admin.createUser({
      email,
      password: PASSWORD,
      email_confirm: true,
      user_metadata: { name: "Ada" },
      app_metadata: { plan: "free" },
    });
    const { id } = made.data.user!;
    assert.equal(made.data.user?.user_metadata.name, "Ada");
    assert.ok(made.data.user?.email_confirmed_at);

    const changed = await admin.auth.admin.updateUserById(id, {
      app_metadata: { plan: "paid" },
      password: "set by an admin",
    });
    assert.deepEqual(changed.data.user?.app_metadata, {
      plan: "paid",
      provider: "email",
      providers: ["email"],
    });
    const signedIn = await client().auth.signInWithPassword({ email, password: "set by an admin" });
    assert.equal(claims(signedIn.data.session!.access_token).app_metadata.plan, "paid");

    const renamed = anyEmail();
    const moved = await admin.auth.admin.updateUserById(id, {
      email: renamed,
      email_confirm: true,
    });
    assert.equal(moved.data.user?.email, renamed);

    assert.equal((await admin.auth.admin.getUserById(id)).data.user?.email, renamed);
    assert.equal((await admin.auth.admin.deleteUser(id)).error, null);
    const gone = await admin.auth.admin.getUserById(id);
    assert.deepEqual([gone.error?.status, gone.error?.code], [404, "user_not_found"]);
    const token = signedIn.data.session!.access_token;
    assert.equal((await http("/auth/v1/user", { token })).status, 403);
  });

  test("refuses a taken address, a weak password and no address at all", async () => {
    const { email } = await newUser();
    const create = async (attributes: object) => {
      const { error } = await admin.auth.admin.createUser(attributes);
      return [error?.status, error?.code];
    };
    assert.deepEqual(await create({ email, password: PASSWORD }), [422, "email_exists"]);
    assert.deepEqual(await create({ email: email.toUpperCase() }), [422, "email_exists"]);
    assert.deepEqual(await create({ email: anyEmail(), password: "short" }), [
      422,
      "weak_password",
    ]);
    assert.deepEqual(await create({}), [400, "validation_failed"]);
    assert.deepEqual(await create({ email: "not an address" }), [400, "validation_failed"]);
    const long = { email: anyEmail(), password: "a".repeat(73) };
    assert.deepEqual(await create(long), [400, "validation_failed"]);
  });

  test("keeps out users who are banned or have not confirmed their address", async () => {
    const [banned, unconfirmed] = [anyEmail(), anyEmail()];
    const made = await admin.auth.admin.createUser({
      email: banned,
      password: PASSWORD,
      email_confirm: true,
      ban_duration: "1h",
    });
    await admin.auth.admin.createUser({ email: unconfirmed, password: PASSWORD });
    const signIn = async (email: string) =>
      (await client().auth.signInWithPassword({ email, password: PASSWORD })).error?.code;
    assert.equal(await signIn(banned), "user_banned");
    assert.equal(await signIn(unconfirmed), "email_not_confirmed");
    await admin.auth.admin.updateUserById(made.data.user!.id, { ban_duration: "none" });
    assert.equal(await signIn(banned), undefined);
  });

  test("takes password hashes from elsewhere", async () => {
    const email = anyEmail();
    // bcrypt of "password123", cost 10.
    const password_hash = "$2a$10$ofh6nGFKLyL.nutmZZu3xep.ZRiV8eFZOovGzgtQamKT2qharvPxu";
    const made = await admin.auth.admin.createUser({ email, password_hash, email_confirm: true });
    assert.equal(made.error, null);
    const signedIn = await client().auth.signInWithPassword({ email, password: "password123" });
    assert.equal(signedIn.error, null);
  });

  test("merges metadata, and drops what is set to null", async () => {
    const { id } = await newUser();
    const update = async (user_metadata: object) => {
      const { data } = await admin.auth.admin.updateUserById(id, { user_metadata });
      return data.user?.user_metadata;
    };
    await update({ email_verified: null, a: { b: 1 }, c: 1 });
    assert.deepEqual(await update({ a: null, d: 2 }), { c: 1, d: 2 });
  });

  test("pages through users", async () => {
    await Promise.all([newUser(), newUser(), newUser()]);
    const first = await admin.auth.admin.listUsers({ page: 1, perPage: 2 });
    assert.equal(first.data.users.length, 2);
    const { total, nextPage } = first.data as unknown as { total: number; nextPage: number };
    assert.ok(total >= 3);
    assert.equal(nextPage, 2);
    const everyone = await http("/auth/v1/admin/users?per_page=1000", { key: SECRET_KEY });
    assert.equal(everyone.headers.get("x-total-count"), String(everyone.body.users.length));
  });
});

describe("one-time links", () => {
  test("mint a session without mail, once", async () => {
    const { id, email } = await newUser();
    const { hashed_token } = await magicLink(email);
    const verify = () => client().auth.verifyOtp({ type: "magiclink", token_hash: hashed_token });
    const verified = await verify();
    assert.equal(verified.data.user?.id, id);
    assert.equal(claims(verified.data.session!.access_token).amr[0].method, "otp");
    const again = await verify();
    assert.deepEqual([again.error?.status, again.error?.code], [403, "otp_expired"]);
  });

  test("work as a code typed in", async () => {
    const { id, email } = await newUser();
    const { email_otp } = await magicLink(email);
    const verify = (token: string) => client().auth.verifyOtp({ type: "email", email, token });
    const wrong = email_otp === "000000" ? "111111" : "000000";
    assert.equal((await verify(wrong)).error?.code, "otp_expired");
    assert.equal((await verify(email_otp)).data.user?.id, id);
  });

  test("replace the one before", async () => {
    const { email } = await newUser();
    const old = await magicLink(email);
    await magicLink(email);
    const { error } = await client().auth.verifyOtp({
      type: "magiclink",
      token_hash: old.hashed_token,
    });
    assert.equal(error?.code, "otp_expired");
  });

  test("open in a browser and return to an allowed address with a session", async () => {
    const { email } = await newUser();
    const open = async (redirectTo?: string) => {
      const link = await magicLink(email, redirectTo ? { redirectTo } : undefined);
      const answer = await http(link.action_link, { key: null });
      assert.equal(answer.status, 303);
      return new URL(answer.headers.get("location")!);
    };
    const allowed = await open("http://localhost:4000/welcome");
    assert.equal(allowed.origin + allowed.pathname, "http://localhost:4000/welcome");
    const session = new URLSearchParams(allowed.hash.slice(1));
    const token = session.get("access_token")!;
    assert.equal((await http("/auth/v1/user", { token })).body.email, email);
    assert.ok(session.get("refresh_token"));
    assert.equal((await open("https://evil.example/")).origin, "http://localhost:3000");
    const { action_link } = await magicLink(email);
    // A scanner that looks at a link before its reader does leaves it to be used.
    assert.equal((await fetch(action_link, { method: "HEAD", redirect: "manual" })).ok, false);
    const first = await http(action_link, { key: null });
    assert.match(first.headers.get("location") ?? "", /access_token=/);
    const used = await http(action_link, { key: null });
    assert.match(used.headers.get("location") ?? "", /error_code=otp_expired/);
  });

  test("sign up a new address, and recover only a known one", async () => {
    const email = anyEmail();
    const invited = await admin.auth.admin.generateLink({ type: "magiclink", email });
    assert.equal(invited.data.properties?.verification_type, "signup");
    const { data } = await client().auth.verifyOtp({
      type: "signup",
      token_hash: invited.data.properties!.hashed_token,
    });
    assert.ok(data.user?.email_confirmed_at);
    const recovery = await admin.auth.admin.generateLink({ type: "recovery", email });
    const recovered = await client().auth.verifyOtp({
      type: "recovery",
      token_hash: recovery.data.properties!.hashed_token,
    });
    assert.ok(recovered.data.session);
    const nobody = await admin.auth.admin.generateLink({ type: "recovery", email: anyEmail() });
    assert.deepEqual([nobody.error?.status, nobody.error?.code], [404, "user_not_found"]);
  });
});
