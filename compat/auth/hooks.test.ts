// What a deployment decides itself: by a function in the database, or over HTTP.

import assert from "node:assert/strict";
import { test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { Authenticator } from "../lib/authenticator.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";

const signIn = (bench: Bench, email: string) =>
  bench.post("/token?grant_type=password", { email, password });

async function member(bench: Bench) {
  const email = bench.anyEmail();
  const { data } = await bench.admin.createUser({ email, password, email_confirm: true });
  return { email, id: data.user!.id };
}

/** A hook's function, whose body has `event`. */
const say = (bench: Bench, name: string, body: string, kind = "jsonb") =>
  bench.sql(`
    drop function if exists public.${name};
    create function public.${name}(event ${kind}) returns ${kind} language plpgsql as $$ begin ${body} end $$;
    grant usage on schema public to supabase_auth_admin;
  `);

onBoth(
  "hooks over HTTP",
  {
    ...{ signup: true, anonymous: true, mail: { frequency: 0 } },
    hooks: {
      ...{ custom_access_token: "http", send_email: "http", before_user_created: "http" },
      ...{ mfa_verification_attempt: "http", password_verification_attempt: "http" },
    },
  },
  (bench) => {
    const tokens = (change: (claims: any) => object = () => ({})) =>
      bench.hooks.say("custom_access_token", ({ claims }) => ({
        body: { claims: { ...claims, ...change(claims) } },
      }));

    test("hear who signs up, send the mail, and decide on the token", async () => {
      tokens(() => ({ plan: "gold" }));
      const email = bench.anyEmail();
      const db = bench.client();
      const { data, error } = await db.auth.signUp({
        email,
        password,
        options: { data: { n: 1 } },
      });
      assert.equal(error, null);
      const [before] = bench.hooks.take("before_user_created");
      assert.ok(before.signed);
      assert.equal(before.headers["content-type"], "application/json");
      assert.ok(Math.abs(Number(before.headers["webhook-timestamp"]) - Date.now() / 1000) < 5);
      const { metadata, user } = before.body;
      assert.match(metadata.uuid, /^[0-9a-f-]{36}$/);
      assert.ok(Math.abs(Date.parse(metadata.time) - Date.now()) < 5000);
      assert.deepEqual([metadata.name, metadata.ip_address], ["before-user-created", "127.0.0.1"]);
      assert.deepEqual([user.id, user.email, user.user_metadata.n], [data.user!.id, email, 1]);
      assert.equal(user.is_anonymous, false);

      const [mail] = bench.hooks.take("send_email");
      assert.ok(mail.signed);
      assert.equal(mail.body.metadata.name, "send-email");
      assert.equal(mail.body.user.id, user.id);
      const { token, token_hash, ...rest } = mail.body.email_data;
      assert.deepEqual(rest, {
        ...{ email_action_type: "signup", redirect_to: "http://localhost:3000" },
        ...{ site_url: `${bench.stack.url}/auth/v1`, token_new: "", token_hash_new: "" },
        ...{ old_email: "", old_phone: "", provider: "", factor_type: "" },
      });
      assert.match(token_hash, /^[0-9a-f]{56}$/);

      const verified = await db.auth.verifyOtp({ type: "signup", email, token });
      assert.equal(verified.error, null);
      const session = claims(verified.data.session!.access_token);
      assert.deepEqual([session.plan, session.sub], ["gold", user.id]);
      const [asked] = bench.hooks.take("custom_access_token");
      assert.ok(asked.signed);
      assert.equal(asked.body.metadata.name, "customize-access-token");
      assert.deepEqual([asked.body.user_id, asked.body.authentication_method], [user.id, "otp"]);
      const { plan, aud, ...same } = session;
      const { aud: _, ...given } = asked.body.claims;
      assert.deepEqual(given, same);

      assert.equal((await db.auth.refreshSession()).error, null);
      const [again] = bench.hooks.take("custom_access_token");
      assert.equal(again.body.authentication_method, "token_refresh");
      assert.equal(again.body.claims.session_id, session.session_id);
    });

    test("send a change of address with both codes", async () => {
      tokens();
      const { email } = await member(bench);
      const db = bench.client();
      await db.auth.signInWithPassword({ email, password });
      const wanted = bench.anyEmail("bo");
      assert.equal((await db.auth.updateUser({ email: wanted })).error, null);
      const { user, email_data } = bench.hooks.take("send_email").at(-1)!.body;
      assert.deepEqual([user.email, user.new_email], [email, wanted]);
      assert.equal(email_data.email_action_type, "email_change");
      // Either code goes with the other's hash.
      const verify = (token_hash: string) =>
        db.auth.verifyOtp({ type: "email_change", token_hash });
      assert.equal((await verify(email_data.token_hash)).error, null);
      const code = { type: "email_change" as const, email, token: email_data.token };
      assert.equal((await db.auth.verifyOtp(code)).error, null);
      assert.equal((await db.auth.getUser()).data.user!.email, wanted);
      assert.notEqual(email_data.token_new, email_data.token);
      assert.match(email_data.token_hash_new, /^[0-9a-f]{56}$/);
    });

    test("keep people out", async () => {
      const no = { body: { error: { http_code: 400, message: "Not you" } } };
      bench.hooks.say("before_user_created", no);
      const email = bench.anyEmail();
      const { auth } = bench.client();
      for (const { error } of [
        await auth.signUp({ email, password }),
        await auth.signInWithOtp({ email }),
        await auth.signInAnonymously(),
        await bench.admin.inviteUserByEmail(email),
        await bench.admin.generateLink({ type: "magiclink", email }),
      ])
        assert.deepEqual([error?.status, error?.message], [400, "Not you"]);
      const { rows } = await bench.sql("select 1 from auth.users where email = $1", email);
      assert.deepEqual(rows, []);
      // An administrator may still make them.
      bench.hooks.take("before_user_created");
      assert.equal((await bench.admin.createUser({ email })).error, null);
      assert.deepEqual(bench.hooks.take("before_user_created"), []);
      bench.hooks.say("before_user_created", {});
    });

    test("say when a mail did not go", async () => {
      bench.hooks.say("send_email", { status: 500 });
      const email = bench.anyEmail();
      const { error } = await bench.client().auth.signInWithOtp({ email });
      assert.deepEqual(error?.status, 500);
      const { rows } = await bench.sql("select 1 from auth.users where email = $1", email);
      assert.deepEqual(rows, []);
      bench.hooks.say("send_email", {});
    });

    test("hear of every password", async () => {
      tokens();
      const { email, id } = await member(bench);
      const db = bench.client();
      bench.hooks.take("password_verification_attempt");
      const wrong = await db.auth.signInWithPassword({ email, password: "wrong" });
      assert.deepEqual(refusal(wrong.error), [400, "invalid_credentials"]);
      assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
      await db.auth.signInWithPassword({ email: bench.anyEmail(), password });
      const heard = bench.hooks.take("password_verification_attempt");
      assert.deepEqual(
        heard.map(({ body: { metadata, ...rest } }) => [metadata.name, rest]),
        [false, true].map((valid) => ["password-verification", { user_id: id, valid }]),
      );
      const again = async (answer: object) => {
        bench.hooks.say("password_verification_attempt", { body: answer });
        const { status, body } = await signIn(bench, email);
        return [status, body.msg];
      };
      assert.deepEqual((await again({ decision: "continue" }))[0], 200);
      const standard = "Further password verification attempts will be rejected.";
      assert.deepEqual(await again({ decision: "reject" }), [400, standard]);
      assert.equal((await db.auth.getUser()).error, null);
      const all = { decision: "reject", message: "Too many", should_logout_user: true };
      assert.deepEqual(await again(all), [400, "Too many"]);
      assert.equal((await db.auth.getUser()).error?.name, "AuthSessionMissingError");
      bench.hooks.say("password_verification_attempt", {});
    });

    test("hear of every code", async () => {
      tokens();
      const { email, id: user_id } = await member(bench);
      const { auth } = bench.client();
      await auth.signInWithPassword({ email, password });
      const { id: factorId, totp } = (await auth.mfa.enroll({ factorType: "totp" })).data!;
      const app = new Authenticator(totp.secret);
      const verify = async (code: string) =>
        (await auth.mfa.challengeAndVerify({ factorId, code })).error;
      bench.hooks.take("mfa_verification_attempt");
      assert.equal((await verify(app.wrong()))?.code, "mfa_verification_failed");
      bench.hooks.take("custom_access_token");
      assert.equal(await verify(await app.code()), null);
      assert.equal(bench.hooks.take("custom_access_token").at(-1)!.body.authentication_method, "totp"); // prettier-ignore
      assert.deepEqual(
        bench.hooks.take("mfa_verification_attempt").map(({ body: { metadata, ...rest } }) => rest),
        [false, true].map((valid) => ({
          ...{ user_id, factor_id: factorId, factor_type: "totp", valid },
        })),
      );
      bench.hooks.say("mfa_verification_attempt", { body: { decision: "reject" } });
      const rejected = await verify(app.wrong());
      assert.deepEqual(refusal(rejected), [403, "mfa_verification_rejected"]);
      assert.equal(rejected!.message, "Further MFA verification attempts will be rejected.");
      const { rows } = await bench.sql("select 1 from auth.sessions where user_id = $1", user_id);
      assert.deepEqual(rows, []);
      bench.hooks.say("mfa_verification_attempt", {});
    });

    test("say no with an answer that is none", async () => {
      tokens();
      const { email } = await member(bench);
      const attempt = "password_verification_attempt";
      const unread = [500, "Error unmarshaling JSON output."];
      for (const [name, body, expected] of [
        ...["false", '"no"', "[]", "0"].map((body) => ["before_user_created", body, unread]),
        ...["false", '"reject"', "[]"].map((body) => [attempt, body, unread]),
        [attempt, { decision: false }, unread],
        [attempt, { decision: ["reject"] }, unread],
        [attempt, { decision: "reject", message: 1 }, unread],
        [attempt, { Decision: "reject", Message: "Out" }, [400, "Out"]],
      ] as [string, unknown, unknown[]][]) {
        bench.hooks.say(name, { body });
        const { status, body: told } =
          name === attempt
            ? await signIn(bench, email)
            : await bench.post("/signup", { email: bench.anyEmail(), password });
        assert.deepEqual([status, told.msg], expected, `${name} ${JSON.stringify(body)}`);
        bench.hooks.say(name, {});
      }
    });

    test("refuse whatever they do not answer properly", async () => {
      const { email, id } = await member(bench);
      const without = ({ claims: { aud, role, ...rest } }: any) => ({ body: { claims: rest } });
      const failed = "output claims do not conform to the expected schema: \n";
      const json = "Error unmarshaling JSON output.";
      const kind = "hook_payload_invalid_content_type";
      const busy = "Service currently unavailable due to hook";
      const unexpected = "unexpected_failure";
      const cases: [Parameters<typeof bench.hooks.say>[1], number, string, string, number?][] = [
        [{ body: { error: { http_code: 403, message: "No" } } }, 403, "unknown", "No"],
        [{ body: { error: { message: "No" } } }, 500, unexpected, "No"],
        [{ body: {} }, 500, unexpected, "output claims field is missing"],
        [without, 500, unexpected, `${failed}- (root): aud is required\n- (root): role is required\n`], // prettier-ignore
        [{ body: { claims: null } }, 500, unexpected, `${failed}- (root): Invalid type. Expected: object, given: null\n`], // prettier-ignore
        [{ status: 204, type: "" }, 500, unexpected, `${failed}- (root): Invalid type. Expected: object, given: null\n`], // prettier-ignore
        [{ status: 400 }, 500, unexpected, "Invalid payload sent to hook"],
        [{ status: 401 }, 500, unexpected, "Hook requires authorization token"],
        [{ status: 500 }, 500, unexpected, "Unexpected status code returned from hook: 500"],
        [{ status: 503 }, 500, unexpected, busy],
        [{ status: 503, headers: { "retry-after": "1" } }, 500, unexpected, busy, 3],
        [{ type: "", body: "{}" }, 400, kind, "Invalid Content-Type: Missing Content-Type header"],
        [{ type: "text/plain", body: "{}" }, 400, kind, "Invalid JSON response. Received content-type: text/plain"], // prettier-ignore
        [{ body: "nope" }, 500, unexpected, json],
        [{ body: `"${"x".repeat(210 * 1024)}"` }, 422, "hook_payload_over_size_limit", "Payload size exceeded size limit of 204800 bytes"], // prettier-ignore
      ];
      for (const [answer, status, code, message, times = 1] of cases) {
        bench.hooks.say("custom_access_token", answer);
        const told = await signIn(bench, email);
        assert.deepEqual([told.status, told.body.error_code, told.body.msg], [status, code, message]); // prettier-ignore
        assert.equal(bench.hooks.take("custom_access_token").length, times);
      }
      const odd = { exp: "a", app_metadata: 1, email: null };
      tokens(() => odd);
      const { msg } = (await signIn(bench, email)).body;
      for (const line of [
        "- exp: Invalid type. Expected: integer, given: string",
        "- app_metadata: Invalid type. Expected: object, given: integer",
        "- email: Invalid type. Expected: string, given: null",
      ])
        assert.ok(msg.includes(line), msg);
      const { rows } = await bench.sql("select 1 from auth.sessions where user_id = $1", id);
      assert.deepEqual(rows, [], "nothing stays of what was refused");
      tokens();
    });

    test("and whoever does not answer at all", async () => {
      const { email } = await member(bench);
      bench.hooks.say("custom_access_token", "silence");
      const { status, body } = await signIn(bench, email);
      assert.deepEqual([status, body.error_code], [422, "hook_timeout"]);
      assert.equal(body.msg, "Failed to reach hook within maximum time of 5.000000 seconds");
      tokens();
    });
  },
);

onBoth(
  "hooks in the database",
  { signup: true, hooks: { custom_access_token: "postgres", before_user_created: "postgres" } },
  (bench) => {
    const signUp = () => bench.post("/signup", { email: bench.anyEmail(), password });
    const count = async () => (await bench.sql("select 1 from auth.sessions")).rows.length;

    test("decide on the token", async () => {
      await say(bench, "before_user_created", "return '{}';");
      await say(
        bench,
        "custom_access_token",
        "return jsonb_set(event, '{claims,plan}', '\"gold\"');",
      );
      assert.equal(claims((await signUp()).body.access_token).plan, "gold");
      const text = "return jsonb_set(event::jsonb, '{claims,plan}', '\"text\"')::json;";
      await say(bench, "custom_access_token", text, "json");
      assert.equal(claims((await signUp()).body.access_token).plan, "text");
    });

    test("keep people out", async () => {
      const no =
        "jsonb_build_object('error', jsonb_build_object('http_code', 403, 'message', event->'user'->>'email'))";
      await say(bench, "before_user_created", `return ${no};`);
      const email = bench.anyEmail();
      const { status, body } = await bench.post("/signup", { email, password });
      assert.deepEqual([status, body.msg], [403, email]);
      await say(bench, "before_user_created", "return '{}';");
    });

    test("keep what they note, also when they say no", async () => {
      await bench.sql(`create table public.told (email text);
        grant insert on public.told to supabase_auth_admin`);
      const no = `'{"error": {"http_code": 403, "message": "No"}}'`;
      const note = "insert into public.told values (event->'user'->>'email');";
      await say(bench, "before_user_created", `${note} return ${no};`);
      const email = bench.anyEmail();
      assert.equal((await bench.post("/signup", { email, password })).status, 403);
      const { rows } = await bench.sql("select * from public.told");
      assert.deepEqual(rows, [{ email }]);
      // Some return their JSON as text.
      await bench.sql(`drop function public.before_user_created;
        create function public.before_user_created(event jsonb) returns text language sql as $$ select ${no} $$`);
      assert.equal((await signUp()).status, 403);
      await say(bench, "before_user_created", "return '{}';");
    });

    test("may write whole numbers with decimals", async () => {
      const exp = "to_jsonb(extract(epoch from date_trunc('day', now()) + interval '2 days'))";
      await say(bench, "custom_access_token", `return jsonb_set(event, '{claims,exp}', ${exp});`);
      const { status, body } = await signUp();
      assert.equal(status, 200, body.msg);
      assert.ok(Number.isInteger(claims(body.access_token).exp));
      const { error } = await bench.client().auth.getUser(body.access_token);
      assert.equal(error, null);
    });

    test("refuse when they fail", async () => {
      const before = await count();
      const wrong = "Error running hook URI: pg-functions://postgres/public/custom_access_token";
      for (const [body, status, message] of [
        ["return jsonb_build_object('error', jsonb_build_object('http_code', 403, 'message', 'No'));", 403, "No"], // prettier-ignore
        ["return null;", 500, /^output claims do not conform/],
        ["raise exception 'boom';", 500, "boom"],
        ["return 1/0;", 500, undefined],
        ["perform pg_sleep(3); return event;", 500, wrong],
      ] as const) {
        await say(bench, "custom_access_token", body);
        const answer = await signUp();
        assert.equal(answer.status, status);
        const told = answer.body.msg ?? answer.body.message;
        if (typeof message === "string") assert.equal(told, message);
        else if (message) assert.match(told, message);
      }
      await bench.sql("drop function public.custom_access_token");
      assert.equal((await signUp()).body.msg, wrong);
      assert.equal(await count(), before);
    });
  },
);

onBoth(
  "a hook for those who are there",
  {
    ...{ signup: true, anonymous: true, mail: { frequency: 0 }, providers: ["github"] },
    hooks: { after_user_created: "http" },
  },
  (bench) => {
    const heard = () => bench.hooks.take("after_user_created");
    const enter = async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const options = { skipBrowserRedirect: true, queryParams: { login_hint: person.id } };
      const sent = await bench.client().auth.signInWithOAuth({ provider: "github", options });
      let at = sent.data.url!;
      for (const _ of ["the provider", "back", "the application"])
        at = (await fetch(at, { redirect: "manual" })).headers.get("location")!;
      const told = new URLSearchParams(new URL(at).hash.slice(1));
      return { email: person.email!, refused: told.get("error_description") };
    };

    test("hears of everybody once", async () => {
      const { auth } = bench.client();
      const by = async (ask: (email: string) => Promise<{ error: unknown }>) => {
        const email = bench.anyEmail();
        assert.equal((await ask(email)).error, null);
        return email;
      };
      const emails = [
        await by((email) => auth.signUp({ email, password })),
        await by((email) => auth.signInWithOtp({ email })),
        await by((email) => bench.admin.inviteUserByEmail(email)),
        await by((email) => bench.admin.generateLink({ type: "magiclink", email })),
        (await enter()).email,
        "",
      ];
      assert.equal((await auth.signInAnonymously()).error, null);
      const all = heard();
      for (const email of emails) {
        const [first, ...more] = all.filter((one) => one.body.user.email === email);
        assert.deepEqual([first.signed, more], [true, []]);
        const { metadata, user } = first.body;
        assert.deepEqual([metadata.name, metadata.ip_address], ["after-user-created", "127.0.0.1"]);
        const { rows } = await bench.sql("select email from auth.users where id = $1", user.id);
        assert.deepEqual(rows, [{ email: email || null }]);
        assert.equal(user.is_anonymous, !email);
      }
    });

    test("does not hear of others", async () => {
      heard();
      const { email } = await member(bench);
      assert.equal((await signIn(bench, email)).status, 200);
      assert.equal((await bench.client().auth.signInWithOtp({ email })).error, null);
      assert.deepEqual(heard(), []);
    });

    test("changes nothing by saying no", async () => {
      const no = { http_code: 403, message: "Too late" };
      bench.hooks.say("after_user_created", { body: { error: no } });
      const invited = bench.anyEmail();
      const { error } = await bench.admin.inviteUserByEmail(invited);
      assert.deepEqual([error?.status, error?.message], [403, "Too late"]);
      const entered = await enter();
      assert.equal(entered.refused, "Too late");
      const { rows } = await bench.sql(
        "select 1 from auth.users where email in ($1, $2)",
        invited,
        entered.email,
      );
      assert.equal(rows.length, 2);
      bench.hooks.say("after_user_created", {});
    });
  },
);
