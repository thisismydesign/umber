// People of another audience than the usual one, whom Auth keeps apart from everybody else.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createClient } from "@supabase/supabase-js";
import { onBoth, refusal } from "../lib/auth.ts";

const password = "a long password";

onBoth(
  "audiences",
  {
    signup: true,
    anonymous: true,
    linking: true,
    mail: { frequency: 0 },
    sms: { by: "twilio", frequency: 0 },
  },
  (bench) => {
    const asking = (key: string) =>
      createClient(bench.stack.url, key, {
        auth: { persistSession: false, autoRefreshToken: false },
        global: { headers: { "X-JWT-AUD": "apps" } },
      }).auth;
    const theirs = () => asking(bench.stack.publishableKey);
    const theirAdmin = () => asking(bench.stack.secretKey).admin;

    async function member(more: object = {}) {
      const email = bench.anyEmail();
      const attributes = { email, password, email_confirm: true, aud: "apps", ...more };
      const { data } = await bench.admin.createUser(attributes);
      assert.equal(data.user!.aud, "apps");
      return { email, id: data.user!.id };
    }

    test("sign in where they belong", async () => {
      const { email } = await member();
      const usual = await bench.client().auth.signInWithPassword({ email, password });
      assert.deepEqual(refusal(usual.error), [400, "invalid_credentials"]);
      const auth = theirs();
      const { data, error } = await auth.signInWithPassword({ email, password });
      assert.equal(error, null);
      assert.equal((await auth.getClaims()).data!.claims.aud, "apps");
      // The token says whose it is, wherever it is used.
      const { access_token: token, refresh_token } = data.session!;
      const again = await bench.client().auth.refreshSession({ refresh_token });
      assert.equal(again.data.user!.aud, "apps");
      assert.equal((await bench.client().auth.getUser(token)).data.user!.email, email);
      const elsewhere = async (path: string, method: string) => {
        const answer = await fetch(`${bench.stack.url}/auth/v1${path}`, {
          method,
          headers: {
            ...{ apikey: bench.stack.publishableKey, authorization: `Bearer ${token}` },
            "x-jwt-aud": "authenticated",
          },
        });
        return [answer.status, ((await answer.json()) as any).error_code];
      };
      assert.deepEqual(await elsewhere("/user", "GET"), [400, "validation_failed"]);
      const identity = data.user!.identities![0].identity_id;
      const unlinked = await elsewhere(`/user/identities/${identity}`, "DELETE");
      assert.deepEqual(unlinked, [403, "unexpected_audience"]);
    });

    test("are made and listed as asked", async () => {
      const { email } = await member();
      const guest = await theirs().signInAnonymously();
      assert.equal(guest.data.user!.aud, "apps");
      const signedUp = await theirs().signUp({ email: bench.anyEmail(), password });
      assert.equal(signedUp.data.user!.aud, "apps");
      const [repeated, usual] = [await theirs().signUp({ email, password }), bench.anyEmail()];
      assert.deepEqual([repeated.data.user!.aud, repeated.data.user!.identities], ["apps", []]);
      await bench.admin.createUser({ email: usual, password });
      const list = async (admin: typeof bench.admin) => {
        const { data } = await admin.listUsers();
        const all = data.users.map((user) => user.aud);
        return [(data as any).aud, [...new Set(all)], all.length === (data as any).total];
      };
      assert.deepEqual(await list(theirAdmin()), ["apps", ["apps"], true]);
      assert.deepEqual(await list(bench.admin), ["authenticated", ["authenticated"], true]);
    });

    test("have their mail where they belong", async () => {
      const { email } = await member();
      const { auth } = bench.client();
      assert.equal((await auth.resetPasswordForEmail(email)).error, null);
      const otp = await auth.signInWithOtp({ email, options: { shouldCreateUser: false } });
      assert.deepEqual(refusal(otp.error), [422, "otp_disabled"]);
      const lost = await bench.admin.generateLink({ type: "recovery", email });
      assert.deepEqual(refusal(lost.error), [404, "user_not_found"]);
      const link = async () => (await theirAdmin().generateLink({ type: "magiclink", email })).data;
      const { email_otp: token } = (await link()).properties!;
      const code = { email, token, type: "email" } as const;
      assert.deepEqual(refusal((await auth.verifyOtp(code)).error), [403, "otp_expired"]);
      assert.equal((await theirs().verifyOtp(code)).data.user!.aud, "apps");
      // A link says enough by itself.
      const { hashed_token: token_hash } = (await link()).properties!;
      const opened = await auth.verifyOtp({ token_hash, type: "email" });
      assert.equal(opened.data.user!.aud, "apps");
      const invited = await theirAdmin().inviteUserByEmail(bench.anyEmail());
      assert.equal(invited.data.user!.aud, "apps");
    });

    test("have their texts where they belong", async () => {
      const phone = bench.anyPhone();
      await member({ phone, phone_confirm: true });
      const { auth } = bench.client();
      const usual = await auth.signInWithPassword({ phone, password });
      assert.deepEqual(refusal(usual.error), [400, "invalid_credentials"]);
      assert.equal((await theirs().signInWithOtp({ phone })).error, null);
      const { code: token } = await bench.sms.next(phone);
      const refused = await auth.verifyOtp({ phone, token, type: "sms" });
      assert.deepEqual(refusal(refused.error), [403, "otp_expired"]);
      const opened = await theirs().verifyOtp({ phone, token, type: "sms" });
      assert.equal(opened.data.user!.aud, "apps");
    });

    test("share no address with others", async () => {
      const { email } = await member();
      for (const { error } of [
        await bench.admin.createUser({ email, password }),
        await bench.client().auth.signUp({ email, password }),
        await bench.client().auth.signInWithOtp({ email }),
      ]) {
        assert.ok(error!.status! >= 400);
        if (!bench.onGotrue) assert.deepEqual(refusal(error), [422, "email_exists"]);
      }
    });
  },
);
