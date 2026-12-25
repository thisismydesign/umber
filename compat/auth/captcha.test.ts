// What a captcha keeps programs from.

import assert from "node:assert/strict";
import { after, test } from "node:test";
import { onBoth, refusal } from "../lib/auth.ts";
import { CAPTCHA_SECRET, SITES, startCaptcha } from "../lib/captcha.ts";

const password = "a long password";
const captcha = await startCaptcha();
after(() => captcha.stop());
let count = 0;
const good = () => `good ${++count}`;

for (const [provider, site] of Object.entries(SITES))
  onBoth(
    provider,
    {
      signup: true,
      anonymous: true,
      mail: { autoconfirm: true, frequency: 0 },
      gotrue: {
        GOTRUE_SECURITY_CAPTCHA_ENABLED: "true",
        GOTRUE_SECURITY_CAPTCHA_PROVIDER: provider,
        GOTRUE_SECURITY_CAPTCHA_SECRET: CAPTCHA_SECRET,
        GOTRUE_PASSKEY_ENABLED: "true",
        GOTRUE_WEBAUTHN_RP_ID: "localhost",
        GOTRUE_WEBAUTHN_RP_DISPLAY_NAME: "Compat",
        GOTRUE_WEBAUTHN_RP_ORIGINS: "http://localhost:3000",
        GOTRUE_EXTERNAL_WEB3_ETHEREUM_ENABLED: "true",
        ...captcha.gotrue,
      },
      ferrumbase: {
        FERRUMBASE_CAPTCHA_PROVIDER: provider,
        FERRUMBASE_CAPTCHA_SECRET: CAPTCHA_SECRET,
        FERRUMBASE_CAPTCHA_URL: captcha.url,
        FERRUMBASE_ENABLE_PASSKEYS: "true",
        FERRUMBASE_WALLETS: "ethereum",
      },
    },
    (bench) => {
      const FAILED = [400, "captcha_failed"];

      test("is asked for wherever programs would try", async () => {
        const { auth } = bench.client();
        const email = bench.anyEmail();
        assert.equal(
          (await bench.admin.createUser({ email, password, email_confirm: true })).error,
          null,
        );
        type Options = { captchaToken?: string };
        const ways: Record<string, (options: Options) => Promise<{ error: any }>> = {
          signUp: (options) => auth.signUp({ email: bench.anyEmail(), password, options }),
          password: (options) => auth.signInWithPassword({ email, password, options }),
          guest: (options) => auth.signInAnonymously({ options }),
          mail: (options) => auth.signInWithOtp({ email, options }),
          recover: (options) => auth.resetPasswordForEmail(email, options),
          resend: (options) => auth.resend({ type: "signup", email, options }),
          passkey: (options) => auth.passkey.startAuthentication({ options }),
        };
        for (const [name, way] of Object.entries(ways)) {
          const before = captcha.asked.length;
          const none = (await way({})).error;
          assert.deepEqual(refusal(none), FAILED, name);
          assert.match(none.message, /request disallowed \(no captcha_token found\)$/);
          assert.equal(captcha.asked.length, before);
          const bad = (await way({ captchaToken: "bad" })).error;
          assert.deepEqual(refusal(bad), FAILED, name);
          assert.match(bad.message, /request disallowed \(bad, worse\)$/);
          const captchaToken = good();
          assert.equal((await way({ captchaToken })).error, null, name);
          assert.deepEqual(refusal((await way({ captchaToken })).error), FAILED, name);
        }
        const { url, form } = captcha.asked.at(-1)!;
        if (bench.onGotrue) assert.equal(url, site);
        const { remoteip, ...rest } = form;
        assert.deepEqual(rest, { secret: CAPTCHA_SECRET, response: `good ${count}` });
        assert.match(remoteip, /^127\.0\.0\.1$/);
        const wallet = await bench.post("/token?grant_type=web3", { chain: "ethereum" });
        assert.deepEqual([wallet.status, wallet.body.error_code], FAILED);
        // Only a token's own grants go without.
        const around = await bench.post("/signup?grant_type=pkce", { email, password });
        assert.deepEqual([around.status, around.body.error_code], FAILED);
      });

      test("is not asked of who has shown more already", async () => {
        const db = bench.client();
        const options = { captchaToken: good() };
        assert.equal((await db.auth.signInAnonymously({ options })).error, null);
        const before = captcha.asked.length;
        assert.equal((await db.auth.refreshSession()).error, null);
        const { error } = await bench.admin.inviteUserByEmail(bench.anyEmail());
        assert.equal(error, null);
        const recover = { email: bench.anyEmail() };
        const { secretKey } = bench.stack;
        const asked = await bench.post("/recover", recover, { apikey: secretKey });
        assert.equal(asked.status, 200);
        const code = { auth_code: crypto.randomUUID(), code_verifier: "x".repeat(43) };
        const pkce = await bench.post("/token?grant_type=pkce", code);
        assert.notEqual(pkce.body.error_code, "captcha_failed");
        assert.equal(captcha.asked.length, before);
      });

      test("lets nobody by while its service is down", async () => {
        captcha.broken = true;
        const options = { captchaToken: good() };
        const { error } = await bench.client().auth.signInAnonymously({ options });
        captcha.broken = false;
        // The client library keeps no code of these.
        assert.equal(error!.status, 500);
      });
    },
  );
