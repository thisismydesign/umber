// Other applications that sign people in with this server: who they are, how somebody lets them in, and what they get.

import assert from "node:assert/strict";
import { createHash, createPublicKey, generateKeyPairSync, randomUUID, verify } from "node:crypto";
import { test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";

const password = "a long password";
const BACK = "https://app.example/back?from=here";
const SITE = "http://localhost:3000";

const signing = {
  ...generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" }),
  ...{ kid: randomUUID(), use: "sig", key_ops: ["sign", "verify"], alg: "ES256", ext: true },
};
const settings = (prefix: string) => ({
  [`${prefix}_OAUTH_SERVER_ENABLED`]: "true",
  [`${prefix}_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION`]: "true",
  [`${prefix}_OAUTH_SERVER_AUTHORIZATION_PATH`]: "/consent",
});

async function member(bench: Bench, more: object = {}) {
  const email = bench.anyEmail();
  const { data } = await bench.admin.createUser({ email, password, email_confirm: true, ...more });
  const db = bench.client();
  assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
  return { db, email, id: data.user!.id };
}
const verifier = "a verifier that is long enough for anybody";
const challenge = createHash("sha256").update(verifier).digest("base64url");

/** What a browser gets that an application sends here. */
async function authorize(bench: Bench, asked: Record<string, string>) {
  const query = new URLSearchParams({
    ...{ redirect_uri: BACK, state: "a state", scope: "openid email" },
    ...{ code_challenge: challenge, code_challenge_method: "S256", ...asked },
  });
  const url = `${bench.stack.url}/auth/v1/oauth/authorize?${query}`;
  const answer = await fetch(url, { redirect: "manual" });
  const to = answer.headers.get("location");
  return { status: answer.status, to: to ? new URL(to) : undefined, body: to ? {} : await answer.json() } as { status: number; to?: URL; body: any }; // prettier-ignore
}
const asking = async (bench: Bench, asked: Record<string, string>) => {
  const { to } = await authorize(bench, asked);
  assert.equal(`${to!.origin}${to!.pathname}`, `${SITE}/consent`);
  return to!.searchParams.get("authorization_id")!;
};

/** What an application's own server gets. */
async function trade(
  bench: Bench,
  form: Record<string, string>,
  app?: { id: string; secret: string },
) {
  // prettier-ignore
  const basic = app && `Basic ${Buffer.from(`${app.id}:${app.secret}`).toString("base64")}`;
  const answer = await fetch(`${bench.stack.url}/auth/v1/oauth/token`, {
    method: "POST",
    headers: basic ? { authorization: basic } : {},
    body: new URLSearchParams(form),
  });
  return { status: answer.status, body: (await answer.json()) as any };
}
const made = async (bench: Bench, more: object = {}) => {
  const { data, error } = await bench.admin.oauth.createClient({ client_name: "Postcard", redirect_uris: [BACK], ...more } as any); // prettier-ignore
  assert.equal(error, null);
  return { id: data!.client_id, secret: data!.client_secret!, data: data as any };
};

onBoth(
  "applications",
  { keys: [signing], ferrumbase: settings("FERRUMBASE"), gotrue: settings("GOTRUE") },
  (bench) => {
    test("are entered, changed and removed by an administrator", async () => {
      const { id, secret, data } = await made(bench, { client_uri: "https://app.example" });
      const { created_at, updated_at, client_secret, client_id, ...rest } = data;
      assert.match(secret, /^[\w-]{43}$/);
      assert.deepEqual(rest, {
        ...{ client_type: "confidential", redirect_uris: [BACK], client_name: "Postcard" },
        ...{ token_endpoint_auth_method: "client_secret_basic", response_types: ["code"] },
        ...{ grant_types: ["authorization_code", "refresh_token"], registration_type: "manual" },
        client_uri: "https://app.example",
      });
      const { oauth } = bench.admin;
      const seen = await oauth.getClient(id);
      assert.equal((seen.data as any).client_secret, undefined);
      assert.ok((await oauth.listClients()).data!.clients!.some((app) => app.client_id === id));
      const changed = await oauth.updateClient(id, { client_name: "Letter", redirect_uris: ["myapp://back"] }); // prettier-ignore
      assert.deepEqual([changed.data!.client_name, changed.data!.redirect_uris], ["Letter", ["myapp://back"]]); // prettier-ignore
      assert.equal(changed.data!.client_uri, "https://app.example");
      const renewed = await oauth.regenerateClientSecret(id);
      assert.ok(renewed.data!.client_secret && renewed.data!.client_secret !== secret);
      assert.equal((await oauth.deleteClient(id)).error, null);
      assert.deepEqual(refusal((await oauth.getClient(id)).error), [404, "oauth_client_not_found"]);
      assert.deepEqual(refusal((await oauth.updateClient(id, {})).error), [404, "oauth_client_not_found"]); // prettier-ignore
      assert.ok(Number(refusal((await bench.client().auth.admin.oauth.listClients()).error)[0]) >= 401); // prettier-ignore
    });

    test("say what is wrong with one", async () => {
      const { oauth } = bench.admin;
      const long = Array.from({ length: 11 }, (_, n) => `https://app.example/${n}`);
      for (const wrong of [
        {},
        { redirect_uris: [] },
        { redirect_uris: long },
        { redirect_uris: ["/back"] },
        { redirect_uris: ["http://app.example/back"] },
        { redirect_uris: ["https://app.example/#back"] },
        { redirect_uris: ["javascript://app.example/%0Aalert(1)"] },
        { redirect_uris: [BACK], grant_types: ["password"] },
        { redirect_uris: [BACK], client_name: "x".repeat(1025) },
        { redirect_uris: [BACK], client_uri: "nowhere" },
        { redirect_uris: [BACK], client_type: "odd" },
        { redirect_uris: [BACK], client_type: "public", token_endpoint_auth_method: "client_secret_basic" }, // prettier-ignore
        { redirect_uris: [BACK], token_endpoint_auth_method: "odd" },
      ]) {
        const { error } = await oauth.createClient(wrong as any);
        assert.deepEqual(refusal(error), [400, "validation_failed"], JSON.stringify(wrong));
      }
      const { id, data } = await made(bench, { client_type: "public" });
      assert.deepEqual([data.client_secret, data.token_endpoint_auth_method], [undefined, "none"]);
      for (const { error } of [
        await oauth.updateClient(id, {}),
        await oauth.updateClient(id, { token_endpoint_auth_method: "client_secret_post" } as any),
        await oauth.regenerateClientSecret(id),
      ])
        assert.deepEqual(refusal(error), [400, "validation_failed"]);
    });

    test("may enter themselves", async () => {
      const register = async (body: object) => {
        const url = `${bench.stack.url}/auth/v1/oauth/clients/register`;
        const answer = await fetch(url, { method: "POST", body: JSON.stringify(body) });
        return { status: answer.status, body: (await answer.json()) as any };
      };
      const { status, body } = await register({ redirect_uris: ["http://127.0.0.1:1234/back"], token_endpoint_auth_method: "none" }); // prettier-ignore
      assert.deepEqual([status, body.registration_type, body.client_type, body.client_secret], [201, "dynamic", "public", undefined]); // prettier-ignore
      assert.equal((await register({})).status, 400);
    });

    test("get in once somebody agrees", async () => {
      const app = await made(bench, { client_uri: "https://app.example", logo_uri: "https://app.example/logo.png" }); // prettier-ignore
      const user_metadata = { name: "Ada", avatar_url: "https://ada.example/me.png" };
      const { db, email, id } = await member(bench, { user_metadata });
      const asked = await asking(bench, { client_id: app.id, scope: "openid email profile", nonce: "a nonce" }); // prettier-ignore
      const { data: details } = await db.auth.oauth.getAuthorizationDetails(asked);
      assert.deepEqual(details, {
        ...{ authorization_id: asked, redirect_uri: BACK, scope: "openid email profile" },
        client: { id: app.id, name: "Postcard", uri: "https://app.example", logo_uri: "https://app.example/logo.png" }, // prettier-ignore
        user: { id, email },
      });
      const skip = { skipBrowserRedirect: true };
      const { data: agreed } = await db.auth.oauth.approveAuthorization(asked, skip);
      const back = new URL(agreed!.redirect_url);
      const code = back.searchParams.get("code")!;
      back.searchParams.delete("code");
      assert.equal(back.href, "https://app.example/back?from=here&state=a+state");
      const twice = await db.auth.oauth.approveAuthorization(asked, skip);
      assert.deepEqual(refusal(twice.error), [400, "validation_failed"]);

      const form = { grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: BACK }; // prettier-ignore
      const { status, body } = await trade(bench, form, app);
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual(Object.keys(body).toSorted(), ["access_token", "expires_in", "id_token", "refresh_token", "token_type"]); // prettier-ignore
      assert.deepEqual([body.token_type, body.expires_in], ["bearer", 3600]);
      const access = claims(body.access_token);
      assert.deepEqual([access.sub, access.client_id, access.scope, access.role, access.aal], [id, app.id, "openid email profile", "authenticated", "aal1"]); // prettier-ignore
      assert.deepEqual(access.amr.map(({ method }: any) => method), ["oauth_provider/authorization_code"]); // prettier-ignore

      const { keys }: any = await (await fetch(`${bench.stack.url}/auth/v1/.well-known/jwks.json`)).json(); // prettier-ignore
      const [head, payload, signature] = body.id_token.split(".");
      const key = createPublicKey({ key: keys[0], format: "jwk" });
      const signed = Buffer.from(`${head}.${payload}`);
      assert.ok(verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"))); // prettier-ignore
      const { iat, exp, auth_time, updated_at, iss, ...about } = claims(body.id_token);
      assert.ok(exp - iat === 3600 && Math.abs(auth_time - iat) < 5 && updated_at <= iat);
      assert.equal(iss, `${bench.stack.url}/auth/v1`);
      assert.deepEqual([about.aud].flat(), [app.id]);
      delete about.aud;
      assert.deepEqual(about, {
        ...{ sub: id, client_id: app.id, nonce: "a nonce", email, email_verified: true },
        ...{ name: "Ada", picture: "https://ada.example/me.png", phone_number_verified: false },
      });

      const userinfo = async (token: string) => {
        const headers = { authorization: `Bearer ${token}` };
        const answer = await fetch(`${bench.stack.url}/auth/v1/oauth/userinfo`, { headers });
        return { status: answer.status, body: (await answer.json()) as any };
      };
      const { updated_at: at, user_metadata: data, ...known } = (await userinfo(body.access_token)).body; // prettier-ignore
      assert.deepEqual(known, { sub: id, email, email_verified: true, name: "Ada", picture: "https://ada.example/me.png" }); // prettier-ignore
      assert.ok(at > 0 && data.name === "Ada");
      const own = (await db.auth.getSession()).data.session!.access_token;
      assert.deepEqual((await userinfo(own)).body, { sub: id });

      // A code is good for one session, and the tokens of that for this application alone.
      const again = await trade(bench, form, app);
      assert.deepEqual([again.status, again.body.error], [400, "invalid_grant"]);
      const refresh = { grant_type: "refresh_token", refresh_token: body.refresh_token };
      const alone = await bench.post("/token?grant_type=refresh_token", refresh);
      assert.deepEqual([alone.status, alone.body.error], [400, "invalid_client"]);
      const other = await made(bench);
      const theirs = await trade(bench, refresh, other);
      assert.deepEqual([theirs.status, theirs.body.error], [400, "invalid_client"]);
      const next = await trade(bench, refresh, app);
      assert.equal(next.status, 200);
      assert.deepEqual([claims(next.body.access_token).client_id, next.body.id_token], [app.id, undefined]); // prettier-ignore

      // Who has agreed is not asked again, for no more than that.
      const second = await asking(bench, { client_id: app.id, scope: "email" });
      const { data: passed } = await db.auth.oauth.getAuthorizationDetails(second);
      assert.ok(new URL((passed as any).redirect_url).searchParams.get("code"));
      const more = await asking(bench, { client_id: app.id, scope: "email phone" });
      const { data: anew } = await db.auth.oauth.getAuthorizationDetails(more);
      assert.equal((anew as any).scope, "email phone");

      const { data: grants } = await db.auth.oauth.listGrants();
      assert.deepEqual(grants!.map(({ granted_at, ...grant }) => grant), [
        { client: (details as any).client, scopes: ["openid", "email", "profile"] },
      ]); // prettier-ignore
      assert.equal((await db.auth.oauth.revokeGrant({ clientId: app.id })).error, null);
      assert.deepEqual((await db.auth.oauth.listGrants()).data, []);
      const revoked = await db.auth.oauth.revokeGrant({ clientId: app.id });
      assert.deepEqual(refusal(revoked.error), [404, "oauth_consent_not_found"]);
      const shut = await trade(bench, { ...refresh, refresh_token: next.body.refresh_token }, app);
      assert.deepEqual([shut.status, shut.body.error_code], [400, "refresh_token_not_found"]);
      assert.equal((await userinfo(next.body.access_token)).status, 403);
    });

    test("without a secret bring only the verifier", async () => {
      const app = await made(bench, { client_type: "public", redirect_uris: ["myapp://back"] });
      const { db } = await member(bench);
      const plain = "v".repeat(43);
      const asked = await asking(bench, { client_id: app.id, redirect_uri: "myapp://back", scope: "", code_challenge: plain, code_challenge_method: "plain" }); // prettier-ignore
      assert.equal(
        ((await db.auth.oauth.getAuthorizationDetails(asked)).data as any).scope,
        "email",
      );
      const { data } = await db.auth.oauth.approveAuthorization(asked, { skipBrowserRedirect: true }); // prettier-ignore
      const code = new URL(data!.redirect_url).searchParams.get("code")!;
      const form = { grant_type: "authorization_code", code, client_id: app.id };
      for (const [wrong, error] of [
        [{ code_verifier: "w".repeat(43) }, "invalid_grant"],
        [{}, "invalid_grant"],
        [{ code_verifier: plain, redirect_uri: "myapp://elsewhere" }, "invalid_grant"],
        [{ code: "" }, "invalid_request"],
        [{ code: randomUUID() }, "invalid_grant"],
        [{ grant_type: "" }, "invalid_request"],
        [{ grant_type: "password" }, "unsupported_grant_type"],
        [{ grant_type: "refresh_token" }, "invalid_request"],
      ] as const) {
        const { status, body } = await trade(bench, { ...form, ...wrong } as any);
        assert.deepEqual([status, body.error], [400, error], JSON.stringify(wrong));
      }
      for (const wrong of [
        { client_id: "" },
        { client_id: "x" },
        { client_id: randomUUID() },
        { client_secret: "x" },
      ] as Record<string, string>[]) {
        // prettier-ignore
        const { status, body } = await trade(bench, { ...form, code_verifier: plain, ...wrong });
        assert.deepEqual([status, body.error_code], [400, "invalid_credentials"], JSON.stringify(wrong)); // prettier-ignore
      }
      const { status, body } = await trade(bench, { ...form, code_verifier: plain });
      assert.deepEqual([status, body.id_token], [200, undefined]);
    });

    test("must be who they say", async () => {
      const post = await made(bench, { token_endpoint_auth_method: "client_secret_post" });
      const form = { grant_type: "authorization_code", code: "x" };
      const attempt = async (more: Record<string, string>, app?: { id: string; secret: string }) =>
        (await trade(bench, { ...form, ...more }, app)).body.error_code ?? "admitted";
      assert.equal(await attempt({ client_id: post.id, client_secret: post.secret }), "admitted");
      assert.equal(
        await attempt({ client_id: post.id, client_secret: "x" }),
        "invalid_credentials",
      );
      assert.equal(await attempt({ client_id: post.id }), "invalid_credentials");
      assert.equal(await attempt({}, post), "invalid_credentials");
    });

    test("hear what they asked for wrongly", async () => {
      const app = await made(bench);
      for (const wrong of [
        { client_id: "" },
        { client_id: "x" },
        { client_id: randomUUID() },
        { client_id: app.id, redirect_uri: "" },
        { client_id: app.id, redirect_uri: `${BACK}/` },
      ]) {
        // prettier-ignore
        const { status, to } = await authorize(bench, wrong as any);
        assert.deepEqual([status, to], [400, undefined], JSON.stringify(wrong));
      }
      for (const wrong of [
        { response_type: "token" },
        { scope: "email everything" },
        { code_challenge: "" },
        { code_challenge: "short" },
        { code_challenge_method: "" },
        { code_challenge_method: "md5" },
        { resource: "/relative" },
        { resource: "https://api.example/#part" },
      ]) {
        const { status, to } = await authorize(bench, { client_id: app.id, ...wrong } as any);
        assert.deepEqual([status, to!.origin, to!.searchParams.get("error"), to!.searchParams.get("state")], [302, "https://app.example", "invalid_request", "a state"], JSON.stringify(wrong)); // prettier-ignore
        assert.ok(to!.searchParams.get("error_description"));
      }
    });

    test("stay out when somebody says no, or too late", async () => {
      const app = await made(bench);
      const [{ db }, other] = [await member(bench), await member(bench)];
      const asked = await asking(bench, { client_id: app.id });
      assert.equal((await db.auth.oauth.getAuthorizationDetails(asked)).error, null);
      // Whoever looked first is who it asks.
      for (const { error } of [
        await other.db.auth.oauth.getAuthorizationDetails(asked),
        await other.db.auth.oauth.approveAuthorization(asked, { skipBrowserRedirect: true }),
      ])
        // prettier-ignore
        assert.deepEqual(refusal(error), [404, "oauth_authorization_not_found"]);
      const { data } = await db.auth.oauth.denyAuthorization(asked, { skipBrowserRedirect: true });
      const { searchParams } = new URL(data!.redirect_url);
      assert.deepEqual([searchParams.get("error"), searchParams.get("state"), searchParams.get("code")], ["access_denied", "a state", null]); // prettier-ignore
      const late = await asking(bench, { client_id: app.id });
      await bench.sql("update auth.oauth_authorizations set created_at = now() - interval '1 hour', expires_at = now() - interval '1 second' where authorization_id = $1", late); // prettier-ignore
      const missed = await db.auth.oauth.getAuthorizationDetails(late);
      assert.deepEqual(refusal(missed.error), [404, "oauth_authorization_not_found"]);
      const token = (await db.auth.getSession()).data.session!.access_token;
      const third = await asking(bench, { client_id: app.id });
      const from = async (origin: string) => {
        const headers = { apikey: bench.stack.publishableKey, authorization: `Bearer ${token}`, origin }; // prettier-ignore
        return (await fetch(`${bench.stack.url}/auth/v1/oauth/authorizations/${third}`, { headers })).status; // prettier-ignore
      };
      assert.deepEqual([await from("https://evil.example"), await from(SITE)], [400, 200]);
    });

    test("find out how it is done", async () => {
      const read = async (name: string) =>
        (await fetch(`${bench.stack.url}/auth/v1/.well-known/${name}`)).json() as any;
      const described = await read("openid-configuration");
      assert.deepEqual(await read("oauth-authorization-server"), described);
      const { id_token_signing_alg_values_supported: signs, ...rest } = described;
      assert.ok(signs.includes("ES256"));
      const issuer = `${bench.stack.url}/auth/v1`;
      assert.deepEqual(rest, {
        issuer,
        authorization_endpoint: `${issuer}/oauth/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        userinfo_endpoint: `${issuer}/oauth/userinfo`,
        registration_endpoint: `${issuer}/oauth/clients/register`,
        scopes_supported: ["openid", "profile", "email", "phone", "offline_access"],
        response_types_supported: ["code"],
        response_modes_supported: ["query"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        subject_types_supported: ["public"],
        token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"], // prettier-ignore
        claims_supported: ["sub", "aud", "iss", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "phone_number", "phone_number_verified", "name", "picture", "preferred_username", "updated_at"], // prettier-ignore
        code_challenge_methods_supported: ["S256", "plain"],
      });
    });
  },
);

onBoth("applications nobody asked for", {}, (bench) => {
  test("are not let in", async () => {
    const { db } = await member(bench);
    for (const { error } of [
      await bench.admin.oauth.listClients(),
      await db.auth.oauth.listGrants(),
      await db.auth.oauth.getAuthorizationDetails("x"),
    ])
      assert.deepEqual(refusal(error), [404, "feature_disabled"]);
    for (const path of ["oauth/authorize?client_id=x", ".well-known/oauth-authorization-server"])
      assert.equal((await fetch(`${bench.stack.url}/auth/v1/${path}`)).status, 404);
  });
});
