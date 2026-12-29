// Signing in with other providers, all of which one server here plays.

import assert from "node:assert/strict";
import { before, test } from "node:test";
import { type Bench, onBoth, refusal } from "../lib/auth.ts";
import { claims } from "../lib/claims.ts";
import { CLIENT, type Person, SECRET } from "../lib/provider.ts";

const password = "a long password";
const BUILT_IN = ["github", "gitlab", "discord", "facebook", "keycloak", "azure"];
const HOME = "http://localhost:3000";

type Client = ReturnType<Bench["client"]>;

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

const hop = async (address: string) => {
  const response = await fetch(address, { redirect: "manual" });
  return { status: response.status, to: response.headers.get("location") ?? "" };
};
const read = (address: string) => ({
  asked: Object.fromEntries(new URL(address).searchParams),
  told: Object.fromEntries(new URLSearchParams(new URL(address).hash.slice(1))),
});

/** Where a provider sends whoever followed `address` to it. */
async function visit(address: string) {
  const sent = await hop(address);
  assert.equal(sent.status, 302);
  return (await hop(sent.to)).to;
}

/** From the button to where it all ends. */
async function go(bench: Bench, provider: string, person: Person, db?: Client, more = {}) {
  const options = { skipBrowserRedirect: true, queryParams: { login_hint: person.id }, ...more };
  const { data, error } = await (db ?? bench.client()).auth.signInWithOAuth({
    provider: provider as "github",
    options,
  });
  assert.equal(error, null);
  const back = await visit(data.url!);
  const end = await hop(back);
  assert.equal(end.status, 302);
  return { back, to: end.to, ...read(end.to) };
}

async function enter(bench: Bench, provider: string, person: Person) {
  const { told } = await go(bench, provider, person);
  const { data, error } = await bench.client().auth.getUser(told.access_token);
  assert.equal(error, null, told.error_description);
  return { told, user: data.user! };
}

/** GoTrue lists them in any order. */
const names = (user: { identities?: { provider: string }[] }) =>
  user.identities!.map((identity) => identity.provider).toSorted();

onBoth(
  "signing in with a provider",
  { signup: true, linking: true, mail: { frequency: 0 }, providers: BUILT_IN },
  (bench) => {
    for (const provider of BUILT_IN) {
      test(provider, async () => {
        const person = bench.provider.add({ email: bench.anyEmail() });
        const { told, user } = await enter(bench, provider, person);
        assert.match(told.provider_token, new RegExp(`^${provider}-`));
        assert.equal(told.provider_refresh_token, "for later");
        assert.equal(told.token_type, "bearer");
        assert.equal(claims(told.access_token).amr[0].method, "oauth");

        assert.equal(user.email, person.email);
        assert.ok(user.email_confirmed_at);
        assert.equal(user.is_anonymous, false);
        assert.deepEqual(user.app_metadata, { provider, providers: [provider] });
        assert.equal(user.user_metadata.sub, person.id);
        assert.equal(user.user_metadata.email_verified, true);
        const [identity] = user.identities!;
        assert.equal(identity.id, person.id);
        if (provider !== "azure") {
          const own = bench.provider.url;
          const picture = `${own}/${person.id}.png`;
          const moving = `https://cdn.discordapp.com/avatars/${person.id}/a_1.gif`;
          const common = {
            ...{ sub: person.id, provider_id: person.id, name: "Gil", full_name: "Gil" },
            ...{ email: person.email, email_verified: true, phone_verified: false },
          };
          const expected: Record<string, object> = {
            github: {
              ...{ ...common, iss: `${own}/github/api/v3`, avatar_url: picture },
              ...{ user_name: "gil", preferred_username: "gil" },
            },
            gitlab: { ...common, iss: `${own}/gitlab`, avatar_url: picture, picture },
            discord: {
              ...{ ...common, iss: `${own}/discord/api`, name: "Gil#0007" },
              ...{ avatar_url: moving, picture: moving, custom_claims: { global_name: "Gil!" } },
            },
            facebook: {
              ...{ ...common, name: "Gil Smith", full_name: "Gil Smith", nickname: "Gil" },
              iss: `${own}/facebook/me?fields=email,first_name,last_name,name,picture`,
              ...{ slug: "Gil", avatar_url: picture, picture },
            },
            keycloak: {
              ...{ ...common, iss: `${own}/keycloak`, custom_claims: { groups: ["staff"] } },
            },
          };
          assert.deepEqual(identity.identity_data, expected[provider]);
          assert.deepEqual(user.user_metadata, expected[provider]);
        }
        // The same person the next time.
        assert.equal((await enter(bench, provider, person)).user.id, user.id);
      });
    }

    test("what a provider is asked", async () => {
      const person = bench.provider.add();
      await go(bench, "github", person, undefined, {
        ...{ scopes: "repo gist", redirectTo: "http://localhost:4000/callback" },
        queryParams: { login_hint: person.id, prompt: "consent", client_id: "another" },
      });
      const asked = bench.provider.asked;
      assert.equal(asked.get("prompt"), "consent");
      assert.deepEqual(asked.getAll("client_id"), ["a-client"]);
      assert.equal(asked.get("scope"), "user:email repo gist");
      assert.equal(asked.get("redirect_uri"), `${bench.stack.url}/auth/v1/callback`);
    });

    test("a code for a client that keeps a secret", async () => {
      const db = browser(bench);
      const person = bench.provider.add({ email: bench.anyEmail() });
      const redirectTo = "http://localhost:4000/callback?next=%2Fhome";
      const { to, asked, told } = await go(bench, "github", person, db, { redirectTo });
      assert.ok(to.startsWith("http://localhost:4000/callback?"));
      assert.equal(asked.next, "/home");
      assert.deepEqual(told, {});
      const stranger = await bench.post("/token?grant_type=pkce", {
        ...{ auth_code: asked.code, code_verifier: "a".repeat(43) },
      });
      assert.equal(stranger.body.error_code, "bad_code_verifier");
      const { data, error } = await db.auth.exchangeCodeForSession(asked.code);
      assert.equal(error, null);
      assert.match(data.session!.provider_token!, /^github-/);
      assert.equal(data.session!.provider_refresh_token, "for later");
      assert.equal(data.user!.email, person.email);
      assert.equal(claims(data.session!.access_token).amr[0].method, "oauth");
    });

    test("no provider, or not one of ours", async () => {
      for (const provider of ["nope", "google", ""]) {
        const response = await fetch(`${bench.stack.url}/auth/v1/authorize?provider=${provider}`);
        const body: any = await response.json();
        assert.deepEqual([response.status, body.error_code], [400, "validation_failed"]);
        assert.match(body.msg, /^Unsupported provider: /);
      }
      const settings = await fetch(`${bench.stack.url}/auth/v1/settings`, {
        headers: { apikey: bench.stack.publishableKey },
      });
      const { external }: any = await settings.json();
      assert.deepEqual([external.github, external.google, external.email], [true, false, true]);
    });

    test("coming back with nothing to show", async () => {
      const callback = `${bench.stack.url}/auth/v1/callback`;
      const nobody = "00000000-0000-4000-8000-000000000000";
      for (const [state, code] of [
        ["", "bad_oauth_callback"],
        ["?state=x&code=1", "bad_oauth_state"],
        [`?state=${nobody}&code=1`, "bad_oauth_state"],
      ]) {
        const { status, to } = await hop(callback + state);
        assert.equal(status, 303);
        assert.ok(to.startsWith(`${HOME}?`) || to.startsWith(`${HOME}/?`), to);
        assert.equal(read(to).asked.error_code, code);
        assert.equal(read(to).asked.error, "invalid_request");
      }

      const { data } = await bench.client().auth.signInWithOAuth({
        ...{ provider: "github" },
        options: { queryParams: { login_hint: bench.provider.add().id } },
      });
      const back = await visit(data.url!);
      const state = new URL(back).searchParams.get("state");
      const refused = `&error=access_denied&error_description=No+thanks`;
      const denied = read((await hop(`${callback}?state=${state}${refused}`)).to);
      assert.equal(denied.told.error, "access_denied");
      assert.equal(denied.asked.error_description, "No thanks");
      const without = read((await hop(`${callback}?state=${state}`)).to);
      assert.equal(without.told.error_code, "bad_oauth_callback");
      // Somebody who thinks better of it may still go on, once.
      assert.ok(read((await hop(back)).to).told.access_token);
      assert.ok(read((await hop(back)).to).asked.error_code);
    });

    test("a code that is no good", async () => {
      const { data } = await bench.client().auth.signInWithOAuth({
        ...{ provider: "github" },
        options: { queryParams: { login_hint: bench.provider.add().id } },
      });
      const back = new URL(await visit(data.url!));
      back.searchParams.set("code", "made-up");
      const { told } = read((await hop(back.href)).to);
      assert.deepEqual([told.error, told.error_code], ["server_error", "unexpected_failure"]);
      assert.match(told.error_description, /^Unable to exchange external code/);
    });

    test("an address that is somebody's already", async () => {
      const email = bench.anyEmail();
      const made = await bench.admin.createUser({ email, password, email_confirm: true });
      const { user } = await enter(bench, "github", bench.provider.add({ email }));
      assert.equal(user.id, made.data.user!.id);
      assert.deepEqual(user.app_metadata, { provider: "email", providers: ["email", "github"] });
      assert.equal(user.user_metadata.user_name, "gil");
      const { error } = await bench.client().auth.signInWithPassword({ email, password });
      assert.equal(error, null);

      // Only who the provider says has it, though.
      const other = bench.provider.add({ email, verified: false });
      const { told } = await go(bench, "github", other);
      assert.equal(told.error, "access_denied");
      assert.equal(told.error_code, "provider_email_needs_verification");
      assert.equal(told.error_description, "Unverified email with github. Verify the email with github in order to sign in"); // prettier-ignore
    });

    test("somebody who signed up with the address of another", async () => {
      const email = bench.anyEmail();
      const thief = bench.client().auth;
      assert.equal((await thief.signUp({ email, password, options: { data: { by: "thief" } } })).error, null); // prettier-ignore
      const { user } = await enter(bench, "github", bench.provider.add({ email }));
      assert.deepEqual(names(user), ["github"]);
      assert.deepEqual(user.app_metadata, { provider: "github", providers: ["github"] });
      assert.equal(user.user_metadata.by, undefined);
      const { error } = await thief.signInWithPassword({ email, password });
      assert.equal(error?.code, "invalid_credentials");
    });

    test("an address the provider does not vouch for", async () => {
      const person = bench.provider.add({ email: bench.anyEmail(), verified: false });
      for (const nth of [1, 2]) {
        const { told } = await go(bench, "github", person);
        assert.equal(told.error_code, "provider_email_needs_verification");
        assert.match(told.error_description, /A confirmation email has been sent to your github/);
        await bench.mail.next(person.email!, nth);
      }
      const { link } = await bench.mail.next(person.email!, 2);
      assert.ok(read((await hop(link.href)).to).told.access_token);
      const { user } = await enter(bench, "github", person);
      assert.equal(user.email, person.email);
      assert.deepEqual(names(user), ["github"]);
    });

    test("somebody who was invited", async () => {
      const invite = async (email: string) => {
        const { data } = await bench.admin.inviteUserByEmail(email, { data: { team: "a" } });
        const { link } = await bench.mail.next(email);
        return { id: data.user!.id, invite_token: link.searchParams.get("token")! };
      };
      const accept = (invite_token: string, person: Person) =>
        go(bench, "github", person, undefined, {
          queryParams: { login_hint: person.id, invite_token },
        });

      const email = bench.anyEmail();
      const { id, invite_token } = await invite(email);
      const stranger = await accept(invite_token, bench.provider.add({ email: bench.anyEmail() }));
      assert.equal(stranger.told.error_code ?? stranger.asked.error_code, "validation_failed");
      const message = "Invited email does not match emails from external provider";
      assert.equal(stranger.told.error_description, message);

      // The mail shows whose the address is, whatever the provider makes of it.
      const person = bench.provider.add({ email, verified: false });
      const { told } = await accept(invite_token, person);
      const { data } = await bench.client().auth.getUser(told.access_token);
      const user = data.user!;
      assert.equal(user.id, id);
      assert.ok(user.email_confirmed_at);
      assert.deepEqual(names(user), ["github"]);
      assert.deepEqual(user.app_metadata, { provider: "github", providers: ["github"] });
      const { team, user_name, email_verified } = user.user_metadata;
      assert.deepEqual([team, user_name, email_verified], [undefined, "gil", true]);
      assert.equal(claims(told.access_token).amr[0].method, "oauth");

      const spent = `${bench.stack.url}/auth/v1/authorize?provider=github&invite_token=${invite_token}`;
      const response = await fetch(spent, { redirect: "manual" });
      const body: any = await response.json();
      assert.deepEqual([response.status, body.error_code], [404, "user_not_found"]);
      assert.equal(body.msg, "User identified by token not found");
    });

    test("somebody whose invitation was used while they were away", async () => {
      const email = bench.anyEmail();
      await bench.admin.inviteUserByEmail(email);
      const { link } = await bench.mail.next(email);
      const person = bench.provider.add({ email });
      const { data } = await bench.client().auth.signInWithOAuth({
        ...{ provider: "github" },
        options: {
          queryParams: { login_hint: person.id, invite_token: link.searchParams.get("token")! },
        },
      });
      const back = await visit(data.url!);
      assert.ok(read((await hop(link.href)).to).told.access_token);
      const { told } = read((await hop(back)).to);
      assert.deepEqual([told.error_code, told.error_description], ["invite_not_found", "Invite not found"]); // prettier-ignore
    });

    test("nobody without an address", async () => {
      const { told } = await go(bench, "github", bench.provider.add({ email: undefined }));
      assert.equal(told.error_description, "Error getting user email from external provider");
    });

    test("nobody who is banned", async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { user } = await enter(bench, "github", person);
      await bench.admin.updateUserById(user.id, { ban_duration: "1h" });
      const { told } = await go(bench, "github", person);
      assert.deepEqual([told.error, told.error_code], ["access_denied", "user_banned"]);
    });

    test("adding a provider and taking it away", async () => {
      const email = bench.anyEmail();
      await bench.admin.createUser({ email, password, email_confirm: true });
      const db = bench.client();
      await db.auth.signInWithPassword({ email, password });
      const link = async (person: Person) => {
        const options = { queryParams: { login_hint: person.id } };
        const { data, error } = await db.auth.linkIdentity({ provider: "github", options });
        assert.equal(error, null);
        return read((await hop((await hop(data!.url!)).to)).to).told;
      };
      const person = bench.provider.add({ email: bench.anyEmail() });
      assert.match((await link(person)).provider_token, /^github-/);
      const { data } = await db.auth.getUserIdentities();
      assert.deepEqual(names(data!), ["email", "github"]);
      const { user } = (await db.auth.getUser()).data;
      assert.equal(user!.email, email);
      assert.deepEqual(user!.app_metadata, { provider: "email", providers: ["email", "github"] });
      assert.equal((await enter(bench, "github", person)).user.id, user!.id);

      const again = await link(person);
      assert.equal(again.error_code, "identity_already_exists");
      assert.equal(again.error_description, "Identity is already linked");
      const taken = bench.provider.add({ email: bench.anyEmail() });
      await enter(bench, "github", taken);
      const { error_description } = await link(taken);
      assert.equal(error_description, "Identity is already linked to another user");

      // Their address becomes the one that is left.
      const of = (provider: string) => data!.identities.find((it) => it.provider === provider)!;
      const [first, second] = [of("email"), of("github")];
      assert.equal((await db.auth.unlinkIdentity(first)).error, null);
      const left = (await db.auth.getUser()).data.user!;
      assert.equal(left.email, person.email);
      assert.deepEqual(left.app_metadata, { provider: "github", providers: ["github"] });
      const last = await db.auth.unlinkIdentity(second);
      assert.equal(last.error?.code, "single_identity_not_deletable");
      const { user_id, ...rest } = second;
      const gone = { ...rest, user_id, identity_id: "00000000-0000-4000-8000-000000000000" };
      await link(bench.provider.add({ email: bench.anyEmail() }));
      assert.deepEqual(refusal((await db.auth.unlinkIdentity(gone)).error), [422, "identity_not_found"]); // prettier-ignore
    });
  },
);

onBoth(
  "a guest with a provider",
  { signup: true, anonymous: true, linking: true, mail: { frequency: 0 }, providers: ["github"] },
  (bench) => {
    test("becomes a member, and stays who they are", async () => {
      const db = bench.client();
      const guest = (await db.auth.signInAnonymously()).data.user!;
      const person = bench.provider.add({ email: bench.anyEmail() });
      const options = { queryParams: { login_hint: person.id } };
      const { data } = await db.auth.linkIdentity({ provider: "github", options });
      const { told } = read((await hop((await hop(data!.url!)).to)).to);
      assert.equal(claims(told.access_token).is_anonymous, false);
      const user = (await db.auth.getUser(told.access_token)).data.user!;
      assert.deepEqual([user.id, user.email], [guest.id, person.email]);
      assert.ok(user.email_confirmed_at);
      assert.deepEqual(user.app_metadata, { provider: "github", providers: ["github"] });
    });
  },
);

/** What each says of Gil beyond his id, his address and whether that is checked. */
const MORE: Record<string, (own: string, picture: string) => object> = {
  bitbucket: (own, picture) => ({ ...named("Gil", picture), iss: `${own}/bitbucket/2.0` }),
  figma: (own, avatar_url) => ({
    ...{ iss: `${own}/figma`, name: "Gil", full_name: "Gil", avatar_url },
  }),
  fly: (own) => ({
    ...{ iss: `${own}/fly`, full_name: "Gil" },
    custom_claims: {
      ...{ resource_owner_id: "own", organizations: [{ id: "o", role: "admin" }] },
      ...{ application: { uid: "a" }, scope: ["read"], created_at: 7 },
    },
  }),
  kakao: (own, avatar_url) => ({
    ...{ iss: `${own}/kakao`, name: "Gil", full_name: "Gil", avatar_url },
    ...{ user_name: "Gil", preferred_username: "Gil" },
  }),
  linkedin: (own, picture) => ({ ...named("Gil Smith", picture), iss: `${own}/linkedin` }),
  notion: (own, picture) => ({ ...named("Gil", picture), iss: `${own}/notion` }),
  slack: (own, picture) => ({
    ...{ ...named("Gil", picture), iss: `${own}/slack/api` },
    custom_claims: { "https://slack.com/team_id": "T1" },
  }),
  slack_oidc: (own, picture) => ({
    ...{ ...named("Gil", picture), iss: `${own}/slack_oidc/api` },
    custom_claims: { "https://slack.com/team_id": "T1" },
  }),
  snapchat: (_, picture) => ({
    ...{ ...named("Gil", picture), slug: "Gil" },
    iss: "https://accounts.snapchat.com/accounts/oauth2/token",
  }),
  twitch: (own, picture) => ({
    ...{ ...named("gil", picture), iss: `${own}/twitch`, nickname: "Gil", slug: "Gil" },
    custom_claims: {
      ...{ broadcaster_type: "partner", description: "Plays", type: "" },
      ...{ offline_image_url: "", view_count: 3 },
    },
  }),
  twitter: (own, picture) => ({
    ...{ ...named("Gil", picture), user_name: "gil", preferred_username: "gil" },
    iss: `${own}/twitter/1.1/account/verify_credentials.json`,
  }),
  workos: (own) => ({
    ...{ iss: `${own}/workos`, name: "Gil Smith", full_name: "Gil Smith" },
    custom_claims: { connection_id: "c", organization_id: "o" },
  }),
  x: (own, picture) => ({
    ...{ ...named("Gil", picture), iss: `${own}/x`, custom_claims: { created_at: "2020" } },
    ...{ user_name: "gil", preferred_username: "gil" },
    ...{ profile: "https://x.com/gil", website: "https://gil.test" },
  }),
  zoom: (own, picture) => ({ ...named("Gil Smith", picture), iss: `${own}/zoom/v2` }),
};
const named = (name: string, picture: string) => ({
  ...{ name, full_name: name, picture, avatar_url: picture },
});

onBoth(
  "signing in with one of the other providers",
  { signup: true, mail: { frequency: 0 }, providers: [...Object.keys(MORE), "spotify"] },
  (bench) => {
    for (const [provider, more] of Object.entries(MORE)) {
      test(provider, async () => {
        const person = bench.provider.add({ email: bench.anyEmail() });
        const { told, user } = await enter(bench, provider, person);
        assert.match(told.provider_token, new RegExp(`^${provider}-`));
        assert.equal(told.provider_refresh_token, provider === "twitter" ? undefined : "for later");
        const own = bench.provider.url;
        const id = provider === "bitbucket" ? `{${person.id}}` : person.id;
        const expected = {
          ...{ sub: id, provider_id: id, email: person.email },
          ...{ email_verified: true, phone_verified: false },
          ...more(own, `${own}/${person.id}.png`),
        };
        assert.deepEqual(user.identities![0].identity_data, expected);
        assert.deepEqual(user.user_metadata, expected);
        assert.deepEqual(user.app_metadata, { provider, providers: [provider] });
        assert.equal((await enter(bench, provider, person)).user.id, user.id);
      });
    }

    test("spotify, which vouches for no address", async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { told } = await go(bench, "spotify", person);
      assert.equal(told.error_code, "provider_email_needs_verification");
      const { link } = await bench.mail.next(person.email!);
      assert.ok(read((await hop(link.href)).to).told.access_token);
      const { user } = await enter(bench, "spotify", person);
      const own = bench.provider.url;
      assert.deepEqual(user.identities![0].identity_data, {
        ...{ ...named("Gil", `${own}/${person.id}.png`), iss: `${own}/spotify` },
        ...{ sub: person.id, provider_id: person.id, email: person.email },
        ...{ email_verified: false, phone_verified: false },
      });
    });

    test("an address they do not vouch for", async () => {
      for (const provider of ["bitbucket", "kakao", "slack_oidc", "zoom"]) {
        const person = bench.provider.add({ email: bench.anyEmail(), verified: false });
        const { told } = await go(bench, provider, person);
        assert.equal(told.error_code, "provider_email_needs_verification", provider);
      }
    });

    test("what each is asked for", async () => {
      const scopes: Record<string, string | undefined> = {};
      for (const provider of [...Object.keys(MORE), "spotify"]) {
        if (provider === "twitter") continue;
        const person = bench.provider.add({ email: bench.anyEmail() });
        await go(bench, provider, person);
        scopes[provider] = bench.provider.asked.get("scope") ?? undefined;
      }
      const snapchat = ["external_id", "display_name", "bitmoji.avatar"];
      assert.deepEqual(scopes, {
        ...{ bitbucket: "account email", figma: "current_user:read", fly: "read" },
        ...{ kakao: "account_email profile_image profile_nickname", notion: undefined },
        ...{ linkedin: "r_emailaddress r_liteprofile", spotify: "user-read-email" },
        ...{ slack: "profile email openid", slack_oidc: "profile email openid" },
        snapchat: snapchat.map((of) => `https://auth.snapchat.com/oauth2/api/user.${of}`).join(" "),
        ...{ twitch: "user:read:email", workos: undefined, zoom: undefined },
        x: "users.email tweet.read users.read offline.access",
      });
      const person = bench.provider.add({ email: bench.anyEmail() });
      const queryParams = { login_hint: person.id, workos_provider: "GoogleOAuth" };
      await go(bench, "workos", person, undefined, { queryParams });
      assert.equal(bench.provider.asked.get("provider"), "GoogleOAuth");
    });
  },
);

onBoth("providers without sign-up", { mail: {}, providers: ["github"] }, (bench) => {
  test("let in only who has an account", async () => {
    const email = bench.anyEmail();
    const { told } = await go(bench, "github", bench.provider.add({ email }));
    assert.deepEqual([told.error, told.error_code], ["access_denied", "signup_disabled"]);
    await bench.admin.createUser({ email, email_confirm: true });
    assert.equal((await enter(bench, "github", bench.provider.add({ email }))).user.email, email);
  });

  test("and nobody adds one where that is off", async () => {
    const email = bench.anyEmail();
    await bench.admin.createUser({ email, password, email_confirm: true });
    const db = bench.client();
    await db.auth.signInWithPassword({ email, password });
    const { error } = await db.auth.linkIdentity({ provider: "github" });
    assert.deepEqual(refusal(error), [404, "manual_linking_disabled"]);
  });
});

onBoth(
  "any OpenID issuer",
  { signup: true, linking: true, mail: {}, providers: ["custom:acme"] },
  (bench) => {
    const grant = (body: object) =>
      bench.post("/token?grant_type=id_token", { provider: "custom:acme", ...body });

    // GoTrue wants `https` of one it discovers, which a test has no certificate for.
    test("through the browser", { skip: bench.onGotrue }, async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { user } = await enter(bench, "custom:acme", person);
      assert.equal(user.email, person.email);
      assert.equal(user.user_metadata.iss, bench.provider.issuer);
      assert.equal(bench.provider.asked.get("scope"), "openid email profile");
      assert.equal(bench.provider.asked.get("code_challenge_method"), "S256");
    });

    test("with an ID token", async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { status, body } = await grant({ id_token: bench.provider.idToken(person) });
      assert.equal(status, 200);
      assert.equal(body.user.email, person.email);
      assert.equal(claims(body.access_token).amr[0].method, "oauth");
      const provider = "custom:acme";
      assert.deepEqual(body.user.app_metadata, { provider, providers: [provider] });
      const { iat, exp, ...rest } = body.user.user_metadata;
      assert.equal(typeof iat, typeof exp);
      assert.deepEqual(rest, {
        ...{ iss: bench.provider.issuer, sub: person.id, aud: ["a-client"], name: "Gil" },
        ...{ email: person.email, email_verified: true, phone_verified: false },
      });
      const { data, error } = await bench.client().auth.signInWithIdToken({
        ...{ provider: provider as "google", token: bench.provider.idToken(person) },
      });
      assert.equal(error, null);
      assert.equal(data.user!.id, body.user.id);
    });

    test("only a good one", async () => {
      const person = bench.provider.add({ email: bench.anyEmail() });
      const token = (claims: object) => ({
        id_token: bench.provider.idToken(person, { ...claims }),
      });
      const neither = "Passed nonce and nonce in id_token should either both exist or not.";
      const hashed = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"; // sha256 of x
      for (const [body, description, error = "invalid request"] of [
        [{}, "id_token required"],
        [{ id_token: "x", provider: "" }, "provider or client_id and issuer required"],
        [{ id_token: "x" }, "Bad ID token"],
        [token({ exp: 1 }), "Bad ID token"],
        [token({ iss: "https://elsewhere.test" }), "Bad ID token"],
        [{ ...token({ at_hash: "AAAA" }), access_token: "another" }, "Bad ID token"],
        [token({ aud: "another" }), "Unacceptable audience in id_token: [another]"],
        [token({ sub: "" }), "Missing sub claim in id_token"],
        [token({ nonce: hashed }), neither],
        [{ ...token({}), nonce: "x" }, neither],
        [{ ...token({ nonce: hashed }), nonce: "y" }, "Nonces mismatch", "invalid nonce"],
      ] as const) {
        const answer = await grant(body);
        assert.equal(answer.status, 400);
        assert.deepEqual(answer.body, { error, error_description: description });
      }
      const forged = bench.provider.idToken(person).replace(/.{8}$/, "AAAAAAAA");
      assert.equal((await grant({ id_token: forged })).body.error_description, "Bad ID token");
      const nobody = await grant({ provider: "nope", id_token: "x" });
      assert.deepEqual([nobody.status, nobody.body.error_code], [400, "validation_failed"]);
      assert.equal((await grant({ ...token({ nonce: hashed }), nonce: "x" })).status, 200);
    });

    test("added to an account", async () => {
      const email = bench.anyEmail();
      await bench.admin.createUser({ email, password, email_confirm: true });
      const db = bench.client();
      await db.auth.signInWithPassword({ email, password });
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { error } = await db.auth.linkIdentity({
        ...{ provider: "custom:acme" as "google", token: bench.provider.idToken(person) },
      });
      assert.equal(error, null);
      const { user } = (await db.auth.getUser()).data;
      assert.equal(user!.email, email);
      assert.deepEqual(names(user!), ["custom:acme", "email"]);
    });
  },
);

onBoth("an issuer instead of a name", { signup: true, providers: ["keycloak"] }, (bench) => {
  const grant = (body: object) => bench.post("/token?grant_type=id_token", body);

  test("is enough where it is one Auth knows", async () => {
    const person = bench.provider.add({ email: bench.anyEmail(), verified: true });
    const id_token = bench.provider.idToken(person, {}, "keycloak");
    const issuer = `${bench.provider.url}/keycloak`;
    const { status, body } = await grant({ id_token, issuer, client_id: "anything" });
    assert.equal(status, 200);
    assert.equal(body.user.app_metadata.provider, "keycloak");
    const alone = await grant({ id_token, issuer });
    assert.equal(alone.body.error_description, "provider or client_id and issuer required");
    for (const [asked, code] of [
      [{ issuer: "https://elsewhere.test", client_id: "a" }, "validation_failed"],
      [{ issuer: "https://accounts.google.com", client_id: "a" }, "provider_disabled"],
      [{ issuer: "https://accounts.snapchat.com", client_id: "a" }, "validation_failed"],
      [
        { issuer: "https://accounts.snapchat.com/accounts/oauth2/token", client_id: "a" },
        "provider_disabled",
      ],
      [{ provider: "google" }, "provider_disabled"],
      [{ provider: "github" }, "validation_failed"],
    ] as const) {
      const { status, body } = await grant({ id_token, ...asked });
      assert.deepEqual([status, body.error_code], [400, code]);
    }
  });
});

/** Public, so nobody looks it up, and nobody is asked. */
const FAR = "https://93.184.216.34";

onBoth(
  "providers an administrator adds",
  { signup: true, linking: true, mail: { frequency: 0 } },
  (bench) => {
    const providers = () => bench.admin.customProviders;
    const plain = (identifier: string) => ({
      ...{ provider_type: "oauth2" as const, identifier, name: "Plain" },
      ...{ client_id: CLIENT, client_secret: SECRET, scopes: ["who"] },
      authorization_url: `${FAR}/authorize`,
      token_url: `${FAR}/token`,
      userinfo_url: `${FAR}/userinfo`,
    });
    /** Every address has to be `https` and public, which a test's is not. */
    const move = async (identifier: string, own: Record<string, string>) => {
      const set = Object.keys(own).map((column, nth) => `${column} = $${nth + 2}`);
      const change = `update auth.custom_oauth_providers set updated_at = now(), ${set}`;
      await bench.sql(`${change} where identifier = $1`, identifier, ...Object.values(own));
    };
    before(async () => {
      for (const field of ["authorization_url", "token_url", "userinfo_url", "oidc_issuer"])
        await bench.sql(
          `alter table auth.custom_oauth_providers drop constraint custom_oauth_providers_${field}_https`,
        );
    });

    test("are kept, changed and taken away", async () => {
      const { data, error } = await providers().createProvider(plain("custom:kept"));
      assert.equal(error, null);
      const { id, created_at, updated_at, ...rest } = data!;
      assert.ok(id && Date.parse(created_at) && Date.parse(updated_at));
      const { client_secret, ...told } = plain("custom:kept");
      const usual = {
        ...{ acceptable_client_ids: [], custom_claims_allowlist: [], attribute_mapping: {} },
        ...{ authorization_params: {}, pkce_enabled: true, enabled: true },
        ...{ email_optional: false, skip_nonce_check: false },
      };
      assert.deepEqual(rest, { ...told, ...usual });
      assert.deepEqual((await providers().getProvider("custom:kept")).data, data);
      const again = await providers().createProvider(plain("custom:kept"));
      assert.deepEqual(refusal(again.error), [400, "conflict"]);

      const change = { name: "Other", enabled: false, scopes: [], attribute_mapping: { slug: 1 } };
      const changed = await providers().updateProvider("custom:kept", change);
      const { updated_at: later, ...now } = changed.data!;
      assert.deepEqual(now, { ...told, ...usual, id, created_at, ...change });
      assert.ok(later > updated_at);

      const all = async (type?: "oauth2" | "oidc") => {
        const { data } = await providers().listProviders(type && { type });
        return data.providers.map(({ identifier }) => identifier);
      };
      assert.ok((await all()).includes("custom:kept"));
      assert.ok((await all("oauth2")).includes("custom:kept"));
      assert.ok(!(await all("oidc")).includes("custom:kept"));
      const odd = await providers().listProviders({ type: "x" as "oidc" });
      assert.deepEqual(refusal(odd.error), [400, "validation_failed"]);

      assert.equal((await providers().deleteProvider("custom:kept")).error, null);
      for (const { error } of [
        await providers().getProvider("custom:kept"),
        await providers().updateProvider("custom:kept", {}),
        await providers().deleteProvider("custom:kept"),
      ])
        assert.deepEqual(refusal(error), [404, "custom_provider_not_found"]);
    });

    test("have to be what they say", async () => {
      const whole = plain("custom:odd");
      const openid = {
        ...{ provider_type: "oidc" as const, identifier: "custom:odd", name: "Odd" },
        ...{ client_id: CLIENT, client_secret: SECRET, issuer: FAR },
      };
      for (const [params, message] of [
        [{ ...whole, provider_type: "saml" }, "provider_type must be either 'oauth2' or 'oidc'"],
        [{ ...whole, identifier: "" }, "identifier is required"],
        [{ ...whole, identifier: "odd" }, "identifier must start with 'custom:' prefix, e.g. 'custom:odd'"], // prettier-ignore
        [{ ...whole, name: "" }, "name is required"],
        [{ ...whole, client_id: "" }, "client_id is required"],
        [{ ...whole, client_secret: "" }, "client_secret is required"],
        [{ ...whole, token_url: "" }, "token_url is required for OAuth2 providers"],
        [{ ...openid, issuer: "" }, "issuer is required for OIDC providers"],
        [{ ...whole, token_url: "http://93.184.216.34" }, "URL must use HTTPS"],
        [{ ...openid, issuer: "http://93.184.216.34" }, "URL must use HTTPS"],
        [{ ...whole, authorization_params: { state: "x" } }, "Cannot override reserved OAuth parameter: state"], // prettier-ignore
        [{ ...whole, authorization_params: { a: 1 } }, 'Authorization parameter "a" must be a string'], // prettier-ignore
        [{ ...whole, attribute_mapping: { role: "x" } }, "Cannot map to protected system field: role"], // prettier-ignore
        [{ ...whole, custom_claims_allowlist: [" "] }, "custom_claims_allowlist entries must be non-empty strings"], // prettier-ignore
      ] as const) {
        const { error } = await providers().createProvider(params as typeof whole);
        assert.deepEqual([...refusal(error), error!.message], [400, "validation_failed", message]);
      }
      const { error } = await bench.client().auth.admin.customProviders.listProviders();
      assert.ok([401, 403].includes(error!.status!));
    });

    test("sign people in with OAuth 2", async () => {
      const provider = "custom:plain";
      const { error } = await providers().createProvider({
        ...plain(provider),
        custom_claims_allowlist: ["groups", "nothing"],
        attribute_mapping: { full_name: "name", slug: "nickname", locale: "none", website: 7 },
        authorization_params: { audience: "us", prompt: "consent" },
      });
      assert.equal(error, null);
      const own = `${bench.provider.url}/plain`;
      await move(provider, {
        ...{ authorization_url: `${own}/authorize`, token_url: `${own}/token` },
        userinfo_url: `${own}/userinfo`,
      });
      const person = bench.provider.add({ email: bench.anyEmail() });
      const { told, user } = await enter(bench, provider, person);
      assert.match(told.provider_token, /^plain-/);
      const { asked } = bench.provider;
      assert.deepEqual([asked.get("scope"), asked.get("audience")], ["who", "us"]);
      assert.ok(asked.get("code_challenge"));
      const known = user.identities![0].identity_data!;
      assert.deepEqual([known.sub, known.email, known.email_verified], [person.id, person.email, true]); // prettier-ignore
      assert.deepEqual(known.custom_claims, { groups: ["staff"] });
      assert.equal(known.secret, undefined);
      assert.deepEqual(user.app_metadata, { provider, providers: [provider] });
      assert.equal((await enter(bench, provider, person)).user.id, user.id);

      await go(bench, provider, person, undefined, { scopes: "more" });
      assert.equal(bench.provider.asked.get("scope"), "more");
      await providers().updateProvider(provider, { pkce_enabled: false });
      assert.equal((await enter(bench, provider, person)).user.id, user.id);
      assert.equal(bench.provider.asked.get("code_challenge"), null);

      const response = await bench.post("/token?grant_type=id_token", { provider, id_token: "x" });
      assert.deepEqual([response.status, response.body.error_code], [400, "validation_failed"]);
      await providers().updateProvider(provider, { enabled: false });
      const off = await fetch(`${bench.stack.url}/auth/v1/authorize?provider=${provider}`);
      const body: any = await off.json();
      assert.deepEqual([off.status, body.error_code], [400, "validation_failed"]);
    });

    test("sign people in with OpenID Connect", async () => {
      const provider = "custom:own";
      const insert = `insert into auth.custom_oauth_providers (provider_type, identifier, name, client_id,
          client_secret, issuer, scopes, acceptable_client_ids, attribute_mapping, custom_claims_allowlist)
        values ('oidc', $1, 'Own', $2, $3, $4, '{openid,email}', '{phone}', '{"slug":"name"}', '{groups}')`;
      await bench.sql(insert, provider, CLIENT, SECRET, bench.provider.issuer);
      const person = bench.provider.add({ email: bench.anyEmail() });
      const grant = (claims: object) =>
        bench.post("/token?grant_type=id_token", {
          ...{ provider, id_token: bench.provider.idToken(person, { ...claims }) },
        });
      const { user } = (await grant({ aud: "phone" })).body;
      assert.equal(user.email, person.email);
      assert.equal((await grant({ aud: "else" })).status, 400);
      assert.equal((await grant({ nonce: "x" })).body.error_description ?? "", "Passed nonce and nonce in id_token should either both exist or not."); // prettier-ignore
      await move(provider, { skip_nonce_check: "true" });
      assert.equal((await grant({ nonce: "x" })).body.user.id, user.id);
      // GoTrue wants `https` of one it discovers, which a test has no certificate for.
      if (!bench.onGotrue) {
        const { user: same } = await enter(bench, provider, person);
        assert.equal(same.id, user.id);
        assert.equal(bench.provider.asked.get("scope"), "openid email");
        const known = same.identities![0].identity_data!;
        assert.deepEqual([known.sub, known.slug], [person.id, "Gil"]);
        assert.deepEqual(known.custom_claims, { groups: ["staff"] });
      }
      await providers().updateProvider(provider, { enabled: false });
      const { status, body } = await grant({});
      assert.deepEqual([status, body.error_code], [400, "provider_disabled"]);
    });
  },
);
