// Every provider people sign in with, at one address: each in the dialect of the real one, below a path of its own.
// Strict where they are: a code is good once, for the client, address and secret it was asked with.

import { createHash, createHmac, createSign, generateKeyPairSync, randomUUID } from "node:crypto";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";

export type Person = {
  id: string;
  name: string;
  email?: string;
  /** Whether the provider vouches for the address. */
  verified?: boolean;
};

export const CLIENT = "a-client";
export const SECRET = "a client's secret";

/** Below these paths; `acme` is any OpenID issuer, `plain` any other. */
const AUTHORIZE: Record<string, string> = {
  acme: "/acme/authorize",
  plain: "/plain/authorize",
  bitbucket: "/bitbucket/site/oauth2/authorize",
  figma: "/figma/oauth",
  fly: "/fly/oauth/authorize",
  kakao: "/kakao/oauth/authorize",
  linkedin: "/linkedin/oauth/v2/authorization",
  notion: "/notion/v1/oauth/authorize",
  slack: "/slack/oauth/authorize",
  slack_oidc: "/slack_oidc/openid/connect/authorize",
  snapchat: "/snapchat/accounts/oauth2/auth",
  spotify: "/spotify/authorize",
  twitch: "/twitch/oauth2/authorize",
  twitter: "/twitter/oauth/authenticate",
  workos: "/workos/sso/authorize",
  x: "/x/i/oauth2/authorize",
  zoom: "/zoom/oauth/authorize",
  azure: "/azure/oauth2/v2.0/authorize",
  discord: "/discord/api/oauth2/authorize",
  facebook: "/facebook/dialog/oauth",
  github: "/github/login/oauth/authorize",
  gitlab: "/gitlab/oauth/authorize",
  keycloak: "/keycloak/protocol/openid-connect/auth",
};
const TOKEN: Record<string, string> = {
  acme: "/acme/token",
  plain: "/plain/token",
  bitbucket: "/bitbucket/site/oauth2/access_token",
  figma: "/figma/v1/oauth/token",
  fly: "/fly/oauth/token",
  kakao: "/kakao/oauth/token",
  linkedin: "/linkedin/oauth/v2/accessToken",
  notion: "/notion/v1/oauth/token",
  slack: "/slack/api/oauth.access",
  slack_oidc: "/slack_oidc/api/openid.connect.token",
  snapchat: "/snapchat/accounts/oauth2/token",
  spotify: "/spotify/api/token",
  twitch: "/twitch/oauth2/token",
  workos: "/workos/sso/token",
  x: "/x/2/oauth2/token",
  zoom: "/zoom/oauth/token",
  azure: "/azure/oauth2/v2.0/token",
  discord: "/discord/api/oauth2/token",
  facebook: "/facebook/oauth/access_token",
  github: "/github/login/oauth/access_token",
  gitlab: "/gitlab/oauth/token",
  keycloak: "/keycloak/protocol/openid-connect/token",
};
/** Those that take the secret in a header alone, and those that take it in the body alone. */
const BASIC = ["bitbucket", "figma", "notion", "x", "zoom"];
const POSTED = ["kakao", "linkedin", "slack", "snapchat", "twitch", "workos"];
const issuers: Record<string, string> = {
  ...{ acme: "/acme", azure: "/azure/v2.0", keycloak: "/keycloak" },
};

export type Provider = Awaited<ReturnType<typeof startProvider>>;

export async function startProvider() {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid: "one", alg: "RS256", use: "sig" };
  const people = new Map<string, Person>();
  const codes = new Map<string, { asked: URLSearchParams; person: Person; at: string }>();
  const tokens = new Map<string, Person>();
  /** What the last visitor was sent with. */
  let asked = new URLSearchParams();
  let url = "";

  const issuer = (name: string) => `${url}${issuers[name]}`;
  /** An ID token for a person, with other claims where a test wants them wrong. */
  function idToken(person: Person, claims: Record<string, unknown> = {}, name = "acme") {
    const now = Math.floor(Date.now() / 1000);
    const { id: sub, name: called, email, verified: email_verified = false } = person;
    const all = {
      ...{ iss: issuer(name), aud: CLIENT, sub, name: called, email, iat: now, exp: now + 300 },
      ...{ email_verified, ...(name === "azure" && { xms_edov: email_verified }) },
      ...(name === "acme" && { groups: ["staff"] }),
      ...claims,
    };
    const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const signed = `${part({ alg: "RS256", kid: jwk.kid, typ: "JWT" })}.${part(all)}`;
    return `${signed}.${createSign("RSA-SHA256").update(signed).sign(privateKey, "base64url")}`;
  }

  function leave(at: string, person: Person): string {
    const code = randomUUID();
    codes.set(code, { asked, person, at });
    const back = new URL(asked.get("redirect_uri")!);
    back.searchParams.set("code", code);
    back.searchParams.set("state", asked.get("state")!);
    return back.href;
  }

  async function trade(at: string, request: IncomingMessage) {
    let text = "";
    for await (const chunk of request) text += chunk;
    const body = new URLSearchParams(text);
    const [kind, value] = (request.headers.authorization ?? "").split(" ");
    const basic = Buffer.from(kind === "Basic" ? value : "", "base64").toString();
    const [id, secret] = basic ? basic.split(":").map((part) => decodeURIComponent(part.replaceAll("+", " "))) : [body.get("client_id"), body.get("client_secret")]; // prettier-ignore
    if ((basic ? POSTED : BASIC).includes(at)) return [401, { error: "invalid_client" }] as const;
    if (id !== CLIENT || secret !== SECRET) return [401, { error: "invalid_client" }] as const;
    const code = body.get("code") ?? "";
    const known = codes.get(code);
    codes.delete(code);
    const verifier = body.get("code_verifier");
    const challenge = known?.asked.get("code_challenge") ?? null;
    const shown = verifier && createHash("sha256").update(verifier).digest("base64url");
    const good =
      known?.at === at &&
      body.get("grant_type") === "authorization_code" &&
      body.get("redirect_uri") === known.asked.get("redirect_uri") &&
      shown === challenge;
    if (!good) return [400, { error: "invalid_grant" }] as const;
    const access_token = `${at}-${randomUUID()}`;
    tokens.set(access_token, known.person);
    const nonce = known.asked.get("nonce") ?? undefined;
    const answer = {
      ...{ access_token, refresh_token: "for later", token_type: "bearer" },
      ...(at === "workos" && { profile: describe("/workos", known.person) }),
    };
    if (!issuers[at]) return [200, answer] as const;
    const digest = createHash("sha256").update(access_token).digest().subarray(0, 16);
    const claims = { nonce, at_hash: digest.toString("base64url") };
    return [200, { ...answer, id_token: idToken(known.person, claims, at) }] as const;
  }

  /** The secret of every token Twitter gave, and whose each is. */
  const signed = new Map<string, { secret: string; person?: Person; asked: URLSearchParams }>();
  /** Every request to it is signed, with the secret of what it brings. */
  async function twitter(request: IncomingMessage, address: URL) {
    const own = [...(request.headers.authorization ?? "").matchAll(/(\w+)="([^"]*)"/g)];
    const said = new Map(own.map(([, name, value]) => [name, decodeURIComponent(value)]));
    const escape = (text: string) =>
      encodeURIComponent(text).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`); // prettier-ignore
    const signature = said.get("oauth_signature");
    said.delete("oauth_signature");
    const all = [...said, ...address.searchParams].map((pair) => pair.map(escape).join("="));
    const base = [request.method!, `${address.origin}${address.pathname}`, all.sort().join("&")];
    const known = signed.get(said.get("oauth_token") ?? "");
    const verifies = (secret: string) =>
      createHmac("sha1", `${escape(SECRET)}&${escape(secret)}`)
        .update(base.map(escape).join("&"))
        .digest("base64") === signature;
    // GoTrue forgets the first secret, and Twitter does not mind.
    if (
      said.get("oauth_consumer_key") !== CLIENT ||
      !(verifies(known?.secret ?? "") || verifies(""))
    )
      return [401, { errors: [{ code: 32 }] }] as const;
    const give = (person?: Person, asked = new URLSearchParams()) => {
      const [token, secret] = [`twitter-${randomUUID()}`, randomUUID()];
      signed.set(token, { secret, person, asked });
      return [200, new URLSearchParams({ oauth_token: token, oauth_token_secret: secret })] as const; // prettier-ignore
    };
    switch (address.pathname) {
      case "/twitter/oauth/request_token":
        return give(undefined, new URLSearchParams({ back: said.get("oauth_callback")! }));
      case "/twitter/oauth/access_token": {
        const code = codes.get(said.get("oauth_verifier") ?? "");
        return code ? give(code.person) : ([401, {}] as const);
      }
      default:
        return known?.person ? ([200, describe(address.pathname, known.person)] as const) : ([401, {}] as const); // prettier-ignore
    }
  }

  /** What each says of whoever a token belongs to. */
  function describe(path: string, { id, name, email, verified = false }: Person): unknown {
    const picture = `${url}/${id}.png`;
    switch (path) {
      case "/github/api/v3/user":
        return { id: Number(id), login: name.toLowerCase(), name, email: null, avatar_url: `${url}/${id}.png` }; // prettier-ignore
      case "/github/api/v3/user/emails":
        return email ? [{ email: `old-${email}`, verified: false, primary: false }, { email, verified, primary: true }] : []; // prettier-ignore
      case "/bitbucket/2.0/user":
        return { uuid: `{${id}}`, display_name: name, avatar: { href: picture } };
      case "/bitbucket/2.0/user/emails":
        return { values: [{ email: `old-${email}`, is_primary: false, is_confirmed: false }, { email, is_primary: true, is_confirmed: verified }] }; // prettier-ignore
      case "/figma/v1/me":
        return { id, email, handle: name, img_url: picture };
      case "/fly/oauth/token/info":
        return { resource_owner_id: "own", user_id: id, user_name: name, email, organizations: [{ id: "o", role: "admin", more: 1 }], scope: ["read"], application: { uid: "a" }, expires_in: 60, created_at: 7 }; // prettier-ignore
      case "/kakao/v2/user/me":
        return { id: Number(id), kakao_account: { profile: { nickname: name, profile_image_url: picture }, email, is_email_valid: true, is_email_verified: verified } }; // prettier-ignore
      case "/linkedin/v2/me": {
        const preferredLocale = { country: "US", language: "en" };
        const part = (text: string) => ({ localized: { en_US: text }, preferredLocale });
        const elements = [{ identifiers: [{ identifier: picture }] }];
        return { id, firstName: part(name), lastName: part("Smith"), profilePicture: { "displayImage~": { elements } } }; // prettier-ignore
      }
      case "/linkedin/v2/emailAddress":
        return { elements: [{ handle: "urn", "handle~": { emailAddress: email } }] };
      case "/notion/v1/users/me":
        return { bot: { owner: { user: { id, name, avatar_url: picture, person: { email } } } } };
      case "/slack/api/openid.connect.userInfo":
      case "/slack_oidc/api/openid.connect.userInfo":
        return { "https://slack.com/user_id": id, "https://slack.com/team_id": "T1", email, email_verified: verified, name, picture }; // prettier-ignore
      case "/snapchat/v1/me":
        return { data: { me: { externalId: id, displayName: name, bitmoji: { avatar: picture, id: "b" }, email } } }; // prettier-ignore
      case "/spotify/me":
        return { id, display_name: name, email, images: [{ url: "small", height: 1, width: 1 }, { url: picture, height: 9, width: 9 }, { url: "same", height: 9, width: 9 }] }; // prettier-ignore
      case "/twitch/helix/users":
        return { data: [{ id, login: name.toLowerCase(), display_name: name, type: "", broadcaster_type: "partner", description: "Plays", profile_image_url: picture, offline_image_url: "", view_count: 3, email, created_at: "2020-01-01T00:00:00Z" }] }; // prettier-ignore
      case "/twitter/1.1/account/verify_credentials.json":
        return { id: Number(id), id_str: id, name, screen_name: name.toLowerCase(), profile_image_url_https: picture, email }; // prettier-ignore
      case "/workos":
        return { id, connection_id: "c", organization_id: "o", connection_type: "GoogleOAuth", email, first_name: name, last_name: "Smith" }; // prettier-ignore
      case "/x/2/users/me":
        return { data: { id, name, username: name.toLowerCase(), confirmed_email: email, profile_image_url: picture, url: "https://gil.test", created_at: "2020" } }; // prettier-ignore
      case "/zoom/v2/users/me":
        return { id, first_name: name, last_name: "Smith", email, verified: Number(verified), login_type: "100", login_types: [100], pic_url: picture }; // prettier-ignore
      case "/gitlab/api/v4/user":
        return { id: Number(id), name, email, avatar_url: `${url}/${id}.png`, confirmed_at: verified ? "2020-01-01" : null }; // prettier-ignore
      case "/gitlab/api/v4/user/emails":
        return [{ id: 1, email: `other-${email}` }];
      case "/discord/api/users/@me":
        return { id, username: name, discriminator: "0007", global_name: `${name}!`, avatar: "a_1", email, verified }; // prettier-ignore
      case "/facebook/me":
        return { id, email, first_name: name, last_name: "Smith", name, picture: { data: { url: `${url}/${id}.png` } } }; // prettier-ignore
      case "/plain/userinfo":
        return { sub: id, name, nickname: "G", email, email_verified: verified, groups: ["staff"], secret: "x" }; // prettier-ignore
      case "/keycloak/protocol/openid-connect/userinfo":
        return { sub: id, name, email, email_verified: verified, groups: ["staff"] };
    }
  }

  async function answer(request: IncomingMessage, response: ServerResponse) {
    const address = new URL(request.url!, url);
    const { pathname, searchParams } = address;
    const json = (status: number, body: unknown) => {
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
    };
    const at = pathname.split("/")[1];
    if (pathname === AUTHORIZE.twitter) {
      // It is told nothing of whom to expect.
      const [token, person] = [searchParams.get("oauth_token")!, [...people.values()].at(-1)!];
      const code = randomUUID();
      codes.set(code, { asked: searchParams, person, at });
      const back = new URL(signed.get(token)!.asked.get("back")!);
      back.searchParams.set("oauth_token", token);
      back.searchParams.set("oauth_verifier", code);
      return response.writeHead(302, { Location: back.href }).end();
    }
    if (at === "twitter") {
      const [status, body] = await twitter(request, address);
      if (!(body instanceof URLSearchParams)) return json(status, body);
      response.writeHead(status, { "Content-Type": "application/x-www-form-urlencoded" });
      return response.end(body.toString());
    }
    if (pathname === AUTHORIZE[at]) {
      asked = searchParams;
      if (asked.get("client_id") !== CLIENT || asked.get("response_type") !== "code")
        return json(400, { error: "invalid_request" });
      const person = people.get(asked.get("login_hint") ?? "");
      if (person) return response.writeHead(302, { Location: leave(at, person) }).end();
      // A page for a browser, as the real ones show.
      const links = [...people.values()].map((person) => `<a href="${leave(at, person)}">Continue as ${person.name}</a>`); // prettier-ignore
      response.writeHead(200, { "Content-Type": "text/html" });
      return response.end(`<title>Acme</title><h1>Acme</h1>${links.join("<br>")}`);
    }
    if (pathname === TOKEN[at]) {
      const [status, body] = await trade(at, request);
      return json(status, body);
    }
    if (pathname === `${issuers[at]}/.well-known/openid-configuration`)
      return json(200, {
        issuer: issuer(at),
        authorization_endpoint: `${url}${AUTHORIZE[at]}`,
        token_endpoint: `${url}${TOKEN[at]}`,
        jwks_uri: `${url}/jwks`,
        id_token_signing_alg_values_supported: ["RS256"],
      });
    if (pathname === "/jwks") return json(200, { keys: [jwk] });
    // Chrome asks every site for one.
    if (pathname === "/favicon.ico") return void response.writeHead(204).end();
    const person = tokens.get((request.headers.authorization ?? "").replace("Bearer ", ""));
    if (!person) return json(401, { message: "Bad credentials" });
    const wants = { notion: "notion-version", twitch: "client-id" }[at];
    if (wants && !request.headers[wants]) return json(400, { message: `${wants} is missing` });
    const body = describe(pathname, person);
    json(body ? 200 : 404, body ?? {});
  }

  const server = createServer((request, response) => void answer(request, response));
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  return {
    url,
    issuer: issuer("acme"),
    idToken,
    /** Somebody with an account there; send them as `login_hint`. */
    add(person: Partial<Person> = {}): Person {
      const id = String(Math.floor(Math.random() * 1e12));
      const whole = { id, name: "Gil", email: `${randomUUID()}@example.test`, verified: true, ...person }; // prettier-ignore
      people.set(whole.id, whole);
      return whole;
    },
    get asked() {
      return asked;
    },
    stop() {
      server.closeAllConnections();
      server.close();
    },
  };
}
