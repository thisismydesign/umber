// Every provider people sign in with, at one address: each in the dialect of the real one, below a path of its own.
// Strict where they are: a code is good once, for the client, address and secret it was asked with.

import { createHash, createSign, generateKeyPairSync, randomUUID } from "node:crypto";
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

/** Below these paths; `acme` is any OpenID issuer. */
const AUTHORIZE: Record<string, string> = {
  acme: "/acme/authorize",
  azure: "/azure/oauth2/v2.0/authorize",
  discord: "/discord/api/oauth2/authorize",
  facebook: "/facebook/dialog/oauth",
  github: "/github/login/oauth/authorize",
  gitlab: "/gitlab/oauth/authorize",
  keycloak: "/keycloak/protocol/openid-connect/auth",
};
const TOKEN: Record<string, string> = {
  acme: "/acme/token",
  azure: "/azure/oauth2/v2.0/token",
  discord: "/discord/api/oauth2/token",
  facebook: "/facebook/oauth/access_token",
  github: "/github/login/oauth/access_token",
  gitlab: "/gitlab/oauth/token",
  keycloak: "/keycloak/protocol/openid-connect/token",
};
const issuers: Record<string, string> = { acme: "/acme", azure: "/azure/v2.0" };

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
    const answer = { access_token, refresh_token: "for later", token_type: "bearer" };
    if (!issuers[at]) return [200, answer] as const;
    const digest = createHash("sha256").update(access_token).digest().subarray(0, 16);
    const claims = { nonce, at_hash: digest.toString("base64url") };
    return [200, { ...answer, id_token: idToken(known.person, claims, at) }] as const;
  }

  /** What each says of whoever a token belongs to. */
  function describe(path: string, { id, name, email, verified = false }: Person): unknown {
    switch (path) {
      case "/github/api/v3/user":
        return { id: Number(id), login: name.toLowerCase(), name, email: null, avatar_url: `${url}/${id}.png` }; // prettier-ignore
      case "/github/api/v3/user/emails":
        return email ? [{ email: `old-${email}`, verified: false, primary: false }, { email, verified, primary: true }] : []; // prettier-ignore
      case "/gitlab/api/v4/user":
        return { id: Number(id), name, email, avatar_url: `${url}/${id}.png`, confirmed_at: verified ? "2020-01-01" : null }; // prettier-ignore
      case "/gitlab/api/v4/user/emails":
        return [{ id: 1, email: `other-${email}` }];
      case "/discord/api/users/@me":
        return { id, username: name, discriminator: "0007", global_name: `${name}!`, avatar: "a_1", email, verified }; // prettier-ignore
      case "/facebook/me":
        return { id, email, first_name: name, last_name: "Smith", name, picture: { data: { url: `${url}/${id}.png` } } }; // prettier-ignore
      case "/keycloak/protocol/openid-connect/userinfo":
        return { sub: id, name, email, email_verified: verified, groups: ["staff"] };
    }
  }

  async function answer(request: IncomingMessage, response: ServerResponse) {
    const { pathname, searchParams } = new URL(request.url!, url);
    const json = (status: number, body: unknown) => {
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(body));
    };
    const at = pathname.split("/")[1];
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
