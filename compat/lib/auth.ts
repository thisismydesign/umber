// Auth's settings in the variables of either service, and one suite run against both.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe } from "node:test";
import { type AuthError, createClient } from "@supabase/supabase-js";
import pg from "pg";
import { HOOK_SECRET, type Hooks, startHooks } from "./hooks.ts";
import { type MailServer, startMail } from "./mail.ts";
import { CLIENT, type Provider, SECRET, startProvider } from "./provider.ts";
import { type Backend, JWT_SECRET, type Stack, freePort, start } from "./stack.ts";

export type Template = { subject: string; body: string };
export type AuthSettings = {
  signup?: boolean;
  anonymous?: boolean;
  /** Old sessions need a code from the mail to change a password. */
  securePasswordChange?: boolean;
  /** Both allowed unless told otherwise. */
  totp?: { enroll: boolean; verify: boolean };
  /** Who else vouches for people, by name; `custom:acme` is any OpenID issuer. */
  providers?: string[];
  /** Each as a function in `public` by the same name, or over HTTP. */
  hooks?: Partial<Record<Hook, "postgres" | "http">>;
  /** As `supabase gen signing-key` makes them. */
  keys?: object[];
  /** People may add providers to an account they are signed in to. */
  linking?: boolean;
  mail?: {
    autoconfirm?: boolean;
    /** Seconds between two mails to one user. */
    frequency?: number;
    perHour?: number;
    /** A change of address needs both addresses to agree; GoTrue's default. */
    doubleConfirm?: boolean;
    /** By name, such as `confirmation`. */
    templates?: Record<string, Template>;
  };
  /** Whatever only one of them needs. */
  gotrue?: Record<string, string>;
  ferrumbase?: Record<string, string>;
};

type Services = {
  mail: MailServer;
  directory: string;
  pages: string;
  provider: Provider;
  hooks: Hooks;
  url: string;
};

export type Hook =
  | "custom_access_token"
  | "send_email"
  | "before_user_created"
  | "mfa_verification_attempt"
  | "password_verification_attempt";
/** The secret as a key, without which the others do not take what it signed, such as the gateway's own tokens. */
const SHARED = {
  ...{ kty: "oct", alg: "HS256", kid: "shared", key_ops: ["verify"] },
  k: Buffer.from(JWT_SECRET).toString("base64url"),
};
/** What PostgREST needs of `keys`. */
const verifying = (keys: any[]) =>
  JSON.stringify({ keys: [...keys.map(({ d, p, q, dp, dq, qi, ...key }) => key), { ...SHARED, kid: undefined }] }); // prettier-ignore
const hookAt = (name: string, kind: "postgres" | "http", at: Services) =>
  kind === "http" ? `${at.hooks.url}/${name}` : `pg-functions://postgres/public/${name}`;

function ferrumbase(
  {
    signup,
    mail,
    anonymous,
    securePasswordChange,
    totp,
    providers,
    linking,
    hooks,
    keys,
    ...own
  }: AuthSettings,
  at: Services,
) {
  const env: Record<string, string> = {
    FERRUMBASE_ENABLE_SIGNUP: String(signup ?? false),
    FERRUMBASE_ENABLE_ANONYMOUS: String(anonymous ?? false),
    FERRUMBASE_SECURE_PASSWORD_CHANGE: String(securePasswordChange ?? false),
    FERRUMBASE_MFA_TOTP_ENROLL: String(totp?.enroll ?? true),
    FERRUMBASE_MFA_TOTP_VERIFY: String(totp?.verify ?? true),
    FERRUMBASE_ENABLE_MANUAL_LINKING: String(linking ?? false),
    FERRUMBASE_OAUTH_PROVIDERS: (providers ?? []).join(),
  };
  for (const provider of providers ?? []) {
    const name = `FERRUMBASE_OAUTH_${provider.replace(":", "_").toUpperCase()}`;
    env[`${name}_CLIENT_ID`] = CLIENT;
    env[`${name}_CLIENT_SECRET`] = SECRET;
    env[`${name}_URL`] = `${at.provider.url}/${provider.replace("custom:", "")}`;
  }
  for (const [name, kind] of Object.entries(hooks ?? {})) {
    env[`FERRUMBASE_HOOK_${name.toUpperCase()}`] = hookAt(name, kind, at);
    if (kind === "http") env[`FERRUMBASE_HOOK_${name.toUpperCase()}_SECRETS`] = HOOK_SECRET;
  }
  if (keys) env.FERRUMBASE_JWT_KEYS = JSON.stringify(keys);
  if (mail) {
    env.FERRUMBASE_SMTP_URL = `smtp://127.0.0.1:${at.mail.port}?tls=none`;
    env.FERRUMBASE_MAIL_FROM = "Compat Ünit <noreply@example.test>";
    env.FERRUMBASE_MAIL_AUTOCONFIRM = String(mail.autoconfirm ?? false);
    env.FERRUMBASE_MAIL_FREQUENCY = String(mail.frequency ?? 1);
    env.FERRUMBASE_MAIL_RATE_LIMIT = String(mail.perHour ?? 1000);
    env.FERRUMBASE_MAIL_DOUBLE_CONFIRM = String(mail.doubleConfirm ?? true);
    if (mail.templates) env.FERRUMBASE_MAIL_TEMPLATES = at.directory;
  }
  return { ...env, ...own.ferrumbase };
}

function gotrue(
  {
    signup,
    mail,
    anonymous,
    securePasswordChange,
    totp,
    providers,
    linking,
    hooks,
    keys,
    ...own
  }: AuthSettings,
  at: Services,
) {
  const env: Record<string, string> = {
    GOTRUE_DISABLE_SIGNUP: String(!signup),
    GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED: String(anonymous ?? false),
    GOTRUE_SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION: String(securePasswordChange ?? false),
    GOTRUE_MFA_TOTP_ENROLL_ENABLED: String(totp?.enroll ?? true),
    GOTRUE_MFA_TOTP_VERIFY_ENABLED: String(totp?.verify ?? true),
    GOTRUE_SECURITY_MANUAL_LINKING_ENABLED: String(linking ?? false),
  };
  for (const provider of providers ?? []) {
    const name = `GOTRUE_EXTERNAL_${provider.toUpperCase()}`;
    // It keeps others in its database; see `introduce`.
    if (provider.startsWith("custom:")) continue;
    env[`${name}_ENABLED`] = "true";
    env[`${name}_CLIENT_ID`] = CLIENT;
    env[`${name}_SECRET`] = SECRET;
    env[`${name}_REDIRECT_URI`] = `${at.url}/auth/v1/callback`;
    env[`${name}_URL`] = `${at.provider.url}/${provider}`;
  }
  for (const [name, kind] of Object.entries(hooks ?? {})) {
    const hook = `GOTRUE_HOOK_${name.toUpperCase()}`;
    env[`${hook}_ENABLED`] = "true";
    env[`${hook}_URI`] = hookAt(name, kind, at);
    if (kind === "http") env[`${hook}_SECRETS`] = HOOK_SECRET;
  }
  if (keys) env.GOTRUE_JWT_KEYS = JSON.stringify([...keys, SHARED]);
  if (mail) {
    env.GOTRUE_SMTP_HOST = "127.0.0.1";
    env.GOTRUE_SMTP_PORT = String(at.mail.port);
    env.GOTRUE_SMTP_ADMIN_EMAIL = "noreply@example.test";
    env.GOTRUE_SMTP_SENDER_NAME = "Compat Ünit";
    // It takes none at all for a minute.
    env.GOTRUE_SMTP_MAX_FREQUENCY = `${(mail.frequency ?? 1) * 1000 || 1}ms`;
    env.GOTRUE_MAILER_AUTOCONFIRM = String(mail.autoconfirm ?? false);
    env.GOTRUE_RATE_LIMIT_EMAIL_SENT = String(mail.perHour ?? 1000);
    env.GOTRUE_MAILER_OTP_EXP = "3600";
    env.GOTRUE_MAILER_SECURE_EMAIL_CHANGE_ENABLED = String(mail.doubleConfirm ?? true);
    for (const [name, { subject }] of Object.entries(mail.templates ?? {})) {
      env[`GOTRUE_MAILER_SUBJECTS_${name.toUpperCase()}`] = subject;
      env[`GOTRUE_MAILER_TEMPLATES_${name.toUpperCase()}`] = `${at.pages}/${name}`;
    }
  }
  return { ...env, ...own.gotrue };
}

const options = { auth: { persistSession: false, autoRefreshToken: false } };

/** What a suite works with, once it runs. */
export class Bench {
  stack!: Stack;
  provider!: Provider;
  hooks!: Hooks;
  mail!: MailServer;
  onGotrue: boolean;

  constructor(backend: Backend) {
    this.onGotrue = backend === "gotrue_postgrest";
  }

  client(auth = {}) {
    const all = { auth: { ...options.auth, ...auth } };
    return createClient(this.stack.url, this.stack.publishableKey, all);
  }

  get admin() {
    return createClient(this.stack.url, this.stack.secretKey, options).auth.admin;
  }

  /** A request to Auth without the client library. */
  async post(path: string, body: unknown, headers: Record<string, string> = {}) {
    const answer = await fetch(`${this.stack.url}/auth/v1${path}`, {
      method: "POST",
      headers: { apikey: this.stack.publishableKey, ...headers },
      body: JSON.stringify(body),
    });
    return { status: answer.status, body: (await answer.json()) as any };
  }

  /** Straight to the database, for what only time would do. */
  async sql(statement: string, ...values: unknown[]) {
    const db = new pg.Client(this.stack.databaseUrl);
    await db.connect();
    return db.query(statement, values).finally(() => db.end());
  }

  anyEmail = (word = "ada") => `${word}-${randomUUID()}@example.test`;
}

/** Declares the same tests for GoTrue, which says what is right, and for this server. */
export function onBoth(name: string, settings: AuthSettings, tests: (bench: Bench) => void) {
  for (const backend of ["gotrue_postgrest", "native"] as const) {
    describe(`${name}, ${backend}`, () => {
      const bench = new Bench(backend);
      const directory = mkdtempSync(join(tmpdir(), "ferrumbase-templates-"));
      let pages: Server;
      before(async () => {
        bench.mail = await startMail();
        bench.provider = await startProvider();
        bench.hooks = await startHooks();
        const at = await freePort();
        const templates = settings.mail?.templates ?? {};
        for (const [name, { subject, body }] of Object.entries(templates)) {
          writeFileSync(join(directory, `${name}.subject.txt`), `${subject}\n`);
          writeFileSync(join(directory, `${name}.html`), body);
        }
        pages = createServer((request, response) => {
          response.end(templates[request.url!.slice(1)]?.body);
        });
        await new Promise<void>((done) => pages.listen(0, "127.0.0.1", done));
        const { port } = pages.address() as { port: number };
        const services = {
          ...{ mail: bench.mail, provider: bench.provider, hooks: bench.hooks, directory },
          ...{ pages: `http://127.0.0.1:${port}`, url: `http://127.0.0.1:${at}` },
        };
        bench.stack = await start(backend, {
          env: ferrumbase(settings, services),
          gotrue: gotrue(settings, services),
          jwks: settings.keys && verifying(settings.keys),
          port: at,
        });
        if (settings.providers?.includes("custom:acme") && bench.onGotrue) await introduce(bench);
      });
      after(async () => {
        await bench.stack?.stop();
        pages.closeAllConnections();
        pages.close();
        await bench.mail.stop();
        bench.provider.stop();
        bench.hooks.stop();
        rmSync(directory, { recursive: true });
      });
      tests(bench);
    });
  }
}

/** GoTrue wants `https` of an issuer, which a test has no certificate for. */
async function introduce(bench: Bench) {
  await bench.sql(
    "alter table auth.custom_oauth_providers drop constraint custom_oauth_providers_oidc_issuer_https",
  );
  await bench.sql(
    `insert into auth.custom_oauth_providers (provider_type, identifier, name, client_id, client_secret, issuer, scopes)
     values ('oidc', 'custom:acme', 'Acme', $1, $2, $3, '{email,profile}')`,
    ...[CLIENT, SECRET, bench.provider.issuer],
  );
}

export const refusal = (error: AuthError | null) => [error?.status, error?.code];

/** Opens a link as a browser does, and reads what it is told on the way back: in the fragment, or `asked` in the query. */
export async function open(link: URL) {
  const { status, headers } = await fetch(link, { redirect: "manual" });
  assert.equal(status, 303);
  const [address, fragment] = headers.get("location")!.split("#");
  return {
    address,
    asked: Object.fromEntries(new URL(address).searchParams),
    told: Object.fromEntries(new URLSearchParams(fragment)),
  };
}
