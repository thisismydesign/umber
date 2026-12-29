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
import { type Gateway, SMS, type SmsServer, startSms } from "./sms.ts";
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
  /** Phones, and who sends to them; without `by` nobody does. */
  sms?: {
    by?: Gateway;
    autoconfirm?: boolean;
    /** Seconds between two messages to one user. */
    frequency?: number;
    perHour?: number;
    template?: string;
    /** Codes that some numbers always get, without a message. */
    test?: Record<string, string>;
    /** As a second factor, too. */
    factor?: boolean;
  };
  /** Asks for passwords that others have lost; `closed` refuses all of them while nobody answers. */
  leaks?: "open" | "closed";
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
    /** People hear by mail of what changes about their account. */
    notices?: boolean;
    /** By name, such as `confirmation`. */
    templates?: Record<string, Template>;
  };
  /** Whatever only one of them needs. */
  gotrue?: Record<string, string>;
  umber?: Record<string, string>;
};

type Services = {
  mail: MailServer;
  directory: string;
  pages: string;
  provider: Provider;
  hooks: Hooks;
  sms?: SmsServer;
  url: string;
};

/** Changes to an account that its owner may be told of. */
export const NOTICES = [
  ...["password_changed", "email_changed", "phone_changed", "identity_linked"],
  ...["identity_unlinked", "mfa_factor_enrolled", "mfa_factor_unenrolled"],
];

export type Hook =
  | "custom_access_token"
  | "send_email"
  | "send_sms"
  | "before_user_created"
  | "after_user_created"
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
const pairs = (all: Record<string, string>, between: string) =>
  Object.entries(all)
    .map((pair) => pair.join(between))
    .join();
const hookAt = (name: string, kind: "postgres" | "http", at: Services) =>
  kind === "http" ? `${at.hooks.url}/${name}` : `pg-functions://postgres/public/${name}`;

function umber(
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
    sms,
    leaks,
    ...own
  }: AuthSettings,
  at: Services,
) {
  const env: Record<string, string> = {
    UMBER_ENABLE_SIGNUP: String(signup ?? false),
    UMBER_ENABLE_ANONYMOUS: String(anonymous ?? false),
    UMBER_SECURE_PASSWORD_CHANGE: String(securePasswordChange ?? false),
    UMBER_MFA_TOTP_ENROLL: String(totp?.enroll ?? true),
    UMBER_MFA_TOTP_VERIFY: String(totp?.verify ?? true),
    UMBER_ENABLE_MANUAL_LINKING: String(linking ?? false),
    UMBER_OAUTH_PROVIDERS: (providers ?? []).join(),
  };
  for (const provider of providers ?? []) {
    const name = `UMBER_OAUTH_${provider.replace(":", "_").toUpperCase()}`;
    env[`${name}_CLIENT_ID`] = CLIENT;
    env[`${name}_CLIENT_SECRET`] = SECRET;
    env[`${name}_URL`] = `${at.provider.url}/${provider.replace("custom:", "")}`;
  }
  if (sms) {
    env.UMBER_SMS_AUTOCONFIRM = String(sms.autoconfirm ?? false);
    env.UMBER_SMS_FREQUENCY = String(sms.frequency ?? 1);
    env.UMBER_SMS_RATE_LIMIT = String(sms.perHour ?? 1000);
    // GoTrue has no such limit.
    env.UMBER_SMS_NUMBER_LIMIT = "0";
    env.UMBER_SMS_TEST_OTP = pairs(sms.test ?? {}, "=");
    env.UMBER_MFA_PHONE_ENROLL = env.UMBER_MFA_PHONE_VERIFY = String(sms.factor ?? false);
    if (sms.template) env.UMBER_SMS_TEMPLATE = sms.template;
    if (sms.by) {
      env.UMBER_SMS_PROVIDER = sms.by;
      if (!["messagebird", "textlocal"].includes(sms.by)) env.UMBER_SMS_ACCOUNT = SMS.account;
      env.UMBER_SMS_SECRET = SMS.secret;
      env.UMBER_SMS_FROM = SMS.from;
      env.UMBER_SMS_URL = at.sms!.url;
    }
  }
  if (leaks) {
    env.UMBER_LEAKED_PASSWORDS = leaks === "closed" ? "fail_closed" : "true";
    env.UMBER_LEAKED_PASSWORDS_URL = at.sms!.url;
  }
  for (const [name, kind] of Object.entries(hooks ?? {})) {
    env[`UMBER_HOOK_${name.toUpperCase()}`] = hookAt(name, kind, at);
    if (kind === "http") env[`UMBER_HOOK_${name.toUpperCase()}_SECRETS`] = HOOK_SECRET;
  }
  if (keys) env.UMBER_JWT_KEYS = JSON.stringify(keys);
  if (mail) {
    env.UMBER_SMTP_URL = `smtp://127.0.0.1:${at.mail.port}?tls=none`;
    env.UMBER_MAIL_FROM = "Compat Ünit <noreply@example.test>";
    env.UMBER_MAIL_AUTOCONFIRM = String(mail.autoconfirm ?? false);
    env.UMBER_MAIL_FREQUENCY = String(mail.frequency ?? 1);
    env.UMBER_MAIL_RATE_LIMIT = String(mail.perHour ?? 1000);
    env.UMBER_MAIL_DOUBLE_CONFIRM = String(mail.doubleConfirm ?? true);
    if (mail.notices) env.UMBER_MAIL_NOTIFICATIONS = "all";
    if (mail.templates) env.UMBER_MAIL_TEMPLATES = at.directory;
  }
  return { ...env, ...own.umber };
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
    sms,
    leaks,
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
  if (sms) {
    env.GOTRUE_EXTERNAL_PHONE_ENABLED = "true";
    env.GOTRUE_SMS_AUTOCONFIRM = String(sms.autoconfirm ?? false);
    env.GOTRUE_SMS_MAX_FREQUENCY = `${(sms.frequency ?? 1) * 1000 || 1}ms`;
    env.GOTRUE_MFA_PHONE_MAX_FREQUENCY = env.GOTRUE_SMS_MAX_FREQUENCY;
    env.GOTRUE_RATE_LIMIT_SMS_SENT = String(sms.perHour ?? 1000);
    env.GOTRUE_SMS_TEST_OTP = pairs(sms.test ?? {}, ":");
    env.GOTRUE_MFA_PHONE_ENROLL_ENABLED = String(sms.factor ?? false);
    env.GOTRUE_MFA_PHONE_VERIFY_ENABLED = String(sms.factor ?? false);
    if (sms.template) env.GOTRUE_SMS_TEMPLATE = sms.template;
    if (sms.by) env.GOTRUE_SMS_PROVIDER = sms.by;
    for (const name of ["TWILIO", "TWILIO_VERIFY"]) {
      env[`GOTRUE_SMS_${name}_ACCOUNT_SID`] = SMS.account;
      env[`GOTRUE_SMS_${name}_AUTH_TOKEN`] = SMS.secret;
      env[`GOTRUE_SMS_${name}_MESSAGE_SERVICE_SID`] = SMS.from;
    }
    env.GOTRUE_SMS_MESSAGEBIRD_ACCESS_KEY = SMS.secret;
    env.GOTRUE_SMS_MESSAGEBIRD_ORIGINATOR = SMS.from;
    env.GOTRUE_SMS_VONAGE_API_KEY = SMS.account;
    env.GOTRUE_SMS_VONAGE_API_SECRET = SMS.secret;
    env.GOTRUE_SMS_VONAGE_FROM = SMS.from;
    env.GOTRUE_SMS_TEXTLOCAL_API_KEY = SMS.secret;
    env.GOTRUE_SMS_TEXTLOCAL_SENDER = SMS.from;
  }
  if (leaks) {
    env.GOTRUE_PASSWORD_HIBP_ENABLED = "true";
    env.GOTRUE_PASSWORD_HIBP_FAIL_CLOSED = String(leaks === "closed");
  }
  if (at.sms) {
    env.HTTPS_PROXY = at.sms.url;
    env.SSL_CERT_FILE = at.sms.certificate;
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
    for (const notice of mail.notices ? NOTICES : []) {
      env[`GOTRUE_MAILER_NOTIFICATIONS_${notice.toUpperCase()}_ENABLED`] = "true";
    }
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
  sms!: SmsServer;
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
    return { status: answer.status, headers: answer.headers, body: (await answer.json()) as any };
  }

  /** What no client library has a call for. */
  async changeFactor(user: string, factor: string, body: object) {
    const { url, secretKey } = this.stack;
    const answer = await fetch(`${url}/auth/v1/admin/users/${user}/factors/${factor}`, {
      method: "PUT",
      headers: { apikey: secretKey, authorization: `Bearer ${secretKey}` },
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

  /** In a range that is nobody's. */
  anyPhone = () => `1555${String(Math.floor(Math.random() * 1e7)).padStart(7, "0")}`;
  anyEmail = (word = "ada") => `${word}-${randomUUID()}@example.test`;
}

/** Declares the same tests for GoTrue, which says what is right, and for this server. */
export function onBoth(name: string, settings: AuthSettings, tests: (bench: Bench) => void) {
  for (const backend of ["gotrue_postgrest", "native"] as const) {
    describe(`${name}, ${backend}`, () => {
      const bench = new Bench(backend);
      const directory = mkdtempSync(join(tmpdir(), "umber-templates-"));
      let pages: Server;
      before(async () => {
        bench.mail = await startMail();
        bench.provider = await startProvider();
        bench.hooks = await startHooks();
        if (settings.sms || settings.leaks) bench.sms = await startSms();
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
          ...{
            mail: bench.mail,
            provider: bench.provider,
            hooks: bench.hooks,
            sms: bench.sms,
            directory,
          },
          ...{ pages: `http://127.0.0.1:${port}`, url: `http://127.0.0.1:${at}` },
        };
        bench.stack = await start(backend, {
          env: umber(settings, services),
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
        bench.sms?.stop();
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
