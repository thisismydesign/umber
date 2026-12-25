// Auth's settings in the variables of either service, and one suite run against both.

import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe } from "node:test";
import { createClient } from "@supabase/supabase-js";
import { type MailServer, startMail } from "./mail.ts";
import { type Backend, type Stack, start } from "./stack.ts";

export type Template = { subject: string; body: string };
export type AuthSettings = {
  signup?: boolean;
  mail?: {
    autoconfirm?: boolean;
    /** Seconds between two mails to one user. */
    frequency?: number;
    perHour?: number;
    /** By name, such as `confirmation`. */
    templates?: Record<string, Template>;
  };
  /** Whatever only one of them needs. */
  gotrue?: Record<string, string>;
  ferrumbase?: Record<string, string>;
};

type Services = { mail: MailServer; directory: string; pages: string };

function ferrumbase({ signup, mail, ...own }: AuthSettings, at: Services) {
  const env: Record<string, string> = { FERRUMBASE_ENABLE_SIGNUP: String(signup ?? false) };
  if (mail) {
    env.FERRUMBASE_SMTP_URL = `smtp://127.0.0.1:${at.mail.port}?tls=none`;
    env.FERRUMBASE_MAIL_FROM = "Compat Ünit <noreply@example.test>";
    env.FERRUMBASE_MAIL_AUTOCONFIRM = String(mail.autoconfirm ?? false);
    env.FERRUMBASE_MAIL_FREQUENCY = String(mail.frequency ?? 1);
    env.FERRUMBASE_MAIL_RATE_LIMIT = String(mail.perHour ?? 1000);
    if (mail.templates) env.FERRUMBASE_MAIL_TEMPLATES = at.directory;
  }
  return { ...env, ...own.ferrumbase };
}

function gotrue({ signup, mail, ...own }: AuthSettings, at: Services) {
  const env: Record<string, string> = { GOTRUE_DISABLE_SIGNUP: String(!signup) };
  if (mail) {
    env.GOTRUE_SMTP_HOST = "127.0.0.1";
    env.GOTRUE_SMTP_PORT = String(at.mail.port);
    env.GOTRUE_SMTP_ADMIN_EMAIL = "noreply@example.test";
    env.GOTRUE_SMTP_SENDER_NAME = "Compat Ünit";
    env.GOTRUE_SMTP_MAX_FREQUENCY = `${mail.frequency ?? 1}s`;
    env.GOTRUE_MAILER_AUTOCONFIRM = String(mail.autoconfirm ?? false);
    env.GOTRUE_RATE_LIMIT_EMAIL_SENT = String(mail.perHour ?? 1000);
    env.GOTRUE_MAILER_OTP_EXP = "3600";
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
        const at = { mail: bench.mail, directory, pages: `http://127.0.0.1:${port}` };
        bench.stack = await start(backend, {
          env: ferrumbase(settings, at),
          gotrue: gotrue(settings, at),
        });
      });
      after(async () => {
        await bench.stack?.stop();
        pages.closeAllConnections();
        pages.close();
        await bench.mail.stop();
        rmSync(directory, { recursive: true });
      });
      tests(bench);
    });
  }
}
