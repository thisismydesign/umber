// The backend under test, as an application would reach it.

import { randomUUID } from "node:crypto";
import { createClient } from "@supabase/supabase-js";

export { claims } from "./claims.ts";
export { S3_KEY } from "./stack.ts";

const required = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`Run through compat/run.ts: ${name} is not set`);
  return value;
};

export const BACKEND = required("COMPAT_BACKEND");
export const URL_ = required("COMPAT_URL");
export const PUBLISHABLE_KEY = required("COMPAT_PUBLISHABLE_KEY");
export const SECRET_KEY = required("COMPAT_SECRET_KEY");
/** Supabase's S3 protocol knows only the publishable key's predecessor. */
export const ANON_KEY = process.env.COMPAT_ANON_KEY ?? PUBLISHABLE_KEY;
export const PASSWORD = "a long password";

/** Where Ferrumbase differs from the local stack on purpose; docs/compatibility.md says why. */
export const onSupabase = BACKEND === "supabase";

/** The same address for the database, or for whoever makes requests for it. */
export const INSIDE_URL = process.env.COMPAT_INSIDE_URL ?? (onSupabase ? "http://kong:8000" : URL_);

const options = { auth: { persistSession: false, autoRefreshToken: false } };
export const client = () => createClient(URL_, PUBLISHABLE_KEY, options);
export const admin = createClient(URL_, SECRET_KEY, options);

/** A new account, signed in with its password. */
export async function newUser() {
  const email = `${randomUUID()}@example.test`;
  const made = await admin.auth.admin.createUser({
    email,
    password: PASSWORD,
    email_confirm: true,
  });
  if (made.error) throw made.error;
  const db = client();
  const { data, error } = await db.auth.signInWithPassword({ email, password: PASSWORD });
  if (error) throw error;
  return { id: made.data.user.id, email, db, session: data.session };
}

type Init = {
  method?: string;
  headers?: Record<string, string>;
  /** The caller's session; without one the key decides. */
  token?: string;
  key?: string | null;
  json?: unknown;
  body?: BodyInit;
};

/** A request as an agent makes it, without the client library. */
export async function http(path: string, init: Init = {}) {
  const headers = new Headers(init.headers);
  if (init.key !== null) headers.set("apikey", init.key ?? PUBLISHABLE_KEY);
  if (init.token) headers.set("Authorization", `Bearer ${init.token}`);
  if (init.json !== undefined) headers.set("Content-Type", "application/json");
  const response = await fetch(path.startsWith("http") ? path : `${URL_}${path}`, {
    method: init.method ?? (init.json === undefined && !init.body ? "GET" : "POST"),
    headers,
    body: init.json === undefined ? init.body : JSON.stringify(init.json),
    redirect: "manual",
  });
  const text = await response.text();
  let body: any = text;
  try {
    body = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: response.status, headers: response.headers, body, text };
}
