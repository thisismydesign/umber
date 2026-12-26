// Moves an application from Supabase to this server with scripts/import-from-supabase.sh, and looks for what it had:
// `node --test compat/import.test.ts`. Needs Docker, the Supabase CLI, psql, pg_dump and
// `scripts/fetch-services.sh`.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, test } from "node:test";
import { createClient } from "@supabase/supabase-js";
import pg from "pg";
import { letIn, settings } from "./lib/application.ts";
import { Authenticator } from "./lib/authenticator.ts";
import { type Stack, start } from "./lib/stack.ts";

const ROOT = resolve(import.meta.dirname, "..");
const options = { auth: { persistSession: false, autoRefreshToken: false } };
const email = "ada@example.test";
const password = "a long password";
const secret = "JBSWY3DPEHPK3PXP";
const PNG = new Blob(["png"], { type: "image/png" });
const files = mkdtempSync(join(tmpdir(), "ferrumbase-import-"));
const stacks: Stack[] = [];

after(async () => {
  for (const stack of stacks) await stack.stop();
  rmSync(files, { recursive: true, force: true });
});

async function query(url: string, sql: string, values: unknown[] = []) {
  const client = new pg.Client(url);
  await client.connect();
  return client.query(sql, values).finally(() => client.end());
}

test("users, sessions, rows, files and links come along", async () => {
  const supabase = await start("supabase");
  stacks.push(supabase);
  const admin = createClient(supabase.url, supabase.secretKey, options);
  const made = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: { name: "Ada" },
  });
  // Somebody who opened the mail when GoTrue did not note it yet.
  const old = "old@example.test";
  assert.equal(
    (await admin.auth.admin.createUser({ email: old, email_confirm: true })).error,
    null,
  );
  await query(
    supabase.databaseUrl,
    `update auth.users set confirmation_sent_at = email_confirmed_at - interval '1 minute' where email = '${old}'`,
  );
  const db = createClient(supabase.url, supabase.publishableKey, options);
  const { data } = await db.auth.signInWithPassword({ email, password });
  await db.from("lists").insert({ title: "Kept", tags: ["a"] });
  const path = `${made.data.user!.id}/deep/kept.png`;
  await db.storage.from("images").upload(path, PNG, { cacheControl: "60" });
  const link = (await db.storage.from("images").createSignedUrl(path, 600)).data!.signedUrl;

  // The stack comes with authenticators switched off, so this one was set up before.
  await query(
    supabase.databaseUrl,
    `insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at, secret)
     values (gen_random_uuid(), $1, 'totp', 'verified', now(), now(), $2)`,
    [made.data.user!.id, secret],
  );

  const ours = await start("native");
  stacks.push(ours);
  const volume = "supabase_storage_ferrumbase-reference:/mnt/stub/stub/.";
  execFileSync("docker", ["cp", volume, files]);
  execFileSync(join(ROOT, "scripts/import-from-supabase.sh"), {
    env: {
      ...process.env,
      SOURCE_DATABASE_URL: supabase.databaseUrl,
      TARGET_DATABASE_URL: ours.databaseUrl,
      SOURCE_STORAGE_DIR: files,
      TARGET_STORAGE_DIR: ours.storageDir,
      TRUST_CONFIRMED_ADDRESSES: "1",
    },
    stdio: "inherit",
  });

  const shown = await query(
    ours.databaseUrl,
    "select email, identity_data->>'email_verified' = 'true' as shown from auth.identities order by email",
  );
  assert.deepEqual(shown.rows, [
    { email, shown: false },
    { email: old, shown: true },
  ]);

  const moved = createClient(ours.url, ours.publishableKey, options);
  const signedIn = await moved.auth.signInWithPassword({ email, password });
  assert.equal(signedIn.error, null);
  assert.equal(signedIn.data.user?.id, made.data.user!.id);
  assert.equal(signedIn.data.user?.user_metadata.name, "Ada");
  const lists = await moved.from("lists").select("title,tags");
  assert.deepEqual(lists.data, [{ title: "Kept", tags: ["a"] }]);
  assert.equal((await moved.storage.from("images").download(path)).data?.size, PNG.size);
  const info = await moved.storage.from("images").info(path);
  assert.equal(info.data?.cacheControl, "max-age=60");

  const refreshed = await createClient(ours.url, ours.publishableKey, options).auth.refreshSession(
    data.session!,
  );
  assert.equal(refreshed.error, null);
  assert.equal((await fetch(link.replace(supabase.url, ours.url))).status, 200);

  // Last, since using it ends the sessions that have not.
  const level = await moved.auth.mfa.getAuthenticatorAssuranceLevel();
  assert.equal(level.data?.nextLevel, "aal2");
  const [factor] = signedIn.data.user!.factors!;
  const code = await new Authenticator(secret).code();
  const raised = await moved.auth.mfa.challengeAndVerify({ factorId: factor.id, code });
  assert.equal(raised.error, null);
});

test("recovery codes and applications move over from GoTrue", async () => {
  const theirs = await start("gotrue_postgrest", {
    gotrue: {
      GOTRUE_MFA_RECOVERY_CODES_ENROLL_ENABLED: "true",
      GOTRUE_MFA_RECOVERY_CODES_VERIFY_ENABLED: "true",
      ...settings("GOTRUE"),
    },
  });
  stacks.push(theirs);
  const ours = await start("native", {
    env: {
      FERRUMBASE_MFA_RECOVERY_CODES_ENROLL: "true",
      FERRUMBASE_MFA_RECOVERY_CODES_VERIFY: "true",
      ...settings("FERRUMBASE"),
    },
  });
  stacks.push(ours);
  const auth = { ...options.auth, experimental: { recoveryCodes: true } };
  const signedIn = async (stack: Stack) => {
    const db = createClient(stack.url, stack.publishableKey, { auth });
    assert.equal((await db.auth.signInWithPassword({ email, password })).error, null);
    return db;
  };
  const admin = createClient(theirs.url, theirs.secretKey, options);
  await admin.auth.admin.createUser({ email, password, email_confirm: true });
  const there = await signedIn(theirs);
  const { data } = await there.auth.mfa.enroll({ factorType: "totp" });
  const code = await new Authenticator(data!.totp.secret).code();
  await there.auth.mfa.challengeAndVerify({ factorId: data!.id, code });
  const { codes } = (await there.auth.mfa.recoveryCodes.generate()).data!;
  // Last, since a second factor ends every other session.
  const application = await letIn(theirs, there);
  // As GoTrue had it until January 2026.
  await query(theirs.databaseUrl, "alter table auth.oauth_clients drop token_endpoint_auth_method");
  execFileSync(join(ROOT, "scripts/import-from-supabase.sh"), {
    env: {
      ...process.env,
      SOURCE_DATABASE_URL: theirs.databaseUrl,
      TARGET_DATABASE_URL: ours.databaseUrl,
    },
  });
  const here = await signedIn(ours);
  await application.go(ours.url);
  assert.equal((await here.auth.oauth.listGrants()).data![0].client.id, application.id);
  assert.equal((await here.auth.mfa.recoveryCodes.verify({ code: codes[0] })).error, null);
  const { data: left } = await here.auth.mfa.recoveryCodes.getStatus();
  assert.equal(left!.remaining, codes.length - 1);
  assert.equal((await here.auth.mfa.recoveryCodes.regenerate()).error, null);
});
