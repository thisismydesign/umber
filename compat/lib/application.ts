// An application of somebody else that signs people in with a stack.

import assert from "node:assert/strict";
import { type SupabaseClient, createClient } from "@supabase/supabase-js";
import type { Stack } from "./stack.ts";

export const settings = (prefix: string) => ({
  [`${prefix}_OAUTH_SERVER_ENABLED`]: "true",
  [`${prefix}_OAUTH_SERVER_AUTHORIZATION_PATH`]: "/consent",
});

const back = "https://app.example/back";
const verifier = "v".repeat(43);

async function token(url: string, client_id: string, form: Record<string, string>) {
  const body = new URLSearchParams({ client_id, ...form });
  const answer = await fetch(`${url}/auth/v1/oauth/token`, { method: "POST", body });
  return { status: answer.status, tokens: (await answer.json()) as Record<string, string> };
}

/** One that `db`, who is signed in, lets in; `go` refreshes its session, wherever that is by now. */
export async function letIn(stack: Stack, db: SupabaseClient) {
  const { auth } = createClient(stack.url, stack.secretKey, { auth: { persistSession: false } });
  const made = await auth.admin.oauth.createClient({ client_name: "Postcard", redirect_uris: [back], token_endpoint_auth_method: "none" }); // prettier-ignore
  const id = made.data!.client_id;
  const query = new URLSearchParams({
    ...{ client_id: id, redirect_uri: back, scope: "email" },
    ...{ code_challenge: verifier, code_challenge_method: "plain" },
  });
  const asked = await fetch(`${stack.url}/auth/v1/oauth/authorize?${query}`, { redirect: "manual" }); // prettier-ignore
  const authorization = new URL(asked.headers.get("location")!).searchParams.get("authorization_id")!; // prettier-ignore
  assert.equal((await db.auth.oauth.getAuthorizationDetails(authorization)).error, null);
  const agreed = await db.auth.oauth.approveAuthorization(authorization, { skipBrowserRedirect: true }); // prettier-ignore
  const code = new URL(agreed.data!.redirect_url).searchParams.get("code")!;
  const form = { grant_type: "authorization_code", code, code_verifier: verifier };
  let { tokens } = await token(stack.url, id, form);
  return {
    id,
    go: async (url: string) => {
      const next = await token(url, id, { grant_type: "refresh_token", refresh_token: tokens.refresh_token }); // prettier-ignore
      assert.equal(next.status, 200, JSON.stringify(next.tokens));
      tokens = next.tokens;
    },
  };
}
