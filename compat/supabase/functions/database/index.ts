// The usual function: a client that acts for the caller, one that acts for the project, and SQL.
import { createClient } from "npm:@supabase/supabase-js@2.118.0";
import { Pool } from "https://deno.land/x/postgres@v0.19.3/mod.ts";

const url = Deno.env.get("SUPABASE_URL")!;
const pool = new Pool(Deno.env.get("SUPABASE_DB_URL")!, 1, true);
const project = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (request) => {
  const headers = { Authorization: request.headers.get("Authorization") ?? "" };
  const caller = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers } });
  const sql = await pool.connect();
  const { rows } = await sql.queryObject<{ count: number }>(
    "select count(*)::int as count from public.ledger",
  );
  sql.release();
  return Response.json({
    caller: (await caller.rpc("whoami")).data,
    project: (await project.rpc("whoami")).data,
    count: rows[0].count,
  });
});
