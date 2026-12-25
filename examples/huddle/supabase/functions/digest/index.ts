// A list's open tasks as text to paste into a chat: what is late, what nobody has taken, and what comes next.
// Nothing here is Ferrumbase's: it runs on Supabase as it is.

import { createClient } from "npm:@supabase/supabase-js@2.118.0";
import type { Database, Tables } from "../../database.types.ts";

type Task = Pick<Tables<"tasks">, "title" | "due"> & { assigned: { name: string } | null };

Deno.serve(async (request) => {
  const { list } = await request.json().catch(() => ({}));
  // Asks with the caller's own token, so that row security shows them their lists and nobody else's.
  const headers = { Authorization: request.headers.get("Authorization") ?? "" };
  const url = Deno.env.get("SUPABASE_URL")!;
  const db = createClient<Database>(url, Deno.env.get("SUPABASE_ANON_KEY")!, {
    global: { headers },
  });
  const { data, error } = await db
    .from("lists")
    .select("name,tasks(title,due,assigned:profiles!assignee(name))")
    .eq("id", list)
    .eq("tasks.done", false)
    .order("due", { referencedTable: "tasks", nullsFirst: false })
    .maybeSingle();
  if (error) return Response.json({ message: error.message }, { status: 400 });
  if (!data) return Response.json({ message: "No such list" }, { status: 404 });
  return new Response(digest(data.name, data.tasks));
});

function digest(name: string, tasks: Task[]): string {
  const today = new Date().toISOString().slice(0, 10);
  const parts = { "Late:": [], "Nobody's yet:": [], "Next:": [] } as Record<string, string[]>;
  for (const { title, due, assigned } of tasks) {
    const part = due && due < today ? "Late:" : assigned ? "Next:" : "Nobody's yet:";
    parts[part].push(`- ${[title, due, assigned?.name].filter(Boolean).join(", ")}`);
  }
  const lines = Object.entries(parts).filter(([, tasks]) => tasks.length);
  return [`${name}: ${tasks.length || "nothing"} to do`, ...lines.flat(2)].join("\n");
}
