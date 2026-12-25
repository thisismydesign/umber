import { missing } from "../_shared/greeting.ts";

Deno.serve(() => new Response(missing));
