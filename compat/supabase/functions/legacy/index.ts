// As functions were written before `Deno.serve`.
import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

serve(async (request) => new Response(`legacy ${request.method} ${await request.text()}`));
