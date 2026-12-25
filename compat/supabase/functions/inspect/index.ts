// What a function is given, for callers with a token or a key.
import { greeting } from "greeting";

Deno.serve(async (request) => {
  const { pathname, search } = new URL(request.url);
  return Response.json({
    greeting: greeting("you"),
    method: request.method,
    path: pathname + search,
    headers: Object.fromEntries(request.headers),
    body: await request.text(),
    environment: Deno.env.toObject(),
    main: import.meta.main,
  });
});
