// Puts GoTrue and PostgREST at the address where a client looks for them, as Supabase's gateway does, with this server
// for the rest: they know tokens, not API keys.

import { createHmac } from "node:crypto";
import { type Server, createServer, request } from "node:http";
import { connect } from "node:net";

type Gateway = {
  port: number;
  /** Where each path goes; the first that matches, which it loses if it is `stripped`. */
  routes: { path: string; to: number; stripped?: boolean }[];
  /** The role each API key stands for. */
  keys: Record<string, string>;
  secret: string;
};

function token(role: string, secret: string) {
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const claims = { role, iss: "supabase", iat: now, exp: now + 86_400 };
  const signed = `${part({ alg: "HS256", typ: "JWT" })}.${part(claims)}`;
  return `${signed}.${createHmac("sha256", secret).update(signed).digest("base64url")}`;
}

/**
 * Supabase's databases have `safeupdate` for this, which PostgreSQL does not come with. A parameter with a point in its
 * name is about something embedded, unless it is `not.or` or `not.and`.
 */
function changesEverything(method: string, url: string) {
  if (method !== "PATCH" && method !== "DELETE") return false;
  const names = [...new URL(url, "http://localhost").searchParams.keys()];
  const others = ["select", "order", "limit", "offset", "columns", "on_conflict"];
  const filters = (name: string) => /^not\.(or|and)$/.test(name) || !name.includes(".");
  return !names.some((name) => !others.includes(name) && filters(name));
}

export async function startGateway({ port, routes, keys, secret }: Gateway): Promise<Server> {
  const towards = (url: string) => routes.find(({ path }) => url.startsWith(path))!;
  const server = createServer((asked, answer) => {
    const { method, url, headers } = asked as { method: string; url: string } & typeof asked;
    const route = towards(url);
    if (route.path === "/rest/v1" && changesEverything(method, url)) {
      const message = `${method === "PATCH" ? "UPDATE" : "DELETE"} requires a WHERE clause`;
      answer.writeHead(400, { "content-type": "application/json" });
      return answer.end(JSON.stringify({ code: "21000", details: null, hint: null, message }));
    }
    const forwarded = { ...headers, "x-forwarded-for": "127.0.0.1" } as typeof headers;
    const session = headers.authorization && !headers.authorization.startsWith("Bearer sb_");
    const role = keys[String(headers.apikey)];
    if (route.stripped && role && !session)
      forwarded.authorization = `Bearer ${token(role, secret)}`;
    const below = route.stripped ? url.slice(route.path.length) : url;
    const path = below.startsWith("/") ? below : `/${below}`;
    const to = { host: "127.0.0.1", port: route.to, method, path, headers: forwarded };
    const passed = request(to, (response) => {
      answer.writeHead(response.statusCode!, response.rawHeaders);
      response.pipe(answer);
      response.on("error", () => answer.destroy());
    });
    passed.on("error", () => (answer.headersSent ? answer.destroy() : answer.writeHead(502).end()));
    answer.on("close", () => passed.destroy());
    asked.pipe(passed);
  });
  server.on("upgrade", (asked, socket, head) => {
    const service = connect(towards(asked.url!).to, "127.0.0.1");
    const headers = asked.rawHeaders.map((part, at) => part + (at % 2 ? "\r\n" : ": ")).join("");
    service.write(`GET ${asked.url} HTTP/1.1\r\n${headers}\r\n`);
    service.write(head);
    socket.pipe(service).pipe(socket);
    for (const [one, other] of [
      [socket, service],
      [service, socket],
    ]) {
      one.on("error", () => other.destroy());
      one.on("close", () => other.destroy());
    }
  });
  await new Promise<void>((done, failed) => {
    server.once("error", failed);
    server.listen(port, "127.0.0.1", done);
  });
  return server;
}
