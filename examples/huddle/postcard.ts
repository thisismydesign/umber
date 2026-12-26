// Another application, which people sign in to with Huddle, and which writes them a postcard of what they have to do:
//   node examples/huddle/postcard.ts [http://127.0.0.1:8000]

import { createHash, randomBytes } from "node:crypto";
import { type IncomingMessage, createServer } from "node:http";

const [huddle = "http://127.0.0.1:8000"] = process.argv.slice(2);
const port = Number(process.env.PORT ?? 8010);
const here = `http://127.0.0.1:${port}`;
const back = `${here}/back`;

async function read(url: string, init?: RequestInit) {
  const answer = await fetch(url, init);
  const body: any = await answer.json();
  if (!answer.ok) throw new Error(body.error_description ?? body.msg ?? body.message);
  return body;
}
const { key } = await read(`${huddle}/config.json`);
const known = await read(`${huddle}/auth/v1/.well-known/openid-configuration`);
const { client_id, client_secret } = await read(known.registration_endpoint, {
  method: "POST",
  body: JSON.stringify({ client_name: "Postcard", client_uri: here, redirect_uris: [back] }),
});

const secret = () => randomBytes(32).toString("base64url");
const escaped = (text: string) => text.replace(/[&<>"]/g, (letter) => `&#${letter.charCodeAt(0)};`);
const page = (...lines: string[]) => `<!doctype html>
<html lang="en">
  <meta charset="utf-8" />
  <title>Postcard</title>
  <style>
    body { display: grid; place-items: center; height: 90vh; background: #e8dfd0; }
    main { width: 28rem; padding: 2rem; background: #fffdf7; font: 1.1rem/1.6 Georgia, serif; box-shadow: 0 2px 12px #0003; }
  </style>
  <main>${lines.join("")}</main>
</html>`;

/** Sends the browser to Huddle. What proves that it is the same one that returns stays in a cookie. */
function leave() {
  const [state, verifier] = [secret(), secret()];
  const query = new URLSearchParams({
    ...{ client_id, redirect_uri: back, response_type: "code", scope: "openid profile", state },
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  return {
    location: `${known.authorization_endpoint}?${query}`,
    "set-cookie": `asked=${state}.${verifier}; HttpOnly; SameSite=Lax; Max-Age=600`,
  };
}

async function write(request: IncomingMessage, told: URLSearchParams) {
  const [state, verifier] =
    /asked=([^;]+)/.exec(request.headers.cookie ?? "")?.[1].split(".") ?? [];
  if (!state || told.get("state") !== state) throw new Error("This is not what you asked for");
  const code = told.get("code");
  if (!code) throw new Error(told.get("error_description") ?? "Huddle did not let you in");
  const tokens = await read(known.token_endpoint, {
    method: "POST",
    headers: {
      authorization: `Basic ${Buffer.from(`${client_id}:${client_secret}`).toString("base64")}`,
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: back,
    }),
  });
  // From Huddle itself, so there is nobody else whose signature it could be.
  const { name } = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url").toString());
  const tasks = await read(
    `${huddle}/rest/v1/tasks?select=title,due,lists(name)&done=is.false&order=due.nullslast&limit=5`,
    { headers: { apikey: key, authorization: `Bearer ${tokens.access_token}` } },
  );
  const lines = tasks.map(
    ({ title, due, lists }: any) =>
      `<li>${escaped(title)}, for ${escaped(lists.name)}${due ? `, by ${due}` : ""}</li>`,
  );
  return page(
    `<p>Dear ${escaped(name)},</p>`,
    lines.length
      ? `<p>do not forget:</p><ul>${lines.join("")}</ul>`
      : "<p>there is nothing to do.</p>",
    "<p>Greetings from Huddle</p>",
  );
}

createServer((request, response) => {
  const { pathname, searchParams } = new URL(request.url!, here);
  const say = (status: number, text: string) =>
    response.writeHead(status, { "content-type": "text/html; charset=utf-8" }).end(text);
  if (pathname === "/leave") response.writeHead(302, leave()).end();
  else if (pathname === "/back")
    write(request, searchParams).then(
      (card) => say(200, card),
      (error) => say(400, page(`<p>${escaped(error.message)}.</p><a href="/">Again</a>`)),
    );
  else say(200, page(`<h1>Postcard</h1><a href="/leave">Sign in with Huddle</a>`));
}).listen(port, "127.0.0.1", () => console.log(`Postcard is at ${here}`));
