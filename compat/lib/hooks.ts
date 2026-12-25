// What Auth asks before it goes on: a server that hears every hook, and says what a test has it say.

import { createHmac } from "node:crypto";
import { type IncomingHttpHeaders, createServer } from "node:http";

const KEY = "aSBhbSBhIHNlY3JldCBmb3IgdGVzdHMgYWxvbmU=";
export const HOOK_SECRET = `v1,whsec_${KEY}`;

export type Heard = { name: string; headers: IncomingHttpHeaders; body: any; signed: boolean };
type Said = { status?: number; type?: string; headers?: Record<string, string>; body?: unknown };
type Answer = Said | "silence";

export type Hooks = Awaited<ReturnType<typeof startHooks>>;

export async function startHooks() {
  const heard: Heard[] = [];
  const answers = new Map<string, (body: any, nth: number) => Answer>();
  const server = createServer(async (request, response) => {
    let text = "";
    for await (const chunk of request) text += chunk;
    const { headers } = request;
    const name = request.url!.slice(1);
    const [id, time] = [headers["webhook-id"], headers["webhook-timestamp"]];
    const mac = createHmac("sha256", Buffer.from(KEY, "base64")).update(`${id}.${time}.${text}`);
    const signatures = String(headers["webhook-signature"]).split(/,? /);
    const signed = signatures.includes(`v1,${mac.digest("base64")}`);
    const body = JSON.parse(text);
    heard.push({ name, headers, body, signed });
    const answer = answers.get(name)?.(body, heard.filter((one) => one.name === name).length) ?? {};
    if (answer === "silence") return;
    const type = answer.type ?? "application/json";
    response.writeHead(answer.status ?? 200, { ...(type && { "Content-Type": type }), ...answer.headers }); // prettier-ignore
    response.end(typeof answer.body === "string" ? answer.body : JSON.stringify(answer.body ?? {}));
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return {
    url: `http://127.0.0.1:${(server.address() as { port: number }).port}`,
    /** What a hook answers from now on; `{}` when nothing is said. */
    say: (name: string, answer: Answer | ((body: any, nth: number) => Answer)) =>
      void answers.set(name, typeof answer === "function" ? answer : () => answer),
    /** Everything a hook was asked, and forgets it. */
    take(name: string): Heard[] {
      const taken = heard.filter((one) => one.name === name);
      heard.splice(0, Infinity, ...heard.filter((one) => one.name !== name));
      return taken;
    },
    stop() {
      server.closeAllConnections();
      server.close();
    },
  };
}
