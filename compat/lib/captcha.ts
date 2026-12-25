// Plays hCaptcha and Turnstile: over HTTP for whoever can be told where they are, and as themselves, through a proxy, for
// GoTrue, which cannot.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import { createServer as createSecureServer } from "node:https";
import { type Server, type Socket, connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const CAPTCHA_SECRET = "the-verifiers-secret";
export const SITES = {
  hcaptcha: "https://hcaptcha.com/siteverify",
  turnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
};

export type Captcha = {
  /** What each service was asked, with the address it was asked at. */
  asked: { url: string; form: Record<string, string> }[];
  /** Answers nothing sensible meanwhile. */
  broken: boolean;
  url: string;
  /** For GoTrue's environment. */
  gotrue: Record<string, string>;
  stop: () => void;
};

/** Takes any token that begins with `good`, once. */
export async function startCaptcha(): Promise<Captcha> {
  const directory = mkdtempSync(join(tmpdir(), "ferrumbase-captcha-"));
  const [key, cert] = [join(directory, "key.pem"), join(directory, "cert.pem")];
  const names = Object.values(SITES).map((site) => `DNS:${new URL(site).host}`);
  execFileSync(
    "openssl",
    [
      ...["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=captcha"],
      ...["-addext", `subjectAltName=${names}`, "-keyout", key, "-out", cert],
    ],
    { stdio: "ignore" },
  );
  const spent = new Set<string>();
  const asked: Captcha["asked"] = [];
  const captcha = { asked, broken: false } as Captcha;
  const answer = async (request: IncomingMessage, response: ServerResponse) => {
    const body = Buffer.concat(await request.toArray()).toString();
    const form = Object.fromEntries(new URLSearchParams(body));
    asked.push({ url: `https://${request.headers.host}${request.url}`, form });
    if (captcha.broken) return response.end("<h1>Down</h1>");
    const good = form.response.startsWith("good") && !spent.has(form.response);
    spent.add(form.response);
    const said = good ? { success: true } : { success: false, "error-codes": ["bad", "worse"] };
    response.setHeader("Content-Type", "application/json").end(JSON.stringify(said));
  };
  const listen = async (server: Server) => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    return (server.address() as { port: number }).port;
  };
  const plain = createServer(answer);
  const secure = createSecureServer({ key: readFileSync(key), cert: readFileSync(cert) }, answer);
  const at = await listen(secure);
  const open = new Set<Socket>();
  const proxy = createServer().on("connect", (_, client: Socket, head: Buffer) => {
    const server = connect(at, "127.0.0.1", () => {
      client.write("HTTP/1.1 200 OK\r\n\r\n");
      server.write(head);
      server.pipe(client).pipe(server);
    });
    for (const socket of [client, server]) open.add(socket.on("error", () => socket.destroy()));
  });
  captcha.url = `http://127.0.0.1:${await listen(plain)}/siteverify`;
  captcha.gotrue = {
    HTTPS_PROXY: `http://127.0.0.1:${await listen(proxy)}`,
    SSL_CERT_FILE: cert,
  };
  captcha.stop = () => {
    for (const socket of open) socket.destroy();
    for (const server of [plain, secure, proxy]) {
      server.closeAllConnections();
      server.close();
    }
    rmSync(directory, { recursive: true });
  };
  return captcha;
}
