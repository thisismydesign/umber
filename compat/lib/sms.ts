// Every service that sends text messages, at one address: each takes what the real one takes, and says what it says. So
// does the one that knows which passwords were lost.
//
// GoTrue knows their addresses by heart, so it is given a proxy that leads all of them here, and a certificate to trust.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import { createServer as createSecureServer } from "node:https";
import { type AddressInfo, type Socket, connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const GATEWAYS = ["twilio", "twilio_verify", "messagebird", "vonage", "textlocal"] as const;
export type Gateway = (typeof GATEWAYS)[number];

/** The same for all of them. */
export const SMS = { account: "AC1", secret: "an api key", from: "Compat" };
const HOSTS = ["api.twilio.com", "verify.twilio.com", "rest.messagebird.com", "rest.nexmo.com", "api.textlocal.in", "api.pwnedpasswords.com"]; // prettier-ignore

/** The one password that somebody lost. */
export const LOST = "Lost by others 1!";

export type Text = { to: string; text: string; channel: string; code: string };
export type SmsServer = Awaited<ReturnType<typeof startSms>>;

export async function startSms() {
  const texts: Text[] = [];
  const waiting: (() => void)[] = [];
  /** Codes Twilio Verify made up itself. */
  const pending = new Map<string, string>();
  let refusing = false;
  /** What was asked of the one that knows passwords. */
  const ranges: string[] = [];

  function deliver(to: string, text: string, channel = "sms") {
    texts.push({
      to: to.replace(/\D/g, ""),
      text,
      channel,
      code: /\d{6,10}/.exec(text)?.[0] ?? "",
    });
    for (const wake of waiting.splice(0)) wake();
  }

  function answer(path: string, form: URLSearchParams, authorization: string): [number, unknown] {
    const basic = `Basic ${Buffer.from(`${SMS.account}:${SMS.secret}`).toString("base64")}`;
    const get = (name: string) => form.get(name) ?? "";
    const [to, channel] = [get("To"), get("Channel")];
    switch (path) {
      case `/2010-04-01/Accounts/${SMS.account}/Messages.json`: {
        if (authorization !== basic) return [401, { code: 20003, message: "Authenticate" }];
        if (refusing) return [400, { code: 21211, message: "Invalid 'To' Phone Number", more_info: "a page" }]; // prettier-ignore
        const whatsapp = to.startsWith("whatsapp:");
        if (!/^(whatsapp:)?\+\d+$/.test(to) || get("From") !== SMS.from) return [400, { message: "no" }]; // prettier-ignore
        deliver(to, get("ContentVariables") || get("Body"), whatsapp ? "whatsapp" : "sms");
        return [201, { sid: "SM1", status: "queued", error_code: null, error_message: null }];
      }
      case `/v2/Services/${SMS.from}/Verifications`: {
        if (authorization !== basic) return [401, { message: "Authenticate" }];
        if (refusing) return [429, { message: "Max send attempts reached", more_info: "a page" }];
        const code = String(Math.floor(1e5 + Math.random() * 9e5));
        pending.set(to, code);
        deliver(to, `Verify says ${code}`, channel);
        return [201, { sid: "VE1", status: "pending", valid: false }];
      }
      case `/v2/Services/${SMS.from}/VerificationCheck`: {
        if (authorization !== basic) return [401, { message: "Authenticate" }];
        if (!pending.has(to)) return [404, { message: "not found", more_info: "a page" }];
        const valid = pending.get(to) === get("Code");
        if (valid) pending.delete(to);
        return [200, { sid: "VE1", status: valid ? "approved" : "pending", valid }];
      }
      case "/messages":
        if (authorization !== `AccessKey ${SMS.secret}`) return [401, { errors: [{ code: 2, description: "Request not allowed" }] }]; // prettier-ignore
        if (refusing) return [422, { errors: [{ code: 9, description: "no (correct) recipients found" }] }]; // prettier-ignore
        if (get("originator") !== SMS.from || get("datacoding") !== "unicode") return [422, { errors: [{ description: "no" }] }]; // prettier-ignore
        deliver(get("recipients"), get("body"));
        return [201, { id: "MB1", recipients: { totalSentCount: 1 } }];
      case "/sms/json": {
        const known = get("api_key") === SMS.account && get("api_secret") === SMS.secret;
        const plain = /^[\x00-\x7f]*$/.test(get("text"));
        if (!known || refusing || get("from") !== SMS.from || (get("type") === "unicode") === plain)
          return [200, { messages: [{ status: "4", "error-text": "Bad Credentials" }] }];
        deliver(get("to"), get("text"));
        return [200, { messages: [{ status: "0", "message-id": "VO1" }] }];
      }
      case "/send":
        if (get("apikey") !== SMS.secret || refusing || get("sender") !== SMS.from)
          return [200, { status: "failure", errors: [{ code: 3, message: "Invalid login details" }] }]; // prettier-ignore
        deliver(get("numbers"), get("message"));
        return [200, { status: "success", messages: [{ id: "TL1" }] }];
      default:
        return [404, {}];
    }
  }

  async function handle(request: IncomingMessage, response: ServerResponse) {
    let body = "";
    for await (const chunk of request) body += chunk;
    const { authorization = "" } = request.headers;
    const [, wanted] = /^\/range\/(.*)$/.exec(request.url!) ?? [];
    if (wanted !== undefined) {
      ranges.push(wanted);
      if (refusing) return void response.writeHead(503).end("busy");
      const lost = createHash("sha1").update(LOST).digest("hex").toUpperCase();
      // Those that count for nothing are there to hide how many there are.
      const lines = ["0".repeat(35) + ":3", `${lost.slice(5)}:${lost.startsWith(wanted) ? 12 : 0}`];
      return void response.writeHead(200, { "Content-Type": "text/plain" }).end(lines.join("\r\n"));
    }
    const [status, said] = answer(request.url!, new URLSearchParams(body), authorization);
    response.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(said));
  }

  const directory = mkdtempSync(join(tmpdir(), "ferrumbase-sms-"));
  const [key, certificate] = [join(directory, "key.pem"), join(directory, "certificate.pem")];
  execFileSync("openssl", [
    ...["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"],
    ...["-days", "1", "-subj", "/CN=compat", "-keyout", key, "-out", certificate],
    ...["-addext", `subjectAltName=${HOSTS.map((host) => `DNS:${host}`).join()}`],
  ], { stdio: "ignore" }); // prettier-ignore
  const plain = createServer((request, response) => void handle(request, response));
  const secure = createSecureServer(
    { key: readFileSync(key), cert: readFileSync(certificate) },
    (request, response) => void handle(request, response),
  );
  const listen = async (server: typeof plain | typeof secure) => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    return (server.address() as AddressInfo).port;
  };
  const securePort = await listen(secure);
  // Wherever a caller wants to go, it is here.
  const lines = new Set<Socket>();
  plain.on("connect", (_request, client: Socket) => {
    const line = connect(securePort, "127.0.0.1", () => {
      client.write("HTTP/1.1 200 OK\r\n\r\n");
      client.pipe(line).pipe(client);
    });
    for (const one of [client, line]) (one.on("error", () => client.destroy()), lines.add(one));
  });
  const url = `http://127.0.0.1:${await listen(plain)}`;

  return {
    url,
    certificate,
    texts,
    ranges,
    /** Whether every gateway says no. */
    refuse: (whether: boolean) => void (refusing = whether),
    /** The `nth` text to somebody. */
    async next(to: string, nth = 1): Promise<Text> {
      const digits = to.replace(/\D/g, "");
      for (const deadline = Date.now() + 5000; ;) {
        const text = texts.filter((text) => text.to === digits)[nth - 1];
        if (text) return text;
        if (Date.now() > deadline) throw new Error(`Text ${nth} never came to ${to}`);
        await new Promise<void>((done) => (waiting.push(done), setTimeout(done, 100)));
      }
    },
    stop() {
      for (const line of lines) line.destroy();
      for (const server of [plain, secure]) (server.closeAllConnections(), server.close());
      rmSync(directory, { recursive: true });
    },
  };
}
