// A mail server that keeps what it is given, and hands it to the test that waits for it.

import { createServer } from "node:net";
import { createInterface } from "node:readline";

export type Mail = {
  to: string;
  from: string;
  subject: string;
  html: string;
  /** The first link in it. */
  link: URL;
};

export type MailServer = Awaited<ReturnType<typeof startMail>>;

/** Refuses whoever has `refused` in their address. */
export async function startMail() {
  const kept: Mail[] = [];
  const server = createServer((socket) => {
    const say = (line: string) => socket.write(`${line}\r\n`);
    const lines = createInterface({ input: socket, crlfDelay: Infinity });
    let to = "";
    let message: string[] | undefined;
    say("220 sink");
    lines.on("line", (line) => {
      if (message) {
        if (line !== ".") return void message.push(line.replace(/^\./, ""));
        kept.push(read(to, message.join("\r\n")));
        message = undefined;
        return void say("250 kept");
      }
      const verb = line.slice(0, 4).toUpperCase();
      if (verb === "DATA") {
        message = [];
        return void say("354 go on");
      }
      if (verb === "RCPT") {
        to = /<(.*)>/.exec(line)![1];
        return void say(to.includes("refused") ? "550 nobody here" : "250 fine");
      }
      if (verb === "QUIT") return void socket.end("221 bye\r\n");
      say("250 fine");
    });
    socket.on("error", () => undefined);
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return {
    port: (server.address() as { port: number }).port,
    stop: () => new Promise((done) => server.close(done)),
    /** Everything sent to an address so far. */
    to: (address: string) => kept.filter((mail) => mail.to === address),
    /** The latest mail to an address, once there are `count`. */
    async next(address: string, count = 1): Promise<Mail> {
      for (let attempt = 0; attempt < 100; attempt++) {
        const mails = kept.filter((mail) => mail.to === address);
        if (mails.length >= count) return mails.at(-1)!;
        await new Promise((done) => setTimeout(done, 20));
      }
      throw new Error(`No mail for ${address}`);
    },
  };
}

function read(to: string, message: string): Mail {
  const [, head, body] = /^([\s\S]*?)\r\n\r\n([\s\S]*)$/.exec(message)!;
  const unfolded = head.replace(/\r\n[ \t]+/g, " ");
  const header = (name: string) =>
    new RegExp(`^${name}: (.*)$`, "im").exec(unfolded)?.[1].trim() ?? "";
  const encoding = header("Content-Transfer-Encoding").toLowerCase();
  let html = body;
  if (encoding === "base64") html = Buffer.from(body, "base64").toString();
  if (encoding === "quoted-printable") html = quotedPrintable(body.replace(/=\r\n/g, ""));
  html = html.replaceAll("\r\n", "\n").trim();
  const href = /href="([^"]+)"/.exec(html)?.[1] ?? "http://none.test";
  return {
    to,
    from: words(header("From")),
    subject: words(header("Subject")),
    html,
    link: new URL(href.replaceAll("&amp;", "&")),
  };
}

const quotedPrintable = (text: string) =>
  Buffer.from(
    text.replace(/=([0-9A-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))),
    "latin1",
  ).toString();

/** Encoded words, RFC 2047. */
const words = (value: string) =>
  value
    .replace(/\?=\s+=\?/g, "?==?")
    .replace(/=\?utf-8\?([qb])\?(.*?)\?=/gi, (_, kind, text) =>
      kind.toLowerCase() === "b"
        ? Buffer.from(text, "base64").toString()
        : quotedPrintable(text.replaceAll("_", " ")),
    );
