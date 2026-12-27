// Loaded into Deno before a function, which it lets run as on Supabase: whatever address the function asks for, it
// listens where the server that started it looks, answers nobody else, and stays until its background work is done.

import http from "node:http";

const HEADER = "x-ferrumbase-worker";
const { serve, listen, serveHttp, exit } = Deno;
const [secret, patience, farewell] = readLine().split(" ");
const background = new Set();
let told = false;

function readLine() {
  const byte = new Uint8Array(1);
  let line = "";
  while (Deno.stdin.readSync(byte) && byte[0] !== 10) line += String.fromCharCode(byte[0]);
  return line;
}

// On a line of its own, whatever the function has left unfinished.
const say = (what) => Deno.stdout.writeSync(new TextEncoder().encode(`\n${secret} ${what}\n`));

function tell(port) {
  if (told) return;
  told = true;
  watch();
  say(port);
}

const known = (request) => request.headers.get(HEADER) === secret;
const stranger = () => new Response(null, { status: 403 });

/** The request without the secret, which a function might pass on. */
function clean(request) {
  const headers = new Headers(request.headers);
  headers.delete(HEADER);
  // Only the original can become a WebSocket.
  if (headers.has("upgrade")) return Object.defineProperty(request, "headers", { value: headers });
  return new Request(request, { headers });
}

Deno.serve = (...given) => {
  const handler = given.find((each) => typeof each === "function") ?? given[0].handler;
  const { signal, onError, onListen } = given[0];
  return serve({
    signal,
    onError,
    hostname: "127.0.0.1",
    port: 0,
    onListen(address) {
      tell(address.port);
      onListen?.(address);
    },
    handler: (request, info) => (known(request) ? handler(clean(request), info) : stranger()),
  });
};

// What `serve` of older standard libraries is made of.
Deno.listen = () => {
  const listener = listen({ hostname: "127.0.0.1", port: 0 });
  tell(listener.addr.port);
  return listener;
};
Deno.serveHttp = (connection) => {
  const http = serveHttp(connection);
  const next = http.nextRequest.bind(http);
  http.nextRequest = async () => {
    for (;;) {
      const event = await next();
      if (!event) return event;
      if (known(event.request)) {
        const respondWith = (response) => event.respondWith(response);
        return { request: clean(event.request), respondWith };
      }
      event.respondWith(stranger());
    }
  };
  return http;
};

// What Express and its like are made of.
const node = http.Server.prototype;
const { listen: nodeListen, emit } = node;
node.listen = function (...given) {
  const listening = given.findLast((each) => typeof each === "function");
  return nodeListen.call(this, { host: "127.0.0.1", port: 0 }, () => {
    tell(this.address().port);
    listening?.call(this);
  });
};
node.emit = function (event, request, answer, ...rest) {
  if (["request", "checkContinue", "upgrade", "connect"].includes(event)) {
    if (request.headers[HEADER] !== secret) {
      answer.destroy();
      return true;
    }
    delete request.headers[HEADER];
    const at = request.rawHeaders.findIndex((name) => name.toLowerCase() === HEADER);
    request.rawHeaders.splice(at, 2);
  }
  return emit.call(this, event, request, answer, ...rest);
};

Deno.exit = () => {};

globalThis.EdgeRuntime = {
  waitUntil(work) {
    const settled = Promise.resolve(work)
      .catch((error) => console.error(error))
      .finally(() => {
        background.delete(settled);
        if (!background.size) say("rests");
      });
    if (!background.size) say("works");
    background.add(settled);
    return work;
  },
};
globalThis.Supabase = {
  ai: {
    Session: class {
      constructor() {
        throw new Error("Supabase.ai is not supported by Ferrumbase");
      }
    },
  },
};

// Over the pipe the server asks whether this process still moves (`p`), and tells it to stop (by why). The pipe closing
// says the same, since that is all there is to see of a server that was killed.
const REASONS = { e: "early_drop", w: "wall_clock", t: "termination" };
let watching = false;
async function watch() {
  if (watching) return;
  watching = true;
  const bytes = new Uint8Array(64);
  for (let read; (read = await Deno.stdin.read(bytes)) !== null;) {
    const asked = new TextDecoder().decode(bytes.subarray(0, read));
    if (asked.includes("p")) say("moves");
    const why = [...asked].find((letter) => letter in REASONS);
    if (why) leave(REASONS[why]);
  }
  leave(REASONS.t);
}

let leaving = false;
async function leave(reason) {
  if (leaving) return;
  leaving = true;
  setTimeout(() => exit(0), Number(farewell));
  const event = new CustomEvent("beforeunload", { cancelable: true, detail: { reason } });
  globalThis.dispatchEvent(event);
  while (background.size) await Promise.all(background);
  exit(0);
}

// Deno runs the function once nothing here is under way, so the pipe is watched only from when the function listens or
// has loaded, or takes too long to do either.
Deno.unrefTimer(setTimeout(watch, Number(patience)));
globalThis.addEventListener("load", async () => {
  watch();
  const main = (await import(Deno.mainModule)).default;
  if (!told && typeof main?.fetch === "function") {
    Deno.serve((request, info) => main.fetch(request, info));
  }
});
