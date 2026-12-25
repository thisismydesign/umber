// Anyone may call this one; the last part of the path says what to try.
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const attempt = async (what: () => unknown) => {
  try {
    return String(await what());
  } catch (error) {
    return (error as Error).name;
  }
};
let finished = 0;

const tricks: Record<string, (request: Request) => Response | Promise<Response>> = {
  stream: () => {
    const parts = async function* () {
      for (const part of ["one ", "two ", "three"]) {
        yield new TextEncoder().encode(part);
        await sleep(100);
      }
    };
    return new Response(ReadableStream.from(parts()));
  },
  socket: (request) => {
    const { socket, response } = Deno.upgradeWebSocket(request);
    socket.onmessage = ({ data }) => socket.send(`echo ${data}`);
    return response;
  },
  background: () => {
    EdgeRuntime.waitUntil(sleep(200).then(() => finished++));
    return new Response("started");
  },
  finished: () => new Response(String(finished)),
  throw: () => {
    throw new Error("on purpose");
  },
  spin: () => {
    while (true);
  },
  method: (request) =>
    new Response(request.method, { headers: { "Access-Control-Expose-Headers": "x-mine" } }),
  note: async () => new Response(await Deno.readTextFile(new URL("note.txt", import.meta.url))),
  scratch: async () => {
    const path = await Deno.makeTempFile();
    await Deno.writeTextFile(path, "kept");
    return new Response(await Deno.readTextFile(path));
  },
  forbidden: async () =>
    Response.json([
      await attempt(() => Deno.readTextFile("/etc/passwd")),
      await attempt(() => new Deno.Command("/bin/ls").output()),
      await attempt(() => Deno.writeTextFile("/usr/planted", "x")),
    ]),
};

Deno.serve((request) => {
  const trick = tricks[new URL(request.url).pathname.split("/")[2]];
  return trick ? trick(request) : new Response("open");
});
