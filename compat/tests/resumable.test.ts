import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { before, describe, test } from "node:test";
import { gzipSync } from "node:zlib";
import { Upload, type UploadOptions } from "tus-js-client";
import { SECRET_KEY, URL_, admin, http, newUser, onSupabase } from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
const RESUMABLE = `${URL_}/storage/v1/upload/resumable`;
const MIB = 1024 * 1024;
let ada: User;
let bob: User;

before(async () => {
  [ada, bob] = [await newUser(), await newUser()];
});

const contents = (size: number) => Buffer.from(Uint8Array.from({ length: size }, (_, i) => i * 7));
const anyName = () => `resumable/${randomUUID()}.txt`;

/** Sends a file as Supabase's guide has it, and stops after `until` pieces. */
function send(file: Buffer | Readable, options: UploadOptions, until = Infinity) {
  let pieces = 0;
  return new Promise<Upload>((done, failed) => {
    const upload = new Upload(file, {
      endpoint: RESUMABLE,
      headers: { authorization: `Bearer ${ada.session.access_token}` },
      retryDelays: null,
      chunkSize: 6 * MIB,
      removeFingerprintOnSuccess: true,
      onError: failed,
      onSuccess: () => done(upload),
      onChunkComplete: () => {
        if (++pieces === until) void upload.abort().then(() => done(upload));
      },
      ...options,
    });
    upload.start();
  });
}
const secret = { headers: { apikey: SECRET_KEY, authorization: `Bearer ${SECRET_KEY}` } };
const open = (name: string, more = {}) => ({ bucketName: "open", objectName: name, ...more });
const read = async (name: string) => {
  const { data, error } = await admin.storage.from("open").download(name);
  if (error) throw error;
  return Buffer.from(await data.arrayBuffer());
};
/** Status and words of a refusal the client met with. */
const refused = async (sending: Promise<unknown>) => {
  const error: any = await sending.then(
    () => assert.fail("it went through"),
    (error) => error,
  );
  const answer = error.originalResponse;
  return [answer.getStatus(), answer.getBody().trim()];
};

/** A request of the protocol, without the client. */
const tus = (method: string, url: string, headers: Record<string, string>, body?: string) =>
  fetch(new URL(url, RESUMABLE), {
    method,
    headers: { "Tus-Resumable": "1.0.0", apikey: SECRET_KEY, ...headers },
    body,
  });
const metadata = (values: Record<string, string>) =>
  Object.entries(values)
    .map(([key, value]) => `${key} ${Buffer.from(value).toString("base64")}`)
    .join(",");
const start = (name: string, length: number, headers = {}, more = {}, body?: string) => {
  const about = metadata(open(name, more));
  const all = { "Upload-Length": String(length), "Upload-Metadata": about, ...headers };
  return tus("POST", RESUMABLE, all, body);
};
const piece = (url: string, offset: number, body: string, headers = {}) =>
  tus(
    "PATCH",
    url,
    {
      "Content-Type": "application/offset+octet-stream",
      "Upload-Offset": String(offset),
      ...headers,
    },
    body,
  );

describe("resumable uploads", () => {
  test("say at the end how long they are", async () => {
    const name = anyName();
    const file = contents(7 * MIB + 5);
    const more = { ...secret, metadata: open(name), uploadLengthDeferred: true };
    await send(Readable.from([file]), more);
    assert.deepEqual(await read(name), file);

    const about = { "Upload-Metadata": metadata(open(anyName())), "Upload-Defer-Length": "1" };
    const made = await tus("POST", RESUMABLE, about);
    assert.equal(made.status, 201);
    const url = made.headers.get("location")!;
    assert.equal((await piece(url, 0, "one ")).headers.get("upload-offset"), "4");
    const head = await tus("HEAD", url, {});
    assert.deepEqual(
      ["upload-offset", "upload-defer-length", "upload-length"].map((it) => head.headers.get(it)),
      ["4", "1", null],
    );
    assert.equal((await piece(url, 4, "", { "Upload-Length": "3" })).status, 400);
    const done = await piece(url, 4, "two", { "Upload-Length": "7" });
    assert.deepEqual([done.status, done.headers.get("tus-complete")], [204, "1"]);
    const both = { ...about, "Upload-Length": "1" };
    assert.equal((await tus("POST", RESUMABLE, both)).status, 400);
  });

  test("send a large file in pieces, stop, and go on", async () => {
    const file = contents(13 * MIB + 5);
    const name = anyName();
    const more = { contentType: "text/plain", cacheControl: "60", metadata: '{"by":"ada"}' };
    const options = { ...secret, metadata: open(name, more) };
    const stopped = await send(file, options, 1);
    assert.equal(stopped.url?.includes("/storage/v1/upload/resumable/"), true);
    await assert.rejects(read(name));
    const from: number[] = [];
    const uploadUrl = stopped.url;
    const onProgress = (sent: number) => void from.push(sent);
    await send(file, { ...options, uploadUrl, onProgress });
    // Not from the start.
    assert.ok(from[0] >= 6 * MIB, `went on from ${from[0]}`);
    assert.ok(file.equals(await read(name)));
    const { data } = await admin.storage.from("open").info(name);
    assert.deepEqual(
      [data?.size, data?.contentType, data?.cacheControl, data?.metadata],
      [file.length, "text/plain", "max-age=60", { by: "ada" }],
    );
  });

  test("take a file at once with its creation, as other clients like to", async () => {
    const file = contents(MIB);
    const name = anyName();
    // Uppy sends all there is in one piece, and names of its own beside those asked for.
    const more = {
      name: "é.txt",
      type: "text/plain",
      filename: "é.txt",
      contentType: "text/plain",
    };
    const options = { ...secret, chunkSize: Infinity, metadata: open(name, more) };
    await send(file, options);
    assert.ok(file.equals(await read(name)));
    const upserting = { ...options, uploadDataDuringCreation: true };
    const headers = { ...secret.headers, "x-upsert": "true" };
    await send(contents(3), { ...upserting, headers });
    assert.ok(contents(3).equals(await read(name)));
    await send(contents(0), { ...options, metadata: open(anyName()) });
    const packed = open(anyName(), { contentEncoding: "gzip" });
    await send(gzipSync("unpacked"), { ...options, metadata: packed });
    assert.equal(String(await read(packed.objectName)), "unpacked");
  });

  test("follow the policies, with a session alone", async () => {
    const path = `${ada.id}/${randomUUID()}.png`;
    const about = { bucketName: "images", objectName: path, contentType: "image/png" };
    await send(contents(600), { metadata: about, chunkSize: 400 });
    const mine = await ada.db.storage.from("images").download(path);
    assert.equal(mine.data?.size, 600);
    const again = [409, "The resource already exists"];
    assert.deepEqual(await refused(send(contents(9), { metadata: about })), again);
    const headers = { authorization: `Bearer ${bob.session.access_token}` };
    const other = { ...about, objectName: `${ada.id}/${randomUUID()}.png` };
    const denied = [403, "new row violates row-level security policy"];
    assert.deepEqual(await refused(send(contents(9), { metadata: other, headers })), denied);
    const large = send(contents(1001), { metadata: other });
    assert.deepEqual(await refused(large), [413, "Maximum size exceeded"]);
    const text = send(contents(9), { metadata: { ...other, contentType: "text/plain" } });
    assert.deepEqual(await refused(text), [415, "mime type text/plain is not supported"]);
    const nowhere = send(contents(9), { ...secret, metadata: { ...other, bucketName: "none" } });
    assert.deepEqual(await refused(nowhere), [404, "Bucket not found"]);
  });

  test("show policies what is known of the file, as ordinary uploads do", async () => {
    const own = JSON.stringify({ by: "ada" });
    const about = (more = {}) => ({
      bucketName: "described",
      objectName: anyName(),
      contentType: "text/plain",
      metadata: own,
      ...more,
    });
    const denied = [403, "new row violates row-level security policy"];
    await send(contents(1000), { metadata: about() });
    assert.deepEqual(await refused(send(contents(1001), { metadata: about() })), denied);
    for (const more of [{ contentType: "text/html" }, { metadata: "{}" }]) {
      assert.deepEqual(await refused(send(contents(9), { metadata: about(more) })), denied);
    }
    const described = ada.db.storage.from("described");
    const upload = async (size: number, contentType: string, metadata: object) => {
      const file = new Blob([contents(size)], { type: contentType });
      const { error } = await described.upload(anyName(), file, { contentType, metadata });
      return error?.message;
    };
    assert.equal(await upload(9, "text/plain", { by: "ada" }), undefined);
    for (const [size, type, by] of [
      [1001, "text/plain", "ada"],
      [9, "text/html", "ada"],
      [9, "text/plain", "bob"],
    ] as const) {
      assert.equal(await upload(size, type, { by }), denied[1]);
    }

    const pieces = { bucketName: "pieces", objectName: anyName() };
    await send(contents(9), { metadata: pieces, chunkSize: 5 });
    const whole = await ada.db.storage.from("pieces").upload(anyName(), new Blob(["whole"]));
    assert.equal(whole.error?.message, denied[1]);
  });

  test("follow a signed link", async () => {
    const path = `${ada.id}/${randomUUID()}.png`;
    const link = await ada.db.storage.from("images").createSignedUploadUrl(path);
    const metadata = { bucketName: "images", objectName: path, contentType: "image/png" };
    const endpoint = `${RESUMABLE}/sign`;
    const headers = { "x-signature": link.data!.token };
    const upload = await send(contents(600), { endpoint, headers, metadata, chunkSize: 400 });
    assert.match(upload.url!, /\/upload\/resumable\/sign\//);
    assert.equal((await ada.db.storage.from("images").download(path)).data?.size, 600);
    const elsewhere = { ...metadata, objectName: `${ada.id}/other.png` };
    const other = refused(send(contents(9), { endpoint, headers, metadata: elsewhere }));
    assert.deepEqual(await other, [400, "Invalid signature"]);
    const none = refused(send(contents(9), { endpoint, headers: {}, metadata }));
    assert.deepEqual(await none, [400, "Missing x-signature header"]);
  });

  test("say where they are", async () => {
    const name = anyName();
    const made = await start(name, 5);
    assert.deepEqual([made.status, made.headers.get("tus-resumable")], [201, "1.0.0"]);
    const url = made.headers.get("location")!;
    const at = async () => {
      const { status, headers } = await tus("HEAD", url, {});
      const [offset, length] = [headers.get("upload-offset"), headers.get("upload-length")];
      return [status, offset, length, headers.get("cache-control")];
    };
    assert.deepEqual(await at(), [200, "0", "5", "no-store"]);
    const first = await piece(url, 0, "he");
    assert.deepEqual([first.status, first.headers.get("upload-offset")], [204, "2"]);
    assert.equal((await piece(url, 0, "he")).status, 409);
    assert.equal((await piece(url, 2, "llooo")).status, 413);
    assert.deepEqual(await at(), [200, "2", "5", "no-store"]);
    const last = await piece(url, 2, "llo");
    assert.equal(last.headers.get("tus-complete"), "1");
    const { data } = await admin.storage.from("open").info(name);
    assert.equal(last.headers.get("supabase-object-id"), data?.id);
    // A client that did not hear of the end finds out.
    assert.deepEqual(await at(), [200, "5", "5", "no-store"]);
  });

  test("can be cancelled", async () => {
    const made = await start(anyName(), 5);
    const url = made.headers.get("location")!;
    assert.equal((await tus("DELETE", url, {})).status, 204);
    assert.equal((await tus("HEAD", url, {})).status, 404);
    assert.equal((await piece(url, 0, "hello")).status, 404);
  });

  test("speak the protocol", async () => {
    const said = async (answer: Response) => [answer.status, (await answer.text()).trim()];
    const { headers } = await fetch(RESUMABLE, { method: "OPTIONS" });
    assert.equal(headers.get("tus-version"), "1.0.0");
    assert.match(
      headers.get("tus-extension")!,
      /creation,creation-with-upload,creation-defer-length/,
    );
    const without = { "Upload-Metadata": metadata(open(anyName())) };
    const cases: [Promise<Response>, number, string][] = [
      [tus("POST", RESUMABLE, { "Upload-Length": "1" }), 400, "Metadata header is required"],
      [start(anyName(), 1, { "Upload-Metadata": "a !" }), 400, "Invalid upload-metadata"],
      [start(anyName(), 1, { "Upload-Length": "x" }), 400, "Invalid upload-length"],
      [start(anyName(), 1, { "Tus-Resumable": "0.2.2" }), 400, "Invalid tus-resumable"],
      [start(anyName(), 9e15), 413, "Maximum size exceeded"],
    ];
    for (const [answer, status, message] of cases) {
      assert.deepEqual(await said(await answer), [status, message]);
    }
    assert.equal((await tus("POST", RESUMABLE, without)).status, 400);
    const url = (await start(anyName(), 5)).headers.get("location")!;
    const octets = { "Content-Type": "application/offset+octet-stream" };
    const offset = { "Upload-Offset": "0" };
    assert.deepEqual(await said(await tus("PATCH", url, octets, "a")), [
      403,
      "Upload-Offset header required",
    ]);
    assert.deepEqual(
      await said(await tus("PATCH", url, { ...offset, "Content-Type": "text/plain" }, "a")),
      [400, "Invalid content-type"],
    );
    const bare = await http(new URL(url, RESUMABLE).href, { method: "PATCH", key: SECRET_KEY });
    assert.deepEqual([bare.status, bare.text.trim()], [412, "Tus-Resumable Required"]);
  });
});

test("resumable uploads end, and name what they leave out", { skip: onSupabase }, async () => {
  const made = await start(anyName(), 5);
  const left = Date.parse(made.headers.get("upload-expires")!) - Date.now();
  assert.ok(left > 23 * 3600e3 && left <= 24 * 3600e3);
  const about = { "Upload-Metadata": metadata(open(anyName())) };
  const partial = { ...about, "Upload-Length": "1", "Upload-Concat": "partial" };
  assert.equal((await tus("POST", RESUMABLE, partial)).status, 501);
});
