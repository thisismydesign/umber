import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { before, describe, test } from "node:test";
import { gzipSync } from "node:zlib";
import { SECRET_KEY, URL_, admin, client, http, newUser, onSupabase } from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
const PNG = new Blob([Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 1, 2, 3)], { type: "image/png" });
let ada: User;
let bob: User;

before(async () => {
  [ada, bob] = [await newUser(), await newUser()];
});

const images = (user: User) => user.db.storage.from("images");
const upload = async (user = ada, name = `${user.id}/${randomUUID()}.png`) => {
  const { data, error } = await images(user).upload(name, PNG);
  if (error) throw error;
  return data.path;
};
const refusal = (error: unknown) => (error as { statusCode?: string } | null)?.statusCode;
const get = async (url: string, headers = {}) => {
  const response = await fetch(url, { headers });
  return { status: response.status, headers: response.headers, body: await response.bytes() };
};

describe("uploading", () => {
  test("takes a form from the client and gives the file back", async () => {
    const path = `${ada.id}/a picture (1).png`;
    const made = await images(ada).upload(path, PNG, { cacheControl: "60" });
    assert.equal(made.error, null);
    assert.equal(made.data?.path, path);
    assert.equal(made.data?.fullPath, `images/${path}`);
    const { data } = await images(ada).download(path);
    assert.deepEqual(await data!.bytes(), await PNG.bytes());
    assert.equal(data!.type, "image/png");
    const info = await images(ada).info(path);
    assert.equal(info.data?.size, PNG.size);
    assert.equal(info.data?.contentType, "image/png");
    assert.equal(info.data?.cacheControl, "max-age=60");
  });

  test("takes a raw body, as agents send it", async () => {
    const path = `${ada.id}/${randomUUID()}.png`;
    const token = ada.session.access_token;
    const made = await http(`/storage/v1/object/images/${path}`, {
      method: "POST",
      token,
      body: PNG,
      headers: { "Content-Type": "image/png" },
    });
    assert.deepEqual([made.status, made.body.Key], [200, `images/${path}`]);
    const read = await http(`/storage/v1/object/images/${path}`, { token });
    assert.equal(read.status, 200);
    assert.equal(read.headers.get("content-type"), "image/png");
  });

  test("sends packed contents back as such", async () => {
    const text = "hello ".repeat(50);
    const packed = new Blob([gzipSync(text)], { type: "text/plain" });
    const bucket = admin.storage.from("open");
    const path = `${randomUUID()}.txt`;
    const { error } = await bucket.upload(path, packed, { contentEncoding: "gzip" });
    assert.equal(error, null);
    assert.equal((await bucket.copy(path, `${path}.copy`)).error, null);
    for (const name of [path, `${path}.copy`]) {
      const answer = await fetch(`${URL_}/storage/v1/object/public/open/${name}`);
      assert.equal(answer.headers.get("content-encoding"), "gzip");
      assert.equal(await answer.text(), text);
    }
    const info = await http(`/storage/v1/object/info/open/${path}`, { key: SECRET_KEY });
    assert.equal(info.body.content_encoding, "gzip");
    const render = await http(`/storage/v1/render/image/public/open/${path}`);
    assert.equal(render.body.message, "Cannot transform a content-encoded object");

    const send = async (encoding: string) => {
      const name = randomUUID();
      const made = await http(`/storage/v1/object/open/${name}`, {
        method: "POST",
        key: SECRET_KEY,
        headers: { "Content-Encoding": encoding },
        body: "plain",
      });
      if (made.status !== 200) return made.body.message;
      const { headers } = await fetch(`${URL_}/storage/v1/object/public/open/${name}`);
      return headers.get("content-encoding");
    };
    for (const none of ["Identity", "aws-chunked"]) assert.equal(await send(none), null);
    assert.equal(await send("g zip"), "Invalid Parameter contentEncoding");
  });

  test("tells search engines what they may show", async () => {
    const folder = randomUUID();
    const send = (name: string, robots: string, body: BodyInit = "x") => {
      const headers = { "X-Robots-Tag": robots };
      const path = `/storage/v1/object/open/${folder}/${name}`;
      return http(path, { method: "POST", key: SECRET_KEY, headers, body });
    };
    const said = async (name: string) => {
      const answer = await fetch(`${URL_}/storage/v1/object/public/open/${folder}/${name}`);
      return answer.headers.get("x-robots-tag");
    };
    const rules = "googlebot: noindex, max-snippet: 5, unavailable_after: 25 Jun 2030 15:00:00 PST";
    const form = new FormData();
    form.set("", new Blob(["x"]));
    assert.equal((await send("a", rules)).status, 200);
    assert.equal((await send("b", "all", form)).status, 200);
    assert.equal((await send("c", " ")).status, 200);
    const bucket = admin.storage.from("open");
    assert.equal((await bucket.copy(`${folder}/a`, `${folder}/d`)).error, null);
    const all = await Promise.all(["a", "b", "c", "d"].map(said));
    assert.deepEqual(all, [rules, "all", "none", rules]);
    for (const [wrong, problem] of [
      ["noindx", 'Invalid X-Robots-Tag rule: "noindx"'],
      ["none,,all", "X-Robots-Tag header contains empty rule"],
      ["bot:", 'X-Robots-Tag user agent "bot" has no rules specified'],
      ["max-snippet:", 'X-Robots-Tag rule "max-snippet" requires a value'],
      ["max-snippet: x", 'X-Robots-Tag "max-snippet" value must be an integer >= -1, got: "x"'],
    ]) {
      const { status, body } = await send("f", wrong);
      const message = `Invalid X-Robots-Tag header: ${problem}`;
      assert.deepEqual([status, body.error, body.message], [400, "invalid_x_robots_tag", message]);
    }
  });

  test("replaces a file only when asked", async () => {
    const path = await upload();
    const other = new Blob(["other"], { type: "image/jpeg" });
    const again = await images(ada).upload(path, other);
    assert.deepEqual(
      [refusal(again.error), again.error?.message],
      ["409", "The resource already exists"],
    );
    assert.equal((await images(ada).upload(path, other, { upsert: true })).error, null);
    assert.equal(await (await images(ada).download(path)).data?.text(), "other");
    assert.equal((await images(ada).update(path, PNG)).error, null);
    assert.equal((await images(ada).download(path)).data?.size, PNG.size);
  });

  test("keeps to the bucket's types and size", async () => {
    const path = `${ada.id}/${randomUUID()}`;
    const svg = new Blob(["<svg/>"], { type: "image/svg+xml" });
    assert.equal(refusal((await images(ada).upload(path, svg)).error), "415");
    const big = new Blob([new Uint8Array(1001)], { type: "image/png" });
    assert.equal(refusal((await images(ada).upload(path, big)).error), "413");
    assert.equal(refusal((await images(ada).download(path)).error), "404");
    const nowhere = await ada.db.storage.from("nowhere").upload(path, PNG);
    assert.equal(refusal(nowhere.error), "404");
  });

  test("stays inside the caller's folder", async () => {
    const token = ada.session.access_token;
    assert.equal(refusal((await images(bob).upload(`${ada.id}/x.png`, PNG)).error), "403");
    assert.equal(
      refusal((await client().storage.from("images").upload("x.png", PNG)).error),
      "403",
    );
    for (const name of [
      `${ada.id}/%2e%2e/${bob.id}/x.png`,
      `${ada.id}/%2e%2e%2f%2e%2e%2fx.png`,
      `${ada.id}/a%5c..%5cx.png`,
      `${ada.id}/a%00.png`,
      `${ada.id}/%E4%BD%A0.png`,
    ]) {
      const answer = await http(`/storage/v1/object/images/${name}`, {
        method: "POST",
        token,
        body: PNG,
        headers: { "Content-Type": "image/png" },
      });
      assert.equal(answer.status, 400, name);
    }
  });

  test("needs no right to read, only to add", async () => {
    const inbox = client().storage.from("inbox");
    const name = `${randomUUID()}.txt`;
    assert.equal((await inbox.upload(name, PNG)).error, null);
    assert.equal(refusal((await inbox.download(name)).error), "404");
    assert.equal((await inbox.createSignedUploadUrl(`${name}.2`)).error, null);
  });

  test("lets a signed link upload one file", async () => {
    const path = `${ada.id}/${randomUUID()}.png`;
    const signed = await images(ada).createSignedUploadUrl(path);
    assert.equal(signed.error, null);
    const anyone = client().storage.from("images");
    const other = await anyone.uploadToSignedUrl(`${ada.id}/other.png`, signed.data!.token, PNG);
    assert.equal(refusal(other.error), "400");
    assert.equal((await anyone.uploadToSignedUrl(path, signed.data!.token, PNG)).error, null);
    assert.equal((await images(ada).download(path)).data?.size, PNG.size);
    const denied = await images(bob).createSignedUploadUrl(path);
    assert.equal(refusal(denied.error), "403");
  });
});

describe("reading", () => {
  test("is the owner's alone in a private bucket", async () => {
    const path = await upload();
    assert.equal(refusal((await images(bob).download(path)).error), "404");
    assert.equal((await http(`/storage/v1/object/images/${path}`)).status, 400);
    const open = await get(`${URL_}/storage/v1/object/public/images/${path}`);
    assert.equal(open.status, 400);
  });

  test("is anyone's in a public one", async () => {
    const name = `${randomUUID()}/note.txt`;
    const bucket = admin.storage.from("open");
    const text = new Blob(["hello"], { type: "text/plain" });
    assert.equal((await bucket.upload(name, text)).error, null);
    const read = await get(bucket.getPublicUrl(name).data.publicUrl);
    assert.equal(new TextDecoder().decode(read.body), "hello");
    const told = await get(`${URL_}/storage/v1/object/info/public/open/${name}`);
    assert.equal(told.status, 200);
    assert.equal(JSON.parse(new TextDecoder().decode(told.body)).name, name);
    const saved = await get(bucket.getPublicUrl(name, { download: true }).data.publicUrl);
    assert.match(saved.headers.get("content-disposition") ?? "", /^attachment/);
  });

  test("answers ranges and unchanged files", async () => {
    const path = await upload();
    const { data } = await images(ada).createSignedUrl(path, 60);
    const part = await get(data!.signedUrl, { Range: "bytes=1-3" });
    assert.deepEqual([part.status, new TextDecoder().decode(part.body)], [206, "PNG"]);
    assert.equal(part.headers.get("content-range"), `bytes 1-3/${PNG.size}`);
    const whole = await get(data!.signedUrl);
    const same = await get(data!.signedUrl, { "If-None-Match": whole.headers.get("etag") });
    assert.deepEqual([same.status, same.body.length], [304, 0]);
  });
});

describe("signing", () => {
  test("opens a file to whoever has the link, until it expires", async () => {
    const path = await upload(ada, `${ada.id}/with space ${randomUUID()}.png`);
    const { data } = await images(ada).createSignedUrl(path, 1);
    const url = data!.signedUrl;
    const read = await get(url);
    assert.deepEqual([read.status, read.body], [200, await PNG.bytes()]);
    const [address, token] = url.split("?token=");
    assert.equal((await get(`${url}x`)).status, 400);
    assert.equal((await get(address)).status, 400);
    const elsewhere = `${URL_}/storage/v1/object/sign/images/${await upload()}?token=${token}`;
    assert.equal((await get(elsewhere)).status, 400);
    await new Promise((done) => setTimeout(done, 2100));
    assert.equal((await get(url)).status, 400);
  });

  test("offers a file for download under a name", async () => {
    const path = await upload();
    const { data } = await images(ada).createSignedUrl(path, 60, { download: "my cat.png" });
    const disposition = (await get(data!.signedUrl)).headers.get("content-disposition");
    assert.match(disposition ?? "", /^attachment;.*filename\*=UTF-8''my%20cat(\.|%2E)png/);
  });

  test("signs several at once, saying which it could not", async () => {
    const path = await upload();
    const missing = `${ada.id}/missing.png`;
    const { data } = await images(ada).createSignedUrls([path, missing], 60);
    assert.equal((await get(data![0].signedUrl!)).status, 200);
    assert.equal(data![1].path, missing);
    assert.match(data![1].error ?? "", /does not exist or you do not have access/);
    const others = await images(bob).createSignedUrls([path], 60);
    assert.ok(others.data![0].error);
    assert.equal(refusal((await images(bob).createSignedUrl(path, 60)).error), "404");
  });
});

describe("managing files", () => {
  test("lists folders and files", async () => {
    const user = await newUser();
    for (const name of ["b.png", "A.png", "deep/c.png"]) await upload(user, `${user.id}/${name}`);
    const names = async (folder: string, options = {}) =>
      (await images(user).list(folder, options)).data?.map((entry) => entry.name);
    assert.deepEqual(await names(""), [user.id]);
    assert.deepEqual(await names(user.id), ["A.png", "b.png", "deep"]);
    assert.deepEqual(await names(user.id, { limit: 1, offset: 1 }), ["b.png"]);
    assert.deepEqual(await names(user.id, { search: "b" }), ["b.png"]);
    const newest = { sortBy: { column: "created_at", order: "desc" } };
    assert.deepEqual(await names(user.id, newest), ["deep", "A.png", "b.png"]);
    const [folder] = (await images(user).list("")).data!;
    assert.equal(folder.id, null);
    const [file] = (await images(user).list(`${user.id}/deep`)).data!;
    assert.equal(file.metadata?.size, PNG.size);
    assert.deepEqual((await images(bob).list(user.id)).data, []);
  });

  test("finds the one of a name", async () => {
    const user = await newUser();
    const [name, folder] = [`${user.id}/a.png`, user.id];
    for (const path of [name, `${user.id}/a.png.bak`]) await upload(user, path);
    const ask = async (path: string, json: object) => {
      const token = user.session.access_token;
      return (await http(`/storage/v1/object/${path}/images`, { token, json })).body;
    };
    const names = (found: { name: string }[]) => found.map((entry) => entry.name);
    const exact = { exactMatch: true };
    assert.deepEqual(names(await ask("list", { ...exact, prefix: name })), [name]);
    assert.deepEqual(names(await ask("list", { ...exact, prefix: name, search: "A." })), [name]);
    for (const other of [
      { prefix: folder },
      { prefix: `${name}/` },
      { prefix: name, search: "zz" },
    ])
      assert.deepEqual(await ask("list", { ...exact, ...other }), []);
    const { objects, folders, hasNext } = await ask("list-v2", {
      ...{ ...exact, prefix: name, with_delimiter: true },
    });
    assert.deepEqual([names(objects), folders, hasNext], [[name], [], false]);
    assert.ok(!("key" in objects[0]));
    const first = await ask("list-v2", { prefix: name, limit: 1 });
    const mixed = await ask("list-v2", { ...exact, prefix: name, cursor: first.nextCursor });
    assert.equal(mixed.code, "InvalidParameter");
  });

  test("moves and copies", async () => {
    const path = await upload();
    const [copy, moved] = [`${ada.id}/${randomUUID()}.png`, `${ada.id}/m/${randomUUID()}.png`];
    assert.equal((await images(ada).copy(path, copy)).error, null);
    assert.equal((await images(ada).move(copy, moved)).error, null);
    assert.equal((await images(ada).download(path)).data?.size, PNG.size);
    assert.equal((await images(ada).download(moved)).data?.size, PNG.size);
    assert.equal(refusal((await images(ada).download(copy)).error), "404");
    assert.equal(refusal((await images(ada).move(copy, moved)).error), "404");
    assert.equal(refusal((await images(ada).move(path, moved)).error), "409");
    assert.equal(refusal((await images(ada).copy(path, `${bob.id}/x.png`)).error), "403");
  });

  test("removes only what the caller may", async () => {
    const path = await upload();
    assert.deepEqual((await images(bob).remove([path])).data, []);
    const removed = await images(ada).remove([path, `${ada.id}/missing.png`]);
    assert.deepEqual(
      removed.data?.map((file) => file.name),
      [path],
    );
    assert.equal(refusal((await images(ada).download(path)).error), "404");
    const one = await http(`/storage/v1/object/images/${path}`, {
      method: "DELETE",
      token: ada.session.access_token,
    });
    assert.deepEqual([one.status, one.body.statusCode], [400, "404"]);
  });
});

describe("buckets", () => {
  test("belong to a secret key", async () => {
    const id = `b-${randomUUID()}`;
    const { storage } = admin;
    const made = await storage.createBucket(id, { public: false, fileSizeLimit: "1KB" });
    assert.equal(made.data?.name, id);
    assert.equal(refusal((await storage.createBucket(id)).error), "409");
    assert.equal((await storage.getBucket(id)).data?.file_size_limit, 1000);
    assert.equal((await storage.updateBucket(id, { public: true })).error, null);
    assert.equal((await storage.getBucket(id)).data?.public, true);
    assert.ok((await storage.listBuckets()).data?.some((bucket) => bucket.id === id));
    await storage.from(id).upload("a/b.txt", new Blob(["x"], { type: "text/plain" }));
    assert.equal(refusal((await storage.deleteBucket(id)).error), "409");
    assert.equal((await storage.emptyBucket(id)).error, null);
    // Supabase empties in the background.
    let deleted = await storage.deleteBucket(id);
    for (let attempt = 0; deleted.error && attempt < 50; attempt++) {
      await new Promise((done) => setTimeout(done, 100));
      deleted = await storage.deleteBucket(id);
    }
    assert.equal(deleted.error, null);
    assert.equal(refusal((await storage.getBucket(id)).error), "404");
    assert.equal(refusal((await ada.db.storage.createBucket(id)).error), "403");
    assert.deepEqual((await ada.db.storage.listBuckets()).data, []);
  });
});

test("has nobody to tell of an old copy, unless it is set", async () => {
  for (const { data, error } of [
    await admin.storage.from("open").purgeCache("a.txt"),
    await admin.storage.purgeBucketCache("open", { transformations: true }),
  ]) {
    assert.equal(data, null);
    assert.match(
      error!.message,
      /^Missing Required Parameter .*CDN_PURGE_(ENDPOINT_)?URL is not set/,
    );
  }
  const { error } = await ada.db.storage.from("open").purgeCache("a.txt");
  assert.deepEqual([refusal(error), error?.message], ["403", "Access denied: Invalid role"]);
});

test("says what it does not do", { skip: onSupabase }, async () => {
  const answer = await http("/storage/v1/iceberg", { key: SECRET_KEY });
  assert.equal(answer.status, 501);
  assert.match(answer.body.message, /Analytics buckets is not supported/);
});
