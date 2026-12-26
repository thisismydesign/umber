// What an application made on Supabase may call beside its services: Storage's SQL functions, pgjwt's, and the less
// used options of Storage.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { before, describe, test } from "node:test";
import { SECRET_KEY, admin, http, newUser } from "../lib/client.ts";

const text = (body: string) => new Blob([body], { type: "text/plain" });
const ours = async (call: PromiseLike<{ data: any; error: any }>) => {
  const { data, error } = await call;
  if (error) throw error;
  return data;
};
const key = SECRET_KEY;

describe("files, by Storage's SQL functions", () => {
  const folder = randomUUID();
  const search = (prefix: string, options = {}) =>
    ours(admin.rpc("files_by_search", { prefix: `${folder}/${prefix}`, bucket: "names", options }));
  const page = (prefix: string, options = {}) =>
    ours(admin.rpc("files_by_page", { prefix: `${folder}/${prefix}`, bucket: "names", options }));
  const names = (found: { name: string }[] | null) => found?.map((each) => each.name);

  before(async () => {
    for (const name of ["a.txt", "B.txt", "b/1.txt", "b/2.txt", "B/3.txt", "b/c/4.txt", "z"])
      await ours(admin.storage.from("names").upload(`${folder}/${name}`, text(name)));
  });

  test("are found whatever their case, a folder once", async () => {
    const found = await search("");
    assert.deepEqual(names(found), ["a.txt", "B.txt", "b", "z"]);
    const [file, , inner] = found;
    assert.equal(file.metadata.size, 5);
    assert.deepEqual(
      [file.archived_at, file.is_delete_marker, file.is_versioned],
      [null, false, false],
    );
    assert.deepEqual([inner.metadata, inner.is_versioned], [null, null]);
    assert.deepEqual(names(await search("b/")), ["1.txt", "2.txt", "3.txt", "c"]);
    assert.deepEqual(names(await search("", { search: "B." })), ["B.txt"]);
    assert.deepEqual(names(await search("", { limit: 2, offset: 1 })), ["B.txt", "b"]);
    assert.deepEqual(names(await search("", { order: "desc" })), ["z", "b", "B.txt", "a.txt"]);
    // Folders first, and each as it is written.
    const newest = await search("", { column: "created_at", order: "desc" });
    assert.deepEqual(names(newest)?.slice(2), ["z", "B.txt", "a.txt"]);
    assert.deepEqual(names(newest)?.slice(0, 2).sort(), ["B", "b"]);
    assert.equal(await search("nothing"), null);
  });

  test("come page by page", async () => {
    const whole = (...names: string[]) =>
      names.map((name) => [folder, `${folder}/${name}`, name.endsWith("/")]);
    assert.deepEqual(await page("", { limit: 3 }), whole("B.txt", "B/", "a.txt"));
    assert.deepEqual(await page("", { after: `${folder}/a.txt` }), whole("b/", "z"));
    // Not all of that folder was told yet.
    assert.deepEqual(await page("", { after: `${folder}/b/1.txt` }), whole("b/", "z"));
    assert.deepEqual(
      await page("", { after: `${folder}/b/`, order: "desc" }),
      whole("a.txt", "B/", "B.txt"),
    );
    assert.deepEqual(await page("b/", { level: 3 }), [
      ["1.txt", `${folder}/b/1.txt`, false],
      ["2.txt", `${folder}/b/2.txt`, false],
      ["c", `${folder}/b/c/`, true],
    ]);
  });

  test("are counted, and never lost to a query", async () => {
    assert.ok((await ours(admin.rpc("bucket_size", { bucket: "names" }))) >= 37);
    const forget = ours(admin.rpc("forget_files", { bucket: "names" }));
    await assert.rejects(forget, {
      code: "42501",
      message: /^Direct deletion from storage tables is not allowed/,
    });
    assert.equal((await search("")).length, 4);
  });
});

test("policies tell what is asked of Storage", async () => {
  const { db, id } = await newUser();
  const bucket = db.storage.from("names only");
  await ours(bucket.upload(`${id}/a`, text("a"), { upsert: false }));
  assert.deepEqual(
    (await ours(bucket.list(id))).map((file: { name: string }) => file.name),
    ["a"],
  );
  const read = await bucket.download(`${id}/a`);
  assert.ok(read.error);
  const copied = await bucket.copy(`${id}/a`, `${id}/b`);
  assert.ok(copied.error);
});

test("buckets are listed as asked", async () => {
  const some = randomUUID().slice(0, 8);
  for (const name of ["b", "C", "a"]) await ours(admin.storage.createBucket(`${some}-${name}`));
  const list = async (options: object) =>
    (await ours(admin.storage.listBuckets(options))).map((bucket: { name: string }) =>
      bucket.name.slice(9),
    );
  const search = some.toUpperCase();
  assert.deepEqual((await list({ search })).sort(), ["C", "a", "b"]);
  const newest = { search, sortColumn: "created_at", sortOrder: "desc" };
  assert.deepEqual(await list(newest), ["a", "C", "b"]);
  assert.deepEqual(await list({ ...newest, limit: 1, offset: 1 }), ["C"]);
  assert.deepEqual(await list({ search: `${some}_` }), []);
  for (const [query, message] of [
    ["limit=0", "querystring/limit must be >= 1"],
    ["limit=a", "querystring/limit must be integer"],
    ["offset=-1", "querystring/offset must be >= 0"],
    ["sortColumn=owner", "querystring/sortColumn must be equal to one of the allowed values"],
    ["sortOrder=up", "querystring/sortOrder must be equal to one of the allowed values"],
  ]) {
    const refused = await http(`/storage/v1/bucket?${query}`, { key });
    assert.deepEqual([refused.status, refused.body.message], [400, message]);
  }
  for (const name of ["b", "C", "a"]) await ours(admin.storage.deleteBucket(`${some}-${name}`));
});

test("a copy is described, and may be described anew", async () => {
  const { db, id, session } = await newUser();
  const [from, to] = [`${id}/from.png`, `${id}/to.png`];
  const png = new Blob([Uint8Array.of(0x89, 0x50, 0x4e, 0x47)], { type: "image/png" });
  await ours(
    db.storage.from("images").upload(from, png, { metadata: { by: "ada" }, cacheControl: "60" }),
  );
  const copy = async (more: object, headers = {}) => {
    const json = { bucketId: "images", sourceKey: from, destinationKey: to, ...more };
    const upsert = { "x-upsert": "true", ...headers };
    const answer = await http("/storage/v1/object/copy", {
      json,
      headers: upsert,
      token: session.access_token,
    });
    assert.equal(answer.status, 200);
    return answer.body;
  };
  const same = await copy({});
  assert.partialDeepStrictEqual(same, {
    ...{ Key: `images/${to}`, Id: same.id, name: to, bucket_id: "images", owner_id: id },
    metadata: { size: 4, mimetype: "image/png", cacheControl: "max-age=60" },
    user_metadata: { by: "ada" },
    ...{ archived_at: null, is_delete_marker: false, is_versioned: false },
  });
  assert.ok(same.version && Date.parse(same.created_at) && !("path_tokens" in same));
  const ignored = await copy({ metadata: { mimetype: "image/jpeg" } });
  assert.equal(ignored.metadata.mimetype, "image/png");
  const anew = { copyMetadata: false, metadata: { mimetype: "image/jpeg" } };
  const by = Buffer.from(JSON.stringify({ by: "bob" })).toString("base64");
  const other = await copy(anew, { "x-metadata": by });
  assert.partialDeepStrictEqual(other, {
    metadata: { mimetype: "image/jpeg", cacheControl: "max-age=60" },
    user_metadata: { by: "bob" },
  });
  const itself = { sourceKey: to, destinationKey: to, copyMetadata: false };
  const again = await copy({ ...itself, metadata: { mimetype: "image/png" } });
  assert.deepEqual([again.id, again.metadata.mimetype], [other.id, "image/png"]);
  assert.deepEqual(again.user_metadata, { by: "bob" });
  const served = await db.storage.from("images").download(to);
  assert.deepEqual([served.data?.type, served.data?.size], ["image/png", 4]);
  const twice = await http("/storage/v1/object/copy", {
    json: { bucketId: "images", ...itself },
    token: session.access_token,
  });
  assert.equal(twice.body.statusCode, "409");
  const bare = await copy({ copyMetadata: false, destinationKey: `${id}/bare.png` });
  assert.equal(bare.user_metadata, null);
});

test("Storage says its version", async () => {
  const answer = await http("/storage/v1/version", { key });
  assert.equal(answer.status, 200);
  assert.match(String(answer.body), /^\d+\.\d+\.\d+$/);
});

test("pgjwt signs and verifies", async () => {
  const claims = { sub: "ada", exp: 4102444800 };
  const sign = (claims: object, algorithm: string) =>
    ours(admin.rpc("token", { claims, secret: "a secret", algorithm }));
  const { token, ...said } = await sign(claims, "HS256");
  assert.deepEqual(said, { header: { alg: "HS256", typ: "JWT" }, payload: claims, valid: true });
  assert.match(token, /^[\w-]+\.[\w-]+\.[\w-]{43}$/);
  assert.equal((await sign({ exp: 1 }, "HS512")).valid, false);
  await assert.rejects(sign(claims, "RS256"), { message: 'Cannot use "": No such hash algorithm' });
});
