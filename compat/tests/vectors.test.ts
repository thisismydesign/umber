import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, before, describe, test } from "node:test";
import {
  ListVectorBucketsCommand,
  PutVectorsCommand,
  QueryVectorsCommand,
  S3VectorsClient,
} from "@aws-sdk/client-s3vectors";
import {
  ANON_KEY,
  PUBLISHABLE_KEY,
  S3_KEY,
  SECRET_KEY,
  URL_,
  admin,
  newUser,
  onSupabase,
} from "../lib/client.ts";

const { vectors } = admin.storage;
const name = randomUUID();
const bucket = vectors.from(name);
const index = bucket.index("docs");
const at = { vectorBucketName: name, indexName: "docs" };

/** The status, and the answer or what is wrong. */
async function ask(action: string, body: object, key = SECRET_KEY): Promise<[number, unknown]> {
  const answer = await fetch(`${URL_}/storage/v1/vector/${action}`, {
    method: "POST",
    headers: {
      apikey: key === SECRET_KEY ? key : PUBLISHABLE_KEY,
      authorization: `Bearer ${key}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(body),
  });
  const text = await answer.text();
  const json = text && JSON.parse(text);
  return [answer.status, answer.ok ? json : `${json.code}: ${json.message}`];
}
const query = (more: object) =>
  ask("QueryVectors", { ...at, queryVector: { float32: [1, 0, 0] }, topK: 10, ...more });
/** The keys of what a filter leaves, by themselves. */
async function kept(filter: object) {
  const [status, answer] = await query({ filter });
  assert.equal(status, 200, JSON.stringify(answer));
  return (answer as { vectors: { key: string }[] }).vectors.map(({ key }) => key).join("");
}

describe("vector buckets", () => {
  before(async () => {
    assert.equal((await vectors.createBucket(name)).error, null);
    const { error } = await bucket.createIndex({
      indexName: "docs",
      dataType: "float32",
      dimension: 3,
      distanceMetric: "cosine",
      metadataConfiguration: { nonFilterableMetadataKeys: ["raw"] },
    });
    assert.equal(error, null);
    const put = await index.putVectors({
      vectors: [
        {
          key: "a",
          data: { float32: [1, 0, 0] },
          metadata: { kind: "x", n: 1, tags: ["p", "q"], raw: "text", on: true } as object,
        },
        { key: "b", data: { float32: [0.5, 0.1, 0] }, metadata: { kind: "y", n: 2.5, on: false } },
        { key: "c", data: { float32: [0, 1, 0.333333333] } },
      ],
    });
    assert.equal(put.error, null);
  });
  after(async () => {
    await bucket.deleteIndex("docs");
    assert.equal((await vectors.deleteBucket(name)).error, null);
  });

  test("are made, told of and deleted when empty", async () => {
    const other = `${name}-2`;
    const now = Date.now() / 1000;
    assert.deepEqual(await ask("CreateVectorBucket", { vectorBucketName: other }), [200, ""]);
    assert.deepEqual(await ask("CreateVectorBucket", { vectorBucketName: other }), [
      409,
      `ConflictException: vector bucket "${other}" already exists`,
    ]);
    const { data } = await vectors.getBucket(other);
    assert.equal(data?.vectorBucket.vectorBucketName, other);
    assert.ok(Math.abs(data.vectorBucket.creationTime! - now) < 60);

    const first = await vectors.listBuckets({ prefix: name, maxResults: 1 });
    assert.deepEqual(
      first.data?.vectorBuckets.map((it) => it.vectorBucketName),
      [name],
    );
    const { nextToken } = first.data!;
    assert.equal(nextToken, name);
    const rest = await vectors.listBuckets({ prefix: name, nextToken });
    assert.deepEqual(
      rest.data?.vectorBuckets.map((it) => it.vectorBucketName),
      [other],
    );
    assert.equal(rest.data?.nextToken, undefined);

    assert.equal((await vectors.deleteBucket(other)).error, null);
    assert.equal((await vectors.deleteBucket(other)).error, null);
    const gone = `NotFoundException: resource "${other}" not found`;
    assert.deepEqual(await ask("GetVectorBucket", { vectorBucketName: other }), [404, gone]);
    assert.deepEqual(await ask("DeleteVectorBucket", { vectorBucketName: name }), [
      400,
      `VectorBucketNotEmpty: Vector Bucket "${name}" not empty`,
    ]);
  });

  test("have indexes", async () => {
    const { data } = await bucket.getIndex("docs");
    const { creationTime, ...told } = data!.index;
    assert.ok(creationTime);
    assert.deepEqual(told, {
      indexName: "docs",
      vectorBucketName: name,
      dataType: "float32",
      dimension: 3,
      distanceMetric: "cosine",
      metadataConfiguration: { nonFilterableMetadataKeys: ["raw"] },
    });
    const next = { indexName: "docs.2", dataType: "float32", distanceMetric: "euclidean" } as const;
    assert.equal((await bucket.createIndex({ ...next, dimension: 2 })).error, null);
    const listed = async (options: object) => {
      const { data } = await bucket.listIndexes(options);
      return [data?.indexes.map((it) => it.indexName).join(), data?.nextToken];
    };
    assert.deepEqual(await listed({}), ["docs,docs.2", undefined]);
    assert.deepEqual(await listed({ maxResults: 1 }), ["docs", "docs"]);
    assert.deepEqual(await listed({ nextToken: "docs" }), ["docs.2", undefined]);
    assert.deepEqual(await listed({ prefix: "docs." }), ["docs.2", undefined]);

    const flat = bucket.index("docs.2");
    const point = (key: string, float32: number[]) => ({ key, data: { float32 } });
    await flat.putVectors({ vectors: [point("far", [3, 4]), point("near", [0, 2])] });
    const { data: found } = await flat.queryVectors({
      queryVector: { float32: [0, 0] },
      topK: 1,
      returnDistance: true,
    });
    assert.equal(found?.distanceMetric, "euclidean");
    assert.deepEqual(found.vectors, [{ key: "near", distance: 2 }]);
    assert.equal((await bucket.deleteIndex("docs.2")).error, null);
    const gone = `NotFoundException: resource "docs.2" not found`;
    const missing = { ...at, indexName: "docs.2" };
    for (const [action, more] of [
      ["DeleteIndex", {}],
      ["GetIndex", {}],
      ["ListVectors", {}],
      ["GetVectors", { keys: ["a"] }],
      ["DeleteVectors", { keys: ["a"] }],
      ["PutVectors", { vectors: [point("a", [1, 2])] }],
      ["QueryVectors", { queryVector: { float32: [1, 2] }, topK: 1 }],
    ] as const)
      assert.deepEqual(await ask(action, { ...missing, ...more }), [404, gone], action);

    const made = { ...at, ...next, dimension: 2 };
    const create = async (more: object) => (await ask("CreateIndex", { ...made, ...more }))[1];
    assert.match(String(await create({ indexName: "docs" })), /^ConflictException: vector index/);
    const none = await create({ vectorBucketName: "none" });
    assert.equal(none, `NotFoundException: resource "none" not found`);
    assert.match(String(await create({ dimension: 4001 })), /^InvalidParameter: dimension must be/);
    const hidden = (keys: unknown) => ({ nonFilterableMetadataKeys: keys });
    for (const wrong of [
      { dataType: "float64" },
      { distanceMetric: "dotproduct" },
      { distanceMetric: undefined },
      { dimension: 0 },
      { dimension: undefined },
      { dimension: 5000 },
      { indexName: "Docs" },
      { indexName: "ab" },
      { indexName: "docs-" },
      { metadataConfiguration: hidden([]) },
      { metadataConfiguration: hidden(["a", "a"]) },
      { metadataConfiguration: hidden([""]) },
      { metadataConfiguration: {} },
    ])
      assert.match(String(await create(wrong)), /^InvalidRequest: body/, JSON.stringify(wrong));
  });

  test("give vectors back by key and in pages", async () => {
    const some = await index.getVectors({ keys: ["c", "a", "none"] });
    const keys = some.data?.vectors.map((it) => it.key).sort();
    assert.deepEqual(keys, ["a", "c"]);
    const whole = await index.getVectors({ keys: ["a"], returnData: true, returnMetadata: true });
    assert.deepEqual(whole.data?.vectors, [
      {
        key: "a",
        data: { float32: [1, 0, 0] },
        metadata: { kind: "x", n: 1, tags: ["p", "q"], raw: "text", on: true },
      },
    ]);
    // In halves, as pgvector keeps them.
    const rounded = await index.getVectors({ keys: ["c"], returnData: true });
    assert.deepEqual(rounded.data?.vectors, [{ key: "c", data: { float32: [0, 1, 0.33325195] } }]);

    const first = await index.listVectors({ maxResults: 2, returnMetadata: true });
    assert.equal(first.data?.nextToken, "b");
    assert.deepEqual(first.data?.vectors[1], {
      key: "b",
      metadata: { kind: "y", n: 2.5, on: false },
    });
    const { data } = await index.listVectors({ nextToken: "b", returnMetadata: true });
    assert.deepEqual(data, { vectors: [{ key: "c", metadata: {} }] });
    const segments = [0, 1, 2].map((segmentIndex) =>
      index.listVectors({ segmentCount: 3, segmentIndex }),
    );
    const all = (await Promise.all(segments)).flatMap(({ data }) => data!.vectors);
    assert.equal(
      all
        .map((it) => it.key)
        .sort()
        .join(""),
      "abc",
    );
    const alone = await ask("ListVectors", { ...at, segmentCount: 2 });
    const together = "InvalidParameter: segmentCount and segmentIndex must be provided together";
    assert.deepEqual(alone, [400, together]);
    const past = await ask("ListVectors", { ...at, segmentCount: 2, segmentIndex: 2 });
    assert.deepEqual(past, [400, "InvalidParameter: segmentIndex must be less than segmentCount"]);
  });

  test("find the nearest", async () => {
    const { data } = await index.queryVectors({
      queryVector: { float32: [1, 0, 0] },
      topK: 2,
      returnDistance: true,
      returnMetadata: true,
      filter: { n: { $lt: 100 } },
    });
    assert.equal(data?.distanceMetric, "cosine");
    const [a, b] = data.vectors;
    assert.deepEqual([a?.key, a?.distance, a?.metadata?.kind], ["a", 0, "x"]);
    assert.equal(b?.key, "b");
    assert.ok(Math.abs(b.distance! - 0.0194) < 0.001);
    assert.deepEqual(await query({}), [
      200,
      { vectors: [{ key: "a" }, { key: "b" }, { key: "c" }], distanceMetric: "cosine" },
    ]);
  });

  test("find by metadata", async () => {
    for (const [filter, keys] of [
      [{ kind: "x" }, "a"],
      [{ kind: { $eq: "y" } }, "b"],
      [{ kind: { $ne: "x" } }, "b"],
      [{ tags: "p" }, "a"],
      [{ tags: { $ne: "p" } }, ""],
      [{ tags: { $ne: "z" } }, "a"],
      [{ tags: { $in: ["z", "q"] } }, "a"],
      [{ tags: { $nin: ["z", "q"] } }, ""],
      [{ kind: { $in: ["y", 1] } }, "b"],
      [{ kind: { $nin: ["y", 1] } }, "a"],
      [{ n: 1 }, "a"],
      [{ n: "1" }, ""],
      [{ n: { $gt: 1 } }, "b"],
      [{ n: { $gte: 1, $lt: 2.5 } }, "a"],
      [{ n: { $lte: 2.5 } }, "ab"],
      [{ kind: { $gt: 1 } }, ""],
      [{ on: false }, "b"],
      [{ n: { $exists: false } }, "c"],
      [{ n: { $exists: true }, kind: "y" }, "b"],
      [{ $or: [{ kind: "x" }, { n: { $exists: false } }] }, "ac"],
      [{ $and: [{ on: true }, { $or: [{ n: 1 }, { n: 2 }] }] }, "a"],
      [{ "it's $1": 1 }, ""],
    ] as const)
      assert.equal(await kept(filter), keys, JSON.stringify(filter));

    const [status, hidden] = await query({ filter: { $and: [{ raw: "text" }] } });
    const message = 'InvalidParameter: Metadata key "raw" is configured as non-filterable';
    assert.deepEqual([status, hidden], [400, message]);
    assert.deepEqual(await query({ filter: {} }), [
      400,
      "InvalidParameter: Filter must contain at least one clause",
    ]);
    for (const filter of [
      "x",
      { kind: null },
      { kind: { $like: "x" } },
      { kind: { $gt: "x" } },
      { kind: { $in: [] } },
      { kind: { $in: [null] } },
      { kind: { $exists: 1 } },
      { $and: [] },
      { $and: [{ n: 1 }], kind: "x" },
      { $not: { n: 1 } },
    ]) {
      const [status, answer] = await query({ filter });
      assert.match(`${status} ${answer}`, /^400 InvalidRequest: body\/filter/, String(answer));
    }
  });

  test("replace and delete vectors", async () => {
    const one = (float32: number[], metadata = {}) => ({ key: "d", data: { float32 }, metadata });
    const there = async () =>
      (await index.getVectors({ keys: ["d"], returnData: true, returnMetadata: true })).data
        ?.vectors;
    await index.putVectors({ vectors: [one([0, 0, 1], { kind: "z" })] });
    await index.putVectors({ vectors: [one([0, 0, 2])] });
    assert.deepEqual(await there(), [{ key: "d", data: { float32: [0, 0, 2] }, metadata: {} }]);
    assert.equal((await index.deleteVectors({ keys: ["d", "none"] })).error, null);
    assert.deepEqual(await there(), []);
  });

  test("take no vectors that they could not keep", async () => {
    const put = async (...vectors: object[]) => (await ask("PutVectors", { ...at, vectors }))[1];
    const one = (more: object) => ({ key: "e", data: { float32: [1, 2, 3] }, ...more });
    const twice = "InvalidParameter: Request must not contain duplicate keys";
    assert.equal(await put(one({}), one({})), twice);
    for (const [metadata, message] of [
      [Object.fromEntries(Array.from({ length: 51 }, (_, n) => [n, 1])), "Metadata must have at"],
      [{ long: "x".repeat(2050) }, "Filterable metadata must have at most 2048 bytes"],
      [{ raw: "x".repeat(41_000) }, "Total metadata must have at most 40960 bytes"],
    ] as const) {
      const problem = `InvalidParameter: Invalid record for key 'e': ${message}`;
      assert.ok(String(await put(one({ metadata }))).startsWith(problem), message);
    }
    for (const wrong of [
      {},
      one({ key: undefined }),
      one({ key: "" }),
      one({ key: "x".repeat(1025) }),
      one({ data: {} }),
      one({ data: { float32: [] } }),
      one({ data: { float32: ["1"] } }),
      one({ metadata: { a: null } }),
      one({ metadata: { a: { b: 1 } } }),
      one({ metadata: { a: [[1]] } }),
      one({ metadata: [] }),
    ])
      assert.match(String(await put(wrong)), /^InvalidRequest: body\/vectors/, String(wrong));
    assert.match(String(await put()), /^InvalidRequest: body\/vectors/);
    const [status] = await ask("PutVectors", { ...at, vectors: [one({ data: { float32: [1] } })] });
    assert.equal(status, onSupabase ? 500 : 400);
    assert.deepEqual((await index.getVectors({ keys: ["e"] })).data?.vectors, []);

    for (const [action, more] of [
      ["GetVectors", { keys: [] }],
      ["GetVectors", { keys: Array.from({ length: 101 }, String) }],
      ["DeleteVectors", { keys: [""] }],
      ["ListVectors", { maxResults: 1001 }],
      ["ListVectors", { segmentCount: 17, segmentIndex: 0 }],
      ["ListIndexes", { maxResults: 501 }],
      ["QueryVectors", { queryVector: { float32: [1, 0, 0] } }],
      ["QueryVectors", { queryVector: { float32: [1, 0, 0] }, topK: 0 }],
      ["QueryVectors", { queryVector: {}, topK: 1 }],
      ["QueryVectors", { queryVector: { float32: [1, 0, 0] }, topK: 1, filters: {} }],
      ["QueryVectors", { queryVector: { float32: [1, 0, 0], float64: [] }, topK: 1 }],
      ["GetIndex", { indexName: undefined }],
      ["GetIndex", { indexName: 5 }],
    ] as const) {
      const [status, answer] = await ask(action, { ...at, ...more });
      assert.match(`${status} ${answer}`, /^400 InvalidRequest: body/, action);
    }
    const far = await query({ topK: 101 });
    assert.deepEqual(far, [400, "InvalidParameter: topK must be an integer in [1, 100], got: 101"]);
    const paged = await query({ nextToken: "a" });
    assert.match(`${paged}`, /^400,InvalidParameter: QueryVectors pagination is not supported/);
  });

  test("are for secret keys, and for whoever signs with the S3 key", async () => {
    const ada = await newUser();
    for (const key of [PUBLISHABLE_KEY, ANON_KEY, ada.session.access_token])
      assert.deepEqual(await ask("ListVectorBuckets", {}, key), [
        403,
        "AccessDenied: Access denied: Invalid role",
      ]);
    const [status, nothing] = await ask("Nothing", {});
    assert.equal(`${status} ${nothing}`.slice(0, 19), "404 InvalidRequest:");

    const client = (secretAccessKey = S3_KEY.secretAccessKey) =>
      new S3VectorsClient({
        endpoint: `${URL_}/storage/v1/vector`,
        region: "local",
        credentials: { ...S3_KEY, secretAccessKey },
        maxAttempts: 1,
      });
    const amazon = client();
    const buckets = await amazon.send(new ListVectorBucketsCommand({ prefix: name }));
    assert.equal(buckets.vectorBuckets?.[0]?.vectorBucketName, name);
    const vector = { key: "f", data: { float32: [0, 0, 1] }, metadata: { é: "à" } };
    await amazon.send(new PutVectorsCommand({ ...at, vectors: [vector] }));
    const near = { ...at, queryVector: { float32: [0, 0, 1] }, topK: 1, returnMetadata: true };
    const { vectors } = await amazon.send(new QueryVectorsCommand(near));
    assert.deepEqual(vectors, [{ key: "f", metadata: { é: "à" } }]);
    await index.deleteVectors({ keys: ["f"] });
    await assert.rejects(client("wrong").send(new ListVectorBucketsCommand({})), {
      name: "SignatureDoesNotMatch",
    });
  });
});
