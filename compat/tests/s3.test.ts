import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { before, describe, test } from "node:test";
import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CopyObjectCommand,
  CreateBucketCommand,
  CreateMultipartUploadCommand,
  DeleteBucketCommand,
  DeleteBucketLifecycleCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetBucketAclCommand,
  GetBucketLifecycleConfigurationCommand,
  GetBucketLocationCommand,
  GetBucketVersioningCommand,
  GetObjectCommand,
  HeadBucketCommand,
  HeadObjectCommand,
  type LifecycleRule,
  ListBucketsCommand,
  ListMultipartUploadsCommand,
  ListObjectsCommand,
  ListObjectsV2Command,
  ListPartsCommand,
  PutBucketLifecycleConfigurationCommand,
  PutObjectCommand,
  S3Client,
  type S3ClientConfig,
  UploadPartCommand,
  UploadPartCopyCommand,
  paginateListObjectsV2,
} from "@aws-sdk/client-s3";
import { createPresignedPost, type PresignedPostOptions } from "@aws-sdk/s3-presigned-post";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  ANON_KEY,
  S3_KEY,
  SECRET_KEY,
  URL_,
  admin,
  http,
  newUser,
  onSupabase,
} from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
const MIB = 1024 * 1024;
const s3 = (more: S3ClientConfig = {}) =>
  new S3Client({
    endpoint: `${URL_}/storage/v1/s3`,
    region: "local",
    forcePathStyle: true,
    credentials: S3_KEY,
    maxAttempts: 1,
    ...more,
  });
/** As a user, with nothing but the user's session. */
const as = (user: User) =>
  s3({
    credentials: {
      // The project's reference on Supabase, which is this on a local stack.
      accessKeyId: "stub",
      secretAccessKey: ANON_KEY,
      sessionToken: user.session.access_token,
    },
  });
const secret = s3();
let ada: User;
let bob: User;

before(async () => {
  [ada, bob] = [await newUser(), await newUser()];
});

const Bucket = "open";
const place = () => `s3-${randomUUID()}`;
const put = (Key: string, Body: string | Buffer = "hello", more = {}) =>
  secret.send(new PutObjectCommand({ Bucket, Key, Body, ...more }));
const get = async (Key: string, more = {}) => {
  const got = await secret.send(new GetObjectCommand({ Bucket, Key, ...more }));
  return { ...got, bytes: Buffer.from(await got.Body!.transformToByteArray()) };
};
/** Status and code of a refusal. */
const refused = async (sending: Promise<unknown>) => {
  const error: any = await sending.then(
    () => assert.fail("it went through"),
    (error) => error,
  );
  return [error.$metadata?.httpStatusCode, error.name];
};

describe("objects over S3", () => {
  test("go there and back with all that is said of them", async () => {
    const Key = `${place()}/a b+(1).txt`;
    const said = {
      ContentType: "application/pdf",
      CacheControl: "max-age=60",
      Metadata: { by: "ada" },
    };
    const { ETag } = await put(Key, "hello world", said);
    const got = await get(Key);
    assert.equal(got.bytes.toString(), "hello world");
    assert.partialDeepStrictEqual(got, { ...said, ETag, ContentLength: 11 });
    const head = await secret.send(new HeadObjectCommand({ Bucket, Key }));
    assert.partialDeepStrictEqual(head, { ...said, ETag, ContentLength: 11 });

    const part = await get(Key, { Range: "bytes=6-8" });
    assert.deepEqual([part.bytes.toString(), part.ContentRange], ["wor", "bytes 6-8/11"]);
    assert.equal((await refused(get(Key, { IfNoneMatch: ETag })))[0], 304);
    assert.equal((await refused(get(Key, { IfModifiedSince: new Date() })))[0], 304);

    // It is the same object the rest of Storage has.
    const { data } = await admin.storage.from(Bucket).info(Key);
    assert.partialDeepStrictEqual(data, { size: 11, contentType: "application/pdf", etag: ETag });
  });

  test("are what they were said to be, whatever way that is said", async () => {
    const file = randomBytes(300_000);
    for (const ChecksumAlgorithm of ["CRC32", "CRC32C", "SHA1", "SHA256"] as const) {
      const Key = place();
      await put(Key, file, { ChecksumAlgorithm });
      assert.deepEqual((await get(Key)).bytes, file, ChecksumAlgorithm);
    }
    const Key = place();
    // A stream, which goes in Amazon's own framing with its checksum after it.
    const Body = Readable.from([file.subarray(0, 100_000), file.subarray(100_000)]);
    await secret.send(new PutObjectCommand({ Bucket, Key, Body, ContentLength: file.length }));
    assert.deepEqual((await get(Key)).bytes, file);
  });

  test("hold conditions", async () => {
    const Key = place();
    const { ETag } = await put(Key);
    assert.equal((await get(Key, { IfMatch: ETag })).bytes.toString(), "hello");
    assert.deepEqual(await refused(get(Key, { IfMatch: '"x"' })), [412, "PreconditionFailed"]);
    if (onSupabase) return;
    // Supabase writes over it.
    const again = put(Key, "x", { IfNoneMatch: "*" });
    assert.deepEqual(await refused(again), [412, "PreconditionFailed"]);
    await put(place(), "x", { IfNoneMatch: "*" });
    // Nor does it look at what is to be replaced.
    const old = put(Key, "x", { IfMatch: '"x"' });
    assert.deepEqual(await refused(old), [412, "PreconditionFailed"]);
    await put(Key, "x", { IfMatch: ETag });
  });

  test("are copied, with their description or another", async () => {
    const [from, to] = [`${place()}/a b`, place()];
    await put(from, "hello", { ContentType: "application/pdf", Metadata: { by: "ada" } });
    const CopySource = `/${Bucket}/${encodeURIComponent(from)}`;
    const copy = new CopyObjectCommand({ Bucket, Key: to, CopySource });
    const { CopyObjectResult } = await secret.send(copy);
    const copied = await get(to);
    assert.equal(copied.bytes.toString(), "hello");
    assert.equal(copied.ETag, CopyObjectResult!.ETag);
    assert.equal(copied.ContentType, "application/pdf");

    const said = { ContentType: "text/csv", MetadataDirective: "REPLACE" } as const;
    await secret.send(new CopyObjectCommand({ Bucket, Key: to, CopySource, ...said }));
    assert.equal((await get(to)).ContentType, "text/csv");
    const none = new CopyObjectCommand({ Bucket, Key: to, CopySource: `${Bucket}/${place()}` });
    assert.deepEqual(await refused(secret.send(none)), [404, "NoSuchKey"]);
  });

  test("go one by one and together", async () => {
    const folder = place();
    const keys = ["a", "b & <c>", "d"].map((name) => `${folder}/${name.replace(/[<>]/g, "")}`);
    for (const key of keys) await put(key);
    await secret.send(new DeleteObjectCommand({ Bucket, Key: keys[0] }));
    // What is not there is as good as deleted.
    await secret.send(new DeleteObjectCommand({ Bucket, Key: keys[0] }));
    const Objects = keys.slice(1).map((Key) => ({ Key }));
    const gone = await secret.send(new DeleteObjectsCommand({ Bucket, Delete: { Objects } }));
    assert.deepEqual(gone.Deleted?.map(({ Key }) => Key).sort(), keys.slice(1).sort());
    const left = await secret.send(new ListObjectsV2Command({ Bucket, Prefix: folder }));
    assert.equal(left.KeyCount, 0);
    assert.deepEqual(await refused(get(keys[1])), [404, "NoSuchKey"]);
  });
});

describe("listing over S3", () => {
  const folder = place();
  const all = ["B", "a", "a b", "c/1", "c/2", "d/e/1", "z"].map((name) => `${folder}/${name}`);
  before(async () => {
    for (const key of all) await put(key);
  });

  test("goes page by page in the order of names", async () => {
    const found = [];
    const pages = paginateListObjectsV2(
      { client: secret, pageSize: 3 },
      { Bucket, Prefix: folder },
    );
    for await (const page of pages) found.push(...(page.Contents ?? []).map(({ Key }) => Key));
    assert.deepEqual(found, all);
    const first = await secret.send(new ListObjectsV2Command({ Bucket, Prefix: folder }));
    assert.partialDeepStrictEqual(first, { Name: Bucket, Prefix: folder, KeyCount: 7 });
    assert.partialDeepStrictEqual(first.Contents![0], {
      ETag: '"5d41402abc4b2a76b9719d911017c592"',
      Size: 5,
      StorageClass: "STANDARD",
    });
    const StartAfter = `${folder}/c/1`;
    const rest = new ListObjectsV2Command({ Bucket, Prefix: folder, StartAfter });
    const names = (await secret.send(rest)).Contents?.map(({ Key }) => Key);
    assert.deepEqual(names, all.slice(4));
  });

  test("makes folders of names", async () => {
    const [objects, folders]: string[][] = [[], []];
    let ContinuationToken: string | undefined;
    do {
      const asked = { Bucket, Prefix: `${folder}/`, Delimiter: "/", MaxKeys: 2 };
      const page = await secret.send(new ListObjectsV2Command({ ...asked, ContinuationToken }));
      assert.ok(page.KeyCount! <= 2);
      objects.push(...(page.Contents ?? []).map(({ Key }) => Key!));
      folders.push(...(page.CommonPrefixes ?? []).map(({ Prefix }) => Prefix!));
      ContinuationToken = page.NextContinuationToken;
    } while (ContinuationToken);
    assert.deepEqual(objects, [all[0], all[1], all[2], all[6]]);
    assert.deepEqual(folders, [`${folder}/c/`, `${folder}/d/`]);
    const from = { Prefix: `${folder}/`, Delimiter: "/", StartAfter: `${folder}/c/1` };
    const rest = await secret.send(new ListObjectsV2Command({ Bucket, ...from }));
    assert.deepEqual(
      rest.CommonPrefixes?.map(({ Prefix }) => Prefix),
      folders,
    );
  });

  test("goes on after a marker in the first version", async () => {
    const asked = { Bucket, Prefix: `${folder}/`, Delimiter: "/", MaxKeys: 4 };
    const first = await secret.send(new ListObjectsCommand(asked));
    assert.equal(first.IsTruncated, true);
    const Marker = first.NextMarker;
    const rest = await secret.send(new ListObjectsCommand({ ...asked, Marker }));
    const count = (page: typeof first) =>
      (page.Contents?.length ?? 0) + (page.CommonPrefixes?.length ?? 0);
    assert.deepEqual([count(first), count(rest)], [4, 2]);
    assert.equal(rest.IsTruncated, false);
  });
});

describe("buckets over S3", () => {
  test("come and go", async () => {
    const Bucket = place();
    await secret.send(new CreateBucketCommand({ Bucket }));
    const again = secret.send(new CreateBucketCommand({ Bucket }));
    assert.deepEqual(await refused(again), [409, "BucketAlreadyExists"]);
    const { Buckets } = await secret.send(new ListBucketsCommand({}));
    assert.ok(Buckets?.some(({ Name, CreationDate }) => Name === Bucket && CreationDate));
    await secret.send(new HeadBucketCommand({ Bucket }));
    const { LocationConstraint } = await secret.send(new GetBucketLocationCommand({ Bucket }));
    assert.equal(LocationConstraint, "local");
    const versioning = async () =>
      (await secret.send(new GetBucketVersioningCommand({ Bucket }))).Status;
    assert.equal(await versioning(), undefined);
    const Rules: LifecycleRule[] = [
      {
        ID: "a & b",
        Status: "Enabled",
        Filter: { Prefix: "" },
        NoncurrentVersionExpiration: { NoncurrentDays: 3, NewerNoncurrentVersions: 2 },
      },
    ];
    const LifecycleConfiguration = { Rules };
    await secret.send(
      new PutBucketLifecycleConfigurationCommand({ Bucket, LifecycleConfiguration }),
    );
    const lifecycle = () => secret.send(new GetBucketLifecycleConfigurationCommand({ Bucket }));
    const [rule] = (await lifecycle()).Rules!;
    assert.deepEqual([rule.ID, rule.Status], ["a & b", "Enabled"]);
    assert.deepEqual(rule.NoncurrentVersionExpiration, Rules[0].NoncurrentVersionExpiration);
    Rules[0].Expiration = { Days: 1 };
    const more = new PutBucketLifecycleConfigurationCommand({ Bucket, LifecycleConfiguration });
    assert.deepEqual(await refused(secret.send(more)), [400, "InvalidRequest"]);
    await secret.send(new DeleteBucketLifecycleCommand({ Bucket }));
    assert.deepEqual(await refused(lifecycle()), [404, "NoSuchLifecycleConfiguration"]);

    await secret.send(new PutObjectCommand({ Bucket, Key: "a", Body: "x" }));
    const early = await refused(secret.send(new DeleteBucketCommand({ Bucket })));
    assert.equal(early[0], 409);
    await secret.send(new DeleteObjectCommand({ Bucket, Key: "a" }));
    await secret.send(new DeleteBucketCommand({ Bucket }));
    const gone = await refused(secret.send(new HeadBucketCommand({ Bucket })));
    assert.equal(gone[0], 404);
  });
});

describe("files in parts over S3", () => {
  const begin = async (Key: string, more = {}, client = secret) => {
    const made = new CreateMultipartUploadCommand({ Bucket, Key, ...more });
    return (await client.send(made)).UploadId!;
  };

  test("are put together", async () => {
    const Key = place();
    const file = randomBytes(5 * MIB + 1000);
    const said = { ContentType: "application/pdf", Metadata: { by: "ada" } };
    const UploadId = await begin(Key, said);
    const pieces = [file.subarray(0, 5 * MIB), file.subarray(5 * MIB)];
    const send = async (Body: Buffer, at: number) => {
      const upload = { Bucket, Key, UploadId, PartNumber: at + 1 };
      const { ETag } = await secret.send(new UploadPartCommand({ ...upload, Body }));
      return { ETag, PartNumber: at + 1 };
    };
    // In any order, and again.
    await send(randomBytes(10), 1);
    const Parts = await Promise.all(pieces.map(send));
    const listed = await secret.send(new ListPartsCommand({ Bucket, Key, UploadId }));
    const sizes = listed.Parts?.map(({ PartNumber, Size }) => [PartNumber, Size]);
    assert.deepEqual(sizes, [
      [1, 5 * MIB],
      [2, 1000],
    ]);
    const under = new ListMultipartUploadsCommand({ Bucket, Prefix: Key });
    const { Uploads } = await secret.send(under);
    assert.deepEqual(
      Uploads?.map(({ Key, UploadId }) => [Key, UploadId]),
      [[Key, UploadId]],
    );

    const upload = { Bucket, Key, UploadId };
    const done = new CompleteMultipartUploadCommand({ ...upload, MultipartUpload: { Parts } });
    // Whoever ran out of patience asks again while the first is still at it.
    const [{ ETag }, again] = await Promise.all([secret.send(done), secret.send(done)]);
    assert.equal(again.ETag, ETag);
    // Supabase says what S3 does where it keeps its files there; the local stack keeps them on disk.
    if (!onSupabase) assert.match(ETag!, /-2"$/);
    const got = await get(Key);
    assert.deepEqual(got.bytes, file);
    assert.partialDeepStrictEqual(got, { ...said, ETag });
    assert.equal((await secret.send(under)).Uploads, undefined);
  });

  test("come to the checksum they are said to", async () => {
    // Of "hello world", and of the checksums of its two parts.
    const pieces = ["hello ", "world"];
    const whole = { ChecksumCRC32: "DUoRhQ==", ChecksumType: "FULL_OBJECT" } as const;
    const of = Buffer.concat(pieces.map((it) => createHash("sha256").update(it).digest()));
    const ChecksumSHA256 = `${createHash("sha256").update(of).digest("base64")}-2`;
    const wrong = { ChecksumCRC32: "AAAAAA==", ChecksumType: "FULL_OBJECT" } as const;
    for (const sum of [whole, { ChecksumSHA256 }, wrong]) {
      const [Key, ChecksumAlgorithm] = [place(), sum === whole ? "CRC32" : "SHA256"] as const;
      const upload = { Bucket, Key, UploadId: await begin(Key, { ChecksumAlgorithm }) };
      const Parts = [];
      for (const [at, Body] of pieces.entries()) {
        const part = { ...upload, PartNumber: at + 1, Body, ChecksumAlgorithm };
        const { ETag } = await secret.send(new UploadPartCommand(part));
        Parts.push({ ETag, PartNumber: at + 1 });
      }
      const done = { ...upload, MultipartUpload: { Parts }, ...sum };
      const sent = secret.send(new CompleteMultipartUploadCommand(done));
      if (sum !== wrong) {
        await sent;
        assert.equal((await get(Key)).bytes.toString(), "hello world");
      } else if (onSupabase) await sent;
      else assert.deepEqual(await refused(sent), [400, "BadDigest"]);
    }
  });

  test("are taken from other objects", async () => {
    const [from, Key] = [place(), place()];
    await put(from, "hello world");
    const UploadId = await begin(Key);
    const copy = { Bucket, Key, UploadId, PartNumber: 1, CopySource: `${Bucket}/${from}` };
    const part = new UploadPartCopyCommand({ ...copy, CopySourceRange: "bytes=6-10" });
    const { CopyPartResult } = await secret.send(part);
    const Parts = [{ PartNumber: 1, ETag: CopyPartResult!.ETag }];
    const upload = { Bucket, Key, UploadId, MultipartUpload: { Parts } };
    await secret.send(new CompleteMultipartUploadCommand(upload));
    assert.equal((await get(Key)).bytes.toString(), "world");
  });

  test("are given up", async () => {
    const Key = place();
    const upload = { Bucket, Key, UploadId: await begin(Key) };
    await secret.send(new UploadPartCommand({ ...upload, PartNumber: 1, Body: "x" }));
    await secret.send(new AbortMultipartUploadCommand(upload));
    const late = secret.send(new UploadPartCommand({ ...upload, PartNumber: 2, Body: "x" }));
    assert.deepEqual(await refused(late), [404, "NoSuchUpload"]);
    assert.deepEqual(await refused(get(Key)), [404, "NoSuchKey"]);
  });
});

describe("whoever asks over S3", () => {
  test("with a session gets what policies give", async () => {
    const [own, others] = [as(ada), as(bob)];
    const object = { Bucket: "images", Key: `${ada.id}/${randomUUID()}.png` };
    await own.send(new PutObjectCommand({ ...object, Body: "x", ContentType: "image/png" }));
    const got = await own.send(new GetObjectCommand(object));
    assert.equal(await got.Body!.transformToString(), "x");
    const { data } = await admin.storage.from("images").info(object.Key);
    assert.ok(data);

    assert.deepEqual(await refused(others.send(new GetObjectCommand(object))), [404, "NoSuchKey"]);
    const theirs = new PutObjectCommand({ ...object, Body: "y", ContentType: "image/png" });
    assert.deepEqual(await refused(others.send(theirs)), [403, "AccessDenied"]);
    const gone = others.send(new DeleteObjectCommand(object));
    assert.deepEqual(await refused(gone), [403, "AccessDenied"]);
    const parts = new CreateMultipartUploadCommand({ ...object, ContentType: "image/png" });
    assert.deepEqual(await refused(others.send(parts)), [403, "AccessDenied"]);
    const listed = await others.send(
      new ListObjectsV2Command({ Bucket: "images", Prefix: ada.id }),
    );
    assert.equal(listed.KeyCount, 0);
  });

  test("has to have the key", async () => {
    const wrong = { ...S3_KEY, secretAccessKey: "0".repeat(64) };
    const list = new ListBucketsCommand({});
    const mismatch = [403, "SignatureDoesNotMatch"];
    assert.deepEqual(await refused(s3({ credentials: wrong }).send(list)), mismatch);
    const unknown = { ...S3_KEY, accessKeyId: "nobody" };
    assert.equal((await refused(s3({ credentials: unknown }).send(list)))[0], 403);
    const forged = {
      accessKeyId: "stub",
      secretAccessKey: ANON_KEY,
      sessionToken: "a.b.c",
    };
    assert.ok((await refused(s3({ credentials: forged }).send(list)))[0] >= 400);
    const bare = await http("/storage/v1/s3/open?list-type=2", { key: SECRET_KEY });
    assert.equal(bare.status, 403);
    assert.match(bare.text, /<Code>AccessDenied<\/Code>/);
  });

  test("may have a signed address instead", async () => {
    const Key = `${place()}/a b.txt`;
    const upload = await getSignedUrl(
      secret,
      new PutObjectCommand({ Bucket, Key, ContentType: "application/pdf" }),
      { expiresIn: 60 },
    );
    const headers = { "content-type": "application/pdf" };
    const sent = await fetch(upload, { method: "PUT", body: "hello", headers });
    assert.equal(sent.status, 200, await sent.text());
    const link = await getSignedUrl(secret, new GetObjectCommand({ Bucket, Key }), {
      expiresIn: 60,
    });
    const got = await fetch(link);
    assert.deepEqual([got.status, await got.text()], [200, "hello"]);
    // One name in it goes on where another ends.
    const Metadata = { file: "1", "file-name": "2" };
    const described = new PutObjectCommand({ Bucket, Key, Metadata });
    const address = await getSignedUrl(secret, described, { expiresIn: 60 });
    assert.equal((await fetch(address, { method: "PUT", body: "hello" })).status, 200);
    const other = await fetch(link.replace("a%20b.txt", "b.txt"));
    assert.deepEqual([other.status, /SignatureDoes/.test(await other.text())], [403, true]);
    const old = await getSignedUrl(secret, new GetObjectCommand({ Bucket, Key }), {
      expiresIn: 60,
      signingDate: new Date(Date.now() - 120_000),
    });
    assert.ok((await fetch(old)).status >= 400);
  });

  test("hears of what is not there", { skip: onSupabase }, async () => {
    const acl = secret.send(new GetBucketAclCommand({ Bucket }));
    assert.deepEqual(await refused(acl), [501, "NotImplemented"]);
    const locked = put(place(), "x", { ServerSideEncryption: "aws:kms" });
    assert.deepEqual(await refused(locked), [501, "NotImplemented"]);
  });
});

describe("a form over S3", () => {
  type Pairs = [string, string][];
  const post = async (
    more: Partial<PresignedPostOptions> = {},
    { client = secret, change = (pairs: Pairs) => pairs, file = "hello" } = {},
  ) => {
    const { url, fields } = await createPresignedPost(client, { Bucket, Key: place(), ...more });
    const form = new FormData();
    for (const [name, value] of change(Object.entries(fields))) form.append(name, value);
    form.append("file", new Blob([file], { type: "text/csv" }), "a.csv");
    const sent = await fetch(url, { method: "POST", body: form, redirect: "manual" });
    const text = await sent.text();
    return { sent, text, status: [sent.status, text.match(/<Code>(.*)<\/Code>/)?.[1]] };
  };

  test("uploads what its policy allows", async () => {
    const Key = `${place()}/a b.pdf`;
    const Fields = {
      "Content-Type": "application/pdf",
      "Cache-Control": "max-age=60",
      "x-amz-meta-by": "ada",
    };
    const Conditions: any = [["content-length-range", 1, 5]];
    const { sent } = await post({ Key, Fields, Conditions });
    const got = await get(Key);
    assert.deepEqual([sent.status, sent.headers.get("etag")], [200, got.ETag]);
    assert.equal(got.bytes.toString(), "hello");
    const said = { ContentType: "application/pdf", CacheControl: "max-age=60" };
    assert.partialDeepStrictEqual(got, { ...said, Metadata: { by: "ada" } });

    const bare = place();
    await post({ Key: bare }, { change: (pairs) => [...pairs, ["x-ignore-me", "x"]] });
    assert.equal((await get(bare)).ContentType, "application/octet-stream");
  });

  test("is refused whatever else it has", async () => {
    const images: any = [["starts-with", "$Content-Type", "image/"]];
    const typed = (type: string) => ({
      change: (pairs: Pairs): Pairs => [...pairs, ["Content-Type", type]],
    });
    const turned = (name: string, value: string) => ({
      change: (pairs: Pairs) =>
        pairs.map((it): [string, string] => (it[0] === name ? [name, value] : it)),
    });
    assert.deepEqual((await post({ Conditions: images }, typed("image/png"))).status[0], 200);
    const range = (least: number, most: number): any => [["content-length-range", least, most]];
    for (const [sending, status] of [
      [post({ Conditions: images }, typed("text/html")), [403, "AccessDenied"]],
      [post({ Conditions: range(1, 4) }), [413, "EntityTooLarge"]],
      [post({ Conditions: range(6, 9) }), [400, "EntityTooSmall"]],
      [post({ Conditions: range(9, 6) }), [400, "InvalidSignature"]],
      [post({}, typed("text/csv")), [403, "AccessDenied"]],
      [post({}, turned("key", "other")), [403, "AccessDenied"]],
      [post({}, turned("X-Amz-Signature", "0".repeat(64))), [403, "SignatureDoesNotMatch"]],
      [post({}, { change: (pairs) => [...pairs, ["Key", "x"]] }), [400, "InvalidSignature"]],
      [post({ Expires: -5 }), [400, "ExpiredToken"]],
      [post({ Bucket: "none" }), [404, "NoSuchBucket"]],
    ] as const)
      assert.deepEqual((await sending).status, status);
  });

  test("with a session gets what policies give", async () => {
    const file = { Bucket: "images", Key: `${ada.id}/${randomUUID()}.png` };
    const Fields = { "Content-Type": "image/png" };
    assert.equal((await post({ ...file, Fields }, { client: as(ada) })).status[0], 200);
    const theirs = await post({ ...file, Fields }, { client: as(bob) });
    assert.deepEqual(theirs.status, [403, "AccessDenied"]);
  });

  // Supabase answers as if it had not been asked, and has no place for such a name.
  test("goes on where it says", { skip: onSupabase }, async () => {
    const folder = place();
    const Key = `${folder}/\${filename}`;
    const { sent, text } = await post({ Key, Fields: { success_action_status: "201" } });
    assert.equal(sent.status, 201);
    assert.match(text, new RegExp(`<Key>${folder}/a.csv</Key>`));
    const next = "https://example.com/done?a=1";
    const on = await post({ Key, Fields: { success_action_redirect: next } });
    const to = new URL(on.sent.headers.get("location")!);
    assert.deepEqual([on.sent.status, to.searchParams.get("key")], [303, `${folder}/a.csv`]);
    assert.ok(to.href.startsWith(`${next}&`));
    const acl = await post({ Fields: { acl: "public-read" } });
    assert.deepEqual(acl.status, [501, "NotImplemented"]);
  });
});

describe("the second listing", () => {
  const folder = place();
  const list = async (body: object, key = SECRET_KEY) =>
    http("/storage/v1/object/list-v2/open", { key, json: { prefix: `${folder}/`, ...body } });
  const names = (page: any) => [page.folders, page.objects].map((it) => it.map((e: any) => e.name));
  before(async () => {
    for (const name of ["b", "a", "c/1", "c/2", "d"]) await put(`${folder}/${name}`);
  });

  test("goes page by page", async () => {
    const found = [];
    let cursor: string | undefined;
    do {
      const { status, body } = await list({ limit: 2, cursor });
      assert.equal(status, 200, JSON.stringify(body));
      assert.equal(body.hasNext, Boolean(body.nextCursor));
      found.push(...names(body)[1]);
      cursor = body.nextCursor;
    } while (cursor);
    assert.deepEqual(
      found,
      ["a", "b", "c/1", "c/2", "d"].map((name) => `${folder}/${name}`),
    );
  });

  test("makes folders of names", async () => {
    const { body } = await list({ with_delimiter: true });
    assert.deepEqual(names(body), [
      [`${folder}/c/`],
      ["a", "b", "d"].map((name) => `${folder}/${name}`),
    ]);
    assert.deepEqual([body.folders[0].id, body.objects[0].key], [null, "a"]);
    assert.ok(body.objects[0].id && body.objects[0].metadata.eTag);
    assert.deepEqual(Object.keys(body.objects[0]).sort(), [
      ...["archived_at", "created_at", "id", "is_delete_marker", "is_versioned", "key"],
      ...["last_accessed_at", "metadata", "name", "updated_at", "version"],
    ]);
  });

  test("makes folders of names in every order", async () => {
    for (const column of ["name", "created_at"])
      for (const order of ["asc", "desc"]) {
        const sortBy = { column, order };
        const all = names((await list({ with_delimiter: true, sortBy })).body);
        const found: string[][] = [[], []];
        let cursor: string | undefined;
        do {
          const { body } = await list({ with_delimiter: true, limit: 1, sortBy, cursor });
          names(body).forEach((some, i) => found[i].push(...some));
          cursor = body.nextCursor;
        } while (cursor);
        assert.deepEqual([all, all.flat().length], [found, 4], `${column} ${order}`);
      }
  });

  test("goes by another order", async () => {
    const order = async (column: string, order: string) =>
      names((await list({ sortBy: { column, order } })).body)[1].map((it: string) =>
        it.slice(folder.length + 1),
      );
    assert.deepEqual(await order("name", "desc"), ["d", "c/2", "c/1", "b", "a"]);
    assert.deepEqual(await order("created_at", "asc"), ["b", "a", "c/1", "c/2", "d"]);
    assert.deepEqual(await order("updated_at", "desc"), ["d", "c/2", "c/1", "a", "b"]);
    const first = await list({ limit: 2, sortBy: { column: "created_at", order: "desc" } });
    const second = await list({
      cursor: first.body.nextCursor,
      limit: 5,
      sortBy: { column: "created_at", order: "desc" },
    });
    assert.equal(names(second.body)[1].length, 3);
  });

  test("shows what policies show, and says what is wrong", async () => {
    const theirs = await ada.db.storage.from("images").listV2({ prefix: bob.id });
    assert.deepEqual(theirs.data?.objects, []);
    for (const wrong of [{ limit: 0 }, { cursor: "x" }, { sortBy: { column: "size" } }]) {
      const { status } = await list(wrong);
      assert.equal(status, 400, JSON.stringify(wrong));
    }
  });
});
