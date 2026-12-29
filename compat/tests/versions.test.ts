import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { describe, test } from "node:test";
import { admin, newUser } from "../lib/client.ts";

type User = Awaited<ReturnType<typeof newUser>>;
const all = { noncurrentVersions: "include", deleteMarkers: "include" } as const;
const code = (error: unknown) => {
  const { statusCode, message } = error as { statusCode: string; message: string };
  return `${statusCode} ${message}`;
};

/** A bucket that keeps versions, and how to look into it. */
async function kept(options = {}) {
  const id = randomUUID();
  const made = await admin.storage.createBucket(id, {
    public: false,
    versioningStatus: "ENABLED",
    ...options,
  });
  assert.equal(made.error, null);
  const files = admin.storage.from(id);
  const write = async (name: string, text: string) => {
    const { data, error } = await files.upload(name, text, { upsert: true });
    if (error) throw error;
    return data.id;
  };
  const read = async (name: string, versionId?: string) => {
    const { data, error } = await files.download(name, versionId ? { versionId } : {});
    return error ? "none" : await data.text();
  };
  const list = async (name: string) => {
    const { data, error } = await files.list("", { search: name, exactMatch: false, ...all });
    if (error) throw error;
    return data.map((it) => ({
      version: it.version!,
      is: `${it.archived_at ? "old" : "current"}${it.is_delete_marker ? " marker" : ""}`,
    }));
  };
  return { id, files, write, read, list };
}

describe("versions", () => {
  test("keep what is written over", async () => {
    const { files, write, read, list } = await kept();
    const [first, second] = [await write("a", "one"), await write("a", "two")];
    assert.notEqual(first, second);
    const rows = await list("a");
    assert.deepEqual(
      rows.map((it) => it.is),
      ["current", "old"],
    );
    assert.deepEqual([await read("a"), await read("a", rows[1].version)], ["two", "one"]);
    assert.equal(await read("a", "none such"), "none");
    const usual = await files.list();
    assert.deepEqual(
      usual.data!.map((it) => it.version),
      [rows[0].version],
    );
    const info = await files.info("a", { versionId: rows[1].version });
    assert.deepEqual([info.data!.version, info.data!.isVersioned], [rows[1].version, true]);
    const signed = await files.createSignedUrl("a", 60, { versionId: rows[1].version });
    assert.equal(await (await fetch(signed.data!.signedUrl)).text(), "one");
    assert.ok((await files.createSignedUrl("a", 60, { versionId: "none such" })).error);
  });

  test("come back when what replaced them is removed", async () => {
    const { files, write, read, list } = await kept();
    await write("a", "one");
    await write("a", "two");
    const removed = await files.remove(["a"]);
    assert.equal((removed.data![0] as { is_delete_marker?: boolean }).is_delete_marker, true);
    const marked = await list("a");
    assert.deepEqual(
      marked.map((it) => it.is),
      ["current marker", "old", "old"],
    );
    assert.equal(await read("a"), "none");
    assert.deepEqual((await files.list()).data, []);
    const remove = (at: number) => files.remove([{ path: "a", versionId: marked[at].version }]);
    await remove(0);
    assert.equal(await read("a"), "two");
    await remove(1);
    assert.equal(await read("a"), "one");
    await remove(2);
    assert.deepEqual([await read("a"), await list("a")], ["none", []]);
  });

  test("are copied and moved", async () => {
    const { files, write, read, list } = await kept();
    await write("a", "one");
    await write("a", "two");
    const [, { version: sourceVersionId }] = await list("a");
    assert.equal((await files.copy("a", "copy", { sourceVersionId })).error, null);
    assert.equal(await read("copy"), "one");
    assert.equal((await files.move("a", "moved")).error, null);
    assert.deepEqual(
      (await list("a")).map((it) => it.is),
      ["current marker", "old", "old"],
    );
    assert.equal(await read("moved"), "two");
    assert.match(code((await files.move("moved", "copy")).error), /^409 /);
    // An old one becomes the current one.
    assert.equal((await files.move("a", "a", { sourceVersionId })).error, null);
    assert.equal(await read("a"), "one");
    assert.deepEqual(
      (await list("a")).map((it) => it.is),
      ["current", "old marker", "old"],
    );
  });

  test("stop at one once they are suspended", async () => {
    const { id, files, write, read, list } = await kept();
    await write("a", "one");
    assert.equal(
      (await admin.storage.updateBucket(id, { public: false, versioningStatus: "SUSPENDED" }))
        .error,
      null,
    );
    assert.equal((await admin.storage.getBucket(id)).data!.versioning_status, "SUSPENDED");
    await write("a", "two");
    await write("a", "three");
    const rows = await list("a");
    assert.deepEqual(
      rows.map((it) => it.is),
      ["current", "old"],
    );
    assert.deepEqual([await read("a"), await read("a", rows[1].version)], ["three", "one"]);
    await files.remove(["a"]);
    assert.deepEqual(
      (await list("a")).map((it) => it.is),
      ["current marker", "old"],
    );
    // They cannot be forgotten about.
    const never = { public: false, versioningStatus: "DISABLED" } as never;
    assert.match(code((await admin.storage.updateBucket(id, never)).error), /allowed values$/);
  });

  test("are not suspended where there never were any", async () => {
    const { id } = await kept({ versioningStatus: "DISABLED" });
    const { error } = await admin.storage.updateBucket(id, {
      public: false,
      versioningStatus: "SUSPENDED",
    });
    assert.equal(
      code(error),
      "400 Cannot transition bucket versioning status from DISABLED to SUSPENDED",
    );
  });

  test("are listed page by page", async () => {
    const { files, write } = await kept();
    for (const name of ["a", "f/x", "f/y"]) {
      for (const text of ["1", "2", "3"]) await write(name, text);
    }
    await files.remove(["f/x"]);
    const pages = async (options: object) => {
      const found: string[] = [];
      let cursor: string | undefined;
      do {
        const { data, error } = await files.listV2({ limit: 3, cursor, ...all, ...options });
        if (error) throw error;
        const objects = data.objects.map(
          (it) =>
            `${it.name}${it.archived_at ? " old" : ""}${it.is_delete_marker ? " marker" : ""}`,
        );
        found.push([...data.folders.map((it) => it.name), ...objects].join(", "));
        cursor = data.nextCursor;
      } while (cursor);
      return found;
    };
    const x = "f/x marker, f/x old, f/x old";
    assert.deepEqual(await pages({}), ["a, a old, a old", x, "f/x old, f/y, f/y old", "f/y old"]);
    assert.deepEqual(await pages({ sortBy: { column: "name", order: "desc" } }), [
      "f/y, f/y old, f/y old",
      x,
      "f/x old, a, a old",
      "a old",
    ]);
    assert.deepEqual(await pages({ sortBy: { column: "created_at", order: "asc" } }), [
      "a old, a old, a",
      "f/x old, f/x old, f/x old",
      "f/y old, f/y old, f/y",
      "f/x marker",
    ]);
    assert.deepEqual(await pages({ with_delimiter: true }), ["a, a old, a old", "f/"]);
    assert.deepEqual(await pages({ with_delimiter: true, prefix: "f/" }), [
      x,
      "f/x old, f/y, f/y old",
      "f/y old",
    ]);
    assert.deepEqual(await pages({ noncurrentVersions: "only", deleteMarkers: "exclude" }), [
      "a old, a old, f/x old",
      "f/x old, f/x old, f/y old",
      "f/y old",
    ]);
    assert.deepEqual(await pages({ deleteMarkers: "only" }), ["f/x marker"]);
    assert.deepEqual(await pages({ noncurrentVersions: "exclude", deleteMarkers: "exclude" }), [
      "a, f/y",
    ]);
    const { data } = await files.listV2({ limit: 3, ...all });
    const other = await files.listV2({ cursor: data!.nextCursor, noncurrentVersions: "exclude" });
    assert.equal(
      code(other.error),
      '400 noncurrentVersions must match the value used to obtain this continuation token (expected "include")',
    );
  });

  test("go by the same policies as the one object there would be", async () => {
    // This lets everyone write to a folder of their own.
    const change = { public: false, versioningStatus: "ENABLED" } as const;
    assert.equal((await admin.storage.updateBucket("kept", change)).error, null);
    const [ada, bob]: User[] = [await newUser(), await newUser()];
    const of = (user: User) => user.db.storage.from("kept");
    const name = `${ada.id}/a`;
    const upload = async (user: User, upsert: boolean) =>
      (await of(user).upload(name, "text", { upsert })).error;
    assert.equal(await upload(ada, false), null);
    assert.match(code(await upload(ada, false)), /^409 /);
    assert.equal(await upload(ada, true), null);
    assert.match(code(await upload(bob, true)), /^403 /);
    const list = async (user: User) => (await of(user).list(ada.id, all)).data!;
    const versions = (await list(ada)).map((it) => ({ path: name, versionId: it.version! }));
    assert.deepEqual([versions.length, await list(bob)], [2, []]);
    assert.deepEqual((await of(bob).remove([name, ...versions])).data, []);
    assert.ok((await of(bob).download(name, versions[1])).error);
    assert.ok((await of(bob).move(name, `${bob.id}/a`)).error);
    assert.ok((await of(ada).move(name, `${bob.id}/a`)).error);
    assert.equal((await of(ada).move(name, `${ada.id}/b`)).error, null);
    assert.equal((await list(ada)).length, 4);
    assert.equal((await of(ada).remove(versions)).data!.length, 2);
    assert.equal((await list(ada)).length, 2);
  });
});

describe("a bucket's lifecycle", () => {
  const rule = {
    status: "Enabled",
    filter: {},
    noncurrentVersionExpiration: { noncurrentDays: 3 },
  } as const;

  test("is kept, with a name for every rule", async () => {
    const { id } = await kept();
    const none = await admin.storage.getBucketLifecycle(id);
    assert.equal(code(none.error), "404 The lifecycle configuration does not exist");
    const digest = "cebc76840068ad8a47824d01d6784d5b88614b3ca4e7e8203353f7f025437664";
    const off = {
      ...rule,
      id: "off",
      status: "Disabled",
      noncurrentVersionExpiration: { noncurrentDays: 1, newerNoncurrentVersions: 4 },
    } as const;
    const { data, error } = await admin.storage.updateBucketLifecycle(id, {
      rules: [rule, off, { ...rule, filter: { prefix: "" } as never }],
    });
    assert.equal(error, null);
    assert.deepEqual(data!.rules, [
      { ...rule, id: `rule-${digest}` },
      off,
      { ...rule, id: `rule-${digest}-1` },
    ]);
    assert.deepEqual((await admin.storage.getBucketLifecycle(id)).data, data);
    for (const _ of ["there", "gone"]) {
      assert.equal((await admin.storage.deleteBucketLifecycle(id)).error, null);
    }
    assert.ok((await admin.storage.getBucketLifecycle(id)).error);
  });

  test("holds nothing that would not be carried out", async () => {
    const { id } = await kept();
    const expiring = (noncurrentVersionExpiration: object) => ({
      ...rule,
      noncurrentVersionExpiration,
    });
    for (const [rules, message] of [
      [[], "body/rules must NOT have fewer than 1 items"],
      [[{}], "body/rules/0 must have required property 'status'"],
      [
        [{ ...rule, status: "On" }],
        "body/rules/0/status must be equal to one of the allowed values",
      ],
      [[{ ...rule, more: 1 }], "Rule 1 contains unsupported field more"],
      [
        [{ ...rule, filter: { prefix: "x" } }],
        "Rule 1 uses a lifecycle filter that is not supported in v1",
      ],
      [
        [
          { ...rule, id: "a" },
          { ...rule, id: "a" },
        ],
        "Rule ID must be unique. Found same ID for more than one rule",
      ],
      [[{ ...rule, id: "a".repeat(256) }], "Rule 1 ID must be 255 characters or fewer"],
      [[{ ...rule, id: "\u0001" }], "Rule 1 ID must contain only valid XML 1.0 characters"],
      [
        [expiring({})],
        "body/rules/0/noncurrentVersionExpiration must have required property 'noncurrentDays'",
      ],
      [
        [expiring({ noncurrentDays: "3" })],
        "body/rules/0/noncurrentVersionExpiration/noncurrentDays must be integer",
      ],
      [
        [expiring({ noncurrentDays: 0 })],
        "'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer",
      ],
      [
        [expiring({ noncurrentDays: 2 ** 31 })],
        "The integer value must be less than or equal to 2147483647.",
      ],
      [
        [expiring({ noncurrentDays: 1, newerNoncurrentVersions: 101 })],
        "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be an integer between 1 and 100",
      ],
    ] as const) {
      const { error } = await admin.storage.updateBucketLifecycle(id, { rules } as never);
      assert.equal(code(error), `400 ${message}`);
    }
  });

  test("is for whoever may change the bucket", async () => {
    const { id } = await kept();
    const user = await newUser();
    assert.ok((await user.db.storage.getBucketLifecycle(id)).error);
    assert.ok((await user.db.storage.updateBucketLifecycle(id, { rules: [rule] })).error);
    assert.ok((await admin.storage.getBucketLifecycle(id)).error);
  });
});
