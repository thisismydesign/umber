// Copies Huddle's photos that are not there yet into a directory, over S3:
//   node --env-file=examples/huddle/.huddle.env examples/huddle/backup.ts <directory>

import { createWriteStream } from "node:fs";
import { mkdir, stat } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { GetObjectCommand, S3Client, paginateListObjectsV2 } from "@aws-sdk/client-s3";

const [directory] = process.argv.slice(2);
const {
  FERRUMBASE_PUBLIC_URL: url = "http://127.0.0.1:8000",
  FERRUMBASE_S3_ACCESS_KEY_ID: accessKeyId,
  FERRUMBASE_S3_SECRET_ACCESS_KEY: secretAccessKey,
} = process.env;
if (!directory || !accessKeyId || !secretAccessKey)
  throw new Error("Name a directory, and set FERRUMBASE_S3_ACCESS_KEY_ID and _SECRET_ACCESS_KEY");

const client = new S3Client({
  endpoint: `${url}/storage/v1/s3`,
  region: "local",
  forcePathStyle: true,
  credentials: { accessKeyId, secretAccessKey },
});
const Bucket = "photos";
let copied = 0;
for await (const page of paginateListObjectsV2({ client }, { Bucket }))
  for (const { Key, Size } of page.Contents ?? []) {
    const file = join(directory, Key!);
    const there = await stat(file).catch(() => undefined);
    // A photo gets a new name when it changes.
    if (there?.size === Size) continue;
    await mkdir(dirname(file), { recursive: true });
    const { Body } = await client.send(new GetObjectCommand({ Bucket, Key }));
    await pipeline(Body as Readable, createWriteStream(file));
    copied++;
  }
console.log(`${copied} photos copied`);
