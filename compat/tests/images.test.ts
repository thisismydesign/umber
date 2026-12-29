import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { before, describe, test } from "node:test";
import sharp from "sharp";
import { URL_, admin, claims, http, newUser, onSupabase } from "../lib/client.ts";

const folder = randomUUID();
const RED = [255, 0, 0];
const GREEN = [0, 255, 0];
const BLUE = [0, 0, 255];

/** Three upright bands, 90 by 30. */
const flag = () => {
  const pixels = Array.from({ length: 30 }, () =>
    [RED, GREEN, BLUE].flatMap((band) => Array(30).fill(band)),
  );
  return sharp(Uint8Array.from(pixels.flat(3)), { raw: { width: 90, height: 30, channels: 3 } });
};

async function put(name: string, body: Uint8Array, contentType: string) {
  const bucket = admin.storage.from("open");
  const { error } = await bucket.upload(`${folder}/${name}`, body, { contentType });
  if (error) throw error;
}

before(async () => {
  const photo = flag().withMetadata({ orientation: 6 }).jpeg({ quality: 95 });
  const files = {
    "flag.png": [flag().png(), "image/png"],
    "flag.jpg": [flag().jpeg({ quality: 95 }), "image/jpeg"],
    "flag.webp": [flag().webp(), "image/webp"],
    "flag.gif": [flag().gif(), "image/gif"],
    "clear.webp": [flag().ensureAlpha(0.5).webp(), "image/webp"],
    "photo.jpg": [photo, "image/jpeg"],
  } as const;
  for (const [name, [image, type]] of Object.entries(files)) {
    await put(name, await image.toBuffer(), type);
  }
  await put("text.png", new TextEncoder().encode("no image"), "image/png");
});

/** Format, size, and the colour in the middle and at both ends. */
async function look(response: Response) {
  const body = await response.bytes();
  assert.equal(response.status, 200, new TextDecoder().decode(body));
  const { format, width, height } = await sharp(body).metadata();
  assert.equal(response.headers.get("content-type"), `image/${format}`);
  const pixels = await sharp(body).removeAlpha().raw().toBuffer();
  const at = (x: number, y: number) => [...pixels.subarray((y * width + x) * 3).subarray(0, 3)];
  const near = (is: number[], wanted: number[]) =>
    is.every((value, channel) => Math.abs(value - wanted[channel]) < 16);
  const name = (is: number[]) =>
    Object.entries({ RED, GREEN, BLUE }).find(([, wanted]) => near(is, wanted))?.[0] ?? is;
  const middle = [width >> 1, height >> 1] as const;
  const seen = [at(1, 1), at(...middle), at(width - 2, height - 2)].map(name);
  return [format, `${width}x${height}`, ...seen];
}
const render = (query: string, accept = "*/*") =>
  fetch(`${URL_}/storage/v1/render/image/public/open/${folder}/${query}`, { headers: { accept } });

describe("transforming images", () => {
  test("fits them as asked, and never makes them larger", async () => {
    const [r, g, b] = ["RED", "GREEN", "BLUE"];
    for (const [query, ...expected] of [
      ["", "90x30", r, g, b],
      ["?width=0", "90x30", r, g, b],
      ["?width=30&height=30", "30x30", g, g, g],
      ["?width=30", "30x30", g, g, g],
      ["?height=15", "90x15", r, g, b],
      ["?width=45&resize=contain", "45x15", r, g, b],
      ["?width=45&height=45&resize=contain", "45x15", r, g, b],
      ["?width=30&height=30&resize=fill", "30x30", r, g, b],
      ["?width=900&height=900", "90x30", r, g, b],
      ["?width=180&height=90&resize=fill", "60x30", r, g, b],
      ["?width=99999&quality=20", "90x30", r, g, b],
    ]) {
      const seen = await look(await render(`flag.png${query}`));
      assert.deepEqual(seen, ["png", ...expected], query);
    }
  });

  test("keeps the part of it that it is told to", async () => {
    const [r, g, b] = ["RED", "GREEN", "BLUE"];
    for (const [query, ...expected] of [
      ["gravity=ce", g, g, g],
      ["gravity=no", g, g, g],
      ["gravity=we", r, r, r],
      ["gravity=ea", b, b, b],
      ["gravity=soea", b, b, b],
      ["gravity=nowe&x_offset=30", g, g, g],
      ["gravity=sowe&x_offset=0.5", g, b, b],
      ["gravity=ea&x_offset=15", g, b, b],
      ["gravity=ce&x_offset=-500", r, r, r],
      ["gravity=fp&x_offset=0&y_offset=1", r, r, r],
      ["gravity=fp&x_offset=1&y_offset=0", b, b, b],
      ["gravity=fp&x_offset=0.34&y_offset=0", r, g, g],
      ["x_offset=30", g, g, g],
    ]) {
      const seen = await look(await render(`flag.png?width=30&height=30&${query}`));
      assert.deepEqual(seen, ["png", "30x30", ...expected], query);
    }
    // To the left as it is seen, which is the bottom as it is kept.
    const photo = await look(await render("photo.jpg?width=30&height=30&gravity=no"));
    assert.deepEqual(photo.slice(0, 4), ["jpeg", "30x30", r, r]);
    const answer = await render("flag.png?width=9&gravity=no&y_offset=0.5");
    assert.equal(
      answer.headers.get("x-transformations"),
      "width:9,resizing_type:fill,gravity:no:0:0.5",
    );
  });

  test("finds what is worth looking at", async () => {
    const face = (left: number, top: number) =>
      sharp({ create: { width: 400, height: 200, channels: 3, background: "#667788" } })
        .composite([{ input: patch, left, top }])
        .png()
        .toBuffer();
    const patch = await sharp({
      create: { width: 40, height: 40, channels: 3, background: "#ff0000" },
    })
      .png()
      .toBuffer();
    for (const left of [10, 100, 300, 350]) {
      await put(`face-${left}.png`, await face(left, 80), "image/png");
      const body = await (await render(`face-${left}.png?width=100&height=100&gravity=sm`)).bytes();
      const pixels = await sharp(body).removeAlpha().raw().toBuffer();
      const red = Array.from({ length: 100 * 100 }, (_, at) => pixels[at * 3] > 200);
      assert.ok(red.filter(Boolean).length > 300, `${left}`);
    }
  });

  test("sends WebP to whoever takes it, or else what it was", async () => {
    const browser = "image/avif,image/webp,image/png,*/*;q=0.8";
    for (const [query, accept, format] of [
      ["flag.png", browser, "webp"],
      ["flag.png?format=origin", browser, "png"],
      ["flag.png?format=webp", "*/*", "webp"],
      ["flag.jpg", "*/*", "jpeg"],
      ["flag.gif", "*/*", "gif"],
      ["flag.webp", "*/*", "jpeg"],
      ["clear.webp", "*/*", "png"],
      ["clear.webp", browser, "webp"],
    ]) {
      const [seen, size] = await look(await render(query, accept));
      assert.deepEqual([seen, size], [format, "90x30"], `${query} ${accept}`);
    }
  });

  test("writes AVIF when asked, and opens TIFF", async () => {
    const [scan, moving] = [flag().tiff({ compression: "lzw", tile: true }), flag().gif()];
    await put("flag.tiff", await scan.toBuffer(), "image/tiff");
    await put("small.gif", await moving.toBuffer(), "image/gif");
    const expected = ["RED", "GREEN", "BLUE"];
    assert.deepEqual(await look(await render("flag.tiff")), ["jpeg", "90x30", ...expected]);
    for (const name of ["flag.png", "flag.tiff", "small.gif"]) {
      const answer = await render(`${name}?format=avif&quality=90`);
      assert.equal(answer.headers.get("content-type"), "image/avif");
      const { data, info } = await sharp(await answer.bytes())
        .removeAlpha()
        .raw()
        .toBuffer({ resolveWithObject: true });
      assert.deepEqual([info.width, info.height], [90, 30]);
      const middle = [...data.subarray((15 * 90 + 45) * 3).subarray(0, 3)];
      assert.ok(middle.every((value, channel) => Math.abs(value - GREEN[channel]) < 24));
    }
  });

  test("plays a moving picture as often as it was", async () => {
    const frames = [await flag().png().toBuffer(), await flag().negate().png().toBuffer()];
    for (const loop of [0, 1, 3]) {
      const moving = await sharp(frames, { join: { animated: true } })
        .gif({ loop })
        .toBuffer();
      const name = `moving-${loop}.gif`;
      await put(name, moving, "image/gif");
      const body = await (await render(`${name}?width=30&height=30`)).bytes();
      const seen = await sharp(body, { animated: true }).metadata();
      assert.deepEqual([seen.format, seen.pages, seen.loop], ["gif", 2, loop]);
    }
  });

  test("shows a GIF that lacks its end", async () => {
    const whole = await flag().gif().toBuffer();
    await put("cut.gif", whole.subarray(0, -1), "image/gif");
    const expected = ["gif", "30x30", "GREEN", "GREEN", "GREEN"];
    assert.deepEqual(await look(await render("cut.gif?width=30&height=30")), expected);
  });

  test("turns a photograph upright", async () => {
    const upright = ["jpeg", "15x45", "RED", "GREEN", "BLUE"];
    assert.deepEqual(await look(await render("photo.jpg?width=15&resize=contain")), upright);
  });

  test("says what it did, and the object's own headers", async () => {
    const answer = await render("flag.png?width=30&height=20&quality=50&download=x.png");
    const transformations = "height:20,width:30,resizing_type:fill,quality:50";
    assert.equal(answer.headers.get("x-transformations"), transformations);
    assert.equal(answer.headers.get("cache-control"), "max-age=3600");
    assert.match(answer.headers.get("content-disposition")!, /^attachment;.*filename\*=UTF-8''x/);
    const { data } = await admin.storage.from("open").info(`${folder}/flag.png`);
    assert.equal(answer.headers.get("etag"), data?.etag);
  });

  test("refuses what it cannot do", async () => {
    const unreadable = "The source image is invalid or unsupported for rendering";
    const choice = "must be equal to one of the allowed values";
    for (const [query, message] of [
      ["text.png?width=9", unreadable],
      ["none.png?width=9", "Object not found"],
      ["flag.png?width=x", "querystring/width must be integer"],
      ["flag.png?height=-1", "querystring/height must be >= 0"],
      ["flag.png?quality=19", "querystring/quality must be >= 20"],
      ["flag.png?quality=101", "querystring/quality must be <= 100"],
      ["flag.png?resize=crop", `querystring/resize ${choice}`],
      ["flag.png?format=bmp", `querystring/format ${choice}`],
      ["flag.png?gravity=up", `querystring/gravity ${choice}`],
      ["flag.png?gravity=no&x_offset=left", "querystring/x_offset must be number"],
      ["flag.png?gravity=fp&x_offset=0", "querystring must have required property 'y_offset'"],
      ["flag.png?gravity=fp&x_offset=0&y_offset=-1", "querystring/y_offset must be >= 0"],
      ["flag.png?gravity=fp&x_offset=2&y_offset=1", "querystring/x_offset must be <= 1"],
    ]) {
      const answer = await render(query);
      assert.deepEqual([answer.status, (await answer.json()).message], [400, message], query);
    }
  });

  test("follows the policies, and signs what was asked for", async () => {
    const [ada, bob] = [await newUser(), await newUser()];
    const path = `${ada.id}/flag.png`;
    const mine = ada.db.storage.from("images");
    const body = await flag().png({ palette: true }).toBuffer();
    assert.equal((await mine.upload(path, body, { contentType: "image/png" })).error, null);
    const transform = { width: 30, height: 30, format: "origin" } as const;
    const { data } = await mine.download(path, { transform });
    assert.deepEqual((await sharp(await data!.bytes()).metadata()).width, 30);
    const theirs = await bob.db.storage.from("images").download(path, { transform });
    assert.equal(theirs.data, null);
    const open = await http(`/storage/v1/render/image/public/images/${path}?width=9`);
    assert.deepEqual([open.status, open.body.code], [400, "NoSuchBucket"]);

    const signed = await mine.createSignedUrl(path, 60, { transform });
    const url = new URL(signed.data!.signedUrl);
    assert.equal(url.pathname, `/storage/v1/render/image/sign/images/${path}`);
    const token = claims(url.searchParams.get("token")!);
    assert.equal(token.transformations, "height:30,width:30,resize:undefined");
    assert.deepEqual([token.format, token.url], ["origin", `images/${path}`]);
    // Whoever holds the link gets what was signed, not what they add.
    const shown = await fetch(`${url}&width=90`, { headers: { accept: "image/webp" } });
    assert.ok(shown.headers.get("expires"));
    assert.deepEqual((await look(shown)).slice(0, 2), ["png", "30x30"]);
    const left = await http(`/storage/v1/object/sign/images/${path}`, {
      token: ada.session.access_token,
      json: { expiresIn: 60, transform: { width: 30, height: 30, gravity: "we", x_offset: 1.5 } },
    });
    const kept = `${URL_}/storage/v1${left.body.signedURL}`;
    const how = claims(new URL(kept).searchParams.get("token")!).transformations;
    assert.equal(how, "height:30,width:30,resize:undefined,gravity:we:1.5:0");
    assert.deepEqual((await look(await fetch(kept)))[2], "RED");
    const plain = await mine.createSignedUrl(path, 60, { transform: {} });
    assert.match(plain.data!.signedUrl, /\/object\/sign\//);
  });
});

test("gives whoever holds a link to a part no more", { skip: onSupabase }, async () => {
  const transform = { width: 9 };
  const link = await admin.storage
    .from("open")
    .createSignedUrl(`${folder}/flag.png`, 60, { transform });
  const whole = await fetch(link.data!.signedUrl.replace("/render/image/", "/object/"));
  assert.deepEqual([whole.status, (await whole.json()).code], [400, "InvalidSignature"]);
});
