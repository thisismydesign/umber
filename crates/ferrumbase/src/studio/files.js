// Buckets and what is in them, through Storage.

import { call, get, request } from "./api.js";
import { ask, button, close, field, h, isOpen, say, size, table, when } from "./dom.js";

const PAGE = 100;
const link = (...parts) => `#/${["files", ...parts].map(encodeURIComponent).join("/")}`;
const at = (path) => path.map(encodeURIComponent).join("/");

export async function files([bucket, ...folder], again, go) {
  const buckets = await get("/storage/v1/bucket");
  const chosen = buckets.find((each) => each.id === bucket);
  return h(
    "div",
    { className: "split" },
    h(
      "aside",
      {},
      button("New bucket", () => create(again, go)),
      buckets.map((each) =>
        h(
          "a",
          { href: link(each.id), at: each === chosen ? { "aria-current": "page" } : {} },
          each.id,
          each.public && h("small", {}, "public"),
        ),
      ),
    ),
    h(
      "section",
      {},
      chosen
        ? await one(chosen, folder, again)
        : h("p", { className: "empty" }, buckets.length ? "Choose a bucket." : "No buckets yet."),
    ),
  );
}

function create(again, go) {
  const input = h("input", { name: "name", required: true });
  const content = [
    field("Name", input),
    h(
      "label",
      { className: "null" },
      h("input", { name: "public", type: "checkbox" }),
      "Anybody may read what is in it",
    ),
  ];
  ask("New bucket", content, "Make it", async (form) => {
    const name = form.get("name");
    await call("POST", "/storage/v1/bucket", {
      body: { id: name, name, public: form.has("public") },
    });
    await (isOpen(input) ? go(link(name)) : again());
  });
}

async function one(bucket, folder, again) {
  const list = (offset) =>
    call("POST", `/storage/v1/object/list/${encodeURIComponent(bucket.id)}`, {
      body: {
        prefix: folder.join("/"),
        // One more than is shown, to know whether there is one.
        limit: PAGE + 1,
        offset,
        sortBy: { column: "name", order: "asc" },
      },
    });
  const found = [];
  let more = false;
  const next = async () => {
    const batch = await list(found.length);
    more = batch.length > PAGE;
    found.push(...batch.slice(0, PAGE));
  };
  await next();
  const upload = h("input", { type: "file", multiple: true, hidden: true });
  upload.onchange = async () => {
    const problems = [];
    for (const file of upload.files) {
      const headers = { "Content-Type": file.type || "application/octet-stream" };
      const path = `/storage/v1/object/${at([bucket.id, ...folder, file.name])}`;
      try {
        await request("POST", path, { body: file, headers });
      } catch (error) {
        problems.push(`${file.name}: ${error.message}`);
      }
    }
    const count = upload.files.length - problems.length;
    const done = count === 1 ? "1 file uploaded" : `${count} files uploaded`;
    await again();
    say([done, ...problems].join(". "), problems.length > 0);
  };
  const crumbs = [bucket.id, ...folder].map((part, depth) => [
    depth > 0 && " / ",
    h("a", { href: link(bucket.id, ...folder.slice(0, depth)) }, part),
  ]);
  const content = h("div");
  const show = () => {
    content.replaceChildren(
      table(
        [
          [
            "Name",
            (entry) =>
              entry.id === null
                ? h("a", { href: link(bucket.id, ...folder, entry.name) }, `${entry.name}/`)
                : button(
                    entry.name,
                    () => look(bucket, [...folder, entry.name], entry, again),
                    "bare",
                  ),
          ],
          ["Type", (entry) => entry.metadata?.mimetype ?? ""],
          ["Size", (entry) => (entry.metadata ? size(entry.metadata.size) : "")],
          ["Changed", (entry) => (entry.id === null ? "" : when(entry.updated_at))],
        ],
        found,
        "Nothing in here.",
      ),
      ...(more ? [button("More", async () => (await next(), show()), "quiet")] : []),
    );
  };
  show();
  return [
    h("h1", {}, crumbs),
    h(
      "div",
      { className: "row" },
      upload,
      button("Upload", () => upload.click()),
      button(
        "Delete the bucket",
        async () => {
          if (!confirm(`Delete ${bucket.id} and all that is in it?`)) return;
          await call("POST", `/storage/v1/bucket/${encodeURIComponent(bucket.id)}/empty`);
          await call("DELETE", `/storage/v1/bucket/${encodeURIComponent(bucket.id)}`);
          await again();
        },
        "danger",
      ),
    ),
    content,
  ];
}

/** A file's kind decides how it is shown; one that is not listed is only described. */
async function look(bucket, path, entry, again) {
  const kind = entry.metadata?.mimetype ?? "";
  const name = `/storage/v1/object/${at([bucket.id, ...path])}`;
  // The element that shows it cannot say who asks, so its address does, for so many seconds.
  const sign = async (expiresIn) => {
    const signed = `/storage/v1/object/sign/${at([bucket.id, ...path])}`;
    return `/storage/v1${(await call("POST", signed, { body: { expiresIn } })).signedURL}`;
  };
  const plays = /^(video|audio)\//.test(kind);
  const url = await sign(plays ? 6 * 3600 : 60);
  let preview = h("p", { className: "empty" }, "No preview for this kind of file.");
  if (kind.startsWith("image/")) preview = h("img", { src: url, alt: entry.name });
  else if (kind.startsWith("video/")) preview = h("video", { src: url, controls: true });
  else if (kind.startsWith("audio/")) preview = h("audio", { src: url, controls: true });
  else if (entry.metadata?.size === 0) preview = h("p", { className: "empty" }, "It is empty.");
  else if (kind.startsWith("text/") || /json|xml|javascript/.test(kind)) {
    const start = await request("GET", name, { headers: { Range: "bytes=0-65535" } });
    preview = h("pre", {}, await start.text(), entry.metadata.size > 65_536 && "\n…");
  }
  ask(path.join("/"), [
    h("div", { className: "preview" }, preview),
    h(
      "p",
      {},
      `${kind || "Unknown kind"}, ${size(entry.metadata?.size ?? 0)}, ${when(entry.updated_at)}`,
    ),
    h(
      "div",
      { className: "row" },
      button(
        "Download",
        async () => {
          const href = `${await sign(60)}&download=${encodeURIComponent(entry.name)}`;
          h("a", { href, at: { download: "" } }).click();
        },
        "quiet",
      ),
      bucket.public &&
        h(
          "a",
          {
            href: `/storage/v1/object/public/${at([bucket.id, ...path])}`,
            target: "_blank",
            rel: "noopener",
          },
          "Its public address",
        ),
      button(
        "Delete",
        async (_, form) => {
          if (!confirm(`Delete ${entry.name}?`)) return;
          await call("DELETE", `/storage/v1/object/${encodeURIComponent(bucket.id)}`, {
            body: { prefixes: [path.join("/")] },
          });
          close(form);
          await again();
        },
        "danger",
      ),
    ),
  ]);
}
