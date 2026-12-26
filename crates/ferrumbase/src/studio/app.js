// The page: who is asking, where they are, and the sections.

import { hasKey, meet, server, setKey } from "./api.js";
import { audit } from "./audit.js";
import { jobs, queues, webhooks } from "./database.js";
import { $, act, field, h, say } from "./dom.js";
import { files } from "./files.js";
import { functions, about } from "./server.js";
import { sql } from "./sql.js";
import { tables } from "./tables.js";
import { users } from "./users.js";

/** Each with what it is called, what shows it, and when it is there if not always. */
const SECTIONS = {
  tables: ["Tables", tables],
  sql: ["SQL", sql],
  users: ["Users", users],
  files: ["Files", files],
  functions: ["Functions", functions],
  webhooks: ["Webhooks", webhooks, () => server && (server.has.webhooks || !server.sql)],
  jobs: ["Jobs", jobs, () => server?.has.jobs],
  queues: ["Queues", queues, () => server?.has.queues],
  audit: ["Audit log", audit],
  server: ["Server", about],
};

/** `#/tables/public/notes` is the section `tables` with the rest as its place. */
function place() {
  try {
    return location.hash.slice(2).split("/").map(decodeURIComponent);
  } catch {
    return [];
  }
}

let shown = 0;
/**
 * A section gets its place, what shows it again and what goes elsewhere; neither does anything once somebody has gone on.
 * `focus` names what is to have it after, where the page is made anew under somebody's hands.
 */
async function show(focus) {
  if (!hasKey()) return enter();
  const [name, ...rest] = place();
  const mine = ++shown;
  try {
    server ?? (await meet());
    const known = SECTIONS[name] ?? SECTIONS.tables;
    const [title, section] = isThere(known) ? known : SECTIONS.tables;
    navigation(title);
    document.title = `${title} – Ferrumbase`;
    const again = (focus) => mine === shown && show(focus);
    const go = (hash) => mine === shown && ((location.hash = hash), show());
    const content = await section(rest, again, go);
    // Somebody may have gone on meanwhile.
    if (mine !== shown) return;
    $("main").replaceChildren(...[content].flat().filter(Boolean));
    const all = [...$("main").querySelectorAll("[data-key]")];
    const next = all.find((each) => each.dataset.key === focus);
    if (focus) (next ?? $("main").querySelector(".scroll"))?.focus();
  } catch (error) {
    if ([401, 403].includes(error.status) && !server) return leave(error.message);
    if (mine === shown) $("main").replaceChildren(h("p", { className: "bad" }, error.message));
  }
}

const isThere = ([, , when]) => !when || when();

function navigation(current) {
  $("nav").replaceChildren(
    h("strong", {}, "Ferrumbase"),
    ...Object.entries(SECTIONS)
      .filter(([, section]) => isThere(section))
      .map(([name, [title]]) =>
        h(
          "a",
          { href: `#/${name}`, at: title === current ? { "aria-current": "page" } : {} },
          title,
        ),
      ),
    h("button", { className: "quiet", onclick: () => leave() }, "Forget the key"),
  );
}

function leave(why) {
  setKey(null);
  // With it goes all that was asked with it.
  if (server) return location.reload();
  enter();
  if (why) say(why, true);
}

function enter() {
  $("nav").replaceChildren();
  const input = h("input", { name: "key", type: "password", required: true, autocomplete: "off" });
  const form = h(
    "form",
    { className: "enter" },
    h("h1", {}, "Ferrumbase"),
    h(
      "p",
      {},
      "Whoever has a secret key can do anything to this project. This tab forgets it when it closes.",
    ),
    field("Secret key", input),
    h("button", {}, "Open"),
  );
  form.onsubmit = act(async () => {
    setKey(input.value.trim());
    try {
      await meet();
    } catch (error) {
      setKey(null);
      throw error;
    }
    await show();
  });
  $("main").replaceChildren(form);
  input.focus();
}

addEventListener("hashchange", () => {
  $("dialog").close();
  show();
});
if (JSON.rawJSON) show();
else $("main").append("This page takes a newer browser: this one would round large numbers.");
