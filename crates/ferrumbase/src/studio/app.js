// The page: who is asking, where they are, and the sections.

import { hasKey, meet, server, setKey } from "./api.js";
import { $, act, field, h, say } from "./dom.js";
import { files } from "./files.js";
import { functions, about } from "./server.js";
import { sql } from "./sql.js";
import { tables } from "./tables.js";
import { users } from "./users.js";

const SECTIONS = {
  tables: ["Tables", tables],
  sql: ["SQL", sql],
  users: ["Users", users],
  files: ["Files", files],
  functions: ["Functions", functions],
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
const go = (...parts) => `#/${parts.map(encodeURIComponent).join("/")}`;

let shown = 0;
/** `focus` names what is to have it after, where the page is made anew under somebody's hands. */
async function show(focus) {
  if (!hasKey()) return enter();
  const [name, ...rest] = place();
  const [title, section] = SECTIONS[name] ?? SECTIONS.tables;
  const mine = ++shown;
  navigation(title);
  document.title = `${title} – Ferrumbase`;
  try {
    server ?? (await meet());
    const content = await section(rest, (focus) => mine === shown && show(focus));
    // Somebody may have gone on meanwhile.
    if (mine !== shown) return;
    $("main").replaceChildren(...[content].flat());
    const all = [...$("main").querySelectorAll("[data-key]")];
    const next = all.find((each) => each.dataset.key === focus);
    if (focus) (next ?? $("main").querySelector(".scroll"))?.focus();
  } catch (error) {
    if ([401, 403].includes(error.status) && !server) return leave(error.message);
    if (mine === shown) $("main").replaceChildren(h("p", { className: "bad" }, error.message));
  }
}

function navigation(current) {
  $("nav").replaceChildren(
    h("strong", {}, "Ferrumbase"),
    ...Object.entries(SECTIONS).map(([name, [title]]) =>
      h("a", { href: go(name), at: title === current ? { "aria-current": "page" } : {} }, title),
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
