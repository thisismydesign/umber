// SQL as it is typed, where the server has a login for it.

import { get, call, server } from "./api.js";
import { act, h, select, shown, table } from "./dom.js";

let text = "select now();";
/** Newest first, and gone with the tab. */
const past = [];

export async function sql() {
  if (!server.sql)
    return [
      h("h1", {}, "SQL"),
      h(
        "p",
        {},
        "SQL is off. It takes a login to run as, in FERRUMBASE_META_DATABASE_URL; docs/deploy.md says which.",
      ),
    ];
  const [{ role }] = await call("POST", "/pg/query", {
    body: { query: "select current_user as role" },
  });
  const { version } = await get("/pg/config/version");
  const area = h("textarea", {
    className: "code",
    name: "sql",
    value: text,
    rows: 10,
    spellcheck: false,
    oninput: () => (text = area.value),
    onkeydown: (event) => {
      if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) form.requestSubmit();
    },
    at: { "aria-label": "SQL" },
  });
  const result = h("div", { at: { "aria-live": "polite" } });
  const earlier = h("div");
  const remember = () => {
    if (!past.length) return;
    const options = [["", "Earlier…"], ...past.map((each, at) => [String(at), each.slice(0, 80)])];
    const choose = (event) => {
      if (event.target.value) area.value = text = past[event.target.value];
    };
    earlier.replaceChildren(
      select("earlier", options, "", { onchange: choose, at: { "aria-label": "Earlier" } }),
    );
  };
  const form = h(
    "form",
    {},
    area,
    h("div", { className: "row" }, h("button", {}, "Run"), h("small", {}, "Ctrl+Enter"), earlier),
  );
  form.onsubmit = act(async () => {
    past.splice(0, past.length, ...new Set([text, ...past].slice(0, 20)));
    remember();
    const since = performance.now();
    const took = () => h("p", {}, h("small", {}, `${Math.round(performance.now() - since)} ms`));
    try {
      const rows = await call("POST", "/pg/query", { body: { query: text } });
      const names = Object.keys(rows[0] ?? {});
      const columns = names.map((name) => [name, (row) => shown(row[name])]);
      const some = rows.slice(0, 500);
      const more =
        rows.length > some.length && h("p", {}, `The first ${some.length} of ${rows.length} rows.`);
      result.replaceChildren(
        ...[took(), more, table(columns, some, "Done; no rows.", "cells")].filter(Boolean),
      );
    } catch (error) {
      result.replaceChildren(
        took(),
        h("pre", { className: "bad" }, error.said?.error ?? error.message),
      );
    }
  });
  remember();
  return [
    h("h1", {}, "SQL"),
    h("p", {}, `Runs as ${role} on ${version.split(" (")[0]}, all of it as one transaction.`),
    form,
    result,
  ];
}
