// Tables and views: their rows through REST, and what they are made of through /pg.

import { get, parse, read, request, server, written } from "./api.js";
import { act, ask, button, field, h, say, select, shown, table } from "./dom.js";
import {
  dropColumn,
  dropPolicy,
  dropTable,
  grants,
  newColumn,
  newPolicy,
  newTable,
  secure,
} from "./schema.js";

const KINDS = {
  tables: "table",
  views: "view",
  "materialized-views": "materialized view",
  "foreign-tables": "foreign table",
};
const PAGE = 50;
const link = (...parts) => `#/${["tables", ...parts].map(encodeURIComponent).join("/")}`;

export async function tables([schema, name, tab = "rows"], again, go) {
  const lists = await Promise.all(
    Object.keys(KINDS).map((kind) => get(`/pg/${kind}?include_columns=false`)),
  );
  const all = lists.flatMap((list, at) =>
    list.map((each) => ({ ...each, kind: Object.keys(KINDS)[at] })),
  );
  all.sort((a, b) => a.name.localeCompare(b.name));
  const schemas = [...new Set([...server.schemas, ...all.map((each) => each.schema).sort()])];
  schema ??= server.schemas[0];
  const here = all.filter((each) => each.schema === schema);
  const chosen = here.find((each) => each.name === name);
  const list = h(
    "aside",
    {},
    field(
      "Schema",
      select("schema", schemas, schema, {
        onchange: (event) => (location.hash = link(event.target.value)),
      }),
    ),
    server.sql && newTable(schema, go),
    here.map((each) =>
      h(
        "a",
        {
          href: link(schema, each.name),
          at: each === chosen ? { "aria-current": "page" } : {},
        },
        each.name,
        each.kind !== "tables" && h("small", {}, KINDS[each.kind]),
      ),
    ),
    !here.length && h("p", { className: "empty" }, "No tables."),
  );
  return h(
    "div",
    { className: "split" },
    list,
    h(
      "section",
      {},
      chosen
        ? await one(chosen, tab, again, go)
        : h("p", { className: "empty" }, "Choose a table."),
    ),
  );
}

const TABS = { rows: rows, columns: columns, policies: policies, indexes: indexes };

async function one({ kind, id, schema, name }, tab, again, go) {
  const subject = { ...(await get(`/pg/${kind}/${id}`)), kind };
  const tabs = Object.keys(TABS).filter(
    (each) => kind === "tables" || ["rows", "columns"].includes(each),
  );
  return [
    h("h1", {}, name),
    subject.comment && h("p", {}, subject.comment),
    h(
      "div",
      { className: "tabs" },
      tabs.map((each) =>
        h(
          "a",
          { href: link(schema, name, each), at: each === tab ? { "aria-current": "page" } : {} },
          each[0].toUpperCase() + each.slice(1),
        ),
      ),
    ),
    // What goes wrong with one table leaves the others within reach.
    await (TABS[tab] ?? rows)(subject, again, go).catch((error) =>
      h("p", { className: "bad", at: { role: "alert" } }, error.message),
    ),
  ];
}

const isKey = (subject, column) => subject.primary_keys?.some((key) => key.name === column.name);

/** Whether it can be changed here. */
const canChange = (subject) => server.sql && subject.kind === "tables";

async function columns(subject, again, go) {
  const list = table(
    [
      ["Name", (column) => [column.name, isKey(subject, column) && h("small", {}, "key")]],
      [
        "Type",
        (column) =>
          column.data_type === "USER-DEFINED"
            ? column.format
            : column.data_type === "ARRAY"
              ? `${column.format.slice(1)}[]`
              : column.data_type,
      ],
      ["Null", (column) => (column.is_nullable ? "yes" : "no")],
      [
        "Default",
        (column) => (column.identity_generation ? "identity" : (column.default_value ?? "")),
      ],
      ["Check", (column) => column.check ?? ""],
      ["Comment", (column) => column.comment ?? ""],
      ...(canChange(subject) ? [["", (column) => dropColumn(subject, column, again)]] : []),
    ],
    subject.columns,
    "No columns.",
  );
  const change = [newColumn(subject, again), dropTable(subject, go)];
  return [canChange(subject) && h("div", { className: "row" }, change), list];
}

async function policies(subject, again) {
  const { schema, name, rls_enabled } = subject;
  const all = await get(`/pg/policies?included_schemas=${encodeURIComponent(schema)}`);
  return [
    h(
      "p",
      { className: rls_enabled ? "" : "bad" },
      rls_enabled
        ? "Row security is on: a role sees and changes what a policy allows it, and nothing without one."
        : "Row security is off: a role that is granted this table sees and changes all of it.",
    ),
    canChange(subject) &&
      h("div", { className: "row" }, newPolicy(subject, again), secure(subject, again)),
    table(
      [
        ["Name", (policy) => policy.name],
        ["For", (policy) => policy.command],
        ["Roles", (policy) => policy.roles.join(", ")],
        ["Sees", (policy) => h("code", {}, policy.definition ?? "")],
        ["May write", (policy) => h("code", {}, policy.check ?? "")],
        ["Kind", (policy) => policy.action.toLowerCase()],
        ...(canChange(subject) ? [["", (policy) => dropPolicy(subject, policy, again)]] : []),
      ],
      all.filter((policy) => policy.table === name),
      "No policies.",
    ),
    canChange(subject) && [
      h("h2", {}, "Granted"),
      h("p", {}, "What a role may do at all."),
      // Its login may not get as far as the policies are told.
      await grants(subject, again).catch(({ message }) => h("p", { className: "bad" }, message)),
    ],
  ];
}

async function indexes({ id, schema }) {
  const all = await get(`/pg/indexes?included_schemas=${encodeURIComponent(schema)}`);
  return table(
    [
      ["Columns", (index) => index.index_attributes.map((each) => each.attribute_name).join(", ")],
      ["Unique", (index) => (index.is_primary ? "primary key" : index.is_unique ? "yes" : "no")],
      ["Definition", (index) => h("code", {}, index.index_definition)],
    ],
    all.filter((index) => index.table_id === id),
    "No indexes.",
  );
}

// Rows

const TESTS = [
  ["eq", "is"],
  ["isdistinct", "is not"],
  ["gt", ">"],
  ["gte", "≥"],
  ["lt", "<"],
  ["lte", "≤"],
  ["imatch", "contains"],
  ["is", "is NULL"],
  ["not.is", "is not NULL"],
];
/** How the rows of a table are looked at, and were when that last went well, by its id. */
const views = new Map();
const PLAIN = { tests: [], order: null, page: 0 };

/** A name as REST takes one: always quoted, or one like `offset` would be taken for something else. */
const named = (name) => `"${name.replace(/[\\"]/g, "\\$&")}"`;

/** What a request says of rows; nothing else here may put the name of a column in an address. */
function asking({ tests = [], order = [], ...others }) {
  const query = new URLSearchParams(others);
  for (const [column, test, value] of tests) {
    const wanted = test.endsWith("is")
      ? "null"
      : test === "imatch"
        ? value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
        : value;
    query.append(named(column), `${test}.${wanted}`);
  }
  if (order.length) query.set("order", order.map(([name, way]) => `${named(name)}.${way}`).join());
  return query;
}

/** The page of rows that `view` asks for, or the last there is. */
async function look(subject, view, ask) {
  const size = Math.min(PAGE, server.settings.UMBER_MAX_ROWS || PAGE);
  const keys = (subject.primary_keys ?? []).map(({ name }) => [name, "asc"]);
  const { column, down } = view.order ?? {};
  // Some order there has to be, or a row that changes would move, and pages would overlap.
  const rest = keys.filter(([name]) => name !== column);
  const order = view.order ? [[column, down ? "desc" : "asc"], ...rest] : view.unsorted ? [] : keys;
  const fetched = async (page) => {
    const wanted = { tests: view.tests, order, limit: size, offset: page * size };
    const options = { headers: { Prefer: "count=exact" } };
    const response = await ask("GET", wanted, options);
    const found = parse(await response.text());
    return { found, total: Number(response.headers.get("Content-Range").split("/")[1]) };
  };
  let page = view.page;
  let got = await fetched(page).catch((error) => {
    if (error.status !== 416) throw error;
    return { found: [] };
  });
  // Others may have taken rows away meanwhile.
  while (!got.found.length && page > 0) {
    const { total } = await fetched(0);
    page = Math.max(0, Math.min(page, Math.ceil(total / size)) - 1);
    got = await fetched(page);
  }
  return { ...got, page, pages: Math.max(1, Math.ceil(got.total / size)) };
}

async function rows(subject, again) {
  if (!server.schemas.includes(subject.schema))
    return h(
      "p",
      {},
      `REST does not serve the schema ${subject.schema}, so its rows are not shown here.`,
    );
  const path = `/rest/v1/${encodeURIComponent(subject.name)}`;
  const profile = { "Accept-Profile": subject.schema, "Content-Profile": subject.schema };
  const ask = (method, wanted, { headers, ...rest } = {}) =>
    request(method, `${path}?${asking(wanted)}`, { headers: { ...profile, ...headers }, ...rest });

  const { view = PLAIN, before = PLAIN } = views.get(subject.id) ?? {};
  let got, shownAs, refused, last;
  // What the database does not sort or compare by, or no longer has, is not asked again.
  for (const attempt of new Set([view, before, PLAIN, { ...PLAIN, unsorted: true }])) {
    try {
      got = await look(subject, attempt, ask);
      shownAs = { ...attempt, page: got.page };
      break;
    } catch (error) {
      last = error;
      // Nobody asked to have it sorted by its key.
      if (attempt.order || attempt.tests.length) refused ??= error;
    }
  }
  if (!got) throw refused ?? last;
  const { found, total, page, pages } = got;
  views.set(subject.id, { view: shownAs, before: shownAs });

  const change = (what, focus) => {
    views.set(subject.id, { view: { ...shownAs, ...what }, before: shownAs });
    return again(focus);
  };
  const keys = (subject.primary_keys ?? []).map((key) => key.name);
  const only = (row) => ({ tests: keys.map((name) => [name, "eq", written(row[name])]) });
  const gone = () => new Error("The row is no longer there.");
  const write = async (method, row, body) => {
    if (row && body) {
      const [now] = parse(await (await ask("GET", only(row))).text());
      if (!now) throw gone();
      for (const name of Object.keys(body))
        if (JSON.stringify(now[name]) !== JSON.stringify(row[name])) {
          row[name] = now[name];
          const to = now[name] === null ? "NULL" : written(now[name]).slice(0, 120);
          throw new Error(
            `Somebody changed ${name} meanwhile, to ${to}. Save again to replace it.`,
          );
        }
    }
    // The database takes it back if it was about more than the one row.
    const Prefer = "return=representation, handling=strict, max-affected=1";
    const options = { body, headers: { Prefer } };
    const changed = await ask(method, row ? only(row) : {}, options);
    if (!parse(await changed.text()).length) throw gone();
    await again();
  };
  const heading = (column) => {
    const mark = shownAs.order?.column !== column.name ? "" : shownAs.order.down ? " ↓" : " ↑";
    const order = { column: column.name, down: mark === " ↑" };
    const key = `sort ${column.name}`;
    return h(
      "button",
      {
        className: "bare",
        title: column.format,
        onclick: act(() => change({ order, page: 0 }, key)),
        at: { "data-key": key },
      },
      `${column.name}${mark}`,
    );
  };
  const cells = subject.columns.map((column) => [
    heading(column),
    (row) => shown(row[column.name]),
  ]);
  const remove = (row) => {
    const which = keys.map((name) => `${name} ${written(row[name])}`).join(", ");
    return confirm(`Delete the row with ${which}?`) && write("DELETE", row);
  };
  if (keys.length)
    cells.unshift([
      "",
      (row) =>
        h(
          "span",
          { className: "row" },
          button("Edit", () => edit(subject, row, (body) => write("PATCH", row, body)), "quiet"),
          button("Delete", () => remove(row), "quiet"),
        ),
    ]);
  const turn = (text, to) => {
    const turning = button(text, () => change({ page: to }, text), "quiet");
    turning.dataset.key = text;
    return turning;
  };
  return [
    tests(subject, shownAs, change),
    refused && h("p", { className: "bad", at: { role: "alert" } }, refused.message),
    h(
      "div",
      { className: "row" },
      subject.kind === "tables" &&
        button("Add a row", () => edit(subject, null, (body) => write("POST", null, body))),
      h("span", {}, total === 1 ? "1 row" : `${total} rows`),
      page > 0 && turn("Back", page - 1),
      pages > 1 && h("span", {}, `page ${page + 1} of ${pages}`),
      page + 1 < pages && turn("Next", page + 1),
    ),
    table(cells, found, shownAs.tests.length ? "Nothing matches." : "No rows yet.", "cells"),
  ];
}

function tests(subject, view, change) {
  const names = subject.columns.map((column) => column.name);
  const form = h(
    "form",
    { className: "row" },
    select("column", names, "", { at: { "aria-label": "Column" } }),
    select("test", TESTS, "eq", { at: { "aria-label": "Test" } }),
    h("input", { name: "value", placeholder: "Value", at: { "aria-label": "Value" } }),
    h("button", { className: "quiet", at: { "data-key": "Filter" } }, "Filter"),
    view.tests.map((test, at) =>
      button(
        `${test[0]} ${Object.fromEntries(TESTS)[test[1]]} ${test[2]} ×`,
        () => change({ tests: view.tests.toSpliced(at, 1), page: 0 }, "Filter"),
        "chip",
      ),
    ),
  );
  form.onsubmit = act(async () => {
    const { column, test, value } = Object.fromEntries(new FormData(form));
    const added = [column, test, test.endsWith("is") ? "" : value];
    await change({ tests: [...view.tests, added], page: 0 }, "Filter");
  });
  return form;
}

/** Whether a column's values are written as JSON; PostgreSQL reads all others from their text. */
const isJson = ({ format, data_type }) =>
  ["json", "jsonb"].includes(format) || data_type === "ARRAY";

/** Fields for a row; what nobody touched is left as it is, or to its default. */
function edit(subject, row, save) {
  const open = subject.columns.filter(
    (column) => !column.is_generated && column.identity_generation !== "ALWAYS",
  );
  /** What was touched, and how to read it. */
  const touched = new Map();
  const fields = open.map((column) => {
    const { name, format, is_nullable } = column;
    const value = row?.[name];
    // In JSON a text has quotes, which tell "5" from 5.
    const text = value == null ? "" : isJson(column) ? JSON.stringify(value) : written(value);
    const options = format === "bool" ? ["true", "false"] : column.enums;
    const none = h("input", {
      type: "checkbox",
      checked: value === null,
      onchange: () => touched.set(name, valueOf),
      at: { "aria-label": `${name} is NULL` },
    });
    const props = {
      name,
      oninput: () => {
        none.checked = false;
        touched.set(name, valueOf);
      },
    };
    const control =
      options.length && !isJson(column)
        ? select(name, ["", ...options], text, props)
        : text.length > 60 || text.includes("\n") || (isJson(column) && format.startsWith("json"))
          ? h("textarea", { ...props, value: text, rows: 4 })
          : h("input", {
              ...props,
              value: text,
              placeholder: row ? "" : (column.default_value ?? ""),
            });
    const valueOf = () => {
      if (none.checked || (control.tagName === "SELECT" && !control.value)) return null;
      // An array may also be written as PostgreSQL does.
      if (!isJson(column) || (column.data_type === "ARRAY" && control.value.startsWith("{")))
        return control.value;
      try {
        return read(control.value);
      } catch {
        throw new Error(`${name} is not JSON`);
      }
    };
    return h(
      "div",
      { className: "field" },
      field(`${name} · ${format}`, control),
      is_nullable && h("label", { className: "null" }, none, "NULL"),
    );
  });
  ask(row ? "Edit the row" : `Add to ${subject.name}`, fields, "Save", async () => {
    if (row && !touched.size) return;
    await save(Object.fromEntries([...touched].map(([name, valueOf]) => [name, valueOf()])));
    say("Saved");
  });
}
