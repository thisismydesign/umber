// Who did what to which account, as Auth has kept it.

import { parse, request, server } from "./api.js";
import { act, ask, button, h, pager, select, table, when } from "./dom.js";

const PAGE = 50;
const view = { scope: "action", wanted: "", page: 1 };

export async function audit(_, again) {
  const { scope, wanted, page } = view;
  const query = new URLSearchParams({ page, per_page: PAGE });
  if (wanted) query.set("query", `${scope}:${wanted}`);
  const response = await request("GET", `/auth/v1/admin/audit?${query}`);
  const found = parse(await response.text());
  const total = Number(response.headers.get("x-total-count"));
  const change = (what) => (Object.assign(view, what), again());
  const scopes = [
    ["action", "What"],
    ["author", "Who"],
    ["type", "Kind"],
  ];
  const search = h("input", {
    name: "wanted",
    value: wanted,
    placeholder: "Part of it",
    at: { "aria-label": "Search" },
  });
  const form = h(
    "form",
    { className: "row" },
    select("scope", scopes, scope, { at: { "aria-label": "Search in" } }),
    search,
    h("button", { className: "quiet" }, "Search"),
  );
  form.onsubmit = act(() =>
    change({ scope: form.scope.value, wanted: search.value.trim(), page: 1 }),
  );
  const whole = ({ payload }) =>
    ask(payload.action, h("pre", {}, JSON.stringify(payload, null, 2)));
  return [
    h("h1", {}, "Audit log"),
    server.settings.FERRUMBASE_AUDIT_LOG === false &&
      h("p", {}, "It is off, by FERRUMBASE_AUDIT_LOG; what is here is from before."),
    form,
    pager(total === 1 ? "1 entry" : `${total} entries`, page, Math.ceil(total / PAGE), (page) =>
      change({ page }),
    ),
    table(
      [
        ["When", (entry) => when(entry.created_at)],
        ["Who", ({ payload }) => payload.actor_username || payload.actor_id],
        ["What", (entry) => button(entry.payload.action, () => whole(entry), "bare")],
        ["To whom", ({ payload: { traits } }) => traits?.user_email || traits?.user_phone || ""],
        ["From", (entry) => entry.ip_address ?? ""],
      ],
      found,
      wanted ? "Nothing matches." : "Nothing yet.",
    ),
  ];
}
