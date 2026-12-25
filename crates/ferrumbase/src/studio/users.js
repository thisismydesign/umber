// People, through Auth's own administration.

import { call, get, parse, request } from "./api.js";
import { act, ask, button, close, field, h, isOpen, say, table, when } from "./dom.js";

const PAGE = 50;
let filter = "";
let page = 1;

const isBanned = (user) => user.banned_until && new Date(user.banned_until) > new Date();
const nameOf = (user) => user.email || user.phone || "A guest";

export async function users(_, again) {
  const query = new URLSearchParams({ page, per_page: PAGE, ...(filter && { filter }) });
  const response = await request("GET", `/auth/v1/admin/users?${query}`);
  const { users: found } = parse(await response.text());
  const total = Number(response.headers.get("x-total-count") ?? found.length);
  const pages = Math.max(1, Math.ceil(total / PAGE));
  const turn = (to) => ((page = to), again());
  const search = h("input", {
    name: "filter",
    value: filter,
    placeholder: "Part of an address",
    at: { "aria-label": "Search" },
  });
  const form = h(
    "form",
    { className: "row" },
    search,
    h("button", { className: "quiet" }, "Search"),
    button("Add somebody", () => add(again)),
    button("Invite by mail", () => invite(again), "quiet"),
  );
  form.onsubmit = act(async () => ((filter = search.value.trim()), await turn(1)));
  return [
    h("h1", {}, "Users"),
    form,
    h(
      "div",
      { className: "row" },
      h("span", {}, total === 1 ? "1 person" : `${total} people`),
      page > 1 && button("Back", () => turn(page - 1), "quiet"),
      pages > 1 && h("span", {}, `page ${page} of ${pages}`),
      page < pages && button("Next", () => turn(page + 1), "quiet"),
    ),
    table(
      [
        ["Who", (user) => button(nameOf(user), () => person(user.id, again), "bare")],
        [
          "",
          (user) => [
            isBanned(user) && h("small", { className: "bad" }, "banned"),
            user.is_anonymous && h("small", {}, "guest"),
            (user.email || user.phone) && !user.confirmed_at && h("small", {}, "unconfirmed"),
          ],
        ],
        ["Since", (user) => when(user.created_at)],
        ["Last signed in", (user) => when(user.last_sign_in_at)],
      ],
      found,
      filter ? "Nobody by that address." : "Nobody yet.",
    ),
  ];
}

const email = () => field("Email", h("input", { name: "email", type: "email", required: true }));

function add(again) {
  const password = h("input", {
    name: "password",
    type: "password",
    autocomplete: "new-password",
    required: true,
  });
  ask("Add somebody", [email(), field("Password", password)], "Add", async (form) => {
    const body = { email: form.get("email"), password: form.get("password"), email_confirm: true };
    await call("POST", "/auth/v1/admin/users", { body });
    await again();
  });
}

function invite(again) {
  ask("Invite by mail", email(), "Send", async (form) => {
    await call("POST", "/auth/v1/invite", { body: { email: form.get("email") } });
    await again();
    say("Invited");
  });
}

async function person(id, again) {
  const path = `/auth/v1/admin/users/${id}`;
  const [user, factors] = await Promise.all([get(path), get(`${path}/factors`)]);
  const change = (body) => async (_, form) => {
    await call("PUT", path, { body });
    await again();
    if (isOpen(form)) await person(id, again);
  };
  const facts = {
    Id: user.id,
    Role: user.role,
    Since: when(user.created_at),
    Confirmed: when(user.confirmed_at),
    "Last signed in": when(user.last_sign_in_at),
    "Signs in with": (user.app_metadata?.providers ?? []).join(", "),
    ...(isBanned(user) && { "Banned until": when(user.banned_until) }),
  };
  ask(nameOf(user), [
    h(
      "dl",
      {},
      Object.entries(facts).flatMap(([name, value]) => [
        h("dt", {}, name),
        h("dd", {}, value ?? ""),
      ]),
    ),
    h("h3", {}, "What they say of themselves"),
    h("pre", {}, JSON.stringify(user.user_metadata, null, 2)),
    h("h3", {}, "What the project says of them"),
    h("pre", {}, JSON.stringify(user.app_metadata, null, 2)),
    h("h3", {}, "Second factors"),
    table(
      [
        ["Name", (factor) => factor.friendly_name || factor.factor_type],
        ["Kind", (factor) => factor.factor_type],
        ["State", (factor) => factor.status],
        [
          "",
          (factor) =>
            button(
              "Remove",
              async (_, form) => {
                if (!confirm("Remove this factor? They sign in without it from then on.")) return;
                await call("DELETE", `${path}/factors/${factor.id}`);
                if (isOpen(form)) await person(id, again);
              },
              "quiet",
            ),
        ],
      ],
      factors,
      "None.",
    ),
    h(
      "div",
      { className: "row" },
      isBanned(user)
        ? button("Lift the ban", change({ ban_duration: "none" }), "quiet")
        : button("Ban", change({ ban_duration: "876000h" }), "quiet"),
      button(
        "Delete",
        async (_, form) => {
          if (!confirm(`Delete ${nameOf(user)} and what depends on them?`)) return;
          await call("DELETE", path);
          close(form);
          await again();
        },
        "danger",
      ),
    ),
  ]);
}
