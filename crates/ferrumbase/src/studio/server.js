// What runs here: functions, and the server itself.

import { get, meet, server } from "./api.js";
import { ask, button, h, shown, size, table } from "./dom.js";

export async function functions() {
  const all = await get(
    "/pg/functions?excluded_schemas=auth,storage,extensions,realtime,vault,graphql,graphql_public,net,cron,pgmq,supabase_functions,ferrumbase",
  );
  const served = Object.entries(server.functions);
  return [
    h("h1", {}, "Functions"),
    h("h2", {}, "At /functions/v1"),
    table(
      [
        ["Name", ([name]) => name],
        ["Runs on", ([, kind]) => kind],
      ],
      served,
      "None.",
    ),
    h("h2", {}, "In the database"),
    table(
      [
        [
          "Name",
          (each) =>
            button(
              `${each.schema}.${each.name}`,
              () => ask(each.name, h("pre", {}, each.complete_statement)),
              "bare",
            ),
        ],
        ["Takes", (each) => each.argument_types],
        ["Returns", (each) => each.return_type],
        ["Runs as", (each) => (each.security_definer ? "its owner" : "the caller")],
        ["Language", (each) => each.language],
      ],
      all.sort((a, b) => a.name.localeCompare(b.name)),
      "None.",
    ),
  ];
}

export async function about() {
  const [now, database, extensions] = await Promise.all([
    meet(),
    get("/pg/config/version"),
    get("/pg/extensions"),
  ]);
  const hours = Math.floor(now.seconds / 3600);
  const facts = {
    Version: now.version,
    "Running for": hours
      ? `${hours} h ${Math.floor((now.seconds % 3600) / 60)} min`
      : `${Math.floor(now.seconds / 60)} min ${now.seconds % 60} s`,
    Memory: now.memory === null ? "unknown" : size(now.memory),
    "Database connections": `${now.database_connections} of this server's, ${database.active_connections} of ${database.max_connections} in all`,
    WebSockets: now.websockets,
    PostgreSQL: database.version.split(" on ")[0],
    Extensions: extensions
      .filter((each) => each.installed_version)
      .map((each) => each.name)
      .join(", "),
  };
  return [
    h("h1", {}, "Server"),
    h(
      "dl",
      {},
      Object.entries(facts).flatMap(([name, value]) => [
        h("dt", {}, name),
        h("dd", {}, String(value)),
      ]),
    ),
    h("h2", {}, "Settings"),
    table(
      [
        ["Variable", ([name]) => h("code", {}, name)],
        ["Value", ([, value]) => (Array.isArray(value) ? value.join(", ") : shown(value))],
      ],
      Object.entries(now.settings),
    ),
  ];
}
