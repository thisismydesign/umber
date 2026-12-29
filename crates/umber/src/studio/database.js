// What runs beside the application in its database: jobs, webhooks and queues, each through its own functions.

import { get, run, server } from "./api.js";
import { ask, button, field, h, isOpen, pager, say, shown, table, when } from "./dom.js";
import { changeWebhook, newWebhook } from "./schema.js";

const refresh = (again) => button("Refresh", () => again(), "quiet");
const code = (text) => h("code", {}, shown(text));
// What anybody has written may be long, so lists get only the beginning of it.
const BEGINNING = 200;

// Jobs

const nameOf = (job) => job.jobname ?? `Job ${job.jobid}`;
const state = (run) => h("span", { className: run.status === "failed" ? "bad" : "" }, run.status);

export async function jobs(_, again) {
  const [{ role, all }] = await run(
    `select current_user as role, rolsuper or rolbypassrls as all from pg_roles where rolname = current_user`,
  );
  const found = await run(
    `select jobid::text, jobname, schedule, left(command, ${BEGINNING}) as command, username, active, last.*
     from cron.job left join lateral (
       select status, start_time from cron.job_run_details run
       where run.jobid = job.jobid order by runid desc limit 1
     ) last on true order by job.jobid`,
  );
  const change = async (job, sql, ...values) => {
    await run(sql, job.jobid, ...values);
    await again();
  };
  return [
    h("h1", {}, "Jobs"),
    h(
      "p",
      {},
      "Schedules are in UTC, the times below in yours.",
      !all && ` Only the jobs of ${role} are here.`,
    ),
    h(
      "div",
      { className: "row" },
      button("New job", () => schedule(again)),
      refresh(again),
    ),
    table(
      [
        [
          "Name",
          (job) => [
            button(nameOf(job), () => runs(job), "bare"),
            !job.active && h("small", {}, "off"),
          ],
        ],
        ["When", (job) => code(job.schedule)],
        ["What", (job) => code(job.command)],
        ["As", (job) => job.username],
        [
          "Last run",
          (job) => (job.status ? [state(job), " ", h("small", {}, when(job.start_time))] : "never"),
        ],
        [
          "",
          (job) =>
            h(
              "span",
              { className: "row" },
              button(
                job.active ? "Switch off" : "Switch on",
                () =>
                  change(
                    job,
                    "select cron.alter_job(job_id := $1::bigint, active := $2::boolean)",
                    !job.active,
                  ),
                "quiet",
              ),
              button(
                "Unschedule",
                () =>
                  confirm(`Unschedule ${nameOf(job)}?`) &&
                  change(job, "select cron.unschedule($1::bigint)"),
                "quiet",
              ),
            ),
        ],
      ],
      found,
      "No jobs yet.",
    ),
  ];
}

async function runs(job) {
  const last = await run(
    `select status, return_message, start_time,
       round(extract(epoch from end_time - start_time)::numeric, 3)::text as seconds
     from cron.job_run_details where jobid = $1::bigint order by runid desc limit 30`,
    job.jobid,
  );
  const [now] = await run("select command from cron.job where jobid = $1::bigint", job.jobid);
  ask(nameOf(job), [
    h("pre", {}, now?.command ?? "It is no longer there."),
    table(
      [
        ["Began", (run) => when(run.start_time)],
        ["Took", (run) => (run.seconds === null ? "" : `${Number(run.seconds)} s`)],
        ["Result", state],
        ["It said", (run) => run.return_message ?? ""],
      ],
      last,
      "It has not run yet.",
    ),
  ]);
}

function schedule(again) {
  const content = [
    field("Name", h("input", { name: "name", required: true })),
    field(
      "When",
      h("input", { name: "schedule", required: true, placeholder: "*/5 * * * * or 30 seconds" }),
    ),
    field("SQL", h("textarea", { name: "command", className: "code", rows: 5, required: true })),
  ];
  ask("New job", content, "Schedule", async (form) => {
    const name = form.get("name");
    // Where there is one of the name, the function would replace it.
    const made = await run(
      `select cron.schedule($1::text, $2::text, $3::text)
       where not exists (select from cron.job where jobname = $1::text and username = current_user)`,
      ...[name, form.get("schedule"), form.get("command")],
    );
    if (!made.length) throw new Error(`There is a job named ${name}.`);
    await again();
  });
}

// Webhooks

export async function webhooks(_, again) {
  const triggers = await get("/pg/triggers");
  const hooks = triggers.filter(
    (each) =>
      each.function_schema === "supabase_functions" && each.function_name === "http_request",
  );
  /** What of its headers is told: their names, since one may be a password. */
  const headers = (hook) => {
    try {
      return Object.keys(JSON.parse(hook.function_args[2] ?? "null") ?? {}).join(", ");
    } catch {
      return "not JSON";
    }
  };
  const tables = server.sql ? await get("/pg/tables?include_columns=false") : [];
  return [
    h("h1", {}, "Webhooks"),
    tables.length > 0 && h("div", { className: "row" }, newWebhook(tables, again)),
    table(
      [
        ["Table", (hook) => `${hook.schema}.${hook.table}`],
        ["Name", (hook) => hook.name],
        ["On", (hook) => hook.events.join(", ")],
        ["Asks", (hook) => code(`${hook.function_args[1]} ${hook.function_args[0]}`)],
        ["Headers", headers],
        ["", (hook) => hook.enabled_mode === "DISABLED" && h("small", {}, "off")],
        ...(server.sql ? [["", (hook) => changeWebhook(hook, again)]] : []),
      ],
      hooks,
      "None. A trigger that calls supabase_functions.http_request is one.",
    ),
    ...(server.has.webhooks ? await answers(again) : []),
  ];
}

async function answers(again) {
  const [{ waiting }] = await run("select count(*) as waiting from net.http_request_queue");
  const found = await run(
    `select answer.id, status_code, created, left(error_msg, ${BEGINNING}) as error_msg,
       left(content, ${BEGINNING}) as content, hook_name, hook_table_id::regclass::text as hook_table
     from net._http_response answer
     left join supabase_functions.hooks on request_id = answer.id order by created desc, answer.id desc limit 50`,
  );
  const look = async ({ id }) => {
    const [answer] = await run(
      "select status_code, created, error_msg, headers, content from net._http_response where id = $1::bigint",
      id,
    );
    if (!answer) throw new Error("The answer is no longer there.");
    ask(`Request ${id}`, [
      h("p", {}, answer.error_msg ?? `${answer.status_code}, ${when(answer.created)}`),
      h("pre", {}, JSON.stringify(answer.headers, null, 2)),
      h("pre", {}, answer.content ?? ""),
    ]);
  };
  return [
    h("h2", {}, "Answers"),
    h("p", {}, "Of webhooks and of net.http_get and its like, for six hours."),
    h(
      "div",
      { className: "row" },
      h("span", {}, waiting === 1 ? "1 waits to be sent" : `${waiting} wait to be sent`),
      refresh(again),
    ),
    table(
      [
        ["Request", (answer) => button(String(answer.id), () => look(answer), "bare")],
        ["When", (answer) => when(answer.created)],
        [
          "For",
          (answer) => (answer.hook_name ? `${answer.hook_name} on ${answer.hook_table}` : ""),
        ],
        [
          "Answer",
          ({ error_msg: error, status_code: status }) =>
            h("span", { className: error || status >= 400 ? "bad" : "" }, error ?? String(status)),
        ],
        ["Body", (answer) => (answer.content === null ? "" : shown(answer.content))],
      ],
      found,
      "None.",
    ),
  ];
}

// Queues

const PAGE = 50;
const link = (name) => `#/queues/${encodeURIComponent(name)}`;
/** The page each queue was last looked at. */
const pages = new Map();

export async function queues([name], again, go) {
  // One without its table, or that the login may not look into, would keep all others from being shown.
  const all = await run(
    `select queue_name, own as "table", its is null as gone,
       case when has_table_privilege(its, 'select') and (
         select case relkind when 'S' then has_sequence_privilege(oid, 'select') end
         from pg_class where oid = to_regclass(format('pgmq.%I', own || '_msg_id_seq')))
       then to_jsonb(pgmq.metrics(queue_name)) end as metrics
     from pgmq.meta, lower('q_' || queue_name) own, to_regclass(format('pgmq.%I', own)) its
     order by queue_name`,
  );
  const chosen = all.find((each) => each.queue_name === name);
  return h(
    "div",
    { className: "split" },
    h(
      "aside",
      {},
      button("New queue", () => make(again, go)),
      all.map((each) =>
        h(
          "a",
          {
            href: link(each.queue_name),
            at: each === chosen ? { "aria-current": "page" } : {},
          },
          each.queue_name,
          each.metrics && h("small", {}, String(each.metrics.queue_length)),
        ),
      ),
    ),
    h(
      "section",
      {},
      chosen
        ? await queue(chosen, all, again)
        : h("p", { className: "empty" }, all.length ? "Choose a queue." : "No queues yet."),
    ),
  );
}

function make(again, go) {
  const input = h("input", { name: "name", required: true });
  ask("New queue", field("Name", input), "Make it", async (form) => {
    const name = form.get("name");
    // PostgreSQL cuts the names of what belongs to it, and pgmq does not find that again.
    if (new TextEncoder().encode(name).length > 50)
      throw new Error(
        "The name is too long: 50 bytes, of which most letters beyond English take two or three.",
      );
    const made = await run(
      `select pgmq.create($1::text)
       where not exists (select from pgmq.meta where lower(queue_name) = lower($1::text))`,
      name,
    );
    if (!made.length)
      throw new Error("There is a queue of this name; capitals make no difference to its table.");
    await (isOpen(input) ? go(link(name)) : again());
  });
}

/** All queues on the table of this one, as of now: names that differ only in capitals share it. */
const together = async (name) => {
  const all = await run(
    `select queue_name from pgmq.meta where lower(queue_name) = lower($1::text) order by queue_name`,
    name,
  );
  if (!all.length) throw new Error("The queue is no longer there.");
  return all.map((each) => each.queue_name);
};

async function queue({ queue_name: name, table: own, gone, metrics }, all, again) {
  const others = all.filter((each) => each.table === own && each.queue_name !== name);
  const drop = button(
    "Drop the queue",
    async () => {
      const names = await together(name);
      if (!confirm(`Drop ${names.join(" and ")}, with all messages and the archive?`)) return;
      await run(
        "select pgmq.drop_queue(queue_name) from pgmq.meta where queue_name = any ($1::text[])",
        names,
      );
      await again();
    },
    "danger",
  );
  const heading = [
    h("h1", {}, name),
    others.length > 0 &&
      h(
        "p",
        {},
        `The same messages are in ${others.map((each) => each.queue_name).join(" and ")}: capitals make no difference.`,
      ),
  ];
  if (gone) return [...heading, h("p", {}, "Its table is gone."), drop];
  if (!metrics) {
    const why = "The login may not look into it, or its name is too long for pgmq to measure it.";
    return [...heading, h("p", {}, why), drop];
  }
  const length = metrics.queue_length;
  const last = Math.max(1, Math.ceil(length / PAGE));
  const page = Math.min(pages.get(name) ?? 1, last);
  // PostgreSQL writes the name of its table.
  const [{ from }] = await run(`select format('pgmq.%I', $1::text) as "from"`, own);
  const found = await run(
    `select msg_id::text, read_ct, enqueued_at, vt, vt > clock_timestamp() as hidden,
       left(message::text, ${BEGINNING}) as message
     from ${from} order by ${from}.msg_id limit $1::integer offset $2::integer`,
    ...[PAGE, (page - 1) * PAGE],
  );
  const look = async ({ msg_id: id }) => {
    const [whole] = await run(
      `select jsonb_pretty(message) as message from ${from} where msg_id = $1::bigint`,
      id,
    );
    if (!whole) throw new Error("The message is no longer there.");
    ask(`Message ${id}`, h("pre", {}, shown(whole.message, Infinity)));
  };
  /** Says so when somebody else has taken the message. */
  const one = async (what, message) => {
    // A queue made anew counts from one again.
    const [gone] = await run(
      `select pgmq.${what}($1::text, msg_id) as done from ${from}
       where msg_id = $2::bigint and enqueued_at = $3::timestamptz`,
      ...[name, message.msg_id, message.enqueued_at],
    );
    await again();
    if (!gone?.done) throw new Error("The message is no longer there.");
  };
  return [
    ...heading,
    h(
      "p",
      {},
      `${metrics.total_messages} sent so far, ${metrics.queue_visible_length} to be read now.`,
    ),
    h(
      "div",
      { className: "row" },
      button("Send a message", () => send(name, again)),
      refresh(again),
      button(
        "Purge",
        async () => {
          const names = await together(name);
          if (!confirm(`Delete every message in ${names.join(" and ")}?`)) return;
          await run("select pgmq.purge_queue($1::text)", name);
          await again();
        },
        "danger",
      ),
      drop,
    ),
    pager(length === 1 ? "1 message" : `${length} messages`, page, last, (page) => {
      pages.set(name, page);
      return again();
    }),
    table(
      [
        ["Id", (message) => message.msg_id],
        ["Message", (message) => button(shown(message.message), () => look(message), "bare")],
        ["Sent", (message) => when(message.enqueued_at)],
        ["Read", (message) => ["never", "once"][message.read_ct] ?? `${message.read_ct} times`],
        ["Hidden until", (message) => (message.hidden ? when(message.vt) : "")],
        [
          "",
          (message) =>
            h(
              "span",
              { className: "row" },
              button("Archive", () => one("archive", message), "quiet"),
              button(
                "Delete",
                () => confirm(`Delete message ${message.msg_id}?`) && one("delete", message),
                "quiet",
              ),
            ),
        ],
      ],
      found,
      "It is empty.",
    ),
  ];
}

function send(name, again) {
  const content = [
    field("JSON", h("textarea", { name: "message", className: "code", rows: 5, required: true })),
    field(
      "Seconds until it can be read",
      h("input", { name: "delay", type: "number", min: 0, value: "0", required: true }),
    ),
  ];
  ask(`Send to ${name}`, content, "Send", async (form) => {
    await run(
      "select pgmq.send($1::text, $2::jsonb, $3::integer)",
      ...[name, form.get("message"), form.get("delay")],
    );
    await again();
    say("Sent");
  });
}
