// What the page asks the server. The key stays in this tab, and goes nowhere but into the header of these requests.

const KEY = "ferrumbase-key";
let key = sessionStorage.getItem(KEY);

export const hasKey = () => key !== null;
export function setKey(value) {
  key = value;
  if (value === null) sessionStorage.removeItem(KEY);
  else sessionStorage.setItem(KEY, value);
}

/** Numbers JavaScript would round, or write another way, go out again as they came. */
const exact = (_, value, { source }) =>
  typeof value === "number" && String(value) !== source ? JSON.rawJSON(source) : value;

export const read = (text) => JSON.parse(text, exact);
export const parse = (text) => (text ? read(text) : null);
/** A value as text; JSON where it is a list or an object. */
export const written = (value) =>
  typeof value === "object" ? JSON.stringify(value) : String(value);

/** The answer itself; one that says no becomes an error with its reason. */
export async function request(method, path, { body, headers = {}, ...rest } = {}) {
  const json = body !== undefined && !(body instanceof Blob);
  const response = await fetch(path, {
    method,
    headers: { apikey: key, ...(json && { "Content-Type": "application/json" }), ...headers },
    body: json ? JSON.stringify(body) : body,
    // What the project holds is not left on the disk, nor shown as it was.
    cache: "no-store",
    ...rest,
  });
  if (response.ok) return response;
  const text = await response.text();
  let said = {};
  try {
    said = JSON.parse(text) ?? {};
  } catch {
    // Not every refusal is JSON.
  }
  const reason = said.message ?? said.msg ?? said.error ?? said.error_description;
  const error = new Error(reason || `${response.status} ${response.statusText}`);
  throw Object.assign(error, { status: response.status, said });
}

export const call = async (method, path, options) =>
  parse(await (await request(method, path, options)).text());
export const get = (path, options) => call("GET", path, options);

/** The rows of a statement, whose `$1` and so on are `parameters`. */
export const run = (query, ...parameters) =>
  call("POST", "/pg/query", { body: { query, parameters } });

/** What the server says about itself, and what of the database it has a use for; asked once for each key. */
export let server = null;
export async function meet() {
  const known = await get("/studio/server");
  known.has = {};
  // A login that is no good is for the SQL page to tell of.
  if (known.sql) {
    const found = run(
      `select bool_or(nspname = 'cron') as jobs, bool_or(nspname = 'net') as webhooks,
         bool_or(nspname = 'pgmq') as queues
       from pg_namespace where has_schema_privilege(oid, 'usage')`,
    );
    [known.has] = await found.catch(() => [{}]);
  }
  return (server = known);
}
