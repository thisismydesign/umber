// Huddle: shared task lists. Every feature of the backend it uses shows up in the panel on the right.

const { key, digest, applications } = await (await fetch("/config.json")).json();
const settings = await (await fetch("/auth/v1/settings", { headers: { apikey: key } })).json();
const $ = (id) => document.getElementById(id);

/** An element; text goes in as text, so nothing people write can become markup. */
function h(tag, props = {}, ...children) {
  const element = Object.assign(document.createElement(tag), props);
  for (const [name, value] of Object.entries(props.data ?? {})) element.dataset[name] = value;
  if (props.label) element.setAttribute("aria-label", props.label);
  element.append(...children.flat().filter((child) => child !== null && child !== false));
  return element;
}

// The panel

const SERVICES = {
  auth: "Auth",
  rest: "Data",
  storage: "Storage",
  functions: "Function",
  graphql: "GraphQL",
};
function report(service, what, outcome = "") {
  const time = new Date().toLocaleTimeString();
  $("calls").prepend(
    h(
      "li",
      { data: { service } },
      h("b", {}, service),
      h("code", {}, what),
      h("small", {}, `${outcome} ${time}`),
    ),
  );
  while ($("calls").children.length > 60) $("calls").lastChild.remove();
}
async function reported(input, init) {
  const since = performance.now();
  const response = await fetch(input, init);
  const url = new URL(input.url ?? input, location.origin);
  const [, service, , ...rest] = url.pathname.split("/");
  const query = decodeURIComponent(url.search).replace(/token=[^&]+/, "token=…");
  const path =
    service === "graphql"
      ? JSON.parse(init.body).operationName
      : `${init?.method ?? "GET"} /${rest.join("/")}${query}`;
  const took = `${response.status} · ${Math.round(performance.now() - since)} ms ·`;
  report(SERVICES[service] ?? service, path.length > 160 ? `${path.slice(0, 160)}…` : path, took);
  return response;
}

const db = supabase.createClient(location.origin, key, {
  global: { fetch: reported },
  auth: { experimental: { recoveryCodes: true } },
});

function toast(message) {
  $("toast").textContent = message;
  $("toast").classList.add("shown");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => $("toast").classList.remove("shown"), 4000);
}
/** The data of an answer, or an end to whatever was going on. */
async function ok(request) {
  const { data, error } = await request;
  if (error) {
    toast(error.message);
    throw error;
  }
  return data;
}

// What is on screen

const state = {
  me: null,
  greeting: null,
  lists: [],
  list: null,
  overview: null,
  tasks: [],
  members: [],
  online: new Map(),
  typing: new Map(),
  view: "open",
  search: "",
};
let channel = null;
const thumbnails = new Map();

const mine = () =>
  state.members.find((member) => member.user_id === state.me.id)?.profile.name ?? "Someone";
const initials = (name) =>
  name
    .split(/\s+/)
    .map((word) => word[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();
const hue = (id) => [...id].reduce((sum, c) => (sum * 31 + c.charCodeAt(0)) % 360, 7);
const avatar = (id, name, here = true) =>
  h(
    "span",
    { className: here ? "avatar" : "avatar away", title: name, style: `--hue:${hue(id)}` },
    initials(name),
  );

/** A button for each provider the server knows, beside the ways in of its own. */
function providers(text, go) {
  const own = ["email", "phone", "anonymous_users"];
  const names = { github: "GitHub", gitlab: "GitLab" };
  const known = Object.keys(settings.external).filter((name) => settings.external[name]);
  const title = (name) => names[name] ?? name[0].toUpperCase() + name.slice(1);
  return known
    .filter((name) => !own.includes(name))
    .map((provider) => {
      const options = { redirectTo: location.href };
      const onclick = () => ok(go({ provider, options })).catch(() => {});
      const label = `${text} ${title(provider.replace("custom:", ""))}`;
      return h("button", { type: "button", className: "quiet", onclick }, label);
    });
}

/** Where both the server and the browser have them; browsers do on `localhost` and over https. */
const passkeys = settings.passkeys_enabled && "PublicKeyCredential" in window;

function signIn() {
  const form = h("form", { className: "card" });
  const field = (name, type, label, extra = {}) =>
    h("label", {}, label, h("input", { name, type, ...extra }));
  const submit = async (kind) => {
    const { name, email, password } = Object.fromEntries(new FormData(form));
    const options = { data: { name }, emailRedirectTo: location.href };
    if (kind === "in") await ok(db.auth.signInWithPassword({ email, password }));
    if (kind === "up") {
      const { session } = await ok(db.auth.signUp({ email, password, options }));
      if (!session) toast("Check your mail to confirm the address.");
    }
    if (kind === "link") {
      await ok(db.auth.signInWithOtp({ email, options }));
      toast("Check your mail for the link.");
    }
    if (kind === "passkey") await ok(db.auth.signInWithPasskey());
    if (kind === "guest") await ok(db.auth.signInAnonymously({ options: { data: { name } } }));
  };
  const button = (kind, text, quiet = true) =>
    h(
      "button",
      {
        type: "button",
        className: quiet ? "quiet" : "",
        onclick: () => submit(kind).catch(() => {}),
      },
      text,
    );
  form.onsubmit = (event) => {
    event.preventDefault();
    submit("in").catch(() => {});
  };
  form.append(
    h("h1", {}, "Huddle"),
    h("p", {}, "Task lists you share, live."),
    field("name", "text", "Your name (when new)", { autocomplete: "name", maxLength: 60 }),
    field("email", "email", "Email", { autocomplete: "email", required: true }),
    field("password", "password", "Password", { autocomplete: "current-password", minLength: 8 }),
    h(
      "div",
      { className: "row" },
      h("button", {}, "Sign in"),
      !settings.disable_signup && button("up", "Create account"),
      passkeys && button("passkey", "Sign in with a passkey"),
      !settings.mailer_autoconfirm && button("link", "Mail me a link"),
      settings.external.anonymous_users && button("guest", "Look around as a guest"),
      providers("Sign in with", (wanted) => db.auth.signInWithOAuth(wanted)),
    ),
  );
  $("app").replaceChildren(form);
}

async function loadLists() {
  state.lists = await ok(
    db
      .from("lists")
      .select("id,name,owner,room,progress,...list_keys(invite_code,calendar_token)")
      .order("created_at"),
  );
  state.list &&= state.lists.find((list) => list.id === state.list.id) ?? state.list;
}

async function open(id) {
  leave();
  state.list = state.lists.find((list) => list.id === id) ?? state.lists[0] ?? null;
  state.overview = null;
  state.tasks = [];
  state.members = [];
  if (state.list) {
    const wanted = state.list.id;
    await Promise.all([loadTasks(), loadMembers()]);
    if (state.list?.id !== wanted) return;
    follow(state.list);
  }
  render();
}

/** What is next on every list, in one request however many there are. */
const OVERVIEW = `query Overview($me: UUID!) {
  listsCollection(orderBy: [{ created_at: AscNullsLast }]) {
    edges {
      node {
        id
        name
        open: tasksCollection(
          first: 3
          filter: { done: { eq: false } }
          orderBy: [{ due: AscNullsLast }, { created_at: AscNullsLast }]
        ) { totalCount edges { node { id title due } } }
        mine: tasksCollection(filter: { done: { eq: false }, assignee: { eq: $me } }) { totalCount }
        membersCollection(orderBy: [{ joined_at: AscNullsLast }]) {
          edges { node { profiles { id name } } }
        }
      }
    }
  }
}`;

async function overview() {
  const from = state.list?.id;
  const { session } = await ok(db.auth.getSession());
  const response = await reported("/graphql/v1", {
    method: "POST",
    headers: {
      apikey: key,
      Authorization: `Bearer ${session.access_token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      query: OVERVIEW,
      operationName: "Overview",
      variables: { me: state.me.id },
    }),
  });
  // The gateway refuses in words of its own.
  const { data, errors, message } = await response.json();
  const { listsCollection } = await ok({ data, error: errors?.[0] ?? (data ? null : { message }) });
  if (state.list?.id !== from) return;
  leave();
  state.list = null;
  state.overview = nodes(listsCollection);
  render();
}
const nodes = (collection) => collection.edges.map(({ node }) => node);

/** Whether an answer still belongs to what is on screen. */
const current = () => {
  const { list, view, search } = state;
  return () => list.id === state.list?.id && view === state.view && search === state.search;
};

async function loadMembers() {
  const wanted = current();
  const query = db
    .from("members")
    .select("user_id,profile:profiles(name)")
    .eq("list_id", state.list.id)
    .order("joined_at");
  const members = await ok(query);
  if (wanted()) state.members = members;
}

async function loadTasks() {
  const wanted = current();
  let query = db
    .from("tasks")
    .select("*,assigned:profiles!assignee(name),comments(count)")
    .eq("list_id", state.list.id)
    .order("done")
    .order("due", { nullsFirst: false })
    .order("created_at");
  if (state.view === "open") query = query.eq("done", false);
  if (state.view === "mine") query = query.eq("assignee", state.me.id);
  if (state.search)
    query = query.textSearch("search", state.search, { type: "websearch", config: "simple" });
  const tasks = await ok(query);
  await loadThumbnails(tasks);
  if (wanted()) state.tasks = tasks;
}

/** Small squares, so that a list costs little however large its photos are. */
const SMALL = { transform: { width: 96, height: 96, resize: "cover" } };

async function loadThumbnails(tasks) {
  const wanted = tasks.map((task) => task.photo).filter((name) => name && !thumbnails.has(name));
  await Promise.all(
    wanted.map(async (name) => {
      const { data } = await db.storage.from("photos").createSignedUrl(name, 3600, SMALL);
      if (data) thumbnails.set(name, data.signedUrl);
    }),
  );
}

/** Who is here, who is typing, and what somebody changed; for the list's members only. */
function follow(list) {
  const config = { private: true, presence: { key: state.me.id } };
  const joined = db.channel(`list:${list.room}`, { config });
  // Somebody may have been removed: this person, or another, and then the rest meet elsewhere.
  let again;
  const catchUp = async () => {
    const loaded = await loadLists().then(
      () => true,
      () => false,
    );
    if (channel !== joined) return;
    clearTimeout(again);
    // The old room will not say it twice.
    if (!loaded) return void (again = setTimeout(catchUp, 2000));
    if (!state.lists.some((known) => known.id === list.id)) return open().catch(() => {});
    if (state.list.room !== list.room) {
      leave();
      follow(state.list);
    }
    await Promise.all([loadMembers(), loadTasks()]).then(render, () => {});
  };
  const changed = ({ eventType, table }) => {
    report("Realtime", `${eventType} ${table}`);
    catchUp();
  };
  const tasks = { schema: "public", table: "tasks", filter: `list_id=eq.${list.id}` };
  channel = joined;
  joined
    .on("presence", { event: "sync" }, async () => {
      state.online = new Map(Object.entries(joined.presenceState()));
      report("Realtime", "presence", `${state.online.size} here ·`);
      const known = new Set(state.members.map((member) => member.user_id));
      if ([...state.online.keys()].some((id) => !known.has(id))) await loadMembers();
      if (channel === joined) render();
    })
    .on("broadcast", { event: "typing" }, ({ payload }) => {
      report("Realtime", "typing");
      const name = String(payload.name).slice(0, 60);
      clearTimeout(state.typing.get(name));
      const over = () => (state.typing.delete(name), renderTyping());
      state.typing.set(name, setTimeout(over, 2500));
      renderTyping();
    })
    .on("broadcast", { event: "changed" }, () => {
      report("Realtime", "changed");
      catchUp();
    })
    .on("postgres_changes", { event: "*", ...tasks }, changed)
    .on("postgres_changes", { event: "INSERT", schema: "public", table: "comments" }, changed)
    // From here on, or again after a while of which nothing was told.
    .on("system", { event: "*" }, ({ extension, status }) => {
      if (extension === "postgres_changes" && status === "ok") catchUp();
    })
    .subscribe((status, error) => {
      report("Realtime", `private channel ${status}`);
      if (status === "SUBSCRIBED") joined.track({ at: Date.now() });
      // Refused, rather than cut off: the room changed while this page was not listening.
      if (/permission/.test(error?.message)) catchUp();
    });
}

function leave() {
  if (channel) db.removeChannel(channel);
  channel = null;
  state.online.clear();
  state.typing.clear();
}

let lastTyped = 0;
function typing() {
  if (Date.now() - lastTyped < 1500) return;
  lastTyped = Date.now();
  channel?.send({ type: "broadcast", event: "typing", payload: { name: mine() } });
}

function renderTyping() {
  const names = [...state.typing.keys()];
  if ($("typing")) $("typing").textContent = names.length ? `${names.join(", ")} typing…` : "";
}

// Doing things

async function addList(form) {
  const name = form.elements.name.value.trim();
  if (!name) return;
  form.reset();
  const list = await ok(db.from("lists").insert({ name }).select().single());
  await loadLists();
  await open(list.id);
}

async function addTask(form) {
  const title = form.title.value.trim();
  if (!title) return;
  form.reset();
  await ok(db.from("tasks").insert({ list_id: state.list.id, title }));
  await refreshed();
}

async function refreshed() {
  await Promise.all([loadTasks(), loadLists()]);
  render();
}

const change = async (task, values) => {
  await ok(db.from("tasks").update(values).eq("id", task.id));
  await refreshed();
};

/** Past this a photo goes up in pieces, which Supabase advises. */
const LARGE = 6 * 1024 * 1024;

async function attach(task, file, progress) {
  let name = `${task.list_id}/${crypto.randomUUID()}.${file.name.split(".").pop().replace(/\W/g, "") || "png"}`;
  if (file.size > LARGE) name = await uploadInPieces(name, file, progress);
  else await ok(db.storage.from("photos").upload(name, file, { contentType: file.type }));
  await ok(db.from("tasks").update({ photo: name }).eq("id", task.id));
  if (task.photo) await db.storage.from("photos").remove([task.photo]);
  task.photo = name;
  await refreshed();
}

/**
 * Sends a file so that it goes on where it stopped, after a lost connection by itself and after a closed page once
 * the same file is chosen again. Answers the name it has, which is an earlier one then.
 */
async function uploadInPieces(name, file, progress) {
  const {
    data: { session },
  } = await db.auth.getSession();
  const [list] = name.split("/");
  return new Promise((done, failed) => {
    const upload = new tus.Upload(file, {
      endpoint: `${location.origin}/storage/v1/upload/resumable`,
      headers: { apikey: key, authorization: `Bearer ${session.access_token}` },
      metadata: { bucketName: "photos", objectName: name, contentType: file.type },
      chunkSize: LARGE,
      uploadDataDuringCreation: true,
      removeFingerprintOnSuccess: true,
      onProgress: (sent, all) => progress(sent / all),
      onAfterResponse: (request, response) => {
        const from = request.getHeader("Upload-Offset");
        const what = `${request.getMethod()} /upload/resumable`;
        report("Storage", from ? `${what} from byte ${from}` : what, `${response.getStatus()} ·`);
      },
      onError: failed,
      onSuccess: () => done(upload.options.metadata.objectName),
    });
    upload.findPreviousUploads().then((begun) => {
      const here = begun.find(({ metadata }) => metadata.objectName.startsWith(`${list}/`));
      if (here) {
        upload.resumeFromPreviousUpload(here);
        upload.options.metadata = here.metadata;
      }
      upload.start();
    }, failed);
  }).catch((error) => {
    toast("The photo did not go through. Choose it again to go on.");
    throw error;
  });
}

/** Out for good: the links they may have kept stop working. */
async function removeMember({ user_id, profile }) {
  if (!confirm(`Remove ${profile.name} from ${state.list.name}?`)) return;
  await ok(db.rpc("remove_member", { list: state.list.id, person: user_id }));
  await loadMembers();
  await refreshed();
}

async function leaveList() {
  if (!confirm(`Leave ${state.list.name}?`)) return;
  await ok(db.from("members").delete().match({ list_id: state.list.id, user_id: state.me.id }));
  await loadLists();
  await open();
}

async function download() {
  const csv = await ok(
    db
      .from("tasks")
      .select("title,notes,done,due")
      .eq("list_id", state.list.id)
      .order("created_at")
      .csv(),
  );
  const link = h("a", {
    href: URL.createObjectURL(new Blob([csv], { type: "text/csv" })),
    download: `${state.list.name}.csv`,
  });
  link.click();
  URL.revokeObjectURL(link.href);
}

/** Written by an Edge Function, for a chat. */
async function sumUp() {
  const text = await ok(db.functions.invoke("digest", { body: { list: state.list.id } }));
  await copy(text, "Digest");
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text).catch(() => prompt(what, text));
  toast(`${what} copied`);
}

// Showing them

function render() {
  if (!state.me) return signIn();
  // Not a field of the dialog, which stays as it is.
  const kept = $("app").contains(document.activeElement) && document.activeElement.name;
  const typed =
    kept && ["title", "search", "name"].includes(kept) ? document.activeElement.value : null;
  $("app").replaceChildren(sidebar(), state.overview ? cards() : state.list ? board() : welcome());
  if (typed !== null) {
    const field = $("app").querySelector(`[name=${kept}]`);
    if (field) {
      field.value = typed;
      field.focus();
    }
  }
}

function sidebar() {
  const lists = state.lists.map((list) =>
    h(
      "button",
      {
        className: list.id === state.list?.id ? "list current" : "list",
        onclick: () => open(list.id).catch(() => {}),
      },
      h("span", {}, list.name),
      h("small", {}, `${list.progress.done}/${list.progress.all}`),
    ),
  );
  const form = h(
    "form",
    { className: "row" },
    h("input", { name: "name", placeholder: "New list", label: "New list", maxLength: 80 }),
    h("button", { label: "Add list" }, "+"),
  );
  form.onsubmit = (event) => (event.preventDefault(), addList(form).catch(() => {}));
  return h(
    "nav",
    {},
    h("h1", {}, "Huddle"),
    state.greeting && h("p", { className: "greeting" }, `Hello, ${state.greeting}`),
    state.lists.length > 0 &&
      h(
        "button",
        {
          className: state.overview ? "list current" : "list",
          onclick: () => overview().catch(() => {}),
        },
        "Overview",
      ),
    lists,
    form,
    state.me.is_anonymous
      ? h("button", { className: "quiet", onclick: keep }, "Keep this account")
      : h("button", { className: "quiet", onclick: () => account().catch(() => {}) }, "Account"),
    h("button", { className: "quiet", onclick: () => db.auth.signOut() }, "Sign out"),
  );
}

function cards() {
  return h(
    "section",
    { className: "overview" },
    state.overview.map(({ id, name, open: todo, mine, membersCollection }) =>
      h(
        "article",
        {},
        h(
          "button",
          { className: "bare", onclick: () => open(id).catch(() => {}) },
          h("h2", {}, name),
        ),
        h("small", {}, `${todo.totalCount} to do, ${mine.totalCount} for you`),
        h(
          "ul",
          {},
          nodes(todo).map(({ title, due }) =>
            h(
              "li",
              {},
              title,
              due && h("small", { className: late(due) ? "late" : "" }, ` ${due}`),
            ),
          ),
        ),
        h(
          "div",
          { className: "people" },
          nodes(membersCollection).map(({ profiles }) => avatar(profiles.id, profiles.name)),
        ),
      ),
    ),
  );
}

/** Asks a guest for an address and a password, which make the account theirs to come back to. */
function keep() {
  const form = h("form", { method: "dialog" });
  form.append(
    h("p", {}, "You are here as a guest. Give an address to come back by; your lists stay."),
    h("label", {}, "Email", h("input", { name: "email", type: "email", required: true })),
    h(
      "label",
      {},
      "Password",
      h("input", { name: "password", type: "password", required: true, minLength: 8 }),
    ),
    h(
      "div",
      { className: "row" },
      h("button", {}, "Keep it"),
      providers("Keep it with", (wanted) => db.auth.linkIdentity(wanted)),
      h(
        "button",
        { type: "button", className: "quiet", onclick: () => $("task").close() },
        "Cancel",
      ),
    ),
  );
  form.onsubmit = async () => {
    const wanted = Object.fromEntries(new FormData(form));
    const options = { emailRedirectTo: location.href };
    const { user } = await ok(db.auth.updateUser(wanted, options));
    toast(
      user.is_anonymous
        ? "Check your mail to confirm the address."
        : "The account is yours. Sign in with it anywhere.",
    );
    state.me = user;
    render();
  };
  $("task").replaceChildren(form);
  $("task").showModal();
}

const codeField = (more = { inputMode: "numeric", maxLength: 6 }) =>
  h("input", {
    name: "code",
    label: "Code",
    autocomplete: "one-time-code",
    required: true,
    ...more,
  });
const verified = (user, type) =>
  user.factors?.find((factor) => factor.factor_type === type && factor.status === "verified");

/** The one time that recovery codes are on screen. */
function showCodes({ codes }) {
  const done = () => $("task").close();
  $("task").replaceChildren(
    h(
      "div",
      {},
      h("h2", {}, "Recovery codes"),
      h("p", {}, "Write these down. Each signs you in once, should you lose your authenticator."),
      h("ul", { className: "codes" }, ...codes.map((code) => h("li", {}, h("code", {}, code)))),
      h("div", { className: "row" }, h("button", { type: "button", onclick: done }, "I have them")),
    ),
  );
}

/** The ones they have, and a button to make another. */
async function passkeyList() {
  const known = await ok(db.auth.passkey.list());
  const list = h("div", {}, h("h3", {}, "Passkeys"));
  const again = async (done) => {
    await done;
    list.replaceWith(await passkeyList());
  };
  const button = (text, label, work) =>
    h(
      "button",
      { type: "button", className: "quiet", label, onclick: () => again(work()).catch(() => {}) },
      text,
    );
  list.append(
    ...known.map(({ id, friendly_name: name, created_at: since }) =>
      h(
        "div",
        { className: "row" },
        h("span", {}, `${name}, since ${since.slice(0, 10)}`),
        button("Remove", `Remove ${name}`, () => ok(db.auth.passkey.delete({ passkeyId: id }))),
      ),
    ),
    h("p", {}, "With one, this device or a security key signs you in without a password."),
    button("Add a passkey", "Add a passkey", () => ok(db.auth.registerPasskey())),
  );
  return list;
}

/** Asks whether another application may come in, which it says it is itself. */
async function askToLetIn(id) {
  const home = () => location.replace("/");
  const asked = await ok(db.auth.oauth.getAuthorizationDetails(id)).catch(() => null);
  if (!asked) return setTimeout(home, 3000);
  // Somebody agreed to this before.
  if (asked.redirect_url) return location.replace(asked.redirect_url);
  const { client, redirect_uri, user } = asked;
  const answer = (method) => () =>
    ok(db.auth.oauth[method](id, { skipBrowserRedirect: true })).then(
      ({ redirect_url }) => location.replace(redirect_url),
      () => {},
    );
  const button = (text, method, className = "") =>
    h("button", { type: "button", className, onclick: answer(method) }, text);
  $("app").replaceChildren(
    h(
      "form",
      { className: "card" },
      h("h1", {}, `Let ${client.name || "an application"} in?`),
      h("p", {}, `It is at ${new URL(redirect_uri).host}, and you are ${user.email ?? "a guest"}.`),
      h("p", {}, "It will see your lists, all on them and your account, and change nothing."),
      h(
        "div",
        { className: "row" },
        button("Let it in", "approveAuthorization"),
        button("No", "denyAuthorization", "quiet"),
      ),
    ),
  );
}

/** The applications somebody let in, each to be shut out again. */
async function letIn() {
  const grants = applications ? await ok(db.auth.oauth.listGrants()) : [];
  if (!grants.length) return [];
  const named = ({ client }) => client.name || "An application";
  const shut = async (grant) => {
    await ok(db.auth.oauth.revokeGrant({ clientId: grant.client.id }));
    await account();
    toast(`${named(grant)} is shut out.`);
  };
  const line = (grant) =>
    h(
      "li",
      {},
      `${named(grant)}, since ${new Date(grant.granted_at).toLocaleDateString()} `,
      h(
        "button",
        { type: "button", className: "quiet danger", onclick: () => shut(grant).catch(() => {}) },
        "Shut out",
      ),
    );
  return [h("p", {}, "You let these in:"), h("ul", { className: "grants" }, ...grants.map(line))];
}

/** Where somebody turns their authenticator on, and off again. */
async function account() {
  const { user } = await ok(db.auth.getUser());
  const factor = verified(user, "totp");
  const recovery = verified(user, "recovery_code");
  const close = h(
    "button",
    { type: "button", className: "quiet", onclick: () => $("task").close() },
    "Close",
  );
  const form = h("form", { method: "dialog" }, h("h2", {}, "Account"), h("p", {}, user.email));
  form.append(...(await letIn()));
  if (factor) {
    const off = async () => {
      const { currentAuthenticationMethods } = await ok(
        db.auth.mfa.getAuthenticatorAssuranceLevel(),
      );
      const recovered = currentAuthenticationMethods.some(
        ({ method }) => method === "mfa/recovery_code",
      );
      const all = [
        recovery && (() => db.auth.mfa.recoveryCodes.unenroll()),
        () => db.auth.mfa.unenroll({ factorId: factor.id }),
      ].filter(Boolean);
      // Last what this session came in by, without which it may do neither.
      for (const remove of recovered ? all.reverse() : all) await ok(remove());
      await ok(db.auth.refreshSession());
      $("task").close();
      toast("Signing in takes your password alone.");
    };
    const renew = async () => {
      const { recoveryCodes } = db.auth.mfa;
      showCodes(await ok(recovery ? recoveryCodes.regenerate() : recoveryCodes.generate()));
    };
    const left = recovery ? (await ok(db.auth.mfa.recoveryCodes.getStatus())).remaining : 0;
    form.append(
      h("p", {}, "Signing in takes a code from your authenticator."),
      h("p", {}, `You have ${left} recovery ${left === 1 ? "code" : "codes"} left.`),
      h(
        "div",
        { className: "row" },
        h(
          "button",
          { type: "button", className: "quiet danger", onclick: () => off().catch(() => {}) },
          "Turn it off",
        ),
        h(
          "button",
          { type: "button", className: "quiet", onclick: () => renew().catch(() => {}) },
          "New recovery codes",
        ),
        close,
      ),
    );
  } else {
    const on = async () => {
      const name = new Date().toISOString();
      const { id, totp } = await ok(
        db.auth.mfa.enroll({ factorType: "totp", friendlyName: name, issuer: "Huddle" }),
      );
      form.replaceChildren(
        h("h2", {}, "Your authenticator"),
        h("p", {}, "Scan this with the app, or type the letters into it."),
        h("img", { src: totp.qr_code, alt: "QR code", className: "qr" }),
        h("code", { className: "secret" }, totp.secret),
        h("label", {}, "The code it shows", codeField()),
        h("div", { className: "row" }, h("button", {}, "Turn it on"), close),
      );
      form.onsubmit = async (event) => {
        event.preventDefault();
        const code = form.code.value.trim();
        await ok(db.auth.mfa.challengeAndVerify({ factorId: id, code }));
        toast("From now on, signing in takes a code.");
        showCodes(await ok(db.auth.mfa.recoveryCodes.generate()));
      };
    };
    form.append(
      h("p", {}, "An authenticator app keeps others out who learn your password."),
      h(
        "div",
        { className: "row" },
        h("button", { type: "button", onclick: () => on().catch(() => {}) }, "Set one up"),
        close,
      ),
    );
  }
  if (passkeys && !user.is_anonymous) form.append(await passkeyList());
  $("task").replaceChildren(form);
  if (!$("task").open) $("task").showModal();
}

/** What stands between the password and the lists of somebody with an authenticator. */
function askForCode(user) {
  const form = h(
    "form",
    { className: "card" },
    h("h1", {}, "Huddle"),
    h("p", {}, "Your authenticator shows a code. Without it, one of your recovery codes will do."),
    h("label", {}, "Code", codeField({})),
    h(
      "div",
      { className: "row" },
      h("button", {}, "Go on"),
      h(
        "button",
        { type: "button", className: "quiet", onclick: () => db.auth.signOut() },
        "Sign out",
      ),
    ),
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    const code = form.code.value.trim();
    const { id: factorId } = verified(user, "totp");
    await ok(
      /^\d{6}$/.test(code)
        ? db.auth.mfa.challengeAndVerify({ factorId, code })
        : db.auth.mfa.recoveryCodes.verify({ code }),
    );
  };
  $("app").replaceChildren(form);
  form.code.focus();
}

const welcome = () =>
  h(
    "section",
    { className: "empty" },
    h("h2", {}, "Start a list"),
    h("p", {}, "Name one on the left, then invite somebody to it."),
  );

function board() {
  const list = state.list;
  const owned = list.owner === state.me.id;
  const people = state.members.map((member) => {
    const face = avatar(member.user_id, member.profile.name, state.online.has(member.user_id));
    if (!owned || member.user_id === list.owner) return face;
    const remove = () => removeMember(member).catch(() => {});
    return h(
      "button",
      { className: "bare", label: `Remove ${member.profile.name}`, onclick: remove },
      face,
    );
  });
  const add = h(
    "form",
    { className: "row add" },
    h("input", {
      name: "title",
      placeholder: "What needs doing?",
      label: "New task",
      maxLength: 200,
      autocomplete: "off",
      oninput: typing,
    }),
    h("button", {}, "Add"),
  );
  add.onsubmit = (event) => (event.preventDefault(), addTask(add).catch(() => {}));
  const views = [
    ["open", "Open"],
    ["mine", "Mine"],
    ["all", "All"],
  ].map(([view, text]) =>
    h(
      "button",
      {
        className: state.view === view ? "chip current" : "chip",
        onclick: () => ((state.view = view), refreshed().catch(() => {})),
      },
      text,
    ),
  );
  const search = h("input", {
    name: "search",
    type: "search",
    placeholder: "Search",
    label: "Search",
    value: state.search,
  });
  search.oninput = () => {
    clearTimeout(search.timer);
    search.timer = setTimeout(
      () => ((state.search = search.value.trim()), refreshed().catch(() => {})),
      250,
    );
  };
  const invite = `${location.origin}/#join=${list.invite_code}`;
  const feed = `${location.origin}/functions/v1/calendar/${list.calendar_token}.ics`;
  return h(
    "section",
    {},
    h(
      "header",
      { className: "row" },
      h("h2", {}, list.name),
      h("div", { className: "people" }, people),
    ),
    h(
      "div",
      { className: "row tools" },
      views,
      search,
      h("button", { className: "quiet", onclick: () => copy(invite, "Invitation") }, "Invite"),
      h(
        "button",
        { className: "quiet", onclick: () => copy(feed, "Calendar address") },
        "Calendar",
      ),
      digest &&
        h("button", { className: "quiet", onclick: () => sumUp().catch(() => {}) }, "Digest"),
      h("button", { className: "quiet", onclick: () => download().catch(() => {}) }, "CSV"),
      !owned &&
        h("button", { className: "quiet", onclick: () => leaveList().catch(() => {}) }, "Leave"),
    ),
    add,
    h("p", { id: "typing" }),
    h("ul", { className: "tasks" }, state.tasks.map(row)),
    !state.tasks.length &&
      h("p", { className: "empty" }, state.search ? "Nothing matches." : "Nothing here. Enjoy it."),
  );
}

const late = (due) => due < new Date().toISOString().slice(0, 10);

function row(task) {
  const comments = task.comments[0].count;
  return h(
    "li",
    { className: task.done ? "done" : "" },
    h("input", {
      type: "checkbox",
      checked: task.done,
      label: `Done: ${task.title}`,
      onchange: (event) => change(task, { done: event.target.checked }).catch(() => {}),
    }),
    task.photo &&
      thumbnails.has(task.photo) &&
      h("img", { src: thumbnails.get(task.photo), alt: "", width: 40, height: 40 }),
    h("button", { className: "title", onclick: () => details(task).catch(() => {}) }, task.title),
    comments > 0 && h("small", {}, comments === 1 ? "1 comment" : `${comments} comments`),
    task.due && h("small", { className: !task.done && late(task.due) ? "late" : "" }, task.due),
    task.assignee && task.assigned && avatar(task.assignee, task.assigned.name),
  );
}

/** The picture as it was sent, which opens on its own when clicked. */
async function wholePhoto(name) {
  const { data } = await db.storage.from("photos").createSignedUrl(name, 3600);
  const address = data?.signedUrl ?? "";
  return h(
    "a",
    { className: "photo", href: address, target: "_blank", rel: "noopener" },
    h("img", { src: address, alt: "The whole photo" }),
  );
}

async function details(task) {
  const comments = await ok(
    db
      .from("comments")
      .select("id,body,author,by:profiles(name)")
      .eq("task_id", task.id)
      .order("id"),
  );
  const form = h("form", { method: "dialog" });
  const people = state.members.map(({ user_id, profile }) =>
    h("option", { value: user_id, selected: user_id === task.assignee }, profile.name),
  );
  const photo = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp,image/gif" });
  const sent = h("progress", { hidden: true, label: "Sent so far" });
  photo.onchange = () => {
    const show = (part) => ((sent.value = part), (sent.hidden = false));
    attach(task, photo.files[0], show)
      .then(() => toast("Photo added"))
      .catch(() => {})
      .finally(() => (sent.hidden = true));
  };
  const whole = task.photo ? [await wholePhoto(task.photo)] : [];
  const said = h(
    "ol",
    { className: "comments" },
    comments.map((comment) =>
      h(
        "li",
        {},
        avatar(comment.author, comment.by?.name ?? "Somebody who left"),
        h("p", {}, comment.body),
      ),
    ),
  );
  const say = h("input", { placeholder: "Comment, then Enter", label: "Comment", maxLength: 2000 });
  say.onkeydown = async (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    const body = say.value.trim();
    if (!body) return;
    say.value = "";
    await ok(db.from("comments").insert({ task_id: task.id, body }));
    refreshed().catch(() => {});
    said.append(h("li", {}, avatar(state.me.id, mine()), h("p", {}, body)));
  };
  const remove = async () => {
    await ok(db.from("tasks").delete().eq("id", task.id));
    if (task.photo) await db.storage.from("photos").remove([task.photo]);
    $("task").close();
    await refreshed();
  };
  form.append(
    h(
      "label",
      {},
      "Task",
      h("input", { name: "title", value: task.title, required: true, maxLength: 200 }),
    ),
    h(
      "label",
      {},
      "Notes",
      h("textarea", { name: "notes", value: task.notes, maxLength: 5000, rows: 3 }),
    ),
    h(
      "div",
      { className: "row" },
      h("label", {}, "Due", h("input", { name: "due", type: "date", value: task.due ?? "" })),
      h(
        "label",
        {},
        "For",
        h("select", { name: "assignee" }, h("option", { value: "" }, "Anyone"), people),
      ),
    ),
    h("label", {}, "Photo", photo),
    sent,
    ...whole,
    said,
    say,
    h(
      "div",
      { className: "row" },
      h("button", {}, "Save"),
      h(
        "button",
        { type: "button", className: "quiet", onclick: () => $("task").close() },
        "Cancel",
      ),
      h(
        "button",
        { type: "button", className: "quiet danger", onclick: () => remove().catch(() => {}) },
        "Delete",
      ),
    ),
  );
  form.onsubmit = () => {
    const { title, notes, due, assignee } = Object.fromEntries(new FormData(form));
    change(task, { title, notes, due: due || null, assignee: assignee || null }).catch(() => {});
  };
  $("task").replaceChildren(form);
  $("task").showModal();
}

// Starting

let started;
/** The client reports the same session more than once; a second factor makes it another. */
async function start(session) {
  const { currentLevel, nextLevel } = await ok(
    db.auth.mfa.getAuthenticatorAssuranceLevel(session?.access_token),
  );
  const id = session && `${session.user.id} ${currentLevel} ${nextLevel}`;
  if (id === started) return;
  started = id;
  state.me = session?.user ?? null;
  if (!state.me) {
    leave();
    return render();
  }
  if (currentLevel !== nextLevel) return askForCode(state.me);
  // Put there by a hook, and read without asking the server who this is where it signs with a key of its own.
  state.greeting = (await ok(db.auth.getClaims()))?.claims.name;
  const asked = new URLSearchParams(location.search).get("authorization_id");
  if (asked) return askToLetIn(asked);
  const code =
    new URLSearchParams(location.hash.slice(1)).get("join") ?? localStorage.getItem("join");
  let joined = null;
  if (code) {
    history.replaceState(null, "", "/");
    localStorage.removeItem("join");
    joined = await ok(db.rpc("join_list", { code }).maybeSingle()).catch(() => null);
    toast(joined ? `You joined ${joined.name}` : "That invitation is no longer good.");
  }
  await loadLists();
  await open(joined?.id);
}

const told = new URLSearchParams(location.hash.slice(1));
// Why somebody who went to a provider, or opened a link, is not signed in.
if (told.has("error")) {
  toast(told.get("error_description") || "That did not work.");
  // Left there, it would come back with the next try.
  history.replaceState(null, "", location.pathname);
}
const invited = told.get("join");
// A link in a mail opens another tab.
if (invited) localStorage.setItem("join", invited);
// An invitation opened in this tab changes nothing but the end of the address.
addEventListener("hashchange", () => location.hash.startsWith("#join=") && location.reload());
// What was typed, such as a password, does not stay in the page.
$("task").onclose = () => $("task").replaceChildren();
$("wire-toggle").onclick = () => {
  const hidden = $("wire").classList.toggle("hidden");
  $("wire-toggle").textContent = hidden ? "Show" : "Hide";
  $("wire-toggle").setAttribute("aria-expanded", String(!hidden));
};
// Not inside the callback, which holds the client's lock while it runs.
db.auth.onAuthStateChange((_, session) => void setTimeout(() => start(session).catch(() => {})));
