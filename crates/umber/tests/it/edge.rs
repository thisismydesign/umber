//! Edge Functions on Deno, which these tests need. Nothing they run imports from the network.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::routing::{any, get};
use serde_json::json;
use tempfile::TempDir;
use umber::{Access, Config, EdgeFunctions, SigningKeys, Umber, generate_signing_key};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, sign};

/// Itself, not what a version manager puts in its place.
static DENO: LazyLock<PathBuf> = LazyLock::new(|| {
    let output = Command::new("deno").args(["eval", "console.log(Deno.execPath())"]).output();
    let output = output.expect("these tests need Deno; see AGENTS.md");
    String::from_utf8(output.stdout).unwrap().trim().into()
});

/// A project with `files` below `supabase/`.
fn project(files: &[(&str, &str)]) -> TempDir {
    let project = TempDir::new().unwrap();
    std::fs::create_dir(project.path().join("functions")).unwrap();
    for (name, contents) in files {
        let path = project.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    project
}

fn read(project: &TempDir) -> EdgeFunctions {
    let directory = project.path().join("functions");
    EdgeFunctions::read(&DENO, &directory, None, |_| None).unwrap()
}

async fn app(project: &TempDir, adjust: impl FnOnce(&mut EdgeFunctions)) -> App {
    let mut edge = read(project);
    adjust(&mut edge);
    App::with(|config| config.edge_functions = Some(edge), |app| app).await
}

async fn call(app: &App, path: &str) -> Answer {
    app.call("GET", &format!("/functions/v1/{path}")).key(PUBLISHABLE_KEY).send().await
}

/// Which process answers the worker's function now.
async fn process(app: &App) -> String {
    let answer = call(app, "worker").await;
    assert_eq!(answer.status, StatusCode::OK);
    text(&answer).to_owned()
}

fn text(answer: &Answer) -> &str {
    std::str::from_utf8(&answer.bytes).unwrap()
}

fn refusal(answer: &Answer) -> (u16, String) {
    (answer.status.as_u16(), answer.json()["code"].as_str().unwrap_or_default().to_owned())
}

/// With the headers as a function would pass them on.
const ENVIRONMENT: &str = r#"
Deno.serve((request) => {
  const headers = Object.fromEntries(new Request(request).headers);
  return Response.json({ ...Deno.env.toObject(), headers });
});
"#;

#[tokio::test]
async fn gives_functions_what_they_need_and_nothing_else() {
    let project = project(&[
        ("functions/environment/index.ts", ENVIRONMENT),
        ("functions/.env", "MINE='a secret'\nSUPABASE_URL=not mine to set\nSHARED=x\n"),
        ("functions/environment/.env", "SHARED=its own\nSUPABASE_ANON_KEY=nor this\n"),
        (
            "config.toml",
            "[edge_runtime]\npolicy = 'per_worker'\ndeno_version = 2\ninspector_port = 1\n[edge_runtime.secrets]\nlower = 'x'",
        ),
    ]);
    let app = app(&project, |_| {}).await;
    let environment = call(&app, "environment").await.json();
    assert_eq!(environment["MINE"], "a secret");
    assert_eq!([&environment["SHARED"], &environment["LOWER"]], ["its own", "x"]);
    assert_ne!(environment["SUPABASE_ANON_KEY"], "nor this");
    assert_eq!(environment["SUPABASE_URL"], "http://127.0.0.1:8000");
    assert_eq!(environment["SUPABASE_SECRET_KEYS"], json!({"default": SECRET_KEY}).to_string());
    assert!(environment["TEST_DATABASE_URL"].is_null());
    assert_eq!(environment["headers"]["apikey"], PUBLISHABLE_KEY);
    assert!(environment["headers"]["x-umber-worker"].is_null());
    // The same after every start, so that they can be compared with what a caller sends.
    let edge = Some(read(&project));
    let settings = |config: &mut Config| {
        config.edge_functions = edge;
        config.jwt_keys = SigningKeys::parse(&generate_signing_key()).ok().unwrap();
    };
    let restarted = App::with(settings, |app| app).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let again = call(&restarted, "environment").await.json();
    for key in ["SUPABASE_ANON_KEY", "SUPABASE_SERVICE_ROLE_KEY"] {
        assert_eq!(again[key], environment[key]);
    }
    let keys = |environment: &serde_json::Value| -> serde_json::Value {
        serde_json::from_str(environment["SUPABASE_JWKS"].as_str().unwrap()).unwrap()
    };
    assert_eq!(keys(&environment), json!({ "keys": [] }));
    let path = "/auth/v1/.well-known/jwks.json";
    assert_eq!(keys(&again), restarted.call("GET", path).send().await.json());
    assert!(keys(&again)["keys"][0]["d"].is_null());
    let database = environment["SUPABASE_DB_URL"].as_str().unwrap();
    assert!(database.starts_with("postgres://authenticator:"));
    assert!(database.ends_with("?options=-c%20role%3Dservice_role"));
    use umber::sqlx::{self, Connection};
    let mut connection = sqlx::PgConnection::connect(database).await.unwrap();
    let role: String =
        sqlx::query_scalar("select current_user::text").fetch_one(&mut connection).await.unwrap();
    assert_eq!(role, "service_role");
}

#[tokio::test]
async fn asks_for_a_token_or_a_key() {
    let project = project(&[("functions/deno/index.ts", "Deno.serve(() => new Response('hi'));")]);
    let edge = read(&project);
    let native = |app: Umber| {
        app.function("rust", Access::Session, |_| Router::new().route("/", any(async || "hi")))
    };
    let app = App::with(|config| config.edge_functions = Some(edge), native).await;
    // Only on Deno does a function answer browsers itself.
    for (name, options) in [("deno", StatusCode::OK), ("rust", StatusCode::UNAUTHORIZED)] {
        let path = format!("/functions/v1/{name}");
        asks_for_credentials(&app, &path).await;
        assert_eq!(app.call("OPTIONS", &path).send().await.status, options);
    }
}

async fn asks_for_credentials(app: &App, path: &str) {
    let bearer = async |value: String| {
        refusal(&app.call("GET", path).header("authorization", &value).send().await)
    };
    let malformed = (401, "UNAUTHORIZED_INVALID_JWT_FORMAT".to_owned());
    let expired = sign(json!({ "role": "authenticated", "exp": 1 }));
    assert_eq!(bearer(format!("Bearer {expired}")).await, (401, "UNAUTHORIZED_JWT".into()));
    assert_eq!(bearer("Bearer x".into()).await, malformed);
    assert_eq!(bearer("Basic x".into()).await, malformed);
    assert_eq!(bearer(format!("Bearer {SECRET_KEY}")).await, malformed);
    assert_eq!(bearer(format!("Bearer {}", sign(json!({})))).await.0, 200);
    let key = async |key| refusal(&app.call("GET", path).key(key).send().await);
    assert_eq!(key("sb_secret_guess").await, malformed);
    assert_eq!(key(SECRET_KEY).await.0, 200);
    let neither = app.call("GET", path).send().await;
    assert_eq!(refusal(&neither), (401, "UNAUTHORIZED_NO_AUTH_HEADER".into()));
}

#[tokio::test]
async fn asks_other_handlers_first() {
    let answers = |text: &str| format!("Deno.serve(() => new Response('{text}'));");
    let project = project(&[
        ("functions/one/index.ts", &answers("deno")),
        ("functions/two/index.ts", &answers("deno")),
    ]);
    let edge = read(&project);
    let native = |app: Umber| {
        app.function("one", Access::Public, |_| Router::new().route("/", get(async || "rust")))
    };
    let app = App::with(|config| config.edge_functions = Some(edge), native).await;
    assert_eq!(text(&call(&app, "one").await), "rust");
    assert_eq!(text(&call(&app, "two").await), "deno");
    assert_eq!(call(&app, "three").await.status, StatusCode::NOT_FOUND);
}

/// Answers with the process it runs in, after what the path asks for.
const WORKER: &str = r#"
const id = Deno.env.get("SB_EXECUTION_ID");
let port = 0;
Deno.serve({ onListen: (address) => (port = address.port) }, async (request) => {
  const what = new URL(request.url).pathname.split("/")[2];
  if (what === "port") return new Response(String(port));
  if (what === "doomed") setTimeout(() => { throw new Error("later"); }, 100);
  if (what === "crash") {
    setTimeout(() => { throw new Error("late"); }, 300);
    await new Promise((done) => setTimeout(done, 60_000));
  }
  if (what === "stream" || what === "break") {
    if (what === "break") setTimeout(() => { throw new Error("half way"); }, 300);
    const parts = async function* () {
      for (const part of ["begun, ", "going on, ", "done"]) {
        yield new TextEncoder().encode(part);
        await new Promise((done) => setTimeout(done, 700));
      }
    };
    return new Response(ReadableStream.from(parts()));
  }
  if (what === "hang") await new Promise((done) => setTimeout(done, 60_000));
  if (what === "exit") Deno.exit(1);
  if (what === "read") await request.text();
  if (what === "echo") return new Response(request.body);
  if (what === "unfinished") Deno.stdout.writeSync(new Uint8Array(16_364).fill(120));
  if (what === "work") {
    const tell = (how) => fetch(`${Deno.env.get("LATER")}/${how}`);
    addEventListener("beforeunload", (event) => EdgeRuntime.waitUntil(tell(`told/${event.detail.reason}`)));
    const kept = EdgeRuntime.waitUntil(new Promise((done) => setTimeout(done, 3000)));
    EdgeRuntime.waitUntil(kept.then(() => tell("done")));
  }
  if (what === "spin") while (true);
  if (what === "endless") {
    return new Response(new ReadableStream({ start: (it) => it.enqueue(new Uint8Array(1)) }));
  }
  if (what === "later") {
    const path = Deno.env.get("LATER");
    const work = new Promise((done) => setTimeout(done, 700)).then(() => fetch(path));
    EdgeRuntime.waitUntil(work);
    EdgeRuntime.waitUntil(Promise.reject(new Error("reported, not fatal")));
  }
  if (what === "ai") new Supabase.ai.Session("gte-small");
  return new Response(id);
});
"#;

#[tokio::test]
async fn keeps_one_process_while_somebody_calls() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let later = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("LATER=http://{}", later.local_addr().unwrap());
    std::fs::write(project.path().join("functions/.env"), address).unwrap();
    let app = app(&project, |edge| edge.idle_timeout = Duration::from_millis(400)).await;
    let together = futures_util::future::join_all((0..8).map(|_| call(&app, "worker"))).await;
    let first = text(&together[0]).to_owned();
    assert!(together.iter().all(|answer| text(answer) == first));
    assert_eq!(text(&call(&app, "worker/exit").await), first);
    assert_eq!(call(&app, "worker/ai").await.status, StatusCode::INTERNAL_SERVER_ERROR);

    // Neither what it is still answering nor what it began ends with its being idle.
    assert_eq!(text(&call(&app, "worker/stream").await), "begun, going on, done");
    assert_eq!(text(&call(&app, "worker/later").await), first);
    let called = tokio::time::timeout(Duration::from_secs(5), later.accept()).await;
    drop(called.unwrap().unwrap());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_ne!(text(&call(&app, "worker").await), first);
}

#[tokio::test]
async fn starts_a_process_for_each_request_if_told_to() {
    let policy = ("config.toml", "[edge_runtime]\npolicy = 'oneshot'");
    let project = project(&[
        ("functions/worker/index.ts", WORKER),
        ("functions/broken/index.ts", "const x: = ;"),
        policy,
    ]);
    let app = app(&project, |_| {}).await;
    let (one, other) = tokio::join!(call(&app, "worker"), call(&app, "worker"));
    assert_ne!(text(&one), text(&other));
    assert_eq!(text(&call(&app, "worker/stream").await), "begun, going on, done");
    assert_eq!(refusal(&call(&app, "broken").await), (503, "BOOT_ERROR".to_owned()));
    umber_testing::until(async || running(&project) == 0).await;
}

#[tokio::test]
async fn replaces_a_process_that_crashed_or_hangs() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let app = app(&project, |edge| edge.request_timeout = Duration::from_secs(4)).await;
    let first = process(&app).await;
    let crashed = call(&app, "worker/crash").await;
    assert_eq!(refusal(&crashed), (500, "WORKER_ERROR".into()));
    let second = process(&app).await;
    assert_ne!(first, second);
    assert_eq!(refusal(&call(&app, "worker/hang").await), (504, "IDLE_TIMEOUT".into()));
    let third = process(&app).await;
    assert_ne!(third, second);
    // Also when nobody waits to see it.
    let abandoned = tokio::time::timeout(Duration::from_secs(1), call(&app, "worker/hang"));
    assert!(abandoned.await.is_err());
    tokio::time::sleep(Duration::from_millis(3100)).await;
    let another = process(&app).await;
    assert_ne!(another, third);
    let third = another;

    let half = app.call("GET", "/functions/v1/worker/break").key(PUBLISHABLE_KEY);
    let half = tokio::time::timeout(Duration::from_secs(20), half.send_broken());
    assert_eq!(half.await.unwrap(), b"begun, ");
    let fourth = process(&app).await;
    assert_ne!(fourth, third);

    assert_eq!(text(&call(&app, "worker/doomed").await), fourth);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_ne!(process(&app).await, fourth);
}

#[tokio::test]
async fn replaces_a_process_that_only_computes() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let app = app(&project, |_| {}).await;
    let first = process(&app).await;
    // This caller gives up long before the function would have to answer.
    let abandoned = tokio::time::timeout(Duration::from_millis(500), call(&app, "worker/spin"));
    assert!(abandoned.await.is_err());
    let waiting = call(&app, "worker").await;
    assert_eq!(refusal(&waiting), (546, "WORKER_LIMIT".into()));
    assert_ne!(process(&app).await, first);
}

#[tokio::test]
async fn keeps_a_process_whose_caller_breaks_off() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let app = app(&project, |edge| edge.request_timeout = Duration::from_secs(1)).await;
    let first = process(&app).await;
    let send = async |body: Body| {
        let call = app.call("POST", "/functions/v1/worker/read").key(PUBLISHABLE_KEY);
        call.body(body).send().await
    };
    let part = futures_util::stream::iter([Ok("part"), Err("gone")]);
    let broken = send(Body::from_stream(part)).await;
    assert_eq!(refusal(&broken), (400, "INVALID_REQUEST".into()));
    let silent = futures_util::stream::pending::<Result<&str, &str>>();
    let awaited = send(Body::from_stream(silent)).await;
    assert_eq!(refusal(&awaited), (408, "INVALID_REQUEST".into()));
    // The answer has begun by then, and breaks with it.
    let part = async_stream(vec![(0, Ok("part")), (300, Err("gone"))]);
    let echo = app.call("POST", "/functions/v1/worker/echo").key(PUBLISHABLE_KEY);
    assert_eq!(echo.body(Body::from_stream(part)).send_broken().await, b"part");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(text(&send(Body::from("whole")).await), first);
}

type Part = Result<&'static str, &'static str>;

/// A body whose parts each come after so many milliseconds.
fn async_stream(parts: Vec<(u64, Part)>) -> impl futures_util::Stream<Item = Part> {
    use futures_util::StreamExt;
    futures_util::stream::iter(parts).then(async |(after, part)| {
        tokio::time::sleep(Duration::from_millis(after)).await;
        part
    })
}

/// How many processes run a function of the project.
fn running(project: &TempDir) -> usize {
    let directory = project.path().canonicalize().unwrap().join("functions");
    let entries = format!("--preload.*{}", directory.display());
    let output = Command::new("pgrep").args(["-f", "--", &entries]).output().unwrap();
    String::from_utf8(output.stdout).unwrap().lines().count()
}

#[tokio::test]
async fn bounds_the_processes_of_one_function() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let timeout = Duration::from_millis(700);
    let app = app(&project, |edge| edge.request_timeout = timeout).await;
    let mut held = vec![];
    for round in 1..=4 {
        let open = app.call("GET", "/functions/v1/worker/endless").key(PUBLISHABLE_KEY);
        held.push(open.open().await);
        assert_eq!(refusal(&call(&app, "worker/hang").await).0, 504);
        process(&app).await;
        assert_eq!(running(&project), 3.min(round + 1));
    }
}

#[tokio::test]
async fn bounds_the_processes_of_all_functions() {
    let project = project(&[
        ("functions/a/index.ts", WORKER),
        ("functions/b/index.ts", WORKER),
        ("functions/c/index.ts", WORKER),
    ]);
    let app = app(&project, |edge| edge.max_processes = 2).await;
    let hold = async |path: &str| app.call("GET", path).key(PUBLISHABLE_KEY).open().await;
    let first = text(&call(&app, "a").await).to_owned();
    let busy = hold("/functions/v1/b/endless").await;
    // Nobody is with `a`, so it makes room.
    let also = hold("/functions/v1/c/endless").await;
    assert_eq!(running(&project), 2);
    assert_eq!(refusal(&call(&app, "a").await), (503, "BOOT_ERROR".into()));
    drop((busy, also));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(text(&call(&app, "a").await), first);
    assert_eq!(running(&project), 2);
}

/// What functions with `work` report, one line each.
async fn reports() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let (tell, told) = tokio::sync::mpsc::unbounded_channel();
    let router = Router::new().fallback(async move |uri: axum::http::Uri| {
        let _ = tell.send(uri.path().to_owned());
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("LATER=http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    (address, told)
}

#[tokio::test]
async fn spares_background_work_and_ends_the_longest_idle() {
    let (address, mut told) = reports().await;
    let project = project(&[
        ("functions/a/index.ts", WORKER),
        ("functions/b/index.ts", WORKER),
        ("functions/c/index.ts", WORKER),
        ("functions/d/index.ts", WORKER),
        ("functions/.env", &address),
    ]);
    let app = app(&project, |edge| edge.max_processes = 3).await;
    let id = async |name: &str| text(&call(&app, name).await).to_owned();
    let (a, b, c) = (id("a").await, id("b").await, id("c").await);
    // Started first, and yet not the one to go.
    assert_eq!(id("a").await, a);
    assert_eq!(id("a/work").await, a);
    id("d").await;
    assert_eq!((id("a").await, id("c").await), (a, c));
    let word = tokio::time::timeout(Duration::from_secs(5), told.recv()).await;
    assert_eq!(word.unwrap().as_deref(), Some("/done"));
    assert_ne!(id("b").await, b);
}

#[tokio::test]
async fn tells_background_work_that_has_to_go() {
    let (address, mut told) = reports().await;
    let project = project(&[
        ("functions/a/index.ts", WORKER),
        ("functions/b/index.ts", WORKER),
        ("functions/.env", &address),
    ]);
    let short = |edge: &mut EdgeFunctions| {
        edge.max_processes = 1;
        edge.idle_timeout = Duration::from_millis(300);
    };
    let app = app(&project, short).await;
    let first = text(&call(&app, "a/work").await).to_owned();
    // Longer than an idle process stays.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(text(&call(&app, "a").await), first);
    assert_eq!(call(&app, "b").await.status, StatusCode::OK);
    let mut words = [told.recv().await.unwrap(), told.recv().await.unwrap()];
    words.sort();
    assert_eq!(words, ["/done", "/told/wall_clock"]);
}

#[tokio::test]
async fn understands_a_function_that_leaves_lines_unfinished() {
    let project = project(&[("functions/worker/index.ts", WORKER)]);
    let app = app(&project, |_| {}).await;
    let first = text(&call(&app, "worker/unfinished").await).to_owned();
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(process(&app).await, first);
}

const NODE: &str = r#"
import http from "node:http";
import net from "node:net";
let every = "listens";
try {
  net.createServer().listen(0);
} catch (error) {
  every = error.name;
}
const server = http.createServer((request, answer) => {
  const { port } = server.address();
  answer.end(JSON.stringify({ url: request.url, every, port, sent: request.rawHeaders }));
});
server.listen(3000, "0.0.0.0", () => console.log("listens"));
"#;

#[tokio::test]
async fn keeps_node_servers_to_itself() {
    let project = project(&[("functions/node/index.ts", NODE)]);
    let app = app(&project, |_| {}).await;
    // With a slash and nothing after it, which is a path of the function's own.
    let answer = call(&app, "node/").await.json();
    assert_eq!((&answer["url"], &answer["every"]), (&json!("/node/"), &json!("NotCapable")));
    assert!(!answer["sent"].to_string().contains("x-umber-worker"));
    let port = answer["port"].to_string();
    assert_eq!(direct(&port).await, "");
    let sockets = Command::new("ss").arg("-Hltn").output().unwrap();
    let sockets = String::from_utf8(sockets.stdout).unwrap();
    let ours = sockets.lines().filter(|line| line.contains(&format!(":{port} ")));
    let ours: Vec<_> = ours.collect();
    assert!(ours.len() == 1 && ours[0].contains(&format!(" 127.0.0.1:{port} ")), "{ours:?}");
}

/// What a process says to who comes past the gateway.
async fn direct(port: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
    let request = b"GET /worker HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    stream.write_all(request).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

/// Runs the bootstrap for a server that is gone once it has said the first line.
fn orphan(function: &str, line: &str) {
    use std::io::Write;
    let project = project(&[("index.ts", function)]);
    let bootstrap = concat!(env!("CARGO_MANIFEST_DIR"), "/src/functions/worker.js");
    let mut child = Command::new(&*DENO)
        .args(["run", "-A", "--quiet", "--no-config", "--preload", bootstrap])
        .arg(project.path().join("index.ts"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
    for _ in 0..100 {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    child.kill().unwrap();
    panic!("still there: {function}");
}

#[test]
fn does_not_outlive_its_server_for_long() {
    let busy = "setInterval(() => {}, 100); EdgeRuntime.waitUntil(new Promise(() => {}));";
    orphan(&format!("Deno.serve(() => new Response()); {busy}"), "secret 60000 500\n");
    let never = "await new Promise((done) => setTimeout(done, 3_600_000));";
    orphan(never, "secret 500 500\n");
}

#[tokio::test]
async fn leaves_other_sites_to_the_function() {
    let speaks = r#"
Deno.serve((request) => new Response(request.method, { headers: {
  "access-control-expose-headers": "x-mine",
  "access-control-allow-origin": "https://a.example",
} }));"#;
    let project = project(&[("functions/speaks/index.ts", speaks)]);
    let app = app(&project, |_| {}).await;
    let ask = async |method: &str, headers: &[(&str, &str)]| {
        let call = app.call(method, "/functions/v1/speaks").key(PUBLISHABLE_KEY);
        let call = headers.iter().fold(call, |call, (name, value)| call.header(name, value));
        call.send().await
    };
    let origin = ("origin", "https://a.example");
    let answer = ask("GET", &[origin]).await;
    assert_eq!(answer.header("access-control-expose-headers"), "x-mine");
    assert_eq!(answer.header("access-control-allow-origin"), "*");
    assert_eq!(text(&ask("OPTIONS", &[origin]).await), "OPTIONS");
    let preflight = ask("OPTIONS", &[origin, ("access-control-request-method", "PATCH")]).await;
    assert_eq!(text(&preflight), "");
    assert_eq!(preflight.header("access-control-allow-methods"), "PATCH");
}

#[tokio::test]
async fn lets_nobody_pass_the_gateway_by() {
    let legacy = r#"
const listener = Deno.listen({ port: 8000 });
let served = 0;
for await (const connection of listener) {
  (async () => {
    for await (const event of Deno.serveHttp(connection)) {
      served++;
      event.respondWith(new Response(`${listener.addr.port} ${served}`));
    }
  })();
}
"#;
    let project =
        project(&[("functions/worker/index.ts", WORKER), ("functions/legacy/index.ts", legacy)]);
    let app = app(&project, |_| {}).await;
    let port = call(&app, "worker/port").await;
    assert!(direct(text(&port)).await.starts_with("HTTP/1.1 403"));
    let legacy = call(&app, "legacy").await;
    let (port, _) = text(&legacy).split_once(' ').unwrap();
    assert!(direct(port).await.starts_with("HTTP/1.1 403"));
    assert_eq!(text(&call(&app, "legacy").await), format!("{port} 2"));
}

#[tokio::test]
async fn says_when_a_function_does_not_start() {
    let project = project(&[
        ("functions/broken/index.ts", "const x: = ;"),
        ("functions/silent/index.ts", "console.log('x'.repeat(40_000));"),
    ]);
    let patience = Duration::from_millis(1500);
    let app = app(&project, |edge| edge.start_timeout = patience).await;
    let refused = (503, "BOOT_ERROR".to_owned());
    assert_eq!(refusal(&call(&app, "broken").await), refused);
    // Those who wait together are refused together.
    let begun = std::time::Instant::now();
    let together = futures_util::future::join_all((0..4).map(|_| call(&app, "silent"))).await;
    assert!(together.iter().all(|answer| refusal(answer) == refused));
    assert!(begun.elapsed() < patience * 2);

    let gone = project.path().join("deno");
    std::os::unix::fs::symlink(&*DENO, &gone).unwrap();
    let edge = EdgeFunctions::read(&gone, &project.path().join("functions"), None, |_| None);
    std::fs::remove_file(gone).unwrap();
    let app = App::with(|config| config.edge_functions = edge.ok(), |app| app).await;
    assert_eq!(refusal(&call(&app, "silent").await), refused);
}

#[tokio::test]
async fn resolves_imports_as_configured() {
    let uses = "import { it } from 'it'; Deno.serve(() => new Response(it));";
    let map = r#"{ "imports": { "it": "../it.ts" } }"#;
    let project = project(&[
        ("it.ts", "export const it = 'found';"),
        ("functions/own/index.ts", uses),
        ("functions/own/deno.json", r#"{ "imports": { "it": "../../it.ts" } }"#),
        ("functions/own/deno.lock", r#"{ "version": "5" }"#),
        ("functions/shared/index.ts", uses),
        ("functions/import_map.json", map),
        ("elsewhere/main.ts", uses),
        // For an editor alone, since the one for all goes before it.
        ("functions/shared/package.json", "{}"),
        (
            "config.toml",
            "[functions.away]\nentrypoint = './elsewhere/main.ts'\nimport_map = './functions/import_map.json'",
        ),
    ]);
    let app = app(&project, |_| {}).await;
    for name in ["own", "shared", "away"] {
        assert_eq!(text(&call(&app, name).await), "found", "{name}");
    }
}

#[tokio::test]
async fn resolves_packages_of_its_own() {
    let uses = "import { it } from 'it'; Deno.serve(() => new Response(it));";
    let needs = r#"{ "dependencies": { "it": "1.0.0" } }"#;
    let package = r#"{ "name": "it", "version": "1.0.0", "main": "it.js" }"#;
    let reads =
        "exports.it = require('node:fs').readFileSync(require.resolve('./it.txt'), 'utf8');";
    let project = project(&[
        (
            "functions/packed/index.ts",
            "import { it } from '#it'; Deno.serve(() => new Response(it));",
        ),
        ("functions/packed/it.ts", "export const it = 'found';"),
        ("shared.json", r##"{ "imports": { "#it": "./it.ts" } }"##),
        ("elsewhere/main.ts", uses),
        ("elsewhere/package.json", needs),
        ("elsewhere/node_modules/it/package.json", package),
        ("elsewhere/node_modules/it/it.js", reads),
        ("elsewhere/node_modules/it/it.txt", "found"),
        ("config.toml", "[functions.away]\nentrypoint = './elsewhere/main.ts'"),
    ]);
    let link = project.path().join("functions/packed/package.json");
    std::os::unix::fs::symlink("../../shared.json", link).unwrap();
    let app = app(&project, |_| {}).await;
    for name in ["packed", "away"] {
        assert_eq!(text(&call(&app, name).await), "found", "{name}");
    }
}

/// By dotenvx, for whoever has this key.
const OPENS: &str = "a6c3d6a55c4e270fd18e4513950ae45377312822f77f02291745f37e7c6a8e1a";
const SEALED: &str = "[edge_runtime.secrets]
A = 'encrypted:BFqoCxMsURrla/Gy8kpzlbbAOwQJvL8MmoElTRlAnH6KTAiZvUOhcW8ktp/hJU6dFq2YW9a+rPBb3bVIR6Wj+HBGNDQWPmuMfNHK6xQEHpRgO8sOhuh6LFMblcyZlS4F22+DfxJuddeGyIR82g=='";

#[test]
fn reads_the_configuration() {
    let read = |files: &[(&str, &str)], deno: &str, env_file: Option<&str>| {
        let project = project(files);
        let env_file = env_file.map(|name| project.path().join(name));
        let variable = |name: &str| match name {
            "KNOWN" => Some("value".to_owned()),
            "DOTENV_PRIVATE_KEY" => Some(OPENS.to_owned()),
            _ => None,
        };
        let directory = project.path().join("functions");
        EdgeFunctions::read(Path::new(deno), &directory, env_file.as_deref(), variable)
            .map(drop)
            .map_err(|error| error.to_string())
    };
    let deno = DENO.to_string_lossy();
    let function = ("functions/a/index.ts", "");
    let configured = |text: &'static str| [function, ("config.toml", text)];
    for good in [
        "[functions.a]\nenabled = false",
        "[functions.a]\nstatic_files = ['./functions/a/*.html', 'functions/b/../c']",
        "[edge_runtime.secrets]\nA = 'env(KNOWN)'",
        SEALED,
        "[functions.gone]\nenabled = false\n[api]\nport = 1",
        "[edge_runtime]\nenabled = false\n[functions.gone]",
    ] {
        assert_eq!(read(&configured(good), &deno, None), Ok(()), "{good}");
    }
    for (bad, problem) in [
        ("[functions.a", "config.toml: line 1: "),
        ("[functions.a]\nmemory = 5", "unknown field `memory`"),
        ("[functions.gone]", "functions.gone: entrypoint"),
        ("[functions.a]\nimport_map = 'none.json'", "none.json: not found"),
        ("[functions.a]\nstatic_files = ['./functions/../secrets/*']", "static_files outside"),
        ("[edge_runtime.secrets]\nA = 'env(UNKNOWN)'", "UNKNOWN is not set"),
        (
            "[edge_runtime.secrets]\nA = 'encrypted:x'",
            "secrets.A: DOTENV_PRIVATE_KEY does not open it",
        ),
        ("[edge_runtime]\ndeno_version = 1", "deno_version: Umber supports 2 alone"),
        ("[edge_runtime]\nmemory = 5", "unknown field `memory`"),
    ] {
        let error = read(&configured(bad), &deno, None).unwrap_err();
        assert!(error.contains(problem), "{bad}: {error}");
    }
    for hidden in ["A = \"topsecret", "A = 77345", "A = topsecret"] {
        let text = format!("[edge_runtime.secrets]\n{hidden}");
        let error = read(&[function, ("config.toml", &text)], &deno, None).unwrap_err();
        let named = error.contains("line 2: ") || error.contains("secrets.A is not text");
        assert!(named && !error.contains("topsecret") && !error.contains("77345"), "{error}");
    }
    let own = ("functions/a/import_map.json", "{}");
    let error = read(&[function, own], &deno, None).unwrap_err();
    assert!(error.contains("functions.a: import_map.json of its own"), "{error}");
    let for_editors = ("functions/a/package.json", "{}");
    let error = read(&[function, own, for_editors], &deno, None).unwrap_err();
    assert!(error.contains("functions.a: import_map.json of its own"), "{error}");
    let other = ("functions/a/deno.json", "{}");
    assert_eq!(read(&[function, own, other], &deno, None), Ok(()));
    let named = ("config.toml", "[functions.a]\nimport_map = './b/package.json'");
    let error = read(&[function, named, ("b/package.json", "{}")], &deno, None).unwrap_err();
    assert!(error.contains("package.json is not above the function's code"), "{error}");
    let error = read(&[function, ("config.toml/x", "")], &deno, None).unwrap_err();
    assert!(error.contains("config.toml: "), "{error}");
    let error = read(&[function], "false", None).unwrap_err();
    assert_eq!(error, "UMBER_DENO: it does not run");
    let given = [function, ("secrets", "A=1\nB=\"a secret\n")];
    let error = read(&given, &deno, Some("secrets")).unwrap_err();
    assert!(error.ends_with("UMBER_FUNCTIONS_ENV_FILE: line 2 is not NAME=value"), "{error}");
    let error = read(&[function], &deno, Some("none")).unwrap_err();
    assert!(error.starts_with("UMBER_FUNCTIONS_ENV_FILE: "), "{error}");

    let vars = |functions: &'static str| {
        Config::from_vars(move |name| {
            let value = match name {
                "DATABASE_URL" => "postgres://db/app",
                "UMBER_JWT_SECRET" => umber_testing::JWT_SECRET,
                "UMBER_PUBLISHABLE_KEYS" => PUBLISHABLE_KEY,
                "UMBER_SECRET_KEYS" => SECRET_KEY,
                "UMBER_FUNCTIONS_DIR" => functions,
                "UMBER_DENO" => DENO.to_str().unwrap(),
                "UMBER_FUNCTIONS_TIMEOUT" => "5",
                "UMBER_FUNCTIONS_IDLE" => "6",
                "UMBER_FUNCTIONS_PROCESSES" => "7",
                _ => return None,
            };
            Some(value.to_owned())
        })
    };
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compat/supabase/functions");
    let config = vars(fixture).ok().unwrap();
    assert_eq!(config.function_timeout.as_secs(), 5);
    let edge = config.edge_functions.unwrap();
    assert_eq!((edge.request_timeout.as_secs(), edge.idle_timeout.as_secs()), (5, 6));
    assert_eq!(edge.max_processes, 7);
    let error = vars("/nowhere").map(drop).unwrap_err().to_string();
    assert!(error.starts_with("UMBER_FUNCTIONS_DIR: No such file"), "{error}");
}
