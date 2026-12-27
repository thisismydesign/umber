//! Runs Edge Functions: a Deno process for each, started by the first request for it and stopped when none come.

use std::collections::BTreeMap;
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::pin::pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio::time::{sleep, sleep_until, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use super::directory::{EdgeFunction, EdgeFunctions, Imports};
use crate::config::Config;
use crate::jwt::{Jwt, JwtError};
use crate::keys::{ApiKeys, KeyRole, generate};
use crate::proxy::{Held, Proxy, Silence};

const BOOTSTRAP: &str = include_str!("worker.js");
/// Only who knows its value may call a process; it keeps others on this machine from passing the gateway by.
const WORKER: HeaderName = HeaderName::from_static("x-ferrumbase-worker");
/// How long a process may take over what it began in the background, and over the rest once nobody will call it again.
const BACKGROUND: Duration = Duration::from_secs(400);
/// The same when its place is needed. When the server stops, that says for how long.
const FAREWELL: Duration = Duration::from_secs(5);
/// How many processes of one function may be in that state.
const RETIRED: usize = 2;
/// How often a process is asked whether it still moves, and how long it may think about that. Code that computes keeps
/// it from answering.
const PULSE: Duration = Duration::from_secs(1);
const STUCK: Duration = Duration::from_secs(5);

/// Every function of a directory.
#[derive(Clone)]
pub struct Edge {
    workers: BTreeMap<String, Arc<Worker>>,
    jwt: Jwt,
    keys: Arc<ApiKeys>,
    shared: Arc<Shared>,
}

/// What every worker needs.
struct Shared {
    settings: EdgeFunctions,
    environment: BTreeMap<String, String>,
    /// Set before `stopping` says that the server does.
    deadline: OnceLock<Instant>,
    stopping: CancellationToken,
    tasks: TaskTracker,
    places: Arc<Semaphore>,
    /// From the oldest to the newest.
    processes: std::sync::Mutex<Vec<Arc<Process>>>,
}

impl Shared {
    fn processes(&self) -> MutexGuard<'_, Vec<Arc<Process>>> {
        self.processes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for one more process of `function`, for which others may have to go. None when all are busy.
    async fn place(&self, function: &str) -> Option<OwnedSemaphorePermit> {
        let retired = |process: &Process| process.function == function && process.is_closed();
        while self.processes().iter().filter(|process| retired(process)).count() > RETIRED {
            self.least_wanted(retired)?.end().await;
        }
        loop {
            if let Ok(place) = self.places.clone().try_acquire_owned() {
                return Some(place);
            }
            self.least_wanted(|_| true)?.end().await;
        }
    }

    /// The one idle longest; if there is none, one that works in the background; else one that nobody can call.
    fn least_wanted(&self, among: impl Fn(&Process) -> bool) -> Option<Arc<Process>> {
        let processes = self.processes();
        let ranked = processes.iter().filter(|process| among(process)).filter_map(|process| {
            let Visitors { count, works, closed, since, .. } = *process.visitors.borrow();
            (count == 0 || closed).then_some(((count > 0, works, since), process))
        });
        ranked.min_by_key(|(rank, _)| *rank).map(|(_, process)| process.clone())
    }
}

impl Edge {
    pub fn new(settings: EdgeFunctions, config: &Config, jwt: Jwt, keys: Arc<ApiKeys>) -> Self {
        let shared = Arc::new(Shared {
            environment: environment(&settings, config, &keys, &jwt),
            places: Arc::new(Semaphore::new(settings.max_processes)),
            settings,
            deadline: OnceLock::new(),
            stopping: CancellationToken::new(),
            tasks: TaskTracker::new(),
            processes: Default::default(),
        });
        let functions = shared.settings.functions.iter();
        let workers = functions.map(|(name, function)| {
            let (function, shared) = (function.clone(), shared.clone());
            let worker = Worker { name: name.clone(), function, shared, slot: Mutex::default() };
            (name.clone(), Arc::new(worker))
        });
        Self { workers: workers.collect(), jwt, keys, shared }
    }

    pub async fn answer(&self, name: &str, request: Request) -> Option<Response> {
        let worker = self.workers.get(name)?;
        let guarded = worker.function.verify_jwt && request.method() != Method::OPTIONS;
        if let Some(Err((code, problem))) = guarded.then(|| self.verify(request.headers())) {
            let body = json!({ "code": code, "message": problem, "msg": problem });
            return Some((StatusCode::UNAUTHORIZED, Json(body)).into_response());
        }
        if self.shared.stopping.is_cancelled() {
            let message = "The server is stopping";
            return Some(failure(StatusCode::SERVICE_UNAVAILABLE, "SERVER_STOPPING", message));
        }
        // A caller who gives up takes neither a start down with them, nor the only witness of a function that hangs.
        let answer = self.shared.tasks.spawn(worker.clone().answer(request));
        Some(answer.await.expect("answering does not panic"))
    }

    /// Whether a request brings a token of this project's, or an API key and no token.
    fn verify(&self, headers: &HeaderMap) -> Result<(), (&'static str, &'static str)> {
        const MALFORMED: (&str, &str) = ("UNAUTHORIZED_INVALID_JWT_FORMAT", "Invalid JWT format");
        let text = |name: HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
        let (session, key) = (text(header::AUTHORIZATION), text(HeaderName::from_static("apikey")));
        match (session.filter(|session| !session.starts_with("Bearer sb_")), key) {
            (Some(session), _) => {
                let token = session.strip_prefix("Bearer ").ok_or(MALFORMED)?;
                let claims = self.jwt.verify::<serde_json::Value>(token);
                claims.map(drop).map_err(|error| match error {
                    JwtError::Malformed => MALFORMED,
                    JwtError::Expired | JwtError::Signature => ("UNAUTHORIZED_JWT", "Invalid JWT"),
                })
            }
            (None, Some(key)) => self.keys.role_of(key).map(drop).ok_or(MALFORMED),
            (None, None) if session.is_some() => Err(MALFORMED),
            (None, None) => Err(("UNAUTHORIZED_NO_AUTH_HEADER", "Missing authorization header")),
        }
    }

    /// Lets every process finish its requests and what it does in the background, up to `deadline`. Nobody may call any
    /// more, and WebSockets end with the process.
    pub async fn stop(&self, deadline: Instant) {
        self.shared.deadline.get_or_init(|| deadline);
        self.shared.stopping.cancel();
        self.shared.tasks.close();
        // The last are killed at the deadline, except for one that is still starting; that ends with this server.
        let last = deadline + Duration::from_millis(100);
        let _ = timeout_at(last.into(), self.shared.tasks.wait()).await;
    }
}

/// What every function finds in its environment, as Supabase has it.
fn environment(
    edge: &EdgeFunctions,
    config: &Config,
    keys: &ApiKeys,
    jwt: &Jwt,
) -> BTreeMap<String, String> {
    let mut environment = edge.secrets.clone();
    // Where Deno keeps what it fetched; the rest of the server's own environment is no business of a function's.
    for name in ["HOME", "PATH", "DENO_DIR"] {
        if let Ok(value) = std::env::var(name) {
            environment.insert(name.into(), value);
        }
    }
    let mut database = config.database_url.clone();
    // Its login can do nothing until it takes a role, and a function that writes SQL expects to act for the server.
    let query = database.query().map(|query| format!("{query}&")).unwrap_or_default();
    database.set_query(Some(&format!("{query}options=-c%20role%3Dservice_role")));
    let named = |key: &str| json!({ "default": key }).to_string();
    environment.extend(
        [
            ("SUPABASE_URL", config.public_url.clone()),
            ("SUPABASE_ANON_KEY", keys.token(KeyRole::Anon).into()),
            ("SUPABASE_SERVICE_ROLE_KEY", keys.token(KeyRole::Service).into()),
            ("SUPABASE_PUBLISHABLE_KEYS", named(&config.publishable_keys[0])),
            ("SUPABASE_SECRET_KEYS", named(&config.secret_keys[0])),
            ("SUPABASE_JWKS", jwt.public_keys().to_string()),
            ("SUPABASE_DB_URL", database.into()),
        ]
        .map(|(name, value)| (name.to_owned(), value)),
    );
    environment
}

struct Worker {
    name: String,
    function: EdgeFunction,
    shared: Arc<Shared>,
    slot: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    process: Option<Arc<Process>>,
    /// When a start last failed.
    failed: Option<Instant>,
}

/// One that listens.
struct Process {
    function: String,
    proxy: Proxy,
    secret: HeaderValue,
    visitors: Arc<watch::Sender<Visitors>>,
    /// Notified when it answers that it moves.
    moves: Arc<Notify>,
    /// Whether it stopped doing so.
    stuck: AtomicBool,
    /// It has to go soon.
    unwanted: CancellationToken,
    gone: CancellationToken,
}

struct Visitors {
    /// How many requests it is answering.
    count: usize,
    /// How many of them have become WebSockets.
    sockets: usize,
    /// Whether it does something in the background.
    works: bool,
    /// When either last changed.
    since: Instant,
    /// Nobody may call it any more.
    closed: bool,
}

impl Process {
    fn visit(self: Arc<Self>) -> Option<Visit> {
        let entered = self.visitors.send_if_modified(|visitors| {
            visitors.count += usize::from(!visitors.closed);
            !visitors.closed
        });
        entered.then(|| Visit { process: self, socket: false })
    }

    fn is_closed(&self) -> bool {
        self.visitors.borrow().closed
    }

    fn close(&self) {
        self.visitors.send_modify(|visitors| visitors.closed = true);
    }

    fn close_if_idle(&self) -> bool {
        self.visitors.send_if_modified(|visitors| {
            visitors.closed |= visitors.count == 0;
            visitors.closed
        })
    }

    /// One who enters meanwhile is answered first, for as long as there is.
    async fn end(&self) {
        self.unwanted.cancel();
        self.gone.cancelled().await;
    }

    /// Returns once it no longer answers.
    async fn until_stuck(&self, stdin: &Mutex<ChildStdin>) {
        loop {
            // One that has gone is noticed by that.
            let _ = stdin.lock().await.write_all(b"p").await;
            if timeout(STUCK, self.moves.notified()).await.is_err() {
                return;
            }
            sleep(PULSE).await;
        }
    }
}

/// A request being answered, until the last of its answer is out.
struct Visit {
    process: Arc<Process>,
    socket: bool,
}

impl Held for Visit {
    fn becomes_socket(&mut self) {
        self.socket = true;
        self.process.visitors.send_modify(|visitors| visitors.sockets += 1);
    }

    fn breaks(&self) {
        self.process.close();
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        self.process.visitors.send_modify(|visitors| {
            visitors.count -= 1;
            visitors.sockets -= usize::from(self.socket);
            visitors.since = Instant::now();
        });
    }
}

impl Worker {
    async fn answer(self: Arc<Self>, mut request: Request) -> Response {
        let Some(visit) = self.enter(Instant::now()).await else {
            let message = "Worker failed to boot (please check logs)";
            return failure(StatusCode::SERVICE_UNAVAILABLE, "BOOT_ERROR", message);
        };
        let process = visit.process.clone();
        request.headers_mut().insert(WORKER, process.secret.clone());
        let silence = match process.proxy.send(request, visit).await {
            Ok(response) => return response,
            Err(Silence::Caller(status)) => {
                return failure(status, "INVALID_REQUEST", "The request did not arrive whole");
            }
            Err(silence) => silence,
        };
        // It is about to end, or may never answer anybody again.
        process.close();
        if process.stuck.load(Ordering::Relaxed) {
            let message =
                "Function failed due to not having enough compute resources (please check logs)";
            let status = StatusCode::from_u16(546).expect("three digits are a status");
            return failure(status, "WORKER_LIMIT", message);
        }
        if matches!(silence, Silence::Late) {
            let message = "Function did not answer in time";
            return failure(StatusCode::GATEWAY_TIMEOUT, "IDLE_TIMEOUT", message);
        }
        let message = "Function exited due to an error (please check logs)";
        failure(StatusCode::INTERNAL_SERVER_ERROR, "WORKER_ERROR", message)
    }

    /// Joins the running process, or starts one. None when it will not run.
    async fn enter(&self, arrived: Instant) -> Option<Visit> {
        let mut slot = self.slot.lock().await;
        if let Some(visit) = slot.process.clone().and_then(Process::visit) {
            return Some(visit);
        }
        slot.process = None;
        if slot.failed.is_some_and(|failed| failed >= arrived) {
            return None;
        }
        match self.start().await {
            Ok(visit) => {
                slot.process = Some(visit.process.clone());
                Some(visit)
            }
            Err(problem) => {
                tracing::error!(function = self.name, problem, "function did not start");
                slot.failed = Some(Instant::now());
                None
            }
        }
    }

    /// A new process, with its first visitor, so that nobody takes it for idle.
    async fn start(&self) -> Result<Visit, String> {
        let shared = &self.shared;
        let place = shared.place(&self.name).await;
        let place = place.ok_or("FERRUMBASE_FUNCTIONS_PROCESSES are all busy")?;
        let secret = generate("");
        let scratch = Scratch::new().map_err(|e| e.to_string())?;
        let mut child = self.command(&scratch).spawn().map_err(|e| e.to_string())?;
        let mut stdin = child.stdin.take().expect("it is piped");
        // One that is gone already is reported below.
        let (patience, farewell) =
            (shared.settings.start_timeout.as_millis(), BACKGROUND.as_millis());
        let _ = stdin.write_all(format!("{secret} {patience} {farewell}\n").as_bytes()).await;
        let (tell, told) = oneshot::channel();
        let moves = Arc::<Notify>::default();
        let visitors =
            Visitors { count: 1, sockets: 0, works: false, since: Instant::now(), closed: false };
        let visitors = Arc::new(watch::Sender::new(visitors));
        let output = child.stdout.take().expect("it is piped");
        let words = Words {
            secret: secret.clone(),
            port: Some(tell),
            moves: moves.clone(),
            visitors: visitors.clone(),
        };
        tokio::spawn(log(self.name.clone(), output, Some(words)));
        let errors = child.stderr.take().expect("it is piped");
        tokio::spawn(log(self.name.clone(), errors, None));

        let port = timeout(shared.settings.start_timeout, told).await;
        let port = port.map_err(|_| "it does not listen")?.map_err(|_| "it ended")?;
        let upstream = format!("http://127.0.0.1:{port}").parse().expect("a port makes an address");
        let process = Arc::new(Process {
            function: self.name.clone(),
            proxy: Proxy::within(upstream, shared.settings.request_timeout),
            secret: HeaderValue::from_str(&secret).expect("it is letters and digits"),
            visitors,
            moves,
            stuck: AtomicBool::new(false),
            unwanted: CancellationToken::new(),
            gone: CancellationToken::new(),
        });
        shared.processes().push(process.clone());
        let keeper = keep(shared.clone(), process.clone(), child, stdin, scratch, place);
        shared.tasks.spawn(keeper);
        Ok(Visit { process, socket: false })
    }

    fn command(&self, scratch: &Scratch) -> Command {
        let EdgeFunction { entrypoint, imports, .. } = &self.function;
        let EdgeFunctions { directory, npm_cache, .. } = &self.shared.settings;
        // Packages read what lies beside their code.
        let readable = [&scratch.0, directory, entrypoint, npm_cache].map(|path| {
            // Commas separate, and are written double inside one.
            path.to_string_lossy().replace(',', ",,")
        });
        let bootstrap = format!("data:text/javascript;base64,{}", STANDARD.encode(BOOTSTRAP));
        let mut command = Command::new(&self.shared.settings.deno);
        command.args(["run", "--quiet", "--no-prompt", "--node-modules-dir=none"]);
        command.args(["--allow-net", "--allow-env", "--allow-import"]);
        // Behind what the bootstrap does for every way to listen it knows: nothing listens on every address.
        command.arg("--deny-net=0.0.0.0,[::]");
        command.arg("--allow-sys=hostname,osRelease,homedir,cpus,uid");
        command.arg(format!("--allow-read={}", readable.join(",")));
        command.arg(format!("--allow-write={}", readable[0]));
        // Else a request's signal would say that the caller left once the answer is out, and Deno would complain.
        command.arg("--unstable-no-legacy-abort");
        // As much as Supabase gives.
        command.arg("--v8-flags=--max-old-space-size=256");
        let lock = match imports {
            Imports::None => None,
            Imports::Config(path) | Imports::Map(path) => Some(path.with_file_name("deno.lock")),
        };
        match lock.filter(|lock| lock.exists()) {
            Some(lock) => command.arg("--frozen").arg("--lock").arg(lock),
            // Deno would write one beside the source.
            None => command.arg("--no-lock"),
        };
        match imports {
            Imports::None => command.arg("--no-config"),
            Imports::Config(path) => command.arg("--config").arg(path),
            Imports::Map(path) => command.arg("--no-config").arg("--import-map").arg(path),
        };
        command.arg("--preload").arg(bootstrap).arg(entrypoint);
        command
            .env_clear()
            .envs(&self.shared.environment)
            .envs(&self.function.secrets)
            .env("SUPABASE_FUNCTION_SLUG", &self.name)
            .env("SB_EXECUTION_ID", Uuid::new_v4().to_string())
            .env("TMPDIR", &scratch.0)
            // Its errors go to a log.
            .env("NO_COLOR", "1")
            .current_dir(&self.shared.settings.directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Ctrl-C in a terminal reaches the whole group; the server says when to stop.
            .process_group(0)
            .kill_on_drop(true);
        command
    }
}

/// Sees a process to its end.
async fn keep(
    shared: Arc<Shared>,
    process: Arc<Process>,
    mut child: Child,
    stdin: ChildStdin,
    scratch: Scratch,
    place: OwnedSemaphorePermit,
) {
    let function = &process.function;
    let stdin = Mutex::new(stdin);
    tokio::select! {
        biased;
        status = child.wait() => tracing::info!(function, closed = process.is_closed(), ?status, "function ended"),
        () = process.until_stuck(&stdin) => {
            process.stuck.store(true, Ordering::Relaxed);
            tracing::error!(function, "function stopped: it computed for too long");
        }
        () = retire(&shared, &process, &stdin) => {
            tracing::warn!(function, "function stopped before it was done");
        }
    }
    process.close();
    let _ = child.kill().await;
    drop(scratch);
    shared.processes().retain(|other| !Arc::ptr_eq(other, &process));
    drop(place);
    process.gone.cancel();
}

/// Waits for a process to be of no more use, and then for as long as it may take to finish.
async fn retire(shared: &Shared, process: &Process, stdin: &Mutex<ChildStdin>) {
    let mut visitors = process.visitors.subscribe();
    tokio::select! {
        // What it does in the background has had its time.
        () = until_idle(process, shared.settings.idle_timeout) => process.unwanted.cancel(),
        _ = visitors.wait_for(|visitors| visitors.closed) => {}
        () = process.unwanted.cancelled() => {}
        () = shared.stopping.cancelled() => {}
    }
    process.close();
    let displaced = async {
        process.unwanted.cancelled().await;
        sleep(FAREWELL).await;
    };
    let stopped = async {
        shared.stopping.cancelled().await;
        let deadline = *shared.deadline.get().expect("it is set first");
        sleep_until(deadline.into()).await;
    };
    let mut patience = pin!(async {
        tokio::select! {
            () = sleep(BACKGROUND) => {}
            () = displaced => {}
            () = stopped => {}
        }
    });
    let undisturbed = async {
        shared.stopping.cancelled().await;
        let _ = process.visitors.subscribe().wait_for(|all| all.count == all.sockets).await;
    };
    tokio::select! {
        () = &mut patience => return,
        () = undisturbed => {}
        _ = visitors.wait_for(|visitors| visitors.count == 0) => {}
    }
    let reason = match shared.stopping.is_cancelled() {
        true => b"t",
        false if visitors.borrow().works => b"w",
        false => b"e",
    };
    let _ = stdin.lock().await.write_all(reason).await;
    patience.await;
}

/// Returns once nobody has called for `time`, or longer if there is work in the background, and nobody can any more.
async fn until_idle(process: &Process, time: Duration) {
    let mut visitors = process.visitors.subscribe();
    loop {
        let (busy, over) = {
            let visitors = visitors.borrow_and_update();
            let time = if visitors.works { BACKGROUND.max(time) } else { time };
            (visitors.count > 0, visitors.since + time)
        };
        let idle = tokio::select! {
            _ = visitors.changed() => false,
            () = sleep_until(over.into()), if !busy => true,
        };
        if idle && process.close_if_idle() {
            return;
        }
    }
}

fn failure(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}

/// A directory only this user reads, for one process's files; gone with the value.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("ferrumbase-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the bootstrap has to say, in lines with the secret.
struct Words {
    secret: String,
    /// Takes the port it listens on, which comes first.
    port: Option<oneshot::Sender<u16>>,
    moves: Arc<Notify>,
    visitors: Arc<watch::Sender<Visitors>>,
}

impl Words {
    fn hear(&mut self, word: &str) {
        match word {
            "moves" => self.moves.notify_one(),
            "works" | "rests" => self.visitors.send_modify(|visitors| {
                visitors.works = word == "works";
                visitors.since = Instant::now();
            }),
            port => {
                let told = self.port.take().zip(port.parse().ok());
                let _ = told.map(|(tell, port)| tell.send(port));
            }
        }
    }
}

/// Repeats what a function prints in the server's own log, except for the bootstrap's words.
async fn log(function: String, output: impl AsyncRead + Unpin, mut words: Option<Words>) {
    /// One that prints without end must not fill the server's memory.
    const LONGEST: u64 = 16 * 1024;
    let mut output = BufReader::new(output);
    let mut line = vec![];
    while (&mut output).take(LONGEST).read_until(b'\n', &mut line).await.is_ok_and(|read| read > 0)
    {
        let text = String::from_utf8_lossy(&line);
        let mut text = text.trim_end();
        if let Some(words) = &mut words
            && let Some((before, word)) = text.split_once(&words.secret)
        {
            words.hear(word.trim());
            text = before;
        }
        if !text.is_empty() {
            tracing::info!(function, "{text}");
        }
        line.clear();
    }
}
