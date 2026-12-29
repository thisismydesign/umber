//! The binary itself, as an operator runs it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const SECRETS: [(&str, &str); 3] = [
    ("UMBER_JWT_SECRET", "a-secret-for-tests-that-is-long-enough"),
    ("UMBER_PUBLISHABLE_KEYS", "sb_publishable_test"),
    ("UMBER_SECRET_KEYS", "sb_secret_test"),
];

fn umber(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_umber"));
    command
        .args(arguments)
        .env_remove("DATABASE_URL")
        .env_remove("ADMIN_DATABASE_URL")
        .env_remove("MALLOC_TRIM_THRESHOLD_")
        .env_remove("UMBER_RESTARTED")
        .env("UMBER_LISTEN", "127.0.0.1:0");
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into()
}

fn failure(arguments: &[&str], variables: &[(&str, &str)]) -> String {
    let mut command = umber(arguments);
    let output = command.envs(variables.iter().copied()).output().unwrap();
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stderr).into()
}

#[test]
fn explains_itself() {
    let help = umber(&["--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage: umber"));
    assert!(failure(&["nonsense"], &[]).contains("Usage: umber"));
}

#[test]
fn makes_keys_that_differ_each_time() {
    let keys = || stdout(&umber(&["keys"]).output().unwrap());
    let (one, two) = (keys(), keys());
    assert_ne!(one, two);
    assert!(one.contains("\nUMBER_PUBLISHABLE_KEYS=sb_publishable_"));
    assert!(one.contains("\nUMBER_SECRET_KEYS=sb_secret_"));
    assert!(one.contains("\nUMBER_S3_SECRET_ACCESS_KEY="));
    let signing = stdout(&umber(&["keys", "signing"]).output().unwrap());
    assert!(signing.contains(r#""alg": "ES256""#));
}

#[test]
fn says_what_it_is_missing() {
    let url = ("ADMIN_DATABASE_URL", "postgres://nobody@127.0.0.1:1/none");
    assert!(failure(&["migrate"], &[]).contains("ADMIN_DATABASE_URL is required"));
    let types = ["gen", "types", "typescript"];
    assert!(failure(&types, &[]).contains("ADMIN_DATABASE_URL is required"));
    let swift = ["gen", "types", "swift", "--swift-access-control", "open"];
    assert!(failure(&swift, &[]).contains("expects one of \"internal\""));
    assert!(failure(&["gen", "types", "dart"], &[]).contains("Usage: "));
    assert!(failure(&["gen", "types", "go", "--schema"], &[]).contains("Usage: "));
    assert!(failure(&["migrate"], &[url]).contains("DATABASE_URL is required"));
    assert!(failure(&["migrate"], &[url, ("DATABASE_URL", "x")]).contains("DATABASE_URL"));
    let unreachable = [url, ("DATABASE_URL", url.1)];
    assert!(failure(&["migrate"], &unreachable).contains("database: "));
    assert!(failure(&["serve"], &[]).contains("DATABASE_URL is required"));
    let odd = ("ADMIN_DATABASE_URL", "postgres://127.0.0.1/none?sslmode=pigeon");
    let refused = failure(&["migrate"], &[odd, ("DATABASE_URL", url.1)]);
    assert!(refused.contains("want postgres://") && !refused.contains("pigeon"), "{refused}");
    let mut serving = SECRETS.to_vec();
    serving.push(("DATABASE_URL", odd.1));
    let refused = failure(&["serve"], &serving);
    assert!(refused.contains("want postgres://") && !refused.contains("pigeon"), "{refused}");
    let mut taken = SECRETS.to_vec();
    taken.extend([("DATABASE_URL", url.1), ("UMBER_LISTEN", "nowhere")]);
    assert!(failure(&["serve"], &taken).contains("cannot listen where UMBER_LISTEN says"));
    taken.push(("UMBER_FUNCTIONS_TIMEOUT", "5"));
    assert!(failure(&["serve"], &taken).contains("UMBER_FUNCTIONS_TIMEOUT: not a variable"));
}

#[test]
fn prepares_a_database_and_serves_it_until_told_to_stop() {
    let admin = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL; see AGENTS.md");
    let (server, _) = admin.rsplit_once('/').unwrap();
    let database = format!("cli_{}", std::process::id());
    let query = |sql: &str| {
        let psql = Command::new("psql").args([&admin, "-qc", sql]).status();
        assert!(psql.unwrap().success());
    };
    query(&format!("create database {database}"));
    let own = format!("{server}/{database}");
    let query_own = |sql: &str| {
        let arguments = [&own, "-qXv", "ON_ERROR_STOP=1", "-o", "/dev/null", "-c", sql];
        let psql = Command::new("psql").args(arguments).status();
        assert!(psql.unwrap().success());
    };
    let (_, host) = own.split_once('@').unwrap();
    let service = format!("postgres://authenticator:disposable@{host}");
    let urls = [("ADMIN_DATABASE_URL", &own), ("DATABASE_URL", &service)];
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compat/supabase/migrations");
    let migrate = |arguments: &[&str]| {
        let output = umber(arguments).envs(urls).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        stdout(&output)
    };
    assert_eq!(migrate(&["migrate"]), "The database is ready\n");
    assert!(migrate(&["migrate", fixture]).contains("Applied 20260101000000_fixture"));
    let more = tempfile::TempDir::new().unwrap();
    std::fs::write(more.path().join("20270101000000_more.sql"), "create extension pg_graphql;")
        .unwrap();
    let without = migrate(&["migrate", more.path().to_str().unwrap()]);
    let expected = "Applied 20270101000000_more\n  without extension pg_graphql, whose work this server does\n";
    assert!(without.ends_with(expected), "{without}");
    let types = |arguments: &[&str]| migrate(&[&["gen", "types"], arguments].concat());
    assert!(types(&["typescript"]).contains("\n  \"public\": {"));
    let swift = types(&["swift", "--swift-access-control", "public", "-s", "auth"]);
    assert!(swift.contains("\npublic enum AuthSchema {"));
    let named = types(&["typescript", "--schema", "storage, net", "--schema", "auth"]);
    assert!(["storage", "auth"].iter().all(|each| named.contains(&format!("\"{each}\": {{"))));
    assert!(!named.contains("\n  \"public\": {"));

    let mut serving = umber(&["serve"]);
    serving.envs(urls).envs(SECRETS).env("UMBER_SHUTDOWN_GRACE", "1").stdout(Stdio::piped());
    let mut serving = serving.spawn().unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(serving.stdout.take().unwrap());
    output.read_line(&mut line).unwrap();
    let address = line.trim().strip_prefix("Listening on http://").unwrap();
    // Read by the allocator at start, so it took a second one.
    assert!(about(&serving, "environ").contains("\0MALLOC_TRIM_THRESHOLD_=131072"));

    let mut connection = TcpStream::connect(address).unwrap();
    connection.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    connection.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");

    let mut socket = TcpStream::connect(address).unwrap();
    let request = "GET /realtime/v1/websocket?apikey=sb_publishable_test HTTP/1.1\r\nHost: x\r\n\
                   Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    socket.write_all(request.as_bytes()).unwrap();
    let mut start = [0; 12];
    socket.read_exact(&mut start).unwrap();
    assert_eq!(&start, b"HTTP/1.1 101");

    // Never finishes its request, and must not keep the server from ending.
    let mut dawdler = TcpStream::connect(address).unwrap();
    dawdler.write_all(b"GET /healthz HTTP/1.1\r\nHost: ").unwrap();
    std::thread::sleep(Duration::from_millis(100));

    // A job under way ends as it should, and says so.
    let job = "select cron.schedule('slow', '1 seconds', 'select pg_sleep(0.6)')";
    query_own(job);
    let running = "do $$ begin
      for i in 1..100 loop
        perform pg_sleep(0.05);
        if exists (select from cron.job_run_details where status = 'running') then return; end if;
        commit;
      end loop;
      raise 'no job runs';
    end $$";
    query_own(running);

    let stop = Command::new("kill").arg(serving.id().to_string()).status();
    assert!(stop.unwrap().success());
    let since = Instant::now();
    assert!(serving.wait().unwrap().success());
    assert!(since.elapsed() < Duration::from_secs(10));
    // Its last word is a WebSocket's close frame: going away.
    let mut rest = vec![];
    socket.read_to_end(&mut rest).unwrap();
    let closing = [&[0x88, 24, 0x03, 0xe9][..], b"Realtime is restarting"].concat();
    assert!(rest.ends_with(&closing), "{rest:?}");
    let ended = "do $$ begin
      assert (select bool_and(status = 'succeeded') from cron.job_run_details);
    end $$";
    query_own(ended);
    query(&format!("drop database {database} with (force)"));
}

const FUNCTION: &str = r#"
const url = (request) => new URL(request.url);
Deno.serve(async (request) => {
  if (request.headers.has("upgrade")) {
    const { socket, response } = Deno.upgradeWebSocket(request);
    socket.onmessage = ({ data }) => socket.send(`echo ${data}`);
    return response;
  }
  const server = url(request).searchParams.get("ask");
  if (server) {
    const ask = async () => {
      await new Promise((done) => setTimeout(done, 700));
      const answer = await fetch(`http://${server}/auth/v1/health`);
      return `asked ${answer.status}`;
    };
    EdgeRuntime.waitUntil(ask().then((said) => ask().then(() => console.log("background", said))));
    return new Response(await ask());
  }
  const seconds = Number(url(request).searchParams.get("busy"));
  addEventListener("beforeunload", () => console.log("told to stop"));
  EdgeRuntime.waitUntil(
    new Promise((done) => setTimeout(done, seconds * 1000)).then(() => console.log("done")),
  );
  return new Response(String(Deno.pid));
});
"#;

/// A server of one function, its log and its address.
struct Serving {
    process: Child,
    address: String,
    log: std::path::PathBuf,
    _project: tempfile::TempDir,
}

impl Serving {
    fn start() -> Self {
        let project = tempfile::tempdir().unwrap();
        let directory = project.path().join("functions");
        std::fs::create_dir_all(directory.join("work")).unwrap();
        std::fs::write(directory.join("work/index.ts"), FUNCTION).unwrap();
        let configuration = "[functions.work]\nverify_jwt = false\n";
        std::fs::write(project.path().join("config.toml"), configuration).unwrap();
        let deno = Command::new("deno").args(["eval", "console.log(Deno.execPath())"]).output();
        let log = project.path().join("log");
        let mut process = umber(&["serve"])
            .envs(SECRETS)
            .env("DATABASE_URL", "postgres://nobody@127.0.0.1:1/none")
            .env("UMBER_FUNCTIONS_DIR", &directory)
            .env("UMBER_SHUTDOWN_GRACE", "3")
            .env("UMBER_DENO", stdout(&deno.unwrap()).trim())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let address = line.trim().strip_prefix("Listening on http://").unwrap().to_owned();
        Self { process, address, log, _project: project }
    }

    fn connect(&self, path: &str, headers: &str) -> TcpStream {
        let mut connection = TcpStream::connect(&self.address).unwrap();
        let request = format!("GET /functions/v1/work{path} HTTP/1.1\r\nHost: x\r\n{headers}\r\n");
        connection.write_all(request.as_bytes()).unwrap();
        connection
    }

    /// The process that answers.
    fn worker(&self, path: &str) -> String {
        let mut answer = String::new();
        self.connect(path, "Connection: close\r\n").read_to_string(&mut answer).unwrap();
        answer.rsplit("\r\n\r\n").next().unwrap().to_owned()
    }

    /// Sends the server a signal, and returns its log once it has gone.
    fn end(mut self, signal: &str) -> String {
        signal_to(signal, &self.process.id().to_string());
        self.process.wait().unwrap();
        std::fs::read_to_string(self.log).unwrap()
    }
}

fn signal_to(signal: &str, process: &str) -> bool {
    Command::new("kill").args([signal, process]).output().unwrap().status.success()
}

fn is_gone_soon(process: &str) -> bool {
    let running = || signal_to("-0", process);
    (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        !running()
    })
}

#[test]
fn carries_a_websocket_to_a_function() {
    let server = Serving::start();
    let handshake = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    let mut socket = BufReader::new(server.connect("", handshake));
    let mut line = String::new();
    socket.read_line(&mut line).unwrap();
    assert_eq!(line, "HTTP/1.1 101 Switching Protocols\r\n");
    while line != "\r\n" {
        line.clear();
        socket.read_line(&mut line).unwrap();
    }
    // One frame with four letters of text, masked with nothing.
    socket.get_mut().write_all(b"\x81\x84\0\0\0\0this").unwrap();
    let mut echo = [0; 11];
    socket.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"\x81\x09echo this");
    drop(socket);
    std::thread::sleep(Duration::from_millis(200));
    // One left open does not hold the server up.
    let mut open = server.connect("", handshake);
    open.read_exact(&mut [0; 12]).unwrap();
    let since = Instant::now();
    server.end("-TERM");
    assert!(since.elapsed() < Duration::from_secs(2));
}

#[test]
fn lets_functions_finish_but_not_forever() {
    let server = Serving::start();
    server.worker("?busy=1");
    let log = server.end("-TERM");
    assert!(log.contains("told to stop") && log.contains("done"), "{log}");
    let server = Serving::start();
    let worker = server.worker("?busy=100");
    // Ends no sooner than the function does, and neither has more time for that.
    let mut dawdler = TcpStream::connect(&server.address).unwrap();
    dawdler.write_all(b"GET /healthz HTTP/1.1\r\nHost: ").unwrap();
    let since = Instant::now();
    let log = server.end("-TERM");
    assert!((2..5).contains(&since.elapsed().as_secs()), "{:?}", since.elapsed());
    assert!(log.contains("stopped before it was done"), "{log}");
    assert!(is_gone_soon(&worker));
}

#[test]
fn answers_functions_while_it_stops() {
    let server = Serving::start();
    let mut asking = server.connect(&format!("?ask={}", server.address), "Connection: close\r\n");
    std::thread::sleep(Duration::from_millis(400));
    signal_to("-TERM", &server.process.id().to_string());
    std::thread::sleep(Duration::from_millis(100));
    assert!(server.worker("?busy=0").contains("SERVER_STOPPING"));
    let mut answer = String::new();
    asking.read_to_string(&mut answer).unwrap();
    assert!(answer.ends_with("asked 200"), "{answer}");
    let log = server.end("-0");
    assert!(log.contains("background asked 200"), "{log}");
}

#[test]
fn leaves_no_function_behind_when_it_is_killed() {
    let server = Serving::start();
    let worker = server.worker("?busy=0");
    assert!(signal_to("-0", &worker));
    server.end("-KILL");
    assert!(is_gone_soon(&worker));
}

/// What Linux says of a process.
fn about(process: &Child, what: &str) -> String {
    let said = std::fs::read(format!("/proc/{}/{what}", process.id())).unwrap();
    String::from_utf8_lossy(&said).into()
}

/// Serves, with no database behind it, until it says so; then stops it and returns what it was like and what it said.
fn once_serving(mut command: Command) -> (String, String, String) {
    let nobody = ("DATABASE_URL", "postgres://nobody@127.0.0.1:1/none");
    command.envs([nobody]).envs(SECRETS).env("UMBER_LISTEN", "127.0.0.1:0");
    let mut serving = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(serving.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.starts_with("Listening on"), "{line}");
    let (status, environment) = (about(&serving, "status"), about(&serving, "environ"));
    let stop = Command::new("kill").arg(serving.id().to_string()).status();
    assert!(stop.unwrap().success());
    let output = serving.wait_with_output().unwrap();
    assert!(output.status.success());
    (status, environment, String::from_utf8_lossy(&output.stderr).into())
}

#[test]
fn starts_again_no_more_than_once() {
    // As when the loader has taken the setting away.
    let mut again = umber(&["serve"]);
    again.env("UMBER_RESTARTED", "1");
    let (_, environment, said) = once_serving(again);
    assert!(!environment.contains("MALLOC_TRIM_THRESHOLD_"));
    assert!(!said.contains("cannot start again"));
}

#[test]
fn serves_all_the_same_when_it_cannot_start_again() {
    // Its file is gone by the time it looks.
    let program = format!("{}.{}", env!("CARGO_BIN_EXE_umber"), std::process::id());
    std::fs::hard_link(env!("CARGO_BIN_EXE_umber"), &program).unwrap();
    let mut orphan = Command::new("sh");
    orphan.args(["-c", "exec 3<\"$0\"; rm \"$0\"; exec /proc/self/fd/3 serve", &program]);
    orphan.env_remove("MALLOC_TRIM_THRESHOLD_").env_remove("UMBER_RESTARTED");
    let (status, _, said) = once_serving(orphan);
    assert!(said.contains("cannot start again"), "{said}");
    // SIGPIPE, the thirteenth, is caught or ignored; as `exec` left it, it would end the process.
    let set = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name)).unwrap();
        u64::from_str_radix(line.trim(), 16).unwrap()
    };
    assert_ne!((set("SigIgn:") | set("SigCgt:")) & (1 << 12), 0);
}
