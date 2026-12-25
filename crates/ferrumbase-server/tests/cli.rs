//! The binary itself, as an operator runs it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const SECRETS: [(&str, &str); 3] = [
    ("FERRUMBASE_JWT_SECRET", "a-secret-for-tests-that-is-long-enough"),
    ("FERRUMBASE_PUBLISHABLE_KEYS", "sb_publishable_test"),
    ("FERRUMBASE_SECRET_KEYS", "sb_secret_test"),
];

fn ferrumbase(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferrumbase"));
    command
        .args(arguments)
        .env_remove("DATABASE_URL")
        .env_remove("ADMIN_DATABASE_URL")
        .env("FERRUMBASE_LISTEN", "127.0.0.1:0");
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into()
}

fn failure(arguments: &[&str], variables: &[(&str, &str)]) -> String {
    let mut command = ferrumbase(arguments);
    let output = command.envs(variables.iter().copied()).output().unwrap();
    assert!(!output.status.success());
    String::from_utf8_lossy(&output.stderr).into()
}

#[test]
fn explains_itself() {
    let help = ferrumbase(&["--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(stdout(&help).contains("Usage: ferrumbase"));
    assert!(failure(&["nonsense"], &[]).contains("Usage: ferrumbase"));
}

#[test]
fn makes_keys_that_differ_each_time() {
    let keys = || stdout(&ferrumbase(&["keys"]).output().unwrap());
    let (one, two) = (keys(), keys());
    assert_ne!(one, two);
    assert!(one.contains("\nFERRUMBASE_PUBLISHABLE_KEYS=sb_publishable_"));
    assert!(one.contains("\nFERRUMBASE_SECRET_KEYS=sb_secret_"));
}

#[test]
fn says_what_it_is_missing() {
    let url = ("ADMIN_DATABASE_URL", "postgres://nobody@127.0.0.1:1/none");
    assert!(failure(&["migrate"], &[]).contains("ADMIN_DATABASE_URL is required"));
    assert!(failure(&["migrate"], &[url]).contains("DATABASE_URL is required"));
    assert!(failure(&["migrate"], &[url, ("DATABASE_URL", "x")]).contains("DATABASE_URL"));
    let unreachable = [url, ("DATABASE_URL", url.1)];
    assert!(failure(&["migrate"], &unreachable).contains("database: "));
    assert!(failure(&["serve"], &[]).contains("DATABASE_URL is required"));
    let mut taken = SECRETS.to_vec();
    taken.extend([("DATABASE_URL", url.1), ("FERRUMBASE_LISTEN", "nowhere")]);
    assert!(failure(&["serve"], &taken).contains("cannot listen on nowhere"));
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
    let (_, host) = own.split_once('@').unwrap();
    let service = format!("postgres://authenticator:disposable@{host}");
    let urls = [("ADMIN_DATABASE_URL", &own), ("DATABASE_URL", &service)];
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compat/supabase/migrations");
    let migrate = |arguments: &[&str]| {
        let output = ferrumbase(arguments).envs(urls).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        stdout(&output)
    };
    assert_eq!(migrate(&["migrate"]), "The database is ready\n");
    assert!(migrate(&["migrate", fixture]).contains("Applied 20260101000000_fixture"));

    let mut serving = ferrumbase(&["serve"]);
    serving.envs(urls).envs(SECRETS).env("FERRUMBASE_SHUTDOWN_GRACE", "1").stdout(Stdio::piped());
    let mut serving = serving.spawn().unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(serving.stdout.take().unwrap());
    output.read_line(&mut line).unwrap();
    let address = line.trim().strip_prefix("Listening on http://").unwrap();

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
    query(&format!("drop database {database} with (force)"));
}
