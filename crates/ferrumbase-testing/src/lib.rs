//! A backend on a disposable database, called without a network.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use ferrumbase::sqlx::{self, AssertSqlSafe, Connection, Executor, PgConnection};
use ferrumbase::{Config, Context, Ferrumbase, bootstrap, migrate};
use http_body_util::BodyExt;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::OnceCell;
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;

pub const JWT_SECRET: &str = "a-secret-for-tests-that-is-long-enough";
pub const PUBLISHABLE_KEY: &str = "sb_publishable_test";
pub const SECRET_KEY: &str = "sb_secret_test";

pub fn admin_url() -> Url {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL names a PostgreSQL superuser; see AGENTS.md");
    url.parse().expect("TEST_DATABASE_URL is a URL")
}

/// Dropped with the value.
pub struct Database {
    pub name: String,
    pub admin_url: String,
    /// As the authenticator.
    pub service_url: Url,
}

/// Names of databases by the migrations they have.
type Templates = HashMap<Option<PathBuf>, Arc<OnceCell<String>>>;
/// What tests get copies of: making one anew takes many times as long.
static TEMPLATES: LazyLock<Mutex<Templates>> = LazyLock::new(Mutex::default);

/// The number in the names of this process's databases. As long as it runs it holds the lock of that number, so whoever
/// comes next can tell what is left of others: a process ends before the last of its databases is dropped.
static RUN: LazyLock<u32> = LazyLock::new(|| {
    let run = Uuid::new_v4().as_fields().0;
    let (locked, locking) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        runtime.unwrap().block_on(async {
            let server = admin_url();
            let mut connection = PgConnection::connect(server.as_str()).await.unwrap();
            let lock = sqlx::query("select pg_advisory_lock($1)").bind(i64::from(run));
            lock.execute(&mut connection).await.unwrap();
            locked.send(()).unwrap();
            let left = "with left_over as materialized (
                  select datname::text as name, split_part(datname, '_', 2)::bigint as run from pg_database
                  where datname ~ '^(template|test)_[0-9]{1,10}_[0-9a-f]{32}$'
                ), ended as materialized (
                  select run from (select distinct run from left_over) runs where pg_try_advisory_lock(run)
                )
                select name from left_over join ended using (run) where run <> $1";
            let left = sqlx::query_scalar(left).bind(i64::from(run));
            let left: Vec<String> = left.fetch_all(&mut connection).await.unwrap();
            for name in left {
                let sql = AssertSqlSafe(format!("drop database if exists {name} with (force)"));
                // Whoever else is at it may be first, and what stays is the next one's.
                connection.execute(sqlx::raw_sql(sql)).await.ok();
            }
            std::future::pending::<()>().await;
        });
    });
    locking.recv().unwrap();
    run
});

/// Makes a database to copy, as nobody can once somebody is connected to it.
async fn template(migrations: Option<&Path>) -> String {
    let name = name("template");
    let [admin_url, service_url] = Database::urls(&name);
    run(self::admin_url().as_str(), &format!("create database {name}")).await;
    bootstrap(admin_url.as_str(), &service_url).await.unwrap();
    if let Some(directory) = migrations {
        migrate(admin_url.as_str(), directory).await.unwrap();
    }
    name
}

fn name(kind: &str) -> String {
    format!("{kind}_{}_{}", *RUN, Uuid::new_v4().simple())
}

impl Database {
    pub async fn empty() -> Self {
        Self::of("template1").await
    }

    pub async fn ready() -> Self {
        Self::with(None).await
    }

    /// With the migrations of a directory, which MUST stay as it is.
    pub async fn migrated(migrations: &Path) -> Self {
        Self::with(Some(migrations)).await
    }

    async fn with(migrations: Option<&Path>) -> Self {
        let made = {
            let mut templates = TEMPLATES.lock().unwrap();
            templates.entry(migrations.map(Path::to_owned)).or_default().clone()
        };
        Self::of(made.get_or_init(|| template(migrations)).await).await
    }

    async fn of(template: &str) -> Self {
        let name = name("test");
        let sql = format!("create database {name} template {template}");
        run(admin_url().as_str(), &sql).await;
        let [admin_url, service_url] = Self::urls(&name);
        Self { name, admin_url: admin_url.into(), service_url }
    }

    /// For the superuser, and for the authenticator.
    fn urls(name: &str) -> [Url; 2] {
        let mut admin_url = admin_url();
        admin_url.set_path(name);
        let mut service_url = admin_url.clone();
        service_url.set_username("authenticator").unwrap();
        service_url.set_password(Some("disposable")).unwrap();
        [admin_url, service_url]
    }

    pub async fn run(&self, sql: &str) {
        run(&self.admin_url, sql).await;
    }

    /// Until as many statements as `count` wait for what somebody else holds.
    pub async fn waited_for(&self, count: i64) {
        let waiting = "select count(*) from pg_stat_activity
                       where datname = current_database() and wait_event_type = 'Lock'";
        until(async || self.scalar(waiting).await.as_i64() >= Some(count)).await;
    }

    pub async fn scalar(&self, sql: &str) -> Value {
        let mut connection = PgConnection::connect(&self.admin_url).await.unwrap();
        let sql = AssertSqlSafe(format!("select to_jsonb(({sql}))"));
        let value: Option<Value> =
            sqlx::query_scalar(sql).fetch_one(&mut connection).await.unwrap();
        value.unwrap_or_default()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        // Even by force it is not dropped while anybody has a replication slot in it.
        let name = &self.name;
        let end = "select count(pg_terminate_backend(active_pid, 10000)) from pg_replication_slots where database";
        let sql =
            [format!("{end} = '{name}'"), format!("drop database if exists {name} with (force)")];
        let (connected, connecting) = std::sync::mpsc::channel();
        // The test's own runtime may be stopping, so this brings another.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            runtime.unwrap().block_on(async {
                let mut connection = PgConnection::connect(admin_url().as_str()).await.unwrap();
                connected.send(()).unwrap();
                for sql in sql {
                    run_on(&mut connection, &sql).await;
                }
            });
        });
        // Not until it is done: PostgreSQL waits for every login under way on the whole server, and one of the test's
        // own needs the thread this blocks. What the process ends too early for, the next run drops.
        let connected = connecting.recv();
        // A second panic would end the other tests too.
        assert!(connected.is_ok() || std::thread::panicking());
    }
}

/// Waits for something to be so, on however slow a machine.
pub async fn until(is_so: impl AsyncFn() -> bool) {
    let waiting = async {
        while !is_so().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(120), waiting).await.expect("it is so in time");
}

/// Runs statements on any database, outside a transaction.
pub async fn run(url: &str, sql: &str) {
    run_on(&mut PgConnection::connect(url).await.unwrap(), sql).await;
}

async fn run_on(connection: &mut PgConnection, sql: &str) {
    connection.execute(sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))).await.unwrap();
}

pub fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat/supabase/migrations")
}

pub struct App {
    pub database: Database,
    pub storage: TempDir,
    pub context: Context,
    router: Router,
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or_default()
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |value| value.to_str().unwrap())
    }
}

/// A request in the making; [`Call::send`] makes it.
pub struct Call<'a> {
    app: &'a App,
    request: axum::http::request::Builder,
    body: Body,
}

impl Call<'_> {
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.request = self.request.header(name, value);
        self
    }

    /// One that need not be text.
    pub fn header_value(mut self, name: &str, value: axum::http::HeaderValue) -> Self {
        self.request = self.request.header(name, value);
        self
    }

    pub fn key(self, key: &str) -> Self {
        self.header("apikey", key)
    }

    pub fn token(self, token: &str) -> Self {
        self.key(PUBLISHABLE_KEY).header("authorization", &format!("Bearer {token}"))
    }

    pub fn json(self, body: Value) -> Self {
        let mut call = self.header(header::CONTENT_TYPE.as_str(), "application/json");
        call.body = Body::from(body.to_string());
        call
    }

    pub fn body(mut self, body: impl Into<Body>) -> Self {
        self.body = body.into();
        self
    }

    pub async fn send(self) -> Answer {
        let request = self.request.body(self.body).unwrap();
        answer(self.app.router.clone(), request).await
    }

    /// An answer that has begun, and goes on while it is kept.
    pub async fn open(self) -> Body {
        let request = self.request.body(self.body).unwrap();
        self.app.router.clone().oneshot(request).await.unwrap().into_body()
    }

    /// What arrives of an answer that breaks off.
    pub async fn send_broken(self) -> Vec<u8> {
        let mut body = self.open().await;
        let mut arrived = vec![];
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else { return arrived };
            arrived.extend(frame.into_data().unwrap_or_default());
        }
        panic!("the answer is whole");
    }
}

pub async fn answer(router: Router, request: Request<Body>) -> Answer {
    let (parts, body) = router.oneshot(request).await.unwrap().into_parts();
    Answer {
        status: parts.status,
        headers: parts.headers,
        bytes: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}

impl App {
    pub async fn start() -> Self {
        Self::with(|_| {}, |app| app).await
    }

    /// With the fixture's schema, `configure`d and with the handlers `extend` mounts.
    pub async fn with(
        configure: impl FnOnce(&mut Config),
        extend: impl FnOnce(Ferrumbase) -> Ferrumbase,
    ) -> Self {
        Self::on(&fixture(), configure, extend).await
    }

    /// As [`App::with`], on an application's own schema. See [`Database::migrated`].
    pub async fn on(
        migrations: &Path,
        configure: impl FnOnce(&mut Config),
        extend: impl FnOnce(Ferrumbase) -> Ferrumbase,
    ) -> Self {
        let database = Database::migrated(migrations).await;
        let storage = TempDir::new().unwrap();
        let mut config = config(database.service_url.as_str());
        config.storage_dir = storage.path().into();
        configure(&mut config);
        let app = extend(Ferrumbase::new(config).unwrap());
        Self { context: app.context().clone(), router: app.router(), database, storage }
    }

    pub fn call(&self, method: &str, path: &str) -> Call<'_> {
        Call {
            app: self,
            request: Request::builder().method(method).uri(path),
            body: Body::empty(),
        }
    }

    /// A user, and a session for them.
    pub async fn user(&self) -> (String, String) {
        let id = Uuid::new_v4().to_string();
        self.database.run(&format!("insert into auth.users (id) values ('{id}')")).await;
        let token = sign(json!({ "sub": id, "role": "authenticated" }));
        (id, token)
    }
}

pub fn config(database_url: &str) -> Config {
    Config::new(database_url, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY).unwrap()
}

pub fn sign(mut claims: Value) -> String {
    if claims.get("exp").is_none() {
        claims["exp"] = json!(chrono::Utc::now().timestamp() + 600);
    }
    let key = EncodingKey::from_secret(JWT_SECRET.as_bytes());
    encode(&Header::default(), &claims, &key).unwrap()
}
