use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrumbase::sqlx::{self, AssertSqlSafe, Connection, PgConnection};
use ferrumbase::{Caller, EncryptionKeys, Ferrumbase, bootstrap, migrate, migrate_with};
use ferrumbase_testing::{App, Database, SECRET_KEY, config};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const OLD: &str = "the old.one=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const NEW: &str = "new=Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA";

async fn app(keys: &str) -> App {
    let keys = EncryptionKeys::parse(keys).unwrap();
    App::with(|config| config.encryption_keys = keys, |app| app).await
}

/// What `sql` says to `role` on a connection of the server's.
async fn ask(app: &App, role: Caller, sql: &str) -> Result<Value, String> {
    let mut tx = app.context.begin(&role).await.unwrap();
    let sql = AssertSqlSafe(format!("select to_jsonb(({sql}))"));
    let said = sqlx::query_scalar::<_, Option<Value>>(sql).fetch_one(&mut *tx).await;
    let said = said.map_err(|error| error.as_database_error().unwrap().message().to_owned())?;
    tx.commit().await.unwrap();
    Ok(said.unwrap_or_default())
}

const READ: &str = "select decrypted_secret from vault.decrypted_secrets where name = 'a'";
const KEEP: &str = "select vault.create_secret('s3cret', 'a')";

#[tokio::test]
async fn keeps_nothing_without_a_key() {
    let app = App::start().await;
    let shut = "the vault is shut: this connection has no key";
    assert_eq!(ask(&app, Caller::service(), KEEP).await.unwrap_err(), shut);
    let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let plain = "insert into vault.secrets (secret) values ('s3cret')";
    let refused = sqlx::raw_sql(plain).execute(&mut admin).await.unwrap_err().to_string();
    assert!(refused.contains("use_vault_create_secret"), "{refused}");
    assert_eq!(app.database.scalar("select count(*) from vault.secrets").await, json!(0));
}

#[tokio::test]
async fn opens_for_who_may_and_with_the_key_only() {
    let app = app(OLD).await;
    ask(&app, Caller::service(), KEEP).await.unwrap();
    assert_eq!(ask(&app, Caller::service(), READ).await, Ok(json!("s3cret")));
    for role in [Caller::anon(), Caller::from_claims(json!({ "role": "authenticated" }))] {
        for sql in [READ, KEEP, "select vault._key()"] {
            let refused = ask(&app, role.clone(), sql).await.unwrap_err();
            // The schema's, or where the connection knows the statement from somebody who may, that of what is in it.
            assert!(refused.starts_with("permission denied for "), "{refused}");
        }
    }
    // The database by itself, as in a backup, has neither the secret nor what opens it.
    let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let shut = sqlx::raw_sql(READ).execute(&mut admin).await.unwrap_err().to_string();
    assert!(shut.contains("the vault is shut"), "{shut}");
    let row = app.database.scalar("select it from vault.secrets it").await.to_string();
    assert!(!row.contains("s3cret") && row.contains("v1."), "{row}");
    let settings =
        "select count(*) from pg_db_role_setting, unnest(setconfig) it where it like '%vault%'";
    assert_eq!(app.database.scalar(settings).await, json!(0));

    let empty = "select vault.update_secret(id, '') from vault.secrets";
    ask(&app, Caller::service(), empty).await.unwrap();
    assert_eq!(ask(&app, Caller::service(), READ).await, Ok(json!("")));
    let none = "select vault.create_secret(null)";
    assert!(ask(&app, Caller::service(), none).await.unwrap_err().contains("null value"));
}

#[tokio::test]
async fn opens_for_the_login_that_runs_sql_over_http() {
    let configure = |config: &mut ferrumbase::Config| {
        config.encryption_keys = EncryptionKeys::parse(OLD).unwrap();
        let mut url = ferrumbase_testing::admin_url();
        url.set_path(config.database_url.path());
        config.meta_database_url = Some(url);
    };
    let app = App::with(configure, |app| app).await;
    let query = format!("{KEEP}; {READ}");
    let call = app.call("POST", "/pg/query").key(SECRET_KEY).json(json!({ "query": query }));
    assert_eq!(call.send().await.json(), json!([{ "decrypted_secret": "s3cret" }]));
}

/// Between a server and its database: what the server said on each connection.
async fn listen_in(to: &Database) -> (url::Url, Arc<Mutex<Vec<Vec<u8>>>>) {
    let between = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut url = to.service_url.clone();
    url.set_port(Some(between.local_addr().unwrap().port())).unwrap();
    let there = to.service_url.socket_addrs(|| Some(5432)).unwrap();
    let heard = Arc::new(Mutex::new(vec![]));
    let all = heard.clone();
    tokio::spawn(async move {
        loop {
            let (here, _) = between.accept().await.unwrap();
            let there = TcpStream::connect(&there[..]).await.unwrap();
            let (mut said, mut back) = here.into_split();
            let (mut answers, mut on) = there.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut answers, &mut back).await });
            let index = {
                let mut all = all.lock().unwrap();
                all.push(vec![]);
                all.len() - 1
            };
            let all = all.clone();
            tokio::spawn(async move {
                let mut some = [0; 4096];
                while let Ok(length @ 1..) = said.read(&mut some).await {
                    all.lock().unwrap()[index].extend(&some[..length]);
                    on.write_all(&some[..length]).await.unwrap();
                }
            });
        }
    });
    (url, heard)
}

/// PostgreSQL logs statements, values and options if it is told to, and a pooler what options it does not know.
#[tokio::test]
async fn says_the_key_where_nothing_is_logged() {
    let database = Database::ready().await;
    let (url, heard) = listen_in(&database).await;
    let mut config = config(url.as_str());
    config.encryption_keys = EncryptionKeys::parse(OLD).unwrap();
    let key = config.encryption_keys.for_vault();
    let server = Ferrumbase::new(config).unwrap();
    let job = "create table seen (it text); select cron.schedule('see', '1 seconds', $$
      insert into seen select decrypted_secret from vault.decrypted_secrets $$)";
    database.run(job).await;
    let mut tx = server.context().begin(&Caller::service()).await.unwrap();
    sqlx::raw_sql(KEEP).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    while database.scalar("select count(*) from seen").await == json!(0) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let has = |bytes: &[u8]| bytes.windows(key.len()).any(|some| some == key.as_bytes());
    let mut given = 0;
    for said in heard.lock().unwrap().iter() {
        let mut rest = &said[..];
        let mut begun = false;
        while rest.len() > 5 {
            // What comes before the start is a request for encryption, of eight bytes. Neither has a letter in front.
            let kind = if begun { rest[0] } else { 0 };
            let from = usize::from(begun);
            let length = u32::from_be_bytes(rest[from..from + 4].try_into().unwrap()) as usize;
            let (message, after) = rest.split_at((from + length).min(rest.len()));
            begun |= length != 8;
            if has(message) {
                assert_eq!(char::from(kind), 'd', "{}", String::from_utf8_lossy(message));
                given += 1;
            }
            rest = after;
        }
    }
    // Over a pool's connection, and over the job's.
    assert!(given >= 2, "{given}");
    assert_eq!(database.scalar("select count(*) from vault._keys").await, json!(0));
}

#[tokio::test]
async fn gives_each_the_key_whatever_the_last_did_with_it() {
    let configure = |config: &mut ferrumbase::Config| {
        config.encryption_keys = EncryptionKeys::parse(OLD).unwrap();
        config.max_connections = 1;
    };
    let app = App::with(configure, |app| app).await;
    ask(&app, Caller::service(), KEEP).await.unwrap();
    for spoil in [
        "set_config('ferrumbase.vault_keys', 'other=00', false)",
        "set_config('ferrumbase.vault_keys', '', false)",
        "set_config('search_path', 'nowhere', false)",
    ] {
        ask(&app, Caller::anon(), spoil).await.unwrap();
        assert_eq!(ask(&app, Caller::service(), READ).await, Ok(json!("s3cret")), "{spoil}");
    }
}

#[tokio::test]
async fn keeps_nothing_else_from_working() {
    let database = Database::ready().await;
    database.run("drop table vault._keys").await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    let on = |keys: &str| {
        let mut config = config(database.service_url.as_str());
        config.encryption_keys = EncryptionKeys::parse(keys).unwrap();
        Ferrumbase::new(config).unwrap()
    };
    let said = async |server: &Ferrumbase, sql: &'static str| {
        let mut tx = server.context().begin(&Caller::service()).await.unwrap();
        sqlx::query_scalar::<_, String>(sql).fetch_one(&mut *tx).await
    };
    let mut tx = on(OLD).context().begin(&Caller::service()).await.unwrap();
    sqlx::raw_sql(KEEP).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    // As managed ones become when the disk is full.
    database
        .run(
            "do $$ begin
               execute format('alter database %I set default_transaction_read_only = on', current_database());
             end $$",
        )
        .await;
    let server = on(OLD);
    assert_eq!(said(&server, READ).await.unwrap(), "s3cret");
    let read_only = "select current_setting('transaction_read_only')";
    assert_eq!(said(&server, read_only).await.unwrap(), "on");
    // The key is not kept where triggers are off, as for an import.
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    let writes = "set default_transaction_read_only = off; set session_replication_role = replica";
    sqlx::raw_sql(writes).execute(&mut admin).await.unwrap();
    let import = "insert into vault._keys values ('a=00')";
    sqlx::raw_sql(import).execute(&mut admin).await.unwrap();
    assert_eq!(database.scalar("select count(*) from vault._keys").await, json!(0));

    let broken = "create or replace function vault._take_keys() returns trigger language plpgsql
        as 'begin raise ''broken''; end'";
    sqlx::raw_sql(broken).execute(&mut admin).await.unwrap();
    let server = on(OLD);
    assert_eq!(said(&server, "select 'served'").await.unwrap(), "served");
    let shut = said(&server, READ).await.unwrap_err().to_string();
    assert!(shut.contains("the vault is shut"), "{shut}");
}

/// Moving it could break what the application calls.
#[tokio::test]
async fn is_there_when_what_it_needs_is_elsewhere() {
    let database = Database::empty().await;
    database.run("create extension pgcrypto schema public").await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    let mut config = config(database.service_url.as_str());
    config.encryption_keys = EncryptionKeys::parse(OLD).unwrap();
    let server = Ferrumbase::new(config).unwrap();
    let keep = async || {
        let mut tx = server.context().begin(&Caller::service()).await.unwrap();
        sqlx::raw_sql(KEEP).execute(&mut *tx).await.map(drop)
    };
    assert!(keep().await.unwrap_err().to_string().contains("extensions.gen_random_bytes"));
    database.run("alter extension pgcrypto set schema extensions").await;
    keep().await.unwrap();
}

#[tokio::test]
async fn notices_what_was_changed_or_moved() {
    let app = app(OLD).await;
    ask(&app, Caller::service(), KEEP).await.unwrap();
    ask(&app, Caller::service(), "select vault.create_secret('other', 'b')").await.unwrap();
    let of = |name: &str| format!("(select {{}} from vault.secrets where name = '{name}')");
    let row = |column: &str| of("b").replace("{}", column);
    let changed =
        "the vault has a secret that was changed, moved to another row or sealed with another key";
    for change in [
        format!("secret = {}, nonce = {}", row("secret"), row("nonce")),
        "nonce = decode(repeat('00', 16), 'hex')".into(),
        "secret = overlay(secret placing case substr(secret, 60, 1) when 'A' then 'B' else 'A' end from 60)".into(),
        "nonce = null".into(),
        // The first block of what is sealed, taken for the end of the nonce.
        r"nonce = nonce || substr(decode(split_part(secret, '.', 2), 'base64'), 33, 16),
          secret = 'v1.' || translate(encode(substr(decode(split_part(secret, '.', 2), 'base64'), 1, 32), 'base64'), E'\n', '')
            || substring(secret from '^v1\.[^.]*(\..*)$')".into(),
    ] {
        let before = "create temp table before as select * from vault.secrets where name = 'a'";
        let change = format!("{before}; update vault.secrets set {change} where name = 'a'");
        let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(change.clone())).execute(&mut admin).await.unwrap();
        assert_eq!(ask(&app, Caller::service(), READ).await.unwrap_err(), changed, "{change}");
        let back = "update vault.secrets it set secret = before.secret, nonce = before.nonce from before
          where it.id = before.id";
        sqlx::raw_sql(back).execute(&mut admin).await.unwrap();
    }
    assert_eq!(ask(&app, Caller::service(), READ).await, Ok(json!("s3cret")));
}

#[tokio::test]
async fn follows_a_change_of_keys() {
    let app = app(OLD).await;
    ask(&app, Caller::service(), KEEP).await.unwrap();
    let on = |keys: &str| {
        let mut config = config(app.database.service_url.as_str());
        config.encryption_keys = EncryptionKeys::parse(keys).unwrap();
        Ferrumbase::new(config).unwrap()
    };
    let said = async |server: &Ferrumbase, sql: &'static str| {
        let mut tx = server.context().begin(&Caller::service()).await.unwrap();
        let said = sqlx::query_scalar::<_, String>(sql).fetch_one(&mut *tx).await;
        let said = said.map_err(|error| error.as_database_error().unwrap().message().to_owned());
        tx.commit().await.unwrap();
        said
    };
    let both = on(&format!("{NEW}, {OLD}"));
    assert_eq!(said(&both, READ).await.unwrap(), "s3cret");
    let anew = "select vault.update_secret(id, 'fresh')::text from vault.secrets";
    let without = on(NEW);
    let lacks = "the vault has a secret sealed with the key \"the old.one\", which FERRUMBASE_ENCRYPTION_KEYS does not have";
    assert_eq!(said(&without, READ).await.unwrap_err(), lacks);
    said(&both, anew).await.unwrap();
    assert_eq!(said(&without, READ).await.unwrap(), "fresh");
}

#[tokio::test]
async fn opens_for_jobs_and_migrations() {
    let app = app(OLD).await;
    let directory = TempDir::new().unwrap();
    let sql = "create table seen (it text); select vault.create_secret('s3cret', 'a');
      select cron.schedule('see', '1 seconds', $$
        insert into seen select decrypted_secret from vault.decrypted_secrets $$);";
    fs::write(directory.path().join("1_secret.sql"), sql).unwrap();
    let url = &app.database.admin_url;
    let shut = migrate(url, directory.path()).await.unwrap_err().to_string();
    assert!(shut.contains("the vault is shut"), "{shut}");
    let keys = EncryptionKeys::parse(OLD).unwrap();
    migrate_with(&keys, url, directory.path()).await.unwrap();
    for _ in 0..100 {
        if app.database.scalar("select it from seen limit 1").await == "s3cret" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the job saw nothing");
}

#[tokio::test]
async fn takes_the_place_of_one_that_kept_nothing() {
    let database = Database::empty().await;
    database
        .run(
            "create schema vault;
             create table vault.secrets (id uuid primary key, name text unique, description text, created_at timestamptz,
               secret text not null constraint vault_is_not_supported check (false), updated_at timestamptz);
             create view vault.decrypted_secrets as select *, secret as decrypted_secret from vault.secrets;
             create function vault.create_secret(new_secret text, new_name text, new_description text) returns uuid
               language sql as 'select null::uuid';
             create function vault.update_secret(uuid, text, text, text) returns void language sql as 'select';",
        )
        .await;
    for _ in 0..2 {
        bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    }
    let there = "select to_regprocedure('vault.create_secret(text, text, text, uuid)') is not null";
    assert_eq!(database.scalar(there).await, json!(true));
}
