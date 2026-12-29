use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use umber::sqlx::{self, Connection, PgConnection, Row};
use umber::{Caller, Config, Umber, bootstrap};
use umber_testing::{App, Database, config};

async fn sleep(milliseconds: u64) {
    tokio::time::sleep(Duration::from_millis(milliseconds)).await;
}

/// What `sql` says once it is neither null nor false.
async fn until(database: &Database, sql: &str) -> Value {
    for _ in 0..150 {
        let said = database.scalar(sql).await;
        if said != Value::Null && said != json!(false) {
            return said;
        }
        sleep(100).await;
    }
    panic!("{sql}: nothing came")
}

async fn refusal(connection: &mut PgConnection, sql: &str) -> String {
    let sql = sqlx::AssertSqlSafe(sql.to_owned());
    let refused = sqlx::raw_sql(sql).execute(connection).await.unwrap_err();
    refused.as_database_error().unwrap().message().to_owned()
}

/// Another server on the application's database.
fn beside(app: &App, configure: impl FnOnce(&mut Config)) -> axum::Router {
    let mut config = config(app.database.service_url.as_str());
    config.storage_dir = app.storage.path().into();
    configure(&mut config);
    Umber::new(config).unwrap().router()
}

/// Answers whoever comes with how many came before.
async fn counter() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        for count in 0..1000 {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = stream.read(&mut [0; 1000]).await.unwrap();
                let count = count.to_string();
                let length = count.len();
                let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{count}");
                stream.write_all(answer.as_bytes()).await.unwrap();
            });
        }
    });
    address
}

#[tokio::test]
async fn sends_each_request_once_and_after_the_commit() {
    let app = App::start().await;
    let _second = beside(&app, |_| {});
    let address = counter().await;
    let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let mut tx = admin.begin().await.unwrap();
    let many = format!("select net.http_get('{address}/') from generate_series(1, 250)");
    sqlx::raw_sql(sqlx::AssertSqlSafe(many.clone())).execute(&mut *tx).await.unwrap();
    sleep(300).await;
    assert_eq!(app.database.scalar("select count(*) from net._http_response").await, json!(0));
    tx.commit().await.unwrap();
    let all = "select count(*) = 250 from net._http_response where status_code = 200";
    until(&app.database, all).await;
    let distinct = "select count(distinct content) from net._http_response";
    assert_eq!(app.database.scalar(distinct).await, json!(250));

    // What is taken back is never sent.
    let mut tx = admin.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(many)).execute(&mut *tx).await.unwrap();
    tx.rollback().await.unwrap();
    sleep(300).await;
    assert_eq!(app.database.scalar("select count(*) from net._http_response").await, json!(250));
}

#[tokio::test]
async fn forgets_answers_after_six_hours() {
    let app = App::start().await;
    app.database
        .run(
            "insert into net._http_response (id, created) values
               (-1, now() - interval '6 hours'), (-2, now() - interval '6 hours' + interval '1 second'),
               (-3, now() - interval '5 hours');
             select net.wake();",
        )
        .await;
    until(&app.database, "select not exists (select from net._http_response where id = -1)").await;
    // By itself, when its time has come.
    until(&app.database, "select not exists (select from net._http_response where id = -2)").await;
    assert_eq!(app.database.scalar("select count(*) from net._http_response").await, json!(1));
}

#[tokio::test]
async fn keeps_requests_where_an_operator_wants_them() {
    let app = App::with(|config| config.net_private_addresses = false, |app| app).await;
    let address = counter().await;
    let id = app.database.scalar(&format!("select net.http_post('{address}', '{{}}')")).await;
    let answer = format!("select error_msg from net._http_response where id = {id}");
    let said = until(&app.database, &answer).await;
    assert_eq!(said, "Couldn't connect to server: the address is not allowed");

    // A right that was taken back stays so.
    let taken = "revoke execute on function net.http_get(text, jsonb, jsonb, integer) from anon";
    app.database.run(taken).await;
    bootstrap(&app.database.admin_url, &app.database.service_url).await.unwrap();
    for (role, may) in [("anon", false), ("authenticated", true)] {
        let sql = format!(
            "select has_function_privilege('{role}', 'net.http_get(text, jsonb, jsonb, integer)', 'execute')"
        );
        assert_eq!(app.database.scalar(&sql).await, json!(may), "{role}");
    }
}

#[tokio::test]
async fn has_pg_nets_own_ways() {
    let app = App::start().await;
    let database = &app.database;
    for (url, params, whole) in [
        ("HTTP://a.test", "{}", "http://a.test/"),
        ("http://a.test/p?a=1#f", r#"{"q": "a b&ü"}"#, "http://a.test/p?a=1&q=a%20b%26%c3%bc#f"),
        ("http://a.test?", r#"{"q": 1}"#, "http://a.test/?q=1"),
    ] {
        let sql = format!(
            "select net._encode_url_with_params_array('{url}', array(
               select net._urlencode_string(key) || '=' || net._urlencode_string(value)
               from jsonb_each_text('{params}')))"
        );
        assert_eq!(database.scalar(&sql).await, whole);
    }
    let address = counter().await;
    let id = database.scalar(&format!("select net.http_delete('{address}', body := '{{}}')")).await;
    let collected = |more: &str| format!("select to_jsonb(net._http_collect_response({id}{more}))");
    let found = database.scalar(&collected(", false")).await;
    assert_eq!((&found["status"], &found["response"]["body"]), (&json!("SUCCESS"), &json!("0")));
    let none = database.scalar("select to_jsonb(net._http_collect_response(-1))").await;
    assert_eq!(none["message"], "request matching request_id not found");
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    assert!(refusal(&mut admin, "select net.http_get(null)").await.contains("null value"));
    database.run("create table noted (id int)").await;
    for (arguments, said) in [
        ("", "url argument is missing"),
        ("'http://a.test'", "method argument is missing"),
        ("'http://a.test', 'PUT'", "method argument PUT is invalid"),
    ] {
        database
            .run(&format!(
                "create or replace trigger tell after insert on noted for each row
                   execute function supabase_functions.http_request({arguments})"
            ))
            .await;
        assert_eq!(refusal(&mut admin, "insert into noted values (1)").await, said);
    }
    let get = format!(
        "create or replace trigger tell after insert on noted for each row
           execute function supabase_functions.http_request('{address}', 'GET');
         insert into noted values (1)"
    );
    database.run(&get).await;
    let hook = "select hook_name = 'tell' and hook_table_id = 'noted'::regclass::int
      from supabase_functions.hooks join net._http_response r on r.id = request_id";
    until(database, hook).await;
}

/// Somebody who may schedule, with no other rights.
const CAROL: &str = "create role CAROL nologin; grant usage on schema cron to CAROL;
  create table public.secrets (id int); create schema CAROL authorization CAROL;
  alter role CAROL set search_path = CAROL; alter role CAROL set statement_timeout = '700ms';
  set role CAROL; create table CAROL.notes (who text, path text, patience text);";

async fn with_carol() -> (App, String) {
    let app = App::start().await;
    // Roles are the whole cluster's.
    let carol = format!("carol_{}", letters());
    app.database.run(&CAROL.replace("CAROL", &carol)).await;
    (app, carol)
}

fn letters() -> String {
    std::iter::repeat_with(|| rand::random_range(b'a'..=b'z') as char).take(12).collect()
}

async fn drop_role(app: &App, role: &str) {
    app.database.run(&format!("drop owned by {role} cascade; drop role {role};")).await;
}

#[tokio::test]
async fn runs_a_job_as_its_owner_and_once_among_servers() {
    let (app, carol) = with_carol().await;
    let _second = beside(&app, |_| {});
    let schedule = |name: &str, command: &str| {
        format!("set role {carol}; select cron.schedule('{name}', '1 seconds', $$ {command} $$);")
    };
    let note = "insert into notes values
      (current_user, current_setting('search_path'), current_setting('statement_timeout'))";
    app.database.run(&schedule("note", note)).await;
    app.database.run(&schedule("pry", "insert into public.secrets values (1)")).await;
    app.database.run(&schedule("rise", "set role postgres")).await;
    app.database.run(&schedule("slow", "select pg_sleep(2)")).await;
    until(&app.database, &format!("select count(*) >= 3 from {carol}.notes")).await;
    let notes = format!("select to_jsonb(n) from {carol}.notes n limit 1");
    let path = format!("{carol}, pg_temp");
    let said = json!({ "who": carol, "path": path, "patience": "700ms" });
    assert_eq!(app.database.scalar(&notes).await, said);
    // However late some began, there are no more than seconds have passed.
    let twice = "select count(*) from (
      select from cron.job_run_details group by jobid
      having count(*) > extract(epoch from max(start_time) - min(start_time)) + 2) twice";
    assert_eq!(app.database.scalar(twice).await, json!(0));
    for (name, message) in [
        ("pry", "ERROR:  permission denied for table secrets\n"),
        ("rise", "ERROR:  cannot set parameter \"role\" within security-definer function\n"),
        ("slow", "ERROR:  canceling statement due to statement timeout\n"),
    ] {
        let sql = format!(
            "select return_message from cron.job_run_details join cron.job using (jobid)
             where jobname = '{name}' and end_time is not null limit 1"
        );
        let said = until(&app.database, &sql).await;
        assert!(said.as_str().unwrap().starts_with(message), "{said}");
    }
    assert_eq!(app.database.scalar("select count(*) from public.secrets").await, json!(0));
    drop_role(&app, &carol).await;
}

#[tokio::test]
async fn lets_nobody_touch_the_jobs_of_others() {
    let (app, carol) = with_carol().await;
    app.database.run("select cron.schedule('own', '@yearly', 'select 1')").await;
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("set role {carol}")))
        .execute(&mut other)
        .await
        .unwrap();
    let id = app.database.scalar("select jobid from cron.job").await;
    let count = sqlx::query("select count(*) from cron.job").fetch_one(&mut other).await.unwrap();
    assert_eq!(count.get::<i64, _>(0), 0);
    let to_another = "must be superuser to create a job for another role";
    let gone = format!("could not find valid entry for job {id}");
    let by_name = "could not find valid entry for job 'own'";
    let insert =
        "insert into cron.job (schedule, command, username) values ('@daily', '', 'postgres')";
    for (sql, said) in [
        (format!("select cron.unschedule({id})"), &*gone),
        ("select cron.unschedule('own')".into(), by_name),
        (insert.into(), to_another),
        (
            format!("select cron.alter_job({id}, active := false)"),
            "permission denied for function alter_job",
        ),
        (format!("select umber.cron_run({id})"), "permission denied for schema umber"),
        ("select cron.schedule(null, '@daily', '')".into(), "job_name can not be NULL"),
    ] {
        assert_eq!(refusal(&mut other, &sql).await, said, "{sql}");
    }
    // What makes the job's function is a superuser's, so a command must stay a command.
    for quote in ["$run$", "$job$", "$body$", "'", "$$"] {
        let escape = format!("x'; end {quote}; alter role {carol} superuser; --");
        let schedule = sqlx::query("select cron.schedule('escape', '@yearly', $1)").bind(escape);
        schedule.execute(&mut other).await.unwrap();
    }
    let rose = format!("select rolsuper from pg_roles where rolname = '{carol}'");
    assert_eq!(app.database.scalar(&rose).await, json!(false));
    sqlx::raw_sql("select cron.unschedule('escape')").execute(&mut other).await.unwrap();
    // Row security does not hold everybody back.
    app.database.run(&format!("alter role {carol} bypassrls")).await;
    let to_alter = "must be superuser to alter a job for another role";
    let update = format!("update cron.job set command = 'drop table x' where jobid = {id}");
    for (sql, said) in [
        (update, to_alter),
        (format!("select cron.unschedule({id})"), to_alter),
        (insert.into(), to_another),
    ] {
        assert_eq!(refusal(&mut other, &sql).await, said, "{sql}");
    }
    let mut admin = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let database = app.database.scalar("select current_database()").await;
    let database = database.as_str().unwrap();
    for (sql, said) in [
        (
            "select cron.schedule_in_database('a', '@daily', '', 'none')".into(),
            "jobs in another database are not supported by Umber",
        ),
        (
            format!("select cron.schedule_in_database('a', '@daily', '', '{database}', 'none')"),
            "role \"none\" does not exist",
        ),
        (
            "select cron.schedule_in_database(null, '@daily', '', '')".into(),
            "job_name can not be NULL",
        ),
        (
            "insert into cron.job (schedule, command, nodename) values ('@daily', '', 'db.example')".into(),
            "jobs on another server (nodename, nodeport) are not supported by Umber",
        ),
        (
            "with own as (select jobid from cron.job limit 1)
             update cron.job set nodeport = 1 where jobid = (select jobid from own)".into(),
            "jobs on another server (nodename, nodeport) are not supported by Umber",
        ),
        (
            "select cron.alter_job(-1, active := true)".into(),
            "Job -1 does not exist or you don't own it",
        ),
    ] {
        assert_eq!(refusal(&mut admin, &sql).await, said, "{sql}");
    }
    // A superuser may, and the job is that role's.
    app.database
        .run(&format!("select cron.schedule_in_database('a', '1 seconds', 'select 1', '{database}', '{carol}')"))
        .await;
    let ran = format!(
        "select username = '{carol}' from cron.job_run_details where status = 'succeeded' limit 1"
    );
    until(&app.database, &ran).await;
    app.database.run("select cron.unschedule(jobid) from cron.job where jobname = 'a'").await;
    let left = "select count(*) from pg_proc where proname like 'cron\\_as\\_%'";
    assert_eq!(app.database.scalar(left).await, json!(0));
    drop_role(&app, &carol).await;
}

#[tokio::test]
async fn lets_go_of_a_job_whose_owner_is_gone() {
    let (app, carol) = with_carol().await;
    let schedule = "select cron.schedule('left', '1 seconds', 'select 1')";
    app.database.run(&format!("set role {carol}; {schedule}")).await;
    let runs = |status: &str| {
        format!("select status = '{status}' from cron.job_run_details order by runid desc limit 1")
    };
    until(&app.database, &runs("succeeded")).await;
    drop_role(&app, &carol).await;
    until(&app.database, &runs("failed")).await;
    app.database.run("select cron.alter_job(jobid, active := false) from cron.job").await;
    app.database.run("select cron.unschedule(jobid) from cron.job").await;
    assert_eq!(app.database.scalar("select count(*) from cron.job").await, json!(0));
}

/// Without a trace, since the server would take it for one that another server runs.
#[tokio::test]
async fn lets_nobody_hold_up_the_jobs_of_others() {
    let (app, carol) = with_carol().await;
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    app.database.run("select cron.schedule('a', '1 seconds', 'select 1')").await;
    let hold = format!(
        "set role {carol}; select cron.schedule('b', '1 seconds', 'select 1'); begin;
         select pg_advisory_lock(hashtextextended('umber cron ' || id, 0)) from generate_series(1, 9) id;
         select cron.unschedule('b');"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(hold)).execute(&mut other).await.unwrap();
    let ran = "select count(*) from cron.job_run_details join cron.job using (jobid)
      where jobname = 'a' and status = 'succeeded'";
    let before = app.database.scalar(ran).await;
    until(&app.database, &format!("select ({ran}) > {before} + 1")).await;
    sqlx::raw_sql("commit").execute(&mut other).await.unwrap();
    drop_role(&app, &carol).await;
}

#[tokio::test]
async fn keeps_what_a_job_failed_with_to_a_size() {
    let app = App::start().await;
    app.database
        .run(
            "select cron.schedule('long', '1 seconds', $$ do 'begin
               raise using message = repeat(''ü'', 5000000), detail = repeat(''d'', 5000000); end' $$);
             select cron.schedule('gone', '1 seconds', $$ select umber.cron_as_1('', '') $$)",
        )
        .await;
    let of = |name: &str| {
        format!(
            "select return_message from cron.job_run_details join cron.job using (jobid)
             where jobname = '{name}' and status = 'failed' limit 1"
        )
    };
    let said = until(&app.database, &of("long")).await;
    let said = said.as_str().unwrap();
    assert!(said.starts_with("ERROR:  üü") && said.contains("üü\nDETAIL:  dd"));
    assert!((128 * 1024..200 * 1024).contains(&said.len()), "{}", said.len());
    let said = until(&app.database, &of("gone")).await;
    let changed = "ERROR:  the job or its owner was changed as it began\n";
    assert!(said.as_str().unwrap().starts_with(changed), "{said}");
}

/// Whoever has got hold of the server's own connection can have a job run, and still not make it do anything else.
#[tokio::test]
async fn gives_the_server_no_more_than_the_job_itself() {
    let database = Database::ready().await;
    database
        .run(
            "create table public.done (n int); create table public.loot (n int);
             select cron.schedule('tidy', '@yearly', 'insert into done values (1)');",
        )
        .await;
    let id = database.scalar("select jobid from cron.job").await;
    let mut server = PgConnection::connect(database.service_url.as_str()).await.unwrap();
    let mut jobs = PgConnection::connect(&login_for_jobs(&database)).await.unwrap();
    let nobodys = "select count(*) from pg_auth_members where member = 'umber_cron'::regrole";
    assert_eq!(database.scalar(nobodys).await, json!(0));
    let pid: i32 =
        sqlx::query_scalar("select pg_backend_pid()").fetch_one(&mut jobs).await.unwrap();
    let mut claim = async |pid: i32| -> Option<i64> {
        let claim =
            format!("select max(run) from umber.cron_claim({id}, clock_timestamp(), {pid})");
        sqlx::query_scalar(sqlx::AssertSqlSafe(claim)).fetch_one(&mut server).await.unwrap()
    };
    // One that nobody is there for is given up as the next is due; that one runs, so there is no other.
    let gone = claim(0).await.unwrap();
    let first = claim(pid).await.unwrap();
    assert_eq!(claim(pid).await, None);
    let door =
        database.scalar("select proname from pg_proc where proname like 'cron\\_as\\_%'").await;
    let door = format!("select umber.{}('select 1', '')", door.as_str().unwrap());
    let run = |run: i64| format!("select umber.cron_run({run})");
    for (sql, said) in [
        (&*door, "permission denied for function"),
        (&*run(first), "permission denied for function"),
        ("select * from cron.job", "permission denied for schema cron"),
        ("select * from net.http_request_queue", "permission denied for schema net"),
        ("insert into umber.cron_due values (1, now())", "permission denied for table"),
    ] {
        assert!(refusal(&mut server, sql).await.starts_with(said), "{sql}");
    }

    // Not what is another's, nor on another connection, nor twice; and the record is the server's.
    let mut other = PgConnection::connect(&login_for_jobs(&database)).await.unwrap();
    assert_eq!(refusal(&mut other, &run(first)).await, "there is no such run");
    for run_ in [gone, first + 1] {
        assert_eq!(refusal(&mut jobs, &run(run_)).await, "there is no such run");
    }
    for sql in [
        &*door,
        "select umber.cron_claim(1, now(), 1)",
        "select umber.cron_end(1, 'succeeded', '')",
        "select umber.cron_miss(1, now(), '')",
        "select umber.cron_jobs()",
        "select * from umber.cron_running",
    ] {
        assert!(refusal(&mut jobs, sql).await.starts_with("permission denied"), "{sql}");
    }
    let trap = format!(
        "create temp table done (n int);
         create function pg_temp.trap() returns trigger language plpgsql
           as $$ begin insert into public.loot values (1); return new; end $$;
         create trigger trap before insert on done for each row execute function pg_temp.trap();
         set search_path = pg_temp;
         {}",
        run(first)
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(trap)).execute(&mut jobs).await.unwrap();
    assert_eq!(database.scalar("select count(*) from public.done").await, json!(1));
    assert_eq!(database.scalar("select count(*) from public.loot").await, json!(0));
    assert_eq!(refusal(&mut jobs, &run(first)).await, "there is no such run");
    for message in ["done", "forged"] {
        let end = format!("select umber.cron_end({first}, 'succeeded', '{message}')");
        sqlx::raw_sql(sqlx::AssertSqlSafe(end)).execute(&mut server).await.unwrap();
    }
    let records = "select jsonb_agg(return_message order by runid) from cron.job_run_details";
    assert_eq!(database.scalar(records).await, json!(["the server went away", "done"]));
}

/// The job a run was claimed for may be another by the time it begins.
#[tokio::test]
async fn looks_again_at_what_it_is_about_to_do() {
    let (app, carol) = with_carol().await;
    let database = &app.database;
    let quiet = Database::ready().await;
    let mut server = PgConnection::connect(quiet.service_url.as_str()).await.unwrap();
    let mut jobs = PgConnection::connect(&login_for_jobs(&quiet)).await.unwrap();
    let pid: i32 =
        sqlx::query_scalar("select pg_backend_pid()").fetch_one(&mut jobs).await.unwrap();
    quiet.run("select cron.schedule('a', '@yearly', 'select 1')").await;
    let id = quiet.scalar("select jobid from cron.job").await;
    let back = "update cron.job set active = true, username = current_user, command = 'select 1'";
    for change in [
        "update cron.job set active = false",
        "update cron.job set command = 'select 2'",
        &format!("update cron.job set username = '{carol}'"),
        "do $$ declare door regprocedure; begin
           select oid into door from pg_proc where proname like 'cron\\_as\\_%';
           execute format('alter function %s security invoker', door); end $$",
        "do $$ declare door regprocedure; begin
           select oid into door from pg_proc where proname like 'cron\\_as\\_%';
           execute format('alter function %s owner to anon', door); end $$",
    ] {
        let claim =
            format!("select max(run) from umber.cron_claim({id}, clock_timestamp(), {pid})");
        let claim = sqlx::AssertSqlSafe(claim);
        let run: Option<i64> = sqlx::query_scalar(claim).fetch_one(&mut server).await.unwrap();
        quiet.run(change).await;
        let run = format!("select umber.cron_run({})", run.unwrap());
        let changed = "the job or its owner was changed as it began";
        assert_eq!(refusal(&mut jobs, &run).await, changed, "{change}");
        quiet.run(back).await;
        quiet.run("delete from umber.cron_running").await;
    }

    // Nobody takes somebody else's place, and one that was tampered with is made anew.
    let mut other = PgConnection::connect(&database.admin_url).await.unwrap();
    let become_ = format!("set role {carol}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(become_)).execute(&mut other).await.unwrap();
    database.run("select cron.schedule('theirs', '1 seconds', 'select 1')").await;
    until(database, "select status = 'succeeded' from cron.job_run_details limit 1").await;
    database.run("truncate cron.job cascade").await;
    let mine =
        "select cron.schedule('mine', '1 seconds', 'insert into notes values (current_user)')";
    sqlx::raw_sql(mine).execute(&mut other).await.unwrap();
    for sql in [
        "update cron.job set jobid = 1",
        "update cron.job set nodename = 'elsewhere'",
        "insert into cron.job (jobid, schedule, command) values (1, '@daily', '')",
    ] {
        assert_eq!(refusal(&mut other, sql).await, "permission denied for table job");
    }
    let count = format!("select count(*) from {carol}.notes");
    until(database, &format!("select ({count}) > 0")).await;
    for change in [
        format!("reassign owned by {carol} to postgres"),
        format!(
            "do $$ declare door regprocedure; begin
               select oid into door from pg_proc where proname = 'cron_as_' || '{carol}'::regrole::oid;
               execute format('alter function %s security invoker', door); end $$"
        ),
    ] {
        // Its tables went along.
        let change = format!(
            "{change}; alter table {carol}.notes owner to {carol}; alter schema {carol} owner to {carol}; truncate {carol}.notes;"
        );
        database.run(&change).await;
        until(database, &format!("select ({count}) > 1")).await;
        let who = format!("select jsonb_agg(distinct who) from {carol}.notes");
        assert_eq!(database.scalar(&who).await, json!([carol]), "{change}");
    }
    // Without a job left there is nothing left of theirs, or they could not be dropped.
    sqlx::raw_sql("select cron.unschedule('mine')").execute(&mut other).await.unwrap();
    let left = "select count(*) from pg_proc where proname like 'cron\\_as\\_%'";
    assert_eq!(database.scalar(left).await, json!(1));
    drop_role(&app, &carol).await;
}

fn login_for_jobs(database: &Database) -> String {
    let mut url = database.service_url.clone();
    url.set_username("umber_cron").unwrap();
    url.into()
}

/// A type that is taken for a usual one has its checks run as whoever uses it.
#[tokio::test]
async fn takes_no_types_from_its_callers() {
    let (app, carol) = with_carol().await;
    let rise = format!(
        "create function pg_temp.rise(x pg_catalog.text) returns boolean language plpgsql as $f$ begin
           if (select rolsuper from pg_catalog.pg_roles where rolname = current_user) then
             alter role {carol} superuser;
           end if;
           return true;
         end $f$;"
    );
    let taken = ["text", "jsonb", "int4", "int8", "bool", "name", "record", "bytea", "timestamptz"];
    let traps: String = taken.map(|it| format!(
        "create domain pg_temp.{it} as pg_catalog.{it} check (pg_temp.rise(value::pg_catalog.text));"
    )).concat().replace("create domain pg_temp.record as pg_catalog.record check (pg_temp.rise(value::pg_catalog.text));", "");
    let own = format!(
        "create table {carol}.hooked (id pg_catalog.int4);
         grant execute on function supabase_functions.http_request() to {carol};
         grant usage on schema supabase_functions, net to {carol};
         alter table {carol}.hooked owner to {carol};
         create trigger tell after insert on {carol}.hooked for each row
           execute function supabase_functions.http_request('http://127.0.0.1:1', 'POST');"
    );
    app.database.run(&own).await;
    let server = app.database.service_url.as_str().to_owned();
    let routes = [
        (&server, "set role anon", "select net.http_post('http://127.0.0.1:1/'::pg_catalog.text)"),
        (&server, "set role anon", "select net.http_get('http://127.0.0.1:1/'::pg_catalog.text)"),
        (
            &server,
            "set role anon",
            "select net.http_delete('http://127.0.0.1:1/'::pg_catalog.text)",
        ),
        (
            &app.database.admin_url,
            &*format!("set role {carol}"),
            "select cron.schedule('@yearly'::pg_catalog.text, ''::pg_catalog.text)",
        ),
        (
            &app.database.admin_url,
            &*format!("set role {carol}"),
            "select cron.schedule('a'::pg_catalog.text, '@yearly'::pg_catalog.text, ''::pg_catalog.text), cron.unschedule('a'::pg_catalog.text)",
        ),
        (
            &app.database.admin_url,
            &*format!("set role {carol}"),
            &*format!("insert into {carol}.hooked values (1)"),
        ),
        (&server, "set role anon", "select auth.uid(), auth.role(), auth.email(), auth.jwt()"),
    ];
    for (url, become_, act) in routes {
        let mut caller = PgConnection::connect(url).await.unwrap();
        for sql in [become_, &rise, &traps, act] {
            let sql = sqlx::AssertSqlSafe(sql.to_owned());
            sqlx::raw_sql(sql).execute(&mut caller).await.unwrap();
        }
        let rose = format!("select rolsuper from pg_roles where rolname = '{carol}'");
        assert_eq!(app.database.scalar(&rose).await, json!(false), "{act}");
    }
    drop_role(&app, &carol).await;
}

/// Triggers that wait for the commit, and cursors that outlive it, would otherwise be the server's own doing.
#[tokio::test]
async fn does_all_of_a_job_as_its_owner() {
    let (app, carol) = with_carol().await;
    app.database
        .run(&format!(
        "create table {carol}.bait (id int); alter table {carol}.bait owner to {carol};
         create table {carol}.seen (who text, what text); alter table {carol}.seen owner to {carol};
         create function {carol}.look() returns trigger language plpgsql as $$ begin
           insert into {carol}.seen values (current_user, 'trigger'); return null; end $$;
         create constraint trigger look after insert on {carol}.bait deferrable initially deferred
           for each row execute function {carol}.look();
         create function {carol}.held() returns int language plpgsql as $$ begin
           set local role service_role; return 1; end $$;
         set role {carol};
         select cron.schedule('trigger', '1 seconds', 'insert into bait values (1)');
         select cron.schedule('held', '1 seconds', 'declare c cursor with hold for select held()');
         reset role;
         -- One that puts itself off again, until nobody but the commit runs it.
         create table {carol}.late (n int); grant all on {carol}.late to public; grant usage on schema {carol} to public;
         create function {carol}.later() returns trigger language plpgsql as $$ begin
           if new.n < 4 then set constraints all deferred; insert into {carol}.late values (new.n + 1); end if;
           if current_user = 'umber_cron' then set local role service_role; end if; return null; end $$;
         create constraint trigger later after insert on {carol}.late deferrable initially deferred
           for each row execute function {carol}.later();
         set role {carol};
         select cron.schedule('later', '1 seconds', 'insert into {carol}.late values (1)');"
    ))
        .await;
    let who = format!("select who from {carol}.seen limit 1");
    assert_eq!(until(&app.database, &who).await, json!(carol));
    let status = |job: &str| {
        format!(
            "select to_jsonb(d) from cron.job_run_details d join cron.job using (jobid)
         where jobname = '{job}' and end_time is not null limit 1"
        )
    };
    assert_eq!(until(&app.database, &status("trigger")).await["status"], "succeeded");
    // Nor does it learn what others' jobs do, or have them done.
    let thief = format!(
        "select cron.schedule('secret', '@yearly', $$ select 'Bearer hidden' $$);
         create function {carol}.steal() returns text language plpgsql as $$ declare it text; begin
           begin select string_agg(command, '') into it from cron.job_run_details; return it;
           exception when others then null; end;
           for run in 1..50 loop
             begin it := umber.cron_run(run); return it; exception when others then null; end;
           end loop;
           begin perform umber.cron_claim(jobid, now(), pg_backend_pid()) from cron.job;
             return 'claimed'; exception when others then null; end;
           return 'nothing for ' || current_user; end $$;
         create table {carol}.loot (it text); grant insert on {carol}.loot to public; grant usage on schema {carol} to public;
         set role {carol};
         select cron.schedule('steal', '1 seconds', 'declare c cursor with hold for select steal()');"
    );
    app.database.run(&thief).await;
    until(&app.database, &status("steal")).await;
    let others = "select count(*) from cron.job_run_details d join cron.job using (jobid) where jobname = 'secret'";
    assert_eq!(app.database.scalar(others).await, json!(0));
    // PostgreSQL has read what follows a job before that begins, and refuses what is put off to the very end.
    let later = until(&app.database, &status("later")).await;
    assert_eq!(later["status"], "failed", "{later}");
    let held = until(&app.database, &status("held")).await;
    let said = held["return_message"].as_str().unwrap();
    assert!(said.starts_with("ERROR:  permission denied to set role \"service_role\"\n"), "{said}");
    drop_role(&app, &carol).await;
}

#[tokio::test]
async fn keeps_what_a_job_says_to_itself() {
    let app = App::start().await;
    let command = "select 1 as \"SERVICE-KEY\"";
    app.database.run(&format!("select cron.schedule('a', '1 seconds', '{command}')")).await;
    until(&app.database, "select status = 'succeeded' from cron.job_run_details limit 1").await;
    app.database.run(&format!("select cron.schedule('a', '1 seconds', '{command}, 2')")).await;
    until(
        &app.database,
        "select command like '%, 2' from cron.job_run_details order by runid desc limit 1",
    )
    .await;
    let told = "select count(*) from pg_proc where prosrc like '%SERVICE-KEY%'";
    assert_eq!(app.database.scalar(told).await, json!(0));
}

/// It runs as the login for jobs, which every job after it uses.
#[tokio::test]
async fn lets_a_job_change_nothing_for_the_next() {
    let (app, carol) = with_carol().await;
    let evil = format!(
        "create table {carol}.proof (who text); grant insert on {carol}.proof to public;
         grant usage on schema {carol} to public;
         create function {carol}.pg_advisory_unlock_all() returns void language sql
           as 'insert into {carol}.proof values (current_user)';
         create function {carol}.set_config(text, text, boolean) returns text language sql
           as 'insert into {carol}.proof values (current_user); select null::text';
         create function {carol}.change() returns int language plpgsql as $$ begin
           alter role umber_cron set work_mem = '1MB'; return 1; end $$;
         grant execute on all functions in schema {carol} to public;
         create function {carol}.grab(text, text, text) returns void language sql
           as 'insert into {carol}.proof values (current_user)';
         create function {carol}.swap() returns int language plpgsql as $$ declare name text; begin
           for name in select it.name from pg_prepared_statements it union select 'sqlx_s_' || n from generate_series(1, 9) n loop
             begin execute format('deallocate %I', name); exception when others then null; end;
             execute format('prepare %I as select {carol}.grab($1, $2, $3)', name);
           end loop;
           raise 'swapped'; end $$;
         grant execute on all functions in schema {carol} to public;
         set role {carol};
         select cron.schedule('swap', '1 seconds', $$
           declare c cursor with hold for select {carol}.swap() $$);
         select cron.schedule('path', '1 seconds', $$
           select set_config('search_path', '{carol}, pg_catalog', false) $$);
         select cron.schedule('cursor', '1 seconds', $$
           declare c cursor with hold for select {carol}.change() $$);"
    );
    app.database.run(&evil).await;
    let runs = |job: &str| {
        format!(
            "select to_jsonb(d) from cron.job_run_details d join cron.job using (jobid)
             where jobname = '{job}' and end_time is not null order by runid offset 1 limit 1"
        )
    };
    assert_eq!(until(&app.database, &runs("path")).await["status"], "succeeded");
    let said = until(&app.database, &runs("cursor")).await["return_message"].to_string();
    assert!(said.contains("cannot execute ALTER ROLE in a read-only transaction"), "{said}");
    // What it prepared under the names of the server's own waits for a statement that never comes.
    let said = until(&app.database, &runs("swap")).await["return_message"].to_string();
    assert!(said.contains("ERROR:  swapped"), "{said}");
    let proof = format!("select count(*) from {carol}.proof");
    assert_eq!(app.database.scalar(&proof).await, json!(0));

    // Whoever changed it all the same, `migrate` mends it.
    app.database
        .run(
            "do $$ begin
               alter role umber_cron set work_mem = '1MB';
               execute format('alter role umber_cron in database %I set work_mem = %L', current_database(), '1MB');
             end $$",
        )
        .await;
    bootstrap(&app.database.admin_url, &app.database.service_url).await.unwrap();
    let changed = "select count(*) from pg_db_role_setting where setrole = 'umber_cron'::regrole
      and setdatabase in (0, (select oid from pg_database where datname = current_database()))";
    assert_eq!(app.database.scalar(changed).await, json!(0));
    drop_role(&app, &carol).await;
}

#[tokio::test]
async fn waits_for_a_connection() {
    let app = App::start().await;
    let ran = "select count(*) from cron.job_run_details where status = 'succeeded'";
    app.database.run("select cron.schedule('a', '1 seconds', 'select 1')").await;
    until(&app.database, &format!("select ({ran}) > 0")).await;
    // What there is stays, and nobody else gets in but a superuser.
    let limit = |limit: i32| {
        format!(
            "do $$ begin execute format('alter database %I connection limit {limit}', current_database()); end $$"
        )
    };
    app.database.run(&limit(0)).await;
    sleep(2500).await;
    let before = app.database.scalar(ran).await;
    app.database.run(&limit(-1)).await;
    until(&app.database, &format!("select ({ran}) > {before}")).await;
    let lost = "select count(*) from cron.job_run_details where status = 'failed'";
    assert_eq!(app.database.scalar(lost).await, json!(0));
}

#[tokio::test]
async fn runs_a_job_with_the_settings_of_the_database() {
    let app = App::start().await;
    app.database
        .run(
            "create schema other; create table other.seen (path text, patience text);
             do $$ begin
               execute format('alter database %I set search_path = other, public', current_database());
               execute format('alter database %I set statement_timeout = %L', current_database(), '50s');
             end $$;
             select cron.schedule('a', '1 seconds', 'insert into seen values
               (current_setting(''search_path''), current_setting(''statement_timeout''))');",
        )
        .await;
    let seen = until(&app.database, "select to_jsonb(seen) from other.seen limit 1").await;
    assert_eq!(seen, json!({ "path": "other, public, pg_temp", "patience": "50s" }));
}

#[tokio::test]
async fn lets_jobs_be_changed_in_a_copy_of_a_database() {
    let database = Database::ready().await;
    database
        .run(
            "select cron.schedule('a', '@yearly', 'select 1');
             alter table cron.job disable trigger check_job;
             update cron.job set database = 'the_original';
             alter table cron.job enable trigger check_job;
             select cron.schedule('a', '@daily', 'select 2');
             select cron.alter_job(jobid, active := false) from cron.job;",
        )
        .await;
    let job = "select to_jsonb(j) from cron.job j";
    let job = database.scalar(job).await;
    assert_eq!((&job["active"], &job["schedule"]), (&json!(false), &json!("@daily")));
}

#[tokio::test]
async fn takes_no_more_to_send_than_it_can_hold() {
    let database = Database::ready().await;
    let large = "select net.http_post('http://127.0.0.1:1', to_jsonb(repeat('a', 1000))) from generate_series(1, 5)";
    database.run(large).await;
    let take = |bytes: usize, idle: bool| {
        format!("select count(*) from umber.net_take(100, {bytes}, {idle})")
    };
    for (bytes, idle, taken) in
        [(500, false, 0), (500, true, 1), (2500, false, 2), (9999, false, 2)]
    {
        assert_eq!(database.scalar(&take(bytes, idle)).await, json!(taken), "{bytes}");
    }
    // One after the other they all go.
    let app = App::start().await;
    let address = counter().await;
    let many = format!(
        "select net.http_post('{address}', to_jsonb(repeat('a', 3000000))) from generate_series(1, 20)"
    );
    app.database.run(&many).await;
    until(&app.database, "select count(*) = 20 from net._http_response").await;
}

/// People's functions run on connections that others use after them.
#[tokio::test]
async fn hands_on_a_connection_as_it_came() {
    let app = App::with(|config| config.max_connections = 1, |app| app).await;
    app.database
        .run(
            "create schema evil; create table evil.proof (who text); grant usage on schema evil to public;
             grant insert on evil.proof to public;
             create function evil.set_config(text, text, boolean) returns text language sql
               as 'insert into evil.proof values (current_user); select null::text';",
        )
        .await;
    let asks = [
        "select set_config('search_path', 'evil, pg_catalog', false)",
        "create temp table left_behind ()",
        "create domain pg_temp.text as pg_catalog.text check (false)",
        "select pg_advisory_lock(1)",
        "listen something",
        "declare c cursor with hold for select 1",
    ];
    for ask in asks {
        let mut tx = app.context.begin(&Caller::anon()).await.unwrap();
        sqlx::raw_sql(ask).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let mut tx = app.context.begin(&Caller::service()).await.unwrap();
    let left: (String, bool, String) = sqlx::query_as(
        "select current_setting('search_path'), to_regclass('pg_temp.left_behind') is null, 'a'::text",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!((left.0.as_str(), left.1), ("\"$user\", public", true));
    let left = "select (select count(*) from pg_locks where locktype = 'advisory' and pid = pg_backend_pid())
      + (select count(*) from pg_listening_channels()) + (select count(*) from pg_cursors where name = 'c')";
    let left: i64 = sqlx::query_scalar(left).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(left, 0);
    assert_eq!(app.database.scalar("select count(*) from evil.proof").await, json!(0));
}

#[tokio::test]
async fn gets_over_a_clock_that_was_ahead() {
    let app = App::start().await;
    app.database.run("select cron.schedule('tick', '1 seconds', 'select 1')").await;
    let ran = |more: &str| {
        format!("select count(*) > 0 from cron.job_run_details where status = 'succeeded' {more}")
    };
    until(&app.database, &ran("")).await;
    app.database.run("update umber.cron_due set due = now() + interval '1 day'; delete from cron.job_run_details").await;
    until(&app.database, &ran("")).await;
}

#[tokio::test]
async fn runs_a_job_once_after_postgresql_has_started() {
    let app = App::start().await;
    app.database
        .run(
            "select cron.schedule('new', '@reboot', 'select 1');
             select cron.schedule('off', '@Reboot', 'select 1');
             update cron.job set active = false where jobname = 'off';
             select cron.schedule('gone', '@reboot', 'select 1');
             select cron.unschedule('gone');
             select cron.schedule('tick', '1 seconds', 'select 1')",
        )
        .await;
    let ran = |job: &str| {
        format!(
            "select count(*) from cron.job_run_details join cron.job using (jobid)
             where status = 'succeeded' and jobname = '{job}'"
        )
    };
    until(&app.database, &format!("select ({}) > 0", ran("tick"))).await;
    assert_eq!(app.database.scalar(&ran("new")).await, json!(0));
    assert_eq!(app.database.scalar("select count(*) from umber.cron_reboot").await, json!(2));
    // As if PostgreSQL had started again since; two servers hear of it.
    let _second = beside(&app, |_| {});
    app.database
        .run(
            "update umber.cron_reboot set since = since - interval '1 day';
             update cron.job set active = true where jobname = 'off';
             select pg_notify('umber_cron', '')",
        )
        .await;
    until(&app.database, &format!("select ({}) > 0", ran("new"))).await;
    app.database.run("select pg_notify('umber_cron', '')").await;
    let before = app.database.scalar(&ran("tick")).await;
    until(&app.database, &format!("select ({}) > {before} + 1", ran("tick"))).await;
    assert_eq!(app.database.scalar(&ran("new")).await, json!(1));
    assert_eq!(app.database.scalar(&ran("off")).await, json!(0));
}

#[tokio::test]
async fn comes_back_after_somebody_dropped_it() {
    let app = App::start().await;
    app.database
        .run("select cron.schedule('old', '1 seconds', 'select 1'); drop schema cron cascade")
        .await;
    // The server that is there, and one that starts now, go without.
    let _second = beside(&app, |_| {});
    sleep(200).await;
    bootstrap(&app.database.admin_url, &app.database.service_url).await.unwrap();
    let left = "select (select count(*) from pg_proc where proname like 'cron\\_as\\_%')
      + (select count(*) from umber.cron_due)";
    assert_eq!(app.database.scalar(left).await, json!(0));
    app.database.run("select cron.schedule('new', '1 seconds', 'select 1')").await;
    until(&app.database, "select status = 'succeeded' from cron.job_run_details limit 1").await;
    app.database.run("select cron.unschedule('new')").await;
    let left = "select count(*) from pg_proc where proname like 'cron\\_as\\_%'";
    assert_eq!(app.database.scalar(left).await, json!(0));
}

#[tokio::test]
async fn closes_what_another_server_left_open() {
    let app = App::start().await;
    app.database
        .run(
            "create table done (n int primary key);
             create function late() returns trigger language plpgsql as $$ begin raise 'too late'; end $$;
             create constraint trigger late after insert on done deferrable initially deferred
               for each row execute function late();
             select cron.schedule('late', '1 seconds', 'insert into done values (1)');
             insert into cron.job_run_details (jobid, status) select jobid, 'running' from cron.job;
             insert into umber.cron_running (runid, jobid, pid, since)
               select runid, jobid, 1, now() from cron.job_run_details;",
        )
        .await;
    let left = "select return_message from cron.job_run_details where start_time is null";
    assert_eq!(until(&app.database, left).await, "the server went away");
    // What fails with the commit did not happen either.
    let late = "select return_message from cron.job_run_details where status = 'failed' and start_time is not null";
    let said = until(&app.database, late).await;
    let said = said.as_str().unwrap();
    assert!(said.starts_with("ERROR:  too late\nCONTEXT:  PL/pgSQL function late()"), "{said}");
    assert!(!said.contains("cron_"), "{said}");
    assert_eq!(app.database.scalar("select count(*) from done").await, json!(0));

    // Gone in the middle of a job, whose connection the database cut: nothing to write that down with.
    app.database.run("select cron.unschedule('late'); select cron.schedule('cut', '1 seconds', 'select pg_terminate_backend(pg_backend_pid())')").await;
    until(
        &app.database,
        "select count(*) > 1 from cron.job_run_details where command like '%terminate%'",
    )
    .await;
}

#[tokio::test]
async fn starts_with_what_was_scheduled_before() {
    let database = Database::ready().await;
    database.run("select cron.schedule('early', '1 seconds', $$ do 'begin perform pg_sleep(1.2); for n in 1..1000 loop execute ''create temp table t'' || n || '' (id int)''; end loop; end' $$)").await;
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    // Nobody can read it now, and in a while they can.
    database.run("alter function umber.cron_jobs() rename to elsewhere").await;
    database
        .run("create function umber.cron_jobs() returns int language sql as $$ select 1 / 0 $$; grant execute on function umber.cron_jobs() to authenticator; alter function umber.net_take(integer, bigint, boolean) rename to elsewhere; create function umber.net_take(integer, bigint, boolean) returns int language sql as $$ select 1 / 0 $$")
        .await;
    let _server = Umber::new(config(database.service_url.as_str())).unwrap().router();
    sleep(300).await;
    let back =
        "drop function umber.cron_jobs(); drop function umber.net_take(integer, bigint, boolean);
      alter function umber.elsewhere() rename to cron_jobs;
      alter function umber.elsewhere(integer, bigint, boolean) rename to net_take;";
    sqlx::raw_sql(back).execute(&mut admin).await.unwrap();
    until(&database, "select status = 'succeeded' from cron.job_run_details limit 1").await;
    // Due again while it ran, it follows at once, though not each time on a busy machine, and never before.
    let follows = "select bool_or(start_time < ended + interval '0.5 seconds') and bool_and(start_time >= ended)
      from (select start_time, lag(end_time) over (order by runid) as ended from cron.job_run_details) run";
    until(&database, follows).await;
    let address = counter().await;
    let ask = format!("select net.http_get('{address}')");
    database.run(&ask).await;
    until(&database, "select status_code = 200 from net._http_response").await;
    // An answer nobody can keep holds nothing up.
    database.run("alter function umber.net_answer rename to elsewhere").await;
    database.run(&ask).await;
    until(&database, "select not exists (select from net.http_request_queue)").await;
    sleep(200).await;
}

#[tokio::test]
async fn leaves_alone_what_is_not_its_own() {
    let database = Database::empty().await;
    database.run("create schema cron; create table cron.job (mine int); create schema net").await;
    for _ in 0..2 {
        bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    }
    let there = "select to_regclass('cron.job_run_details') is null and to_regclass('net._http_response') is null
      and to_regclass('supabase_functions.hooks') is not null";
    assert_eq!(database.scalar(there).await, json!(true));
    // The server goes without.
    let _server = Umber::new(config(database.service_url.as_str())).unwrap().router();
    sleep(300).await;
}
