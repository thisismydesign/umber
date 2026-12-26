use std::fs;
use std::time::Duration;

use ferrumbase::sqlx::{Connection, PgConnection};
use ferrumbase::{bootstrap, migrate};
use serde_json::json;
use tempfile::TempDir;

use ferrumbase_testing::Database;

#[tokio::test]
async fn prepares_a_database_as_often_as_asked() {
    let database = Database::ready().await;
    database.run("insert into auth.users (id) values (gen_random_uuid())").await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar("select count(*) from auth.users").await, json!(1));
    assert_eq!(database.scalar("storage.foldername('a/b/c.tar.gz')").await, json!(["a", "b"]));
    assert_eq!(
        database
            .scalar("array[storage.filename('a/b.tar.gz'), storage.extension('a/b.tar.gz')]")
            .await,
        json!(["b.tar.gz", "gz"])
    );
}

/// GoTrue reads no account that has one.
#[tokio::test]
async fn mends_a_factor_without_a_secret() {
    let database = Database::ready().await;
    let factor = "insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at) select gen_random_uuid(), id";
    let factor = format!("{factor}, 'phone', 'verified', now(), now() from auth.users");
    database
        .run(&format!("insert into auth.users (id) values (gen_random_uuid()); {factor}"))
        .await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar("select secret from auth.mfa_factors").await, json!(""));
}

/// As versions of GoTrue left them that did not say so.
#[tokio::test]
async fn takes_the_word_of_an_old_project_only_when_asked() {
    let database = Database::ready().await;
    let (monday, tuesday, friday) = ("'2026-01-05'", "'2026-01-06'", "'2026-01-09'");
    for (name, sent, invited, confirmed, made, changed) in [
        ("opened", monday, "null", tuesday, monday, monday),
        ("invited", "null", monday, tuesday, monday, monday),
        // GoTrue once made up for identities that were missing.
        ("backfilled", monday, "null", tuesday, friday, friday),
        ("waiting", monday, "null", "null", monday, monday),
        ("unasked", "null", "null", tuesday, monday, monday),
        ("let-in", monday, "null", monday, monday, monday),
    ] {
        let user = format!(
            "with made as (
               insert into auth.users (id, email, confirmation_sent_at, invited_at, email_confirmed_at)
               values (gen_random_uuid(), '{name}@x.test', {sent}, {invited}, {confirmed}) returning id, email
             )
             insert into auth.identities (provider_id, user_id, provider, identity_data, created_at, updated_at)
             select id::text, id, 'email', jsonb_build_object('email', email, 'email_verified', false),
               {made}, {changed} from made"
        );
        database.run(&user).await;
    }
    let shown = "select coalesce(jsonb_agg(split_part(email, '@', 1) order by email), '[]')
                 from auth.identities where identity_data->>'email_verified' = 'true'";
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar(shown).await, json!([]));
    let trust = include_str!("../../../../scripts/trust-confirmed-addresses.sql");
    for _ in 0..2 {
        database.run(trust).await;
        assert_eq!(database.scalar(shown).await, json!(["backfilled", "invited", "opened"]));
    }
}

/// As an older Realtime of Supabase's left it, some time ago.
const REALTIME: &str = "
    create schema realtime;
    create table realtime.messages (
      topic text not null, extension text not null, payload jsonb, event text, private boolean default false,
      updated_at timestamp not null default now(), inserted_at timestamp not null default now(),
      id uuid not null default gen_random_uuid(), primary key (id, inserted_at)
    ) partition by range (inserted_at);
    create table realtime.messages_2020_01_01 partition of realtime.messages
      for values from ('2020-01-01') to ('2020-01-02');
    alter table realtime.messages owner to supabase_realtime_admin;
    create function realtime.topic() returns text language sql stable as $$ select 'theirs' $$;
    create policy theirs on realtime.messages for select using (true);";

#[tokio::test]
async fn takes_over_what_realtime_left() {
    // Which also makes the roles, if this cluster has none.
    let _other = Database::ready().await;
    let database = Database::empty().await;
    database.run(REALTIME).await;
    for _ in 0..2 {
        bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    }
    assert_eq!(database.scalar("realtime.topic()").await, json!("theirs"));
    database.run("select realtime.send('{}', 'e', 't'), realtime.send_binary('x', 'e', 't')").await;
    let stored = "select array_agg(private and not skip_broadcast) from realtime.messages";
    assert_eq!(database.scalar(stored).await, json!([true, true]));
    let policies = "select count(*) from pg_policies where schemaname = 'realtime'";
    assert_eq!(database.scalar(policies).await, json!(1));
    let days = "select array_agg(right(inhrelid::regclass::text, 10) order by 1) from pg_inherits
                where inhparent = 'realtime.messages'::regclass";
    let today = chrono::Utc::now().date_naive();
    let around = (-1..=3).map(|day| today + chrono::TimeDelta::days(day));
    let around: Vec<_> = around.map(|day| day.format("%Y_%m_%d").to_string()).collect();
    assert_eq!(database.scalar(days).await, json!(around));
}

#[tokio::test]
async fn does_not_hold_up_broadcasts_for_its_upkeep() {
    let database = Database::ready().await;
    let old = "create table realtime.messages_2020_01_01 partition of realtime.messages
                 for values from ('2020-01-01') to ('2020-01-02');
               alter table realtime.messages_2020_01_01 owner to supabase_realtime_admin";
    database.run(old).await;
    let mut other = PgConnection::connect(&database.admin_url).await.unwrap();
    let mut long = other.begin().await.unwrap();
    let send = "select realtime.send('{}', 'e', 't')";
    ferrumbase::sqlx::query(send).execute(&mut *long).await.unwrap();
    let mut own = PgConnection::connect(&database.admin_url).await.unwrap();
    let tend = ferrumbase::sqlx::query("select realtime.tend_messages()").execute(&mut own);
    let gave_up = tokio::time::timeout(std::time::Duration::from_secs(3), tend).await;
    assert!(gave_up.expect("it does not wait").is_err());
}

#[tokio::test]
async fn runs_nobodys_types_with_its_own_rights() {
    let database = Database::ready().await;
    let mut anyone = PgConnection::connect(database.service_url.as_str()).await.unwrap();
    let types = "create function pg_temp.mine() returns boolean language plpgsql
          as 'begin raise exception ''ran as %'', current_user; end';
        create domain pg_temp.text as pg_catalog.text check (pg_temp.mine());
        create domain pg_temp.date as pg_catalog.date check (pg_temp.mine());
        create domain pg_temp.uuid as pg_catalog.uuid check (pg_temp.mine());
        set role service_role;
        select realtime.tend_messages(); set client_min_messages = error;
        select realtime.send('{}', 'e', 't'), realtime.send_binary('x', 'e', 't')";
    ferrumbase::sqlx::raw_sql(types).execute(&mut anyone).await.unwrap();
    assert_eq!(database.scalar("select count(*) from realtime.messages").await, json!(2));
    let careless = r"select array_agg(proname) from pg_proc where pronamespace = 'realtime'::regnamespace
        and not coalesce(proconfig, '{}') @> array['search_path=pg_catalog, pg_temp']
        -- Or it names each function, type and operator in full, and policies look where the caller does.
        and not (
          not prosecdef and proconfig is null
          and prosrc !~ '::(?!pg_catalog\.)' and prosrc !~ '(?<![\w.])(?!coalesce|operator)\w+\('
          and regexp_replace(prosrc, $$'[^']*'|operator\(pg_catalog\.[^)]*\)|::$$, '', 'g') !~ '[-+*/<>=~!@#%^&|]'
        )";
    assert_eq!(database.scalar(careless).await, json!(null));
}

#[tokio::test]
async fn waits_for_nobody_when_there_is_nothing_to_change() {
    let database = Database::ready().await;
    let mut writer = PgConnection::connect(&database.admin_url).await.unwrap();
    let broadcast = "begin; select realtime.send('{}', 'e', 't')";
    ferrumbase::sqlx::raw_sql(broadcast).execute(&mut writer).await.unwrap();
    let again = bootstrap(&database.admin_url, &database.service_url);
    tokio::time::timeout(Duration::from_secs(20), again).await.unwrap().unwrap();
    // A day is missing, for which the table is needed: that is left to the server.
    ferrumbase::sqlx::raw_sql("rollback").execute(&mut writer).await.unwrap();
    let part = "to_char((now() at time zone 'utc')::date + 3, '\"messages_\"YYYY_MM_DD')";
    database.run(&format!("do $$ begin execute 'drop table realtime.' || {part}; end $$")).await;
    ferrumbase::sqlx::raw_sql(broadcast).execute(&mut writer).await.unwrap();
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    let missing = format!("to_regclass('realtime.' || {part}) is null");
    assert_eq!(database.scalar(&missing).await, json!(true));
    ferrumbase::sqlx::raw_sql("rollback").execute(&mut writer).await.unwrap();
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar(&missing).await, json!(false));
}

#[tokio::test]
async fn gives_roles_no_more_than_they_need() {
    let database = Database::ready().await;
    database.run("create table public.open (id int)").await;
    let mut authenticator = PgConnection::connect(database.service_url.as_str()).await.unwrap();
    for refused in [
        "select * from auth.users",
        "select * from public.open",
        "set role supabase_auth_admin",
        "set role postgres",
        "select realtime.tend_messages()",
        "drop table realtime.messages",
    ] {
        let answer = ferrumbase::sqlx::raw_sql(refused).execute(&mut authenticator).await;
        assert!(answer.is_err(), "{refused}");
    }
    for role in ["anon", "authenticated", "service_role"] {
        let sql = format!("has_table_privilege('{role}', 'public.open', 'select')");
        assert_eq!(database.scalar(&sql).await, json!(false), "{role}");
    }
}

#[tokio::test]
async fn leaves_passwords_alone_when_the_url_has_none() {
    let database = Database::ready().await;
    let mut without = database.service_url.clone();
    without.set_password(None).unwrap();
    bootstrap(&database.admin_url, &without).await.unwrap();
    assert!(PgConnection::connect(database.service_url.as_str()).await.is_ok());
}

#[tokio::test]
async fn applies_each_migration_once_and_all_or_nothing() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let write = |name: &str, sql: &str| fs::write(directory.path().join(name), sql).unwrap();
    write(
        "2_second.sql",
        "insert into notes values (2); create policy p on notes using (auth.uid() is null);",
    );
    write("1_first.sql", "create table notes (id int); insert into notes values (1);");
    write("README.md", "not a migration");
    write("x_name.sql", "not a migration");

    let applied = migrate(&database.admin_url, directory.path()).await;
    assert_eq!(names(applied.unwrap()), ["1_first", "2_second"]);
    let again = migrate(&database.admin_url, directory.path()).await;
    assert!(again.unwrap().is_empty());

    write("3_broken.sql", "insert into notes values (3); select nope;");
    let broken = migrate(&database.admin_url, directory.path()).await;
    let message = broken.unwrap_err().to_string();
    assert!(message.starts_with("migration 3_broken: "), "{message}");
    assert_eq!(database.scalar("select count(*) from notes").await, json!(2));
}

#[tokio::test]
async fn starts_each_migration_afresh() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let write = |name: &str, sql: &str| fs::write(directory.path().join(name), sql).unwrap();
    // As pg_dump begins a file, and as a careless one ends.
    write(
        "1_dump.sql",
        "select set_config('search_path', '', false); set session authorization anon;",
    );
    write("2_next.sql", "create table notes (id int);");
    let applied = migrate(&database.admin_url, directory.path()).await;
    assert_eq!(names(applied.unwrap()), ["1_dump", "2_next"]);
}

#[tokio::test]
async fn says_where_each_of_its_functions_looks() {
    let database = Database::ready().await;
    // Otherwise a caller's own types come first, and run their checks with the function's rights.
    let careless = "select coalesce(jsonb_agg(p.oid::regprocedure::text), '[]') from pg_proc p
      where pronamespace::regnamespace::text not in ('pg_catalog', 'information_schema')
        and not exists (select from pg_depend where objid = p.oid and deptype = 'e')
        and not coalesce(proconfig, '{}') && '{\"search_path=pg_catalog, pg_temp\"}'
        -- Or it names each function, type and operator in full, as what policies call and ask does.
        and not (
          not prosecdef and proconfig is null
          and prosrc !~ '::(?!pg_catalog\\.)' and prosrc !~ '(?<![\\w.])(?!coalesce|operator)\\w+\\('
          and regexp_replace(prosrc, $$'[^']*'|operator\\(pg_catalog\\.[^)]*\\)|::$$, '', 'g') !~ '[-+*/<>=~!@#%^&|]'
        )";
    assert_eq!(database.scalar(careless).await, json!([]));
    // They are what policies call for each row, and none has become slow.
    let inlined = "(select count(*) from pg_proc where pronamespace in ('auth'::regnamespace, 'storage'::regnamespace)
      and proconfig is null)";
    assert_eq!(database.scalar(inlined).await, json!(8));
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    let policy = "explain (verbose, costs off) select from storage.objects where owner = auth.uid()
      and (storage.foldername(name))[1] = auth.role() and storage.extension(name) = storage.operation()";
    let plan: Vec<String> =
        ferrumbase::sqlx::query_scalar(policy).fetch_all(&mut admin).await.unwrap();
    let plan = plan.concat();
    assert!(!plan.contains("auth.") && !plan.contains("storage.f"), "{plan}");
}

#[tokio::test]
async fn leaves_what_clients_call_for_queues_to_the_application() {
    let database = Database::ready().await;
    let here = "select jsonb_agg(p.oid::regprocedure::text || prorettype::regtype || coalesce(proacl::text, '') || prosrc
      order by p.oid) from pg_proc p where pronamespace = to_regnamespace('pgmq_public')";
    assert!(database.scalar(here).await.to_string().contains("pgmq_public.pop"));
    database
        .run(
            "drop function pgmq_public.pop(text), pgmq_public.archive(text, bigint);
             create function pgmq_public.archive(text, bigint) returns text language sql as 'select null';
             create or replace function pgmq_public.send(queue_name text, message jsonb, sleep_seconds integer default 0)
               returns setof bigint language sql as 'select 1 / 0';
             revoke execute on function pgmq_public.read(text, integer, integer) from public",
        )
        .await;
    let before = database.scalar(here).await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar(here).await, before);
    database.run("drop schema pgmq_public cascade").await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    assert_eq!(database.scalar(here).await, json!(null));
}

#[tokio::test]
async fn reads_messages_whatever_they_say_without_a_condition() {
    let database = Database::ready().await;
    database.run("select pgmq.create('n'); select pgmq.send('n', '1')").await;
    let read = "select to_jsonb(msg_id) from pgmq.read_with_poll('n', 0, 1, 1, 100, null)";
    assert_eq!(database.scalar(read).await, json!(1));
}

#[tokio::test]
async fn leaves_out_what_it_made_itself() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let write = |name: &str, sql: &str| fs::write(directory.path().join(name), sql).unwrap();
    write(
        "1_on.sql",
        r#"create extension if not exists "pg_cron" with schema "pg_catalog";
           create extension pg_net with schema extensions;
           select cron.schedule('@daily', 'select 1');"#,
    );
    let applied = migrate(&database.admin_url, directory.path()).await.unwrap();
    assert_eq!(applied[0].without, ["pg_cron", "pg_net"]);
    // Somebody's own schema of the name does not do an extension's work.
    let database = Database::empty().await;
    database.run("create schema cron").await;
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    let refused = migrate(&database.admin_url, directory.path()).await.unwrap_err().to_string();
    assert!(refused.contains("\"pg_cron\" is not available"), "{refused}");
}

#[tokio::test]
async fn leaves_out_extensions_the_server_answers_for_itself() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let write = |name: &str, sql: &str| fs::write(directory.path().join(name), sql).unwrap();
    write(
        "1_dump.sql",
        r#"
-- As a dump has it: create extension pg_graphql;
CREATE EXTENSION IF NOT EXISTS "pg_graphql" WITH SCHEMA "graphql";
create /* of /* all */ things; */ extension pg_graphql cascade; create extension hstore;
create table said (body text default 'create extension pg_graphql;', "a;b" text default e'\';', c text default $x$;$x$);
do $$ begin perform 'a$b'; end $$;
insert into said values ($$create extension pg_graphql;$$, 'é $a$ --', default)"#,
    );
    write("2_last.sql", "create table last (id int); create extension pg_graphql -- the last");
    write("3_broken.sql", "create extension pg_graphql;\nselect nope;");
    let broken = migrate(&database.admin_url, directory.path()).await.unwrap_err();
    assert!(broken.to_string().starts_with("migration 3_broken: "), "{broken}");
    let said = "(select array[body, (select count(*)::text from pg_extension where extname = 'pg_graphql')] from said)";
    assert_eq!(database.scalar(said).await, json!(["create extension pg_graphql;", "0"]));
    let ledger = "(select bool_and(statements[1] like '%pg_graphql%') from supabase_migrations.schema_migrations)";
    assert_eq!(database.scalar(ledger).await, json!(true));

    let database = Database::ready().await;
    fs::remove_file(directory.path().join("3_broken.sql")).unwrap();
    write("4_none.sql", "/* never closed: create extension pg_graphql;");
    let applied = migrate(&database.admin_url, directory.path()).await;
    assert!(applied.is_err());
    fs::remove_file(directory.path().join("4_none.sql")).unwrap();
    write("5_missing.sql", "create extension pg_nothing");
    let missing = migrate(&database.admin_url, directory.path()).await.unwrap_err();
    assert!(missing.to_string().contains("pg_nothing"), "{missing}");
}

fn names(applied: Vec<ferrumbase::Applied>) -> Vec<String> {
    applied.into_iter().map(|migration| migration.name).collect()
}

#[tokio::test]
async fn says_which_file_it_cannot_read() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let missing = directory.path().join("missing");
    let error = migrate(&database.admin_url, &missing).await.unwrap_err();
    assert!(error.to_string().contains("missing: "));

    fs::create_dir(directory.path().join("1_folder.sql")).unwrap();
    let error = migrate(&database.admin_url, directory.path()).await.unwrap_err();
    assert!(error.to_string().contains("1_folder.sql: "));

    let nowhere = "postgres://nobody@127.0.0.1:1/none";
    let error = bootstrap(nowhere, &database.service_url).await.unwrap_err();
    assert!(error.to_string().starts_with("database: "));
}
