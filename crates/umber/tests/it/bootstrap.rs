use std::fs;
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use umber::sqlx::{Connection, PgConnection};
use umber::{bootstrap, migrate};

use umber_testing::Database;

use crate::factors::Log;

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
    umber::sqlx::query(send).execute(&mut *long).await.unwrap();
    let mut own = PgConnection::connect(&database.admin_url).await.unwrap();
    let tend = umber::sqlx::query("select realtime.tend_messages()").execute(&mut own);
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
    umber::sqlx::raw_sql(types).execute(&mut anyone).await.unwrap();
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
    umber::sqlx::raw_sql(broadcast).execute(&mut writer).await.unwrap();
    let again = bootstrap(&database.admin_url, &database.service_url);
    tokio::time::timeout(Duration::from_secs(20), again).await.unwrap().unwrap();
    // A day is missing, for which the table is needed: that is left to the server.
    umber::sqlx::raw_sql("rollback").execute(&mut writer).await.unwrap();
    let part = "to_char((now() at time zone 'utc')::date + 3, '\"messages_\"YYYY_MM_DD')";
    database.run(&format!("do $$ begin execute 'drop table realtime.' || {part}; end $$")).await;
    umber::sqlx::raw_sql(broadcast).execute(&mut writer).await.unwrap();
    bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    let missing = format!("to_regclass('realtime.' || {part}) is null");
    assert_eq!(database.scalar(&missing).await, json!(true));
    umber::sqlx::raw_sql("rollback").execute(&mut writer).await.unwrap();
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
        let answer = umber::sqlx::raw_sql(refused).execute(&mut authenticator).await;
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
    write("_name.sql", "not a migration");

    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).finish();
    let logging = tracing::subscriber::set_default(subscriber);
    let applied = migrate(&database.admin_url, directory.path()).await;
    drop(logging);
    assert_eq!(names(applied.unwrap()), ["1_first", "2_second"]);
    for passed_over in ["README.md", "x_name.sql", "_name.sql"] {
        assert!(log.text().contains(&format!("Skipping migration {passed_over}:")));
    }
    let again = migrate(&database.admin_url, directory.path()).await;
    assert!(again.unwrap().is_empty());

    write("3_broken.sql", "insert into notes values (3); select nope;");
    let broken = migrate(&database.admin_url, directory.path()).await;
    let message = broken.unwrap_err().to_string();
    assert!(message.starts_with("migration 3_broken, line 1: "), "{message}");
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
    assert_eq!(database.scalar(inlined).await, json!(10));
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    let policy = "explain (verbose, costs off) select from storage.objects where owner = auth.uid()
      and (storage.foldername(name))[1] = auth.role() and storage.extension(name) = storage.operation()";
    let plan: Vec<String> = umber::sqlx::query_scalar(policy).fetch_all(&mut admin).await.unwrap();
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
async fn says_once_and_where_a_migration_fails() {
    let database = Database::ready().await;
    let refused = async |sql: &str| {
        let directory = TempDir::new().unwrap();
        fs::write(directory.path().join("1_broken.sql"), sql).unwrap();
        let refused = migrate(&database.admin_url, directory.path()).await.unwrap_err();
        refused.to_string()
    };
    for (sql, wanted) in [
        ("select 1;\n\n  selec 2;", ", line 3: syntax error at or near \"selec\""),
        ("select 'é\n';\nselect 1,\n  nope;", ", line 4: column \"nope\" does not exist"),
        // PostgreSQL does not say where: it is the first that did not go well.
        (
            "-- one; two\ncreate extension pg_cron;\nselect ';', 1;;\n/* a\n; */ drop role nobody_at_all;\nselect 1;",
            ", line 5: role \"nobody_at_all\" does not exist",
        ),
        (
            "create table t (id int primary key);\ninsert into t values (1);\ninsert into t values\n  (1);",
            ", line 3: duplicate key value violates unique constraint \"t_pkey\"\nDETAIL: Key (id)=(1) already exists.",
        ),
        (
            "create function f(a int) returns int begin atomic\n  select 1;\n  select case when a = 1 then 2 end;\nend;
create function g() returns int language sql as $$ select 1;\nselect 2; $$;\ndrop role nobody_at_all;",
            ", line 7: role \"nobody_at_all\" does not exist",
        ),
        // Only at its end.
        (
            "create table u (id int references u deferrable initially deferred);
alter table u add primary key (id);",
            ", line 1: there is no primary key for referenced table \"u\"",
        ),
        (
            "create table w (id int primary key, other int references w deferrable initially deferred);\ninsert into w values (1, 2);",
            ": insert or update on table \"w\" violates foreign key constraint",
        ),
    ] {
        let said = refused(sql).await;
        assert!(said.starts_with(&format!("migration 1_broken{wanted}")), "{said}");
    }
    let said = refused("select 1;\ncreate extension if not exists nothing_like_it;").await;
    for wanted in [
        "migration 1_broken, line 2: extension \"nothing_like_it\" is not available\nDETAIL: ",
        "docs/deploy.md#extensions",
    ] {
        assert!(said.contains(wanted), "{said}");
    }
    let nobody = "postgres://nobody@127.0.0.1:1/none";
    let refused = migrate(nobody, TempDir::new().unwrap().path()).await.unwrap_err().to_string();
    assert!(refused.starts_with("database: "), "{refused}");
}

#[tokio::test]
async fn runs_what_supabase_dumps_and_its_dashboard_writes() {
    let database = Database::ready().await;
    let directory = TempDir::new().unwrap();
    let write = |name: &str, sql: &str| fs::write(directory.path().join(name), sql).unwrap();
    write(
        "1_dump.sql",
        r#"CREATE EXTENSION IF NOT EXISTS "pg_graphql" WITH SCHEMA "graphql";
COMMENT ON EXTENSION "pg_graphql" IS 'GraphQL; support';
alter extension pg_graphql update;
CREATE EXTENSION IF NOT EXISTS "pgjwt" WITH SCHEMA "extensions";
GRANT USAGE ON SCHEMA "graphql_public" TO "anon";
GRANT ALL ON FUNCTION "graphql_public"."graphql"("operationName" "text", "query" "text", "variables" "jsonb", "extensions" "jsonb") TO "anon";
create table public.shared (id int);
grant select on public.shared to supabase_read_only_user, supabase_privileged_role, supabase_etl_admin,
  supabase_replication_admin, pgbouncer, dashboard_user;"#,
    );
    write(
        "2_if.sql",
        r"do $$
begin
  if not exists (select from pg_extension where extname = 'pg_cron') then
    create extension pg_cron;
  end if;
  perform cron.schedule('a', '@daily', 'select 1');
exception when others then
  create extension pg_net with schema extensions; raise;
end $$;
do language plpgsql $a$ declare b text = $b$ create extension pg_cron; $b$; begin
  insert into public.shared values (length(b)); end $a$;",
    );
    let applied = migrate(&database.admin_url, directory.path()).await.unwrap();
    assert_eq!(applied[0].without, ["pg_graphql", "pgjwt"]);
    assert_eq!(applied[1].without, ["pg_cron", "pg_net"]);
    let kept =
        "(select jsonb_build_array((select count(*) from cron.job), (select id from shared)))";
    assert_eq!(database.scalar(kept).await, json!([1, 27]));
    let said = "graphql_public.graphql(query := '{ a }') -> 'errors' -> 0 -> 'message'";
    assert!(database.scalar(said).await.as_str().unwrap().contains("Ask /graphql/v1"));
}

#[tokio::test]
async fn signs_and_verifies_tokens_as_pgjwt_does() {
    let database = Database::ready().await;
    let signed =
        r#"extensions.sign('{"sub":"1234567890","name":"John Doe","admin":true}', 'secret')"#;
    // From pgjwt's own tests.
    let known = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWV9.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ";
    assert_eq!(database.scalar(signed).await, json!(known));
    let verify = |token: &str, more: &str| {
        format!(
            "(select jsonb_build_array(header, payload, valid) from extensions.verify({token}, {more}))"
        )
    };
    let said = database.scalar(&verify(signed, "'secret'")).await;
    assert_eq!(
        (&said[0]["alg"], &said[1]["admin"], &said[2]),
        (&json!("HS256"), &json!(true), &json!(true))
    );
    assert_eq!(database.scalar(&verify(signed, "'another'")).await[2], json!(false));
    for (claims, valid) in [
        (r#"{"exp": 1}"#, false),
        (r#"{"exp": 99999999999}"#, true),
        (r#"{"nbf": 99999999999}"#, false),
        (r#"{"exp": "soon"}"#, true),
    ] {
        for algorithm in ["HS384", "HS512"] {
            let signed = format!("extensions.sign('{claims}', 'k', '{algorithm}')");
            let said = database.scalar(&verify(&signed, &format!("'k', '{algorithm}'"))).await;
            assert_eq!(said[2], json!(valid), "{claims}");
        }
    }
}

/// An older one than what is written here goes by, with fewer arguments.
#[tokio::test]
async fn leaves_to_storage_api_what_it_made() {
    let database = Database::empty().await;
    database
        .run(
            "create schema storage; create table storage.migrations (id int primary key);
             create table storage.buckets (id text primary key, name text, owner uuid, public boolean, created_at timestamptz,
               updated_at timestamptz, avif_autodetection boolean, file_size_limit bigint, allowed_mime_types text[], owner_id text);
             create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text references storage.buckets,
               name text, owner uuid, created_at timestamptz default now(), updated_at timestamptz default now(),
               last_accessed_at timestamptz default now(), metadata jsonb, version text, owner_id text,
               path_tokens text[] generated always as (string_to_array(name, '/')) stored);
             create unique index bucketid_objname on storage.objects (bucket_id, name);
             create function storage.search(prefix text, bucketname text, limits int default 100, levels int default 1,
               offsets int default 0, search text default '', sortcolumn text default 'name', sortorder text default 'asc')
               returns table (name text) language sql as $$ select 'theirs' $$;
             create function storage.search_v2(prefix text, bucket_name text, limits int default 100, levels int default 1,
               start_after text default '') returns table (name text) language sql as $$ select 'theirs' $$;
             create function storage.get_size_by_bucket() returns table (size bigint) language sql as 'select 7::bigint';",
        )
        .await;
    for _ in 0..2 {
        bootstrap(&database.admin_url, &database.service_url).await.unwrap();
    }
    for (call, said) in [
        (
            "(select name from storage.search('a', 'b', 10, 1, 0, '', 'name', 'asc'))",
            json!("theirs"),
        ),
        ("(select name from storage.search_v2('a', 'b', 10, 1, ''))", json!("theirs")),
        ("(select size from storage.get_size_by_bucket())", json!(7)),
        // One that does not say so could delete nothing any more.
        ("(select count(*) from pg_trigger where tgname like 'protect_%_delete')", json!(0)),
        ("storage.allow_any_operation(array['object.get'])", json!(false)),
        // Each upload writes them.
        ("(select count(user_metadata) + count(archived_at) from storage.objects)", json!(0)),
        // It would let an object have no versions.
        ("(select to_regclass('storage.bucketid_objname') is null)", json!(true)),
        (
            "(select count(*) from pg_proc where pronamespace = 'storage'::regnamespace
               and proname in ('operation', 'filename', 'allow_any_operation', 'enforce_versioning_status_transition')
               and proowner <> 'supabase_storage_admin'::regrole)",
            json!(0),
        ),
    ] {
        assert_eq!(database.scalar(call).await, said, "{call}");
    }
}

#[tokio::test]
async fn deletes_no_object_without_its_file() {
    let database = Database::ready().await;
    let mut admin = PgConnection::connect(&database.admin_url).await.unwrap();
    for table in ["objects", "buckets"] {
        let delete = umber::sqlx::AssertSqlSafe(format!("delete from storage.{table}"));
        let refused = umber::sqlx::raw_sql(delete).execute(&mut admin).await.unwrap_err();
        assert!(refused.to_string().contains("Use the Storage API instead"), "{refused}");
    }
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
    assert!(broken.to_string().starts_with("migration 3_broken, line 2: "), "{broken}");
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

fn names(applied: Vec<umber::Applied>) -> Vec<String> {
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

#[tokio::test]
async fn drops_no_extension_that_would_go_on_working() {
    let database = Database::ready().await;
    let apply = async |sql: &str| {
        let directory = TempDir::new().unwrap();
        fs::write(directory.path().join("1_drop.sql"), sql).unwrap();
        migrate(&database.admin_url, directory.path()).await
    };
    let begins = "migration 1_drop, line 2: dropping";
    let theirs = "is not supported by Umber, which does its work";
    for (sql, name, more) in [
        (
            "\ndrop extension if exists pg_cron",
            "pg_cron",
            "; `drop schema cron cascade` takes its jobs away",
        ),
        (
            "select 1;\nDROP EXTENSION IF EXISTS hstore, \"pgmq\" CASCADE;",
            "pgmq",
            "; `drop schema pgmq cascade` takes its queues away",
        ),
        (
            "do $$ begin\ndrop extension if exists supabase_vault; end $$",
            "supabase_vault",
            "; `drop schema vault cascade` takes its secrets away",
        ),
        ("\ndrop extension if exists pg_graphql;", "pg_graphql", ""),
    ] {
        let refused = apply(sql).await.unwrap_err().to_string();
        assert_eq!(refused, format!("{begins} {name} {theirs}{more}"));
    }
    // The CLI writes the first into what it finds different.
    let applied =
        apply("drop extension if exists \"pg_net\"; drop extension if exists pgjwt, pg_net;").await;
    assert_eq!(applied.unwrap()[0].without, ["pg_net", "pgjwt"]);
}
