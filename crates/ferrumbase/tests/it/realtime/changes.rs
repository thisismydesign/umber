use super::*;

/// With `sql` run, every table published, and claims to sign tokens with.
async fn watched(configure: impl FnOnce(&mut Config), sql: &str) -> (Database, String, Value) {
    let database = Database::ready().await;
    let publish = "grant select on all tables in schema public to anon, authenticated;
        do $$ declare one text; begin
          for one in select oid::regclass from pg_class where relnamespace = 'public'::regnamespace and relkind = 'r' loop
            execute 'alter publication supabase_realtime add table ' || one;
          end loop;
        end $$";
    database.run(&format!("{sql}; {publish}")).await;
    let mut config = config(database.service_url.as_str());
    configure(&mut config);
    let url = serve_with(config).await;
    (database, url, json!({ "role": "authenticated", "sub": uuid::Uuid::new_v4() }))
}

fn watching(changes: Value, claims: Option<&Value>) -> Value {
    let token = claims.map(|claims| sign(claims.clone()));
    json!({ "config": { "postgres_changes": changes }, "access_token": token })
}

fn on(table: &str) -> Value {
    json!({ "event": "*", "schema": "public", "table": table })
}

const SUBSCRIBED: &str = "Subscribed to PostgreSQL";
const MISSED: &str = "Changes may have been missed";
/// The slots of a database.
const SLOTS: &str =
    "(select count(*) from pg_replication_slots where database = current_database())";

impl Client {
    /// Joined and following; the numbers of what it watches.
    async fn watch(&mut self, topic: &str, changes: Value, claims: Option<&Value>) -> Vec<u64> {
        let answer = self.ask(topic, "phx_join", watching(changes, claims)).await;
        assert_eq!(self.hear_system().await, ("ok".into(), SUBSCRIBED.into()), "{answer}");
        let watches = answer["response"]["postgres_changes"].as_array().unwrap();
        watches.iter().map(|one| one["id"].as_u64().unwrap()).collect()
    }

    async fn hear_system(&mut self) -> (String, String) {
        let frame = self.hear().await;
        assert_eq!([&frame[0], &frame[3]], [&json!("1"), &json!("system")], "{frame}");
        let payload = &frame[4];
        assert_eq!(payload["extension"], "postgres_changes");
        let text = |field: &str| payload[field].as_str().unwrap().to_owned();
        (text("status"), text("message"))
    }

    /// Is told that it was not told of something, and that it will be again.
    async fn misses_some(&mut self) {
        assert_eq!(self.hear_system().await, ("error".into(), MISSED.into()));
        assert_eq!(self.hear_system().await, ("ok".into(), SUBSCRIBED.into()));
    }

    /// The numbers of the watches concerned, and what changed.
    async fn hear_change(&mut self) -> (Value, Value) {
        let mut frame = self.hear().await;
        assert_eq!(frame[3], "postgres_changes", "{frame}");
        (frame[4]["ids"].take(), frame[4]["data"].take())
    }

    /// Why joining a table comes to nothing.
    async fn unable(&mut self, changes: Value, claims: &Value) -> String {
        let topic = format!("realtime:{}", uuid::Uuid::new_v4());
        let answer = self.ask(&topic, "phx_join", watching(changes, Some(claims))).await;
        assert_eq!(answer["status"], "ok", "{answer}");
        let (status, message) = self.hear_system().await;
        assert_eq!(status, "error");
        message
    }
}

const KINDS: &str = r#"
    create type shade as enum ('dark', 'light');
    create domain short as varchar(9);
    create schema hidden; create type hidden.pair as (a int, b text);
    do $$ begin
      execute 'alter role authenticator in database ' || current_database() || ' set bytea_output = escape';
    end $$;
    create table kinds (id bigint primary key, i int, b bool, t text, n numeric, f float8, u uuid, ts timestamptz,
      j jsonb, a int[], by bytea, s shade, d short, c char(5), p hidden.pair, secret text);
    revoke all on kinds from anon, authenticated;
"#;

#[tokio::test]
async fn tells_what_changed_as_clients_read_it() {
    let (database, url, ada) = watched(|_| {}, KINDS).await;
    database
        .run(
            "revoke select on kinds from anon, authenticated; grant select
        (id, i, b, t, n, f, u, ts, j, a, by, s, d, c, p) on kinds to authenticated",
        )
        .await;
    let mut client = Client::connect(&url).await;
    let some = json!({ "event": "UPDATE", "schema": "public", "table": "kinds", "select": ["t"] });
    let ids = client.watch("realtime:a", json!([on("kinds"), some, on("%")]), Some(&ada)).await;

    let row = r#"insert into kinds values (1, 7, true, 'é"x', 1.50, 1e20, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
        '2026-01-02 03:04:05.678901+02', '{"b": [1, null]}', '{1,null}', '\x01ff', 'dark', 'dd', 'cc', '(1,x)', 'secret')"#;
    database.run(row).await;
    let (told, mut data) = client.hear_change().await;
    assert_eq!(told, json!([ids[0], ids[2]]));
    let at = data["commit_timestamp"].take();
    let at = chrono::DateTime::parse_from_rfc3339(at.as_str().unwrap()).unwrap();
    assert!(chrono::Utc::now().signed_duration_since(at).num_seconds().abs() < 60);
    let columns = data["columns"].take();
    assert_eq!(columns.as_array().unwrap().len(), 15);
    assert_eq!(columns[9], json!({ "name": "a", "type": "_int4" }));
    let record = json!({
        "id": 1, "i": 7, "b": true, "t": "é\"x", "n": 1.5, "f": 1e20, "u": "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11",
        "ts": "2026-01-02T01:04:05.678901+00:00", "j": { "b": [1, null] }, "a": [1, null], "by": "01ff",
        "s": "dark", "d": "dd", "c": "cc   ", "p": "(1,x)",
    });
    let expected = json!({
        "schema": "public", "table": "kinds", "type": "INSERT", "commit_timestamp": null, "columns": null,
        "record": record, "errors": null,
    });
    assert_eq!(data.to_string(), {
        // As many digits as the client was given.
        let text = expected.to_string();
        text.replace("\"n\":1.5,", "\"n\":1.50,").replace("1e+20", "100000000000000000000")
    });

    database.run("update kinds set t = 'new', secret = null").await;
    let (told, data) = client.hear_change().await;
    assert_eq!(told, json!([ids[0], ids[2]]));
    assert_eq!([&data["record"]["t"], &data["old_record"]], [&json!("new"), &json!({ "id": 1 })]);
    let (told, data) = client.hear_change().await;
    assert_eq!(told, json!([ids[1]]));
    assert_eq!(data["record"], json!({ "id": 1, "t": "new" }));
    assert_eq!(data["columns"].as_array().unwrap().len(), 2);
    database.run("update kinds set id = 2").await;
    assert_eq!(client.hear_change().await.1["old_record"], json!({ "id": 1 }));
    assert_eq!(client.hear_change().await.1["record"]["id"], 2);
    database.run("delete from kinds").await;
    let (_, data) = client.hear_change().await;
    assert_eq!([&data["type"], &data["old_record"]], [&json!("DELETE"), &json!({ "id": 2 })]);
    assert_eq!(data.get("record"), None);
    client.hears_nothing().await;
}

#[tokio::test]
async fn tells_nobody_what_they_may_not_see() {
    let tables =
        "create table mine (id int, part text, owner uuid, x text, primary key (id, part));
        alter table mine enable row level security;
        create policy o on mine for select to authenticated using (owner = auth.uid());
        create table broken (id int primary key); alter table broken enable row level security;
        create policy o on broken for select to authenticated using (id / 0 = 1);
        create table nokey (x int);
        create table hidden (id int primary key, x text)";
    let (database, url, ada) = watched(|_| {}, tables).await;
    database
        .run(
            "revoke select on hidden, mine from anon, authenticated;
        grant select (x) on hidden to authenticated; grant select on mine to authenticated",
        )
        .await;
    let mut bo = ada.clone();
    bo["sub"] = json!(uuid::Uuid::new_v4());
    let (mut one, mut other, mut nobody) =
        (Client::connect(&url).await, Client::connect(&url).await, Client::connect(&url).await);
    let all = json!([{ "event": "*", "schema": "public" }]);
    one.watch("realtime:a", all.clone(), Some(&ada)).await;
    other.watch("realtime:a", all.clone(), Some(&bo)).await;
    nobody.watch("realtime:a", json!([on("mine")]), None).await;

    let owner = ada["sub"].as_str().unwrap();
    database
        .run(&format!(
            "insert into mine values (1, 'a', '{owner}', 'hers'), (1, 'b', null, 'nobody''s')"
        ))
        .await;
    let refused = json!({
        "schema": "public", "table": "mine", "type": "INSERT", "commit_timestamp": null, "columns": [],
        "record": {}, "errors": ["Error 401: Unauthorized"],
    });
    assert_eq!(nobody.hear_change().await.1, refused);
    assert_eq!(nobody.hear_change().await.1, refused);
    assert_eq!(one.hear_change().await.1["record"]["x"], "hers");
    // It is asked about as it is by then: whoever may see it now is told.
    database.run("update mine set x = 'new' where part = 'a'").await;
    let data = one.hear_change().await.1;
    assert_eq!([&data["type"], &data["record"]["x"]], [&json!("UPDATE"), &json!("new")]);
    assert_eq!(nobody.hear_change().await.1["errors"], refused["errors"]);
    // Whose it was cannot be asked any more, so everybody hears which it was, and no more than that.
    database.run("alter table mine replica identity full; delete from mine where part = 'a'").await;
    for client in [&mut one, &mut other] {
        let data = client.hear_change().await.1;
        assert_eq!(
            [&data["type"], &data["old_record"]],
            [&json!("DELETE"), &json!({ "id": 1, "part": "a" })]
        );
    }
    assert_eq!(nobody.hear_change().await.1["old_record"], json!({}));

    // A policy that fails lets nobody see, and is nobody else's trouble.
    database.run("insert into broken values (1); insert into nokey values (1); insert into hidden values (1, 'x')").await;
    for client in [&mut one, &mut other] {
        let data = client.hear_change().await.1;
        assert_eq!(data["errors"], json!(["Error 400: Bad Request, no primary key"]));
        assert_eq!(client.hear_change().await.1["errors"], refused["errors"]);
        client.hears_nothing().await;
    }
}

#[tokio::test]
async fn lets_no_policy_that_fails_for_one_silence_the_others() {
    // Not even an assertion, which ends the whole question; nor a table that cannot be asked about.
    let tables = "create table t (id int primary key); alter table t enable row level security;
        create function sure() returns boolean language plpgsql as $$ begin
          assert auth.uid()::text like '0%'; return true;
        end $$;
        create policy o on t for select to authenticated using (sure());
        create schema hidden; create domain hidden.key as int;
        create table odd (id hidden.key primary key); alter table odd enable row level security;
        create policy o on odd for select to authenticated using (true)";
    let (database, url, _) = watched(|_| {}, tables).await;
    let mut clients = vec![];
    for n in 0..3 {
        let sub = format!("{n}0000000-0000-4000-8000-000000000000");
        let claims = json!({ "role": "authenticated", "sub": sub });
        let mut client = Client::connect(&url).await;
        client.watch("realtime:a", json!([on("t"), on("odd")]), Some(&claims)).await;
        clients.push(client);
    }
    database.run("insert into odd values (1); insert into t values (1)").await;
    for client in &mut clients {
        client.misses_some().await;
    }
    assert_eq!(clients[0].hear_change().await.1["type"], "INSERT");
    database.run("delete from t").await;
    for client in &mut clients {
        assert_eq!(client.hear_change().await.1["type"], "DELETE");
    }
}

#[tokio::test]
async fn says_when_the_policies_could_not_be_asked() {
    let tables = "create table rooms (owner uuid); create table t (id int primary key, room int);
        alter table t enable row level security;
        create function slow() returns boolean language plpgsql as $$ begin
          perform pg_sleep(20) where auth.uid()::text like '1%'; return true;
        end $$;
        create policy o on t for select to authenticated using (slow() and (select count(*) from rooms) >= 0);
        create table open (id int primary key)";
    let (database, url, _) = watched(|_| {}, tables).await;
    let mut clients = vec![];
    for n in 0..2 {
        let sub = format!("{n}0000000-0000-4000-8000-000000000000");
        let claims = json!({ "role": "authenticated", "sub": sub });
        let mut client = Client::connect(&url).await;
        client.watch("realtime:a", json!([on("t"), on("open")]), Some(&claims)).await;
        clients.push(client);
    }
    // Somebody whose policy takes too long misses it; nobody else does.
    database.run("insert into t values (1); insert into open values (1)").await;
    assert_eq!(clients[0].hear_change().await.1["table"], "t");
    clients[1].misses_some().await;
    for client in &mut clients {
        assert_eq!(client.hear_change().await.1["table"], "open");
    }
    // As does everybody when a table is locked.
    let mut other = writer(&database).await;
    run(&mut other, "begin; lock table rooms").await;
    database.run("insert into t values (2); insert into open values (2)").await;
    for client in &mut clients {
        client.misses_some().await;
        assert_eq!(client.hear_change().await.1["table"], "open");
    }
    run(&mut other, "rollback").await;
    database.run("insert into t values (3)").await;
    assert_eq!(clients[0].hear_change().await.1["record"]["id"], 3);
}

#[tokio::test]
async fn blames_nobody_for_the_time_others_take() {
    let table = "create table t (id int primary key); alter table t enable row level security;
        create policy o on t for select to authenticated using (pg_sleep(1) is not null)";
    let (database, url, _) = watched(|_| {}, table).await;
    let mut clients = vec![];
    for _ in 0..6 {
        let claims = json!({ "role": "authenticated", "sub": uuid::Uuid::new_v4() });
        let mut client = Client::connect(&url).await;
        client.watch("realtime:a", json!([on("t")]), Some(&claims)).await;
        clients.push(client);
    }
    database.run("insert into t values (1)").await;
    for client in &mut clients {
        assert_eq!(client.hear_change().await.1["record"]["id"], 1);
    }
}

#[tokio::test]
async fn keeps_what_a_policy_remembers_from_the_next() {
    let tables = "create table rooms (id int, owner uuid); create table t (id int primary key, room int);
        alter table t enable row level security;
        create function mine() returns int language plpgsql security definer as $$ begin
          if coalesce(current_setting('app.room', true), '') = '' then
            perform set_config('app.room', (select id::text from rooms where owner = auth.uid()), false);
          end if;
          return current_setting('app.room')::int;
        end $$;
        create policy o on t for select to authenticated using (room = mine())";
    let (database, url, _) = watched(|_| {}, tables).await;
    let mut clients = vec![];
    for n in 0..4 {
        let claims = json!({ "role": "authenticated", "sub": uuid::Uuid::new_v4() });
        let sub = claims["sub"].as_str().unwrap();
        database.run(&format!("insert into rooms values ({n}, '{sub}')")).await;
        let mut client = Client::connect(&url).await;
        client.watch("realtime:a", json!([on("t")]), Some(&claims)).await;
        clients.push(client);
    }
    database.run("insert into t select n, n from generate_series(0, 3) n").await;
    for (n, client) in clients.iter_mut().enumerate() {
        assert_eq!(client.hear_change().await.1["record"]["room"], n);
        client.hears_nothing().await;
    }
}

#[tokio::test]
async fn tells_the_last_state_of_a_row_last() {
    let table = "create table t (id int primary key, v int)";
    let (database, url, _) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    let mut one = on("t");
    one["filter"] = json!("id=eq.450");
    client.watch("realtime:a", json!([one]), None).await;
    let mut other = writer(&database).await;
    for sql in [
        "insert into t select n, 0 from generate_series(1, 450) n",
        "update t set v = 1",
        "update t set v = 2 where id = 450",
    ] {
        run(&mut other, sql).await;
    }
    for v in 0..3 {
        assert_eq!(client.hear_change().await.1["record"]["v"], v);
    }
}

#[tokio::test]
async fn drops_who_brings_patterns_that_take_too_long() {
    let table = "create table t (id int primary key, x text)";
    let (database, url, _) = watched(|_| {}, table).await;
    let (mut slow, mut quick) = (Client::connect(&url).await, Client::connect(&url).await);
    let watch = |filter: &str| json!([{ "event": "*", "schema": "public", "table": "t", "filter": filter }]);
    slow.watch("realtime:a", watch("x=match.(a?b?a?b?){100}c"), None).await;
    // Whatever else comes over the same connection.
    slow.watch("realtime:b", watch("x=match.(b?a?b?a?){100}c"), None).await;
    quick.watch("realtime:a", watch("x=like.ab%b"), None).await;
    let long = |id: i32| format!("insert into t values ({id}, repeat('ab', 20000))");
    let ended = ("error".to_owned(), "The filter on x takes too long to match".to_owned());
    // One of the two uses up the share, so the other has none left, and its turn comes with the next.
    database.run(&long(1)).await;
    let mut said =
        vec![slow.hear_system().await, slow.hear_system().await, slow.hear_system().await];
    said.sort();
    let missed = [("error", MISSED), ("ok", SUBSCRIBED)];
    let [missed, again] = missed.map(|(status, message)| (status.to_owned(), message.to_owned()));
    assert_eq!(said, [missed, ended.clone(), again]);
    database.run(&long(2)).await;
    assert_eq!(slow.hear_system().await, ended);
    for id in [1, 2] {
        assert_eq!(quick.hear_change().await.1["record"]["id"], id);
    }
    quick.ask("realtime:a", "phx_leave", json!({})).await;
    // The slot is not kept for the one that is left, which is told of nothing any more.
    until(async || database.scalar(SLOTS).await == json!(0)).await;
}

/// Conditions on a text, each on a channel of its own.
async fn watch_texts(client: &mut Client, filters: &[&str], claims: &Value) {
    for (n, filter) in filters.iter().enumerate() {
        let watch = json!({ "event": "*", "schema": "public", "table": "t", "filter": filter });
        client.watch(&format!("realtime:{n}"), json!([watch]), Some(claims)).await;
    }
}

#[tokio::test]
async fn ends_nothing_for_the_length_of_a_row() {
    let table = "create table t (id int primary key, owner uuid, x text);
        alter table t enable row level security;
        create policy o on t for select to authenticated using (owner = auth.uid())";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    let filters = ["x=like.%urgent%", "x=ilike.%urgent%", "x=match.(urgent|now)$"];
    watch_texts(&mut client, &filters, &ada).await;
    // Another's, which is nothing to this client; its own, which it is told that it missed; and a short one.
    let owner = ada["sub"].as_str().unwrap();
    for (n, whose, long) in
        [(1, "null".to_owned(), 3_000_000), (2, format!("'{owner}'"), 3_000_000)]
    {
        database.run(&format!("insert into t values ({n}, {whose}, repeat('x', {long}))")).await;
    }
    for _ in filters {
        client.misses_some().await;
    }
    let short = format!("insert into t values (3, '{owner}', 'now urgent')");
    database.run(&short).await;
    for _ in filters {
        assert_eq!(client.hear_change().await.1["record"]["id"], 3);
    }
    client.hears_nothing().await;
}

#[tokio::test]
async fn takes_nothing_from_short_rows_for_long_ones() {
    let table = "create table t (id int primary key, x text)";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    let filters: [_; 8] = std::array::from_fn(|n| format!(r"x=match.\d+ (urgent|now{n})$"));
    watch_texts(&mut client, &filters.each_ref().map(String::as_str), &ada).await;
    // Each of these takes more than a client's share, since they may come in more than one page.
    database
        .run(
            "insert into t select n, repeat('1 ', 100000) from generate_series(1, 4) n;
              insert into t values (5, '1 urgent')",
        )
        .await;
    let (mut told, mut missed) = (0, 0);
    while told < filters.len() {
        let frame = client.hear().await;
        if frame[3] == "system" {
            assert!(
                [MISSED, SUBSCRIBED].contains(&frame[4]["message"].as_str().unwrap()),
                "{frame}"
            );
            missed += 1;
        } else {
            assert_eq!(frame[4]["data"]["record"]["id"], 5);
            told += 1;
        }
    }
    assert!(missed > 0);
}

#[tokio::test]
async fn filters_text_whose_case_does_not_matter() {
    let table = "create extension citext with schema extensions;
        create table t (id int primary key, x extensions.citext)";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    let filters: [(&str, &[u64]); 7] = [
        ("x=like.ab%", &[1, 2]),
        ("x=match.^ab", &[1, 2]),
        ("x=not.like.ab%", &[3]),
        ("x=eq.ab", &[2]),
        ("x=in.(ab)", &[2]),
        ("x=neq.ab", &[1, 3]),
        ("x=gt.ab", &[1, 3]),
    ];
    let watches = filters.iter().map(
        |(filter, _)| json!({ "event": "*", "schema": "public", "table": "t", "filter": filter }),
    );
    let ids = client.watch("realtime:a", watches.collect(), Some(&ada)).await;
    database.run("insert into t values (1, 'ABc'), (2, 'AB'), (3, 'x')").await;
    for row in 1..=3 {
        let hears = filters.iter().zip(&ids).filter(|((_, rows), _)| rows.contains(&row));
        let expected: Vec<_> = hears.map(|(_, id)| id).collect();
        assert_eq!(client.hear_change().await.0, json!(expected), "{row}");
    }
}

#[tokio::test]
async fn lets_policies_read_the_vault() {
    let keys = "one=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let table = "create table t (id int primary key); alter table t enable row level security;
        create function secret() returns text language sql stable security definer set search_path = ''
          as $$ select decrypted_secret from vault.decrypted_secrets where name = 'a' $$;
        create policy o on t for select to authenticated using (public.secret() = 's3cret')";
    let keys = ferrumbase::EncryptionKeys::parse(keys).unwrap();
    let with = |config: &mut Config| config.encryption_keys = keys.clone();
    let (database, url, ada) = watched(with, table).await;
    let secret = tempfile::TempDir::new().unwrap();
    let sql = "select vault.create_secret('s3cret', 'a')";
    std::fs::write(secret.path().join("1_secret.sql"), sql).unwrap();
    ferrumbase::migrate_with(&keys, &database.admin_url, secret.path()).await.unwrap();
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t")]), Some(&ada)).await;
    database.run("insert into t values (1)").await;
    assert_eq!(client.hear_change().await.1["record"]["id"], 1);
}

#[tokio::test]
async fn says_which_columns_are_not_told() {
    let table =
        "create table t (id int primary key, a int, b int generated always as (a * 2) stored)";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    let mut filtered = on("t");
    filtered["filter"] = json!("b=eq.2");
    let version = database.scalar("current_setting('server_version_num')::int / 10000").await;
    let mut columns = json!([{ "name": "id", "type": "int4" }, { "name": "a", "type": "int4" }]);
    let mut record = json!({ "id": 1, "a": 1 });
    if version.as_u64() >= Some(18) {
        columns.as_array_mut().unwrap().push(json!({ "name": "b", "type": "int4" }));
        record["b"] = json!(2);
    } else {
        let message = client.unable(json!([filtered]), &ada).await;
        assert!(message.contains("column b is not in what the publication"), "{message}");
        filtered = on("t");
    }
    client.watch("realtime:a", json!([filtered]), Some(&ada)).await;
    database.run("insert into t values (1, 1)").await;
    let data = client.hear_change().await.1;
    assert_eq!([&data["columns"], &data["record"]], [&columns, &record]);
}

#[tokio::test]
async fn waits_for_a_slot_as_long_as_it_takes() {
    let table = "create schema closed; create table closed.t (id int primary key);
        grant select on closed.t to authenticated; alter publication supabase_realtime add table closed.t;
        do $$ begin
          execute 'alter role authenticator in database ' || current_database() || ' set lock_timeout = 100';
        end $$";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut other = writer(&database).await;
    run(&mut other, "begin; select pg_current_xact_id()").await;
    let mut client = Client::connect(&url).await;
    // Also of a schema that the server's own role is not let into.
    let all = watching(json!([{ "event": "*", "schema": "*" }]), Some(&ada));
    client.ask("realtime:a", "phx_join", all).await;
    let waits = "(select count(*) from pg_stat_activity where datname = current_database()
        and query ~ 'open_changes' and wait_event_type = 'Lock')";
    until(async || database.scalar(waits).await == json!(1)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    run(&mut other, "commit").await;
    assert_eq!(client.hear_system().await, ("ok".into(), SUBSCRIBED.into()));
    database.run("insert into closed.t values (1)").await;
    assert_eq!(client.hear_change().await.1["record"]["id"], 1);
}

#[tokio::test]
async fn goes_by_the_token_of_the_moment() {
    let table = "create table mine (id int primary key, owner uuid); alter table mine enable row level security;
        create policy o on mine for select to authenticated using (owner = auth.uid())";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("mine")]), Some(&ada)).await;
    let mut bo = ada.clone();
    bo["sub"] = json!(uuid::Uuid::new_v4());
    let token = json!({ "access_token": sign(bo.clone()) });
    client.say(json!(["1", null, "realtime:a", "access_token", token])).await;
    client.hears_nothing().await;
    let (ada, bo) = (ada["sub"].as_str().unwrap(), bo["sub"].as_str().unwrap());
    database.run(&format!("insert into mine values (1, '{ada}'), (2, '{bo}')")).await;
    assert_eq!(client.hear_change().await.1["record"]["id"], 2);
}

#[tokio::test]
async fn lets_no_filter_tell_what_may_not_be_read_any_more() {
    let (database, url, ada) = watched(|_| {}, "create table t (id int primary key, x int)").await;
    let mut client = Client::connect(&url).await;
    let mut filtered = on("t");
    filtered["filter"] = json!("x=eq.1");
    let ids = client.watch("realtime:a", json!([on("t"), filtered]), Some(&ada)).await;
    database.run("insert into t values (1, 1)").await;
    assert_eq!(client.hear_change().await.0, json!(ids));
    database
        .run("revoke select on t from authenticated; grant select (id) on t to authenticated")
        .await;
    database.run("insert into t values (2, 1)").await;
    let (told, data) = client.hear_change().await;
    assert_eq!((told, &data["record"]), (json!([ids[0]]), &json!({ "id": 2 })));

    // Nor may anybody be told as somebody whom the server cannot be.
    let mut owner = ada.clone();
    owner["role"] = json!("postgres");
    let mut other = Client::connect(&url).await;
    other.watch("realtime:a", json!([on("t")]), Some(&owner)).await;
    database.run("insert into t values (3, 1)").await;
    assert_eq!(other.hear_change().await.1["errors"], json!(["Error 401: Unauthorized"]));
}

#[tokio::test]
async fn filters_with_every_operator() {
    let table = "create table t (id int primary key, x int, w text, y bool, l text);
        alter table t replica identity full";
    let (database, url, ada) = watched(|_| {}, table).await;
    let mut client = Client::connect(&url).await;
    // By the ids of the rows below for which each holds.
    let filters: [(&str, &[u64]); 24] = [
        ("x=eq.2,x=eq.2", &[2]),
        ("x=not.eq.2", &[1, 3]),
        ("x=neq.2", &[1, 3]),
        ("x=lt.2", &[1]),
        ("x=lte.2", &[1, 2]),
        ("x=gt.2", &[3]),
        ("x=gte.2", &[2, 3]),
        ("x=in.(1,3)", &[1, 3]),
        ("x=not.in.(1,3)", &[2]),
        ("w=in.(\"a,b\",ab)", &[2, 3]),
        ("w=like.a%", &[1, 2, 3]),
        ("w=not.like.%b", &[1]),
        ("w=like.A%", &[]),
        ("w=ilike.A%", &[1, 2, 3]),
        ("w=match.^a.b$", &[3]),
        ("w=imatch.^A", &[1, 2, 3]),
        ("w=eq.\"a,b\"", &[3]),
        ("y=is.true", &[1]),
        ("y=not.is.true", &[2, 3, 4]),
        ("y=is.unknown", &[3, 4]),
        ("x=is.null", &[4]),
        ("x=not.is.null", &[1, 2, 3]),
        ("x=isdistinct.2", &[1, 3, 4]),
        ("x=gt.1,w=match.b", &[2, 3]),
    ];
    let watches = filters.iter().map(
        |(filter, _)| json!({ "event": "*", "schema": "public", "table": "t", "filter": filter }),
    );
    let ids = client.watch("realtime:a", watches.collect(), Some(&ada)).await;
    let rows = "insert into t values (1, 1, 'a', true), (2, 2, 'ab', false), (3, 3, 'a,b', null), (4, null, null, null)";
    database.run(rows).await;
    let numbers = |row: u64| {
        let hears = filters.iter().zip(&ids).filter(|((_, rows), _)| rows.contains(&row));
        json!(hears.map(|(_, id)| id).collect::<Vec<_>>())
    };
    for id in 1..=4 {
        let (told, data) = client.hear_change().await;
        assert_eq!((&told, &data["record"]["id"]), (&numbers(id), &json!(id)));
    }
    // What it was decides, when all of it is known.
    database.run("delete from t where id = 2").await;
    let (told, data) = client.hear_change().await;
    assert_eq!((told, &data["old_record"]["w"]), (numbers(2), &json!("ab")));
}

#[tokio::test]
async fn says_why_nothing_can_be_told() {
    let table = "create table t (id int primary key, x int, w text, b bool, secret text)";
    let (database, url, ada) = watched(|_| {}, table).await;
    database
        .run(
            "revoke select on t from authenticated;
        grant select (id, x, w, b) on t to authenticated; create table quiet (id int)",
        )
        .await;
    let mut client = Client::connect(&url).await;
    let raised = "Exception: ERROR P0001 (raise_exception)";
    let many: Vec<_> = (0..101).map(|n: i32| n.to_string()).collect();
    for (filter, reason) in [
        ("zz=eq.1", format!("{raised} invalid column for filter zz")),
        ("secret=eq.1", format!("{raised} invalid column for filter secret")),
        ("x=eq.y", "Exception: ERROR 22P02 invalid input syntax for type integer: \"y\"".into()),
        (
            &format!("x=in.({})", many.join(",")),
            format!("{raised} too many values for `in` filter. Maximum 100"),
        ),
        (
            "b=is.maybe",
            format!("{raised} invalid value for is filter: must be null, true, false, or unknown"),
        ),
        ("x=is.true", format!("{raised} is true filter requires a boolean column, got integer")),
        (
            "x=like.1",
            format!("{raised} operator like requires a text-compatible column type, got integer"),
        ),
        (
            "x=match.1",
            format!("{raised} operator match requires a text-compatible column type, got integer"),
        ),
        (
            "x=imatch.1",
            format!("{raised} operator imatch requires a text-compatible column type, got integer"),
        ),
        (
            "w=match.(a?b?c?d?e?){255}",
            format!(
                "{raised} invalid regular expression for match filter: invalid regular expression: regular expression is too complex"
            ),
        ),
        (
            "w=match.(",
            format!(
                "{raised} invalid regular expression for match filter: invalid regular expression: parentheses () not balanced"
            ),
        ),
        (
            r"w=match.(a)\1",
            format!(
                "{raised} invalid regular expression for match filter: invalid regular expression: back references are not supported by Ferrumbase"
            ),
        ),
    ] {
        let mut watch = on("t");
        watch["filter"] = json!(filter);
        let mut good = on("t");
        good["filter"] = json!("x=eq.1");
        let message = client.unable(json!([good, watch]), &ada).await;
        assert!(
            message
                .starts_with("Unable to subscribe to changes with given parameters. An exception")
        );
        assert!(message.ends_with(&format!(" {reason}")), "{filter}: {message}");
    }
    for (watch, reason) in [
        (
            json!({ "event": "*", "schema": "public", "table": "t", "select": ["secret"] }),
            "invalid column for select secret",
        ),
        (
            on("quiet"),
            "Please check Realtime is enabled for the given connect parameters: \
            [event: *, schema: public, table: quiet, filters: [], select: nil]",
        ),
        (
            json!({ "event": "*" }),
            "No subscription params provided. Please provide at least a `schema` or `table` \
            to subscribe to: {\"event\":\"*\"}",
        ),
    ] {
        // One that is wrong is the end of all.
        let message = client.unable(json!([on("t"), watch]), &ada).await;
        assert!(message.ends_with(reason), "{message}");
    }
    let mut later = on("t");
    later["filter"] = json!("zz=eq.1");
    let message = client.unable(json!([on("quiet"), later]), &ada).await;
    assert!(message.contains("table: quiet"), "{message}");
    let mut stranger = ada.clone();
    stranger["role"] = json!("no_such_role");
    let mut select = on("t");
    select["select"] = json!(["x"]);
    let message = client.unable(json!([select]), &stranger).await;
    assert!(message.contains("no_such_role"), "{message}");

    let mut refusal =
        async |changes: Value| client.refusal("realtime:a", watching(changes, None)).await;
    assert!(refusal(json!([5])).await.starts_with("InvalidJoinPayload: "));
    assert!(refusal(json!(vec![on("t"); 101])).await.contains("At most 100 things"));
    let mut many = on("t");
    many["filter"] = json!(vec!["x=eq.1"; 51].join(","));
    assert!(refusal(json!([many, many])).await.contains("At most 100 filters"));
    many["filter"] = json!(format!("w=eq.{}", "x".repeat(33_000)));
    assert!(refusal(json!([many])).await.contains("At most 32 KiB"));
    assert_eq!(client.watch("realtime:a", json!([null, on("t")]), None).await.len(), 1);
    for n in 0..4 {
        client.watch(&format!("realtime:{n}"), json!(vec![on("t"); 100]), None).await;
    }
    let reason = client.refusal("realtime:4", watching(json!(vec![on("t"); 100]), None)).await;
    assert_eq!(reason, "ChannelRateLimitReached: At most 500 things to watch, or filters");
}

#[tokio::test]
async fn says_what_to_change_when_postgresql_does_not_log_enough() {
    // It cannot be set for a test, so the question is answered by another.
    let answer = "create table t (id int primary key);
        create function current_setting(text) returns text language sql as $$ select 'replica' $$;
        do $$ begin
          execute 'alter role authenticator in database ' || current_database() || ' set search_path = public, pg_catalog';
        end $$";
    let (_database, url, _) = watched(|_| {}, answer).await;
    let mut client = Client::connect(&url).await;
    let reason = client.refusal("realtime:a", watching(json!([on("t")]), None)).await;
    assert!(
        reason.starts_with("NotSupported: ")
            && reason.contains("alter system set wal_level = logical"),
        "{reason}"
    );
    client.join("realtime:a", json!({})).await;
    // One that says nothing of tables may still only want the channel.
    assert_eq!(client.ask("realtime:b", "phx_join", json!({})).await["status"], "ok");
    assert_eq!(client.hear_system().await, ("error".into(), reason));
}

#[tokio::test]
async fn answers_when_it_works_if_asked_to_wait() {
    let (database, url, ada) = watched(|_| {}, "create table t (id int primary key)").await;
    let mut client = Client::connect(&url).await;
    let mut joining = watching(json!([on("t")]), Some(&ada));
    joining["config"]["presence"] = json!({ "enabled": true });
    let mut waiting = async |topic: &str, table: &str, timeout: u64| {
        joining["config"]["postgres_changes"] = json!([on(table)]);
        joining["config"]["postgres_changes_options"] = json!({ "wait": true, "timeout": timeout });
        client.say(json!(["1", "2", topic, "phx_join", joining])).await;
        client.hear().await
    };
    // A slot begins once this has ended.
    let mut other = writer(&database).await;
    run(&mut other, "begin; select pg_current_xact_id()").await;
    let late = "PostgresChangesSubscribeTimeout: Timed out after 50ms waiting for the postgres_changes subscription";
    assert_eq!(
        waiting("realtime:a", "t", 50).await[4],
        json!({ "status": "error", "response": { "reason": late } })
    );
    run(&mut other, "commit").await;
    let answer = waiting("realtime:b", "t", 60_000).await;
    assert_eq!([&answer[1], &answer[4]["status"]], [&json!("2"), &json!("ok")], "{answer}");
    let answer = waiting("realtime:c", "nope", 60_000).await;
    // The first channel told of itself in between.
    let rest = [client.hear().await, client.hear().await, client.hear().await];
    let said: Vec<_> = rest.iter().map(|frame| (&frame[2], &frame[3])).collect();
    let (b, c) = (json!("realtime:b"), json!("realtime:c"));
    assert_eq!(answer[3], "presence_state", "{answer}");
    let expected = [(&b, json!("system")), (&c, json!("phx_reply")), (&c, json!("system"))];
    assert_eq!(said, expected.each_ref().map(|(topic, event)| (*topic, event)));
    let reason = rest[1][4]["response"]["reason"].as_str().unwrap();
    assert!(
        reason.starts_with("RealtimeDisabledForConfiguration: Unable to subscribe"),
        "{reason}"
    );
}

#[tokio::test]
async fn tells_old_clients_as_they_expect() {
    let (database, url, ada) = watched(|_| {}, "create table t (id int primary key, x int)").await;
    let mut client = Client::connect(&url).await;
    let topics = ["realtime:public:t:x=eq.7", "realtime:public:t", "realtime:*"];
    for topic in topics {
        let answer =
            client.ask(topic, "phx_join", json!({ "user_token": sign(ada.clone()) })).await;
        assert_eq!(answer["response"]["postgres_changes"].as_array().unwrap().len(), 1);
        assert_eq!(client.hear_system().await.1, SUBSCRIBED);
    }
    database.run("insert into t values (1, 7)").await;
    let mut told = vec![];
    for _ in topics {
        let frame = client.hear().await;
        assert_eq!(
            [&frame[3], &frame[4]["record"]],
            [&json!("INSERT"), &json!({ "id": 1, "x": 7 })]
        );
        told.push(frame[2].as_str().unwrap().to_owned());
    }
    told.sort();
    assert_eq!(told, ["realtime:*", "realtime:public:t", "realtime:public:t:x=eq.7"]);
}

#[tokio::test]
async fn keeps_a_slot_only_while_somebody_watches() {
    let tables = "create table t (id int primary key); create table quiet (id int primary key)";
    let (database, url, _) = watched(|_| {}, tables).await;
    let mut client = Client::connect(&url).await;
    client.join("realtime:a", json!({})).await;
    assert_eq!(database.scalar(SLOTS).await, json!(0));
    client.watch("realtime:b", json!([on("t")]), None).await;
    let slot = "(select jsonb_build_array(temporary, plugin) from pg_replication_slots where database = current_database())";
    assert_eq!(database.scalar(slot).await, json!([true, "pgoutput"]));
    client.ask("realtime:b", "phx_leave", json!({})).await;
    assert_eq!(client.hear().await[3], "phx_close");
    until(async || database.scalar(SLOTS).await == json!(0)).await;
    // And again.
    client.watch("realtime:b", json!([on("t")]), None).await;
    database.run("insert into quiet values (1); insert into t values (1)").await;
    assert_eq!(client.hear_change().await.1["record"], json!({ "id": 1 }));
}

#[tokio::test]
async fn says_when_changes_were_missed() {
    let (database, url, _) = watched(|_| {}, "create table t (id int primary key)").await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t")]), None).await;
    let slot = "(select to_jsonb(active_pid) from pg_replication_slots where database = current_database())";
    let first = database.scalar(slot).await;
    database.run(&format!("select pg_terminate_backend({first})")).await;
    client.misses_some().await;
    assert_ne!(database.scalar(slot).await, first);
    database.run("insert into t values (1)").await;
    assert_eq!(client.hear_change().await.1["record"]["id"], 1);
    // The other connection, which asks who may see them, is missed when there is something to ask.
    let asking = "select count(pg_terminate_backend(pid, 10000)) from pg_stat_activity
        where datname = current_database() and usename = 'authenticator'
          and pid not in (select active_pid from pg_replication_slots where active_pid is not null)";
    database.run(asking).await;
    database.run("insert into t values (2)").await;
    client.misses_some().await;
}

#[tokio::test]
async fn has_postgresql_keep_only_so_much() {
    let table = "create table t (id int primary key, x text)";
    let (database, url, _) = watched(|config| config.realtime_max_wal = 0, table).await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t")]), None).await;
    database.run("insert into t values (1)").await;
    assert_eq!(client.hear_system().await, ("error".into(), MISSED.into()));

    // As a rule it is asked to keep less, long before that.
    let (database, url, _) = watched(|_| {}, table).await;
    database.run(&format!("alter database {} set track_functions = 'all'", database.name)).await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t")]), None).await;
    database.run("create table other (x text)").await;
    let much = "insert into other select repeat(md5(i::text), 60) from generate_series(1, 12000) i";
    let asked = "(select calls from pg_stat_user_functions where funcname = 'tidy_changes')";
    until(async || {
        database.run(much).await;
        database.scalar(asked).await.as_u64() > Some(0)
    })
    .await;
}

#[tokio::test]
async fn lets_a_large_transaction_hold_up_no_change() {
    let small = |config: &mut Config| config.realtime_max_message_size = 100_000;
    let tables = "create table t (id int primary key); create table one (id int primary key)";
    let (database, url, _) = watched(small, tables).await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t"), on("one")]), None).await;
    let mut other = writer(&database).await;
    run(&mut other, "begin; insert into t select generate_series(1, 15000)").await;
    run(&mut other, "commit; insert into one values (0)").await;
    let (mut before, mut last) = (0, 0);
    while last < 15_000 {
        let record = client.hear_change().await.1["record"]["id"].as_u64().unwrap();
        if record == 0 {
            before = last;
        } else {
            assert_eq!(record, last + 1);
            last = record;
        }
    }
    assert!(before < last, "{before}");
}

#[tokio::test]
async fn leaves_out_what_is_too_much() {
    let small = |config: &mut Config| config.realtime_max_message_size = 1000;
    let table = "create table t (id int primary key, x text, y text); create table quiet (id int primary key, x text)";
    let (database, url, _) = watched(small, table).await;
    let mut client = Client::connect(&url).await;
    client.watch("realtime:a", json!([on("t")]), None).await;
    database.run("insert into t values (1, 'short', repeat('x', 1000))").await;
    let data = client.hear_change().await.1;
    assert_eq!(data["record"], json!({ "id": 1, "x": "short" }));
    assert_eq!(data["errors"], json!(["Error 413: Payload Too Large"]));
    // Several clients who each select in several ways.
    let mut others =
        [Client::connect(&url).await, Client::connect(&url).await, Client::connect(&url).await];
    let selects = (0..7).map(
        |n| json!({ "event": "*", "schema": "public", "table": "t", "select": vec!["y"; n + 1] }),
    );
    let selects: Value = selects.collect();
    for other in &mut others {
        other.watch("realtime:a", selects.clone(), None).await;
    }
    database.run("insert into t values (2, null, repeat('y', 900))").await;
    client.hear_change().await;
    for other in &mut others {
        for _ in 0..7 {
            assert_eq!(other.hear_change().await.1["record"]["id"], 2);
        }
    }
    drop(others);
    // So long that it is not even looked at, which is nothing to those who watch other tables.
    database.run("insert into quiet values (1, repeat('x', 64001))").await;
    database.run("insert into t values (3)").await;
    assert_eq!(client.hear_change().await.1["record"]["id"], 3);
    // And then more than one transaction may bring.
    let long = "insert into t values (4, 'x', repeat('x', 64001))";
    let many = "insert into t select n, 'x' from generate_series(5, 1000) n";
    let longer = "update t set y = y || 'x' where id = 4";
    let gone = "alter table t replica identity full; delete from t where id = 4";
    for (much, most) in [(long, 0), (longer, 0), (gone, 0), (many, 300)] {
        database.run(much).await;
        let mut heard = 0;
        let said = loop {
            let mut frame = client.hear().await;
            if frame[3] == "system" {
                break frame[4]["message"].take();
            }
            heard += 1;
        };
        assert_eq!(said, MISSED);
        assert!(heard <= most, "{heard}");
        while client.hear().await[3] != "system" {}
    }
}

#[tokio::test]
async fn gets_over_tables_that_change() {
    let tables = "create table t (id int primary key, x text, y int, n int); create table gone (id int primary key)";
    let (database, url, ada) = watched(|_| {}, tables).await;
    let mut client = Client::connect(&url).await;
    let watch =
        |filter: &str| json!({ "event": "*", "schema": "public", "table": "t", "filter": filter });
    let texts = json!([watch("x=like.a%"), watch("x=like.b%")]);
    client.watch("realtime:a", texts, Some(&ada)).await;
    client.watch("realtime:b", json!([watch("id=gt.0")]), Some(&ada)).await;
    client.watch("realtime:d", json!([watch("y=eq.1")]), Some(&ada)).await;
    client.watch("realtime:f", json!([watch("n=eq.1"), watch("n=eq.2")]), Some(&ada)).await;
    client.watch("realtime:c", json!([on("gone")]), Some(&ada)).await;
    database.run("begin; insert into gone values (1); drop table gone; commit").await;
    // What was no JSON then is none now.
    database.run("create table odd (id int primary key, x text); alter publication supabase_realtime add table odd;
        grant select on odd to authenticated").await;
    client.watch("realtime:e", json!([on("odd")]), Some(&ada)).await;
    let change = "begin; insert into odd values (1, '{} , oops'); alter table odd alter x type jsonb using '{}'; commit";
    database.run(change).await;
    assert_eq!(client.hear_change().await.1["record"], json!({ "id": 1, "x": "{} , oops" }));
    database
        .run("alter table t alter x type int using null; alter table t rename y to z; alter table t alter n type uuid using null; insert into t values (1, 1)")
        .await;
    // Whose filter works no longer is told so, once.
    let (mut told, mut said) = (vec![], vec![]);
    for _ in 0..4 {
        let frame = client.hear().await;
        said.push(frame[4]["message"].clone());
        told.push(frame[2].as_str().unwrap().to_owned());
    }
    told.sort();
    assert_eq!(told, ["realtime:a", "realtime:b", "realtime:d", "realtime:f"]);
    for column in ["x", "y", "n"] {
        let message = format!("The filter on {column} does not work any more");
        assert!(said.contains(&json!(message)), "{said:?}");
    }
    database.run("insert into t values (2, 1)").await;
    let frame = client.hear().await;
    assert_eq!([&frame[2], &frame[4]["data"]["record"]["id"]], [&json!("realtime:b"), &json!(2)]);
    client.hears_nothing().await;
}

#[tokio::test]
async fn says_so_when_the_database_is_not_there() {
    let (database, url, _) = watched(|_| {}, "create table t (id int primary key)").await;
    let mut client = Client::connect(&url).await;
    let joining = watching(json!([on("t")]), None);
    client.watch("realtime:a", json!([on("t")]), None).await;
    let gone = format!("alter database {0} rename to {0}_gone", database.name);
    let end = format!(
        "select count(pg_terminate_backend(pid, 10000)) from pg_stat_activity where datname = '{}'",
        database.name
    );
    let server = ferrumbase_testing::admin_url();
    // One by one, since others hear of it only at the end of a transaction.
    for sql in [format!("alter database {} allow_connections false", database.name), end, gone] {
        ferrumbase_testing::run(server.as_str(), &sql).await;
    }
    let unanswered =
        ("error".to_owned(), "Realtime was unable to connect to the project database".to_owned());
    assert_eq!(client.hear_system().await, ("error".into(), MISSED.into()));
    // Whoever comes meanwhile.
    let answer = client.ask("realtime:b", "phx_join", joining.clone()).await;
    assert_eq!(answer["status"], "ok");
    assert_eq!(client.hear_system().await, unanswered);
    let back = format!(
        "alter database {0}_gone rename to {0}; alter database {0} allow_connections true",
        database.name
    );
    ferrumbase_testing::run(server.as_str(), &back).await;
    for _ in 0..2 {
        while client.hear_system().await.1 != SUBSCRIBED {}
    }

    // It can be asked, but not followed.
    client.ask("realtime:a", "phx_leave", json!({})).await;
    client.hear().await;
    client.ask("realtime:b", "phx_leave", json!({})).await;
    client.hear().await;
    until(async || database.scalar(SLOTS).await == json!(0)).await;
    let may = |what: &str| format!("{what} service_role");
    database.run(&may("revoke execute on function realtime.open_changes() from")).await;
    client.ask("realtime:c", "phx_join", joining).await;
    assert_eq!(client.hear_system().await, unanswered);
    database.run(&may("grant execute on function realtime.open_changes() to")).await;
    assert_eq!(client.hear_system().await.1, SUBSCRIBED);
}
