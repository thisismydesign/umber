//! What this crate adds around the engine; `compat/` compares the answers themselves with PostgREST's.

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use umber::{Config, Umber};
use umber_testing::{
    Answer, App, Database, PUBLISHABLE_KEY, SECRET_KEY, admin_url, answer, run, sign,
};

async fn zoo(configure: impl FnOnce(&mut Config)) -> App {
    let migrations = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat/zoo");
    App::on(&migrations, configure, |app| app).await
}

async fn get(app: &App, path: &str) -> Answer {
    app.call("GET", &format!("/rest/v1{path}")).key(SECRET_KEY).send().await
}

/// What the answer to `path` becomes once it is no longer `old`; a change takes a moment to be noticed.
async fn once_changed(app: &App, path: &str, old: StatusCode) -> Answer {
    for _ in 0..100 {
        let answer = get(app, path).await;
        if answer.status != old {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{path} still answers {old}");
}

#[tokio::test]
async fn describes_the_schema_as_postgrest_does() {
    let app = zoo(|_| {}).await;
    let mut ours = get(&app, "/").await.json();
    let mut theirs: Value = serde_json::from_str(include_str!("zoo.json")).unwrap();
    assert_eq!((&ours["host"], &ours["basePath"]), (&json!("127.0.0.1:8000"), &json!("/rest/v1")));
    assert_eq!(ours["info"]["version"], "16.1");
    ours["info"]["version"] = theirs["info"]["version"].clone();
    for description in [&mut ours, &mut theirs] {
        for place in ["host", "basePath", "schemes"] {
            description[place] = Value::Null;
        }
    }
    assert_eq!(ours, theirs);
    let head = app.call("HEAD", "/rest/v1/").key(SECRET_KEY).send().await;
    assert!(head.header("content-type").starts_with("application/openapi+json"));
    for path in ["/rest/v1", "/rest/v1/", "/rest/v1//", "/rest/v1///"] {
        let told = app.call("GET", path).key(PUBLISHABLE_KEY).send().await;
        assert_eq!(told.status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn runs_each_request_as_its_caller() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let whoami =
        async |token: &str| app.call("GET", "/rest/v1/rpc/whoami").token(token).send().await.json();
    let me = whoami(&token).await;
    assert_eq!((&me["uid"], &me["user"]), (&json!(id), &json!("authenticated")));
    let made = app
        .call("POST", "/rest/v1/lists?columns=%22title%22,%22pinned%22&select=owner,title")
        .token(&token)
        .header("prefer", "return=representation")
        .json(json!([{ "title": "Mine", "pinned": true }]))
        .send()
        .await;
    assert_eq!(made.json(), json!([{ "owner": id, "title": "Mine" }]));
    assert_eq!(made.header("content-type"), "application/json; charset=utf-8");
    let (_, stranger) = app.user().await;
    let seen = app.call("GET", "/rest/v1/lists").token(&stranger).send().await;
    assert_eq!(seen.json(), json!([]));
    assert_eq!(seen.header("content-profile"), "public");
    let expired = sign(json!({ "role": "authenticated", "exp": 1 }));
    let expired = app.call("GET", "/rest/v1/lists").token(&expired).send().await;
    assert_eq!((expired.status.as_u16(), &expired.json()["code"]), (401, &json!("PGRST303")));
}

#[tokio::test]
async fn follows_the_schema_as_it_changes() {
    let app = App::start().await;
    assert_eq!(get(&app, "/late").await.status, StatusCode::NOT_FOUND);
    let create = |name: &str| {
        format!(
            "create table public.{name} (id int); grant select on public.{name} to service_role"
        )
    };
    app.database.run(&create("late")).await;
    assert_eq!(once_changed(&app, "/late", StatusCode::NOT_FOUND).await.json(), json!([]));

    // With the connection that listens gone, the next one starts by reading.
    app.database
        .run(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname = current_database() and query ilike 'listen%'",
        )
        .await;
    app.database.run(&create("later")).await;
    assert_eq!(once_changed(&app, "/later", StatusCode::NOT_FOUND).await.json(), json!([]));
}

#[tokio::test]
async fn keeps_a_roles_time_limit() {
    let app = App::start().await;
    let limit = async |token: Option<&str>| {
        let call = app.call("GET", "/rest/v1/rpc/limit_now");
        let call = match token {
            Some(token) => call.token(token),
            None => call.key(PUBLISHABLE_KEY),
        };
        call.send().await
    };
    app.database
        .run(
            "create function public.limit_now() returns text language sql stable
               as $$ select current_setting('statement_timeout') $$;
             grant execute on function public.limit_now() to anon, authenticated",
        )
        .await;
    once_changed(&app, "/rpc/limit_now", StatusCode::NOT_FOUND).await;
    let (_, token) = app.user().await;
    assert_eq!(limit(None).await.json(), json!("3s"));
    assert_eq!(limit(Some(&token)).await.json(), json!("8s"));
}

#[tokio::test]
async fn answers_csv() {
    let app = zoo(|_| {}).await;
    let csv = async |path: &str| {
        let call = app.call("GET", &format!("/rest/v1{path}")).key(SECRET_KEY);
        call.header("accept", "text/csv").send().await
    };
    let rows = csv("/animals?select=name,data&id=eq.3").await;
    assert_eq!(rows.header("content-type"), "text/csv; charset=utf-8");
    assert_eq!(
        String::from_utf8(rows.bytes).unwrap(),
        "name,data\n\"Bird, \"\"Tweety\"\"\",\"{\"\"n\"\": null}\""
    );
    let refused = csv("/animals?select=nope").await;
    assert_eq!(refused.json()["code"], "42703");
}

#[tokio::test]
async fn refuses_a_select_it_cannot_read_to_the_end() {
    let app = zoo(|_| {}).await;
    let cut = get(&app, "/keepers?select=id%27,name").await;
    assert_eq!((cut.status.as_u16(), &cut.json()["code"]), (400, &json!("PGRST100")));
    assert_eq!(get(&app, "/keepers?select=id,name&id=eq.1").await.json()[0]["name"], "Ada");
}

#[tokio::test]
async fn limits_rows_and_exposes_only_the_schemas_named() {
    let app = zoo(|config| {
        config.max_rows = Some(2);
        config.schemas = vec!["public".into(), "extensions".into()];
    })
    .await;
    assert_eq!(get(&app, "/keepers").await.json().as_array().map(Vec::len), Some(2));
    let profile = async |name: &str| {
        let call = app.call("GET", "/rest/v1/users").key(SECRET_KEY);
        call.header("accept-profile", name).send().await.status
    };
    assert_eq!(profile("extensions").await, StatusCode::NOT_FOUND);
    assert_eq!(profile("auth").await, StatusCode::NOT_ACCEPTABLE);
}

#[tokio::test]
async fn finds_nothing_in_a_schema_that_is_not_there() {
    let app = zoo(|config| config.schemas = vec!["gone".into()]).await;
    assert_eq!(get(&app, "/").await.json()["definitions"], Value::Null);
    assert_eq!(get(&app, "/animals").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn starts_before_its_database_does() {
    // Prepared once for its roles, which outlive it.
    let database = Database::ready().await;
    let server = admin_url();
    run(server.as_str(), &format!("drop database {} with (force)", database.name)).await;
    let config = umber_testing::config(database.service_url.as_str());
    let router = Umber::new(config).unwrap().router();
    tokio::time::sleep(Duration::from_millis(300)).await;
    run(server.as_str(), &format!("create database {}", database.name)).await;
    let request = Request::get("/rest/v1/lists").header("apikey", PUBLISHABLE_KEY);
    let answer = answer(router, request.body(Body::empty()).unwrap()).await;
    assert_eq!(answer.json()["code"], "PGRST205");
}

#[tokio::test(start_paused = true)]
async fn says_when_there_is_no_database() {
    let config = umber_testing::config("postgres://authenticator:x@127.0.0.1:1/none");
    let router = Umber::new(config).unwrap().router();
    let request = Request::get("/rest/v1/lists").header("apikey", PUBLISHABLE_KEY);
    let answer = answer(router, request.body(Body::empty()).unwrap()).await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.json()["code"], "PGRST002");
}

#[tokio::test]
async fn takes_what_people_may_write_but_not_read() {
    let app = App::start().await;
    let leave = async |wish: &str| {
        let call = app.call("POST", "/rest/v1/suggestions").key(PUBLISHABLE_KEY);
        call.header("prefer", wish).json(json!({ "body": "More tea" })).send().await.status
    };
    for (wish, expected) in [
        ("count=exact, return=minimal", StatusCode::CREATED),
        ("return=headers-only", StatusCode::UNAUTHORIZED),
        ("resolution=ignore-duplicates", StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(leave(wish).await, expected, "{wish}");
    }
    let call = app.call("POST", "/rest/v1/suggestions").key(PUBLISHABLE_KEY);
    let left = call.header("accept", "text/csv").json(json!({ "body": "Less tea" })).send().await;
    assert_eq!((left.status, left.bytes.len()), (StatusCode::CREATED, 0));
    assert_eq!(app.database.scalar("select count(*) from public.suggestions").await, 2);
}

#[tokio::test]
async fn finds_rows_to_change_by_a_column_of_any_kind() {
    let app = zoo(|_| {}).await;
    for filter in [
        "at=eq.2026-01-03T10:00:00Z",
        "mood=eq.happy&id=eq.2",
        "tags=eq.%7Bt2%7D",
        "ratio=eq.3",
        "hour=eq.10:02",
    ] {
        let call = app.call("PATCH", &format!("/rest/v1/typed?{filter}")).key(SECRET_KEY);
        let call = call.header("prefer", "return=representation").json(json!({ "price": 0 }));
        assert_eq!(call.send().await.json()[0]["id"], 2, "{filter}");
    }
}

#[tokio::test]
async fn keeps_every_row_when_no_filter_can_be_read() {
    let app = zoo(|_| {}).await;
    for query in ["", "?order=%FF", "?columns=%FF", "?select=%FF", "?%6Frder=%FF", "?_x"] {
        let call = app.call("DELETE", &format!("/rest/v1/underscored{query}")).key(SECRET_KEY);
        assert_eq!(call.send().await.status, StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(get(&app, "/underscored").await.json().as_array().unwrap().len(), 2);
    let call = app.call("DELETE", "/rest/v1/underscored?_id=eq.1&order=%22_id%22").key(SECRET_KEY);
    assert_eq!(call.send().await.status, StatusCode::NO_CONTENT);
    assert_eq!(get(&app, "/underscored?select=_id").await.json(), json!([{ "_id": 2 }]));
}

#[tokio::test]
async fn orders_by_names_in_quotes() {
    let app = zoo(|_| {}).await;
    let first = async |order: &str| {
        get(&app, &format!("/typed?select=id&limit=1&order={order}")).await.json()[0]["id"].clone()
    };
    assert_eq!(first("%22order%22").await, 9);
    assert_eq!(first("%22order%22.desc,%22id%22").await, 1);
    for odd in ["%22a,b%22", "%22order", "id%22x%22", "%22id%22d", "%22doc-%3En%22"] {
        assert_eq!(first(odd).await, Value::Null, "{odd}");
    }
}

#[tokio::test]
async fn heeds_what_the_database_tells_postgrest() {
    let app = zoo(|_| {}).await;
    let set = async |settings: &str| {
        let name = &app.database.name;
        let settings = settings
            .split(';')
            .map(|setting| format!("alter role authenticator in database {name} {setting};"));
        let settings = settings.collect::<String>();
        app.database.run(&format!("{settings} notify pgrst, 'reload config'")).await;
    };
    app.database
        .run(
            "create function public.gate() returns void language plpgsql as $$ begin
               if current_setting('request.headers')::json ->> 'x-blocked' = current_setting('request.path') then
                 raise 'blocked' using errcode = '42501';
               end if;
             end $$",
        )
        .await;
    set(
        "set pgrst.db_pre_request = 'public.gate'; set pgrst.db_max_rows = '1';
         set pgrst.db_aggregates_enabled = 'true'; set pgrst.db_schemas = 'public';
         set pgrst.db_extra_search_path = 'public, extensions'; set pgrst.db_plan_enabled = 'true'",
    )
    .await;
    umber_testing::until(async || {
        get(&app, "/keepers").await.json().as_array().unwrap().len() == 1
    })
    .await;
    assert_eq!(get(&app, "/keepers?select=id.sum()").await.status, StatusCode::OK);
    for (method, path, seen) in [
        ("GET", "/rest/v1/keepers", "/keepers"),
        ("GET", "/rest/v1/", "/"),
        ("POST", "/graphql/v1", "/"),
    ] {
        let ask = async |blocked: &str| {
            let call = app.call(method, path).key(SECRET_KEY).header("x-blocked", blocked);
            let query = json!({ "query": "{ keepersCollection { edges { node { id } } } }" });
            String::from_utf8(call.json(query).send().await.bytes).unwrap()
        };
        assert!(ask(seen).await.contains("blocked"), "{path}");
        assert!(!ask("/other").await.contains("blocked"), "{path}");
    }
    let refuses = async || {
        let call = app.call("POST", "/graphql/v1").key(SECRET_KEY).header("x-blocked", "/");
        let answer = call.json(json!({ "query": "{ __typename }" })).send().await;
        answer.json()["errors"][0]["message"] == "blocked"
    };
    set("reset pgrst.db_pre_request").await;
    umber_testing::until(async || !refuses().await).await;
    set("set pgrst.db_pre_request = 'public.gate'").await;
    umber_testing::until(refuses).await;

    let refused = async |setting: &str| {
        let (name, value) = setting.split_once(" = ").unwrap();
        set(&format!("set {name} = '{value}'")).await;
        let answer = once_changed(&app, "/keepers", StatusCode::OK).await;
        assert_eq!(answer.status, StatusCode::NOT_IMPLEMENTED);
        let message = format!("what {name} is set to is not supported by Umber");
        assert_eq!(answer.json()["message"], message);
        set(&format!("reset {name}")).await;
        once_changed(&app, "/keepers", StatusCode::NOT_IMPLEMENTED).await;
    };
    refused("pgrst.server_timing_enabled = true").await;
    refused("pgrst.db_schemas = ").await;
    refused("pgrst.db_max_rows = many").await;
    refused("pgrst.jwt_secret = hush").await;
    for wrong in ["", "nonsense", "api.example/v2", "https:api.example/v2", "ftp://api.example"] {
        refused(&format!("pgrst.openapi_server_proxy_uri = {wrong}")).await;
    }

    app.database
        .run(
            "create schema flies; grant usage on schema flies to service_role;
             create table flies.ropes (id int); grant select on flies.ropes to service_role;
",
        )
        .await;
    set(
        r#"set pgrst.db_schemas = 'flies, public'; set pgrst.db_anon_role = 'anon';
        set pgrst.db_tx_end = 'commit';
        set pgrst.openapi_server_proxy_uri = 'https://api.example/v2'; set pgrst.openapi_security_active = 'true'"#,
    )
    .await;
    umber_testing::until(async || get(&app, "/ropes").await.status == StatusCode::OK).await;
    let public = app.call("GET", "/rest/v1/keepers").key(SECRET_KEY);
    let public = public.header("accept-profile", "public").send().await;
    assert_eq!(public.status, StatusCode::OK);
    let described = get(&app, "/").await.json();
    assert_eq!(described["host"], "api.example:443");
    assert_eq!(described["security"], json!([{ "JWT": [] }]));
    assert!(described["paths"]["/ropes"].is_object());
    set("set pgrst.openapi_mode = 'disabled'").await;
    umber_testing::until(async || get(&app, "/").await.status == StatusCode::NOT_FOUND).await;
}

#[tokio::test]
async fn brings_what_a_role_has_set() {
    let app = App::start().await;
    let role = format!("dora_{}", app.database.name);
    app.database
        .run(&format!(
            "create role {role}; grant {role} to authenticator; grant usage on schema public to {role};
             alter role {role} set default_transaction_isolation = 'serializable';
             alter role {role} set statement_timeout = '7s'; alter role {role} set work_mem = '7MB';
             create function public.mine() returns text language sql stable as
               $$ select concat_ws(' ', current_setting('transaction_isolation'), current_setting('statement_timeout'),
                                   current_setting('work_mem')) $$;"
        ))
        .await;
    once_changed(&app, "/rpc/mine", StatusCode::NOT_FOUND).await;
    let token = sign(json!({ "role": role }));
    let mine = app.call("GET", "/rest/v1/rpc/mine").token(&token).send().await;
    assert_eq!(mine.json(), json!("serializable 7s 7MB"));
    app.database.run(&format!("drop owned by {role}; drop role {role}")).await;
}

#[tokio::test]
async fn passes_over_nothing_in_a_request() {
    let app = zoo(|_| {}).await;
    app.database
        .run(
            "create table public.odd (id int primary key, _hidden int, pgrst_join_1 int, keeper smallint references public.keepers);
             insert into public.odd values (1, 5, 6, 1), (2, 7, 8, 1);
             create function public.odds() returns setof public.odd language sql stable as 'select * from public.odd';
             grant all on public.odd to service_role",
        )
        .await;
    let all = once_changed(
        &app,
        "/odd?_hidden=eq.7&select=id,pgrst_join_1&select=_hidden",
        StatusCode::NOT_FOUND,
    );
    assert_eq!(all.await.json(), json!([{ "id": 2, "pgrst_join_1": 8 }]));
    let called = get(&app, "/rpc/odds?_hidden=eq.7&select=id").await;
    assert_eq!(called.json(), json!([{ "id": 2 }]));
    let beside = get(&app, "/odd?select=pgrst_order_1:id,pgrst_join_1,keepers(id)&id=eq.2").await;
    assert_eq!(
        beside.json(),
        json!([{ "pgrst_order_1": 2, "pgrst_join_1": 8, "keepers": { "id": 1 } }])
    );
    let write = app.call("POST", "/rest/v1/odd").key(SECRET_KEY);
    let write = write.header("content-type", "text/plain").body(r#"{"id": 3}"#).send().await;
    assert_eq!(write.json()["code"], "PGRST102");
}
