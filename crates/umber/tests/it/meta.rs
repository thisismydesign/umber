//! `types/` holds what the Supabase CLI writes; `compat/meta/differential.test.ts` recorded it, and compares the rest
//! with postgres-meta.

use std::path::PathBuf;

use axum::http::StatusCode;
use serde_json::{Value, json};
use umber::Language;
use umber_testing::{Answer, App, Database, PUBLISHABLE_KEY, SECRET_KEY, sign};

fn compat(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat").join(path)
}

/// With `/pg` as it is unless it is given a login.
async fn zoo() -> App {
    App::on(&compat("zoo"), |_| {}, |app| app).await
}

/// With a login that may do anything.
async fn open_zoo() -> App {
    let configure = |config: &mut umber::Config| {
        let mut url = umber_testing::admin_url();
        url.set_path(config.database_url.path());
        config.meta_database_url = Some(url);
    };
    App::on(&compat("zoo"), configure, |app| app).await
}

async fn ask(app: &App, method: &str, path: &str, body: Value) -> Answer {
    let call = app.call(method, &format!("/pg{path}")).key(SECRET_KEY);
    if body.is_null() { call.send().await } else { call.json(body).send().await }
}

async fn get(app: &App, path: &str) -> Value {
    let answer = ask(app, "GET", path, Value::Null).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.json());
    answer.json()
}

#[tokio::test]
async fn writes_the_types_the_cli_writes() {
    let zoo_types = [
        ("typescript", include_str!("types/zoo.typescript.txt")),
        ("go", include_str!("types/zoo.go.txt")),
        ("python", include_str!("types/zoo.python.txt")),
        ("swift", include_str!("types/zoo.swift.txt")),
    ];
    let awkward_types = [
        ("typescript", include_str!("types/awkward.typescript.txt")),
        ("go", include_str!("types/awkward.go.txt")),
        ("python", include_str!("types/awkward.python.txt")),
        ("swift", include_str!("types/awkward.swift.txt")),
    ];
    for (migrations, expected) in [("zoo", zoo_types), ("meta/awkward", awkward_types)] {
        let app = App::on(&compat(migrations), |_| {}, |app| app).await;
        for (name, expected) in expected {
            let language = Language::named(name).unwrap();
            let types = umber::types(&app.database.admin_url, language, &["public".into()]).await;
            assert_eq!(types.unwrap(), expected, "{migrations} {name}");
        }
    }
    let app = zoo().await;
    let text = async |query: &str| {
        let answer = ask(&app, "GET", &format!("/generators/{query}"), Value::Null).await;
        String::from_utf8(answer.bytes).unwrap()
    };
    let public = text("typescript?included_schemas=public&postgrest_version=13").await;
    assert!(public.contains("PostgrestVersion: '13'"));
    assert!(!public.contains("isOneToOne: false\n      referenced"));
    // What `service_role` may not use is not told.
    assert!(!public.contains("\"hidden\": {"));
    let others =
        text("typescript?excluded_schemas=public&detect_one_to_one_relationships=true").await;
    assert!(others.contains("\"storage\": {") && !others.contains("\"public\": {"));
    let swift = text("swift?included_schemas=public&access_control=package").await;
    assert!(swift.contains("\npackage enum PublicSchema {") && !swift.contains("internal"));
    assert!(text("go?access_control=open").await.starts_with("package database\n"));
    let refused = ask(&app, "GET", "/generators/swift?access_control=open", Value::Null).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let expected = "Query parameter \"access_control\" is invalid: Option \"swift-access-control\" of language \"swift\" expects one of \"internal\", \"public\", \"private\", \"package\", got \"open\".";
    assert_eq!(refused.json()["error"], expected);
}

#[tokio::test]
async fn answers_a_secret_key_alone() {
    let app = zoo().await;
    let refused = app.call("GET", "/pg/tables").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let service = sign(json!({ "role": "service_role" }));
    let refused = app.call("GET", "/pg/tables").token(&service).send().await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(app.call("GET", "/pg/tables").send().await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn describes_the_database_without_a_login_and_changes_nothing() {
    let app = zoo().await;
    let tables = get(&app, "/tables?included_schemas=public,offstage").await;
    let tables = tables.as_array().unwrap();
    let named = |name: &str| tables.iter().find(|table| table["name"] == name);
    let animals = named("animals").unwrap();
    assert_eq!(animals["columns"][0]["default_value"], "nextval('animals_id_seq'::regclass)");
    assert_eq!(animals["primary_keys"][0]["name"], "id");
    assert!(named("hidden").is_none());
    let one = get(&app, &format!("/tables/{}", animals["id"])).await;
    assert_eq!(one["columns"], animals["columns"]);
    let column = &animals["columns"][3];
    let one = get(&app, &format!("/columns/{}", column["id"].as_str().unwrap())).await;
    assert_eq!(&one, column);

    for kind in [
        "schemas",
        "columns",
        "views",
        "materialized-views",
        "foreign-tables",
        "functions",
        "policies",
        "triggers",
        "indexes",
        "publications",
        "extensions",
        "roles",
        "types",
        "table-privileges",
        "column-privileges",
        "config",
    ] {
        let all = get(&app, &format!("/{kind}")).await;
        let some = get(&app, &format!("/{kind}?limit=1&offset=1")).await;
        assert_eq!(some.as_array().unwrap().first(), all.get(1), "{kind}");
    }
    let bare = get(&app, "/tables?include_columns=false&limit=1").await;
    assert_eq!(bare[0].get("columns"), None);
    assert_eq!(
        get(&app, "/config/version").await["version_number"].as_i64().map(|n| n / 10_000),
        Some(17)
    );
    assert_eq!(get(&app, "/extensions/plpgsql").await["schema"], "pg_catalog");

    let missing = |answer: Answer| {
        (answer.status.as_u16(), answer.json()["error"].as_str().unwrap_or_default().to_owned())
    };
    for (path, message) in [
        ("/nothing", "Not found"),
        ("/tables/1.5", "Not found"),
        ("/columns/5", "Not found"),
        ("/types/5", "Not found"),
        ("/config/x/y", "Not found"),
        ("/tables/4000000000", "Cannot find a table with ID 4000000000"),
        ("/extensions/none", "Cannot find an extension named none"),
    ] {
        let answer = ask(&app, "GET", path, Value::Null).await;
        assert_eq!(missing(answer), (404, message.into()), "{path}");
    }
    let off = "SQL and changes to the schema are off: UMBER_META_DATABASE_URL is not set";
    let id = &animals["id"];
    for (method, path) in [
        ("POST", "/query".into()),
        ("POST", "/tables".into()),
        ("PATCH", format!("/tables/{id}")),
        ("DELETE", format!("/tables/{id}")),
        ("DELETE", "/table-privileges".into()),
    ] {
        let answer = ask(&app, method, &path, json!({ "query": "select 1" })).await;
        assert_eq!(missing(answer), (501, off.into()), "{method} {path}");
    }
    for (method, path) in [("POST", "/query/format"), ("GET", "/generators/dart")] {
        let answer = ask(&app, method, path, Value::Null).await;
        assert_eq!(missing(answer), (501, format!("/pg{path} is not supported")));
    }
    let call = app.call("GET", "/pg/tables").key(SECRET_KEY).header("x-connection-encrypted", "x");
    assert_eq!(missing(call.send().await).0, 501);
    assert_eq!(
        ask(&app, "GET", "/tables?limit=many", Value::Null).await.status,
        StatusCode::BAD_REQUEST
    );
    let gone = |config: &mut umber::Config| config.database_url.set_port(Some(1)).unwrap();
    let gone = App::on(&compat("zoo"), gone, |app| app).await;
    let answer = ask(&gone, "GET", "/tables", Value::Null).await;
    assert_eq!(missing(answer), (503, "The database is busy, or away".into()));
}

#[tokio::test]
async fn changes_the_schema_with_names_that_need_quotes() {
    let app = open_zoo().await;
    let done = async |method: &str, path: &str, body: Value| {
        let answer = ask(&app, method, path, body).await;
        assert_eq!(answer.status, StatusCode::OK, "{method} {path}: {}", answer.json());
        answer.json()
    };
    let refused = async |method: &str, path: &str, body: Value| {
        let answer = ask(&app, method, path, body).await;
        (answer.status.as_u16(), answer.json()["error"].as_str().unwrap_or_default().to_owned())
    };
    let made = done("POST", "/tables", json!({ "name": "it's \"one\"", "comment": "It's" })).await;
    assert_eq!((&made["name"], &made["comment"]), (&json!("it's \"one\""), &json!("It's")));
    let table = format!("/tables/{}", made["id"]);
    let column = json!({
        "table_id": made["id"], "name": "a \"B\"", "type": "text", "default_value": "it's", "is_unique": true,
        "check": "\"a \"\"B\"\"\" <> ''", "comment": "C",
    });
    let column = done("POST", "/columns", column).await;
    assert_eq!(column["default_value"], "'it''s'::text");
    let path = format!("/columns/{}", column["id"].as_str().unwrap());
    let change = json!({ "name": "b", "check": "length(\"a \"\"B\"\"\") > 1", "is_unique": false });
    let changed = done("PATCH", &path, change).await;
    assert_eq!((&changed["name"], &changed["check"]), (&json!("b"), &json!("length(b) > 1")));
    assert_eq!(changed["is_unique"], false);
    // One that is about something else would seem to be gone.
    let (status, message) = refused("PATCH", &path, json!({ "check": "1 = 1" })).await;
    assert_eq!((status, &*message), (400, "a column's check must be about that column alone"));
    assert_eq!(done("PATCH", &path, json!({ "check": null })).await["check"], Value::Null);
    assert_eq!(done("PATCH", &path, json!({})).await["name"], "b");

    let renamed = done("PATCH", &table, json!({ "name": "one", "schema": "offstage" })).await;
    assert_eq!((&renamed["schema"], &renamed["name"]), (&json!("offstage"), &json!("one")));
    let grant =
        json!([{ "relation_id": made["id"], "grantee": "anon", "privilege_type": "SELECT" }]);
    let granted = done("POST", "/table-privileges", grant.clone()).await;
    assert!(granted[0]["privileges"].to_string().contains("\"anon\""));
    let revoked = done("DELETE", "/table-privileges", grant).await;
    assert!(!revoked[0]["privileges"].to_string().contains("\"anon\""));
    assert_eq!(done("POST", "/table-privileges", json!([])).await, json!([]));
    assert_eq!(get(&app, &table).await["name"], "one");
    assert_eq!(done("DELETE", &table, Value::Null).await["name"], "one");

    // Words are among those there are, and what fails leaves nothing.
    let policy = json!({ "name": "p", "table": "keepers", "action": "permissive; drop table x" });
    let (status, message) = refused("POST", "/policies", policy).await;
    assert_eq!((status, &*message), (400, "body/action must be one of PERMISSIVE, RESTRICTIVE"));
    let (status, message) = refused("POST", "/tables", json!({ "schema": "public" })).await;
    assert_eq!((status, &*message), (400, "null values cannot be formatted as an SQL identifier"));
    let column = json!({ "table_id": 4_000_000_000_u32, "name": "a", "type": "text" });
    let missing = (404, "Cannot find a table with ID 4000000000".to_owned());
    assert_eq!(refused("POST", "/columns", column).await, missing);
    assert_eq!(refused("PATCH", "/tables/4000000000", json!({})).await, missing);
    assert_eq!(refused("DELETE", "/tables/4000000000", Value::Null).await, missing);
    for (method, path) in [
        ("POST", "/views"),
        ("PATCH", "/views/5"),
        ("DELETE", "/views/5"),
        ("DELETE", "/tables"),
        ("PATCH", "/table-privileges/5"),
    ] {
        assert_eq!(
            refused(method, path, json!({})).await,
            (404, "Not found".into()),
            "{method} {path}"
        );
    }
    assert_eq!(refused("POST", "/tables", Value::Null).await.0, 415);
}

#[tokio::test]
async fn says_so_when_nothing_is_left_of_a_change() {
    let app = open_zoo().await;
    let undone = "true); drop policy p on public.keepers; select (1";
    let policy = json!({ "name": "p", "table": "keepers", "definition": undone });
    let answer = ask(&app, "POST", "/policies", policy).await;
    assert_eq!(
        (answer.status.as_u16(), &answer.json()["error"]),
        (404, &json!("Cannot find the policy"))
    );
}

async fn run(app: &App, query: &str, parameters: Value) -> Answer {
    ask(app, "POST", "/query", json!({ "query": query, "parameters": parameters })).await
}

#[tokio::test]
async fn runs_sql() {
    let app = open_zoo().await;
    let rows = async |query: &str| run(&app, query, json!([])).await.json();
    let one = "select 1 as a, 't'::boolean as b, null as c, 9007199254740993 as big, 5::bigint as small, 1.50 as n,
      1.5::float8 as f, 'nan'::float8 as nan, '{\"b\": [1]}'::jsonb as j, '\\x01ff'::bytea as bytes, now() is null as d,
      date '2026-01-02' as day, 'happy'::mood as mood";
    let expected = json!([{
        "a": 1, "b": true, "c": null, "big": "9007199254740993", "small": 5, "n": "1.50", "f": 1.5, "nan": null,
        "j": { "b": [1] }, "bytes": { "type": "Buffer", "data": [1, 255] }, "d": false, "day": "2026-01-02", "mood": "happy",
    }]);
    assert_eq!(rows(one).await, expected);
    let lists = r#"select '{{1,2},{3,NULL}}'::int[] as i, '[2:3]={1,2}'::int[] as bounds, array['a,b', 'c"d', 'e\f', 'NULL', null] as t,
      '{}'::text[] as none, '{t}'::bool[] as b, '{1.5}'::numeric[] as n, array['[1]'::json] as j, array['\x01'::bytea] as y, '{happy}'::mood[] as m"#;
    let expected = json!([{
        "i": [[1, 2], [3, null]], "bounds": [1, 2], "t": ["a,b", "c\"d", "e\\f", "NULL", null], "none": [], "b": [true],
        "n": [1.5], "j": [[1]], "y": [{ "type": "Buffer", "data": [1] }], "m": "{happy}",
    }]);
    assert_eq!(rows(lists).await, expected);
    assert_eq!(
        rows("select 1 as a union select 2 order by 1; select 1 where false").await,
        json!([{ "a": 1 }, { "a": 2 }])
    );
    assert_eq!(rows("create table public.made (a int)").await, json!([]));

    let given = json!([1, "it's \\ $2", { "a": 1 }, [1, null, [2, 3]], true, null, ["a\"b"]]);
    let answer = run(&app, "select $1::int as a, $2 as b, $3::jsonb as c, $4::text as d, $5::boolean as e, $6::text as f, $7::text[] as g", given).await;
    let expected = json!([{
        "a": 1, "b": "it's \\ $2", "c": { "a": 1 }, "d": "{\"1\",NULL,{\"2\",\"3\"}}", "e": true, "f": null, "g": ["a\"b"],
    }]);
    assert_eq!(answer.json(), expected);

    // Whatever it sets goes with it, and nobody else's session has it.
    rows("set statement_timeout = 1; set search_path = nowhere").await;
    assert_ne!(rows("show search_path").await, json!([{ "search_path": "nowhere" }]));
}

#[tokio::test]
async fn says_what_is_wrong_with_sql() {
    let app = open_zoo().await;
    let failure = async |query: &str, parameters: Value| {
        let answer = run(&app, query, parameters).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        answer.json()
    };
    let wrong = failure("select 1,\n  nope\nfrom animals", json!([])).await;
    let shown = "ERROR:  42703: column \"nope\" does not exist\nLINE 2:   nope\n          ^\n";
    assert_eq!((&wrong["error"], &wrong["position"]), (&json!(shown), &json!("13")));
    let wrong = failure("select nope, $1", json!([1])).await;
    assert_eq!(wrong["position"], "8");
    let wrong = failure("select $1::int", json!(["x"])).await;
    assert_eq!((&wrong["code"], wrong.get("position")), (&json!("22P02"), None));
    let wrong = failure("insert into public.keepers (id) values (1)", json!([])).await;
    assert_eq!(
        (&wrong["constraint"], &wrong["detail"]),
        (&json!("keepers_pkey"), &json!("Key (id)=(1) already exists."))
    );
    let within = "do $$ begin perform nope(); end $$";
    let wrong = failure(within, json!([])).await;
    assert_eq!(wrong["internalQuery"], "SELECT nope()");
    assert!(wrong["error"].as_str().unwrap().contains("QUERY:  SELECT nope()\nCONTEXT:  PL/pgSQL"));

    let long =
        failure("select repeat('x', 1000000) as a from generate_series(1, 100)", json!([])).await;
    assert_eq!(long["code"], "RESULT_SIZE_EXCEEDED");
    let empty = run(&app, "", json!([])).await;
    assert_eq!((empty.status.as_u16(), &empty.json()["error"]), (500, &json!("query not found")));
    let slow = json!({ "query": "select pg_sleep(5)" });
    let late = ask(&app, "POST", "/query?queryTimeoutSecs=1", slow.clone()).await;
    assert_eq!((late.status.as_u16(), &late.json()["error"]), (408, &json!("Query read timeout")));
    let late = ask(&app, "POST", "/query?statementTimeoutSecs=1", slow).await;
    assert_eq!((late.status.as_u16(), &late.json()["code"]), (400, &json!("57014")));
    for copy in ["copy public.keepers to stdout", "copy public.keepers from stdin"] {
        let copied = run(&app, copy, json!([])).await;
        let refused = "copy to or from the client is not supported";
        assert_eq!((copied.status.as_u16(), &copied.json()["error"]), (501, &json!(refused)));
    }
    // Text that nobody can read.
    let latin = run(&app, "set client_encoding = 'latin1'; select 'é' as a", json!([])).await;
    assert_eq!((latin.status.as_u16(), &latin.json()["error"]), (500, &json!("Internal error")));
    let cut = run(&app, "select pg_terminate_backend(pg_backend_pid())", json!([])).await;
    assert_ne!(cut.status, StatusCode::OK);
}

#[tokio::test]
async fn cuts_no_value_to_fit_a_type() {
    let app = open_zoo().await;
    app.database.run("create table public.words (id integer primary key, w text, b text, n text); insert into public.words values (1, 'hello', '1010', '123.45')").await;
    let columns = get(&app, "/columns?included_schemas=public").await;
    let change = async |name: &str, type_: &str| {
        let columns = columns.as_array().unwrap();
        let column = columns.iter().find(|each| each["table"] == "words" && each["name"] == name);
        let path = format!("/columns/{}", column.unwrap()["id"].as_str().unwrap());
        ask(&app, "PATCH", &path, json!({ "type": type_ })).await
    };
    let now = async |name: &str| {
        let sql = format!(
            "(select array[{name}::text, (select format_type(atttypid, atttypmod) from pg_attribute where attrelid = 'public.words'::regclass and attname = '{name}')] from public.words)"
        );
        app.database.scalar(&sql).await
    };
    for (name, type_, value, becomes) in [
        ("w", "bpchar", "hello", "bpchar"),
        ("w", "char(5)", "hello", "character(5)"),
        ("w", "varchar(7) -- as they are", "hello", "character varying(7)"),
        ("b", "bit(4)", "1010", "bit(4)"),
        ("n", "numeric(6,2)", "123.45", "numeric(6,2)"),
    ] {
        let answer = change(name, type_).await;
        assert_eq!(answer.status, StatusCode::OK, "{type_}: {}", answer.json());
        assert_eq!(now(name).await, json!([value, becomes]));
    }
    // What would not fit is PostgreSQL's to refuse, and stays.
    for (name, type_) in
        [("w", "varchar(3)"), ("w", "char(3)"), ("b", "bit(3)"), ("n", "numeric(2,1)")]
    {
        let before = now(name).await;
        assert_eq!(change(name, type_).await.status, StatusCode::BAD_REQUEST, "{type_}");
        assert_eq!(now(name).await, before);
    }
    app.database.run("create domain public.three as varchar(3); create domain public.two as public.three; create domain public.lists as varchar(3)[];
        alter table public.words add word text default 'hello', add many text[] default '{hello}'").await;
    let columns = get(&app, "/columns?included_schemas=public").await;
    let change = async |name: &str, type_: &str| {
        let columns = columns.as_array().unwrap();
        let column = columns.iter().find(|each| each["table"] == "words" && each["name"] == name);
        let path = format!("/columns/{}", column.unwrap()["id"].as_str().unwrap());
        ask(&app, "PATCH", &path, json!({ "type": type_ })).await
    };
    for (name, type_) in
        [("word", "three"), ("word", "two"), ("many", "three[]"), ("many", "lists")]
    {
        assert_eq!(change(name, type_).await.status, StatusCode::BAD_REQUEST, "{type_}");
    }
    app.database.run("alter table public.words alter word drop default, alter many drop default; update public.words set word = 'abc', many = '{abc}'").await;
    for (name, type_, value) in
        [("word", "two", "abc"), ("many", "three[]", "{abc}"), ("many", "lists", "{abc}")]
    {
        let answer = change(name, type_).await;
        assert_eq!(answer.status, StatusCode::OK, "{type_}: {}", answer.json());
        assert_eq!(now(name).await, json!([value, type_]));
    }
    for type_ in ["text; drop table public.words", "text using 'x'", "nope", "text /*"] {
        assert_eq!(change("w", type_).await.status, StatusCode::BAD_REQUEST, "{type_}");
    }
    assert_eq!(now("w").await[0], "hello");

    let table = app.database.scalar("'public.words'::regclass::oid::bigint").await;
    for (name, type_, becomes) in [
        ("v", "varchar(10)", "character varying(10)"),
        ("t", "timestamp(3)", "timestamp(3) without time zone"),
        ("l", "numeric(10,2)[]", "numeric(10,2)[]"),
        ("s", "bigserial", "bigint"),
    ] {
        let body = json!({ "table_id": table, "name": name, "type": type_ });
        assert_eq!(ask(&app, "POST", "/columns", body).await.status, StatusCode::OK, "{type_}");
        assert_eq!(now(name).await[1], becomes);
    }
}

#[tokio::test]
async fn keeps_what_a_change_is_not_about() {
    let app = open_zoo().await;
    app.database.run(r#"
        create function public.kept(a integer, out b integer) returns integer language sql strict stable cost 7 parallel safe
          set search_path = "$user", public set work_mem = '5MB' as 'select 1';
        create function public.whole(a integer) returns integer language sql strict begin atomic; select a; end;
        create table public.halves (id integer primary key, day date) partition by range (id);
        create publication part for table public.animals (id, name) where (id > 1), public.notes with (publish_via_partition_root);
    "#).await;
    let functions = get(&app, "/functions").await;
    let define = async |name: &str, body: &str| {
        let named = functions.as_array().unwrap().iter().find(|each| each["name"] == name);
        let path = format!("/functions/{}", named.unwrap()["id"]);
        ask(&app, "PATCH", &path, json!({ "definition": body })).await
    };
    let kept = define("kept", "select 2 -- it's $function$").await.json();
    assert_eq!(kept["definition"], "select 2 -- it's $function$");
    let head = "CREATE OR REPLACE FUNCTION public.kept(a integer, OUT b integer)\n RETURNS integer\n LANGUAGE sql\n STABLE PARALLEL SAFE STRICT COST 7\n SET search_path TO '$user', 'public'\n SET work_mem TO '5MB'\n";
    let whole = kept["complete_statement"].as_str().unwrap();
    assert!(
        whole.starts_with(&head.replace("'$user', 'public'", "\"$user\", public"))
            || whole.starts_with(head),
        "{whole}"
    );
    let again = define("kept", "select 3").await.json();
    assert_eq!(again["definition"], "select 3");
    let whole = define("whole", "select a + 1").await.json();
    assert!(whole["complete_statement"].as_str().unwrap().contains(" STRICT"), "{whole}");
    assert_eq!(whole["definition"], "select a + 1");
    let linked = define("digest", "select 1").await;
    let message = "the definition of this function cannot be changed here";
    assert_eq!((linked.status.as_u16(), &linked.json()["error"]), (400, &json!(message)));

    // Tables that stay in a publication keep their columns and rows, and it its options.
    let all = get(&app, "/publications").await;
    let part = all.as_array().unwrap().iter().find(|one| one["name"] == "part").unwrap();
    let id = &part["id"];
    let tables = json!({ "tables": ["public.animals", "visits"] });
    let changed = ask(&app, "PATCH", &format!("/publications/{id}"), tables).await.json();
    let named: Vec<_> =
        changed["tables"].as_array().unwrap().iter().map(|table| &table["name"]).collect();
    assert_eq!(named, ["animals", "visits"]);
    let filter = "(select pg_get_expr(prqual, prrelid) || prattrs::text from pg_publication_rel where prrelid = 'public.animals'::regclass)";
    assert_eq!(app.database.scalar(filter).await, "(id > 1)1 4");
    let changed =
        ask(&app, "PATCH", &format!("/publications/{id}"), json!({ "tables": null })).await;
    assert_eq!((changed.status, &changed.json()["tables"]), (StatusCode::OK, &Value::Null));
    assert_eq!(
        app.database.scalar("(select pubviaroot from pg_publication where pubname = 'part')").await,
        json!(true)
    );
}

#[tokio::test]
async fn takes_no_session_for_a_key() {
    let app = open_zoo().await;
    let ask = async |claims: Value, path: &str| {
        app.call("GET", path).key(&sign(claims)).send().await.status
    };
    for path in ["/pg/tables", "/rest/v1/keepers", "/auth/v1/admin/users", "/storage/v1/bucket"] {
        let legacy = json!({ "role": "service_role", "iss": "supabase", "ref": "abc" });
        assert_eq!(ask(legacy, path).await, StatusCode::OK, "{path}");
        for (name, value) in [("sub", "00000000-0000-4000-8000-000000000001"), ("session_id", "x")]
        {
            let session = json!({ "role": "service_role", name: value });
            assert_eq!(ask(session, path).await, StatusCode::UNAUTHORIZED, "{path} {name}");
        }
    }
}

/// The most memory this process has held, in megabytes.
fn most_memory() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
    peak.trim().trim_end_matches(" kB").parse::<u64>().unwrap() / 1024
}

#[tokio::test]
async fn holds_little_more_than_it_may_answer() {
    let app = open_zoo().await;
    let before = most_memory();
    for query in [
        "select repeat('x', 20000000)::bytea",
        "select array[repeat('x', 9000000)::bytea]",
        "select repeat('x', 50000000)",
        "select repeat('x', 70000000)",
    ] {
        let answer = run(&app, query, json!([])).await;
        assert_eq!(answer.json()["code"], "RESULT_SIZE_EXCEEDED", "{query}");
    }
    // Other tests take some of it.
    // What Linux tells of it may be a little less than it told before.
    let more = most_memory().saturating_sub(before);
    assert!(more < 1000, "{more} MB");
    let bytes = run(&app, "select repeat('x', 7000000)::bytea as b", json!([])).await;
    assert_eq!(bytes.status, StatusCode::OK);
}

#[tokio::test]
async fn hands_json_on_as_it_is() {
    let app = open_zoo().await;
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let answer = run(&app, &format!("select '{deep}'::jsonb as a, '{{\"n\": 1e400}}'::json as b, array['{deep}'::jsonb] as c, 1 as d, 2 as d"), json!([])).await;
    let expected =
        format!("[{{\"a\":{deep},\"b\":{{\"n\": 1e400}},\"c\":[{deep}],\"d\":1,\"d\":2}}]");
    assert_eq!(String::from_utf8(answer.bytes).unwrap(), expected);
}

#[tokio::test]
async fn describes_views_however_deep_they_go() {
    let app = open_zoo().await;
    let deep = "a".to_owned() + &" || a".repeat(6_000);
    let steps: String =
        (1..3_000).map(|n| format!(", c{n} as (select id from c{})", n - 1)).collect();
    app.database.run(&format!("
        create table public.source (id integer primary key, a text not null);
        create view public.deep as select {deep} as a, id from public.source;
        create view public.steps as with c0 as (select id from public.source) {steps} select id from c2999;
        create view public.chain0 as select id from public.source;
        create view public.nothing as select;
        create view public.round1 as select id from public.source;
        create view public.round2 as select id from public.round1;
        create or replace view public.round1 as select id from public.round2;
        do $$ begin for n in 1..3000 loop execute format('create view public.chain%s as select id from public.chain%s', n, n - 1); end loop; end $$;
    ")).await;
    let schemas = ["public".into()];
    let types = umber::types(&app.database.admin_url, Language::TypeScript, &schemas);
    let types = types.await.unwrap();
    let row = |view: &str| {
        let (_, rest) =
            types.split_once(&format!("\"{view}\": {{\n                  Row: {{\n")).unwrap();
        rest.lines().next().unwrap().trim().to_owned()
    };
    assert_eq!(row("deep"), "\"a\": string | null,\"id\": number");
    assert_eq!(row("chain3000"), "\"id\": number");
    // Further than anybody follows it.
    assert_eq!(row("steps"), "\"id\": number | null");
    assert_eq!(row("round1"), "\"id\": number | null");
    assert_eq!(row("nothing"), "");
}

#[tokio::test]
async fn looks_names_up_one_by_one() {
    let app = open_zoo().await;
    let catalog = include_str!("../../src/meta/types/catalog.sql");
    let catalog = catalog.replace("$1", "'{}'::text[]").replace("$2", "'{}'::text[]");
    let plan = run(&app, &format!("explain {catalog}"), json!([])).await.json().to_string();
    // Kept as a list of all, they would be read whole for each view and each key.
    assert!(plan.contains("CTE wanted") && !plan.contains("CTE names"), "{plan}");
}

/// Waits until this many of the login's queries sleep, for as long as a slow machine may take.
async fn sleeping(app: &App, wanted: u64) {
    let busy = "(select count(*) from pg_stat_activity where datname = current_database() and query like '%pg_sleep(1000)%' and state = 'active' and pid <> pg_backend_pid())";
    for _ in 0..600 {
        if app.database.scalar(busy).await == json!(wanted) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("there are never {wanted}");
}

/// With no limit of its own.
async fn sleep(app: &App) -> Answer {
    ask(app, "POST", "/query?statementTimeoutSecs=0", json!({ "query": "select pg_sleep(1000)" }))
        .await
}

#[tokio::test]
async fn ends_a_query_when_whoever_asked_leaves() {
    let app = open_zoo().await;
    // More of them than there are places.
    for _ in 0..7 {
        tokio::select! {
            answer = sleep(&app) => panic!("{}", answer.json()),
            () = sleeping(&app, 1) => {}
        }
        sleeping(&app, 0).await;
    }
    assert_eq!(run(&app, "select 1 as a", json!([])).await.json(), json!([{ "a": 1 }]));
}

#[tokio::test]
async fn runs_only_so_many_queries_at_once() {
    let app = open_zoo().await;
    let many = futures_util::future::join_all((0..5).map(|_| sleep(&app)));
    let one_more = async {
        sleeping(&app, 5).await;
        run(&app, "select 1", json!([])).await
    };
    tokio::select! {
        _ = many => panic!("they never end"),
        answer = one_more => {
            let busy = json!("The database is busy, or away");
            assert_eq!((answer.status.as_u16(), &answer.json()["error"]), (503, &busy));
        }
    }
}

#[tokio::test]
async fn has_the_database_keep_its_warnings() {
    let app = open_zoo().await;
    let level = run(&app, "show client_min_messages", json!([])).await;
    assert_eq!(level.json(), json!([{ "client_min_messages": "error" }]));
}

#[tokio::test]
async fn takes_nothing_for_nothing_else() {
    let app = open_zoo().await;
    let role = format!("it_{}", app.database.name);
    let made = ask(&app, "POST", "/roles", json!({ "name": role, "password": "p" })).await.json();
    let role_at = format!("/roles/{}", made["id"]);
    let table = get(&app, "/tables").await;
    let table = table.as_array().unwrap().iter().find(|table| table["name"] == "animals");
    let table = table.unwrap()["id"].to_string();
    let policy = json!({ "name": "nobody", "table": "animals", "definition": "true" });
    let mut wide = policy.clone();
    wide["roles"] = json!([]);
    let grants = |method: &str| {
        let each = |column: u32| json!({ "column_id": format!("{table}.{column}"), "grantee": "anon", "privilege_type": "SELECT" });
        (method.to_owned(), "/column-privileges".to_owned(), json!([each(2), each(99)]))
    };
    let config =
        json!({ "config": [{ "op": "delete", "path": "statement_timeout", "value": "9s" }] });
    for (method, path, body) in [
        ("POST".into(), "/policies".into(), wide),
        ("PATCH".into(), format!("/tables/{table}"), json!({ "primary_keys": null })),
        ("PATCH".into(), role_at.clone(), config),
        grants("POST"),
        grants("DELETE"),
    ] {
        let answer = ask(&app, &method, &path, body.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{method} {path} {body}");
    }
    assert_eq!(
        app.database.scalar("select count(*) from pg_policy where polname = 'nobody'").await,
        0
    );
    let granted = "select count(*) from pg_attribute where attrelid = 'public.animals'::regclass and attacl is not null";
    assert_eq!(app.database.scalar(granted).await, 0);

    let made = ask(&app, "POST", "/policies", policy).await.json();
    let path = format!("/policies/{}", made["id"]);
    let answer = ask(&app, "PATCH", &path, json!({ "roles": [] })).await;
    assert_eq!(answer.json()["error"], "body/roles must be a list of something");
    for (name, what) in [(json!({}), "an object"), (json!(["a"]), "a list")] {
        let answer = ask(&app, "PATCH", &path, json!({ "name": name })).await.json();
        assert_eq!(answer["error"], format!("body/name must not be {what}"));
    }
    let closed = ask(&app, "PATCH", &path, json!({ "definition": null })).await.json();
    assert_eq!(closed["definition"], "NULL::boolean");

    assert_eq!(
        ask(&app, "PATCH", &role_at, json!({ "password": null })).await.status,
        StatusCode::OK
    );
    let password = format!("select rolpassword from pg_authid where rolname = '{role}'");
    assert_eq!(app.database.scalar(&password).await, Value::Null);
    assert_eq!(ask(&app, "DELETE", &role_at, Value::Null).await.status, StatusCode::OK);
}

#[tokio::test]
async fn ends_a_query_as_soon_as_it_can() {
    let database = Database::ready().await;
    let login = format!("one_{}", database.name);
    let grant = "grant pg_signal_backend to";
    database
        .run(&format!("create role {login} login password 'p' connection limit 1; {grant} {login}"))
        .await;
    let mut url = database.service_url.clone();
    url.set_username(&login).unwrap();
    url.set_password(Some("p")).unwrap();
    let mut config = umber_testing::config(database.service_url.as_str());
    config.meta_database_url = Some(url);
    let router = umber::Umber::new(config).unwrap().router();
    let query = |sql: &str| {
        let request = axum::http::Request::post("/pg/query?statementTimeoutSecs=0")
            .header("apikey", SECRET_KEY)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(json!({ "query": sql }).to_string()));
        umber_testing::answer(router.clone(), request.unwrap())
    };
    let asleep = async |wanted: u64| {
        let count = format!(
            "select count(*) from pg_stat_activity where usename = '{login}' and state = 'active'"
        );
        let there = async {
            while database.scalar(&count).await != json!(wanted) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(60), there).await.unwrap();
    };
    tokio::select! {
        _ = query("select pg_sleep(1000)") => panic!("it never ends"),
        () = asleep(1) => {}
    }
    // Its place is not free while it runs, and the login gets no second connection to end it with.
    assert_eq!(query("select 1").await.status, StatusCode::SERVICE_UNAVAILABLE);
    asleep(1).await;
    database.run(&format!("alter role {login} connection limit 2")).await;
    asleep(0).await;
    assert_eq!(query("select 1").await.status, StatusCode::OK);
    database
        .run(&format!("alter role {login} nologin; drop owned by {login}; drop role {login}"))
        .await;
}

#[tokio::test]
async fn takes_limits_and_headers_at_their_word() {
    let app = zoo().await;
    assert_eq!(get(&app, "/tables?limit=0").await, json!([]));
    assert_eq!(get(&app, "/tables?limit=1&offset=1").await.as_array().map(Vec::len), Some(1));
    let other = app.call("GET", "/pg/tables").key(SECRET_KEY).header("x-connection-encrypted", "x");
    assert_eq!(other.send().await.status, StatusCode::NOT_IMPLEMENTED);
    for app in [app, open_zoo().await] {
        let settings = app.call("GET", "/pg/config").key(SECRET_KEY);
        let settings = settings.header("x-pg-application-name", "nightly").send().await.json();
        let name = settings
            .as_array()
            .unwrap()
            .iter()
            .find(|each| each["name"] == "application_name")
            .unwrap();
        assert_eq!(name["setting"], "nightly");
    }
    let app = open_zoo().await;
    let query = json!({ "query": "select current_setting('application_name') as name" });
    let named = app.call("POST", "/pg/query").key(SECRET_KEY).header("x-pg-application-name", "x");
    assert_eq!(named.json(query.clone()).send().await.json(), json!([{ "name": "x" }]));
    let unnamed = app.call("POST", "/pg/query").key(SECRET_KEY);
    assert_ne!(unnamed.json(query).send().await.json(), json!([{ "name": "x" }]));
}
