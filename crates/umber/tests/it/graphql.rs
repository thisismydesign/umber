//! `graphql.json` holds what pg_graphql answers; `compat/graphql/differential.test.ts` recorded it, and has more.

use std::path::PathBuf;
use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, sign};

async fn on(migrations: &str, configure: impl FnOnce(&mut umber::Config)) -> App {
    let compat = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat");
    App::on(&compat.join(migrations), configure, |app| app).await
}

async fn shop() -> App {
    on("graphql/shop", |_| {}).await
}

async fn ask(app: &App, role: &str, body: Value) -> Answer {
    let token = sign(json!({ "role": role, "sub": "ada" }));
    app.call("POST", "/graphql/v1").token(&token).json(body).send().await
}

async fn query(app: &App, role: &str, query: &str) -> Value {
    ask(app, role, json!({ "query": query })).await.json()
}

fn refusal(message: &str) -> Value {
    json!({ "data": null, "errors": [{ "message": message }] })
}

/// With what comes in no particular order put into one.
fn settle(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(settle),
        Value::Object(fields) => {
            fields.sort_keys();
            for (name, value) in fields {
                settle(value);
                let unordered = ["fields", "types", "inputFields", "possibleTypes"];
                if let (true, Some(items)) =
                    (unordered.contains(&name.as_str()), value.as_array_mut())
                {
                    items.sort_by_key(ToString::to_string);
                }
            }
        }
        // A large one is written in more than one way.
        Value::Number(number) => *value = json!(number.as_f64()),
        _ => {}
    }
}

#[tokio::test]
async fn answers_as_pg_graphql_does() {
    let recorded: Value = serde_json::from_str(include_str!("graphql.json")).unwrap();
    for (name, migrations) in
        [("shop", "graphql/shop"), ("reader", "graphql/reader"), ("zoo", "zoo")]
    {
        let app = on(migrations, |_| {}).await;
        for each in recorded[name].as_array().unwrap() {
            let mut ours = ask(&app, each["role"].as_str().unwrap(), each.clone()).await.json();
            let mut theirs = each["answer"].clone();
            settle(&mut ours);
            settle(&mut theirs);
            if each.get("wording").is_some() {
                assert!(ours["errors"].take().is_array(), "{each}");
                assert_eq!(theirs.get("errors"), None);
                ours.as_object_mut().unwrap().remove("errors");
            }
            assert_eq!(ours, theirs, "{}", each["query"]);
        }
    }
}

#[tokio::test]
async fn follows_the_schema() {
    let app = shop().await;
    let ask =
        async || query(&app, "service_role", "{ lateCollection { edges { node { id } } } }").await;
    assert_eq!(ask().await, refusal("Unknown field \"lateCollection\" on type Query"));
    app.database.run("create table public.late (id integer primary key, receipt public.receipt); grant select on public.late to service_role").await;
    let there = json!({ "data": { "lateCollection": { "edges": [] } } });
    let becomes = async |wanted: &Value| {
        for _ in 0..100 {
            if ask().await == *wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("it is still {}", ask().await);
    };
    becomes(&there).await;
    // A row in a column is more than GraphQL has a type for.
    let row =
        query(&app, "service_role", "{ lateCollection { edges { node { receipt } } } }").await;
    assert_eq!(row, refusal("Unknown field 'receipt' on type 'Late'"));
    // Without the connection that brings the news, nothing kept can be relied on.
    let cut = "select pg_terminate_backend(pid) from pg_stat_activity where datname = current_database() and query like 'LISTEN%'; drop table public.late";
    app.database.run(cut).await;
    becomes(&refusal("Unknown field \"lateCollection\" on type Query")).await;
}

#[tokio::test]
async fn calls_a_function_once() {
    let app = shop().await;
    let log = r#"mutation { logAll(word: "!") { totalCount: __typename pageInfo { hasNextPage } edges { node { body } } } }"#;
    let answer = query(&app, "service_role", log).await;
    let bodies = json!([{ "node": { "body": "thanks!" } }, { "node": { "body": "thanks!" } }]);
    assert_eq!(answer["data"]["logAll"]["edges"], bodies);
    // Also when its rows are of no interest.
    for selected in
        ["", "{ __typename }", "{ pageInfo { __typename } }", "(first: 0) { edges { cursor } }"]
    {
        let arguments = selected.replace('(', "(word: \"?\", ");
        let log = match selected.starts_with('(') {
            true => format!("mutation {{ logAll{arguments} }}"),
            false => format!("mutation {{ logAll(word: \"?\") {selected} }}"),
        };
        let answer = query(&app, "service_role", &log).await;
        assert_eq!(answer.get("errors"), None, "{log}: {answer}");
    }
    let logged = app.database.scalar("select array_agg(body) from public.receipt").await;
    assert_eq!(logged, json!(["thanks!????", "thanks!????"]));
}

#[tokio::test]
async fn answers_what_pg_graphql_stumbles_over() {
    let app = shop().await;
    let text = r#"{
      __type(name: "Purchase") { __typename }
      nobody: purchaseCollection(filter: { id: { eq: 0 }, or: [{}] }) { edges { cursor } }
      customerAccountCollection { aggregate { max { __typename } } }
    }"#;
    let answer = query(&app, "service_role", text).await;
    let expected = json!({ "data": {
        "__type": { "__typename": "__Type" },
        "nobody": { "edges": [] },
        "customerAccountCollection": {
            "aggregate": { "max": { "__typename": "CustomerAccountMaxAggregateResult" } },
        },
    } });
    assert_eq!(answer, expected);
}

#[tokio::test]
async fn bounds_what_a_request_may_cost() {
    let app = shop().await;
    app.database.run("create table public.wordy (id integer primary key); grant select on public.wordy to service_role; do $$ begin execute format('comment on table public.wordy is %L', '@graphql({\"description\": \"' || repeat('long', 500000) || '\"})'); end $$").await;
    let message = async |text: &str| {
        let answer = query(&app, "service_role", text).await;
        answer["errors"][0]["message"].as_str().unwrap_or_default().to_owned()
    };
    let mut bomb = String::from("{ ...F0 } fragment F40 on Query { __typename }");
    for n in 0..40 {
        let next = n + 1;
        bomb += &format!(" fragment F{n} on Query {{ ...F{next} ...F{next} }}");
    }
    let too_much = "The request asks for too much";
    assert_eq!(message(&bomb).await, too_much);
    let many: String =
        (0..501).map(|n| format!("a{n}: receiptCollection {{ __typename }} ")).collect();
    assert_eq!(message(&format!("{{ {many} }}")).await, too_much);
    let deep = format!("{{ {}id{} }}", "a { ".repeat(32), " }".repeat(32));
    let refused = "Query selection depth exceeds the maximum allowed depth of 32";
    assert_eq!(message(&deep).await, refused);

    let long = "alter table public.receipt disable trigger all; update public.receipt set body = repeat('long', 5000000)";
    app.database.run(long).await;
    let refused = "The answer is longer than 32 MB";
    assert_eq!(message("{ receiptCollection { edges { node { body } } } }").await, refused);
    // Together they are, before any of them is.
    let about: String =
        (0..20).map(|n| format!("a{n}: __type(name: \"Wordy\") {{ description }} ")).collect();
    assert_eq!(message(&format!("{{ {about} }}")).await, refused);
    // A filter may hold others of its kind, which may hold others.
    let mut nested =
        String::from("{ __schema { types { ...T0 } } } fragment T7 on __Type { description }");
    for n in 0..7 {
        let next = n + 1;
        let inner = format!(
            "name kind description about: description ...T{next} ofType {{ ofType {{ ...T{next} }} }}"
        );
        nested +=
            &format!(" fragment T{n} on __Type {{ inputFields {{ name type {{ {inner} }} }} }}");
    }
    // On a slow machine its time is up first.
    assert!([refused, too_much].contains(&message(&nested).await.as_str()));

    // Each may be long, but not all of them.
    let half = "update public.receipt set body = repeat('long', 5000000) where id = 1";
    app.database.run(half).await;
    let one = "updateReceiptCollection(set: {}, filter: { id: { eq: 1 } }, atMost: 1) { records { body } }";
    let one = one.replace("{}", "{ orderId: 1 }");
    let text = format!("mutation {{ a: {one} b: {one} }}");
    assert_eq!(message(&text).await, refused);

    // The role's own limit of three seconds, for all of the request.
    app.database.run("create function public.nap(seconds double precision) returns integer language sql volatile as $$ select 1 from pg_sleep(seconds) $$").await;
    let begun = std::time::Instant::now();
    let naps = "mutation { a: nap(seconds: 2) b: nap(seconds: 2) c: nap(seconds: 2) }";
    let answer = query(&app, "anon", naps).await;
    assert_eq!(answer, refusal("canceling statement due to statement timeout"));
    assert!(begun.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn brings_what_a_role_has_set() {
    let one_for_all = |config: &mut umber::Config| config.max_connections = 1;
    let app = on("graphql/shop", one_for_all).await;
    let [eve, finn] = ["eve", "finn"].map(|name| format!("{name}_{}", app.database.name));
    let make = [&eve, &finn].map(|role| {
        format!("create role {role}; grant {role} to authenticator; grant usage on schema public to {role};")
    });
    app.database
        .run(&format!(
            "{} alter role {eve} set work_mem = '7MB'; alter role {eve} set \"TimeZone\" = 'Asia/Tokyo';
             create function public.mine() returns text language sql stable as
               $$ select concat_ws(' ', current_user, current_setting('work_mem'), current_setting('TimeZone')) $$;
             create function public.doze() returns text language sql volatile as
               $$ select 'rested' from pg_sleep(1) $$;",
            make.concat()
        ))
        .await;
    let usual = app
        .database
        .scalar("current_setting('work_mem') || ' ' || current_setting('TimeZone')")
        .await;
    let usual = json!(format!("{finn} {}", usual.as_str().unwrap()));
    let mine = async |role: &str| query(&app, role, "{ mine }").await["data"]["mine"].clone();
    let has = async |settings: &str| {
        let has = json!(format!("{eve} {settings}"));
        umber_testing::until(async || {
            assert_eq!(mine(&finn).await, usual);
            mine(&eve).await == has
        })
        .await;
    };
    has("7MB Asia/Tokyo").await;
    for (work_mem, zone) in [("9MB", "Asia/Seoul"), ("11MB", "Asia/Dubai")] {
        let change = format!(
            "alter role {eve} set work_mem = '{work_mem}'; alter role {eve} set \"TimeZone\" = '{zone}'; notify pgrst, 'reload config'"
        );
        app.database.run(&change).await;
        has(&format!("{work_mem} {zone}")).await;
    }

    let limit =
        format!("alter role {eve} set statement_timeout = '200ms'; notify pgrst, 'reload config'");
    app.database.run(&limit).await;
    let doze = async |role: &str| query(&app, role, "mutation { doze }").await;
    let ended = refusal("canceling statement due to statement timeout");
    umber_testing::until(async || doze(&eve).await == ended).await;
    assert_eq!(doze(&finn).await, json!({ "data": { "doze": "rested" } }));
    app.database.run(&format!("drop owned by {eve}, {finn}; drop role {eve}, {finn}")).await;
}

#[tokio::test]
async fn refuses_who_it_does_not_know_and_what_it_cannot_read() {
    let app = shop().await;
    let send = async |token: &str, body: &str| {
        let call = app.call("POST", "/graphql/v1").token(token).body(body.to_owned());
        let answer = call.send().await;
        (answer.status, answer.json()["code"].as_str().unwrap_or_default().to_owned())
    };
    let good = sign(json!({ "role": "anon" }));
    let unauthorized = |code: &str| (StatusCode::UNAUTHORIZED, code.to_owned());
    assert_eq!(send("x", "{}").await, unauthorized("PGRST301"));
    let expired = sign(json!({ "role": "anon", "exp": 1 }));
    assert_eq!(send(&expired, "{}").await, unauthorized("PGRST303"));
    for body in ["", "[]", "nope"] {
        assert_eq!(send(&good, body).await, (StatusCode::BAD_REQUEST, "PGRST102".into()));
    }
    let answer = app.call("POST", "/graphql/v1").token(&good).body("{}").send().await;
    assert_eq!(answer.json(), refusal("argument 0 must not be null"));
    let get = app.call("GET", "/graphql/v1").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED);

    let over = async |path: &str, profile: &str, body: String| {
        let call = app.call("POST", path).key(SECRET_KEY).header("content-profile", profile);
        call.header("content-type", "application/json").body(body).send().await
    };
    let hello = json!({ "query": "{ __typename }" }).to_string();
    let path = "/rest/v1/rpc/graphql";
    let answer = over(path, "graphql_public", hello.clone()).await;
    assert_eq!(answer.json(), json!({ "data": { "__typename": "Query" } }));
    assert_eq!(over(path, "public", hello).await.status, StatusCode::NOT_FOUND);
    let endless = over(path, "graphql_public", " ".repeat(3 * 1024 * 1024)).await;
    assert_eq!(endless.status, StatusCode::PAYLOAD_TOO_LARGE);

    let read = async |rest: &str| {
        let call = app.call("GET", &format!("{path}?query={rest}")).key(SECRET_KEY);
        call.header("accept-profile", "graphql_public").send().await
    };
    let named = "query%20A%7Ba:__typename%7Dquery%20B%7Bb:__typename%7D&operationName=B";
    let answer = read(&format!("{named}&variables=%7B%7D&extensions=%7B%7D")).await;
    assert_eq!(answer.json(), json!({ "data": { "b": "Query" } }));
    for broken in ["variables=x", "variables=", "extensions=x"] {
        let answer = read(&format!("%7B__typename%7D&{broken}")).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.json()["code"], "22P02");
    }
    let answer = read("mutation%7BlogAll(word:%22?%22)%7BtotalCount:__typename%7D%7D").await.json();
    let refused = answer["errors"][0]["message"].as_str().unwrap();
    assert!(refused.contains("in a read-only transaction"), "{answer}");
    assert_eq!(read("%7B__typename%7D&more=1").await.status, StatusCode::NOT_ACCEPTABLE);
}

#[tokio::test]
async fn says_when_the_database_is_away_or_a_comment_is_wrong() {
    let app = shop().await;
    app.database.run("comment on table public.gift is '@graphql({\"max_rows\": -1})'").await;
    let answer = query(&app, "service_role", "{ __typename }").await;
    let message = answer["errors"][0]["message"].as_str().unwrap();
    assert!(message.starts_with("Error while loading schema, check comment directives."));
    assert_eq!(answer.get("data"), None);
    let gone = on("graphql/shop", |config| config.database_url.set_port(Some(1)).unwrap()).await;
    for _ in 0..3 {
        let answer = query(&gone, "anon", "{ __typename }").await;
        assert_eq!(answer, refusal("Internal error"));
        // Listening is tried on the side.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn tells_functions_about_the_request() {
    let app = shop().await;
    app.database.run("create function public.seen() returns text language sql stable as $$ select concat_ws(' ', current_setting('request.method'), current_setting('request.path'), current_setting('request.headers')::json ->> 'x-mine', current_setting('request.jwt.claims')::json ->> 'sub') $$").await;
    let token = sign(json!({ "role": "authenticated", "sub": "ada" }));
    let call = app.call("POST", "/graphql/v1").token(&token).header("x-mine", "yes");
    let answer = call.json(json!({ "query": "{ seen }" })).send().await;
    assert_eq!(answer.json(), json!({ "data": { "seen": "POST / yes ada" } }));
}

/// Each of these once took the server down, or most of its memory or a processor for minutes.
#[tokio::test]
async fn survives_what_multiplies() {
    let app = shop().await;
    let sent = async |query: String, variables: Value| {
        let body = json!({ "query": query, "variables": variables });
        let begun = std::time::Instant::now();
        let answer = ask(&app, "anon", body).await.json();
        assert!(begun.elapsed() < Duration::from_secs(20), "{:?}", begun.elapsed());
        answer["errors"][0]["message"].as_str().unwrap_or_default().to_owned()
    };
    let too_much = "The request asks for too much";
    let filtered = |inner: &str| {
        format!("query ($f: ReceiptFilter) {{ receiptCollection(filter: $f) {{ {inner} }} }}")
    };

    // One level of recursion for each.
    let ordered = "query ($o: [ReceiptOrderBy!], $c: Cursor) { receiptCollection(orderBy: $o, after: $c) { __typename } }";
    let cursor = base64(&json!(vec![1; 20_000]).to_string());
    let orders = vec![json!({ "id": "AscNullsLast" }); 20_000];
    assert_eq!(sent(ordered.into(), json!({ "o": orders, "c": cursor })).await, too_much);
    let refused = "Fragments lead to others more than 100 times over";
    let chain = |length: usize| {
        let mut chain = format!("{{ ...F0 }} fragment F{length} on Query {{ __typename }}");
        (0..length).for_each(|n| chain += &format!(" fragment F{n} on Query {{...F{}}}", n + 1));
        chain
    };
    assert_eq!(sent(chain(5_000), Value::Null).await, refused);
    // Whichever of them is looked at first.
    assert_eq!(sent(chain(99), Value::Null).await, "");
    for _ in 0..20 {
        assert_eq!(sent(chain(101), Value::Null).await, refused);
    }

    // A comparison for each two arguments.
    let arguments: String = (0..5_000).map(|n| format!("a{n}: 1 ")).collect();
    let same = format!("{{ receiptCollection({arguments}) {{ __typename }} }}");
    let text = format!(
        "{{ {} }} fragment F on Query {same} fragment G on Query {same}",
        "...F ...G ".repeat(2_000)
    );
    assert_eq!(sent(text, Value::Null).await, too_much);

    // One copy for each.
    let long = json!({ "f": { "body": { "eq": "x".repeat(1_000_000) } } });
    let text = "query ($f: ReceiptFilter) { receiptCollection(filter: { and: [FILTERS] }) { __typename } }";
    assert_eq!(sent(text.replace("FILTERS", &"$f ".repeat(50_000)), long).await, too_much);
    let long = "x".repeat(100_000);
    let text = format!(
        "{{ {} }} fragment F on Query {{ receiptCollection(filter: {{ body: {{ eq: \"{long}\" }} }}) {{ __typename }} }}",
        "...F ".repeat(2_000)
    );
    assert_eq!(sent(text, Value::Null).await, "");
    let tests = json!({ "f": { "or": vec![json!({ "id": { "eq": 1 } }); 3_000] } });
    let pages: String = (0..200).map(|n| format!("p{n}: pageInfo {{ hasNextPage }} ")).collect();
    assert_eq!(sent(filtered(&pages), tests).await, too_much);
    let word = base64(&json!(vec![1; 500_000]).to_string());
    for after in ["after: $c", "filter: { nodeId: { eq: $c } }"] {
        let pages: String =
            (0..5).map(|n| format!("p{n}: receiptCollection({after}) {{ __typename }} ")).collect();
        let text = format!("query ($c: Cursor) {{ {pages} }}");
        assert_eq!(sent(text, json!({ "c": word })).await, too_much);
    }

    // More than can be held, or sent on.
    let short = format!("{{ {} }}", "a ".repeat(100_000));
    let refused = "The query is longer than 200000 bytes; variables may hold what is long";
    assert_eq!(sent(short, Value::Null).await, refused);
    // The same lists again, each a few numbers in the text and thousands compared.
    let numbers = "1 ".repeat(30_000);
    let list = format!(
        "{{ receiptCollection(filter: {{ id: {{ in: [{numbers}] }} }}) {{ __typename }} }}"
    );
    let text = format!(
        "{{ {} }} fragment F on Query {list} fragment G on Query {list}",
        "...F ...G ".repeat(1_000)
    );
    assert_eq!(sent(text, Value::Null).await, too_much);
    // Few of them, but long.
    let list = format!(
        "{{ receiptCollection(filter: {{ body: {{ eq: \"{}\" }} }}) {{ __typename }} }}",
        "x".repeat(50_000)
    );
    let text = format!(
        "{{ {} }} fragment F on Query {list} fragment G on Query {list}",
        "...F ...G ".repeat(1_000)
    );
    assert_eq!(sent(text, Value::Null).await, too_much);
    // What is refused is named in the answer.
    let name = "z".repeat(100_000);
    let many: String = (0..1_000).map(|n| format!("...F a{n}: nothing ")).collect();
    let text = format!("{{ {many} }} fragment F on Query {{ {name} }}");
    let many: String = (0..300).map(|n| format!("a{n}: receiptCollection {{ ...F }} ")).collect();
    let nested =
        format!("{{ {many} }} fragment F on ReceiptConnection {{ edges {{ node {{ {name} }} }} }}");
    for text in [text, nested] {
        let body = json!({ "query": text });
        let answer = ask(&app, "anon", body).await;
        let length = answer.bytes.len();
        assert!(length < 2_000_000, "{length}: {}", String::from_utf8_lossy(&answer.bytes[..300]));
    }

    let refused = "The request holds more than 100000 values";
    assert_eq!(sent("{ __typename }".into(), json!({ "a": vec![0; 100_001] })).await, refused);
    // Commas in a text are no values.
    let text = json!({ "a": format!("\\\"{}", "1,".repeat(120_000)) });
    assert_eq!(sent("{ __typename }".into(), text).await, "");
    let text = "mutation ($o: [ReceiptInsertInput!]!) { insertIntoReceiptCollection(objects: $o) { affectedCount } }";
    let rows = vec![json!({ "orderId": 1, "body": "" }); 32_900];
    let body = json!({ "query": text, "variables": { "o": rows } });
    let answer = ask(&app, "service_role", body).await.json();
    assert_eq!(answer, refusal("The request holds more than 65535 values"));
}

fn base64(text: &str) -> String {
    STANDARD.encode(text)
}

#[tokio::test]
async fn keeps_nobody_waiting_for_what_is_hard_to_understand() {
    let app = on("graphql/shop", |config| config.max_connections = 1).await;
    let hello = async || query(&app, "anon", "{ __typename }").await;
    let hard = async || {
        let aliases: String = (0..200)
            .map(|n| format!("a{n}: receiptCollection(filter: $f) {{ __typename }} "))
            .collect();
        let text = format!("query ($f: ReceiptFilter) {{ {aliases} }}");
        let variables = json!({ "f": { "or": vec![json!({ "id": { "gt": 1 } }); 2_000] } });
        ask(&app, "anon", json!({ "query": text, "variables": variables })).await
    };
    hello().await;
    let mut waits = vec![];
    // Once may be the machine's fault.
    for _ in 0..5 {
        let many = futures_util::future::join_all((0..24).map(|_| hard()));
        let meanwhile = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let begun = std::time::Instant::now();
            assert_eq!(hello().await, json!({ "data": { "__typename": "Query" } }));
            begun.elapsed()
        };
        let all = std::time::Instant::now();
        let (_, waited) = tokio::join!(many, meanwhile);
        waits.push((waited, all.elapsed()));
        if waited < all.elapsed() / 2 {
            return;
        }
    }
    panic!("{waits:?}");
}

#[tokio::test]
async fn hears_of_changes_also_when_who_asked_first_has_left() {
    // The database, some way off.
    let far = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = far.local_addr().unwrap().port();
    let near = umber_testing::admin_url();
    let near = (near.host_str().unwrap().to_owned(), near.port().unwrap_or(5432));
    tokio::spawn(async move {
        loop {
            let (mut client, _) = far.accept().await.unwrap();
            let near = near.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut server = tokio::net::TcpStream::connect(near).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    let there = |config: &mut umber::Config| {
        config.database_url.set_host(Some("127.0.0.1")).unwrap();
        config.database_url.set_port(Some(port)).unwrap();
    };
    let app = on("graphql/shop", there).await;
    // So that only what listens has yet to connect.
    app.call("GET", "/rest/v1/receipt").key(SECRET_KEY).send().await;
    let first = query(&app, "service_role", "{ __typename }");
    let _ = tokio::time::timeout(Duration::from_millis(100), first).await;

    let late = "{ lateCollection { edges { node { id } } } }";
    let unknown = refusal("Unknown field \"lateCollection\" on type Query");
    // Long enough for one to be kept.
    for _ in 0..10 {
        assert_eq!(query(&app, "service_role", late).await, unknown);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    app.database.run("create table public.late (id integer primary key); grant select on public.late to service_role").await;
    for _ in 0..50 {
        if query(&app, "service_role", late).await != unknown {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("it still answers from before");
}

#[tokio::test]
async fn keeps_a_key_the_role_may_not_read_to_itself() {
    let app = shop().await;
    app.database.run(r#"
        create table public.secretive (id integer primary key, name text);
        insert into public.secretive values (41, 'x');
        grant select (name) on public.secretive to anon;
        create function public.all_secretive() returns setof public.secretive language sql stable security definer
          as 'select * from public.secretive';
    "#).await;
    let ask =
        async |selected: &str| query(&app, "anon", &format!("{{ allSecretive {selected} }}")).await;
    let shown = ask("{ edges { node { name } } pageInfo { hasNextPage } }").await;
    let node = json!([{ "node": { "name": "x" } }]);
    let expected = json!({ "edges": node, "pageInfo": { "hasNextPage": false } });
    assert_eq!(shown["data"]["allSecretive"], expected);
    let unknown = refusal("Unknown field 'nodeId' on type 'Secretive'");
    assert_eq!(ask("{ edges { node { nodeId } } }").await, unknown);
    let held = refusal("A cursor holds the primary key, which the role may not read");
    for selected in
        ["{ edges { cursor } }", "{ pageInfo { startCursor } }", "{ pageInfo { endCursor } }"]
    {
        assert_eq!(ask(selected).await, held, "{selected}");
    }
    let guess = r#"(filter: { nodeId: { eq: "WyJwdWJsaWMiLCAic2VjcmV0aXZlIiwgNDFd" } }) { edges { node { name } } }"#;
    let message = ask(guess).await["errors"][0]["message"].to_string();
    assert!(message.contains("contains extra keys [\\\"nodeId\\\"]"), "{message}");
}

#[tokio::test]
async fn reads_enums_of_a_schema_that_needs_quotes() {
    let schemas = vec!["public".into(), "MyApp".into()];
    let app = on("graphql/shop", |config| config.schemas = schemas).await;
    app.database
        .run(
            r#"
        create schema "MyApp";
        create type "MyApp".phase as enum ('new moon', 'full');
        comment on type "MyApp".phase is '@graphql({"mappings": {"new moon": "NEW_MOON"}})';
        create table "MyApp".night (id integer primary key, phase "MyApp".phase);
        insert into "MyApp".night values (1, 'new moon'), (2, 'full');
        grant usage on schema "MyApp" to anon;
        grant select on "MyApp".night to anon;
    "#,
        )
        .await;
    let text = "{ nightCollection(filter: { phase: { in: [NEW_MOON] } }) { edges { node { id phase } } } }";
    let answer = query(&app, "anon", text).await;
    let nights = json!([{ "node": { "id": 1, "phase": "NEW_MOON" } }]);
    assert_eq!(answer["data"]["nightCollection"]["edges"], nights, "{answer}");
}

#[tokio::test]
async fn answers_text_its_parser_fails_on() {
    let app = shop().await;
    let text = "{ find(a: \"\"\"a\n\u{a0}\u{a0}b\n c\"\"\") }";
    let answer = query(&app, "anon", text).await;
    let message = "query parse error: a string cannot be read";
    assert_eq!(answer, json!({ "errors": [{ "message": message }] }));
}

#[tokio::test]
async fn lets_nobody_run_more_by_leaving() {
    let app = shop().await;
    // Until its schema is kept.
    for _ in 0..3 {
        query(&app, "anon", "{ __typename }").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let tests = json!({ "f": { "or": vec![json!({ "id": { "gt": 1 } }); 15_000] } });
    let text = "query ($f: ReceiptFilter) { receiptCollection(filter: $f) { __typename } }";
    let body = json!({ "query": text, "variables": tests }).to_string();
    let token = sign(json!({ "role": "anon" }));
    // Each finds a place, unless those who had it before still count.
    for _ in 0..100 {
        let leaves = app.call("POST", "/graphql/v1").token(&token).body(body.clone()).send();
        let _ = tokio::time::timeout(Duration::from_millis(1), leaves).await;
    }
    let threads = std::fs::read_dir("/proc/self/task").unwrap();
    let names = threads.map(|thread| std::fs::read_to_string(thread.unwrap().path().join("comm")));
    let busy = names.flatten().filter(|name| name.trim() == "graphql").count();
    // Two here, and two for each other test beside this one.
    assert!(busy <= 20, "{busy}");
}

#[tokio::test]
async fn has_the_database_interpret_what_it_runs() {
    let app = shop().await;
    app.database.run("create function public.jit() returns text language sql stable as $$ select current_setting('jit') $$").await;
    // Each notices the new function in its own time.
    for _ in 0..200 {
        let graphql = query(&app, "anon", "{ jit }").await;
        let rest = app.call("GET", "/rest/v1/rpc/jit").key(SECRET_KEY).send().await.json();
        if graphql.get("errors").is_none() && rest.get("code").is_none() {
            return assert_eq!((&graphql["data"]["jit"], &rest), (&json!("off"), &json!("off")));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the function was never noticed");
}
