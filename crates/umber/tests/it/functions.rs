use std::convert::Infallible;
use std::future::ready;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use axum::routing::{any, get};
use futures_util::{FutureExt, StreamExt, stream};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use umber::{Access, Caller, ClientAddr, Config, Context, Umber};

use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, sign};

#[tokio::test]
async fn mounts_an_applications_handlers() {
    let app = App::with(
        |_| {},
        |app| {
            app.function("open", Access::Public, |context| {
                assert_eq!(context.site_url, "http://localhost:3000");
                assert_eq!(context.publishable_key, PUBLISHABLE_KEY);
                let echo = |uri: Uri, headers: HeaderMap| async move {
                    format!("{uri} {:?}", headers.get("authorization"))
                };
                Router::new()
                    .route("/", get(|| async { "root" }))
                    .route("/deep/{id}", any(echo))
                    .route(
                        "/address",
                        get(|address: axum::Extension<ClientAddr>| async move {
                            address.0.0.to_string()
                        }),
                    )
            })
            .function("members", Access::Session, |_| {
                let whose = |caller: axum::Extension<Caller>| async move {
                    caller.user_id().unwrap_or("nobody").to_owned()
                };
                let role = |caller: axum::Extension<Caller>| async move { caller.role.clone() };
                Router::new().route("/", get(whose)).route("/role", get(role))
            })
        },
    )
    .await;
    let text = async |path: &str| {
        let answer = app.call("GET", path).header("authorization", "Bearer sk_agent").send().await;
        (answer.status, String::from_utf8(answer.bytes).unwrap())
    };
    assert_eq!(text("/functions/v1/open").await, (StatusCode::OK, "root".into()));
    assert_eq!(
        text("/functions/v1/open/deep/7?x=1").await.1,
        r#"/deep/7?x=1 Some("Bearer sk_agent")"#
    );
    assert_eq!(text("/functions/v1/open/address").await.1, "127.0.0.1");
    assert_eq!(text("/functions/v1/open/none").await.0, StatusCode::NOT_FOUND);
    assert_eq!(text("/functions/v1/none").await.0, StatusCode::NOT_FOUND);
    assert_eq!(text("/functions/v1").await.0, StatusCode::NOT_FOUND);

    assert_eq!(text("/functions/v1/members").await.0, StatusCode::UNAUTHORIZED);
    for (key, role) in [(PUBLISHABLE_KEY, "anon"), (SECRET_KEY, "service_role")] {
        let answer = app.call("GET", "/functions/v1/members/role").key(key).send().await;
        assert_eq!(answer.bytes, role.as_bytes());
    }
    let whose = async |claims: Value| {
        app.call("GET", "/functions/v1/members").token(&sign(claims)).send().await.bytes
    };
    assert_eq!(whose(json!({ "sub": "ada", "role": "authenticated" })).await, b"ada");
    assert_eq!(whose(json!({ "role": "anon" })).await, b"nobody");
}

/// A function `works`, whose path says how. It sends a word when it is done, however that comes about.
async fn at_work(limit: Duration) -> (App, UnboundedReceiver<&'static str>) {
    let (tell, told) = unbounded_channel();
    let settings = |config: &mut Config| {
        config.function_timeout = limit;
        config.function_secrets.insert("GREETING".into(), "hello".into());
    };
    let app = App::with(settings, |app| {
        app.function("works", Access::Public, |context| {
            let pause = || tokio::time::sleep(Duration::from_millis(300));
            let (slowly, later) = (tell.clone(), tell);
            let secret = context.clone();
            Router::new()
                .route(
                    "/slowly",
                    get(async move || {
                        slowly
                            .send({
                                pause().await;
                                "slowly"
                            })
                            .unwrap()
                    }),
                )
                .route("/never", get(std::future::pending::<()>))
                .route("/panics", get(async || panic!("on purpose") as ()))
                .route(
                    "/later",
                    get(async move || {
                        context.wait_until(async move {
                            later
                                .send({
                                    pause().await;
                                    "later"
                                })
                                .unwrap()
                        });
                        "answered"
                    }),
                )
                .route(
                    "/secret",
                    get(async move || {
                        let known = |name| secret.secret(name).unwrap_or("unknown").to_owned();
                        [known("GREETING"), known("OTHER")].join(" ")
                    }),
                )
        })
    });
    (app.await, told)
}

async fn work(app: &App, how: &str) -> Answer {
    app.call("GET", &format!("/functions/v1/works/{how}")).send().await
}

#[tokio::test]
async fn sees_to_handlers_as_to_edge_functions() {
    let (app, mut told) = at_work(Duration::from_secs(1)).await;
    assert_eq!(work(&app, "secret").await.bytes, b"hello unknown");
    let left = tokio::time::timeout(Duration::from_millis(50), work(&app, "slowly"));
    assert!(left.await.is_err());
    let mut told = async || {
        let word = tokio::time::timeout(Duration::from_secs(20), told.recv());
        word.await.expect("it goes on")
    };
    assert_eq!(told().await, Some("slowly"));
    assert_eq!(work(&app, "later").await.bytes, b"answered");
    assert_eq!(told().await, Some("later"));

    for (how, status, code) in [("panics", 500, "WORKER_ERROR"), ("never", 504, "IDLE_TIMEOUT")] {
        let answer = work(&app, how).await;
        assert_eq!((answer.status.as_u16(), &answer.json()["code"]), (status, &json!(code)));
        assert_eq!(answer.header("access-control-allow-origin"), "*");
    }
}

#[tokio::test]
async fn hands_named_functions_to_another_process() {
    let upstream = Router::new().fallback(any(|uri: Uri, headers: HeaderMap| async move {
        let forwarded = |name: &str| headers[name].to_str().unwrap().to_owned();
        axum::Json(json!({
            "uri": uri.to_string(),
            "host": forwarded("x-forwarded-host"),
            "proto": forwarded("x-forwarded-proto"),
            "for": forwarded("x-forwarded-for"),
        }))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, upstream).await });
    let app = App::with(
        |config| {
            config.public_url = "https://api.example".into();
            for (name, port) in [("prices", address.port()), ("down", 1)] {
                let uri = format!("http://127.0.0.1:{port}").parse().unwrap();
                config.function_upstreams.insert(name.into(), uri);
            }
        },
        |app| app,
    )
    .await;
    for path in ["/prices", "/prices/deep?q=a%20b"] {
        let answer = app.call("GET", &format!("/functions/v1{path}")).send().await;
        assert_eq!(
            answer.json(),
            json!({
                "uri": path, "host": "api.example", "proto": "https", "for": "127.0.0.1",
            })
        );
    }
    let part = futures_util::stream::iter([Ok("part"), Err("gone")]);
    let part = app.call("POST", "/functions/v1/prices").body(Body::from_stream(part));
    assert_eq!(part.send().await.status, StatusCode::BAD_REQUEST);
    let down = app.call("GET", "/functions/v1/down").send().await;
    assert_eq!(down.status, StatusCode::BAD_GATEWAY);
}

/// Says the same to everyone, and hangs up.
async fn says(answer: &'static str) -> axum::http::Uri {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    format!("http://{address}").parse().unwrap()
}

#[tokio::test]
async fn passes_on_sockets_and_answers_that_break_off() {
    let socket =
        "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n";
    let upstreams = [
        ("socket", says(socket).await),
        ("broken", says("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\npart").await),
    ];
    let upstreams = upstreams.map(|(name, upstream)| (name.to_owned(), upstream));
    let app = App::with(|config| config.function_upstreams.extend(upstreams), |app| app).await;
    let opened = app.call("GET", "/functions/v1/socket").header("upgrade", "websocket").send();
    let opened = opened.await;
    assert_eq!(opened.status, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(opened.header("upgrade"), "websocket");
    let broken = app.call("GET", "/functions/v1/broken");
    assert_eq!(broken.send_broken().await, b"part");
}

#[tokio::test]
async fn gives_handlers_the_database_and_storage() {
    let app = App::start().await;
    let context: &Context = &app.context;
    let (id, _) = app.user().await;

    let user = Caller::from_claims(json!({ "sub": id, "role": "authenticated" }));
    assert_eq!(user.user_id(), Some(id.as_str()));
    let whoami = async |caller: &Caller| {
        let mut tx = context.begin(caller).await.unwrap();
        let answer: Value =
            umber::sqlx::query_scalar("select public.whoami()").fetch_one(&mut *tx).await.unwrap();
        answer
    };
    assert_eq!(whoami(&user).await["uid"], json!(id));
    assert_eq!(whoami(&Caller::anon()).await["user"], "anon");
    assert_eq!(whoami(&Caller::service()).await["user"], "service_role");
    assert_eq!(Caller::from_claims(json!({})).role, "anon");

    let missing = context.sign_object("images", "none.png", 60).await;
    let missing = missing.unwrap_err();
    assert_eq!(missing.code, "NoSuchKey");
    assert_eq!(missing.to_string(), "Object not found");
}

#[tokio::test]
async fn asks_the_services_as_a_client_would() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let ask = async |authorization: &str, key: &str| {
        let request = Request::post("/rest/v1/rpc/whoami")
            .header("apikey", key)
            .header("authorization", authorization);
        let answer = app.context.send(request.body(Body::empty()).unwrap()).await;
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    };
    let bearer = format!("Bearer {token}");
    assert_eq!(ask(&bearer, &app.context.publishable_key).await.1["uid"], json!(id));
    assert_eq!(ask("", &app.context.secret_key).await.1["user"], "service_role");
    assert_eq!(ask("", "sb_secret_guess").await.0, StatusCode::UNAUTHORIZED);
    let description = app.context.rest_description().await.unwrap();
    assert_eq!(description["swagger"], "2.0");
}

#[tokio::test]
async fn fails_a_call_that_no_request_can_carry() {
    let app = App::with(|config| config.secret_keys = vec!["two\nlines".into()], |app| app).await;
    let failed = app.context.create_user("ada@x.test", "a long password").await.unwrap_err();
    assert_eq!((failed.status.as_u16(), failed.code.as_str()), (500, "internal"));
}

#[tokio::test]
async fn limits_guesses_made_through_handlers() {
    let app = App::with(|config| config.auth_rate_limit = 2, |app| app).await;
    app.context.create_user("ada@x.test", "a long password").await.unwrap();
    let guess = async |from: Option<ClientAddr>| {
        let guess = json!({ "email": "ada@x.test", "password": "a guess" }).to_string();
        let mut request = Request::post("/auth/v1/token?grant_type=password")
            .header("apikey", PUBLISHABLE_KEY)
            .header("content-type", "application/json")
            .body(Body::from(guess))
            .unwrap();
        if let Some(from) = from {
            request.extensions_mut().insert(from);
        }
        app.context.send(request).await.status().as_u16()
    };
    let other = Some(ClientAddr([203, 0, 113, 7].into()));
    assert_eq!([guess(None).await, guess(None).await, guess(None).await], [400, 400, 429]);
    assert_eq!(guess(other).await, 400);
}

#[tokio::test]
async fn tells_the_database_whom_a_handler_asks_for() {
    let app = App::start().await;
    let told = "create function public.asked_from() returns text language sql stable
                as $$ select current_setting('request.headers')::json ->> 'x-forwarded-for' $$";
    app.database.run(told).await;
    let ask = async |from: Option<[u8; 4]>| {
        let request = Request::get("/rest/v1/rpc/asked_from").header("apikey", PUBLISHABLE_KEY);
        let mut request = request.header("x-forwarded-for", "a claim").body(Body::empty()).unwrap();
        if let Some(from) = from {
            request.extensions_mut().insert(ClientAddr(from.into()));
        }
        let answer = app.context.send(request).await;
        let found = answer.status() == StatusCode::OK;
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        found.then(|| serde_json::from_slice::<String>(&body).unwrap())
    };
    // The API takes a moment to notice a new function.
    umber_testing::until(async || ask(None).await.is_some()).await;
    assert_eq!(ask(None).await.unwrap(), "127.0.0.1");
    assert_eq!(ask(Some([203, 0, 113, 7])).await.unwrap(), "203.0.113.7");
}

async fn pause() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

/// Has the server stopped, and only then ends its answer and begins something in the background.
async fn ends_late(context: Context) -> &'static str {
    println!("stop now");
    pause().await;
    context.wait_until(async { panic!("alone") });
    context.wait_until(async {
        pause().await;
        println!("saved");
    });
    "ended"
}

/// The same once the answer has begun; `late` begins it after the server was told to stop.
async fn streams(context: Context, late: bool) -> Body {
    if late {
        println!("stop now");
        pause().await;
    }
    let begun = stream::once(ready(Ok::<_, Infallible>("begun")));
    Body::from_stream(begun.chain(stream::once(ends_late(context).map(Ok))))
}

/// Runs in a process of its own, for [`lets_handlers_finish_when_it_stops`] to signal.
#[tokio::test]
#[ignore = "another test runs it"]
async fn serves_until_told_to_stop() {
    let mut nowhere = umber_testing::config("postgres://nobody@127.0.0.1:1/none");
    nowhere.realtime_shared = true;
    let app = Umber::new(nowhere).unwrap();
    let context = app.context().clone();
    let page = Router::new().route("/page", get(async move || ends_late(context).await));
    let app = app.site(page).function("works", Access::Public, |context| {
        let (early, late) = (context.clone(), context);
        Router::new()
            .route("/streams", get(async move || streams(early, false).await))
            .route("/late", get(async move || streams(late, true).await))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = app.serve(listener);
    println!("\nat {address}");
    // Whoever was to stop it may have failed.
    let _ = tokio::time::timeout(Duration::from_secs(60), serving).await;
}

#[test]
fn lets_handlers_finish_when_it_stops() {
    for path in ["/functions/v1/works/streams", "/functions/v1/works/late", "/page"] {
        finishes_when_stopped(path);
    }
}

fn finishes_when_stopped(path: &str) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Command, Stdio};
    let mut serving = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "functions::serves_until_told_to_stop", "--ignored", "--nocapture"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(serving.stdout.take().unwrap()).lines().map(Result::unwrap);
    let address = said.find_map(|line| line.strip_prefix("at ").map(str::to_owned)).unwrap();
    let mut connection = std::net::TcpStream::connect(address).unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n");
    connection.write_all(request.as_bytes()).unwrap();
    assert!(said.any(|line| line == "stop now"), "{path}");
    let stop = Command::new("kill").arg(serving.id().to_string()).status();
    assert!(stop.unwrap().success());
    let since = std::time::Instant::now();
    let mut answer = String::new();
    connection.read_to_string(&mut answer).unwrap();
    assert!(answer.contains("ended"), "{path}: {answer}");
    assert!(said.any(|line| line == "saved"), "{path}");
    assert!(serving.wait().unwrap().success());
    // Long before it would give up.
    assert!(since.elapsed() < Duration::from_secs(15), "{path}");
}
