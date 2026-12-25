use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{any, get};
use ferrumbase::{Access, Caller, ClientAddr, Context};
use serde_json::{Value, json};

use ferrumbase_testing::{App, PUBLISHABLE_KEY, sign};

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
                Router::new().route("/", get(whose))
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
    let whose = async |claims: Value| {
        app.call("GET", "/functions/v1/members").token(&sign(claims)).send().await.bytes
    };
    assert_eq!(whose(json!({ "sub": "ada", "role": "authenticated" })).await, b"ada");
    assert_eq!(whose(json!({ "role": "anon" })).await, b"nobody");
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
        let answer: Value = ferrumbase::sqlx::query_scalar("select public.whoami()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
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
