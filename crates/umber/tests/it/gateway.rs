use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::{any, get};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use umber::{Access, Config};

use umber_testing::{App, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY, sign};

/// With a function `echo` in another process, which answers what it was asked.
async fn echo(configure: impl FnOnce(&mut Config)) -> App {
    let answer = |method: Method, uri: Uri, headers: HeaderMap, body: String| async move {
        let seen = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
        let body = json!({
            "method": method.as_str(), "uri": uri.to_string(), "body": body,
            "prefer": seen("prefer"), "for": seen("x-forwarded-for"), "te": seen("te"),
        });
        let headers = [
            ("content-range", "0-0/1"),
            ("access-control-allow-origin", "https://upstream.example"),
        ];
        (StatusCode::PARTIAL_CONTENT, headers, Json(body))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}/base", listener.local_addr().unwrap()).parse().unwrap();
    let router = Router::new().fallback(any(answer));
    tokio::spawn(async move { axum::serve(listener, router).await });
    let configure = |config: &mut Config| {
        config.function_upstreams.insert("echo".into(), upstream);
        configure(config);
    };
    App::with(configure, |app| app).await
}

#[tokio::test]
async fn passes_requests_and_answers_on_unchanged() {
    let app = echo(|_| {}).await;
    let answer = app
        .call("PATCH", "/functions/v1/echo/lists?id=eq.1&data-%3E%3Ea=eq.b%20c")
        .header("prefer", "return=representation")
        .header("te", "trailers")
        .header("x-forwarded-for", "6.6.6.6")
        .header("origin", "https://app.example")
        .body("{}")
        .send()
        .await;
    assert_eq!(answer.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(answer.header("content-range"), "0-0/1");
    let origins = answer.headers.get_all("access-control-allow-origin");
    assert_eq!(origins.iter().collect::<Vec<_>>(), ["*"]);
    let seen = answer.json();
    assert_eq!(seen["method"], "PATCH");
    assert_eq!(seen["uri"], "/base/echo/lists?id=eq.1&data-%3E%3Ea=eq.b%20c");
    assert_eq!(seen["prefer"], "return=representation");
    assert_eq!(seen["body"], "{}");
    assert_eq!(seen["te"], Value::Null);
    assert_eq!(seen["for"], "127.0.0.1");
}

#[tokio::test]
async fn turns_keys_into_roles() {
    let app = App::start().await;
    let get = |key: &str| app.call("GET", "/rest/v1/rpc/whoami").key(key);
    let role_for = async |key: &str| get(key).send().await.json()["user"].clone();
    assert_eq!(role_for(PUBLISHABLE_KEY).await, "anon");
    assert_eq!(role_for(SECRET_KEY).await, "service_role");
    // The keys Supabase used to hand out were themselves tokens.
    assert_eq!(role_for(&sign(json!({ "role": "service_role" }))).await, "service_role");
    assert_eq!(role_for(&sign(json!({ "role": "anon" }))).await, "anon");

    let repeated = get(PUBLISHABLE_KEY)
        .header("authorization", &format!("Bearer {PUBLISHABLE_KEY}"))
        .send()
        .await;
    assert_eq!(repeated.json()["user"], "anon");
    let (id, token) = app.user().await;
    let session =
        get(SECRET_KEY).header("authorization", &format!("Bearer {token}")).send().await.json();
    assert_eq!((&session["user"], &session["uid"]), (&json!("authenticated"), &json!(id)));

    for key in ["", "sb_secret_guess", &sign(json!({ "role": "postgres" }))] {
        assert_eq!(get(key).send().await.status, StatusCode::UNAUTHORIZED, "{key}");
    }
    let keyless = app.call("GET", "/rest/v1/lists").send().await;
    assert_eq!(keyless.json()["message"], "No API key found in request");
}

/// GoTrue may give the secret a name, and whoever stops using a key of their own signs with the secret under one.
#[tokio::test]
async fn takes_a_token_signed_with_a_secret_under_any_name() {
    const OLD: &str = "the-secret-before-this-one-was-as-long";
    let app = App::with(
        |config| config.previous_jwt_secrets = vec![OLD.into()],
        |app| {
            app.function("members", Access::Session, |_| Router::new().route("/", get(|| async {})))
        },
    )
    .await;
    app.context.create_user("ada@x.test", "a long password").await.unwrap();
    let session = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD.decode(session.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let message = json!({ "topic": "a", "event": "b", "payload": {} });
    for (secret, kid, passes) in [
        (JWT_SECRET, None, true),
        (JWT_SECRET, Some("any"), true),
        (OLD, Some("any"), true),
        (OLD, Some(""), true),
        ("a-secret-that-nobody-here-has-ever-had", Some("any"), false),
    ] {
        let header = Header { kid: kid.map(str::to_owned), ..Header::default() };
        let token = encode(&header, &claims, &EncodingKey::from_secret(secret.as_bytes())).unwrap();
        for (method, path, body) in [
            ("GET", "/rest/v1/lists", json!(null)),
            ("POST", "/graphql/v1", json!({ "query": "{ __typename }" })),
            ("GET", "/auth/v1/user", json!(null)),
            ("POST", "/storage/v1/object/list/images", json!({ "prefix": "" })),
            ("POST", "/realtime/v1/api/broadcast", json!({ "messages": [message] })),
            ("GET", "/functions/v1/members", json!(null)),
        ] {
            let call = app.call(method, path).key(PUBLISHABLE_KEY).token(&token);
            let answer = call.json(body).send().await;
            let said = String::from_utf8_lossy(&answer.bytes);
            assert_eq!(
                answer.status.is_success(),
                passes,
                "{path} {kid:?}: {} {said}",
                answer.status
            );
        }
    }
}

#[tokio::test]
async fn opens_only_what_a_browser_opens_itself() {
    let app = App::start().await;
    for (method, path, open) in [
        ("GET", "/auth/v1/verify?token=x", true),
        ("POST", "/auth/v1/verify", false),
        ("GET", "/auth/v1/.well-known/jwks.json", true),
        ("GET", "/auth/v1/admin/users", false),
        ("GET", "/storage/v1/status", true),
        ("GET", "/storage/v1/object/public/open/a", true),
        ("GET", "/storage/v1/object/sign/images/a?token=x", true),
        ("POST", "/storage/v1/object/sign/images/a", false),
        ("PUT", "/storage/v1/object/upload/sign/images/a?token=x", true),
        ("GET", "/storage/v1/object/images/a", false),
        ("GET", "/rest/v1/", false),
    ] {
        let answer = app.call(method, path).send().await;
        let refused = answer.json()["message"] == "No API key found in request";
        assert_eq!(refused, !open, "{method} {path}");
    }
}

#[tokio::test]
async fn guards_what_supabase_guards_around_the_rest_api() {
    let app = App::start().await;
    let send =
        async |method: &str, path: &str, key: &str| app.call(method, path).key(key).send().await;
    assert_eq!(send("GET", "/rest/v1/", SECRET_KEY).await.status, StatusCode::OK);
    assert_eq!(send("GET", "/rest/v1/", PUBLISHABLE_KEY).await.status, StatusCode::UNAUTHORIZED);
    let stopped = async |method: &str, path: &str| {
        let answer = send(method, path, SECRET_KEY).await;
        let stopped = answer.json()["code"] == "21000";
        assert!(!stopped || answer.status == StatusCode::BAD_REQUEST, "{method} {path}");
        stopped
    };
    for (path, stops) in [
        ("/rest/v1/lists", true),
        ("/rest/v1/lists?select=id&limit=1", true),
        ("/rest/v1/lists?select=id,items(id)&items.id=eq.1", true),
        ("/rest/v1/lists?items.or=(a.eq.1)", true),
        ("/rest/v1/lists?%22items%22.id=eq.1", true),
        ("/rest/v1/lists?select=id,not:items(id)&not.id=eq.1", true),
        ("/rest/v1/lists?_id=eq.1", false),
        ("/rest/v1/lists?id=nonsense", false),
        ("/rest/v1/lists?not.or=(id.eq.1)", false),
        ("/rest/v1/lists?data-%3E%3Ea.b=eq.1", false),
        ("/rest/v1/lists?%22a.b%22=eq.1", false),
        ("/rest/v1/lists?id=eq.1", false),
        ("/rest/v1/lists?or=(id.eq.1,id.eq.2)", false),
    ] {
        assert_eq!(stopped("DELETE", path).await, stops, "{path}");
        assert_eq!(stopped("PATCH", path).await, stops, "{path}");
    }
    assert!(!stopped("POST", "/rest/v1/lists").await);
}

#[tokio::test]
async fn believes_forwarded_addresses_only_when_told_to() {
    let app = echo(|config| config.trust_forwarded_for = true).await;
    let seen = async |forwarded: &str| {
        let call = app.call("GET", "/functions/v1/echo");
        let answer = call.header("x-forwarded-for", forwarded).send().await;
        answer.json()["for"].clone()
    };
    assert_eq!(seen("6.6.6.6, 203.0.113.9").await, "203.0.113.9");
    assert_eq!(seen("2001:db8::1").await, "2001:db8::1");
    assert_eq!(seen("not an address").await, "127.0.0.1");
}

#[tokio::test]
async fn answers_preflights_itself() {
    let app = App::start().await;
    let answer = app
        .call("OPTIONS", "/rest/v1/lists")
        .header("origin", "https://app.example")
        .header("access-control-request-method", "DELETE")
        .header("access-control-request-headers", "apikey, x-anything")
        .send()
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.header("access-control-allow-origin"), "*");
    assert_eq!(answer.header("access-control-allow-methods"), "DELETE");
    assert_eq!(answer.header("access-control-allow-headers"), "apikey, x-anything");
}

#[tokio::test]
async fn reports_its_health() {
    let app = App::start().await;
    let health = async || app.call("GET", "/healthz").send().await;
    assert_eq!(health().await.json(), json!({ "status": "ok" }));
    let unknown = app.call("GET", "/unknown").send().await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    let down = App::with(|config| config.database_url.set_path("/missing"), |app| app).await;
    let down = down.call("GET", "/healthz").send().await;
    assert_eq!(down.status, StatusCode::SERVICE_UNAVAILABLE);
}
