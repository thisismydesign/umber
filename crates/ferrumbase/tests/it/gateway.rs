use axum::extract::Path;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrumbase::{Access, Backend, Caller};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use uuid::Uuid;

use ferrumbase_testing::{App, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY, sign};

async fn listen(router: Router) -> Backend {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    Backend::Proxy(format!("http://{address}/base").parse().unwrap())
}

/// An upstream that answers what it was asked.
async fn echo() -> Backend {
    let answer = |method: Method, uri: Uri, headers: HeaderMap, body: String| async move {
        let seen = |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
        let body = json!({
            "method": method.as_str(), "uri": uri.to_string(), "body": body,
            "authorization": seen("authorization"), "prefer": seen("prefer"),
            "for": seen("x-forwarded-for"), "te": seen("te"),
        });
        let headers = [
            ("content-range", "0-0/1"),
            ("access-control-allow-origin", "https://upstream.example"),
        ];
        (StatusCode::PARTIAL_CONTENT, headers, Json(body))
    };
    listen(Router::new().fallback(any(answer))).await
}

async fn proxied() -> App {
    let (auth, rest) = (echo().await, echo().await);
    App::with(
        move |config| {
            config.auth = auth;
            config.rest = rest;
        },
        |app| app,
    )
    .await
}

/// The role in the token an upstream received.
fn role(answer: &Value) -> String {
    let token = answer["authorization"].as_str().unwrap();
    let mut validation = jsonwebtoken::Validation::default();
    validation.validate_aud = false;
    let key = jsonwebtoken::DecodingKey::from_secret(ferrumbase_testing::JWT_SECRET.as_bytes());
    let token = token.strip_prefix("Bearer ").unwrap();
    let claims = jsonwebtoken::decode::<Value>(token, &key, &validation).unwrap();
    claims.claims["role"].as_str().unwrap().into()
}

#[tokio::test]
async fn passes_requests_and_answers_on_unchanged() {
    let app = proxied().await;
    let answer = app
        .call("PATCH", "/rest/v1/lists?id=eq.1&data-%3E%3Ea=eq.b%20c")
        .key(PUBLISHABLE_KEY)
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
    assert_eq!(seen["uri"], "/base/lists?id=eq.1&data-%3E%3Ea=eq.b%20c");
    assert_eq!(seen["prefer"], "return=representation");
    assert_eq!(seen["body"], "{}");
    assert_eq!(seen["te"], Value::Null);
    assert_eq!(seen["for"], "127.0.0.1");
}

#[tokio::test]
async fn turns_keys_into_roles() {
    let app = proxied().await;
    let get = |key: &str| app.call("GET", "/rest/v1/lists").key(key);
    let role_for = async |key: &str| role(&get(key).send().await.json());
    assert_eq!(role_for(PUBLISHABLE_KEY).await, "anon");
    assert_eq!(role_for(SECRET_KEY).await, "service_role");
    // The keys Supabase used to hand out were themselves tokens.
    assert_eq!(role_for(&sign(json!({ "role": "service_role" }))).await, "service_role");
    assert_eq!(role_for(&sign(json!({ "role": "anon" }))).await, "anon");

    let repeated = get(PUBLISHABLE_KEY)
        .header("authorization", &format!("Bearer {PUBLISHABLE_KEY}"))
        .send()
        .await;
    assert_eq!(role(&repeated.json()), "anon");
    let session = get(SECRET_KEY).header("authorization", "Bearer of-a-session").send().await;
    assert_eq!(session.json()["authorization"], "Bearer of-a-session");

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
    let app = proxied().await;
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
        let refused = answer.status == StatusCode::UNAUTHORIZED;
        assert_eq!(refused, !open, "{method} {path}");
    }
}

#[tokio::test]
async fn guards_what_supabase_guards_around_the_rest_api() {
    let app = proxied().await;
    let send = async |method: &str, path: &str, key: &str| {
        app.call(method, path).key(key).send().await.status
    };
    let through = StatusCode::PARTIAL_CONTENT;
    assert_eq!(send("GET", "/rest/v1/", SECRET_KEY).await, through);
    assert_eq!(send("GET", "/rest/v1/", PUBLISHABLE_KEY).await, StatusCode::UNAUTHORIZED);
    for (path, status) in [
        ("/rest/v1/lists", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?select=id&limit=1", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?select=id,items(id)&items.id=eq.1", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?items.or=(a.eq.1)", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?%22items%22.id=eq.1", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?select=id,not:items(id)&not.id=eq.1", StatusCode::BAD_REQUEST),
        ("/rest/v1/lists?_id=eq.1", through),
        ("/rest/v1/lists?id=nonsense", through),
        ("/rest/v1/lists?not.or=(id.eq.1)", through),
        ("/rest/v1/lists?data-%3E%3Ea.b=eq.1", through),
        ("/rest/v1/lists?%22a.b%22=eq.1", through),
        ("/rest/v1/lists?id=eq.1", through),
        ("/rest/v1/lists?or=(id.eq.1,id.eq.2)", through),
    ] {
        assert_eq!(send("DELETE", path, SECRET_KEY).await, status, "{path}");
        assert_eq!(send("PATCH", path, SECRET_KEY).await, status, "{path}");
    }
    assert_eq!(send("POST", "/rest/v1/lists", SECRET_KEY).await, through);
}

#[tokio::test]
async fn believes_forwarded_addresses_only_when_told_to() {
    let rest = echo().await;
    let app = App::with(
        move |config| {
            config.rest = rest;
            config.trust_forwarded_for = true;
        },
        |app| app,
    )
    .await;
    let seen = async |forwarded: &str| {
        let call = app.call("GET", "/rest/v1/lists").key(PUBLISHABLE_KEY);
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

#[tokio::test]
async fn lets_handlers_use_whichever_auth_service_answers() {
    let id = Uuid::new_v4();
    let user = json!({ "id": id, "email": "ada@example.test" });
    let taken = (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "error_code": "email_exists", "msg": "Taken" })),
    );
    let session =
        json!({ "access_token": "a", "refresh_token": "r", "expires_at": 9, "user": user });
    let create = {
        let user = user.clone();
        move |Json(body): Json<Value>| async move {
            assert_eq!(body["email_confirm"], true);
            if body["email"] == "taken@example.test" {
                taken.into_response()
            } else {
                Json(user).into_response()
            }
        }
    };
    let link = move |Json(body): Json<Value>| async move {
        let known = body["email"] == "ada@example.test";
        let (id, kind) = if known { (id, "magiclink") } else { (Uuid::nil(), "signup") };
        Json(json!({ "id": id, "hashed_token": "h", "verification_type": kind }))
    };
    // Twice somebody else's link has replaced this one's.
    let replaced = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(2));
    let verify = move |Json(body): Json<Value>| async move {
        assert_eq!(body, json!({ "type": "magiclink", "token_hash": "h" }));
        let ordering = std::sync::atomic::Ordering::Relaxed;
        if replaced.try_update(ordering, ordering, |left| left.checked_sub(1)).is_ok() {
            let expired = json!({ "error_code": "otp_expired", "msg": "Expired" });
            return (StatusCode::FORBIDDEN, Json(expired)).into_response();
        }
        Json(session).into_response()
    };
    let upstream = Router::new()
        .route("/base/admin/users", post(create))
        .route(
            "/base/admin/users/{id}",
            get(move || async { Json(user) }).delete(|Path(gone): Path<Uuid>| async move {
                if gone.is_nil() { "{}" } else { "not JSON" }
            }),
        )
        .route("/base/admin/generate_link", post(link))
        .route("/base/verify", post(verify));
    let auth = listen(upstream).await;
    let rest = echo().await;
    let app = App::with(
        move |config| {
            config.auth = auth;
            config.rest = rest;
        },
        |app| app,
    )
    .await;

    let made = app.context.create_user("ada@example.test", "password");
    assert_eq!(made.await.unwrap().id, id);
    let taken = app.context.create_user("taken@example.test", "password");
    let taken = taken.await.unwrap_err();
    assert_eq!((taken.code.as_str(), taken.status.as_u16()), ("email_exists", 422));
    assert_eq!(app.context.user(id).await.unwrap().email, "ada@example.test");
    // Asking for a link has just created them, so they are removed again.
    assert_eq!(
        app.context.mint_session("typo@example.test").await.unwrap_err().code,
        "user_not_found"
    );
    let minted = app.context.mint_session("ada@example.test").await.unwrap();
    assert_eq!((minted.refresh_token.as_str(), minted.expires_at), ("r", 9));
    // An answer that is not what the service promises is an error, not a panic.
    let garbled = app.context.delete_user(id).await.unwrap_err();
    assert_eq!(garbled.code, "internal");
    let description = app.context.rest_description().await.unwrap();
    assert_eq!(description["uri"], "/base/");
    assert_eq!(role(&description), Caller::service().role);
}
