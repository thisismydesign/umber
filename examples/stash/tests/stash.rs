use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ferrumbase::{Backend, Config};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

async fn stash(configure: impl FnOnce(&mut Config)) -> App {
    let migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    App::on(&migrations, configure, stash::extend).await
}

/// GoTrue as far as the handlers use it: addresses starting with a status are refused with it.
async fn auth(user: &str) -> Backend {
    let user = json!({ "id": user, "email": "ada@example.test" });
    let refuse = |email: &str| {
        let status: u16 = email.split('@').next()?.parse().ok()?;
        let code = if status == 409 { "email_exists" } else { "other" };
        let status = StatusCode::from_u16(if status == 409 { 422 } else { status }).ok()?;
        Some((status, Json(json!({ "error_code": code, "msg": "Refused" }))))
    };
    let made = user.clone();
    let create = move |Json(body): Json<Value>| async move {
        assert!(body["password"].as_str().unwrap().len() >= 8);
        refuse(body["email"].as_str().unwrap()).map_or(Ok(Json(made)), Err)
    };
    let link = |Json(body): Json<Value>| async move {
        match body["email"].as_str() {
            Some("unlucky@example.test") => Err(StatusCode::INTERNAL_SERVER_ERROR),
            _ => Ok(Json(json!({
                "id": uuid::Uuid::nil(), "hashed_token": "h", "verification_type": "magiclink",
            }))),
        }
    };
    let session = json!({ "access_token": "a", "refresh_token": "r", "expires_at": 1 });
    let router = Router::new()
        .route("/admin/users", post(create))
        .route("/admin/users/{id}", get(async || Json(user)).delete(async || Json(json!({}))))
        .route("/admin/generate_link", post(link))
        .route("/verify", post(async || Json(session)))
        .route("/", get(async || Json(json!({ "paths": { "/boards": 1, "/rows": 2 } }))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    Backend::Proxy(upstream.parse().unwrap())
}

async fn with_auth() -> App {
    // Any user will do: the handlers only pass their id along.
    let id = "00000000-0000-4000-8000-000000000001";
    let upstream = auth(id).await;
    let app = stash(|config| {
        config.auth = upstream.clone();
        config.rest = upstream;
    })
    .await;
    app.database.run(&format!("insert into auth.users (id) values ('{id}')")).await;
    app
}

async fn sign_up(app: &App, body: Value) -> Answer {
    app.call("POST", "/functions/v1/stash/signup").json(body).send().await
}

#[tokio::test]
async fn describes_itself_to_agents() {
    let app = with_auth().await;
    let read =
        async |path: &str| app.call("GET", &format!("/functions/v1/stash{path}")).send().await;
    let instructions = read("/agent").await;
    assert_eq!(instructions.header("content-type"), "text/markdown; charset=utf-8");
    assert_eq!(instructions.header("cache-control"), "no-store");
    let text = String::from_utf8(instructions.bytes).unwrap();
    assert!(text.starts_with("# Stash for agents"));
    assert!(text.contains("POST http://127.0.0.1:8000/functions/v1/stash/signup"));
    assert!(!text.contains("{{"), "a placeholder was left");
    let openapi = read("/openapi.json").await.json();
    assert!(openapi["paths"]["/token"].is_object());
    assert!(!openapi.to_string().contains("{{"));
    let boards = read("/rest-openapi.json").await.json();
    assert_eq!(boards["paths"], json!({ "/boards": 1 }));
    assert_eq!(boards["host"], "127.0.0.1:8000");
    assert_eq!(boards["schemes"], json!(["http"]));
    assert_eq!(read("/nothing").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn signs_up_with_a_password_or_makes_one() {
    let app = with_auth().await;
    let made = sign_up(&app, json!({ "email": " Ada@Example.test " })).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let made = made.json();
    assert_eq!(made["email"], "ada@example.test");
    assert_eq!(made["session"]["refresh_token"], "r");
    assert!(made["password"].as_str().unwrap().len() >= 20);
    assert_eq!(made["api"]["publishableKey"], PUBLISHABLE_KEY);
    let chosen = sign_up(&app, json!({ "email": "b@c.d", "password": "long enough" })).await;
    assert_eq!(chosen.json()["password"], Value::Null);
}

#[tokio::test]
async fn refuses_sign_ups_it_cannot_make() {
    let app = with_auth().await;
    for body in [
        json!({}),
        json!({ "email": "nobody" }),
        json!({ "email": "a b@c.d" }),
        json!({ "email": "a@c" }),
        json!({ "email": "a@b@c.d" }),
        json!({ "email": "a@b.c", "password": "short" }),
        json!({ "email": "a@b.c", "password": 12345678 }),
    ] {
        assert_eq!(sign_up(&app, body.clone()).await.status, 400, "{body}");
    }
    for (email, status) in [
        ("409@x.test", 409),
        ("422@x.test", 400),
        ("500@x.test", 500),
        ("unlucky@example.test", 500),
    ] {
        assert_eq!(sign_up(&app, json!({ "email": email })).await.status, status, "{email}");
    }
    assert_eq!(sign_up(&app, json!({ "email": "fifth@x.test" })).await.status, 201);
    let sixth = sign_up(&app, json!({ "email": "sixth@x.test" })).await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn throttles_calls_that_arrive_together() {
    let app = with_auth().await;
    let calls = (0..12).map(|n| sign_up(&app, json!({ "email": format!("u{n}@x.test") })));
    let answers = futures_util::future::join_all(calls).await;
    let made = answers.iter().filter(|answer| answer.status == StatusCode::CREATED).count();
    assert_eq!(made, 5);
}

#[tokio::test]
async fn trades_an_agent_key_for_a_session_until_it_is_revoked() {
    let app = with_auth().await;
    let key = "sk_an-agent";
    let digest: String = Sha256::digest(key).iter().map(|b| format!("{b:02x}")).collect();
    app.database
        .run(&format!(
            "insert into public.api_keys (owner, name, prefix, key_hash)
             select id, 'mine', 'sk_an-ag', '{digest}' from auth.users"
        ))
        .await;
    let trade = async |authorization: &str| {
        let call = app.call("POST", "/functions/v1/stash/token");
        call.header("authorization", authorization).send().await
    };
    let traded = trade(&format!("Bearer {key}")).await;
    assert_eq!(traded.status, StatusCode::OK);
    assert_eq!(traded.json()["session"]["access_token"], "a");
    let used = app.database.scalar("select last_used_at is not null from public.api_keys");
    assert_eq!(used.await, json!(true));
    for wrong in ["", "Bearer eyJ", "Bearer sk_unknown"] {
        assert_eq!(trade(wrong).await.status, StatusCode::UNAUTHORIZED, "{wrong}");
    }
    app.database.run("update public.api_keys set revoked_at = now()").await;
    assert_eq!(trade(&format!("Bearer {key}")).await.status, StatusCode::UNAUTHORIZED);
    for _ in 0..55 {
        trade("").await;
    }
    assert_eq!(trade("").await.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn shows_a_shared_boards_picture_while_it_is_shared() {
    let app = stash(|_| {}).await;
    let (owner, token) = app.user().await;
    let path = format!("{owner}/cat.png");
    let upload = app.call("POST", &format!("/storage/v1/object/images/{path}")).token(&token);
    assert_eq!(upload.header("content-type", "image/png").body("cat").send().await.status, 200);
    app.database
        .run(&format!(
            "insert into public.boards (owner, title, kind, image, share_token) values
               ('{owner}', 'Cat', 'markdown', '{path}', 'cat'),
               ('{owner}', 'Link', 'markdown', 'https://elsewhere.example/x.png', 'link'),
               ('{owner}', 'Lost', 'markdown', '{owner}/lost.png', 'lost'),
               ('{owner}', 'None', 'markdown', null, 'none')"
        ))
        .await;
    let image = async |query: &str| {
        app.call("GET", &format!("/functions/v1/stash/image{query}")).send().await
    };
    for none in ["", "?token=", "?token=unknown", "?token=link", "?token=lost", "?token=none"] {
        assert_eq!(image(none).await.status, StatusCode::NOT_FOUND, "{none}");
    }
    let shown = image("?token=cat").await;
    assert_eq!(shown.status, StatusCode::FOUND);
    let signed = shown.header("location").strip_prefix("http://127.0.0.1:8000").unwrap().to_owned();

    // The link outlives the sharing, as Stash documents.
    app.database.run("update public.boards set share_token = null").await;
    assert_eq!(image("?token=cat").await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.call("GET", &signed).send().await.bytes, b"cat");
}

#[tokio::test]
async fn fails_plainly_without_its_tables() {
    let app = stash(|_| {}).await;
    app.database.run("drop table public.api_keys, public.throttle").await;
    let answer = sign_up(&app, json!({ "email": "a@b.c" })).await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(answer.json()["error"].as_str().unwrap().contains("throttle"));
}
