//! What the server has to do with the dashboard; `compat/studio.test.ts` uses it in a browser.

use axum::Router;
use axum::http::StatusCode;
use ferrumbase::{Access, Config};
use ferrumbase_testing::{App, JWT_SECRET, PUBLISHABLE_KEY, SECRET_KEY, fixture};
use serde_json::json;

#[tokio::test]
async fn is_there_only_when_asked_for() {
    let app = App::start().await;
    for path in ["/studio", "/studio/", "/studio/app.js", "/studio/server"] {
        let answer = app.call("GET", path).key(SECRET_KEY).send().await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
}

fn with_everything(config: &mut Config) {
    config.studio = true;
    config.meta_database_url = Some("postgres://owner:owners-password@db/app".parse().unwrap());
    config.mail = Some(
        ferrumbase::Mail::new("smtp://me:mails-password@mail.example", "a@b.example").unwrap(),
    );
    config.encryption_keys =
        ferrumbase::EncryptionKeys::parse("a=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
    config.s3_key =
        Some(ferrumbase::S3Key { id: "tools-id".into(), secret: "tools-password".into() });
    config.auth =
        ferrumbase::Backend::Proxy("http://me:proxys-password@127.0.0.1:9999".parse().unwrap());
    config.function_upstreams =
        [("prices".into(), "http://127.0.0.1:9000".parse().unwrap())].into();
}

#[tokio::test]
async fn serves_a_page_that_runs_nothing_but_itself() {
    let app = App::on(&fixture(), with_everything, |app| app).await;
    let there = app.call("GET", "/studio").send().await;
    assert_eq!((there.status, there.header("location")), (StatusCode::SEE_OTHER, "/studio/"));
    for (path, kind) in [
        ("", "text/html; charset=utf-8"),
        ("app.js", "text/javascript"),
        ("style.css", "text/css"),
        ("icon.svg", "image/svg+xml"),
    ] {
        let answer = app.call("GET", &format!("/studio/{path}")).send().await;
        assert_eq!((answer.status, answer.header("content-type")), (StatusCode::OK, kind));
        let policy = answer.header("content-security-policy");
        for wanted in [
            "default-src 'none'",
            "script-src 'self';",
            "frame-ancestors 'none'",
            "trusted-types 'none'",
        ] {
            assert!(policy.contains(wanted), "{path}: {policy}");
        }
        assert!(!policy.contains("unsafe"));
        assert_eq!(answer.header("x-content-type-options"), "nosniff");
        assert_eq!(answer.header("access-control-allow-origin"), "");
        let text = String::from_utf8(answer.bytes).unwrap();
        assert!(!text.contains("innerHTML") && !text.contains("style="), "{path}");
    }
    assert_eq!(app.call("GET", "/studio/mod.rs").send().await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tells_what_it_runs_with_to_a_secret_key_and_keeps_secrets() {
    let with_function =
        |app: ferrumbase::Ferrumbase| app.function("hello", Access::Public, |_| Router::new());
    let app = App::on(&fixture(), with_everything, with_function).await;
    let refused = app.call("GET", "/studio/server").key(PUBLISHABLE_KEY).send().await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(app.call("GET", "/studio/server").send().await.status, StatusCode::UNAUTHORIZED);

    let answer = app.call("GET", "/studio/server").key(SECRET_KEY).send().await;
    let about = answer.json();
    assert!(about["memory"].as_u64().unwrap() > 1_000_000);
    assert_eq!(about["functions"], json!({ "hello": "Rust", "prices": "Elsewhere" }));
    assert_eq!((&about["sql"], &about["websockets"]), (&json!(true), &json!(0)));
    let settings = &about["settings"];
    assert_eq!(settings["FERRUMBASE_AUTH_URL"], "127.0.0.1:9999/");
    assert_eq!(settings["FERRUMBASE_REST_URL"], "this server");
    assert_eq!(settings["FERRUMBASE_SMTP_URL"], "set");
    assert_eq!(settings["FERRUMBASE_S3_ACCESS_KEY_ID"], "set");
    assert_eq!(settings["FERRUMBASE_ENCRYPTION_KEYS"], "set");
    let text = String::from_utf8(answer.bytes).unwrap();
    for secret in [
        "AAECAwQF",
        JWT_SECRET,
        SECRET_KEY,
        "owners-password",
        "mails-password",
        "proxys-password",
        "tools-",
        "disposable",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
}
