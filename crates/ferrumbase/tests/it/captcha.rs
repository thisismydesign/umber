use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::StatusCode;
use ferrumbase::{Captcha, Config};
use ferrumbase_testing::{App, PUBLISHABLE_KEY, SECRET_KEY};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn read(vars: &[(&str, &str)]) -> Result<Option<Captcha>, String> {
    let var = |name: &str| {
        let name = name.strip_prefix("FERRUMBASE_CAPTCHA_").unwrap();
        vars.iter().find(|(known, _)| *known == name).map(|(_, value)| (*value).to_owned())
    };
    Captcha::from_vars(var).map_err(|error| error.to_string())
}

#[test]
fn reads_who_checks() {
    assert!(read(&[]).unwrap().is_none());
    for provider in ["hcaptcha", "turnstile"] {
        assert!(read(&[("PROVIDER", provider), ("SECRET", " s ")]).unwrap().is_some());
    }
    for (vars, problem) in [
        (&[("SECRET", "s")][..], "FERRUMBASE_CAPTCHA_PROVIDER is required"),
        (&[("PROVIDER", "hcaptcha")], "FERRUMBASE_CAPTCHA_SECRET is required"),
        (&[("PROVIDER", "me")], "FERRUMBASE_CAPTCHA_PROVIDER: want hcaptcha or turnstile"),
        (
            &[("PROVIDER", "hcaptcha"), ("SECRET", "s"), ("URL", "ftp://x")],
            "FERRUMBASE_CAPTCHA_URL: want an http or https URL",
        ),
    ] {
        assert_eq!(read(vars).err().as_deref(), Some(problem));
    }
}

#[tokio::test]
async fn lets_people_through_and_programs_not() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", listener.local_addr().unwrap());
    let heard: Arc<Mutex<Vec<String>>> = Arc::default();
    let own = heard.clone();
    let answer = async move |body: String| {
        let said = if body.contains("response=good") {
            json!({ "success": true })
        } else if body.contains("response=down") {
            return (StatusCode::BAD_GATEWAY, String::new());
        } else {
            json!({ "success": false, "error-codes": ["old"] })
        };
        own.lock().unwrap().push(body);
        (StatusCode::OK, said.to_string())
    };
    tokio::spawn(axum::serve(listener, Router::new().fallback(answer)).into_future());
    let configure = |config: &mut Config| {
        config.enable_signup = true;
        config.enable_anonymous = true;
        let vars = [("PROVIDER", "hcaptcha"), ("SECRET", "s&s"), ("URL", url.as_str())];
        config.captcha = read(&vars).unwrap();
    };
    let app = App::with(&configure, |app| app).await;
    let ask = async |path: &str, key: &str, body: String| {
        let call = app.call("POST", &format!("/auth/v1{path}")).key(key);
        let answer = call.header("content-type", "application/json").body(body).send().await;
        (answer.status.as_u16(), answer.json())
    };
    let solved = |token: &str| {
        json!({ "gotrue_meta_security": { "captcha_token": token }, "data": { "name": "G" } })
            .to_string()
    };
    let (status, guest) = ask("/signup", PUBLISHABLE_KEY, solved("good")).await;
    assert_eq!((status, &guest["user"]["user_metadata"]["name"]), (200, &json!("G")));
    assert_eq!(*heard.lock().unwrap(), ["secret=s%26s&response=good&remoteip=127.0.0.1"]);
    for (path, body, wanted) in [
        ("/signup", solved("bad"), (400, "captcha_failed")),
        ("/signup", solved(" "), (400, "captcha_failed")),
        ("/signup?grant_type=pkce", String::new(), (400, "captcha_failed")),
        ("/token?grant_type=password", String::new(), (400, "captcha_failed")),
        ("/token?grant_type=refresh_token", String::new(), (400, "validation_failed")),
        ("/signup", "{".into(), (400, "bad_json")),
        ("/signup", solved("down"), (500, "unexpected_failure")),
    ] {
        let (status, said) = ask(path, PUBLISHABLE_KEY, body.clone()).await;
        assert_eq!((status, said["error_code"].as_str().unwrap()), wanted, "{path} {body}");
    }
    let (status, _) = ask("/signup", SECRET_KEY, "{}".into()).await;
    assert_eq!(status, 200);

    // Made-up ones cost the provider's patience, and good ones count once.
    let app = App::with(
        |config| {
            configure(config);
            config.auth_rate_limit = 3;
        },
        |app| app,
    )
    .await;
    let before = heard.lock().unwrap().len();
    let mut statuses = vec![];
    for token in ["good", "good", "bad", "bad", "bad", "bad"] {
        let call = app.call("POST", "/auth/v1/token?grant_type=password").key(PUBLISHABLE_KEY);
        let mut body: Value = serde_json::from_str(&solved(token)).unwrap();
        body["email"] = json!("nobody@x.test");
        statuses.push(call.json(body).send().await.json()["error_code"].clone());
    }
    let (wrong, bad) = ("invalid_credentials", "captcha_failed");
    assert_eq!(statuses, [wrong, wrong, bad, bad, bad, "over_request_rate_limit"]);
    assert_eq!(heard.lock().unwrap().len() - before, 5);

    // Guests have a limit of their own, which nothing else uses up.
    let app = App::with(
        |config| {
            configure(config);
            config.auth_rate_limit = 1;
        },
        |app| app,
    )
    .await;
    let guest = async |token: &str| {
        let call = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).body(solved(token));
        call.send().await.status.as_u16()
    };
    for _ in 0..2 {
        let link = json!({ "type": "email", "token_hash": "x" });
        app.call("POST", "/auth/v1/verify").key(PUBLISHABLE_KEY).json(link).send().await;
    }
    let all = futures_util::future::join_all((0..10).map(|_| guest("good"))).await;
    assert_eq!(all, [200; 10]);
    // A provider that says nothing counts against nobody.
    assert_eq!([guest("down").await, guest("down").await, guest("good").await], [500, 500, 200]);
}
