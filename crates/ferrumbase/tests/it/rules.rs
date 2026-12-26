//! What a deployment may ask for on top; `compat/auth/rules.test.ts` and `recovery.test.ts` compare it with GoTrue.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, Uri};
use ferrumbase::{AuthHooks, AuthRules, Config};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::net::TcpListener;

use crate::factors::{Person, code, refresh, refusal, refused, sign_in};

pub fn read(vars: &[(&str, &str)]) -> Result<AuthRules, String> {
    let vars: HashMap<_, _> = vars.iter().copied().collect();
    let look =
        |name: &str| vars.get(name.strip_prefix("FERRUMBASE_")?).map(|value| (*value).to_owned());
    AuthRules::from_vars(look).map_err(|error| error.to_string())
}

async fn app(vars: &[(&str, &str)], configure: impl FnOnce(&mut Config)) -> App {
    let rules = read(vars).ok().unwrap();
    let settings = |config: &mut Config| {
        (config.enable_signup, config.auth_rate_limit) = (true, 0);
        config.auth_rules = rules;
        configure(config);
    };
    App::with(settings, |app| app).await
}

async fn post(app: &App, path: &str, body: Value) -> Answer {
    app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
}

#[test]
fn says_what_is_wrong_with_a_rule() {
    assert!(read(&[]).is_ok_and(|rules| rules.audit_log && rules.leaked_passwords.is_none()));
    let off = read(&[("LEAKED_PASSWORDS", "false"), ("AUDIT_LOG", "false")]);
    assert!(off.is_ok_and(|rules| !rules.audit_log && rules.leaked_passwords.is_none()));
    let names = "want one of letters_digits, lower_upper_letters_digits, lower_upper_letters_digits_symbols";
    let (on, url) = (("LEAKED_PASSWORDS", "true"), "LEAKED_PASSWORDS_URL");
    for (vars, name, expected) in [
        (vec![("PASSWORD_REQUIREMENTS", "pigeon")], "PASSWORD_REQUIREMENTS", names),
        (vec![("LEAKED_PASSWORDS", "pigeon")], on.0, "want true, false or fail_closed"),
        (vec![on, (url, "ftp://pigeon")], url, "want an http or https URL"),
        (vec![("SESSION_TIMEBOX", "pigeon")], "SESSION_TIMEBOX", "invalid digit"),
        (vec![("RATE_LIMIT_OTP", "-1")], "RATE_LIMIT_OTP", "invalid digit"),
        (vec![("AUDIT_LOG", "pigeon")], "AUDIT_LOG", "`true` or `false`"),
        (vec![("MFA_RECOVERY_CODES_COUNT", "3")], "MFA_RECOVERY_CODES_COUNT", "want 4 to 16"),
        (vec![("MFA_RECOVERY_CODES_LENGTH", "12")], "MFA_RECOVERY_CODES_LENGTH", "want 13 to 32"),
        (
            vec![("OAUTH_SERVER_ENABLED", "true")],
            "OAUTH_SERVER_AUTHORIZATION_PATH",
            "on which people agree",
        ),
        (
            vec![("OAUTH_SERVER_AUTHORIZATION_TTL", "0")],
            "OAUTH_SERVER_AUTHORIZATION_TTL",
            "want 1 to 86400",
        ),
    ] {
        let Err(error) = read(&vars) else { panic!("{vars:?} is fine") };
        assert!(error.starts_with(&format!("FERRUMBASE_{name}: ")), "{error}");
        assert!(error.contains(expected) && !error.contains("pigeon"), "{error}");
    }
}

/// One that knows of a lost password, or says nothing of use.
async fn leaks(says: &'static str) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::<Mutex<Vec<_>>>::default();
    let noted = asked.clone();
    let answer = async move |uri: Uri, headers: HeaderMap| {
        let padding = headers["add-padding"].to_str().unwrap().to_owned();
        noted.lock().unwrap().push((uri.path().to_owned(), padding));
        if says.is_empty() { Err(StatusCode::BAD_GATEWAY) } else { Ok(says) }
    };
    tokio::spawn(axum::serve(listener, Router::new().fallback(answer)).into_future());
    (url, asked)
}

#[tokio::test]
async fn refuses_a_password_that_others_have_lost() {
    let sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"a long password");
    let sha1: String = sha1.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    let (known, rest) = sha1.split_at(5);
    let lost: &'static str = format!("0000:7\r\n{rest}:12\r\n").leak();
    let hidden: &'static str = format!("0000:7\r\n{rest}:0\r\n").leak();
    for (says, mode, expected) in [
        (lost, "true", refused(422, "weak_password")),
        (hidden, "true", refused(200, "")),
        ("", "true", refused(200, "")),
        ("", "fail_closed", refused(500, "unexpected_failure")),
        (hidden, "fail_closed", refused(200, "")),
    ] {
        let (url, asked) = leaks(says).await;
        let vars = [("LEAKED_PASSWORDS", mode), ("LEAKED_PASSWORDS_URL", url.as_str())];
        let app = app(&vars, |_| {}).await;
        let ada = json!({ "email": "ada@x.test", "password": "a long password" });
        let answer = post(&app, "/signup", ada).await;
        assert_eq!(refusal(&answer), expected, "{says:?} {mode}");
        let range = (format!("/range/{}", known.to_uppercase()), "true".into());
        assert_eq!(asked.lock().unwrap()[..], [range]);
    }
}

#[tokio::test]
async fn makes_a_hash_from_elsewhere_its_own() {
    let app = app(&[("PASSWORD_REQUIREMENTS", "letters_digits")], |_| {}).await;
    let theirs = "$argon2id$v=19$m=32,t=3,p=2$SFVpOWJ0eXhjRzVkdGN1RQ$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk";
    let made =
        |hash: &str| json!({ "email": "ada@x.test", "email_confirm": true, "password_hash": hash });
    let create = async |body: Value| {
        app.call("POST", "/auth/v1/admin/users").key(SECRET_KEY).json(body).send().await
    };
    assert_eq!(refusal(&create(made("$argon2id$x")).await), refused(400, "validation_failed"));
    assert_eq!(create(made(theirs)).await.status, StatusCode::OK);
    let sign_in = async |password: &str| {
        let body = json!({ "email": "ada@x.test", "password": password });
        post(&app, "/token?grant_type=password", body).await
    };
    let kept = "select encrypted_password from auth.users";
    assert_eq!(sign_in("test1").await.status, StatusCode::BAD_REQUEST);
    assert_eq!(app.database.scalar(kept).await, theirs);
    let first = sign_in("test").await.json();
    assert_eq!(first["weak_password"]["reasons"], json!(["length", "characters"]));
    let own = app.database.scalar(kept).await;
    assert!(own.as_str().unwrap().starts_with("$2b$10$"));
    assert_eq!(sign_in("test").await.status, StatusCode::OK);
    assert_eq!(app.database.scalar(kept).await, own);
    // Nobody is signed out by it.
    assert_eq!(refresh(&app, &first).await.status, StatusCode::OK);
}

#[tokio::test]
async fn counts_some_requests_apart() {
    let (ada, unread) =
        (json!({ "email": "ada@x.test", "password": "a long password" }), json!({}));
    let codes = json!({ "code": "x" });
    for (name, path, body, expected) in [
        ("RATE_LIMIT_OTP", "/signup", &ada, 200),
        ("RATE_LIMIT_VERIFY", "/verify", &json!({ "type": "email", "token_hash": "x" }), 403),
        (
            "RATE_LIMIT_TOKEN_REFRESH",
            "/token?grant_type=refresh_token",
            &json!({ "refresh_token": "abcdefghijkl" }),
            400,
        ),
        ("MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY", "/factors/recovery-codes/verify", &codes, 422),
    ] {
        let app = app(&[(name, "1"), ("MFA_RECOVERY_CODES_VERIFY", "true")], |_| {}).await;
        app.context.create_user("bob@x.test", "a long password").await.unwrap();
        let bob = json!({ "email": "bob@x.test", "password": "a long password" });
        let session = post(&app, "/token?grant_type=password", bob).await.json();
        let token = session["access_token"].as_str().unwrap();
        let ask = async || {
            let call = app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY);
            call.token(token).json(body.clone()).send().await.status.as_u16()
        };
        assert_eq!((ask().await, ask().await), (expected, 429), "{name}");
        // The rest goes on.
        assert_eq!(post(&app, "/token?grant_type=password", unread.clone()).await.status, 400);
    }
}

#[tokio::test]
async fn ends_sessions_by_the_rules() {
    let aged =
        |what: &str| format!("update auth.sessions set {what} = {what} - interval '2 hours'");
    for (vars, change, expected) in [
        (vec![("SESSION_TIMEBOX", "3600")], aged("created_at"), "Session Expired"),
        (vec![("SESSION_INACTIVITY_TIMEOUT", "3600")], aged("refreshed_at"), "Session Expired (Inactivity)"),
        (
            vec![("SESSION_ALLOW_LOW_AAL", "3600")],
            format!(
                "{}; insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at)
                 select gen_random_uuid(), id, 'totp', 'verified', now(), now() from auth.users",
                aged("created_at")
            ),
            "Session Expired (Low AAL: User Needs MFA Verification)",
        ),
        (
            vec![("SESSION_SINGLE_PER_USER", "true")],
            "insert into auth.sessions (id, user_id, created_at, updated_at, aal)
             select gen_random_uuid(), id, clock_timestamp(), now(), 'aal1' from auth.users".into(),
            "Session Expired (Revoked by Newer Login)",
        ),
    ] {
        let app = app(&vars, |_| {}).await;
        app.context.create_user("ada@x.test", "a long password").await.unwrap();
        let session = refresh(&app, &sign_in(&app).await).await.json();
        assert!(session["access_token"].is_string(), "{session}");
        app.database.run(&change).await;
        let ended = refresh(&app, &session).await;
        assert_eq!(refusal(&ended), refused(400, "session_expired"));
        assert_eq!(ended.json()["msg"], format!("Invalid Refresh Token: {expected}"));
    }
}

#[tokio::test]
async fn keeps_no_record_when_told_not_to() {
    for (kept, expected) in [("true", 1), ("false", 0)] {
        let app = app(&[("AUDIT_LOG", kept)], |_| {}).await;
        app.context.create_user("ada@x.test", "a long password").await.unwrap();
        app.database
            .run("update auth.users set raw_user_meta_data = '{\"full_name\": \"Ada\"}'")
            .await;
        sign_in(&app).await;
        let read = async |query: &str| {
            let path = format!("/auth/v1/admin/audit{query}");
            app.call("GET", &path).key(SECRET_KEY).send().await
        };
        let logins = read("?query=action:login").await.json();
        assert_eq!(logins.as_array().unwrap().len(), expected);
        let by_name = read("?query=author:Ada&page=1&per_page=1").await;
        assert_eq!(by_name.json().as_array().unwrap().len(), expected);
        assert_eq!(refusal(&read("?query=x").await), refused(400, "validation_failed"));
        assert_eq!(refusal(&read("?page=0").await), refused(400, "validation_failed"));
    }
}

const ON: [(&str, &str); 3] = [
    ("MFA_RECOVERY_CODES_ENROLL", "true"),
    ("MFA_RECOVERY_CODES_VERIFY", "true"),
    ("MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS", "3"),
];

/// Ada, who has used her authenticator and has codes.
async fn with_codes(app: &App) -> (Person<'_>, Vec<String>) {
    let mut ada = Person::new(app).await;
    let (factor, secret) = ada.enroll("phone").await;
    ada.session = ada.verify(&factor, &code(&secret, 0)).await.json();
    let made = ada.ask("POST", "/factors/recovery-codes", json!({})).await.json();
    let codes = made["codes"].as_array().unwrap().iter();
    let codes = codes.map(|code| code.as_str().unwrap().to_owned()).collect();
    (ada, codes)
}

async fn low(app: &App) -> Person<'_> {
    Person { app, id: String::new(), session: sign_in(app).await }
}

async fn recover(who: &Person<'_>, code: &str) -> Answer {
    who.ask("POST", "/factors/recovery-codes/verify", json!({ "code": code })).await
}

#[tokio::test]
async fn takes_each_recovery_code_once() {
    let app = app(&ON, |_| {}).await;
    let (ada, codes) = with_codes(&app).await;
    let status = async || ada.ask("GET", "/factors/recovery-codes", json!({})).await.json();
    let known = status().await;
    assert_eq!((&known["total"], &known["remaining"]), (&json!(10), &json!(10)));
    // Whoever reads the database learns nothing to come in by.
    let stored = "select bool_and(code_hash like '$argon2id$v=19$m=256,t=1,p=1$%') from auth.mfa_recovery_codes";
    assert_eq!(app.database.scalar(stored).await, true);
    // Neither session ends for the other's sake: both have used a factor.
    let mut raised = vec![];
    for code in &codes[..2] {
        let who = low(&app).await;
        let session = recover(&who, code).await.json();
        raised.push(Person { session, ..who });
    }
    let mut hold = PgConnection::connect(&app.database.admin_url).await.unwrap();
    for code in &codes[2..5] {
        // Both have found the code by the time either may spend it.
        sqlx::raw_sql("begin; select from auth.users for update").execute(&mut hold).await.unwrap();
        let let_go = async {
            app.database.waited_for(2).await;
            sqlx::raw_sql("commit").execute(&mut hold).await.unwrap();
        };
        let (one, two, ()) =
            tokio::join!(recover(&raised[0], code), recover(&raised[1], code), let_go);
        let mut statuses = [one.status.as_u16(), two.status.as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 422]);
    }
    assert_eq!(status().await["remaining"], 5);
    let challenge = format!("/factors/{}/challenge", known["id"].as_str().unwrap());
    let odd = ada.ask("POST", &challenge, json!({})).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));

    let again = ada.ask("POST", "/factors/recovery-codes/regenerate", json!({})).await.json();
    assert_eq!((&again["id"], &again["friendly_name"]), (&known["id"], &json!("Recovery codes")));
    let late = recover(&low(&app).await, &codes[5]).await;
    assert_eq!(refusal(&late), refused(422, "mfa_verification_failed"));
    let gone = ada.ask("DELETE", "/factors/recovery-codes", json!({})).await;
    assert_eq!(gone.json(), json!({ "id": known["id"] }));
    let none = recover(&low(&app).await, &codes[6]).await;
    assert_eq!(refusal(&none), refused(422, "mfa_verification_failed"));
    for (method, path) in [("GET", ""), ("DELETE", ""), ("POST", "/regenerate")] {
        let path = format!("/factors/recovery-codes{path}");
        let missing = ada.ask(method, &path, json!({})).await;
        assert_eq!(refusal(&missing), refused(404, "mfa_factor_not_found"), "{method} {path}");
    }
}

#[tokio::test]
async fn gives_recovery_codes_only_beside_another_factor() {
    let app = app(&ON, |config| config.enable_anonymous = true).await;
    let (ada, _) = with_codes(&app).await;
    let make = async |who: &Person<'_>| {
        refusal(&who.ask("POST", "/factors/recovery-codes", json!({})).await)
    };
    assert_eq!(make(&ada).await, refused(422, "mfa_verified_factor_exists"));
    let thief = low(&app).await;
    for (method, path) in [("POST", ""), ("DELETE", ""), ("POST", "/regenerate")] {
        let path = format!("/factors/recovery-codes{path}");
        let answer = thief.ask(method, &path, json!({})).await;
        assert_eq!(refusal(&answer), refused(403, "insufficient_aal"), "{method} {path}");
    }
    let empty = recover(&thief, " - ").await;
    assert_eq!(refusal(&empty), refused(400, "validation_failed"));
    app.database.run("delete from auth.mfa_factors").await;
    assert_eq!(make(&ada).await, refused(422, "mfa_recovery_codes_sole_factor"));
    let session = post(&app, "/signup", json!({})).await.json();
    let guest = Person { app: &app, id: String::new(), session };
    assert_eq!(make(&guest).await, refused(403, "no_authorization"));

    let off = self::app(&[], |_| {}).await;
    let bob = Person::new(&off).await;
    assert_eq!(make(&bob).await, refused(422, "mfa_recovery_codes_enroll_not_enabled"));
    let used = recover(&bob, "x").await;
    assert_eq!(refusal(&used), refused(422, "mfa_recovery_codes_verify_not_enabled"));
}

/// Somebody with the password can try three codes, and does not keep the owner, who has the mailbox, from theirs.
#[tokio::test]
async fn locks_recovery_codes_for_the_password_alone() {
    let app = app(&ON, |_| {}).await;
    let (_, codes) = with_codes(&app).await;
    let thief = low(&app).await;
    for _ in 0..3 {
        assert_eq!(recover(&thief, "wrong").await.status, 422);
    }
    let locked = recover(&thief, &codes[0]).await;
    assert_eq!(refusal(&locked), refused(429, "mfa_recovery_codes_locked"));
    let owner = app.context.mint_session("ada@x.test").await.unwrap().access_token;
    let owner = Person { app: &app, id: String::new(), session: json!({ "access_token": owner }) };
    assert_eq!(recover(&owner, "wrong").await.status, 422);
    let failed = "select failed_verification_count from auth.mfa_recovery_code_sets";
    assert_eq!(app.database.scalar(failed).await, 3);
    assert_eq!(recover(&owner, &codes[0]).await.status, StatusCode::OK);
    assert_eq!(app.database.scalar(failed).await, 0);
}

#[tokio::test]
async fn counts_a_wrong_recovery_code_whatever_the_hook_says() {
    let uri = "pg-functions://postgres/public/on_code";
    let look =
        |name: &str| (name == "FERRUMBASE_HOOK_MFA_VERIFICATION_ATTEMPT").then(|| uri.into());
    let hooks = AuthHooks::from_vars(look).ok().unwrap();
    let app = app(&ON, |config| config.auth_hooks = hooks).await;
    let says = async |answer: &str| {
        let function = format!(
            "create or replace function public.on_code(event jsonb) returns jsonb language sql as $$ select '{answer}'::jsonb $$;
             grant usage on schema public to supabase_auth_admin"
        );
        app.database.run(&function).await;
    };
    says("{}").await;
    let (_, codes) = with_codes(&app).await;
    says(r#"{"error": {"http_code": 429, "message": "Slowly"}}"#).await;
    let thief = low(&app).await;
    for _ in 0..3 {
        assert_eq!(recover(&thief, "wrong").await.json()["msg"], "Slowly");
    }
    assert_eq!(refusal(&recover(&thief, &codes[0]).await).1, "mfa_recovery_codes_locked");
    // A right one that the hook stops is not spent.
    app.database
        .run("update auth.mfa_recovery_code_sets set verification_locked_until = now()")
        .await;
    assert_eq!(recover(&thief, &codes[0]).await.json()["msg"], "Slowly");
    says("{}").await;
    assert_eq!(recover(&thief, &codes[0]).await.status, StatusCode::OK);
}

/// Whoever made codes for ever would hold up everybody's sign-in, or fill the database.
#[tokio::test]
async fn limits_how_often_codes_are_made() {
    let mut vars = ON.to_vec();
    vars.push(("MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY", "5"));
    let app = app(&vars, |_| {}).await;
    // Two of the five are gone after this.
    let (ada, _) = with_codes(&app).await;
    let mut told = vec![];
    for _ in 0..4 {
        let path = "/factors/recovery-codes/regenerate";
        told.push(ada.ask("POST", path, json!({})).await.status.as_u16());
    }
    let last = ada.ask("POST", "/factors/recovery-codes", json!({})).await;
    assert_eq!((&told[2..], last.status.as_u16()), (&[200, 429][..], 429));
}

#[tokio::test]
async fn keeps_little_of_a_long_name() {
    let app = app(&[], |_| {}).await;
    app.context.create_user("ada@x.test", "a long password").await.unwrap();
    for (name, kept) in
        [(json!("é".repeat(300)), json!("é".repeat(200))), (json!(["a"]), Value::Null)]
    {
        let named = "update auth.users set raw_user_meta_data = jsonb_build_object('full_name', ";
        app.database
            .run(&format!("{named} '{name}'::jsonb); truncate auth.audit_log_entries"))
            .await;
        sign_in(&app).await;
        let read = "select payload->'actor_name' from auth.audit_log_entries";
        assert_eq!(app.database.scalar(read).await, kept);
    }
}

#[tokio::test]
async fn refuses_a_refresh_that_a_code_overtook() {
    for vars in [vec![], vec![("SESSION_INACTIVITY_TIMEOUT", "3600")]] {
        let app = app(&vars, |_| {}).await;
        app.context.create_user("ada@x.test", "a long password").await.unwrap();
        let session = sign_in(&app).await;
        let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
        let mut held = other.begin().await.unwrap();
        let replaced = "select from auth.sessions for update; delete from auth.refresh_tokens";
        sqlx::raw_sql(replaced).execute(&mut *held).await.unwrap();
        let ending = async {
            app.database.waited_for(1).await;
            held.commit().await.unwrap();
        };
        let (refreshed, ()) = tokio::join!(refresh(&app, &session), ending);
        assert_eq!(refusal(&refreshed), refused(400, "refresh_token_not_found"), "{vars:?}");
    }
}

/// The password alone neither ends what the owner opened with a code, nor lasts as long.
#[tokio::test]
async fn holds_a_session_without_the_second_factor_to_less() {
    let vars = [("SESSION_SINGLE_PER_USER", "true"), ("SESSION_ALLOW_LOW_AAL", "60")];
    let app = app(&vars, |_| {}).await;
    let mut ada = Person::new(&app).await;
    let expiry =
        |session: &Value| session["expires_at"].as_i64().unwrap() - chrono::Utc::now().timestamp();
    assert!(expiry(&ada.session) > 3500);
    let (factor, secret) = ada.enroll("phone").await;
    ada.session = ada.verify(&factor, &code(&secret, 0)).await.json();
    let thief = low(&app).await;
    assert!(thief.session["expires_in"].as_i64() <= Some(60));
    assert!(expiry(&thief.session) <= 60 && expiry(&ada.session) > 3500);
    let mine = refresh(&app, &ada.session).await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.json());
    // Which counts against the other.
    let revoked = refresh(&app, &thief.session).await;
    assert_eq!(refusal(&revoked), refused(400, "session_expired"));
}

#[tokio::test]
async fn records_what_happened_and_counts_it() {
    let app = app(&[], |_| {}).await;
    let ada = Person::new(&app).await;
    let odd = ada.ask("POST", "/logout?scope=pigeon", json!({})).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    let read = async |query: &str| {
        let path = format!("/auth/v1/admin/audit?{query}");
        app.call("GET", &path).key(SECRET_KEY).send().await
    };
    assert_eq!(read("query=action:logout").await.header("x-total-count"), "0");
    let late = read("page=9").await;
    assert_eq!((late.header("x-total-count"), late.json()), ("2", json!([])));
    assert_eq!(ada.ask("POST", "/logout", json!({})).await.status, StatusCode::NO_CONTENT);
    assert_eq!(read("query=action:logout").await.header("x-total-count"), "1");
}
