use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use ring::hmac;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use umber::EncryptionKeys;
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};

const PASSWORD: &str = "a long password";

/// What an authenticator shows, `off` periods from now.
pub fn code(secret: &str, off: i64) -> String {
    let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = secret.chars().map(|c| format!("{:05b}", letters.find(c).unwrap()));
    let bits: String = bits.collect();
    let bytes = bits.as_bytes().chunks(8);
    let bytes: Vec<u8> =
        bytes.map(|byte| u8::from_str_radix(str::from_utf8(byte).unwrap(), 2).unwrap()).collect();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let digest = hmac::sign(&key, &(chrono::Utc::now().timestamp() / 30 + off).to_be_bytes());
    let digest = digest.as_ref();
    let at = usize::from(digest[19] & 15);
    let number = u32::from_be_bytes(digest[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

/// Leaves a few seconds before the codes change, for tests that use the one before.
async fn settle() {
    let left = 30 - chrono::Utc::now().timestamp() % 30;
    if left < 5 {
        tokio::time::sleep(std::time::Duration::from_secs(left as u64)).await;
    }
}

pub struct Person<'a> {
    pub app: &'a App,
    pub id: String,
    pub session: Value,
}

impl<'a> Person<'a> {
    pub async fn new(app: &'a App) -> Self {
        let user = app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
        Self { app, id: user.id.to_string(), session: sign_in(app).await }
    }

    fn token(&self) -> &str {
        self.session["access_token"].as_str().unwrap()
    }

    pub async fn ask(&self, method: &str, path: &str, body: Value) -> Answer {
        let call = self.app.call(method, &format!("/auth/v1{path}")).token(self.token());
        call.json(body).send().await
    }

    /// An id and its secret.
    pub async fn enroll(&self, name: &str) -> (String, String) {
        let body = json!({ "factor_type": "totp", "friendly_name": name });
        let made = self.ask("POST", "/factors", body).await.json();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        (text(&made["id"]), text(&made["totp"]["secret"]))
    }

    async fn challenge(&self, factor: &str) -> Value {
        let path = format!("/factors/{factor}/challenge");
        self.ask("POST", &path, json!({})).await.json()["id"].clone()
    }

    pub async fn verify(&self, factor: &str, code: &str) -> Answer {
        let challenge = self.challenge(factor).await;
        self.answer(factor, &challenge, code).await
    }

    async fn answer(&self, factor: &str, challenge: &Value, code: &str) -> Answer {
        let body = json!({ "challenge_id": challenge, "code": code });
        self.ask("POST", &format!("/factors/{factor}/verify"), body).await
    }
}

pub async fn sign_in(app: &App) -> Value {
    let body = json!({ "email": "ada@x.test", "password": PASSWORD });
    let call = app.call("POST", "/auth/v1/token?grant_type=password").key(PUBLISHABLE_KEY);
    call.json(body).send().await.json()
}

pub async fn refresh(app: &App, session: &Value) -> Answer {
    let body = json!({ "refresh_token": session["refresh_token"] });
    let call = app.call("POST", "/auth/v1/token?grant_type=refresh_token").key(PUBLISHABLE_KEY);
    call.json(body).send().await
}

pub fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    (answer.status.as_u16(), code)
}

pub fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.into())
}

#[tokio::test]
async fn takes_each_code_once() {
    let app = App::start().await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let (one, other) = (ada.challenge(&factor).await, ada.challenge(&factor).await);
    let now = code(&secret, 0);
    // The same code for two challenges at the same moment.
    let answers = tokio::join!(ada.answer(&factor, &one, &now), ada.answer(&factor, &other, &now));
    let taken = [&answers.0, &answers.1].map(|answer| answer.status == StatusCode::OK);
    assert_ne!(taken[0], taken[1]);
    // One from before the last is as spent as the last.
    for spent in [now, code(&secret, -1)] {
        let again = ada.verify(&factor, &spent).await;
        assert_eq!(refusal(&again), refused(422, "mfa_verification_failed"));
    }
    assert_eq!(ada.verify(&factor, &code(&secret, 1)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn trades_no_token_from_before_for_a_raised_session() {
    let app = App::with(|config| config.refresh_reuse_interval = 60, |app| app).await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    // Somebody else, in a session of hers, is on the way to a provider they mean to add.
    app.database
        .run(
            "insert into auth.flow_state (id, provider_type, authentication_method, linking_target_id)
             select gen_random_uuid(), 'google', 'oauth', id from auth.users",
        )
        .await;
    let raised = ada.verify(&factor, &code(&secret, 0)).await.json();
    assert_eq!(app.database.scalar("select count(*) from auth.flow_state").await, 0);
    let before = refresh(&app, &ada.session).await;
    assert_eq!(refusal(&before), refused(400, "refresh_token_not_found"));
    let next = refresh(&app, &raised).await;
    assert_eq!(next.status, StatusCode::OK);
    let aal =
        "select string_agg(aal::text || ' ' || (factor_id is not null), ',') from auth.sessions";
    assert_eq!(app.database.scalar(aal).await, json!("aal2 true"));
}

/// A session as a link from a mail opens it.
async fn by_mail(app: &App) -> Value {
    json!(app.context.mint_session("ada@x.test").await.unwrap())
}

#[tokio::test]
async fn slows_down_guessing_a_code_without_locking_its_owner_out() {
    let app = App::with(|config| config.auth_rate_limit = 0, |app| app).await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let wrong = code(&secret, 1000);
    let thief = Person { app: &app, id: ada.id.clone(), session: sign_in(&app).await };
    // What is no guess does not count.
    for _ in 0..15 {
        let answer = thief.answer(&factor, &json!(uuid::Uuid::new_v4()), &wrong).await;
        assert_eq!(refusal(&answer), refused(422, "mfa_factor_not_found"));
    }
    for _ in 0..10 {
        let guess = thief.verify(&factor, &wrong).await;
        assert_eq!(refusal(&guess), refused(422, "mfa_verification_failed"));
    }
    // From now on not even the right one, from there.
    let late = thief.verify(&factor, &code(&secret, 0)).await;
    assert_eq!(refusal(&late), refused(429, "over_request_rate_limit"));
    assert_eq!(ada.verify(&factor, &code(&secret, 0)).await.status, StatusCode::OK);

    // With as many sessions as they like, the password's share of the day is used up, and the mail's is not.
    let wrong = code(&secret, 1000);
    let mut waiting = 0;
    // Ten are spent already: ninety go through, one has the first turn, and the rest would wait.
    for _ in 0..10 {
        let thief = Person { app: &app, id: ada.id.clone(), session: sign_in(&app).await };
        for _ in 0..10 {
            let hurry = std::time::Duration::from_secs(10);
            match tokio::time::timeout(hurry, thief.verify(&factor, &wrong)).await {
                Ok(answer) if answer.status == StatusCode::TOO_MANY_REQUESTS => waiting += 1,
                Ok(answer) => assert_eq!(refusal(&answer), refused(422, "mfa_verification_failed")),
                Err(_) => waiting += 1,
            }
        }
    }
    assert_eq!(waiting, 9);
    let ada = Person { app: &app, id: ada.id, session: by_mail(&app).await };
    let raised = ada.verify(&factor, &code(&secret, 1)).await;
    assert_eq!(raised.status, StatusCode::OK, "{:?}", raised.json());
}

#[tokio::test]
async fn counts_codes_by_address_only_with_the_password() {
    let app = App::with(|config| config.auth_rate_limit = 4, |app| app).await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let mailed = Person { app: &app, id: ada.id.clone(), session: by_mail(&app).await };
    for _ in 0..3 {
        ada.verify(&factor, &code(&secret, 1000)).await;
    }
    let late = ada.verify(&factor, &code(&secret, 0)).await;
    assert_eq!(refusal(&late), refused(429, "over_request_rate_limit"));
    // One whose session ends as it asks is nobody's in particular, so it is the password's.
    let ending = Person { app: &app, id: ada.id.clone(), session: by_mail(&app).await };
    let own = "session_id = (select id from auth.sessions order by created_at desc limit 1)";
    app.database.run(&format!("delete from auth.mfa_amr_claims where {own}")).await;
    let late = ending.verify(&factor, &code(&secret, 0)).await;
    assert_eq!(refusal(&late), refused(429, "over_request_rate_limit"));
    // The thief may sit in the same house.
    assert_eq!(mailed.verify(&factor, &code(&secret, 0)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn lets_a_password_alone_end_no_session_but_its_own() {
    let app = App::start().await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let raised = ada.verify(&factor, &code(&secret, 0)).await.json();
    let ada = Person { app: &app, id: ada.id, session: raised };
    let mailed = Person { app: &app, id: ada.id.clone(), session: by_mail(&app).await };
    let thief = Person { app: &app, id: ada.id.clone(), session: sign_in(&app).await };
    let alive = async |person: &Person<'_>| person.ask("GET", "/user", json!({})).await.status;
    for scope in ["others", "global"] {
        let ended = thief.ask("POST", &format!("/logout?scope={scope}"), json!({})).await;
        assert_eq!(ended.status, StatusCode::NO_CONTENT);
        assert_eq!((alive(&ada).await, alive(&mailed).await), (StatusCode::OK, StatusCode::OK));
        assert_eq!(alive(&thief).await == StatusCode::OK, scope == "others");
    }
    // Having the mailbox, the owner may do without the authenticator, which may be what was stolen.
    mailed.ask("POST", "/logout?scope=others", json!({})).await;
    assert_eq!((alive(&ada).await, alive(&mailed).await), (StatusCode::FORBIDDEN, StatusCode::OK));
    mailed.ask("POST", "/logout", json!({})).await;
    assert_eq!(alive(&mailed).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn answers_a_refresh_that_waited_for_a_code() {
    let app = App::start().await;
    let ada = Person::new(&app).await;
    let mut hold = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let session = "select from auth.sessions for update";
    let gone = "delete from auth.refresh_tokens";
    sqlx::raw_sql("begin").execute(&mut hold).await.unwrap();
    sqlx::raw_sql(session).execute(&mut hold).await.unwrap();
    let raising = async {
        app.database.waited_for(1).await;
        // As verifying does, in the transaction that holds the session.
        sqlx::raw_sql(gone).execute(&mut hold).await.unwrap();
        sqlx::raw_sql("commit").execute(&mut hold).await.unwrap();
    };
    let (refreshed, ()) = tokio::join!(refresh(&app, &ada.session), raising);
    assert_eq!(refusal(&refreshed), refused(400, "refresh_token_not_found"));
}

#[tokio::test]
async fn limits_factors_and_forgets_those_never_used() {
    let app = App::with(|config| config.mfa_max_factors = 2, |app| app).await;
    let ada = Person::new(&app).await;
    let enroll = async |name: &str, issuer: &str| {
        let body = json!({ "factor_type": "totp", "friendly_name": name, "issuer": issuer });
        ada.ask("POST", "/factors", body).await
    };
    assert_eq!(
        refusal(&enroll("long", &"x".repeat(3000)).await),
        refused(400, "validation_failed")
    );
    let (first, _) = ada.enroll("first").await;
    let same = enroll("first", "").await;
    assert_eq!(refusal(&same), refused(422, "mfa_factor_name_conflict"));
    ada.enroll("second").await;
    let third = enroll("third", "").await;
    assert_eq!(refusal(&third), refused(422, "too_many_enrolled_mfa_factors"));
    let age = "update auth.mfa_factors set created_at = created_at - interval '6 minutes'";
    app.database.run(age).await;
    // Somebody is about to use this one.
    ada.challenge(&first).await;
    assert_eq!(enroll("third", "").await.status, StatusCode::OK);
    let names = "select string_agg(friendly_name, ',' order by created_at) from auth.mfa_factors";
    assert_eq!(app.database.scalar(names).await, json!("first,third"));
}

#[tokio::test]
async fn clears_away_challenges() {
    let app = App::start().await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    ada.challenge(&factor).await;
    let age = "update auth.mfa_challenges set created_at = created_at - interval '6 minutes'";
    app.database.run(age).await;
    ada.challenge(&factor).await;
    let count = "select count(*) from auth.mfa_challenges";
    assert_eq!(app.database.scalar(count).await, json!(1));
    settle().await;
    for off in [-1, 0, 1] {
        assert_eq!(ada.verify(&factor, &code(&secret, off)).await.status, StatusCode::OK);
    }
    let verified = "select count(*) from auth.mfa_challenges where verified_at is not null";
    assert_eq!(app.database.scalar(verified).await, json!(1));
}

#[tokio::test]
async fn needs_the_key_a_secret_was_sealed_with() {
    let keys = "k=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let keys = EncryptionKeys::parse(keys).unwrap();
    let app = App::with(|config| config.encryption_keys = keys, |app| app).await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let stored = app.database.scalar("select secret from auth.mfa_factors").await;
    assert!(
        stored.as_str().unwrap().starts_with(r#"{"key_id":"k""#)
            && !stored.to_string().contains(&secret)
    );
    settle().await;
    assert_eq!(ada.verify(&factor, &code(&secret, -1)).await.status, StatusCode::OK);
    app.database
        .run("update auth.mfa_factors set secret = replace(secret, '\"k\"', '\"lost\"')")
        .await;
    let lost = ada.verify(&factor, &code(&secret, 0)).await;
    assert_eq!(refusal(&lost), refused(500, "unexpected_failure"));
    // One from before there was a key is sealed when it is next used.
    app.database.run(&format!("update auth.mfa_factors set secret = '{secret}'")).await;
    assert_eq!(ada.verify(&factor, &code(&secret, 0)).await.status, StatusCode::OK);
    let sealed = app.database.scalar("select left(secret, 13) from auth.mfa_factors").await;
    assert_eq!(sealed, json!(r#"{"key_id":"k""#));
}

#[tokio::test]
async fn is_guarded_by_the_factor_it_has() {
    let app = App::start().await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let raised = ada.verify(&factor, &code(&secret, 0)).await.json();
    assert_eq!(raised["user"]["factors"][0]["status"], "verified");
    // The session is raised; a copy of its token from before is not.
    let copy = ada;
    let ada = Person { app: &app, id: copy.id.clone(), session: raised };
    let low = Person { app: &app, id: ada.id.clone(), session: sign_in(&app).await };
    let password = json!({ "password": "another password" });
    let denied = low.ask("PUT", "/user", password.clone()).await;
    assert_eq!(refusal(&denied), refused(401, "insufficient_aal"));
    let path = format!("/factors/{factor}");
    let denied = low.ask("DELETE", &path, json!({})).await;
    assert_eq!(refusal(&denied), refused(422, "insufficient_aal"));
    let body = json!({ "factor_type": "totp", "friendly_name": "other" });
    let denied = low.ask("POST", "/factors", body.clone()).await;
    assert_eq!(refusal(&denied), refused(403, "insufficient_aal"));
    for (method, path, body, status) in [
        ("PUT", "/user", password.clone(), 401),
        ("DELETE", &path, json!({}), 422),
        ("POST", "/factors", body, 403),
    ] {
        let denied = copy.ask(method, path, body).await;
        assert_eq!(refusal(&denied), refused(status, "insufficient_aal"), "{method} {path}");
    }
    assert_eq!(ada.ask("PUT", "/user", password).await.status, StatusCode::OK);
    assert_eq!(ada.ask("DELETE", &path, json!({})).await.json()["id"], json!(factor));
    let left = "select count(*) from auth.mfa_amr_claims where authentication_method = 'totp'";
    assert_eq!(app.database.scalar(left).await, json!(0));
}

#[tokio::test]
async fn lets_an_administrator_rename_a_factor_and_take_it_away() {
    let app = App::start().await;
    let mut ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    ada.session = ada.verify(&factor, &code(&secret, 0)).await.json();
    ada.enroll("tablet").await;
    let send = async |method: &str, path: &str, body: Value| {
        let path = format!("/auth/v1/admin/users/{path}");
        app.call(method, &path).key(SECRET_KEY).json(body).send().await
    };
    let admin = async |method: &str, path: &str| send(method, path, json!({})).await;
    let all = format!("{}/factors", ada.id);
    let one = format!("{all}/{factor}");
    let same = send("PUT", &one, json!({ "friendly_name": "tablet" })).await;
    assert_eq!(refusal(&same), refused(422, "mfa_factor_name_conflict"));
    let named = send("PUT", &one, json!({ "friendly_name": "old", "phone": "x" })).await.json();
    assert_eq!((&named["friendly_name"], &named["status"]), (&json!("old"), &json!("verified")));
    app.database.run("delete from auth.mfa_factors where friendly_name = 'tablet'").await;
    assert_eq!(admin("GET", &all).await.json()[0]["id"], json!(factor));
    let gone = admin("DELETE", &one).await.json();
    assert_eq!((&gone["id"], &gone["friendly_name"]), (&json!(factor), &json!("old")));
    assert_eq!(admin("GET", &all).await.json(), json!([]));
    assert_eq!(refusal(&admin("DELETE", &one).await), refused(404, "mfa_factor_not_found"));
    let nobody = format!("{}/factors", uuid::Uuid::new_v4());
    assert_eq!(refusal(&admin("GET", &nobody).await), refused(404, "user_not_found"));
    let theirs = app.call("GET", &format!("/auth/v1/admin/users/{all}")).token(ada.token());
    assert_eq!(refusal(&theirs.send().await), refused(403, "not_admin"));
}

#[tokio::test]
async fn says_what_is_wrong_with_a_factor() {
    let app = App::with(
        |config| (config.enable_signup, config.enable_anonymous) = (true, true),
        |app| app,
    )
    .await;
    let ada = Person::new(&app).await;
    let (factor, secret) = ada.enroll("phone").await;
    let now = code(&secret, 0);
    for (kind, expected) in [
        ("phone", refused(422, "mfa_phone_enroll_not_enabled")),
        ("webauthn", refused(422, "mfa_webauthn_enroll_not_enabled")),
        ("smoke", refused(400, "validation_failed")),
    ] {
        let answer = ada.ask("POST", "/factors", json!({ "factor_type": kind })).await;
        assert_eq!(refusal(&answer), expected, "{kind}");
    }
    let (tablet, _) = ada.enroll("tablet").await;
    let others = ada.challenge(&tablet).await;
    let old = ada.challenge(&factor).await;
    let age =
        "update auth.mfa_challenges set created_at = now() - interval '6 minutes' where factor_id";
    app.database.run(&format!("{age} = '{factor}'")).await;
    for (challenge, code, expected) in [
        (&old, "", refused(400, "validation_failed")),
        (&json!("x"), now.as_str(), refused(400, "validation_failed")),
        (&others, now.as_str(), refused(422, "mfa_factor_not_found")),
        (&old, now.as_str(), refused(422, "mfa_challenge_expired")),
    ] {
        assert_eq!(refusal(&ada.answer(&factor, challenge, code).await), expected);
    }
    let elsewhere = ada.challenge(&factor).await;
    app.database.run("update auth.mfa_challenges set ip_address = '10.0.0.9'").await;
    let answer = ada.answer(&factor, &elsewhere, &now).await;
    assert_eq!(refusal(&answer), refused(422, "mfa_ip_address_mismatch"));
    let odd = ada.ask("DELETE", "/factors/x", json!({})).await;
    assert_eq!(refusal(&odd), refused(404, "validation_failed"));
    // One that came from elsewhere.
    app.database.run("update auth.mfa_factors set factor_type = 'recovery_code'").await;
    let path = format!("/factors/{factor}/challenge");
    assert_eq!(
        refusal(&ada.ask("POST", &path, json!({})).await),
        refused(400, "validation_failed")
    );
    assert_eq!(
        ada.ask("DELETE", &format!("/factors/{tablet}"), json!({})).await.status,
        StatusCode::OK
    );

    let guest = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).json(json!({}));
    let guest = Person { app: &app, id: String::new(), session: guest.send().await.json() };
    let answer = guest.ask("POST", "/factors", json!({ "factor_type": "totp" })).await;
    assert_eq!(refusal(&answer), refused(403, "no_authorization"));
}

#[tokio::test]
async fn switches_factors_off() {
    let app = App::with(|config| config.mfa_totp_verify = false, |app| app).await;
    let ada = Person::new(&app).await;
    let (factor, _) = ada.enroll("phone").await;
    let path = format!("/factors/{factor}/challenge");
    let answer = ada.ask("POST", &path, json!({})).await;
    assert_eq!(refusal(&answer), refused(422, "mfa_totp_verify_not_enabled"));
    let app = App::with(|config| config.mfa_totp_enroll = false, |app| app).await;
    let ada = Person::new(&app).await;
    let answer = ada.ask("POST", "/factors", json!({ "factor_type": "totp" })).await;
    assert_eq!(refusal(&answer), refused(422, "mfa_totp_enroll_not_enabled"));
}

/// What the server logs on this thread.
#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<Vec<u8>>>);

impl Log {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn says_when_no_key_opens_a_password() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt().with_writer(move || writer.clone()).finish();
    let _logging = tracing::subscriber::set_default(subscriber);
    let app = App::start().await;
    Person::new(&app).await;
    let sealed = r#"{"key_id":"lost","alg":"aes-gcm-hkdf","data":"AAAA","nonce":"AAAA"}"#;
    app.database.run(&format!("update auth.users set encrypted_password = '{sealed}'")).await;
    assert_eq!(sign_in(&app).await["error_code"], "invalid_credentials");
    let logged = log.text();
    assert!(logged.contains("no key in UMBER_ENCRYPTION_KEYS opens this password"), "{logged}");
    assert!(!logged.contains("AAAA"));
}
