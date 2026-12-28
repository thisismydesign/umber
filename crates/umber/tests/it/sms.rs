//! What messages may cost, and what a code is still worth; `compat/auth/phone.test.ts` has the rest.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use umber::{Config, Sms};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, until};

use crate::factors;

const PASSWORD: &str = "a long password";
const ADA: &str = "15550100001";

type Sent = Vec<HashMap<String, String>>;

/// Every service that sends texts; Twilio Verify's code is 424242.
#[derive(Clone, Default)]
pub struct Gateway {
    pub url: String,
    /// What each message was asked for with, its `path` and `authorization` among it.
    sent: Arc<Mutex<Sent>>,
    /// How many codes it was asked about.
    asked: Arc<Mutex<usize>>,
    failing: Arc<Mutex<bool>>,
    /// While true, messages are under way: how many.
    holding: Arc<Mutex<(bool, usize)>>,
}

impl Gateway {
    pub async fn open() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let gateway = Self { url, ..Self::default() };
        let router = Router::new().fallback(Self::answer).with_state(gateway.clone());
        tokio::spawn(axum::serve(listener, router).into_future());
        gateway
    }

    async fn answer(
        State(own): State<Self>,
        uri: Uri,
        headers: HeaderMap,
        Form(mut form): Form<HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        if uri.path().ends_with("Check") {
            *own.asked.lock().unwrap() += 1;
            if form["Code"] == "404404" {
                return (StatusCode::NOT_FOUND, Json(json!({ "message": "Never heard of it" })));
            }
            let right = form["Code"] == "424242";
            let status = if right { "approved" } else { "pending" };
            return (StatusCode::OK, Json(json!({ "status": status, "valid": right })));
        }
        // Long enough for others to ask meanwhile.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        own.holding.lock().unwrap().1 += 1;
        while own.holding.lock().unwrap().0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        own.holding.lock().unwrap().1 -= 1;
        if *own.failing.lock().unwrap() {
            let said = json!({
                "status": "failed", "recipients": { "totalSentCount": 0 }, "messages": [{ "status": "4" }],
            });
            return (StatusCode::OK, Json(said));
        }
        form.insert("path".into(), uri.path().into());
        let authorization = headers.get("authorization").and_then(|value| value.to_str().ok());
        form.insert("authorization".into(), authorization.unwrap_or_default().into());
        own.sent.lock().unwrap().push(form);
        let said = json!({
            "status": "success", "recipients": { "totalSentCount": 1 }, "messages": [{ "status": "0" }],
        });
        (StatusCode::CREATED, Json(said))
    }

    fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    fn last(&self) -> HashMap<String, String> {
        self.sent.lock().unwrap().last().unwrap().clone()
    }

    /// The code in the last message.
    pub fn code(&self) -> String {
        self.last()["Body"].rsplit(' ').next().unwrap().into()
    }

    pub async fn app(&self, vars: &[(&str, &str)], configure: impl FnOnce(&mut Config)) -> App {
        let mut all = vec![
            ("PROVIDER", "twilio"),
            ("ACCOUNT", "AC1"),
            ("SECRET", "a secret"),
            ("FROM", "15550009999"),
            ("URL", &self.url),
            ("FREQUENCY", "0"),
        ];
        all.extend(vars);
        let sms = read(&all).unwrap();
        let settings = |config: &mut Config| {
            config.enable_signup = true;
            config.auth_rate_limit = 0;
            config.sms = sms;
            config.mfa_phone_enroll = true;
            config.mfa_phone_verify = true;
            configure(config);
        };
        App::with(settings, |app| app).await
    }
}

pub fn read(vars: &[(&str, &str)]) -> Result<Option<Sms>, String> {
    let vars: HashMap<_, _> = vars.iter().copied().collect();
    let look = |name: &str| {
        let short = name.strip_prefix("UMBER_SMS_").unwrap_or(name);
        vars.get(short).map(|value| (*value).to_owned())
    };
    Sms::from_vars(look).map_err(|error| error.to_string())
}

async fn post(app: &App, path: &str, body: Value) -> Answer {
    app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
}

async fn ask(app: &App, phone: &str) -> u16 {
    post(app, "/otp", json!({ "phone": phone })).await.status.as_u16()
}

async fn verify(app: &App, phone: &str, code: &str) -> Answer {
    post(app, "/verify", json!({ "type": "sms", "phone": phone, "token": code })).await
}

fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    (answer.status.as_u16(), code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.into())
}

#[tokio::test]
async fn pays_for_so_many_messages_and_no_more() {
    let gateway = Gateway::open().await;
    let limits = [("NUMBER_LIMIT", "2"), ("RATE_LIMIT", "6"), ("COUNTRIES", "1555, +44")];
    let app = gateway.app(&limits, |_| {}).await;
    for expected in [200, 200, 429, 429] {
        assert_eq!(ask(&app, ADA).await, expected);
    }
    // Its neighbours are most likely the same person's.
    for (number, expected) in [("15550100002", 200), ("15550100003", 200), ("15550100004", 429)] {
        assert_eq!(ask(&app, number).await, expected, "{number}");
    }
    let abroad = post(&app, "/otp", json!({ "phone": "+8821612345" })).await;
    assert_eq!(refusal(&abroad), refused(422, "sms_send_failed"));
    for (number, expected) in [("15550200001", 200), ("442079460000", 200), ("15550300001", 429)] {
        assert_eq!(ask(&app, number).await, expected, "{number}");
    }
    assert_eq!(gateway.count(), 6);
    // Nobody is on record who got nothing.
    let users = app.database.scalar("select count(*) from auth.users").await;
    assert_eq!(users, 5);
}

#[tokio::test]
async fn sends_one_message_to_who_asks_many_times_at_once() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[("FREQUENCY", "60")], |config| config.max_connections = 1).await;
    let asked = futures_util::future::join_all((0..5).map(|_| ask(&app, ADA))).await;
    assert_eq!(asked.iter().filter(|status| **status == 200).count(), 1, "{asked:?}");
    let resent = post(&app, "/resend", json!({ "type": "sms", "phone": ADA })).await;
    assert_eq!(refusal(&resent), refused(429, "over_sms_send_rate_limit"));
    assert_eq!(gateway.count(), 1);
}

#[tokio::test]
async fn a_code_is_worth_nothing_after_ten_wrong_ones() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[("NUMBER_LIMIT", "2")], |_| {}).await;
    assert_eq!(ask(&app, ADA).await, 200);
    for _ in 0..10 {
        assert_eq!(refusal(&verify(&app, ADA, "1").await), refused(403, "otp_expired"));
    }
    assert_eq!(verify(&app, ADA, &gateway.code()).await.status, StatusCode::FORBIDDEN);
    assert_eq!(ask(&app, ADA).await, 200);
    for _ in 0..10 {
        assert_eq!(verify(&app, ADA, "1").await.status, StatusCode::FORBIDDEN);
    }
    // One that is not sent does not give the last another chance.
    assert_eq!(ask(&app, ADA).await, 429);
    assert_eq!(verify(&app, ADA, &gateway.code()).await.status, StatusCode::FORBIDDEN);
    *gateway.failing.lock().unwrap() = true;
    assert_eq!(ask(&app, "15550100002").await, 422);
}

#[tokio::test]
async fn opens_by_what_twilio_verify_says_while_it_can_know() {
    let gateway = Gateway::open().await;
    let known = ("TEST_OTP", "15550100009=123456");
    let verifies = [("PROVIDER", "twilio_verify"), ("FROM", "VA1"), known];
    let app = gateway.app(&verifies, |config| config.secure_password_change = true).await;
    // Right, but asked for by nobody.
    assert_eq!(verify(&app, ADA, "424242").await.status, StatusCode::FORBIDDEN);
    assert_eq!(ask(&app, ADA).await, 200);
    assert_eq!(gateway.sent.lock().unwrap()[0]["Channel"], "sms");
    for wrong in ["424243", "404404"] {
        assert_eq!(verify(&app, ADA, wrong).await.status, StatusCode::FORBIDDEN);
    }
    ask(&app, "15550100009").await;
    assert_eq!(verify(&app, "15550100009", "424242").await.status, StatusCode::FORBIDDEN);
    assert_eq!(verify(&app, "15550100009", "123456").await.status, StatusCode::OK);
    let age = |by: &str| {
        format!("update auth.one_time_tokens set created_at = created_at - interval '{by}'")
    };
    app.database.run(&age("601 seconds")).await;
    assert_eq!(verify(&app, ADA, "424242").await.status, StatusCode::FORBIDDEN);
    app.database.run(&age("-10 seconds")).await;
    // A code works once there, so nobody asks for people of another audience.
    let asked = *gateway.asked.lock().unwrap();
    app.database.run("update auth.users set aud = 'apps'").await;
    assert_eq!(verify(&app, ADA, "424242").await.status, StatusCode::FORBIDDEN);
    assert_eq!(*gateway.asked.lock().unwrap(), asked);
    app.database.run("update auth.users set aud = null").await;
    let session = verify(&app, ADA, "424242").await.json();
    let token = session["access_token"].as_str().unwrap();
    assert_eq!(verify(&app, ADA, "424242").await.status, StatusCode::FORBIDDEN);

    app.database.run("update auth.sessions set created_at = now() - interval '2 days'").await;
    let change = async |nonce: &str| {
        let body = json!({ "password": PASSWORD, "nonce": nonce });
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        refusal(&call.json(body).send().await)
    };
    assert_eq!(change("424242").await, refused(422, "reauthentication_not_valid"));
    let again = app.call("GET", "/auth/v1/reauthenticate").key(PUBLISHABLE_KEY).token(token);
    assert_eq!(again.send().await.status, StatusCode::OK);
    assert_eq!(change("424243").await, refused(422, "reauthentication_not_valid"));
    // Only while the number is the one it went to.
    app.database
        .run("update auth.users set phone = '15550100007' where phone = '15550100001'")
        .await;
    assert_eq!(change("424242").await, refused(422, "reauthentication_not_valid"));
    app.database
        .run("update auth.users set phone = '15550100001' where phone = '15550100007'")
        .await;
    assert_eq!(change("424242").await.0, 200);
}

#[tokio::test]
async fn reauthenticates_by_text_whoever_has_no_address() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |config| config.secure_password_change = true).await;
    ask(&app, ADA).await;
    let session = verify(&app, ADA, &gateway.code()).await.json();
    let token = session["access_token"].as_str().unwrap();
    app.database.run("update auth.sessions set created_at = now() - interval '2 days'").await;
    let change = json!({ "password": PASSWORD, "phone": "15550100002" });
    let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
    let refusal = refusal(&call.json(change).send().await);
    assert_eq!((refusal, gateway.count()), (refused(400, "reauthentication_needed"), 1));
    let again = async || {
        let call = app.call("GET", "/auth/v1/reauthenticate").key(PUBLISHABLE_KEY).token(token);
        call.send().await
    };
    *gateway.failing.lock().unwrap() = true;
    assert_eq!(again().await.json()["msg"], "Error sending reauthentication OTP to provider");
    *gateway.failing.lock().unwrap() = false;
    assert_eq!(again().await.status, StatusCode::OK);
    let change = async |nonce: &str| {
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        call.json(json!({ "password": PASSWORD, "nonce": nonce })).send().await.status.as_u16()
    };
    for _ in 0..10 {
        assert_eq!(change("1").await, 422);
    }
    assert_eq!(change(&gateway.code()).await, 422);
    assert_eq!(again().await.status, StatusCode::OK);
    let body = json!({ "password": PASSWORD, "nonce": gateway.code() });
    let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
    assert_eq!(call.json(body).send().await.status, StatusCode::OK);
}

#[tokio::test]
async fn takes_codes_for_tests_until_they_end_and_never_as_a_second_factor() {
    let gateway = Gateway::open().await;
    let test =
        [("TEST_OTP", "15550100001=123456"), ("TEST_OTP_VALID_UNTIL", "2020-01-01T00:00:00Z")];
    let over = gateway.app(&test, |_| {}).await;
    ask(&over, ADA).await;
    assert_eq!(gateway.count(), 1);
    assert_eq!(verify(&over, ADA, "123456").await.status, StatusCode::FORBIDDEN);

    let app = gateway.app(&test[..1], |_| {}).await;
    for _ in 0..12 {
        verify(&app, ADA, "1").await;
    }
    ask(&app, ADA).await;
    assert_eq!(gateway.count(), 1);
    let session = verify(&app, ADA, "123456").await.json();
    let token = session["access_token"].as_str().unwrap();
    let mine = async |path: &str, body: Value| {
        let path = format!("/auth/v1/factors{path}");
        app.call("POST", &path).key(PUBLISHABLE_KEY).token(token).json(body).send().await
    };
    let none = mine("", json!({ "factor_type": "phone" })).await;
    assert_eq!(refusal(&none), refused(400, "validation_failed"));
    let enroll = json!({ "factor_type": "phone", "phone": ADA });
    let factor = mine("", enroll.clone()).await.json();
    let path = format!("/{}", factor["id"].as_str().unwrap());
    *gateway.failing.lock().unwrap() = true;
    let failed = mine(&format!("{path}/challenge"), json!({})).await.json();
    assert_eq!(failed["msg"], "Error sending MFA OTP to provider");
    *gateway.failing.lock().unwrap() = false;
    let challenge = mine(&format!("{path}/challenge"), json!({})).await.json();
    assert_eq!(gateway.count(), 2);
    let verify = format!("{path}/verify");
    let known = json!({ "challenge_id": challenge["id"], "code": "123456" });
    assert_eq!(refusal(&mine(&verify, known).await), refused(422, "mfa_verification_failed"));
    let right = json!({ "challenge_id": challenge["id"], "code": gateway.code() });
    assert_eq!(mine(&verify, right.clone()).await.status, StatusCode::OK);
    assert_eq!(refusal(&mine(&verify, right).await), refused(422, "mfa_ip_address_mismatch"));
    assert_eq!(refusal(&mine("", enroll).await), refused(422, "mfa_verified_factor_exists"));
}

#[tokio::test]
async fn says_what_is_wrong_with_how_texts_are_sent() {
    let twilio = [("PROVIDER", "twilio"), ("ACCOUNT", "a"), ("SECRET", "s"), ("FROM", "f")];
    assert!(read(&[]).unwrap().is_none());
    assert!(read(&[("AUTOCONFIRM", "false"), ("FREQUENCY", "1")]).unwrap().is_none());
    assert_eq!(read(&twilio).unwrap().unwrap().provider(), "twilio");
    assert_eq!(read(&[("UMBER_HOOK_SEND_SMS", "x")]).unwrap().unwrap().provider(), "");
    for (with, expected) in [
        (
            ("PROVIDER", "pigeon"),
            "PROVIDER: want twilio, twilio_verify, messagebird, vonage or textlocal",
        ),
        (("ACCOUNT", ""), "PROVIDER: twilio needs UMBER_SMS_ACCOUNT"),
        (("SECRET", " "), "PROVIDER: twilio needs UMBER_SMS_SECRET"),
        (("FROM", ""), "PROVIDER: twilio needs UMBER_SMS_FROM"),
        (("URL", "ftp://pigeon"), "PROVIDER: UMBER_SMS_URL: want an http or https URL"),
        (("AUTOCONFIRM", "pigeon"), "AUTOCONFIRM"),
        (("FREQUENCY", "pigeon"), "FREQUENCY"),
        (("COUNTRIES", "36,pigeon"), "COUNTRIES: want what numbers begin with, such as 1,44,36"),
        (("COUNTRIES", "0036"), "COUNTRIES: want what numbers begin with, such as 1,44,36"),
        (("OTP_LENGTH", "5"), "OTP_LENGTH: want 6 to 10"),
        (("OTP_LENGTH", "11"), "OTP_LENGTH: want 6 to 10"),
        (("TEMPLATE", "pigeon"), "TEMPLATE: want {{ .Code }} somewhere"),
        (("TEMPLATE", "{{ .Pigeon }}"), "TEMPLATE: want nothing in {{ }} but .Code"),
        (("TEMPLATE", "{{ .Code"), "TEMPLATE: {{ without }}"),
        (("TEST_OTP", "1555=1,pigeon"), "TEST_OTP: want number=code, the number in E.164"),
        (("TEST_OTP", "pigeon=1"), "TEST_OTP: want number=code, the number in E.164"),
        (("TEST_OTP_VALID_UNTIL", "pigeon"), "TEST_OTP_VALID_UNTIL"),
    ] {
        let vars: Vec<_> = twilio.into_iter().chain([with]).collect();
        let Err(error) = read(&vars) else { panic!("{with:?} is fine") };
        assert!(error.contains(&format!("UMBER_SMS_{expected}")), "{with:?}: {error}");
        assert!(!error.to_lowercase().contains("pigeon"), "{error}");
    }
}

#[tokio::test]
async fn asks_each_service_as_it_wants() {
    let gateway = Gateway::open().await;
    let basic = "Basic QUMxOmEgc2VjcmV0";
    let twilio = "/2010-04-01/Accounts/AC1/Messages.json";
    for (provider, path, authorization, expected) in [
        ("twilio", twilio, basic, [("To", "+15550100001"), ("From", "15550009999"), ("Body", "")]),
        (
            "messagebird",
            "/messages",
            "AccessKey a secret",
            [("recipients", ADA), ("originator", "15550009999"), ("body", "")],
        ),
        ("vonage", "/sms/json", "", [("to", ADA), ("api_key", "AC1"), ("text", "")]),
        ("textlocal", "/send", "", [("numbers", ADA), ("apikey", "a secret"), ("message", "")]),
    ] {
        let template = ("TEMPLATE", "Für dich: {{ .Code }}");
        let app = gateway.app(&[("PROVIDER", provider), template], |_| {}).await;
        assert_eq!(ask(&app, ADA).await, 200, "{provider}");
        let sent = gateway.last();
        assert_eq!((sent["path"].as_str(), sent["authorization"].as_str()), (path, authorization));
        for (name, value) in expected {
            let text = value.is_empty() && sent[name].starts_with("Für dich: ");
            assert!(text || sent[name] == value, "{provider} {name}: {}", sent[name]);
        }
        assert_eq!(
            sent.get("type").map(String::as_str),
            match provider {
                "vonage" => Some("unicode"),
                "messagebird" => Some("sms"),
                _ => None,
            }
        );
        *gateway.failing.lock().unwrap() = true;
        let failed = post(&app, "/otp", json!({ "phone": ADA })).await;
        assert_eq!(refusal(&failed), refused(422, "sms_send_failed"), "{provider}");
        *gateway.failing.lock().unwrap() = false;
        let whatsapp = post(&app, "/otp", json!({ "phone": ADA, "channel": "whatsapp" })).await;
        assert_eq!(whatsapp.status == StatusCode::OK, provider == "twilio");
    }
    let app = gateway.app(&[("CONTENT_SID", "HX1")], |_| {}).await;
    post(&app, "/otp", json!({ "phone": ADA, "channel": "whatsapp" })).await;
    let sent = gateway.last();
    assert_eq!(sent["To"], "whatsapp:+15550100001");
    assert_eq!(
        (sent["From"].as_str(), sent["ContentSid"].as_str()),
        ("whatsapp:15550009999", "HX1")
    );
    let variables: Value = serde_json::from_str(&sent["ContentVariables"]).unwrap();
    assert_eq!(verify(&app, ADA, variables["1"].as_str().unwrap()).await.status, StatusCode::OK);
}

#[tokio::test]
async fn keeps_an_account_by_phone_through_its_changes() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |config| config.mfa_phone_verify = false).await;
    let both = json!({ "phone": ADA, "email": "ada@x.test", "password": PASSWORD });
    for path in ["/signup", "/otp", "/resend", "/token?grant_type=password"] {
        let answer = post(&app, path, both.clone()).await;
        assert_eq!(refusal(&answer), refused(400, "validation_failed"), "{path}");
    }
    let own = json!({ "phone": ADA, "password": PASSWORD });
    let mut pkce = own.clone();
    pkce["code_challenge"] = json!("a".repeat(43));
    assert_eq!(post(&app, "/signup", pkce).await.status, StatusCode::BAD_REQUEST);
    let made = post(&app, "/signup", own.clone()).await.json();
    assert_eq!((&made["phone"], &made["phone_confirmed_at"]), (&json!(ADA), &Value::Null));
    let grant = "/token?grant_type=password";
    let early = refusal(&post(&app, grant, own.clone()).await);
    assert_eq!(early, refused(400, "phone_not_confirmed"));
    // Asked for again, with a password that may be anybody's.
    let other = json!({ "phone": ADA, "password": "another password" });
    assert_eq!(post(&app, "/signup", other.clone()).await.json()["id"], made["id"]);
    let resend = json!({ "type": "sms", "phone": ADA });
    assert_eq!(post(&app, "/resend", resend.clone()).await.status, StatusCode::OK);
    assert_eq!(gateway.count(), 3);
    assert_eq!(verify(&app, ADA, &gateway.code()).await.status, StatusCode::OK);
    assert_eq!(
        refusal(&post(&app, grant, other.clone()).await),
        refused(400, "invalid_credentials")
    );
    let taken = post(&app, "/signup", other).await.json();
    assert_ne!(taken["id"], made["id"]);
    let nobody = json!({ "type": "phone_change", "phone": "15550100009" });
    for asked in [resend, nobody, json!({ "type": "phone_change", "phone": ADA })] {
        assert_eq!(post(&app, "/resend", asked).await.status, StatusCode::OK);
    }
    assert_eq!(gateway.count(), 3);
    let missing = json!({ "phone": "15550100009", "create_user": false });
    assert_eq!(refusal(&post(&app, "/otp", missing).await), refused(422, "otp_disabled"));

    let session = post(&app, grant, own).await.json();
    let token = session["access_token"].as_str().unwrap();
    let change = async |body: Value| {
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        call.json(body).send().await
    };
    let both = change(json!({ "phone": "15550200001", "email": "ada@x.test" })).await;
    assert_eq!(refusal(&both), refused(400, "validation_failed"));
    let enroll = json!({ "factor_type": "phone", "phone": ADA });
    let factors = app.call("POST", "/auth/v1/factors").key(PUBLISHABLE_KEY).token(token);
    let factor = factors.json(enroll).send().await.json();
    let path = format!("/auth/v1/factors/{}/challenge", factor["id"].as_str().unwrap());
    let challenge = app.call("POST", &path).key(PUBLISHABLE_KEY).token(token).json(json!({}));
    assert_eq!(refusal(&challenge.send().await), refused(422, "mfa_phone_verify_not_enabled"));
    let other = json!({ "factor_type": "phone", "phone": "15550900001", "friendly_name": "other" });
    let factors = app.call("POST", "/auth/v1/factors").key(PUBLISHABLE_KEY).token(token);
    assert_eq!(factors.json(other).send().await.status, StatusCode::OK);
    let whose = session["user"]["id"].as_str().unwrap();
    let path = format!("/auth/v1/admin/users/{whose}/factors/{}", factor["id"].as_str().unwrap());
    let number = async |phone: &str| {
        app.call("PUT", &path).key(SECRET_KEY).json(json!({ "phone": phone })).send().await
    };
    let challenge = "insert into auth.mfa_challenges (id, factor_id, created_at, ip_address)
                     select gen_random_uuid(), id, now(), '10.0.0.1' from auth.mfa_factors";
    app.database.run(challenge).await;
    assert_eq!(number("+15550900002").await.json()["phone"], "15550900002");
    // Only the one that went to the other factor is left.
    assert_eq!(app.database.scalar("select count(*) from auth.mfa_challenges").await, json!(1));
    let taken = refused(422, "mfa_verified_factor_exists");
    assert_eq!(refusal(&number("15550900001").await), taken);
    assert_eq!(refusal(&number("x").await), refused(400, "validation_failed"));

    *gateway.failing.lock().unwrap() = true;
    let failed = change(json!({ "phone": "15550200001" })).await.json();
    assert_eq!(failed["msg"], "Error sending phone_change OTP to provider");
    *gateway.failing.lock().unwrap() = false;
    let asked = change(json!({ "phone": "15550200001" })).await.json();
    assert_eq!((&asked["phone"], &asked["new_phone"]), (&json!(ADA), &json!("15550200001")));
    let resend = json!({ "type": "phone_change", "phone": ADA });
    assert_eq!(post(&app, "/resend", resend).await.status, StatusCode::OK);
    assert_eq!(gateway.last()["To"], "+15550200001");
    let code = json!({ "type": "phone_change", "phone": "15550200001", "token": gateway.code() });
    let changed = post(&app, "/verify", code).await.json();
    assert_eq!(changed["user"]["phone"], "15550200001");
    assert_eq!(changed["user"]["identities"][0]["identity_data"]["phone_verified"], true);
    // Two may ask for a number, and one gets it.
    ask(&app, "15550300001").await;
    let bob = verify(&app, "15550300001", &gateway.code()).await.json();
    let mut codes = vec![];
    for token in [token, bob["access_token"].as_str().unwrap()] {
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        call.json(json!({ "phone": "15550400001" })).send().await;
        codes.push(gateway.code());
    }
    let mut had = vec![];
    for code in codes {
        let code = json!({ "type": "phone_change", "phone": "15550400001", "token": code });
        had.push(refusal(&post(&app, "/verify", code).await));
    }
    assert_eq!(had, [refused(200, ""), refused(422, "phone_exists")]);
    // Whoever is banned meanwhile stays out.
    ask(&app, "15550400001").await;
    app.database.run("update auth.users set banned_until = now() + interval '1 hour'").await;
    let banned = verify(&app, "15550400001", &gateway.code()).await;
    assert_eq!(refusal(&banned), refused(403, "user_banned"));
}

#[tokio::test]
async fn lets_administrators_note_numbers() {
    let gateway = Gateway::open().await;
    let settings = |config: &mut Config| config.enable_manual_linking = true;
    let app = gateway.app(&[], settings).await;
    let admin = async |method: &str, path: &str, body: Value| {
        let path = format!("/auth/v1/admin/users{path}");
        app.call(method, &path).key(SECRET_KEY).json(body).send().await
    };
    let both =
        json!({ "phone": ADA, "email": "ada@x.test", "password": PASSWORD, "email_confirm": true });
    let made = admin("POST", "", both).await.json();
    let providers = json!({ "provider": "email", "providers": ["email", "phone"] });
    assert_eq!((&made["app_metadata"], &made["phone_confirmed_at"]), (&providers, &Value::Null));
    let known = json!({ "phone": "+15550100002", "phone_confirm": true });
    let other = admin("POST", "", known).await.json();
    assert!(other["phone_confirmed_at"].is_string());
    let path = format!("/{}", made["id"].as_str().unwrap());
    for answer in [
        admin("POST", "", json!({ "phone": ADA })).await,
        admin("PUT", &path, json!({ "phone": "15550100002" })).await,
    ] {
        assert_eq!(refusal(&answer), refused(422, "phone_exists"));
    }
    let moved = admin("PUT", &path, json!({ "phone": "15550100003" })).await.json();
    assert_eq!(
        (&moved["phone"], &moved["phone_confirmed_at"]),
        (&json!("15550100003"), &Value::Null)
    );
    let confirmed = admin("PUT", &path, json!({ "phone_confirm": true })).await.json();
    assert!(confirmed["phone_confirmed_at"].is_string());
    let moved = json!({ "phone": "15550100004", "phone_confirm": true });
    let moved = admin("PUT", &path, moved).await.json();
    let mut identities = moved["identities"].as_array().unwrap().iter();
    let phone = identities.find(|identity| identity["provider"] == "phone").unwrap();
    assert_eq!(phone["identity_data"]["phone"], "15550100004");

    let sign_in = json!({ "email": "ada@x.test", "password": PASSWORD });
    let session = post(&app, "/token?grant_type=password", sign_in).await.json();
    let token = session["access_token"].as_str().unwrap();
    let path = format!("/auth/v1/user/identities/{}", phone["identity_id"].as_str().unwrap());
    let gone = app.call("DELETE", &path).key(PUBLISHABLE_KEY).token(token).send().await;
    assert_eq!(gone.status, StatusCode::OK);
    let left = "select count(*) from auth.users where phone is null and phone_confirmed_at is null";
    assert_eq!(app.database.scalar(left).await, 1);
}

#[tokio::test]
async fn confirms_numbers_by_itself_when_told_to() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[("AUTOCONFIRM", "true")], |_| {}).await;
    let own = json!({ "phone": ADA, "password": PASSWORD });
    let session = post(&app, "/signup", own.clone()).await.json();
    let again = refusal(&post(&app, "/signup", own).await);
    assert_eq!(again, refused(422, "user_already_exists"));
    let token = session["access_token"].as_str().unwrap();
    let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
    let changed = call.json(json!({ "phone": "15550100002" })).send().await.json();
    assert_eq!(changed["phone"], "15550100002");
    assert_eq!(gateway.count(), 0);
    // An unconfirmed one gets no code to confirm it by.
    app.database.run("update auth.users set phone_confirmed_at = null").await;
    let again = app.call("GET", "/auth/v1/reauthenticate").key(PUBLISHABLE_KEY).token(token);
    assert_eq!(refusal(&again.send().await), refused(422, "phone_not_confirmed"));
}

#[tokio::test]
async fn sends_nothing_with_nobody_to_send_it() {
    let sms = read(&[("TEST_OTP", "15550100001=123456")]).unwrap();
    let settings = |config: &mut Config| {
        (config.enable_signup, config.sms) = (true, sms);
    };
    let app = App::with(settings, |app| app).await;
    assert_eq!(ask(&app, ADA).await, 200);
    let other = post(&app, "/otp", json!({ "phone": "15550100002" })).await;
    assert_eq!(refusal(&other), refused(501, "not_supported"));
    let odd = post(&app, "/otp", json!({ "phone": ADA, "channel": "whatsapp" })).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
}

async fn known(app: &App, body: Value) -> Value {
    let call = app.call("POST", "/auth/v1/admin/users").key(SECRET_KEY).json(body);
    let made = call.send().await;
    assert_eq!(made.status, StatusCode::OK);
    made.json()
}

async fn sign_in(app: &App, body: Value) -> String {
    let session = post(app, "/token?grant_type=password", body).await.json();
    session["access_token"].as_str().unwrap().into()
}

#[tokio::test]
async fn opens_nothing_by_mail_with_a_code_by_text() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |_| {}).await;
    known(&app, json!({ "phone": ADA, "email": "ceo@x.test" })).await;
    ask(&app, ADA).await;
    let kept = app.database.scalar("select token_hash from auth.one_time_tokens").await;
    let hash = kept.as_str().unwrap();
    for kind in ["signup", "invite", "email", "magiclink", "recovery"] {
        let answer = post(&app, "/verify", json!({ "type": kind, "token_hash": hash })).await;
        assert_eq!(refusal(&answer), refused(403, "otp_expired"), "{kind}");
        let link = format!("/auth/v1/verify?type={kind}&token={hash}");
        let link = app.call("GET", &link).send().await;
        assert!(link.header("location").contains("error_code=otp_expired"), "{kind}");
    }
    let answer = post(&app, "/verify", json!({ "type": "sms", "token_hash": hash })).await;
    assert_eq!(refusal(&answer), refused(400, "validation_failed"));
    // Typed, it says nothing about the address.
    let user = verify(&app, ADA, &gateway.code()).await.json()["user"].clone();
    assert!(user["phone_confirmed_at"].is_string() && user["email_confirmed_at"].is_null());
    assert_eq!(user["identities"][0]["identity_data"]["email_verified"], false);
}

#[tokio::test]
async fn brings_back_no_change_that_ended_while_it_was_resent() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |_| {}).await;
    let own = json!({ "phone": ADA, "password": PASSWORD });
    known(&app, json!({ "phone": ADA, "phone_confirm": true, "password": PASSWORD })).await;
    let id = app.database.scalar("select id from auth.users").await;
    let path = format!("/auth/v1/admin/users/{}", id.as_str().unwrap());
    for (index, change) in [
        json!({ "password": "another password" }),
        json!({ "email": "ada@x.test" }),
        json!({ "email": "ada@x.test", "email_confirm": true }),
        json!({ "phone": ADA }),
        json!({ "phone": ADA, "phone_confirm": true }),
    ]
    .into_iter()
    .enumerate()
    {
        app.database.run("update auth.users set email = null").await;
        administer(&app, &path, json!({ "password": PASSWORD })).await;
        let stolen = sign_in(&app, own.clone()).await;
        let theirs = format!("1555020{index}000");
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(&stolen);
        let asked = call.json(json!({ "phone": theirs })).send().await.json();
        assert_eq!(asked["new_phone"], theirs.as_str());
        gateway.holding.lock().unwrap().0 = true;
        let resend = post(&app, "/resend", json!({ "type": "phone_change", "phone": ADA }));
        let ending = async {
            until(async || gateway.holding.lock().unwrap().1 == 1).await;
            let ended = administer(&app, &path, change.clone()).await;
            assert_eq!(ended["new_phone"], Value::Null, "{change}");
            gateway.holding.lock().unwrap().0 = false;
        };
        let (resent, ()) = tokio::join!(resend, ending);
        assert_eq!((resent.status, resent.json()), (StatusCode::OK, json!({})));
        let code = json!({ "type": "phone_change", "phone": theirs, "token": gateway.code() });
        let answer = post(&app, "/verify", code).await;
        assert_eq!(refusal(&answer), refused(403, "otp_expired"), "{change}");
    }
}

async fn administer(app: &App, path: &str, body: Value) -> Value {
    app.call("PUT", path).key(SECRET_KEY).json(body).send().await.json()
}

#[tokio::test]
async fn lets_nobody_use_up_the_codes_of_others() {
    let gateway = Gateway::open().await;
    let limits = [("NUMBER_LIMIT", "2"), ("RATE_LIMIT", "5")];
    let app = gateway.app(&limits, |config| config.trust_forwarded_for = true).await;
    let from = async |address: &str, path: &str, body: Value| {
        let call = app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY);
        call.header("x-forwarded-for", address).json(body).send().await
    };
    let code = |code: &str| json!({ "type": "sms", "phone": ADA, "token": code });
    from("10.0.0.1", "/otp", json!({ "phone": ADA })).await;
    for _ in 0..20 {
        assert_eq!(from("10.6.6.6", "/verify", code("1")).await.status, StatusCode::FORBIDDEN);
    }
    let strangers = from("10.6.6.6", "/verify", code(&gateway.code())).await;
    assert_eq!(strangers.status, StatusCode::FORBIDDEN);
    assert_eq!(from("10.0.0.1", "/verify", code(&gateway.code())).await.status, StatusCode::OK);

    // Nor the messages to a second factor, whether they are signed in or not.
    let app = gateway.app(&[("NUMBER_LIMIT", "2")], |_| {}).await;
    let person = async |email: &str| {
        let own = json!({ "email": email, "email_confirm": true, "password": PASSWORD });
        known(&app, own.clone()).await;
        let token = sign_in(&app, own).await;
        let factors = "/auth/v1/factors";
        let call = app.call("POST", factors).key(PUBLISHABLE_KEY).token(&token);
        let factor = call.json(json!({ "factor_type": "phone", "phone": ADA })).send().await.json();
        (token, format!("{factors}/{}", factor["id"].as_str().unwrap()))
    };
    let challenge = async |(token, factor): &(String, String)| {
        let call = app.call("POST", &format!("{factor}/challenge")).key(PUBLISHABLE_KEY);
        call.token(token).json(json!({})).send().await
    };
    let ada = person("ada@x.test").await;
    let id = challenge(&ada).await.json()["id"].clone();
    let right = json!({ "challenge_id": id, "code": gateway.code() });
    let call = app.call("POST", &format!("{}/verify", ada.1)).key(PUBLISHABLE_KEY).token(&ada.0);
    let raised = call.json(right).send().await.json();
    let ada = (raised["access_token"].as_str().unwrap().to_owned(), ada.1);
    let thief = person("thief@x.test").await;
    assert_eq!((challenge(&thief).await.status, ask(&app, ADA).await), (StatusCode::OK, 429));
    for expected in [200, 200, 429] {
        assert_eq!(challenge(&ada).await.status, expected);
    }
}

/// Anybody may enroll any number, and ask for a code to it.
#[tokio::test]
async fn counts_tries_on_whatever_a_second_factor_is_sent() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |_| {}).await;
    let own = json!({ "email": "thief@x.test", "email_confirm": true, "password": PASSWORD });
    known(&app, own.clone()).await;
    let token = sign_in(&app, own).await;
    let mine = async |path: &str, body: Value| {
        let path = format!("/auth/v1/factors{path}");
        app.call("POST", &path).key(PUBLISHABLE_KEY).token(&token).json(body).send().await
    };
    ask(&app, ADA).await;
    let code = gateway.code();
    for _ in 0..10 {
        verify(&app, ADA, "1").await;
    }
    let factor = mine("", json!({ "factor_type": "phone", "phone": ADA })).await.json();
    let challenge = format!("/{}/challenge", factor["id"].as_str().unwrap());
    assert_eq!(mine(&challenge, json!({})).await.status, StatusCode::OK);
    assert_eq!(verify(&app, ADA, &code).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn opens_once_with_a_code_typed_twice_at_once() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[("NUMBER_LIMIT", "0")], |_| {}).await;
    for _ in 0..5 {
        ask(&app, ADA).await;
        let code = gateway.code();
        let (one, other) = tokio::join!(verify(&app, ADA, &code), verify(&app, ADA, &code));
        let mut statuses = [one.status.as_u16(), other.status.as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 403]);
    }
}

#[tokio::test]
async fn opens_nothing_for_two_who_wait_for_one_number() {
    let gateway = Gateway::open().await;
    let verifies = [("PROVIDER", "twilio_verify"), ("FROM", "VA1")];
    let app = gateway.app(&verifies, |_| {}).await;
    let wanted = "15550300003";
    let mut askers = vec![];
    for phone in [ADA, "15550200002"] {
        ask(&app, phone).await;
        let session = verify(&app, phone, "424242").await.json();
        let token = session["access_token"].as_str().unwrap();
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        assert_eq!(call.json(json!({ "phone": wanted })).send().await.status, StatusCode::OK);
        askers.push(session["user"]["id"].clone());
    }
    let code = json!({ "type": "phone_change", "phone": wanted, "token": "424242" });
    assert_eq!(refusal(&post(&app, "/verify", code.clone()).await), refused(403, "otp_expired"));
    // One of them gave up.
    let late = format!(
        "update auth.one_time_tokens set created_at = created_at - interval '11 minutes' where user_id = '{}'",
        askers[1].as_str().unwrap()
    );
    app.database.run(&late).await;
    assert_eq!(post(&app, "/verify", code).await.json()["user"]["id"], askers[0]);
}

#[tokio::test]
async fn unlinks_an_address_from_who_has_a_phone() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[], |config| config.enable_manual_linking = true).await;
    let ada = json!({
        "phone": ADA, "phone_confirm": true, "email": "ada@x.test", "email_confirm": true, "password": PASSWORD,
    });
    let made = known(&app, ada).await;
    let token = sign_in(&app, json!({ "phone": ADA, "password": PASSWORD })).await;
    let identities = made["identities"].as_array().unwrap();
    let address = identities.iter().find(|identity| identity["provider"] == "email").unwrap();
    let path = format!("/auth/v1/user/identities/{}", address["identity_id"].as_str().unwrap());
    let unlink = || app.call("DELETE", &path).key(PUBLISHABLE_KEY).token(&token).send();
    // Not while the number is nothing to come in by.
    app.database.run("update auth.users set phone_confirmed_at = null").await;
    let conflict = refused(422, "email_conflict_identity_not_deletable");
    assert_eq!(refusal(&unlink().await), conflict);
    app.database.run("update auth.users set phone_confirmed_at = now()").await;
    let settings = |config: &mut Config| {
        config.enable_manual_linking = true;
        config.database_url = app.database.service_url.clone();
    };
    let without_texts = App::with(settings, |app| app).await;
    let call = without_texts.call("DELETE", &path).key(PUBLISHABLE_KEY).token(&token);
    assert_eq!(refusal(&call.send().await), conflict);
    assert_eq!(unlink().await.status, StatusCode::OK);
    let user =
        app.call("GET", "/auth/v1/user").key(PUBLISHABLE_KEY).token(&token).send().await.json();
    assert_eq!((&user["email"], &user["email_confirmed_at"]), (&json!(""), &Value::Null));
    assert_eq!(user["app_metadata"], json!({ "provider": "phone", "providers": ["phone"] }));
}

#[tokio::test]
async fn sends_one_person_one_message_at_a_time() {
    let gateway = Gateway::open().await;
    let app = gateway.app(&[("FREQUENCY", "60")], |_| {}).await;
    ask(&app, ADA).await;
    let session = verify(&app, ADA, &gateway.code()).await.json();
    let token = session["access_token"].as_str().unwrap();
    let change = async |phone: &str| {
        let call = app.call("PUT", "/auth/v1/user").key(PUBLISHABLE_KEY).token(token);
        call.json(json!({ "phone": phone })).send().await
    };
    gateway.holding.lock().unwrap().0 = true;
    let meanwhile = async {
        until(async || gateway.holding.lock().unwrap().1 == 1).await;
        let limit = std::time::Duration::from_secs(20);
        let second = tokio::time::timeout(limit, change("15550300000")).await;
        gateway.holding.lock().unwrap().0 = false;
        second.expect("it is refused before the first has gone")
    };
    let (first, second) = tokio::join!(change("15550200000"), meanwhile);
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(refusal(&second), refused(429, "over_sms_send_rate_limit"));
}

/// Somebody in by password, whom a second factor may raise.
struct Session<'a> {
    app: &'a App,
    gateway: &'a Gateway,
    token: String,
    refresh: String,
}

impl<'a> Session<'a> {
    async fn new(app: &'a App, gateway: &'a Gateway) -> Self {
        let body = json!({ "email": "ada@x.test", "password": PASSWORD });
        let mut session = Self { app, gateway, token: String::new(), refresh: String::new() };
        session.take(&post(app, "/token?grant_type=password", body).await.json());
        session
    }

    fn take(&mut self, answer: &Value) {
        self.token = answer["access_token"].as_str().unwrap().into();
        self.refresh = answer["refresh_token"].as_str().unwrap().into();
    }

    async fn ask(&self, method: &str, path: &str, body: Value) -> Answer {
        let call = self.app.call(method, &format!("/auth/v1/factors{path}"));
        call.key(PUBLISHABLE_KEY).token(&self.token).json(body).send().await
    }

    /// An id, and the secret of an app.
    async fn enroll(&self, kind: &str) -> (String, String) {
        let body = json!({ "factor_type": kind, "friendly_name": kind, "phone": ADA });
        let made = self.ask("POST", "", body).await.json();
        let secret = made["totp"]["secret"].as_str().unwrap_or_default();
        (made["id"].as_str().unwrap().into(), secret.into())
    }

    async fn finish(&mut self, (id, secret): &(String, String)) -> Answer {
        let challenge = self.ask("POST", &format!("/{id}/challenge"), json!({})).await.json();
        let app = !secret.is_empty();
        let code = if app { factors::code(secret, 0) } else { self.gateway.code() };
        let body = json!({ "challenge_id": challenge["id"], "code": code });
        let answer = self.ask("POST", &format!("/{id}/verify"), body).await;
        if answer.status == StatusCode::OK {
            self.take(&answer.json());
        }
        answer
    }
}

#[tokio::test]
async fn finishes_no_factor_past_the_one_there_is() {
    let gateway = Gateway::open().await;
    for (pending, owners) in [("totp", "phone"), ("phone", "totp")] {
        let app = gateway.app(&[], |_| {}).await;
        app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
        let begun = Session::new(&app, &gateway).await.enroll(pending).await;
        let mut ada = Session::new(&app, &gateway).await;
        let own = ada.enroll(owners).await;
        assert_eq!(ada.finish(&own).await.status, StatusCode::OK);
        let mut thief = Session::new(&app, &gateway).await;
        let answer = thief.finish(&begun).await;
        assert_eq!(refusal(&answer), refused(403, "insufficient_aal"), "{pending}");
        // Who has used theirs may have several, and with the last of them goes what they raised a session to.
        assert_eq!(ada.finish(&begun).await.status, StatusCode::OK, "{pending}");
        for (id, _) in [&own, &begun] {
            let answer = ada.ask("DELETE", &format!("/{id}"), json!({})).await;
            assert_eq!(answer.status, StatusCode::OK);
        }
        let body = json!({ "refresh_token": ada.refresh });
        ada.take(&post(&app, "/token?grant_type=refresh_token", body).await.json());
        let claims = ada.token.split('.').nth(1).unwrap();
        let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(claims).unwrap();
        let claims: Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!((&claims["aal"], claims["amr"].as_array().unwrap().len()), (&json!("aal1"), 1));
    }
}
