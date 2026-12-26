//! What applications let in by somebody may not do, and where this server is stricter than GoTrue;
//! `compat/auth/applications.test.ts` has the rest.

use ferrumbase::{Config, SigningKeys, generate_signing_key};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use url::Url;

use crate::factors::{self, Person, refresh, refusal, refused, sign_in};

const BACK: &str = "https://app.example/back";
const VERIFIER: &str = "a-verifier-that-is-long-enough-for-this-server";

fn settings(config: &mut Config) {
    config.jwt_keys = SigningKeys::parse(&generate_signing_key()).ok().unwrap();
    config.auth_rate_limit = 0;
    config.enable_signup = true;
    let server = &mut config.auth_rules.oauth_server;
    (server.enabled, server.register, server.path) = (true, true, "/consent".into());
}

async fn app(more: impl FnOnce(&mut Config)) -> App {
    let both = |config: &mut Config| {
        settings(config);
        more(config);
    };
    App::with(both, |app| app).await
}

async fn administer(app: &App, method: &str, path: &str, body: Value) -> Answer {
    let path = format!("/auth/v1/admin/oauth/clients{path}");
    let call = app.call(method, &path).key(SECRET_KEY);
    call.json(body).send().await
}

/// An application of somebody else.
struct Postcard<'a> {
    app: &'a App,
    id: String,
    secret: String,
    back: &'a str,
}

impl<'a> Postcard<'a> {
    async fn new(app: &'a App, back: &'a str) -> Self {
        let made = administer(app, "POST", "", json!({ "redirect_uris": [back] })).await.json();
        let text = |name: &str| made[name].as_str().unwrap().to_owned();
        Self { app, id: text("client_id"), secret: text("client_secret"), back }
    }

    async fn sends(&self, scope: &str) -> Url {
        self.points(scope).await.header("location").parse().unwrap()
    }

    /// What a browser it sends here is answered.
    async fn points(&self, scope: &str) -> Answer {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("client_id", &*self.id),
            ("redirect_uri", self.back),
            ("scope", scope),
        ]);
        query.extend_pairs([("code_challenge", VERIFIER), ("code_challenge_method", "plain")]);
        let path = format!("/auth/v1/oauth/authorize?{}", query.finish());
        self.app.call("GET", &path).send().await
    }

    async fn asks(&self, scope: &str) -> String {
        told(&self.sends(scope).await, "authorization_id")
    }

    async fn trades(&self, form: Value) -> Answer {
        let mut form = form;
        form["client_id"] = json!(self.id);
        let basic = format!("Basic {}", data_encoding(&format!("{}:{}", self.id, self.secret)));
        let call = self.app.call("POST", "/auth/v1/oauth/token").header("authorization", &basic);
        call.json(form).send().await
    }

    async fn trades_code(&self, code: &str) -> Answer {
        let form =
            json!({ "grant_type": "authorization_code", "code": code, "code_verifier": VERIFIER });
        self.trades(form).await
    }

    async fn let_in_by(&self, who: &Person<'_>) -> Value {
        let code = who.agrees_to(&self.asks("openid email").await).await;
        self.trades_code(&code).await.json()
    }
}

fn data_encoding(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn told(url: &Url, name: &str) -> String {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into())
        .unwrap_or_default()
}

fn code(answer: &Answer) -> String {
    told(&answer.json()["redirect_url"].as_str().unwrap_or("none:").parse().unwrap(), "code")
}

impl Person<'_> {
    async fn looks_at(&self, asked: &str) -> Answer {
        self.ask("GET", &format!("/oauth/authorizations/{asked}"), json!({})).await
    }

    async fn agrees_to(&self, asked: &str) -> String {
        assert_eq!(self.looks_at(asked).await.json()["authorization_id"], asked);
        let path = format!("/oauth/authorizations/{asked}/consent");
        code(&self.ask("POST", &path, json!({ "action": "approve" })).await)
    }
}

#[tokio::test]
async fn acts_for_somebody_but_is_not_them() {
    let app = app(|config| config.enable_passkeys = true).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    let tokens = postcard.let_in_by(&ada).await;
    let theirs = Person { app: &app, id: ada.id.clone(), session: tokens.clone() };
    assert_eq!(theirs.ask("GET", "/user", json!({})).await.json()["id"], json!(ada.id));
    let asked = postcard.asks("email").await;
    for (method, path) in [
        ("PUT", "/user"),
        ("GET", "/reauthenticate"),
        ("GET", "/user/identities/authorize?provider=github"),
        ("POST", "/factors"),
        ("GET", "/factors/recovery-codes"),
        ("GET", "/passkeys"),
        ("POST", "/passkeys/registration/options"),
        ("GET", "/user/oauth/grants"),
        ("DELETE", &*format!("/user/oauth/grants?client_id={}", postcard.id)),
        ("GET", &*format!("/oauth/authorizations/{asked}")),
        ("POST", &*format!("/oauth/authorizations/{asked}/consent")),
    ] {
        let answer = theirs.ask(method, path, json!({ "action": "approve" })).await;
        assert_eq!(refusal(&answer), refused(403, "no_authorization"), "{method} {path}");
    }
    // Nor is it signed out of more than its own.
    let out = theirs.ask("POST", "/logout?scope=global", json!({})).await;
    assert_eq!(out.status, 204);
    assert_eq!(theirs.ask("GET", "/user", json!({})).await.status, 403);
    assert_eq!(ada.ask("GET", "/user", json!({})).await.status, 200);
}

/// With no role in it, it would read as a visitor whom policies on `auth.uid()` know.
#[tokio::test]
async fn opens_nothing_with_an_id_token() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let tokens = Postcard::new(&app, BACK).await.let_in_by(&ada).await;
    let (id, access) =
        (tokens["id_token"].as_str().unwrap(), tokens["access_token"].as_str().unwrap());
    for path in ["/rest/v1/lists", "/auth/v1/user", "/storage/v1/bucket", "/auth/v1/oauth/userinfo"]
    {
        assert_eq!(app.call("GET", path).token(access).send().await.status, 200, "{path}");
        assert_eq!(app.call("GET", path).token(id).send().await.status, 401, "{path}");
    }
}

#[tokio::test]
async fn ends_with_whatever_let_it_in() {
    let changed = json!({ "password": "another long password" });
    for (method, path, body) in [
        ("PUT", "/user", changed),
        ("DELETE", "/user/oauth/grants", json!({})),
        ("DELETE", "/admin/oauth/clients", json!({})),
    ] {
        let app = app(|_| {}).await;
        let ada = Person::new(&app).await;
        let postcard = Postcard::new(&app, BACK).await;
        let tokens = postcard.let_in_by(&ada).await;
        // Agreed to before, so at once.
        let waiting = code(&ada.looks_at(&postcard.asks("email").await).await);
        assert_eq!(waiting.len(), 36);
        let answer = match path {
            "/user" => ada.ask(method, path, body).await,
            "/user/oauth/grants" => {
                ada.ask(method, &format!("{path}?client_id={}", postcard.id), body).await
            }
            _ => administer(&app, method, &format!("/{}", postcard.id), body).await,
        };
        assert!(answer.status.is_success(), "{path}");
        let codes = "select count(*) from auth.oauth_authorizations";
        assert_eq!(app.database.scalar(codes).await, json!(0), "{path}");
        assert_eq!(postcard.trades_code(&waiting).await.status, 400, "{path}");
        let token = &tokens["refresh_token"];
        let form = json!({ "grant_type": "refresh_token", "refresh_token": token });
        assert_eq!(postcard.trades(form).await.status, 400, "{path}");
        let access = tokens["access_token"].as_str().unwrap();
        assert_eq!(app.call("GET", "/auth/v1/user").token(access).send().await.status, 403);
    }
}

/// Whatever takes an application's access away waits for who is just giving it some, and the other way round.
#[tokio::test]
async fn leaves_no_way_in_when_all_happens_at_once() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    postcard.let_in_by(&ada).await;
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    // Each held up where it would have gone past what was going on: they look while the grant is revoked,
    let asked = postcard.asks("email").await;
    let mut held = other.begin().await.unwrap();
    let revoke = "select from auth.users for no key update; update auth.oauth_consents set revoked_at = now()";
    sqlx::raw_sql(revoke).execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(1).await;
        held.commit().await.unwrap();
    };
    let (looked, ()) = tokio::join!(ada.looks_at(&asked), release);
    assert_eq!(looked.json()["authorization_id"], json!(asked));
    // and a code is traded while a new password has ended the sessions there are, and not yet the codes.
    let waiting = ada.agrees_to(&asked).await;
    let mut held = other.begin().await.unwrap();
    let hold = "select from auth.users for no key update";
    sqlx::raw_sql(hold).execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(1).await;
        let forget = "delete from auth.oauth_authorizations";
        sqlx::raw_sql(forget).execute(&mut *held).await.unwrap();
        held.commit().await.unwrap();
    };
    let (traded, ()) = tokio::join!(postcard.trades_code(&waiting), release);
    assert_eq!(traded.status, 400);
    // A code is traded while the application is deleted, which comes first here, and at any time below.
    let waiting = code(&ada.looks_at(&postcard.asks("email").await).await);
    let mut held = other.begin().await.unwrap();
    let delete = "update auth.oauth_clients set deleted_at = now()";
    sqlx::raw_sql(delete).execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(1).await;
        held.commit().await.unwrap();
    };
    let (traded, ()) = tokio::join!(postcard.trades_code(&waiting), release);
    assert_eq!(traded.json()["error_description"], "Invalid authorization code");
    app.database.run("update auth.oauth_clients set deleted_at = null").await;
    let waiting = code(&ada.looks_at(&postcard.asks("email").await).await);
    let mut held = other.begin().await.unwrap();
    let hold = "select from auth.oauth_clients for update";
    sqlx::raw_sql(hold).execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(2).await;
        held.commit().await.unwrap();
    };
    let deleting = format!("/{}", postcard.id);
    let deleting = administer(&app, "DELETE", &deleting, json!({}));
    let (_, deleted, ()) = tokio::join!(postcard.trades_code(&waiting), deleting, release);
    assert_eq!(deleted.status, 204);
    let left = "select count(*) from auth.sessions where oauth_client_id is not null";
    assert_eq!(app.database.scalar(left).await, json!(0));
}

#[tokio::test]
async fn asks_each_time_where_anybody_may_listen() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    for back in ["http://127.0.0.1:4567/back", "postcard://back"] {
        let postcard = Postcard::new(&app, back).await;
        for _ in 0..2 {
            assert_eq!(ada.agrees_to(&postcard.asks("email").await).await.len(), 36, "{back}");
        }
    }
}

#[tokio::test]
async fn is_not_let_in_by_a_page_of_the_past() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    let asked = postcard.asks("email").await;
    let path = format!("/oauth/authorizations/{asked}/consent");
    let odd = ada.ask("POST", &path, json!({ "action": "maybe" })).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    // Shown to nobody yet.
    let early = ada.ask("POST", &path, json!({ "action": "approve" })).await;
    assert_eq!(refusal(&early), refused(404, "oauth_authorization_not_found"));
    let odd = ada.ask("DELETE", "/user/oauth/grants?client_id=x", json!({})).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    let waiting = ada.agrees_to(&asked).await;
    postcard.asks("email").await;
    let late = "created_at = now() - interval '1 hour', expires_at = now() - interval '1 second'";
    app.database.run(&format!("update auth.oauth_authorizations set {late}")).await;
    let missed = postcard.trades_code(&waiting).await.json();
    assert_eq!(missed["error_description"], "Authorization code has expired");
    // Nothing of it is left once they come again.
    ada.looks_at(&postcard.asks("email").await).await;
    let left = "select count(*) from auth.oauth_authorizations";
    assert_eq!(app.database.scalar(left).await, json!(1));
}

#[tokio::test]
async fn says_no_to_an_application_that_asks_for_it() {
    let app = app(|config| config.jwt_keys = SigningKeys::default()).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    let problem = told(&postcard.sends("openid").await, "error_description");
    assert_eq!(problem, "openid needs a signing key, which this server does not have");
    let description =
        app.call("GET", "/.well-known/oauth-authorization-server/auth/v1").send().await;
    assert_eq!(description.json()["scopes_supported"][0], "profile");
    assert_eq!(description.json()["token_endpoint"], "http://127.0.0.1:8000/auth/v1/oauth/token");

    // One that asked while there was a key.
    let asked = postcard.asks("email").await;
    app.database.run("update auth.oauth_authorizations set scope = 'openid email'").await;
    let code = ada.agrees_to(&asked).await;
    let tokens = postcard.trades_code(&code).await.json();
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_null());

    let long = "n".repeat(300);
    let path = format!(
        "/auth/v1/oauth/authorize?client_id={}&redirect_uri={BACK}&nonce={long}&code_challenge={VERIFIER}&code_challenge_method=plain",
        postcard.id
    );
    let refused_at = app.call("GET", &path).send().await;
    assert!(refused_at.header("location").contains("error=server_error"));

    let form = json!({ "grant_type": "authorization_code", "code": "x", "client_id": postcard.id });
    let encoded = |text: &str| format!("Basic {}", data_encoding(text));
    for basic in ["Basic !", &*encoded("no colon"), &*encoded(":x")] {
        let call = app.call("POST", "/auth/v1/oauth/token").header("authorization", basic);
        let answer = call.json(form.clone()).send().await;
        assert_eq!(refusal(&answer), refused(400, "invalid_credentials"), "{basic}");
    }
    for body in ["{", "[]"] {
        let call = app.call("POST", "/auth/v1/oauth/token");
        let answer = call.header("content-type", "application/json").body(body).send().await;
        assert_eq!(answer.json()["error"], "invalid_request");
    }
}

#[tokio::test]
async fn keeps_out_whoever_is_kept_out_themselves() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let (postcard, other) = (Postcard::new(&app, BACK).await, Postcard::new(&app, BACK).await);
    let form = format!("client_id={}&client_secret=x&grant_type=refresh_token", postcard.id);
    let guessed = app.call("POST", "/auth/v1/oauth/token").body(form).send().await;
    assert_eq!(refusal(&guessed), refused(400, "invalid_credentials"));
    let waiting = ada.agrees_to(&postcard.asks("openid email phone profile").await).await;
    let elsewhere = other.trades_code(&waiting).await.json();
    assert_eq!(elsewhere["error_description"], "Authorization code was not issued for this client");
    let form = json!({
        "grant_type": "authorization_code", "code": waiting, "code_verifier": VERIFIER,
        "resource": "https://elsewhere.example",
    });
    assert_eq!(postcard.trades(form).await.json()["error"], "invalid_grant");
    app.database.run("update auth.users set banned_until = now() + interval '1 day'").await;
    let banned = postcard.trades_code(&waiting).await.json();
    assert_eq!(banned["error"], "access_denied");
    app.database.run("update auth.users set banned_until = null, phone = '15550100001', phone_confirmed_at = now()").await;
    let tokens = postcard.trades_code(&waiting).await.json();
    let access = tokens["access_token"].as_str().unwrap();
    let known = app.call("GET", "/auth/v1/oauth/userinfo").token(access).send().await.json();
    assert_eq!((&known["phone"], &known["phone_verified"]), (&json!("15550100001"), &json!(true)));
}

/// One application more is not somebody signing in elsewhere.
#[tokio::test]
async fn counts_its_sessions_apart() {
    let app = app(|config| config.auth_rules.sessions.single = true).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    let first = postcard.let_in_by(&ada).await;
    assert_eq!(refresh(&app, &ada.session).await.status, 200);
    sign_in(&app).await;
    let form = |tokens: &Value| json!({ "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"] });
    assert_eq!(postcard.trades(form(&first)).await.status, 200);
}

#[tokio::test]
async fn is_what_it_says_or_is_not_entered() {
    let app = app(|config| config.auth_rules.oauth_server.register_rate_limit = 2).await;
    for (field, value) in [
        ("redirect_uris", json!(["https://app.example/a,b"])),
        ("redirect_uris", json!(BACK)),
        ("redirect_uris", json!(["postcard:back"])),
        ("client_uri", json!("ftp://app.example")),
        ("logo_uri", json!("data:image/svg+xml,x")),
        ("client_name", json!(7)),
        ("client_name", json!("x".repeat(1025))),
        ("redirect_uris", json!([])),
        ("redirect_uris", json!(vec![BACK; 11])),
        ("redirect_uris", json!(["javascript://app.example/%0Aalert(1)"])),
        ("redirect_uris", json!(["http://app.example/back"])),
        ("redirect_uris", json!(["https://app.example/#back"])),
        ("redirect_uris", json!([format!("https://app.example/{}", "x".repeat(2029))])),
        ("grant_types", json!(["password"])),
        ("token_endpoint_auth_method", json!("odd")),
        ("client_type", json!("odd")),
    ] {
        let mut body = json!({ "redirect_uris": [BACK] });
        body[field] = value;
        let answer = administer(&app, "POST", "", body.clone()).await;
        assert_eq!(refusal(&answer), refused(400, "validation_failed"), "{body}");
    }
    let public = json!({
        "redirect_uris": [BACK], "client_type": "confidential", "token_endpoint_auth_method": "none",
    });
    let odd = administer(&app, "POST", "", public).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    let odd = administer(&app, "GET", "/x", json!({})).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    let mut told = vec![];
    for _ in 0..3 {
        let call = app.call("POST", "/auth/v1/oauth/clients/register");
        told.push(call.json(json!({ "redirect_uris": [BACK] })).send().await.status.as_u16());
    }
    assert_eq!(told, [201, 201, 429]);
    let off = self::app(|config| config.auth_rules.oauth_server.enabled = false).await;
    let answer = administer(&off, "GET", "", json!({})).await;
    assert_eq!(refusal(&answer), refused(404, "feature_disabled"));
    let shut = self::app(|config| config.auth_rules.oauth_server.register = false).await;
    let call = shut.call("POST", "/auth/v1/oauth/clients/register").key(PUBLISHABLE_KEY);
    let answer = call.json(json!({ "redirect_uris": [BACK] })).send().await;
    assert_eq!(refusal(&answer), refused(403, "oauth_dynamic_client_registration_disabled"));
    let described = shut.call("GET", "/auth/v1/.well-known/openid-configuration").send().await;
    assert!(described.json()["registration_endpoint"].is_null());
}

#[tokio::test]
async fn is_managed_by_an_administrator() {
    let app = app(|_| {}).await;
    let about = json!({
        "client_name": "Postcard", "client_uri": "https://app.example", "redirect_uris": [BACK],
        "token_endpoint_auth_method": "client_secret_post", "grant_types": ["authorization_code"],
    });
    let made = administer(&app, "POST", "", about).await;
    let (status, made) = (made.status, made.json());
    assert_eq!((status.as_u16(), &made["client_type"]), (201, &json!("confidential")));
    let path = format!("/{}", made["client_id"].as_str().unwrap());
    let listed = administer(&app, "GET", "", json!({})).await.json();
    assert_eq!(listed["clients"].as_array().unwrap().len(), 1);
    let shorter = json!({ "client_name": "Letter", "client_uri": "" });
    let changed = administer(&app, "PUT", &path, shorter).await.json();
    assert_eq!((&changed["client_name"], &changed["client_uri"]), (&json!("Letter"), &Value::Null));
    let renewed = administer(&app, "POST", &format!("{path}/regenerate_secret"), json!({})).await;
    assert_ne!(renewed.json()["client_secret"], made["client_secret"]);

    let token = async |more: Value| {
        let mut form = json!({ "client_id": made["client_id"], "grant_type": "refresh_token" });
        form.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let call = app.call("POST", "/auth/v1/oauth/token");
        let said = call.json(form).send().await.json();
        let code = said["error_code"].as_str().or(said["error"].as_str()).unwrap().to_owned();
        (code, said["error_description"].as_str().unwrap_or_default().to_owned())
    };
    let secret = &renewed.json()["client_secret"];
    assert_eq!(
        token(json!({ "client_secret": made["client_secret"] })).await.0,
        "invalid_credentials"
    );
    assert_eq!(token(json!({})).await.0, "invalid_credentials");
    let (code, why) = token(json!({ "client_secret": secret })).await;
    assert_eq!(
        (&*code, &*why),
        ("unsupported_grant_type", "Client is not allowed to use grant type: refresh_token")
    );
    assert_eq!(
        token(json!({ "client_secret": secret, "grant_type": "" })).await.0,
        "invalid_request"
    );
    let code = json!({ "client_secret": secret, "grant_type": "authorization_code" });
    assert_eq!(token(code).await.0, "invalid_request");

    let public = json!({ "redirect_uris": [BACK], "client_type": "public" });
    let public = administer(&app, "POST", "", public).await.json();
    let public = format!("/{}", public["client_id"].as_str().unwrap());
    let method = json!({ "token_endpoint_auth_method": "client_secret_basic" });
    for (method, path, body) in [
        ("PUT", &*public, method),
        ("PUT", &*path, json!({})),
        ("POST", &*format!("{public}/regenerate_secret"), json!({})),
    ] {
        let answer = administer(&app, method, path, body).await;
        assert_eq!(refusal(&answer), refused(400, "validation_failed"), "{method} {path}");
    }
    assert_eq!(administer(&app, "DELETE", &path, json!({})).await.status, 204);
    let gone = administer(&app, "GET", &path, json!({})).await;
    assert_eq!(refusal(&gone), refused(404, "oauth_client_not_found"));
}

#[tokio::test]
async fn hears_what_it_did_wrong() {
    let app = app(|_| {}).await;
    let postcard = Postcard::new(&app, BACK).await;
    let ask = async |more: &str| {
        let path = format!("/auth/v1/oauth/authorize?client_id={}&{more}", postcard.id);
        app.call("GET", &path).send().await
    };
    for (wrong, expected) in [
        ("", "redirect_uri is required"),
        ("redirect_uri=https://elsewhere.example", "invalid redirect_uri"),
        (&*format!("redirect_uri={BACK}&client_id={}", uuid::Uuid::nil()), "invalid client_id"),
    ] {
        let answer = ask(wrong).await;
        assert_eq!((answer.status.as_u16(), &answer.json()["msg"]), (400, &json!(expected)));
    }
    let challenge = format!("code_challenge={VERIFIER}&code_challenge_method=plain");
    for (wrong, expected) in [
        ("response_type=token", "only response_type=code is supported"),
        ("scope=everything", "unsupported scope: everything"),
        (
            "resource=https://api.example/?all",
            "resource must be an absolute URI without query and fragment",
        ),
        (
            &*format!("state={}&nonce={}", "s".repeat(2000), "n".repeat(49)),
            "state, nonce, resource and scope cannot exceed 2048 bytes together",
        ),
        ("resource=/api", "resource must be an absolute URI without query and fragment"),
        ("", "PKCE flow requires both code_challenge and code_challenge_method"),
        (
            "code_challenge=x&code_challenge_method=md5",
            "code_challenge_method must be 'S256' or 'plain'",
        ),
        (
            "code_challenge=x&code_challenge_method=S256",
            "code_challenge must be between 43 and 128 characters",
        ),
    ] {
        let answer = ask(&format!("redirect_uri={BACK}&{wrong}")).await;
        let to: Url = answer.header("location").parse().unwrap();
        assert_eq!(told(&to, "error_description"), expected);
    }
    let answer = ask(&format!("redirect_uri={BACK}&nonce=once&scope=openid&{challenge}")).await;
    let asked = told(&answer.header("location").parse().unwrap(), "authorization_id");
    let ada = Person::new(&app).await;
    // From a page of somebody else's.
    let path = format!("/auth/v1/oauth/authorizations/{asked}");
    let token = ada.session["access_token"].as_str().unwrap();
    let call = app.call("GET", &path).token(token).header("origin", "https://elsewhere.example");
    assert_eq!(refusal(&call.send().await), refused(400, "validation_failed"));
    // To look twice is no harm, but it takes one answer, of whoever looked first.
    ada.looks_at(&asked).await;
    app.context.create_user("bo@x.test", "a long password").await.unwrap();
    let bo = json!({ "email": "bo@x.test", "password": "a long password" });
    let bo = app.call("POST", "/auth/v1/token?grant_type=password").key(PUBLISHABLE_KEY).json(bo);
    let bo = Person { app: &app, id: String::new(), session: bo.send().await.json() };
    assert_eq!(refusal(&bo.looks_at(&asked).await), refused(404, "oauth_authorization_not_found"));
    let path = format!("/oauth/authorizations/{asked}/consent");
    let theirs = bo.ask("POST", &path, json!({ "action": "approve" })).await;
    assert_eq!(refusal(&theirs), refused(404, "oauth_authorization_not_found"));
    let waiting = ada.agrees_to(&asked).await;
    let path = format!("/oauth/authorizations/{asked}/consent");
    let again = ada.ask("POST", &path, json!({ "action": "deny" })).await;
    assert_eq!(refusal(&again), refused(400, "validation_failed"));
    let form = |more: Value| {
        let mut form = json!({ "grant_type": "authorization_code", "code": waiting });
        form.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        postcard.trades(form)
    };
    let elsewhere =
        json!({ "redirect_uri": "https://elsewhere.example", "code_verifier": VERIFIER });
    for wrong in [elsewhere, json!({ "code_verifier": "x" })] {
        assert_eq!(form(wrong).await.json()["error"], "invalid_grant");
    }
    let tokens = form(json!({ "code_verifier": VERIFIER })).await.json();
    let claims = tokens["id_token"].as_str().unwrap().split('.').nth(1).unwrap();
    let claims = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, claims);
    let claims: Value = serde_json::from_slice(&claims.unwrap()).unwrap();
    assert_eq!((&claims["nonce"], &claims["aud"]), (&json!("once"), &json!([postcard.id])));
    // Each refreshes where it was opened.
    for session in [&tokens, &ada.session] {
        let form =
            json!({ "grant_type": "refresh_token", "refresh_token": session["refresh_token"] });
        let answer = match session["user"].is_null() {
            true => refresh(&app, session).await,
            false => postcard.trades(form).await,
        };
        assert_eq!(answer.json()["error"], "invalid_client");
    }
    let empty = postcard.trades(json!({ "grant_type": "refresh_token" })).await;
    assert_eq!(empty.json()["error"], "invalid_request");
    // Somebody says no.
    let asked = postcard.asks("email").await;
    ada.looks_at(&asked).await;
    let path = format!("/oauth/authorizations/{asked}/consent");
    let denied = ada.ask("POST", &path, json!({ "action": "deny" })).await;
    let to = denied.json()["redirect_url"].as_str().unwrap().parse().unwrap();
    assert_eq!(told(&to, "error"), "access_denied");
}

#[tokio::test]
async fn is_listed_until_it_is_shut_out() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    postcard.let_in_by(&ada).await;
    let listed = ada.ask("GET", "/user/oauth/grants", json!({})).await.json();
    assert_eq!(listed[0]["client"], json!({ "id": postcard.id }));
    assert_eq!(listed[0]["scopes"], json!(["openid", "email"]));
    let path = format!("/user/oauth/grants?client_id={}", postcard.id);
    assert_eq!(ada.ask("DELETE", &path, json!({})).await.status, 204);
    let again = ada.ask("DELETE", &path, json!({})).await;
    assert_eq!(refusal(&again), refused(404, "oauth_consent_not_found"));
    assert_eq!(ada.ask("GET", "/user/oauth/grants", json!({})).await.json(), json!([]));
    // Nor is one that is no more.
    postcard.let_in_by(&ada).await;
    administer(&app, "DELETE", &format!("/{}", postcard.id), json!({})).await;
    assert_eq!(ada.ask("GET", "/user/oauth/grants", json!({})).await.json(), json!([]));
}

#[tokio::test]
async fn gets_one_session_for_a_code_however_often_it_asks() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    let waiting = ada.agrees_to(&postcard.asks("email").await).await;
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let mut held = other.begin().await.unwrap();
    sqlx::raw_sql("select from auth.users for update").execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(2).await;
        held.commit().await.unwrap();
    };
    let trade = || postcard.trades_code(&waiting);
    let (one, other, ()) = tokio::join!(trade(), trade(), release);
    let mut told = [one.status.as_u16(), other.status.as_u16()];
    told.sort_unstable();
    assert_eq!(told, [200, 400]);
}

/// It would outlast the password that somebody guessed.
#[tokio::test]
async fn comes_in_only_with_the_second_factor() {
    let app = app(|_| {}).await;
    let mut ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    // From before she had one.
    postcard.let_in_by(&ada).await;
    let (factor, secret) = ada.enroll("phone").await;
    let before = Person { app: &app, id: ada.id.clone(), session: ada.session.clone() };
    ada.session = ada.verify(&factor, &factors::code(&secret, 0)).await.json();
    let asked = postcard.asks("email").await;
    let thief = Person { app: &app, id: ada.id.clone(), session: sign_in(&app).await };
    for without in [&thief, &before] {
        assert_eq!(refusal(&without.looks_at(&asked).await), refused(403, "insufficient_aal"));
    }
    let path = format!("/oauth/authorizations/{asked}/consent");
    let agreed = thief.ask("POST", &path, json!({ "action": "approve" })).await;
    assert_eq!(refusal(&agreed), refused(403, "insufficient_aal"));
    assert_eq!(code(&ada.looks_at(&asked).await).len(), 36);
}

#[tokio::test]
async fn is_kept_waiting_by_nobody_who_deletes_it() {
    let app = app(|_| {}).await;
    let ada = Person::new(&app).await;
    let postcard = Postcard::new(&app, BACK).await;
    ada.agrees_to(&postcard.asks("email").await).await;
    let late = "created_at = now() - interval '1 hour', expires_at = now() - interval '1 second'";
    app.database.run(&format!("update auth.oauth_authorizations set {late}")).await;
    let asked = postcard.asks("email").await;
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let mut held = other.begin().await.unwrap();
    let delete = "update auth.oauth_clients set deleted_at = now()";
    sqlx::raw_sql(delete).execute(&mut *held).await.unwrap();
    let release = async {
        app.database.waited_for(1).await;
        // Neither may wait for the other now.
        let requests = "delete from auth.oauth_authorizations";
        sqlx::raw_sql(requests).execute(&mut *held).await.unwrap();
        held.commit().await.unwrap();
    };
    let (looked, ()) = tokio::join!(ada.looks_at(&asked), release);
    assert_eq!(refusal(&looked), refused(404, "oauth_authorization_not_found"));
    // Nor does anybody wait who only clears up.
    app.database.run("update auth.oauth_clients set deleted_at = null").await;
    postcard.asks("email").await;
    app.database.run(&format!("update auth.oauth_authorizations set {late}")).await;
    let mut held = other.begin().await.unwrap();
    let hold = "select from auth.oauth_authorizations for update";
    sqlx::raw_sql(hold).execute(&mut *held).await.unwrap();
    let asked = postcard.asks("email").await;
    app.database.run("update auth.oauth_authorizations set user_id = (select id from auth.users) where expires_at > now()").await;
    assert_eq!(ada.looks_at(&asked).await.status, 200);
}

#[tokio::test]
async fn sends_no_more_people_than_there_is_room_for() {
    let app = app(|config| config.auth_rate_limit = 1).await;
    let postcard = Postcard::new(&app, "https://postcard.test/back").await;
    // Those that leave nothing behind do not count.
    for _ in 0..11 {
        let empty = app.call("GET", "/auth/v1/oauth/authorize").send().await;
        assert_eq!(empty.status, 400);
    }
    let mut told = vec![];
    for _ in 0..11 {
        told.push(postcard.points("email").await.status.as_u16());
    }
    assert_eq!(told.pop(), Some(429));
    assert_eq!(told, [302; 10]);
}
