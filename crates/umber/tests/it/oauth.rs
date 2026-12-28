//! What only one of the two servers can be asked, or only from inside; `compat/auth/oauth.test.ts` has the rest.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgConnection};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use umber::{Config, EncryptionKeys, Mail, OAuthProviders};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};

use crate::mail::Sink;

const PASSWORD: &str = "a long password";
const TENANT: &str = "6f1c2f5e-3a0b-4a52-9a6e-0c1d2e3f4a5b";

struct Key {
    id: &'static str,
    pkcs8: Vec<u8>,
}

impl Key {
    fn new(id: &'static str) -> Self {
        let made =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new());
        Self { id, pkcs8: made.unwrap().as_ref().to_vec() }
    }

    fn public(&self) -> Value {
        let random = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8, &random);
        let pair = pair.unwrap();
        let point = pair.public_key().as_ref();
        let part = |part: &[u8]| URL_SAFE_NO_PAD.encode(part);
        json!({ "kty": "EC", "crv": "P-256", "kid": self.id, "x": part(&point[1..33]), "y": part(&point[33..]) })
    }

    fn sign(&self, claims: &Value) -> String {
        let header = Header { kid: Some(self.id.into()), ..Header::new(Algorithm::ES256) };
        encode(&header, claims, &EncodingKey::from_ec_der(&self.pkcs8)).unwrap()
    }
}

/// Says whatever it was given to say at a path, and keeps what it is asked.
#[derive(Clone)]
pub struct Acme {
    pub url: String,
    said: Arc<Mutex<HashMap<String, Value>>>,
    heard: Arc<Mutex<Vec<String>>>,
    key: Arc<Key>,
}

impl Acme {
    pub async fn open() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let key = Arc::new(Key::new("one"));
        let acme = Self { url, said: Arc::default(), heard: Arc::default(), key };
        let own = acme.clone();
        let answer = async move |request: Request| {
            let path = request.uri().path().to_owned();
            let basic = request.headers().contains_key(header::AUTHORIZATION);
            let body = axum::body::to_bytes(request.into_body(), 10_000).await.unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            own.heard.lock().unwrap().push(format!("{path} {basic} {body}"));
            let said = own.said.lock().unwrap().get(&path).cloned();
            match said {
                Some(Value::String(form)) => form.into_response(),
                Some(said) => said.to_string().into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        };
        tokio::spawn(axum::serve(listener, Router::new().fallback(answer)).into_future());
        acme.describe("", &acme.url, &[&acme.key]);
        acme
    }

    /// By `https`, as providers have to be that somebody adds, with the certificate to trust it by.
    async fn secure() -> (Self, CertificateDer<'static>) {
        let mut acme = Self::open().await;
        let plain = acme.url.replace("http://", "");
        let own = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let certificate = own.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(own.signing_key.serialize_der()).into();
        #[expect(deprecated, reason = "as the server does")]
        let ring = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(ring)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        acme.url = format!("https://localhost:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (acceptor, plain) = (acceptor.clone(), plain.clone());
                tokio::spawn(async move {
                    let mut within = TcpStream::connect(plain).await.unwrap();
                    let mut stream = acceptor.accept(stream).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut within).await;
                });
            }
        });
        acme.describe("", &acme.url, &[&acme.key]);
        (acme, certificate)
    }

    fn say(&self, path: &str, said: Value) {
        self.said.lock().unwrap().insert(path.into(), said);
    }

    fn describe(&self, at: &str, issuer: &str, keys: &[&Key]) {
        let about = json!({
            "issuer": issuer, "jwks_uri": format!("{}/keys", self.url),
            "authorization_endpoint": format!("{}/authorize?own=1", self.url),
            "token_endpoint": format!("{}/token", self.url),
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        });
        self.say(&format!("{at}/.well-known/openid-configuration"), about);
        let mut keys: Vec<_> = keys.iter().map(|key| key.public()).collect();
        // Of a kind for somebody else.
        keys.insert(0, json!({ "kty": "later", "kid": "zero" }));
        self.say("/keys", json!({ "keys": keys }));
    }

    fn claims(&self, sub: &str, more: Value) -> Value {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": self.url, "aud": "client", "sub": sub, "exp": now + 300,
            "email": format!("{sub}@x.test"), "email_verified": true,
        });
        claims.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        claims
    }

    pub fn token(&self, sub: &str, more: Value) -> String {
        self.key.sign(&self.claims(sub, more))
    }

    /// What it gives for a code from now on.
    fn vouch(&self, sub: &str, more: Value) {
        let access = "for them";
        let half = URL_SAFE_NO_PAD.encode(&Sha256::digest(access)[..16]);
        let mut more = more;
        more["at_hash"] = json!(half);
        self.say("/token", json!({ "access_token": access, "id_token": self.token(sub, more) }));
    }

    fn heard(&self, path: &str) -> Vec<String> {
        let heard = self.heard.lock().unwrap();
        heard.iter().filter(|line| line.starts_with(&format!("{path} "))).cloned().collect()
    }
}

const NAMES: [&str; 25] = [
    "apple",
    "azure",
    "bitbucket",
    "discord",
    "facebook",
    "figma",
    "fly",
    "github",
    "gitlab",
    "google",
    "kakao",
    "keycloak",
    "linkedin",
    "linkedin_oidc",
    "notion",
    "slack",
    "slack_oidc",
    "snapchat",
    "spotify",
    "twitch",
    "twitter",
    "vercel_marketplace",
    "workos",
    "x",
    "zoom",
];

pub fn providers(url: &str, more: &[(&str, &str)]) -> OAuthProviders {
    let mut vars: HashMap<String, String> = HashMap::new();
    let all = format!("{},custom:acme", NAMES.join(","));
    vars.insert("UMBER_OAUTH_PROVIDERS".into(), all);
    for name in NAMES.into_iter().chain(["custom_acme"]) {
        let name = format!("UMBER_OAUTH_{}", name.to_uppercase());
        vars.insert(format!("{name}_CLIENT_ID"), "client, phone".into());
        vars.insert(format!("{name}_CLIENT_SECRET"), "secret".into());
        vars.insert(format!("{name}_URL"), format!("{url}/"));
    }
    vars.extend(more.iter().map(|(name, value)| (format!("UMBER_OAUTH_{name}"), (*value).into())));
    OAuthProviders::from_vars(|name| vars.get(name).cloned()).ok().unwrap()
}

async fn app(acme: &Acme, configure: impl FnOnce(&mut Config)) -> App {
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        config.enable_manual_linking = true;
        config.auth_rate_limit = 0;
        config.oauth_providers = providers(&acme.url, &[]);
        configure(config);
    };
    App::with(settings, |app| app).await
}

type Pairs = HashMap<String, String>;

fn pairs(text: &str) -> Pairs {
    url::form_urlencoded::parse(text.as_bytes()).into_owned().collect()
}

/// What a browser is told, wherever in the address.
fn told(answer: &Answer) -> Pairs {
    let url = url::Url::parse(answer.header("location")).unwrap();
    let query = pairs(url.query().unwrap_or_default());
    query.into_iter().chain(pairs(url.fragment().unwrap_or_default())).collect()
}

/// What the provider is sent.
async fn leave(app: &App, provider: &str, more: &str) -> Pairs {
    let path = format!("/auth/v1/authorize?provider={provider}{more}");
    let answer = app.call("GET", &path).send().await;
    assert_eq!(answer.status, StatusCode::FOUND, "{}", answer.json());
    told(&answer)
}

async fn back(app: &App, state: &str) -> Pairs {
    told(&app.call("GET", &format!("/auth/v1/callback?state={state}&code=c")).send().await)
}

async fn go(app: &App, provider: &str) -> Pairs {
    back(app, &leave(app, provider, "").await["state"]).await
}

async fn user(app: &App, told: &Pairs) -> Value {
    let token = told.get("access_token").unwrap_or_else(|| panic!("{told:?}"));
    app.call("GET", "/auth/v1/user").token(token).send().await.json()
}

async fn grant(app: &App, body: Value) -> Answer {
    let call = app.call("POST", "/auth/v1/token?grant_type=id_token").key(PUBLISHABLE_KEY);
    call.json(body).send().await
}

/// Asks with a session.
async fn ask(app: &App, method: &str, path: &str, token: &str) -> Answer {
    app.call(method, &format!("/auth/v1/user/identities/{path}")).token(token).send().await
}

fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    (answer.status.as_u16(), code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.into())
}

async fn sign_up(app: &App, name: &str) -> Value {
    let body = json!({ "email": format!("{name}@x.test"), "password": PASSWORD });
    app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).json(body).send().await.json()
}

async fn count(app: &App, what: &str) -> Value {
    app.database.scalar(&format!("select count(*) from {what}")).await
}

#[tokio::test]
async fn signs_in_with_apple() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let asked = leave(&app, "apple", "").await;
    assert_eq!(asked["response_mode"], "form_post");
    assert_eq!((asked["scope"].as_str(), asked["own"].as_str()), ("email name", "1"));
    assert!(!asked.contains_key("code_challenge"));
    let claims = json!({
        "iss": "https://account.apple.com", "is_private_email": "true", "email_verified": "true",
    });
    acme.vouch("ada", claims);
    let name = r#"{"name":{"firstName":"Ada","lastName":"L"}}"#;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("state", asked["state"].as_str()), ("code", "c"), ("user", name)])
        .finish();
    // From the browser, which brings no key.
    let answer = app.call("POST", "/auth/v1/callback").body(form).send().await;
    let ada = user(&app, &told(&answer)).await;
    assert_eq!(ada["email"], "ada@x.test");
    let known = json!({
        "iss": "https://account.apple.com", "sub": "ada", "provider_id": "ada", "name": "Ada L",
        "full_name": "Ada L", "email": "ada@x.test", "email_verified": true, "phone_verified": false,
        "custom_claims": { "is_private_email": "true" },
    });
    assert_eq!(ada["user_metadata"], known);
    let heard = acme.heard("/token").pop().unwrap();
    assert!(heard.ends_with("&client_id=client&client_secret=secret"), "{heard}");
    assert!(!heard.contains("code_verifier"));
    // The name is told once, and kept.
    assert_eq!(user(&app, &go(&app, "apple").await).await["user_metadata"], known);
    let nameless =
        json!({ "state": leave(&app, "apple", "").await["state"], "code": "c", "user": "{}" });
    let nameless = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(nameless.as_object().unwrap().iter().map(|(k, v)| (k, v.as_str().unwrap())))
        .finish();
    let answer = app.call("POST", "/auth/v1/callback").body(nameless).send().await;
    assert_eq!(user(&app, &told(&answer)).await["user_metadata"]["name"], "Ada L");
}

#[tokio::test]
async fn takes_id_tokens_as_each_provider_makes_them() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let sent =
        json!({ "name": "Ada", "picture": "p", "hd": "x.test", "iss": "accounts.google.com" });
    let google = json!({ "provider": "google", "id_token": acme.token("ada", sent) });
    let known = json!({
        "iss": "accounts.google.com", "sub": "ada", "provider_id": "ada", "name": "Ada",
        "full_name": "Ada", "picture": "p", "avatar_url": "p", "custom_claims": { "hd": "x.test" },
        "email": "ada@x.test", "email_verified": true, "phone_verified": false,
    });
    assert_eq!(grant(&app, google).await.json()["user"]["user_metadata"], known);

    // It does not say whether it checked, since it always does, nor hash the nonce.
    let sent =
        json!({ "name": "Bob", "email_verified": null, "nonce": "n", "aud": ["else", "phone"] });
    let facebook =
        json!({ "provider": "facebook", "id_token": acme.token("bob", sent), "nonce": "n" });
    let bob = grant(&app, facebook).await.json();
    assert_eq!(bob["user"]["user_metadata"]["email_verified"], true);
    let several = json!({ "aud": ["phone", "else"] });
    let keycloak = json!({ "provider": "keycloak", "id_token": acme.token("cat", several) });
    assert_eq!(grant(&app, keycloak).await.json()["user"]["app_metadata"]["provider"], "keycloak");

    // Those who always check may still say that this once they did not.
    for (provider, no) in
        [("apple", json!("false")), ("facebook", json!(false)), ("azure", json!(false))]
    {
        acme.describe("/v2.0", &acme.url, &[&acme.key]);
        let id_token = acme.token("eve", json!({ "email": "bob@x.test", "email_verified": no }));
        let eve = grant(&app, json!({ "provider": provider, "id_token": id_token })).await;
        assert_eq!(refusal(&eve), refused(422, "provider_email_needs_verification"), "{provider}");
    }

    let sent = json!({ "nickname": "Kim", "email": "kim@x.test", "email_verified": null });
    let kakao = json!({ "provider": "kakao", "id_token": acme.token("kim", sent) });
    let kim = grant(&app, kakao).await.json();
    let data = &kim["user"]["user_metadata"];
    assert_eq!((&data["name"], &data["email_verified"]), (&json!("Kim"), &json!(true)));
    let issuer = format!("{}/accounts/oauth2/token", acme.url);
    acme.describe("/accounts/oauth2/token", &issuer, &[&acme.key]);
    let sent = json!({ "iss": issuer, "email_verified": null });
    let snapchat = json!({ "provider": "snapchat", "id_token": acme.token("sam", sent) });
    let sam = grant(&app, snapchat).await.json();
    assert_eq!(sam["user"]["user_metadata"]["email_verified"], true);
    for (more, sub) in [(json!({}), "vic"), (json!({ "global_user_id": "g" }), "global_user_id:g")]
    {
        let mut sent = json!({ "user_email": format!("{}@x.test", sub.len()), "user_name": "Vic" });
        sent.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let id_token = acme.token("vic", sent);
        let vercel = json!({ "provider": "vercel_marketplace", "id_token": id_token });
        let vic = grant(&app, vercel).await.json();
        assert_eq!(vic["user"]["user_metadata"]["sub"], sub);
    }
    let sent = json!({ "user_email": "3@x.test", "user_email_verified": false });
    let vercel = json!({ "provider": "vercel_marketplace", "id_token": acme.token("o", sent) });
    let needs = refused(422, "provider_email_needs_verification");
    assert_eq!(refusal(&grant(&app, vercel).await), needs);

    // It takes the secret in one way, and does not say in which.
    acme.vouch(
        "lin",
        json!({ "given_name": "Lin", "family_name": "Li", "email_verified": "true" }),
    );
    let lin = user(&app, &go(&app, "linkedin_oidc").await).await;
    assert_eq!(lin["user_metadata"]["name"], "Lin Li");
    assert!(acme.heard("/token").pop().unwrap().contains("client_secret=secret"));

    let github = json!({ "provider": "github", "id_token": acme.token("ada", json!({})) });
    assert_eq!(refusal(&grant(&app, github).await), refused(400, "validation_failed"));
}

#[tokio::test]
async fn takes_only_tokens_of_an_azure_tenant() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let from = |tenant: &str| format!("{}/{tenant}/v2.0", acme.url);
    acme.describe("/v2.0", &from("{tenantid}"), &[&acme.key]);
    let token =
        |claims: Value| json!({ "provider": "azure", "id_token": acme.token("ada", claims) });
    let good =
        json!({ "iss": from(TENANT), "tid": TENANT, "name": "Ada", "preferred_username": "a" });
    let ada = grant(&app, token(good)).await.json();
    let known = json!({
        "iss": from(TENANT), "sub": "ada", "provider_id": "ada", "full_name": "Ada",
        "preferred_username": "a", "email": "ada@x.test", "email_verified": true, "phone_verified": false,
        "custom_claims": { "tid": TENANT, "email": "ada@x.test", "email_verified": true },
    });
    assert_eq!(ada["user"]["user_metadata"], known);
    for bad in [
        json!({ "iss": from(TENANT) }),
        json!({ "iss": from(TENANT), "tid": "00000000-0000-4000-8000-000000000000" }),
        json!({ "iss": from("{tenantid}"), "tid": "{tenantid}" }),
    ] {
        assert_eq!(grant(&app, token(bad)).await.json()["error_description"], "Bad ID token");
    }
    // Its administrator can give anyone any address.
    let doubtful = json!({
        "iss": from(TENANT), "tid": TENANT, "sub": "eve", "xms_edov": false,
    });
    let doubtful = grant(&app, token(doubtful)).await;
    assert_eq!(refusal(&doubtful), refused(422, "provider_email_needs_verification"));
}

#[tokio::test]
async fn takes_no_key_of_another_tenant() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let from = |tenant: &str| format!("{}/{tenant}/v2.0", acme.url);
    acme.describe("/v2.0", &from("{tenantid}"), &[]);
    let mut key = acme.key.public();
    key["issuer"] = json!(from("9188040d-6c67-4c5b-b112-36a304b66dad"));
    acme.say("/keys", json!({ "keys": [key] }));
    let claims = json!({ "iss": from(TENANT), "tid": TENANT });
    let token = json!({ "provider": "azure", "id_token": acme.token("ada", claims) });
    assert_eq!(grant(&app, token).await.json()["error_description"], "Bad ID token");
}

#[tokio::test]
async fn takes_no_token_signed_with_what_everyone_knows() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let shared = "c2hhcmVkIHdpdGggZXZlcnlvbmU";
    acme.say("/keys", json!({ "keys": [{ "kty": "oct", "kid": "one", "k": shared }] }));
    let header = Header { kid: Some("one".into()), ..Header::new(Algorithm::HS256) };
    let key = EncodingKey::from_secret(b"shared with everyone");
    let forged = encode(&header, &acme.claims("ada", json!({})), &key).unwrap();
    let answer = grant(&app, json!({ "provider": "google", "id_token": forged })).await;
    assert_eq!(answer.json()["error_description"], "Bad ID token");
}

async fn pass(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

/// Takes connections and never answers. Tells how many.
async fn silent() -> (String, Arc<Mutex<Vec<TcpStream>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let open = Arc::<Mutex<Vec<TcpStream>>>::default();
    let kept = open.clone();
    tokio::spawn(async move {
        while let Ok((line, _)) = listener.accept().await {
            kept.lock().unwrap().push(line);
        }
    });
    (url, open)
}

#[tokio::test]
async fn learns_a_new_key_but_not_at_every_token() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let new = Key::new("two");
    let with = async |key: &Key| {
        let id_token = key.sign(&acme.claims("ada", json!({})));
        grant(&app, json!({ "provider": "custom:acme", "id_token": id_token })).await
    };
    assert_eq!(with(&acme.key).await.status, StatusCode::OK);
    acme.describe("", &acme.url, &[&acme.key, &new]);
    assert_eq!(with(&new).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(acme.heard("/keys").len(), 1);
    pass(61).await;
    assert_eq!(with(&new).await.status, StatusCode::OK);
    assert_eq!(acme.heard("/keys").len(), 2);
    // One it no longer has, whoever was the last to ask.
    acme.describe("", &acme.url, &[&new]);
    pass(3601).await;
    assert_eq!(with(&acme.key).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(with(&new).await.status, StatusCode::OK);
    assert_eq!(acme.heard("/keys").len(), 3);
    // While it does not answer, what is known goes on; only the first one waits to find out.
    let about = "/.well-known/openid-configuration";
    acme.said.lock().unwrap().remove(about);
    pass(3601).await;
    assert_eq!(with(&new).await.status, StatusCode::OK);
    let (url, _open) = silent().await;
    let location = json!({ "issuer": acme.url, "jwks_uri": format!("{url}/keys") });
    acme.say(about, location);
    pass(11).await;
    let quick = tokio::time::timeout(Duration::from_secs(5), with(&new)).await;
    assert_eq!(quick.unwrap().status, StatusCode::OK);
}

#[tokio::test]
async fn keeps_nobody_waiting_for_a_provider_that_does_not_answer() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let (url, open) = silent().await;
    let about = "/.well-known/openid-configuration";
    let mut said = acme.said.lock().unwrap()[about].clone();
    let token = |key: &Key| json!({ "provider": "google", "id_token": key.sign(&acme.claims("ada", json!({}))) });
    assert_eq!(grant(&app, token(&acme.key)).await.status, StatusCode::OK);
    pass(61).await;
    said["jwks_uri"] = json!(format!("{url}/keys"));
    acme.say(about, said);
    let forged = Key::new("nobody's");
    let quick = async {
        while open.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Those whose key is known, and those who come through the browser, go on.
        assert_eq!(grant(&app, token(&acme.key)).await.status, StatusCode::OK);
        leave(&app, "google", "").await;
        leave(&app, "github", "").await.len()
    };
    let one = async || grant(&app, token(&forged)).await;
    tokio::select! {
        _ = async { tokio::join!(one(), one(), one()) } => panic!("they have nothing to go by"),
        _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("others waited too"),
        _ = quick => {}
    }
    // One asked for the three.
    assert_eq!(open.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn asks_no_more_than_now_and_then_when_it_fails() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let about = "/.well-known/openid-configuration";
    let known = acme.said.lock().unwrap()[about].clone();
    let go = async || app.call("GET", "/auth/v1/authorize?provider=google").send().await.status;
    // Nothing is known yet, so everybody hears that it failed; it is asked again soon.
    acme.said.lock().unwrap().remove(about);
    for _ in 0..3 {
        assert_eq!(go().await, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(acme.heard(about).len(), 1);
    acme.say(about, known);
    assert_eq!(go().await, StatusCode::INTERNAL_SERVER_ERROR);
    pass(11).await;
    assert_eq!(go().await, StatusCode::FOUND);

    // Tokens with a key nobody has.
    pass(61).await;
    let known = acme.said.lock().unwrap().remove(about).unwrap();
    let id_token = Key::new("nobody's").sign(&acme.claims("ada", json!({})));
    for _ in 0..5 {
        let answer = grant(&app, json!({ "provider": "google", "id_token": id_token })).await;
        assert_eq!(answer.json()["msg"], "Could not reach google");
    }
    assert_eq!(acme.heard(about).len(), 3);
    // What was known lasts a while longer, but not for good.
    pass(3600).await;
    assert_eq!(go().await, StatusCode::FOUND);
    pass(24 * 3600).await;
    assert_eq!(go().await, StatusCode::INTERNAL_SERVER_ERROR);
    acme.say(about, known);
    pass(11).await;
    assert_eq!(go().await, StatusCode::FOUND);
}

#[tokio::test]
async fn says_when_a_provider_cannot_be_asked() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ask = async || app.call("GET", "/auth/v1/authorize?provider=google").send().await;
    let asked = "/.well-known/openid-configuration";
    acme.describe("", "https://else.test", &[&acme.key]);
    let other = acme.said.lock().unwrap()[asked].clone();
    for wrong in [other, json!({ "issuer": acme.url }), json!(1)] {
        acme.say(asked, wrong);
        let answer = ask().await;
        assert_eq!(refusal(&answer), refused(500, "unexpected_failure"));
        assert_eq!(answer.json()["msg"], "Could not reach google");
        pass(11).await;
    }
    let token = json!({ "provider": "google", "id_token": acme.token("ada", json!({})) });
    assert_eq!(refusal(&grant(&app, token).await), refused(500, "unexpected_failure"));

    acme.describe("", &acme.url, &[&acme.key]);
    pass(11).await;
    acme.say("/token", json!({ "error": "bad_verification_code" }));
    let message = |told: Pairs| told["error_description"].clone();
    assert_eq!(message(go(&app, "google").await), "Unable to exchange external code");
    acme.say("/token", json!({ "access_token": "a" }));
    let lost = "Error getting user profile from external provider";
    assert_eq!(message(go(&app, "google").await), lost);
    assert_eq!(message(go(&app, "gitlab").await), "Unable to exchange external code");
    acme.say("/protocol/openid-connect/userinfo", json!({ "name": "nobody" }));
    acme.say("/protocol/openid-connect/token", json!({ "access_token": "a" }));
    assert_eq!(message(go(&app, "keycloak").await), lost);
    acme.say("/login/oauth/access_token", json!({ "access_token": "a" }));
    acme.say("/api/v3/user", json!("x".repeat(1024 * 1024)));
    assert_eq!(message(go(&app, "github").await), lost);
}

#[tokio::test]
async fn shows_a_face_for_everyone_on_discord() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    acme.say("/api/oauth2/token", json!({ "access_token": "a" }));
    for (avatar, shown) in [(json!(null), "embed/avatars/2.png"), (json!("b"), "avatars/7/b.png")] {
        let person = json!({
            "id": "7", "username": "ada", "discriminator": "0007", "avatar": avatar,
            "email": "ada@x.test", "verified": true,
        });
        acme.say("/api/users/@me", person);
        let ada = user(&app, &go(&app, "discord").await).await;
        let shown = format!("https://cdn.discordapp.com/{shown}");
        assert_eq!(ada["user_metadata"]["avatar_url"], shown);
    }
}

#[tokio::test]
async fn trusts_no_address_that_nobody_checked() {
    let acme = Acme::open().await;
    // Without mail, whoever signs up with an address has it.
    let app = app(&acme, |config| config.enable_anonymous = true).await;
    let thief = sign_up(&app, "ada").await;
    acme.vouch("ada", json!({}));
    let ada = go(&app, "google").await;
    assert_eq!(ada["error_code"], "email_exists");
    let message =
        "There is an account with this email address already. Sign in to it to link google";
    assert_eq!(ada["error_description"], message);
    acme.vouch("ada", json!({ "email_verified": false }));
    assert_eq!(go(&app, "google").await["error_code"], "provider_email_needs_verification");
    assert_eq!(count(&app, "auth.users").await, 1);
    assert_eq!(count(&app, "auth.identities where provider <> 'email'").await, 0);

    // The one the provider checked is as good at the next provider; one it did not is not.
    acme.vouch("bob", json!({}));
    let bob = user(&app, &go(&app, "google").await).await;
    assert_eq!(user(&app, &go(&app, "apple").await).await["id"], bob["id"]);
    acme.vouch("cat", json!({ "email_verified": false }));
    let cat = user(&app, &go(&app, "google").await).await;
    assert_eq!(
        (&cat["email"], cat["email_confirmed_at"].is_string()),
        (&json!("cat@x.test"), true)
    );
    acme.vouch("cat", json!({}));
    assert_eq!(go(&app, "apple").await["error_code"], "email_exists");
    assert_eq!(thief["user"]["email"], "ada@x.test");

    // Nor a guest, who takes one just as easily.
    let guest = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).json(json!({}));
    let guest = guest.send().await.json();
    let token = guest["access_token"].as_str().unwrap();
    let taken = json!({ "email": "dan@x.test", "password": PASSWORD });
    let taken = app.call("PUT", "/auth/v1/user").token(token).json(taken).send().await.json();
    assert_eq!((&taken["email"], &taken["is_anonymous"]), (&json!("dan@x.test"), &json!(false)));
    acme.vouch("dan", json!({}));
    assert_eq!(go(&app, "google").await["error_code"], "email_exists");

    // Nobody has used one that waits to be confirmed.
    app.database.run("update auth.users set email_confirmed_at = null").await;
    acme.vouch("ada", json!({}));
    let ada = user(&app, &go(&app, "google").await).await;
    assert_eq!(ada["app_metadata"]["providers"], json!(["google"]));
}

#[tokio::test]
async fn takes_an_account_whose_address_was_shown_by_another_provider() {
    let acme = Acme::open().await;
    let app = app(&acme, |config| config.enable_signup = false).await;
    let ada = app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    // Nobody but an administrator made it, so the address is as they say.
    acme.vouch("ada", json!({}));
    assert_eq!(user(&app, &go(&app, "google").await).await["id"], json!(ada.id));
    // They still have the address at google once their account has another.
    app.database.run("update auth.users set email = 'new@x.test'").await;
    assert_eq!(user(&app, &go(&app, "apple").await).await["id"], json!(ada.id));
    // And who they are there, whatever address that is.
    acme.vouch("ada", json!({ "email": "else@x.test" }));
    let same = user(&app, &go(&app, "apple").await).await;
    assert_eq!((&same["id"], &same["email"]), (&json!(ada.id), &json!("new@x.test")));
    app.database.run("update auth.users set deleted_at = now()").await;
    assert_eq!(go(&app, "apple").await["error_code"], "user_not_found");
}

/// Whatever the settings are today, they do not say how an account came to be confirmed.
#[tokio::test]
async fn asks_who_said_that_an_address_is_theirs() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mut mail = Mail::new(&url, "a@x.test").unwrap();
    mail.frequency = 0;
    let acme = Acme::open().await;
    let app = app(&acme, |config| config.mail = Some(mail)).await;
    let link = async |email: &str| {
        let call = app.call("POST", "/auth/v1/recover").key(PUBLISHABLE_KEY);
        call.json(json!({ "email": email })).send().await;
        user(&app, &told(&app.call("GET", &sink.link()).send().await)).await
    };
    let admin = async |id: &Value, body: Value| {
        let path = format!("/auth/v1/admin/users/{}", id.as_str().unwrap());
        app.call("PUT", &path).key(SECRET_KEY).json(body).send().await.status
    };
    for name in ["ada", "bob", "cat"] {
        sign_up(&app, name).await;
    }
    // As if there had been no mail.
    app.database.run("update auth.users set email_confirmed_at = now()").await;
    app.database.run("delete from auth.identities where email = 'cat@x.test'").await;
    for name in ["ada", "cat"] {
        acme.vouch(name, json!({}));
        assert_eq!(go(&app, "google").await["error_code"], "email_exists");
        let known = link(&format!("{name}@x.test")).await;
        assert_eq!(user(&app, &go(&app, "google").await).await["id"], known["id"]);
    }
    acme.vouch("bob", json!({}));
    assert_eq!(go(&app, "google").await["error_code"], "email_exists");
    let bob = "select id::text from auth.users where email = 'bob@x.test'";
    let bob = app.database.scalar(bob).await;
    assert_eq!(admin(&bob, json!({ "email_confirm": true })).await, StatusCode::OK);
    assert_eq!(user(&app, &go(&app, "google").await).await["id"], bob);
    // Nobody confirms an address that is not there.
    app.database
        .run("insert into auth.users (id, is_anonymous) values (gen_random_uuid(), true)")
        .await;
    let guest = app.database.scalar("select id::text from auth.users where is_anonymous").await;
    assert_eq!(admin(&guest, json!({ "email_confirm": true })).await, StatusCode::OK);
    assert_eq!(count(&app, "auth.identities where email = '' or email is null").await, 0);
}

#[tokio::test]
async fn finds_an_account_without_reading_them_all() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    app.database
        .run(
            "insert into auth.users (id, email, email_confirmed_at)
               select gen_random_uuid(), n || '@many.test', now() from generate_series(1, 20000) n;
             insert into auth.identities (provider_id, user_id, provider, identity_data)
               select id::text, id, 'email', jsonb_build_object('email', email) from auth.users;
             analyze auth.users; analyze auth.identities",
        )
        .await;
    app.database.run("select pg_stat_reset()").await;
    acme.vouch("ada", json!({}));
    user(&app, &go(&app, "google").await).await;
    let read = "select coalesce(sum(seq_tup_read), 0)::int8 from pg_stat_user_tables
                where schemaname = 'auth' and relname in ('users', 'identities')";
    // The server's connections tell what they read once they are idle for a second.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    user(&app, &go(&app, "google").await).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(app.database.scalar(read).await.as_i64().unwrap() < 20_000);
}

#[tokio::test]
async fn hands_a_waiting_account_to_whoever_has_its_address() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let mut mail = Mail::new(&url, "a@x.test").unwrap();
    mail.frequency = 0;
    let acme = Acme::open().await;
    let app = app(&acme, |config| config.mail = Some(mail)).await;
    sign_up(&app, "ada").await;
    let link = sink.link();
    acme.vouch("ada", json!({ "email_verified": false }));
    // The account is somebody's who signed up with a password, and stays theirs until shown otherwise.
    assert_eq!(go(&app, "google").await["error_code"], "provider_email_needs_verification");
    acme.vouch("ada", json!({}));
    app.database
        .run("insert into auth.webauthn_credentials (user_id, credential_id, public_key) select id, 'a', 'k' from auth.users")
        .await;
    let ada = user(&app, &go(&app, "google").await).await;
    assert_eq!(ada["app_metadata"], json!({ "provider": "google", "providers": ["google"] }));
    assert_eq!(count(&app, "auth.webauthn_credentials").await, 0);
    let left = "auth.users where encrypted_password <> '' or raw_user_meta_data->>'sub' <> 'ada'";
    assert_eq!(count(&app, left).await, 0);
    assert_eq!(told(&app.call("GET", &link).send().await)["error_code"], "otp_expired");

    // Somebody new gets a mail, and is not there if it does not go.
    acme.vouch("bob", json!({ "email_verified": false }));
    for _ in 0..2 {
        assert_eq!(go(&app, "google").await["error_code"], "provider_email_needs_verification");
        assert!(sink.all().pop().unwrap().contains("bob@x.test"));
    }
    let opened = told(&app.call("GET", &sink.link()).send().await);
    assert_eq!(user(&app, &opened).await["identities"][0]["identity_data"]["email_verified"], true);
    assert_eq!(user(&app, &go(&app, "google").await).await["email"], "bob@x.test");
    acme.vouch("refused", json!({ "email_verified": false }));
    assert_eq!(go(&app, "google").await["error_description"], "Error sending confirmation email");
    assert_eq!(count(&app, "auth.users where email = 'refused@x.test'").await, 0);

    app.database
        .run(
            "update auth.users set email_confirmed_at = null, email = 'z@x.test'
                      where email = 'bob@x.test'",
        )
        .await;
    acme.vouch("bob", json!({ "email": "bob@x.test" }));
    // Still waits for the address the account has by now.
    assert_eq!(go(&app, "google").await["error_code"], "provider_email_needs_verification");
    assert!(sink.all().pop().unwrap().contains("z@x.test"));
}

#[tokio::test]
async fn admits_people_without_an_address_where_that_is_allowed() {
    let acme = Acme::open().await;
    let optional = providers(&acme.url, &[("GOOGLE_EMAIL_OPTIONAL", "true")]);
    let app = app(&acme, |config| {
        config.oauth_providers = optional;
        config.enable_anonymous = true;
    })
    .await;
    let guest = async || {
        let call = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY);
        call.json(json!({})).send().await.json()["access_token"].as_str().unwrap().to_owned()
    };
    let link = async |provider: &str, token: &str| {
        let answer = ask(&app, "GET", &format!("authorize?provider={provider}"), token).await;
        back(&app, &told(&answer)["state"]).await
    };
    acme.vouch("ada", json!({ "email": null }));
    let ada = user(&app, &go(&app, "google").await).await;
    assert_eq!((&ada["email"], &ada["is_anonymous"]), (&json!(""), &json!(false)));
    assert_eq!(ada["app_metadata"]["provider"], "google");
    let message = "Error getting user email from external provider";
    assert_eq!(go(&app, "apple").await["error_description"], message);
    assert_eq!(link("apple", &guest().await).await["error_description"], message);

    acme.vouch("bob", json!({ "email": null }));
    let bob = user(&app, &link("google", &guest().await).await).await;
    assert_eq!((&bob["email"], &bob["is_anonymous"]), (&json!(""), &json!(false)));
    acme.vouch("cat", json!({ "email_verified": false }));
    let cat = user(&app, &link("google", &guest().await).await).await;
    assert_eq!(
        (&cat["email"], cat["email_confirmed_at"].is_string()),
        (&json!("cat@x.test"), true)
    );
    acme.vouch("dan", json!({ "email": "cat@x.test" }));
    assert_eq!(link("google", &guest().await).await["error_code"], "email_exists");
}

#[tokio::test]
async fn links_only_what_a_guest_can_show() {
    let sink = Sink::default();
    let url = format!("smtp://{}?tls=none", sink.listen().await);
    let acme = Acme::open().await;
    let app = app(&acme, |config| {
        config.mail = Some(Mail::new(&url, "a@x.test").unwrap());
        config.enable_anonymous = true;
    })
    .await;
    let call = app.call("POST", "/auth/v1/signup").key(PUBLISHABLE_KEY).json(json!({}));
    let guest = call.send().await.json();
    let guest = guest["access_token"].as_str().unwrap();
    let asked = told(&ask(&app, "GET", "authorize?provider=google", guest).await);
    acme.vouch("ada", json!({ "email_verified": false }));
    let refused = back(&app, &asked["state"]).await;
    assert_eq!(refused["error_code"], "provider_email_needs_verification");
    assert_eq!(count(&app, "auth.identities").await, 0);
}

#[tokio::test]
async fn ends_a_link_that_its_user_may_not_have_begun() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let id = ada["user"]["id"].as_str().unwrap();
    let token = ada["access_token"].as_str().unwrap();
    let begin =
        async || told(&ask(&app, "GET", "authorize?provider=google", token).await)["state"].clone();
    acme.vouch("thief", json!({}));
    let state = begin().await;
    let update = async |body: Value| {
        let path = format!("/auth/v1/admin/users/{id}");
        app.call("PUT", &path).key(SECRET_KEY).json(body).send().await
    };
    update(json!({ "ban_duration": "1h" })).await;
    let refused = back(&app, &state).await;
    assert_eq!(
        (refused["error"].as_str(), refused["error_code"].as_str()),
        ("access_denied", "user_banned")
    );
    update(json!({ "ban_duration": "none" })).await;
    let state = begin().await;
    update(json!({ "password": "another long password" })).await;
    assert_eq!(back(&app, &state).await["error_code"], "bad_oauth_state");
    assert_eq!(count(&app, "auth.identities where provider = 'google'").await, 0);
}

#[tokio::test]
async fn ends_a_link_under_way_when_the_password_changes() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let token = ada["access_token"].as_str().unwrap();
    acme.vouch("thief", json!({}));
    for code in ["", "&code_challenge_method=plain&code_challenge="] {
        let challenge = if code.is_empty() { String::new() } else { "a".repeat(43) };
        let asked = format!("authorize?provider=google{code}{challenge}");
        let state = told(&ask(&app, "GET", &asked, token).await)["state"].clone();
        // As the new password does, once the browser is back and before the account is written to.
        app.database
            .run(
                "create or replace function auth.meanwhile() returns trigger language plpgsql as
                   $$ begin delete from auth.flow_state; return new; end $$;
                 create or replace trigger meanwhile before insert on auth.identities
                   for each row execute function auth.meanwhile()",
            )
            .await;
        assert_eq!(back(&app, &state).await["error_code"], "bad_oauth_state");
        assert_eq!(count(&app, "auth.identities where provider = 'google'").await, 0);
    }
    let state = told(&ask(&app, "GET", "authorize?provider=google", token).await)["state"].clone();
    app.database
        .run("alter table auth.flow_state disable trigger all; delete from auth.users")
        .await;
    assert_eq!(back(&app, &state).await["error_code"], "user_not_found");
}

#[tokio::test]
async fn begins_no_link_for_a_session_that_ends_meanwhile() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let token = ada["access_token"].as_str().unwrap();
    let id_token = acme.token("bob", json!({}));
    let mut owner = PgConnection::connect(&app.database.admin_url).await.unwrap();
    for (change, expected) in [
        (
            "insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at)
             select gen_random_uuid(), id, 'totp', 'verified', now(), now() from auth.users",
            refused(401, "insufficient_aal"),
        ),
        ("delete from auth.sessions", refused(403, "session_not_found")),
    ] {
        let begin = async || refusal(&ask(&app, "GET", "authorize?provider=google", token).await);
        let show = async || {
            let call = app.call("POST", "/auth/v1/token?grant_type=id_token").token(token);
            let body = json!({ "provider": "google", "id_token": id_token, "link_identity": true });
            refusal(&call.json(body).send().await)
        };
        // As a new password does, holding the account until it is written.
        sqlx::raw_sql("begin; select from auth.users for update").execute(&mut owner).await.unwrap();
        let ending = async {
            app.database.waited_for(2).await;
            sqlx::raw_sql(change).execute(&mut owner).await.unwrap();
            sqlx::raw_sql("commit").execute(&mut owner).await.unwrap();
        };
        let (begun, shown, ()) = tokio::join!(begin(), show(), ending);
        assert_eq!((&begun, &shown), (&expected, &expected));
        app.database.run("delete from auth.mfa_factors").await;
    }
    assert_eq!(count(&app, "auth.flow_state").await, 0);
    assert_eq!(count(&app, "auth.identities where provider = 'google'").await, 0);
}

#[tokio::test]
async fn asks_for_the_second_factor_before_changing_identities() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let token = ada["access_token"].as_str().unwrap();
    app.database
        .run(
            "insert into auth.mfa_factors (id, user_id, factor_type, status, created_at, updated_at)
             select gen_random_uuid(), id, 'totp', 'verified', now(), now() from auth.users",
        )
        .await;
    let one = "00000000-0000-4000-8000-000000000000";
    for (method, path) in [("GET", "authorize?provider=google"), ("DELETE", one)] {
        assert_eq!(
            refusal(&ask(&app, method, path, token).await),
            refused(401, "insufficient_aal")
        );
    }
    let call = app.call("POST", "/auth/v1/token?grant_type=id_token").token(token);
    let id_token = acme.token("bob", json!({}));
    let body = json!({ "provider": "google", "id_token": id_token, "link_identity": true });
    assert_eq!(refusal(&call.json(body).send().await), refused(401, "insufficient_aal"));
}

#[tokio::test]
async fn keeps_an_account_an_address() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let token = ada["access_token"].as_str().unwrap();
    let asked = told(&ask(&app, "GET", "authorize?provider=google", token).await);
    acme.vouch("ada", json!({ "email": "other@x.test", "email_verified": false }));
    assert!(back(&app, &asked["state"]).await.contains_key("access_token"));
    assert_eq!(refusal(&ask(&app, "DELETE", "x", token).await), refused(404, "validation_failed"));
    let own = "select id::text from auth.identities where provider = 'email'";
    let own = app.database.scalar(own).await;
    // Nobody showed that the other address is theirs.
    let answer = ask(&app, "DELETE", own.as_str().unwrap(), token).await;
    assert_eq!(refusal(&answer), refused(422, "email_conflict_identity_not_deletable"));
    assert_eq!(count(&app, "auth.identities").await, 2);
}

#[tokio::test]
async fn takes_each_answer_once_and_in_time() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    acme.vouch("ada", json!({}));
    let state = leave(&app, "google", "").await["state"].clone();
    let both = tokio::join!(back(&app, &state), back(&app, &state));
    let failed = [both.0, both.1].map(|told| told.get("error_code").cloned());
    assert_eq!(failed.iter().flatten().count(), 1, "{failed:?}");
    assert_eq!((count(&app, "auth.sessions").await, acme.heard("/token").len()), (json!(1), 1));

    // Two at once for somebody new.
    acme.vouch("bob", json!({}));
    let (one, two) = (leave(&app, "google", "").await, leave(&app, "google", "").await);
    let both = tokio::join!(back(&app, &one["state"]), back(&app, &two["state"]));
    assert_eq!(user(&app, &both.0).await["id"], user(&app, &both.1).await["id"]);

    let challenge = format!("&code_challenge_method=s256&code_challenge={}", "a".repeat(43));
    let state = leave(&app, "google", &challenge).await["state"].clone();
    assert!(back(&app, &state).await.contains_key("code"));
    assert_eq!(back(&app, &state).await["error_code"], "flow_state_already_used");
    let state = leave(&app, "google", "").await["state"].clone();
    let age = |minutes: u32| {
        format!(
            "update auth.flow_state set created_at = now() - interval '{minutes} minutes', referrer = null"
        )
    };
    app.database.run(&age(6)).await;
    let late = back(&app, &state).await;
    assert_eq!(late["error_description"], "OAuth state has expired");
    app.database.run(&age(16)).await;
    leave(&app, "google", "").await;
    assert_eq!(count(&app, "auth.flow_state").await, 1);
}

#[tokio::test]
async fn sends_a_browser_only_where_it_may_go() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    acme.vouch("ada", json!({}));
    let asked =
        leave(&app, "google", "&redirect_to=https://evil.test&STATE=x&hl=en&scopes=a,b+email")
            .await;
    assert_eq!((asked["scope"].as_str(), asked["hl"].as_str()), ("openid email profile a b", "en"));
    assert!(!asked.contains_key("STATE") && !asked.contains_key("redirect_to"));
    let path = format!("/auth/v1/callback?state={}&code=c", asked["state"]);
    let answer = app.call("GET", &path).send().await;
    assert!(answer.header("location").starts_with("http://localhost:3000#access_token="));

    for (path, code) in [
        (
            "authorize?provider=google&code_challenge=short&code_challenge_method=s256",
            "validation_failed",
        ),
        ("authorize?provider=google&invite_token=x", "user_not_found"),
    ] {
        let answer = app.call("GET", &format!("/auth/v1/{path}")).send().await;
        assert_eq!(refusal(&answer).1, code);
    }
    let settings = app.call("GET", "/auth/v1/settings").key(PUBLISHABLE_KEY).send().await.json();
    let external = &settings["external"];
    assert_eq!((&external["custom:acme"], &external["zoom"]), (&json!(true), &json!(true)));
    assert_eq!(leave(&app, "custom:acme", "&scopes=email").await["scope"], "openid email");
    assert_eq!(
        leave(&app, "workos", "&workos_provider=GoogleOAuth").await["provider"],
        "GoogleOAuth"
    );
    let path = "/auth/v1/authorize?provider=google&scope=openid&prompt=x&prompt=y&scopes=more";
    let answer = app.call("GET", path).send().await;
    let address = answer.header("location");
    assert_eq!((address.matches("scope=").count(), address.matches("prompt=").count()), (1, 1));
    assert!(address.contains("scope=openid&") && address.contains("prompt=x"));
}

#[tokio::test]
async fn accepts_an_invitation() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let invite = async |email: &str| {
        let body = json!({ "type": "invite", "email": email, "data": { "team": "a" } });
        let call = app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY).json(body);
        let made = call.send().await.json();
        let token = format!("&invite_token={}", made["hashed_token"].as_str().unwrap());
        (made["id"].clone(), leave(&app, "google", &token).await["state"].clone(), token)
    };
    acme.vouch("ada", json!({}));
    let member = user(&app, &go(&app, "google").await).await;

    // Hers already, though she has been invited at another of her addresses.
    let (_, state, _) = invite("eve@x.test").await;
    acme.vouch("ada", json!({ "email": "eve@x.test" }));
    assert_eq!(back(&app, &state).await["error_code"], "identity_already_exists");

    let (id, state, token) = invite("bob@x.test").await;
    acme.vouch("bob", json!({ "email": "else@x.test" }));
    assert_eq!(back(&app, &state).await["error_code"], "validation_failed");
    let state = leave(&app, "google", &token).await["state"].clone();
    let late = leave(&app, "google", &token).await["state"].clone();
    acme.vouch("bob", json!({ "email_verified": false }));
    let bob = user(&app, &back(&app, &state).await).await;
    assert_eq!((&bob["id"], &bob["user_metadata"]["team"]), (&id, &json!(null)));
    assert_ne!(bob["id"], member["id"]);
    assert!(bob["email_confirmed_at"].is_string());
    // The mail showed it, though the provider does not.
    let shown = [&bob["user_metadata"], &bob["identities"][0]["identity_data"]];
    assert!(shown.iter().all(|claims| claims["email_verified"] == true));

    let (id, state, _) = invite("cat@x.test").await;
    let phone = "update auth.users set phone = '15550001', phone_confirmed_at = now() where id =";
    app.database.run(&format!("{phone} '{}'", id.as_str().unwrap())).await;
    acme.vouch("cat", json!({}));
    let cat = user(&app, &back(&app, &state).await).await;
    assert!(cat["email_confirmed_at"].is_string() && cat["phone"] == "15550001");
    let noted = "select payload->'traits'->>'provider' from auth.audit_log_entries
                 where payload->>'action' = 'invite_accepted' limit 1";
    assert_eq!(app.database.scalar(noted).await, "google");
    assert_eq!(back(&app, &late).await["error_code"], "invite_not_found");
}

#[tokio::test]
async fn slows_down_guessing_an_invitation() {
    let acme = Acme::open().await;
    let app = app(&acme, |config| config.auth_rules.verify_rate_limit = Some(1)).await;
    let guess = async || {
        let path = "/auth/v1/authorize?provider=google&invite_token=x";
        app.call("GET", path).header("x-forwarded-for", "10.0.0.1").send().await.status.as_u16()
    };
    assert_eq!((guess().await, guess().await), (404, 429));
    assert_eq!(leave(&app, "google", "").await["client_id"], "client");
}

#[test]
fn reads_providers() {
    let read = |vars: &[(&str, &str)]| {
        let vars: HashMap<_, _> = vars.iter().copied().collect();
        let look = |name: &str| {
            vars.get(name.strip_prefix("UMBER_OAUTH_")?).map(|value| (*value).to_owned())
        };
        OAuthProviders::from_vars(look).map(|_| ()).map_err(|error| error.to_string())
    };
    assert_eq!(read(&[]), Ok(()));
    let github =
        [("PROVIDERS", "github"), ("GITHUB_CLIENT_ID", "a"), ("GITHUB_CLIENT_SECRET", "b")];
    assert_eq!(read(&github), Ok(()));
    let with = |more: (&'static str, &'static str)| {
        let mut vars = github.to_vec();
        vars.push(more);
        read(&vars).unwrap_err()
    };
    let unknown = format!("entry 1: want one of {} or custom:<name>", NAMES.join(", "));
    for (error, expected) in [
        (
            read(&[("PROVIDERS", "github")]).unwrap_err(),
            "github needs UMBER_OAUTH_GITHUB_CLIENT_ID",
        ),
        (read(&github[..2]).unwrap_err(), "github needs UMBER_OAUTH_GITHUB_CLIENT_SECRET"),
        (
            read(&[("PROVIDERS", "custom:my-own")]).unwrap_err(),
            "custom:my-own needs UMBER_OAUTH_CUSTOM_MY_OWN_URL",
        ),
        (read(&[("PROVIDERS", "myspace")]).unwrap_err(), &unknown),
        (read(&[("PROVIDERS", "custom:")]).unwrap_err(), &unknown),
        (
            with(("GITHUB_URL", "github.example")),
            "UMBER_OAUTH_GITHUB_URL: want an http or https URL",
        ),
        (
            with(("GITHUB_EMAIL_OPTIONAL", "maybe")),
            "UMBER_OAUTH_GITHUB_EMAIL_OPTIONAL: provided string was not `true` or `false`",
        ),
        (with(("GITHUB_CLIENT_ID", ",")), "UMBER_OAUTH_GITHUB_CLIENT_ID: want at least one"),
        (with(("PROVIDERS", "github,github")), "github is there twice"),
    ] {
        assert_eq!(error, format!("UMBER_OAUTH_PROVIDERS: {expected}"));
    }
}

#[tokio::test]
async fn knows_people_as_each_provider_describes_them() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let tokens = json!({ "access_token": "a", "refresh_token": "for later" });
    for path in [
        "/login/oauth/access_token",
        "/oauth/token",
        "/oauth/access_token",
        "/protocol/openid-connect/token",
    ] {
        acme.say(path, tokens.clone());
    }
    acme.say("/api/v3/user", json!({ "id": 1, "login": "ada", "name": null, "avatar_url": "p" }));
    let emails = json!([
        { "email": "not an address", "verified": true, "primary": false },
        { "email": "Ada@X.test", "verified": true, "primary": true },
        { "email": "old@x.test", "verified": false, "primary": false },
    ]);
    acme.say("/api/v3/user/emails", emails);
    let bob = json!({ "id": 2, "name": "Bob", "email": "bob@x.test", "confirmed_at": null, "avatar_url": "p" });
    acme.say("/api/v4/user", bob);
    let cat = json!({ "id": "3", "name": "Cat", "first_name": "C", "last_name": "At", "email": "cat@x.test" });
    acme.say("/me", cat);
    let dan = json!({ "sub": "4", "name": "Dan", "email": "dan@x.test", "email_verified": true, "groups": [] });
    acme.say("/protocol/openid-connect/userinfo", dan);
    for (provider, email, verified, claim, value) in [
        ("github", "ada@x.test", true, "user_name", json!("ada")),
        ("gitlab", "bob@x.test", false, "picture", json!("p")),
        ("facebook", "cat@x.test", true, "full_name", json!("C At")),
        ("keycloak", "dan@x.test", true, "custom_claims", json!({ "groups": [] })),
    ] {
        let told = go(&app, provider).await;
        assert_eq!(
            (told["provider_token"].as_str(), told["provider_refresh_token"].as_str()),
            ("a", "for later")
        );
        let known = user(&app, &told).await;
        assert_eq!(known["email"], email);
        let data = &known["identities"][0]["identity_data"];
        assert_eq!(
            (&data["email_verified"], &data[claim]),
            (&json!(verified), &value),
            "{provider}"
        );
    }
}

#[tokio::test]
async fn knows_people_as_the_other_providers_describe_them() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let profile = json!({ "id": "w", "email": "w@x.test", "first_name": "Wo", "last_name": null });
    let tokens = json!({ "access_token": "a", "profile": profile });
    let called = |name: &str| json!({ "localized": { "en_US": name }, "preferredLocale": { "language": "en", "country": "US" } });
    let slack = json!({ "https://slack.com/user_id": "s", "email": "s@x.test", "name": "Sl", "email_verified": true });
    for (provider, token, said, id, name) in [
        (
            "bitbucket",
            "/site/oauth2/access_token",
            vec![
                ("/2.0/user", json!({ "uuid": "{b}", "display_name": "Bi" })),
                (
                    "/2.0/user/emails",
                    json!({ "values": [{ "email": "b@x.test", "is_confirmed": true, "is_primary": true }] }),
                ),
            ],
            "{b}",
            "Bi",
        ),
        (
            "figma",
            "/v1/oauth/token",
            vec![("/v1/me", json!({ "id": "f", "handle": "Fi", "email": "f@x.test" }))],
            "f",
            "Fi",
        ),
        (
            "fly",
            "/oauth/token",
            vec![(
                "/oauth/token/info",
                json!({ "user_id": "y", "user_name": "Fl", "email": "y@x.test", "organizations": [{ "id": "o" }] }),
            )],
            "y",
            "Fl",
        ),
        (
            "kakao",
            "/oauth/token",
            vec![(
                "/v2/user/me",
                json!({ "id": 7, "kakao_account": {
                    "email": "k@x.test", "is_email_valid": true, "is_email_verified": true,
                    "profile": { "nickname": "Ka" },
                } }),
            )],
            "7",
            "Ka",
        ),
        (
            "linkedin",
            "/oauth/v2/accessToken",
            vec![
                (
                    "/v2/me",
                    json!({ "id": "l", "firstName": called("Li"), "lastName": called("In") }),
                ),
                (
                    "/v2/emailAddress",
                    json!({ "elements": [{ "handle~": { "emailAddress": "l@x.test" } }] }),
                ),
            ],
            "l",
            "Li In",
        ),
        (
            "notion",
            "/v1/oauth/token",
            vec![(
                "/v1/users/me",
                json!({ "bot": { "owner": { "user": { "id": "n", "name": "No", "person": { "email": "n@x.test" } } } } }),
            )],
            "n",
            "No",
        ),
        (
            "slack_oidc",
            "/api/openid.connect.token",
            vec![("/api/openid.connect.userInfo", slack)],
            "s",
            "Sl",
        ),
        (
            "snapchat",
            "/accounts/oauth2/token",
            vec![(
                "/v1/me",
                json!({ "data": { "me": { "externalId": "c", "displayName": "Sn", "email": "c@x.test" } } }),
            )],
            "c",
            "Sn",
        ),
        (
            "twitch",
            "/oauth2/token",
            vec![(
                "/helix/users",
                json!({ "data": [{ "id": "t", "login": "tw", "email": "t@x.test" }] }),
            )],
            "t",
            "tw",
        ),
        ("workos", "/sso/token", vec![], "w", "Wo"),
        (
            "x",
            "/2/oauth2/token",
            vec![(
                "/2/users/me",
                json!({ "data": { "id": "x", "name": "Xa", "username": "xa", "confirmed_email": "x@x.test" } }),
            )],
            "x",
            "Xa",
        ),
        (
            "zoom",
            "/oauth/token",
            vec![(
                "/v2/users/me",
                json!({ "id": "z", "first_name": "Zo", "last_name": "Om", "email": "z@x.test", "verified": 1, "login_types": [100] }),
            )],
            "z",
            "Zo Om",
        ),
    ] {
        acme.say(token, tokens.clone());
        for (path, said) in said {
            acme.say(path, said);
        }
        let known = user(&app, &go(&app, provider).await).await;
        let data = &known["identities"][0]["identity_data"];
        assert_eq!((&data["sub"], &data["full_name"]), (&json!(id), &json!(name)), "{provider}");
        assert_eq!(data["email_verified"], true, "{provider}");
    }
    // One picture is as good as another, but the largest is shown; the address needs a mail.
    acme.say("/api/token", tokens.clone());
    acme.say("/api/oauth.access", tokens);
    let images = json!([
        { "url": "small", "height": 1, "width": 1 }, { "url": "large", "height": 2, "width": 2 },
    ]);
    acme.say(
        "/me",
        json!({ "id": "p", "display_name": "Sp", "images": images, "email": "b@x.test" }),
    );
    assert_eq!(go(&app, "spotify").await["error_code"], "provider_email_needs_verification");
    acme.say(
        "/me",
        json!({ "id": "p", "display_name": "Sp", "images": images, "email": "p@x.test" }),
    );
    let known = user(&app, &go(&app, "spotify").await).await;
    assert_eq!(known["user_metadata"]["picture"], "large");
    // An address is not theirs because nobody says that it is not.
    let needs = Some("provider_email_needs_verification".to_owned());
    let zoom = async |more: Value| {
        let mut said = json!({ "id": "y", "email": "b@x.test", "verified": 0 });
        said.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        acme.say("/v2/users/me", said);
        go(&app, "zoom").await.remove("error_code")
    };
    for more in [json!({}), json!({ "login_types": [1, 100] }), json!({ "login_type": 100 })] {
        assert_eq!(zoom(more).await, needs);
    }
    assert_eq!(zoom(json!({ "login_types": [1] })).await, None);
    let slack =
        json!({ "https://slack.com/user_id": "u", "email": "b@x.test", "email_verified": false });
    acme.say("/api/openid.connect.userInfo", slack);
    assert_eq!(go(&app, "slack").await.remove("error_code"), needs);
}

#[tokio::test]
async fn signs_in_with_twitter() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let path = "/auth/v1/authorize?provider=twitter";
    acme.say("/oauth/request_token", json!("oauth_token=t"));
    let refused = app.call("GET", path).send().await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);

    let begin = async || {
        acme.say("/oauth/request_token", json!("oauth_token=t&oauth_token_secret=s"));
        let gone = app.call("GET", path).send().await;
        assert!(gone.header("location").ends_with("/oauth/authenticate?oauth_token=t"));
        app.database.scalar("select id from auth.flow_state order by created_at desc limit 1").await
    };
    let state = begin().await;
    let state = state.as_str().unwrap();
    // Without what Twitter adds.
    assert_eq!(back(&app, state).await["error_code"], "bad_oauth_callback");
    acme.say("/oauth/access_token", json!("oauth_token=a&oauth_token_secret=b"));
    let ada = json!({ "id": 1, "id_str": "1", "name": "Ada", "screen_name": "ada", "email": "ada@x.test" });
    acme.say("/1.1/account/verify_credentials.json", ada);
    let path = format!("/auth/v1/callback?state={state}&oauth_token=t&oauth_verifier=v");
    // With what somebody else was given.
    let other = begin().await;
    let other = format!("state={}&oauth_token=u&oauth_verifier=v", other.as_str().unwrap());
    let other = app.call("GET", &format!("/auth/v1/callback?{other}")).send().await;
    assert_eq!(told(&other)["error_code"], "unexpected_failure");
    let ada = user(&app, &told(&app.call("GET", &path).send().await)).await;
    assert_eq!(ada["user_metadata"]["user_name"], "ada");
    assert_eq!(ada["identities"][0]["identity_id"].as_str().map(str::len), Some(36));
}

#[tokio::test]
async fn gives_a_client_that_keeps_a_secret_what_the_provider_gave() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    acme.vouch("ada", json!({}));
    // Asked for nothing but the secret in a header, as it is where an issuer says nothing.
    let about = json!({
        "issuer": acme.url, "jwks_uri": format!("{}/keys", acme.url),
        "authorization_endpoint": format!("{}/authorize", acme.url),
        "token_endpoint": format!("{}/token", acme.url),
    });
    acme.say("/.well-known/openid-configuration", about);
    let secret = "a".repeat(43);
    let challenge = format!("&code_challenge_method=plain&code_challenge={secret}");
    let state = leave(&app, "google", &challenge).await["state"].clone();
    let code = back(&app, &state).await["code"].clone();
    assert!(
        acme.heard("/token")[0].starts_with("/token true grant_type=authorization_code&code=c&")
    );
    let body = json!({ "auth_code": code, "code_verifier": secret });
    let call = app.call("POST", "/auth/v1/token?grant_type=pkce").key(PUBLISHABLE_KEY).json(body);
    let session = call.send().await.json();
    assert_eq!(session["provider_token"], "for them");
    assert_eq!(
        (&session["provider_refresh_token"], &session["user"]["email"]),
        (&json!(null), &json!("ada@x.test"))
    );
    assert_eq!(count(&app, "auth.flow_state").await, 0);
}

#[tokio::test]
async fn refuses_id_tokens_meant_for_something_else() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let hashed: String = Sha256::digest("n").iter().map(|byte| format!("{byte:02x}")).collect();
    let token = |claims: Value| acme.token("ada", claims);
    let neither = "Passed nonce and nonce in id_token should either both exist or not.";
    for (body, message) in [
        (json!({ "id_token": null }), "id_token required"),
        (json!({ "id_token": "x", "provider": null }), "provider or client_id and issuer required"),
        (
            json!({ "id_token": token(json!({ "aud": "else" })) }),
            "Unacceptable audience in id_token: [else]",
        ),
        (json!({ "id_token": token(json!({ "sub": null })) }), "Missing sub claim in id_token"),
        (
            json!({ "id_token": token(json!({ "at_hash": "x" })), "access_token": "a" }),
            "Bad ID token",
        ),
        (json!({ "id_token": token(json!({ "nonce": hashed })) }), neither),
        (json!({ "id_token": token(json!({ "nonce": hashed })), "nonce": "m" }), "Nonces mismatch"),
    ] {
        let mut asked = json!({ "provider": "google" });
        asked.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        let answer = grant(&app, asked).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(answer.json()["error_description"], message);
    }
    let named = json!({ "issuer": "https://elsewhere.test", "client_id": "any", "id_token": "x" });
    assert_eq!(refusal(&grant(&app, named).await), refused(400, "validation_failed"));
    let named = json!({ "issuer": acme.url, "client_id": "any", "id_token": token(json!({})) });
    assert_eq!(grant(&app, named).await.status, StatusCode::OK);
    acme.describe("/v2.0", "https://login.microsoftonline.com/{tenantid}/v2.0", &[&acme.key]);
    let from = |tenant: &str| format!("https://login.microsoftonline.com/{tenant}/v2.0");
    let theirs = token(json!({ "iss": from(TENANT), "tid": TENANT }));
    let named = |issuer: &str| json!({ "issuer": issuer, "client_id": "a", "id_token": theirs });
    assert_eq!(grant(&app, named(&from(TENANT))).await.status, StatusCode::OK);
    let other = grant(&app, named(&from("another"))).await;
    assert_eq!(refusal(&other), refused(400, "validation_failed"));
    let without = |config: &mut Config| config.oauth_providers = OAuthProviders::default();
    let off = json!({ "provider": "google", "id_token": "x" });
    let off = grant(&self::app(&acme, without).await, off).await;
    assert_eq!(refusal(&off), refused(400, "provider_disabled"));
    let good = json!({ "provider": "google", "nonce": "n", "id_token": token(json!({ "nonce": hashed })) });
    assert_eq!(grant(&app, good).await.status, StatusCode::OK);
}

#[tokio::test]
async fn says_why_nobody_came_back() {
    let acme = Acme::open().await;
    let app = app(&acme, |config| config.enable_manual_linking = false).await;
    let answer = app.call("GET", "/auth/v1/authorize?provider=myspace").send().await;
    assert_eq!(refusal(&answer), refused(400, "validation_failed"));
    let answer = app.call("GET", "/auth/v1/callback").send().await;
    assert_eq!(told(&answer)["error_code"], "bad_oauth_callback");
    let state = leave(&app, "google", "").await["state"].clone();
    let path = format!("/auth/v1/callback?state={state}&error=access_denied");
    assert_eq!(told(&app.call("GET", &path).send().await)["error"], "access_denied");
    let answer = app.call("GET", &format!("/auth/v1/callback?state={state}")).send().await;
    assert_eq!(told(&answer)["error_code"], "bad_oauth_callback");
    let ada = sign_up(&app, "ada").await;
    let answer = ask(&app, "GET", "authorize", ada["access_token"].as_str().unwrap()).await;
    assert_eq!(refusal(&answer), refused(404, "manual_linking_disabled"));
}

#[tokio::test]
async fn changes_what_an_account_is_signed_in_with() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let ada = sign_up(&app, "ada").await;
    let token = ada["access_token"].as_str().unwrap();
    let link = async |sub: &str| {
        let id_token = acme.token(sub, json!({}));
        let body = json!({ "provider": "google", "id_token": id_token, "link_identity": true });
        let call = app.call("POST", "/auth/v1/token?grant_type=id_token").token(token);
        call.json(body).send().await.json()
    };
    assert_eq!(link("work").await["user"]["id"], ada["user"]["id"]);
    assert_eq!(link("work").await["msg"], "Identity is already linked");
    link("ada").await;
    let same = "select id::text from auth.identities where provider_id = 'ada'";
    let same = app.database.scalar(same).await;
    assert_eq!(ask(&app, "DELETE", same.as_str().unwrap(), token).await.status, StatusCode::OK);
    assert_eq!(count(&app, "auth.users where email = 'ada@x.test'").await, 1);
    let of = async |provider: &str| {
        let sql = format!("select id::text from auth.identities where provider = '{provider}'");
        app.database.scalar(&sql).await.as_str().unwrap().to_owned()
    };
    let (own, google) = (of("email").await, of("google").await);
    let nobody = "00000000-0000-4000-8000-000000000000";
    assert_eq!(
        refusal(&ask(&app, "DELETE", nobody, token).await),
        refused(422, "identity_not_found")
    );
    assert_eq!(ask(&app, "DELETE", &own, token).await.json(), json!({}));
    let me = app.call("GET", "/auth/v1/user").token(token).send().await.json();
    assert_eq!(
        (&me["email"], &me["app_metadata"]["providers"]),
        (&json!("work@x.test"), &json!(["google"]))
    );
    let last = ask(&app, "DELETE", &google, token).await;
    assert_eq!(refusal(&last), refused(422, "single_identity_not_deletable"));
}

#[tokio::test]
async fn keeps_people_out_of_an_account_that_only_claims_their_address() {
    let acme = Acme::open().await;
    let app = app(&acme, |_| {}).await;
    let thief = sign_up(&app, "thief").await;
    let token = thief["access_token"].as_str().unwrap();
    let asked = told(&ask(&app, "GET", "authorize?provider=google", token).await);
    acme.vouch("thief", json!({ "email": "ada@x.test", "email_verified": false }));
    back(&app, &asked["state"]).await;
    acme.vouch("ada", json!({}));
    let ada = user(&app, &go(&app, "apple").await).await;
    assert_ne!(ada["id"], thief["user"]["id"]);
    assert_eq!(ada["email"], "ada@x.test");
}

/// A code by text says nothing about an address, whatever way it is handed in.
#[tokio::test]
async fn lets_no_phone_vouch_for_an_address() {
    let (acme, gateway) = (Acme::open().await, super::sms::Gateway::open().await);
    let sms = super::sms::read(&[
        ("PROVIDER", "twilio"),
        ("ACCOUNT", "AC1"),
        ("SECRET", "s"),
        ("FROM", "15550009999"),
        ("URL", &gateway.url),
        ("FREQUENCY", "0"),
    ]);
    let app = app(&acme, |config| config.sms = sms.unwrap()).await;
    let thief = sign_up(&app, "ada").await;
    let token = thief["access_token"].as_str().unwrap();
    let post = async |path: &str, body: Value| {
        app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
    };
    let phone = json!({ "phone": "15550100001" });
    app.call("PUT", "/auth/v1/user").token(token).json(phone.clone()).send().await;
    let code = json!({ "type": "phone_change", "phone": "15550100001", "token": gateway.code() });
    assert_eq!(post("/verify", code).await.status, StatusCode::OK);
    assert_eq!(post("/otp", phone).await.status, StatusCode::OK);
    let hash = app.database.scalar("select token_hash from auth.one_time_tokens").await;
    let opened = post("/verify", json!({ "type": "signup", "token_hash": hash })).await;
    assert_eq!(opened.status, StatusCode::FORBIDDEN);
    acme.vouch("ada", json!({}));
    assert_eq!(go(&app, "google").await["error_code"], "email_exists");
}

async fn administer(app: &App, method: &str, name: &str, body: Value) -> Answer {
    let path = format!("/auth/v1/admin/custom-providers{name}");
    app.call(method, &path).key(SECRET_KEY).json(body).send().await
}

fn openid(acme: &Acme) -> Value {
    json!({
        "provider_type": "oidc", "identifier": "custom:new", "name": "New", "client_id": "client",
        "client_secret": "secret", "issuer": acme.url,
    })
}

fn with(mut body: Value, more: Value) -> Value {
    body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    body
}

#[tokio::test]
async fn adds_an_issuer_while_it_runs() {
    let (acme, certificate) = Acme::secure().await;
    let trusting = |config: &mut Config| {
        config.oauth_providers = OAuthProviders::default().trusting(vec![certificate]);
        let key = format!("one={}", URL_SAFE_NO_PAD.encode([1; 32]));
        config.encryption_keys = EncryptionKeys::parse(&key).unwrap();
    };
    let app = app(&acme, trusting).await;
    let create = async |more: Value| administer(&app, "POST", "", with(openid(&acme), more)).await;
    let message = async |more: Value| create(more).await.json()["msg"].as_str().unwrap().to_owned();
    let discovery =
        format!("OIDC discovery from \"{}/.well-known/openid-configuration\"", acme.url);

    acme.describe("", "https://else.test", &[&acme.key]);
    let mismatch = format!("issuer mismatch, expected {:?} got \"https://else.test\"", acme.url);
    assert_eq!(message(json!({})).await, format!("{discovery} failed: {mismatch}"));
    acme.say("/.well-known/openid-configuration", json!({ "issuer": acme.url, "jwks_uri": "x" }));
    let missing = "missing required fields: authorization_endpoint, token_endpoint";
    assert_eq!(message(json!({})).await, format!("OIDC discovery document is {missing}"));
    let elsewhere = json!({ "discovery_url": format!("{}/about", acme.url) });
    assert!(message(elsewhere.clone()).await.ends_with("failed: no discovery document"));

    acme.describe("", &acme.url, &[&acme.key]);
    let made = create(json!({ "scopes": ["email"], "authorization_url": "https://ignored" })).await;
    assert_eq!(made.status, StatusCode::CREATED);
    let made = made.json();
    assert_eq!(made["scopes"], json!(["openid", "email"]));
    assert_eq!(made["discovery_document"]["issuer"], json!(acme.url));
    assert!(made.get("client_secret").is_none() && made.get("authorization_url").is_none());
    assert_eq!(refusal(&create(json!({})).await), refused(400, "conflict"));
    let sealed = "select client_secret like '{%' from auth.custom_oauth_providers";
    assert_eq!(app.database.scalar(sealed).await, json!(true));

    acme.vouch("ada", json!({ "groups": ["staff"], "nick": "A" }));
    let ada = user(&app, &go(&app, "custom:new").await).await;
    assert_eq!(ada["app_metadata"]["provider"], "custom:new");
    assert_eq!(ada["user_metadata"].get("custom_claims"), None);
    // As it is from then on.
    let change = json!({
        "custom_claims_allowlist": ["groups"], "attribute_mapping": { "nickname": "nick" },
        "discovery_url": elsewhere["discovery_url"], "client_secret": "changed",
    });
    let about = acme.said.lock().unwrap()["/.well-known/openid-configuration"].clone();
    acme.say("/about", about);
    let changed = administer(&app, "PUT", "/custom:new", change).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.json());
    let same = user(&app, &go(&app, "custom:new").await).await;
    assert_eq!((&same["id"], &same["user_metadata"]["nickname"]), (&ada["id"], &json!("A")));
    assert_eq!(same["user_metadata"]["custom_claims"], json!({ "groups": ["staff"] }));
    assert!(acme.heard("/token").pop().unwrap().contains("client_secret=changed"));
    let renamed = administer(&app, "PUT", "/custom:new", json!({ "issuer": "https://x.invalid" }));
    assert_eq!(renamed.await.json()["msg"], "Unable to resolve hostname");

    // One that gives no ID token tells whoever has the other.
    acme.say("/token", json!({ "access_token": "for them" }));
    let about = json!({
        "issuer": acme.url, "authorization_endpoint": format!("{}/authorize", acme.url),
        "token_endpoint": format!("{}/token", acme.url), "jwks_uri": format!("{}/keys", acme.url),
        "userinfo_endpoint": format!("{}/me", acme.url),
    });
    acme.say("/about", about);
    acme.say("/me", json!({ "sub": "ada", "email": "ada@x.test", "email_verified": true }));
    let update = administer(&app, "PUT", "/custom:new", elsewhere).await;
    assert_eq!(update.status, StatusCode::OK);
    assert_eq!(user(&app, &go(&app, "custom:new").await).await["id"], ada["id"]);

    let grant = async || {
        let id_token = acme.token("ada", json!({ "nonce": "x" }));
        let body = json!({ "provider": "custom:new", "id_token": id_token });
        refusal(&grant(&app, body).await)
    };
    assert_eq!(grant().await.0, 400);
    let skip = administer(&app, "PUT", "/custom:new", json!({ "skip_nonce_check": true })).await;
    assert_eq!(skip.json()["skip_nonce_check"], true);
    assert_eq!(grant().await.0, 200);
    administer(&app, "PUT", "/custom:new", json!({ "enabled": false })).await;
    assert_eq!(grant().await, refused(400, "provider_disabled"));
    administer(&app, "PUT", "/custom:new", json!({ "enabled": true })).await;

    // One from before there was a key.
    let plain =
        "update auth.custom_oauth_providers set updated_at = now(), client_secret = 'plain'";
    app.database.run(plain).await;
    leave(&app, "custom:new", "").await;
    assert_eq!(app.database.scalar(sealed).await, json!(true));

    let unread = "update auth.custom_oauth_providers set updated_at = now(),
                    client_secret = replace(client_secret, '\"key_id\":\"one\"', '\"key_id\":\"two\"')";
    app.database.run(unread).await;
    let answer = app.call("GET", "/auth/v1/authorize?provider=custom:new").send().await;
    assert_eq!(refusal(&answer), refused(500, "unexpected_failure"));
}

#[tokio::test]
async fn adds_any_other_provider_while_it_runs() {
    let (acme, certificate) = Acme::secure().await;
    let trusting = |config: &mut Config| {
        config.oauth_providers = OAuthProviders::default().trusting(vec![certificate]);
    };
    let app = app(&acme, trusting).await;
    let plain = json!({
        "provider_type": "oauth2", "identifier": "custom:plain", "name": "Plain", "client_id": "client",
        "client_secret": "secret", "authorization_url": format!("{}/authorize", acme.url),
        "token_url": format!("{}/trade", acme.url), "userinfo_url": format!("{}/me", acme.url),
        "attribute_mapping": { "sub": "id", "email": "mail", "locale": "none", "slug": 7 },
        "authorization_params": { "scope": "always" }, "jwks_uri": format!("{}/keys", acme.url),
    });
    let made = administer(&app, "POST", "", plain.clone()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.json());
    assert_eq!(leave(&app, "custom:plain", "&scopes=x").await["scope"], "always");
    // Asked in the one way and then the other.
    assert_eq!(go(&app, "custom:plain").await["error_code"], "unexpected_failure");
    let heard = acme.heard("/trade");
    assert!(heard[0].starts_with("/trade true ") && heard[1].starts_with("/trade false "));
    acme.say("/trade", json!({ "error": "invalid_client" }));
    assert_eq!(go(&app, "custom:plain").await["error_code"], "unexpected_failure");
    assert_eq!(acme.heard("/trade").len(), 4);
    acme.say("/trade", json!({ "access_token": "for them" }));
    acme.say("/me", json!([{ "id": 7 }]));
    assert_eq!(go(&app, "custom:plain").await["error_code"], "unexpected_failure");
    acme.say("/me", json!({ "id": 7, "mail": "ada@x.test", "email_verified": true }));
    let ada = user(&app, &go(&app, "custom:Plain").await).await;
    let known = &ada["identities"][0]["identity_data"];
    assert_eq!((&known["sub"], &known["slug"]), (&json!("7"), &json!(7)));
    assert_eq!(known["email_verified"], true);
    // It vouches for the other address.
    acme.say(
        "/me",
        json!({ "id": 7, "mail": "eve@x.test", "email": "ada@x.test", "email_verified": true }),
    );
    let same = user(&app, &go(&app, "custom:plain").await).await;
    let known = &same["identities"][0]["identity_data"];
    assert_eq!((&same["id"], &known["email_verified"]), (&ada["id"], &json!(false)));

    let more = json!({ "scopes": ["a"], "authorization_params": {}, "enabled": true });
    administer(&app, "PUT", "/custom:plain", more).await;
    assert_eq!(leave(&app, "custom:plain", "").await["scope"], "a");
    assert_eq!(leave(&app, "custom:plain", "&scopes=b").await["scope"], "b");

    for (more, message) in [
        (json!({ "identifier": "custom:Odd" }), "Not allowed: identifier format"),
        (json!({ "identifier": "custom:x", "name": "x".repeat(101) }), "Not allowed: name length"),
        (json!({ "provider_type": "x" }), "provider_type must be either 'oauth2' or 'oidc'"),
        (
            json!({ "identifier": "x" }),
            "identifier must start with 'custom:' prefix, e.g. 'custom:x'",
        ),
        (json!({ "name": "" }), "name is required"),
        (json!({ "token_url": null }), "token_url is required for OAuth2 providers"),
        (
            json!({ "authorization_params": { "state": "x" } }),
            "Cannot override reserved OAuth parameter: state",
        ),
        (
            json!({ "authorization_params": { "a": 1 } }),
            "Authorization parameter \"a\" must be a string",
        ),
        (
            json!({ "attribute_mapping": { "role": "x" } }),
            "Cannot map to protected system field: role",
        ),
        (
            json!({ "custom_claims_allowlist": [" "] }),
            "custom_claims_allowlist entries must be non-empty strings",
        ),
        (json!({ "token_url": "nowhere" }), "Invalid URL format"),
        (json!({ "token_url": "http://localhost" }), "URL must use HTTPS"),
        (
            json!({ "token_url": "https://169.254.1.1" }),
            "URL cannot point to an address that is not public",
        ),
        (
            json!({ "token_url": "https://[fe80::1]" }),
            "URL cannot point to an address that is not public",
        ),
    ] {
        let answer = administer(&app, "POST", "", with(plain.clone(), more)).await;
        assert_eq!((answer.status.as_u16(), &answer.json()["msg"]), (400, &json!(message)));
    }
    let odd = administer(&app, "POST", "", with(plain.clone(), json!({ "scopes": 1 }))).await;
    assert_eq!(refusal(&odd), refused(400, "bad_json"));
    let odd = with(plain, json!({ "identifier": "custom:x", "name": "\0" }));
    assert_eq!(administer(&app, "POST", "", odd).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    let odd = administer(&app, "GET", "?type=x", json!({})).await;
    assert_eq!(refusal(&odd), refused(400, "validation_failed"));
    let all = administer(&app, "GET", "", json!({})).await.json();
    assert_eq!(administer(&app, "GET", "?type=oauth2", json!({})).await.json(), all);
    assert_eq!(all["providers"].as_array().unwrap().len(), 1);
    let one = administer(&app, "GET", "/custom:plain", json!({})).await.json();
    assert_eq!(all["providers"][0], one);
    let gone = administer(&app, "DELETE", "/custom:plain", json!({})).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    for method in ["GET", "PUT", "DELETE"] {
        let answer = administer(&app, method, "/custom:plain", json!({})).await;
        assert_eq!(refusal(&answer), refused(404, "custom_provider_not_found"));
    }
}

#[tokio::test]
async fn adds_no_provider_where_it_may_not_go_or_has_one() {
    let (acme, _) = Acme::secure().await;
    let app = app(&acme, |config| config.net_private_addresses = false).await;
    let taken = with(openid(&acme), json!({ "identifier": "custom:acme" }));
    let taken = administer(&app, "POST", "", taken).await;
    assert_eq!(refusal(&taken), refused(400, "conflict"));
    let inside = administer(&app, "POST", "", openid(&acme)).await.json();
    assert_eq!(inside["msg"], "URL cannot point to an address that is not public");
}
