use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use ferrumbase::{AuthHooks, Config, RelyingParty};
use ferrumbase_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PSS_SHA256,
    RsaKeyPair,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PASSWORD: &str = "a long password";
const SITE: &str = "http://localhost:3000";
const PRESENT: u8 = 1;
const VERIFIED: u8 = 4;
const SYNCED: u8 = 8 | 16;
const ATTESTED: u8 = 64;
const EXTENDED: u8 = 128;

fn text(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// As CBOR begins a value of so many bytes or entries.
fn head(kind: u8, size: usize) -> Vec<u8> {
    match size {
        0..24 => vec![kind << 5 | size as u8],
        24..256 => vec![kind << 5 | 24, size as u8],
        _ => vec![kind << 5 | 25, (size >> 8) as u8, size as u8],
    }
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len()), value.to_vec()].concat()
}

fn number(value: i64) -> Vec<u8> {
    if value < 0 { head(1, (-1 - value) as usize) } else { head(0, value as usize) }
}

fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let pairs: Vec<_> = pairs.iter().map(|(name, value)| [&name[..], value].concat()).collect();
    [head(5, pairs.len()), pairs.concat()].concat()
}

fn word(value: &str) -> Vec<u8> {
    [head(3, value.len()), value.as_bytes().to_vec()].concat()
}

enum Keys {
    P256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(Box<RsaKeyPair>),
}

/// An authenticator, and the browser in front of it.
struct Key {
    id: Vec<u8>,
    keys: Keys,
    count: u32,
    flags: u8,
    origin: String,
    site: &'static str,
    transports: Vec<&'static str>,
    /// What comes after all else in what it signs.
    extensions: Vec<u8>,
    /// In place of its public key.
    public_key: Option<Vec<u8>>,
}

impl Key {
    fn with(keys: Keys) -> Self {
        let id: [u8; 16] = rand::random();
        let flags = PRESENT | VERIFIED | SYNCED;
        let origin = SITE.into();
        Self {
            id: id.into(),
            keys,
            count: 0,
            flags,
            origin,
            site: "localhost",
            transports: vec!["usb", "pigeon"],
            extensions: vec![],
            public_key: None,
        }
    }

    fn new() -> Self {
        let random = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let key = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(algorithm, key.as_ref(), &random).unwrap();
        Self::with(Keys::P256(key))
    }

    /// In COSE.
    fn public(&self) -> Vec<u8> {
        if let Some(key) = &self.public_key {
            return key.clone();
        }
        let pairs = match &self.keys {
            Keys::P256(key) => {
                let point = key.public_key().as_ref();
                let (x, y) = point[1..].split_at(32);
                vec![
                    (1, number(2)),
                    (3, number(-7)),
                    (-1, number(1)),
                    (-2, bytes(x)),
                    (-3, bytes(y)),
                ]
            }
            Keys::Ed25519(key) => {
                let point = bytes(key.public_key().as_ref());
                vec![(1, number(1)), (3, number(-8)), (-1, number(6)), (-2, point)]
            }
            Keys::Rsa(key) => {
                let key: ring::rsa::PublicKeyComponents<Vec<u8>> = key.public().into();
                vec![(1, number(3)), (3, number(-37)), (-1, bytes(&key.n)), (-2, bytes(&key.e))]
            }
        };
        let pairs: Vec<_> =
            pairs.into_iter().map(|(label, value)| (number(label), value)).collect();
        map(&pairs)
    }

    fn statement(&self, flags: u8, attested: &[u8]) -> Vec<u8> {
        let site = Sha256::digest(self.site);
        let count = self.count.to_be_bytes();
        [&site[..], &[flags], &count, attested, &self.extensions].concat()
    }

    fn said(&self, ceremony: &str, options: &Value) -> Vec<u8> {
        let said = json!({
            "type": ceremony, "challenge": options["challenge"], "origin": self.origin,
        });
        said.to_string().into_bytes()
    }

    fn create(&self, options: &Value) -> Value {
        let length = (self.id.len() as u16).to_be_bytes();
        let attested = [&[7; 16][..], &length, &self.id, &self.public()].concat();
        let statement = self.statement(self.flags | ATTESTED, &attested);
        let attestation = map(&[
            (word("fmt"), word("packed")),
            (word("attStmt"), map(&[(word("sig"), bytes(&[1]))])),
            (word("authData"), bytes(&statement)),
        ]);
        json!({
            "id": text(&self.id), "rawId": text(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": text(self.said("webauthn.create", options)),
                "attestationObject": text(attestation), "transports": self.transports,
            },
        })
    }

    fn get(&self, options: &Value, user: &str) -> Value {
        let statement = self.statement(self.flags, &[]);
        let said = self.said("webauthn.get", options);
        let message = [&statement[..], &Sha256::digest(&said)].concat();
        let random = SystemRandom::new();
        let signature = match &self.keys {
            Keys::P256(key) => key.sign(&random, &message).unwrap().as_ref().to_vec(),
            Keys::Ed25519(key) => key.sign(&message).as_ref().to_vec(),
            Keys::Rsa(key) => {
                let mut signature = vec![0; key.public().modulus_len()];
                key.sign(&RSA_PSS_SHA256, &random, &message, &mut signature).unwrap();
                signature
            }
        };
        json!({
            "id": text(&self.id), "rawId": text(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": text(said), "authenticatorData": text(statement),
                // Some fill it up.
                "signature": URL_SAFE.encode(signature),
                "userHandle": text(user),
            },
        })
    }
}

fn on(config: &mut Config) {
    config.enable_passkeys = true;
    config.enable_anonymous = true;
    config.enable_signup = true;
    config.mfa_webauthn_enroll = true;
    config.mfa_webauthn_verify = true;
}

struct Person<'a> {
    app: &'a App,
    id: String,
    token: String,
}

impl<'a> Person<'a> {
    async fn new(app: &'a App, name: &str) -> Self {
        let email = format!("{name}@x.test");
        let user = app.context.create_user(&email, PASSWORD).await.unwrap();
        Self::known(app, &email, user.id.to_string()).await
    }

    async fn known(app: &'a App, email: &str, id: String) -> Self {
        let body = json!({ "email": email, "password": PASSWORD });
        let session = ask(app, "/token?grant_type=password", body).await.json();
        Self { app, id, token: session["access_token"].as_str().unwrap().into() }
    }

    async fn ask(&self, method: &str, path: &str, body: Value) -> Answer {
        let call = self.app.call(method, &format!("/auth/v1{path}")).token(&self.token);
        call.json(body).send().await
    }

    async fn begin(&self) -> Value {
        self.ask("POST", "/passkeys/registration/options", json!({})).await.json()
    }

    async fn register(&self, key: &Key) -> Answer {
        let begun = self.begin().await;
        let credential = key.create(&begun["options"]);
        let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
        self.ask("POST", "/passkeys/registration/verify", body).await
    }

    async fn enroll(&self) -> String {
        let body = json!({ "factor_type": "webauthn", "friendly_name": "key" });
        self.ask("POST", "/factors", body).await.json()["id"].as_str().unwrap().into()
    }

    async fn challenge(&self, factor: &str) -> Value {
        self.ask("POST", &format!("/factors/{factor}/challenge"), json!({})).await.json()
    }

    async fn answer(&self, factor: &str, begun: &Value, key: &Key) -> Answer {
        let options = &begun["webauthn"]["credential_options"]["publicKey"];
        let kind = &begun["webauthn"]["type"];
        let given = if kind == "create" { key.create(options) } else { key.get(options, &self.id) };
        let webauthn = json!({ "type": kind, "credential_response": given });
        let body = json!({ "challenge_id": begun["id"], "webauthn": webauthn });
        self.ask("POST", &format!("/factors/{factor}/verify"), body).await
    }

    async fn verify(&self, factor: &str, key: &Key) -> Answer {
        self.answer(factor, &self.challenge(factor).await, key).await
    }
}

async fn ask(app: &App, path: &str, body: Value) -> Answer {
    app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
}

async fn sign_in(app: &App, key: &Key, user: &str) -> Answer {
    let begun = ask(app, "/passkeys/authentication/options", json!({})).await.json();
    let credential = key.get(&begun["options"], user);
    let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
    ask(app, "/passkeys/authentication/verify", body).await
}

fn refusal(answer: &Answer) -> (u16, String) {
    let code = answer.json()["error_code"].as_str().unwrap_or_default().to_owned();
    (answer.status.as_u16(), code)
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.into())
}

fn failed() -> (u16, String) {
    refused(400, "webauthn_verification_failed")
}

fn rsa() -> Keys {
    let key: Value = serde_json::from_str(include_str!("rsa.json")).unwrap();
    let part = |name: &str| URL_SAFE_NO_PAD.decode(key[name].as_str().unwrap()).unwrap();
    let public_key = ring::rsa::PublicKeyComponents { n: part("n"), e: part("e") };
    let (d, p, q) = (part("d"), part("p"), part("q"));
    let (d_p, d_q, q_inv) = (part("dp"), part("dq"), part("qi"));
    let components =
        ring::rsa::KeyPairComponents { public_key, d, p, q, dP: d_p, dQ: d_q, qInv: q_inv };
    Keys::Rsa(Box::new(RsaKeyPair::from_components(&components).unwrap()))
}

#[tokio::test]
async fn lets_somebody_in_by_every_kind_of_key() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let ed25519 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let ed25519 = Ed25519KeyPair::from_pkcs8(ed25519.as_ref()).unwrap();
    for mut key in [Key::new(), Key::with(Keys::Ed25519(ed25519)), Key::with(rsa())] {
        key.extensions = map(&[(word("credProtect"), number(2))]);
        key.flags |= EXTENDED;
        let made = ada.register(&key).await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.json());
        let entered = sign_in(&app, &key, &ada.id).await;
        assert_eq!(entered.status, StatusCode::OK, "{}", entered.json());
        assert_eq!(entered.json()["user"]["id"], ada.id.as_str());
    }
    let kept = "select jsonb_agg(distinct jsonb_build_array(transports, attestation_type, aaguid, backed_up)) from auth.webauthn_credentials";
    let model = "07070707-0707-0707-0707-070707070707";
    assert_eq!(app.database.scalar(kept).await, json!([[["usb"], "none", model, true]]));
}

#[tokio::test]
async fn takes_no_key_that_shows_less_than_it_did() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let mut key = Key::new();
    // Whoever only has it is not yet its owner.
    key.flags = PRESENT | SYNCED;
    assert_eq!(refusal(&ada.register(&key).await), failed());
    key.flags = PRESENT | VERIFIED | SYNCED;
    key.count = 5;
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    key.flags = PRESENT | SYNCED;
    key.count = 6;
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());
    key.flags = PRESENT | VERIFIED | SYNCED;
    // A copy does not know how often the other has signed.
    for (count, taken) in [(5, false), (6, true), (6, false), (0, false), (9, true)] {
        key.count = count;
        let status = sign_in(&app, &key, &ada.id).await.status;
        assert_eq!(status.is_success(), taken, "{count}");
    }
    let count = "select sign_count from auth.webauthn_credentials";
    assert_eq!(app.database.scalar(count).await, 9);
    key.count = 10;
    for (flags, extensions) in [
        // Backed up, and not to be.
        (PRESENT | VERIFIED | 16, vec![]),
        // Something after the end, or nothing where there should be.
        (PRESENT | VERIFIED | SYNCED, vec![0]),
        (PRESENT | VERIFIED | SYNCED | EXTENDED, vec![]),
        (PRESENT | VERIFIED | SYNCED | EXTENDED, vec![0]),
        (PRESENT | VERIFIED | SYNCED | EXTENDED, [map(&[]), vec![0]].concat()),
    ] {
        (key.flags, key.extensions) = (flags, extensions);
        assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed(), "{flags}");
    }
}

#[tokio::test]
async fn makes_nothing_of_a_key_that_is_none() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let key = |pairs: &[(i64, Vec<u8>)]| {
        map(&pairs.iter().map(|(label, value)| (number(*label), value.clone())).collect::<Vec<_>>())
    };
    let part = bytes(&[1; 32]);
    for public_key in [
        vec![],
        word("key"),
        // An algorithm nothing here checks, a curve that is not its own, and points cut short.
        key(&[(1, number(2)), (3, number(-36)), (-1, number(3)), (-2, part.clone())]),
        key(&[(3, number(-7)), (-1, number(2)), (-2, part.clone()), (-3, part.clone())]),
        key(&[(3, number(-7)), (-1, number(1)), (-2, part.clone())]),
        key(&[(3, number(-7)), (-1, number(6)), (-2, part.clone())]),
        key(&[(3, number(-257)), (-1, part.clone()), (-2, bytes(&[1, 0, 1]))]),
        key(&[(3, word("RS256"))]),
    ] {
        let mut bad = Key::new();
        bad.public_key = Some(public_key.clone());
        assert_eq!(refusal(&ada.register(&bad).await), failed(), "{public_key:?}");
    }
    let mut long = Key::new();
    long.id = vec![1; 1024];
    assert_eq!(refusal(&ada.register(&long).await), failed());
    long.id = vec![];
    assert_eq!(refusal(&ada.register(&long).await), failed());

    let good = Key::new();
    for (field, value) in [
        ("clientDataJSON", text("no JSON")),
        ("attestationObject", text([0x61])),
        ("attestationObject", text(map(&[(word("fmt"), word("none"))]))),
        ("attestationObject", text(map(&[(word("authData"), bytes(&[1; 36]))]))),
        (
            "attestationObject",
            text(map(&[(word("authData"), bytes(&good.statement(good.flags, &[])))])),
        ),
    ] {
        let begun = ada.begin().await;
        let mut credential = good.create(&begun["options"]);
        credential["response"][field] = json!(value);
        let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
        let answer = ada.ask("POST", "/passkeys/registration/verify", body).await;
        assert_eq!(refusal(&answer), failed(), "{field} {value}");
    }
}

#[tokio::test]
async fn binds_a_challenge_to_the_session_that_asked() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let elsewhere = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    let begun = ada.begin().await;
    let credential = Key::new().create(&begun["options"]);
    let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
    let path = "/passkeys/registration/verify";
    let answer = elsewhere.ask("POST", path, body.clone()).await;
    assert_eq!(refusal(&answer), refused(400, "webauthn_challenge_not_found"));
    assert_eq!(ada.ask("POST", path, body).await.status, StatusCode::OK);

    let factor = ada.enroll().await;
    let begun = ada.challenge(&factor).await;
    let answer = elsewhere.answer(&factor, &begun, &Key::new()).await;
    assert_eq!(refusal(&answer), refused(422, "mfa_verification_failed"));

    // Old ones do not pile up.
    app.database
        .run("update auth.webauthn_challenges set expires_at = now() - interval '2 hours'")
        .await;
    ada.begin().await;
    assert_eq!(app.database.scalar("select count(*) from auth.webauthn_challenges").await, 1);
}

#[tokio::test]
async fn keeps_to_its_owner_whatever_happens_meanwhile() {
    let app = App::with(
        |config| {
            on(config);
            config.max_passkeys = 2;
        },
        |app| app,
    )
    .await;
    let ada = Person::new(&app, "ada").await;
    let (first, second, third) = (Key::new(), Key::new(), Key::new());
    assert_eq!(ada.register(&first).await.status, StatusCode::OK);
    // Two at once, of which one is too many.
    let begun = (ada.begin().await, ada.begin().await);
    let send = async |begun: &Value, key: &Key| {
        let credential = key.create(&begun["options"]);
        let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
        ada.ask("POST", "/passkeys/registration/verify", body).await
    };
    let both = tokio::join!(send(&begun.0, &second), send(&begun.1, &third));
    let mut both = [refusal(&both.0), refusal(&both.1)];
    both.sort();
    assert_eq!(both, [refused(200, ""), refused(422, "too_many_passkeys")]);
    let more = ada.ask("POST", "/passkeys/registration/options", json!({})).await;
    assert_eq!(refusal(&more), refused(422, "too_many_passkeys"));

    let bo = Person::new(&app, "bo").await;
    assert_eq!(refusal(&sign_in(&app, &first, &bo.id).await), failed());
    assert_eq!(refusal(&sign_in(&app, &first, "nobody").await), failed());
    app.database
        .run(&format!("update auth.users set deleted_at = now() where id = '{}'", ada.id))
        .await;
    assert_eq!(refusal(&sign_in(&app, &first, &ada.id).await), failed());
}

#[tokio::test]
async fn limits_who_asks_for_a_challenge() {
    let app = App::with(
        |config| {
            on(config);
            config.auth_rate_limit = 2;
        },
        |app| app,
    )
    .await;
    let mut statuses = vec![];
    for _ in 0..3 {
        let path = "/passkeys/authentication/options";
        statuses.push(ask(&app, path, json!({})).await.status.as_u16());
    }
    assert_eq!(statuses, [200, 200, 429]);
}

#[tokio::test]
async fn raises_a_session_by_the_key_that_was_enrolled() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let factor = ada.enroll().await;
    let mut key = Key::new();
    key.flags = PRESENT;
    key.transports = vec![];
    assert_eq!(ada.verify(&factor, &key).await.status, StatusCode::OK);
    let kept = "select web_authn_credential from auth.mfa_factors";
    let kept = app.database.scalar(kept).await;
    let shown = json!({ "userPresent": true, "userVerified": false, "backupEligible": false, "backupState": false });
    assert_eq!((&kept["flags"], &kept["id"]), (&shown, &json!(STANDARD.encode(&key.id))));

    let next = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    let begun = next.challenge(&factor).await;
    assert_eq!(begun["webauthn"]["type"], "request");
    let asked = &begun["webauthn"]["credential_options"]["publicKey"]["allowCredentials"];
    assert_eq!(asked, &json!([{ "type": "public-key", "id": text(&key.id) }]));
    let wrong = refused(422, "mfa_verification_failed");
    assert_eq!(refusal(&next.answer(&factor, &begun, &Key::new()).await), wrong);
    // Whoever cannot use it does not get to make another.
    let mut replaced = begun.clone();
    replaced["webauthn"]["type"] = json!("create");
    assert_eq!(refusal(&next.answer(&factor, &replaced, &Key::new()).await), wrong);
    key.count = 3;
    let raised = next.answer(&factor, &begun, &key).await;
    assert_eq!(raised.status, StatusCode::OK);
    let user = &raised.json()["user"]["factors"][0];
    assert_eq!(user["web_authn_aaguid"], "07070707-0707-0707-0707-070707070707");
    assert!(user.get("last_webauthn_challenge_data").is_none());
    let count = "select web_authn_credential->'authenticator'->'signCount' from auth.mfa_factors";
    assert_eq!(app.database.scalar(count).await, 3);
    let last = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    assert_eq!(refusal(&last.verify(&factor, &key).await), wrong);

    // One that GoTrue or somebody else left in another shape opens nothing, and is not made anew.
    app.database.run("update auth.mfa_factors set web_authn_credential = null").await;
    let begun = last.challenge(&factor).await;
    assert_eq!(begun["error_code"], "mfa_verification_failed");
}

#[tokio::test]
async fn finishes_no_factor_past_the_one_there_is() {
    let gateway = crate::sms::Gateway::open().await;
    for (pending, owners) in
        [("webauthn", "totp"), ("webauthn", "phone"), ("totp", "webauthn"), ("phone", "webauthn")]
    {
        let app = gateway.app(&[], on).await;
        let mut ada = Person::new(&app, "ada").await;
        let begin = async |who: &Person<'_>, kind: &str| {
            let body =
                json!({ "factor_type": kind, "friendly_name": kind, "phone": "15550100001" });
            who.ask("POST", "/factors", body).await.json()
        };
        let finish = async |who: &Person<'_>, made: &Value| {
            let factor = made["id"].as_str().unwrap();
            if made["type"] == "webauthn" {
                return who.verify(factor, &Key::new()).await;
            }
            let challenge = who.challenge(factor).await;
            let code = match made["totp"]["secret"].as_str() {
                Some(secret) => crate::factors::code(secret, 0),
                None => gateway.code(),
            };
            let body = json!({ "challenge_id": challenge["id"], "code": code });
            who.ask("POST", &format!("/factors/{factor}/verify"), body).await
        };
        let begun = begin(&ada, pending).await;
        let own = begin(&ada, owners).await;
        let raised = finish(&ada, &own).await.json();
        ada.token = raised["access_token"].as_str().unwrap().into();
        let thief = Person::known(&app, "ada@x.test", ada.id.clone()).await;
        let answer = finish(&thief, &begun).await;
        assert_eq!(refusal(&answer), refused(403, "insufficient_aal"), "{pending} {owners}");
        assert_eq!(finish(&ada, &begun).await.status, StatusCode::OK, "{pending} {owners}");
    }
}

#[tokio::test]
async fn tells_the_hook_what_kind_of_factor_it_is_about() {
    let app = App::with(
        |config| {
            on(config);
            let uri = "pg-functions://postgres/public/hear".to_owned();
            let var = |name: &str| {
                (name == "FERRUMBASE_HOOK_MFA_VERIFICATION_ATTEMPT").then(|| uri.clone())
            };
            config.auth_hooks = AuthHooks::from_vars(var).ok().unwrap();
        },
        |app| app,
    )
    .await;
    app.database
        .run(
            r#"create table public.heard (event jsonb);
               create function public.hear(event jsonb) returns jsonb language sql security definer as
                 $$ insert into public.heard values (event); select '{"decision": "continue"}'::jsonb $$;
               grant usage on schema public to supabase_auth_admin"#,
        )
        .await;
    let ada = Person::new(&app, "ada").await;
    let factor = ada.enroll().await;
    assert_eq!(ada.verify(&factor, &Key::new()).await.status, StatusCode::OK);
    let heard = "select jsonb_agg(event->'factor_type') from public.heard";
    assert_eq!(app.database.scalar(heard).await, json!(["webauthn"]));
}

#[tokio::test]
async fn asks_no_browser_for_what_it_cannot_do() {
    let mut config = ferrumbase_testing::config("postgres://a:b@localhost/x");
    config.site_url = "https://app.example/start".into();
    let site = RelyingParty::of(&config.site_url);
    assert_eq!(
        (site.id.as_str(), &site.origins[..]),
        ("app.example", &["https://app.example".to_owned()][..])
    );
    assert_eq!(site.check(), Ok(()));
    let party = |id: &str, origins: &[&str]| RelyingParty {
        id: id.into(),
        name: "App".into(),
        origins: origins.iter().map(|origin| (*origin).into()).collect(),
    };
    for (id, origins) in [
        ("example", &["https://app.example:8443", "android:apk-key-hash:x"][..]),
        ("localhost", &["http://localhost:3000", "http://app.localhost"]),
    ] {
        assert_eq!(party(id, origins).check(), Ok(()), "{id}");
    }
    for (id, origins) in [
        ("127.0.0.1", &[][..]),
        ("https://app.example", &[]),
        ("app.example", &["https://example"]),
        ("app.example", &["https://evilapp.example"]),
        ("app.example", &["http://app.example"]),
        ("app.example", &["https://app.example/"]),
        ("app.example", &["app.example"]),
    ] {
        assert!(party(id, origins).check().is_err(), "{id} {origins:?}");
    }
}

#[tokio::test]
async fn lets_owners_and_administrators_look_after_passkeys() {
    let app = App::with(on, |app| app).await;
    let (ada, bo) = (Person::new(&app, "ada").await, Person::new(&app, "bo").await);
    let key = Key::new();
    let made = ada.register(&key).await.json();
    assert_eq!(made["friendly_name"], "Passkey");
    assert_eq!(refusal(&bo.register(&key).await), refused(422, "webauthn_credential_exists"));
    let path = format!("/passkeys/{}", made["id"].as_str().unwrap());
    let long = "x".repeat(121);
    for (who, path, name, wanted) in [
        (&ada, path.as_str(), "Phone", refused(200, "")),
        (&ada, &path, "", refused(400, "validation_failed")),
        (&ada, &path, &long, refused(400, "validation_failed")),
        (&ada, "/passkeys/x", "Phone", refused(404, "validation_failed")),
        (&bo, &path, "Mine", refused(404, "validation_failed")),
    ] {
        let answer = who.ask("PATCH", path, json!({ "friendly_name": name })).await;
        assert_eq!(refusal(&answer), wanted, "{path} {name}");
    }
    assert_eq!(sign_in(&app, &key, &ada.id).await.status, StatusCode::OK);
    let listed = ada.ask("GET", "/passkeys", json!({})).await.json();
    assert_eq!(listed[0]["friendly_name"], "Phone");
    assert!(listed[0]["last_used_at"].is_string());

    let admin = format!("/auth/v1/admin/users/{}{path}", ada.id);
    let all = format!("/auth/v1/admin/users/{}/passkeys", ada.id);
    let listed = app.call("GET", &all).key(SECRET_KEY).send().await.json();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(app.call("GET", &all).token(&ada.token).send().await.status, StatusCode::FORBIDDEN);
    assert_eq!(bo.ask("DELETE", &path, json!({})).await.status, StatusCode::NOT_FOUND);
    let gone = app.call("DELETE", &admin).key(SECRET_KEY).send().await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    assert_eq!(ada.ask("DELETE", &path, json!({})).await.status, StatusCode::NOT_FOUND);

    // Whoever has a second factor uses it before changing what they sign in with.
    let factor = ada.enroll().await;
    assert_eq!(ada.verify(&factor, &Key::new()).await.status, StatusCode::OK);
    let low = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    for (method, path) in [("POST", "/passkeys/registration/options"), ("DELETE", path.as_str())] {
        let answer = low.ask(method, path, json!({})).await;
        assert_eq!(refusal(&answer), refused(403, "insufficient_aal"));
    }
}

#[tokio::test]
async fn opens_nothing_for_whoever_may_not_sign_in() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let key = Key::new();
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    for (change, wanted) in [
        ("banned_until = now() + interval '1 hour'", refused(403, "user_banned")),
        ("banned_until = null, email_confirmed_at = null", refused(403, "email_not_confirmed")),
        ("email_confirmed_at = now(), phone = '15550100001'", refused(403, "phone_not_confirmed")),
        ("phone_confirmed_at = now()", refused(200, "")),
    ] {
        app.database.run(&format!("update auth.users set {change}")).await;
        assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), wanted);
    }
    let guest = ask(&app, "/signup", json!({})).await.json();
    let token = guest["access_token"].as_str().unwrap().to_owned();
    let guest = Person { app: &app, id: String::new(), token };
    let answer = guest.ask("POST", "/passkeys/registration/options", json!({})).await;
    assert_eq!(refusal(&answer), refused(403, "no_authorization"));

    let begun = ask(&app, "/passkeys/authentication/options", json!({})).await.json();
    app.database.run("update auth.webauthn_challenges set expires_at = now()").await;
    let credential = key.get(&begun["options"], &ada.id);
    let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
    let late = ask(&app, "/passkeys/authentication/verify", body).await;
    assert_eq!(refusal(&late), refused(400, "webauthn_challenge_expired"));

    let app = App::with(|config| config.mfa_webauthn_enroll = true, |app| app).await;
    let answer = ask(&app, "/passkeys/authentication/options", json!({})).await;
    assert_eq!(refusal(&answer), refused(404, "passkey_disabled"));
    let ada = Person::new(&app, "ada").await;
    let begun = ada.challenge(&ada.enroll().await).await;
    assert_eq!(begun["error_code"], "mfa_webauthn_verify_not_enabled");
}

#[tokio::test]
async fn takes_no_answer_to_something_else() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let mut key = Key::new();
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    key.origin = "http://localhost:3001".into();
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());
    key.origin = SITE.into();
    key.site = "evil.example";
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());
    key.site = "localhost";
    let change = async |change: &dyn Fn(&mut Value)| {
        let begun = ask(&app, "/passkeys/authentication/options", json!({})).await.json();
        let mut credential = key.get(&begun["options"], &ada.id);
        let said = credential["response"]["clientDataJSON"].as_str().unwrap();
        let mut said = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(said).unwrap()).unwrap();
        change(&mut said);
        credential["response"]["clientDataJSON"] = json!(text(said.to_string()));
        let body = json!({ "challenge_id": begun["challenge_id"], "credential": credential });
        refusal(&ask(&app, "/passkeys/authentication/verify", body).await)
    };
    // In the order it was in, so signed; what is changed is not.
    assert_eq!(change(&|_| {}).await, refused(200, ""));
    assert_eq!(change(&|said| said["type"] = json!("webauthn.create")).await, failed());
    assert_eq!(change(&|said| said["challenge"] = json!("AAAA")).await, failed());
    assert_eq!(change(&|said| said["crossOrigin"] = json!(true)).await, failed());
    assert_eq!(change(&|said| said["topOrigin"] = json!("https://evil.example")).await, failed());
    assert_eq!(change(&|said| said["more"] = json!(1)).await, failed());
    key.flags = VERIFIED | SYNCED;
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());
    key.flags = PRESENT | VERIFIED;
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());

    let begun = ask(&app, "/passkeys/authentication/options", json!({})).await.json();
    for (body, wanted) in [
        (json!({}), "validation_failed"),
        (json!({ "challenge_id": "x", "credential": {} }), "validation_failed"),
        (json!({ "challenge_id": begun["challenge_id"] }), "validation_failed"),
        (
            json!({ "challenge_id": begun["challenge_id"], "credential": {} }),
            "webauthn_verification_failed",
        ),
    ] {
        let answer = ask(&app, "/passkeys/authentication/verify", body).await;
        assert_eq!(refusal(&answer), refused(400, wanted));
    }

    let factor = ada.enroll().await;
    let begun = ada.challenge(&factor).await;
    let path = format!("/factors/{factor}/verify");
    for (webauthn, message) in [
        (Value::Null, "WebAuthn config required"),
        (json!({ "type": "create" }), "credential_response required"),
        (
            json!({ "type": "make", "credential_response": {} }),
            "WebAuthn type must be create or request",
        ),
        (json!({ "type": "create", "credential_response": {} }), "Invalid credential_response"),
        (json!({ "type": "request", "credential_response": {} }), "Credential verification failed"),
    ] {
        let body = json!({ "challenge_id": begun["id"], "webauthn": webauthn });
        assert_eq!(ada.ask("POST", &path, body).await.json()["msg"], message);
    }
    // One they have is not to be made a second time.
    assert_eq!(ada.answer(&factor, &begun, &key).await.status, StatusCode::OK);
    let other = json!({ "factor_type": "webauthn", "friendly_name": "other" });
    let session = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    let raised = session.verify(&factor, &Key { count: 0, ..key }).await.json();
    let token = raised["access_token"].as_str().unwrap_or_default().to_owned();
    let ada = Person { app: &app, id: ada.id, token };
    let other = ada.ask("POST", "/factors", other).await.json()["id"].as_str().unwrap().to_owned();
    let options = &ada.challenge(&other).await["webauthn"]["credential_options"]["publicKey"];
    assert_eq!(options["excludeCredentials"][0]["transports"], json!(["usb", "nfc"]));
}

// Where this meets what else Auth keeps to.

/// With all of it on, and these rules.
async fn ruled(rules: &[(&str, &str)]) -> App {
    let rules = crate::rules::read(rules).ok().unwrap();
    let configure = |config: &mut Config| {
        on(config);
        config.auth_rate_limit = 0;
        config.auth_rules = rules;
        config.wallets = vec![ferrumbase::Chain::Ethereum];
    };
    App::with(configure, |app| app).await
}

#[tokio::test]
async fn keeps_a_record_of_passkeys_and_wallets() {
    let app = ruled(&[]).await;
    let ada = Person::new(&app, "ada").await;
    let key = Key::new();
    let made = ada.register(&key).await.json();
    let path = format!("/passkeys/{}", made["id"].as_str().unwrap());
    ada.ask("PATCH", &path, json!({ "friendly_name": "Phone" })).await;
    sign_in(&app, &key, &ada.id).await;
    ada.ask("DELETE", &path, json!({})).await;
    // What was refused is not in it.
    ada.ask("DELETE", &path, json!({})).await;
    let id = ada.register(&key).await.json()["id"].as_str().unwrap().to_owned();
    let path = format!("/auth/v1/admin/users/{}/passkeys/{id}", ada.id);
    app.call("DELETE", &path).key(SECRET_KEY).send().await;
    let record = "(select jsonb_agg(jsonb_build_array(payload->>'actor_username', payload->>'action', payload->>'log_type', (select array_agg(name order by name) from jsonb_object_keys((payload->'traits')::jsonb) name)) order by created_at) from auth.audit_log_entries where (payload->'traits')::jsonb ? 'passkey_id')";
    let own = |action: &str, kind: &str| json!(["ada@x.test", action, kind, ["passkey_id"]]);
    let expected = json!([
        own("passkey_created", "user"),
        own("passkey_updated", "user"),
        own("login", "account"),
        own("passkey_deleted", "user"),
        own("passkey_created", "user"),
        ["service_role", "passkey_deleted", "user", ["passkey_id", "user_id"]],
    ]);
    assert_eq!(app.database.scalar(record).await, expected);

    let app = ruled(&[]).await;
    let wallet = crate::web3::Wallet::new();
    let known = async || {
        assert_eq!(wallet.enter(&app).await.status, StatusCode::OK);
        let record = "(select jsonb_agg(jsonb_build_array(payload->>'action', payload->'traits'->'chain') order by created_at) from auth.audit_log_entries)";
        app.database.scalar(record).await
    };
    let first = json!([["user_signedup", null], ["login", "ethereum"]]);
    assert_eq!(known().await, first);
    let [new, login] = [first[0].clone(), first[1].clone()];
    assert_eq!(known().await, json!([new, login, ["login", null], login]));
}

#[tokio::test]
async fn holds_security_keys_to_what_other_factors_are_held_to() {
    let codes = [("MFA_RECOVERY_CODES_ENROLL", "true"), ("MFA_RECOVERY_CODES_VERIFY", "true")];
    let app = ruled(&codes).await;
    let mut ada = Person::new(&app, "ada").await;
    let factor = ada.enroll().await;
    let begin = |name: &str| json!({ "factor_type": "webauthn", "friendly_name": name });
    let again = ada.ask("POST", "/factors", begin("key")).await;
    assert_eq!(refusal(&again), refused(422, "mfa_factor_name_conflict"));
    let codes = ada.ask("POST", "/factors/recovery-codes", json!({})).await;
    assert_eq!(refusal(&codes), refused(403, "insufficient_aal"));
    let raised = ada.verify(&factor, &Key::new()).await.json();
    ada.token = raised["access_token"].as_str().unwrap().into();
    let low = Person::known(&app, "ada@x.test", ada.id.clone()).await;
    let more = low.ask("POST", "/factors", begin("other")).await;
    assert_eq!(refusal(&more), refused(403, "insufficient_aal"));

    // The key alone entitles to codes, and one of them stands in for it.
    let codes = ada.ask("POST", "/factors/recovery-codes", json!({})).await.json();
    let code = json!({ "code": codes["codes"][0] });
    let recovered = low.ask("POST", "/factors/recovery-codes/verify", code).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.json());
    let token = recovered.json()["access_token"].as_str().unwrap().to_owned();
    let raised = Person { app: &app, id: ada.id.clone(), token };
    let path = format!("/factors/{factor}");
    assert_eq!(raised.ask("DELETE", &path, json!({})).await.status, StatusCode::OK);

    let configure = |config: &mut Config| {
        on(config);
        config.mfa_max_factors = 1;
    };
    let app = App::with(configure, |app| app).await;
    let bo = Person::new(&app, "bo").await;
    bo.enroll().await;
    let more = bo.ask("POST", "/factors", begin("other")).await;
    assert_eq!(refusal(&more), refused(422, "too_many_enrolled_mfa_factors"));
}

#[tokio::test]
async fn counts_security_keys_with_codes_and_passkeys_with_sign_ins() {
    let names = ["MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY", "RATE_LIMIT_OTP", "RATE_LIMIT_VERIFY"];
    let app = ruled(&names.map(|name| (name, "1"))).await;
    let ada = Person::new(&app, "ada").await;
    let factor = ada.enroll().await;
    let mut other = Key::new();
    other.origin = "https://evil.example".into();
    let wrong = ada.verify(&factor, &other).await;
    assert_eq!(refusal(&wrong), refused(422, "mfa_verification_failed"));
    let key = Key::new();
    let late = ada.verify(&factor, &key).await;
    assert_eq!(refusal(&late), refused(429, "over_request_rate_limit"));
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    for _ in 0..3 {
        assert_eq!(sign_in(&app, &key, &ada.id).await.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn ends_sessions_by_passkey_and_by_wallet_as_others() {
    let renew = async |app: &App, session: &Value| {
        let body = json!({ "refresh_token": session["refresh_token"] });
        refusal(&ask(app, "/token?grant_type=refresh_token", body).await)
    };
    let (fine, over) = (refused(200, ""), refused(400, "session_expired"));
    let app = ruled(&[("SESSION_SINGLE_PER_USER", "true")]).await;
    let ada = Person::new(&app, "ada").await;
    let key = Key::new();
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    let first = sign_in(&app, &key, &ada.id).await.json();
    let second = sign_in(&app, &key, &ada.id).await.json();
    assert_eq!(renew(&app, &first).await, over);
    assert_eq!(renew(&app, &second).await, fine);

    let older = "update auth.sessions set created_at = created_at - interval '2 minutes'";
    let rested = "refreshed_at = now() at time zone 'utc' - interval '2 minutes'";
    for (rule, past) in [
        ("SESSION_TIMEBOX", older.to_owned()),
        ("SESSION_INACTIVITY_TIMEOUT", format!("{older}, {rested}")),
    ] {
        let app = ruled(&[(rule, "60")]).await;
        let session = crate::web3::Wallet::new().enter(&app).await.json();
        assert_eq!(renew(&app, &session).await, fine, "{rule}");
        let session = crate::web3::Wallet::new().enter(&app).await.json();
        app.database.run(&past).await;
        assert_eq!(renew(&app, &session).await, over, "{rule}");
    }

    // A passkey is one factor, so whoever has a second is asked for it.
    let app = ruled(&[("SESSION_ALLOW_LOW_AAL", "60")]).await;
    let ada = Person::new(&app, "ada").await;
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    assert!(sign_in(&app, &key, &ada.id).await.json()["expires_in"].as_i64() > Some(60));
    let factor = ada.enroll().await;
    let raised = ada.verify(&factor, &Key::new()).await.json();
    assert!(raised["expires_in"].as_i64() > Some(60));
    let low = sign_in(&app, &key, &ada.id).await.json();
    assert!(low["expires_in"].as_i64() <= Some(60));
    app.database.run(older).await;
    assert_eq!(renew(&app, &low).await, over);
    assert_eq!(renew(&app, &raised).await, fine);
}

#[tokio::test]
async fn leaves_no_way_in_to_an_account_of_which_a_trace_is_left() {
    let app = ruled(&[]).await;
    let ada = Person::new(&app, "ada").await;
    let key = Key::new();
    assert_eq!(ada.register(&key).await.status, StatusCode::OK);
    let factor = ada.enroll().await;
    assert_eq!(ada.verify(&factor, &Key::new()).await.status, StatusCode::OK);
    let wallet = crate::web3::Wallet::new();
    let holder = wallet.enter(&app).await.json()["user"]["id"].as_str().unwrap().to_owned();
    for id in [&ada.id, &holder] {
        let call = app.call("DELETE", &format!("/auth/v1/admin/users/{id}")).key(SECRET_KEY);
        let gone = call.json(json!({ "should_soft_delete": true })).send().await;
        assert_eq!(gone.status, StatusCode::OK);
    }
    let left = "(select count(*) from auth.webauthn_credentials) + (select count(*) from auth.mfa_factors)";
    assert_eq!(app.database.scalar(left).await, 0);
    assert_eq!(refusal(&sign_in(&app, &key, &ada.id).await), failed());
    // The wallet is its owner's still, who begins anew.
    let anew = wallet.enter(&app).await.json();
    assert!(anew["user"]["id"].is_string());
    assert_ne!(anew["user"]["id"], holder.as_str());
}

#[tokio::test]
async fn names_a_passkey_after_a_phone_where_there_is_no_address() {
    let app = App::with(on, |app| app).await;
    let ada = Person::new(&app, "ada").await;
    let phone = "email = null, phone = '15550100001', phone_confirmed_at = now()";
    app.database.run(&format!("update auth.users set {phone}")).await;
    let user = &ada.begin().await["options"]["user"];
    let number = json!("15550100001");
    assert_eq!((&user["name"], &user["displayName"]), (&number, &number));
}
