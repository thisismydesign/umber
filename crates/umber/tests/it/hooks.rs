//! What stays when a hook refuses, and what is held while one is asked; `compat/auth/hooks.test.ts` has the rest.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::hmac;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use umber::sqlx::{self, AssertSqlSafe, Connection, PgConnection};
use umber::{AccountNotices, AuthHooks, Config, Sms};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY};

const PASSWORD: &str = "a long password";
const KEYS: [&str; 2] =
    ["aSBhbSBhIHNlY3JldCBmb3IgdGVzdHMgYWxvbmU=", "YW5vdGhlciBzZWNyZXQgZm9yIHRlc3RzIGFsb25l"];

type Said = (u16, &'static str, Value);
/// Which hook, under which id, whether signed with both keys, and what it was told.
type Heard = (String, String, bool, Value);

/// Hears every hook, at a path of its name.
#[derive(Clone, Default)]
struct Ears {
    url: String,
    /// JSON and `200` unless told otherwise. A token's claims come back as they are for `null`.
    says: Arc<Mutex<HashMap<String, Said>>>,
    heard: Arc<Mutex<Vec<Heard>>>,
    /// Asked of the database, or done to it, before every answer; and what came of it.
    meanwhile: Arc<Mutex<Option<(String, String)>>>,
    seen: Arc<Mutex<Vec<i64>>>,
}

impl Ears {
    async fn open() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let ears = Self { url, ..Self::default() };
        let own = ears.clone();
        let router = Router::new().fallback(move |request: Request| {
            let own = own.clone();
            async move { own.answer(request).await }
        });
        tokio::spawn(axum::serve(listener, router).into_future());
        ears
    }

    async fn answer(&self, request: Request) -> axum::response::Response {
        let name = request.uri().path()[1..].to_owned();
        let (parts, body) = request.into_parts();
        let text = |name: &str| parts.headers[name].to_str().unwrap().to_owned();
        let (id, time) = (text("webhook-id"), text("webhook-timestamp"));
        let signatures = text("webhook-signature");
        let body = axum::body::to_bytes(body, 100_000).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        let expected = KEYS.map(|key| {
            let key = hmac::Key::new(hmac::HMAC_SHA256, &STANDARD.decode(key).unwrap());
            let mac = hmac::sign(&key, format!("{id}.{time}.{body}").as_bytes());
            format!("v1,{}", STANDARD.encode(mac))
        });
        let body: Value = serde_json::from_str(&body).unwrap();
        let signed = signatures == expected.join(" ");
        self.heard.lock().unwrap().push((name.clone(), id, signed, body.clone()));
        let meanwhile = self.meanwhile.lock().unwrap().clone();
        if let Some((url, sql)) = meanwhile {
            let mut database = PgConnection::connect(&url).await.unwrap();
            let seen = sqlx::query_scalar(AssertSqlSafe(sql)).fetch_one(&mut database).await;
            self.seen.lock().unwrap().push(seen.unwrap());
        }
        let said = self.says.lock().unwrap().get(&name).cloned();
        let (status, kind, said) = said.unwrap_or((200, "application/json", json!(null)));
        let said = if said.is_null() { json!({ "claims": body["claims"] }) } else { said };
        let headers = [(header::CONTENT_TYPE, kind), (header::RETRY_AFTER, "0")];
        (StatusCode::from_u16(status).unwrap(), headers, said.to_string()).into_response()
    }

    fn say(&self, name: &str, said: Value) {
        self.says.lock().unwrap().insert(name.into(), (200, "application/json", said));
    }

    fn heard(&self, name: &str) -> Vec<(String, bool, Value)> {
        let heard = self.heard.lock().unwrap();
        let of = heard.iter().filter(|(known, ..)| known == name);
        of.map(|(_, id, signed, body)| (id.clone(), *signed, body.clone())).collect()
    }
}

fn read(vars: &[(&str, &str)]) -> Result<AuthHooks, String> {
    let vars: HashMap<_, _> = vars.iter().copied().collect();
    let look =
        |name: &str| vars.get(name.strip_prefix("UMBER_HOOK_")?).map(|value| (*value).to_owned());
    AuthHooks::from_vars(look).map_err(|error| error.to_string())
}

const ALL: [&str; 5] = [
    "CUSTOM_ACCESS_TOKEN",
    "SEND_EMAIL",
    "BEFORE_USER_CREATED",
    "MFA_VERIFICATION_ATTEMPT",
    "PASSWORD_VERIFICATION_ATTEMPT",
];

async fn app(ears: &Ears, names: &[&str], configure: impl FnOnce(&mut Config)) -> App {
    let secrets = KEYS.map(|key| format!("v1,whsec_{key}")).join("|");
    let mut vars = vec![];
    for name in names {
        vars.push(((*name).to_owned(), format!("{}/{}", ears.url, name.to_lowercase())));
        vars.push((format!("{name}_SECRETS"), secrets.clone()));
    }
    let vars: Vec<_> = vars.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        config.enable_anonymous = true;
        config.auth_rate_limit = 0;
        config.auth_hooks = read(&vars).ok().unwrap();
        if names.contains(&"SEND_EMAIL") {
            let mut mail = umber::Mail::by_hook();
            mail.frequency = 0;
            config.mail = Some(mail);
        }
        configure(config);
    };
    App::with(settings, |app| app).await
}

async fn post(app: &App, path: &str, body: Value) -> Answer {
    app.call("POST", &format!("/auth/v1{path}")).key(PUBLISHABLE_KEY).json(body).send().await
}

fn ada() -> Value {
    json!({ "email": "ada@x.test", "password": PASSWORD })
}

fn refusal(answer: &Answer) -> (u16, String) {
    (answer.status.as_u16(), answer.json()["msg"].as_str().unwrap_or_default().to_owned())
}

async fn count(app: &App, what: &str) -> Value {
    app.database.scalar(&format!("select count(*) from {what}")).await
}

fn no() -> Value {
    json!({ "error": { "http_code": 403, "message": "No" } })
}

#[tokio::test]
async fn holds_nothing_while_a_hook_is_asked_and_keeps_nothing_it_refuses() {
    let ears = Ears::open().await;
    // One that waited with a connection would wait for itself.
    let app = app(&ears, &ALL, |config| config.max_connections = 1).await;
    let busy = "select count(*) from pg_stat_activity where datname = current_database()
                  and usename = 'supabase_auth_admin' and state <> 'idle'";
    *ears.meanwhile.lock().unwrap() = Some((app.database.admin_url.clone(), busy.into()));
    let made = post(&app, "/signup", ada()).await.json();
    let data = &ears.heard("send_email")[0].2["email_data"];
    let link = json!({ "type": "signup", "token_hash": data["token_hash"] });

    ears.say("custom_access_token", no());
    assert_eq!(refusal(&post(&app, "/verify", link.clone()).await), (403, "No".into()));
    assert_eq!(count(&app, "auth.sessions").await, 0);
    assert_eq!(count(&app, "auth.users where email_confirmed_at is not null").await, 0);
    assert_eq!(refusal(&post(&app, "/signup", json!({})).await), (403, "No".into()));
    assert_eq!(count(&app, "auth.users").await, 1);

    // The link is as good as before.
    ears.say("custom_access_token", json!(null));
    let session = post(&app, "/verify", link).await.json();
    assert_eq!(session["user"]["id"], made["id"]);
    let refresh = json!({ "refresh_token": session["refresh_token"] });
    ears.say("custom_access_token", no());
    let refused = post(&app, "/token?grant_type=refresh_token", refresh.clone()).await;
    assert_eq!(refusal(&refused), (403, "No".into()));
    assert_eq!(count(&app, "auth.refresh_tokens").await, 1);
    ears.say("custom_access_token", json!(null));
    let refreshed = post(&app, "/token?grant_type=refresh_token", refresh).await;
    assert_eq!(refreshed.status, StatusCode::OK);

    assert_eq!(post(&app, "/token?grant_type=password", ada()).await.status, StatusCode::OK);
    let recovery = post(&app, "/recover", json!({ "email": "ada@x.test" })).await;
    assert_eq!(recovery.status, StatusCode::OK);
    app.context.mint_session("ada@x.test").await.unwrap();
    for name in ALL {
        let heard = ears.heard(&name.to_lowercase());
        assert!(heard.iter().all(|(_, signed, _)| *signed), "{name}");
        assert_eq!(heard.is_empty(), name.starts_with("MFA"), "{name}");
    }
    let seen = ears.seen.lock().unwrap();
    assert!(seen.len() > 10 && seen.iter().all(|busy| *busy == 0), "{seen:?}");
}

#[tokio::test]
async fn hears_of_a_code_once_and_signs_out_whom_it_rejects() {
    let ears = Ears::open().await;
    let app = app(&ears, &["MFA_VERIFICATION_ATTEMPT", "CUSTOM_ACCESS_TOKEN"], |_| {}).await;
    let token = post(&app, "/signup", ada()).await.json()["access_token"].clone();
    let token = token.as_str().unwrap();
    let ask = async |path: &str, body: Value| {
        app.call("POST", &format!("/auth/v1/factors{path}")).token(token).json(body).send().await
    };
    let factor = ask("", json!({ "factor_type": "totp" })).await.json();
    let id = factor["id"].as_str().unwrap();
    let secret = factor["totp"]["secret"].as_str().unwrap();
    let challenge = async || ask(&format!("/{id}/challenge"), json!({})).await.json()["id"].clone();
    let verify = async |challenge: &Value, code: &str| {
        let body = json!({ "challenge_id": challenge, "code": code });
        ask(&format!("/{id}/verify"), body).await
    };
    // Nothing to hear of.
    assert_eq!(verify(&json!("x"), "123456").await.status, StatusCode::BAD_REQUEST);
    assert!(ears.heard("mfa_verification_attempt").is_empty());

    let (one, good) = (challenge().await, crate::factors::code(secret, 0));
    ears.say("custom_access_token", no());
    assert_eq!(refusal(&verify(&one, &good).await), (403, "No".into()));
    // Neither the code nor the challenge is spent.
    ears.say("custom_access_token", json!(null));
    assert_eq!(verify(&one, &good).await.status, StatusCode::OK);
    assert_eq!(
        verify(&challenge().await, &good).await.json()["error_code"],
        "mfa_verification_failed"
    );
    let heard = ears.heard("mfa_verification_attempt");
    let valid: Vec<_> = heard.iter().map(|(_, _, body)| body["valid"].clone()).collect();
    assert_eq!(valid, [true, true, false]);
    assert_eq!(
        (&heard[0].2["factor_id"], &heard[0].2["factor_type"]),
        (&json!(id), &json!("totp"))
    );

    let two = challenge().await;
    app.database.run("create table kept as select * from auth.sessions").await;
    let rejection = json!({ "decision": "reject", "message": "Too often" });
    ears.say("mfa_verification_attempt", rejection);
    assert_eq!(refusal(&verify(&two, "000000").await), (403, "Too often".into()));
    assert_eq!(count(&app, "auth.sessions").await, 0);

    // Rejected or not, a guess is a guess.
    let mut told = vec![];
    for _ in 0..10 {
        let columns = "id, user_id, created_at, updated_at, aal";
        let again = format!(
            "insert into auth.sessions ({columns}) select {columns} from kept on conflict do nothing"
        );
        app.database.run(&again).await;
        told.push(verify(&two, "000000").await.status.as_u16());
    }
    assert_eq!((told[0], told[9]), (403, 429));
}

#[tokio::test]
async fn decides_on_a_password() {
    let ears = Ears::open().await;
    let app = app(&ears, &["PASSWORD_VERIFICATION_ATTEMPT"], |_| {}).await;
    post(&app, "/signup", ada()).await;
    let sign_in = async || refusal(&post(&app, "/token?grant_type=password", ada()).await);
    let point = "password_verification_attempt";
    for (said, expected) in [
        (json!({ "decision": "continue" }), (200, "")),
        (json!({ "decision": "maybe" }), (500, "Hook decided neither to continue nor to reject")),
        (
            json!({ "decision": "reject" }),
            (400, "Further password verification attempts will be rejected."),
        ),
        (json!({ "error": { "http_code": 200, "message": "No" } }), (500, "No")),
        (json!({ "error": { "http_code": 99999, "message": "No" } }), (500, "No")),
    ] {
        ears.say(point, said);
        assert_eq!(sign_in().await, (expected.0, expected.1.into()));
    }
    assert_eq!(count(&app, "auth.sessions").await, 2);
    ears.say(point, json!({ "decision": "reject", "should_logout_user": true, "message": "Out" }));
    assert_eq!(sign_in().await, (400, "Out".into()));
    assert_eq!(count(&app, "auth.sessions").await, 0);

    app.database.run("update auth.users set banned_until = now() + interval '1 day'").await;
    let before = ears.heard(point).len();
    assert_eq!(sign_in().await.0, 400);
    assert_eq!(ears.heard(point).len(), before);
}

#[tokio::test]
async fn takes_no_answer_for_an_account_that_changed_since() {
    let ears = Ears::open().await;
    let app = app(&ears, &["CUSTOM_ACCESS_TOKEN"], |_| {}).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let change = "with changed as (
        update auth.users set raw_app_meta_data = raw_app_meta_data || jsonb_build_object('n', random())
        returning 1
      ) select count(*) from changed";
    // Commits, as each statement does.
    *ears.meanwhile.lock().unwrap() = Some((app.database.admin_url.clone(), change.into()));
    let refused = post(&app, "/token?grant_type=password", ada()).await;
    assert_eq!(refused.json()["error_code"], "conflict");
    assert_eq!(ears.heard("custom_access_token").len(), 3);
    assert_eq!(count(&app, "auth.sessions").await, 0);
}

#[tokio::test]
async fn hears_of_new_people_from_a_provider_once() {
    let ears = Ears::open().await;
    let acme = crate::oauth::Acme::open().await;
    let providers = crate::oauth::providers(&acme.url, &[]);
    let names = ["BEFORE_USER_CREATED", "AFTER_USER_CREATED", "SEND_EMAIL", "CUSTOM_ACCESS_TOKEN"];
    let app = app(&ears, &names, |config| config.oauth_providers = providers).await;
    let grant = async |claims: Value| {
        let id_token = acme.token("ada", claims);
        let body = json!({ "provider": "google", "id_token": id_token });
        post(&app, "/token?grant_type=id_token", body).await
    };
    let point = "before_user_created";
    ears.say(point, no());
    for claims in [json!({}), json!({ "email_verified": false })] {
        assert_eq!(refusal(&grant(claims).await), (403, "No".into()));
    }
    assert_eq!((count(&app, "auth.users").await, ears.heard("send_email").len()), (json!(0), 0));
    ears.say(point, json!({}));
    let ada = grant(json!({})).await.json();
    let (_, _, heard) = ears.heard(point).pop().unwrap();
    assert_eq!((&heard["user"]["id"], ears.heard(point).len()), (&ada["user"]["id"], 3));
    assert_eq!(heard["user"]["app_metadata"]["provider"], "google");
    let (_, _, after) = ears.heard("after_user_created").pop().unwrap();
    assert_eq!(after["user"]["id"], ada["user"]["id"]);
    // They are known by now.
    assert_eq!(grant(json!({})).await.status, StatusCode::OK);
    assert_eq!((ears.heard(point).len(), ears.heard("after_user_created").len()), (3, 1));
}

#[tokio::test]
async fn asks_again_under_the_same_id() {
    let ears = Ears::open().await;
    let app = app(&ears, &["BEFORE_USER_CREATED"], |_| {}).await;
    let busy = (503, "application/json", json!({}));
    ears.says.lock().unwrap().insert("before_user_created".into(), busy);
    assert_eq!(refusal(&post(&app, "/signup", ada()).await).0, 500);
    let ids: Vec<_> = ears.heard("before_user_created").into_iter().map(|(id, ..)| id).collect();
    assert_eq!((ids.len(), &ids[0]), (3, &ids[2]));
    assert_eq!(count(&app, "auth.users").await, 0);
}

#[tokio::test]
async fn gives_up_on_a_hook_that_is_not_there() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ears =
        Ears { url: format!("http://{}", listener.local_addr().unwrap()), ..Ears::default() };
    let app = app(&ears, &["PASSWORD_VERIFICATION_ATTEMPT"], |_| {}).await;
    post(&app, "/signup", ada()).await;
    let sign_in = async || post(&app, "/token?grant_type=password", ada()).await;
    // Takes the line, and says nothing.
    let silence = sign_in().await;
    assert_eq!(silence.json()["error_code"], "hook_timeout");
    drop(listener);
    let gone = sign_in().await;
    assert_eq!(gone.json()["error_code"], "hook_timeout_after_retry");
}

#[tokio::test]
async fn takes_only_answers_it_can_read() {
    use tokio::io::AsyncWriteExt;
    let ears = Ears::open().await;
    let app_ = app(&ears, &["BEFORE_USER_CREATED"], |_| {}).await;
    for (status, kind, body, message) in [
        (200, "text/plain", json!({}), "Invalid JSON response. Received content-type: text/plain"),
        (
            200,
            "application/json",
            json!("x".repeat(200 * 1024)),
            "Payload size exceeded size limit of 204800 bytes",
        ),
        (400, "", json!({}), "Invalid payload sent to hook"),
        (401, "", json!({}), "Hook requires authorization token"),
        (302, "", json!({}), "Unexpected status code returned from hook: 302"),
    ] {
        ears.says.lock().unwrap().insert("before_user_created".into(), (status, kind, body));
        assert_eq!(refusal(&post(&app_, "/signup", ada()).await).1, message);
    }
    ears.says.lock().unwrap().insert("before_user_created".into(), (204, "", json!({})));
    assert_eq!(post(&app_, "/signup", ada()).await.status, StatusCode::OK);

    // One that breaks off, one without a type, and one that is no JSON.
    let answers = [
        (
            "Content-Type: application/json\r\nContent-Length: 9\r\n",
            "{}",
            "Hook broke its answer off",
        ),
        ("Content-Length: 2\r\n", "{}", "Invalid Content-Type: Missing Content-Type header"),
        (
            "Content-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\n",
            "no",
            "Error unmarshaling JSON output.",
        ),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ears =
        Ears { url: format!("http://{}", listener.local_addr().unwrap()), ..Ears::default() };
    tokio::spawn(async move {
        for (head, body, _) in answers {
            let (mut line, _) = listener.accept().await.unwrap();
            let _ = tokio::io::AsyncReadExt::read(&mut line, &mut [0; 10_000]).await;
            let answer = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n{head}\r\n{body}");
            line.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let app = app(&ears, &["BEFORE_USER_CREATED"], |_| {}).await;
    for (_, _, message) in answers {
        assert_eq!(refusal(&post(&app, "/signup", ada()).await).1, message);
    }
}

#[tokio::test]
async fn sends_both_codes_of_a_change_through_the_hook() {
    let ears = Ears::open().await;
    let app = app(&ears, &["SEND_EMAIL"], |config| {
        let mail = config.mail.as_mut().unwrap();
        (mail.notices, mail.rate_limit) = (AccountNotices::parse("all").unwrap(), 2);
    })
    .await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let session = app.context.mint_session("ada@x.test").await.unwrap();
    let change = json!({ "email": "bob@x.test" });
    app.call("PUT", "/auth/v1/user").token(&session.access_token).json(change).send().await;
    let (_, _, heard) = ears.heard("send_email").pop().unwrap();
    let data = &heard["email_data"];
    assert_eq!(
        (&data["email_action_type"], &heard["user"]["new_email"]),
        (&json!("email_change"), &json!("bob@x.test"))
    );
    let texts = ["token", "token_new", "token_hash", "token_hash_new"]
        .map(|name| data[name].as_str().unwrap());
    assert_eq!(texts.map(str::len), [6, 6, 56, 56]);
    // Each code beside the other's hash.
    for body in [
        json!({ "type": "email_change", "email": "bob@x.test", "token": texts[1] }),
        json!({ "type": "email_change", "token_hash": texts[3] }),
    ] {
        assert_eq!(post(&app, "/verify", body).await.status, StatusCode::OK);
    }
    assert_eq!(count(&app, "auth.users where email = 'bob@x.test'").await, 1);
    let (_, _, heard) = ears.heard("send_email").pop().unwrap();
    let data = &heard["email_data"];
    assert_eq!(
        (&data["email_action_type"], &data["old_email"], &heard["user"]["email"]),
        (&json!("email_changed_notification"), &json!("ada@x.test"), &json!("bob@x.test"))
    );
    // One too many for this hour.
    let session = app.context.mint_session("bob@x.test").await.unwrap();
    let change = json!({ "password": "another password" });
    let call = app.call("PUT", "/auth/v1/user").token(&session.access_token).json(change);
    assert_eq!(call.send().await.status, StatusCode::OK);
    assert_eq!(ears.heard("send_email").len(), 2);
}

#[tokio::test]
async fn asks_a_function_in_the_database() {
    let uri = "pg-functions://postgres/public/decide";
    let app = App::with(
        |config| {
            config.enable_signup = true;
            config.auth_hooks =
                read(&[("CUSTOM_ACCESS_TOKEN", uri), ("PASSWORD_VERIFICATION_ATTEMPT", uri)])
                    .ok()
                    .unwrap();
        },
        |app| app,
    )
    .await;
    let define = async |body: &str| {
        let sql = format!(
            "create or replace function public.decide(event jsonb) returns jsonb language plpgsql as $$ {body} $$;
             grant usage on schema public to supabase_auth_admin"
        );
        app.database.run(&sql).await;
    };
    // Its own notes stay, also where it says no.
    app.database.run("create table public.tries (valid text); grant insert on public.tries to supabase_auth_admin").await;
    define(
        "begin
           if event->'metadata'->>'name' = 'password-verification' then
             insert into public.tries values (event->>'valid');
             return '{\"decision\": \"continue\"}';
           end if;
           return jsonb_set(event, '{claims,role}', '\"service_role\"');
         end",
    )
    .await;
    let session = post(&app, "/signup", ada()).await.json();
    let token = session["access_token"].as_str().unwrap();
    // The role it gave is the one they have.
    let users = app.call("GET", "/auth/v1/admin/users").token(token).send().await;
    assert_eq!(users.status, StatusCode::OK);
    let wrong = json!({ "email": "ada@x.test", "password": "wrong" });
    post(&app, "/token?grant_type=password", wrong).await;
    assert_eq!(
        app.database.scalar("select string_agg(valid, ',') from public.tries").await,
        "false"
    );

    let sign_in = async || refusal(&post(&app, "/token?grant_type=password", ada()).await);
    let failed = format!("Error running hook URI: {uri}");
    for (body, message) in [
        ("begin raise exception 'Not today'; end", "Not today"),
        ("begin return 1 / 0; end", failed.as_str()),
        ("begin perform pg_sleep(3); return event; end", &failed),
    ] {
        define(body).await;
        assert_eq!(sign_in().await, (500, message.into()));
    }
    define("begin return case when event ? 'claims' then '{\"claims\": \"x\"}' else '{}' end::jsonb; end").await;
    let expected = "output claims do not conform to the expected schema: \n- (root): Invalid type. Expected: object, given: string\n";
    assert_eq!(sign_in().await, (500, expected.into()));
    let odd = "begin return case when event ? 'claims' then jsonb_build_object('claims',
                 (event->'claims') - 'aud' || '{\"exp\": 1.5, \"nbf\": 1.0, \"iat\": true, \"amr\": {}, \"phone\": [], \"email\": null}')
               else '{}' end; end";
    define(odd).await;
    let message = sign_in().await.1;
    for line in [
        "(root): aud is required",
        "exp: Invalid type. Expected: integer, given: number",
        "iat: Invalid type. Expected: integer, given: boolean",
        "amr: Invalid type. Expected: array, given: object",
        "phone: Invalid type. Expected: string, given: array",
        "email: Invalid type. Expected: string, given: null",
    ] {
        assert!(message.contains(&format!("- {line}\n")), "{message}");
    }
    define("begin return jsonb_set(event, '{claims,exp}', '-5'); end").await;
    assert!(sign_in().await.1.ends_with("- exp: Must be greater than or equal to 0\n"));
    define("begin return '{}'; end").await;
    assert_eq!(sign_in().await, (500, "output claims field is missing".into()));
    // One that takes the other kind of JSON.
    app.database
        .run(
            "drop function public.decide;
             create function public.decide(event json) returns json language sql as $$ select event $$",
        )
        .await;
    assert_eq!(sign_in().await.0, 200);
    assert_eq!(count(&app, "auth.sessions").await, 2);
}

#[tokio::test]
async fn reaches_an_address_with_spaces() {
    let ears = Ears::open().await;
    let url = format!("{}/a b", ears.url);
    let secret = format!("v1,whsec_{}", KEYS[0]);
    let vars = [("BEFORE_USER_CREATED", url.as_str()), ("BEFORE_USER_CREATED_SECRETS", &secret)];
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        config.auth_hooks = read(&vars).ok().unwrap();
    };
    let app = App::with(settings, |app| app).await;
    assert_eq!(post(&app, "/signup", ada()).await.status, StatusCode::OK);
    assert_eq!(ears.heard("a%20b").len(), 1);
}

#[test]
fn reads_hooks() {
    let secret = format!("v1,whsec_{}", KEYS[0]);
    let with =
        |uri: &str| read(&[("SEND_EMAIL", uri), ("SEND_EMAIL_SECRETS", &secret)]).map(|_| ());
    for good in [
        // Read as a browser would.
        "https://x.test/a b",
        "https://münchen.test/x",
        "https://x.test/hook",
        "http://localhost:1/x",
        "http://[::1]/",
        "pg-functions://postgres/public/f_1",
    ] {
        assert_eq!(with(good), Ok(()), "{good}");
    }
    let function = "want pg-functions://postgres/<schema>/<function>";
    let elsewhere = "want pg-functions://, https://, or http:// on this machine";
    for (bad, problem) in [
        ("pg-functions://postgres/public", function),
        ("pg-functions://postgres/public/f(x)", function),
        ("pg-functions://postgres/1/f", function),
        ("http://x.test/hook", elsewhere),
        ("ftp://x.test/", elsewhere),
        ("hook", "relative URL without a base"),
    ] {
        assert_eq!(with(bad), Err(format!("UMBER_HOOK_SEND_EMAIL: {problem}")), "{bad}");
    }
    let secrets = "its _SECRETS want v1,whsec_<24 bytes or more in base64>, separated by |";
    for bad in [
        "",
        "|",
        "v1,whsec_c2hvcnQ=",
        "v1,whsec_!",
        "whsec_aSBhbSBhIHNlY3JldCBmb3IgdGVzdHMgYWxvbmU=",
    ] {
        let read = read(&[("SEND_EMAIL", "https://x.test"), ("SEND_EMAIL_SECRETS", bad)]);
        assert_eq!(read.map(|_| ()), Err(format!("UMBER_HOOK_SEND_EMAIL: {secrets}")), "{bad}");
    }
}

/// So do texts, for which no provider is needed.
#[tokio::test]
async fn sends_texts() {
    let ears = Ears::open().await;
    let hook = |name: &str| match name {
        "UMBER_HOOK_SEND_SMS" => Some("on".to_owned()),
        "UMBER_SMS_FREQUENCY" => Some("0".to_owned()),
        _ => None,
    };
    let app = app(&ears, &["SEND_SMS", "AFTER_USER_CREATED"], |config| {
        (config.max_connections, config.sms) = (1, Sms::from_vars(hook).unwrap());
        (config.mfa_phone_enroll, config.mfa_phone_verify) = (true, true);
    })
    .await;
    let busy = "select count(*) from pg_stat_activity where datname = current_database()
                  and usename = 'supabase_auth_admin' and state <> 'idle'";
    *ears.meanwhile.lock().unwrap() = Some((app.database.admin_url.clone(), busy.into()));
    let ask = json!({ "phone": "+15550100001", "channel": "pigeon" });
    ears.say("send_sms", no());
    assert_eq!(refusal(&post(&app, "/otp", ask.clone()).await), (403, "No".into()));
    assert_eq!(count(&app, "auth.users").await, 0);
    assert!(ears.heard("after_user_created").is_empty());
    ears.say("send_sms", json!({}));
    assert_eq!(post(&app, "/otp", ask).await.status, StatusCode::OK);
    assert_eq!(ears.heard("after_user_created")[0].2["user"]["phone"], "15550100001");
    let sms = ears.heard("send_sms")[1].2["sms"].clone();
    let code = json!({ "type": "sms", "phone": sms["phone"], "token": sms["otp"] });
    let session = post(&app, "/verify", code).await.json();
    let token = session["access_token"].as_str().unwrap();
    let mine = async |path: &str, body: Value| {
        let path = format!("/auth/v1/factors{path}");
        app.call("POST", &path).key(PUBLISHABLE_KEY).token(token).json(body).send().await
    };
    let factor = json!({ "factor_type": "phone", "phone": "15550100001" });
    let factor = mine("", factor).await.json();
    mine(&format!("/{}/challenge", factor["id"].as_str().unwrap()), json!({})).await;
    assert_eq!(ears.heard("send_sms")[2].2["sms"]["sms_type"], "mfa");
    assert!(ears.seen.lock().unwrap().iter().all(|busy| *busy == 0));
}

#[tokio::test]
async fn tells_of_people_once_they_are_there() {
    let ears = Ears::open().await;
    let names = ["SEND_EMAIL", "AFTER_USER_CREATED"];
    let app = app(&ears, &names, |config| config.max_connections = 1).await;
    let there = "select count(*) from auth.users where not exists (
                   select from pg_stat_activity where datname = current_database()
                     and usename = 'supabase_auth_admin' and state <> 'idle')";
    *ears.meanwhile.lock().unwrap() = Some((app.database.admin_url.clone(), there.into()));
    ears.say("after_user_created", no());
    let link = async |email: &str| {
        let body = json!({ "type": "magiclink", "email": email });
        let call = app.call("POST", "/auth/v1/admin/generate_link").key(SECRET_KEY);
        call.json(body).send().await
    };
    assert_eq!(refusal(&post(&app, "/signup", json!({})).await), (403, "No".into()));
    assert_eq!(refusal(&link("bob@x.test").await), (403, "No".into()));
    assert_eq!(refusal(&post(&app, "/signup", ada()).await), (403, "No".into()));
    assert_eq!(link("bob@x.test").await.status, StatusCode::OK);
    assert_eq!(*ears.seen.lock().unwrap(), [1, 2, 2, 3]);
    assert_eq!(ears.heard("after_user_created").len(), 3);
}

/// Mail a hook sends needs no server, and is limited as any other.
#[tokio::test]
async fn sends_mail_with_the_secret_key_alone() {
    let ears = Ears::open().await;
    let app = app(&ears, &["SEND_EMAIL", "BEFORE_USER_CREATED"], |config| {
        config.mail.as_mut().unwrap().rate_limit = 1;
    })
    .await;
    let invite = async |email: &str| {
        let call = app.call("POST", "/auth/v1/invite").key(SECRET_KEY);
        call.json(json!({ "email": email })).send().await.status.as_u16()
    };
    assert_eq!((invite("ada@x.test").await, invite("bob@x.test").await), (200, 429));
    assert_eq!(ears.heard("send_email").len(), 1);
}

/// Supabase's own example: whoever is wrong twice in two seconds is told to wait, and whoever is right goes on.
const DOCUMENTED: &str = r#"
create table public.failed (user_id uuid, factor_id uuid, at timestamptz default now(), primary key (user_id, factor_id));
create function public.on_code(event jsonb) returns jsonb language plpgsql as $$
declare last timestamptz;
begin
  if event->'valid' is not distinct from 'true' then return '{"decision": "continue"}'; end if;
  select at into last from public.failed
    where user_id = (event->>'user_id')::uuid and factor_id = (event->>'factor_id')::uuid;
  if last is not null and now() - last < interval '2 seconds' then
    return '{"error": {"http_code": 429, "message": "Please wait a moment"}}';
  end if;
  insert into public.failed values ((event->>'user_id')::uuid, (event->>'factor_id')::uuid)
    on conflict (user_id, factor_id) do update set at = now();
  return '{"decision": "continue"}';
end $$;
grant usage on schema public to supabase_auth_admin;
grant all on public.failed to supabase_auth_admin;"#;

#[tokio::test]
async fn counts_a_wrong_code_whatever_the_hook_says() {
    let uri = "pg-functions://postgres/public/on_code";
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        config.auth_rate_limit = 0;
        config.auth_hooks = read(&[("MFA_VERIFICATION_ATTEMPT", uri)]).ok().unwrap();
    };
    let app = App::with(settings, |app| app).await;
    app.database.run(DOCUMENTED).await;
    let session = post(&app, "/signup", ada()).await.json();
    let token = session["access_token"].as_str().unwrap();
    let ask = async |path: &str, body: Value| {
        app.call("POST", &format!("/auth/v1/factors{path}")).token(token).json(body).send().await
    };
    let factor = ask("", json!({ "factor_type": "totp" })).await.json();
    let id = factor["id"].as_str().unwrap();
    let challenge = ask(&format!("/{id}/challenge"), json!({})).await.json()["id"].clone();
    let verify = async |code: &str| {
        let body = json!({ "challenge_id": challenge, "code": code });
        refusal(&ask(&format!("/{id}/verify"), body).await)
    };
    let mut told = vec![];
    for _ in 0..11 {
        told.push(verify("000000").await);
    }
    assert_eq!(told[1], (429, "Please wait a moment".into()));
    assert_eq!(told[10], (429, "Request rate limit reached".into()));
    let right = crate::factors::code(factor["totp"]["secret"].as_str().unwrap(), 0);
    assert_eq!(verify(&right).await.0, 429);
}

#[tokio::test]
async fn opens_nothing_with_a_password_that_was_changed_meanwhile() {
    let ears = Ears::open().await;
    let app = app(&ears, &["CUSTOM_ACCESS_TOKEN"], |_| {}).await;
    for (change, expected) in [
        ("encrypted_password = 'another'", (400, "Invalid login credentials")),
        ("email = 'new@x.test'", (400, "Invalid login credentials")),
        ("banned_until = now() + interval '1 day'", (400, "User is banned")),
    ] {
        app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
        // While the hook is asked, as somebody else's request does it.
        let change = format!(
            "with changed as (update auth.users set {change} returning 1) select count(*) from changed"
        );
        *ears.meanwhile.lock().unwrap() = Some((app.database.admin_url.clone(), change));
        let refused = post(&app, "/token?grant_type=password", ada()).await;
        assert_eq!(refusal(&refused), (expected.0, expected.1.into()));
        *ears.meanwhile.lock().unwrap() = None;
        assert_eq!(count(&app, "auth.sessions").await, 0);
        app.database.run("delete from auth.users").await;
    }
}

#[tokio::test]
async fn does_not_call_a_right_password_wrong_when_the_database_fails() {
    let app = App::with(|config| config.enable_signup = true, |app| app).await;
    app.context.create_user("ada@x.test", PASSWORD).await.unwrap();
    let database = &app.database;
    // For connections from now on.
    database
        .run(&format!(
            "alter role supabase_auth_admin in database {} set lock_timeout = '300ms';
             select pg_terminate_backend(pid) from pg_stat_activity
             where usename = 'supabase_auth_admin' and datname = current_database()",
            database.name
        ))
        .await;
    let mut other = PgConnection::connect(&database.admin_url).await.unwrap();
    let mut held = other.begin().await.unwrap();
    sqlx::query("select from auth.users for update").execute(&mut *held).await.unwrap();
    let failed = post(&app, "/token?grant_type=password", ada()).await;
    assert_eq!(refusal(&failed), (500, "Internal server error".into()));
    held.rollback().await.unwrap();
    assert_eq!(post(&app, "/token?grant_type=password", ada()).await.status, StatusCode::OK);
}

#[tokio::test]
async fn refuses_what_an_answer_does_not_say_properly() {
    let ears = Ears::open().await;
    let app = app(&ears, &["BEFORE_USER_CREATED", "PASSWORD_VERIFICATION_ATTEMPT"], |_| {}).await;
    let unread = (500, "Error unmarshaling JSON output.".to_owned());
    for error in [json!("no"), json!({ "http_code": 403 }), json!({ "message": { "en": "No" } })] {
        ears.say("before_user_created", json!({ "error": error }));
        assert_eq!(refusal(&post(&app, "/signup", ada()).await), unread);
    }
    ears.say("before_user_created", json!(false));
    assert_eq!(refusal(&post(&app, "/signup", ada()).await), unread);
    // One that says nothing, in either way, does not mind.
    ears.say("before_user_created", json!({ "error": null }));
    assert_eq!(post(&app, "/signup", ada()).await.status, StatusCode::OK);
    ears.say("password_verification_attempt", json!({ "decision": false }));
    assert_eq!(refusal(&post(&app, "/token?grant_type=password", ada()).await), unread);
}

#[tokio::test]
async fn calls_the_function_that_takes_something() {
    let uri = "pg-functions://postgres/public/f";
    let settings = |config: &mut Config| {
        config.enable_signup = true;
        config.auth_hooks = read(&[("BEFORE_USER_CREATED", uri)]).ok().unwrap();
    };
    let app = App::with(settings, |app| app).await;
    app.database
        .run(
            "grant usage on schema public to supabase_auth_admin;
             create function public.f() returns int language sql as $$ select 1 $$;
             create function public.f(event jsonb) returns jsonb language sql as $$ select '{}'::jsonb $$",
        )
        .await;
    assert_eq!(post(&app, "/signup", ada()).await.status, StatusCode::OK);
}
