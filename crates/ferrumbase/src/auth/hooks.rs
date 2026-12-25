//! What a deployment has Auth ask before it goes on: a function in its database, or somebody else over HTTP. Whoever
//! does not answer, or not as they should, has said no.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::uri::InvalidUri;
use axum::http::{Request, StatusCode, Uri, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use ring::hmac;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use url::Url;
use uuid::Uuid;

use super::error::AuthError;
use super::sessions::Device;
use super::web::Web;
use crate::config::ConfigError;

/// What Auth asks about.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    AccessToken,
    Mail,
    NewUser,
    Factor,
    Password,
}

/// By variable, and by the name GoTrue gives each in what it says.
const POINTS: [(Point, &str, &str); 5] = [
    (Point::AccessToken, "FERRUMBASE_HOOK_CUSTOM_ACCESS_TOKEN", "customize-access-token"),
    (Point::Mail, "FERRUMBASE_HOOK_SEND_EMAIL", "send-email"),
    (Point::NewUser, "FERRUMBASE_HOOK_BEFORE_USER_CREATED", "before-user-created"),
    (Point::Factor, "FERRUMBASE_HOOK_MFA_VERIFICATION_ATTEMPT", "mfa-verification"),
    (Point::Password, "FERRUMBASE_HOOK_PASSWORD_VERIFICATION_ATTEMPT", "password-verification"),
];

/// Whom Auth asks before it goes on. Holds secrets, so it has no `Debug`.
#[derive(Clone, Default)]
pub struct AuthHooks {
    all: BTreeMap<Point, Hook>,
    web: Option<Web>,
}

#[derive(Clone)]
enum Hook {
    /// Quoted, with its schema.
    Function { schema: String, name: String },
    /// Signed with each of the keys, so that one can be replaced.
    Address { url: Uri, keys: Vec<Vec<u8>> },
}

/// Somebody waits for all of it; as long as GoTrue does.
const FUNCTION_TIME: &str = "set local statement_timeout = '2s'";
const ADDRESS_TIME: Duration = Duration::from_secs(5);
const ATTEMPTS: usize = 3;
const PAUSE: Duration = Duration::from_secs(2);
const LIMIT: usize = 200 * 1024;

impl AuthHooks {
    /// Reads the `FERRUMBASE_HOOK_…` variables, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        for (name, what) in [
            ("FERRUMBASE_HOOK_SEND_SMS", "sending SMS is not supported yet"),
            ("FERRUMBASE_HOOK_AFTER_USER_CREATED", "is not supported; use a trigger on auth.users"),
        ] {
            if var(name).is_some() {
                return Err(ConfigError::Invalid(name, what.into()));
            }
        }
        let mut hooks = Self::default();
        for (point, name, _) in POINTS {
            if let Some(uri) = var(name) {
                let secrets = var(&format!("{name}_SECRETS")).unwrap_or_default();
                let hook =
                    Hook::read(uri.trim(), &secrets).map_err(|e| ConfigError::Invalid(name, e))?;
                if hooks.web.is_none() && matches!(hook, Hook::Address { .. }) {
                    let web = Web::new().map_err(|e| ConfigError::Invalid(name, e.to_string()))?;
                    hooks.web = Some(web);
                }
                hooks.all.insert(point, hook);
            }
        }
        Ok(hooks)
    }

    pub fn has(&self, point: Point) -> bool {
        self.all.contains_key(&point)
    }

    /// Whether what decides on tokens is elsewhere, so that nothing may be held while it does.
    pub fn tokens_wait(&self) -> bool {
        matches!(self.all.get(&Point::AccessToken), Some(Hook::Address { .. }))
    }

    /// What `point` has to say, if anybody is there to ask. Callers MUST hold no connection.
    pub async fn ask(
        &self,
        pool: &PgPool,
        point: Point,
        device: &Device,
        body: Value,
    ) -> Result<Option<Value>, AuthError> {
        match self.all.get(&point) {
            None => Ok(None),
            Some(Hook::Function { .. }) => {
                let mut tx = pool.begin().await?;
                let answer = self.call(&mut tx, point, device, body).await;
                // What it noted stays, above all when it refuses.
                if answer.is_ok() {
                    tx.commit().await?;
                }
                checked(answer, point)
            }
            Some(Hook::Address { url, keys }) => {
                let web = self.web.as_ref().expect("it is there for them");
                let body = described(point, device, body).to_string();
                let asked = tokio::time::timeout(ADDRESS_TIME, post(web, url, keys, body)).await;
                let answer = asked.unwrap_or_else(|_| {
                    let message = "Failed to reach hook within maximum time of 5.000000 seconds";
                    Err(AuthError::unprocessable("hook_timeout", message))
                });
                checked(answer, point)
            }
        }
    }

    /// What a function answers, as part of what `db` is doing.
    async fn call(
        &self,
        db: &mut PgConnection,
        point: Point,
        device: &Device,
        body: Value,
    ) -> Result<Option<Value>, AuthError> {
        let Some(Hook::Function { schema, name }) = self.all.get(&point) else { return Ok(None) };
        let failed = |problem: &sqlx::Error| {
            tracing::error!(%problem, "hook failed");
            // What the function raises itself is meant to be read.
            let raised =
                problem.as_database_error().filter(|e| e.code().as_deref() == Some("P0001"));
            let message = raised.map(|e| e.message().to_owned());
            let uri = format!("pg-functions://postgres/{schema}/{name}");
            broken(message.unwrap_or_else(|| format!("Error running hook URI: {uri}")))
        };
        let answered = async {
            sqlx::query(FUNCTION_TIME).execute(&mut *db).await?;
            // PostgreSQL turns neither kind of JSON into the other for a function.
            let takes: String = sqlx::query_scalar(
                "select format_type(p.proargtypes[0], null) from pg_catalog.pg_proc p
                 join pg_catalog.pg_namespace n on n.oid = p.pronamespace
                 where n.nspname = $1 and p.proname = $2
                 order by p.proargtypes[0] = 'jsonb'::regtype desc nulls last limit 1",
            )
            .bind(schema)
            .bind(name)
            .fetch_one(&mut *db)
            .await?;
            let takes = if takes == "json" { "json" } else { "jsonb" };
            // Both names are checked when they are read.
            // As text, which JSON may be returned as, too.
            let call = format!(r#"select "{schema}"."{name}"($1::text::{takes})::text"#);
            let answer: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(call))
                .bind(described(point, device, body).to_string())
                .fetch_one(&mut *db)
                .await?;
            sqlx::query("set local statement_timeout to default").execute(db).await?;
            Ok(answer)
        };
        let answer = answered.await.map_err(|error| failed(&error))?;
        answer.map(|answer| serde_json::from_str(&answer).map_err(|_| unreadable())).transpose()
    }

    /// The claims a token gets in place of `claims`, where a function decides on them.
    pub async fn claims_within(
        &self,
        db: &mut PgConnection,
        device: &Device,
        claims: &Value,
        method: &str,
    ) -> Result<Value, AuthError> {
        if self.tokens_wait() || !self.has(Point::AccessToken) {
            return Ok(claims.clone());
        }
        let answer = self.call(db, Point::AccessToken, device, asking(claims, method)).await;
        claims_of(checked(answer, Point::AccessToken)?)
    }

    /// The same where somebody else does.
    pub async fn claims(
        &self,
        pool: &PgPool,
        device: &Device,
        claims: &Value,
        method: &str,
    ) -> Result<Value, AuthError> {
        claims_of(self.ask(pool, Point::AccessToken, device, asking(claims, method)).await?)
    }
}

fn asking(claims: &Value, method: &str) -> Value {
    json!({ "user_id": claims["sub"], "claims": claims, "authentication_method": method })
}

fn described(point: Point, device: &Device, mut body: Value) -> Value {
    let (_, _, name) =
        POINTS.into_iter().find(|(known, _, _)| *known == point).expect("all are there");
    let mut metadata = json!({ "uuid": Uuid::new_v4(), "time": Utc::now(), "name": name });
    if let Some(address) = device.address {
        metadata["ip_address"] = json!(address.0);
    }
    body["metadata"] = metadata;
    body
}

impl Hook {
    fn read(uri: &str, secrets: &str) -> Result<Self, String> {
        let url = Url::parse(uri).map_err(|e| e.to_string())?;
        let local = ["localhost", "127.0.0.1", "[::1]", "host.docker.internal"];
        match url.scheme() {
            "pg-functions" => {
                let named = |name: &str| {
                    let first =
                        name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
                    first
                        && name.len() <= 63
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                };
                match url.path().split('/').collect::<Vec<_>>()[..] {
                    ["", schema, name] if named(schema) && named(name) => {
                        Ok(Self::Function { schema: schema.into(), name: name.into() })
                    }
                    _ => Err("want pg-functions://postgres/<schema>/<function>".into()),
                }
            }
            "https" => Self::elsewhere(&url, secrets),
            "http" if url.host_str().is_some_and(|host| local.contains(&host)) => {
                Self::elsewhere(&url, secrets)
            }
            _ => Err("want pg-functions://, https://, or http:// on this machine".into()),
        }
    }

    fn elsewhere(url: &Url, secrets: &str) -> Result<Self, String> {
        // As the parser writes it, not as it was given: spaces encoded, and names in letters every resolver knows.
        let url = url.as_str().parse().map_err(|e: InvalidUri| e.to_string())?;
        let keys =
            secrets.split('|').map(str::trim).filter(|secret| !secret.is_empty()).map(|secret| {
                let key =
                    secret.strip_prefix("v1,whsec_").and_then(|key| STANDARD.decode(key).ok());
                key.filter(|key| key.len() >= 24)
            });
        let keys: Option<Vec<_>> = keys.collect();
        let keys = keys.filter(|keys| !keys.is_empty());
        let keys =
            keys.ok_or("its _SECRETS want v1,whsec_<24 bytes or more in base64>, separated by |")?;
        Ok(Self::Address { url, keys })
    }
}

fn unreadable() -> AuthError {
    broken("Error unmarshaling JSON output.")
}

/// A field, however its name is written, as GoTrue finds it.
fn field<'a>(answer: &'a Value, name: &str) -> &'a Value {
    let fields = answer.as_object().into_iter().flatten();
    let same = |(known, _): &(&String, &Value)| known.eq_ignore_ascii_case(name);
    fields.into_iter().find(same).map_or(&Value::Null, |(_, value)| value)
}

fn broken(message: impl Into<String>) -> AuthError {
    AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", message)
}

/// Signed as Standard Webhooks has it. Asked again when nobody was there, under the same id.
async fn post(
    web: &Web,
    url: &Uri,
    keys: &[Vec<u8>],
    body: String,
) -> Result<Option<Value>, AuthError> {
    let id = Uuid::new_v4().to_string();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let time = Utc::now().timestamp().to_string();
        let signed = format!("{id}.{time}.{body}");
        let signatures = keys.iter().map(|key| {
            let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), signed.as_bytes());
            format!("v1,{}", STANDARD.encode(mac))
        });
        let request = Request::post(url.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "ferrumbase")
            .header("webhook-id", &id)
            .header("webhook-timestamp", time)
            .header("webhook-signature", signatures.collect::<Vec<_>>().join(" "))
            .body(Full::new(Bytes::from(body.clone())))
            .expect("it is an address and plain headers");
        let response = match web.send(request).await {
            Ok(response) => response,
            Err(problem) if attempt < ATTEMPTS => {
                tracing::warn!(problem, attempt, "hook not reached");
                tokio::time::sleep(PAUSE).await;
                continue;
            }
            Err(_) => {
                let message = "Failed to reach hook after maximum retries";
                return Err(AuthError::unprocessable("hook_timeout_after_retry", message));
            }
        };
        let status = response.status();
        let later = response.headers().contains_key(header::RETRY_AFTER);
        return match status.as_u16() {
            200 | 202 => read(response).await.map(Some),
            204 => Ok(None),
            429 | 503 if later && attempt < ATTEMPTS => continue,
            429 | 503 => Err(broken("Service currently unavailable due to hook")),
            400 => Err(broken("Invalid payload sent to hook")),
            401 => Err(broken("Hook requires authorization token")),
            other => Err(broken(format!("Unexpected status code returned from hook: {other}"))),
        };
    }
}

async fn read(response: axum::http::Response<hyper::body::Incoming>) -> Result<Value, AuthError> {
    let kind = response.headers().get(header::CONTENT_TYPE).and_then(|kind| kind.to_str().ok());
    let odd = |message: String| {
        AuthError::new(StatusCode::BAD_REQUEST, "hook_payload_invalid_content_type", message)
    };
    let kind =
        kind.ok_or_else(|| odd("Invalid Content-Type: Missing Content-Type header".into()))?;
    if kind.split(';').next().unwrap_or_default().trim().to_lowercase() != "application/json" {
        return Err(odd(format!("Invalid JSON response. Received content-type: {kind}")));
    }
    let body = Limited::new(response.into_body(), LIMIT).collect().await.map_err(|error| {
        if error.is::<LengthLimitError>() {
            let message = format!("Payload size exceeded size limit of {LIMIT} bytes");
            return AuthError::unprocessable("hook_payload_over_size_limit", message);
        }
        broken("Hook broke its answer off")
    })?;
    serde_json::from_slice(&body.to_bytes()).map_err(|_| unreadable())
}

/// An answer that is no refusal. What it should not be is one.
fn checked(
    answer: Result<Option<Value>, AuthError>,
    point: Point,
) -> Result<Option<Value>, AuthError> {
    let answer = answer.and_then(|answer| {
        let Some(answer) = answer.filter(|answer| !answer.is_null()) else { return Ok(None) };
        if !answer.is_object() {
            return Err(unreadable());
        }
        let error = field(&answer, "error");
        if error.is_null() {
            return Ok(Some(answer));
        }
        let message = field(error, "message").as_str().filter(|message| !message.is_empty());
        let message = message.ok_or_else(unreadable)?;
        let status = field(error, "http_code").as_u64().and_then(|code| u16::try_from(code).ok());
        // Whatever else it says, it is a refusal.
        let status = status.filter(|code| (400..600).contains(code)).unwrap_or(500);
        let status = StatusCode::from_u16(status).expect("three digits are a status");
        let code = if status == 500 { "unexpected_failure" } else { "unknown" };
        Err(AuthError::new(status, code, message))
    });
    if let Err(error) = &answer {
        let (_, name, _) =
            POINTS.into_iter().find(|(known, _, _)| *known == point).expect("all are there");
        tracing::warn!(name, error.message, "hook refused");
    }
    answer
}

/// What to tell somebody who was refused, and whether they are signed out as well.
pub struct Rejection {
    pub message: Option<String>,
    pub sign_out: bool,
}

/// What an answer about an attempt decides.
pub fn decision(answer: Option<Value>) -> Result<Option<Rejection>, AuthError> {
    let answer = answer.unwrap_or_default();
    let [decision, message, sign_out] =
        ["decision", "message", "should_logout_user"].map(|name| field(&answer, name));
    let readable = |value: &Value| value.is_null() || value.is_string();
    if !readable(decision) || !readable(message) || !(sign_out.is_null() || sign_out.is_boolean()) {
        return Err(unreadable());
    }
    match decision.as_str().unwrap_or_default() {
        "" | "continue" => Ok(None),
        "reject" => Ok(Some(Rejection {
            message: message.as_str().filter(|m| !m.is_empty()).map(str::to_owned),
            sign_out: *sign_out == true,
        })),
        _ => Err(broken("Hook decided neither to continue nor to reject")),
    }
}

/// What every token must have, as GoTrue checks it.
fn claims_of(answer: Option<Value>) -> Result<Value, AuthError> {
    const REQUIRED: [&str; 10] =
        ["aud", "exp", "iat", "sub", "email", "phone", "role", "aal", "session_id", "is_anonymous"];
    const KINDS: [(&str, &str); 16] = [
        ("aud", "string/array"),
        ("exp", "integer"),
        ("jti", "string"),
        ("iat", "integer"),
        ("iss", "string"),
        ("nbf", "integer"),
        ("sub", "string"),
        ("email", "string"),
        ("phone", "string"),
        ("app_metadata", "object"),
        ("user_metadata", "object"),
        ("role", "string"),
        ("aal", "string"),
        ("amr", "array"),
        ("session_id", "string"),
        ("client_id", "string"),
    ];
    let mut answer = answer.unwrap_or_else(|| json!({ "claims": null }));
    let claims = answer.get_mut("claims");
    let mut claims = claims.ok_or_else(|| broken("output claims field is missing"))?.take();
    // PostgreSQL writes whole numbers with decimals, too.
    for claim in claims.as_object_mut().into_iter().flat_map(|claims| claims.values_mut()) {
        let whole = claim.as_f64().filter(|n| claim.is_f64() && n.fract() == 0.0 && n.abs() < 9e15);
        if let Some(whole) = whole {
            *claim = json!(whole as i64);
        }
    }
    let mut problems = vec![];
    let none = Map::new();
    let known = claims.as_object().unwrap_or(&none);
    if !claims.is_object() {
        problems.push(format!("(root): Invalid type. Expected: object, given: {}", kind(&claims)));
    } else {
        let missing = REQUIRED.iter().filter(|name| !known.contains_key(**name));
        problems.extend(missing.map(|name| format!("(root): {name} is required")));
    }
    // Nobody could tell that such a one is over.
    if known.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp < 0) {
        problems.push("exp: Must be greater than or equal to 0".into());
    }
    for (name, expected) in KINDS {
        let Some(given) = known.get(name).map(kind) else { continue };
        if !expected.split('/').any(|expected| expected == given) {
            problems.push(format!("{name}: Invalid type. Expected: {expected}, given: {given}"));
        }
    }
    if problems.is_empty() {
        return Ok(claims);
    }
    let problems: String = problems.iter().map(|problem| format!("- {problem}\n")).collect();
    Err(broken(format!("output claims do not conform to the expected schema: \n{problems}")))
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
