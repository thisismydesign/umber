//! Stash's Edge Function in Rust: agent instructions, sign-up, agent-key exchange and shared boards' pictures.
//! Boards themselves go through the REST API with a session.

mod docs;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use ferrumbase::sqlx::{self, Postgres, Transaction};
use ferrumbase::{Access, Caller, ClientAddr, Context, Ferrumbase, ServiceError};
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

/// Mounts the handlers where Stash's clients look for them, `/functions/v1/stash`.
pub fn extend(app: Ferrumbase) -> Ferrumbase {
    app.function("stash", Access::Public, |context| {
        Router::new()
            .route("/agent", get(agent))
            .route("/openapi.json", get(openapi))
            .route("/rest-openapi.json", get(rest_openapi))
            .route("/signup", post(sign_up))
            .route("/token", post(exchange_agent_key))
            .route("/image", get(shared_image))
            .fallback(async || Failure::new(StatusCode::NOT_FOUND, "Not found."))
            .with_state(context)
    })
}

/// What went wrong, in words for the caller.
struct Failure(StatusCode, String);

impl Failure {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into())
    }
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    }
}

impl From<ServiceError> for Failure {
    fn from(error: ServiceError) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, error.message)
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        private(self.0, Json(json!({ "error": self.1 })))
    }
}

/// No answer here is another caller's business.
fn private(status: StatusCode, body: impl IntoResponse) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], body).into_response()
}

type Stash = State<Context>;

async fn agent(State(context): Stash) -> Response {
    let markdown = [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")];
    private(StatusCode::OK, (markdown, docs::instructions(&context)))
}

async fn openapi(State(context): Stash) -> Response {
    private(StatusCode::OK, Json(docs::openapi(&context)))
}

async fn rest_openapi(State(context): Stash) -> Result<Response, Failure> {
    let description = docs::boards(&context, context.rest_description().await?);
    Ok(private(StatusCode::OK, Json(description)))
}

const TOKENS_PER_HOUR: i64 = 60;
/// A few accounts an hour per address suffices for a person and their agent, and starves anyone flooding the user table.
const SIGN_UPS_PER_HOUR: i64 = 5;
/// No reset by email, so a password must be worth keeping.
const MIN_PASSWORD_LENGTH: usize = 8;
const KEY_PREFIX: &str = "sk_";
/// Long enough for a page to load; an unshared board's picture outlives the link by at most this.
const IMAGE_SECONDS: u32 = 3600;

/// New accounts only: a known address never yields a session to an anonymous caller.
async fn sign_up(
    State(context): Stash,
    Extension(ClientAddr(address)): Extension<ClientAddr>,
    body: String,
) -> Result<Response, Failure> {
    let bad = |message: &str| Failure::new(StatusCode::BAD_REQUEST, message);
    let body: Value = serde_json::from_str(&body).unwrap_or_default();
    let email = body["email"].as_str().unwrap_or_default().trim().to_lowercase();
    if !looks_like_an_address(&email) {
        return Err(bad("A valid email is required."));
    }
    let chosen = match &body["password"] {
        Value::Null => None,
        Value::String(chosen) if chosen.chars().count() >= MIN_PASSWORD_LENGTH => Some(chosen),
        _ => return Err(bad("The password needs at least 8 characters.")),
    };
    if throttled(&context, &address.to_string(), "signup", SIGN_UPS_PER_HOUR).await? {
        let message = "Too many sign-ups from this address. Try again in an hour.";
        return Err(Failure::new(StatusCode::TOO_MANY_REQUESTS, message));
    }
    let password = chosen.cloned().unwrap_or_else(made_up_password);
    let user = context.create_user(&email, &password).await.map_err(|error| {
        match (error.code.as_str(), error.status) {
            ("email_exists", _) => {
                let message = "This email already has an account. Sign in instead.";
                Failure::new(StatusCode::CONFLICT, message)
            }
            // Auth answers 422 to a password it will not take.
            (_, StatusCode::UNPROCESSABLE_ENTITY) => bad(&error.message),
            _ => error.into(),
        }
    })?;
    let session = match context.mint_session(&email).await {
        Ok(session) => session,
        Err(error) => {
            // The caller never saw the credentials, so a half-made account would lock the address out of retrying.
            let _ = context.delete_user(user.id).await;
            return Err(error.into());
        }
    };
    let mut answer =
        json!({ "email": email, "session": session, "api": docs::endpoints(&context) });
    if chosen.is_none() {
        answer["password"] = json!(password);
    }
    Ok(private(StatusCode::CREATED, Json(answer)))
}

async fn exchange_agent_key(
    State(context): Stash,
    Extension(ClientAddr(address)): Extension<ClientAddr>,
    headers: HeaderMap,
) -> Result<Response, Failure> {
    if throttled(&context, &address.to_string(), "token", TOKENS_PER_HOUR).await? {
        let message = "Too many attempts from this address. Try again in an hour.";
        return Err(Failure::new(StatusCode::TOO_MANY_REQUESTS, message));
    }
    let refused = |message: &str| Failure::new(StatusCode::UNAUTHORIZED, message);
    let key = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|key| key.starts_with(KEY_PREFIX))
        .ok_or_else(|| refused("Send the agent key as Authorization: Bearer <key>."))?;
    let digest: String =
        Sha256::digest(key.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();

    let mut tx = context.begin(&Caller::service()).await?;
    let owner: Option<Uuid> = sqlx::query_scalar(
        "update public.api_keys set last_used_at = now()
         where key_hash = $1 and revoked_at is null returning owner",
    )
    .bind(digest)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let owner = owner.ok_or_else(|| refused("Unknown or revoked key."))?;
    let user = context.user(owner).await?;
    let session = context.mint_session(&user.email).await?;
    let answer = json!({ "session": session, "api": docs::endpoints(&context) });
    Ok(private(StatusCode::OK, Json(answer)))
}

/// Uploaded pictures only: redirecting to any address would lend this host's name to it. Unthrottled, like
/// `shared_board`: the token is the secret.
async fn shared_image(
    State(context): Stash,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, Failure> {
    let mut tx = context.begin(&Caller::service()).await?;
    let image: Option<Option<String>> =
        sqlx::query_scalar("select image from public.boards where share_token = $1")
            .bind(query.get("token"))
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    let missing = || Failure::new(StatusCode::NOT_FOUND, "Not found.");
    let image = image.flatten().filter(|image| !image.starts_with("https://"));
    let image = image.ok_or_else(missing)?;
    let url = context.sign_object("images", &image, IMAGE_SECONDS).await.map_err(|_| missing())?;
    Ok(private(StatusCode::FOUND, [(header::LOCATION, url)]))
}

/// Records the call unless the address is over the route's limit.
async fn throttled(
    context: &Context,
    caller: &str,
    route: &str,
    per_hour: i64,
) -> Result<bool, sqlx::Error> {
    let mut tx: Transaction<'_, Postgres> = context.begin(&Caller::service()).await?;
    // Counting and recording are one step, or calls arriving together would all fit.
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1 || $2, 1))")
        .bind(caller)
        .bind(route)
        .execute(&mut *tx)
        .await?;
    // No window is longer than a day, so older rows go.
    sqlx::query("delete from public.throttle where at < now() - interval '1 day'")
        .execute(&mut *tx)
        .await?;
    let recorded = sqlx::query(
        "insert into public.throttle (caller, route)
         select $1, $2 where (
           select count(*) from public.throttle
           where caller = $1 and route = $2 and at >= now() - interval '1 hour'
         ) < $3",
    )
    .bind(caller)
    .bind(route)
    .bind(per_hour)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(recorded.rows_affected() == 0)
}

/// `a@b.c`, with nothing blank in it.
fn looks_like_an_address(email: &str) -> bool {
    let Some((name, host)) = email.split_once('@') else { return false };
    let dotted = host.split_once('.').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty());
    !name.is_empty() && dotted && !host.contains('@') && !email.contains(char::is_whitespace)
}

fn made_up_password() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut random = rand::rng();
    (0..24).map(|_| LETTERS[random.random_range(0..LETTERS.len())] as char).collect()
}
