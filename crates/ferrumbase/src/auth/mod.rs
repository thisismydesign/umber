//! `/auth/v1`: accounts, sessions and one-time tokens, on the schema GoTrue made and can take back.

mod error;
mod limiter;
mod links;
mod mail;
mod passwords;
mod requests;
mod sessions;
mod templates;
mod users;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::middleware::from_fn;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::gateway::ClientAddr;
use crate::jwt::Jwt;
use error::AuthError;
use limiter::Limiter;
pub use limiter::network;
use mail::Mailer;
use passwords::Passwords;
use sessions::Device;
use users::User;

pub use mail::Mail;

/// How long attempts to sign in count against an address.
const WINDOW: Duration = Duration::from_secs(300);

pub struct Auth {
    /// As `supabase_auth_admin`, the one role that reads the `auth` schema.
    pool: PgPool,
    jwt: Jwt,
    passwords: Passwords,
    limiter: Limiter,
    mailer: Option<Mailer>,
    /// This service's own public address, which its tokens name.
    issuer: String,
    site_url: String,
    redirect_urls: Vec<String>,
    jwt_expiry: u32,
    refresh_reuse_interval: u32,
    otp_expiry: u32,
    otp_length: u32,
    enable_signup: bool,
}

type Shared = State<Arc<Auth>>;

impl Auth {
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Self {
        Self {
            pool,
            jwt,
            passwords: Passwords::new(config.min_password_length),
            limiter: Limiter::new(config.auth_rate_limit, WINDOW),
            mailer: config.mail.clone().map(|mail| Mailer::new(mail, config.max_connections)),
            issuer: format!("{}/auth/v1", config.public_url),
            site_url: config.site_url.clone(),
            redirect_urls: config.redirect_urls.clone(),
            jwt_expiry: config.jwt_expiry,
            refresh_reuse_interval: config.refresh_reuse_interval,
            otp_expiry: config.otp_expiry,
            otp_length: config.otp_length,
            enable_signup: config.enable_signup,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        let mut router = Router::new()
            .route("/signup", post(sessions::sign_up))
            .route("/otp", post(requests::otp))
            .route("/magiclink", post(requests::otp))
            .route("/recover", post(requests::recover))
            .route("/resend", post(requests::resend))
            .route("/invite", post(requests::invite))
            .route_layer(from_fn(requests::to_the_end))
            .route("/health", get(health))
            .route("/settings", get(settings))
            // Sessions are signed with a shared secret, which has no public half to publish.
            .route("/.well-known/jwks.json", get(async || Json(json!({ "keys": [] }))))
            .route("/token", post(sessions::token))
            .route("/logout", post(sessions::logout))
            .route("/user", get(sessions::read_self).put(sessions::update_self))
            .route(
                "/verify",
                get(links::follow)
                    // Whoever only looks, such as a mail scanner, must not spend the token.
                    .head(async || StatusCode::METHOD_NOT_ALLOWED)
                    .post(links::verify),
            )
            .route("/admin/users", get(users::list).post(users::create))
            .route("/admin/users/{id}", get(users::read).put(users::update).delete(users::delete))
            .route("/admin/generate_link", post(links::generate))
            .route("/reauthenticate", any(async || AuthError::unsupported("Reauthentication")));
        for path in ["/authorize", "/callback", "/user/identities/authorize"] {
            router = router.route(path, any(async || AuthError::unsupported("OAuth")));
        }
        for path in ["/factors", "/factors/{*rest}"] {
            router = router.route(path, any(async || AuthError::unsupported("MFA")));
        }
        for path in ["/sso", "/sso/{*rest}"] {
            router = router.route(path, any(async || AuthError::unsupported("SSO")));
        }
        router.fallback(async || (StatusCode::NOT_FOUND, "404 page not found\n")).with_state(self)
    }

    /// Calls from this process carry no address, and are not guesses.
    fn limit(&self, address: Option<ClientAddr>) -> Result<(), AuthError> {
        if address.is_none_or(|address| self.limiter.allows(address.0, Instant::now())) {
            return Ok(());
        }
        let status = StatusCode::TOO_MANY_REQUESTS;
        Err(AuthError::new(status, "over_request_rate_limit", "Request rate limit reached"))
    }
}

async fn health() -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"), "name": "Ferrumbase", "description": "Auth",
    }))
}

async fn settings(State(auth): Shared) -> Json<Value> {
    Json(json!({
        "external": { "email": true, "phone": false, "anonymous_users": false },
        "disable_signup": !auth.enable_signup,
        "mailer_autoconfirm": !auth.confirms(),
        "phone_autoconfirm": false,
        "sms_provider": "",
        "saml_enabled": false,
        "passkeys_enabled": false,
    }))
}

/// A JSON body, whatever its content type says; none counts as an empty object.
struct Input(Value);

impl<S: Send + Sync> FromRequest<S> for Input {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let body =
            Bytes::from_request(request, state).await.map_err(IntoResponse::into_response)?;
        if body.is_empty() {
            return Ok(Self(json!({})));
        }
        let body = serde_json::from_slice(&body).map_err(|e| {
            let message = format!("Could not parse request body as JSON: {e}");
            AuthError::new(StatusCode::BAD_REQUEST, "bad_json", message).into_response()
        })?;
        Ok(Self(body))
    }
}

/// The claims of the token a request brings.
fn claims(parts: &Parts, auth: &Auth) -> Result<Value, AuthError> {
    let token = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
        .ok_or_else(|| {
            let message = "This endpoint requires a valid Bearer token";
            AuthError::new(StatusCode::UNAUTHORIZED, "no_authorization", message)
        })?;
    Ok(auth.jwt.verify(token)?)
}

/// Proof that the request carries a secret key.
struct Admin;

impl FromRequestParts<Arc<Auth>> for Admin {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, auth: &Arc<Auth>) -> Result<Self, AuthError> {
        // A token that is no good is as little an administrator's as a user's is.
        match claims(parts, auth).ok().and_then(|claims| claims["role"].as_str().map(str::to_owned))
        {
            Some(role) if role == "service_role" => Ok(Self),
            _ => Err(AuthError::new(StatusCode::FORBIDDEN, "not_admin", "User not allowed")),
        }
    }
}

/// The user behind a request, and the session they are using, which still exists.
struct SignedIn {
    user: User,
    session: Uuid,
}

impl FromRequestParts<Arc<Auth>> for SignedIn {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, auth: &Arc<Auth>) -> Result<Self, AuthError> {
        let claims = claims(parts, auth)?;
        let id = |claim: &str| claims[claim].as_str().and_then(|id| id.parse::<Uuid>().ok());
        let user = id("sub").ok_or_else(|| {
            let message = "invalid claim: missing sub claim";
            AuthError::new(StatusCode::FORBIDDEN, "bad_jwt", message)
        })?;
        let gone = || {
            let message = "Session from session_id claim in JWT does not exist";
            AuthError::new(StatusCode::FORBIDDEN, "session_not_found", message)
        };
        let session = id("session_id").ok_or_else(gone)?;
        let mut db = auth.pool.acquire().await?;
        let alive: bool = sqlx::query_scalar(
            "select exists (select from auth.sessions
               where id = $1 and user_id = $2 and coalesce(not_after > now(), true))",
        )
        .bind(session)
        .bind(user)
        .fetch_one(&mut *db)
        .await?;
        if !alive {
            return Err(gone());
        }
        let user = User::by_id(&mut db, user).await?.ok_or_else(gone)?;
        Ok(Self { user, session })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Device {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let user_agent = parts.headers.get(header::USER_AGENT);
        Ok(Self {
            user_agent: user_agent.and_then(|value| value.to_str().ok()).map(str::to_owned),
            address: parts.extensions.get().copied(),
        })
    }
}
