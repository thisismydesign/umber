//! GoTrue's error shapes, which auth-js reads codes and messages from.

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::NaiveDate;
use serde_json::{Value, json};

use crate::jwt::JwtError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// Why a password is too weak.
    pub reasons: Vec<&'static str>,
}

/// What a browser brings back in an address.
pub type Told = [(&'static str, String)];

/// What OAuth calls it when an application has done something wrong.
const OAUTH: [&str; 5] = [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unsupported_grant_type",
    "access_denied",
];

/// What the ID token grant calls it when something is wrong with the request.
const GRANT: &str = "invalid request";

impl AuthError {
    pub fn grant(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, GRANT, message)
    }

    /// For an application, one of [`OAUTH`].
    pub fn oauth(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), reasons: vec![] }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation_failed", message)
    }

    pub fn unprocessable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
    }

    pub fn credentials() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_credentials", "Invalid login credentials")
    }

    pub fn refresh(code: &'static str, problem: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, format!("Invalid Refresh Token: {problem}"))
    }

    pub fn token(reason: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, "bad_jwt", format!("invalid JWT: {reason}"))
    }

    pub fn no_user() -> Self {
        Self::new(StatusCode::NOT_FOUND, "user_not_found", "User not found")
    }

    pub fn no_session() -> Self {
        let message = "Session from session_id claim in JWT does not exist";
        Self::new(StatusCode::FORBIDDEN, "session_not_found", message)
    }

    pub fn email_exists() -> Self {
        let message = "A user with this email address has already been registered";
        Self::unprocessable("email_exists", message)
    }

    pub fn phone_exists() -> Self {
        let message = "A user with this phone number has already been registered";
        Self::unprocessable("phone_exists", message)
    }

    /// What OAuth calls it, for answers that travel in a URL.
    fn as_oauth(&self) -> &'static str {
        match (self.status, self.code) {
            (_, "signup_disabled" | "provider_email_needs_verification") => "access_denied",
            (StatusCode::BAD_REQUEST, _) => "invalid_request",
            (StatusCode::FORBIDDEN, _) => "access_denied",
            _ => "server_error",
        }
    }

    pub fn told(self) -> Vec<(&'static str, String)> {
        vec![
            ("error", self.as_oauth().into()),
            ("error_code", self.code.into()),
            ("error_description", self.message),
        ]
    }

    fn with_reasons(&self, mut body: Value) -> Value {
        if self.code == "weak_password" {
            body["weak_password"] = json!({ "reasons": self.reasons });
        }
        body
    }

    pub fn unsupported(what: &str) -> Self {
        let message = format!("{what} is not supported by Umber");
        Self::new(StatusCode::NOT_IMPLEMENTED, "not_supported", message)
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        match error.as_database_error().and_then(|e| e.constraint()) {
            Some("users_email_partial_key") => return Self::email_exists(),
            Some("users_phone_key") => return Self::phone_exists(),
            _ => {}
        }
        tracing::error!(?error, "auth failed");
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        Self::new(status, "unexpected_failure", "Internal server error")
    }
}

impl From<JwtError> for AuthError {
    fn from(error: JwtError) -> Self {
        Self::token(&error.to_string())
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        if self.code.starts_with("invalid ") || OAUTH.contains(&self.code) {
            let body = json!({ "error": self.code, "error_description": self.message });
            return (self.status, Json(body)).into_response();
        }
        let body = self.with_reasons(json!({
            "code": self.status.as_u16(), "error_code": self.code, "msg": self.message,
        }));
        let mut response =
            (self.status, [("x-sb-error-code", self.code)], Json(body)).into_response();
        response.extensions_mut().insert(self);
        response
    }
}

/// What a client asks for by the day from which it knows it.
const VERSION: &str = "x-supabase-api-version";
const NEWER: &str = "2024-01-01";

/// Gives a refusal the newer shape where the request asks for it.
pub async fn as_dated(request: Request, next: Next) -> Response {
    let asked = request.headers().get(VERSION).and_then(|value| value.to_str().ok());
    // Days that are written so come in the order of their letters.
    let is_day = |day: &&str| day.len() == NEWER.len() && day.parse::<NaiveDate>().is_ok();
    let is_newer = asked.filter(is_day).is_some_and(|day| day >= NEWER);
    let mut response = next.run(request).await;
    if let Some(error) = response.extensions_mut().remove::<AuthError>().filter(|_| is_newer) {
        let body = error.with_reasons(json!({ "code": error.code, "message": error.message }));
        *response.body_mut() = Json(body).into_response().into_body();
        response.headers_mut().insert(VERSION, HeaderValue::from_static(NEWER));
    }
    response
}
