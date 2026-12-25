//! GoTrue's error shape, which auth-js reads codes and messages from.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::jwt::JwtError;

#[derive(Debug, PartialEq, Eq)]
pub struct AuthError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl AuthError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into() }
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

    /// What OAuth calls it, for answers that travel in a URL.
    pub fn oauth(&self) -> &'static str {
        match self.status {
            StatusCode::BAD_REQUEST => "invalid_request",
            StatusCode::FORBIDDEN => "access_denied",
            _ => "server_error",
        }
    }

    pub fn unsupported(what: &str) -> Self {
        let message = format!("{what} is not supported by Ferrumbase");
        Self::new(StatusCode::NOT_IMPLEMENTED, "not_supported", message)
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        let taken = error
            .as_database_error()
            .is_some_and(|e| e.constraint() == Some("users_email_partial_key"));
        if taken {
            return Self::email_exists();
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
        let mut body = json!({
            "code": self.status.as_u16(), "error_code": self.code, "msg": self.message,
        });
        if self.code == "weak_password" {
            body["weak_password"] = json!({ "reasons": ["length"] });
        }
        (self.status, [("x-sb-error-code", self.code)], Json(body)).into_response()
    }
}
