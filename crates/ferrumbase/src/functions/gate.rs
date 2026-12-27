//! Who may call a function, whatever that is written in.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{HeaderName, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, http::HeaderMap};
use serde_json::{Value, json};

use crate::db::Caller;
use crate::jwt::{Jwt, JwtError};
use crate::keys::{ApiKeys, KeyRole};

#[derive(Clone)]
pub struct Gate {
    jwt: Jwt,
    keys: Arc<ApiKeys>,
}

/// A code, and what it means.
pub struct Refusal(&'static str, &'static str);

const MALFORMED: Refusal = Refusal("UNAUTHORIZED_INVALID_JWT_FORMAT", "Invalid JWT format");

impl Gate {
    pub fn new(jwt: Jwt, keys: Arc<ApiKeys>) -> Self {
        Self { jwt, keys }
    }

    /// Whose request it is. `OPTIONS` needs no credentials, since a browser sends none with it.
    pub fn admit(&self, request: &Request) -> Result<Caller, Refusal> {
        match self.caller(request.headers()) {
            Err(_) if request.method() == Method::OPTIONS => Ok(Caller::anon()),
            caller => caller,
        }
    }

    /// Whom a token of this project's names, or an API key where there is no token.
    fn caller(&self, headers: &HeaderMap) -> Result<Caller, Refusal> {
        let text = |name: HeaderName| headers.get(name).and_then(|value| value.to_str().ok());
        let (session, key) = (text(header::AUTHORIZATION), text(HeaderName::from_static("apikey")));
        match (session.filter(|session| !session.starts_with("Bearer sb_")), key) {
            (Some(session), _) => {
                let token = session.strip_prefix("Bearer ").ok_or(MALFORMED)?;
                let claims = self.jwt.verify::<Value>(token);
                claims.map(Caller::from_claims).map_err(|error| match error {
                    JwtError::Malformed => MALFORMED,
                    JwtError::Expired | JwtError::Signature => {
                        Refusal("UNAUTHORIZED_JWT", "Invalid JWT")
                    }
                })
            }
            (None, Some(key)) => match self.keys.role_of(key) {
                Some(KeyRole::Anon) => Ok(Caller::anon()),
                Some(KeyRole::Service) => Ok(Caller::service()),
                None => Err(MALFORMED),
            },
            (None, None) if session.is_some() => Err(MALFORMED),
            (None, None) => {
                Err(Refusal("UNAUTHORIZED_NO_AUTH_HEADER", "Missing authorization header"))
            }
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let Self(code, problem) = self;
        let body = json!({ "code": code, "message": problem, "msg": problem });
        (StatusCode::UNAUTHORIZED, Json(body)).into_response()
    }
}
