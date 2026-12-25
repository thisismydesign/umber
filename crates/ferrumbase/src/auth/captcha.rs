//! Whether a person is asking, as hCaptcha or Turnstile sees it.

use std::time::Instant;

use axum::body::Body;
use axum::extract::{FromRequest, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use url::Url;

use super::error::AuthError;
use super::sessions::Grant;
use super::web::Web;
use super::{Auth, Input, Shared, claims, too_often, within};
use crate::config::ConfigError;
use crate::gateway::ClientAddr;

/// Who tells people from programs. Holds a secret, so it has no `Debug`.
#[derive(Clone)]
pub struct Captcha {
    url: String,
    secret: String,
    web: Web,
}

impl Captcha {
    /// Reads `FERRUMBASE_CAPTCHA_PROVIDER` and what goes with it, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        const PROVIDER: &str = "FERRUMBASE_CAPTCHA_PROVIDER";
        let invalid = |name, problem: &str| ConfigError::Invalid(name, problem.into());
        let var = |name: &str| {
            lookup(name).map(|value| value.trim().to_owned()).filter(|value| !value.is_empty())
        };
        let Some(provider) = var(PROVIDER) else {
            // Whoever set one believes to be protected.
            return match var("FERRUMBASE_CAPTCHA_SECRET") {
                Some(_) => Err(ConfigError::Missing(PROVIDER)),
                None => Ok(None),
            };
        };
        let url = match provider.as_str() {
            "hcaptcha" => "https://hcaptcha.com/siteverify",
            "turnstile" => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            _ => {
                return Err(invalid(PROVIDER, "want hcaptcha or turnstile"));
            }
        };
        const URL: &str = "FERRUMBASE_CAPTCHA_URL";
        let url = var(URL).unwrap_or_else(|| url.into());
        if !Url::parse(&url).is_ok_and(|url| matches!(url.scheme(), "http" | "https")) {
            return Err(invalid(URL, "want an http or https URL"));
        }
        let secret = var("FERRUMBASE_CAPTCHA_SECRET");
        let secret = secret.ok_or(ConfigError::Missing("FERRUMBASE_CAPTCHA_SECRET"))?;
        let web = Web::new().map_err(|e| invalid(PROVIDER, &format!("no certificates: {e}")))?;
        Ok(Some(Self { url, secret, web }))
    }

    /// Whether `token` is good; it is only once.
    async fn check(&self, token: &str, from: Option<&ClientAddr>) -> Result<(), AuthError> {
        let from = from.map(|address| address.0.to_string()).unwrap_or_default();
        let form = [("secret", self.secret.as_str()), ("response", token), ("remoteip", &from)];
        let answer = self.web.post(&self.url, &form, None).await.map_err(|problem| {
            tracing::error!(problem, "no answer about a captcha");
            let message = "captcha verification process failed";
            AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", message)
        })?;
        if answer["success"] == true {
            return Ok(());
        }
        let reasons = answer["error-codes"].as_array().into_iter().flatten();
        let reasons: Vec<_> = reasons.filter_map(Value::as_str).collect();
        Err(refused(&reasons.join(", ")))
    }
}

const REFUSED: &str = "captcha_failed";

fn refused(why: &str) -> AuthError {
    let message = format!("captcha protection: request disallowed ({why})");
    AuthError::new(StatusCode::BAD_REQUEST, REFUSED, message)
}

/// Lets a request through once its captcha is found to be good, where one is asked for at all.
pub async fn guard(State(auth): Shared, request: Request, next: Next) -> Response {
    match auth.solved(request).await {
        Ok(request) => next.run(request).await,
        Err(refusal) => refusal,
    }
}

impl Auth {
    async fn solved(&self, request: Request) -> Result<Request, Response> {
        let Some(captcha) = &self.captcha else { return Ok(request) };
        // What was signed in with already, or elsewhere, shows more than a captcha does.
        let grant = Query::<Grant>::try_from_uri(request.uri()).ok();
        let grant = grant.and_then(|grant| grant.0.grant_type);
        let beyond = request.uri().path().ends_with("/token")
            && matches!(grant.as_deref(), Some("refresh_token" | "pkce" | "id_token"));
        let claims = claims(request.headers(), self);
        if beyond || claims.is_ok_and(|claims| claims["role"] == "service_role") {
            return Ok(request);
        }
        let (parts, body) = request.into_parts();
        let Input(given) =
            Input::from_request(Request::from_parts(parts.clone(), body), &()).await?;
        let token = given["gotrue_meta_security"]["captcha_token"].as_str().unwrap_or_default();
        if token.trim().is_empty() {
            return Err(refused("no captcha_token found").into_response());
        }
        let from: Option<ClientAddr> = parts.extensions.get().copied();
        // Made-up ones cost the provider's patience with this server; good ones are for the handler to count.
        if from.is_some_and(|from| !self.captchas.has_room_for(from.0, Instant::now())) {
            return Err(too_often().into_response());
        }
        captcha.check(token.trim(), from.as_ref()).await.map_err(|refusal| {
            if refusal.code == REFUSED {
                let _ = within(&self.captchas, from);
            }
            refusal.into_response()
        })?;
        Ok(Request::from_parts(parts, Body::from(given.to_string())))
    }
}
