//! PKCE: a link brings a code instead of a session, and the code is worth nothing without the secret that the client
//! which asked for the link kept to itself.

use std::sync::{Mutex, PoisonError};

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::Auth;
use super::audit::Actor;
use super::error::AuthError;
use super::sessions::{Device, Issued};
use super::users::User;

/// Marks a token whose link brings a code.
pub const PREFIX: &str = "pkce_";
/// Seconds a code lasts once a link has brought it.
const EXPIRY: f64 = 300.0;

/// What a client shows of its secret when it asks for a link.
pub struct Challenge<'a> {
    pub challenge: &'a str,
    pub method: String,
}

impl<'a> Challenge<'a> {
    pub fn read(body: &'a Value) -> Result<Option<Self>, AuthError> {
        let text = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
        let (challenge, method) = match (text("code_challenge"), text("code_challenge_method")) {
            (None, None) => return Ok(None),
            (Some(challenge), Some(method)) => (challenge, method.to_ascii_lowercase()),
            _ => {
                let message = "PKCE flow requires code_challenge_method and code_challenge";
                return Err(AuthError::invalid(message));
            }
        };
        if !(43..=128).contains(&challenge.len()) {
            let message = "code challenge has to be between 43 and 128 characters";
            return Err(AuthError::invalid(message));
        }
        if !challenge.chars().all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c)) {
            let message = "code challenge can only contain alphanumeric characters, hyphens, periods, underscores and tildes";
            return Err(AuthError::invalid(message));
        }
        if !["s256", "plain"].contains(&method.as_str()) {
            let message = format!("unsupported code_challenge method {method:?}");
            return Err(AuthError::invalid(message));
        }
        Ok(Some(Self { challenge, method }))
    }

    /// Keeps it for the link of this kind that `user` was just sent, which lasts `expiry` seconds.
    pub async fn store(
        &self,
        db: &mut PgConnection,
        user: Uuid,
        kind: &str,
        expiry: u32,
    ) -> Result<(), sqlx::Error> {
        // Nobody else clears away what never came to anything.
        sqlx::query(
            "delete from auth.flow_state
             where created_at < now() - interval '1 day' - make_interval(secs => $1)",
        )
        .bind(f64::from(expiry))
        .execute(&mut *db)
        .await?;
        // GoTrue cannot read a null in the token columns.
        sqlx::query(
            "insert into auth.flow_state (id, user_id, auth_code, code_challenge, code_challenge_method,
               provider_type, authentication_method, provider_access_token, provider_refresh_token,
               created_at, updated_at)
             values (gen_random_uuid(), $1, gen_random_uuid(), $2, $3::auth.code_challenge_method,
               $4, $5, '', '', now(), now())",
        )
        .bind(user)
        .bind(self.challenge)
        .bind(&self.method)
        .bind(if kind == "signup" { "email" } else { kind })
        .bind(method(kind))
        .execute(db)
        .await?;
        Ok(())
    }
}

/// How a session from a link of this kind says it was opened.
fn method(kind: &str) -> &str {
    if kind == "signup" { "email/signup" } else { kind }
}

/// The code for the last such link that `user` was sent.
pub async fn code(db: &mut PgConnection, user: Uuid, kind: &str) -> Result<String, AuthError> {
    let code: Option<String> = sqlx::query_scalar(
        "update auth.flow_state set auth_code_issued_at = now(), updated_at = now()
         where id = (
           select id from auth.flow_state
           where user_id = $1 and authentication_method = $2 and code_challenge is not null
           order by created_at desc limit 1
         ) returning auth_code",
    )
    .bind(user)
    .bind(method(kind))
    .fetch_optional(db)
    .await?;
    code.ok_or_else(|| {
        let message = "No associated flow state found";
        AuthError::new(StatusCode::BAD_REQUEST, "flow_state_not_found", message)
    })
}

/// Ends the codes that links have brought `user`, or that they gave applications, and nobody has traded yet, and what
/// would add a provider to their account.
pub async fn forget(db: &mut PgConnection, user: Uuid) -> Result<(), sqlx::Error> {
    let codes = "delete from auth.oauth_authorizations where user_id = $1";
    sqlx::query(codes).bind(user).execute(&mut *db).await?;
    sqlx::query(
        "delete from auth.flow_state
         where (user_id = $1 and auth_code_issued_at is not null) or linking_target_id = $1",
    )
    .bind(user)
    .execute(db)
    .await?;
    Ok(())
}

/// Whether whoever has `verifier` made `challenge`.
pub fn fits(hashing: &str, challenge: &str, verifier: &str) -> bool {
    match hashing {
        "plain" => verifier == challenge,
        _ => URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)) == challenge,
    }
}

impl Auth {
    /// Trades a code and the secret behind its challenge for a session, once.
    ///
    /// Neither can be guessed, and an application's server trades for all of its users from one address, so attempts are
    /// not counted.
    pub async fn code_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let text = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
        let (Some(code), Some(verifier)) = (text("auth_code"), text("code_verifier")) else {
            let message = "invalid request: both auth code and code verifier should be non-empty";
            return Err(AuthError::invalid(message));
        };
        let theirs = Mutex::default();
        let open = || self.trade_code(code, verifier, &device, &theirs);
        let mut session = self.session(&self.settle(&device, open).await?);
        let theirs: [String; 2] = theirs.into_inner().unwrap_or_default();
        for (name, token) in ["provider_token", "provider_refresh_token"].into_iter().zip(theirs) {
            if !token.is_empty() {
                session[name] = json!(token);
            }
        }
        Ok(Json(session).into_response())
    }

    /// Leaves what a provider gave, for the application to call it with, in `theirs`.
    async fn trade_code(
        &self,
        code: &str,
        verifier: &str,
        device: &Device,
        theirs: &Mutex<[String; 2]>,
    ) -> Result<(Transaction<'static, Postgres>, Issued), AuthError> {
        let missing = || {
            let message = "invalid flow state, no valid flow state found";
            AuthError::new(StatusCode::NOT_FOUND, "flow_state_not_found", message)
        };
        let mut tx = self.pool.begin().await?;
        // Before the flow, in the order a new password takes them, which ends it.
        sqlx::query(
            "select from auth.users where id in
               (select user_id from auth.flow_state where auth_code = $1) for no key update",
        )
        .bind(code)
        .execute(&mut *tx)
        .await?;
        type Row = (Uuid, Option<Uuid>, String, String, [String; 2], bool, [String; 2]);
        let flow: Option<Row> = sqlx::query_as(
            "select id, user_id, code_challenge, code_challenge_method::text,
               array[authentication_method, provider_type],
               coalesce(auth_code_issued_at > now() - make_interval(secs => $2), false),
               array[coalesce(provider_access_token, ''), coalesce(provider_refresh_token, '')]
             from auth.flow_state where auth_code = $1 and code_challenge is not null for update",
        )
        .bind(code)
        .bind(EXPIRY)
        .fetch_optional(&mut *tx)
        .await?;
        let (flow, user, challenge, hashing, [method, by], fresh, given) =
            flow.ok_or_else(missing)?;
        if !fresh {
            let message = "invalid flow state, flow state has expired";
            return Err(AuthError::unprocessable("flow_state_expired", message));
        }
        if !fits(&hashing, &challenge, verifier) {
            let message = "code challenge does not match previously saved code verifier";
            return Err(AuthError::new(StatusCode::BAD_REQUEST, "bad_code_verifier", message));
        }
        sqlx::query("delete from auth.flow_state where id = $1")
            .bind(flow)
            .execute(&mut *tx)
            .await?;
        let user = User::by_id(&mut tx, user.unwrap_or_default()).await?.ok_or_else(missing)?;
        let traits = json!({ "provider_type": by });
        self.note(&mut tx, Actor::User(&user), "login", traits).await?;
        let issued = self.open_session(&mut tx, &user, &method, device).await?;
        *theirs.lock().unwrap_or_else(PoisonError::into_inner) = given;
        Ok((tx, issued))
    }
}
