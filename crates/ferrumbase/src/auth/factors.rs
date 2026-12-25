//! A second factor: an authenticator app, and the sessions that have used one.

use std::time::Instant;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::error::AuthError;
use super::guesses::Guesser;
use super::hooks::{Point, decision};
use super::sessions::{self, Device, TOTP};
use super::users::{self, User};
use super::{Admin, Auth, Input, Shared, SignedIn, pkce, too_often, totp};

/// Seconds a challenge waits for its code, and an app that was never used for its first.
const EXPIRY: f64 = 300.0;

#[derive(sqlx::FromRow)]
struct Factor {
    id: Uuid,
    factor_type: String,
    status: String,
    secret: Option<String>,
}

fn unsupported() -> AuthError {
    AuthError::unsupported("A second factor other than an authenticator app")
}

fn denied(code: &'static str, message: impl Into<String>) -> AuthError {
    AuthError::unprocessable(code, message)
}

impl Factor {
    /// The user's own, kept as it is until `db` is done.
    async fn of(db: &mut PgConnection, user: Uuid, id: &str) -> Result<Self, AuthError> {
        let id: Uuid = id.parse().map_err(|_| {
            let message = "factor_id must be an UUID";
            AuthError::new(StatusCode::NOT_FOUND, "validation_failed", message)
        })?;
        let factor = sqlx::query_as(
            "select id, factor_type::text, status::text, secret from auth.mfa_factors
             where id = $1 and user_id = $2 for update",
        );
        let factor = factor.bind(id).bind(user).fetch_optional(db).await?;
        factor.ok_or_else(|| {
            AuthError::new(StatusCode::NOT_FOUND, "mfa_factor_not_found", "Factor not found")
        })
    }

    fn is_verified(&self) -> bool {
        self.status == "verified"
    }

    /// Takes it away, and what it raised sessions to.
    async fn remove(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with lowered as (
               update auth.sessions set aal = 'aal1', factor_id = null, updated_at = now()
               where factor_id = $1 returning id
             )
             delete from auth.mfa_amr_claims
             where session_id in (select id from lowered) and authentication_method = $2",
        )
        .bind(self.id)
        .bind(if self.factor_type == "totp" {
            TOTP.into()
        } else {
            format!("mfa/{}", self.factor_type)
        })
        .execute(&mut *db)
        .await?;
        sqlx::query("delete from auth.mfa_factors where id = $1").bind(self.id).execute(db).await?;
        Ok(())
    }
}

pub async fn enroll(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    Input(body): Input,
) -> Result<Response, AuthError> {
    if user.is_anonymous {
        let message = "Anonymous user not allowed to perform these actions";
        return Err(AuthError::new(StatusCode::FORBIDDEN, "no_authorization", message));
    }
    match body["factor_type"].as_str().unwrap_or_default() {
        "totp" => {}
        "phone" | "webauthn" => return Err(unsupported()),
        _ => {
            let message = "factor_type needs to be totp, phone, or webauthn";
            return Err(AuthError::invalid(message));
        }
    }
    if !auth.totp_enroll {
        return Err(denied("mfa_totp_enroll_not_enabled", "MFA enroll is disabled for TOTP"));
    }
    let name = body["friendly_name"].as_str().unwrap_or_default();
    let issuer = body["issuer"].as_str().filter(|issuer| !issuer.is_empty());
    let site = auth.site_url.split_once("://").map_or("", |(_, rest)| rest);
    let issuer = issuer.unwrap_or_else(|| site.split('/').next().unwrap_or_default());
    let secret = totp::new_secret();
    let uri = totp::address(issuer, &user.email, &secret);
    let picture = totp::picture(&uri).ok_or_else(|| AuthError::invalid("issuer is too long"))?;

    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    // Those nobody finished setting up.
    sqlx::query(
        "delete from auth.mfa_factors f
         where user_id = $1 and status = 'unverified' and created_at < now() - make_interval(secs => $2)
           and not exists (
             select from auth.mfa_challenges
             where factor_id = f.id and created_at > now() - make_interval(secs => $2)
           )",
    )
    .bind(user.id)
    .bind(EXPIRY)
    .execute(&mut *tx)
    .await?;
    let (count, verified, same): (i64, bool, bool) = sqlx::query_as(
        "select count(*), coalesce(bool_or(status = 'verified'), false),
           coalesce(bool_or(coalesce(friendly_name, '') = $2), false)
         from auth.mfa_factors where user_id = $1",
    )
    .bind(user.id)
    .bind(name)
    .fetch_one(&mut *tx)
    .await?;
    if same {
        let message =
            format!("A factor with the friendly name {name:?} for this user already exists");
        return Err(denied("mfa_factor_name_conflict", message));
    }
    if count >= i64::from(auth.max_factors) {
        let message = "Maximum number of verified factors reached, unenroll to continue";
        return Err(denied("too_many_enrolled_mfa_factors", message));
    }
    if verified && !aal2 {
        let message = "AAL2 required to enroll a new factor";
        return Err(AuthError::new(StatusCode::FORBIDDEN, "insufficient_aal", message));
    }
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into auth.mfa_factors (id, user_id, friendly_name, factor_type, status, secret, created_at, updated_at)
         values ($1, $2, $3, 'totp', 'unverified', $4, now(), now())",
    )
    .bind(id)
    .bind(user.id)
    .bind(name)
    .bind(auth.encryption_keys.seal(id, &secret))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": id, "type": "totp", "friendly_name": name,
        "totp": { "qr_code": picture, "secret": secret, "uri": uri },
    }))
    .into_response())
}

impl Auth {
    /// Whether a factor can be used here at all.
    fn usable(&self, factor: &Factor) -> Result<(), AuthError> {
        if factor.factor_type != "totp" {
            return Err(unsupported());
        }
        if !self.totp_verify {
            let message = "MFA verification is disabled for TOTP";
            return Err(denied("mfa_totp_verify_not_enabled", message));
        }
        Ok(())
    }
}

pub async fn challenge(
    State(auth): Shared,
    SignedIn { user, .. }: SignedIn,
    Path(factor): Path<String>,
    device: Device,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    auth.usable(&factor)?;
    sqlx::query(
        "delete from auth.mfa_challenges where factor_id = $1 and verified_at is null
           and created_at < now() - make_interval(secs => $2)",
    )
    .bind(factor.id)
    .bind(EXPIRY)
    .execute(&mut *tx)
    .await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into auth.mfa_challenges (id, factor_id, created_at, ip_address)
         values ($1, $2, now(), $3::inet)",
    )
    .bind(id)
    .bind(factor.id)
    .bind(address(&device))
    .execute(&mut *tx)
    .await?;
    sqlx::query("update auth.mfa_factors set last_challenged_at = clock_timestamp() where id = $1")
        .bind(factor.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let expires = Utc::now().timestamp() + EXPIRY as i64;
    Ok(Json(json!({ "id": id, "type": factor.factor_type, "expires_at": expires })).into_response())
}

/// Where a challenge is made and must be answered.
fn address(device: &Device) -> String {
    device.address.map_or_else(|| "127.0.0.1".into(), |address| address.0.to_string())
}

/// Raises the session, and ends those of the user's that have not used a factor.
pub async fn verify(
    State(auth): Shared,
    SignedIn { user, session, .. }: SignedIn,
    Path(factor): Path<String>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let by_password = sessions::by_password(&mut *auth.pool.acquire().await?, session).await?;
    if by_password {
        // Not those who are in by mail, or somebody with the password in the same house could keep them from a code.
        auth.limit(device.address)?;
    }
    let who = Guesser { user: user.id, by_password };
    let wait = auth.guesses.admit(who, session, Instant::now()).ok_or_else(too_often)?;
    tokio::time::sleep(wait).await;
    let mut wrong = false;
    let checked = async {
        if let Some(valid) = auth.tried(&user, session, &factor, &device, &body).await? {
            wrong = !valid;
            auth.heard(&user, &factor, &device, valid).await?;
        }
        auth.settle(&device, || auth.check(&user, session, &factor, &device, &body)).await
    };
    let checked = checked.await;
    // A wrong code counts, whatever a hook has to say about it.
    if !wrong && !matches!(&checked, Err(error) if error.code == WRONG) {
        auth.guesses.refund(who, session);
    }
    Ok(auth.answer(&checked?))
}

const WRONG: &str = "mfa_verification_failed";

impl Auth {
    /// Whether a code is right, where a hook wants to know before anything comes of it.
    async fn tried(
        &self,
        user: &User,
        session: Uuid,
        factor: &str,
        device: &Device,
        body: &Value,
    ) -> Result<Option<bool>, AuthError> {
        if !self.hooks.has(Point::Factor) {
            return Ok(None);
        }
        match self.check(user, session, factor, device, body).await {
            Ok((tx, _)) => Ok(Some(tx.rollback().await.map(|()| true)?)),
            Err(error) if error.code == WRONG => Ok(Some(false)),
            Err(error) => Err(error),
        }
    }

    /// Hears what the hook makes of a code that was given.
    async fn heard(
        &self,
        user: &User,
        factor: &str,
        device: &Device,
        valid: bool,
    ) -> Result<(), AuthError> {
        let asked = json!({
            "user_id": user.id, "factor_id": factor, "factor_type": "totp", "valid": valid,
        });
        let answer = self.hooks.ask(&self.pool, Point::Factor, device, asked).await?;
        let Some(rejection) = decision(answer)? else { return Ok(()) };
        sessions::end(&mut *self.pool.acquire().await?, user.id, None).await?;
        let message = "Further MFA verification attempts will be rejected.";
        let message = rejection.message.unwrap_or_else(|| message.into());
        Err(AuthError::new(StatusCode::FORBIDDEN, "mfa_verification_rejected", message))
    }

    async fn check(
        &self,
        user: &User,
        session: Uuid,
        factor: &str,
        device: &Device,
        body: &Value,
    ) -> Result<(Transaction<'static, Postgres>, sessions::Issued), AuthError> {
        let code = body["code"].as_str().unwrap_or_default();
        let mut tx = self.pool.begin().await?;
        user.hold(&mut tx).await?;
        let factor = Factor::of(&mut tx, user.id, factor).await?;
        if code.is_empty() {
            return Err(AuthError::invalid("Code needs to be non-empty"));
        }
        self.usable(&factor)?;
        let challenge: Uuid = body["challenge_id"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| AuthError::invalid("challenge_id must be an UUID"))?;

        let found: Option<(bool, bool)> = sqlx::query_as(
        "select verified_at is null and ip_address = $3::inet, created_at > now() - make_interval(secs => $4)
         from auth.mfa_challenges where id = $1 and factor_id = $2",
    )
    .bind(challenge)
    .bind(factor.id)
    .bind(address(device))
    .bind(EXPIRY)
    .fetch_optional(&mut *tx)
    .await?;
        match found {
            None => {
                let message = "MFA factor with the provided challenge ID not found";
                return Err(denied("mfa_factor_not_found", message));
            }
            Some((false, _)) => {
                let message = "Challenge and verify IP addresses mismatch.";
                return Err(denied("mfa_ip_address_mismatch", message));
            }
            Some((_, false)) => {
                let message = format!(
                    "MFA challenge {challenge} has expired, verify against another challenge or create a new challenge."
                );
                return Err(denied("mfa_challenge_expired", message));
            }
            Some((true, true)) => {}
        }

        let stored = factor.secret.as_deref().unwrap_or_default();
        let (secret, stale) = self.encryption_keys.open(factor.id, stored).ok_or_else(|| {
        tracing::error!(factor = %factor.id, "no key in FERRUMBASE_ENCRYPTION_KEYS opens this secret");
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        AuthError::new(status, "unexpected_failure", "Internal server error")
    })?;
        let period = totp::period(&secret, code, Utc::now().timestamp());
        // The period of the last code taken, kept with its challenge: whoever saw it typed cannot use it again.
        let last: Option<i64> = sqlx::query_scalar(
            "select max(substr(otp_code, 8)::bigint) from auth.mfa_challenges
         where factor_id = $1 and verified_at is not null and otp_code like 'period/%'",
        )
        .bind(factor.id)
        .fetch_one(&mut *tx)
        .await?;
        let period = period
            .filter(|period| last.is_none_or(|last| *period > last))
            .ok_or_else(|| denied(WRONG, "Invalid TOTP code entered"))?;

        sqlx::query(
            "delete from auth.mfa_challenges where factor_id = $1 and verified_at is not null",
        )
        .bind(factor.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("update auth.mfa_challenges set verified_at = now(), otp_code = 'period/' || $2 where id = $1")
        .bind(challenge)
        .bind(period.to_string())
        .execute(&mut *tx)
        .await?;
        if stale || !factor.is_verified() {
            let secret =
                if stale { self.encryption_keys.seal(factor.id, &secret) } else { stored.into() };
            sqlx::query(
            "update auth.mfa_factors set status = 'verified', secret = $2, updated_at = now() where id = $1",
        )
        .bind(factor.id)
        .bind(secret)
        .execute(&mut *tx)
        .await?;
        }
        sqlx::query(
        "delete from auth.mfa_factors where user_id = $1 and status = 'unverified' and factor_type = 'totp'",
    )
    .bind(user.id)
    .execute(&mut *tx)
    .await?;
        let user = user.reload(&mut tx).await?;
        let issued = self.raise(&mut tx, user, session, factor.id, device).await?;
        Ok((tx, issued))
    }
}

pub async fn unenroll(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    Path(factor): Path<String>,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    if factor.is_verified() && !aal2 {
        return Err(denied("insufficient_aal", "AAL2 required to unenroll verified factor"));
    }
    factor.remove(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "id": factor.id })).into_response())
}

pub async fn list(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
) -> Result<Response, AuthError> {
    let user = known(&auth, &user).await?;
    Ok(Json(user.factors.unwrap_or_else(|| json!([]))).into_response())
}

pub async fn delete(
    State(auth): Shared,
    _: Admin,
    Path((user, factor)): Path<(String, String)>,
) -> Result<Response, AuthError> {
    let user = known(&auth, &user).await?;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    factor.remove(&mut tx).await?;
    tx.commit().await?;
    let all = user.factors.as_ref().and_then(Value::as_array).into_iter().flatten();
    let gone = all.into_iter().find(|shown| shown["id"] == json!(factor.id));
    Ok(Json(gone).into_response())
}

async fn known(auth: &Auth, user: &str) -> Result<User, AuthError> {
    let mut db = auth.pool.acquire().await?;
    User::by_id(&mut db, users::id(user)?).await?.ok_or_else(AuthError::no_user)
}

impl Auth {
    /// Notes that `session` has used a factor.
    async fn raise(
        &self,
        db: &mut PgConnection,
        user: User,
        session: Uuid,
        factor: Uuid,
        device: &Device,
    ) -> Result<sessions::Issued, AuthError> {
        // It may have ended since the request was let in.
        sessions::alive(db, session, user.id).await?;
        sqlx::query(
            "insert into auth.mfa_amr_claims (id, session_id, authentication_method, created_at, updated_at)
             values (gen_random_uuid(), $1, $2, now(), now())
             on conflict (session_id, authentication_method) do update set updated_at = now()",
        )
        .bind(session)
        .bind(TOTP)
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "update auth.sessions set aal = 'aal2', factor_id = $2, updated_at = now() where id = $1",
        )
        .bind(session)
        .bind(factor)
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "delete from auth.sessions where user_id = $1 and (aal is null or aal < 'aal2')",
        )
        .bind(user.id)
        .execute(&mut *db)
        .await?;
        // Nor do they add a provider they left for before.
        pkce::forget(db, user.id).await?;
        // Without a trace, or a token from before would still be traded for what the session has become.
        sqlx::query("delete from auth.refresh_tokens where session_id = $1")
            .bind(session)
            .execute(&mut *db)
            .await?;
        let token = sessions::new_token(db, user.id, session, "").await?;
        self.issue(db, user, session, token, TOTP, device).await
    }
}
