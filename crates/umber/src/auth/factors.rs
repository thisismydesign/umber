//! A second factor: an authenticator app or a security key, and the sessions that have used one.

use std::time::Instant;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::guesses::Guesser;
use super::hooks::{Point, decision};
use super::notices::Notice;
use super::sessions::{self, Device, TOTP};
use super::sms::{Errand, Purpose, number};
use super::users::{self, User};
use super::webauthn::{Credential, new_challenge};
use super::{Admin, Auth, Input, Shared, SignedIn, pkce, too_often, totp};

/// Seconds a challenge waits for its code, and an app that was never used for its first.
const EXPIRY: f64 = 300.0;

#[derive(sqlx::FromRow)]
pub struct Factor {
    id: Uuid,
    factor_type: String,
    status: String,
    secret: Option<String>,
    phone: Option<String>,
    last_challenged_at: Option<DateTime<Utc>>,
    #[sqlx(rename = "web_authn_credential")]
    key: Option<Value>,
}

pub fn denied(code: &'static str, message: impl Into<String>) -> AuthError {
    AuthError::unprocessable(code, message)
}

fn name_taken(name: &str) -> AuthError {
    let message = format!("A factor with the friendly name {name:?} for this user already exists");
    denied("mfa_factor_name_conflict", message)
}

fn guarded() -> AuthError {
    let message = "AAL2 required to enroll a new factor";
    AuthError::new(StatusCode::FORBIDDEN, "insufficient_aal", message)
}

impl Factor {
    /// The user's own, kept as it is until `db` is done.
    pub async fn of(db: &mut PgConnection, user: Uuid, id: &str) -> Result<Self, AuthError> {
        let id: Uuid = id.parse().map_err(|_| {
            let message = "factor_id must be an UUID";
            AuthError::new(StatusCode::NOT_FOUND, "validation_failed", message)
        })?;
        let factor = sqlx::query_as(
            "select id, factor_type::text, status::text, secret, phone, last_challenged_at, web_authn_credential
             from auth.mfa_factors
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

    /// The key it has become, if it has.
    fn kept(&self) -> Option<&Value> {
        self.is_verified().then(|| self.key.as_ref().unwrap_or(&Value::Null))
    }

    fn is_key(&self) -> bool {
        self.factor_type == "webauthn"
    }

    /// How a session that has used it says so.
    fn method(&self) -> String {
        if self.factor_type == "totp" { TOTP.into() } else { format!("mfa/{}", self.factor_type) }
    }

    /// Takes it away, and what it raised sessions to, also those that had used another before.
    pub async fn remove(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with lowered as (
               update auth.sessions set aal = 'aal1', factor_id = null, updated_at = now()
               where factor_id = $1 returning id
             )
             delete from auth.mfa_amr_claims
             where session_id in (select id from lowered) and authentication_method = any ($2)",
        )
        .bind(self.id)
        .bind(sessions::SECOND)
        .execute(&mut *db)
        .await?;
        sqlx::query("delete from auth.mfa_factors where id = $1").bind(self.id).execute(db).await?;
        Ok(())
    }
}

pub async fn enroll(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    if user.is_anonymous {
        let message = "Anonymous user not allowed to perform these actions";
        return Err(AuthError::new(StatusCode::FORBIDDEN, "no_authorization", message));
    }
    let kind = body["factor_type"].as_str().unwrap_or_default();
    let phone = match kind {
        "totp" if !auth.totp_enroll => {
            return Err(denied("mfa_totp_enroll_not_enabled", "MFA enroll is disabled for TOTP"));
        }
        "phone" if !auth.phone_enroll => {
            return Err(denied("mfa_phone_enroll_not_enabled", "MFA enroll is disabled for Phone"));
        }
        "webauthn" if !auth.webauthn_enroll => {
            let message = "MFA enroll is disabled for WebAuthn";
            return Err(denied("mfa_webauthn_enroll_not_enabled", message));
        }
        "totp" | "webauthn" => None,
        "phone" => match body["phone"].as_str().filter(|phone| !phone.is_empty()) {
            Some(phone) => Some(number(phone)?),
            None => {
                let message = "Phone number required to enroll Phone factor";
                return Err(AuthError::invalid(message));
            }
        },
        _ => {
            let message = "factor_type needs to be totp, phone, or webauthn";
            return Err(AuthError::invalid(message));
        }
    };
    let name = body["friendly_name"].as_str().unwrap_or_default();
    let issuer = body["issuer"].as_str().filter(|issuer| !issuer.is_empty());
    let site = auth.site_url.split_once("://").map_or("", |(_, rest)| rest);
    let issuer = issuer.unwrap_or_else(|| site.split('/').next().unwrap_or_default());
    let secret = totp::new_secret();
    let uri = totp::address(issuer, &user.email, &secret);
    let picture = match phone {
        Some(_) => String::new(),
        None => totp::picture(&uri).ok_or_else(|| AuthError::invalid("issuer is too long"))?,
    };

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
    // Whoever begins anew with a number did not finish the last time.
    sqlx::query(
        "delete from auth.mfa_factors where user_id = $1 and phone = $2 and status = 'unverified'",
    )
    .bind(user.id)
    .bind(&phone)
    .execute(&mut *tx)
    .await?;
    let known = "select exists (select from auth.mfa_factors where user_id = $1 and phone = $2)";
    let known: bool =
        sqlx::query_scalar(known).bind(user.id).bind(&phone).fetch_one(&mut *tx).await?;
    if known {
        let message =
            "A verified phone factor already exists, unenroll the existing factor to continue";
        return Err(denied("mfa_verified_factor_exists", message));
    }
    auth.room_for_factor(&mut tx, &user, name, aal2).await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "insert into auth.mfa_factors (id, user_id, friendly_name, factor_type, status, secret, phone, created_at, updated_at)
         values ($1, $2, $3, $4::auth.factor_type, 'unverified', $5, $6, now(), now())",
    )
    .bind(id)
    .bind(user.id)
    .bind(name)
    .bind(kind)
    // GoTrue cannot read a null there.
    .bind(if kind == "totp" { auth.encryption_keys.seal(id, &secret) } else { String::new() })
    .bind(&phone)
    .execute(&mut *tx)
    .await?;
    let mut traits = json!({ "factor_id": id });
    if kind != "totp" {
        traits["factor_type"] = json!(kind);
    }
    let action = "factor_in_progress";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    let mut made = json!({ "id": id, "type": kind, "friendly_name": name });
    match kind {
        "totp" => made["totp"] = json!({ "qr_code": picture, "secret": secret, "uri": uri }),
        "phone" => made["phone"] = body["phone"].clone(),
        _ => {}
    }
    Ok(Json(made).into_response())
}

impl Auth {
    /// Refuses a user one more factor by this name.
    pub async fn room_for_factor(
        &self,
        db: &mut PgConnection,
        user: &User,
        name: &str,
        aal2: bool,
    ) -> Result<(), AuthError> {
        let (count, verified, same): (i64, bool, bool) = sqlx::query_as(
            "select count(*), coalesce(bool_or(status = 'verified'), false),
           coalesce(bool_or(coalesce(friendly_name, '') = $2), false)
         from auth.mfa_factors where user_id = $1",
        )
        .bind(user.id)
        .bind(name)
        .fetch_one(&mut *db)
        .await?;
        if same {
            return Err(name_taken(name));
        }
        if count >= i64::from(self.max_factors) {
            let message = "Maximum number of verified factors reached, unenroll to continue";
            return Err(denied("too_many_enrolled_mfa_factors", message));
        }
        if verified && !aal2 {
            return Err(guarded());
        }
        Ok(())
    }

    /// Whether a factor can be used here at all.
    fn usable(&self, factor: &Factor) -> Result<(), AuthError> {
        match factor.factor_type.as_str() {
            "totp" if !self.totp_verify => {
                let message = "MFA verification is disabled for TOTP";
                Err(denied("mfa_totp_verify_not_enabled", message))
            }
            "phone" if !self.phone_verify => {
                let message = "MFA verification is disabled for Phone";
                Err(denied("mfa_phone_verify_not_enabled", message))
            }
            "webauthn" if !self.webauthn_verify => {
                let message = "MFA verification is disabled for WebAuthn";
                Err(denied("mfa_webauthn_verify_not_enabled", message))
            }
            "totp" | "phone" | "webauthn" => Ok(()),
            _ => Err(AuthError::invalid("factor_type needs to be totp, phone, or webauthn")),
        }
    }
}

pub async fn challenge(
    State(auth): Shared,
    SignedIn { user, session, .. }: SignedIn,
    Path(wanted): Path<String>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let mut factor = Factor::of(&mut tx, user.id, &wanted).await?;
    auth.usable(&factor)?;
    let id = Uuid::new_v4();
    let mut code = None;
    // Somebody else's gateway is not to be waited for with a hold on the database.
    if let Some(phone) = factor.phone.clone() {
        tx.rollback().await?;
        let texter = auth.texter("Unsupported phone provider")?;
        auth.limit_factor(device.address)?;
        let _claim = texter.claim(&phone)?;
        texter.pace(factor.last_challenged_at)?;
        let channel = auth.channel(&body)?;
        let errand = Errand {
            phone: &phone,
            purpose: Purpose::Factor { verified: factor.is_verified() },
            channel,
        };
        let sent = auth.text(texter, &user, errand, &device).await?;
        code = Some(auth.encryption_keys.seal(id, &sent));
        tx = auth.pool.begin().await?;
        factor = Factor::of(&mut tx, user.id, &wanted).await?;
    }
    sqlx::query(
        "delete from auth.mfa_challenges where factor_id = $1 and verified_at is null
           and created_at < now() - make_interval(secs => $2)",
    )
    .bind(factor.id)
    .bind(EXPIRY)
    .execute(&mut *tx)
    .await?;
    let mut made = json!({ "id": id, "type": factor.factor_type });
    let mut asked = None;
    if factor.is_key() {
        let challenge = new_challenge();
        made["webauthn"] = auth.ask_key(&mut tx, &user, factor.kept(), &challenge).await?;
        asked = Some(json!({ "challenge": challenge, "session": session }));
    }
    sqlx::query(
        "insert into auth.mfa_challenges (id, factor_id, created_at, ip_address, otp_code, web_authn_session_data)
         values ($1, $2, now(), $3::inet, $4, $5)",
    )
    .bind(id)
    .bind(factor.id)
    .bind(address(&device))
    .bind(code)
    .bind(asked)
    .execute(&mut *tx)
    .await?;
    sqlx::query("update auth.mfa_factors set last_challenged_at = clock_timestamp() where id = $1")
        .bind(factor.id)
        .execute(&mut *tx)
        .await?;
    let traits = json!({ "factor_id": factor.id, "factor_status": factor.status });
    let action = "challenge_created";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    made["expires_at"] = json!(Utc::now().timestamp() + EXPIRY as i64);
    Ok(Json(made).into_response())
}

/// Where a challenge is made and must be answered.
fn address(device: &Device) -> String {
    device.address.map_or_else(|| "127.0.0.1".into(), |address| address.0.to_string())
}

/// Raises the session, and ends those of the user's that have not used a factor.
pub async fn verify(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(factor): Path<String>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let SignedIn { user, session, .. } = &signed_in;
    let session = *session;
    // An id may be written in more than one way.
    let factor = factor.parse::<Uuid>().map_or(factor, |id| id.to_string());
    let by_password = sessions::by_password(&mut *auth.pool.acquire().await?, session).await?;
    if by_password {
        // Not those who are in by mail, or somebody with the password in the same house could keep them from a code.
        auth.limit_factor(device.address)?;
    }
    let who = Guesser { user: user.id, by_password };
    let wait = auth.guesses.admit(who, session, Instant::now()).ok_or_else(too_often)?;
    tokio::time::sleep(wait).await;
    let mut wrong = false;
    let checked = async {
        let approval = auth.asked(user, &factor, &body).await?;
        let check = || auth.check(&signed_in, &factor, &device, &body, approval);
        if let Some(valid) = auth.tried(check).await? {
            wrong = !valid;
            auth.heard(user, &factor, &device, valid).await?;
        }
        auth.settle(&device, check).await
    };
    let checked = checked.await;
    // A wrong code counts, whatever a hook has to say about it.
    if !wrong && !matches!(&checked, Err(error) if error.code == WRONG) {
        auth.guesses.refund(who, session);
    }
    let issued = checked?;
    let new = |known: &&Value| known["id"] == *factor && known["status"] != "verified";
    if let Some(new) = user.factors().find(new) {
        let notice = Notice::Enrolled { factor: new["factor_type"].as_str().unwrap_or_default() };
        auth.notify(&issued.user, &issued.user.email, notice, &device).await;
    }
    Ok(auth.answer(&issued))
}

pub(super) const WRONG: &str = "mfa_verification_failed";

impl Auth {
    /// What the gateway says of a code it made up itself.
    async fn asked(
        &self,
        user: &User,
        factor: &str,
        body: &Value,
    ) -> Result<Option<bool>, AuthError> {
        let factor = {
            let mut tx = self.pool.begin().await?;
            Factor::of(&mut tx, user.id, factor).await?
        };
        let (Some(phone), Some(code)) = (factor.phone, body["code"].as_str()) else {
            return Ok(None);
        };
        Ok(self.approval(&phone, Purpose::Factor { verified: true }, code).await)
    }

    /// Whether a code is right, where a hook wants to know before anything comes of it.
    async fn tried<F>(&self, check: impl Fn() -> F) -> Result<Option<bool>, AuthError>
    where
        F: Future<Output = Result<(Transaction<'static, Postgres>, sessions::Issued), AuthError>>,
    {
        if !self.hooks.has(Point::Factor) {
            return Ok(None);
        }
        match check().await {
            Ok((tx, _)) => Ok(Some(tx.rollback().await.map(|()| true)?)),
            Err(error) if error.code == WRONG => Ok(Some(false)),
            Err(error) => Err(error),
        }
    }

    /// Hears what the hook makes of a code that was given.
    pub async fn heard(
        &self,
        user: &User,
        factor: &str,
        device: &Device,
        valid: bool,
    ) -> Result<(), AuthError> {
        let kind = user.factors().find(|known| known["id"] == *factor);
        let asked = json!({
            "user_id": user.id, "factor_id": factor, "valid": valid,
            "factor_type": kind.map(|known| &known["factor_type"]),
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
        SignedIn { user, session, aal2 }: &SignedIn,
        factor: &str,
        device: &Device,
        body: &Value,
        approval: Option<bool>,
    ) -> Result<(Transaction<'static, Postgres>, sessions::Issued), AuthError> {
        let code = body["code"].as_str().unwrap_or_default();
        let mut tx = self.pool.begin().await?;
        user.hold(&mut tx).await?;
        let factor = Factor::of(&mut tx, user.id, factor).await?;
        if code.is_empty() && !factor.is_key() {
            return Err(AuthError::invalid("Code needs to be non-empty"));
        }
        self.usable(&factor)?;
        // One begun while there was no other yet, perhaps by somebody who had only the password.
        if !factor.is_verified() && !aal2 {
            let other = "select exists (select from auth.mfa_factors where user_id = $1 and status = 'verified')";
            if sqlx::query_scalar(other).bind(user.id).fetch_one(&mut *tx).await? {
                return Err(guarded());
            }
        }
        let challenge: Uuid = body["challenge_id"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| AuthError::invalid("challenge_id must be an UUID"))?;

        let found: Option<(bool, bool, Option<String>, Option<Value>)> = sqlx::query_as(
            "select verified_at is null and ip_address = $3::inet,
               created_at > now() - make_interval(secs => $4), otp_code, web_authn_session_data
             from auth.mfa_challenges where id = $1 and factor_id = $2",
        )
        .bind(challenge)
        .bind(factor.id)
        .bind(address(device))
        .bind(EXPIRY)
        .fetch_optional(&mut *tx)
        .await?;
        let (sent, asked) = match found {
            None => {
                let message = "MFA factor with the provided challenge ID not found";
                return Err(denied("mfa_factor_not_found", message));
            }
            Some((false, ..)) => {
                let message = "Challenge and verify IP addresses mismatch.";
                return Err(denied("mfa_ip_address_mismatch", message));
            }
            Some((_, false, ..)) => {
                let message = format!(
                    "MFA challenge {challenge} has expired, verify against another challenge or create a new challenge."
                );
                return Err(denied("mfa_challenge_expired", message));
            }
            Some((true, true, sent, asked)) => (sent, asked.unwrap_or_default()),
        };

        let sealed = |owner: Uuid, stored: &str| {
            self.encryption_keys.open(owner, stored).ok_or_else(|| {
                tracing::error!(%owner, "no key in UMBER_ENCRYPTION_KEYS opens this secret");
                let status = StatusCode::INTERNAL_SERVER_ERROR;
                AuthError::new(status, "unexpected_failure", "Internal server error")
            })
        };
        let mut secret = factor.secret.clone();
        let mut spent = None;
        let mut key = None;
        if factor.is_key() {
            if asked["session"] != json!(session) {
                return Err(denied(WRONG, "Another session was challenged"));
            }
            let challenge = asked["challenge"].as_str().unwrap_or_default();
            key = Some(self.key_answered(factor.kept(), challenge, body)?);
        } else if factor.phone.is_some() {
            let (sent, _) = sealed(challenge, &sent.unwrap_or_default())?;
            if !approval.unwrap_or(!sent.is_empty() && sent == code) {
                return Err(denied(WRONG, "Invalid MFA Phone code entered"));
            }
        } else {
            let stored = factor.secret.as_deref().unwrap_or_default();
            let (opened, stale) = sealed(factor.id, stored)?;
            let period = totp::period(&opened, code, Utc::now().timestamp());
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
            spent = Some(format!("period/{period}"));
            if stale {
                secret = Some(self.encryption_keys.seal(factor.id, &opened));
            }
        }

        sqlx::query(
            "delete from auth.mfa_challenges where factor_id = $1 and verified_at is not null",
        )
        .bind(factor.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "update auth.mfa_challenges set verified_at = now(), otp_code = $2 where id = $1",
        )
        .bind(challenge)
        .bind(spent)
        .execute(&mut *tx)
        .await?;
        if secret != factor.secret || key.is_some() || !factor.is_verified() {
            sqlx::query(
                "update auth.mfa_factors set status = 'verified', secret = $2, web_authn_credential = $3,
                   web_authn_aaguid = $4, updated_at = now() where id = $1",
            )
            .bind(factor.id)
            .bind(secret)
            .bind(key.as_ref().map(Credential::kept))
            .bind(key.map(|key| key.model))
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "delete from auth.mfa_factors
             where user_id = $1 and status = 'unverified' and factor_type::text = $2",
        )
        .bind(user.id)
        .bind(&factor.factor_type)
        .execute(&mut *tx)
        .await?;
        let traits = json!({
            "factor_id": factor.id, "challenge_id": challenge, "factor_type": factor.factor_type,
        });
        let action = "verification_attempted";
        self.note_from(&mut tx, Actor::User(user), action, traits, device.address).await?;
        let user = user.reload(&mut tx).await?;
        let issued = self.raise(&mut tx, user, *session, &factor, device).await?;
        Ok((tx, issued))
    }
}

pub async fn unenroll(
    State(auth): Shared,
    SignedIn { user, session, aal2 }: SignedIn,
    Path(factor): Path<String>,
    device: Device,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    if factor.is_verified() && !aal2 {
        return Err(denied("insufficient_aal", "AAL2 required to unenroll verified factor"));
    }
    factor.remove(&mut tx).await?;
    let traits = json!({
        "factor_id": factor.id, "factor_status": factor.status, "session_id": session,
    });
    let action = "factor_unenrolled";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    let notice = Notice::Unenrolled { factor: &factor.factor_type };
    auth.notify(&user, &user.email, notice, &device).await;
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
    device: Device,
) -> Result<Response, AuthError> {
    let user = known(&auth, &user).await?;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    factor.remove(&mut tx).await?;
    let traits = json!({ "user_id": user.id, "factor_id": factor.id });
    let action = "factor_deleted";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    let gone = user.factors().find(|shown| shown["id"] == json!(factor.id));
    Ok(Json(gone).into_response())
}

/// What an administrator may change of one: its name, and the number of a phone.
pub async fn update(
    State(auth): Shared,
    _: Admin,
    Path((user, factor)): Path<(String, String)>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let user = known(&auth, &user).await?;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor = Factor::of(&mut tx, user.id, &factor).await?;
    let given = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
    let name = given("friendly_name");
    let phone = given("phone").filter(|_| factor.factor_type == "phone").map(number).transpose()?;
    let (same_name, same_phone): (bool, bool) = sqlx::query_as(
        "select coalesce(bool_or(friendly_name = $3), false), coalesce(bool_or(phone = $4), false)
         from auth.mfa_factors where user_id = $1 and id <> $2",
    )
    .bind(user.id)
    .bind(factor.id)
    .bind(name)
    .bind(&phone)
    .fetch_one(&mut *tx)
    .await?;
    if same_name {
        return Err(name_taken(name.unwrap_or_default()));
    }
    if same_phone {
        return Err(denied("mfa_verified_factor_exists", "Another factor has this phone number"));
    }
    sqlx::query(
        "update auth.mfa_factors set friendly_name = coalesce($2, friendly_name),
           phone = coalesce($3, phone), updated_at = now() where id = $1",
    )
    .bind(factor.id)
    .bind(name)
    .bind(&phone)
    .execute(&mut *tx)
    .await?;
    // A code that went to the number before is good for nothing any more.
    sqlx::query(
        "delete from auth.mfa_challenges where factor_id = $1 and verified_at is null and $2",
    )
    .bind(factor.id)
    .bind(phone.is_some())
    .execute(&mut *tx)
    .await?;
    let traits = json!({
        "user_id": user.id, "factor_id": factor.id, "factor_type": factor.factor_type,
    });
    auth.note_from(&mut tx, Actor::Admin, "factor_updated", traits, device.address).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;
    let changed = user.factors().find(|shown| shown["id"] == json!(factor.id));
    Ok(Json(changed).into_response())
}

pub(super) async fn known(auth: &Auth, user: &str) -> Result<User, AuthError> {
    let mut db = auth.pool.acquire().await?;
    User::by_id(&mut db, users::id(user)?).await?.ok_or_else(AuthError::no_user)
}

impl Auth {
    /// Notes that `session` has used a factor.
    pub async fn raise(
        &self,
        db: &mut PgConnection,
        user: User,
        session: Uuid,
        factor: &Factor,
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
        .bind(factor.method())
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "update auth.sessions set aal = 'aal2', factor_id = $2, updated_at = now() where id = $1",
        )
        .bind(session)
        .bind(factor.id)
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
        self.note(db, Actor::User(&user), "token_revoked", Value::Null).await?;
        // Without a trace, or a token from before would still be traded for what the session has become.
        sqlx::query("delete from auth.refresh_tokens where session_id = $1")
            .bind(session)
            .execute(&mut *db)
            .await?;
        let token = sessions::new_token(db, user.id, session, "").await?;
        self.issue(db, user, session, token, &factor.method(), device).await
    }
}
