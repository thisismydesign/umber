//! Codes to write down, one of which stands in for an authenticator that is lost.

use std::time::Instant;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rand::RngExt;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::factors::{Factor, denied};
use super::guesses::Guesser;
use super::hashes::{self, Hash};
use super::notices::Notice;
use super::sessions::{self, Device, Issued};
use super::users::User;
use super::{Auth, Input, Shared, SignedIn, too_often};

/// The type of the factor that a set of codes is.
pub const KIND: &str = "recovery_code";

fn none() -> AuthError {
    let message = "The user has not enrolled recovery codes";
    AuthError::new(StatusCode::NOT_FOUND, "mfa_factor_not_found", message)
}

fn wrong() -> AuthError {
    denied("mfa_verification_failed", "Invalid recovery code entered")
}

fn low(what: &str) -> AuthError {
    let message = format!("AAL2 required to {what} recovery codes");
    AuthError::new(StatusCode::FORBIDDEN, "insufficient_aal", message)
}

fn no_guest(user: &User) -> Result<(), AuthError> {
    let message = "Anonymous user not allowed to perform these actions";
    let refused = || AuthError::new(StatusCode::FORBIDDEN, "no_authorization", message);
    (!user.is_anonymous).then_some(()).ok_or_else(refused)
}

/// The factor that is a user's codes, how many there were and how many are left.
async fn counts(db: &mut PgConnection, user: Uuid) -> Result<(Uuid, i64, i64), AuthError> {
    let counts: Option<(Uuid, i64, i64)> = sqlx::query_as(
        "select s.mfa_factor_id, count(c.id), count(c.id) filter (where c.consumed_at is null)
         from auth.mfa_recovery_code_sets s
         left join auth.mfa_recovery_codes c on c.mfa_recovery_code_set_id = s.id
         where s.user_id = $1 group by s.id",
    )
    .bind(user)
    .fetch_optional(db)
    .await?;
    counts.ok_or_else(none)
}

pub async fn status(
    State(auth): Shared,
    SignedIn { user, .. }: SignedIn,
) -> Result<Response, AuthError> {
    no_guest(&user)?;
    let (id, total, remaining) = counts(&mut *auth.pool.acquire().await?, user.id).await?;
    let status = json!({ "id": id, "type": KIND, "total": total, "remaining": remaining });
    Ok(Json(status).into_response())
}

impl Auth {
    /// New codes, and what is kept of them.
    async fn codes(&self) -> (Vec<String>, Vec<String>) {
        const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let rules = self.rules.recovery_codes;
        let letter = |_| LETTERS[rand::rng().random_range(0..LETTERS.len())] as char;
        let codes: Vec<String> =
            (0..rules.count).map(|_| (0..rules.length).map(letter).collect()).collect();
        let own = codes.clone();
        let hash = move || own.iter().map(|code| hashes::of_code(code)).collect();
        (codes, self.passwords.compute(hash).await)
    }

    fn may_enroll_codes(&self) -> Result<(), AuthError> {
        let message = "MFA enroll is disabled for recovery codes";
        let refused = || denied("mfa_recovery_codes_enroll_not_enabled", message);
        self.rules.recovery_codes.enroll.then_some(()).ok_or_else(refused)
    }
}

async fn keep(db: &mut PgConnection, factor: Uuid, hashes: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "insert into auth.mfa_recovery_codes (id, mfa_recovery_code_set_id, code_hash)
         select gen_random_uuid(), s.id, hash from auth.mfa_recovery_code_sets s, unnest($2::text[]) hash
         where s.mfa_factor_id = $1",
    )
    .bind(factor)
    .bind(hashes)
    .execute(db)
    .await?;
    Ok(())
}

/// The one time that codes are told.
fn told(factor: Uuid, name: &str, codes: Vec<String>) -> Response {
    let told = json!({
        "id": factor, "type": KIND, "friendly_name": name, "total": codes.len(), "codes": codes,
    });
    Json(told).into_response()
}

pub async fn generate(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    no_guest(&user)?;
    auth.may_enroll_codes()?;
    if !aal2 {
        return Err(low("generate"));
    }
    auth.limit_factor(device.address)?;
    let name = body["friendly_name"].as_str().filter(|name| !name.is_empty());
    let name = name.unwrap_or("Recovery codes");
    let (codes, hashes) = auth.codes().await;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let (known, others): (bool, bool) = sqlx::query_as(
        "select coalesce(bool_or(factor_type::text = $2), false),
           coalesce(bool_or(factor_type::text <> $2 and status = 'verified'), false)
         from auth.mfa_factors where user_id = $1",
    )
    .bind(user.id)
    .bind(KIND)
    .fetch_one(&mut *tx)
    .await?;
    if known {
        let message =
            "Recovery codes are already enrolled for this user, use regenerate to rotate them";
        return Err(denied("mfa_verified_factor_exists", message));
    }
    auth.room_for_factor(&mut tx, &user, name, aal2).await?;
    if !others {
        let message = "At least one other verified factor is required to generate recovery codes";
        return Err(denied("mfa_recovery_codes_sole_factor", message));
    }
    let factor = Uuid::new_v4();
    sqlx::query(
        "with factor as (
           insert into auth.mfa_factors (id, user_id, friendly_name, factor_type, status, secret, created_at, updated_at)
           values ($1, $2, $3, 'recovery_code', 'verified', '', now(), now())
         )
         insert into auth.mfa_recovery_code_sets (id, user_id, mfa_factor_id)
         values (gen_random_uuid(), $2, $1)",
    )
    .bind(factor)
    .bind(user.id)
    .bind(name)
    .execute(&mut *tx)
    .await?;
    keep(&mut tx, factor, &hashes).await?;
    let traits = json!({ "factor_id": factor, "count": codes.len() });
    let action = "recovery_codes_generated";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    auth.notify(&user, &user.email, Notice::Enrolled { factor: KIND }, &device).await;
    Ok(told(factor, name, codes))
}

/// New ones in place of those there are, used or not.
pub async fn regenerate(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    device: Device,
) -> Result<Response, AuthError> {
    no_guest(&user)?;
    auth.may_enroll_codes()?;
    if !aal2 {
        return Err(low("regenerate"));
    }
    auth.limit_factor(device.address)?;
    let (codes, hashes) = auth.codes().await;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let factor: Option<(Uuid, Option<String>)> = sqlx::query_as(
        "with gone as (
           delete from auth.mfa_recovery_codes where mfa_recovery_code_set_id in
             (select id from auth.mfa_recovery_code_sets where user_id = $1)
         ), renewed as (
           update auth.mfa_recovery_code_sets set failed_verification_count = 0,
             verification_locked_until = null, updated_at = now()
           where user_id = $1 returning mfa_factor_id
         )
         select id, friendly_name from auth.mfa_factors where id = (select mfa_factor_id from renewed)",
    )
    .bind(user.id)
    .fetch_optional(&mut *tx)
    .await?;
    let (factor, name) = factor.ok_or_else(none)?;
    keep(&mut tx, factor, &hashes).await?;
    let traits = json!({ "factor_id": factor, "count": codes.len() });
    let action = "recovery_codes_regenerated";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    Ok(told(factor, &name.unwrap_or_default(), codes))
}

pub async fn remove(
    State(auth): Shared,
    SignedIn { user, aal2, .. }: SignedIn,
    device: Device,
) -> Result<Response, AuthError> {
    no_guest(&user)?;
    if !aal2 {
        return Err(low("delete"));
    }
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let (factor, ..) = counts(&mut tx, user.id).await?;
    Factor::of(&mut tx, user.id, &factor.to_string()).await?.remove(&mut tx).await?;
    let (traits, action) = (json!({ "factor_id": factor }), "recovery_codes_deleted");
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    tx.commit().await?;
    auth.notify(&user, &user.email, Notice::Unenrolled { factor: KIND }, &device).await;
    Ok(Json(json!({ "id": factor })).into_response())
}

/// Spends a code, which raises the session as one from an authenticator does.
pub async fn verify(
    State(auth): Shared,
    SignedIn { user, session, .. }: SignedIn,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    no_guest(&user)?;
    if !auth.rules.recovery_codes.verify {
        let message = "MFA verification is disabled for recovery codes";
        return Err(denied("mfa_recovery_codes_verify_not_enabled", message));
    }
    let given = body["code"].as_str().unwrap_or_default();
    let given = given.replace(|c: char| c == '-' || c.is_whitespace(), "").to_lowercase();
    if given.is_empty() {
        return Err(AuthError::invalid("Code needs to be non-empty"));
    }
    let by_password = sessions::by_password(&mut *auth.pool.acquire().await?, session).await?;
    if by_password {
        auth.limit_factor(device.address)?;
    }
    let who = Guesser { user: user.id, by_password };
    let wait = auth.guesses.admit(who, session, Instant::now()).ok_or_else(too_often)?;
    tokio::time::sleep(wait).await;
    let known: Vec<(Uuid, Uuid, String, bool)> = sqlx::query_as(
        "select s.mfa_factor_id, c.id, c.code_hash, coalesce(s.verification_locked_until > now(), false)
         from auth.mfa_recovery_code_sets s
         join auth.mfa_recovery_codes c on c.mfa_recovery_code_set_id = s.id
         where s.user_id = $1 and c.consumed_at is null",
    )
    .bind(user.id)
    .fetch_all(&auth.pool)
    .await?;
    let Some((factor, .., locked)) = known.first().cloned() else { return Err(wrong()) };
    if locked && by_password {
        return Err(locked_out());
    }
    // All of them, so that the time does not tell which one it is.
    let find = move || {
        let right = |hash: &str| Hash::read(hash).is_ok_and(|hash| hash.matches(&given));
        known.into_iter().fold(
            None,
            |found, (_, code, hash, _)| {
                if right(&hash) { Some(code) } else { found }
            },
        )
    };
    let found = auth.passwords.compute(find).await;
    match found {
        Some(_) => auth.guesses.refund(who, session),
        None if by_password => auth.fail_code(user.id).await?,
        None => {}
    }
    auth.heard(&user, &factor.to_string(), &device, found.is_some()).await?;
    let code = found.ok_or_else(wrong)?;
    let spent = auth.settle(&device, || auth.spend_code(&user, session, factor, code, &device));
    Ok(auth.answer(&spent.await?))
}

fn locked_out() -> AuthError {
    let message = "Too many failed verification attempts, try again later";
    AuthError::new(StatusCode::TOO_MANY_REQUESTS, "mfa_recovery_codes_locked", message)
}

impl Auth {
    /// Counts a wrong code, whatever comes of the rest.
    async fn fail_code(&self, user: Uuid) -> Result<(), sqlx::Error> {
        let rules = self.rules.recovery_codes;
        sqlx::query(
            "update auth.mfa_recovery_code_sets s set failed_verification_count = failed,
               verification_locked_until = case when failed >= $2 then now() + make_interval(secs => $3) end,
               updated_at = now()
             from (
               select id, case when verification_locked_until is null then failed_verification_count else 0 end + 1
                 as failed
               from auth.mfa_recovery_code_sets
               where user_id = $1 and coalesce(verification_locked_until <= now(), true) for update
             ) counted where s.id = counted.id",
        )
        .bind(user)
        .bind(rules.attempts as i32)
        .bind(f64::from(rules.lockout))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn spend_code(
        &self,
        user: &User,
        session: Uuid,
        factor: Uuid,
        code: Uuid,
        device: &Device,
    ) -> Result<(Transaction<'static, Postgres>, Issued), AuthError> {
        let mut tx = self.pool.begin().await?;
        user.hold(&mut tx).await?;
        let spent = sqlx::query(
            "update auth.mfa_recovery_codes set consumed_at = now() where id = $1 and consumed_at is null",
        );
        // Somebody else was faster, or there are new ones.
        if spent.bind(code).execute(&mut *tx).await?.rows_affected() == 0 {
            return Err(wrong());
        }
        sqlx::query(
            "update auth.mfa_recovery_code_sets set failed_verification_count = 0,
               verification_locked_until = null, updated_at = now() where user_id = $1",
        )
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        let (_, _, remaining) = counts(&mut tx, user.id).await?;
        let traits: Value = json!({ "factor_id": factor, "remaining": remaining });
        let action = "recovery_codes_verified";
        self.note_from(&mut tx, Actor::User(user), action, traits, device.address).await?;
        let factor = Factor::of(&mut tx, user.id, &factor.to_string()).await?;
        let user = user.reload(&mut tx).await?;
        let issued = self.raise(&mut tx, user, session, &factor, device).await?;
        Ok((tx, issued))
    }
}
