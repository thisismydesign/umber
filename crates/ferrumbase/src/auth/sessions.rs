use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::AuthError;
use super::links::ReturnTo;
use super::mail::CONFIRMATION;
use super::requests::without_pkce;
use super::users::{INSTANCE, NewUser, User, address};
use super::{Auth, Input, Shared, SignedIn};
use crate::gateway::ClientAddr;

/// How a session was opened, as its tokens say.
#[derive(Clone, Copy)]
pub enum Method {
    Password,
    OneTimeToken,
}

/// Who opened it, for the record.
#[derive(Default)]
pub struct Device {
    pub user_agent: Option<String>,
    pub address: Option<ClientAddr>,
}

pub struct Issued {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: i64,
    pub user: User,
}

impl Auth {
    /// Opens a session; whoever calls has established that it is `user`'s to open.
    pub async fn open_session(
        &self,
        db: &mut PgConnection,
        user: &User,
        method: Method,
        device: &Device,
    ) -> Result<Issued, AuthError> {
        if user.is_banned() {
            return Err(banned());
        }
        let session = Uuid::new_v4();
        sqlx::query(
            "insert into auth.sessions (id, user_id, created_at, updated_at, aal, user_agent, ip)
             values ($1, $2, now(), now(), 'aal1', $3, $4::inet)",
        )
        .bind(session)
        .bind(user.id)
        .bind(&device.user_agent)
        .bind(device.address.map(|address| address.0.to_string()))
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "insert into auth.mfa_amr_claims (id, session_id, authentication_method, created_at, updated_at)
             values (gen_random_uuid(), $1, $2, now(), now())",
        )
        .bind(session)
        .bind(match method {
            Method::Password => "password",
            Method::OneTimeToken => "otp",
        })
        .execute(&mut *db)
        .await?;
        sqlx::query("update auth.users set last_sign_in_at = now() where id = $1")
            .bind(user.id)
            .execute(&mut *db)
            .await?;
        let token = new_token(db, user.id, session, "").await?;
        let user = user.reload(db).await?;
        self.issue(db, user, session, token).await
    }

    async fn issue(
        &self,
        db: &mut PgConnection,
        user: User,
        session: Uuid,
        refresh_token: String,
    ) -> Result<Issued, AuthError> {
        let methods: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
            "select authentication_method, updated_at from auth.mfa_amr_claims
             where session_id = $1 order by updated_at desc",
        )
        .bind(session)
        .fetch_all(db)
        .await?;
        let amr = methods
            .iter()
            .map(|(method, at)| json!({ "method": method, "timestamp": at.timestamp() }));
        let now = Utc::now().timestamp();
        let expires_at = now + i64::from(self.jwt_expiry);
        let access_token = self.jwt.sign(&json!({
            "iss": self.issuer,
            "sub": user.id,
            "aud": user.aud,
            "exp": expires_at,
            "iat": now,
            "email": user.email,
            "phone": user.phone,
            "app_metadata": user.app_metadata,
            "user_metadata": user.user_metadata,
            "role": user.role,
            "aal": "aal1",
            "amr": amr.collect::<Vec<_>>(),
            "session_id": session,
            "is_anonymous": user.is_anonymous,
        }));
        Ok(Issued { access_token, refresh_token, expires_at, user })
    }

    pub fn answer(&self, issued: &Issued) -> Response {
        Json(json!({
            "access_token": issued.access_token,
            "token_type": "bearer",
            "expires_in": self.jwt_expiry,
            "expires_at": issued.expires_at,
            "refresh_token": issued.refresh_token,
            "user": issued.user,
        }))
        .into_response()
    }

    async fn password_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let given = |field: &str| body[field].as_str().is_some_and(|value| !value.is_empty());
        if given("phone") {
            return Err(AuthError::unsupported("Signing in by phone"));
        }
        if !given("email") {
            return Err(AuthError::invalid("missing email or phone"));
        }
        self.limit(device.address)?;
        let email = body["email"].as_str().unwrap_or_default().trim().to_lowercase();
        let password = body["password"].as_str().unwrap_or_default();
        let user = {
            // Not kept while hashing, which takes longer than everything else together.
            let mut db = self.pool.acquire().await?;
            User::by_email(&mut db, &email).await?
        };
        let hash = user.as_ref().and_then(|user| user.encrypted_password.as_deref());
        let matches = self.passwords.matches(password, hash).await;
        let user = user.filter(|_| matches).ok_or_else(AuthError::credentials)?;
        if user.email_confirmed_at.is_none() && !user.is_banned() {
            let status = StatusCode::BAD_REQUEST;
            return Err(AuthError::new(status, "email_not_confirmed", "Email not confirmed"));
        }
        let mut tx = self.pool.begin().await?;
        let issued = self.open_session(&mut tx, &user, Method::Password, &device).await?;
        tx.commit().await?;
        Ok(self.answer(&issued))
    }

    /// Trades a refresh token for the next one.
    ///
    /// A token works once. Presented again, it still answers with the session's current token if that is the one it
    /// was traded for, since a client may have lost the answer. Anything older is a copy somebody kept: the session's
    /// tokens all end.
    async fn refresh_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let token = body["refresh_token"].as_str().unwrap_or_default();
        if token.len() != TOKEN_LENGTH {
            return Err(AuthError::invalid("Refresh token is not valid"));
        }
        let missing = || AuthError::refresh("refresh_token_not_found", "Refresh Token Not Found");
        let mut tx = self.pool.begin().await?;
        // The session's row makes requests for the same session take turns.
        let session: Option<(Uuid, Uuid, bool)> = sqlx::query_as(
            "select s.id, s.user_id, coalesce(s.not_after <= now(), false)
             from auth.sessions s
             where s.id = (select session_id from auth.refresh_tokens where token = $1) for update",
        )
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let (session, user, over) = session.ok_or_else(missing)?;
        if over {
            return Err(AuthError::refresh("session_expired", "Session Expired"));
        }
        let (revoked, recent): (bool, bool) = sqlx::query_as(
            "select coalesce(revoked, false), updated_at > now() - make_interval(secs => $2)
             from auth.refresh_tokens where token = $1",
        )
        .bind(token)
        .bind(f64::from(self.refresh_reuse_interval))
        .fetch_one(&mut *tx)
        .await?;
        let next = if revoked {
            let current: Option<(String, Option<String>)> = sqlx::query_as(
                "select token, parent from auth.refresh_tokens
                 where session_id = $1 and not revoked order by id desc limit 1",
            )
            .bind(session)
            .fetch_optional(&mut *tx)
            .await?;
            let answerable = |parent: &Option<String>| recent || parent.as_deref() == Some(token);
            match current.filter(|(_, parent)| answerable(parent)) {
                Some((current, _)) => current,
                None => {
                    sqlx::query(
                        "update auth.refresh_tokens set revoked = true, updated_at = now()
                         where session_id = $1 and not revoked",
                    )
                    .bind(session)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    let code = "refresh_token_already_used";
                    return Err(AuthError::refresh(code, "Already Used"));
                }
            }
        } else {
            sqlx::query(
                "update auth.refresh_tokens set revoked = true, updated_at = now() where token = $1",
            )
            .bind(token)
            .execute(&mut *tx)
            .await?;
            // Long after any honest retry, a replay may as well be unknown.
            sqlx::query(
                "delete from auth.refresh_tokens
                 where session_id = $1 and revoked and updated_at < now() - interval '1 day'",
            )
            .bind(session)
            .execute(&mut *tx)
            .await?;
            new_token(&mut tx, user, session, token).await?
        };
        let user = User::by_id(&mut tx, user).await?.ok_or_else(missing)?;
        if user.is_banned() {
            return Err(banned());
        }
        sqlx::query(
            "update auth.sessions set refreshed_at = now() at time zone 'utc', updated_at = now(),
               user_agent = coalesce($2, user_agent), ip = coalesce($3::inet, ip)
             where id = $1",
        )
        .bind(session)
        .bind(&device.user_agent)
        .bind(device.address.map(|address| address.0.to_string()))
        .execute(&mut *tx)
        .await?;
        let issued = self.issue(&mut tx, user, session, next).await?;
        tx.commit().await?;
        Ok(self.answer(&issued))
    }
}

pub fn banned() -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, "user_banned", "User is banned")
}

/// The length GoTrue checks for, in letters and digits that survive being read aloud.
const TOKEN_LENGTH: usize = 12;

async fn new_token(
    db: &mut PgConnection,
    user: Uuid,
    session: Uuid,
    parent: &str,
) -> Result<String, sqlx::Error> {
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bytes: [u8; TOKEN_LENGTH] = rand::rng().random();
    let token: String = bytes.iter().map(|b| LETTERS[usize::from(b % 32)] as char).collect();
    sqlx::query(
        "insert into auth.refresh_tokens
           (instance_id, token, user_id, session_id, parent, revoked, created_at, updated_at)
         values ($1, $2, $3::text, $4, $5, false, now(), now())",
    )
    .bind(INSTANCE)
    .bind(&token)
    .bind(user)
    .bind(session)
    .bind(parent)
    .execute(db)
    .await?;
    Ok(token)
}

/// Ends a user's sessions; their tokens go with them.
pub async fn end(
    db: &mut PgConnection,
    user: Uuid,
    except: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("delete from auth.sessions where user_id = $1 and id is distinct from $2")
        .bind(user)
        .bind(except)
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Grant {
    grant_type: Option<String>,
}

pub async fn token(
    State(auth): Shared,
    Query(grant): Query<Grant>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    match grant.grant_type.as_deref() {
        Some("password") => auth.password_grant(&body, device).await,
        Some("refresh_token") => auth.refresh_grant(&body, device).await,
        Some("id_token" | "pkce" | "web3") => Err(AuthError::unsupported("This grant type")),
        _ => {
            let status = StatusCode::BAD_REQUEST;
            Err(AuthError::new(status, "invalid_credentials", "unsupported_grant_type"))
        }
    }
}

/// Opens a session at once, or sends a mail to confirm the address by.
pub async fn sign_up(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    auth.open_to_signup()?;
    if body["email"].as_str().is_none_or(str::is_empty) {
        let message = "Anonymous sign-ins are disabled";
        return Err(AuthError::unprocessable("anonymous_provider_disabled", message));
    }
    auth.limit(device.address)?;
    let email = address(&body["email"])?;
    let password = body["password"].as_str().unwrap_or_default();
    auth.passwords.check(password)?;
    let hash = auth.passwords.hash(password).await;
    let confirms = auth.confirms();
    let _turn = match &auth.mailer {
        Some(mailer) if confirms => {
            without_pkce(&body)?;
            Some(mailer.turn().await?)
        }
        _ => None,
    };
    let mut tx = auth.pool.begin().await?;
    let user = match User::by_email(&mut tx, &email).await? {
        Some(_) if !confirms => {
            let message = "User already registered";
            return Err(AuthError::unprocessable("user_already_exists", message));
        }
        Some(user) if user.email_confirmed_at.is_some() => {
            return Ok(someone_new(&email, &body["data"]));
        }
        // Left as it is: nothing shows that the same person asks again.
        Some(user) => user,
        None => {
            let new = NewUser {
                email: &email,
                password_hash: Some(&hash),
                confirmed: !confirms,
                signed_up: true,
                user_metadata: body["data"].as_object(),
                ..NewUser::default()
            };
            new.create(&mut tx).await?
        }
    };
    if !confirms {
        let issued = auth.open_session(&mut tx, &user, Method::Password, &device).await?;
        tx.commit().await?;
        return Ok(auth.answer(&issued));
    }
    auth.send(&mut tx, &user, &CONFIRMATION, &return_to).await?;
    let mut user = user.reload(&mut tx).await?;
    tx.commit().await?;
    if user.invited_at.is_some() {
        // What an administrator knows of them is not for whoever knows their address.
        (user.user_metadata, user.identities) = (json!({}), Some(json!([])));
    }
    Ok(Json(user).into_response())
}

/// The answer to signing up with an address that is taken, which does not say so. As with GoTrue, only the empty
/// `role` and `identities` tell.
fn someone_new(email: &str, data: &Value) -> Response {
    let now = Utc::now();
    Json(json!({
        "id": Uuid::new_v4(), "aud": "authenticated", "role": "", "email": email, "phone": "",
        "confirmation_sent_at": now, "app_metadata": { "provider": "email", "providers": ["email"] },
        "user_metadata": data.as_object().cloned().unwrap_or_default(), "identities": [],
        "created_at": now, "updated_at": now, "is_anonymous": false,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct Scope {
    scope: Option<String>,
}

pub async fn logout(
    State(auth): Shared,
    signed_in: SignedIn,
    Query(query): Query<Scope>,
) -> Result<Response, AuthError> {
    let (user, session) = (signed_in.user.id, signed_in.session);
    let mut db = auth.pool.acquire().await?;
    match query.scope.as_deref().unwrap_or("global") {
        "global" => end(&mut db, user, None).await?,
        "others" => end(&mut db, user, Some(session)).await?,
        "local" => {
            sqlx::query("delete from auth.sessions where id = $1")
                .bind(session)
                .execute(&mut *db)
                .await?;
        }
        other => {
            let message = format!("Unsupported logout scope {other:?}");
            return Err(AuthError::invalid(message));
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn read_self(signed_in: SignedIn) -> Response {
    Json(signed_in.user).into_response()
}

pub async fn update_self(
    State(auth): Shared,
    signed_in: SignedIn,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let SignedIn { user, session } = signed_in;
    let changes = |field: &str, current: Option<&str>| {
        let wanted = body[field].as_str().filter(|wanted| !wanted.is_empty());
        wanted.is_some_and(|wanted| !wanted.eq_ignore_ascii_case(current.unwrap_or_default()))
    };
    if changes("email", user.email.as_deref()) || changes("phone", Some(&user.phone)) {
        return Err(AuthError::unsupported("Changing an address, which takes mail to confirm,"));
    }
    let hash = match body["password"].as_str().filter(|password| !password.is_empty()) {
        Some(password) => {
            auth.passwords.check(password)?;
            if auth.passwords.matches(password, user.encrypted_password.as_deref()).await {
                let message = "New password should be different from the old password.";
                return Err(AuthError::unprocessable("same_password", message));
            }
            Some(auth.passwords.hash(password).await)
        }
        None => None,
    };
    let mut tx = auth.pool.begin().await?;
    if let Some(hash) = hash {
        user.set_password(&mut tx, &hash, Some(session)).await?;
    }
    user.merge_metadata(&mut tx, None, body["data"].as_object()).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(user).into_response())
}
