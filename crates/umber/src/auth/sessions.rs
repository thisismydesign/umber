use std::time::Instant;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::hooks::{Point, decision};
use super::links::ReturnTo;
use super::mail::{CONFIRMATION, EMAIL_CHANGE};
use super::notices::Notice;
use super::passwords::Passwords;
use super::pkce::{self, Challenge};
use super::requests::by_phone;
use super::sms::{Errand, Purpose, number};
use super::users::{INSTANCE, NewUser, User, address};
use super::{
    AUDIENCE, AnyoneSignedIn, Auth, Input, OTHERS, SessionRules, Shared, SignedIn, within,
};
use crate::gateway::ClientAddr;

/// How a session was opened, as its tokens say; a session by PKCE names the kind of link instead.
pub const PASSWORD: &str = "password";
const ANONYMOUS: &str = "anonymous";
pub const OTP: &str = "otp";
pub const OAUTH: &str = "oauth";
pub const TOTP: &str = "totp";
/// Those that count as a second factor.
pub const SECOND: [&str; 4] = [TOTP, "mfa/phone", "mfa/webauthn", "mfa/recovery_code"];

/// Who opened it, for the record.
pub struct Device {
    pub user_agent: Option<String>,
    pub address: Option<ClientAddr>,
    /// The session they get, if they get one.
    pub session: Uuid,
    /// The application that opens it for them.
    pub tenant: Option<Tenant>,
    /// The audience whose people the request is about.
    pub asks_for: Option<String>,
}

impl Device {
    pub fn audience(&self) -> &str {
        self.asks_for.as_deref().unwrap_or(AUDIENCE)
    }

    /// Whether the request may be about `user`.
    pub fn means(&self, user: &User) -> bool {
        self.asks_for.as_deref().is_none_or(|audience| user.is_of(audience))
    }
}

/// An application that somebody let into their account, and for what.
#[derive(Clone)]
pub struct Tenant {
    pub app: Uuid,
    pub scopes: String,
}

impl Default for Device {
    fn default() -> Self {
        let session = Uuid::new_v4();
        Self { user_agent: None, address: None, session, tenant: None, asks_for: None }
    }
}

/// What a transaction may end in that has a token to sign.
pub trait Ending {
    fn issued(&mut self) -> Option<&mut Issued>;
}

impl Ending for Issued {
    fn issued(&mut self) -> Option<&mut Issued> {
        Some(self)
    }
}

/// With something to remember of it.
impl<E: Ending, T> Ending for (E, T) {
    fn issued(&mut self) -> Option<&mut Issued> {
        self.0.issued()
    }
}

pub struct Issued {
    /// Not there before [`Auth::settle`].
    pub access_token: String,
    claims: Value,
    /// How it came about, for the hook.
    method: String,
    pub refresh_token: String,
    pub expires_at: i64,
    pub expires_in: i64,
    pub user: User,
}

/// How it was opened, by whom and for what.
type Issue = (Vec<String>, Vec<DateTime<Utc>>, DateTime<Utc>, Option<Uuid>, Option<String>);

impl Auth {
    /// Opens a session; whoever calls has established that it is `user`'s to open.
    pub async fn open_session(
        &self,
        db: &mut PgConnection,
        user: &User,
        method: &str,
        device: &Device,
    ) -> Result<Issued, AuthError> {
        if user.is_banned() {
            return Err(banned());
        }
        let session = device.session;
        sqlx::query(
            "insert into auth.sessions (id, user_id, created_at, updated_at, aal, user_agent, ip,
               oauth_client_id, scopes)
             values ($1, $2, now(), now(), 'aal1', $3, $4::inet, $5, $6)",
        )
        .bind(session)
        .bind(user.id)
        .bind(&device.user_agent)
        .bind(device.address.map(|address| address.0.to_string()))
        .bind(device.tenant.as_ref().map(|tenant| tenant.app))
        .bind(device.tenant.as_ref().map(|tenant| &tenant.scopes))
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "insert into auth.mfa_amr_claims (id, session_id, authentication_method, created_at, updated_at)
             values (gen_random_uuid(), $1, $2, now(), now())",
        )
        .bind(session)
        .bind(method)
        .execute(&mut *db)
        .await?;
        sqlx::query("update auth.users set last_sign_in_at = now() where id = $1")
            .bind(user.id)
            .execute(&mut *db)
            .await?;
        let token = new_token(db, user.id, session, "").await?;
        let user = user.reload(db).await?;
        self.issue(db, user, session, token, method, device).await
    }

    pub async fn issue(
        &self,
        db: &mut PgConnection,
        user: User,
        session: Uuid,
        refresh_token: String,
        method: &str,
        device: &Device,
    ) -> Result<Issued, AuthError> {
        let (methods, times, opened, app, scopes): Issue = sqlx::query_as(
            "select coalesce(array_agg(a.authentication_method order by a.updated_at desc)
                 filter (where a.id is not null), '{}'),
               coalesce(array_agg(a.updated_at order by a.updated_at desc) filter (where a.id is not null), '{}'),
               s.created_at, s.oauth_client_id, s.scopes
             from auth.sessions s left join auth.mfa_amr_claims a on a.session_id = s.id
             where s.id = $1 group by s.id",
        )
        .bind(session)
        .fetch_one(&mut *db)
        .await?;
        let second = methods.iter().any(|method| SECOND.contains(&method.as_str()));
        let amr = methods
            .iter()
            .zip(times)
            .map(|(method, at)| json!({ "method": method, "timestamp": at.timestamp() }));
        let now = Utc::now().timestamp();
        let mut expires_at = now + i64::from(self.jwt_expiry);
        let low_aal = self.rules.sessions.low_aal;
        if low_aal > 0 && !second && user.has_factor() {
            expires_at = expires_at.min(opened.timestamp() + i64::from(low_aal));
        }
        let mut claims = json!({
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
            "aal": if second { "aal2" } else { "aal1" },
            "amr": amr.collect::<Vec<_>>(),
            "session_id": session,
            "is_anonymous": user.is_anonymous,
        });
        if let Some(app) = app {
            claims["client_id"] = json!(app);
            claims["scope"] = json!(scopes.unwrap_or_default());
        }
        let claims = self.hooks.claims_within(db, device, &claims, method).await?;
        let (access_token, method) = (String::new(), method.to_owned());
        let expires_in = expires_at - now;
        Ok(Issued { access_token, claims, method, refresh_token, expires_at, expires_in, user })
    }

    /// Commits what `open` did, and signs the token if it ended in a session.
    ///
    /// Where a hook elsewhere decides on tokens, it is asked once a first run has shown for what, of which nothing
    /// stays: nobody waits for the hook with a hold on the database, and what it refuses never was.
    pub async fn settle<F, T: Ending>(
        &self,
        device: &Device,
        open: impl Fn() -> F,
    ) -> Result<T, AuthError>
    where
        F: Future<Output = Result<(Transaction<'static, Postgres>, T), AuthError>>,
    {
        let mut decided: Option<(Value, Value)> = None;
        for _ in 0..3 {
            let (tx, mut ending) = open().await?;
            let Some(issued) = ending.issued() else {
                tx.commit().await?;
                return Ok(ending);
            };
            let claims = match decided {
                _ if !self.hooks.tokens_wait() => issued.claims.clone(),
                Some((asked, claims)) if asked == timeless(&issued.claims) => claims,
                _ => {
                    tx.rollback().await?;
                    let Issued { claims, method, .. } = issued;
                    let answer = self.hooks.claims(&self.pool, device, claims, method).await?;
                    decided = Some((timeless(claims), answer));
                    continue;
                }
            };
            tx.commit().await?;
            issued.access_token = self.jwt.sign_session(&claims);
            return Ok(ending);
        }
        let message = "The user kept changing while a hook was asked";
        Err(AuthError::new(StatusCode::CONFLICT, "conflict", message))
    }

    pub fn answer(&self, issued: &Issued) -> Response {
        Json(self.session(issued)).into_response()
    }

    pub fn session(&self, issued: &Issued) -> Value {
        json!({
            "access_token": issued.access_token,
            "token_type": "bearer",
            "expires_in": issued.expires_in,
            "expires_at": issued.expires_at,
            "refresh_token": issued.refresh_token,
            "user": issued.user,
        })
    }

    /// GoTrue may have sealed it.
    fn hash_of(&self, user: &User) -> Option<String> {
        let stored = user.encrypted_password.as_deref()?;
        let opened = self.encryption_keys.open(user.id, stored);
        if opened.is_none() {
            tracing::error!(user = %user.id, "no key in UMBER_ENCRYPTION_KEYS opens this password");
        }
        opened.map(|(hash, _)| hash)
    }

    async fn password_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let given = |field: &str| body[field].as_str().filter(|value| !value.is_empty());
        by_phone(body, "Only an email address or phone number should be provided on login.")?;
        let phone = given("phone").map(|phone| phone.trim_start_matches('+').replace(' ', ""));
        if phone.is_none() && given("email").is_none() {
            return Err(AuthError::invalid("missing email or phone"));
        }
        if phone.is_some() {
            let status = StatusCode::UNPROCESSABLE_ENTITY;
            let enabled = self.texter("Phone logins are disabled");
            enabled.map_err(|error| AuthError { status, ..error })?;
        }
        self.limit(device.address)?;
        let email = given("email").unwrap_or_default().trim().to_lowercase();
        let password = body["password"].as_str().unwrap_or_default();
        let user = {
            // Not kept while hashing, which takes longer than everything else together.
            let mut db = self.pool.acquire().await?;
            match &phone {
                Some(phone) => User::by_phone(&mut db, phone).await?,
                None => User::by_email(&mut db, &email).await?,
            }
        };
        let user = user.filter(|user| user.is_of(device.audience()));
        let hash = user.as_ref().and_then(|user| self.hash_of(user));
        let matches = self.passwords.matches(password, hash.as_deref()).await;
        if let Some(user) = user.as_ref().filter(|user| hash.is_some() && !user.is_banned()) {
            self.attempted(user, matches, &device).await?;
        }
        let user = user.filter(|_| matches).ok_or_else(AuthError::credentials)?;
        let checked = user.encrypted_password.clone();
        let provider = if phone.is_some() { "phone" } else { "email" };
        let (confirmed, code, message) = match phone {
            Some(_) => (user.phone_confirmed_at, "phone_not_confirmed", "Phone not confirmed"),
            None => (user.email_confirmed_at, "email_not_confirmed", "Email not confirmed"),
        };
        if confirmed.is_none() && !user.is_banned() {
            return Err(AuthError::new(StatusCode::BAD_REQUEST, code, message));
        }
        let weakness = self.passwords.regret(password).await;
        let anew = match hash.filter(|hash| Passwords::outdated(password, hash)) {
            Some(_) => Some(self.passwords.hash(password).await),
            None => None,
        };
        let open = || async {
            let mut tx = self.pool.begin().await?;
            // Hooks take their time, in which the owner may have changed the password, or be banned.
            user.hold(&mut tx).await.map_err(|error| {
                let gone = error.code == AuthError::no_user().code;
                if gone { AuthError::credentials() } else { error }
            })?;
            let user = user.reload(&mut tx).await?;
            if user.encrypted_password != checked {
                return Err(AuthError::credentials());
            }
            if let Some(hash) = &anew {
                sqlx::query("update auth.users set encrypted_password = $2 where id = $1")
                    .bind(user.id)
                    .bind(hash)
                    .execute(&mut *tx)
                    .await?;
            }
            let traits = json!({ "provider": provider });
            self.note(&mut tx, Actor::User(&user), "login", traits).await?;
            let issued = self.open_session(&mut tx, &user, PASSWORD, &device).await?;
            Ok((tx, issued))
        };
        let mut session = self.session(&self.settle(&device, open).await?);
        if let Some(weakness) = weakness {
            session["weak_password"] = weakness.told();
        }
        Ok(Json(session).into_response())
    }

    /// Hears what the hook makes of a password that was given.
    async fn attempted(&self, user: &User, valid: bool, device: &Device) -> Result<(), AuthError> {
        let body = json!({ "user_id": user.id, "valid": valid });
        let answer = self.hooks.ask(&self.pool, Point::Password, device, body).await?;
        let Some(rejection) = decision(answer)? else { return Ok(()) };
        if rejection.sign_out {
            end(&mut *self.pool.acquire().await?, user.id, None).await?;
        }
        let message = "Further password verification attempts will be rejected.";
        let message = rejection.message.unwrap_or_else(|| message.into());
        Err(AuthError { message, ..AuthError::credentials() })
    }

    /// Trades a refresh token for the next one.
    ///
    /// A token works once. Presented again, it still answers with the session's current token if that is the one it
    /// was traded for, since a client may have lost the answer. Anything older is a copy somebody kept: the session's
    /// tokens all end.
    async fn refresh_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let token = body["refresh_token"].as_str().unwrap_or_default();
        if let Some(limiter) = &self.limits.refresh {
            within(limiter, device.address)?;
        }
        Ok(self.answer(&self.refresh(token, &device).await?))
    }

    pub async fn refresh(&self, token: &str, device: &Device) -> Result<Issued, AuthError> {
        if token.len() != TOKEN_LENGTH {
            return Err(AuthError::invalid("Refresh token is not valid"));
        }
        self.settle(device, || self.trade(token, device)).await
    }

    async fn trade(
        &self,
        token: &str,
        device: &Device,
    ) -> Result<(Transaction<'static, Postgres>, Issued), AuthError> {
        let missing = || AuthError::refresh("refresh_token_not_found", "Refresh Token Not Found");
        let mut tx = self.pool.begin().await?;
        // The session's row makes requests for the same session take turns.
        let session: Option<(Uuid, Uuid, bool, Option<Uuid>)> = sqlx::query_as(
            "select s.id, s.user_id, coalesce(s.not_after <= now(), false), s.oauth_client_id
             from auth.sessions s
             where s.id = (select session_id from auth.refresh_tokens where token = $1) for update",
        )
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let (session, user, over, app) = session.ok_or_else(missing)?;
        let refused = match (app, device.tenant.as_ref().map(|tenant| tenant.app)) {
            (Some(_), None) => Some("Client authentication required for OAuth session"),
            (None, Some(_)) => Some("Client authentication not allowed for non-OAuth session"),
            (app, asks) if app != asks => Some("Client does not match the session's OAuth client"),
            _ => None,
        };
        if let Some(message) = refused {
            return Err(AuthError::oauth("invalid_client", message));
        }
        if over {
            return Err(AuthError::refresh("session_expired", "Session Expired"));
        }
        self.outlast(&mut tx, session, token).await?;
        let (revoked, recent): (bool, bool) = sqlx::query_as(
            "select coalesce(revoked, false), updated_at > now() - make_interval(secs => $2)
             from auth.refresh_tokens where token = $1",
        )
        .bind(token)
        .bind(f64::from(self.refresh_reuse_interval))
        .fetch_optional(&mut *tx)
        .await?
        // A code from an authenticator replaced it while this one waited.
        .ok_or_else(missing)?;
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
        self.note(&mut tx, Actor::User(&user), "token_refreshed", Value::Null).await?;
        if !revoked {
            self.note(&mut tx, Actor::User(&user), "token_revoked", Value::Null).await?;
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
        let issued = self.issue(&mut tx, user, session, next, "token_refresh", device).await?;
        Ok((tx, issued))
    }

    /// Refuses a session that is older, or has rested longer, than one may, or whose user has a newer one.
    async fn outlast(
        &self,
        db: &mut PgConnection,
        session: Uuid,
        token: &str,
    ) -> Result<(), AuthError> {
        let SessionRules { timebox, inactivity, low_aal, single } = self.rules.sessions;
        if !single && [timebox, inactivity, low_aal] == [0; 3] {
            return Ok(());
        }
        let (over, idle, low, replaced): (bool, bool, bool, bool) = sqlx::query_as(
            "with used as (
               select s.*, s.id = $1 as own, coalesce(s.refreshed_at at time zone 'utc',
                 case when s.id = $1 then (
                   select greatest(updated_at, s.created_at) from auth.refresh_tokens where token = $2
                 ) else s.created_at end) as last
               from auth.sessions s
               where user_id = (select user_id from auth.sessions where id = $1)
             ), judged as (
               select own, oauth_client_id as app, last, coalesce(aal >= 'aal2', false) as high,
                 coalesce(not_after <= now(), false) as ended,
                 $3 > 0 and created_at <= now() - make_interval(secs => $3) as over,
                 $4 > 0 and coalesce(last <= now() - make_interval(secs => $4), false) as idle,
                 $5 > 0 and created_at <= now() - make_interval(secs => $5)
                   and coalesce(aal < 'aal2', true) and exists (
                     select from auth.mfa_factors f where f.user_id = used.user_id and status = 'verified'
                   ) as low
               from used
             )
             select over, idle, low, $6 and exists (
               select from judged other
               where other.app is not distinct from mine.app and (other.high or not mine.high)
                 and not (own or ended or other.over or other.idle or other.low) and other.last > mine.last
             ) from judged mine where own",
        )
        .bind(session)
        .bind(token)
        .bind(f64::from(timebox))
        .bind(f64::from(inactivity))
        .bind(f64::from(low_aal))
        .bind(single)
        .fetch_one(db)
        .await?;
        let why = match (over, idle, low, replaced) {
            (true, ..) => "",
            (_, true, ..) => " (Inactivity)",
            (_, _, true, _) => " (Low AAL: User Needs MFA Verification)",
            (.., true) => " (Revoked by Newer Login)",
            _ => return Ok(()),
        };
        Err(AuthError::refresh("session_expired", &format!("Session Expired{why}")))
    }
}

/// Claims without what no two runs have in common.
fn timeless(claims: &Value) -> Value {
    let mut claims = claims.clone();
    claims["exp"].take();
    claims["iat"].take();
    for method in claims["amr"].as_array_mut().into_iter().flatten() {
        method["timestamp"].take();
    }
    claims
}

pub fn banned() -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, "user_banned", "User is banned")
}

/// The length GoTrue checks for, in letters and digits that survive being read aloud.
const TOKEN_LENGTH: usize = 12;

pub async fn new_token(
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

/// What there is to know of a session that may be used.
pub struct Alive {
    /// It has used a second factor.
    pub aal2: bool,
    pub tenant: Option<Tenant>,
}

/// Refuses a session of the user's that is over, or that a ban keeps from being used.
pub async fn alive(db: &mut PgConnection, session: Uuid, user: Uuid) -> Result<Alive, AuthError> {
    let found: Option<(bool, bool, Option<Uuid>, Option<String>)> = sqlx::query_as(
        "select coalesce(u.banned_until > now(), false), coalesce(s.aal >= 'aal2', false),
           s.oauth_client_id, s.scopes
         from auth.sessions s join auth.users u on u.id = s.user_id
         where s.id = $1 and u.id = $2 and coalesce(s.not_after > now(), true)",
    )
    .bind(session)
    .bind(user)
    .fetch_optional(db)
    .await?;
    match found.ok_or_else(AuthError::no_session)? {
        (true, ..) => Err(AuthError { status: StatusCode::FORBIDDEN, ..banned() }),
        (false, aal2, app, scopes) => {
            let tenant = app.map(|app| Tenant { app, scopes: scopes.unwrap_or_default() });
            Ok(Alive { aal2, tenant })
        }
    }
}

/// A session that has just ended has no claims left, and must not count as the owner's.
pub async fn by_password(db: &mut PgConnection, session: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "select coalesce(bool_or(authentication_method = 'password'), true)
         from auth.mfa_amr_claims where session_id = $1",
    )
    .bind(session)
    .fetch_one(db)
    .await
}

/// Ends a user's sessions; their tokens go with them, and codes that would open another.
pub async fn end(
    db: &mut PgConnection,
    user: Uuid,
    except: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("delete from auth.sessions where user_id = $1 and id is distinct from $2")
        .bind(user)
        .bind(except)
        .execute(&mut *db)
        .await?;
    pkce::forget(db, user).await
}

#[derive(Deserialize)]
pub struct Grant {
    pub grant_type: Option<String>,
}

pub async fn token(
    State(auth): Shared,
    Query(grant): Query<Grant>,
    device: Device,
    headers: HeaderMap,
    Input(body): Input,
) -> Result<Response, AuthError> {
    match grant.grant_type.as_deref() {
        Some("password") => auth.password_grant(&body, device).await,
        Some("refresh_token") => auth.refresh_grant(&body, device).await,
        Some("pkce") => auth.code_grant(&body, device).await,
        Some("id_token") => auth.id_token_grant(&body, &headers, device).await,
        Some("web3") => auth.web3_grant(&body, device).await,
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
    let given = |field: &str| body[field].as_str().is_some_and(|value| !value.is_empty());
    let both = "Only an email address or phone number should be provided on signup.";
    if by_phone(&body, both)? {
        return auth.sign_up_by_phone(&body, &device).await;
    }
    if !given("email") {
        return auth.admit_guest(&body, &device).await;
    }
    auth.open_to_signup()?;
    let challenge = Challenge::read(&body)?;
    auth.limit_otp(device.address)?;
    let email = address(&body["email"])?;
    let password = body["password"].as_str().unwrap_or_default();
    auth.passwords.check(password).await?;
    let hash = auth.passwords.hash(password).await;
    let confirms = auth.confirms();
    let _claim = match &auth.mailer {
        Some(mailer) if confirms => Some(mailer.claim(&email)?),
        _ => None,
    };
    let new = NewUser {
        email: &email,
        password_hash: Some(&hash),
        confirmed: !confirms,
        signed_up: true,
        user_metadata: body["data"].as_object(),
        ..NewUser::default()
    };
    let (user, new) = match auth.find(&email, &device).await? {
        Some(user) if !confirms => {
            auth.repeated(&user, "email").await?;
            let message = "User already registered";
            return Err(AuthError::unprocessable("user_already_exists", message));
        }
        Some(user) if user.email_confirmed_at.is_some() => {
            auth.repeated(&user, "email").await?;
            return Ok(someone_new("email", &email, &body["data"], &device));
        }
        // Left as it is: nothing shows that the same person asks again.
        Some(user) => (user, None),
        None if confirms => {
            let (user, new) = auth.expected(new, &device).await?;
            (user, Some(new))
        }
        None => return auth.welcome(new, PASSWORD, &device).await,
    };
    let mut user =
        auth.post(&user, new, &CONFIRMATION, challenge.as_ref(), &return_to, &device).await?;
    if user.invited_at.is_some() {
        // What an administrator knows of them is not for whoever knows their address.
        (user.user_metadata, user.identities) = (json!({}), Some(json!([])));
    }
    Ok(Json(user).into_response())
}

impl Auth {
    /// An account with nothing to sign in by, for whoever wants to look around first.
    async fn admit_guest(&self, body: &Value, device: &Device) -> Result<Response, AuthError> {
        if !self.enable_anonymous {
            let message = "Anonymous sign-ins are disabled";
            return Err(AuthError::unprocessable("anonymous_provider_disabled", message));
        }
        within(&self.guests, device.address)?;
        self.open_to_signup()?;
        let new = NewUser { user_metadata: body["data"].as_object(), ..NewUser::default() };
        self.welcome(new, ANONYMOUS, device).await
    }

    /// Records that somebody signs up who has an account.
    pub async fn repeated(&self, user: &User, provider: &str) -> Result<(), sqlx::Error> {
        let (mut db, traits) = (self.pool.acquire().await?, json!({ "provider": provider }));
        self.note(&mut db, Actor::User(user), "user_repeated_signup", traits).await
    }

    /// An account, and a session in it.
    pub async fn welcome(
        &self,
        new: NewUser<'_>,
        method: &str,
        device: &Device,
    ) -> Result<Response, AuthError> {
        let new = self.admitted(new, device).await?;
        let open = || async {
            let mut tx = self.pool.begin().await?;
            let user = new.create(&mut tx).await?;
            if !user.is_anonymous {
                let provider = &user.app_metadata["provider"];
                let login = json!({ "provider": provider });
                let mut traits = login.clone();
                if provider == "phone" {
                    traits["channel"] = json!("sms");
                }
                self.note(&mut tx, Actor::User(&user), "user_signedup", traits).await?;
                self.note(&mut tx, Actor::User(&user), "login", login).await?;
            }
            let issued = self.open_session(&mut tx, &user, method, device).await?;
            Ok((tx, issued))
        };
        let issued = self.settle(device, open).await?;
        self.created(&issued.user, device).await?;
        Ok(self.answer(&issued))
    }
}

/// The answer to signing up with an address or a number that is taken, which does not say so. As with GoTrue, only the empty
/// `role` and `identities` tell.
pub fn someone_new(provider: &str, whose: &str, data: &Value, device: &Device) -> Response {
    let now = Utc::now();
    let mut user = json!({
        "id": Uuid::new_v4(), "aud": device.audience(), "role": "", "email": "", "phone": "",
        "confirmation_sent_at": now, "app_metadata": { "provider": provider, "providers": [provider] },
        "user_metadata": data.as_object().cloned().unwrap_or_default(), "identities": [],
        "created_at": now, "updated_at": now, "is_anonymous": false,
    });
    user[provider] = json!(whose);
    Json(user).into_response()
}

#[derive(Deserialize)]
pub struct Scope {
    scope: Option<String>,
}

pub async fn logout(
    State(auth): Shared,
    AnyoneSignedIn { user: whose, session, aal2, tenant }: AnyoneSignedIn,
    Query(query): Query<Scope>,
) -> Result<Response, AuthError> {
    let user = whose.id;
    let mut tx = auth.pool.begin().await?;
    // Somebody with only the password would otherwise end whatever the owner opens, before they have given a code.
    // Nor does an application end more than what is its own.
    let low =
        tenant.is_some() || whose.has_factor() && !aal2 && by_password(&mut tx, session).await?;
    match query.scope.as_deref().unwrap_or("global") {
        "others" if low => {}
        "global" if !low => end(&mut tx, user, None).await?,
        "others" => end(&mut tx, user, Some(session)).await?,
        "global" | "local" => {
            sqlx::query("delete from auth.sessions where id = $1")
                .bind(session)
                .execute(&mut *tx)
                .await?;
        }
        other => {
            let message = format!("Unsupported logout scope {other:?}");
            return Err(AuthError::invalid(message));
        }
    }
    auth.note(&mut tx, Actor::User(&whose), "logout", Value::Null).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn read_self(signed_in: AnyoneSignedIn, device: Device) -> Result<Response, AuthError> {
    if !device.means(&signed_in.user) {
        return Err(AuthError::invalid(OTHERS));
    }
    Ok(Json(signed_in.user).into_response())
}

pub async fn update_self(
    State(auth): Shared,
    signed_in: SignedIn,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let SignedIn { mut user, session, aal2 } = signed_in;
    let before = user.clone();
    let given = |field: &str| body[field].as_str().filter(|given| !given.is_empty());
    let phone = given("phone").map(number).transpose()?.filter(|phone| *phone != user.phone);
    let channel = auth.channel(&body)?;
    let email = given("email").map(|_| address(&body["email"])).transpose()?;
    let email = email.filter(|email| *email != user.email);
    let challenge = Challenge::read(&body)?;
    let password = body["password"].as_str();
    if body["app_metadata"].is_object() {
        let message = "Updating app_metadata requires admin privileges";
        return Err(AuthError::new(StatusCode::FORBIDDEN, "not_admin", message));
    }
    if email.is_some() && phone.is_some() {
        let message = "Only an email address or phone number should be changed at a time";
        return Err(AuthError::invalid(message));
    }
    if user.is_anonymous && password.is_some() && email.is_none() && phone.is_none() {
        let message =
            "Updating password of an anonymous user without an email or phone is not allowed";
        return Err(AuthError::unprocessable("validation_failed", message));
    }
    if password.is_some() || email.is_some() || phone.is_some() {
        if user.has_factor() && !aal2 {
            let message =
                "AAL2 session is required to update email or password when MFA is enabled.";
            return Err(AuthError::new(StatusCode::UNAUTHORIZED, "insufficient_aal", message));
        }
        // The answers tell a right password from a wrong one, and who has an address.
        auth.limit_otp(device.address)?;
    }
    // A guest who gives an address is signing up; anyone else's is always confirmed.
    let mails = email.is_some() && !(user.is_anonymous && !auth.confirms());
    let whose = if user.email.is_empty() { user.id.to_string() } else { user.email.clone() };
    let _claim = if mails { Some(auth.mailer()?.claim(&whose)?) } else { None };
    let texter = match &phone {
        Some(_) => Some(auth.texter("Unsupported phone provider")?),
        None => None,
    };
    let texter = texter.filter(|texter| !texter.sms.autoconfirm);
    let _texting = match (texter, &phone) {
        // Theirs as well, or they might ask for many numbers at once.
        (Some(texter), Some(phone)) => {
            Some((texter.claim(&user.id.to_string())?, texter.claim(phone)?))
        }
        _ => None,
    };
    let hash = match password {
        Some(password) => {
            auth.passwords.check(password).await?;
            let before = auth.hash_of(&user);
            let has_one = user.encrypted_password.as_deref().is_some_and(|hash| !hash.is_empty());
            if auth.require_current_password && has_one {
                auth.knows(session, given("current_password"), before.as_deref()).await?;
            }
            if auth.passwords.matches(password, before.as_deref()).await {
                let message = "New password should be different from the old password.";
                return Err(AuthError::unprocessable("same_password", message));
            }
            Some(auth.passwords.hash(password).await)
        }
        None => None,
    };
    let nonce = auth.nonce(&user, given("nonce"), &device).await;
    let mut sent = None;
    let mut texted = None;
    if let (Some(texter), Some(phone)) = (texter, &phone) {
        let mut tx = auth.pool.begin().await?;
        if hash.is_some() {
            auth.recently(&mut tx, &user, session, nonce).await?;
        }
        user.phone_not_taken(&mut tx, phone).await?;
        user = user.reload(&mut tx).await?;
        tx.rollback().await?;
        texter.pace(user.phone_change_sent_at)?;
        user.new_phone.clone_from(phone);
        let errand = Errand { phone, purpose: Purpose::Change, channel };
        texted = Some(auth.text(texter, &user, errand, &device).await?);
    }
    if let Some(email) = email.as_ref().filter(|_| mails) {
        // Whatever would refuse the change does so before the mail.
        let mut tx = auth.pool.begin().await?;
        if hash.is_some() {
            auth.recently(&mut tx, &user, session, nonce).await?;
        }
        user.not_taken(&mut tx, email).await?;
        user = user.reload(&mut tx).await?.wanting(email.clone());
        tx.rollback().await?;
        sent =
            Some(auth.send(&user, &EMAIL_CHANGE, challenge.as_ref(), &return_to, &device).await?);
    }
    let mut tx = auth.pool.begin().await?;
    // The session may have ended while the mail was on its way, because somebody else had it.
    user.hold(&mut tx).await?;
    alive(&mut tx, session, user.id).await?;
    if let Some(hash) = hash {
        auth.recently(&mut tx, &user, session, nonce).await?;
        user.set_password(&mut tx, &hash, Some(session)).await?;
        auth.note(&mut tx, Actor::User(&user), "user_updated_password", Value::Null).await?;
    }
    user.merge_metadata(&mut tx, None, body["data"].as_object()).await?;
    if let Some(sent) = sent {
        let challenge = challenge.as_ref();
        sent.record(&mut tx, &user, &EMAIL_CHANGE, challenge, auth.otp_expiry).await?;
    } else if let Some(email) = email {
        user.not_taken(&mut tx, &email).await?;
        user.change_address(&mut tx, &email, false).await?;
    }
    match (texted, &phone) {
        (Some(code), Some(phone)) => {
            auth.record_text(&mut tx, &user, phone, Purpose::Change, &code).await?;
        }
        (None, Some(phone)) => {
            user.phone_not_taken(&mut tx, phone).await?;
            user.change_phone(&mut tx, phone, false).await?;
        }
        _ => {}
    }
    let user = user.reload(&mut tx).await?;
    auth.note(&mut tx, Actor::User(&user), "user_modified", Value::Null).await?;
    tx.commit().await?;
    if password.is_some() {
        auth.notify(&user, &before.email, Notice::Password, &device).await;
    }
    auth.tell_of_number(&before, &user, &device).await;
    Ok(Json(user).into_response())
}

/// A code somebody was sent to show it is still them, and whether the gateway that made it up says so.
type Nonce<'a> = Option<(&'a str, bool)>;

impl Auth {
    /// Whoever a mail or a text let in may have forgotten their password.
    async fn knows(
        &self,
        session: Uuid,
        current: Option<&str>,
        hash: Option<&str>,
    ) -> Result<(), AuthError> {
        let forgot = "select exists (select from auth.mfa_amr_claims where session_id = $1
            and authentication_method in ('otp', 'magiclink', 'recovery'))";
        if sqlx::query_scalar(forgot).bind(session).fetch_one(&self.pool).await? {
            return Ok(());
        }
        let refusal = |code| {
            let message = "Current password required when setting new password.";
            Err(AuthError::new(StatusCode::BAD_REQUEST, code, message))
        };
        match current {
            None => refusal("current_password_required"),
            Some(current) if self.passwords.matches(current, hash).await => Ok(()),
            Some(_) => refusal("current_password_invalid"),
        }
    }

    /// Asks the gateway where that is needed, so callers MUST hold no connection.
    async fn nonce<'a>(&self, user: &User, code: Option<&'a str>, device: &Device) -> Nonce<'a> {
        let code = code?;
        let asks = self.secure_password_change && user.email.is_empty();
        let mut texter = self.texter.iter().filter(|_| asks);
        if texter.any(|texter| !texter.codes.tried(&user.phone, device.address, Instant::now())) {
            // No code there is.
            return Some(("", false));
        }
        let approval = if asks {
            self.approval(&user.phone, Purpose::Reauthentication, code).await
        } else {
            None
        };
        Some((code, approval.unwrap_or(false)))
    }

    /// Where passwords are guarded so, a session older than a day needs a code from the mail as well.
    async fn recently(
        &self,
        db: &mut PgConnection,
        user: &User,
        session: Uuid,
        nonce: Nonce<'_>,
    ) -> Result<(), AuthError> {
        if !self.secure_password_change {
            return Ok(());
        }
        let old = "select created_at < now() - interval '1 day' from auth.sessions where id = $1";
        let old: Option<bool> =
            sqlx::query_scalar(old).bind(session).fetch_optional(&mut *db).await?;
        if old == Some(false) {
            return Ok(());
        }
        let Some((code, approved)) = nonce else {
            let message = "Password update requires reauthentication";
            let status = StatusCode::BAD_REQUEST;
            return Err(AuthError::new(status, "reauthentication_needed", message));
        };
        if self.reauthenticated(db, user, code, approved).await? {
            return Ok(());
        }
        let message = "Nonce has expired or is invalid";
        Err(AuthError::unprocessable("reauthentication_not_valid", message))
    }
}
