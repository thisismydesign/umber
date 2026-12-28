//! How an application is let into somebody's account: it asks, they agree on a page of the web app's, and it trades what
//! it gets for a session of its own.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use url::Url;
use uuid::Uuid;

use super::apps::{App, GRANTS, METHODS, whole};
use super::audit::Actor;
use super::error::AuthError;
use super::links::with_query;
use super::sessions::{Device, Issued, Tenant, alive, banned};
use super::users::User;
use super::{AnyoneSignedIn, Auth, Input, Shared, SignedIn, pkce};

/// How such a session says it was opened.
const METHOD: &str = "oauth_provider/authorization_code";
const SCOPES: [&str; 5] = [OPENID, "profile", "email", "phone", "offline_access"];
const OPENID: &str = "openid";
/// Bytes that are kept of what an application wants to hear again.
const MOST: usize = 2048;
/// The path of this server's own under which others look for what [`description`] says.
pub const ELSEWHERE: &str = "/.well-known/oauth-authorization-server/auth/v1";

/// Clears away requests whose time is up, but waits for nobody who is about to.
macro_rules! clear {
    ($which:literal) => {
        concat!(
            "delete from auth.oauth_authorizations where id in (
               select id from auth.oauth_authorizations where expires_at < now() and ",
            $which,
            " for update skip locked)"
        )
    };
}

fn gone() -> AuthError {
    let status = StatusCode::NOT_FOUND;
    AuthError::new(status, "oauth_authorization_not_found", "authorization not found")
}

/// What an application asks for, and what it wants to hear.
#[derive(sqlx::FromRow)]
struct Asked {
    id: Uuid,
    client_id: Uuid,
    user_id: Option<Uuid>,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    status: String,
    over: bool,
}

impl Asked {
    /// The one with this id, if it still waits for an answer. It, whoever answers and the application stay as they are
    /// until `db` is done, taken in the order in which a new password, a revoked grant and a deleted application take
    /// them.
    async fn pending(
        db: &mut PgConnection,
        SignedIn { user, session, aal2 }: &SignedIn,
        id: &str,
    ) -> Result<Self, AuthError> {
        user.hold(db).await?;
        let raised = alive(db, *session, user.id).await?.aal2 && *aal2;
        // As for a provider: it is a way into the account, which would outlast the password that was guessed.
        if user.has_factor() && !raised {
            let message = "AAL2 session is required to let an application in";
            return Err(AuthError::new(StatusCode::FORBIDDEN, "insufficient_aal", message));
        }
        let app = "select client_id from auth.oauth_authorizations where authorization_id = $1";
        let app: Uuid =
            sqlx::query_scalar(app).bind(id).fetch_optional(&mut *db).await?.ok_or_else(gone)?;
        hold_app(db, app).await?.then_some(()).ok_or_else(gone)?;
        // Not before, or it would wait for whoever deletes the application, who waits for this.
        sqlx::query(clear!("user_id = $1")).bind(user.id).execute(&mut *db).await?;
        let asked: Option<Self> = sqlx::query_as(
            "select id, client_id, user_id, redirect_uri, scope, state, status::text, expires_at <= now() as over
             from auth.oauth_authorizations where authorization_id = $1 for update",
        )
        .bind(id)
        .fetch_optional(db)
        .await?;
        let asked = asked.filter(|asked| !asked.over).ok_or_else(gone)?;
        if asked.status != "pending" {
            return Err(AuthError::invalid("authorization request cannot be processed"));
        }
        Ok(asked)
    }

    /// Where the browser goes with the code that this makes.
    async fn approve(&self, db: &mut PgConnection) -> Result<String, sqlx::Error> {
        let code = Uuid::new_v4().to_string();
        sqlx::query(
            "update auth.oauth_authorizations set status = 'approved', approved_at = now(), authorization_code = $2
             where id = $1",
        )
        .bind(self.id)
        .bind(&code)
        .execute(db)
        .await?;
        Ok(self.back(vec![("code", code)]))
    }

    fn back(&self, told: Vec<(&'static str, String)>) -> String {
        back(&self.redirect_uri, told, self.state.as_deref())
    }
}

/// Keeps an application from being deleted until `db` is done, unless it has been.
async fn hold_app(db: &mut PgConnection, app: Uuid) -> Result<bool, sqlx::Error> {
    let there = "select id from auth.oauth_clients where id = $1 and deleted_at is null for share";
    let there: Option<Uuid> = sqlx::query_scalar(there).bind(app).fetch_optional(db).await?;
    Ok(there.is_some())
}

fn back(address: &str, mut told: Vec<(&'static str, String)>, state: Option<&str>) -> String {
    if let Some(state) = state.filter(|state| !state.is_empty()) {
        told.push(("state", state.into()));
    }
    with_query(address, &told)
}

fn found(address: String) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, address)]).into_response()
}

/// Sends the browser to the page where somebody agrees.
pub async fn authorize(
    State(auth): Shared,
    device: Device,
    Query(asked): Query<HashMap<String, String>>,
) -> Result<Response, AuthError> {
    let given = |name: &str| asked.get(name).map_or("", String::as_str);
    for name in ["client_id", "redirect_uri"] {
        if given(name).is_empty() {
            return Err(AuthError::invalid(format!("{name} is required")));
        }
    }
    let mut db = auth.pool.acquire().await?;
    let app = App::by_id(&mut db, given("client_id")).await?.ok_or_else(|| {
        let status = StatusCode::BAD_REQUEST;
        AuthError::new(status, "oauth_client_not_found", "invalid client_id")
    })?;
    let address = given("redirect_uri");
    if !app.returns_to(address) {
        return Err(AuthError::invalid("invalid redirect_uri"));
    }
    // From here on it is told itself what is wrong.
    let state = given("state");
    let refuse = |error: &str, problem: &str| {
        let told = vec![("error", error.to_owned()), ("error_description", problem.to_owned())];
        Ok(found(back(address, told, Some(state))))
    };
    let scope = Some(given("scope").trim()).filter(|scope| !scope.is_empty()).unwrap_or("email");
    if let Err(problem) = auth.may_ask(&asked, scope) {
        return refuse("invalid_request", &problem);
    }
    // Anybody may ask, and from here on a row is kept.
    super::within(&auth.authorizations, device.address)?;
    // Nobody else clears away what never came to anything.
    sqlx::query(clear!("status = 'pending'")).execute(&mut *db).await?;
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let id: [u8; 32] = rand::rng().random();
    let id: String = id.iter().map(|byte| LETTERS[usize::from(byte % 32)] as char).collect();
    let made = sqlx::query(
        "insert into auth.oauth_authorizations (id, authorization_id, client_id, redirect_uri, scope, state,
           resource, code_challenge, code_challenge_method, nonce, expires_at)
         values (gen_random_uuid(), $1, $2, $3, $4, nullif($5, ''), nullif($6, ''), $7,
           lower($8)::auth.code_challenge_method, nullif($9, ''), now() + make_interval(secs => $10))",
    )
    .bind(&id)
    .bind(app.id)
    .bind(address)
    .bind(scope)
    .bind(state)
    .bind(given("resource"))
    .bind(given("code_challenge"))
    .bind(given("code_challenge_method"))
    .bind(given("nonce"))
    .bind(f64::from(auth.rules.oauth_server.ttl))
    .execute(&mut *db)
    .await;
    if let Err(problem) = made {
        // Longer than there is room for, most likely.
        tracing::warn!(%problem, "no authorization");
        return refuse("server_error", "error creating authorization");
    }
    let path = auth.rules.oauth_server.path.trim_start_matches('/');
    let page = format!("{}/{path}", auth.site_url.trim_end_matches('/'));
    Ok(found(with_query(&page, &[("authorization_id", id)])))
}

impl Auth {
    /// What an application may not ask for.
    fn may_ask(&self, asked: &HashMap<String, String>, scope: &str) -> Result<(), String> {
        let given = |name: &str| asked.get(name).map_or("", String::as_str);
        if !["", "code"].contains(&given("response_type")) {
            return Err("only response_type=code is supported".into());
        }
        for scope in scope.split_whitespace() {
            if !SCOPES.contains(&scope) {
                return Err(format!("unsupported scope: {scope}"));
            }
            if scope == OPENID && self.jwt.algorithms().is_empty() {
                return Err("openid needs a signing key, which this server does not have".into());
            }
        }
        let kept = ["state", "nonce", "resource", "scope"].map(|name| given(name).len());
        if kept.iter().sum::<usize>() > MOST {
            return Err(format!(
                "state, nonce, resource and scope cannot exceed {MOST} bytes together"
            ));
        }
        let resource = given("resource");
        if !resource.is_empty()
            && !Url::parse(resource)
                .is_ok_and(|url| url.query().is_none() && url.fragment().is_none())
        {
            return Err("resource must be an absolute URI without query and fragment".into());
        }
        let (challenge, method) = (given("code_challenge"), given("code_challenge_method"));
        if challenge.is_empty() || method.is_empty() {
            return Err("PKCE flow requires both code_challenge and code_challenge_method".into());
        }
        if !["s256", "plain"].contains(&method.to_lowercase().as_str()) {
            return Err("code_challenge_method must be 'S256' or 'plain'".into());
        }
        if !(43..=128).contains(&challenge.len()) {
            return Err("code_challenge must be between 43 and 128 characters".into());
        }
        Ok(())
    }

    /// Whether a page may show somebody what an application asks for, and take their answer. Without an `Origin` it is
    /// no page.
    fn asks_from_our_page(&self, headers: &HeaderMap) -> Result<(), AuthError> {
        let origin = headers.get(header::ORIGIN);
        let ours = |origin: &header::HeaderValue| {
            origin.to_str().is_ok_and(|origin| self.allowed(origin).is_some())
        };
        let refused = || AuthError::invalid("unauthorized request origin");
        origin.is_none_or(ours).then_some(()).ok_or_else(refused)
    }
}

/// What an application asks for, or where to go at once if its user has agreed to as much before.
pub async fn details(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    auth.asks_from_our_page(&headers)?;
    let mut tx = auth.pool.begin().await?;
    let asked = Asked::pending(&mut tx, &signed_in, &id).await?;
    let user = signed_in.user;
    match asked.user_id {
        Some(whose) if whose == user.id => {}
        Some(_) => return Err(gone()),
        None => {
            // Whoever looks first is who it asks.
            sqlx::query("update auth.oauth_authorizations set user_id = $2 where id = $1")
                .bind(asked.id)
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            let agreed: Option<String> = sqlx::query_scalar(
                "select scopes from auth.oauth_consents
                 where user_id = $1 and client_id = $2 and revoked_at is null",
            )
            .bind(user.id)
            .bind(asked.client_id)
            .fetch_optional(&mut *tx)
            .await?;
            let covers = |agreed: String| {
                let agreed: Vec<&str> = agreed.split_whitespace().collect();
                asked.scope.split_whitespace().all(|scope| agreed.contains(&scope))
            };
            // Anything on somebody's computer or phone may listen at the other addresses, and say it is this one.
            let sure = asked.redirect_uri.starts_with("https:");
            if sure && agreed.is_some_and(covers) {
                let address = asked.approve(&mut tx).await?;
                tx.commit().await?;
                return Ok(Json(json!({ "redirect_url": address })).into_response());
            }
        }
    }
    let app = App::by_id(&mut tx, &asked.client_id.to_string()).await?.ok_or_else(gone)?;
    tx.commit().await?;
    let details = json!({
        "authorization_id": id, "redirect_uri": asked.redirect_uri, "scope": asked.scope,
        "client": app.introduction(),
        "user": whole(json!({ "id": user.id, "email": user.email })),
    });
    Ok(Json(details).into_response())
}

pub async fn decide(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(id): Path<String>,
    headers: HeaderMap,
    Input(body): Input,
) -> Result<Response, AuthError> {
    auth.asks_from_our_page(&headers)?;
    let approves = match body["action"].as_str() {
        Some("approve") => true,
        Some("deny") => false,
        _ => return Err(AuthError::invalid("action must be 'approve' or 'deny'")),
    };
    let mut tx = auth.pool.begin().await?;
    let asked = Asked::pending(&mut tx, &signed_in, &id).await?;
    let user = signed_in.user;
    if asked.user_id != Some(user.id) {
        return Err(gone());
    }
    let address = if approves {
        sqlx::query(
            "insert into auth.oauth_consents (id, user_id, client_id, scopes) values (gen_random_uuid(), $1, $2, $3)
             on conflict (user_id, client_id) do update
               set scopes = excluded.scopes, granted_at = now(), revoked_at = null",
        )
        .bind(user.id)
        .bind(asked.client_id)
        .bind(asked.scope.split_whitespace().collect::<Vec<_>>().join(" "))
        .execute(&mut *tx)
        .await?;
        asked.approve(&mut tx).await?
    } else {
        let denied = "update auth.oauth_authorizations set status = 'denied' where id = $1";
        sqlx::query(denied).bind(asked.id).execute(&mut *tx).await?;
        asked.back(vec![
            ("error", "access_denied".into()),
            ("error_description", "User denied the request".into()),
        ])
    };
    tx.commit().await?;
    Ok(Json(json!({ "redirect_url": address })).into_response())
}

/// The applications somebody let in.
pub async fn grants(
    State(auth): Shared,
    SignedIn { user, .. }: SignedIn,
) -> Result<Response, AuthError> {
    let mut db = auth.pool.acquire().await?;
    let agreed: Vec<(Uuid, String, DateTime<Utc>)> = sqlx::query_as(
        "select client_id, scopes, granted_at from auth.oauth_consents
         where user_id = $1 and revoked_at is null order by granted_at desc",
    )
    .bind(user.id)
    .fetch_all(&mut *db)
    .await?;
    let mut grants = vec![];
    for (app, scopes, since) in agreed {
        if let Some(app) = App::by_id(&mut db, &app.to_string()).await? {
            let scopes: Vec<&str> = scopes.split_whitespace().collect();
            grants.push(json!({
                "client": app.introduction(), "scopes": scopes, "granted_at": since,
            }));
        }
    }
    Ok(Json(grants).into_response())
}

/// Shuts one of them out, at once.
pub async fn revoke(
    State(auth): Shared,
    SignedIn { user, .. }: SignedIn,
    Query(asked): Query<HashMap<String, String>>,
) -> Result<Response, AuthError> {
    let app = asked.get("client_id").filter(|id| !id.is_empty());
    let app = app.ok_or_else(|| AuthError::invalid("client_id query parameter is required"))?;
    let app: Uuid = app.parse().map_err(|_| AuthError::invalid("invalid client_id format"))?;
    let mut tx = auth.pool.begin().await?;
    user.hold(&mut tx).await?;
    let revoked = sqlx::query(
        "update auth.oauth_consents set revoked_at = now()
         where user_id = $1 and client_id = $2 and revoked_at is null",
    )
    .bind(user.id)
    .bind(app)
    .execute(&mut *tx)
    .await?;
    if revoked.rows_affected() == 0 {
        let message = "No active grant found for this client";
        let status = StatusCode::NOT_FOUND;
        return Err(AuthError::new(status, "oauth_consent_not_found", message));
    }
    sqlx::query(
        "with codes as (delete from auth.oauth_authorizations where user_id = $1 and client_id = $2)
         delete from auth.sessions where user_id = $1 and oauth_client_id = $2",
    )
    .bind(user.id)
    .bind(app)
    .execute(&mut *tx)
    .await?;
    let traits = json!({ "oauth_client_id": app, "action": "revoke_oauth_grant" });
    auth.note(&mut tx, Actor::User(&user), "token_revoked", traits).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A code as it was asked for: its row, whether its time is up, and what must fit it.
#[derive(sqlx::FromRow)]
struct Code {
    id: Uuid,
    client_id: Uuid,
    user_id: Uuid,
    redirect_uri: String,
    scope: String,
    resource: String,
    nonce: Option<String>,
    challenge: String,
    hashing: String,
    over: bool,
}

/// Trades a code or a refresh token for the next tokens. An application's server asks for all of its users from one
/// address, and neither can be guessed, so attempts are not counted.
pub async fn token(
    State(auth): Shared,
    mut device: Device,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AuthError> {
    let unread = || AuthError::oauth("invalid_request", "Invalid JSON body");
    let kind = headers.get(header::CONTENT_TYPE).and_then(|kind| kind.to_str().ok());
    let given: HashMap<String, String> = if kind.is_some_and(|kind| kind.contains("json")) {
        let body: Value = serde_json::from_slice(&body).map_err(|_| unread())?;
        let fields = body.as_object().ok_or_else(unread)?;
        let text = |(name, value): (&String, &Value)| Some((name.clone(), value.as_str()?.into()));
        fields.iter().filter_map(text).collect()
    } else {
        url::form_urlencoded::parse(&body).into_owned().collect()
    };
    let field = |name: &str| given.get(name).map_or("", String::as_str);
    let app = auth.application(&headers, field("client_id"), field("client_secret")).await?;
    let grant = field("grant_type");
    if grant.is_empty() {
        return Err(AuthError::oauth("invalid_request", "grant_type is required"));
    }
    if !app.may(grant) {
        let message = format!("Client is not allowed to use grant type: {grant}");
        return Err(AuthError::oauth("unsupported_grant_type", message));
    }
    device.tenant = Some(Tenant { app: app.id, scopes: String::new() });
    let mut id_token = None;
    let issued = if grant == "refresh_token" {
        let token = field("refresh_token");
        if token.is_empty() {
            let message = "refresh_token is required for refresh_token grant";
            return Err(AuthError::oauth("invalid_request", message));
        }
        auth.refresh(token, &device).await?
    } else {
        let code = auth.code_of(&app, &given).await?;
        device.tenant = Some(Tenant { app: app.id, scopes: code.scope.clone() });
        let issued = auth.settle(&device, || auth.open_for(&code, &device)).await?;
        if code.scope.split_whitespace().any(|scope| scope == OPENID) {
            id_token = auth.id_token(&issued.user, &code);
        }
        issued
    };
    let mut told = json!({
        "access_token": issued.access_token, "token_type": "bearer", "expires_in": issued.expires_in,
        "refresh_token": issued.refresh_token,
    });
    if let Some(token) = id_token {
        told["id_token"] = json!(token);
    }
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(told)).into_response())
}

impl Auth {
    /// The application that shows who it is.
    async fn application(
        &self,
        headers: &HeaderMap,
        id: &str,
        secret: &str,
    ) -> Result<App, AuthError> {
        let refused = |problem: &str| {
            let message = format!("Invalid client credentials: {problem}");
            AuthError::new(StatusCode::BAD_REQUEST, "invalid_credentials", message)
        };
        let basic = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok());
        let basic = basic.and_then(|value| value.strip_prefix("Basic "));
        let decoded = match basic {
            Some(basic) => {
                let read = STANDARD.decode(basic).ok();
                let read = read.and_then(|bytes| String::from_utf8(bytes).ok());
                Some(read.ok_or_else(|| refused("invalid basic auth encoding"))?)
            }
            None => None,
        };
        let (id, secret, method) = match &decoded {
            Some(both) => {
                let both =
                    both.split_once(':').ok_or_else(|| refused("invalid basic auth format"))?;
                (both.0, both.1, METHODS[0])
            }
            None if secret.is_empty() => (id, secret, METHODS[2]),
            None => (id, secret, METHODS[1]),
        };
        if id.is_empty() {
            return Err(refused("client_id is required"));
        }
        let app = App::by_id(&mut *self.pool.acquire().await?, id).await?;
        let app = app.ok_or_else(|| {
            let message = "Invalid client credentials";
            AuthError::new(StatusCode::BAD_REQUEST, "invalid_credentials", message)
        })?;
        app.admits(method, secret).map_err(|message| {
            AuthError::new(StatusCode::BAD_REQUEST, "invalid_credentials", message)
        })?;
        Ok(app)
    }

    /// The code an application brings, if everything about it is as it was when it asked.
    async fn code_of(&self, app: &App, given: &HashMap<String, String>) -> Result<Code, AuthError> {
        let field = |name: &str| given.get(name).map_or("", String::as_str);
        if field("code").is_empty() {
            let message = "code is required for authorization_code grant";
            return Err(AuthError::oauth("invalid_request", message));
        }
        let refused = |message: &str| AuthError::oauth("invalid_grant", message);
        let code: Option<Code> = sqlx::query_as(
            "select id, client_id, user_id, redirect_uri, scope, coalesce(resource, '') as resource, nonce,
               code_challenge as challenge, code_challenge_method::text as hashing, expires_at <= now() as over
             from auth.oauth_authorizations
             where authorization_code = $1 and status = 'approved' and user_id is not null",
        )
        .bind(field("code"))
        .fetch_optional(&self.pool)
        .await?;
        let code = code.ok_or_else(|| refused("Invalid authorization code"))?;
        if code.over {
            return Err(refused("Authorization code has expired"));
        }
        if code.client_id != app.id {
            return Err(refused("Authorization code was not issued for this client"));
        }
        if !["", code.resource.as_str()].contains(&field("resource")) {
            return Err(refused(
                "Authorization code resource does not match the resource parameter",
            ));
        }
        if !["", code.redirect_uri.as_str()].contains(&field("redirect_uri")) {
            return Err(refused("Invalid redirect_uri"));
        }
        if !pkce::fits(&code.hashing, &code.challenge, field("code_verifier")) {
            return Err(refused(
                "PKCE verification failed: code challenge does not match previously saved code verifier",
            ));
        }
        Ok(code)
    }

    async fn open_for(
        &self,
        code: &Code,
        device: &Device,
    ) -> Result<(Transaction<'static, Postgres>, Issued), AuthError> {
        let refused = |message: &str| AuthError::oauth("invalid_grant", message);
        let mut tx = self.pool.begin().await?;
        // Before the code, in the order of whatever ends it.
        let user = "select from auth.users where id = $1 for no key update";
        sqlx::query(user).bind(code.user_id).execute(&mut *tx).await?;
        if !hold_app(&mut tx, code.client_id).await? {
            return Err(refused("Invalid authorization code"));
        }
        let spent = sqlx::query("delete from auth.oauth_authorizations where id = $1");
        if spent.bind(code.id).execute(&mut *tx).await?.rows_affected() == 0 {
            return Err(refused("Invalid authorization code"));
        }
        let user = User::by_id(&mut tx, code.user_id).await?;
        let user = user.ok_or_else(|| refused("User not found for authorization code"))?;
        if user.is_banned() {
            return Err(AuthError::oauth("access_denied", banned().message));
        }
        let traits = json!({
            "provider_type": "oauth_provider_authorization_code", "client_id": code.client_id,
        });
        self.note(&mut tx, Actor::User(&user), "login", traits).await?;
        let issued = self.open_session(&mut tx, &user, METHOD, device).await?;
        Ok((tx, issued))
    }

    /// Who somebody is, for the application alone.
    fn id_token(&self, user: &User, code: &Code) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut claims = json!({
            "iss": self.issuer, "sub": user.id, "aud": [code.client_id], "client_id": code.client_id,
            "iat": now, "exp": now + 3600, "auth_time": now,
            "email_verified": false, "phone_number_verified": false,
        });
        if let Some(nonce) = &code.nonce {
            claims["nonce"] = json!(nonce);
        }
        for scope in code.scope.split_whitespace() {
            let more = match scope {
                "email" => json!({
                    "email": user.email, "email_verified": user.email_confirmed_at.is_some(),
                }),
                "phone" => json!({
                    "phone_number": user.phone,
                    "phone_number_verified": user.phone_confirmed_at.is_some(),
                }),
                "profile" => profile(user),
                _ => continue,
            };
            for (name, value) in whole(more).as_object().into_iter().flatten() {
                claims[name] = value.clone();
            }
        }
        self.jwt.sign_identity(&claims)
    }
}

fn profile(user: &User) -> Value {
    let known = |names: &[&str]| {
        let texts = names.iter().filter_map(|name| user.user_metadata[*name].as_str());
        texts.into_iter().find(|text| !text.is_empty()).map(str::to_owned)
    };
    json!({
        "name": known(&["name"]).unwrap_or_else(|| user.email.clone()),
        "picture": known(&["picture", "avatar_url"]),
        "preferred_username": known(&["preferred_username", "username"]),
        "updated_at": user.updated_at.map(|at| at.timestamp()),
    })
}

/// As much about somebody as they agreed to.
pub async fn userinfo(
    State(_): Shared,
    AnyoneSignedIn { user, tenant, .. }: AnyoneSignedIn,
) -> Response {
    let scopes = tenant.map(|tenant| tenant.scopes).unwrap_or_default();
    let mut told = json!({ "sub": user.id });
    for scope in scopes.split_whitespace() {
        let more = match scope {
            "email" => json!({
                "email": user.email,
                "email_verified": user.email_confirmed_at.map(|_| true),
            }),
            "phone" => json!({
                "phone": user.phone,
                "phone_verified": user.phone_confirmed_at.map(|_| true),
            }),
            "profile" => {
                let mut more = profile(&user);
                more["user_metadata"] = user.user_metadata.clone();
                more
            }
            _ => continue,
        };
        for (name, value) in whole(more).as_object().into_iter().flatten() {
            told[name] = value.clone();
        }
    }
    Json(told).into_response()
}

impl Auth {
    /// What an application needs to know to sign people in here, as OpenID Connect and RFC 8414 have it.
    pub fn description(&self) -> Value {
        let issuer = &self.issuer;
        let signs = self.jwt.algorithms();
        let scopes: Vec<&str> =
            SCOPES.into_iter().filter(|scope| *scope != OPENID || !signs.is_empty()).collect();
        let mut described = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
            "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
            "scopes_supported": scopes,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": GRANTS,
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": signs,
            "token_endpoint_auth_methods_supported": METHODS,
            "claims_supported": [
                "sub", "aud", "iss", "exp", "iat", "auth_time", "nonce", "email", "email_verified", "phone_number",
                "phone_number_verified", "name", "picture", "preferred_username", "updated_at",
            ],
            "code_challenge_methods_supported": ["S256", "plain"],
        });
        if self.limits.register.is_some() {
            described["registration_endpoint"] = json!(format!("{issuer}/oauth/clients/register"));
        }
        described
    }
}

pub async fn description(State(auth): Shared) -> Response {
    ([(header::CACHE_CONTROL, "public, max-age=600")], Json(auth.description())).into_response()
}
