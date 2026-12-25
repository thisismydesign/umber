//! One-time tokens: made by an administrator or for a mail, opened as a link, a code or a hash.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha224};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::AuthError;
use super::sessions::{Device, Issued, Method, banned};
use super::users::{NewUser, User, address};
use super::{Admin, Auth, Input, Shared};
use crate::client::Session;

const CONFIRMATION: &str = "confirmation_token";
const RECOVERY: &str = "recovery_token";

/// The kinds of stored token a verification type may open.
fn opened_by(kind: &str) -> Result<&'static [&'static str], AuthError> {
    match kind {
        "signup" | "invite" => Ok(&[CONFIRMATION]),
        "magiclink" | "recovery" => Ok(&[RECOVERY]),
        "email" => Ok(&[CONFIRMATION, RECOVERY]),
        "email_change" => Err(AuthError::unsupported("Changing an address")),
        "sms" | "phone_change" => Err(AuthError::unsupported("Signing in by phone")),
        _ => Err(AuthError::invalid("Invalid email verification type")),
    }
}

/// As GoTrue stores it; the code alone is guessable, the hash is not.
fn hash(email: &str, code: &str) -> String {
    let digest = Sha224::new().chain_update(email).chain_update(code).finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Default, Deserialize)]
pub struct Wanted {
    redirect_to: Option<String>,
}

/// Where a mail's link leads in the end: where the request asks, else the page it came from, else the web app.
pub struct ReturnTo(pub String);

impl FromRequestParts<Arc<Auth>> for ReturnTo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        auth: &Arc<Auth>,
    ) -> Result<Self, Self::Rejection> {
        let query = Query::<Wanted>::try_from_uri(&parts.uri).unwrap_or_default();
        let page = parts.headers.get(header::REFERER).and_then(|page| page.to_str().ok());
        let wanted = query.redirect_to.as_deref().into_iter().chain(page);
        let address = wanted.filter_map(|wanted| auth.allowed(wanted)).next();
        Ok(Self(address.unwrap_or_else(|| auth.site_url.clone())))
    }
}

/// A token in the three forms it can be opened by. Only its hash is stored.
pub struct Token {
    kind: &'static str,
    pub code: String,
    pub hash: String,
    pub link: String,
}

impl Token {
    /// Replaces the user's last token of the same kind.
    pub async fn store(&self, db: &mut PgConnection, user: &User) -> Result<(), sqlx::Error> {
        let stored =
            if ["signup", "invite"].contains(&self.kind) { CONFIRMATION } else { RECOVERY };
        // Where GoTrue looks for when a token was made, and for a code that is typed.
        sqlx::query(
            "update auth.users set
               confirmation_sent_at = case when $2 = 'confirmation_token' then now() else confirmation_sent_at end,
               confirmation_token = case when $2 = 'confirmation_token' then $4 else confirmation_token end,
               recovery_sent_at = case when $2 = 'recovery_token' then now() else recovery_sent_at end,
               recovery_token = case when $2 = 'recovery_token' then $4 else recovery_token end,
               invited_at = case when $3 then now() else invited_at end
             where id = $1",
        )
        .bind(user.id)
        .bind(stored)
        .bind(self.kind == "invite")
        .bind(&self.hash)
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "insert into auth.one_time_tokens
               (id, user_id, token_type, token_hash, relates_to, created_at, updated_at)
             values (gen_random_uuid(), $1, $2::auth.one_time_token_type, $3, $4,
               now() at time zone 'utc', now() at time zone 'utc')
             on conflict (user_id, token_type) do update set
               token_hash = excluded.token_hash, relates_to = excluded.relates_to,
               created_at = excluded.created_at, updated_at = excluded.updated_at",
        )
        .bind(user.id)
        .bind(stored)
        .bind(&self.hash)
        .bind(user.email.as_deref().unwrap_or_default())
        .execute(db)
        .await?;
        Ok(())
    }
}

pub async fn generate(
    State(auth): Shared,
    _: Admin,
    Query(query): Query<Wanted>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let kind = body["type"].as_str().unwrap_or_default();
    if kind.starts_with("email_change") {
        return Err(AuthError::unsupported("Changing an address"));
    }
    let known = ["magiclink", "recovery", "signup", "invite"];
    let kind = known.into_iter().find(|known| *known == kind).ok_or_else(|| {
        AuthError::invalid(format!("Invalid email action link type requested: {kind}"))
    })?;
    if body["email"].as_str().is_none_or(str::is_empty) {
        return Err(AuthError::invalid("An email address is required"));
    }
    let email = address(&body["email"])?;
    let password = body["password"].as_str().filter(|password| !password.is_empty());
    let hash_of_password = match (kind, password) {
        ("signup", None) => {
            return Err(AuthError::invalid("Signup requires a valid password"));
        }
        ("signup", Some(password)) => {
            auth.passwords.check(password)?;
            Some(auth.passwords.hash(password).await)
        }
        _ => None,
    };

    let mut tx = auth.pool.begin().await?;
    let known = User::by_email(&mut tx, &email).await?;
    let (user, kind) = match (known, kind) {
        (None, "recovery") => {
            let message = "User with this email not found";
            return Err(AuthError { message: message.into(), ..AuthError::no_user() });
        }
        (Some(user), "signup" | "invite") if user.email_confirmed_at.is_some() => {
            return Err(AuthError::email_exists());
        }
        (Some(user), _) => (user, kind),
        (None, _) => {
            let new = NewUser {
                email: &email,
                password_hash: hash_of_password.as_deref(),
                user_metadata: body["data"].as_object(),
                ..NewUser::default()
            };
            // Someone new cannot have a link to sign in with, so it becomes one to sign up with.
            let kind = if kind == "magiclink" { "signup" } else { kind };
            (new.create(&mut tx).await?, kind)
        }
    };
    let wanted = query.redirect_to.as_deref().or(body["redirect_to"].as_str());
    let return_to = wanted.and_then(|wanted| auth.allowed(wanted));
    let return_to = return_to.unwrap_or_else(|| auth.site_url.clone());
    let token = auth.new_token(&user, kind, &return_to);
    token.store(&mut tx, &user).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;

    let mut answer = json!(user);
    answer["action_link"] = json!(token.link);
    answer["email_otp"] = json!(token.code);
    answer["hashed_token"] = json!(token.hash);
    answer["verification_type"] = json!(kind);
    answer["redirect_to"] = json!(return_to);
    Ok(Json(answer).into_response())
}

impl Auth {
    /// Good for nothing until it is stored.
    pub fn new_token(&self, user: &User, kind: &'static str, return_to: &str) -> Token {
        let digits = self.otp_length;
        let code = rand::rng().random_range(0..10_u64.pow(digits));
        let code = format!("{code:0width$}", width = digits as usize);
        let hash = hash(user.email.as_deref().unwrap_or_default(), &code);
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("token", hash.as_str()), ("type", kind), ("redirect_to", return_to)])
            .finish();
        Token { kind, link: format!("{}/verify?{query}", self.issuer), code, hash }
    }

    /// Opens a session for whoever a token was made for, and spends every token they have.
    async fn open(
        &self,
        kind: &str,
        hash: &str,
        device: &Device,
    ) -> Result<Option<Issued>, AuthError> {
        let mut tx = self.pool.begin().await?;
        // Before any token, here and wherever tokens change, so that two at once take turns. Rows that refer to the
        // user do not wait for this, nor this for them.
        sqlx::query(
            "select from auth.users where id in
               (select user_id from auth.one_time_tokens where token_hash = $1) for no key update",
        )
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        let opened: Option<(Uuid, bool)> = sqlx::query_as(
            "delete from auth.one_time_tokens
             where token_hash = $1 and token_type::text = any($2)
               and created_at > (now() at time zone 'utc') - make_interval(secs => $3)
             returning user_id, token_type = 'confirmation_token'",
        )
        .bind(hash)
        .bind(opened_by(kind)?)
        .bind(f64::from(self.otp_expiry))
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user, confirms)) = opened else { return Ok(None) };
        let user = User::by_id(&mut tx, user).await?.ok_or_else(AuthError::no_user)?;
        if user.is_banned() {
            return Err(AuthError { status: StatusCode::FORBIDDEN, ..banned() });
        }
        user.forget_tokens(&mut tx).await?;
        // Having the token shows the address is theirs.
        user.confirm_email(&mut tx).await?;
        if confirms {
            sqlx::query(
                "update auth.identities set updated_at = now(),
                   identity_data = identity_data || '{\"email_verified\": true}'
                 where user_id = $1 and provider = 'email'",
            )
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        }
        let issued = self.open_session(&mut tx, &user, Method::OneTimeToken, device).await?;
        tx.commit().await?;
        Ok(Some(issued))
    }

    /// A session for a user this process vouches for. Spends no token, so it disturbs none that is out.
    pub async fn mint(&self, email: &str) -> Result<Session, AuthError> {
        let mut tx = self.pool.begin().await?;
        let user = User::by_email(&mut tx, &email.trim().to_lowercase()).await?;
        let user = user.ok_or_else(AuthError::no_user)?;
        user.confirm_email(&mut tx).await?;
        let device = Device::default();
        let issued = self.open_session(&mut tx, &user, Method::OneTimeToken, &device).await?;
        tx.commit().await?;
        let Issued { access_token, refresh_token, expires_at, .. } = issued;
        Ok(Session { access_token, refresh_token, expires_at })
    }

    /// The address as a link may return to it, if it may.
    fn allowed(&self, wanted: &str) -> Option<String> {
        let site = &self.site_url;
        let same_site =
            |url: &url::Url| url::Url::parse(site).is_ok_and(|site| site.origin() == url.origin());
        let listed = |url: &str| {
            self.redirect_urls.iter().any(|allowed| match allowed.split_once('*') {
                Some((prefix, _)) => url.starts_with(prefix),
                None => url == allowed,
            })
        };
        if wanted == site {
            return Some(site.clone());
        }
        let url = url::Url::parse(wanted).ok()?;
        let clean = url.username().is_empty() && url.password().is_none();
        (clean && (same_site(&url) || listed(url.as_str()))).then(|| {
            let mut url = url;
            // The answer goes there.
            url.set_fragment(None);
            url.into()
        })
    }
}

const BAD_LINK: &str = "Email link is invalid or has expired";

fn expired(message: &str) -> AuthError {
    AuthError::new(StatusCode::FORBIDDEN, "otp_expired", message)
}

pub async fn verify(
    State(auth): Shared,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let text = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
    let kind =
        text("type").ok_or_else(|| AuthError::invalid("Verify requires a verification type"))?;
    opened_by(kind)?;
    auth.limit(device.address)?;
    let (hash, problem) = match (text("token_hash"), text("token"), &body["email"]) {
        (Some(hash), _, _) => (hash.to_owned(), BAD_LINK),
        (None, Some(code), email @ Value::String(_)) => {
            (hash(&address(email)?, code), "Token has expired or is invalid")
        }
        (None, Some(_), _) => {
            let message = "Only an email address or phone number should be provided on verify";
            return Err(AuthError::invalid(message));
        }
        (None, None, _) => {
            let message = "Verify requires either a token or a token hash";
            return Err(AuthError::invalid(message));
        }
    };
    let issued = auth.open(kind, &hash, &device).await?.ok_or_else(|| expired(problem))?;
    Ok(auth.answer(&issued))
}

#[derive(Deserialize)]
pub struct Followed {
    token: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    redirect_to: Option<String>,
}

/// A link opened in a browser; the answer travels in the fragment, which no server on the way sees.
pub async fn follow(
    State(auth): Shared,
    Query(link): Query<Followed>,
    device: Device,
) -> Result<Response, AuthError> {
    auth.limit(device.address)?;
    let given = |text: Option<String>| text.filter(|text| !text.is_empty());
    let (Some(kind), Some(token)) = (given(link.kind), given(link.token)) else {
        return Err(AuthError::invalid("Verify requires a verification type and a token"));
    };
    let opened = auth.open(&kind, &token, &device).await;
    let answer = match opened.and_then(|issued| issued.ok_or_else(|| expired(BAD_LINK))) {
        Ok(issued) => vec![
            ("access_token", issued.access_token),
            ("expires_at", issued.expires_at.to_string()),
            ("expires_in", auth.jwt_expiry.to_string()),
            ("refresh_token", issued.refresh_token),
            ("sb", String::new()),
            ("token_type", "bearer".into()),
            ("type", kind),
        ],
        Err(error) => vec![
            ("error", error.oauth().into()),
            ("error_code", error.code.into()),
            ("error_description", error.message),
            ("sb", String::new()),
        ],
    };
    let fragment =
        url::form_urlencoded::Serializer::new(String::new()).extend_pairs(answer).finish();
    let address = link.redirect_to.and_then(|wanted| auth.allowed(&wanted));
    let location = format!("{}#{fragment}", address.as_ref().unwrap_or(&auth.site_url));
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
}
