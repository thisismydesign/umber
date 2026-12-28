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
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::notices::Notice;
use super::oauth::in_fragment;
use super::pkce::{self, PREFIX};
use super::sessions::{Device, Ending, Issued, OTP, banned};
use super::sms;
use super::users::{NewUser, User, address};
use super::{Admin, Auth, Input, Shared};
use crate::client::Session;

const CONFIRMATION: &str = "confirmation_token";
const RECOVERY: &str = "recovery_token";
const CURRENT: &str = "email_change_token_current";
const NEW: &str = "email_change_token_new";
const REAUTHENTICATION: &str = "reauthentication_token";

/// The kinds of stored token a verification type may open.
fn opened_by(kind: &str) -> Result<&'static [&'static str], AuthError> {
    match kind {
        "signup" | "invite" => Ok(&[CONFIRMATION]),
        "magiclink" | "recovery" => Ok(&[RECOVERY]),
        "email" => Ok(&[CONFIRMATION, RECOVERY]),
        "email_change" => Ok(&[CURRENT, NEW]),
        _ => Err(AuthError::invalid("Invalid email verification type")),
    }
}

/// What a kind of token is stored as, and the statement that notes it where GoTrue looks for when a token was made and
/// for a code that is typed.
fn stored_as(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "signup" => (
            CONFIRMATION,
            "update auth.users set confirmation_token = $2, confirmation_sent_at = now() where id = $1",
        ),
        "invite" => (
            CONFIRMATION,
            "update auth.users set confirmation_token = $2, confirmation_sent_at = now(),
               invited_at = now() where id = $1",
        ),
        "sms" => stored_as("signup"),
        "phone_change" => (
            "phone_change_token",
            "update auth.users set phone_change_token = $2, phone_change_sent_at = now() where id = $1",
        ),
        "email_change_current" => {
            (CURRENT, "update auth.users set email_change_token_current = $2 where id = $1")
        }
        "email_change_new" => {
            (NEW, "update auth.users set email_change_token_new = $2 where id = $1")
        }
        "reauthentication" => (
            REAUTHENTICATION,
            "update auth.users set reauthentication_token = $2, reauthentication_sent_at = now()
             where id = $1",
        ),
        _ => (
            RECOVERY,
            "update auth.users set recovery_token = $2, recovery_sent_at = now() where id = $1",
        ),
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
        let header = parts.headers.get("redirect_to").and_then(|it| it.to_str().ok());
        let wanted = header.into_iter().chain(query.redirect_to.as_deref()).chain(page);
        let address = wanted.filter_map(|wanted| auth.allowed(wanted)).next();
        Ok(Self(address.unwrap_or_else(|| auth.site_url.clone())))
    }
}

/// A token in the three forms it can be opened by. Only its hash is stored.
pub struct Token {
    kind: &'static str,
    address: String,
    pub code: String,
    pub hash: String,
    pub link: String,
}

impl Token {
    /// One that was sent to a phone, which opens no link.
    pub fn texted(phone: &str, kind: &'static str, code: &str) -> Self {
        let link = String::new();
        Self { kind, address: phone.into(), code: code.into(), hash: hash(phone, code), link }
    }

    /// Replaces the user's last token of the same kind.
    pub async fn store(&self, db: &mut PgConnection, user: Uuid) -> Result<(), sqlx::Error> {
        let (stored, note) = stored_as(self.kind);
        sqlx::query(note).bind(user).bind(&self.hash).execute(&mut *db).await?;
        sqlx::query(
            "insert into auth.one_time_tokens
               (id, user_id, token_type, token_hash, relates_to, created_at, updated_at)
             values (gen_random_uuid(), $1, $2::auth.one_time_token_type, $3, $4,
               now() at time zone 'utc', now() at time zone 'utc')
             on conflict (user_id, token_type) do update set
               token_hash = excluded.token_hash, relates_to = excluded.relates_to,
               created_at = excluded.created_at, updated_at = excluded.updated_at",
        )
        .bind(user)
        .bind(stored)
        .bind(&self.hash)
        .bind(&self.address)
        .execute(db)
        .await?;
        Ok(())
    }
}

pub async fn generate(
    State(auth): Shared,
    _: Admin,
    device: Device,
    Query(query): Query<Wanted>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let kind = body["type"].as_str().unwrap_or_default();
    let known =
        ["magiclink", "recovery", "signup", "invite", "email_change_current", "email_change_new"];
    let kind = known.into_iter().find(|known| *known == kind).ok_or_else(|| {
        AuthError::invalid(format!("Invalid email action link type requested: {kind}"))
    })?;
    if body["email"].as_str().is_none_or(str::is_empty) {
        return Err(AuthError::invalid("An email address is required"));
    }
    let email = address(&body["email"])?;
    let changes = kind.starts_with("email_change");
    let new_address = if changes { address(&body["new_email"])? } else { String::new() };
    if kind == "email_change_current" && !auth.double_confirms() {
        let message = "Enable secure email change to generate link for current email";
        return Err(AuthError::invalid(message));
    }
    let password = body["password"].as_str().filter(|password| !password.is_empty());
    let hash_of_password = match (kind, password) {
        ("signup", None) => {
            return Err(AuthError::invalid("Signup requires a valid password"));
        }
        ("signup", Some(password)) => {
            auth.passwords.check(password).await?;
            Some(auth.passwords.hash(password).await)
        }
        _ => None,
    };

    let new = NewUser {
        email: &email,
        password_hash: hash_of_password.as_deref(),
        user_metadata: body["data"].as_object(),
        ..NewUser::default()
    };
    let makes = ["magiclink", "signup", "invite"].contains(&kind);
    let new = if makes && auth.find(&email, &device).await?.is_none() {
        auth.admitted(new, &device).await?
    } else {
        new
    };
    let mut tx = auth.pool.begin().await?;
    let known = User::by_email(&mut tx, &email).await?;
    let known = known.filter(|user| user.is_of(device.audience()));
    let made = known.is_none();
    let (user, kind) = match (known, kind) {
        (None, "recovery" | "email_change_current" | "email_change_new") => {
            let message = "User with this email not found";
            return Err(AuthError { message: message.into(), ..AuthError::no_user() });
        }
        (Some(user), "signup" | "invite") if user.email_confirmed_at.is_some() => {
            return Err(AuthError::email_exists());
        }
        (Some(user), "signup") => {
            user.merge_metadata(&mut tx, None, body["data"].as_object()).await?;
            (user, kind)
        }
        (Some(user), _) => (user, kind),
        (None, _) => {
            // Someone new cannot have a link to sign in with, so it becomes one to sign up with.
            let kind = if kind == "magiclink" { "signup" } else { kind };
            (new.create(&mut tx).await?, kind)
        }
    };
    let wanted = query.redirect_to.as_deref().or(body["redirect_to"].as_str());
    let return_to = wanted.and_then(|wanted| auth.allowed(wanted));
    let return_to = return_to.unwrap_or_else(|| auth.site_url.clone());
    user.hold(&mut tx).await?;
    if changes {
        user.not_taken(&mut tx, &new_address).await?;
        user.begin_change(&mut tx, &new_address).await?;
    }
    let to = if kind == "email_change_new" { &new_address } else { &email };
    let token = auth.new_token(to, kind, false, &return_to);
    token.store(&mut tx, user.id).await?;
    let user = user.reload(&mut tx).await?;
    if ["magiclink", "recovery"].contains(&kind) {
        let action = "user_recovery_requested";
        auth.note(&mut tx, Actor::User(&user), action, Value::Null).await?;
    } else if kind == "invite" {
        let traits = json!({ "user_id": user.id, "user_email": user.email });
        auth.note(&mut tx, Actor::Admin, "user_invited", traits).await?;
    }
    tx.commit().await?;
    if made {
        auth.created(&user, &device).await?;
    }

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
    pub fn new_token(
        &self,
        address: &str,
        kind: &'static str,
        pkce: bool,
        return_to: &str,
    ) -> Token {
        let digits = self.otp_length;
        let code = rand::rng().random_range(0..10_u64.pow(digits));
        let code = format!("{code:0width$}", width = digits as usize);
        let hash = format!("{}{}", if pkce { PREFIX } else { "" }, hash(address, &code));
        let opens = if kind.starts_with("email_change") { "email_change" } else { kind };
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("token", hash.as_str()), ("type", opens), ("redirect_to", return_to)])
            .finish();
        let link = format!("{}/verify?{query}", self.issuer);
        Token { kind, address: address.into(), code, hash, link }
    }

    /// Spends the token with one of these hashes, and every other its user has unless it is half of a change of address.
    /// It has to be one of `audience`, if any is given.
    async fn open(
        &self,
        kind: &str,
        hashes: &[&str],
        audience: Option<&str>,
        device: &Device,
        pkce: bool,
    ) -> Result<Opened, AuthError> {
        let spend = || self.spend(kind, hashes, audience, device, pkce);
        let (opened, before) = self.settle(device, spend).await?;
        if kind == "email_change" && !before.email.is_empty() && !matches!(opened, Opened::Half) {
            let notice = Notice::Email { old: &before.email };
            let mut known = before.clone();
            known.email.clone_from(&before.new_email);
            let now = self.again(&before).await.unwrap_or(known);
            self.notify(&now, &before.email, notice, device).await;
        }
        Ok(opened)
    }

    /// Whose the token of a hash is, and what it is stored as. It works once.
    pub(super) async fn open_token(
        &self,
        db: &mut PgConnection,
        kind: &str,
        hashes: &[&str],
        audience: Option<&str>,
    ) -> Result<Option<(Uuid, String)>, AuthError> {
        // Before any token, here and wherever tokens change, so that two at once take turns. Rows that refer to the
        // user do not wait for this, nor this for them.
        sqlx::query(
            "select from auth.users where id in
               (select user_id from auth.one_time_tokens where token_hash = any($1)) for no key update",
        )
        .bind(hashes)
        .execute(&mut *db)
        .await?;
        let opened = sqlx::query_as(
            // Only one that was mailed, and to the address it speaks for: codes to a phone are kept beside them.
            "delete from auth.one_time_tokens t using auth.users u
             where t.user_id = u.id and token_hash = any($1) and token_type::text = any($2)
               and relates_to like '%@%' and relates_to = lower(case token_type
                 when 'email_change_token_new' then u.email_change else u.email end)
               and t.created_at > (now() at time zone 'utc') - make_interval(secs => $3)
               and ($4 is null or coalesce(u.aud, 'authenticated') = $4)
             returning t.user_id, token_type::text",
        );
        let opened = opened.bind(hashes).bind(opened_by(kind)?).bind(f64::from(self.otp_expiry));
        let opened = opened.bind(audience);
        Ok(opened.fetch_optional(db).await?)
    }

    /// Gives the user as they were, too.
    async fn spend(
        &self,
        kind: &str,
        hashes: &[&str],
        audience: Option<&str>,
        device: &Device,
        pkce: bool,
    ) -> Result<(Transaction<'static, Postgres>, (Opened, User)), AuthError> {
        let mut tx = self.pool.begin().await?;
        let opened = self.open_token(&mut tx, kind, hashes, audience).await?;
        let (user, stored) =
            opened.ok_or_else(|| expired("Email link is invalid or has expired"))?;
        let user = User::by_id(&mut tx, user).await?.ok_or_else(AuthError::no_user)?;
        if user.is_banned() {
            return Err(AuthError { status: StatusCode::FORBIDDEN, ..banned() });
        }
        if kind == "email_change" {
            if self.double_confirms() && !user.email.is_empty() && !user.half_changed() {
                user.agree_to_change(&mut tx, &stored).await?;
                return Ok((tx, (Opened::Half, user)));
            }
            self.note(&mut tx, Actor::User(&user), "user_modified", Value::Null).await?;
            user.change_address(&mut tx, &user.new_email, true).await?;
        } else {
            let known = user.email_confirmed_at.is_some() && kind != "signup" && kind != "invite";
            let (action, traits) = match known {
                true => ("login", Value::Null),
                false => ("user_signedup", json!({ "provider": "email" })),
            };
            self.note(&mut tx, Actor::User(&user), action, traits).await?;
            user.forget_tokens(&mut tx).await?;
            // Having the token shows the address is theirs.
            user.confirm_email(&mut tx).await?;
            user.verify_identities(&mut tx).await?;
        }
        let opened = if pkce {
            Opened::Code(pkce::code(&mut tx, user.id, kind).await?)
        } else {
            Opened::Session(Box::new(self.open_session(&mut tx, &user, OTP, device).await?))
        };
        Ok((tx, (opened, user)))
    }

    /// Whether `code` is the one the user was sent to show it is still them; it works once. `approved` says that the
    /// gateway that made it up knows it.
    pub async fn reauthenticated(
        &self,
        db: &mut PgConnection,
        user: &User,
        code: &str,
        approved: bool,
    ) -> Result<bool, sqlx::Error> {
        // To their phone where they have no address.
        let (whose, expiry) = match (&self.texter, user.email.as_str()) {
            (Some(texter), "") => (&user.phone, texter.sms.otp_expiry),
            _ => (&user.email, self.otp_expiry),
        };
        let spent = sqlx::query(
            "delete from auth.one_time_tokens
             where user_id = $1 and token_type = 'reauthentication_token' and (token_hash = $2 or $4)
               and relates_to = lower($5)
               and created_at > (now() at time zone 'utc') - make_interval(secs => $3)",
        )
        .bind(user.id)
        .bind(hash(whose, code))
        .bind(f64::from(if approved { sms::THEIRS } else { expiry }))
        .bind(approved)
        .bind(whose)
        .execute(db)
        .await?;
        Ok(spent.rows_affected() > 0)
    }

    /// A session for a user this process vouches for. Spends no token, so it disturbs none that is out.
    pub async fn mint(&self, email: &str) -> Result<Session, AuthError> {
        let device = Device::default();
        let open = || async {
            let mut tx = self.pool.begin().await?;
            let user = User::by_email(&mut tx, &email.trim().to_lowercase()).await?;
            let user = user.ok_or_else(AuthError::no_user)?;
            user.confirm_email(&mut tx).await?;
            let issued = self.open_session(&mut tx, &user, OTP, &device).await?;
            Ok((tx, issued))
        };
        let issued: Issued = self.settle(&device, open).await?;
        let Issued { access_token, refresh_token, expires_at, .. } = issued;
        Ok(Session { access_token, refresh_token, expires_at })
    }

    /// The address as a link may return to it, if it may.
    pub(super) fn allowed(&self, wanted: &str) -> Option<String> {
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

/// What a token brings when it opens.
enum Opened {
    Session(Box<Issued>),
    /// To be traded for a session by the client that asked for the link.
    Code(String),
    /// Nothing until the other address agrees too.
    Half,
}

impl Ending for Opened {
    fn issued(&mut self) -> Option<&mut Issued> {
        match self {
            Self::Session(issued) => Some(issued),
            Self::Code(_) | Self::Half => None,
        }
    }
}

const HALF: &str =
    "Confirmation link accepted. Please proceed to confirm link sent to the other email";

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
    let phone = matches!(kind, "sms" | "phone_change");
    if !phone {
        opened_by(kind)?;
    }
    auth.limit_verify(device.address)?;
    if let (true, None, Some(code)) = (phone, text("token_hash"), text("token")) {
        let number = sms::number(text("phone").unwrap_or_default())?;
        let issued = auth.open_by_text(kind, &number, code, &device).await?;
        return Ok(auth.answer(&issued));
    }
    let opened = match (text("token_hash"), text("token"), &body["email"]) {
        (Some(hash), _, _) => auth.open(kind, &[hash], None, &device, false).await?,
        (None, Some(code), email @ Value::String(_)) => {
            let hash = hash(&address(email)?, code);
            // A code from a mail opens a session itself, whatever the link beside it brings.
            let either = [hash.as_str(), &format!("{PREFIX}{hash}")];
            let opened = auth.open(kind, &either, Some(device.audience()), &device, false).await;
            opened.map_err(|error| match error.code {
                "otp_expired" => expired("Token has expired or is invalid"),
                _ => error,
            })?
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
    Ok(match opened {
        Opened::Session(issued) => auth.answer(&issued),
        _ => Json(json!({ "msg": HALF, "code": "200" })).into_response(),
    })
}

#[derive(Deserialize)]
pub struct Followed {
    token: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    redirect_to: Option<String>,
}

/// A link opened in a browser. A session travels in the fragment, which no server on the way sees; a code, and what
/// goes wrong on the way to one, in the query, for the server it is meant for.
pub async fn follow(
    State(auth): Shared,
    Query(link): Query<Followed>,
    device: Device,
) -> Result<Response, AuthError> {
    auth.limit_verify(device.address)?;
    let given = |text: Option<String>| text.filter(|text| !text.is_empty());
    let (Some(kind), Some(token)) = (given(link.kind), given(link.token)) else {
        return Err(AuthError::invalid("Verify requires a verification type and a token"));
    };
    let pkce = token.starts_with(PREFIX);
    let told = match auth.open(&kind, &[&token], None, &device, pkce).await {
        Ok(Opened::Session(issued)) => vec![
            ("access_token", issued.access_token),
            ("expires_at", issued.expires_at.to_string()),
            ("expires_in", issued.expires_in.to_string()),
            ("refresh_token", issued.refresh_token),
            ("token_type", "bearer".into()),
            ("type", kind),
        ],
        Ok(Opened::Code(code)) => vec![("code", code)],
        Ok(Opened::Half) => vec![("message", HALF.into())],
        Err(error) => error.told(),
    };
    let address = link.redirect_to.and_then(|wanted| auth.allowed(&wanted));
    let mut address = address.unwrap_or_else(|| auth.site_url.clone());
    if pkce {
        address = with_query(&address, &told);
    }
    if told[0].0 != "code" {
        address = in_fragment(&address, &told);
    }
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, address)]).into_response())
}

/// `address` with these in its query, in place of any of the same name.
pub fn with_query(address: &str, pairs: &[(&'static str, String)]) -> String {
    let mut url = url::Url::parse(address).expect("only addresses that can be read are allowed");
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| !pairs.iter().any(|(new, _)| new == name))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut().clear().extend_pairs(kept).extend_pairs(pairs);
    url.into()
}
