//! One-time tokens: made by an administrator, opened as a link, a code or a hash. Nothing here sends mail.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha224};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::AuthError;
use super::sessions::{Device, Issued, Method};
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

#[derive(Deserialize)]
pub struct ReturnTo {
    redirect_to: Option<String>,
}

pub async fn generate(
    State(auth): Shared,
    _: Admin,
    Query(query): Query<ReturnTo>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let kind = body["type"].as_str().unwrap_or_default();
    let known = ["magiclink", "recovery", "signup", "invite"];
    if kind.starts_with("email_change") {
        return Err(AuthError::unsupported("Changing an address"));
    }
    if !known.contains(&kind) {
        let message = format!("Invalid email action link type requested: {kind}");
        return Err(AuthError::invalid(message));
    }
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
    let code = format!("{:06}", rand::rng().random_range(0..1_000_000));
    let hash = hash(&email, &code);
    let stored = opened_by(kind)?[0];
    store(&mut tx, &user, stored, kind == "invite", &hash).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;

    let wanted = query.redirect_to.as_deref().or(body["redirect_to"].as_str());
    let return_to = auth.return_address(wanted);
    let mut answer = json!(user);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("token", hash.as_str()), ("type", kind), ("redirect_to", &return_to)])
        .finish();
    answer["action_link"] = json!(format!("{}/verify?{query}", auth.issuer));
    answer["email_otp"] = json!(code);
    answer["hashed_token"] = json!(hash);
    answer["verification_type"] = json!(kind);
    answer["redirect_to"] = json!(return_to);
    Ok(Json(answer).into_response())
}

/// Replaces the user's last token of the same kind.
async fn store(
    db: &mut PgConnection,
    user: &User,
    kind: &str,
    invited: bool,
    hash: &str,
) -> Result<(), sqlx::Error> {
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
    .bind(kind)
    .bind(hash)
    .bind(user.email.as_deref().unwrap_or_default())
    .execute(&mut *db)
    .await?;
    // Where GoTrue looks for when a token was made.
    sqlx::query(
        "update auth.users set
           confirmation_sent_at = case when $2 = 'confirmation_token' then now() else confirmation_sent_at end,
           recovery_sent_at = case when $2 = 'recovery_token' then now() else recovery_sent_at end,
           invited_at = case when $3 then now() else invited_at end
         where id = $1",
    )
    .bind(user.id)
    .bind(kind)
    .bind(invited)
    .execute(db)
    .await?;
    Ok(())
}

impl Auth {
    /// Opens a session for whoever a token was made for, and spends the token.
    async fn open(
        &self,
        kind: &str,
        hash: &str,
        device: &Device,
    ) -> Result<Option<Issued>, AuthError> {
        let mut tx = self.pool.begin().await?;
        let user: Option<Uuid> = sqlx::query_scalar(
            "delete from auth.one_time_tokens
             where token_hash = $1 and token_type::text = any($2)
               and created_at > (now() at time zone 'utc') - make_interval(secs => $3)
             returning user_id",
        )
        .bind(hash)
        .bind(opened_by(kind)?)
        .bind(f64::from(self.otp_expiry))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(user) = user else { return Ok(None) };
        let user = User::by_id(&mut tx, user).await?.ok_or_else(AuthError::no_user)?;
        // Having the token shows the address is theirs.
        user.confirm_email(&mut tx).await?;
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

    /// Where a link may return to: an allowed address, or the web app.
    fn return_address(&self, wanted: Option<&str>) -> String {
        let site = &self.site_url;
        let same_site =
            |url: &url::Url| url::Url::parse(site).is_ok_and(|site| site.origin() == url.origin());
        let listed = |url: &str| {
            self.redirect_urls.iter().any(|allowed| match allowed.split_once('*') {
                Some((prefix, _)) => url.starts_with(prefix),
                None => url == allowed,
            })
        };
        wanted
            .filter(|wanted| wanted != site)
            .and_then(|wanted| url::Url::parse(wanted).ok())
            .filter(|url| url.username().is_empty() && url.password().is_none())
            .filter(|url| same_site(url) || listed(url.as_str()))
            .map_or_else(
                || site.clone(),
                |mut url| {
                    // The answer goes there.
                    url.set_fragment(None);
                    url.into()
                },
            )
    }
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
    let expired = |message| AuthError::new(StatusCode::FORBIDDEN, "otp_expired", message);
    let (hash, problem) = match (text("token_hash"), text("token"), &body["email"]) {
        (Some(hash), _, _) => (hash.to_owned(), "Email link is invalid or has expired"),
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
    let kind = link.kind.as_deref().unwrap_or_default();
    let token = link.token.as_deref().unwrap_or_default();
    let answer = match auth.open(kind, token, &device).await? {
        Some(issued) => vec![
            ("access_token", issued.access_token),
            ("expires_at", issued.expires_at.to_string()),
            ("expires_in", auth.jwt_expiry.to_string()),
            ("refresh_token", issued.refresh_token),
            ("token_type", "bearer".into()),
            ("type", kind.into()),
        ],
        None => vec![
            ("error", "access_denied".into()),
            ("error_code", "otp_expired".into()),
            ("error_description", "Email link is invalid or has expired".into()),
        ],
    };
    let fragment =
        url::form_urlencoded::Serializer::new(String::new()).extend_pairs(answer).finish();
    let address = auth.return_address(link.redirect_to.as_deref());
    let location = format!("{address}#{fragment}");
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response())
}
