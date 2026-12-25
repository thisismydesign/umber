//! What people ask for that is answered by mail.

use axum::Json;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::error::AuthError;
use super::links::ReturnTo;
use super::mail::{CONFIRMATION, INVITE, MAGIC_LINK, RECOVERY};
use super::sessions::Device;
use super::users::{NewUser, User, address};
use super::{Admin, Auth, Input, Shared};

/// The address in a body, where `missing` says what is wrong when there is none.
fn email(body: &Value, missing: &str) -> Result<String, AuthError> {
    if body["email"].as_str().is_none_or(str::is_empty) {
        return Err(match body["phone"].as_str() {
            Some(phone) if !phone.is_empty() => AuthError::unsupported("Signing in by phone"),
            _ => AuthError::invalid(missing),
        });
    }
    address(&body["email"])
}

/// A client that asks for a code in the link could not use the session it would bring.
pub fn without_pkce(body: &Value) -> Result<(), AuthError> {
    match body["code_challenge"].as_str() {
        Some(challenge) if !challenge.is_empty() => Err(AuthError::unsupported("PKCE")),
        _ => Ok(()),
    }
}

/// Goes on when the client hangs up, so that a mail that left has a token to match.
pub async fn to_the_end(request: Request, next: Next) -> Response {
    tokio::spawn(next.run(request)).await.expect("handlers do not panic")
}

/// The same whether there was anyone to send to or not.
fn sent() -> Response {
    Json(json!({})).into_response()
}

/// A link and a code to sign in with, for someone new as well.
pub async fn otp(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mailer = auth.mailer()?;
    let email = email(&body, "One of email or phone must be set")?;
    without_pkce(&body)?;
    auth.limit(device.address)?;
    let _turn = mailer.turn().await?;
    let mut tx = auth.pool.begin().await?;
    let user = User::by_email(&mut tx, &email).await?;
    if user.is_none() && body["create_user"].as_bool() == Some(false) {
        let message = "Signups not allowed for otp";
        return Err(AuthError::unprocessable("otp_disabled", message));
    }
    // Whoever never confirmed is still signing up.
    if user.as_ref().is_none_or(|user| user.email_confirmed_at.is_none()) {
        auth.open_to_signup()?;
    }
    let user = match user {
        Some(user) => user,
        None => {
            let new = NewUser {
                email: &email,
                confirmed: !auth.confirms(),
                signed_up: true,
                user_metadata: body["data"].as_object(),
                ..NewUser::default()
            };
            new.create(&mut tx).await?
        }
    };
    let confirmed = user.email_confirmed_at.is_some() || !auth.confirms();
    let kind = if confirmed { MAGIC_LINK } else { CONFIRMATION };
    auth.send(&mut tx, &user, &kind, &return_to).await?;
    tx.commit().await?;
    Ok(sent())
}

/// A link to sign in with and choose another password.
pub async fn recover(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mailer = auth.mailer()?;
    let email = email(&body, "Password recovery requires an email")?;
    without_pkce(&body)?;
    auth.limit(device.address)?;
    let _turn = mailer.turn().await?;
    let mut tx = auth.pool.begin().await?;
    if let Some(user) = User::by_email(&mut tx, &email).await? {
        auth.send(&mut tx, &user, &RECOVERY, &return_to).await?;
        tx.commit().await?;
    }
    Ok(sent())
}

/// Another mail to confirm a sign-up by.
pub async fn resend(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mailer = auth.mailer()?;
    match body["type"].as_str().unwrap_or_default() {
        "signup" => {}
        "email_change" => return Err(AuthError::unsupported("Changing an address")),
        "sms" | "phone_change" => return Err(AuthError::unsupported("Signing in by phone")),
        _ => {
            let message = "Missing one of these types: signup, email_change, sms, phone_change";
            return Err(AuthError::invalid(message));
        }
    }
    let email = email(&body, "Type provided requires an email address")?;
    without_pkce(&body)?;
    auth.limit(device.address)?;
    let _turn = mailer.turn().await?;
    let mut tx = auth.pool.begin().await?;
    let user = User::by_email(&mut tx, &email).await?;
    if let Some(user) = user.filter(|user| user.email_confirmed_at.is_none()) {
        auth.send(&mut tx, &user, &CONFIRMATION, &return_to).await?;
        tx.commit().await?;
    }
    Ok(sent())
}

pub async fn invite(
    State(auth): Shared,
    _: Admin,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mailer = auth.mailer()?;
    let email = email(&body, "An email address is required")?;
    let _turn = mailer.turn().await?;
    let mut tx = auth.pool.begin().await?;
    let user = match User::by_email(&mut tx, &email).await? {
        Some(user) if user.email_confirmed_at.is_some() => return Err(AuthError::email_exists()),
        Some(user) => user,
        None => {
            let user_metadata = body["data"].as_object();
            NewUser { email: &email, user_metadata, ..NewUser::default() }.create(&mut tx).await?
        }
    };
    auth.send(&mut tx, &user, &INVITE, &return_to).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(user).into_response())
}

impl Auth {
    pub fn open_to_signup(&self) -> Result<(), AuthError> {
        let message = "Signups not allowed for this instance";
        let closed = || AuthError::unprocessable("signup_disabled", message);
        self.enable_signup.then_some(()).ok_or_else(closed)
    }
}
