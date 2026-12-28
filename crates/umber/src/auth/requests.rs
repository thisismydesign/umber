//! What people ask for that is answered by mail, or on their phone.

use axum::Json;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use super::error::AuthError;
use super::links::ReturnTo;
use super::mail::{CONFIRMATION, EMAIL_CHANGE, INVITE, MAGIC_LINK, REAUTHENTICATION, RECOVERY};
use super::pkce::Challenge;
use super::sessions::Device;
use super::sms::{Errand, Purpose};
use super::users::{NewUser, User, address};
use super::{Admin, Auth, Input, Shared, SignedIn};

/// The address in a body, where `missing` says what is wrong when there is none.
fn email(body: &Value, missing: &str) -> Result<String, AuthError> {
    if !given(body, "email") {
        return Err(AuthError::invalid(missing));
    }
    address(&body["email"])
}

fn given(body: &Value, field: &str) -> bool {
    body[field].as_str().is_some_and(|text| !text.is_empty())
}

/// Whether a body is about a phone, and not about an address too.
pub fn by_phone(body: &Value, both: &str) -> Result<bool, AuthError> {
    match (given(body, "email"), given(body, "phone")) {
        (true, true) => Err(AuthError::invalid(both)),
        (_, phone) => Ok(phone),
    }
}

/// The same whether there was anyone to text or not.
fn texted(posted: Result<(), AuthError>) -> Result<Response, AuthError> {
    match posted {
        Err(error) if error.code != "user_not_found" => Err(error),
        _ => Ok(nothing()),
    }
}

/// Goes on when the client hangs up, so that a mail that left is recorded, and a change is told of.
pub async fn to_the_end(request: Request, next: Next) -> Response {
    tokio::spawn(next.run(request)).await.expect("handlers do not panic")
}

/// The same whether there was anyone to send to or not, and whether they still have the address once it is sent.
fn sent(posted: Result<User, AuthError>) -> Result<Response, AuthError> {
    match posted {
        Err(error) if error.code != "user_not_found" => Err(error),
        _ => Ok(nothing()),
    }
}

fn nothing() -> Response {
    Json(json!({})).into_response()
}

/// A link and a code to sign in with, for someone new as well.
pub async fn otp(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    if by_phone(&body, "Only an email address or phone number should be provided")? {
        return texted(auth.otp_by_phone(&body, &device).await);
    }
    if given(&body, "email") && given(&body, "channel") {
        return Err(AuthError::invalid("Channel should only be specified with Phone OTP"));
    }
    let mailer = auth.mailer()?;
    let email = email(&body, "One of email or phone must be set")?;
    let challenge = Challenge::read(&body)?;
    auth.limit_otp(device.address)?;
    let _claim = mailer.claim(&email)?;
    let user = auth.find(&email, &device).await?;
    if user.is_none() && body["create_user"].as_bool() == Some(false) {
        let message = "Signups not allowed for otp";
        return Err(AuthError::unprocessable("otp_disabled", message));
    }
    // Whoever never confirmed is still signing up.
    if user.as_ref().is_none_or(|user| user.email_confirmed_at.is_none()) {
        auth.open_to_signup()?;
    }
    let (user, new) = match user {
        Some(user) => (user, None),
        None => {
            let new = NewUser {
                email: &email,
                confirmed: !auth.confirms(),
                signed_up: true,
                user_metadata: body["data"].as_object(),
                ..NewUser::default()
            };
            let (user, new) = auth.expected(new, &device).await?;
            (user, Some(new))
        }
    };
    let confirmed = user.email_confirmed_at.is_some() || !auth.confirms();
    let kind = if confirmed { MAGIC_LINK } else { CONFIRMATION };
    sent(auth.post(&user, new, &kind, challenge.as_ref(), &return_to, &device).await)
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
    let challenge = Challenge::read(&body)?;
    auth.limit_otp(device.address)?;
    let _claim = mailer.claim(&email)?;
    match auth.find(&email, &device).await? {
        Some(user) => {
            sent(auth.post(&user, None, &RECOVERY, challenge.as_ref(), &return_to, &device).await)
        }
        None => Ok(nothing()),
    }
}

/// Another mail to confirm a sign-up or a change of address by.
pub async fn resend(
    State(auth): Shared,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let phone = by_phone(&body, "Only an email address or phone number should be provided.")?;
    match body["type"].as_str().unwrap_or_default() {
        "signup" | "email_change" => {}
        "sms" | "phone_change" if phone => {
            return texted(auth.resend_by_phone(&body, &device).await);
        }
        "sms" | "phone_change" => {
            return Err(AuthError::invalid("Type provided requires a phone number"));
        }
        _ => {
            let message = "Missing one of these types: signup, email_change, sms, phone_change";
            return Err(AuthError::invalid(message));
        }
    }
    let mailer = auth.mailer()?;
    let email = email(&body, "Type provided requires an email address")?;
    let challenge = Challenge::read(&body)?;
    auth.limit_otp(device.address)?;
    let _claim = mailer.claim(&email)?;
    let user = auth.find(&email, &device).await?;
    let (kind, user) = match body["type"].as_str() {
        Some("signup") => (CONFIRMATION, user.filter(|user| user.email_confirmed_at.is_none())),
        _ => (EMAIL_CHANGE, user.filter(|user| !user.new_email.is_empty())),
    };
    match user {
        Some(user) => {
            sent(auth.post(&user, None, &kind, challenge.as_ref(), &return_to, &device).await)
        }
        None => Ok(nothing()),
    }
}

pub async fn invite(
    State(auth): Shared,
    _: Admin,
    device: Device,
    ReturnTo(return_to): ReturnTo,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mailer = auth.mailer()?;
    let email = email(&body, "An email address is required")?;
    let _claim = mailer.claim(&email)?;
    let (user, new) = match auth.find(&email, &device).await? {
        Some(user) if user.email_confirmed_at.is_some() => return Err(AuthError::email_exists()),
        Some(user) => (user, None),
        None => {
            let user_metadata = body["data"].as_object();
            let new = NewUser { email: &email, user_metadata, ..NewUser::default() };
            let (user, new) = auth.expected(new, &device).await?;
            (user, Some(new))
        }
    };
    let user = auth.post(&user, new, &INVITE, None, &return_to, &device).await?;
    Ok(Json(user).into_response())
}

/// A code to show that whoever holds an old session is still its user.
pub async fn reauthenticate(
    State(auth): Shared,
    signed_in: SignedIn,
    device: Device,
) -> Result<Response, AuthError> {
    let user = signed_in.user;
    if user.email.is_empty() && !user.phone.is_empty() {
        if user.phone_confirmed_at.is_none() {
            let message = "Please verify your phone first.";
            return Err(AuthError::unprocessable("phone_not_confirmed", message));
        }
        let texter = auth.texter("Unsupported phone provider")?;
        let _claim = texter.claim(&user.phone)?;
        let user = auth.again(&user).await?;
        let purpose = Purpose::Reauthentication;
        let errand = Errand { phone: &user.phone, purpose, channel: "sms" };
        let posted = auth.post_text(texter, &user, None, errand, &device).await;
        return texted(posted.map(drop));
    }
    let mailer = auth.mailer()?;
    if user.email.is_empty() {
        let message = "Reauthentication requires the user to have an email or a phone number";
        return Err(AuthError::invalid(message));
    }
    if user.email_confirmed_at.is_none() {
        let message = "Please verify your email first.";
        return Err(AuthError::unprocessable("email_not_confirmed", message));
    }
    let _claim = mailer.claim(&user.email)?;
    let user = auth.again(&user).await?;
    sent(auth.post(&user, None, &REAUTHENTICATION, None, "", &device).await)
}

impl Auth {
    /// Somebody of the audience that `device` asks for.
    pub async fn find(&self, email: &str, device: &Device) -> Result<Option<User>, sqlx::Error> {
        let user = User::by_email(&mut *self.pool.acquire().await?, email).await?;
        Ok(user.filter(|user| user.is_of(device.audience())))
    }

    /// The user as they are by now.
    pub async fn again(&self, user: &User) -> Result<User, AuthError> {
        user.reload(&mut *self.pool.acquire().await?).await
    }

    pub fn open_to_signup(&self) -> Result<(), AuthError> {
        let message = "Signups not allowed for this instance";
        let closed = || AuthError::unprocessable("signup_disabled", message);
        self.enable_signup.then_some(()).ok_or_else(closed)
    }
}
