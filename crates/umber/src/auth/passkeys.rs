//! Signing in with a passkey alone, and looking after those one has.

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::factors::known;
use super::sessions::{self, Device};
use super::users::User;
use super::webauthn::{Assertion, Creation, Credential, descriptor, new_challenge};
use super::{Admin, Auth, Input, Shared, SignedIn, captcha};

/// How a session says that it was opened with one.
const PASSKEY: &str = "passkey";
/// Seconds a challenge waits for its answer.
const EXPIRY: i64 = 300;
const REGISTRATION: &str = "registration";
const AUTHENTICATION: &str = "authentication";

/// Those most people have, by the model they give; anything else is a passkey until somebody names it.
const NAMES: [(&str, Uuid); 16] = [
    ("1Password", Uuid::from_u128(0xbada5566_a7aa_401f_bd96_45619a55120d)),
    ("Apple Passwords", Uuid::from_u128(0xfbfc3007_154e_4ecc_8c0b_6e020557d7bd)),
    ("Bitwarden", Uuid::from_u128(0xd548826e_79b4_db40_a3d8_11116f7e8349)),
    ("Chrome on Mac", Uuid::from_u128(0xadce0002_35bc_c60a_648b_0b25f1f05503)),
    ("Dashlane", Uuid::from_u128(0x531126d6_e717_415c_9320_3d9aa6981239)),
    ("Edge on Mac", Uuid::from_u128(0x771b48fd_d3d4_4f74_9232_fc157ab0507a)),
    ("Google Password Manager", Uuid::from_u128(0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4)),
    ("KeePassXC", Uuid::from_u128(0xfdb141b2_5d84_443e_8a35_4698c205a502)),
    ("Keeper", Uuid::from_u128(0x0ea242b4_43c4_4a1b_8b17_dd6d0b6baec6)),
    ("Microsoft Password Manager", Uuid::from_u128(0xd3452668_01fd_4c12_926c_83a4204853aa)),
    ("NordPass", Uuid::from_u128(0xb84e4048_15dc_4dd0_8640_f4f60813c8af)),
    ("Proton Pass", Uuid::from_u128(0x50726f74_6f6e_5061_7373_50726f746f6e)),
    ("Samsung Pass", Uuid::from_u128(0x53414d53_554e_4700_0000_000000000000)),
    ("Windows Hello", Uuid::from_u128(0x08987058_cadc_4b81_b6e1_30de50dcbe96)),
    ("Windows Hello", Uuid::from_u128(0x6028b017_b1d4_4c02_b4b3_afcdafc96bb2)),
    ("Windows Hello", Uuid::from_u128(0x9ddd1817_af5a_4672_a2b9_3e3dd95000a9)),
];

fn failed(problem: &str) -> AuthError {
    tracing::info!(problem, "a passkey was refused");
    refused("webauthn_verification_failed", "Credential verification failed")
}

fn refused(code: &'static str, message: &str) -> AuthError {
    AuthError::new(StatusCode::BAD_REQUEST, code, message)
}

fn unknown() -> AuthError {
    AuthError::new(StatusCode::NOT_FOUND, "validation_failed", "Passkey not found")
}

fn too_many() -> AuthError {
    AuthError::unprocessable("too_many_passkeys", "Maximum number of passkeys reached")
}

pub fn router(auth: &std::sync::Arc<Auth>) -> Router<std::sync::Arc<Auth>> {
    let guarded = from_fn_with_state(auth.clone(), captcha::guard);
    let own = Router::new()
        .route("/passkeys/authentication/options", post(ask).layer(guarded))
        .route("/passkeys/authentication/verify", post(sign_in))
        .route("/passkeys/registration/options", post(begin))
        .route("/passkeys/registration/verify", post(register))
        .route("/passkeys", get(list))
        .route("/passkeys/{id}", patch(rename).delete(remove))
        .route_layer(from_fn_with_state(auth.clone(), enabled));
    own.route("/admin/users/{id}/passkeys", get(list_for))
        .route("/admin/users/{id}/passkeys/{passkey}", delete(remove_for))
}

async fn enabled(State(auth): Shared, request: Request, next: Next) -> Response {
    if !auth.enable_passkeys {
        let message = "Passkeys are disabled";
        return AuthError::new(StatusCode::NOT_FOUND, "passkey_disabled", message).into_response();
    }
    next.run(request).await
}

#[derive(sqlx::FromRow)]
struct Passkey {
    id: Uuid,
    user_id: Uuid,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    sign_count: i64,
    backup_eligible: bool,
    friendly_name: String,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
}

impl Passkey {
    /// Oldest first.
    async fn all(db: &mut PgConnection, user: Uuid) -> Result<Vec<Self>, sqlx::Error> {
        let all = "select * from auth.webauthn_credentials where user_id = $1 order by created_at";
        sqlx::query_as(all).bind(user).fetch_all(db).await
    }

    fn shown(&self) -> Value {
        let mut shown = json!({
            "id": self.id, "friendly_name": self.friendly_name, "created_at": self.created_at,
        });
        if let Some(at) = self.last_used_at {
            shown["last_used_at"] = json!(at);
        }
        shown
    }

    fn credential(&self) -> Credential {
        Credential {
            id: self.credential_id.clone(),
            public_key: self.public_key.clone(),
            model: Uuid::nil(),
            count: self.sign_count.try_into().unwrap_or(u32::MAX),
            transports: vec![],
            verified: true,
            backup_eligible: self.backup_eligible,
            backed_up: false,
        }
    }
}

impl SignedIn {
    /// Whether they may change what they sign in with.
    fn may_change_passkeys(&self) -> Result<(), AuthError> {
        if self.user.has_factor() && !self.aal2 {
            let message = "AAL2 session is required to manage passkeys when MFA is enabled";
            return Err(AuthError::new(StatusCode::FORBIDDEN, "insufficient_aal", message));
        }
        Ok(())
    }

    fn may_register(&self) -> Result<(), AuthError> {
        if self.user.is_anonymous {
            let message = "Anonymous user not allowed to perform these actions";
            return Err(AuthError::new(StatusCode::FORBIDDEN, "no_authorization", message));
        }
        self.may_change_passkeys()
    }
}

impl Auth {
    /// Takes one of the user's away.
    async fn forget_passkey(
        &self,
        user: &User,
        id: &str,
        actor: Actor<'_>,
        device: &Device,
    ) -> Result<Response, AuthError> {
        let id: Uuid = id.parse().map_err(|_| unknown())?;
        let mut tx = self.pool.begin().await?;
        let gone = "delete from auth.webauthn_credentials where id = $1 and user_id = $2";
        let gone = sqlx::query(gone).bind(id).bind(user.id).execute(&mut *tx).await?;
        if gone.rows_affected() == 0 {
            return Err(unknown());
        }
        let mut traits = json!({ "passkey_id": id });
        if let Actor::Admin = actor {
            traits["user_id"] = json!(user.id);
        }
        self.note_from(&mut tx, actor, "passkey_deleted", traits, device.address).await?;
        tx.commit().await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    /// A challenge, for `session` alone if one asks. The answer names it, and holds `options` made of it.
    async fn challenge(
        &self,
        ceremony: &str,
        session: Option<&SignedIn>,
        options: impl FnOnce(&str) -> Value,
    ) -> Result<Response, AuthError> {
        let challenge = new_challenge();
        let options = options(&challenge);
        let expires = Utc::now().timestamp() + EXPIRY;
        // Those that are over stay a while, for whoever comes late to be told why.
        let id: Uuid = sqlx::query_scalar(
            "with gone as (
               delete from auth.webauthn_challenges where expires_at < now() - interval '1 hour'
             )
             insert into auth.webauthn_challenges (user_id, challenge_type, session_data, expires_at)
             values ($1, $2, $3, to_timestamp($4)) returning id",
        )
        .bind(session.map(|signed_in| signed_in.user.id))
        .bind(ceremony)
        .bind(json!({ "challenge": challenge, "session": session.map(|signed_in| signed_in.session) }))
        .bind(expires as f64)
        .fetch_one(&self.pool)
        .await?;
        Ok(Json(json!({ "challenge_id": id, "options": options, "expires_at": expires }))
            .into_response())
    }

    /// The challenge `body` answers, and the answer. It counts once, whatever comes of it.
    async fn answered<'a>(
        &self,
        body: &'a Value,
        ceremony: &str,
        session: Option<&SignedIn>,
    ) -> Result<(String, &'a Value), AuthError> {
        let id = body["challenge_id"].as_str().filter(|id| !id.is_empty());
        let id = id.ok_or_else(|| AuthError::invalid("challenge_id is required"))?;
        let answer = body.get("credential").filter(|answer| !answer.is_null());
        let answer = answer.ok_or_else(|| AuthError::invalid("credential is required"))?;
        let id: Uuid =
            id.parse().map_err(|_| AuthError::invalid("challenge_id must be a valid UUID"))?;
        let found: Option<(Value, bool)> = sqlx::query_as(
            "delete from auth.webauthn_challenges
             where id = $1 and challenge_type = $2 and user_id is not distinct from $3
               and session_data->>'session' is not distinct from $4::text
             returning session_data, expires_at > now()",
        )
        .bind(id)
        .bind(ceremony)
        .bind(session.map(|signed_in| signed_in.user.id))
        .bind(session.map(|signed_in| signed_in.session))
        .fetch_optional(&self.pool)
        .await?;
        match found {
            None => {
                let message = "Challenge not found or already used";
                Err(refused("webauthn_challenge_not_found", message))
            }
            Some((_, false)) => Err(refused("webauthn_challenge_expired", "Challenge has expired")),
            Some((data, true)) => {
                Ok((data["challenge"].as_str().unwrap_or_default().to_owned(), answer))
            }
        }
    }
}

fn unreadable() -> AuthError {
    refused("webauthn_verification_failed", "Invalid credential response")
}

async fn ask(State(auth): Shared, device: Device) -> Result<Response, AuthError> {
    // There is no answer without this first.
    auth.limit(device.address)?;
    let options = |challenge: &str| {
        let mut options = auth.party.request(challenge);
        options["userVerification"] = json!("required");
        options
    };
    auth.challenge(AUTHENTICATION, None, options).await
}

/// Opens a session for whoever the passkey belongs to.
async fn sign_in(
    State(auth): Shared,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let (challenge, answer) = auth.answered(&body, AUTHENTICATION, None).await?;
    let answer = Assertion::read(answer).ok_or_else(unreadable)?;
    let whose = answer.user().ok_or_else(|| failed("it does not say whose it is"))?;
    let open = || async {
        let mut tx = auth.pool.begin().await?;
        // Held in the order everything else holds them in: the user, then what is theirs.
        sqlx::query("select from auth.users where id = $1 for no key update")
            .bind(whose)
            .execute(&mut *tx)
            .await?;
        let passkey: Option<Passkey> = sqlx::query_as(
            "select * from auth.webauthn_credentials where credential_id = $1 and user_id = $2 for update",
        )
        .bind(answer.id())
        .bind(whose)
        .fetch_optional(&mut *tx)
        .await?;
        let passkey = passkey.ok_or_else(|| failed("nobody has it"))?;
        let used = answer.check(&auth.party, &challenge, true, &passkey.credential());
        let used = used.map_err(failed)?;
        let user = User::by_id(&mut tx, passkey.user_id).await?;
        let user = user.ok_or_else(|| failed("its owner is gone"))?;
        if !user.email.is_empty() && user.email_confirmed_at.is_none() {
            let status = StatusCode::FORBIDDEN;
            return Err(AuthError::new(status, "email_not_confirmed", "Email not confirmed"));
        }
        if !user.phone.is_empty() && user.phone_confirmed_at.is_none() {
            let status = StatusCode::FORBIDDEN;
            return Err(AuthError::new(status, "phone_not_confirmed", "Phone not confirmed"));
        }
        if user.is_banned() {
            return Err(AuthError { status: StatusCode::FORBIDDEN, ..sessions::banned() });
        }
        sqlx::query(
            "update auth.webauthn_credentials set sign_count = $2, backed_up = $3, last_used_at = now(),
               updated_at = now() where id = $1",
        )
        .bind(passkey.id)
        .bind(i64::from(used.count))
        .bind(used.backed_up)
        .execute(&mut *tx)
        .await?;
        let traits = json!({ "passkey_id": passkey.id });
        auth.note_from(&mut tx, Actor::User(&user), "login", traits, device.address).await?;
        let issued = auth.open_session(&mut tx, &user, PASSKEY, &device).await?;
        Ok((tx, issued))
    };
    Ok(auth.answer(&auth.settle(&device, open).await?))
}

async fn begin(State(auth): Shared, signed_in: SignedIn) -> Result<Response, AuthError> {
    signed_in.may_register()?;
    let known = Passkey::all(&mut *auth.pool.acquire().await?, signed_in.user.id).await?;
    if known.len() >= auth.max_passkeys as usize {
        return Err(too_many());
    }
    let known: Vec<_> = known.iter().map(|passkey| descriptor(&passkey.credential_id)).collect();
    let user = &signed_in.user;
    let account = if user.email.is_empty() { &user.phone } else { &user.email };
    let name = user.user_metadata["name"].as_str().filter(|name| !name.is_empty());
    let options = |challenge: &str| {
        let whose = (user.id, account.as_str(), name.unwrap_or(account));
        let mut options = auth.party.creation(challenge, whose, &known);
        // Found without saying who one is.
        options["authenticatorSelection"] =
            json!({ "residentKey": "required", "userVerification": "required" });
        options["attestation"] = json!("none");
        options
    };
    auth.challenge(REGISTRATION, Some(&signed_in), options).await
}

async fn register(
    State(auth): Shared,
    signed_in: SignedIn,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    signed_in.may_register()?;
    let (challenge, answer) = auth.answered(&body, REGISTRATION, Some(&signed_in)).await?;
    let made = Creation::read(answer).ok_or_else(unreadable)?;
    let made = made.check(&auth.party, &challenge, true).map_err(failed)?;
    let name =
        NAMES.iter().find(|(_, model)| *model == made.model).map_or("Passkey", |known| known.0);

    let mut tx = auth.pool.begin().await?;
    let user = &signed_in.user;
    user.hold(&mut tx).await?;
    sessions::alive(&mut tx, signed_in.session, user.id).await?;
    if Passkey::all(&mut tx, user.id).await?.len() >= auth.max_passkeys as usize {
        return Err(too_many());
    }
    let passkey: Option<Passkey> = sqlx::query_as(
        "insert into auth.webauthn_credentials (user_id, credential_id, public_key, attestation_type, aaguid,
           sign_count, transports, backup_eligible, backed_up, friendly_name)
         values ($1, $2, $3, 'none', $4, $5, $6, $7, $8, $9)
         on conflict (credential_id) do nothing returning *",
    )
    .bind(user.id)
    .bind(&made.id)
    .bind(&made.public_key)
    .bind(made.model)
    .bind(i64::from(made.count))
    .bind(json!(made.transports))
    .bind(made.backup_eligible)
    .bind(made.backed_up)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let passkey = passkey.ok_or_else(|| {
        let message = "This credential is already registered";
        AuthError::unprocessable("webauthn_credential_exists", message)
    })?;
    let (action, traits) = ("passkey_created", json!({ "passkey_id": passkey.id }));
    auth.note_from(&mut tx, Actor::User(user), action, traits, device.address).await?;
    tx.commit().await?;
    Ok(Json(passkey.shown()).into_response())
}

impl Auth {
    async fn passkeys(&self, user: Uuid) -> Result<Response, AuthError> {
        let all = Passkey::all(&mut *self.pool.acquire().await?, user).await?;
        Ok(Json(all.iter().map(Passkey::shown).collect::<Vec<_>>()).into_response())
    }
}

async fn list(State(auth): Shared, signed_in: SignedIn) -> Result<Response, AuthError> {
    auth.passkeys(signed_in.user.id).await
}

async fn rename(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(id): Path<String>,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let id: Uuid = id.parse().map_err(|_| unknown())?;
    let name = body["friendly_name"].as_str().unwrap_or_default();
    if name.is_empty() {
        return Err(AuthError::invalid("friendly_name is required"));
    }
    if name.len() > 120 {
        return Err(AuthError::invalid("friendly_name must be 120 characters or less"));
    }
    let mut tx = auth.pool.begin().await?;
    let passkey: Option<Passkey> = sqlx::query_as(
        "update auth.webauthn_credentials set friendly_name = $3, updated_at = now()
         where id = $1 and user_id = $2 returning *",
    )
    .bind(id)
    .bind(signed_in.user.id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let passkey = passkey.ok_or_else(unknown)?;
    let (action, traits) = ("passkey_updated", json!({ "passkey_id": id }));
    auth.note_from(&mut tx, Actor::User(&signed_in.user), action, traits, device.address).await?;
    tx.commit().await?;
    Ok(Json(passkey.shown()).into_response())
}

async fn remove(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(id): Path<String>,
    device: Device,
) -> Result<Response, AuthError> {
    signed_in.may_change_passkeys()?;
    auth.forget_passkey(&signed_in.user, &id, Actor::User(&signed_in.user), &device).await
}

async fn list_for(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
) -> Result<Response, AuthError> {
    auth.passkeys(known(&auth, &user).await?.id).await
}

async fn remove_for(
    State(auth): Shared,
    _: Admin,
    Path((user, id)): Path<(String, String)>,
    device: Device,
) -> Result<Response, AuthError> {
    let user = known(&auth, &user).await?;
    auth.forget_passkey(&user, &id, Actor::Admin, &device).await
}
