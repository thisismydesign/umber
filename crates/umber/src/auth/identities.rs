//! Which account somebody another provider vouches for belongs to.

use std::sync::atomic::Ordering::Relaxed;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::hooks::Point;
use super::mail::CONFIRMATION;
use super::notices::Notice;
use super::profiles::Profile;
use super::providers::Provider;
use super::sessions::{self, Device, banned};
use super::users::{NewUser, User};
use super::{Auth, OTHERS, Shared, SignedIn};

/// Which account somebody comes for.
#[derive(Clone, Copy)]
pub enum Whose<'a> {
    /// The one that is theirs, or a new one.
    TheirOwn,
    /// This one, to which they add the provider.
    Account(Uuid),
    /// The one they were invited to with this token.
    Invited(&'a str),
}

/// What became of them.
enum Admitted {
    User(User),
    /// They must open a mail first, which nobody has sent yet. None is for somebody new.
    Unconfirmed(Option<User>),
    /// Somebody new, of whom a hook has yet to hear.
    Unheard,
}

fn unverified(provider: &Provider, then: &str) -> AuthError {
    let message = format!("Unverified email with {}. {then}", provider.name);
    AuthError::unprocessable("provider_email_needs_verification", message)
}

fn taken(whose: &str) -> AuthError {
    let message = format!("Identity is already linked{whose}");
    AuthError::unprocessable("identity_already_exists", message)
}

fn no_email() -> AuthError {
    let message = "Error getting user email from external provider";
    AuthError::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", message)
}

/// Whose identity this is. Whoever asks takes turns with others who do, since there may be no row yet to wait for.
async fn owner(
    db: &mut PgConnection,
    provider: &Provider,
    profile: &Profile,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query(
        "select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1 || ' ' || $2, 0))",
    )
    .bind(&provider.name)
    .bind(&profile.subject)
    .execute(&mut *db)
    .await?;
    sqlx::query_scalar(
        "select user_id from auth.identities where provider = $1 and provider_id = $2",
    )
    .bind(&provider.name)
    .bind(&profile.subject)
    .fetch_optional(db)
    .await
}

async fn held(db: &mut PgConnection, user: Uuid) -> Result<Option<User>, AuthError> {
    sqlx::query("select from auth.users where id = $1 for no key update")
        .bind(user)
        .execute(&mut *db)
        .await?;
    let user = User::by_id(db, user).await?;
    match user.as_ref().is_some_and(User::is_banned) {
        true => Err(AuthError { status: StatusCode::FORBIDDEN, ..banned() }),
        false => Ok(user),
    }
}

impl User {
    /// Gives its id if it is new.
    async fn add_identity(
        &self,
        db: &mut PgConnection,
        provider: &Provider,
        profile: &Profile,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let (id, new): (Uuid, bool) = sqlx::query_as(
            "insert into auth.identities (provider_id, user_id, provider, identity_data,
               last_sign_in_at, created_at, updated_at)
             values ($1, $2, $3, $4, now(), now(), now())
             on conflict (provider_id, provider) do update set identity_data = excluded.identity_data,
               last_sign_in_at = now(), updated_at = now()
             returning id, created_at = now()",
        )
        .bind(&profile.subject)
        .bind(self.id)
        .bind(&provider.name)
        .bind(sqlx::types::Json(&profile.claims))
        .fetch_one(db)
        .await?;
        Ok(new.then_some(id))
    }

    /// Notes what they can sign in with, the first of it first.
    pub async fn update_providers(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set raw_app_meta_data = coalesce(raw_app_meta_data, '{}')
               || jsonb_build_object('provider', providers->0, 'providers', providers)
             from (
               select jsonb_agg(provider order by since, provider) as providers from (
                 select provider, min(created_at) as since from auth.identities
                 where user_id = $1 group by provider
               ) each
             ) them
             where id = $1 and providers is not null",
        )
        .bind(self.id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Leaves whoever `profile` is as the only one who can sign in: nobody showed that the rest was theirs.
    async fn hand_over(
        &self,
        db: &mut PgConnection,
        provider: &Provider,
        profile: &Profile,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with others as (
               delete from auth.identities where user_id = $1 and (provider, provider_id) <> ($2, $3)
             ),
             passkeys as (delete from auth.webauthn_credentials where user_id = $1)
             update auth.users set encrypted_password = '', phone = null, raw_user_meta_data = $4 where id = $1",
        )
        .bind(self.id)
        .bind(&provider.name)
        .bind(&profile.subject)
        .bind(sqlx::types::Json(&profile.claims))
        .execute(&mut *db)
        .await?;
        self.end_pending(db).await?;
        sessions::end(db, self.id, None).await
    }
}

impl Auth {
    /// The account of whoever `profile` is. Everything is written, but not yet committed.
    pub async fn enter(
        &self,
        provider: &Provider,
        profile: &Profile,
        whose: Whose<'_>,
        return_to: &str,
        device: &Device,
    ) -> Result<(Transaction<'static, Postgres>, User), AuthError> {
        let known = loop {
            let mut tx = self.pool.begin().await?;
            let admitted = match whose {
                Whose::Account(target) => {
                    Admitted::User(self.link(&mut tx, target, provider, profile, device).await?)
                }
                Whose::Invited(token) => {
                    Admitted::User(self.accept(&mut tx, token, provider, profile, device).await?)
                }
                Whose::TheirOwn => self.admit(&mut tx, provider, profile, device).await?,
            };
            if let Admitted::User(user) = admitted {
                return Ok((tx, user));
            }
            tx.rollback().await?;
            match admitted {
                Admitted::Unconfirmed(known) => break known,
                _ => {
                    let email = profile.email().map(|email| email.address.as_str());
                    let new = newcomer(provider, profile, email.unwrap_or_default(), device);
                    self.expected(new, device).await?;
                    profile.welcome.store(true, Relaxed);
                }
            }
        };
        let email = known.as_ref().map(|user| user.email.clone());
        let email =
            email.or(profile.email().map(|email| email.address.clone())).unwrap_or_default();
        let _claim = self.mailer()?.claim(&email)?;
        let (user, new) = match known {
            Some(user) => (user, None),
            None => {
                let new = newcomer(provider, profile, &email, device);
                let (user, new) = new.rehearse(&self.pool).await?;
                (user, Some(new))
            }
        };
        self.post(&user, new, &CONFIRMATION, None, return_to, device).await?;
        let then = format!("A confirmation email has been sent to your {} email", provider.name);
        Err(unverified(provider, &then))
    }

    /// Tells of whoever `enter` made, once that is committed.
    pub async fn entered(
        &self,
        profile: &Profile,
        user: &User,
        device: &Device,
    ) -> Result<(), AuthError> {
        if user.id == profile.newcomer {
            self.created(user, device).await?;
        }
        Ok(())
    }

    async fn admit(
        &self,
        db: &mut PgConnection,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<Admitted, AuthError> {
        let verified = profile.emails.iter().filter(|email| email.verified);
        let verified: Vec<&str> = verified.map(|email| email.address.as_str()).collect();
        let first = profile.email().map(|email| email.address.as_str()).unwrap_or_default();
        let user = match owner(db, provider, profile).await? {
            Some(owner) => Some(held(db, owner).await?.ok_or_else(AuthError::no_user)?),
            // Only an address that both the provider and the account answer for says they are the same person.
            None => {
                let same: Option<Uuid> = sqlx::query_scalar(
                    "select id from auth.users
                     where not is_sso_user and deleted_at is null and id in (
                       select id from auth.users where email = any($1) and not is_sso_user
                       union all
                       select user_id from auth.identities
                       where email = any($1) and identity_data->>'email_verified' = 'true'
                     ) and (email = any($1) or email_confirmed_at is not null)
                     order by email is not distinct from $2 desc, email = any($1) desc nulls last, created_at
                     limit 1",
                )
                .bind(&verified)
                .bind(first)
                .fetch_optional(&mut *db)
                .await?;
                match same {
                    Some(same) => {
                        let user = held(db, same).await?.ok_or_else(AuthError::no_user)?;
                        self.proven(db, &user, &verified, provider).await?;
                        Some(user)
                    }
                    None => None,
                }
            }
        };
        let Some(user) = user else {
            return self.admit_newcomer(db, provider, profile, device).await;
        };
        let pending = !user.email.is_empty() && user.confirmed_at.is_none();
        if pending && self.confirms() && !verified.contains(&user.email.as_str()) {
            return Ok(Admitted::Unconfirmed(Some(user)));
        }
        let action = if pending { "user_signedup" } else { "login" };
        Ok(Admitted::User(self.receive(db, &user, action, provider, profile, device).await?))
    }

    /// Lets somebody in as `user`, who from then on is only who the provider says if nobody had shown who they are.
    async fn receive(
        &self,
        db: &mut PgConnection,
        user: &User,
        action: &str,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<User, AuthError> {
        let new = user.add_identity(db, provider, profile).await?;
        self.linked(db, user, new, provider, profile, device).await?;
        self.note(db, Actor::User(user), action, json!({ "provider": provider.name })).await?;
        user.merge_metadata(db, None, Some(&profile.claims)).await?;
        if !user.email.is_empty() && user.confirmed_at.is_none() {
            user.hand_over(db, provider, profile).await?;
            user.confirm_email(db).await?;
        }
        user.update_providers(db).await?;
        user.reload(db).await
    }

    /// Whoever holds the token had the mail, so the provider need not vouch for the address.
    async fn accept(
        &self,
        db: &mut PgConnection,
        token: &str,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<User, AuthError> {
        // First, as when somebody signs in, who then waits for the user.
        let owner = owner(db, provider, profile).await?;
        let invited = self.open_token(db, "invite", &[token], None).await?;
        let (user, _) = invited.ok_or_else(|| {
            AuthError::new(StatusCode::NOT_FOUND, "invite_not_found", "Invite not found")
        })?;
        let user = held(db, user).await?.ok_or_else(AuthError::no_user)?;
        if !profile.emails.iter().any(|email| email.address == user.email) {
            let message = "Invited email does not match emails from external provider";
            return Err(AuthError::invalid(message));
        }
        if owner.is_some_and(|owner| owner != user.id) {
            return Err(taken(" to another user"));
        }
        user.forget_tokens(db).await?;
        let user = self.receive(db, &user, "invite_accepted", provider, profile, device).await?;
        // They may have been let in by phone before.
        user.confirm_email(db).await?;
        sqlx::query(
            "update auth.identities set identity_data = identity_data || '{\"email_verified\": true}'
             where user_id = $1 and email = $2",
        )
        .bind(user.id)
        .bind(&user.email)
        .execute(&mut *db)
        .await?;
        user.reload(db).await
    }

    async fn admit_newcomer(
        &self,
        db: &mut PgConnection,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<Admitted, AuthError> {
        self.open_to_signup()?;
        let new = match profile.email() {
            Some(email) => {
                if !email.verified {
                    if User::by_email(db, &email.address).await?.is_some() {
                        let then =
                            format!("Verify the email with {} in order to sign in", provider.name);
                        return Err(unverified(provider, &then));
                    }
                    if self.confirms() {
                        if self.hooks.has(Point::NewUser) && !profile.welcome.load(Relaxed) {
                            return Ok(Admitted::Unheard);
                        }
                        return Ok(Admitted::Unconfirmed(None));
                    }
                }
                NewUser { confirmed: true, ..newcomer(provider, profile, &email.address, device) }
            }
            None if provider.email_optional => newcomer(provider, profile, "", device),
            None => return Err(no_email()),
        };
        if self.hooks.has(Point::NewUser) && !profile.welcome.load(Relaxed) {
            return Ok(Admitted::Unheard);
        }
        let user = new.create(db).await?;
        let traits = json!({ "provider": provider.name });
        self.note(db, Actor::User(&user), "user_signedup", traits).await?;
        Ok(Admitted::User(user))
    }

    /// An address is only somebody's once a mail, a provider or an administrator said so. How it came to be confirmed is
    /// not known: whoever signed up while no mail was sent may have anyone's.
    async fn proven(
        &self,
        db: &mut PgConnection,
        user: &User,
        verified: &[&str],
        provider: &Provider,
    ) -> Result<(), AuthError> {
        // One that waits to be confirmed is handed over instead.
        if user.confirmed_at.is_none() {
            return Ok(());
        }
        let proven: bool = sqlx::query_scalar(
            "select exists (select from auth.identities where user_id = $1 and email = any($2)
               and identity_data->>'email_verified' = 'true')",
        )
        .bind(user.id)
        .bind(verified)
        .fetch_one(db)
        .await?;
        let message = format!(
            "There is an account with this email address already. Sign in to it to link {}",
            provider.name
        );
        proven.then_some(()).ok_or_else(|| AuthError::unprocessable("email_exists", message))
    }

    async fn linked(
        &self,
        db: &mut PgConnection,
        user: &User,
        new: Option<Uuid>,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<(), sqlx::Error> {
        let Some(id) = new else { return Ok(()) };
        let traits = json!({
            "identity_id": id, "provider": provider.name, "provider_id": profile.subject,
        });
        self.note_from(db, Actor::User(user), "identity_linked", traits, device.address).await
    }

    async fn link(
        &self,
        db: &mut PgConnection,
        target: Uuid,
        provider: &Provider,
        profile: &Profile,
        device: &Device,
    ) -> Result<User, AuthError> {
        // First, as when somebody signs in, who then waits for the user.
        let owner = owner(db, provider, profile).await?;
        let user = held(db, target).await?.ok_or_else(|| {
            AuthError::unprocessable("user_not_found", "Linking target user not found")
        })?;
        if let Some(owner) = owner {
            return Err(taken(if owner == user.id { "" } else { " to another user" }));
        }
        let new = user.add_identity(db, provider, profile).await?;
        self.linked(db, &user, new, provider, profile, device).await?;
        if user.email.is_empty() {
            let email = match profile.email() {
                Some(email) if email.verified || !self.confirms() => Some(&email.address),
                Some(_) => {
                    let then =
                        format!("Verify the email with {} in order to link it", provider.name);
                    return Err(unverified(provider, &then));
                }
                None if provider.email_optional => None,
                None => return Err(no_email()),
            };
            sqlx::query("update auth.users set email = $2, is_anonymous = false where id = $1")
                .bind(user.id)
                .bind(email)
                .execute(&mut *db)
                .await?;
            if email.is_some() {
                user.confirm_email(db).await?;
            }
        }
        user.update_providers(db).await?;
        user.reload(db).await
    }

    /// Whether they may change what they sign in with.
    pub(super) fn may_link(&self, signed_in: &SignedIn) -> Result<(), AuthError> {
        if !self.manual_linking {
            let message = "Manual linking is disabled";
            return Err(AuthError::new(StatusCode::NOT_FOUND, "manual_linking_disabled", message));
        }
        if signed_in.user.has_factor() && !signed_in.aal2 {
            let message = "AAL2 session is required to change identities when MFA is enabled.";
            return Err(AuthError::new(StatusCode::UNAUTHORIZED, "insufficient_aal", message));
        }
        Ok(())
    }
}

impl Auth {
    /// The same, asked where the link is written, and held until it is: what ends a session may have come between.
    pub(super) async fn may_still_link(
        &self,
        db: &mut PgConnection,
        signed_in: &SignedIn,
    ) -> Result<(), AuthError> {
        let user = held(db, signed_in.user.id).await?.ok_or_else(AuthError::no_session)?;
        let aal2 = sessions::alive(db, signed_in.session, user.id).await?.aal2 && signed_in.aal2;
        self.may_link(&SignedIn { user, session: signed_in.session, aal2 })
    }
}

/// Theirs is all that is known of them.
fn newcomer<'a>(
    provider: &'a Provider,
    profile: &'a Profile,
    email: &'a str,
    device: &'a Device,
) -> NewUser<'a> {
    NewUser {
        id: Some(profile.newcomer),
        audience: device.audience(),
        email,
        by: Some((&provider.name, &profile.subject)),
        user_metadata: Some(&profile.claims),
        ..NewUser::default()
    }
}

pub async fn unlink(
    State(auth): Shared,
    signed_in: SignedIn,
    Path(id): Path<String>,
    device: Device,
) -> Result<Response, AuthError> {
    auth.may_link(&signed_in)?;
    if !device.means(&signed_in.user) {
        return Err(AuthError::new(StatusCode::FORBIDDEN, "unexpected_audience", OTHERS));
    }
    let id: Uuid = id.parse().map_err(|_| {
        let message = "identity_id must be an UUID";
        AuthError::new(StatusCode::NOT_FOUND, "validation_failed", message)
    })?;
    let mut tx = auth.pool.begin().await?;
    let user = held(&mut tx, signed_in.user.id).await?.ok_or_else(AuthError::no_user)?;
    let identities = user.identities.as_ref().and_then(Value::as_array).cloned();
    let (gone, kept): (Vec<_>, Vec<_>) = identities
        .unwrap_or_default()
        .into_iter()
        .partition(|identity| identity["identity_id"] == json!(id));
    if gone.len() + kept.len() <= 1 {
        let message = "User must have at least 1 identity after unlinking";
        return Err(AuthError::unprocessable("single_identity_not_deletable", message));
    }
    if gone.is_empty() {
        return Err(AuthError::unprocessable("identity_not_found", "Identity doesn't exist"));
    }
    sqlx::query("delete from auth.identities where id = $1").bind(id).execute(&mut *tx).await?;
    let phone = gone[0]["provider"] == "phone";
    let traits = json!({
        "identity_id": id, "provider": gone[0]["provider"], "provider_id": gone[0]["id"],
    });
    let action = "identity_unlinked";
    auth.note_from(&mut tx, Actor::User(&user), action, traits, device.address).await?;
    if phone {
        sqlx::query("update auth.users set phone = null, phone_confirmed_at = null where id = $1")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        user.end_pending(&mut tx).await?;
    }
    if !phone
        && !user.email.is_empty()
        && !kept.iter().any(|identity| identity["email"] == user.email)
    {
        let email: Option<String> = sqlx::query_scalar(
            "select email from auth.identities i
             where user_id = $1 and identity_data->>'email_verified' = 'true' and not exists (
               select from auth.users u where u.email = i.email and u.id <> $1 and not is_sso_user
             ) order by created_at limit 1",
        )
        .bind(user.id)
        .fetch_optional(&mut *tx)
        .await?;
        // Their phone is enough to come in by.
        let by_phone = auth.texter.is_some()
            && user.phone_confirmed_at.is_some()
            && kept.iter().any(|identity| identity["provider"] == "phone");
        if email.is_none() && !by_phone {
            let message = "Unable to unlink identity due to email conflict";
            let code = "email_conflict_identity_not_deletable";
            return Err(AuthError::unprocessable(code, message));
        }
        sqlx::query(
            "update auth.users set email = $2,
               email_confirmed_at = case when $2::text is null then null else email_confirmed_at end
             where id = $1",
        )
        .bind(user.id)
        .bind(email)
        .execute(&mut *tx)
        .await?;
        user.end_pending(&mut tx).await?;
    }
    user.update_providers(&mut tx).await?;
    let now = user.reload(&mut tx).await?;
    tx.commit().await?;
    let provider = gone[0]["provider"].as_str().unwrap_or_default();
    auth.notify(&now, &user.email, Notice::Unlinked { provider }, &device).await;
    Ok(Json(json!({})).into_response())
}
