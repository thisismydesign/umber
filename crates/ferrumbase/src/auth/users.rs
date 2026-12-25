use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::error::AuthError;
use super::hooks::Point;
use super::sessions::Device;
use super::{Admin, Auth, Input, Shared, pkce, sessions};

/// GoTrue finds users by this column, which only its hosted form ever set to anything else.
pub const INSTANCE: Uuid = Uuid::nil();

#[derive(Clone, sqlx::FromRow, Serialize)]
pub struct User {
    pub id: Uuid,
    pub aud: Option<String>,
    pub role: Option<String>,
    /// Empty for a guest.
    pub email: String,
    #[serde(skip)]
    pub encrypted_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_confirmed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invited_at: Option<DateTime<Utc>>,
    pub phone: String,
    /// Asked for, and not theirs until it is confirmed.
    #[sqlx(rename = "email_change")]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub new_email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_change_sent_at: Option<DateTime<Utc>>,
    #[serde(skip)]
    email_change_confirm_status: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reauthentication_sent_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_sent_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_sent_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sign_in_at: Option<DateTime<Utc>>,
    #[sqlx(rename = "raw_app_meta_data")]
    pub app_metadata: Value,
    #[sqlx(rename = "raw_user_meta_data")]
    pub user_metadata: Value,
    #[sqlx(skip)]
    pub identities: Option<Value>,
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub factors: Option<Value>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banned_until: Option<DateTime<Utc>>,
    pub is_anonymous: bool,
}

/// Every column [`User`] reads, with the gaps GoTrue may leave filled in.
macro_rules! select {
    ($rest:literal) => {
        concat!(
            "select id, aud, role, coalesce(email, '') as email, encrypted_password, email_confirmed_at,
               invited_at, coalesce(email_change, '') as email_change, email_change_sent_at,
               coalesce(email_change_confirm_status, 0) as email_change_confirm_status, reauthentication_sent_at,
               coalesce(phone, '') as phone, confirmation_sent_at, confirmed_at, recovery_sent_at,
               last_sign_in_at, coalesce(raw_app_meta_data, '{}') as raw_app_meta_data,
               coalesce(raw_user_meta_data, '{}') as raw_user_meta_data, created_at, updated_at,
               banned_until, is_anonymous
             from auth.users ",
            $rest
        )
    };
}

impl User {
    pub fn is_banned(&self) -> bool {
        self.banned_until.is_some_and(|until| until > Utc::now())
    }

    /// Whether they have a second factor that works.
    pub fn has_factor(&self) -> bool {
        let factors = self.factors.as_ref().and_then(Value::as_array).into_iter().flatten();
        factors.into_iter().any(|factor| factor["status"] == "verified")
    }

    pub async fn by_id(db: &mut PgConnection, id: Uuid) -> Result<Option<Self>, sqlx::Error> {
        let user = sqlx::query_as(select!("where id = $1 and deleted_at is null"));
        let user = user.bind(id).fetch_optional(&mut *db).await?;
        Self::whole(db, user).await
    }

    pub async fn by_email(db: &mut PgConnection, email: &str) -> Result<Option<Self>, sqlx::Error> {
        let user =
            sqlx::query_as(select!("where email = $1 and not is_sso_user and deleted_at is null"));
        let user = user.bind(email).fetch_optional(&mut *db).await?;
        Self::whole(db, user).await
    }

    async fn whole(db: &mut PgConnection, user: Option<Self>) -> Result<Option<Self>, sqlx::Error> {
        let Some(mut user) = user else { return Ok(None) };
        (user.identities, user.factors) = sqlx::query_as(
            "select (select coalesce(jsonb_agg(jsonb_build_object(
               'identity_id', id, 'id', provider_id, 'user_id', user_id, 'identity_data', identity_data,
               'provider', provider, 'last_sign_in_at', last_sign_in_at, 'created_at', created_at,
               'updated_at', updated_at, 'email', email) order by created_at), '[]')
             from auth.identities where user_id = $1),
             (select jsonb_agg(jsonb_build_object(
               'id', id, 'status', status, 'factor_type', factor_type, 'phone', coalesce(phone, ''),
               'last_challenged_at', last_challenged_at, 'created_at', created_at, 'updated_at', updated_at)
               || case when coalesce(friendly_name, '') = '' then '{}' else jsonb_build_object('friendly_name', friendly_name) end
               order by created_at)
             from auth.mfa_factors where user_id = $1)",
        )
        .bind(user.id)
        .fetch_one(db)
        .await?;
        Ok(Some(user))
    }

    /// The user again, after a change in the same transaction.
    pub async fn reload(&self, db: &mut PgConnection) -> Result<Self, AuthError> {
        Self::by_id(db, self.id).await?.ok_or_else(AuthError::no_user)
    }

    pub async fn confirm_email(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set email_confirmed_at = now(), updated_at = now(),
               raw_user_meta_data = coalesce(raw_user_meta_data, '{}') || '{\"email_verified\": true}'
             where id = $1 and email_confirmed_at is null",
        )
        .bind(self.id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Every one-time token of theirs, in both places GoTrue looks for them.
    pub async fn forget_tokens(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with gone as (delete from auth.one_time_tokens where user_id = $1)
             update auth.users set confirmation_token = '', recovery_token = '', email_change_token_new = '',
               email_change_token_current = '', reauthentication_token = '' where id = $1",
        )
        .bind(self.id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Keeps the user as they are until `db` is done, if they still have the address they were read with.
    pub async fn hold(&self, db: &mut PgConnection) -> Result<(), AuthError> {
        let same: Option<bool> = sqlx::query_scalar(
            "select coalesce(email, '') = $2 from auth.users where id = $1 for no key update",
        )
        .bind(self.id)
        .bind(&self.email)
        .fetch_optional(db)
        .await?;
        same.filter(|same| *same).map(drop).ok_or_else(AuthError::no_user)
    }

    /// Refuses an address that somebody else has.
    pub async fn not_taken(&self, db: &mut PgConnection, email: &str) -> Result<(), AuthError> {
        match Self::by_email(db, email).await? {
            Some(other) if other.id != self.id => Err(AuthError::email_exists()),
            _ => Ok(()),
        }
    }

    pub fn wanting(self, new_email: String) -> Self {
        Self { new_email, ..self }
    }

    /// Notes the address they want. What was agreed to for another one no longer counts.
    pub async fn begin_change(&self, db: &mut PgConnection, to: &str) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with before as (select id, email_change = $2 as same from auth.users where id = $1 for no key update),
             gone as (
               delete from auth.one_time_tokens t using before b
               where t.user_id = b.id and b.same is not true
                 and t.token_type in ('email_change_token_new', 'email_change_token_current')
             )
             update auth.users u set email_change = $2, email_change_sent_at = now(),
               email_change_confirm_status = 0, updated_at = now(),
               email_change_token_new = case when b.same then email_change_token_new else '' end,
               email_change_token_current = case when b.same then email_change_token_current else '' end
             from before b where u.id = b.id",
        )
        .bind(self.id)
        .bind(to)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Whether one of the two addresses has agreed to the change.
    pub fn half_changed(&self) -> bool {
        self.email_change_confirm_status > 0
    }

    /// Spends the one of the two tokens that is `stored` so, and waits for the other.
    pub async fn agree_to_change(
        &self,
        db: &mut PgConnection,
        stored: &str,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set email_change_confirm_status = 1, updated_at = now(),
               email_change_token_new = case $2 when 'email_change_token_new' then '' else email_change_token_new end,
               email_change_token_current =
                 case $2 when 'email_change_token_current' then '' else email_change_token_current end
             where id = $1",
        )
        .bind(self.id)
        .bind(stored)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Makes `to` their confirmed address, by which a guest becomes a member. `proven` says that a mail to it was
    /// opened, and not only that nobody asks for one.
    pub async fn change_address(
        &self,
        db: &mut PgConnection,
        to: &str,
        proven: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set email = $2, email_change = '', email_change_confirm_status = 0,
               is_anonymous = false, updated_at = now() where id = $1",
        )
        .bind(self.id)
        .bind(to)
        .execute(&mut *db)
        .await?;
        self.forget_tokens(db).await?;
        pkce::forget(db, self.id).await?;
        self.confirm_email(db).await?;
        self.identify(db, to, proven).await
    }

    /// Records that they may sign in with an address.
    pub async fn identify(
        &self,
        db: &mut PgConnection,
        email: &str,
        verified: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "insert into auth.identities as i (provider_id, user_id, provider, identity_data,
               last_sign_in_at, created_at, updated_at)
             values ($1::text, $1, 'email', jsonb_build_object('sub', $1, 'email', $2::text,
               'email_verified', $3::boolean, 'phone_verified', false), now(), now(), now())
             on conflict (provider_id, provider) do update set updated_at = now(),
               identity_data = i.identity_data || excluded.identity_data - 'phone_verified'",
        )
        .bind(self.id)
        .bind(email)
        .bind(verified)
        .execute(&mut *db)
        .await?;
        self.update_providers(db).await
    }

    /// Records that their address is theirs, as a mail that was opened or an administrator shows.
    pub async fn verify_identities(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        let noted = sqlx::query(
            "update auth.identities set updated_at = now(),
               identity_data = identity_data || '{\"email_verified\": true}'
             where user_id = $1 and email = $2",
        )
        .bind(self.id)
        .bind(&self.email)
        .execute(&mut *db)
        .await?
        .rows_affected();
        // An import may have left them without one.
        if noted == 0 && !self.email.is_empty() {
            self.identify(db, &self.email, true).await?;
        }
        Ok(())
    }

    /// Ends the user's other sessions too, and a change of address they may have asked for: whoever changes a password
    /// may no longer trust them.
    pub async fn set_password(
        &self,
        db: &mut PgConnection,
        hash: &str,
        except: Option<Uuid>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set encrypted_password = $2, email_change = '',
               email_change_confirm_status = 0, updated_at = now() where id = $1",
        )
        .bind(self.id)
        .bind(hash)
        .execute(&mut *db)
        .await?;
        self.forget_tokens(db).await?;
        sessions::end(db, self.id, except).await
    }

    /// Merges the way GoTrue does: a key given as null goes, the rest replace theirs. In one statement on the row as
    /// it is then, so that nobody's older copy undoes another's change.
    pub async fn merge_metadata(
        &self,
        db: &mut PgConnection,
        app: Option<&Map<String, Value>>,
        user: Option<&Map<String, Value>>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set updated_at = now(),
               raw_app_meta_data = case when $2::jsonb is null then raw_app_meta_data else (
                 select coalesce(jsonb_object_agg(key, value), '{}')
                 from jsonb_each(case jsonb_typeof(raw_app_meta_data) when 'object' then raw_app_meta_data else '{}' end || $2) where value <> 'null'
               ) end,
               raw_user_meta_data = case when $3::jsonb is null then raw_user_meta_data else (
                 select coalesce(jsonb_object_agg(key, value), '{}')
                 from jsonb_each(case jsonb_typeof(raw_user_meta_data) when 'object' then raw_user_meta_data else '{}' end || $3) where value <> 'null'
               ) end
             where id = $1",
        )
        .bind(self.id)
        .bind(app.map(sqlx::types::Json))
        .bind(user.map(sqlx::types::Json))
        .execute(db)
        .await?;
        Ok(())
    }
}

/// An account to be made.
#[derive(Clone, Copy, Default)]
pub struct NewUser<'a> {
    pub id: Option<Uuid>,
    /// None makes a guest, unless they come `by` a provider.
    pub email: &'a str,
    /// The provider that vouches for them, and who they are there; `user_metadata` is then what it says of them.
    pub by: Option<(&'a str, &'a str)>,
    pub password_hash: Option<&'a str>,
    pub confirmed: bool,
    /// By themselves, in which case GoTrue keeps their claims and their data as one, in both places.
    pub signed_up: bool,
    pub role: Option<&'a str>,
    pub app_metadata: Option<&'a Map<String, Value>>,
    pub user_metadata: Option<&'a Map<String, Value>>,
}

impl NewUser<'_> {
    /// The user as they would be, triggers and all, and what makes the same one later.
    pub async fn rehearse(self, pool: &PgPool) -> Result<(User, Self), AuthError> {
        let new = Self { id: self.id.or_else(|| Some(Uuid::new_v4())), ..self };
        let mut tx = pool.begin().await?;
        let user = new.create(&mut tx).await?;
        // Those that wait for the end of the transaction would never run.
        sqlx::query("set constraints all immediate").execute(&mut *tx).await?;
        tx.rollback().await?;
        Ok((user, new))
    }

    pub async fn create(self, db: &mut PgConnection) -> Result<User, AuthError> {
        let id = self.id.unwrap_or_else(Uuid::new_v4);
        let own_id = id.to_string();
        let (provider, id_there) = self.by.unwrap_or(("email", &own_id));
        let guest = self.email.is_empty() && self.by.is_none();
        // GoTrue cannot read a null in the token columns, so they are empty from the start.
        sqlx::query(
            "insert into auth.users (instance_id, id, aud, role, email, encrypted_password,
               raw_app_meta_data, raw_user_meta_data, created_at, updated_at, confirmation_token,
               recovery_token, email_change_token_new, email_change, is_anonymous)
             values ($1, $2, 'authenticated', $3, nullif($4, ''), $5,
               case when $7 then '{}' else jsonb_build_object('provider', $8::text, 'providers', array[$8]) end,
               coalesce($6, '{}'), now(), now(), '', '', '', '', $7)",
        )
        .bind(INSTANCE)
        .bind(id)
        .bind(self.role.unwrap_or("authenticated"))
        .bind(self.email)
        .bind(self.password_hash.unwrap_or_default())
        .bind(self.user_metadata.map(sqlx::types::Json))
        .bind(guest)
        .bind(provider)
        .execute(&mut *db)
        .await?;
        if guest {
            return User::by_id(db, id).await?.ok_or_else(AuthError::no_user);
        }
        let own = json!({
            "sub": id, "email": self.email, "phone_verified": false,
            // Whoever signs up may have anyone's; an administrator confirms only what they know.
            "email_verified": self.confirmed && !self.signed_up,
        });
        let own = own
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, claim)| (name.clone(), claim.clone()));
        let all = self.signed_up || self.by.is_some();
        let data = self.user_metadata.filter(|_| all).cloned().unwrap_or_default();
        let own = own.filter(|_| self.by.is_none());
        let claims: Map<String, Value> = data.into_iter().chain(own).collect();
        sqlx::query(
            "insert into auth.identities (provider_id, user_id, provider, identity_data,
               last_sign_in_at, created_at, updated_at)
             values ($1, $2, $3, $4, now(), now(), now())",
        )
        .bind(id_there)
        .bind(id)
        .bind(provider)
        .bind(sqlx::types::Json(&claims))
        .execute(&mut *db)
        .await?;
        let user = User::by_id(db, id).await?.ok_or_else(AuthError::no_user)?;
        let user_metadata = if self.signed_up { Some(&claims) } else { self.user_metadata };
        user.merge_metadata(db, self.app_metadata, user_metadata).await?;
        if self.confirmed {
            user.confirm_email(db).await?;
        }
        user.reload(db).await
    }
}

impl Auth {
    /// The user somebody would be, and what makes them, if the hook that hears of new people lets them in.
    pub async fn expected<'a>(
        &self,
        new: NewUser<'a>,
        device: &Device,
    ) -> Result<(User, NewUser<'a>), AuthError> {
        let (user, new) = new.rehearse(&self.pool).await?;
        self.hooks.ask(&self.pool, Point::NewUser, device, json!({ "user": user })).await?;
        Ok((user, new))
    }

    /// The same where nobody else needs to know them before.
    pub async fn admitted<'a>(
        &self,
        new: NewUser<'a>,
        device: &Device,
    ) -> Result<NewUser<'a>, AuthError> {
        if self.hooks.has(Point::NewUser) {
            return Ok(self.expected(new, device).await?.1);
        }
        Ok(NewUser { id: new.id.or_else(|| Some(Uuid::new_v4())), ..new })
    }
}

/// The address as accounts are keyed by it, if it is one.
pub fn address(value: &Value) -> Result<String, AuthError> {
    let email = value.as_str().unwrap_or_default().trim().to_lowercase();
    let name = |c: char| c.is_ascii_alphanumeric() || ".!#$%&'*+/=?^_`{|}~-".contains(c);
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let valid = email.len() <= 255
        && email.split_once('@').is_some_and(|(local, host)| {
            !local.is_empty() && local.chars().all(name) && host.split('.').all(label)
        });
    if valid {
        Ok(email)
    } else {
        Err(AuthError::invalid("Unable to validate email address: invalid format"))
    }
}

/// An hour as `1h`, any sum such as `1h30m`, or `none`.
fn ban(value: &Value) -> Result<Option<DateTime<Utc>>, AuthError> {
    let text = value.as_str().unwrap_or_default();
    if text == "none" {
        return Ok(None);
    }
    let mut seconds = 0_i64;
    let mut number = String::new();
    for c in text.chars() {
        let unit = match c {
            '0'..='9' => {
                number.push(c);
                continue;
            }
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => 0,
        };
        // A bad unit, or a unit without a number, makes the whole nonsense.
        let amount = number.parse::<i64>().ok().filter(|_| unit > 0);
        seconds = amount
            .and_then(|amount| amount.checked_mul(unit)?.checked_add(seconds))
            .unwrap_or(i64::MIN / 2);
        number.clear();
    }
    TimeDelta::try_seconds(seconds)
        .filter(|length| *length > TimeDelta::zero() && number.is_empty())
        .and_then(|length| Utc::now().checked_add_signed(length))
        .map(Some)
        .ok_or_else(|| AuthError::invalid(format!("invalid format for ban duration: {text:?}")))
}

fn unsupported(body: &Value) -> Result<(), AuthError> {
    if body["phone"].as_str().is_some_and(|phone| !phone.is_empty()) {
        return Err(AuthError::unsupported("Signing in by phone"));
    }
    Ok(())
}

pub async fn create(
    State(auth): Shared,
    _: Admin,
    Input(body): Input,
) -> Result<Response, AuthError> {
    unsupported(&body)?;
    if body["email"].as_str().is_none_or(str::is_empty) {
        return Err(AuthError::invalid("Cannot create a user without either an email or phone"));
    }
    let email = address(&body["email"])?;
    let id = match &body["id"] {
        Value::Null => None,
        id => Some(
            id.as_str()
                .and_then(|id| id.parse().ok())
                .ok_or_else(|| AuthError::invalid("ID must be a UUID"))?,
        ),
    };
    let banned_until = match &body["ban_duration"] {
        Value::Null => None,
        duration => ban(duration)?,
    };
    let hash = match (body["password"].as_str(), body["password_hash"].as_str()) {
        (Some(password), _) if !password.is_empty() => {
            auth.passwords.check(password)?;
            Some(auth.passwords.hash(password).await)
        }
        (_, Some(hash)) if hash.starts_with("$2") => Some(hash.to_owned()),
        (_, Some(_)) => return Err(AuthError::invalid("password_hash must be a bcrypt hash")),
        _ => None,
    };
    let mut tx = auth.pool.begin().await?;
    if User::by_email(&mut tx, &email).await?.is_some() {
        return Err(AuthError::email_exists());
    }
    let new = NewUser {
        id,
        email: &email,
        by: None,
        password_hash: hash.as_deref(),
        confirmed: body["email_confirm"].as_bool().unwrap_or(false),
        signed_up: false,
        role: body["role"].as_str().filter(|role| !role.is_empty()),
        app_metadata: body["app_metadata"].as_object(),
        user_metadata: body["user_metadata"].as_object(),
    };
    let user = new.create(&mut tx).await?;
    set_ban(&mut tx, user.id, banned_until).await?;
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(user).into_response())
}

async fn set_ban(
    db: &mut PgConnection,
    id: Uuid,
    until: Option<DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    sqlx::query("update auth.users set banned_until = $2 where id = $1")
        .bind(id)
        .bind(until)
        .execute(db)
        .await?;
    Ok(())
}

pub fn id(text: &str) -> Result<Uuid, AuthError> {
    text.parse().map_err(|_| {
        AuthError::new(StatusCode::NOT_FOUND, "validation_failed", "user_id must be an UUID")
    })
}

pub async fn read(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
) -> Result<Response, AuthError> {
    let mut db = auth.pool.acquire().await?;
    let user = User::by_id(&mut db, id(&user)?).await?.ok_or_else(AuthError::no_user)?;
    Ok(Json(user).into_response())
}

pub async fn update(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    unsupported(&body)?;
    let id = id(&user)?;
    let email = match &body["email"] {
        Value::Null => None,
        email => Some(address(email)?),
    };
    let banned_until = match &body["ban_duration"] {
        Value::Null => None,
        duration => Some(ban(duration)?),
    };
    let hash = match body["password"].as_str().filter(|password| !password.is_empty()) {
        Some(password) => {
            auth.passwords.check(password)?;
            Some(auth.passwords.hash(password).await)
        }
        None => None,
    };
    let mut tx = auth.pool.begin().await?;
    let user = User::by_id(&mut tx, id).await?.ok_or_else(AuthError::no_user)?;
    if let Some(email) = email {
        // Another address that was asked for before is not wanted any more.
        sqlx::query(
            "update auth.users set email = $2, email_change = '', email_change_confirm_status = 0,
               updated_at = now() where id = $1",
        )
        .bind(id)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
        let confirmed = body["email_confirm"].as_bool() == Some(true);
        user.identify(&mut tx, &email, confirmed).await?;
        if confirmed {
            sqlx::query("update auth.users set is_anonymous = false where id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        // They show whose the old address is.
        user.forget_tokens(&mut tx).await?;
        pkce::forget(&mut tx, id).await?;
    }
    if let Some(role) = body["role"].as_str().filter(|role| !role.is_empty()) {
        sqlx::query("update auth.users set role = $2 where id = $1")
            .bind(id)
            .bind(role)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(hash) = hash {
        user.set_password(&mut tx, &hash, None).await?;
    }
    if let Some(until) = banned_until {
        set_ban(&mut tx, id, until).await?;
    }
    let (app, own) = (body["app_metadata"].as_object(), body["user_metadata"].as_object());
    user.merge_metadata(&mut tx, app, own).await?;
    if body["email_confirm"].as_bool() == Some(true) {
        let user = user.reload(&mut tx).await?;
        user.confirm_email(&mut tx).await?;
        user.verify_identities(&mut tx).await?;
    }
    let user = user.reload(&mut tx).await?;
    tx.commit().await?;
    Ok(Json(user).into_response())
}

pub async fn delete(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    if body["should_soft_delete"].as_bool() == Some(true) {
        return Err(AuthError::unsupported("Soft deletion"));
    }
    let deleted = sqlx::query("delete from auth.users where id = $1")
        .bind(id(&user)?)
        .execute(&auth.pool)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(AuthError::no_user());
    }
    Ok(Json(json!({})).into_response())
}

#[derive(Deserialize)]
pub struct Page {
    page: Option<String>,
    per_page: Option<String>,
    filter: Option<String>,
}

const PER_PAGE: i64 = 50;

pub async fn list(
    State(auth): Shared,
    _: Admin,
    Query(query): Query<Page>,
) -> Result<Response, AuthError> {
    let number = |text: &Option<String>, default: i64| match text.as_deref() {
        None | Some("") => Ok(default),
        Some(text) => {
            let number = text.parse::<u32>().ok().map(i64::from).filter(|number| *number > 0);
            number.ok_or_else(|| AuthError::invalid("Bad Pagination Parameters"))
        }
    };
    let (page, per_page) = (number(&query.page, 1)?, number(&query.per_page, PER_PAGE)?);
    let filter = query.filter.unwrap_or_default();
    let mut tx = auth.pool.begin().await?;
    let total: i64 = sqlx::query_scalar(
        "select count(*) from auth.users where strpos(lower(coalesce(email, '')), lower($1)) > 0 or $1 = ''",
    )
    .bind(&filter)
    .fetch_one(&mut *tx)
    .await?;
    let users: Vec<User> = sqlx::query_as(select!(
        "where strpos(lower(coalesce(email, '')), lower($1)) > 0 or $1 = ''
         order by created_at desc, id limit $2 offset $3"
    ))
    .bind(&filter)
    .bind(per_page)
    .bind((page - 1) * per_page)
    .fetch_all(&mut *tx)
    .await?;

    // auth-js reads the page numbers out of these.
    let last = ((total + per_page - 1) / per_page).max(1);
    let link = |page: i64, rel: &str| {
        let filter = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("filter", &filter)
            .finish();
        let filter = if filter == "filter=" { String::new() } else { format!("{filter}&") };
        format!("</admin/users?{filter}page={page}&per_page={per_page}>; rel=\"{rel}\"")
    };
    let mut links = vec![link(last, "last")];
    if page < last {
        links.insert(0, link(page + 1, "next"));
    }
    let headers = [(header::LINK.as_str(), links.join(", ")), ("x-total-count", total.to_string())];
    let body = json!({ "users": users, "aud": "authenticated" });
    Ok((headers, Json(body)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_addresses_as_gotrue_does() {
        for (given, kept) in [
            (" Ada@Example.Test ", "ada@example.test"),
            ("a.b+c@localhost", "a.b+c@localhost"),
            ("o'hara@x-y.example", "o'hara@x-y.example"),
        ] {
            assert_eq!(address(&json!(given)).unwrap(), kept);
        }
        let long = format!("{}@x.test", "a".repeat(250));
        for bad in
            ["", "ada", "@x.test", "a b@x.test", "a@", "a@-x.test", "a@x..test", "é@x", &long]
        {
            assert!(address(&json!(bad)).is_err(), "{bad}");
        }
        assert!(address(&json!(7)).is_err());
    }

    #[test]
    fn reads_ban_durations() {
        let minutes = |text: &str| {
            let until = ban(&json!(text)).unwrap().unwrap();
            (until - Utc::now() + TimeDelta::seconds(5)).num_minutes()
        };
        assert_eq!((minutes("1h30m"), minutes("120s"), minutes("24h")), (90, 2, 1440));
        assert!(ban(&json!("none")).unwrap().is_none());
        for bad in ["", "soon", "1", "h", "0s", "1h5", "1d2h", "99999999999999999h"] {
            assert!(ban(&json!(bad)).is_err(), "{bad}");
        }
    }
}
