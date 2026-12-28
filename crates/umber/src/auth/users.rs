use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::audit::{Actor, whom};
use super::error::AuthError;
use super::hashes::Hash;
use super::hooks::Point;
use super::pages::{Page, paged};
use super::sessions::Device;
use super::sms::number;
use super::{AUDIENCE, Admin, Auth, Input, Shared, pkce, sessions};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_confirmed_at: Option<DateTime<Utc>>,
    #[sqlx(rename = "phone_change")]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub new_phone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_change_sent_at: Option<DateTime<Utc>>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_at: Option<DateTime<Utc>>,
}

/// Every column [`User`] reads, with the gaps GoTrue may leave filled in.
macro_rules! select {
    ($rest:literal) => {
        concat!(
            "select id, aud, role, coalesce(email, '') as email, encrypted_password, email_confirmed_at,
               invited_at, coalesce(email_change, '') as email_change, email_change_sent_at,
               coalesce(email_change_confirm_status, 0) as email_change_confirm_status, reauthentication_sent_at,
               coalesce(phone, '') as phone, phone_confirmed_at,
               coalesce(phone_change, '') as phone_change, phone_change_sent_at, confirmation_sent_at, confirmed_at, recovery_sent_at,
               last_sign_in_at, coalesce(raw_app_meta_data, '{}') as raw_app_meta_data,
               coalesce(raw_user_meta_data, '{}') as raw_user_meta_data, created_at, updated_at,
               banned_until, is_anonymous, deleted_at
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
        self.factors().any(|factor| factor["status"] == "verified")
    }

    pub fn is_of(&self, audience: &str) -> bool {
        self.aud.as_deref().unwrap_or(AUDIENCE) == audience
    }

    pub fn has_identity(&self, provider: &str) -> bool {
        let all = self.identities.as_ref().and_then(Value::as_array).into_iter().flatten();
        all.into_iter().any(|identity| identity["provider"] == provider)
    }

    pub fn factors(&self) -> impl Iterator<Item = &Value> {
        self.factors.as_ref().and_then(Value::as_array).into_iter().flatten()
    }

    pub async fn by_id(db: &mut PgConnection, id: Uuid) -> Result<Option<Self>, sqlx::Error> {
        let user = sqlx::query_as(select!("where id = $1 and deleted_at is null"));
        let user = user.bind(id).fetch_optional(&mut *db).await?;
        Self::whole(db, user).await
    }

    /// Also one of whom nothing but a trace is left.
    pub async fn trace(db: &mut PgConnection, id: Uuid) -> Result<Option<Self>, sqlx::Error> {
        let user = sqlx::query_as(select!("where id = $1"));
        let user = user.bind(id).fetch_optional(&mut *db).await?;
        Self::whole(db, user).await
    }

    pub async fn by_email(db: &mut PgConnection, email: &str) -> Result<Option<Self>, sqlx::Error> {
        let user =
            sqlx::query_as(select!("where email = $1 and not is_sso_user and deleted_at is null"));
        let user = user.bind(email).fetch_optional(&mut *db).await?;
        Self::whole(db, user).await
    }

    pub async fn by_phone(db: &mut PgConnection, phone: &str) -> Result<Option<Self>, sqlx::Error> {
        let user = sqlx::query_as(select!("where phone = $1 and deleted_at is null"));
        let user = user.bind(phone).fetch_optional(&mut *db).await?;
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
               || case when web_authn_aaguid is null then '{}' else jsonb_build_object('web_authn_aaguid', web_authn_aaguid) end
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

    pub async fn confirm_phone(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set phone_confirmed_at = coalesce(phone_confirmed_at, now()),
               is_anonymous = false, updated_at = now() where id = $1",
        )
        .bind(self.id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Makes `to` their confirmed number, by which a guest becomes a member. `proven` says that a code sent to it was
    /// given, or that an administrator knows.
    pub async fn change_phone(
        &self,
        db: &mut PgConnection,
        to: &str,
        proven: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set phone = $2, phone_confirmed_at = now(),
               is_anonymous = false, updated_at = now() where id = $1",
        )
        .bind(self.id)
        .bind(to)
        .execute(&mut *db)
        .await?;
        self.end_pending(db).await?;
        self.identify_phone(db, to, proven).await
    }

    /// Records that they may sign in with a number.
    pub async fn identify_phone(
        &self,
        db: &mut PgConnection,
        phone: &str,
        verified: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "insert into auth.identities as i (provider_id, user_id, provider, identity_data,
               last_sign_in_at, created_at, updated_at)
             values ($1::text, $1, 'phone', jsonb_build_object('sub', $1, 'phone', $2::text,
               'phone_verified', $3::boolean, 'email_verified', false), now(), now(), now())
             on conflict (provider_id, provider) do update set updated_at = now(),
               identity_data = i.identity_data || excluded.identity_data - 'email_verified'",
        )
        .bind(self.id)
        .bind(phone)
        .bind(verified)
        .execute(&mut *db)
        .await?;
        self.update_providers(db).await
    }

    /// Ends whatever was asked for before a new password, address or number, which may be somebody else's wish: changes
    /// of either, every code and link that is out, and those that would add a provider. A resend under way finds that
    /// out with [`User::still_wants`]. Every
    /// route to such a change MUST come through here, but for a provider that brings an account its first address.
    pub async fn end_pending(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "update auth.users set email_change = '', email_change_confirm_status = 0, phone_change = '',
               updated_at = now() where id = $1",
        )
        .bind(self.id)
        .execute(&mut *db)
        .await?;
        self.forget_tokens(db).await?;
        pkce::forget(db, self.id).await
    }

    /// [`User::hold`], if they are also still waiting for the same address and number.
    pub async fn still_wants(&self, db: &mut PgConnection) -> Result<(), AuthError> {
        self.hold(db).await?;
        let now = self.reload(db).await?;
        let same = (&now.new_email, &now.new_phone) == (&self.new_email, &self.new_phone);
        same.then_some(()).ok_or_else(AuthError::no_user)
    }

    /// Every one-time token of theirs, in both places GoTrue looks for them.
    pub async fn forget_tokens(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "with gone as (delete from auth.one_time_tokens where user_id = $1)
             update auth.users set confirmation_token = '', recovery_token = '', email_change_token_new = '',
               email_change_token_current = '', reauthentication_token = '', phone_change_token = '' where id = $1",
        )
        .bind(self.id)
        .execute(db)
        .await?;
        Ok(())
    }

    /// Keeps the user as they are until `db` is done, if they still have the address and number they were read with.
    pub async fn hold(&self, db: &mut PgConnection) -> Result<(), AuthError> {
        let same: Option<bool> = sqlx::query_scalar(
            "select coalesce(email, '') = $2 and coalesce(phone, '') = $3 from auth.users
             where id = $1 for no key update",
        )
        .bind(self.id)
        .bind(&self.email)
        .bind(&self.phone)
        .fetch_optional(db)
        .await?;
        same.filter(|same| *same).map(drop).ok_or_else(AuthError::no_user)
    }

    /// Refuses a number that somebody else has.
    pub async fn phone_not_taken(
        &self,
        db: &mut PgConnection,
        phone: &str,
    ) -> Result<(), AuthError> {
        match Self::by_phone(db, phone).await? {
            Some(other) if other.id != self.id => Err(AuthError::phone_exists()),
            _ => Ok(()),
        }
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
            "update auth.users set email = $2, is_anonymous = false,
               updated_at = now() where id = $1",
        )
        .bind(self.id)
        .bind(to)
        .execute(&mut *db)
        .await?;
        self.end_pending(db).await?;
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
            "update auth.users set encrypted_password = $2, updated_at = now() where id = $1",
        )
        .bind(self.id)
        .bind(hash)
        .execute(&mut *db)
        .await?;
        self.end_pending(db).await?;
        sessions::end(db, self.id, except).await
    }

    /// Leaves the account, which other rows may refer to, with nothing that says whose it was. Whoever knows an
    /// address can tell that it had this one, and nobody else.
    async fn leave_a_trace(&self, db: &mut PgConnection) -> Result<(), sqlx::Error> {
        if self.deleted_at.is_some() {
            return Ok(());
        }
        macro_rules! hidden {
            ($text:literal) => {
                concat!(
                    "translate(encode(sha256(convert_to(",
                    $text,
                    ", 'utf8')), 'base64'), '+/=', '-_')"
                )
            };
        }
        sqlx::query(concat!(
            "update auth.users set email = ",
            hidden!("id || coalesce(email, '')"),
            ", phone = left(",
            hidden!("id || coalesce(phone, '')"),
            ", 15), email_change = ",
            hidden!("id || email_change"),
            ", phone_change = left(",
            hidden!("id || coalesce(phone_change, '')"),
            ", 15), encrypted_password = null, raw_app_meta_data = '{}', raw_user_meta_data = '{}',
             deleted_at = now(), updated_at = now() where id = $1"
        ))
        .bind(self.id)
        .execute(&mut *db)
        .await?;
        sqlx::query(concat!(
            "update auth.identities set identity_data = '{}', updated_at = now(), provider_id = ",
            hidden!("user_id || provider || ':' || provider_id"),
            " where user_id = $1"
        ))
        .bind(self.id)
        .execute(&mut *db)
        .await?;
        sqlx::query(
            "with factors as (delete from auth.mfa_factors where user_id = $1)
             delete from auth.webauthn_credentials where user_id = $1",
        )
        .bind(self.id)
        .execute(&mut *db)
        .await?;
        self.forget_tokens(db).await?;
        sessions::end(db, self.id, None).await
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
    /// The usual one if empty.
    pub audience: &'a str,
    /// None makes a guest, unless they come with a phone or `by` a provider.
    pub email: &'a str,
    pub phone: &'a str,
    /// The provider that vouches for them, and who they are there; `user_metadata` is then what it says of them.
    pub by: Option<(&'a str, &'a str)>,
    pub password_hash: Option<&'a str>,
    pub confirmed: bool,
    pub phone_confirmed: bool,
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
        // Whoever signs up may have anyone's; an administrator confirms only what they know.
        let email = json!({
            "sub": id, "email": self.email, "phone_verified": false,
            "email_verified": self.confirmed && !self.signed_up,
        });
        let mut phone = json!({ "sub": id, "phone_verified": false, "email_verified": false });
        if !self.signed_up {
            phone["phone"] = json!(self.phone);
        }
        let mut identities = match self.by {
            Some((provider, id_there)) => vec![(provider, id_there, json!({}))],
            None => vec![("email", own_id.as_str(), email), ("phone", &own_id, phone)],
        };
        identities.retain(|(provider, ..)| match *provider {
            "email" => !self.email.is_empty(),
            "phone" => !self.phone.is_empty(),
            _ => true,
        });
        let providers: Vec<_> = identities.iter().map(|(provider, ..)| *provider).collect();
        let app_metadata = match providers.first() {
            Some(provider) => json!({ "provider": provider, "providers": providers }),
            None => json!({}),
        };
        // GoTrue cannot read a null in the token columns, so they are empty from the start.
        sqlx::query(
            "insert into auth.users (instance_id, id, aud, role, email, phone, encrypted_password,
               raw_app_meta_data, raw_user_meta_data, created_at, updated_at, confirmation_token,
               recovery_token, email_change_token_new, email_change, is_anonymous)
             values ($1, $2, coalesce(nullif($10, ''), 'authenticated'), $3, nullif($4, ''), nullif($5, ''), $6, $7,
               coalesce($8, '{}'), now(), now(), '', '', '', '', $9)",
        )
        .bind(INSTANCE)
        .bind(id)
        .bind(self.role.unwrap_or("authenticated"))
        .bind(self.email)
        .bind(self.phone)
        .bind(self.password_hash.unwrap_or_default())
        .bind(app_metadata)
        .bind(self.user_metadata.map(sqlx::types::Json))
        .bind(identities.is_empty())
        .bind(self.audience)
        .execute(&mut *db)
        .await?;
        let mut user_metadata = self.user_metadata.cloned();
        for (provider, id_there, own) in &identities {
            let all = self.signed_up || self.by.is_some();
            let mut claims = self.user_metadata.filter(|_| all).cloned().unwrap_or_default();
            claims.extend(own.as_object().cloned().unwrap_or_default());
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
            if self.signed_up {
                user_metadata = Some(claims);
            }
        }
        let user = User::by_id(db, id).await?.ok_or_else(AuthError::no_user)?;
        if identities.is_empty() {
            return Ok(user);
        }
        user.merge_metadata(db, self.app_metadata, user_metadata.as_ref()).await?;
        if self.confirmed {
            user.confirm_email(db).await?;
        }
        if self.phone_confirmed {
            user.confirm_phone(db).await?;
        }
        user.reload(db).await
    }
}

impl Auth {
    /// The user somebody would be, and what makes them, if the hook that hears of new people lets them in.
    pub async fn expected<'a>(
        &self,
        new: NewUser<'a>,
        device: &'a Device,
    ) -> Result<(User, NewUser<'a>), AuthError> {
        let new = NewUser { audience: device.audience(), ..new };
        let (user, new) = new.rehearse(&self.pool).await?;
        self.hooks.ask(&self.pool, Point::NewUser, device, json!({ "user": user })).await?;
        Ok((user, new))
    }

    /// The same where nobody else needs to know them before.
    pub async fn admitted<'a>(
        &self,
        new: NewUser<'a>,
        device: &'a Device,
    ) -> Result<NewUser<'a>, AuthError> {
        if self.hooks.has(Point::NewUser) {
            return Ok(self.expected(new, device).await?.1);
        }
        let id = new.id.or_else(|| Some(Uuid::new_v4()));
        Ok(NewUser { id, audience: device.audience(), ..new })
    }

    /// Tells the hook that hears of people once they are there, which is for good, whatever it answers.
    pub async fn created(&self, user: &User, device: &Device) -> Result<(), AuthError> {
        let body = json!({ "user": user });
        self.hooks.ask(&self.pool, Point::CreatedUser, device, body).await.map(drop)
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

/// The address and number in a body, where they are given.
fn contacts(body: &Value) -> Result<(Option<String>, Option<String>), AuthError> {
    let given = |field: &str| body[field].as_str().filter(|text| !text.is_empty());
    let email = match given("email") {
        None if body["email"].is_null() || body["email"] == "" => None,
        _ => Some(address(&body["email"])?),
    };
    Ok((email, given("phone").map(number).transpose()?))
}

pub async fn create(
    State(auth): Shared,
    _: Admin,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let (email, phone) = contacts(&body)?;
    if email.is_none() && phone.is_none() {
        return Err(AuthError::invalid("Cannot create a user without either an email or phone"));
    }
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
        (Some(_), Some(hash)) if !hash.is_empty() => {
            let message = "Only a password or a password hash should be provided";
            return Err(AuthError::invalid(message));
        }
        (Some(password), _) if !password.is_empty() => {
            auth.passwords.check(password).await?;
            Some(auth.passwords.hash(password).await)
        }
        (_, Some(hash)) if !hash.is_empty() => {
            let refused = |problem| AuthError::invalid(format!("password_hash: {problem}"));
            Hash::read(hash).map_err(refused)?;
            Some(hash.to_owned())
        }
        _ => None,
    };
    let mut tx = auth.pool.begin().await?;
    if let Some(email) = &email
        && User::by_email(&mut tx, email).await?.is_some()
    {
        return Err(AuthError::email_exists());
    }
    if let Some(phone) = &phone
        && User::by_phone(&mut tx, phone).await?.is_some()
    {
        let message = "Phone number already registered by another user".into();
        return Err(AuthError { message, ..AuthError::phone_exists() });
    }
    let new = NewUser {
        id,
        audience: body["aud"].as_str().filter(|aud| !aud.is_empty()).unwrap_or(device.audience()),
        email: email.as_deref().unwrap_or_default(),
        phone: phone.as_deref().unwrap_or_default(),
        by: None,
        password_hash: hash.as_deref(),
        confirmed: email.is_some() && body["email_confirm"] == true,
        phone_confirmed: phone.is_some() && body["phone_confirm"] == true,
        signed_up: false,
        role: body["role"].as_str().filter(|role| !role.is_empty()),
        app_metadata: body["app_metadata"].as_object(),
        user_metadata: body["user_metadata"].as_object(),
    };
    let user = new.create(&mut tx).await?;
    set_ban(&mut tx, user.id, banned_until).await?;
    let user = user.reload(&mut tx).await?;
    let mut traits = whom(&user);
    traits["provider"] = json!(if email.is_some() { "email" } else { "phone" });
    auth.note(&mut tx, Actor::Admin, "user_signedup", traits).await?;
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
    let user = User::trace(&mut db, id(&user)?).await?.ok_or_else(AuthError::no_user)?;
    Ok(Json(user).into_response())
}

pub async fn update(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let id = id(&user)?;
    let (email, phone) = contacts(&body)?;
    let banned_until = match &body["ban_duration"] {
        Value::Null => None,
        duration => Some(ban(duration)?),
    };
    let hash = match body["password"].as_str() {
        Some(password) => {
            auth.passwords.check(password).await?;
            Some(auth.passwords.hash(password).await)
        }
        None => None,
    };
    let mut tx = auth.pool.begin().await?;
    let user = User::by_id(&mut tx, id).await?.ok_or_else(AuthError::no_user)?;
    if let Some(email) = email {
        sqlx::query("update auth.users set email = $2, updated_at = now() where id = $1")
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
        user.end_pending(&mut tx).await?;
    }
    if let Some(phone) = phone {
        user.phone_not_taken(&mut tx, &phone).await?;
        let confirmed = body["phone_confirm"] == true;
        if confirmed {
            user.change_phone(&mut tx, &phone, true).await?;
        } else {
            sqlx::query("update auth.users set phone = $2, updated_at = now() where id = $1")
                .bind(id)
                .bind(&phone)
                .execute(&mut *tx)
                .await?;
            user.identify_phone(&mut tx, &phone, false).await?;
            user.end_pending(&mut tx).await?;
        }
    } else if body["phone_confirm"] == true && !user.phone.is_empty() {
        user.confirm_phone(&mut tx).await?;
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
    auth.note(&mut tx, Actor::Admin, "user_modified", whom(&user)).await?;
    tx.commit().await?;
    Ok(Json(user).into_response())
}

pub async fn delete(
    State(auth): Shared,
    _: Admin,
    Path(user): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let user = User::trace(&mut tx, id(&user)?).await?.ok_or_else(AuthError::no_user)?;
    auth.note(&mut tx, Actor::Admin, "user_deleted", whom(&user)).await?;
    if body["should_soft_delete"] == true {
        user.leave_a_trace(&mut tx).await?;
    } else {
        let gone = sqlx::query("delete from auth.users where id = $1").bind(user.id);
        gone.execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({})).into_response())
}

pub async fn list(
    State(auth): Shared,
    _: Admin,
    device: Device,
    Query(query): Query<Page>,
) -> Result<Response, AuthError> {
    let filter = query.filter.as_deref().unwrap_or_default();
    let ascending = query.ascending()?;
    let mut tx = auth.pool.begin().await?;
    let total: i64 = sqlx::query_scalar(
        "select count(*) from auth.users
         where coalesce(aud, 'authenticated') = $2 and ($1 = ''
           or strpos(lower(concat_ws(e'\n', email, raw_user_meta_data ->> 'full_name')), lower($1)) > 0)",
    )
    .bind(filter)
    .bind(device.audience())
    .fetch_one(&mut *tx)
    .await?;
    let users: Vec<User> = sqlx::query_as(select!(
        "where coalesce(aud, 'authenticated') = $5 and ($1 = ''
           or strpos(lower(concat_ws(e'\n', email, raw_user_meta_data ->> 'full_name')), lower($1)) > 0)
         order by case when $4 then created_at end, created_at desc, id limit $2 offset $3"
    ))
    .bind(filter)
    .bind(query.size()?)
    .bind(query.start()?)
    .bind(ascending)
    .bind(device.audience())
    .fetch_all(&mut *tx)
    .await?;
    paged("users", &query, total, json!({ "users": users, "aud": device.audience() }))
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
