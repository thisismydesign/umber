//! What happened to accounts and by whom, in `auth.audit_log_entries`, with the names GoTrue gives it.

use axum::extract::{Query, State};
use axum::response::Response;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::error::AuthError;
use super::pages::{Page, paged};
use super::users::{INSTANCE, User};
use super::{Admin, Auth, Shared};
use crate::gateway::ClientAddr;

/// By whom.
#[derive(Clone, Copy)]
pub enum Actor<'a> {
    User(&'a User),
    /// Whoever has a secret key.
    Admin,
}

fn log_type(action: &str) -> &'static str {
    match action {
        "login" | "logout" | "invite_accepted" => "account",
        "user_signedup" | "user_invited" | "user_deleted" => "team",
        "token_revoked" | "token_refreshed" => "token",
        action
            if ["factor_", "challenge_", "verification_", "recovery_codes_"]
                .iter()
                .any(|kind| action.starts_with(kind)) =>
        {
            "factor"
        }
        _ => "user",
    }
}

/// The user an administrator did something to.
pub fn whom(user: &User) -> Value {
    json!({ "user_id": user.id, "user_email": user.email, "user_phone": user.phone })
}

impl Auth {
    /// Stays or goes with the rest of the transaction.
    pub async fn note(
        &self,
        db: &mut PgConnection,
        actor: Actor<'_>,
        action: &str,
        traits: Value,
    ) -> Result<(), sqlx::Error> {
        self.note_from(db, actor, action, traits, None).await
    }

    /// The same where GoTrue notes the address as well.
    pub async fn note_from(
        &self,
        db: &mut PgConnection,
        actor: Actor<'_>,
        action: &str,
        traits: Value,
        address: Option<ClientAddr>,
    ) -> Result<(), sqlx::Error> {
        if !self.rules.audit_log {
            return Ok(());
        }
        let (id, name) = match actor {
            Actor::User(user) if user.phone.is_empty() => (user.id, user.email.as_str()),
            Actor::User(user) => (user.id, user.phone.as_str()),
            Actor::Admin => (Uuid::nil(), "service_role"),
        };
        let mut payload = json!({
            "actor_id": id, "actor_username": name, "action": action, "log_type": log_type(action),
        });
        if let Actor::User(user) = actor
            && let Some(name) = user.user_metadata["full_name"].as_str()
        {
            // Written by themselves, and kept for good, again and again.
            payload["actor_name"] = json!(name.chars().take(200).collect::<String>());
        }
        if !traits.is_null() {
            payload["traits"] = traits;
        }
        sqlx::query(
            "insert into auth.audit_log_entries (instance_id, id, payload, created_at, ip_address)
             values ($1, gen_random_uuid(), $2 || jsonb_build_object('actor_via_sso',
               coalesce((select is_sso_user from auth.users where id = $3), false)), clock_timestamp(), $4)",
        )
        .bind(INSTANCE)
        .bind(payload)
        .bind(id)
        .bind(address.map(|address| address.0.to_string()).unwrap_or_default())
        .execute(db)
        .await?;
        Ok(())
    }
}

/// The newest first; `query` is `action:`, `type:` or `author:` and part of what it says.
pub async fn list(
    State(auth): Shared,
    _: Admin,
    Query(page): Query<Page>,
) -> Result<Response, AuthError> {
    let query = page.query.clone().unwrap_or_default();
    let (scope, wanted) = match query.split_once(':') {
        Some((scope @ ("author" | "action" | "type"), wanted)) => (scope, wanted),
        None if query.is_empty() => ("action", ""),
        _ => return Err(AuthError::invalid(format!("Invalid query scope: {query}"))),
    };
    let mut db = auth.pool.acquire().await?;
    let wanted = format!("%{wanted}%");
    macro_rules! select {
        ($what:literal, $rest:literal) => {
            concat!(
                "select ",
                $what,
                " from auth.audit_log_entries entry
                 where instance_id = $1 and case $2
                   when 'author' then payload->>'actor_username' ilike $3 or payload->>'actor_name' ilike $3
                   when 'type' then payload->>'log_type' ilike $3
                   else payload->>'action' ilike $3 end ",
                $rest
            )
        };
    }
    let total = sqlx::query_scalar(select!("count(*)", ""));
    let total = total.bind(INSTANCE).bind(scope).bind(&wanted).fetch_one(&mut *db).await?;
    let entries: Vec<Value> = sqlx::query_scalar(select!(
        "to_jsonb(entry) - 'instance_id'",
        "order by created_at desc, id limit $4 offset $5"
    ))
    .bind(INSTANCE)
    .bind(scope)
    .bind(wanted)
    .bind(page.size()?)
    .bind(page.start()?)
    .fetch_all(&mut *db)
    .await?;
    paged("audit", &page, total, json!(entries))
}
