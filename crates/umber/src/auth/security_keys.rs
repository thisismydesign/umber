//! A second factor that a browser asks for: a security key, or the device itself.

use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::Auth;
use super::error::AuthError;
use super::factors::{WRONG, denied};
use super::users::User;
use super::webauthn::{Assertion, Creation, Credential, descriptor};

/// The credential each such factor of theirs that works is.
async fn known(db: &mut PgConnection, user: Uuid) -> Result<Vec<Credential>, sqlx::Error> {
    let known: Vec<Value> = sqlx::query_scalar(
        "select web_authn_credential from auth.mfa_factors
         where user_id = $1 and status = 'verified' and web_authn_credential is not null order by created_at",
    )
    .bind(user)
    .fetch_all(db)
    .await?;
    Ok(known.iter().filter_map(Credential::unkept).collect())
}

fn read(kept: &Value) -> Result<Credential, AuthError> {
    let unreadable = "This security key cannot be read";
    Credential::unkept(kept).ok_or_else(|| denied(WRONG, unreadable))
}

fn listed(credential: &Credential) -> Value {
    let mut listed = descriptor(&credential.id);
    if !credential.transports.is_empty() {
        listed["transports"] = json!(credential.transports);
    }
    listed
}

impl Auth {
    /// What the browser is to ask for: the key a factor is, as `kept`, or one to become it.
    pub async fn ask_key(
        &self,
        db: &mut PgConnection,
        user: &User,
        kept: Option<&Value>,
        challenge: &str,
    ) -> Result<Value, AuthError> {
        let (kind, options) = match kept.map(read).transpose()? {
            Some(key) => {
                let mut options = self.party.request(challenge);
                options["allowCredentials"] = json!([listed(&key)]);
                ("request", options)
            }
            None => {
                let mut known: Vec<_> = known(db, user.id).await?.iter().map(listed).collect();
                for key in &mut known {
                    key["transports"] = json!(["usb", "nfc"]);
                }
                let whose = (user.id, user.email.as_str(), user.email.as_str());
                let mut options = self.party.creation(challenge, whose, &known);
                options["authenticatorSelection"] = json!({});
                ("create", options)
            }
        };
        Ok(json!({ "type": kind, "credential_options": { "publicKey": options } }))
    }

    /// The key as it is after its answer, if it is the one that was asked.
    pub fn key_answered(
        &self,
        kept: Option<&Value>,
        challenge: &str,
        body: &Value,
    ) -> Result<Credential, AuthError> {
        let given = body.get("webauthn").filter(|given| given.is_object());
        let given = given.ok_or_else(|| AuthError::invalid("WebAuthn config required"))?;
        let answer = &given["credential_response"];
        let unreadable = || AuthError::invalid("Invalid credential_response");
        // Only what was asked for: whoever cannot use the key must not put another in its place.
        let checked = match (given["type"].as_str(), kept.map(read).transpose()?) {
            _ if answer.is_null() => {
                return Err(AuthError::invalid("credential_response required"));
            }
            (Some("create"), None) => {
                let made = Creation::read(answer).ok_or_else(unreadable)?;
                made.check(&self.party, challenge, false)
            }
            (Some("request"), Some(key)) => {
                let used = Assertion::read(answer).ok_or_else(unreadable)?;
                if used.id() == key.id {
                    used.check(&self.party, challenge, false, &key)
                } else {
                    Err("it is another key")
                }
            }
            (Some("create" | "request"), _) => Err("something else was asked for"),
            _ => return Err(AuthError::invalid("WebAuthn type must be create or request")),
        };
        checked.map_err(|problem| {
            tracing::info!(problem, "a security key was refused");
            denied(WRONG, "Credential verification failed")
        })
    }
}
