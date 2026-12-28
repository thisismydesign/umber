//! What people are told by mail once their account has changed, so that they hear of what was not their doing.

use std::collections::BTreeSet;
use std::time::Instant;

use serde_json::json;

use super::Auth;
use super::hooks::Point;
use super::mail::Kind;
use super::sessions::Device;
use super::users::User;
use crate::config::ConfigError;

/// A change, with what was there before where that is gone.
pub enum Notice<'a> {
    Password,
    Email { old: &'a str },
    Phone { old: &'a str },
    Linked { provider: &'a str },
    Unlinked { provider: &'a str },
    Enrolled { factor: &'a str },
    Unenrolled { factor: &'a str },
}

macro_rules! kind {
    ($name:literal, $subject:literal) => {
        Kind {
            template: concat!($name, "_notification"),
            token: concat!($name, "_notification"),
            name: $name,
            subject: $subject,
            body: include_str!(concat!("mail/", $name, "_notification.html")),
        }
    };
}

/// In the order of [`Notice`].
pub static KINDS: [Kind; 7] = [
    kind!("password_changed", "Your password was changed"),
    kind!("email_changed", "Your email address was changed"),
    kind!("phone_changed", "Your phone number was changed"),
    kind!("identity_linked", "A new sign-in method was linked to your account"),
    kind!("identity_unlinked", "A sign-in method was removed from your account"),
    kind!("mfa_factor_enrolled", "A new verification method was added to your account"),
    kind!("mfa_factor_unenrolled", "A verification method was removed from your account"),
];

/// Those a deployment wants sent, by the names Supabase's `config.toml` has for them, or `all`.
#[derive(Clone, Default)]
pub struct AccountNotices(BTreeSet<&'static str>);

impl AccountNotices {
    pub fn parse(names: &str) -> Result<Self, ConfigError> {
        let known = || KINDS.iter().map(|kind| kind.name);
        let mut wanted = BTreeSet::new();
        for (index, name) in crate::config::list(names).into_iter().enumerate() {
            match known().find(|known| *known == name) {
                Some(name) => drop(wanted.insert(name)),
                None if name == "all" => wanted.extend(known()),
                None => {
                    let known = known().collect::<Vec<_>>().join(", ");
                    let problem = format!("entry {}: want all, or some of {known}", index + 1);
                    return Err(ConfigError::Invalid("UMBER_MAIL_NOTIFICATIONS", problem));
                }
            }
        }
        Ok(Self(wanted))
    }
}

impl Notice<'_> {
    fn kind(&self) -> &'static Kind {
        &KINDS[match self {
            Self::Password => 0,
            Self::Email { .. } => 1,
            Self::Phone { .. } => 2,
            Self::Linked { .. } => 3,
            Self::Unlinked { .. } => 4,
            Self::Enrolled { .. } => 5,
            Self::Unenrolled { .. } => 6,
        }]
    }
}

impl Auth {
    /// Tells somebody of a new number, and that they can sign in with one if they could not before.
    pub async fn tell_of_number(&self, before: &User, now: &User, device: &Device) {
        let to = if before.email.is_empty() { &now.email } else { &before.email };
        if !before.phone.is_empty() && !now.phone.is_empty() && before.phone != now.phone {
            self.notify(now, to, Notice::Phone { old: &before.phone }, device).await;
        }
        if now.has_identity("phone") && !before.has_identity("phone") {
            self.notify(now, to, Notice::Linked { provider: "phone" }, device).await;
        }
    }

    /// Tells `to`, an address of `user`, who is as they are now. The change stands whether the mail goes or not, so it
    /// MUST be committed, and callers hold no connection.
    pub async fn notify(&self, user: &User, to: &str, notice: Notice<'_>, device: &Device) {
        let kind = notice.kind();
        let Some(mailer) = self
            .mailer
            .as_ref()
            .filter(|mailer| mailer.mail.notices.0.contains(kind.name) && !to.is_empty())
        else {
            return;
        };
        let (mut email, mut phone, mut provider, mut factor) = ("", "", "", "");
        match notice {
            Notice::Password => {}
            Notice::Email { old } => email = old,
            Notice::Phone { old } => phone = old,
            Notice::Linked { provider: name } | Notice::Unlinked { provider: name } => {
                provider = name;
            }
            Notice::Enrolled { factor: name } | Notice::Unenrolled { factor: name } => {
                factor = name;
            }
        }
        if !mailer.has_room(Instant::now()) {
            tracing::warn!(kind = kind.name, "notice not sent: too many mails this hour");
            return;
        }
        let sent = if self.hooks.has(Point::Mail) {
            let data = json!({
                "email_action_type": kind.token, "redirect_to": self.site_url, "site_url": self.issuer,
                "token": "", "token_hash": "", "token_new": "", "token_hash_new": "",
                "old_email": email, "old_phone": phone, "provider": provider, "factor_type": factor,
            });
            let body = json!({ "user": user, "email_data": data });
            self.hooks.ask(&self.pool, Point::Mail, device, body).await.map(drop)
        } else {
            let own = if matches!(notice, Notice::Unlinked { .. }) { to } else { &user.email };
            let number = if phone.is_empty() { "" } else { &user.phone };
            let values = json!({
                "Data": user.user_metadata, "Email": own, "FactorType": factor, "OldEmail": email,
                "OldPhone": phone, "Phone": number, "Provider": provider, "SendingTo": to,
                "SiteURL": self.site_url,
            });
            mailer.send(kind, to, &values).await
        };
        if let Err(error) = sent {
            tracing::warn!(kind = kind.name, error.message, "notice not sent");
        }
    }
}
