//! What Auth sends, and through which server.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sqlx::PgConnection;
use tokio::sync::{Semaphore, SemaphorePermit};
use url::Url;
use uuid::Uuid;

use super::Auth;
use super::error::AuthError;
use super::limiter::Limiter;
use super::templates::Template;
use super::users::User;
use crate::config::ConfigError;

const HOUR: Duration = Duration::from_secs(3600);
/// Whoever asked is waiting, and so is a database connection.
const PATIENCE: Duration = Duration::from_secs(15);

/// How Auth sends mail. Holds a password, so it has no `Debug`.
#[derive(Clone)]
pub struct Mail {
    /// Addresses count as confirmed at sign-up, without a mail.
    pub autoconfirm: bool,
    /// Seconds before the same user gets another mail.
    pub frequency: u32,
    /// Mails an hour, to anyone; 0 is no limit.
    pub rate_limit: u32,
    server: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    templates: Arc<HashMap<&'static str, (Template, Template)>>,
}

/// A mail there is a template for, and the token it brings.
pub struct Kind {
    template: &'static str,
    /// The token's type, as `/verify` calls it.
    pub token: &'static str,
    /// In GoTrue's words, for when it could not be sent.
    name: &'static str,
    subject: &'static str,
    body: &'static str,
}

pub const CONFIRMATION: Kind = Kind {
    template: "confirmation",
    token: "signup",
    name: "confirmation",
    subject: "Confirm your email address",
    body: include_str!("mail/confirmation.html"),
};
pub const INVITE: Kind = Kind {
    template: "invite",
    token: "invite",
    name: "invite",
    subject: "You've been invited",
    body: include_str!("mail/invite.html"),
};
pub const RECOVERY: Kind = Kind {
    template: "recovery",
    token: "recovery",
    name: "recovery",
    subject: "Reset your password",
    body: include_str!("mail/recovery.html"),
};
pub const MAGIC_LINK: Kind = Kind {
    template: "magic_link",
    token: "magiclink",
    name: "magic link",
    subject: "Your sign-in link",
    body: include_str!("mail/magic_link.html"),
};
const KINDS: [&Kind; 4] = [&CONFIRMATION, &INVITE, &RECOVERY, &MAGIC_LINK];

impl Mail {
    /// `url` is `smtps://user:password@host`, or `smtp://` for a server that is asked for TLS once connected and
    /// refused without; `?tls=none` goes without. `from` is `Name <address>`.
    pub fn new(url: &str, from: &str) -> Result<Self, ConfigError> {
        let invalid = |problem: &dyn std::fmt::Display| {
            ConfigError::Invalid("FERRUMBASE_SMTP_URL", problem.to_string())
        };
        let url = Url::parse(url).map_err(|e| invalid(&e))?;
        let host = url.host_str().filter(|host| !host.is_empty());
        let host = host.ok_or_else(|| invalid(&"want smtp://user:password@host:port"))?;
        let secure = || TlsParameters::new(host.to_owned()).map_err(|e| invalid(&e));
        let (tls, port) = match (url.scheme(), url.query()) {
            ("smtps", None) => (Tls::Wrapper(secure()?), 465),
            ("smtp", None) => (Tls::Required(secure()?), 587),
            ("smtp", Some("tls=none")) => (Tls::None, 587),
            _ => return Err(invalid(&"want smtp:// or smtps://, with ?tls=none at most")),
        };
        let from: Mailbox = from
            .parse()
            .map_err(|e| ConfigError::Invalid("FERRUMBASE_MAIL_FROM", format!("{from}: {e}")))?;
        let mut server = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(url.port().unwrap_or(port))
            .tls(tls)
            .hello_name(ClientId::Domain(from.email.domain().to_owned()));
        if !url.username().is_empty() {
            let decoded = |text: &str| percent_decode_str(text).decode_utf8_lossy().into_owned();
            let password = decoded(url.password().unwrap_or_default());
            server = server.credentials(Credentials::new(decoded(url.username()), password));
        }
        let defaults = KINDS.map(|kind| {
            let read = |template: Result<Template, String>| template.expect("the default is read");
            let subject = read(Template::plain(kind.subject));
            (kind.template, (subject, read(Template::html(kind.body))))
        });
        Ok(Self {
            autoconfirm: false,
            frequency: 60,
            rate_limit: 30,
            server: server.build(),
            from,
            templates: Arc::new(defaults.into()),
        })
    }

    /// Reads `<name>.html` and `<name>.subject.txt` where `directory` has them, in place of GoTrue's own.
    pub fn templates(&mut self, directory: &Path) -> Result<(), ConfigError> {
        let mut templates = (*self.templates).clone();
        for entry in std::fs::read_dir(directory).map_err(|e| unreadable(directory, &e))? {
            let path = entry.map_err(|e| unreadable(directory, &e))?.path();
            let file = path.file_name().unwrap_or_default().to_string_lossy();
            let (name, part) = file.split_once('.').unwrap_or((&file, ""));
            let template = templates.get_mut(name).ok_or("there is no such mail");
            let read = || std::fs::read_to_string(&path).map_err(|e| e.to_string());
            let replaced = template.map_err(str::to_owned).and_then(|(subject, body)| {
                match part {
                    "subject.txt" => *subject = Template::plain(read()?.trim())?,
                    "html" => *body = Template::html(&read()?)?,
                    _ => return Err("want <name>.html or <name>.subject.txt".into()),
                }
                Ok(())
            });
            replaced.map_err(|problem| unreadable(&path, &problem))?;
        }
        self.templates = Arc::new(templates);
        Ok(())
    }
}

fn unreadable(path: &Path, problem: &dyn std::fmt::Display) -> ConfigError {
    ConfigError::Invalid("FERRUMBASE_MAIL_TEMPLATES", format!("{}: {problem}", path.display()))
}

pub struct Mailer {
    pub mail: Mail,
    sent: Limiter,
    /// Sending holds a connection, so that a slow server never holds them all.
    turns: Semaphore,
}

impl Mailer {
    pub fn new(mail: Mail, connections: u32) -> Self {
        Self {
            sent: Limiter::new(mail.rate_limit, HOUR),
            turns: Semaphore::new(connections.div_ceil(2) as usize),
            mail,
        }
    }

    /// To be taken before a transaction that sends.
    pub async fn turn(&self) -> Result<SemaphorePermit<'_>, AuthError> {
        let turn = tokio::time::timeout(PATIENCE, self.turns.acquire()).await;
        let turn =
            turn.map_err(|_| unsent("your", &"the mail server is too slow for all there is"))?;
        Ok(turn.expect("the semaphore is never closed"))
    }

    async fn send(&self, kind: &Kind, to: &str, values: &Value) -> Result<(), AuthError> {
        let address = to.parse().map_err(|_| {
            let message = format!("Email address {to:?} is invalid");
            AuthError::new(StatusCode::BAD_REQUEST, "email_address_invalid", message)
        })?;
        // One counter for everyone.
        if !self.sent.allows(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Instant::now()) {
            return Err(too_many("email rate limit exceeded"));
        }
        let (subject, body) = &self.mail.templates[kind.template];
        let domain = self.mail.from.email.domain();
        let message = lettre::Message::builder()
            .from(self.mail.from.clone())
            .to(Mailbox::new(None, address))
            .message_id(Some(format!("<{}@{domain}>", Uuid::new_v4())))
            .subject(subject.render(values).replace(char::is_control, " "))
            .header(ContentType::TEXT_HTML)
            .body(body.render(values))
            .expect("it has a sender and a recipient");
        let sending = tokio::time::timeout(PATIENCE, self.mail.server.send(message)).await;
        let sent =
            sending.map_err(|e| e.to_string()).and_then(|sent| sent.map_err(|e| format!("{e:?}")));
        sent.map(drop).map_err(|error| unsent(kind.name, &error))
    }
}

fn unsent(kind: &str, error: &dyn std::fmt::Display) -> AuthError {
    tracing::error!(%error, "mail not sent");
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    AuthError::new(status, "unexpected_failure", format!("Error sending {kind} email"))
}

fn too_many(message: impl Into<String>) -> AuthError {
    let status = StatusCode::TOO_MANY_REQUESTS;
    AuthError::new(status, "over_email_send_rate_limit", message)
}

impl Auth {
    pub fn mailer(&self) -> Result<&Mailer, AuthError> {
        let missing = || AuthError::unsupported("Sending mail without FERRUMBASE_SMTP_URL");
        self.mailer.as_ref().ok_or_else(missing)
    }

    /// Whether a new address needs a mail before it counts.
    pub fn confirms(&self) -> bool {
        self.mailer.as_ref().is_some_and(|mailer| !mailer.mail.autoconfirm)
    }

    /// Sends `user` a new token, which takes the place of the last of its kind once `db` commits.
    pub async fn send(
        &self,
        db: &mut PgConnection,
        user: &User,
        kind: &Kind,
        return_to: &str,
    ) -> Result<(), AuthError> {
        let mailer = self.mailer()?;
        // An administrator may ask as often as they like.
        if kind.token != INVITE.token {
            mailer.pace(db, user, kind).await?;
        }
        let token = self.new_token(user, kind.token, return_to);
        let to = user.email.as_deref().unwrap_or_default();
        let values = json!({
            "ConfirmationURL": token.link,
            "Data": user.user_metadata,
            "Email": to,
            "RedirectTo": return_to,
            "SiteURL": self.site_url,
            "Token": token.code,
            "TokenHash": token.hash,
        });
        mailer.send(kind, to, &values).await?;
        token.store(db, user).await?;
        Ok(())
    }
}

impl Mailer {
    /// Refuses a mail too soon after the last, or while another is on its way.
    async fn pace(&self, db: &mut PgConnection, user: &User, kind: &Kind) -> Result<(), AuthError> {
        let alone: bool = sqlx::query_scalar(
            "select pg_try_advisory_xact_lock(hashtextextended('mail/' || $1::text, 0))",
        )
        .bind(user.id)
        .fetch_one(&mut *db)
        .await?;
        let last: Option<DateTime<Utc>> = sqlx::query_scalar(
            "select case when $2 = 'signup' then confirmation_sent_at else recovery_sent_at end
             from auth.users where id = $1",
        )
        .bind(user.id)
        .bind(kind.token)
        .fetch_one(db)
        .await?;
        let last = if alone { last } else { Some(Utc::now()) };
        let wait = last.map(|at| at + TimeDelta::seconds(self.mail.frequency.into()) - Utc::now());
        match wait.filter(|wait| !alone || *wait > TimeDelta::zero()) {
            Some(wait) => Err(too_many(format!(
                "For security purposes, you can only request this after {} seconds.",
                wait.num_seconds()
            ))),
            None => Ok(()),
        }
    }
}
