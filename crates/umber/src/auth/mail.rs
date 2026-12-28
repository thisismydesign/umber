//! What Auth sends, and through which server.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{TimeDelta, Utc};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use sqlx::PgConnection;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::hooks::Point;
use super::limiter::Limiter;
use super::links::Token;
use super::notices::{self, AccountNotices};
use super::pkce::Challenge;
use super::sessions::Device;
use super::templates::Template;
use super::underway::{Claim, Underway};
use super::users::{NewUser, User};
use super::{Auth, HOUR};
use crate::config::ConfigError;

/// Whoever asked is waiting: this long for a line to the mail server, and this long again for the server.
const PATIENCE: Duration = Duration::from_secs(15);
/// Connections to the mail server at once.
const LINES: usize = 20;

/// How Auth sends mail. Holds a password, so it has no `Debug`.
#[derive(Clone)]
pub struct Mail {
    /// Addresses count as confirmed at sign-up, without a mail.
    pub autoconfirm: bool,
    /// Changing an address takes the old one's agreement as well as the new one's.
    pub double_confirm: bool,
    /// Seconds before the same user gets another mail.
    pub frequency: u32,
    /// Mails an hour, to anyone; 0 is no limit.
    pub rate_limit: u32,
    /// Which changes to an account its owner is told of.
    pub notices: AccountNotices,
    /// None where a hook sends it.
    server: Option<(AsyncSmtpTransport<Tokio1Executor>, Mailbox)>,
    templates: Arc<HashMap<&'static str, (Template, Template)>>,
}

/// A mail there is a template for, and the token it brings.
pub struct Kind {
    pub(super) template: &'static str,
    /// The kind of token it brings, or what a hook is told that it is.
    pub token: &'static str,
    /// In GoTrue's words, for when it could not be sent.
    pub(super) name: &'static str,
    pub(super) subject: &'static str,
    pub(super) body: &'static str,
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
/// To the new address, and to the old one when both must agree.
pub const EMAIL_CHANGE: Kind = Kind {
    template: "email_change",
    token: "email_change",
    name: "email change",
    subject: "Confirm your new email address",
    body: include_str!("mail/email_change.html"),
};
pub const REAUTHENTICATION: Kind = Kind {
    template: "reauthentication",
    token: "reauthentication",
    name: "reauthentication",
    subject: "{{ .Token }} is your verification code",
    body: include_str!("mail/reauthentication.html"),
};
const KINDS: [&Kind; 6] =
    [&CONFIRMATION, &INVITE, &RECOVERY, &MAGIC_LINK, &EMAIL_CHANGE, &REAUTHENTICATION];

impl Mail {
    /// `url` is `smtps://user:password@host`, or `smtp://` for a server that is asked for TLS once connected and
    /// refused without; `?tls=none` goes without. `from` is `Name <address>`.
    pub fn new(url: &str, from: &str) -> Result<Self, ConfigError> {
        let invalid = |problem: &dyn std::fmt::Display| {
            ConfigError::Invalid("UMBER_SMTP_URL", problem.to_string())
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
            .map_err(|_| ConfigError::Invalid("UMBER_MAIL_FROM", "want Name <address>".into()))?;
        let mut server = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(url.port().unwrap_or(port))
            .tls(tls)
            .hello_name(ClientId::Domain(from.email.domain().to_owned()));
        if !url.username().is_empty() {
            let decoded = |text: &str| percent_decode_str(text).decode_utf8_lossy().into_owned();
            let password = decoded(url.password().unwrap_or_default());
            server = server.credentials(Credentials::new(decoded(url.username()), password));
        }
        let defaults = KINDS.into_iter().chain(&notices::KINDS).map(|kind| {
            let read = |template: Result<Template, String>| template.expect("the default is read");
            let subject = read(Template::plain(kind.subject));
            (kind.template, (subject, read(Template::html(kind.body))))
        });
        Ok(Self {
            autoconfirm: false,
            double_confirm: true,
            frequency: 60,
            rate_limit: 30,
            notices: AccountNotices::default(),
            server: Some((server.build(), from)),
            templates: Arc::new(defaults.collect()),
        })
    }

    /// For the hook that sends mail, which needs no server.
    pub fn by_hook() -> Self {
        let templates = Arc::default();
        Self {
            autoconfirm: false,
            double_confirm: true,
            frequency: 60,
            rate_limit: 30,
            notices: AccountNotices::default(),
            server: None,
            templates,
        }
    }

    /// Reads `<name>.html` and `<name>.subject.txt` where `directory` has them, in place of GoTrue's own.
    pub fn templates(&mut self, directory: &Path) -> Result<(), ConfigError> {
        let mut templates = (*self.templates).clone();
        for entry in std::fs::read_dir(directory).map_err(|e| unreadable(None, &e))? {
            let path = entry.map_err(|e| unreadable(None, &e))?.path();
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
            replaced.map_err(|problem| unreadable(path.file_name(), &problem))?;
        }
        self.templates = Arc::new(templates);
        Ok(())
    }
}

fn unreadable(file: Option<&OsStr>, problem: &dyn std::fmt::Display) -> ConfigError {
    let file = file.map(|name| format!("{}: ", name.to_string_lossy())).unwrap_or_default();
    ConfigError::Invalid("UMBER_MAIL_TEMPLATES", format!("{file}{problem}"))
}

pub struct Mailer {
    pub mail: Mail,
    sent: Limiter<()>,
    /// Mail servers take only so many at once; the rest wait here, holding nothing.
    lines: Semaphore,
    /// Whose mail is on its way.
    awaited: Underway,
}

/// A mail the server took. Its links open nothing until it is recorded.
pub struct Sent(Vec<Token>);

impl Sent {
    /// Keeps what makes the links work. Callers MUST [`User::hold`] the user first: they may not be who it was for.
    pub async fn record(
        self,
        db: &mut PgConnection,
        user: &User,
        kind: &Kind,
        challenge: Option<&Challenge<'_>>,
        expiry: u32,
    ) -> Result<(), AuthError> {
        if kind.token == EMAIL_CHANGE.token {
            user.begin_change(db, &user.new_email).await?;
        }
        for token in self.0 {
            token.store(db, user.id).await?;
        }
        if let Some(challenge) = challenge {
            challenge.store(db, user.id, kind.token, expiry).await?;
        }
        Ok(())
    }
}

impl Mailer {
    pub fn new(mail: Mail) -> Self {
        Self {
            sent: Limiter::new(mail.rate_limit, HOUR),
            lines: Semaphore::new(LINES),
            awaited: Underway::default(),
            mail,
        }
    }

    /// To be taken before reading when the last mail was sent; `whose` is an address, or an id where there is none.
    pub fn claim(&self, whose: &str) -> Result<Claim<'_>, AuthError> {
        self.awaited.claim(whose).ok_or_else(|| too_soon(self.mail.frequency.into()))
    }

    /// Refuses a mail too soon after the last.
    fn pace(&self, user: &User, kind: &Kind) -> Result<(), AuthError> {
        let last = match kind.token {
            // An administrator may ask as often as they like.
            "invite" => None,
            "signup" => user.confirmation_sent_at,
            "email_change" => user.email_change_sent_at,
            "reauthentication" => user.reauthentication_sent_at,
            _ => user.recovery_sent_at,
        };
        let wait = last.map(|at| at + TimeDelta::seconds(self.mail.frequency.into()) - Utc::now());
        match wait.filter(|wait| *wait > TimeDelta::zero()) {
            Some(wait) => Err(too_soon(wait.num_seconds())),
            None => Ok(()),
        }
    }

    /// Counts one more against the hour's, which is one counter for everyone.
    pub(super) fn has_room(&self, now: Instant) -> bool {
        self.sent.allows((), now)
    }

    pub(super) async fn send(
        &self,
        kind: &Kind,
        to: &str,
        values: &Value,
    ) -> Result<(), AuthError> {
        let address = to.parse().map_err(|_| {
            let message = format!("Email address {to:?} is invalid");
            AuthError::new(StatusCode::BAD_REQUEST, "email_address_invalid", message)
        })?;
        let (server, from) = self.mail.server.as_ref().expect("a hook sends the rest");
        let (subject, body) = &self.mail.templates[kind.template];
        let domain = from.email.domain();
        let message = lettre::Message::builder()
            .from(from.clone())
            .to(Mailbox::new(None, address))
            .message_id(Some(format!("<{}@{domain}>", Uuid::new_v4())))
            .subject(subject.render(values).replace(char::is_control, " "))
            .header(ContentType::TEXT_HTML)
            .body(body.render(values))
            .expect("it has a sender and a recipient");
        // Each has its own time. Were it shared, one that got a line late would be cut off while the server takes the
        // mail, and whoever got it would have a link that opens nothing.
        let line = tokio::time::timeout(PATIENCE, self.lines.acquire()).await;
        let _line = line
            .map_err(|_| unsent(kind.name, &"never left: too many others were on their way"))?
            .expect("the semaphore is never closed");
        let sending = tokio::time::timeout(PATIENCE, server.send(message)).await;
        let sent = sending
            .map_err(|_| "the mail server did not finish in time".to_owned())
            .and_then(|sent| sent.map_err(|e| format!("{e:?}")));
        sent.map(drop).map_err(|error| unsent(kind.name, &error))
    }
}

fn unsent(kind: &str, error: &dyn std::fmt::Display) -> AuthError {
    tracing::error!(%error, "mail not sent");
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    AuthError::new(status, "unexpected_failure", format!("Error sending {kind} email"))
}

fn too_soon(seconds: i64) -> AuthError {
    too_many(patience(seconds))
}

pub fn patience(seconds: i64) -> String {
    format!("For security purposes, you can only request this after {seconds} seconds.")
}

fn too_many(message: impl Into<String>) -> AuthError {
    let status = StatusCode::TOO_MANY_REQUESTS;
    AuthError::new(status, "over_email_send_rate_limit", message)
}

impl Auth {
    pub fn mailer(&self) -> Result<&Mailer, AuthError> {
        let missing = || AuthError::unsupported("Sending mail without UMBER_SMTP_URL or a hook");
        self.mailer.as_ref().ok_or_else(missing)
    }

    /// Whether a new address needs a mail before it counts.
    pub fn confirms(&self) -> bool {
        self.mailer.as_ref().is_some_and(|mailer| !mailer.mail.autoconfirm)
    }

    /// Whether a change of address needs the old one's agreement too.
    pub fn double_confirms(&self) -> bool {
        self.mailer.as_ref().is_none_or(|mailer| mailer.mail.double_confirm)
    }

    /// Sends `user` a mail with a new token, whose link brings a code when there is a `challenge`.
    ///
    /// Nobody waits for the mail server but whoever asked, so callers MUST hold no connection meanwhile. Nothing is
    /// written, so nothing is left of a mail that did not go but its share of the hour's.
    pub async fn send(
        &self,
        user: &User,
        kind: &Kind,
        challenge: Option<&Challenge<'_>>,
        return_to: &str,
        device: &Device,
    ) -> Result<Sent, AuthError> {
        let mailer = self.mailer()?;
        mailer.pace(user, kind)?;
        if !mailer.has_room(Instant::now()) {
            return Err(too_many("email rate limit exceeded"));
        }
        let recipients = match kind.token == EMAIL_CHANGE.token {
            true if self.double_confirms() && !user.email.is_empty() => {
                vec![(&user.new_email, "email_change_new"), (&user.email, "email_change_current")]
            }
            true => vec![(&user.new_email, "email_change_new")],
            false => vec![(&user.email, kind.token)],
        };
        let tokens = recipients
            .into_iter()
            .map(|(to, token)| (to, self.new_token(to, token, challenge.is_some(), return_to)));
        let tokens: Vec<_> = tokens.collect();
        if self.hooks.has(Point::Mail) {
            let tokens: Vec<_> = tokens.into_iter().map(|(_, token)| token).collect();
            self.send_by_hook(user, kind, &tokens, return_to, device).await?;
            return Ok(Sent(tokens));
        }
        let mut sent = vec![];
        for (to, token) in tokens {
            let values = json!({
                "ConfirmationURL": token.link,
                "Data": user.user_metadata,
                "Email": user.email,
                "NewEmail": user.new_email,
                "RedirectTo": return_to,
                "SendingTo": to,
                "SiteURL": self.site_url,
                "Token": token.code,
                "TokenHash": token.hash,
            });
            mailer.send(kind, to, &values).await?;
            sent.push(token);
        }
        Ok(Sent(sent))
    }

    /// One call, whoever it is for. With two addresses GoTrue gives each code beside the other's hash, which is what
    /// functions written for it expect.
    async fn send_by_hook(
        &self,
        user: &User,
        kind: &Kind,
        tokens: &[Token],
        return_to: &str,
        device: &Device,
    ) -> Result<(), AuthError> {
        let mut data = json!({
            "email_action_type": kind.token, "redirect_to": return_to, "site_url": self.issuer,
            "token": tokens[0].code, "token_hash": tokens[0].hash, "token_new": "",
            "token_hash_new": "", "old_email": "", "old_phone": "", "provider": "", "factor_type": "",
        });
        if let [new, current] = tokens {
            data["token"] = json!(current.code);
            data["token_new"] = json!(new.code);
            data["token_hash_new"] = json!(current.hash);
        }
        let body = json!({ "user": user, "email_data": data });
        self.hooks.ask(&self.pool, Point::Mail, device, body).await.map(drop)
    }

    /// Sends a mail and records it, with the account it is for if that is `new`. Gives the user as they are then.
    pub async fn post(
        &self,
        user: &User,
        new: Option<NewUser<'_>>,
        kind: &Kind,
        challenge: Option<&Challenge<'_>>,
        return_to: &str,
        device: &Device,
    ) -> Result<User, AuthError> {
        let sent = self.send(user, kind, challenge, return_to, device).await?;
        let mut tx = self.pool.begin().await?;
        let made = new.is_some();
        if let Some(new) = new {
            new.create(&mut tx).await?;
        }
        user.still_wants(&mut tx).await?;
        sent.record(&mut tx, user, kind, challenge, self.otp_expiry).await?;
        let user = user.reload(&mut tx).await?;
        let (actor, action, traits) = match kind.token {
            "signup" => {
                let traits = json!({ "provider": "email" });
                (Actor::User(&user), "user_confirmation_requested", traits)
            }
            "invite" => {
                let traits = json!({ "user_id": user.id, "user_email": user.email });
                (Actor::Admin, "user_invited", traits)
            }
            "reauthentication" => {
                (Actor::User(&user), "user_reauthenticate_requested", Value::Null)
            }
            "email_change" => (Actor::User(&user), "user_modified", Value::Null),
            _ => (Actor::User(&user), "user_recovery_requested", Value::Null),
        };
        self.note(&mut tx, actor, action, traits).await?;
        tx.commit().await?;
        if made {
            self.created(&user, device).await?;
        }
        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use tokio::net::TcpListener;
    use tokio::time::Instant;

    use super::*;

    /// On a clock that runs ahead whenever everybody waits.
    #[tokio::test(start_paused = true)]
    async fn gives_a_mail_its_own_time_once_it_has_a_line() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("smtp://{}?tls=none", silent.local_addr().unwrap());
        let mailer = Mailer::new(Mail::new(&url, "a@x.test").ok().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        tokio::spawn(async move {
            let mut open = vec![];
            loop {
                open.push(silent.accept().await.unwrap());
                counted.store(open.len(), Relaxed);
            }
        });
        let start = Instant::now();
        let ask = async |after: u64| {
            tokio::time::sleep(Duration::from_secs(after)).await;
            let refused = mailer.send(&INVITE, "b@x.test", &json!({})).await.unwrap_err();
            assert_eq!(refused.message, "Error sending invite email");
            start.elapsed().as_secs()
        };
        let first = futures_util::future::join_all((0..LINES).map(|_| ask(0)));
        let next = futures_util::future::join_all((0..LINES).map(|_| ask(1)));
        let (first, next, vain) = tokio::join!(first, next, ask(2));
        assert!(first.iter().all(|at| *at == 15));
        // They waited fourteen seconds for a line, and the server got all of its fifteen.
        assert!(next.iter().all(|at| *at == 30));
        // One that waited in vain never reached the server.
        assert_eq!((vain, calls.load(Relaxed)), (17, 2 * LINES));
    }
}
