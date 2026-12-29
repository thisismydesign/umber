//! What a deployment can set, and how it reads from the environment.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::Uri;
use url::Url;

use crate::auth::{
    AccountNotices, AuthHooks, AuthRules, Captcha, Chain, EncryptionKeys, Mail, OAuthProviders,
    RelyingParty, Sms,
};
use crate::functions::{EdgeFunctions, read_secrets};
use crate::signing::SigningKeys;
use crate::storage::{Cdn, Remote};

/// The pair S3 tools sign with, for a secret key's rights.
#[derive(Clone)]
pub struct S3Key {
    pub id: String,
    pub secret: String,
}

/// Holds secrets, so it has no `Debug`.
#[derive(Clone)]
pub struct Config {
    /// Logs in as `authenticator`; other service roles share its password.
    pub database_url: Url,
    /// Where clients reach this server, without a trailing slash.
    pub public_url: String,
    /// The web app: where auth links return to.
    pub site_url: String,
    /// Other addresses auth links may return to; a trailing `*` matches any suffix.
    pub redirect_urls: Vec<String>,
    /// Signs API roles and storage links, and sessions unless `jwt_keys` do.
    pub jwt_secret: String,
    /// Still accepted, never signed with; for rotating `jwt_secret`.
    pub previous_jwt_secrets: Vec<String>,
    /// Sign sessions so that others can verify them.
    pub jwt_keys: SigningKeys,
    pub publishable_keys: Vec<String>,
    pub secret_keys: Vec<String>,
    /// Schemas the REST API exposes; the first is the default.
    pub schemas: Vec<String>,
    pub max_rows: Option<u32>,
    /// The login that SQL and changes through `/pg` run as; without it both are refused. Whoever has a secret key can
    /// do what it can.
    pub meta_database_url: Option<Url>,
    /// Database connections per service role.
    pub max_connections: u32,
    /// Seconds the requests under way have to finish once the server is asked to stop.
    pub shutdown_grace: u32,
    /// Seconds an access token lasts.
    pub jwt_expiry: u32,
    /// Seconds a rotated refresh token still answers, for clients that lost the response.
    pub refresh_reuse_interval: u32,
    /// Seconds a one-time token lasts.
    pub otp_expiry: u32,
    /// Digits of a one-time code; 6 to 10.
    pub otp_length: u32,
    pub min_password_length: usize,
    /// Without `mail`, addresses count as confirmed, so it is off unless asked for.
    pub enable_signup: bool,
    /// Public sign-up as a guest, without an address.
    pub enable_anonymous: bool,
    /// Guests per client address in an hour; 0 is no limit.
    pub anonymous_rate_limit: u32,
    /// Changing a password from a session older than a day takes a code from the mail.
    pub secure_password_change: bool,
    /// Changing a password takes the one before, unless whoever asks came in by mail or text.
    pub require_current_password: bool,
    /// People may add an authenticator app as a second factor.
    pub mfa_totp_enroll: bool,
    /// They may use the ones they have.
    pub mfa_totp_verify: bool,
    /// The same for a code on their phone, for which `sms` is needed.
    pub mfa_phone_enroll: bool,
    pub mfa_phone_verify: bool,
    /// The same for security keys, and devices that can be one.
    pub mfa_webauthn_enroll: bool,
    pub mfa_webauthn_verify: bool,
    /// Second factors per person.
    pub mfa_max_factors: u32,
    /// People may sign in with a passkey alone.
    pub enable_passkeys: bool,
    /// Per person.
    pub max_passkeys: u32,
    /// The site that passkeys and security keys belong to; `site_url` unless given.
    pub relying_party: Option<RelyingParty>,
    /// Sign-ups, sign-ins and requests for mail then need the token of one that was solved.
    pub captcha: Option<Captcha>,
    /// Whose wallets people may sign in with.
    pub wallets: Vec<Chain>,
    /// Seal the secrets of second factors in the database.
    pub encryption_keys: EncryptionKeys,
    /// Who else people may sign in with.
    pub oauth_providers: OAuthProviders,
    /// People may add providers to an account they are signed in to, and take them away.
    pub enable_manual_linking: bool,
    /// Whom Auth asks before it goes on.
    pub auth_hooks: AuthHooks,
    /// Nothing is sent without it.
    pub mail: Option<Mail>,
    /// Nobody has a phone number without it.
    pub sms: Option<Sms>,
    /// Sign-ins, sign-ups, verifications, requests for mail and changes of password or address per client address in five minutes; 0 is no limit.
    pub auth_rate_limit: u32,
    /// What few deployments change.
    pub auth_rules: AuthRules,
    /// Take the client's address from `X-Forwarded-For`; only behind a proxy that sets it.
    pub trust_forwarded_for: bool,
    /// Where files are until they are whole, and kept unless there is a [`Config::storage_remote`].
    pub storage_dir: PathBuf,
    /// A bucket elsewhere that files are kept in.
    pub storage_remote: Option<Remote>,
    /// Bytes; a bucket's own limit applies when it is lower.
    pub file_size_limit: u64,
    /// Who keeps copies of files, to be told when one is out of date.
    pub cdn: Option<Cdn>,
    /// Whether SQL may ask addresses of private networks and of this machine.
    pub net_private_addresses: bool,
    /// Without one there is no S3.
    pub s3_key: Option<S3Key>,
    /// What S3 tools are told; any they name is taken.
    pub s3_region: String,
    /// Seconds a file sent in pieces may take from the first to the last.
    pub resumable_expiry: u32,
    /// Bytes that all such files together may come to while they are unfinished; one caller may take a tenth.
    pub resumable_limit: u64,
    /// Open sockets; 0 turns Realtime off.
    pub realtime_max_connections: u32,
    /// Whether servers on the same database, with the same secret, share their channels.
    pub realtime_shared: bool,
    /// Broadcasts over a socket to a private channel are kept for a replay where a policy lets their sender.
    pub realtime_persist: bool,
    /// Messages a second from one of them, over ten seconds; 0 is no limit.
    pub realtime_max_events: u32,
    /// Bytes.
    pub realtime_max_message_size: usize,
    /// Bytes PostgreSQL may have to keep of what was written, for the changes that somebody watches.
    pub realtime_max_wal: u64,
    /// Functions served by another process, by name.
    pub function_upstreams: BTreeMap<String, Uri>,
    /// Serves a page at `/studio/` to look after the project with, for whoever has a secret key.
    pub studio: bool,
    /// Functions this process has Deno run.
    pub edge_functions: Option<EdgeFunctions>,
    /// What every function may know by name, beside what [`Config::edge_functions`] has read.
    pub function_secrets: BTreeMap<String, String>,
    /// How long a handler in Rust may take until it answers.
    pub function_timeout: Duration,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0}: {1}")]
    Invalid(&'static str, String),
    /// Docker keeps them where a shell takes them off.
    #[error("{0}: there are quotes around it; leave them out")]
    Quoted(String),
    #[error("{0}: not a variable of this server, or of no use without another that is not set")]
    Unread(String),
}

pub(crate) const MIN_SECRET_LENGTH: usize = 32;

impl Config {
    /// Defaults for everything a deployment may leave out.
    pub fn new(
        database_url: &str,
        jwt_secret: &str,
        publishable_key: &str,
        secret_key: &str,
    ) -> Result<Self, ConfigError> {
        let config = Self {
            database_url: parse_database_url("DATABASE_URL", database_url)?,
            public_url: "http://127.0.0.1:8000".into(),
            site_url: "http://localhost:3000".into(),
            redirect_urls: vec![],
            jwt_secret: jwt_secret.into(),
            previous_jwt_secrets: vec![],
            jwt_keys: SigningKeys::default(),
            publishable_keys: list(publishable_key),
            secret_keys: list(secret_key),
            schemas: vec!["public".into()],
            max_rows: Some(1000),
            meta_database_url: None,
            max_connections: 10,
            shutdown_grace: 30,
            jwt_expiry: 3600,
            refresh_reuse_interval: 10,
            otp_expiry: 3600,
            otp_length: 6,
            min_password_length: 8,
            enable_signup: false,
            enable_anonymous: false,
            anonymous_rate_limit: 30,
            secure_password_change: false,
            require_current_password: false,
            mfa_totp_enroll: true,
            mfa_totp_verify: true,
            mfa_phone_enroll: false,
            mfa_phone_verify: false,
            mfa_webauthn_enroll: false,
            mfa_webauthn_verify: false,
            mfa_max_factors: 10,
            enable_passkeys: false,
            max_passkeys: 10,
            relying_party: None,
            captcha: None,
            cdn: None,
            wallets: vec![],
            encryption_keys: EncryptionKeys::default(),
            oauth_providers: OAuthProviders::default(),
            enable_manual_linking: false,
            auth_hooks: AuthHooks::default(),
            mail: None,
            sms: None,
            auth_rate_limit: 30,
            auth_rules: AuthRules::default(),
            trust_forwarded_for: false,
            storage_dir: "storage".into(),
            storage_remote: None,
            file_size_limit: 50 * 1024 * 1024,
            net_private_addresses: true,
            s3_key: None,
            s3_region: "local".into(),
            resumable_expiry: 24 * 3600,
            resumable_limit: 10 * 1024 * 1024 * 1024,
            realtime_max_connections: 1000,
            realtime_shared: false,
            realtime_persist: false,
            realtime_max_events: 100,
            realtime_max_message_size: 256 * 1024,
            realtime_max_wal: 1024 * 1024 * 1024,
            function_upstreams: BTreeMap::new(),
            studio: false,
            edge_functions: None,
            function_secrets: BTreeMap::new(),
            function_timeout: Duration::from_secs(150),
        };
        config.check()?;
        Ok(config)
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        let all = std::env::vars_os().filter_map(|(name, value)| {
            Some((name.into_string().ok()?, value.into_string().ok()?))
        });
        Self::from_all_vars(&all.collect())
    }

    /// As [`Config::from_env`], over these. One in `UMBER_` that nothing reads is refused: whoever set it believes
    /// that it does something.
    pub fn from_all_vars(all: &BTreeMap<String, String>) -> Result<Self, ConfigError> {
        // What the binary reads itself.
        let read = ["UMBER_LISTEN", "UMBER_RESTARTED"].map(str::to_owned);
        let read = RefCell::new(BTreeSet::from(read));
        let config = Self::from_vars(|name| {
            read.borrow_mut().insert(name.to_owned());
            all.get(name).cloned()
        })?;
        let read = read.into_inner();
        let mut set = all.iter().filter(|(_, value)| !value.trim().is_empty());
        match set.find(|(name, _)| name.starts_with("UMBER_") && !read.contains(*name)) {
            Some((name, _)) => Err(ConfigError::Unread(name.clone())),
            None => Ok(config),
        }
    }

    /// As [`Config::from_env`], over any lookup; what is there and unread goes unnoticed.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let quoted = RefCell::new(None);
        let read = Self::read(|name| {
            let value = lookup(name)?;
            // Others are the application's own, for `config.toml`.
            let ours = name.starts_with("UMBER_") || name == "DATABASE_URL";
            let text = value.trim();
            let within = |quote| text.len() > 1 && text.starts_with(quote) && text.ends_with(quote);
            let is_quoted = ours && (within('"') || within('\''));
            // Tokens are signed with a secret as it is, and files are where they are, so whoever runs so goes on.
            if is_quoted && (name.contains("_JWT_SECRET") || name == "UMBER_STORAGE_DIR") {
                tracing::warn!("the quotes around {name} are part of it");
            } else if is_quoted {
                quoted.replace(Some(name.to_owned()));
            }
            Some(value)
        });
        match quoted.take() {
            Some(name) => Err(ConfigError::Quoted(name)),
            None => read,
        }
    }

    /// What is wrong with a value MUST NOT repeat it: it may be a secret that was put in the wrong place.
    fn read(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &'static str| lookup(name).filter(|value| !value.trim().is_empty());
        let required = |name| var(name).ok_or(ConfigError::Missing(name));

        let mut config = Self::new(
            &required("DATABASE_URL")?,
            &required("UMBER_JWT_SECRET")?,
            &required("UMBER_PUBLISHABLE_KEYS")?,
            &required("UMBER_SECRET_KEYS")?,
        )?;
        let trimmed = |url: String| url.trim_end_matches('/').to_owned();
        if let Some(url) = var("UMBER_PUBLIC_URL") {
            config.public_url = trimmed(url);
        }
        if let Some(url) = var("UMBER_SITE_URL") {
            config.site_url = trimmed(url);
        }
        if let Some(value) = var("UMBER_REDIRECT_URLS") {
            config.redirect_urls = list(&value);
        }
        if let Some(value) = var("UMBER_PREVIOUS_JWT_SECRETS") {
            config.previous_jwt_secrets = list(&value);
        }
        if let Some(value) = var("UMBER_JWT_KEYS") {
            config.jwt_keys = SigningKeys::parse(&value)?;
        }
        if let Some(value) = var("UMBER_SCHEMAS") {
            config.schemas = list(&value);
        }
        let pair = (var("UMBER_S3_ACCESS_KEY_ID"), var("UMBER_S3_SECRET_ACCESS_KEY"));
        config.s3_key = match pair {
            (Some(id), Some(secret)) => Some(S3Key { id, secret }),
            (None, None) => None,
            (None, _) => return Err(ConfigError::Missing("UMBER_S3_ACCESS_KEY_ID")),
            (_, None) => return Err(ConfigError::Missing("UMBER_S3_SECRET_ACCESS_KEY")),
        };
        if let Some(value) = var("UMBER_S3_REGION") {
            config.s3_region = value;
        }
        if let Some(url) = var("UMBER_META_DATABASE_URL") {
            let url = parse_database_url("UMBER_META_DATABASE_URL", &url)?;
            config.meta_database_url = Some(url);
        }
        if let Some(value) = var("UMBER_STORAGE_DIR") {
            config.storage_dir = value.into();
        }
        if let Some(value) = var("UMBER_FUNCTIONS") {
            for (index, entry) in list(&value).iter().enumerate() {
                let (name, url) = entry.split_once('=').ok_or_else(|| {
                    let problem = format!("entry {}: want name=url", index + 1);
                    ConfigError::Invalid("UMBER_FUNCTIONS", problem)
                })?;
                config.function_upstreams.insert(name.into(), parse_upstream(url)?);
            }
        }
        const TIMEOUT: &str = "UMBER_FUNCTIONS_TIMEOUT";
        if let Some(value) = var(TIMEOUT) {
            config.function_timeout = Duration::from_secs(parse(TIMEOUT, &value)?);
        }
        let env_file = var("UMBER_FUNCTIONS_ENV_FILE");
        if let Some(directory) = var("UMBER_FUNCTIONS_DIR") {
            let deno = var("UMBER_DENO").unwrap_or_else(|| "deno".into());
            let mut edge = EdgeFunctions::read(
                Path::new(&deno),
                Path::new(&directory),
                env_file.as_deref().map(Path::new),
                &lookup,
            )?;
            edge.request_timeout = config.function_timeout;
            if let Some(value) = var("UMBER_FUNCTIONS_IDLE") {
                edge.idle_timeout = Duration::from_secs(parse("UMBER_FUNCTIONS_IDLE", &value)?);
            }
            if let Some(value) = var("UMBER_FUNCTIONS_PROCESSES") {
                edge.max_processes = parse("UMBER_FUNCTIONS_PROCESSES", &value)?;
            }
            config.edge_functions = Some(edge);
        } else if let Some(path) = env_file {
            config.function_secrets = read_secrets(Path::new(&path))?;
        }

        macro_rules! parsed {
            ($($name:literal => $field:ident),* $(,)?) => {
                $(if let Some(value) = var($name) {
                    config.$field = parse($name, &value)?;
                })*
            };
        }
        parsed! {
            "UMBER_MAX_CONNECTIONS" => max_connections,
            "UMBER_SHUTDOWN_GRACE" => shutdown_grace,
            "UMBER_JWT_EXPIRY" => jwt_expiry,
            "UMBER_REFRESH_REUSE_INTERVAL" => refresh_reuse_interval,
            "UMBER_OTP_EXPIRY" => otp_expiry,
            "UMBER_OTP_LENGTH" => otp_length,
            "UMBER_MIN_PASSWORD_LENGTH" => min_password_length,
            "UMBER_ENABLE_SIGNUP" => enable_signup,
            "UMBER_ENABLE_ANONYMOUS" => enable_anonymous,
            "UMBER_ANONYMOUS_RATE_LIMIT" => anonymous_rate_limit,
            "UMBER_SECURE_PASSWORD_CHANGE" => secure_password_change,
            "UMBER_REQUIRE_CURRENT_PASSWORD" => require_current_password,
            "UMBER_MFA_TOTP_ENROLL" => mfa_totp_enroll,
            "UMBER_MFA_TOTP_VERIFY" => mfa_totp_verify,
            "UMBER_MFA_PHONE_ENROLL" => mfa_phone_enroll,
            "UMBER_MFA_PHONE_VERIFY" => mfa_phone_verify,
            "UMBER_MFA_WEBAUTHN_ENROLL" => mfa_webauthn_enroll,
            "UMBER_MFA_WEBAUTHN_VERIFY" => mfa_webauthn_verify,
            "UMBER_MFA_MAX_FACTORS" => mfa_max_factors,
            "UMBER_ENABLE_PASSKEYS" => enable_passkeys,
            "UMBER_MAX_PASSKEYS" => max_passkeys,
            "UMBER_ENABLE_MANUAL_LINKING" => enable_manual_linking,
            "UMBER_AUTH_RATE_LIMIT" => auth_rate_limit,
            "UMBER_TRUST_FORWARDED_FOR" => trust_forwarded_for,
            "UMBER_NET_PRIVATE_ADDRESSES" => net_private_addresses,
            "UMBER_FILE_SIZE_LIMIT" => file_size_limit,
            "UMBER_STUDIO" => studio,
            "UMBER_RESUMABLE_EXPIRY" => resumable_expiry,
            "UMBER_RESUMABLE_LIMIT" => resumable_limit,
            "UMBER_REALTIME_MAX_CONNECTIONS" => realtime_max_connections,
            "UMBER_REALTIME_SHARED" => realtime_shared,
            "UMBER_REALTIME_PERSIST" => realtime_persist,
            "UMBER_REALTIME_MAX_EVENTS" => realtime_max_events,
            "UMBER_REALTIME_MAX_MESSAGE_SIZE" => realtime_max_message_size,
            "UMBER_REALTIME_MAX_WAL" => realtime_max_wal,
        }
        if let Some(value) = var("UMBER_MAX_ROWS") {
            let rows = parse("UMBER_MAX_ROWS", &value)?;
            config.max_rows = (rows > 0).then_some(rows);
        }
        if let Some(value) = var("UMBER_ENCRYPTION_KEYS") {
            config.encryption_keys = EncryptionKeys::parse(&value)?;
        }
        config.oauth_providers = OAuthProviders::from_vars(&lookup)?;
        config.auth_hooks = AuthHooks::from_vars(&lookup)?;
        config.auth_rules = AuthRules::from_vars(&lookup)?;
        config.captcha = Captcha::from_vars(&lookup)?;
        config.cdn = Cdn::from_vars(&lookup)?;
        config.storage_remote = Remote::from_vars(&lookup)?;
        for chain in list(&var("UMBER_WALLETS").unwrap_or_default()) {
            config.wallets.push(parse("UMBER_WALLETS", &chain)?);
        }
        let mut party = config.party();
        if let Some(id) = var("UMBER_WEBAUTHN_RP_ID") {
            party.id = id;
        }
        if let Some(name) = var("UMBER_WEBAUTHN_RP_NAME") {
            party.name = name;
        }
        if let Some(origins) = var("UMBER_WEBAUTHN_RP_ORIGINS") {
            party.origins = list(&origins);
        }
        config.relying_party = Some(party);
        config.mail = mail(&var)?;
        config.sms = Sms::from_vars(&lookup)?;
        config.check()?;
        Ok(config)
    }

    /// The same database as another service role.
    pub fn database_url_as(&self, role: &str) -> String {
        with_user(&self.database_url, role)
    }

    pub(crate) fn party(&self) -> RelyingParty {
        self.relying_party.clone().unwrap_or_else(|| RelyingParty::of(&self.site_url))
    }

    pub(crate) fn secrets_of_functions(&self) -> BTreeMap<String, String> {
        let mut secrets = self.function_secrets.clone();
        secrets.extend(self.edge_functions.iter().flat_map(|edge| edge.secrets.clone()));
        secrets
    }

    fn check(&self) -> Result<(), ConfigError> {
        let secrets = std::iter::once(&self.jwt_secret).chain(&self.previous_jwt_secrets);
        for secret in secrets {
            if secret.len() < MIN_SECRET_LENGTH {
                return Err(ConfigError::Invalid(
                    "UMBER_JWT_SECRET",
                    format!("needs at least {MIN_SECRET_LENGTH} characters"),
                ));
            }
        }
        for (name, url) in
            [("UMBER_PUBLIC_URL", &self.public_url), ("UMBER_SITE_URL", &self.site_url)]
        {
            let url = Url::parse(url).map_err(|e| ConfigError::Invalid(name, e.to_string()))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(ConfigError::Invalid(name, "want an http or https URL".into()));
            }
        }
        if self.enable_passkeys || self.mfa_webauthn_enroll || self.mfa_webauthn_verify {
            let invalid = |problem| ConfigError::Invalid("UMBER_WEBAUTHN_RP_ID", problem);
            self.party().check().map_err(invalid)?;
        }
        if !(6..=10).contains(&self.otp_length) {
            return Err(ConfigError::Invalid("UMBER_OTP_LENGTH", "want 6 to 10".into()));
        }
        for (index, allowed) in self.redirect_urls.iter().enumerate() {
            // `https://app.example*` would also match `https://app.example.evil`.
            let fits = allowed.split_once("://").is_some_and(|(_, rest)| {
                rest.split_once('*').is_none_or(|(before, after)| {
                    before.contains('/') && after.trim_matches('*').is_empty()
                })
            });
            if !fits {
                return Err(ConfigError::Invalid(
                    "UMBER_REDIRECT_URLS",
                    format!(
                        "entry {}: want a URL, with `*` only at its end, after the host's slash",
                        index + 1
                    ),
                ));
            }
        }
        for (name, empty) in [
            ("UMBER_PUBLISHABLE_KEYS", self.publishable_keys.is_empty()),
            ("UMBER_SECRET_KEYS", self.secret_keys.is_empty()),
            ("UMBER_SCHEMAS", self.schemas.is_empty()),
        ] {
            if empty {
                return Err(ConfigError::Missing(name));
            }
        }
        if self.publishable_keys.iter().any(|key| self.secret_keys.contains(key)) {
            return Err(ConfigError::Invalid(
                "UMBER_SECRET_KEYS",
                "a key cannot be both publishable and secret".into(),
            ));
        }
        Ok(())
    }
}

fn mail(var: &impl Fn(&'static str) -> Option<String>) -> Result<Option<Mail>, ConfigError> {
    let hooked = var("UMBER_HOOK_SEND_EMAIL").is_some();
    let url = var("UMBER_SMTP_URL");
    if url.is_none() && !hooked {
        let settings = [
            "UMBER_MAIL_FROM",
            "UMBER_MAIL_AUTOCONFIRM",
            "UMBER_MAIL_DOUBLE_CONFIRM",
            "UMBER_MAIL_FREQUENCY",
            "UMBER_MAIL_NOTIFICATIONS",
            "UMBER_MAIL_RATE_LIMIT",
            "UMBER_MAIL_TEMPLATES",
        ];
        return match settings.into_iter().find(|name| var(name).is_some()) {
            Some(name) => Err(ConfigError::Invalid(name, "needs UMBER_SMTP_URL".into())),
            None => Ok(None),
        };
    }
    let from = var("UMBER_MAIL_FROM");
    let mut mail = match url {
        Some(url) => Mail::new(&url, &from.ok_or(ConfigError::Missing("UMBER_MAIL_FROM"))?)?,
        None => Mail::by_hook(),
    };
    if let Some(value) = var("UMBER_MAIL_AUTOCONFIRM") {
        mail.autoconfirm = parse("UMBER_MAIL_AUTOCONFIRM", &value)?;
    }
    if let Some(value) = var("UMBER_MAIL_DOUBLE_CONFIRM") {
        mail.double_confirm = parse("UMBER_MAIL_DOUBLE_CONFIRM", &value)?;
    }
    if let Some(value) = var("UMBER_MAIL_FREQUENCY") {
        mail.frequency = parse("UMBER_MAIL_FREQUENCY", &value)?;
    }
    if let Some(value) = var("UMBER_MAIL_RATE_LIMIT") {
        mail.rate_limit = parse("UMBER_MAIL_RATE_LIMIT", &value)?;
    }
    if let Some(value) = var("UMBER_MAIL_NOTIFICATIONS") {
        mail.notices = AccountNotices::parse(&value)?;
    }
    if let Some(directory) = var("UMBER_MAIL_TEMPLATES") {
        if hooked {
            let message = "a hook sends the mail, so there is nothing to replace".into();
            return Err(ConfigError::Invalid("UMBER_MAIL_TEMPLATES", message));
        }
        mail.templates(directory.as_ref())?;
    }
    Ok(Some(mail))
}

pub(crate) fn with_user(url: &Url, role: &str) -> String {
    let mut url = url.clone();
    url.set_username(role).expect("a database URL has a host, which is checked when it is parsed");
    url.into()
}

pub(crate) fn parse_database_url(name: &'static str, value: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(value).map_err(|e| ConfigError::Invalid(name, e.to_string()))?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || !url.has_host() {
        return Err(ConfigError::Invalid(
            name,
            "want postgres://user:password@host:port/database".into(),
        ));
    }
    Ok(url)
}

fn parse_upstream(value: &str) -> Result<Uri, ConfigError> {
    value
        .trim_end_matches('/')
        .parse::<Uri>()
        .ok()
        .filter(|uri| uri.scheme_str() == Some("http") && uri.authority().is_some())
        .ok_or_else(|| ConfigError::Invalid("UMBER_FUNCTIONS", "want http://host:port".into()))
}

pub(crate) fn parse<T: std::str::FromStr>(name: &'static str, value: &str) -> Result<T, ConfigError>
where
    T::Err: std::fmt::Display,
{
    value.trim().parse().map_err(|e: T::Err| ConfigError::Invalid(name, e.to_string()))
}

pub(crate) fn list(value: &str) -> Vec<String> {
    value.split(',').map(str::trim).filter(|item| !item.is_empty()).map(str::to_owned).collect()
}
