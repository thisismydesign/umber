//! Accounts by phone, and the codes texted to them. Every message costs money, so each is also held to limits that
//! somebody who earns by having them sent cannot get around by asking in many names.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use rand::RngExt;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::audit::Actor;
use super::error::AuthError;
use super::gateways::Gateway;
use super::hooks::Point;
use super::limiter::{CROWD, Limiter, network};
use super::links::Token;
use super::mail::patience;
use super::pkce::Challenge;
use super::sessions::{Device, Issued, OTP, PASSWORD, banned, someone_new};
use super::underway::{Claim, Underway};
use super::users::{NewUser, User};
use super::{Auth, HOUR};
use crate::config::{ConfigError, list, parse};
use crate::gateway::ClientAddr;

/// Seconds a code of Twilio Verify's lasts.
pub const THEIRS: u32 = 600;
/// Wrong codes for a number before the one it was sent is worth nothing.
const TRIES: u32 = 10;

/// How Auth reaches phones. Holds a secret, so it has no `Debug`.
#[derive(Clone)]
pub struct Sms {
    /// Numbers count as confirmed at sign-up, without a message.
    pub autoconfirm: bool,
    /// Seconds before the same user gets another message.
    pub frequency: u32,
    /// Messages an hour, to anyone; 0 is no limit.
    pub rate_limit: u32,
    /// The same to one number; to a thousand numbers in a row it is twice as many.
    pub number_limit: u32,
    /// What numbers must begin with; none takes all.
    pub countries: Vec<String>,
    /// Seconds a code lasts.
    pub otp_expiry: u32,
    /// Digits of a code; 6 to 10.
    pub otp_length: u32,
    /// Codes that some numbers always get, and until when.
    test: (BTreeMap<String, String>, Option<DateTime<Utc>>),
    /// What surrounds the code, for signing in and as a second factor.
    texts: [Vec<String>; 2],
    /// None where a hook sends it, or nobody.
    gateway: Option<Gateway>,
}

const PROVIDER: &str = "UMBER_SMS_PROVIDER";

impl Sms {
    /// Reads the `UMBER_SMS_…` variables, over any lookup. None when nothing asks for phones.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let var = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let provider = var(PROVIDER);
        let hooked = var("UMBER_HOOK_SEND_SMS").is_some();
        let autoconfirm = match var("UMBER_SMS_AUTOCONFIRM") {
            Some(value) => parse("UMBER_SMS_AUTOCONFIRM", &value)?,
            None => false,
        };
        let test = var("UMBER_SMS_TEST_OTP");
        if provider.is_none() && !hooked && !autoconfirm && test.is_none() {
            return Ok(None);
        }
        let setting = |name: &str| var(&format!("UMBER_SMS_{name}"));
        let gateway = provider.map(|name| Gateway::read(name.trim(), setting));
        let gateway = gateway.transpose().map_err(|e| ConfigError::Invalid(PROVIDER, e))?;
        let text = |name| {
            let source = var(name).unwrap_or_else(|| "Your code is {{ .Code }}".into());
            message(&source).map_err(|e| ConfigError::Invalid(name, e))
        };
        let mut codes = BTreeMap::new();
        for pair in list(&test.unwrap_or_default()) {
            let known = pair
                .split_once('=')
                .and_then(|(phone, code)| Some((number(phone).ok()?, code.trim().to_owned())));
            let (phone, code) = known.ok_or_else(|| {
                let want = "want number=code, the number in E.164".into();
                ConfigError::Invalid("UMBER_SMS_TEST_OTP", want)
            })?;
            codes.insert(phone, code);
        }
        let mut until = None;
        if let Some(value) = var("UMBER_SMS_TEST_OTP_VALID_UNTIL") {
            until = Some(parse("UMBER_SMS_TEST_OTP_VALID_UNTIL", &value)?);
        }
        let countries = list(&var("UMBER_SMS_COUNTRIES").unwrap_or_default());
        let countries: Vec<_> =
            countries.iter().map(|code| code.trim_start_matches('+').to_owned()).collect();
        let digits = |code: &String| {
            code.bytes().all(|b| b.is_ascii_digit()) && !code.is_empty() && !code.starts_with('0')
        };
        if !countries.iter().all(digits) {
            let want = "want what numbers begin with, such as 1,44,36".into();
            return Err(ConfigError::Invalid("UMBER_SMS_COUNTRIES", want));
        }
        let mut sms = Self {
            autoconfirm,
            frequency: 60,
            rate_limit: 30,
            number_limit: 5,
            countries,
            otp_expiry: 60,
            otp_length: 6,
            test: (codes, until),
            texts: [text("UMBER_SMS_TEMPLATE")?, text("UMBER_MFA_PHONE_TEMPLATE")?],
            gateway,
        };
        for (name, field) in [
            ("UMBER_SMS_FREQUENCY", &mut sms.frequency),
            ("UMBER_SMS_RATE_LIMIT", &mut sms.rate_limit),
            ("UMBER_SMS_NUMBER_LIMIT", &mut sms.number_limit),
            ("UMBER_SMS_OTP_EXPIRY", &mut sms.otp_expiry),
            ("UMBER_SMS_OTP_LENGTH", &mut sms.otp_length),
        ] {
            if let Some(value) = var(name) {
                *field = parse(name, &value)?;
            }
        }
        if !(6..=10).contains(&sms.otp_length) {
            return Err(ConfigError::Invalid("UMBER_SMS_OTP_LENGTH", "want 6 to 10".into()));
        }
        Ok(Some(sms))
    }

    /// By the name GoTrue has for it.
    pub fn provider(&self) -> &str {
        self.gateway.as_ref().map_or("", |gateway| gateway.name)
    }

    fn test_code(&self, phone: &str) -> Option<&String> {
        let (codes, until) = &self.test;
        codes.get(phone).filter(|_| until.is_none_or(|until| Utc::now() < until))
    }
}

/// What stands before, between and after each `{{ .Code }}`.
fn message(source: &str) -> Result<Vec<String>, String> {
    let mut texts = vec![];
    let mut rest = source;
    while let Some((text, after)) = rest.split_once("{{") {
        let (action, after) = after.split_once("}}").ok_or("{{ without }}")?;
        if action.trim() != ".Code" {
            return Err("want nothing in {{ }} but .Code".into());
        }
        texts.push(text.to_owned());
        rest = after;
    }
    if texts.is_empty() {
        return Err("want {{ .Code }} somewhere".into());
    }
    texts.push(rest.to_owned());
    Ok(texts)
}

/// A number as accounts are keyed by it, if it is one: E.164 without its plus.
pub fn number(text: &str) -> Result<String, AuthError> {
    let phone = text.strip_prefix('+').unwrap_or(text).replace(' ', "");
    let digits = phone.bytes().all(|b| b.is_ascii_digit());
    if digits && (2..=15).contains(&phone.len()) && !phone.starts_with('0') {
        return Ok(phone);
    }
    Err(AuthError::invalid("Invalid phone number format (E.164 required)"))
}

/// Which code it is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Confirmation,
    Change,
    Reauthentication,
    /// Whether they have shown before that the number is theirs.
    Factor {
        verified: bool,
    },
}

impl Purpose {
    fn is_factor(self) -> bool {
        matches!(self, Self::Factor { .. })
    }

    /// The kind of token it brings.
    fn token(self) -> &'static str {
        match self {
            Self::Confirmation => "sms",
            Self::Change => "phone_change",
            _ => "reauthentication",
        }
    }
}

/// A code to be texted.
#[derive(Clone, Copy)]
pub struct Errand<'a> {
    pub phone: &'a str,
    pub purpose: Purpose,
    pub channel: &'a str,
}

/// Sends messages, and keeps count.
pub struct Texter {
    pub sms: Sms,
    underway: Underway,
    everyone: Limiter<()>,
    /// By number, and by all but its last three digits: whoever is paid for messages has whole blocks of them.
    ///
    /// Those who have shown that a number is theirs have a share of their own, or anybody could use up the codes to
    /// their second factor.
    numbers: Limiter<(String, bool)>,
    blocks: Limiter<(String, bool)>,
    pub codes: Codes,
}

/// Counts what is tried for a number since its last code.
#[derive(Default)]
pub struct Codes(Mutex<HashMap<String, Tried>>);

struct Tried {
    since: Instant,
    /// The address that asked for the code. What others try is counted apart, or anybody could end it.
    by: Option<IpAddr>,
    own: u32,
    others: u32,
}

impl Tried {
    fn new(by: Option<IpAddr>, since: Instant) -> Self {
        Self { since, by, own: 0, others: 0 }
    }
}

impl Codes {
    /// Those of the last hour, once there are many.
    fn all(&self, now: Instant) -> MutexGuard<'_, HashMap<String, Tried>> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if all.len() >= CROWD {
            all.retain(|_, tried| now.duration_since(tried.since) < HOUR);
        }
        all
    }

    /// Begins anew with a number that a code went to.
    fn sent(&self, phone: &str, to: Option<ClientAddr>, now: Instant) {
        self.all(now).insert(phone.to_owned(), Tried::new(to.map(|to| network(to.0)), now));
    }

    /// Counts a try; false when it is one too many.
    pub fn tried(&self, phone: &str, from: Option<ClientAddr>, now: Instant) -> bool {
        let mut all = self.all(now);
        // One that was sent before this server started, or by another.
        let tried = all.entry(phone.to_owned()).or_insert_with(|| Tried::new(None, now));
        if now.duration_since(tried.since) >= HOUR {
            *tried = Tried::new(None, now);
        }
        let own = from.is_some() && tried.by == from.map(|from| network(from.0));
        let count = if own { &mut tried.own } else { &mut tried.others };
        *count += 1;
        *count <= TRIES
    }

    fn done(&self, phone: &str) {
        self.all(Instant::now()).remove(phone);
    }
}

fn too_many(message: impl Into<String>) -> AuthError {
    AuthError::new(StatusCode::TOO_MANY_REQUESTS, "over_sms_send_rate_limit", message)
}

impl Texter {
    pub fn new(sms: Sms) -> Self {
        Self {
            underway: Underway::default(),
            everyone: Limiter::new(sms.rate_limit, HOUR),
            numbers: Limiter::new(sms.number_limit, HOUR),
            blocks: Limiter::new(sms.number_limit.saturating_mul(2), HOUR),
            codes: Codes::default(),
            sms,
        }
    }

    /// To be taken before reading when the last message was sent.
    pub fn claim(&self, phone: &str) -> Result<Claim<'_>, AuthError> {
        let soon = || too_many(patience(self.sms.frequency.into()));
        self.underway.claim(phone).ok_or_else(soon)
    }

    /// Refuses a message too soon after the last.
    pub fn pace(&self, last: Option<DateTime<Utc>>) -> Result<(), AuthError> {
        let wait = last.map(|at| at + TimeDelta::seconds(self.sms.frequency.into()) - Utc::now());
        match wait.filter(|wait| *wait > TimeDelta::zero()) {
            Some(wait) => Err(too_many(patience(wait.num_seconds()))),
            None => Ok(()),
        }
    }

    /// Counts tries anew for a code that has gone out. Those of a second factor are counted elsewhere, and leave one to
    /// sign in with as it is.
    fn fresh(&self, errand: Errand<'_>, device: &Device) {
        if !errand.purpose.is_factor() {
            self.codes.sent(errand.phone, device.address, Instant::now());
        }
    }

    /// Whether one more message may be paid for.
    fn afford(&self, phone: &str, purpose: Purpose) -> Result<(), AuthError> {
        let countries = &self.sms.countries;
        if !countries.is_empty() && !countries.iter().any(|code| phone.starts_with(code.as_str())) {
            let message = "Phone numbers of this country are not supported";
            return Err(AuthError::unprocessable("sms_send_failed", message));
        }
        let now = Instant::now();
        let known = match purpose {
            Purpose::Factor { verified } => verified,
            // Confirmed by a message, that is.
            Purpose::Reauthentication => !self.sms.autoconfirm,
            _ => false,
        };
        let number = (phone.to_owned(), known);
        let block = (phone[..phone.len().saturating_sub(3)].to_owned(), known);
        // The narrower first, so that who runs into one leaves the others their share of the rest; and who is refused by
        // the rest keeps their own.
        let refused = || Err(too_many("SMS rate limit exceeded"));
        if !self.numbers.allows(number.clone(), now) {
            return refused();
        }
        if !self.blocks.allows(block.clone(), now) {
            self.numbers.refund(&number);
            return refused();
        }
        if !self.everyone.allows((), now) {
            self.numbers.refund(&number);
            self.blocks.refund(&block);
            return refused();
        }
        Ok(())
    }
}

impl Auth {
    /// `what` is what is not to be had without, in GoTrue's words.
    pub fn texter(&self, what: &str) -> Result<&Texter, AuthError> {
        self.texter
            .as_ref()
            .ok_or_else(|| AuthError::new(StatusCode::BAD_REQUEST, "phone_provider_disabled", what))
    }

    /// Whether a new number needs a message before it counts.
    fn confirms_phones(&self) -> bool {
        self.texter.as_ref().is_some_and(|texter| !texter.sms.autoconfirm)
    }

    /// `sms`, unless a body asks for another way that there is.
    pub fn channel<'b>(&self, body: &'b Value) -> Result<&'b str, AuthError> {
        let channel =
            body["channel"].as_str().filter(|channel| !channel.is_empty()).unwrap_or("sms");
        let gateway = self.texter.as_ref().and_then(|texter| texter.sms.gateway.as_ref());
        // Whoever has a hook decides that there.
        let known = self.hooks.has(Point::Sms)
            || gateway.map_or(channel == "sms", |gateway| gateway.carries(channel));
        let message = "Invalid channel, supported values are 'sms' or 'whatsapp'. 'whatsapp' is only supported if Twilio or Twilio Verify is used as the provider.";
        known.then_some(channel).ok_or_else(|| AuthError::invalid(message))
    }

    /// Texts `phone` a code and gives it. Nobody waits for the gateway but whoever asked, so callers MUST hold no
    /// connection meanwhile. Nothing is written.
    pub async fn text(
        &self,
        texter: &Texter,
        user: &User,
        errand: Errand<'_>,
        device: &Device,
    ) -> Result<String, AuthError> {
        let Errand { phone, purpose, channel } = errand;
        let sms = &texter.sms;
        // A second factor that everybody knows is none.
        if let Some(code) = sms.test_code(phone).filter(|_| !purpose.is_factor()) {
            texter.codes.sent(phone, device.address, Instant::now());
            return Ok(code.clone());
        }
        texter.afford(phone, purpose)?;
        let digits = sms.otp_length;
        let code = rand::rng().random_range(0..10_u64.pow(digits));
        let code = format!("{code:0width$}", width = digits as usize);
        if self.hooks.has(Point::Sms) {
            let mut sms = json!({ "otp": code, "phone": phone });
            if purpose.is_factor() {
                sms["sms_type"] = json!("mfa");
            }
            let body = json!({ "user": user, "sms": sms });
            self.hooks.ask(&self.pool, Point::Sms, device, body).await?;
            texter.fresh(errand, device);
            return Ok(code);
        }
        let gateway = sms.gateway.as_ref();
        let gateway =
            gateway.ok_or_else(|| AuthError::unsupported("Sending SMS without a provider"))?;
        let text = sms.texts[usize::from(purpose.is_factor())].join(&code);
        gateway.send(phone, &text, &code, channel).await.map_err(|problem| {
            tracing::error!(problem, "message not sent");
            let what = match purpose {
                Purpose::Confirmation => "confirmation",
                Purpose::Change => "phone_change",
                Purpose::Reauthentication => "reauthentication",
                Purpose::Factor { .. } => "MFA",
            };
            let message = format!("Error sending {what} OTP to provider");
            AuthError::unprocessable("sms_send_failed", message)
        })?;
        texter.fresh(errand, device);
        Ok(code)
    }

    /// Texts a user and records it, with the account it is for if that is `new`. Gives the user as they are then.
    pub async fn post_text(
        &self,
        texter: &Texter,
        user: &User,
        new: Option<NewUser<'_>>,
        errand: Errand<'_>,
        device: &Device,
    ) -> Result<User, AuthError> {
        let Errand { phone, purpose, .. } = errand;
        texter.pace(match purpose {
            Purpose::Confirmation => user.confirmation_sent_at,
            Purpose::Change => user.phone_change_sent_at,
            _ => user.reauthentication_sent_at,
        })?;
        let code = self.text(texter, user, errand, device).await?;
        let mut tx = self.pool.begin().await?;
        let made = new.is_some();
        if let Some(new) = new {
            new.create(&mut tx).await?;
        }
        user.still_wants(&mut tx).await?;
        let (action, traits) = match purpose {
            Purpose::Confirmation if user.phone_confirmed_at.is_none() => {
                ("user_confirmation_requested", json!({ "provider": "phone" }))
            }
            Purpose::Confirmation => {
                ("user_recovery_requested", json!({ "channel": errand.channel }))
            }
            Purpose::Reauthentication => ("user_reauthenticate_requested", Value::Null),
            _ => ("user_modified", Value::Null),
        };
        self.note(&mut tx, Actor::User(user), action, traits).await?;
        self.record_text(&mut tx, user, phone, purpose, &code).await?;
        let user = user.reload(&mut tx).await?;
        tx.commit().await?;
        if made {
            self.created(&user, device).await?;
        }
        Ok(user)
    }

    pub async fn record_text(
        &self,
        db: &mut PgConnection,
        user: &User,
        phone: &str,
        purpose: Purpose,
        code: &str,
    ) -> Result<(), AuthError> {
        if purpose == Purpose::Change {
            sqlx::query(
                "update auth.users set phone_change = $2, updated_at = now() where id = $1",
            )
            .bind(user.id)
            .bind(phone)
            .execute(&mut *db)
            .await?;
        }
        Token::texted(phone, purpose.token(), code).store(db, user.id).await?;
        Ok(())
    }

    /// Whether a gateway that makes up its codes says that this is the one; none where codes are our own.
    pub async fn approval(&self, phone: &str, purpose: Purpose, code: &str) -> Option<bool> {
        let sms = &self.texter.as_ref()?.sms;
        let gateway = sms.gateway.as_ref().filter(|gateway| gateway.makes_codes())?;
        let known = !purpose.is_factor() && sms.test_code(phone).is_some();
        if known || self.hooks.has(Point::Sms) {
            return None;
        }
        Some(gateway.approves(phone, code).await)
    }

    /// Opens a session with a code that `phone` was texted.
    pub async fn open_by_text(
        &self,
        kind: &str,
        phone: &str,
        code: &str,
        device: &Device,
    ) -> Result<Issued, AuthError> {
        let expired = || {
            AuthError::new(StatusCode::FORBIDDEN, "otp_expired", "Token has expired or is invalid")
        };
        let texter = self.texter.as_ref().ok_or_else(expired)?;
        // The limit on addresses is no limit for who has many of them.
        if !texter.codes.tried(phone, device.address, Instant::now()) {
            return Err(expired());
        }
        // Asking the gateway spends the code.
        let waits: bool = sqlx::query_scalar(
            "select exists (select from auth.users
             where case $1 when 'sms' then phone else phone_change end = $2 and coalesce(aud, 'authenticated') = $3)",
        )
        .bind(kind)
        .bind(phone)
        .bind(device.audience())
        .fetch_one(&self.pool)
        .await?;
        if !waits {
            return Err(expired());
        }
        let approval = self.approval(phone, Purpose::Confirmation, code).await;
        if approval == Some(false) {
            return Err(expired());
        }
        let hash = Token::texted(phone, "sms", code).hash;
        let known = if approval.is_some() { None } else { Some(hash.as_str()) };
        let open = || async {
            let mut tx = self.pool.begin().await?;
            let user = self.spend_text(&mut tx, kind, phone, known, device).await?;
            let user = user.ok_or_else(expired)?;
            let issued = self.open_session(&mut tx, &user, OTP, device).await?;
            Ok((tx, (issued, user)))
        };
        let (issued, before): (Issued, _) = self.settle(device, open).await?;
        if kind == "phone_change" {
            self.tell_of_number(&before, &issued.user, device).await;
        }
        texter.codes.done(phone);
        Ok(issued)
    }

    /// Spends the code with this `hash`, or without one the last that was sent, and whatever else its user has. Gives
    /// them as they were.
    async fn spend_text(
        &self,
        db: &mut PgConnection,
        kind: &str,
        phone: &str,
        hash: Option<&str>,
        device: &Device,
    ) -> Result<Option<User>, AuthError> {
        let stored = if kind == "sms" { "confirmation_token" } else { "phone_change_token" };
        let expiry = self.texter.as_ref().map_or(0, |texter| texter.sms.otp_expiry);
        let expiry = if hash.is_some() { expiry } else { THEIRS };
        // The user first, as wherever tokens change.
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "select u.id from auth.users u join auth.one_time_tokens t on t.user_id = u.id
             where t.token_type::text = $1 and t.relates_to = $2 and ($3::text is null or t.token_hash = $3)
               and case $1 when 'confirmation_token' then u.phone else u.phone_change end = $2
               and t.created_at > (now() at time zone 'utc') - make_interval(secs => $4) and coalesce(u.aud, 'authenticated') = $5
             for no key update of u",
        )
        .bind(stored)
        .bind(phone)
        .bind(hash)
        .bind(f64::from(expiry))
        .bind(device.audience())
        .fetch_all(&mut *db)
        .await?;
        // Two may wait for the same number, and a gateway that makes up its codes does not tell whose this one is.
        let [id] = ids[..] else { return Ok(None) };
        let spent = sqlx::query(
            "delete from auth.one_time_tokens
             where user_id = $1 and token_type::text = $2 and ($3::text is null or token_hash = $3)
               and created_at > (now() at time zone 'utc') - make_interval(secs => $4)",
        )
        .bind(id)
        .bind(stored)
        .bind(hash)
        .bind(f64::from(expiry))
        .execute(&mut *db)
        .await?;
        if spent.rows_affected() == 0 {
            return Ok(None);
        }
        let user = User::by_id(db, id).await?.ok_or_else(AuthError::no_user)?;
        if user.is_banned() {
            return Err(AuthError { status: StatusCode::FORBIDDEN, ..banned() });
        }
        if kind == "sms" {
            let traits = json!({ "provider": "phone" });
            self.note(db, Actor::User(&user), "user_signedup", traits).await?;
            user.forget_tokens(db).await?;
            user.confirm_phone(db).await?;
        } else {
            self.note(db, Actor::User(&user), "user_modified", Value::Null).await?;
            user.change_phone(db, phone, true).await?;
        }
        Ok(Some(user))
    }

    async fn find_by_phone(
        &self,
        phone: &str,
        device: &Device,
    ) -> Result<Option<User>, sqlx::Error> {
        let user = User::by_phone(&mut *self.pool.acquire().await?, phone).await?;
        Ok(user.filter(|user| user.is_of(device.audience())))
    }

    /// Opens a session at once, or texts a code to confirm the number by.
    pub async fn sign_up_by_phone(
        &self,
        body: &Value,
        device: &Device,
    ) -> Result<Response, AuthError> {
        let texter = self.texter("Phone signups are disabled")?;
        self.open_to_signup()?;
        if body["code_challenge"].as_str().is_some_and(|given| !given.is_empty()) {
            return Err(AuthError::invalid("PKCE not supported for phone signups"));
        }
        let channel = self.channel(body)?;
        self.limit_otp(device.address)?;
        let phone = number(body["phone"].as_str().unwrap_or_default())?;
        let password = body["password"].as_str().unwrap_or_default();
        self.passwords.check(password).await?;
        let hash = self.passwords.hash(password).await;
        let confirms = self.confirms_phones();
        let _claim = texter.claim(&phone)?;
        let new = NewUser {
            phone: &phone,
            password_hash: Some(&hash),
            phone_confirmed: !confirms,
            signed_up: true,
            user_metadata: body["data"].as_object(),
            ..NewUser::default()
        };
        let (user, new) = match self.find_by_phone(&phone, device).await? {
            Some(user) if !confirms => {
                self.repeated(&user, "phone").await?;
                let message = "User already registered";
                return Err(AuthError::unprocessable("user_already_exists", message));
            }
            Some(user) if user.phone_confirmed_at.is_some() => {
                self.repeated(&user, "phone").await?;
                return Ok(someone_new("phone", &phone, &body["data"], device));
            }
            // Left as it is: nothing shows that the same person asks again.
            Some(user) => (user, None),
            None if confirms => {
                let (user, new) = self.expected(new, device).await?;
                (user, Some(new))
            }
            None => return self.welcome(new, PASSWORD, device).await,
        };
        let errand = Errand { phone: &phone, purpose: Purpose::Confirmation, channel };
        let user = self.post_text(texter, &user, new, errand, device).await?;
        Ok(Json(user).into_response())
    }

    /// A code to sign in with, for someone new as well.
    pub async fn otp_by_phone(&self, body: &Value, device: &Device) -> Result<(), AuthError> {
        let texter = self.texter("Unsupported phone provider")?;
        let phone = number(body["phone"].as_str().unwrap_or_default())?;
        let channel = self.channel(body)?;
        // A text opens no link, but what is wrong with it is said.
        Challenge::read(body)?;
        self.limit_otp(device.address)?;
        let _claim = texter.claim(&phone)?;
        let user = self.find_by_phone(&phone, device).await?;
        if user.is_none() && body["create_user"].as_bool() == Some(false) {
            let message = "Signups not allowed for otp";
            return Err(AuthError::unprocessable("otp_disabled", message));
        }
        // Whoever never confirmed is still signing up.
        if user.as_ref().is_none_or(|user| user.phone_confirmed_at.is_none()) {
            self.open_to_signup()?;
        }
        let (user, new) = match user {
            Some(user) => (user, None),
            None => {
                let new = NewUser {
                    phone: &phone,
                    phone_confirmed: !self.confirms_phones(),
                    signed_up: true,
                    user_metadata: body["data"].as_object(),
                    ..NewUser::default()
                };
                let (user, new) = self.expected(new, device).await?;
                (user, Some(new))
            }
        };
        let errand = Errand { phone: &phone, purpose: Purpose::Confirmation, channel };
        self.post_text(texter, &user, new, errand, device).await.map(drop)
    }

    /// Another code to confirm a sign-up or a change of number by.
    pub async fn resend_by_phone(&self, body: &Value, device: &Device) -> Result<(), AuthError> {
        let texter = self.texter("Phone logins are disabled")?;
        let phone = number(body["phone"].as_str().unwrap_or_default())?;
        self.limit_otp(device.address)?;
        let Some(user) = self.find_by_phone(&phone, device).await? else { return Ok(()) };
        let (purpose, to) = match body["type"].as_str() {
            Some("sms") if user.phone_confirmed_at.is_none() => (Purpose::Confirmation, phone),
            Some("phone_change") if !user.new_phone.is_empty() => {
                (Purpose::Change, user.new_phone.clone())
            }
            _ => return Ok(()),
        };
        let _claim = texter.claim(&to)?;
        let errand = Errand { phone: &to, purpose, channel: "sms" };
        self.post_text(texter, &user, None, errand, device).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_tries_for_an_hour() {
        let (codes, start) = (Codes::default(), Instant::now());
        codes.sent("1555", None, start);
        assert!((0..10).all(|_| codes.tried("1555", None, start)));
        assert!(!codes.tried("1555", None, start) && codes.tried("1555", None, start + HOUR));
        for number in 0..CROWD {
            codes.sent(&number.to_string(), None, start + HOUR);
        }
        // Whoever only guesses numbers does not fill the memory, either.
        codes.tried("1666", None, start + HOUR * 2);
        assert_eq!(codes.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn counts_no_message_that_the_total_refuses() {
        let sms = Sms::from_vars(|name| match name {
            "UMBER_SMS_AUTOCONFIRM" => Some("true".into()),
            "UMBER_SMS_NUMBER_LIMIT" | "UMBER_SMS_RATE_LIMIT" => Some("2".into()),
            _ => None,
        });
        let mut texter = Texter::new(sms.unwrap().unwrap());
        let ask =
            |texter: &Texter, phone: &str| texter.afford(phone, Purpose::Confirmation).is_ok();
        assert!(ask(&texter, "15550200001") && ask(&texter, "15550200001"));
        for number in 0..9 {
            assert!(!ask(&texter, &format!("1555010000{}", number % 3)));
        }
        // An hour later, for the total.
        texter.everyone = Limiter::new(0, HOUR);
        let granted = ["15550100000", "15550100000", "15550100000", "15550100001", "15550100001"];
        assert_eq!(granted.map(|phone| ask(&texter, phone)), [true, true, false, true, true]);
        // What the block refuses is not held against the number, either.
        assert!(!ask(&texter, "15550100002"));
        texter.blocks = Limiter::new(0, HOUR);
        assert!(ask(&texter, "15550100002") && ask(&texter, "15550100002"));
        // Numbers that confirm themselves are nobody's in particular.
        let again = texter.afford("15550100002", Purpose::Reauthentication);
        assert_eq!(again.unwrap_err().code, "over_sms_send_rate_limit");
    }
}
