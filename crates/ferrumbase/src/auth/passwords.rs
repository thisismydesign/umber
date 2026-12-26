//! What a password must be like, and hashing on threads of its own, a few at a time: each hash takes tens of
//! milliseconds of a core on purpose.

use std::sync::Arc;
use std::time::Duration;

use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::error::AuthError;
use super::hashes::Hash;
use super::web::Web;

/// What GoTrue uses, so either can check the other's.
const COST: u32 = 10;
/// bcrypt reads no further.
const MAX_BYTES: usize = 72;

/// Characters of which a password needs one each, by the names the Supabase CLI has for them.
pub const REQUIREMENTS: [(&str, &[&str]); 3] = [
    ("letters_digits", &["abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"]),
    (
        "lower_upper_letters_digits",
        &["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"],
    ),
    (
        "lower_upper_letters_digits_symbols",
        &[
            "abcdefghijklmnopqrstuvwxyz",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "0123456789",
            "!@#$%^&*()_+-=[]{};'\\:\"|<>?,./`~",
        ],
    ),
];

/// What passwords are held to.
#[derive(Clone)]
pub struct PasswordRules {
    pub min_length: usize,
    /// One of each.
    pub characters: &'static [&'static str],
    pub leaks: Option<LeakedPasswords>,
}

/// Knows passwords that others have lost, as Have I Been Pwned does.
#[derive(Clone)]
pub struct LeakedPasswords {
    web: Web,
    url: String,
    /// Whether a password is refused when nobody can say.
    closed: bool,
}

impl LeakedPasswords {
    pub fn new(url: &str, closed: bool) -> std::io::Result<Self> {
        Ok(Self { web: Web::new()?, url: url.trim_end_matches('/').into(), closed })
    }

    /// Asks for every hash that begins with the same five digits, so nobody learns which one was meant.
    async fn know(&self, password: &str) -> Result<bool, String> {
        let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
        let hash: String = hash.as_ref().iter().map(|byte| format!("{byte:02X}")).collect();
        let (known, rest) = hash.split_at(5);
        let url = format!("{}/range/{known}", self.url);
        let asked = tokio::time::timeout(
            Duration::from_secs(5),
            self.web.text(&url, ("add-padding", "true")),
        )
        .await;
        let lines = asked.map_err(|_| "no answer in time")??;
        // Lines that were never lost stand between the others, so that the length of an answer says nothing.
        Ok(lines
            .lines()
            .filter_map(|line| line.trim().split_once(':'))
            .any(|(suffix, count)| suffix.eq_ignore_ascii_case(rest) && count.trim() != "0"))
    }
}

/// What is wrong with a password, as GoTrue says it.
#[derive(Default)]
pub struct Weakness {
    messages: Vec<String>,
    reasons: Vec<&'static str>,
}

impl Weakness {
    fn add(&mut self, reason: &'static str, message: String) {
        self.reasons.push(reason);
        self.messages.push(message);
    }

    pub fn told(&self) -> Value {
        json!({ "message": self.messages.join(" "), "reasons": self.reasons })
    }
}

#[derive(Clone)]
pub struct Passwords {
    cores: Arc<Semaphore>,
    /// For one hash at a time of those that need much memory.
    room: Arc<Semaphore>,
    rules: PasswordRules,
    /// Checked when there is no user, so the answer takes as long as when there is.
    decoy: Arc<str>,
}

impl Passwords {
    pub fn new(rules: PasswordRules) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        // Of a random password nobody kept.
        let decoy = "$2b$10$zFJjNX3J0N3Bc3Kq1JvZLeVQ8nTg3nA4rFQn1yqkQ1TgqvJcWqj0a";
        let (cores, room) = (Arc::new(Semaphore::new(cores)), Arc::new(Semaphore::new(1)));
        Self { cores, room, rules, decoy: decoy.into() }
    }

    /// Whether somebody may choose it. It may ask elsewhere, so callers MUST hold no connection.
    pub async fn check(&self, password: &str) -> Result<(), AuthError> {
        if password.len() > MAX_BYTES {
            return Err(AuthError::invalid("Password cannot be longer than 72 characters"));
        }
        let weakness = self.weakness(password).await?;
        if weakness.reasons.is_empty() {
            return Ok(());
        }
        let error = AuthError::unprocessable("weak_password", weakness.messages.join(" "));
        Err(AuthError { reasons: weakness.reasons, ..error })
    }

    /// What to tell somebody who came in with a password that nobody may choose any more.
    pub async fn regret(&self, password: &str) -> Option<Weakness> {
        let weakness = self.weakness(password).await.ok()?;
        (!weakness.reasons.is_empty()).then_some(weakness)
    }

    async fn weakness(&self, password: &str) -> Result<Weakness, AuthError> {
        let PasswordRules { min_length, characters, leaks } = &self.rules;
        let mut weakness = Weakness::default();
        if password.chars().count() < *min_length {
            let message = format!("Password should be at least {min_length} characters.");
            weakness.add("length", message);
        }
        if !characters.iter().all(|set| password.contains(|c| set.contains(c))) {
            let sets = characters.join(", ");
            let message =
                format!("Password should contain at least one character of each: {sets}.");
            weakness.add("characters", message);
        }
        if let Some(leaks) = leaks {
            match leaks.know(password).await {
                Ok(true) => {
                    let message = "Password is known to be weak and easy to guess, please choose a different one.";
                    weakness.add("pwned", message.into());
                }
                Ok(false) => {}
                Err(problem) => {
                    tracing::warn!(problem, "leaked passwords not looked up");
                    if leaks.closed {
                        let status = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                        let message =
                            "Unable to perform password strength check with HaveIBeenPwned.org.";
                        return Err(AuthError::new(status, "unexpected_failure", message));
                    }
                }
            }
        }
        Ok(weakness)
    }

    pub async fn hash(&self, password: &str) -> String {
        let password = password.to_owned();
        self.compute(move || bcrypt::hash(password, COST).expect("the cost is in range")).await
    }

    /// Whether `password` is the one behind `hash`; no hash matches nothing.
    pub async fn matches(&self, password: &str, hash: Option<&str>) -> bool {
        let password = password.to_owned();
        let known = hash.is_some_and(|hash| !hash.is_empty());
        let hash = hash.filter(|_| known).unwrap_or(&self.decoy).to_owned();
        let large = Hash::read(&hash).is_ok_and(|hash| hash.is_large());
        let _room = if large { Some(self.room.acquire().await) } else { None };
        let check = move || Hash::read(&hash).is_ok_and(|hash| hash.matches(&password));
        let same = self.compute(check).await;
        known && same
    }

    /// Whether a hash is made anew once its password is known: those from elsewhere, so that nobody goes on paying for
    /// their size, and any weaker than those made here. A longer password than bcrypt reads keeps the hash it has.
    pub fn outdated(password: &str, hash: &str) -> bool {
        let weaker = |hash: &str| hash.get(4..6).and_then(|cost| cost.parse().ok()) < Some(COST);
        password.len() <= MAX_BYTES
            && match Hash::read(hash) {
                Ok(Hash::Bcrypt(hash)) => weaker(hash),
                known => known.is_ok(),
            }
    }

    pub async fn compute<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        let _core = self.cores.acquire().await.expect("the semaphore is never closed");
        tokio::task::spawn_blocking(work).await.expect("hashing does not panic")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passwords() -> Passwords {
        Passwords::new(PasswordRules { min_length: 8, characters: &[], leaks: None })
    }

    #[tokio::test]
    async fn matches_only_the_password_behind_a_hash() {
        let passwords = passwords();
        let hash = passwords.hash("correct horse").await;
        assert!(hash.starts_with("$2b$10$"));
        assert!(passwords.matches("correct horse", Some(&hash)).await);
        assert!(!passwords.matches("wrong horse", Some(&hash)).await);
        // As GoTrue writes them.
        let theirs = hash.replacen("$2b$", "$2a$", 1);
        assert!(passwords.matches("correct horse", Some(&theirs)).await);
        let large = "$argon2id$v=19$m=65537,t=1,p=1$SFVpOWJ0eXhjRzVkdGN1RQ$RXnb8rh7LaDcn07xsssqqulZYXOM/EUCEFMVcAcyYVk";
        for none in [None, Some(""), Some("$argon2id$v=19$unsupported"), Some(large)] {
            assert!(!passwords.matches("correct horse", none).await);
        }
        assert!(bcrypt::verify("x", &passwords.decoy).is_ok(), "the decoy is a real hash");
    }

    #[test]
    fn replaces_hashes_that_are_weaker_or_from_elsewhere() {
        let bcrypt = "$2y$04$mIJxfrCaEI3GukZe11CiXublhEFanu5.ododkll1WphfSp6pn4zIu";
        let argon2 = "$argon2i$v=19$m=16,t=2,p=1$bGJRWThNOHJJTVBSdHl2dQ$NfEnUOuUpb7F2fQkgFUG4g";
        let cost = |cost: &str| bcrypt.replacen("$04$", &format!("${cost}$"), 1);
        for (hash, outdated) in [
            (bcrypt, true),
            (argon2, true),
            (&cost("10"), false),
            (&cost("12"), false),
            ("x", false),
        ] {
            assert_eq!(Passwords::outdated("test", hash), outdated, "{hash}");
        }
        assert!(!Passwords::outdated(&"x".repeat(73), argon2));
    }

    #[tokio::test]
    async fn measures_characters_at_least_and_bytes_at_most() {
        let passwords = passwords();
        assert!(passwords.check("ééééééé").await.is_err());
        assert!(passwords.check("éééééééé").await.is_ok());
        assert_eq!(passwords.check(&"é".repeat(37)).await.unwrap_err().code, "validation_failed");
    }
}
