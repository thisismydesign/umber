//! What a deployment may ask of passwords and sessions beyond what it gets by itself, how often some requests may come,
//! and what is kept on record.

use super::passwords::{LeakedPasswords, REQUIREMENTS};
use crate::config::{ConfigError, parse};

#[derive(Clone)]
pub struct AuthRules {
    /// Sets of characters of which a password needs one each.
    pub password_characters: &'static [&'static str],
    /// Refuses passwords that others have lost.
    pub leaked_passwords: Option<LeakedPasswords>,
    pub sessions: SessionRules,
    /// Requests per client address in five minutes that count apart from the others; 0 is no limit.
    pub otp_rate_limit: Option<u32>,
    pub verify_rate_limit: Option<u32>,
    /// These are not counted at all unless asked for.
    pub refresh_rate_limit: Option<u32>,
    /// The same in one minute.
    pub mfa_rate_limit: Option<u32>,
    pub recovery_codes: RecoveryCodes,
    /// Whether `auth.audit_log_entries` is written.
    pub audit_log: bool,
}

/// When a session is no longer refreshed, in seconds; 0 is never.
#[derive(Clone, Copy, Default)]
pub struct SessionRules {
    /// After it was opened.
    pub timebox: u32,
    /// After it was last refreshed.
    pub inactivity: u32,
    /// After it was opened, if its user has a second factor that it has not used.
    pub low_aal: u32,
    /// Once its user has another that was used later.
    pub single: bool,
}

/// Codes to sign in with once the authenticator is lost.
#[derive(Clone, Copy)]
pub struct RecoveryCodes {
    pub enroll: bool,
    pub verify: bool,
    /// Codes in a set.
    pub count: u32,
    pub length: u32,
    /// Wrong ones in a row before nobody with the password may try for `lockout` seconds.
    pub attempts: u32,
    pub lockout: u32,
}

impl Default for AuthRules {
    fn default() -> Self {
        Self {
            password_characters: &[],
            leaked_passwords: None,
            sessions: SessionRules::default(),
            otp_rate_limit: None,
            verify_rate_limit: None,
            refresh_rate_limit: None,
            mfa_rate_limit: None,
            recovery_codes: RecoveryCodes {
                enroll: false,
                verify: false,
                count: 10,
                length: 16,
                attempts: 5,
                lockout: 900,
            },
            audit_log: true,
        }
    }
}

impl AuthRules {
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let mut rules = Self::default();
        const REQUIRED: &str = "FERRUMBASE_PASSWORD_REQUIREMENTS";
        if let Some(value) = var(REQUIRED) {
            let known = REQUIREMENTS.into_iter().find(|(name, _)| *name == value.trim());
            let names = REQUIREMENTS.map(|(name, _)| name).join(", ");
            let (_, sets) = known
                .ok_or_else(|| ConfigError::Invalid(REQUIRED, format!("want one of {names}")))?;
            rules.password_characters = sets;
        }
        const LEAKS: &str = "FERRUMBASE_LEAKED_PASSWORDS";
        if let Some(value) = var(LEAKS) {
            let closed = match value.trim() {
                "false" => None,
                "true" => Some(false),
                "fail_closed" => Some(true),
                _ => {
                    let want = "want true, false or fail_closed".into();
                    return Err(ConfigError::Invalid(LEAKS, want));
                }
            };
            const URL: &str = "FERRUMBASE_LEAKED_PASSWORDS_URL";
            let url = var(URL).unwrap_or_else(|| "https://api.pwnedpasswords.com".into());
            if !url::Url::parse(&url).is_ok_and(|url| matches!(url.scheme(), "http" | "https")) {
                return Err(ConfigError::Invalid(URL, "want an http or https URL".into()));
            }
            if let Some(closed) = closed {
                let leaks = LeakedPasswords::new(&url, closed);
                rules.leaked_passwords =
                    Some(leaks.map_err(|e| ConfigError::Invalid(LEAKS, e.to_string()))?);
            }
        }
        let (sessions, codes) = (&mut rules.sessions, &mut rules.recovery_codes);
        for (name, field) in [
            ("FERRUMBASE_SESSION_TIMEBOX", &mut sessions.timebox),
            ("FERRUMBASE_SESSION_INACTIVITY_TIMEOUT", &mut sessions.inactivity),
            ("FERRUMBASE_SESSION_ALLOW_LOW_AAL", &mut sessions.low_aal),
            ("FERRUMBASE_MFA_RECOVERY_CODES_COUNT", &mut codes.count),
            ("FERRUMBASE_MFA_RECOVERY_CODES_LENGTH", &mut codes.length),
            ("FERRUMBASE_MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS", &mut codes.attempts),
            ("FERRUMBASE_MFA_RECOVERY_CODES_LOCKOUT_DURATION", &mut codes.lockout),
        ] {
            if let Some(value) = var(name) {
                *field = parse(name, &value)?;
            }
        }
        for (name, field) in [
            ("FERRUMBASE_RATE_LIMIT_OTP", &mut rules.otp_rate_limit),
            ("FERRUMBASE_RATE_LIMIT_VERIFY", &mut rules.verify_rate_limit),
            ("FERRUMBASE_RATE_LIMIT_TOKEN_REFRESH", &mut rules.refresh_rate_limit),
            ("FERRUMBASE_MFA_RATE_LIMIT_CHALLENGE_AND_VERIFY", &mut rules.mfa_rate_limit),
        ] {
            if let Some(value) = var(name) {
                *field = Some(parse(name, &value)?);
            }
        }
        for (name, field) in [
            ("FERRUMBASE_SESSION_SINGLE_PER_USER", &mut sessions.single),
            ("FERRUMBASE_MFA_RECOVERY_CODES_ENROLL", &mut codes.enroll),
            ("FERRUMBASE_MFA_RECOVERY_CODES_VERIFY", &mut codes.verify),
            ("FERRUMBASE_AUDIT_LOG", &mut rules.audit_log),
        ] {
            if let Some(value) = var(name) {
                *field = parse(name, &value)?;
            }
        }
        for (name, value, least, most) in [
            ("FERRUMBASE_MFA_RECOVERY_CODES_COUNT", codes.count, 4, 16),
            // The least of these holds 65 bits.
            ("FERRUMBASE_MFA_RECOVERY_CODES_LENGTH", codes.length, 13, 32),
            ("FERRUMBASE_MFA_RECOVERY_CODES_MAX_VERIFY_ATTEMPTS", codes.attempts, 3, 15),
            ("FERRUMBASE_MFA_RECOVERY_CODES_LOCKOUT_DURATION", codes.lockout, 60, 86_400),
        ] {
            if !(least..=most).contains(&value) {
                return Err(ConfigError::Invalid(name, format!("want {least} to {most}")));
            }
        }
        Ok(rules)
    }
}
