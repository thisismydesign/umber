//! Hashing on threads of its own, a few at a time: each hash takes tens of milliseconds of a core on purpose.

use std::sync::Arc;

use tokio::sync::Semaphore;

use super::error::AuthError;

/// What GoTrue uses, so either can check the other's.
const COST: u32 = 10;
/// bcrypt reads no further.
const MAX_BYTES: usize = 72;

#[derive(Clone)]
pub struct Passwords {
    cores: Arc<Semaphore>,
    min_length: usize,
    /// Checked when there is no user, so the answer takes as long as when there is.
    decoy: Arc<str>,
}

impl Passwords {
    pub fn new(min_length: usize) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        // Of a random password nobody kept.
        let decoy = "$2b$10$zFJjNX3J0N3Bc3Kq1JvZLeVQ8nTg3nA4rFQn1yqkQ1TgqvJcWqj0a";
        Self { cores: Arc::new(Semaphore::new(cores)), min_length, decoy: decoy.into() }
    }

    pub fn check(&self, password: &str) -> Result<(), AuthError> {
        if password.len() > MAX_BYTES {
            return Err(AuthError::invalid("Password cannot be longer than 72 characters"));
        }
        if password.chars().count() < self.min_length {
            let message = format!("Password should be at least {} characters.", self.min_length);
            return Err(AuthError::unprocessable("weak_password", message));
        }
        Ok(())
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
        let same = self.compute(move || bcrypt::verify(password, &hash).unwrap_or(false)).await;
        known && same
    }

    async fn compute<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        let _core = self.cores.acquire().await.expect("the semaphore is never closed");
        tokio::task::spawn_blocking(work).await.expect("hashing does not panic")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn matches_only_the_password_behind_a_hash() {
        let passwords = Passwords::new(8);
        let hash = passwords.hash("correct horse").await;
        assert!(hash.starts_with("$2b$10$"));
        assert!(passwords.matches("correct horse", Some(&hash)).await);
        assert!(!passwords.matches("wrong horse", Some(&hash)).await);
        // As GoTrue writes them.
        let theirs = hash.replacen("$2b$", "$2a$", 1);
        assert!(passwords.matches("correct horse", Some(&theirs)).await);
        for none in [None, Some(""), Some("$argon2id$v=19$unsupported")] {
            assert!(!passwords.matches("correct horse", none).await);
        }
        assert!(bcrypt::verify("x", &passwords.decoy).is_ok(), "the decoy is a real hash");
    }

    #[test]
    fn measures_characters_at_least_and_bytes_at_most() {
        let passwords = Passwords::new(8);
        assert!(passwords.check("ééééééé").is_err());
        assert!(passwords.check("éééééééé").is_ok());
        assert_eq!(passwords.check(&"é".repeat(37)).unwrap_err().code, "validation_failed");
    }
}
