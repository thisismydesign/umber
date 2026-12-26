//! Secrets as they lie in the database: sealed with a key the database does not have, the way GoTrue seals them, or
//! plain where no key is configured.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, Salt};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

use crate::config::ConfigError;

/// Seals secrets in the database. Holds keys, so it has no `Debug`.
#[derive(Clone, Default)]
pub struct EncryptionKeys(Vec<(String, [u8; 32])>);

#[derive(Serialize, Deserialize)]
struct Sealed {
    key_id: String,
    alg: String,
    data: String,
    nonce: String,
}

const ALGORITHM: &str = "aes-gcm-hkdf";

impl EncryptionKeys {
    /// From `id=key,…`, each key 32 bytes in unpadded base64url. The first seals, all of them open.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let invalid = |problem: String| ConfigError::Invalid("FERRUMBASE_ENCRYPTION_KEYS", problem);
        let mut keys: Vec<(String, [u8; 32])> = vec![];
        let entries = text.split(',').map(str::trim).filter(|entry| !entry.is_empty());
        for (index, entry) in entries.enumerate() {
            // By number, since what looks like an id may be a key that was written without one.
            let number = index + 1;
            let (id, key) = entry.split_once('=').unwrap_or_default();
            let bytes = URL_SAFE_NO_PAD.decode(key.trim_end_matches('=')).unwrap_or_default();
            let bytes = bytes.try_into().map_err(|_| {
                invalid(format!("entry {number}: want id=key, the key 32 bytes in base64url"))
            })?;
            if keys.iter().any(|(known, _)| known == id) {
                return Err(invalid(format!("entry {number} has the id of another")));
            }
            keys.push((id.to_owned(), bytes));
        }
        Ok(Self(keys))
    }

    /// What the vault's functions in SQL seal and open with, as `id=key,…` in hexadecimal. Whoever can run SQL on a
    /// connection that has them can read them, so they open nothing else.
    pub fn for_vault(&self) -> String {
        let derived = self.0.iter().map(|(id, key)| {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length will do");
            mac.update(b"vault");
            let key = mac.finalize().into_bytes();
            let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("{id}={key}")
        });
        derived.collect::<Vec<_>>().join(",")
    }

    /// `owner` is the row it lies in; moved to another, it does not open.
    pub fn seal(&self, owner: Uuid, secret: &str) -> String {
        let Some((id, key)) = self.0.first() else { return secret.into() };
        let nonce: [u8; NONCE_LEN] = rand::rng().random();
        let mut data = secret.as_bytes().to_vec();
        cipher(key, owner)
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
            .expect("a secret is short");
        let sealed = Sealed {
            key_id: id.clone(),
            alg: ALGORITHM.into(),
            data: STANDARD.encode(data),
            nonce: STANDARD.encode(nonce),
        };
        serde_json::to_string(&sealed).expect("it is plain text")
    }

    /// The secret, and whether it should be sealed anew; none when no key here opens it.
    pub fn open(&self, owner: Uuid, stored: &str) -> Option<(String, bool)> {
        let Ok(sealed) = serde_json::from_str::<Sealed>(stored) else {
            return Some((stored.into(), !self.0.is_empty()));
        };
        let (_, key) = self.0.iter().find(|(id, _)| *id == sealed.key_id)?;
        let nonce = STANDARD.decode(sealed.nonce).ok()?.try_into().ok()?;
        let mut data = STANDARD.decode(sealed.data).ok()?;
        let nonce = Nonce::assume_unique_for_key(nonce);
        let secret = cipher(key, owner).open_in_place(nonce, Aad::empty(), &mut data).ok()?;
        let secret = String::from_utf8(secret.to_vec()).ok()?;
        Some((secret, self.0[0].0 != sealed.key_id))
    }
}

fn cipher(key: &[u8; 32], owner: Uuid) -> LessSafeKey {
    let owner = owner.to_string();
    let owned = [owner.as_bytes()];
    let extracted = Salt::new(HKDF_SHA256, &[]).extract(key);
    let derived = extracted.expand(&owned, &AES_256_GCM).expect("a key is short");
    LessSafeKey::new(UnboundKey::from(derived))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "old=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const NEW: &str = "new=Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";

    const OLD_FOR_VAULT: &str =
        ",old=8ec7f31e3eda01b3c3a5c3371c50535bb08529e2471aec0639dd025e50c19dfe";

    fn keys(text: &str) -> EncryptionKeys {
        EncryptionKeys::parse(text).ok().unwrap()
    }

    #[test]
    fn opens_what_it_sealed_for_the_same_row_only() {
        let (owner, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let sealed = keys(OLD).seal(owner, "SECRET");
        assert!(sealed.contains(r#""key_id":"old""#) && !sealed.contains("SECRET"));
        assert_ne!(sealed, keys(OLD).seal(owner, "SECRET"));
        assert_eq!(keys(OLD).open(owner, &sealed), Some(("SECRET".into(), false)));
        assert_eq!(keys(OLD).open(other, &sealed), None);
        assert_eq!(keys(NEW).open(owner, &sealed), None);
        let both = keys(&format!("{NEW}, {OLD}"));
        assert_eq!(both.open(owner, &sealed), Some(("SECRET".into(), true)));
        assert!(both.seal(owner, "SECRET").contains(r#""key_id":"new""#));
        for torn in
            [sealed.replace("nonce\":\"", "nonce\":\"!"), sealed.replace("data\":\"", "data\":\"!")]
        {
            assert_eq!(keys(OLD).open(owner, &torn), None);
        }
    }

    #[test]
    fn gives_the_vault_keys_of_its_own() {
        assert_eq!(EncryptionKeys::default().for_vault(), "");
        let derived = keys(&format!("{NEW}, {OLD}")).for_vault();
        // `printf vault | openssl dgst -sha256 -mac hmac -macopt hexkey:000102…1f`
        assert!(derived.starts_with("new=") && derived.ends_with(OLD_FOR_VAULT), "{derived}");
    }

    #[test]
    fn leaves_a_secret_plain_without_a_key() {
        let none = EncryptionKeys::default();
        assert_eq!(none.seal(Uuid::nil(), "SECRET"), "SECRET");
        assert_eq!(none.open(Uuid::nil(), "SECRET"), Some(("SECRET".into(), false)));
        assert_eq!(keys(OLD).open(Uuid::nil(), "SECRET"), Some(("SECRET".into(), true)));
    }
}
