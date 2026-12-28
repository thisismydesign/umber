//! API keys: which one a caller presents decides the role a request falls back to.

use std::collections::HashMap;

use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::jwt::Jwt;

pub const PUBLISHABLE_PREFIX: &str = "sb_publishable_";
pub const SECRET_PREFIX: &str = "sb_secret_";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    Anon,
    Service,
}

/// The services know only JWTs, so each key stands for a token of its role.
#[derive(Clone)]
pub struct ApiKeys {
    /// By digest, so a lookup's timing says nothing about a key.
    roles: HashMap<[u8; 32], KeyRole>,
    jwt: Jwt,
    anon: String,
    service: String,
}

#[derive(Deserialize)]
struct RoleClaim {
    role: String,
    /// A person, or their session, neither of which a key has.
    sub: Option<Value>,
    session_id: Option<Value>,
}

/// The starts of 2026 and 2100.
const ISSUED: i64 = 1_767_225_600;
const EXPIRES: i64 = 4_102_444_800;

impl ApiKeys {
    pub fn new(config: &Config, jwt: Jwt) -> Self {
        // The same after every start, since Edge Functions compare them with what a caller sends.
        let token = |role: &str| {
            let claims = json!({ "iss": "supabase", "role": role, "iat": ISSUED, "exp": EXPIRES });
            jwt.sign(&claims)
        };
        let publishable = config.publishable_keys.iter().map(|k| (k, KeyRole::Anon));
        let secret = config.secret_keys.iter().map(|k| (k, KeyRole::Service));
        Self {
            roles: publishable.chain(secret).map(|(key, role)| (digest(key), role)).collect(),
            anon: token("anon"),
            service: token("service_role"),
            jwt,
        }
    }

    /// Legacy keys are themselves tokens of a role, so those count too. A person's session does not, whatever its role.
    pub fn role_of(&self, key: &str) -> Option<KeyRole> {
        if let Some(role) = self.roles.get(&digest(key)) {
            return Some(*role);
        }
        let claim = self.jwt.verify::<RoleClaim>(key).ok()?;
        if claim.sub.is_some() || claim.session_id.is_some() {
            return None;
        }
        match claim.role.as_str() {
            "anon" => Some(KeyRole::Anon),
            "service_role" => Some(KeyRole::Service),
            _ => None,
        }
    }

    pub fn token(&self, role: KeyRole) -> &str {
        match role {
            KeyRole::Anon => &self.anon,
            KeyRole::Service => &self.service,
        }
    }
}

fn digest(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// A new key with `prefix`, from 24 random bytes.
pub fn generate(prefix: &str) -> String {
    let bytes: [u8; 24] = rand::rng().random();
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}{digits}")
}
