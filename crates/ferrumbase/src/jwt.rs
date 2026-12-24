//! Tokens signed with the project's secret: sessions, API roles and storage links.

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Clone)]
pub struct Jwt {
    signing: EncodingKey,
    /// The signing secret first, then the ones it replaced.
    accepted: Vec<DecodingKey>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("token is expired")]
    Expired,
    #[error("token is malformed")]
    Malformed,
    #[error("signature is invalid")]
    Signature,
}

impl Jwt {
    pub fn new(secret: &str, previous: &[String]) -> Self {
        Self {
            signing: EncodingKey::from_secret(secret.as_bytes()),
            accepted: std::iter::once(secret)
                .chain(previous.iter().map(String::as_str))
                .map(|secret| DecodingKey::from_secret(secret.as_bytes()))
                .collect(),
        }
    }

    pub fn sign(&self, claims: &impl Serialize) -> String {
        encode(&Header::new(Algorithm::HS256), claims, &self.signing)
            .expect("claims are plain JSON and HMAC accepts any key")
    }

    /// The claims of a token this project signed that has not expired.
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<T, JwtError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let mut result = Err(JwtError::Signature);
        for key in &self.accepted {
            result = decode(token, key, &validation).map(|data| data.claims).map_err(|e| {
                match e.kind() {
                    ErrorKind::ExpiredSignature => JwtError::Expired,
                    ErrorKind::InvalidSignature => JwtError::Signature,
                    _ => JwtError::Malformed,
                }
            });
            if !matches!(result, Err(JwtError::Signature)) {
                break;
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const OLD: &str = "an-old-secret-that-is-long-enough-to-use";
    const NEW: &str = "a-new-secret-that-is-long-enough-to-use!";

    #[test]
    fn accepts_its_own_tokens_until_they_expire() {
        let jwt = Jwt::new(NEW, &[]);
        let now = chrono::Utc::now().timestamp();
        let claims = json!({"sub": "a", "exp": now + 60});
        assert_eq!(jwt.verify::<Value>(&jwt.sign(&claims)), Ok(claims));
        let past = jwt.sign(&json!({"exp": now - 1}));
        assert_eq!(jwt.verify::<Value>(&past), Err(JwtError::Expired));
        assert_eq!(jwt.verify::<Value>("a.b.c").unwrap_err().to_string(), "token is malformed");
    }

    #[test]
    fn accepts_a_replaced_secret_but_does_not_sign_with_it() {
        let old = Jwt::new(OLD, &[]);
        let rotated = Jwt::new(NEW, &[OLD.into()]);
        let token = old.sign(&json!({"sub": "a"}));
        assert!(rotated.verify::<Value>(&token).is_ok());
        assert_eq!(old.verify::<Value>(&rotated.sign(&json!({}))), Err(JwtError::Signature));
    }

    #[test]
    fn refuses_an_unsigned_token() {
        // {"alg":"none"}.{"role":"service_role"}.
        let token = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.";
        assert!(Jwt::new(NEW, &[]).verify::<Value>(token).is_err());
    }
}
