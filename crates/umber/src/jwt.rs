//! Tokens this project signs: API roles and links with its secret, sessions with that or with a key of their own.

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::signing::{Key, SigningKeys};

#[derive(Clone)]
pub struct Jwt {
    signing: EncodingKey,
    /// The signing secret first, then the ones it replaced.
    secrets: Vec<DecodingKey>,
    keys: Vec<Key>,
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

/// In the header of a token that is for an application to read. Without a role it would pass for a visitor's, whom
/// `auth.uid()` knows all the same.
const IDENTITY: &str = "id_token";

impl Jwt {
    pub fn new(secret: &str, previous: &[String], keys: &SigningKeys) -> Self {
        Self {
            signing: EncodingKey::from_secret(secret.as_bytes()),
            secrets: std::iter::once(secret)
                .chain(previous.iter().map(String::as_str))
                .map(|secret| DecodingKey::from_secret(secret.as_bytes()))
                .collect(),
            keys: keys.0.clone(),
        }
    }

    pub fn sign(&self, claims: &impl Serialize) -> String {
        encode(&Header::new(Algorithm::HS256), claims, &self.signing)
            .expect("claims are plain JSON and HMAC accepts any key")
    }

    /// For whoever has the public half to verify, where there is one.
    pub fn sign_session(&self, claims: &Value) -> String {
        let signed = self.keys.iter().find_map(|key| key.sign(claims, None));
        signed.unwrap_or_else(|| self.sign(claims))
    }

    /// The same, but says who somebody is and opens nothing: [`Jwt::verify`] refuses it.
    /// None without a key of which others have the public half.
    pub fn sign_identity(&self, claims: &Value) -> Option<String> {
        let mut signing = self.keys.iter().filter(|key| key.signs.is_some());
        signing.next().filter(|key| !key.is_shared())?.sign(claims, Some(IDENTITY))
    }

    /// With what others can tell that a session is this server's; none while it is signed with a secret.
    pub fn algorithms(&self) -> Vec<Algorithm> {
        let signing = self.keys.iter().find(|key| key.signs.is_some());
        signing.filter(|key| !key.is_shared()).map(|key| key.algorithm).into_iter().collect()
    }

    /// What anybody needs to verify a session: a JSON Web Key Set.
    pub fn public_keys(&self) -> Value {
        let public = self.keys.iter().filter(|key| !key.is_shared()).map(|key| &key.verifying);
        json!({ "keys": public.collect::<Vec<_>>() })
    }

    /// The claims of a token this project signed that has not expired.
    pub fn verify<T: DeserializeOwned>(&self, token: &str) -> Result<T, JwtError> {
        let header = decode_header(token).map_err(|_| JwtError::Malformed)?;
        if says_who(&header) {
            return Err(JwtError::Malformed);
        }
        // By the kind of key, never by what the token would like: a public key is no secret to sign with.
        let keys = self.keys.iter().filter(|key| key.algorithm == header.alg);
        let keys = keys.filter(|key| {
            key.is_shared() || header.kid.as_ref().is_none_or(|wanted| *wanted == key.id)
        });
        let secrets = self.secrets.iter().filter(|_| header.alg == Algorithm::HS256);
        let mut validation = Validation::new(header.alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let mut result = Err(JwtError::Signature);
        for key in secrets.chain(keys.map(|key| &key.verifies)) {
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

fn says_who(header: &Header) -> bool {
    header.cty.as_deref() == Some(IDENTITY)
}

/// Whether a token only says who somebody is; see [`Jwt::sign_identity`].
pub fn is_identity(token: &str) -> bool {
    decode_header(token).is_ok_and(|header| says_who(&header))
}

/// Whether a token says that a secret signed it, and which.
pub fn names_a_secret(token: &str) -> bool {
    decode_header(token).is_ok_and(|header| header.alg == Algorithm::HS256 && header.kid.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const OLD: &str = "an-old-secret-that-is-long-enough-to-use";
    const NEW: &str = "a-new-secret-that-is-long-enough-to-use!";

    #[test]
    fn accepts_its_own_tokens_until_they_expire() {
        let jwt = Jwt::new(NEW, &[], &SigningKeys::default());
        let now = chrono::Utc::now().timestamp();
        let claims = json!({"sub": "a", "exp": now + 60});
        assert_eq!(jwt.verify::<Value>(&jwt.sign(&claims)), Ok(claims));
        let past = jwt.sign(&json!({"exp": now - 1}));
        assert_eq!(jwt.verify::<Value>(&past), Err(JwtError::Expired));
        let odd = jwt.verify::<std::collections::HashMap<String, Value>>(&jwt.sign(&json!([1])));
        assert_eq!(odd, Err(JwtError::Malformed));
        assert_eq!(jwt.verify::<Value>("a.b.c").unwrap_err().to_string(), "token is malformed");
    }

    #[test]
    fn accepts_a_replaced_secret_but_does_not_sign_with_it() {
        let old = Jwt::new(OLD, &[], &SigningKeys::default());
        let rotated = Jwt::new(NEW, &[OLD.into()], &SigningKeys::default());
        let token = old.sign(&json!({"sub": "a"}));
        assert!(rotated.verify::<Value>(&token).is_ok());
        assert_eq!(old.verify::<Value>(&rotated.sign(&json!({}))), Err(JwtError::Signature));
    }

    #[test]
    fn signs_sessions_with_a_key_others_can_verify() {
        let new: Value = serde_json::from_str(&crate::signing::generate()).unwrap();
        let mut old: Value = serde_json::from_str(&crate::signing::generate()).unwrap();
        let before = SigningKeys::parse(&old.to_string()).ok().unwrap();
        let before = Jwt::new(NEW, &[], &before);
        old[0]["key_ops"] = json!(["verify"]);
        let both = SigningKeys::parse(&json!([new[0], old[0]]).to_string()).ok().unwrap();
        let both = Jwt::new(NEW, &[], &both);
        let claims = json!({ "sub": "a" });
        // One signed with the key before, or with the secret, is as good as ever.
        for token in [both.sign_session(&claims), before.sign_session(&claims), both.sign(&claims)]
        {
            assert_eq!(both.verify::<Value>(&token), Ok(claims.clone()));
        }
        let late = before.verify::<Value>(&both.sign_session(&claims));
        assert_eq!(late, Err(JwtError::Signature));
        let public = both.public_keys();
        assert_eq!(public["keys"].as_array().unwrap().len(), 2);
        // What everybody can read signs nothing, whichever part of it is used as a secret.
        let key = public["keys"][0].to_string();
        for secret in [key.as_bytes(), public["keys"][0]["x"].as_str().unwrap().as_bytes()] {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some(new[0]["kid"].as_str().unwrap().into());
            let forged = encode(&header, &claims, &EncodingKey::from_secret(secret)).unwrap();
            assert_eq!(both.verify::<Value>(&forged), Err(JwtError::Signature));
        }
    }

    #[test]
    fn opens_nothing_with_what_only_says_who_somebody_is() {
        let keys = SigningKeys::parse(&crate::signing::generate()).ok().unwrap();
        let jwt = Jwt::new(NEW, &[], &keys);
        let token = jwt.sign_identity(&json!({ "sub": "a" })).unwrap();
        assert_eq!(jwt.verify::<Value>(&token), Err(JwtError::Malformed));
        assert!(is_identity(&token) && !is_identity(&jwt.sign_session(&json!({ "sub": "a" }))));
        let secret = Jwt::new(NEW, &[], &SigningKeys::default());
        assert_eq!(secret.sign_identity(&json!({ "sub": "a" })), None);
    }

    #[test]
    fn refuses_an_unsigned_token() {
        // {"alg":"none"}.{"role":"service_role"}.
        let token = "eyJhbGciOiJub25lIn0.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.";
        assert!(Jwt::new(NEW, &[], &SigningKeys::default()).verify::<Value>(token).is_err());
    }
}
