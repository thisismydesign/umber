//! Keys that sign sessions so that anybody can tell: one half stays here, the other is for everyone.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::config::{ConfigError, MIN_SECRET_LENGTH};

/// A key set as the Supabase CLI and GoTrue have it. Holds private keys, so it has no `Debug`.
#[derive(Clone, Default)]
pub struct SigningKeys(pub(crate) Vec<Key>);

#[derive(Clone)]
pub(crate) struct Key {
    pub id: String,
    pub algorithm: Algorithm,
    /// The half that verifies, as a JSON Web Key. For a shared secret that is the secret.
    pub verifying: Value,
    pub verifies: DecodingKey,
    /// Only the one that is in use has it.
    pub signs: Option<EncodingKey>,
}

impl Key {
    pub fn is_shared(&self) -> bool {
        self.algorithm == Algorithm::HS256
    }
}

const NAME: &str = "UMBER_JWT_KEYS";
/// What of a key anybody may see.
const PUBLIC: [&str; 9] = ["kty", "kid", "alg", "ext", "crv", "x", "y", "n", "e"];

impl SigningKeys {
    /// From the JSON of a key or a list of them, or the path of a file with it. The one whose `key_ops` have `sign`
    /// signs; the others only verify.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let invalid = |problem: String| ConfigError::Invalid(NAME, problem);
        let text = text.trim();
        let read = if text.starts_with(['[', '{']) {
            text.to_owned()
        } else {
            // Not what it says, which may be a key after all.
            std::fs::read_to_string(Path::new(text)).map_err(|e| {
                let kind = e.kind();
                invalid(format!("neither JSON nor a file that can be read: {kind}"))
            })?
        };
        // Not what the parser says, which may quote a key.
        let read =
            serde_json::from_str(&read).map_err(|_| invalid("want a JSON list of keys".into()))?;
        let read = if let Value::Array(all) = read { all } else { vec![read] };
        let mut keys: Vec<Key> = vec![];
        for (index, key) in read.iter().enumerate() {
            let number = index + 1;
            let key =
                Key::read(key).map_err(|problem| invalid(format!("entry {number}: {problem}")))?;
            if keys.iter().any(|known| known.id == key.id) {
                return Err(invalid(format!("entry {number} has the `kid` of another")));
            }
            keys.push(key);
        }
        match keys.iter().filter(|key| key.signs.is_some()).count() {
            1 => Ok(Self(keys)),
            0 => Err(invalid("none signs; one needs `sign` in its `key_ops`".into())),
            _ => Err(invalid(
                "more than one signs; leave `verify` alone in the others' `key_ops`".into(),
            )),
        }
    }
}

impl Key {
    fn read(key: &Value) -> Result<Self, &'static str> {
        let text = |field: &str| key[field].as_str().filter(|text| !text.is_empty());
        let id = text("kid").ok_or("a key needs a `kid`")?.to_owned();
        let algorithm = match (text("alg"), text("kty")) {
            (Some("ES256"), Some("EC")) => Algorithm::ES256,
            (Some("RS256"), Some("RSA")) => Algorithm::RS256,
            (Some("RS512"), Some("RSA")) => Algorithm::RS512,
            (Some("EdDSA"), Some("OKP")) => Algorithm::EdDSA,
            (Some("HS256"), Some("oct")) => Algorithm::HS256,
            _ => {
                let known = "want `alg` ES256, EdDSA, RS256, RS512 or HS256, and the `kty` that goes with it";
                return Err(known);
            }
        };
        let secret = || {
            let secret = text("k").and_then(|secret| URL_SAFE_NO_PAD.decode(secret).ok());
            let secret = secret.filter(|secret| secret.len() >= MIN_SECRET_LENGTH);
            secret.ok_or("`k` needs at least 32 bytes in base64url")
        };
        let mut verifying: Map<String, Value> = PUBLIC
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), key.get(name)?.clone())))
            .collect();
        verifying.insert("use".into(), json!("sig"));
        verifying.insert("key_ops".into(), json!(["verify"]));
        if algorithm == Algorithm::HS256 {
            verifying.insert("k".into(), json!(URL_SAFE_NO_PAD.encode(secret()?)));
        }
        let verifying = Value::Object(verifying);
        let bits = |field| {
            let part = number(key, field).unwrap_or_default();
            let part = &part[part.iter().take_while(|byte| **byte == 0).count()..];
            part.len() * 8 - part.first().map_or(0, |byte| byte.leading_zeros() as usize)
        };
        let long = |field| number(key, field).is_some_and(|part| part.len() == 32);
        let whole = match algorithm {
            Algorithm::ES256 => key["crv"] == "P-256" && long("x") && long("y") && on_curve(key),
            Algorithm::EdDSA => key["crv"] == "Ed25519" && long("x"),
            Algorithm::RS256 | Algorithm::RS512 => (2048..=8192).contains(&bits("n")),
            _ => true,
        };
        if !whole {
            return Err("its public half cannot be read");
        }
        let read: Result<Jwk, _> = serde_json::from_value(verifying.clone());
        let verifies = read.ok().and_then(|key| DecodingKey::from_jwk(&key).ok());
        let verifies = verifies.ok_or("its public half cannot be read")?;

        let used_for = key["key_ops"].as_array().into_iter().flatten();
        let signs = used_for.into_iter().any(|use_| use_ == "sign");
        let signs = match algorithm {
            _ if !signs => None,
            Algorithm::HS256 => Some(EncodingKey::from_secret(&secret()?)),
            Algorithm::ES256 => Some(EncodingKey::from_ec_der(&elliptic(key).ok_or(PRIVATE)?)),
            Algorithm::EdDSA => Some(EncodingKey::from_ed_der(&edwards(key).ok_or(PRIVATE)?)),
            _ => Some(EncodingKey::from_rsa_der(&rsa(key).ok_or(PRIVATE)?)),
        };
        let key = Self { id, algorithm, verifying, verifies, signs };
        if key.signs.is_some() {
            // Better now than when somebody signs in.
            let signed = key.sign(&json!({}), None).ok_or(PRIVATE)?;
            let mut validation = Validation::new(key.algorithm);
            validation.validate_exp = false;
            validation.required_spec_claims.clear();
            decode::<Value>(&signed, &key.verifies, &validation).map_err(|_| PRIVATE)?;
        }
        Ok(key)
    }

    pub fn sign(&self, claims: &Value, kind: Option<&str>) -> Option<String> {
        let (kid, cty) = (Some(self.id.clone()), kind.map(str::to_owned));
        let header = Header { kid, cty, ..Header::new(self.algorithm) };
        encode(&header, claims, self.signs.as_ref()?).ok()
    }
}

const PRIVATE: &str = "its private half cannot be read";

fn number(key: &Value, field: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(key[field].as_str()?).ok()
}

/// Whether the two halves of a public key belong together, which only shows when it is used.
fn on_curve(key: &Value) -> bool {
    let part = |field| number(key, field).unwrap_or_default();
    let point = [vec![4], part("x"), part("y")].concat();
    let own = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new());
    let own = own.expect("the system has randomness");
    agree_ephemeral(own, &UnparsedPublicKey::new(&ECDH_P256, point), |_| ()).is_ok()
}

/// PKCS #8 around a private key on P-256, up to the key and from there to its public half.
const P256: [&[u8]; 2] = [
    b"\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\
      \x04\x6d\x30\x6b\x02\x01\x01\x04\x20",
    b"\xa1\x44\x03\x42\x00\x04",
];

fn elliptic(key: &Value) -> Option<Vec<u8>> {
    let part = |field| number(key, field).filter(|part| part.len() == 32);
    Some([P256[0], &part("d")?, P256[1], &part("x")?, &part("y")?].concat())
}

/// PKCS #8 around a private key on Ed25519.
const ED25519: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";

fn edwards(key: &Value) -> Option<Vec<u8>> {
    let private = number(key, "d").filter(|part| part.len() == 32)?;
    Some([ED25519, &private].concat())
}

/// PKCS #1.
fn rsa(key: &Value) -> Option<Vec<u8>> {
    let field = |tag: u8, content: &[u8]| {
        let length = content.len().to_be_bytes();
        let length = &length[length.iter().take_while(|byte| **byte == 0).count()..];
        let long = [0x80 | length.len() as u8];
        let size = if content.len() < 128 { length.to_vec() } else { [&long[..], length].concat() };
        [&[tag][..], &size, content].concat()
    };
    let mut fields = field(2, &[0]);
    for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
        // Not negative, which a first bit would say.
        let number = number(key, name)?;
        let sign: &[u8] = if number.first()? & 0x80 > 0 { &[0] } else { &[] };
        fields.extend(field(2, &[sign, &number].concat()));
    }
    Some(field(0x30, &fields))
}

/// A new key for ES256, as `supabase gen signing-key` makes one, in a list for [`SigningKeys::parse`].
pub fn generate() -> String {
    let made = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new());
    let made = made.expect("the system has randomness");
    let made = &made.as_ref()[P256[0].len()..];
    let (d, public) = (&made[..32], &made[32 + P256[1].len()..]);
    let part = |part: &[u8]| URL_SAFE_NO_PAD.encode(part);
    let key = json!([{
        "kty": "EC", "kid": Uuid::new_v4(), "use": "sig", "key_ops": ["sign", "verify"], "alg": "ES256", "ext": true,
        "crv": "P-256", "d": part(d), "x": part(&public[..32]), "y": part(&public[32..]),
    }]);
    serde_json::to_string_pretty(&key).expect("it is plain text")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problem(keys: &Value) -> String {
        SigningKeys::parse(&keys.to_string()).err().unwrap().to_string()
    }

    /// Made for this test, by `openssl genrsa`.
    const RSA: &str = include_str!("../tests/it/rsa.json");

    /// Of RFC 8037.
    fn edwards() -> Value {
        json!({
            "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "ed", "key_ops": ["sign", "verify"],
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        })
    }

    #[test]
    fn reads_what_the_supabase_cli_writes() {
        let made: Value = serde_json::from_str(&generate()).unwrap();
        assert_ne!(made[0]["d"], serde_json::from_str::<Value>(&generate()).unwrap()[0]["d"]);
        let rsa: Value = serde_json::from_str(RSA).unwrap();
        let (mut longer, edwards) = (rsa.clone(), edwards());
        longer["alg"] = json!("RS512");
        for key in [&made[0], &rsa, &longer, &edwards] {
            // Alone, too, as the command prints it.
            let SigningKeys(keys) = SigningKeys::parse(&key.to_string()).ok().unwrap();
            let public = &keys[0].verifying;
            assert_eq!((&public["kid"], &public["key_ops"]), (&key["kid"], &json!(["verify"])));
            for private in ["d", "p", "q", "dp", "dq", "qi"] {
                assert!(public.get(private).is_none());
            }
        }
        let mut standby = rsa.clone();
        standby["key_ops"] = json!(["verify"]);
        let secret = json!({
            "kty": "oct", "kid": "old", "alg": "HS256", "key_ops": ["verify"], "k": URL_SAFE_NO_PAD.encode([7; 32]),
        });
        let all = json!([made[0], standby, secret]).to_string();
        let SigningKeys(keys) = SigningKeys::parse(&all).ok().unwrap();
        assert_eq!(
            keys.iter().map(|key| key.signs.is_some()).collect::<Vec<_>>(),
            [true, false, false]
        );
        assert!(!keys[0].is_shared() && keys[2].is_shared());
        let mut signs = secret;
        signs["key_ops"] = json!(["sign"]);
        assert!(SigningKeys::parse(&signs.to_string()).is_ok());
    }

    #[test]
    fn says_what_is_wrong_and_nothing_of_the_key() {
        let made: Value = serde_json::from_str(&generate()).unwrap();
        let other: Value = serde_json::from_str(&generate()).unwrap();
        let with = |changes: Value| {
            let mut key = made[0].clone();
            key.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
            json!([key])
        };
        let part = |length| URL_SAFE_NO_PAD.encode(vec![1_u8; length]);
        // In 256 bytes, of which the first says how many bits count.
        let modulus = |first: u8| {
            let n = URL_SAFE_NO_PAD.encode([&[first][..], &[0xff; 255]].concat());
            json!({ "kty": "RSA", "alg": "RS256", "n": n, "e": "AQAB", "key_ops": ["verify"] })
        };
        let long = with(modulus(0x80))[0].clone();
        assert!(SigningKeys::parse(&json!([other[0], long]).to_string()).is_ok());
        for (keys, expected) in [
            (json!([]), "none signs; one needs `sign` in its `key_ops`"),
            (
                with(json!({ "key_ops": ["verify"] })),
                "none signs; one needs `sign` in its `key_ops`",
            ),
            (
                json!([made[0], other[0]]),
                "more than one signs; leave `verify` alone in the others' `key_ops`",
            ),
            (json!([made[0], made[0]]), "entry 2 has the `kid` of another"),
            (with(json!({ "kid": "" })), "entry 1: a key needs a `kid`"),
            (
                with(json!({ "alg": "ES512" })),
                "entry 1: want `alg` ES256, EdDSA, RS256, RS512 or HS256, and the `kty` that goes with it",
            ),
            (
                with(json!({ "kty": "OKP", "alg": "EdDSA" })),
                "entry 1: its public half cannot be read",
            ),
            (
                with(json!({ "kty": "OKP", "alg": "EdDSA", "crv": "Ed25519" })),
                "entry 1: its private half cannot be read",
            ),
            (with(json!({ "x": "" })), "entry 1: its public half cannot be read"),
            (with(json!({ "x": part(48) })), "entry 1: its public half cannot be read"),
            (with(json!({ "x": part(32) })), "entry 1: its public half cannot be read"),
            (
                with(json!({ "x": other[0]["x"], "key_ops": ["verify"] })),
                "entry 1: its public half cannot be read",
            ),
            (with(json!({ "crv": "P-384" })), "entry 1: its public half cannot be read"),
            (with(modulus(0x01)), "entry 1: its public half cannot be read"),
            (with(json!({ "d": null })), "entry 1: its private half cannot be read"),
            (with(json!({ "d": other[0]["d"] })), "entry 1: its private half cannot be read"),
            (
                with(json!({ "alg": "HS256", "kty": "oct", "k": "c2hvcnQ" })),
                "entry 1: `k` needs at least 32 bytes in base64url",
            ),
        ] {
            assert_eq!(problem(&keys).trim_start_matches("UMBER_JWT_KEYS: "), expected);
        }
        assert!(
            SigningKeys::parse("{")
                .is_err_and(|e| e.to_string().ends_with("want a JSON list of keys"))
        );
        assert!(SigningKeys::parse("/no/such/file").is_err_and(|e| {
            let e = e.to_string();
            e.ends_with("can be read: entity not found") && !e.contains("such")
        }));
        let mut rsa: Value = serde_json::from_str(RSA).unwrap();
        rsa["qi"] = json!("AQAB");
        assert!(problem(&rsa).ends_with("half cannot be read"));
    }
}
