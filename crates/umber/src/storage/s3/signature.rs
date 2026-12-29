//! AWS Signature Version 4: who sent a request, and that nobody changed it on the way.

use chrono::{DateTime, NaiveDateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{
    AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode, utf8_percent_encode,
};
use sha2::{Digest, Sha256};

use axum::http::request::Parts;
use axum::http::{HeaderMap, header};

use super::super::error::StorageError;
use crate::config::S3Key;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
/// Seconds a client's clock may be off.
const SKEW: i64 = 15 * 60;
const LONGEST: i64 = 7 * 24 * 3600;
/// Added on the way by a proxy of Amazon's own.
const FOREIGN: &str = "x-amz-cf-id";

const QUERY: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
const PATH: &AsciiSet = &QUERY.remove(b'/');

/// What a request says of its signature; none of it is believed before [`Claim::check`].
pub struct Claim {
    pub access_key: String,
    pub session: Option<String>,
    /// `<day>/<region>/<service>/aws4_request`
    scope: String,
    /// As it was sent: `20260101T000000Z`.
    at: String,
    signed: Vec<String>,
    signature: Vec<u8>,
    /// What the client says of the contents: their hash, that they are not signed, or how they are signed in pieces.
    pub payload: String,
}

/// The key of one day, region and service, for signing what follows the head of a request.
#[derive(Clone)]
pub struct Signer {
    key: Vec<u8>,
    scope: String,
    at: String,
    pub seed: String,
}

fn refused(message: &str) -> StorageError {
    StorageError { message: message.into(), ..StorageError::denied("") }
}

fn malformed(message: &str) -> StorageError {
    StorageError::s3(400, "AuthorizationHeaderMalformed", message)
}

pub fn mismatch() -> StorageError {
    let message = "The request signature we calculated does not match the signature you provided. \
                   Check your key and signing method.";
    StorageError::s3(403, "SignatureDoesNotMatch", message)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let whole = text.is_ascii() && text.len().is_multiple_of(2);
    let bytes = (0..text.len()).step_by(2);
    whole.then(|| bytes.map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect())?
}

pub fn mac(key: &[u8], text: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any length will do");
    mac.update(text);
    mac
}

fn derived(key: &[u8], text: &str) -> Vec<u8> {
    mac(key, text.as_bytes()).finalize().into_bytes().to_vec()
}

/// The key for what is in this scope.
fn key(secret: &str, scope: &str) -> Vec<u8> {
    let key = format!("AWS4{secret}").into_bytes();
    scope.split('/').fold(key, |key, part| derived(&key, part))
}

/// As a query has it.
pub fn encoded(text: &str) -> String {
    utf8_percent_encode(text, QUERY).to_string()
}

/// As a path has it, whose slashes stay.
pub fn path(name: &[u8]) -> String {
    percent_encode(name, PATH).to_string()
}

/// A request of this server's own to somebody who speaks S3, with a path and a query that are encoded and in order.
pub struct Outgoing<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
}

impl Outgoing<'_> {
    /// `X-Amz-Date` and `Authorization`, of a request that has its contents and its range unsigned.
    pub fn sign(&self, key: &S3Key, region: &str, now: DateTime<Utc>) -> (String, String) {
        const SIGNED: &str = "host;x-amz-content-sha256;x-amz-date";
        let at = now.format("%Y%m%dT%H%M%SZ").to_string();
        let scope = format!("{}/{region}/s3/aws4_request", &at[..8]);
        let headers =
            format!("host:{}\nx-amz-content-sha256:{UNSIGNED}\nx-amz-date:{at}\n", self.host);
        let request = [self.method, self.path, self.query, &headers, SIGNED, UNSIGNED].join("\n");
        let request = hex(&Sha256::digest(request));
        let text = [ALGORITHM, &at, &scope, &request].join("\n");
        let signature = hex(&derived(&self::key(&key.secret, &scope), &text));
        let id = &key.id;
        let authorization = format!(
            "{ALGORITHM} Credential={id}/{scope}, SignedHeaders={SIGNED}, Signature={signature}"
        );
        (at, authorization)
    }
}

/// The pairs of a query, decoded.
pub fn pairs(query: &str) -> Vec<(String, String)> {
    let decode = |text: &str| percent_decode_str(text).decode_utf8_lossy().into_owned();
    let pairs = query.split('&').filter(|pair| !pair.is_empty());
    pairs
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

/// Whether a request says in its head who signed it.
pub fn is_signed(headers: &HeaderMap) -> bool {
    let sent = headers.get(header::AUTHORIZATION);
    sent.is_some_and(|value| value.as_bytes().starts_with(ALGORITHM.as_bytes()))
}

impl Claim {
    /// `hash` is that of the contents, where a client of `service` does not have to say it.
    pub fn read(
        parts: &Parts,
        query: &[(String, String)],
        service: &str,
        hash: Option<&str>,
    ) -> Result<Self, StorageError> {
        let head = |name: &str| parts.headers.get(name)?.to_str().ok().map(str::to_owned);
        let asked =
            |name: &str| query.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
        let now = Utc::now();
        if let Some(sent) =
            head(header::AUTHORIZATION.as_str()).filter(|it| it.starts_with(ALGORITHM))
        {
            let fields: Vec<_> = sent[ALGORITHM.len()..]
                .split(',')
                .filter_map(|it| it.trim().split_once('='))
                .collect();
            let field = |name| fields.iter().find(|(key, _)| *key == name).map(|(_, value)| *value);
            let (credential, signed, signature) =
                (field("Credential"), field("SignedHeaders"), field("Signature"));
            let payload = head("x-amz-content-sha256").or(hash.map(str::to_owned));
            let payload = payload.ok_or_else(|| {
                StorageError::s3(
                    400,
                    "InvalidRequest",
                    "Missing required header x-amz-content-sha256",
                )
            })?;
            let at = head("x-amz-date");
            let claim = Self::new(
                credential,
                at,
                signed,
                signature,
                head("x-amz-security-token"),
                payload,
                service,
            )?;
            if (now - claim.time()?).num_seconds() > SKEW {
                return Err(skewed());
            }
            return Ok(claim);
        }
        if asked("X-Amz-Signature").is_none() {
            return Err(refused("Missing signature"));
        }
        if asked("X-Amz-Algorithm").as_deref() != Some(ALGORITHM) {
            return Err(malformed("X-Amz-Algorithm only supports \"AWS4-HMAC-SHA256\""));
        }
        let (credential, signed) = (asked("X-Amz-Credential"), asked("X-Amz-SignedHeaders"));
        let signature = asked("X-Amz-Signature");
        let payload = head("x-amz-content-sha256").or_else(|| asked("X-Amz-Content-Sha256"));
        let claim = Self::new(
            credential.as_deref(),
            asked("X-Amz-Date"),
            signed.as_deref(),
            signature.as_deref(),
            asked("X-Amz-Security-Token"),
            payload.unwrap_or_else(|| UNSIGNED.into()),
            service,
        )?;
        let lasts = asked("X-Amz-Expires").and_then(|text| text.parse::<i64>().ok());
        let lasts = lasts.filter(|seconds| (1..=LONGEST).contains(seconds)).ok_or_else(|| {
            malformed("X-Amz-Expires must be a number of seconds, a week at most")
        })?;
        if (now - claim.time()?).num_seconds() > lasts {
            return Err(refused("Request has expired"));
        }
        Ok(claim)
    }

    /// As a form has it, whose policy is what is signed.
    pub fn of_form<'a>(field: impl Fn(&str) -> Option<&'a str>) -> Result<Self, StorageError> {
        if field("x-amz-algorithm") != Some(ALGORITHM) {
            return Err(malformed("X-Amz-Algorithm only supports \"AWS4-HMAC-SHA256\""));
        }
        Self::new(
            field("x-amz-credential"),
            field("x-amz-date").map(str::to_owned),
            Some("policy"),
            field("x-amz-signature"),
            field("x-amz-security-token").map(str::to_owned),
            UNSIGNED.into(),
            "s3",
        )
    }

    fn new(
        credential: Option<&str>,
        at: Option<String>,
        signed: Option<&str>,
        signature: Option<&str>,
        session: Option<String>,
        payload: String,
        service: &str,
    ) -> Result<Self, StorageError> {
        let incomplete = || malformed("The signature is incomplete");
        let (credential, at) = (credential.ok_or_else(incomplete)?, at.ok_or_else(incomplete)?);
        // Access keys may hold a slash; what follows has none.
        let mut credential = credential.rsplitn(5, '/');
        let end = [credential.next(), credential.next()];
        let (region, day) = (credential.next(), credential.next());
        let (Some(region), Some(day), Some(access_key), true) =
            (region, day, credential.next(), end == [Some("aws4_request"), Some(service)])
        else {
            let must =
                format!("The credential must be <key>/<day>/<region>/{service}/aws4_request");
            return Err(malformed(&must));
        };
        if !at.starts_with(day) || day.len() != 8 {
            return Err(malformed("The credential's day is not that of the request"));
        }
        let signature = signature.and_then(from_hex).ok_or_else(incomplete)?;
        let signed: Vec<_> = signed.ok_or_else(incomplete)?.split(';').map(str::to_owned).collect();
        // Each of them is written out before anything is known of the caller.
        if !signed.is_sorted_by(|one, next| one < next) {
            return Err(malformed("The signed headers must be in order, each of them once"));
        }
        let claim = Self {
            access_key: access_key.into(),
            session: session.filter(|token| !token.is_empty()),
            scope: format!("{day}/{region}/{service}/aws4_request"),
            at,
            signed,
            signature,
            payload,
        };
        if (claim.time()? - Utc::now()).num_seconds() > SKEW {
            return Err(skewed());
        }
        Ok(claim)
    }

    fn time(&self) -> Result<DateTime<Utc>, StorageError> {
        let time = NaiveDateTime::parse_from_str(&self.at, "%Y%m%dT%H%M%SZ");
        time.map(|time| time.and_utc())
            .map_err(|_| malformed("The date must be like 20260101T000000Z"))
    }

    /// Whether whoever has `secret` signed this request, as it reached one of `hosts`.
    pub fn check(
        &self,
        parts: &Parts,
        path: &str,
        query: &[(String, String)],
        secret: &str,
        hosts: &[&str],
    ) -> Result<Option<Signer>, StorageError> {
        self.covers(&parts.headers)?;
        let key = key(secret, &self.scope);
        let mut asked: Vec<_> = query
            .iter()
            .filter(|(name, _)| name != "X-Amz-Signature")
            .map(|(name, value)| [name, value].map(|text| encoded(text)))
            .collect();
        // By name first: `=` comes after what one name may go on with where another ends.
        asked.sort();
        let asked: Vec<_> = asked.iter().map(|pair| pair.join("=")).collect();
        for host in hosts {
            let headers: String = self
                .signed
                .iter()
                .map(|name| format!("{name}:{}\n", self.said(&parts.headers, name, host)))
                .collect();
            let request = [
                parts.method.as_str(),
                path,
                &asked.join("&"),
                &headers,
                &self.signed.join(";"),
                &self.payload,
            ];
            let request = hex(&Sha256::digest(request.join("\n")));
            let text = [ALGORITHM, &self.at, &self.scope, &request].join("\n");
            let signer = self.signer(&key, &text);
            if signer.is_some() {
                return Ok(signer);
            }
        }
        Ok(None)
    }

    /// Whether whoever has `secret` signed this policy.
    pub fn check_policy(&self, policy: &str, secret: &str) -> Option<Signer> {
        self.signer(&key(secret, &self.scope), policy)
    }

    fn signer(&self, key: &[u8], text: &str) -> Option<Signer> {
        // Compares in constant time.
        mac(key, text.as_bytes()).verify_slice(&self.signature).ok()?;
        let (key, scope, at) = (key.to_vec(), self.scope.clone(), self.at.clone());
        Some(Signer { key, scope, at, seed: hex(&self.signature) })
    }

    /// What is left out of a signature could have been added by anybody who came to see it.
    fn covers(&self, headers: &HeaderMap) -> Result<(), StorageError> {
        let signed = |name: &str| self.signed.iter().any(|it| it == name);
        let names = headers.keys().map(|name| name.as_str());
        let amazons = names.filter(|name| name.starts_with("x-amz-") && *name != FOREIGN);
        let left_out = amazons.chain(["host"]).find(|name| !signed(name));
        match left_out {
            Some(name) => Err(refused(&format!("The header {name} was not signed"))),
            None => Ok(()),
        }
    }

    fn said(&self, headers: &HeaderMap, name: &str, host: &str) -> String {
        if name == "host" {
            return host.to_owned();
        }
        let values = headers.get_all(name).iter().map(|value| {
            String::from_utf8_lossy(value.as_bytes())
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        });
        values.collect::<Vec<_>>().join(",")
    }
}

fn skewed() -> StorageError {
    let message = "The difference between the request time and the current time is too large.";
    StorageError::s3(403, "RequestTimeTooSkewed", message)
}

impl Signer {
    /// Checks the signature of a piece, or of what follows the last, given the one before it.
    pub fn check(&self, kind: &str, before: &str, rest: &[&str], signature: &str) -> bool {
        let head = [ALGORITHM, "-", kind].concat();
        let text = [&[&head, &self.at, &self.scope, before][..], rest].concat().join("\n");
        let signature = from_hex(signature).unwrap_or_default();
        mac(&self.key, text.as_bytes()).verify_slice(&signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example of Amazon's own documentation.
    #[test]
    fn signs_pieces_as_amazon_does() {
        let scope = "20130524/us-east-1/s3/aws4_request";
        let key = derived(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "20130524");
        let rest = ["us-east-1", "s3", "aws4_request"];
        let key = rest.iter().fold(key, |key, part| derived(&key, part));
        let at = "20130524T000000Z".into();
        let mut before = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9";
        let signer = Signer { key, scope: scope.into(), at, seed: before.into() };
        let nothing = hex(&Sha256::digest(b""));
        for (size, signature) in [
            (65536, "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"),
            (1024, "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"),
            (0, "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"),
        ] {
            let hash = hex(&Sha256::digest(vec![b'a'; size]));
            assert!(signer.check("PAYLOAD", before, &[&nothing, &hash], signature), "{size}");
            assert!(!signer.check("PAYLOAD", signature, &[&nothing, &hash], signature));
            before = signature;
        }
    }

    #[test]
    fn reads_only_whole_bytes() {
        assert_eq!(from_hex("00ff"), Some(vec![0, 255]));
        for bad in ["0", "0g", "é0"] {
            assert_eq!(from_hex(bad), None, "{bad}");
        }
    }
}
