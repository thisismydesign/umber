//! WebAuthn: what a browser asks of an authenticator for this site, and whether to believe the answer.

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use minicbor::Decoder;
use minicbor::data::Type;
use rand::RngExt;
use ring::signature::{self, RsaParameters, UnparsedPublicKey, VerificationAlgorithm};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};
use uuid::Uuid;

/// Browsers leave the padding out, and others may not.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub const CREATE: &str = "webauthn.create";
pub const GET: &str = "webauthn.get";

// What an authenticator says it did.
const PRESENT: u8 = 1;
const VERIFIED: u8 = 1 << 2;
const BACKUP_ELIGIBLE: u8 = 1 << 3;
const BACKED_UP: u8 = 1 << 4;
const ATTESTED: u8 = 1 << 6;
const EXTENDED: u8 = 1 << 7;

/// Milliseconds the browser gives somebody.
const PATIENCE: u32 = 300_000;
const LONGEST_ID: usize = 1023;
/// Ways to reach an authenticator that browsers know of.
const TRANSPORTS: [&str; 6] = ["ble", "hybrid", "internal", "nfc", "smart-card", "usb"];

/// The site that credentials belong to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// A domain. Credentials work on it and below, and are lost when it changes.
    pub id: String,
    /// Shown while one is made.
    pub name: String,
    /// The pages that may ask, as browsers write them; `android:apk-key-hash:…` for an app.
    pub origins: Vec<String>,
}

impl RelyingParty {
    /// The web app alone.
    pub fn of(site: &str) -> Self {
        let site = Url::parse(site).ok();
        let id = site.as_ref().and_then(Url::host_str).unwrap_or_default().to_owned();
        let origins = site.map(|site| site.origin().ascii_serialization()).into_iter().collect();
        Self { name: id.clone(), id, origins }
    }

    /// What browsers would not agree to.
    pub fn check(&self) -> Result<(), String> {
        let domain =
            |text: &str| matches!(Host::parse(text), Ok(Host::Domain(domain)) if domain == text);
        if !domain(&self.id) {
            return Err("want a domain, which an IP address is not".into());
        }
        for (index, origin) in self.origins.iter().enumerate() {
            let below = |host: &str| {
                host.strip_suffix(self.id.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            };
            let page = Url::parse(origin).is_ok_and(|url| {
                let host = url.host_str().unwrap_or_default();
                let safe = url.scheme() == "https"
                    || url.scheme() == "http"
                        && (host == "localhost" || host.ends_with(".localhost"));
                safe && below(host) && url.origin().ascii_serialization() == *origin
            });
            if !page && !origin.starts_with("android:apk-key-hash:") {
                return Err(format!(
                    "origin {}: want https://host[:port] on this domain or below, without a path",
                    index + 1
                ));
            }
        }
        Ok(())
    }

    /// For `navigator.credentials.create`. `user` is their id, address and name, `known` what they have.
    pub fn creation(&self, challenge: &str, user: (Uuid, &str, &str), known: &[Value]) -> Value {
        let (id, name, shown) = user;
        let algorithms =
            ALGORITHMS.iter().map(|(id, _)| json!({ "type": "public-key", "alg": id }));
        let mut options = json!({
            "rp": { "id": self.id, "name": self.name },
            "user": { "id": BASE64.encode(id.to_string()), "name": name, "displayName": shown },
            "challenge": challenge, "timeout": PATIENCE,
            "pubKeyCredParams": algorithms.collect::<Vec<_>>(),
        });
        if !known.is_empty() {
            options["excludeCredentials"] = json!(known);
        }
        options
    }

    /// For `navigator.credentials.get`.
    pub fn request(&self, challenge: &str) -> Value {
        json!({ "rpId": self.id, "challenge": challenge, "timeout": PATIENCE })
    }

    /// Whether the browser says that this site asked, and for this.
    fn asked(&self, said: &[u8], ceremony: &str, challenge: &str) -> Result<(), &'static str> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Said {
            r#type: String,
            challenge: String,
            origin: String,
            #[serde(default)]
            cross_origin: bool,
            top_origin: Option<String>,
        }
        let said: Said = serde_json::from_slice(said).map_err(|_| "the client data is no JSON")?;
        if said.r#type != ceremony {
            return Err("it answers another ceremony");
        }
        if said.challenge != challenge {
            return Err("it answers another challenge");
        }
        if !self.origins.contains(&said.origin) {
            return Err("another origin asked");
        }
        if said.cross_origin || said.top_origin.is_some() {
            return Err("it was asked within another site's page");
        }
        Ok(())
    }
}

/// One that was never used, and cannot be guessed.
pub fn new_challenge() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    BASE64.encode(bytes)
}

/// How options name a credential.
pub fn descriptor(id: &[u8]) -> Value {
    json!({ "type": "public-key", "id": BASE64.encode(id) })
}

struct Binary(Vec<u8>);

impl<'de> Deserialize<'de> for Binary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64.decode(text).map(Self).map_err(serde::de::Error::custom)
    }
}

#[derive(Deserialize)]
struct Answer<T> {
    #[serde(rename = "rawId")]
    id: Binary,
    r#type: String,
    response: T,
}

impl<T> Answer<T> {
    fn read<'a>(value: &'a Value) -> Option<Self>
    where
        T: Deserialize<'a>,
    {
        Self::deserialize(value).ok().filter(|answer| answer.r#type == "public-key")
    }
}

/// What an authenticator signs besides the client data.
struct Statement<'a> {
    party: &'a [u8],
    flags: u8,
    count: u32,
    rest: &'a [u8],
}

impl<'a> Statement<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let (party, rest) = bytes.split_at_checked(32)?;
        let (flags, rest) = rest.split_first()?;
        let (count, rest) = rest.split_first_chunk()?;
        Some(Self { party, flags: *flags, count: u32::from_be_bytes(*count), rest })
    }

    fn says(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// Whether `rest` is the extensions it announces, or nothing.
    fn ends_with(&self, rest: &[u8]) -> bool {
        if !self.says(EXTENDED) {
            return rest.is_empty();
        }
        let mut extensions = Decoder::new(rest);
        extensions.datatype().is_ok_and(|kind| kind == Type::Map)
            && extensions.skip().is_ok()
            && extensions.position() == rest.len()
    }

    /// `verified` asks for more than a touch: a finger, a face or a PIN.
    fn check(&self, party: &RelyingParty, verified: bool) -> Result<(), &'static str> {
        if self.party != Sha256::digest(&party.id).as_slice() {
            return Err("it is for another site");
        }
        if !self.says(PRESENT) {
            return Err("nobody was present");
        }
        if verified && !self.says(VERIFIED) {
            return Err("nobody showed who they are");
        }
        if self.says(BACKED_UP) && !self.says(BACKUP_ELIGIBLE) {
            return Err("it is backed up and cannot be");
        }
        Ok(())
    }
}

const ED25519: i64 = 6;

/// How a key's signatures are checked: with a point of so many bytes on COSE's curve, or as RSA.
enum Scheme {
    Curve(i64, usize, &'static dyn VerificationAlgorithm),
    Rsa(&'static RsaParameters),
}

/// By COSE's numbers, those asked for first coming first. ES512 is missing, which nothing here can check.
static ALGORITHMS: [(i64, Scheme); 9] = [
    (-7, Scheme::Curve(1, 65, &signature::ECDSA_P256_SHA256_ASN1)),
    (-35, Scheme::Curve(2, 97, &signature::ECDSA_P384_SHA384_ASN1)),
    (-257, Scheme::Rsa(&signature::RSA_PKCS1_2048_8192_SHA256)),
    (-258, Scheme::Rsa(&signature::RSA_PKCS1_2048_8192_SHA384)),
    (-259, Scheme::Rsa(&signature::RSA_PKCS1_2048_8192_SHA512)),
    (-37, Scheme::Rsa(&signature::RSA_PSS_2048_8192_SHA256)),
    (-38, Scheme::Rsa(&signature::RSA_PSS_2048_8192_SHA384)),
    (-39, Scheme::Rsa(&signature::RSA_PSS_2048_8192_SHA512)),
    (-8, Scheme::Curve(ED25519, 32, &signature::ED25519)),
];

/// A public key as COSE writes it.
enum Key<'a> {
    Curve(&'static dyn VerificationAlgorithm, Vec<u8>),
    Rsa(&'static RsaParameters, signature::RsaPublicKeyComponents<&'a [u8]>),
}

impl<'a> Key<'a> {
    /// The key `bytes` begin with.
    fn read(bytes: &mut Decoder<'a>) -> Option<Self> {
        let (mut algorithm, mut curve) = (0, 0);
        // Whatever -1, -2 and -3 hold: the coordinates of a point, or a modulus and its exponent.
        let mut parts: [&[u8]; 3] = [&[]; 3];
        for _ in 0..bytes.map().ok()?? {
            let label = bytes.i64().ok()?;
            match (label, bytes.datatype().ok()?) {
                (3, _) => algorithm = bytes.i64().ok()?,
                (-3..=-1, Type::Bytes) => {
                    parts[label.unsigned_abs() as usize - 1] = bytes.bytes().ok()?
                }
                (-1, _) => curve = bytes.i64().ok()?,
                _ => bytes.skip().ok()?,
            }
        }
        let (_, scheme) = ALGORITHMS.iter().find(|(id, _)| *id == algorithm)?;
        let [first, x, y] = parts;
        match scheme {
            Scheme::Curve(wanted, size, algorithm) => {
                // Uncompressed, as X9.62 writes a point.
                let point = if curve == ED25519 { x.into() } else { [&[4], x, y].concat() };
                let fits = curve == *wanted && point.len() == *size;
                fits.then_some(Self::Curve(*algorithm, point))
            }
            Scheme::Rsa(parameters) => {
                let key = signature::RsaPublicKeyComponents { n: first, e: x };
                (256..=1024).contains(&first.len()).then_some(Self::Rsa(parameters, key))
            }
        }
    }

    fn signed(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Curve(algorithm, point) => {
                UnparsedPublicKey::new(*algorithm, point).verify(message, signature)
            }
            Self::Rsa(parameters, key) => key.verify(parameters, message, signature),
        }
        .is_ok()
    }
}

/// What an authenticator made, for one account here.
#[derive(Clone)]
pub struct Credential {
    pub id: Vec<u8>,
    /// In COSE.
    pub public_key: Vec<u8>,
    /// The model of the authenticator, if it says.
    pub model: Uuid,
    /// How often it has signed; 0 for those that do not count.
    pub count: u32,
    pub transports: Vec<String>,
    pub verified: bool,
    pub backup_eligible: bool,
    pub backed_up: bool,
}

#[derive(Deserialize)]
struct Made {
    #[serde(rename = "clientDataJSON")]
    client_data: Binary,
    #[serde(rename = "attestationObject")]
    attestation: Binary,
    #[serde(default)]
    transports: Vec<String>,
}

/// The answer of `navigator.credentials.create`.
pub struct Creation(Answer<Made>);

impl Creation {
    pub fn read(value: &Value) -> Option<Self> {
        Answer::read(value).map(Self)
    }

    pub fn check(
        self,
        party: &RelyingParty,
        challenge: &str,
        verified: bool,
    ) -> Result<Credential, &'static str> {
        let Made { client_data, attestation, mut transports } = self.0.response;
        transports.retain(|name| TRANSPORTS.contains(&name.as_str()));
        transports.dedup();
        party.asked(&client_data.0, CREATE, challenge)?;
        let statement = authenticator_data(&attestation.0).ok_or("the attestation is not one")?;
        let statement = Statement::read(statement).ok_or("the authenticator data is cut short")?;
        statement.check(party, verified)?;
        let made = attested(&statement).ok_or("there is no credential in it that works here")?;
        let (model, id, public_key) = made;
        Ok(Credential {
            id: id.into(),
            public_key: public_key.into(),
            model,
            count: statement.count,
            transports,
            verified: statement.says(VERIFIED),
            backup_eligible: statement.says(BACKUP_ELIGIBLE),
            backed_up: statement.says(BACKED_UP),
        })
    }
}

/// Out of an attestation. Who made the authenticator was not asked, so what else is there says nothing.
fn authenticator_data(attestation: &[u8]) -> Option<&[u8]> {
    let mut attestation = Decoder::new(attestation);
    let mut found = None;
    for _ in 0..attestation.map().ok()?? {
        if attestation.str().ok()? == "authData" {
            found = Some(attestation.bytes().ok()?);
        } else {
            attestation.skip().ok()?;
        }
    }
    found
}

/// The model of an authenticator, and the id and key of the credential it made.
fn attested<'a>(statement: &Statement<'a>) -> Option<(Uuid, &'a [u8], &'a [u8])> {
    let rest = statement.rest;
    let (model, rest) = rest.split_first_chunk().filter(|_| statement.says(ATTESTED))?;
    let (length, rest) = rest.split_first_chunk()?;
    let length = usize::from(u16::from_be_bytes(*length));
    let (id, rest) = rest.split_at_checked(length).filter(|_| length <= LONGEST_ID)?;
    let mut key = Decoder::new(rest);
    Key::read(&mut key)?;
    let (key, rest) = rest.split_at(key.position());
    (!id.is_empty() && statement.ends_with(rest)).then_some((Uuid::from_bytes(*model), id, key))
}

#[derive(Deserialize)]
struct Used {
    #[serde(rename = "clientDataJSON")]
    client_data: Binary,
    #[serde(rename = "authenticatorData")]
    statement: Binary,
    signature: Binary,
    #[serde(rename = "userHandle")]
    user: Option<Binary>,
}

/// The answer of `navigator.credentials.get`.
pub struct Assertion(Answer<Used>);

impl Assertion {
    pub fn read(value: &Value) -> Option<Self> {
        Answer::read(value).map(Self)
    }

    pub fn id(&self) -> &[u8] {
        &self.0.id.0
    }

    /// Whom the authenticator made it for, if it says.
    pub fn user(&self) -> Option<Uuid> {
        Uuid::try_parse_ascii(&self.0.response.user.as_ref()?.0).ok()
    }

    /// `known` as it is after this use, if it was used: the id MUST have found it.
    pub fn check(
        &self,
        party: &RelyingParty,
        challenge: &str,
        verified: bool,
        known: &Credential,
    ) -> Result<Credential, &'static str> {
        let used = &self.0.response;
        party.asked(&used.client_data.0, GET, challenge)?;
        let statement = &used.statement.0;
        let message = [statement, Sha256::digest(&used.client_data.0).as_slice()].concat();
        let statement = Statement::read(statement).filter(|read| read.ends_with(read.rest));
        let statement = statement.ok_or("the authenticator data is cut short")?;
        statement.check(party, verified)?;
        let key = Key::read(&mut Decoder::new(&known.public_key));
        if !key.is_some_and(|key| key.signed(&message, &used.signature.0)) {
            return Err("the signature is wrong");
        }
        if statement.says(BACKUP_ELIGIBLE) != known.backup_eligible {
            return Err("whether it can be backed up has changed");
        }
        // One that counts and does not go on was used somewhere this server does not know of: there is a copy.
        if statement.count <= known.count && (statement.count, known.count) != (0, 0) {
            return Err("it has signed less often than before");
        }
        Ok(Credential {
            count: statement.count,
            verified: statement.says(VERIFIED),
            backed_up: statement.says(BACKED_UP),
            ..known.clone()
        })
    }
}

/// As GoTrue keeps those that are a second factor.
impl Credential {
    pub fn kept(&self) -> Value {
        json!({
            "id": STANDARD.encode(&self.id), "publicKey": STANDARD.encode(&self.public_key),
            "attestationType": "none", "transport": self.transports,
            "flags": {
                "userPresent": true, "userVerified": self.verified,
                "backupEligible": self.backup_eligible, "backupState": self.backed_up,
            },
            "authenticator": {
                "AAGUID": STANDARD.encode(self.model), "signCount": self.count,
                "cloneWarning": false, "attachment": "",
            },
        })
    }

    pub fn unkept(kept: &Value) -> Option<Self> {
        let bytes = |value: &Value| STANDARD.decode(value.as_str()?).ok();
        let (flags, authenticator) = (&kept["flags"], &kept["authenticator"]);
        Some(Self {
            id: bytes(&kept["id"])?,
            public_key: bytes(&kept["publicKey"])?,
            model: Uuid::from_slice(&bytes(&authenticator["AAGUID"])?).ok()?,
            count: authenticator["signCount"].as_u64()?.try_into().ok()?,
            transports: Vec::deserialize(&kept["transport"]).unwrap_or_default(),
            verified: flags["userVerified"] == true,
            backup_eligible: flags["backupEligible"] == true,
            backed_up: flags["backupState"] == true,
        })
    }
}
