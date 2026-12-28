//! Signing in with a wallet: a message that names this site, signed with the key behind an address.

use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use url::Url;
use uuid::Uuid;

use super::Auth;
use super::audit::Actor;
use super::error::AuthError;
use super::identities::Whose;
use super::profiles::Profile;
use super::providers::Provider;
use super::sessions::Device;

const WEB3: &str = "web3";
/// How long after it says it was signed a message may be used, and how far clocks may differ the other way.
const VALIDITY: TimeDelta = TimeDelta::minutes(10);

/// Whose wallets people may sign in with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// EIP-4361.
    Ethereum,
    Solana,
}

impl std::str::FromStr for Chain {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "ethereum" => Ok(Self::Ethereum),
            "solana" => Ok(Self::Solana),
            _ => Err("want ethereum or solana"),
        }
    }
}

fn grant(message: impl Into<String>) -> AuthError {
    AuthError { code: "invalid_grant", ..AuthError::grant(message) }
}

/// What was signed, as far as it matters here.
struct Message<'a> {
    text: &'a str,
    domain: &'a str,
    address: &'a str,
    statement: &'a str,
    uri: Url,
    network: &'a str,
    issued: DateTime<Utc>,
    expires: Option<DateTime<Utc>>,
    begins: Option<DateTime<Utc>>,
}

impl Chain {
    fn name(self) -> &'static str {
        match self {
            Self::Ethereum => "Ethereum",
            Self::Solana => "Solana",
        }
    }

    fn has_address(self, address: &str) -> bool {
        match self {
            Self::Ethereum => address
                .strip_prefix("0x")
                .is_some_and(|hex| hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit())),
            Self::Solana => public_key(address).is_some(),
        }
    }

    fn has_network(self, network: &str) -> bool {
        match self {
            Self::Ethereum => network.parse::<u64>().is_ok_and(|id| id > 0),
            Self::Solana => {
                ["", "solana:mainnet", "solana:devnet", "solana:testnet", "solana:localnet"]
                    .contains(&network)
            }
        }
    }

    fn read(self, text: &str) -> Result<Message<'_>, String> {
        let lines: Vec<&str> = text.split('\n').collect();
        let [header, address, "", rest @ ..] = &lines[..] else {
            return Err("message needs at least 6 lines, the third of them empty".into());
        };
        if rest.len() < 3 {
            return Err("message needs at least 6 lines".into());
        }
        let suffix = format!(" wants you to sign in with your {} account:", self.name());
        let domain = header.strip_suffix(suffix.as_str()).map(str::trim);
        let domain =
            domain.ok_or_else(|| format!("message first line does not end in {suffix:?}"))?;
        let address = address.trim();
        if !self.has_address(address) {
            return Err(format!("wallet address is not a valid {} address", self.name()));
        }
        let (statement, fields) = match rest {
            [statement, "", fields @ ..] if !statement.is_empty() => (*statement, fields),
            fields => ("", fields),
        };
        if fields.iter().any(|line| !line.trim().is_empty() && !line.contains(':')) {
            return Err("encountered unparsable line".into());
        }
        let field = |name: &str| {
            let mut found = fields.iter().filter_map(|line| {
                let (known, value) = line.split_once(':')?;
                (known.trim() == name).then(|| value.trim())
            });
            let first = found.next();
            // What a wallet showed must be what is read here.
            if found.next().is_some() { Err(format!("{name} is there twice")) } else { Ok(first) }
        };
        let time = |name: &str| {
            let time = field(name)?.map(DateTime::parse_from_rfc3339).transpose();
            let time = time.map_err(|_| format!("{name} is not a valid ISO8601 timestamp"))?;
            Ok::<_, String>(time.map(|time| time.to_utc()))
        };
        if field("Version")? != Some("1") {
            return Err("Version value is not supported, expected 1".into());
        }
        let uri = field("URI")?.ok_or("URI is not specified")?;
        let uri = Url::parse(uri).map_err(|_| "URI is not valid")?;
        let network = field("Chain ID")?;
        if network.is_some_and(|network| !self.has_network(network)) {
            return Err("Chain ID is not valid".into());
        }
        Ok(Message {
            text,
            domain,
            address,
            statement,
            uri,
            network: network.unwrap_or_default(),
            issued: time("Issued At")?.ok_or("Issued At is not specified")?,
            expires: time("Expiration Time")?,
            begins: time("Not Before")?,
        })
    }

    /// Whether the key behind the message's address signed it.
    fn signed(self, message: &Message<'_>, signature: &str) -> Result<bool, &'static str> {
        match self {
            Self::Ethereum => {
                let hex = signature.strip_prefix("0x").unwrap_or(signature).as_bytes();
                let digit = |byte: u8| char::from(byte).to_digit(16);
                let bytes = hex.chunks(2).map(|pair| {
                    let [high, low] = pair else { return None };
                    u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()
                });
                let bytes: Option<Vec<u8>> = bytes.collect();
                let bytes = bytes.and_then(|bytes| <[u8; 65]>::try_from(bytes).ok()).ok_or(
                    "signature must be 65 bytes long, encoded as a 130 character-long hexadecimal string",
                )?;
                Ok(signer(message.text, &bytes)
                    .is_some_and(|signer| signer.eq_ignore_ascii_case(&message.address[2..])))
            }
            Self::Solana => {
                let plain = signature.trim_end_matches('=').replace('+', "-").replace('/', "_");
                let bytes = URL_SAFE_NO_PAD.decode(plain).ok().filter(|bytes| bytes.len() == 64);
                let bytes = bytes.ok_or(
                    "signature must be 64 bytes encoded as base64 with or without padding",
                )?;
                let key = public_key(message.address).unwrap_or_default();
                let signed = |text: &[u8]| {
                    UnparsedPublicKey::new(&ED25519, key).verify(text, &bytes).is_ok()
                };
                Ok(signed(message.text.as_bytes()) || signed(&off_chain(message, &key)))
            }
        }
    }
}

/// The address whose key made `signature`, in hexadecimal.
fn signer(text: &str, signature: &[u8; 65]) -> Option<String> {
    let (signature, recovery) = signature.split_at(64);
    // Wallets count from 27, as Bitcoin did.
    let recovery = if recovery[0] >= 27 { recovery[0] - 27 } else { recovery[0] };
    let recovery = RecoveryId::from_byte(recovery)?;
    let signature = Signature::from_slice(signature).ok()?;
    let prefixed = format!("\u{19}Ethereum Signed Message:\n{}{text}", text.len());
    let digest = Keccak256::digest(prefixed);
    let key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery).ok()?;
    let digest = Keccak256::digest(&key.to_sec1_point(false).as_bytes()[1..]);
    Some(digest[12..].iter().map(|byte| format!("{byte:02x}")).collect())
}

/// As EIP-55 writes an address, with a checksum in the case of its letters.
fn with_checksum(address: &str) -> String {
    let plain = address[2..].to_lowercase();
    let digest = Keccak256::digest(&plain);
    let digits = plain.char_indices().map(|(at, digit)| {
        let nibble = digest[at / 2] >> if at % 2 == 0 { 4 } else { 0 } & 15;
        if nibble >= 8 { digit.to_ascii_uppercase() } else { digit }
    });
    format!("0x{}", digits.collect::<String>())
}

/// A Solana address is its key, in base 58.
fn public_key(address: &str) -> Option<[u8; 32]> {
    const DIGITS: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if !(32..=44).contains(&address.len()) {
        return None;
    }
    let mut key = [0; 32];
    for digit in address.bytes() {
        let mut carry = DIGITS.iter().position(|known| *known == digit)?;
        for byte in key.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = (carry % 256) as u8;
            carry /= 256;
        }
        if carry > 0 {
            return None;
        }
    }
    // Each zero in front is a digit of its own, or one key would have several addresses.
    let zeros = |bytes: &[u8], zero: u8| bytes.iter().take_while(|byte| **byte == zero).count();
    (zeros(address.as_bytes(), b'1') == zeros(&key, 0)).then_some(key)
}

/// What a Ledger signs in place of the message.
fn off_chain(message: &Message<'_>, key: &[u8; 32]) -> Vec<u8> {
    let mut domain = [0; 32];
    let shown = &message.domain.as_bytes()[..message.domain.len().min(32)];
    domain[..shown.len()].copy_from_slice(shown);
    // Messages here are no longer than two bytes can say.
    let length = (message.text.len() as u16).to_le_bytes();
    // A version, then ASCII and one signer.
    [b"\xffsolana offchain\0", &domain[..], &[0, 1], key, &length, message.text.as_bytes()].concat()
}

impl Auth {
    pub async fn web3_grant(&self, body: &Value, device: Device) -> Result<Response, AuthError> {
        let disabled = |what: &str| {
            let message = format!("{what} provider is disabled");
            AuthError::unprocessable("web3_provider_disabled", message)
        };
        if self.wallets.is_empty() {
            return Err(disabled("Web3"));
        }
        let given = |field: &str| body[field].as_str().unwrap_or_default();
        let chain: Chain = given("chain").parse().map_err(|_| {
            AuthError::new(StatusCode::BAD_REQUEST, "web3_unsupported_chain", "Unsupported chain")
        })?;
        if !self.wallets.contains(&chain) {
            return Err(disabled(&format!("{} Web3", chain.name())));
        }
        self.limit(device.address)?;
        let text = given("message");
        if text.len() < 64 {
            return Err(AuthError::invalid("message is too short"));
        }
        if text.len() > 20 * 1024 {
            return Err(AuthError::invalid("message must not exceed 20KB"));
        }
        let message = chain.read(text).map_err(AuthError::invalid)?;
        if !chain.signed(&message, given("signature")).map_err(AuthError::invalid)? {
            return Err(grant("Signature does not match address in message"));
        }
        self.meant_for_us(&message)
            .map_err(|problem| grant(format!("Signed {} message {problem}", chain.name())))?;
        let (provider, profile) = (Provider::web3(), self.owner_of(chain, &message).await?);
        let open = || async {
            let (mut tx, user) =
                self.enter(&provider, &profile, Whose::TheirOwn, &self.site_url, &device).await?;
            // Anybody who saw it could come again. By its text: one message has many signatures.
            // GoTrue has no place for it; this one is cleared by either, and only once the message is too old.
            let digest = Sha256::digest(message.text);
            let id = Uuid::from_bytes(std::array::from_fn(|at| digest[at]));
            let used = sqlx::query(
                "with gone as (
                   delete from auth.oauth_client_states where created_at < now() - interval '15 minutes'
                 )
                 insert into auth.oauth_client_states (id, provider_type, created_at)
                 values ($1, $2, $3) on conflict do nothing",
            )
            .bind(id)
            .bind(WEB3)
            .bind(message.issued)
            .execute(&mut *tx)
            .await?;
            if used.rows_affected() == 0 {
                return Err(grant("Signed message has been used already"));
            }
            // The provider alone is noted already.
            let traits = json!({
                "provider": WEB3, "chain": given("chain"), "network": message.network,
                "address": message.address, "domain": message.domain, "uri": message.uri.as_str(),
            });
            self.note(&mut tx, Actor::User(&user), "login", traits).await?;
            let issued = self.open_session(&mut tx, &user, WEB3, &device).await?;
            Ok((tx, issued))
        };
        let issued = self.settle(&device, open).await?;
        self.entered(&profile, &issued.user, &device).await?;
        Ok(self.answer(&issued))
    }

    /// Whether the wallet's owner agreed to sign in here, and now.
    fn meant_for_us(&self, message: &Message<'_>) -> Result<(), &'static str> {
        let uri = &message.uri;
        let host = uri.host_str().unwrap_or_default();
        if uri.scheme() != "https" && host != "localhost" {
            return Err("is using URI which does not use HTTPS");
        }
        if self.allowed(uri.as_str()).is_none() {
            return Err(
                "is using URI which is not allowed on this server, message was signed for another app",
            );
        }
        let authority = uri.port().map_or_else(|| host.into(), |port| format!("{host}:{port}"));
        let root = format!("{}/", uri.origin().ascii_serialization());
        if message.domain != authority || self.allowed(&root).is_none() {
            return Err(
                "is using a Domain that does not match the one in URI which is not allowed on this server",
            );
        }
        let now = Utc::now();
        if message.begins.is_some_and(|begins| now < begins) {
            return Err("becomes valid in the future");
        }
        if message.expires.is_some_and(|expires| now > expires) {
            return Err("is expired");
        }
        if now > message.issued + VALIDITY {
            return Err("was issued too long ago");
        }
        if now < message.issued - VALIDITY {
            return Err("was issued too far in the future");
        }
        Ok(())
    }

    /// The wallet, under the name it has here already: Ethereum's addresses are written in either case.
    async fn owner_of(&self, chain: Chain, message: &Message<'_>) -> Result<Profile, AuthError> {
        let named = |address: &str| format!("{WEB3}:{}:{address}", chain.name().to_lowercase());
        let mut subject = named(message.address);
        if chain == Chain::Ethereum {
            let plain = named(&message.address.to_lowercase());
            let known: Option<String> = sqlx::query_scalar(
                "select provider_id from auth.identities
                 where provider = $1 and provider_id = any($2) order by created_at limit 1",
            )
            .bind(WEB3)
            .bind([&plain, &named(&with_checksum(message.address)), &subject])
            .fetch_optional(&self.pool)
            .await?;
            subject = known.unwrap_or(plain);
        }
        Ok(Profile::of_wallet(json!({
            "sub": subject,
            "custom_claims": {
                "address": message.address, "chain": chain.name().to_lowercase(),
                "network": message.network, "domain": message.domain, "statement": message.statement,
            },
        })))
    }
}
