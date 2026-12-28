//! OpenID Connect: where an issuer says things are, and whether an ID token is its own.

use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use uuid::Uuid;

use super::providers::{Kind, Provider};
use super::web::Web;

/// How long what an issuer says about itself holds, and how long it may still be used while it is asked again.
const LIFETIME: Duration = Duration::from_secs(3600);
const STALE: Duration = Duration::from_secs(24 * 3600);
/// How soon it is asked again for a key it did not have, and after it did not answer.
const PAUSE: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(10);

/// Whoever makes ID tokens, as they describe themselves.
pub struct Issuer {
    pub authorize: String,
    pub token: String,
    pub userinfo: String,
    /// Wants the secret in a header.
    pub basic: bool,
    name: String,
    keys: Vec<Key>,
    since: Instant,
}

type Asking = Shared<BoxFuture<'static, Result<Arc<Issuer>, String>>>;

/// What is known of an issuer, and what came of asking it last.
#[derive(Default)]
pub struct Known {
    issuer: Option<Arc<Issuer>>,
    /// Everybody who needs the answer waits for the same one.
    asking: Option<Asking>,
    /// When it last answered, or did not.
    asked: Option<Instant>,
    problem: Option<String>,
}

impl Known {
    /// Whether it is too soon to ask once more.
    fn rests(&self) -> bool {
        let pause = if self.problem.is_some() { RETRY } else { PAUSE };
        self.asking.is_none() && self.asked.is_some_and(|asked| asked.elapsed() < pause)
    }
}

struct Key {
    id: Option<String>,
    /// Microsoft has keys that are good for one tenant.
    issuer: Option<String>,
    key: DecodingKey,
}

/// Why an ID token is no good.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    #[error("Bad ID token: {0}")]
    Token(String),
    #[error("Missing sub claim in id_token")]
    Nobody,
    #[error("Unacceptable audience in id_token: [{0}]")]
    Audience(String),
    /// The issuer could not be asked.
    #[error("{0}")]
    Silent(String),
}

impl Provider {
    /// Held only to look, never while asking.
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub async fn discover(self: &Arc<Self>, web: &Web) -> Result<Arc<Issuer>, Refused> {
        let asking = {
            let mut known = self.known();
            if let Some(issuer) = known.issuer.clone().filter(|it| it.since.elapsed() < STALE) {
                if issuer.since.elapsed() > LIFETIME && !known.rests() {
                    drop(self.ask(&mut known, web));
                }
                return Ok(issuer);
            }
            if known.rests() {
                return Err(Refused::Silent(known.problem.clone().unwrap_or_default()));
            }
            self.ask(&mut known, web)
        };
        asking.await.map_err(Refused::Silent)
    }

    /// As [`Self::discover`], for telling whose a token is: what is no longer true does not count while the issuer
    /// answers.
    async fn keys(self: &Arc<Self>, web: &Web) -> Result<Arc<Issuer>, Refused> {
        let issuer = self.discover(web).await?;
        if issuer.since.elapsed() <= LIFETIME {
            return Ok(issuer);
        }
        let (asking, last) = {
            let known = self.known();
            // One that did not answer the last time may take as long again.
            (known.asking.clone().filter(|_| known.problem.is_none()), known.issuer.clone())
        };
        let issuer = last.unwrap_or(issuer);
        Ok(match asking {
            Some(asking) => asking.await.unwrap_or(issuer),
            None => issuer,
        })
    }

    /// The issuer as it is by now, for a key that was not among its own.
    async fn again(
        self: &Arc<Self>,
        web: &Web,
        issuer: Arc<Issuer>,
    ) -> Result<Arc<Issuer>, Refused> {
        let asking = {
            let mut known = self.known();
            if known.rests() {
                return known
                    .problem
                    .clone()
                    .map_or(Ok(issuer), |problem| Err(Refused::Silent(problem)));
            }
            self.ask(&mut known, web)
        };
        asking.await.map_err(Refused::Silent)
    }

    /// Goes on when nobody waits any more, so that the next one need not begin anew.
    fn ask(self: &Arc<Self>, known: &mut Known, web: &Web) -> Asking {
        let begin = || {
            let (provider, web) = (self.clone(), web.clone());
            let asked = tokio::spawn(async move {
                let told = provider.describe(&web).await.map(Arc::new);
                let mut known = provider.known();
                known.asking = None;
                known.asked = Some(Instant::now());
                known.problem = told.as_ref().err().cloned();
                if let Ok(issuer) = &told {
                    known.issuer = Some(issuer.clone());
                }
                told
            });
            asked.map(|told| told.expect("asking does not panic")).boxed().shared()
        };
        known.asking.get_or_insert_with(begin).clone()
    }

    async fn describe(&self, web: &Web) -> Result<Issuer, String> {
        let from = self.issued_by();
        let elsewhere = self.own.as_ref().and_then(|own| own.discovery.clone());
        let at = elsewhere.unwrap_or_else(|| format!("{from}/.well-known/openid-configuration"));
        let told = web.get(&at, &[]).await?;
        let text = |field: &str| {
            let text = told[field].as_str().map(str::to_owned);
            text.ok_or_else(|| format!("{from} names no {field}"))
        };
        let name = text("issuer")?;
        // Microsoft's is a pattern, or has the tenant's id for its name.
        if self.kind != Kind::Azure && name.trim_end_matches('/') != from {
            return Err(format!("{from} calls itself {name}"));
        }
        let ways = &told["token_endpoint_auth_methods_supported"];
        let posts =
            ways.as_array().is_some_and(|ways| ways.iter().any(|way| way == "client_secret_post"));
        Ok(Issuer {
            // Facebook, which is not asked for these, leaves them out.
            authorize: text("authorization_endpoint").unwrap_or_default(),
            token: text("token_endpoint").unwrap_or_default(),
            userinfo: text("userinfo_endpoint").unwrap_or_default(),
            // LinkedIn says nothing of it, and knows only the other way.
            basic: !posts && self.kind != Kind::LinkedInOidc,
            keys: keys(web, &text("jwks_uri")?).await?,
            name,
            since: Instant::now(),
        })
    }

    /// The claims of an ID token this provider made for one of our clients. `access` is the token it came with.
    pub async fn read(
        self: &Arc<Self>,
        web: &Web,
        token: &str,
        access: Option<&str>,
    ) -> Result<Value, Refused> {
        let bad = |problem: &str| Refused::Token(problem.into());
        let header = decode_header(token).map_err(|e| Refused::Token(e.to_string()))?;
        // Never one with a shared secret, for which a public key would do.
        if ![Algorithm::RS256, Algorithm::ES256, Algorithm::PS256].contains(&header.alg) {
            return Err(bad("signed in a way nobody should"));
        }
        let claims = {
            let fits = |key: &&Key| header.kid.is_none() || key.id == header.kid;
            let mut issuer = self.keys(web).await?;
            if !issuer.keys.iter().any(|key| fits(&key)) {
                issuer = self.again(web, issuer).await?;
            }
            let mut validation = Validation::new(header.alg);
            validation.validate_nbf = true;
            validation.validate_aud = false;
            let read = issuer.keys.iter().filter(fits).filter_map(|key| {
                let claims = decode::<Value>(token, &key.key, &validation).ok()?.claims;
                let tenant = claims["tid"].as_str().and_then(|id| id.parse::<Uuid>().ok());
                let tenant = tenant.unwrap_or_default().to_string();
                let by = |name: &str| claims["iss"] == name.replace("{tenantid}", &tenant);
                let named = by(&issuer.name) || self.aliases().iter().any(|alias| by(alias));
                (named && key.issuer.as_deref().is_none_or(by)).then_some(claims)
            });
            read.into_iter()
                .next()
                .ok_or_else(|| bad("not signed by its issuer, or not any more"))?
        };
        let audience: Vec<&str> = match &claims["aud"] {
            Value::Array(all) => all.iter().filter_map(Value::as_str).collect(),
            one => one.as_str().into_iter().collect(),
        };
        if !audience.iter().any(|to| self.clients.iter().any(|client| client == to)) {
            return Err(Refused::Audience(audience.join(" ")));
        }
        if claims["sub"].as_str().is_none_or(str::is_empty) {
            return Err(Refused::Nobody);
        }
        if let (Some(access), Some(expected)) = (access, claims["at_hash"].as_str()) {
            let half = &Sha256::digest(access)[..16];
            if URL_SAFE_NO_PAD.encode(half) != expected {
                return Err(bad("came with another access token"));
            }
        }
        Ok(claims)
    }

    /// What else tokens of its may say they are from.
    pub(super) fn aliases(&self) -> &'static [&'static str] {
        match self.kind {
            Kind::Apple => &["https://account.apple.com"],
            Kind::Google => &["accounts.google.com"],
            _ => &[],
        }
    }
}

async fn keys(web: &Web, at: &str) -> Result<Vec<Key>, String> {
    let told = web.get(at, &[]).await?;
    let told = told["keys"].as_array().cloned().unwrap_or_default();
    // Those of a kind this cannot read are for others.
    let keys = told.into_iter().filter_map(|told| {
        let issuer = told["issuer"].as_str().map(str::to_owned);
        let jwk: Jwk = serde_json::from_value(told).ok()?;
        Some(Key { id: jwk.common.key_id.clone(), issuer, key: DecodingKey::from_jwk(&jwk).ok()? })
    });
    Ok(keys.collect())
}
