//! Signing in with Twitter as it was before X: the first version of OAuth, in which every request is signed.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use ring::hmac;
use serde_json::{Value, json};
use uuid::Uuid;

use super::providers::{Problem, Provider, Tokens};
use super::web::Web;

const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

fn escaped(text: &str) -> String {
    utf8_percent_encode(text, ESCAPED).to_string()
}

/// A token and its secret.
type Token<'a> = (&'a str, &'a str);

impl Provider {
    /// Says who asks for `url`, and that they mean it.
    fn signed(
        &self,
        method: &str,
        url: &str,
        query: &[(&str, &str)],
        (token, secret): Token<'_>,
        own: (&'static str, &str),
    ) -> String {
        let (nonce, time) = (Uuid::new_v4().simple().to_string(), Utc::now().timestamp());
        let mut said: BTreeMap<&str, String> = BTreeMap::from([
            ("oauth_consumer_key", self.clients[0].clone()),
            ("oauth_nonce", nonce),
            ("oauth_signature_method", "HMAC-SHA1".into()),
            ("oauth_timestamp", time.to_string()),
            ("oauth_token", token.into()),
            ("oauth_version", "1.0".into()),
            (own.0, own.1.into()),
        ]);
        said.retain(|_, value| !value.is_empty());
        let mut all = said.clone();
        all.extend(query.iter().map(|(name, value)| (*name, (*value).to_owned())));
        let all: Vec<_> =
            all.iter().map(|(name, value)| format!("{name}={}", escaped(value))).collect();
        let base = format!("{method}&{}&{}", escaped(url), escaped(&all.join("&")));
        let key = format!("{}&{}", escaped(&self.secret), escaped(secret));
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
        said.insert("oauth_signature", STANDARD.encode(hmac::sign(&key, base.as_bytes())));
        let said: Vec<_> =
            said.iter().map(|(name, value)| format!("{name}=\"{}\"", escaped(value))).collect();
        format!("OAuth {}", said.join(", "))
    }

    async fn token(
        &self,
        web: &Web,
        path: &str,
        token: Token<'_>,
        own: (&'static str, &str),
    ) -> Result<(String, String), Problem> {
        let url = format!("{}/oauth/{path}", self.url);
        let told = web.fields(&url, &self.signed("POST", &url, &[], token, own)).await?;
        let field = |name: &str| told.get(name).cloned().filter(|value| !value.is_empty());
        let token = field("oauth_token").zip(field("oauth_token_secret"));
        token.ok_or_else(|| format!("{path} gives no token"))
    }

    /// Where a browser goes to sign in, and what it takes there with the secret of it.
    pub async fn request(&self, web: &Web, back: &str) -> Result<(String, String), Problem> {
        let (token, secret) =
            self.token(web, "request_token", ("", ""), ("oauth_callback", back)).await?;
        Ok((
            format!("{}/oauth/authenticate?oauth_token={}", self.url, escaped(&token)),
            format!("{token} {secret}"),
        ))
    }

    /// Trades what the browser came back with, if it is what it took there.
    pub async fn redeem(
        &self,
        web: &Web,
        (token, taken): (&str, &str),
        verifier: &str,
    ) -> Result<Tokens, Problem> {
        let token = taken.split_once(' ').filter(|(taken, _)| *taken == token);
        let token = token.ok_or("another token came back")?;
        let own = ("oauth_verifier", verifier);
        let (access, secret) = self.token(web, "access_token", token, own).await?;
        Ok(Tokens { access, refresh: String::new(), told: json!({ "secret": secret }) })
    }

    /// Whose tokens these are, and who says so.
    pub(super) async fn credentials(
        &self,
        web: &Web,
        tokens: &Tokens,
    ) -> Result<(String, Value), Problem> {
        let url = format!("{}/1.1/account/verify_credentials.json", self.url);
        let query =
            [("include_email", "true"), ("include_entities", "false"), ("skip_status", "true")];
        let secret = tokens.told["secret"].as_str().unwrap_or_default();
        let said = self.signed("GET", &url, &query, (&tokens.access, secret), ("", ""));
        let query = query.map(|(name, value)| format!("{name}={value}")).join("&");
        let user = web.get(&format!("{url}?{query}"), &[("authorization", &said)]).await?;
        Ok((url, user))
    }
}
