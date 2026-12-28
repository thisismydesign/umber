//! Providers an administrator adds while the server runs, beside those it was started with.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::net::lookup_host;
use url::{Host, Url};
use uuid::Uuid;

use super::error::AuthError;
use super::providers::{Own, Provider};
use super::{Admin, Auth, Input, Shared};
use crate::background::may_reach;

const PREFIX: &str = "custom:";

/// What is for this server to say to a provider.
const RESERVED: [&str; 9] = [
    "client_id",
    "client_secret",
    "redirect_uri",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "nonce",
];

/// What no provider decides about somebody.
const PROTECTED: [&str; 13] = [
    "id",
    "aud",
    "role",
    "app_metadata",
    "created_at",
    "updated_at",
    "confirmed_at",
    "email_confirmed_at",
    "phone_confirmed_at",
    "email_verified",
    "phone_verified",
    "banned_until",
    "is_super_admin",
];

#[derive(sqlx::FromRow, Serialize)]
struct Added {
    id: Uuid,
    provider_type: String,
    identifier: String,
    name: String,
    client_id: String,
    #[serde(skip)]
    client_secret: String,
    acceptable_client_ids: Vec<String>,
    scopes: Vec<String>,
    pkce_enabled: bool,
    attribute_mapping: Value,
    custom_claims_allowlist: Vec<String>,
    authorization_params: Value,
    enabled: bool,
    email_optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery_url: Option<String>,
    skip_nonce_check: bool,
    #[serde(rename = "discovery_document", skip_serializing_if = "Option::is_none")]
    cached_discovery: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    userinfo_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// Those that were used, for as long as nobody changes them, with what is known of their issuers.
#[derive(Default)]
pub struct Used(Mutex<HashMap<Uuid, InUse>>);

type InUse = (DateTime<Utc>, Arc<Provider>);

/// What an administrator says of one, as far as they do.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Told {
    provider_type: Option<String>,
    identifier: Option<String>,
    name: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    acceptable_client_ids: Option<Vec<String>>,
    scopes: Option<Vec<String>>,
    pkce_enabled: Option<bool>,
    attribute_mapping: Option<Map<String, Value>>,
    custom_claims_allowlist: Option<Vec<String>>,
    authorization_params: Option<Map<String, Value>>,
    enabled: Option<bool>,
    email_optional: Option<bool>,
    issuer: Option<String>,
    discovery_url: Option<String>,
    skip_nonce_check: Option<bool>,
    authorization_url: Option<String>,
    token_url: Option<String>,
    userinfo_url: Option<String>,
    jwks_uri: Option<String>,
}

impl Told {
    fn read(body: Value) -> Result<Self, AuthError> {
        let mut told: Self = serde_json::from_value(body).map_err(|error| {
            let message = format!("Could not parse request body as JSON: {error}");
            AuthError::new(StatusCode::BAD_REQUEST, "bad_json", message)
        })?;
        for text in [
            &mut told.provider_type,
            &mut told.identifier,
            &mut told.name,
            &mut told.client_id,
            &mut told.client_secret,
            &mut told.issuer,
            &mut told.discovery_url,
            &mut told.authorization_url,
            &mut told.token_url,
            &mut told.userinfo_url,
            &mut told.jwks_uri,
        ] {
            text.take_if(|text| text.is_empty());
        }
        for (name, value) in told.authorization_params.iter().flatten() {
            if RESERVED.contains(&name.as_str()) {
                let message = format!("Cannot override reserved OAuth parameter: {name}");
                return Err(AuthError::invalid(message));
            }
            if !value.is_string() {
                let message = format!("Authorization parameter {name:?} must be a string");
                return Err(AuthError::invalid(message));
            }
        }
        let mut targets = told.attribute_mapping.iter().flat_map(Map::keys);
        if let Some(name) = targets.find(|name| PROTECTED.contains(&name.as_str())) {
            let message = format!("Cannot map to protected system field: {name}");
            return Err(AuthError::invalid(message));
        }
        if told.custom_claims_allowlist.iter().flatten().any(|name| name.trim().is_empty()) {
            let message = "custom_claims_allowlist entries must be non-empty strings";
            return Err(AuthError::invalid(message));
        }
        Ok(told)
    }

    /// Leaves out what is not for this kind, and has an OpenID provider asked for what makes it one.
    fn fit(&mut self, openid: bool) {
        if openid {
            for url in [&mut self.authorization_url, &mut self.token_url, &mut self.userinfo_url] {
                *url = None;
            }
            self.jwks_uri = None;
            let asked = self.scopes.as_mut().filter(|all| !all.iter().any(|it| it == "openid"));
            asked.into_iter().for_each(|scopes| scopes.insert(0, "openid".into()));
        } else {
            (self.issuer, self.discovery_url, self.skip_nonce_check) = (None, None, None);
        }
    }
}

fn missing(field: &str, whose: &str) -> AuthError {
    AuthError::invalid(format!("{field} is required{whose}"))
}

fn identified(identifier: &str) -> Result<(), AuthError> {
    let message =
        format!("identifier must start with 'custom:' prefix, e.g. 'custom:{identifier}'");
    let named = identifier.starts_with(PREFIX);
    named.then_some(()).ok_or_else(|| AuthError::invalid(message))
}

fn unknown() -> AuthError {
    let message = "Custom OAuth provider not found";
    AuthError::new(StatusCode::NOT_FOUND, "custom_provider_not_found", message)
}

fn there_already() -> AuthError {
    let message = "A custom OAuth provider with this identifier already exists";
    AuthError::new(StatusCode::BAD_REQUEST, "conflict", message)
}

/// What the table does not take is for the administrator to put right.
fn refused(error: sqlx::Error) -> AuthError {
    match error.as_database_error() {
        Some(refused) if refused.is_unique_violation() => there_already(),
        Some(refused) if refused.is_check_violation() => {
            let rule = refused.constraint().unwrap_or_default();
            let rule = rule.trim_start_matches("custom_oauth_providers_").replace('_', " ");
            AuthError::invalid(format!("Not allowed: {rule}"))
        }
        _ => error.into(),
    }
}

impl Added {
    async fn by_name(auth: &Auth, identifier: &str) -> Result<Option<Self>, sqlx::Error> {
        let one = "select * from auth.custom_oauth_providers where identifier = $1";
        sqlx::query_as(one).bind(identifier).fetch_optional(&auth.pool).await
    }

    fn provider(self, secret: String) -> Provider {
        let texts = |object: Value| -> Vec<(String, String)> {
            let all = object.as_object().cloned().unwrap_or_default();
            all.into_iter().filter_map(|(k, v)| Some((k, v.as_str()?.to_owned()))).collect()
        };
        let mapping = self.attribute_mapping.as_object().cloned().unwrap_or_default();
        let clients = [vec![self.client_id], self.acceptable_client_ids].concat();
        let own = Own {
            authorize: self.authorization_url.unwrap_or_default(),
            token: self.token_url.unwrap_or_default(),
            userinfo: self.userinfo_url.unwrap_or_default(),
            discovery: self.discovery_url,
            scopes: self.scopes,
            takes_challenge: self.pkce_enabled,
            mapping,
            keeps: self.custom_claims_allowlist,
            sends: texts(self.authorization_params),
            enabled: self.enabled,
            skips_nonce: self.skip_nonce_check,
        };
        let issuer = self.issuer.unwrap_or_default();
        Provider::added(self.identifier, &issuer, clients, secret, self.email_optional, own)
    }
}

impl Auth {
    /// The one an administrator added by this name.
    pub(super) async fn added(&self, name: &str) -> Result<Option<Arc<Provider>>, AuthError> {
        let Some(added) = Added::by_name(self, name).await? else { return Ok(None) };
        let (id, since) = (added.id, added.updated_at);
        let used = || self.used.0.lock().unwrap_or_else(PoisonError::into_inner);
        let known = used().get(&id).filter(|known| known.0 == since).map(|known| known.1.clone());
        if known.is_some() {
            return Ok(known);
        }
        let opened = self.encryption_keys.open(id, &added.client_secret);
        let (secret, outdated) = opened.ok_or_else(|| {
            tracing::error!(provider = name, "no key in UMBER_ENCRYPTION_KEYS opens its secret");
            let status = StatusCode::INTERNAL_SERVER_ERROR;
            AuthError::new(status, "unexpected_failure", "Error decrypting the client secret")
        })?;
        if outdated {
            sqlx::query(
                "update auth.custom_oauth_providers set client_secret = $2
                 where id = $1 and client_secret = $3",
            )
            .bind(id)
            .bind(self.encryption_keys.seal(id, &secret))
            .bind(&added.client_secret)
            .execute(&self.pool)
            .await?;
        }
        let provider = Arc::new(added.provider(secret));
        let mut used = used();
        // One by the same name is gone.
        used.retain(|_, (_, provider)| provider.name != name);
        used.insert(id, (since, provider.clone()));
        Ok(Some(provider))
    }

    /// Whether this server may ask there, as far as can be told before it does.
    async fn reachable(&self, address: &str) -> Result<(), AuthError> {
        let url = Url::parse(address).map_err(|_| AuthError::invalid("Invalid URL format"))?;
        if url.scheme() != "https" {
            return Err(AuthError::invalid("URL must use HTTPS"));
        }
        let host = url.host().ok_or_else(|| AuthError::invalid("Invalid URL format"))?;
        let found = match host {
            Host::Ipv4(address) => vec![address.into()],
            Host::Ipv6(address) => vec![address.into()],
            Host::Domain(name) => {
                let found = lookup_host((name, 443)).await;
                let found = found.map_err(|_| AuthError::invalid("Unable to resolve hostname"))?;
                found.map(|address| address.ip()).collect()
            }
        };
        let allowed = found.into_iter().all(|address| may_reach(address, self.private_addresses));
        let message = "URL cannot point to an address that is not public";
        allowed.then_some(()).ok_or_else(|| AuthError::invalid(message))
    }

    /// What `told` leads to, where it says something of an address.
    async fn look(&self, told: &Told, before: Option<&Added>) -> Result<Option<Value>, AuthError> {
        for url in [
            &told.issuer,
            &told.discovery_url,
            &told.authorization_url,
            &told.token_url,
            &told.userinfo_url,
            &told.jwks_uri,
        ]
        .into_iter()
        .flatten()
        {
            self.reachable(url).await?;
        }
        if told.issuer.is_none() && told.discovery_url.is_none() {
            return Ok(None);
        }
        let issuer = told.issuer.as_ref().or(before.and_then(|it| it.issuer.as_ref()));
        let at = told.discovery_url.as_ref().or(before.and_then(|it| it.discovery_url.as_ref()));
        let issuer = issuer.map(String::as_str).unwrap_or_default();
        let at = at.cloned().unwrap_or_else(|| {
            format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'))
        });
        let failed = |problem: &str| {
            AuthError::invalid(format!("OIDC discovery from {at:?} failed: {problem}"))
        };
        let web = self.providers.web_for_added(self.private_addresses);
        let document = web.get(&at, &[]).await.map_err(|problem| {
            tracing::warn!(problem, "OIDC discovery failed");
            // What it said may be for nobody else.
            failed("no discovery document")
        })?;
        if document["issuer"] != issuer {
            let named = &document["issuer"];
            return Err(failed(&format!("issuer mismatch, expected {issuer:?} got {named}")));
        }
        let needed = ["authorization_endpoint", "token_endpoint", "jwks_uri"];
        let missing: Vec<_> = needed.into_iter().filter(|it| !document[*it].is_string()).collect();
        if !missing.is_empty() {
            let missing = missing.join(", ");
            let message = format!("OIDC discovery document is missing required fields: {missing}");
            return Err(AuthError::invalid(message));
        }
        let kept = [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "jwks_uri",
            "scopes_supported",
            "response_types_supported",
            "grant_types_supported",
            "subject_types_supported",
        ];
        let kept = kept.into_iter().filter_map(|it| Some((it.into(), document.get(it)?.clone())));
        Ok(Some(Value::Object(kept.collect())))
    }
}

#[derive(Deserialize)]
pub struct Wanted {
    r#type: Option<String>,
}

fn openid(kind: Option<&str>, field: &str) -> Result<bool, AuthError> {
    match kind {
        Some("oidc") => Ok(true),
        Some("oauth2") => Ok(false),
        _ => Err(AuthError::invalid(format!("{field} must be either 'oauth2' or 'oidc'"))),
    }
}

pub async fn list(
    State(auth): Shared,
    _: Admin,
    Query(Wanted { r#type: kind }): Query<Wanted>,
) -> Result<Response, AuthError> {
    let kind = kind.filter(|kind| !kind.is_empty());
    if kind.is_some() {
        openid(kind.as_deref(), "type")?;
    }
    let all: Vec<Added> = sqlx::query_as(
        "select * from auth.custom_oauth_providers where provider_type = coalesce($1, provider_type)
         order by created_at desc",
    )
    .bind(kind)
    .fetch_all(&auth.pool)
    .await?;
    Ok(Json(json!({ "providers": all })).into_response())
}

pub async fn create(
    State(auth): Shared,
    _: Admin,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mut told = Told::read(body)?;
    let openid = openid(told.provider_type.as_deref(), "provider_type")?;
    let identifier = told.identifier.clone().ok_or_else(|| missing("identifier", ""))?;
    identified(&identifier)?;
    let (whose, needed) = match openid {
        true => (" for OIDC providers", vec![("issuer", &told.issuer)]),
        false => (
            " for OAuth2 providers",
            vec![
                ("authorization_url", &told.authorization_url),
                ("token_url", &told.token_url),
                ("userinfo_url", &told.userinfo_url),
            ],
        ),
    };
    let always = [
        ("name", &told.name),
        ("client_id", &told.client_id),
        ("client_secret", &told.client_secret),
    ];
    for (field, value) in always {
        value.as_ref().ok_or_else(|| missing(field, ""))?;
    }
    for (field, value) in needed {
        value.as_ref().ok_or_else(|| missing(field, whose))?;
    }
    if auth.providers.find(&identifier).is_some() {
        return Err(there_already());
    }
    told.scopes.get_or_insert_default();
    told.fit(openid);
    let document = auth.look(&told, None).await?;
    let id = Uuid::new_v4();
    let secret = told.client_secret.unwrap_or_default();
    let added: Added = sqlx::query_as(
        "insert into auth.custom_oauth_providers (id, provider_type, identifier, name, client_id,
           client_secret, acceptable_client_ids, scopes, pkce_enabled, attribute_mapping,
           custom_claims_allowlist, authorization_params, enabled, email_optional, issuer, discovery_url,
           skip_nonce_check, cached_discovery, discovery_cached_at, authorization_url, token_url,
           userinfo_url, jwks_uri)
         values ($1, $2, $3, $4, $5, $6, coalesce($7, '{}'), $8, coalesce($9, true), coalesce($10, '{}'::jsonb),
           coalesce($11, '{}'), coalesce($12, '{}'::jsonb), coalesce($13, true), coalesce($14, false), $15, $16,
           coalesce($17, false), $18, case when $18 is not null then now() end, $19, $20, $21, $22)
         returning *",
    )
    .bind(id)
    .bind(told.provider_type)
    .bind(identifier)
    .bind(told.name)
    .bind(told.client_id)
    .bind(auth.encryption_keys.seal(id, &secret))
    .bind(told.acceptable_client_ids)
    .bind(told.scopes)
    .bind(told.pkce_enabled)
    .bind(told.attribute_mapping.map(Value::Object))
    .bind(told.custom_claims_allowlist)
    .bind(told.authorization_params.map(Value::Object))
    .bind(told.enabled)
    .bind(told.email_optional)
    .bind(told.issuer)
    .bind(told.discovery_url)
    .bind(told.skip_nonce_check)
    .bind(document)
    .bind(told.authorization_url)
    .bind(told.token_url)
    .bind(told.userinfo_url)
    .bind(told.jwks_uri)
    .fetch_one(&auth.pool)
    .await
    .map_err(refused)?;
    Ok((StatusCode::CREATED, Json(added)).into_response())
}

pub async fn read(
    State(auth): Shared,
    _: Admin,
    Path(identifier): Path<String>,
) -> Result<Response, AuthError> {
    identified(&identifier)?;
    let added = Added::by_name(&auth, &identifier).await?.ok_or_else(unknown)?;
    Ok(Json(added).into_response())
}

pub async fn update(
    State(auth): Shared,
    _: Admin,
    Path(identifier): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    identified(&identifier)?;
    let mut told = Told::read(body)?;
    let before = Added::by_name(&auth, &identifier).await?.ok_or_else(unknown)?;
    told.fit(before.provider_type == "oidc");
    let document = auth.look(&told, Some(&before)).await?;
    let secret = told.client_secret.map(|secret| auth.encryption_keys.seal(before.id, &secret));
    let added: Option<Added> = sqlx::query_as(
        "update auth.custom_oauth_providers set name = coalesce($2, name),
           client_id = coalesce($3, client_id), client_secret = coalesce($4, client_secret),
           acceptable_client_ids = coalesce($5, acceptable_client_ids), scopes = coalesce($6, scopes),
           pkce_enabled = coalesce($7, pkce_enabled), attribute_mapping = coalesce($8, attribute_mapping),
           custom_claims_allowlist = coalesce($9, custom_claims_allowlist),
           authorization_params = coalesce($10, authorization_params), enabled = coalesce($11, enabled),
           email_optional = coalesce($12, email_optional), issuer = coalesce($13, issuer),
           discovery_url = coalesce($14, discovery_url),
           skip_nonce_check = coalesce($15, skip_nonce_check),
           cached_discovery = coalesce($16, cached_discovery),
           discovery_cached_at = case when $16 is null then discovery_cached_at else now() end,
           authorization_url = coalesce($17, authorization_url), token_url = coalesce($18, token_url),
           userinfo_url = coalesce($19, userinfo_url), jwks_uri = coalesce($20, jwks_uri),
           updated_at = clock_timestamp()
         where id = $1 returning *",
    )
    .bind(before.id)
    .bind(told.name)
    .bind(told.client_id)
    .bind(secret)
    .bind(told.acceptable_client_ids)
    .bind(told.scopes)
    .bind(told.pkce_enabled)
    .bind(told.attribute_mapping.map(Value::Object))
    .bind(told.custom_claims_allowlist)
    .bind(told.authorization_params.map(Value::Object))
    .bind(told.enabled)
    .bind(told.email_optional)
    .bind(told.issuer)
    .bind(told.discovery_url)
    .bind(told.skip_nonce_check)
    .bind(document)
    .bind(told.authorization_url)
    .bind(told.token_url)
    .bind(told.userinfo_url)
    .bind(told.jwks_uri)
    .fetch_optional(&auth.pool)
    .await
    .map_err(refused)?;
    Ok(Json(added.ok_or_else(unknown)?).into_response())
}

/// People keep the accounts they came to with it.
pub async fn delete(
    State(auth): Shared,
    _: Admin,
    Path(identifier): Path<String>,
) -> Result<Response, AuthError> {
    identified(&identifier)?;
    let gone = sqlx::query("delete from auth.custom_oauth_providers where identifier = $1");
    let gone = gone.bind(identifier).execute(&auth.pool).await?.rows_affected();
    (gone > 0).then(|| StatusCode::NO_CONTENT.into_response()).ok_or_else(unknown)
}
