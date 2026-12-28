//! Applications that sign people in with this server, and may then act for them: who they are.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use url::Url;
use uuid::Uuid;

use super::error::AuthError;
use super::sessions::Device;
use super::{Admin, Auth, Input, Shared};

/// How an application may show the token endpoint who it is.
pub const METHODS: [&str; 3] = ["client_secret_basic", "client_secret_post", NONE];
const NONE: &str = "none";
pub const GRANTS: [&str; 2] = ["authorization_code", "refresh_token"];

#[derive(sqlx::FromRow)]
pub struct App {
    pub id: Uuid,
    client_type: String,
    client_secret_hash: Option<String>,
    registration_type: String,
    redirect_uris: String,
    grant_types: String,
    token_endpoint_auth_method: String,
    client_name: Option<String>,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

const SELECT: &str = "select id, client_type::text, client_secret_hash, registration_type::text, redirect_uris,
    grant_types, token_endpoint_auth_method, client_name, client_uri, logo_uri, created_at, updated_at
  from auth.oauth_clients where deleted_at is null";

fn split(list: &str) -> Vec<&str> {
    list.split(',').filter(|item| !item.is_empty()).collect()
}

fn digest(secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(secret))
}

/// `value` without what is empty.
pub fn whole(mut value: Value) -> Value {
    let fields = value.as_object_mut().into_iter();
    fields.for_each(|fields| fields.retain(|_, field| !field.is_null() && *field != ""));
    value
}

impl App {
    pub async fn by_id(db: &mut PgConnection, id: &str) -> Result<Option<Self>, sqlx::Error> {
        let Ok(id) = id.parse::<Uuid>() else { return Ok(None) };
        let app = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} and id = $1")));
        app.bind(id).fetch_optional(db).await
    }

    fn told(&self) -> Value {
        whole(json!({
            "client_id": self.id,
            "client_type": self.client_type,
            "redirect_uris": split(&self.redirect_uris),
            "token_endpoint_auth_method": self.token_endpoint_auth_method,
            "grant_types": split(&self.grant_types),
            "response_types": ["code"],
            "client_name": self.client_name,
            "client_uri": self.client_uri,
            "logo_uri": self.logo_uri,
            "registration_type": self.registration_type,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }))
    }

    /// What somebody is told of it who is asked to let it in.
    pub fn introduction(&self) -> Value {
        whole(json!({
            "id": self.id, "name": self.client_name, "uri": self.client_uri, "logo_uri": self.logo_uri,
        }))
    }

    /// Only to where it said before, to the letter.
    pub fn returns_to(&self, address: &str) -> bool {
        split(&self.redirect_uris).contains(&address) && Url::parse(address).is_ok()
    }

    pub fn may(&self, grant: &str) -> bool {
        split(&self.grant_types).contains(&grant)
    }

    /// Whether it is the one that says so, and in the way it said it would.
    pub fn admits(&self, method: &str, secret: &str) -> Result<(), String> {
        let registered = &self.token_endpoint_auth_method;
        if method != registered {
            return Err(format!(
                "invalid authentication method: client is registered for '{registered}' but '{method}' was used"
            ));
        }
        let known = self.client_secret_hash.as_deref().unwrap_or_default();
        // Of their digests, so what the time tells says nothing of the secret.
        let same = method == NONE || !known.is_empty() && digest(secret) == known;
        same.then_some(()).ok_or_else(|| "invalid client credentials".into())
    }
}

/// What an application says of itself, as far as it does.
#[derive(Default)]
struct Claims {
    redirect_uris: Option<String>,
    grant_types: Option<String>,
    client_name: Option<String>,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    method: Option<String>,
}

impl Claims {
    fn read(body: &Value) -> Result<Self, AuthError> {
        let texts = |field: &str| match &body[field] {
            Value::Null => Ok(None),
            Value::Array(all) if all.is_empty() => {
                Err(AuthError::invalid(format!("{field} cannot be empty")))
            }
            Value::Array(all) if all.iter().all(Value::is_string) => {
                Ok(Some(all.iter().filter_map(Value::as_str).collect::<Vec<_>>()))
            }
            _ => Err(AuthError::invalid(format!("{field} must be a list of texts"))),
        };
        let text = |field: &str, most: usize| match &body[field] {
            Value::Null => Ok(None),
            Value::String(text) if text.chars().count() <= most => Ok(Some(text.clone())),
            Value::String(_) => {
                Err(AuthError::invalid(format!("{field} cannot exceed {most} characters")))
            }
            _ => Err(AuthError::invalid(format!("{field} must be a text"))),
        };
        // Shown to people who are asked to trust it, so it is nothing that runs.
        let link = |field: &str| {
            let given = text(field, 2048)?;
            let web = |link: &str| {
                Url::parse(link).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
            };
            match given.as_deref() {
                Some(link) if !link.is_empty() && !web(link) => {
                    Err(AuthError::invalid(format!("{field} must be a valid URL")))
                }
                _ => Ok(given),
            }
        };
        let addresses = texts("redirect_uris")?;
        if addresses.as_ref().is_some_and(|all| all.len() > 10) {
            return Err(AuthError::invalid("redirect_uris cannot exceed 10 items"));
        }
        for address in addresses.iter().flatten() {
            returnable(address).map_err(|problem| {
                AuthError::invalid(format!("invalid redirect_uri '{address}': {problem}"))
            })?;
        }
        let grants = texts("grant_types")?;
        if !grants.iter().flatten().all(|grant| GRANTS.contains(grant)) {
            let message =
                "grant_types must only contain 'authorization_code' and/or 'refresh_token'";
            return Err(AuthError::invalid(message));
        }
        let method = text("token_endpoint_auth_method", 100)?.filter(|method| !method.is_empty());
        if method.as_deref().is_some_and(|method| !METHODS.contains(&method)) {
            let methods = METHODS.join(", ");
            let message = format!("token_endpoint_auth_method must be one of: {methods}");
            return Err(AuthError::invalid(message));
        }
        Ok(Self {
            redirect_uris: addresses.map(|all| all.join(",")),
            grant_types: grants.map(|all| all.join(",")),
            client_name: text("client_name", 1024)?,
            client_uri: link("client_uri")?,
            logo_uri: link("logo_uri")?,
            method,
        })
    }
}

/// Whether a code may be sent there.
fn returnable(address: &str) -> Result<(), &'static str> {
    // Kept in one text with the others.
    if address.contains(',') {
        return Err("a comma must be written as %2C");
    }
    if address.len() > 2048 {
        return Err("it cannot exceed 2048 bytes");
    }
    let url = Url::parse(address).map_err(|_| "invalid URL format")?;
    let host = url.host_str().filter(|host| !host.is_empty()).ok_or("must have scheme and host")?;
    let runs = ["javascript", "data", "file", "vbscript", "about", "blob"];
    if runs.contains(&url.scheme()) {
        return Err("its scheme is not allowed for security reasons");
    }
    // Others are applications on somebody's phone, or HTTPS.
    if url.scheme() == "http" && !["localhost", "127.0.0.1", "[::1]"].contains(&host) {
        return Err("HTTP scheme only allowed for localhost");
    }
    if address.contains('#') {
        return Err("fragment not allowed in redirect URI");
    }
    Ok(())
}

fn no_app() -> AuthError {
    AuthError::new(StatusCode::NOT_FOUND, "oauth_client_not_found", "OAuth client not found")
}

fn new_secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::rng().random::<[u8; 32]>())
}

impl Auth {
    /// Gives the application and, this once, its secret.
    async fn enter_app(&self, body: &Value, registered: &str) -> Result<Value, AuthError> {
        let claims = Claims::read(body)?;
        let addresses = claims.redirect_uris;
        let addresses = addresses.ok_or_else(|| AuthError::invalid("redirect_uris is required"))?;
        let implied = match claims.method.as_deref() {
            Some(NONE) => "public",
            _ => "confidential",
        };
        let kind = match body["client_type"].as_str().filter(|kind| !kind.is_empty()) {
            None => implied,
            Some(kind @ ("public" | "confidential")) => {
                if claims.method.is_some() && kind != implied {
                    let message = format!(
                        "client_type '{kind}' is inconsistent with token_endpoint_auth_method"
                    );
                    return Err(AuthError::invalid(message));
                }
                kind
            }
            Some(_) => {
                let message = "client_type must be 'public' or 'confidential'";
                return Err(AuthError::invalid(message));
            }
        };
        let method = if kind == "public" { NONE } else { METHODS[0] };
        let secret = (kind != "public").then(new_secret);
        let mut db = self.pool.acquire().await?;
        let id = Uuid::new_v4();
        sqlx::query(
            "insert into auth.oauth_clients (id, client_type, client_secret_hash, registration_type,
               redirect_uris, grant_types, token_endpoint_auth_method, client_name, client_uri, logo_uri)
             values ($1, $2::auth.oauth_client_type, $3, $4::auth.oauth_registration_type, $5, $6, $7,
               nullif($8, ''), nullif($9, ''), nullif($10, ''))",
        )
        .bind(id)
        .bind(kind)
        // GoTrue cannot read a null there.
        .bind(secret.as_deref().map(digest).unwrap_or_default())
        .bind(registered)
        .bind(addresses)
        .bind(claims.grant_types.unwrap_or_else(|| GRANTS.join(",")))
        .bind(claims.method.as_deref().unwrap_or(method))
        .bind(claims.client_name)
        .bind(claims.client_uri)
        .bind(claims.logo_uri)
        .execute(&mut *db)
        .await?;
        let app = App::by_id(&mut db, &id.to_string()).await?.ok_or_else(no_app)?;
        let mut told = app.told();
        if let Some(secret) = secret {
            told["client_secret"] = json!(secret);
        }
        Ok(told)
    }
}

pub async fn create(
    State(auth): Shared,
    _: Admin,
    Input(body): Input,
) -> Result<Response, AuthError> {
    Ok((StatusCode::CREATED, Json(auth.enter_app(&body, "manual").await?)).into_response())
}

/// For anybody, where that is wanted: an application that has just met this server, such as an agent.
pub async fn register(
    State(auth): Shared,
    device: Device,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let Some(limiter) = &auth.limits.register else {
        let (status, code) = (StatusCode::FORBIDDEN, "oauth_dynamic_client_registration_disabled");
        return Err(AuthError::new(status, code, "Dynamic client registration is not enabled"));
    };
    super::within(limiter, device.address)?;
    Ok((StatusCode::CREATED, Json(auth.enter_app(&body, "dynamic").await?)).into_response())
}

pub async fn list(State(auth): Shared, _: Admin) -> Result<Response, AuthError> {
    let apps = sqlx::AssertSqlSafe(format!("{SELECT} order by created_at desc"));
    let apps: Vec<App> = sqlx::query_as(apps).fetch_all(&auth.pool).await?;
    let apps: Vec<Value> = apps.iter().map(App::told).collect();
    Ok(Json(json!({ "clients": apps })).into_response())
}

/// An id that can be one.
fn known(id: &str) -> Result<&str, AuthError> {
    let read = id.parse::<Uuid>().map_err(|_| AuthError::invalid("invalid client_id format"));
    read.map(|_| id)
}

pub async fn read(
    State(auth): Shared,
    _: Admin,
    Path(id): Path<String>,
) -> Result<Response, AuthError> {
    let app = App::by_id(&mut *auth.pool.acquire().await?, known(&id)?).await?;
    Ok(Json(app.ok_or_else(no_app)?.told()).into_response())
}

pub async fn update(
    State(auth): Shared,
    _: Admin,
    Path(id): Path<String>,
    Input(body): Input,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let app = App::by_id(&mut tx, known(&id)?).await?.ok_or_else(no_app)?;
    let fields = [
        "redirect_uris",
        "grant_types",
        "client_name",
        "client_uri",
        "logo_uri",
        "token_endpoint_auth_method",
    ];
    if fields.iter().all(|field| body[*field].is_null()) {
        return Err(AuthError::invalid("No fields provided for update"));
    }
    let claims = Claims::read(&body)?;
    if let Some(method) = &claims.method
        && (method == NONE) != (app.client_type == "public")
    {
        let kind = app.client_type;
        let message =
            format!("token_endpoint_auth_method '{method}' is not valid for client_type '{kind}'");
        return Err(AuthError::invalid(message));
    }
    sqlx::query(
        "update auth.oauth_clients set redirect_uris = coalesce($2, redirect_uris),
           grant_types = coalesce($3, grant_types),
           client_name = case when $4::text is null then client_name else nullif($4, '') end,
           client_uri = case when $5::text is null then client_uri else nullif($5, '') end,
           logo_uri = case when $6::text is null then logo_uri else nullif($6, '') end,
           token_endpoint_auth_method = coalesce($7, token_endpoint_auth_method), updated_at = now()
         where id = $1",
    )
    .bind(app.id)
    .bind(claims.redirect_uris)
    .bind(claims.grant_types)
    .bind(claims.client_name)
    .bind(claims.client_uri)
    .bind(claims.logo_uri)
    .bind(claims.method)
    .execute(&mut *tx)
    .await?;
    let app = App::by_id(&mut tx, &id).await?.ok_or_else(no_app)?;
    tx.commit().await?;
    Ok(Json(app.told()).into_response())
}

/// Ends what it was let into, too.
pub async fn delete(
    State(auth): Shared,
    _: Admin,
    Path(id): Path<String>,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let app = App::by_id(&mut tx, known(&id)?).await?.ok_or_else(no_app)?;
    for sql in [
        // First, and then nobody lets it in any more.
        "update auth.oauth_clients set deleted_at = now(), updated_at = now() where id = $1",
        "delete from auth.sessions where oauth_client_id = $1",
        "delete from auth.oauth_authorizations where client_id = $1",
    ] {
        sqlx::query(sql).bind(app.id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn renew_secret(
    State(auth): Shared,
    _: Admin,
    Path(id): Path<String>,
) -> Result<Response, AuthError> {
    let mut tx = auth.pool.begin().await?;
    let app = App::by_id(&mut tx, known(&id)?).await?.ok_or_else(no_app)?;
    if app.client_type == "public" {
        return Err(AuthError::invalid("Cannot regenerate secret for public client"));
    }
    let secret = new_secret();
    let changed =
        "update auth.oauth_clients set client_secret_hash = $2, updated_at = now() where id = $1";
    sqlx::query(changed).bind(app.id).bind(digest(&secret)).execute(&mut *tx).await?;
    let mut told = App::by_id(&mut tx, &id).await?.ok_or_else(no_app)?.told();
    tx.commit().await?;
    told["client_secret"] = json!(secret);
    Ok(Json(told).into_response())
}
