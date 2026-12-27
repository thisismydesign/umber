//! What an application's handlers may ask of the services beside them, with a secret key's rights.
//!
//! Calls go through the same routes a remote client's do, without leaving the process, so they hold whichever
//! backend answers them.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::response::Response;
use http_body_util::BodyExt;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tower::ServiceExt;
use uuid::Uuid;

use crate::auth::Auth;
use crate::db::{self, Caller};
use crate::functions::Work;
use crate::gateway::{ClientAddr, FORWARDED_FOR};

/// Passed to an application when it registers its handlers.
#[derive(Clone)]
pub struct Context {
    /// Where clients reach this server.
    pub public_url: String,
    /// The web app.
    pub site_url: String,
    pub publishable_key: String,
    /// Opens everything; row security does not hold for it.
    pub secret_key: String,
    pub(crate) secrets: Arc<BTreeMap<String, String>>,
    pub(crate) work: Work,
    /// When this process answers Auth.
    pub(crate) auth: Option<Arc<Auth>>,
    pub(crate) services: Router,
    pub(crate) pool: PgPool,
}

/// A service's refusal, in its own words.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("{message}")]
pub struct ServiceError {
    pub status: StatusCode,
    /// Such as `email_exists`.
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct User {
    pub id: Uuid,
    #[serde(default)]
    pub email: String,
}

/// What a client needs to act as a user.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds.
    pub expires_at: i64,
}

impl Context {
    /// A transaction as `caller`; commit it, or it rolls back.
    pub async fn begin(
        &self,
        caller: &Caller,
    ) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        db::begin_as(&self.pool, caller).await
    }

    /// What `FERRUMBASE_FUNCTIONS_ENV_FILE` and its like say under that name; see [`Config::function_secrets`].
    ///
    /// [`Config::function_secrets`]: crate::Config::function_secrets
    pub fn secret(&self, name: &str) -> Option<&str> {
        self.secrets.get(name).map(String::as_str)
    }

    /// Goes on with `work` once the request is answered, as `EdgeRuntime.waitUntil` does. [`Ferrumbase::serve`] waits
    /// for it when it stops, as far as [`Config::shutdown_grace`] allows.
    ///
    /// [`Ferrumbase::serve`]: crate::Ferrumbase::serve
    /// [`Config::shutdown_grace`]: crate::Config::shutdown_grace
    pub fn wait_until(&self, work: impl Future<Output = ()> + Send + 'static) {
        self.work.begin(work);
    }

    /// Asks a service what a client would, such as `/rest/v1/…`, without leaving the process. The request brings its
    /// own `apikey`, and `Authorization` to act for a user.
    ///
    /// Limits per address hold for this machine's, unless the request has the [`ClientAddr`] of whoever it is made for
    /// among its extensions.
    pub async fn send(&self, mut request: Request<Body>) -> Response {
        let here = ClientAddr(Ipv4Addr::LOCALHOST.into());
        let ClientAddr(address) = *request.extensions_mut().get_or_insert(here);
        let address =
            HeaderValue::from_str(&address.to_string()).expect("addresses are plain text");
        request.headers_mut().insert(FORWARDED_FOR, address);
        self.ask(request).await
    }

    async fn ask(&self, request: Request<Body>) -> Response {
        self.services.clone().oneshot(request).await.unwrap_or_else(|never| match never {})
    }

    /// Creates an account whose address counts as confirmed.
    pub async fn create_user(&self, email: &str, password: &str) -> Result<User, ServiceError> {
        let body = json!({ "email": email, "password": password, "email_confirm": true });
        self.call(Method::POST, "/auth/v1/admin/users", Some(body)).await
    }

    pub async fn user(&self, id: Uuid) -> Result<User, ServiceError> {
        let path = format!("/auth/v1/admin/users/{id}");
        self.call(Method::GET, &path, None).await
    }

    pub async fn delete_user(&self, id: Uuid) -> Result<(), ServiceError> {
        let path = format!("/auth/v1/admin/users/{id}");
        self.call::<Value>(Method::DELETE, &path, None).await.map(drop)
    }

    /// Signs an existing user in without their password, and without sending mail.
    pub async fn mint_session(&self, email: &str) -> Result<Session, ServiceError> {
        if let Some(auth) = &self.auth {
            return auth.mint(email).await.map_err(|error| ServiceError {
                status: error.status,
                code: error.code.into(),
                message: error.message,
            });
        }
        // A user has one such token at a time, so whoever asks at the same moment may have replaced it.
        const ATTEMPTS: usize = 5;
        let mut attempt = 1;
        loop {
            match self.mint_through_link(email).await {
                Err(error) if error.code == "otp_expired" && attempt < ATTEMPTS => attempt += 1,
                minted => return minted,
            }
        }
    }

    async fn mint_through_link(&self, email: &str) -> Result<Session, ServiceError> {
        #[derive(Deserialize)]
        struct Link {
            id: Uuid,
            hashed_token: String,
            verification_type: String,
        }
        let body = json!({ "type": "magiclink", "email": email });
        let link: Link =
            self.call(Method::POST, "/auth/v1/admin/generate_link", Some(body)).await?;
        if link.verification_type != "magiclink" {
            // There was nobody by that address, and asking has just made somebody.
            self.delete_user(link.id).await?;
            return Err(ServiceError {
                status: StatusCode::NOT_FOUND,
                code: "user_not_found".into(),
                message: "User not found".into(),
            });
        }
        let body = json!({ "type": "magiclink", "token_hash": link.hashed_token });
        self.call(Method::POST, "/auth/v1/verify", Some(body)).await
    }

    /// A public address for a private object, good for `seconds`.
    pub async fn sign_object(
        &self,
        bucket: &str,
        name: &str,
        seconds: u32,
    ) -> Result<String, ServiceError> {
        #[derive(Deserialize)]
        struct Signed {
            #[serde(rename = "signedURL")]
            url: String,
        }
        let path = format!("/storage/v1/object/sign/{}/{}", encoded(bucket), encoded(name));
        let body = json!({ "expiresIn": seconds });
        let signed: Signed = self.call(Method::POST, &path, Some(body)).await?;
        let (path, query) = signed.url.split_once('?').unwrap_or((&signed.url, ""));
        let path = path.split('/').map(encoded).collect::<Vec<_>>().join("/");
        Ok(format!("{}/storage/v1{path}?{query}", self.public_url))
    }

    /// The REST API's description of the exposed schema, as OpenAPI 2.
    pub async fn rest_description(&self) -> Result<Value, ServiceError> {
        self.call(Method::GET, "/rest/v1/", None).await
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, ServiceError> {
        let mut request =
            Request::builder().method(method).uri(path).header("apikey", &self.secret_key);
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let request = request.body(body).map_err(ServiceError::internal)?;
        let (parts, body) = self.ask(request).await.into_parts();
        let body = body.collect().await.map_err(ServiceError::internal)?.to_bytes();
        if !parts.status.is_success() {
            return Err(ServiceError::from_answer(parts.status, &body));
        }
        serde_json::from_slice(&body).map_err(ServiceError::internal)
    }
}

impl ServiceError {
    fn internal(cause: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal".into(),
            message: cause.to_string(),
        }
    }

    /// Each service names these fields its own way.
    fn from_answer(status: StatusCode, body: &Bytes) -> Self {
        let body: Value = serde_json::from_slice(body).unwrap_or_default();
        let first = |fields: [&str; 2]| {
            let found = fields.iter().find_map(|field| body[*field].as_str());
            found.map(str::to_owned)
        };
        Self {
            status,
            code: first(["error_code", "code"]).unwrap_or_default(),
            message: first(["msg", "message"]).unwrap_or_else(|| status.to_string()),
        }
    }
}

fn encoded(part: &str) -> String {
    let encoded = utf8_percent_encode(part, NON_ALPHANUMERIC).to_string();
    encoded.replace("%2F", "/")
}
