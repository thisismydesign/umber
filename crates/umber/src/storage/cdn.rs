//! Tells whatever keeps copies of what this server sends that some are out of date, as storage-api does.

use axum::extract::{Path, Query};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};

use url::Url;

use super::error::StorageError;
use super::{Shared, Storage, located, message};
use crate::auth::web::Web;
use crate::config::ConfigError;
use crate::db::Caller;

/// What storage-api calls a project that is alone on it.
const PROJECT: &str = "storage-single-tenant";

/// Who keeps copies. Holds a secret, so it has no `Debug`.
#[derive(Clone)]
pub struct Cdn {
    url: String,
    key: Option<String>,
    web: Web,
}

impl Cdn {
    /// Reads `UMBER_CDN_PURGE_URL` and `UMBER_CDN_PURGE_KEY`, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        const URL: &str = "UMBER_CDN_PURGE_URL";
        let var = |name: &str| lookup(name).filter(|value| !value.is_empty());
        let Some(url) = var(URL) else { return Ok(None) };
        let url = Url::parse(&url).ok().filter(|url| {
            matches!(url.scheme(), "http" | "https") && url.query().or(url.fragment()).is_none()
        });
        let url = url.ok_or_else(|| {
            ConfigError::Invalid(URL, "want an http or https URL without a query".into())
        })?;
        let url = format!("{}/purge", url.as_str().trim_end_matches('/'));
        let web = Web::new().map_err(|e| ConfigError::Invalid(URL, e.to_string()))?;
        Ok(Some(Self { url, key: var("UMBER_CDN_PURGE_KEY"), web }))
    }
}

#[derive(Deserialize)]
pub struct Which {
    transformations: Option<String>,
}

pub async fn all(state: Shared, which: Query<Which>, by: Caller) -> Result<Response, StorageError> {
    state.purge(&by, &which, "tenant", json!({})).await
}

pub async fn bucket(
    state: Shared,
    Path(bucket): Path<String>,
    which: Query<Which>,
    by: Caller,
) -> Result<Response, StorageError> {
    state.purge(&by, &which, "bucket", json!({ "bucketId": bucket })).await
}

pub async fn object(
    state: Shared,
    path: Path<(String, String)>,
    which: Query<Which>,
    by: Caller,
) -> Result<Response, StorageError> {
    let (bucket, name) = located(path)?;
    state.purge(&by, &which, "object", json!({ "bucketId": bucket, "objectName": name })).await
}

impl Storage {
    async fn purge(
        &self,
        by: &Caller,
        which: &Which,
        what: &str,
        mut asked: Value,
    ) -> Result<Response, StorageError> {
        if by.role != "service_role" {
            return Err(StorageError::denied("Access denied: Invalid role"));
        }
        let kind = match which.transformations.as_deref() {
            None | Some("false") => what.to_owned(),
            Some("true") => format!("{what}-transforms"),
            Some(_) => {
                let message = "querystring/transformations must be boolean";
                return Err(StorageError::invalid(message));
            }
        };
        let cdn = self.cdn.as_ref();
        let cdn = cdn.ok_or_else(|| StorageError::missing("UMBER_CDN_PURGE_URL is not set"))?;
        asked["type"] = kind.into();
        asked["tenant"] = json!({ "ref": PROJECT });
        let told = cdn.web.tell(&cdn.url, cdn.key.as_deref(), &asked).await;
        told.map_err(|problem| StorageError::not_purged(&problem))?;
        Ok(message("success"))
    }
}
