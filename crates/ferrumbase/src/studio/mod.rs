//! `/studio/`: a page to look after a project with. All it does it asks the services for, with a secret key that
//! whoever opens it types in.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::{from_fn, from_fn_with_state, map_response};
use axum::response::{Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::config::{Backend, Config};
use crate::gateway;
use crate::keys::ApiKeys;
use crate::realtime::Connections;

macro_rules! files {
    ($($name:literal: $kind:literal),* $(,)?) => {
        [$(($name, $kind, include_str!($name))),*]
    };
}

const FILES: [(&str, &str, &str); 13] = files![
    "index.html": "text/html; charset=utf-8",
    "icon.svg": "image/svg+xml",
    "style.css": "text/css",
    "app.js": "text/javascript",
    "api.js": "text/javascript",
    "dom.js": "text/javascript",
    "tables.js": "text/javascript",
    "sql.js": "text/javascript",
    "database.js": "text/javascript",
    "audit.js": "text/javascript",
    "users.js": "text/javascript",
    "files.js": "text/javascript",
    "server.js": "text/javascript",
];

/// Its own files and this server, and no text that becomes markup.
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; media-src 'self'; \
    connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
    require-trusted-types-for 'script'; trusted-types 'none'";

pub struct Studio {
    started: Instant,
    settings: Value,
    schemas: Vec<String>,
    sql: bool,
    functions: BTreeMap<String, &'static str>,
    pool: PgPool,
    connections: Connections,
}

impl Studio {
    pub fn new(config: &Config, pool: PgPool, connections: Connections) -> Self {
        let edge = config.edge_functions.iter().flat_map(|edge| edge.functions.keys());
        let mut functions: BTreeMap<_, _> = edge.map(|name| (name.clone(), "Deno")).collect();
        functions.extend(config.function_upstreams.keys().map(|name| (name.clone(), "Elsewhere")));
        Self {
            started: Instant::now(),
            settings: settings(config),
            schemas: config.schemas.clone(),
            sql: config.meta_database_url.is_some(),
            functions,
            pool,
            connections,
        }
    }

    /// `native` are the handlers the application has mounted itself.
    pub fn router<'a>(
        mut self,
        keys: Arc<ApiKeys>,
        native: impl Iterator<Item = &'a String>,
    ) -> Router {
        self.functions.extend(native.map(|name| (name.clone(), "Rust")));
        let server = Router::new()
            .route("/studio/server", get(server))
            .layer(from_fn(gateway::guard_secret))
            .layer(from_fn_with_state(keys, gateway::authorize))
            .with_state(Arc::new(self));
        let mut router = Router::new().route("/studio", get(async || Redirect::to("/studio/")));
        for (name, kind, text) in FILES {
            let path = format!("/studio/{}", if name == "index.html" { "" } else { name });
            let kind = [(header::CONTENT_TYPE, kind)];
            router = router.route(&path, get(async move || (kind, text)));
        }
        router.merge(server).layer(map_response(guarded))
    }
}

async fn guarded(mut response: Response) -> Response {
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
        // A new release brings a new page.
        (header::CACHE_CONTROL, "no-cache"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn server(State(studio): State<Arc<Studio>>) -> Json<Value> {
    let memory = tokio::fs::read_to_string("/proc/self/status").await.unwrap_or_default();
    let memory = memory.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap_or_default();
    let kilobytes: Option<u64> = memory.trim().trim_end_matches(" kB").parse().ok();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "seconds": studio.started.elapsed().as_secs(),
        "memory": kilobytes.map(|kilobytes| kilobytes * 1024),
        "database_connections": studio.pool.size(),
        "websockets": studio.connections.open(),
        "schemas": studio.schemas,
        "sql": studio.sql,
        "functions": studio.functions,
        "settings": studio.settings,
    }))
}

/// What may be told, by the variable that sets it. Of a secret, only whether it is there.
fn settings(config: &Config) -> Value {
    let backend = |backend: &Backend| match backend {
        Backend::Native => "this server".into(),
        // Without the name and password it may hold.
        Backend::Proxy(upstream) => {
            upstream.to_string().split('@').next_back().unwrap_or_default().to_owned()
        }
    };
    let set = |set: bool| if set { "set" } else { "not set" };
    json!({
        "FERRUMBASE_PUBLIC_URL": config.public_url,
        "FERRUMBASE_SITE_URL": config.site_url,
        "FERRUMBASE_REDIRECT_URLS": config.redirect_urls,
        "FERRUMBASE_AUTH_URL": backend(&config.auth),
        "FERRUMBASE_REST_URL": backend(&config.rest),
        "FERRUMBASE_SCHEMAS": config.schemas,
        "FERRUMBASE_MAX_ROWS": config.max_rows,
        "FERRUMBASE_MAX_CONNECTIONS": config.max_connections,
        "FERRUMBASE_META_DATABASE_URL": set(config.meta_database_url.is_some()),
        "FERRUMBASE_ENABLE_SIGNUP": config.enable_signup,
        "FERRUMBASE_ENABLE_ANONYMOUS": config.enable_anonymous,
        "FERRUMBASE_OAUTH_PROVIDERS": config.oauth_providers.names().collect::<Vec<_>>(),
        "FERRUMBASE_SMTP_URL": set(config.mail.is_some()),
        "FERRUMBASE_SMS_PROVIDER": set(config.sms.is_some()),
        "FERRUMBASE_JWT_EXPIRY": config.jwt_expiry,
        "FERRUMBASE_MIN_PASSWORD_LENGTH": config.min_password_length,
        "FERRUMBASE_ENCRYPTION_KEYS": set(!config.encryption_keys.for_vault().is_empty()),
        "FERRUMBASE_NET_PRIVATE_ADDRESSES": config.net_private_addresses,
        "FERRUMBASE_AUTH_RATE_LIMIT": config.auth_rate_limit,
        "FERRUMBASE_AUDIT_LOG": config.auth_rules.audit_log,
        "FERRUMBASE_TRUST_FORWARDED_FOR": config.trust_forwarded_for,
        "FERRUMBASE_FILE_SIZE_LIMIT": config.file_size_limit,
        "FERRUMBASE_S3_ACCESS_KEY_ID": set(config.s3_key.is_some()),
        "FERRUMBASE_S3_REGION": config.s3_region,
        "FERRUMBASE_REALTIME_MAX_CONNECTIONS": config.realtime_max_connections,
        "FERRUMBASE_SHUTDOWN_GRACE": config.shutdown_grace,
    })
}
