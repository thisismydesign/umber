//! What every request passes before a service sees it: CORS, the API key and the caller's address.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tower_http::cors::{AllowHeaders, AllowMethods, Any, CorsLayer};

use crate::keys::{ApiKeys, KeyRole};
use crate::plain_urls::Peer;

/// The address a request came from; an extension on every request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddr(pub IpAddr);

const API_KEY: HeaderName = HeaderName::from_static("apikey");
const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

const EXPOSED: [HeaderName; 10] = [
    header::CONTENT_DISPOSITION,
    header::CONTENT_LOCATION,
    header::CONTENT_RANGE,
    header::ETAG,
    header::LINK,
    header::LOCATION,
    HeaderName::from_static("preference-applied"),
    HeaderName::from_static("x-total-count"),
    HeaderName::from_static("x-sb-error-code"),
    HeaderName::from_static("x-supabase-api-version"),
];

/// Any site may call: the credentials are headers the caller adds, never cookies.
pub fn cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request())
        .expose_headers(EXPOSED)
        .max_age(Duration::from_secs(3600))
}

pub struct Addressing {
    pub trust_forwarded_for: bool,
    pub public_url: String,
}

/// Works out who is calling, and tells upstreams with the usual headers.
pub async fn address(
    State(addressing): State<Arc<Addressing>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = match request.extensions().get::<ConnectInfo<Peer>>() {
        Some(ConnectInfo(peer)) => peer.address.ip(),
        None => request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |info| info.0.ip()),
    };
    let headers = request.headers_mut();
    if !addressing.trust_forwarded_for {
        for name in [FORWARDED_FOR, FORWARDED_HOST, FORWARDED_PROTO] {
            headers.remove(name);
        }
    }
    // The last entry is the one the trusted proxy wrote; those before it are the client's claim.
    let client = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok())
        .unwrap_or(peer);
    let (proto, host) =
        addressing.public_url.split_once("://").unwrap_or(("http", &addressing.public_url));
    for (name, value) in [
        (FORWARDED_FOR, client.to_string()),
        (FORWARDED_HOST, host.to_owned()),
        (FORWARDED_PROTO, proto.to_owned()),
    ] {
        let value = HeaderValue::from_str(&value).expect("addresses are plain text");
        headers.insert(name, value);
    }
    request.extensions_mut().insert(ClientAddr(client));
    next.run(request).await
}

/// Requires an API key, and gives a request without a session the key's role.
pub async fn authorize(
    State(keys): State<Arc<ApiKeys>>,
    mut request: Request,
    next: Next,
) -> Response {
    if !is_public(request.method(), request.uri().path()) {
        let Some(key) = header_str(request.headers(), &API_KEY) else {
            return refuse("No API key found in request", "No `apikey` request header was found.");
        };
        let Some(role) = keys.role_of(key) else {
            return refuse("Invalid API key", "Double check your API key.");
        };
        let session = header_str(request.headers(), &header::AUTHORIZATION)
            .filter(|value| !value.starts_with("Bearer sb_"))
            .is_some();
        if !session {
            let value = format!("Bearer {}", keys.token(role));
            request.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&value).expect("a JWT is a valid header value"),
            );
        }
        request.extensions_mut().insert(role);
    }
    next.run(request).await
}

/// Paths a browser opens itself, which cannot carry a header: the link or token in them is the credential.
fn is_public(method: &Method, path: &str) -> bool {
    let read = method == Method::GET || method == Method::HEAD;
    match path {
        "/auth/v1/verify" | "/auth/v1/callback" | "/auth/v1/authorize" => read,
        "/auth/v1/.well-known/jwks.json" | "/auth/v1/health" | "/storage/v1/status" => read,
        _ if path.starts_with("/storage/v1/object/public/") => read,
        _ if path.starts_with("/storage/v1/object/sign/") => read,
        _ if path.starts_with("/storage/v1/object/upload/sign/") => method == Method::PUT,
        _ => false,
    }
}

/// The description lists every table, so only a secret key may read it.
pub async fn guard_description(request: Request, next: Next) -> Response {
    let root = matches!(request.uri().path(), "/rest/v1" | "/rest/v1/");
    if root && request.extensions().get() != Some(&KeyRole::Service) {
        return refuse(
            "Access to schema is forbidden",
            "Only a secret API key can read the schema's description.",
        );
    }
    next.run(request).await
}

/// Supabase loads `safeupdate` so that a forgotten filter cannot rewrite a table; here it needs no extension.
pub async fn guard_unfiltered(request: Request, next: Next) -> Response {
    let verb = match *request.method() {
        Method::PATCH => "UPDATE",
        Method::DELETE => "DELETE",
        _ => return next.run(request).await,
    };
    const MODIFIERS: [&str; 6] = ["select", "columns", "order", "limit", "offset", "on_conflict"];
    let query = request.uri().query().unwrap_or_default();
    // `items.id` narrows what is embedded in the answer, not what is written.
    let about_embedded = |name: &str| {
        let column = name.strip_prefix("not.").unwrap_or(name);
        let column = column.split("->").next().unwrap_or_default();
        !column.starts_with('"') && column.contains('.')
    };
    let filtered = url::form_urlencoded::parse(query.as_bytes())
        .any(|(name, _)| !MODIFIERS.contains(&name.as_ref()) && !about_embedded(&name));
    if filtered {
        return next.run(request).await;
    }
    let body = json!({
        "code": "21000", "details": null, "hint": null,
        "message": format!("{verb} requires a WHERE clause"),
    });
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers.get(name)?.to_str().ok().filter(|value| !value.is_empty())
}

fn refuse(message: &str, hint: &str) -> Response {
    let body = json!({ "message": message, "hint": hint });
    (StatusCode::UNAUTHORIZED, Json(body)).into_response()
}
