//! What every request passes before a service sees it: CORS, the API key and the caller's address.

use std::convert::Infallible;
use std::future::ready;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tower::{Layer, ServiceExt, service_fn};
use tower_http::cors::{AllowHeaders, AllowMethods, Any, CorsLayer};

use crate::jwt::is_identity;
use crate::keys::{ApiKeys, KeyRole};
use crate::plain_urls::Peer;
use crate::{rest, storage};

/// The address a request came from; an extension on every request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAddr(pub IpAddr);

const API_KEY: HeaderName = HeaderName::from_static("apikey");
pub const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

const EXPOSED: [HeaderName; 20] = [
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
    HeaderName::from_static("supabase-object-id"),
    HeaderName::from_static("supabase-object-version-id"),
    HeaderName::from_static("tus-extension"),
    HeaderName::from_static("tus-max-size"),
    HeaderName::from_static("tus-resumable"),
    HeaderName::from_static("tus-version"),
    HeaderName::from_static("upload-expires"),
    HeaderName::from_static("upload-length"),
    HeaderName::from_static("upload-metadata"),
    HeaderName::from_static("upload-offset"),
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

/// The same for functions, except that what else there is to say about other sites is theirs to say, also when asked
/// with an `OPTIONS` that is no preflight.
pub async fn functions_cors(request: Request, next: Next) -> Response {
    let asks = [header::ORIGIN, header::ACCESS_CONTROL_REQUEST_METHOD];
    let preflight = request.method() == Method::OPTIONS
        && asks.iter().all(|name| request.headers().contains_key(name));
    if preflight {
        let answered = service_fn(|_: Request| ready(Ok::<_, Infallible>(Response::default())));
        let answer = cors().layer(answered).oneshot(request).await;
        return answer.unwrap_or_else(|never| match never {});
    }
    let mut response = next.run(request).await;
    let any = HeaderValue::from_static("*");
    response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, any);
    response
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
    let token = header_str(request.headers(), &header::AUTHORIZATION)
        .and_then(|value| value.split_whitespace().next_back());
    if token.is_some_and(is_identity) {
        return refuse("Invalid JWT", "An ID token says who somebody is; send the access token.");
    }
    let public = is_public(request.method(), request.uri().path());
    if !public && !uploads_with_a_token(&request) && !is_signed(&request) {
        // A browser cannot add a header to a WebSocket's request.
        let asked = request.uri().path() == "/realtime/v1/websocket";
        let in_query = request.uri().query().filter(|_| asked).and_then(|query| {
            let mut pairs = url::form_urlencoded::parse(query.as_bytes());
            Some(pairs.find(|(name, _)| name == "apikey")?.1.into_owned())
        });
        let Some(key) = header_str(request.headers(), &API_KEY).or(in_query.as_deref()) else {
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
        "/auth/v1/verify" | "/auth/v1/authorize" => read,
        // Apple has the browser post its answer.
        "/auth/v1/callback" => read || method == Method::POST,
        "/auth/v1/.well-known/jwks.json" | "/auth/v1/health" | "/storage/v1/status" => read,
        // Applications of others, which bring what they were given here, or ask how it is done.
        "/auth/v1/.well-known/openid-configuration"
        | "/auth/v1/.well-known/oauth-authorization-server"
        | crate::auth::ELSEWHERE
        | "/auth/v1/oauth/authorize"
        | "/auth/v1/oauth/userinfo" => read,
        "/auth/v1/oauth/token" | "/auth/v1/oauth/clients/register" => method == Method::POST,
        _ if path.starts_with("/storage/v1/object/public/") => read,
        _ if path.starts_with("/storage/v1/object/info/public/") => read,
        _ if path.starts_with("/storage/v1/object/sign/") => read,
        _ if path.starts_with("/storage/v1/render/image/public/") => read,
        _ if path.starts_with("/storage/v1/render/image/sign/") => read,
        // Its requests are signed.
        "/storage/v1/s3" => true,
        _ if path.starts_with("/storage/v1/s3/") => true,
        _ if path.starts_with("/storage/v1/object/upload/sign/") => method == Method::PUT,
        _ => false,
    }
}

const RESUMABLE: &str = "/storage/v1/upload/resumable";

/// Supabase's own instructions for resumable uploads leave the key out; the token or signature is enough.
fn uploads_with_a_token(request: &Request) -> bool {
    request.uri().path().starts_with(RESUMABLE) && !request.headers().contains_key(API_KEY)
}

/// Amazon's client for vectors signs instead.
fn is_signed(request: &Request) -> bool {
    request.uri().path().starts_with("/storage/v1/vector/") && storage::is_signed(request.headers())
}

/// Every `OPTIONS` is answered as a browser's preflight, before any service sees it, so what this one asks is added.
pub async fn describe_uploads(
    State((limit, room)): State<(u64, u64)>,
    request: Request,
    next: Next,
) -> Response {
    let asked = request.method() == Method::OPTIONS && request.uri().path().starts_with(RESUMABLE);
    let mut response = next.run(request).await;
    if asked {
        response.headers_mut().extend(storage::abilities(limit, room));
    }
    response
}

/// The description lists every table, so only a secret key may read it.
pub async fn guard_description(request: Request, next: Next) -> Response {
    let root = request.uri().path().trim_end_matches('/') == "/rest/v1";
    if root && request.extensions().get() != Some(&KeyRole::Service) {
        return refuse(
            "Access to schema is forbidden",
            "Only a secret API key can read the schema's description.",
        );
    }
    next.run(request).await
}

/// What describes the database, and may change it, answers a secret key alone.
pub async fn guard_secret(request: Request, next: Next) -> Response {
    if request.extensions().get() != Some(&KeyRole::Service) {
        let body = json!({ "message": "You cannot consume this service" });
        return (StatusCode::FORBIDDEN, Json(body)).into_response();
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
    // One it cannot read is the service's to refuse.
    if rest::restricts_rows(request.uri()).unwrap_or(true) {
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
