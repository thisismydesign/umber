//! `/functions/v1/<name>`: an application's own handlers, other processes, or Edge Functions as they are.

mod directory;
mod edge;
mod gate;
mod native;
mod sealed;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::json;

use crate::proxy::Proxy;
pub use directory::{EdgeFunctions, read_secrets};
pub use edge::Edge;
pub use gate::Gate;
pub use native::{Native, Work};

/// Who may call a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone; the handler checks its own credentials, such as an agent's key.
    Public,
    /// Callers with a token of this project's or an API key, as Supabase's `verify_jwt` has it. Handlers find out whose
    /// from `Extension<Caller>`; that of a key has no user, and anybody may have the publishable one.
    Session,
}

pub struct Functions {
    pub native: Native,
    pub upstreams: BTreeMap<String, Proxy>,
    /// Asked last.
    pub edge: Option<Edge>,
}

impl Functions {
    pub fn router(self) -> Router {
        let elsewhere = Arc::new(Elsewhere { upstreams: self.upstreams, edge: self.edge });
        let forwarded = Router::new()
            .route("/{name}", any(forward))
            .route("/{name}/", any(forward))
            .route("/{name}/{*rest}", any(forward_below))
            .fallback(not_found)
            .with_state(elsewhere);
        self.native.router().fallback_service(forwarded)
    }
}

struct Elsewhere {
    upstreams: BTreeMap<String, Proxy>,
    edge: Option<Edge>,
}

async fn forward(
    State(elsewhere): State<Arc<Elsewhere>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    if let Some(proxy) = elsewhere.upstreams.get(&name) {
        return proxy.forward(request).await;
    }
    let answer = match &elsewhere.edge {
        Some(edge) => edge.answer(&name, request).await,
        None => None,
    };
    match answer {
        Some(answer) => answer,
        None => not_found().await,
    }
}

async fn forward_below(
    elsewhere: State<Arc<Elsewhere>>,
    Path((name, _)): Path<(String, String)>,
    request: Request,
) -> Response {
    forward(elsewhere, Path(name), request).await
}

async fn not_found() -> Response {
    let body = json!({ "code": "NOT_FOUND", "message": "Requested function was not found" });
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

fn stopping() -> Response {
    failure(StatusCode::SERVICE_UNAVAILABLE, "SERVER_STOPPING", "The server is stopping")
}

fn failure(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}
