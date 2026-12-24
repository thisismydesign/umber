//! `/functions/v1/<name>`: an application's own handlers, in place of Edge Functions.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::jwt::Jwt;
use crate::proxy::Proxy;

/// Who may call a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone; the handler checks its own credentials, such as an agent's key.
    Public,
    /// Callers with a session, as Supabase's `verify_jwt` has it.
    Session,
}

#[derive(Default)]
pub struct Functions {
    pub native: BTreeMap<String, (Access, Router)>,
    pub upstreams: BTreeMap<String, Proxy>,
}

impl Functions {
    pub fn router(self, jwt: Jwt) -> Router {
        let mut router = Router::new();
        for (name, (access, handler)) in self.native {
            let handler = match access {
                Access::Public => handler,
                Access::Session => handler.layer(from_fn_with_state(jwt.clone(), require_session)),
            };
            router = router.nest_service(&format!("/{name}"), handler);
        }
        let upstreams = Arc::new(self.upstreams);
        let forwarded = Router::new()
            .route("/{name}", any(forward))
            .route("/{name}/{*rest}", any(forward_below))
            .fallback(not_found)
            .with_state(upstreams);
        router.fallback_service(forwarded)
    }
}

type Upstreams = State<Arc<BTreeMap<String, Proxy>>>;

async fn forward(
    State(upstreams): Upstreams,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    match upstreams.get(&name) {
        Some(proxy) => proxy.forward(request).await,
        None => not_found().await,
    }
}

async fn forward_below(
    upstreams: Upstreams,
    Path((name, _)): Path<(String, String)>,
    request: Request,
) -> Response {
    forward(upstreams, Path(name), request).await
}

async fn not_found() -> Response {
    let body = json!({ "code": "NOT_FOUND", "message": "Requested function was not found" });
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

async fn require_session(State(jwt): State<Jwt>, request: Request, next: Next) -> Response {
    let session = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
        .and_then(|token| jwt.verify::<Value>(token).ok());
    if session.is_none() {
        let body = json!({ "code": 401, "message": "Invalid JWT" });
        return (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    }
    next.run(request).await
}
