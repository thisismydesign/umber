//! `/functions/v1/<name>`: an application's own handlers, other processes, or Edge Functions as they are.

mod directory;
mod edge;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::db::Caller;
use crate::jwt::Jwt;
use crate::proxy::Proxy;
pub use directory::EdgeFunctions;
pub use edge::Edge;

/// Who may call a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anyone; the handler checks its own credentials, such as an agent's key.
    Public,
    /// Callers with a token of this project's, as Supabase's `verify_jwt` has it. Handlers find out whose from
    /// `Extension<Caller>`; a legacy API key is such a token too, and has no user.
    Session,
}

#[derive(Default)]
pub struct Functions {
    pub native: BTreeMap<String, (Access, Router)>,
    pub upstreams: BTreeMap<String, Proxy>,
    /// Asked last.
    pub edge: Option<Edge>,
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
        let elsewhere = Arc::new(Elsewhere { upstreams: self.upstreams, edge: self.edge });
        let forwarded = Router::new()
            .route("/{name}", any(forward))
            .route("/{name}/", any(forward))
            .route("/{name}/{*rest}", any(forward_below))
            .fallback(not_found)
            .with_state(elsewhere);
        router.fallback_service(forwarded)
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

async fn require_session(State(jwt): State<Jwt>, mut request: Request, next: Next) -> Response {
    let claims = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
        .and_then(|token| jwt.verify::<Value>(token).ok());
    let Some(claims) = claims else {
        let body = json!({ "code": 401, "message": "Invalid JWT" });
        return (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    };
    request.extensions_mut().insert(Caller::from_claims(claims));
    next.run(request).await
}
