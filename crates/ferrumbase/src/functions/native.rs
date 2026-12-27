//! Runs an application's own handlers as Edge Functions are run: apart from the connection that asked, for a limited
//! time, and to their end when the server stops.

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use futures_util::FutureExt;
use http_body_util::BodyExt;
use tokio::time::{timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use super::gate::Gate;
use super::{Access, failure, stopping};

pub struct Native {
    mounted: BTreeMap<String, (Access, Router)>,
    gate: Gate,
    timeout: Duration,
    work: Work,
}

/// What handlers are doing, in the background too.
#[derive(Clone, Default)]
pub struct Work {
    tasks: TaskTracker,
    stopping: CancellationToken,
}

struct Mounted {
    name: String,
    access: Access,
    gate: Gate,
    timeout: Duration,
    work: Work,
}

impl Work {
    pub fn begin(&self, work: impl Future<Output = ()> + Send + 'static) {
        let work = async {
            if AssertUnwindSafe(work).catch_unwind().await.is_err() {
                tracing::error!("work in the background failed");
            }
        };
        self.tasks.spawn(work.in_current_span());
    }

    /// Counts an answer as under way until it is out whole.
    fn hold(&self, answer: Response) -> Response {
        let under_way = self.tasks.token();
        // Through this since it leaves the length of the body known.
        answer.map(|body| {
            Body::new(body.map_err(move |error| {
                let _ = &under_way;
                error
            }))
        })
    }

    /// Lets all of it finish, up to `deadline`. Nobody may call any more.
    pub async fn stop(&self, deadline: Instant) {
        self.stopping.cancel();
        self.tasks.close();
        let _ = timeout_at(deadline.into(), self.tasks.wait()).await;
    }
}

impl Native {
    pub fn new(gate: Gate, timeout: Duration) -> Self {
        Self { mounted: BTreeMap::new(), gate, timeout, work: Work::default() }
    }

    pub fn work(&self) -> &Work {
        &self.work
    }

    pub fn mount(&mut self, name: &str, access: Access, handler: Router) {
        self.mounted.insert(name.into(), (access, handler));
    }

    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.mounted.keys()
    }

    pub fn router(self) -> Router {
        let mut router = Router::new();
        for (name, (access, handler)) in self.mounted {
            let path = format!("/{name}");
            let (gate, work) = (self.gate.clone(), self.work.clone());
            let mounted = Mounted { name, access, gate, timeout: self.timeout, work };
            let handler = handler.layer(from_fn_with_state(Arc::new(mounted), answer));
            router = router.nest_service(&path, handler);
        }
        router
    }
}

async fn answer(State(mounted): State<Arc<Mounted>>, mut request: Request, next: Next) -> Response {
    if mounted.access == Access::Session {
        match mounted.gate.admit(request.headers()) {
            Ok(caller) => request.extensions_mut().insert(caller),
            Err(refusal) => return refusal.into_response(),
        };
    }
    if mounted.work.stopping.is_cancelled() {
        return stopping();
    }
    let function = &mounted.name;
    let span = tracing::info_span!("function", name = function);
    // A caller who gives up does not stop a function half way.
    let answering = timeout(mounted.timeout, next.run(request)).instrument(span);
    match mounted.work.tasks.spawn(answering).await {
        Ok(Ok(answer)) => mounted.work.hold(answer),
        Ok(Err(_)) => {
            tracing::error!(function, "function stopped: it did not answer in time");
            let message = "Function did not answer in time";
            failure(StatusCode::GATEWAY_TIMEOUT, "IDLE_TIMEOUT", message)
        }
        Err(problem) => {
            tracing::error!(function, %problem, "function failed");
            let message = "Function exited due to an error (please check logs)";
            failure(StatusCode::INTERNAL_SERVER_ERROR, "WORKER_ERROR", message)
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;
    use crate::config::Config;
    use crate::jwt::Jwt;
    use crate::keys::ApiKeys;

    #[tokio::test(start_paused = true)]
    async fn waits_for_what_is_under_way_and_begins_nothing_more() {
        let secret = "a-secret-for-tests-that-is-long-enough";
        let config = Config::new("postgres://db/app", secret, "a", "b").unwrap();
        let jwt = Jwt::new(secret, &[], &config.jwt_keys);
        let gate = Gate::new(jwt.clone(), Arc::new(ApiKeys::new(&config, jwt)));
        let mut native = Native::new(gate, config.function_timeout);
        let work = native.work().clone();
        let pause = || tokio::time::sleep(Duration::from_secs(2));
        let begin = work.clone();
        let handler = get(async move || {
            pause().await;
            begin.begin(pause());
        });
        native.mount("slow", Access::Public, Router::new().route("/", handler));
        let router = native.router();
        let ask = || {
            let request = Request::get("/slow").body(Body::empty()).unwrap();
            let answer = router.clone().oneshot(request);
            async { answer.await.unwrap().status() }
        };
        let since = tokio::time::Instant::now();
        let soon = async |seconds| {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
            work.stop(deadline.into_std()).await;
        };
        let asked = tokio::spawn(ask());
        tokio::task::yield_now().await;
        soon(3).await;
        assert_eq!(since.elapsed().as_secs(), 3);
        assert_eq!(ask().await, StatusCode::SERVICE_UNAVAILABLE);
        soon(60).await;
        assert_eq!(since.elapsed().as_secs(), 4);
        assert_eq!(asked.await.unwrap(), StatusCode::OK);
    }
}
