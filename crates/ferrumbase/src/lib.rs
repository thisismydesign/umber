//! A Supabase-compatible backend over PostgreSQL, as a library.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use axum::{Router, routing::get};
//! use ferrumbase::{Access, Config, Ferrumbase};
//!
//! let app = Ferrumbase::new(Config::from_env()?)?
//!     .function("hello", Access::Public, |_context| {
//!         Router::new().route("/", get(|| async { "Hello" }))
//!     });
//! app.serve(tokio::net::TcpListener::bind("127.0.0.1:8000").await?).await?;
//! # Ok(())
//! # }
//! ```

mod auth;
mod background;
mod bootstrap;
mod client;
mod config;
mod db;
mod functions;
mod gateway;
mod graphql;
mod jwt;
mod keys;
mod meta;
mod notices;
mod plain_urls;
mod proxy;
mod readers;
mod realtime;
mod rest;
mod seen;
mod signing;
mod storage;
mod studio;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use serde_json::json;
use sqlx::PgPool;
use tokio::net::TcpListener;

pub use auth::{
    AuthHooks, AuthRules, Captcha, Chain, EncryptionKeys, LeakedPasswords, Mail, OAuthProviders,
    OAuthServer, RecoveryCodes, RelyingParty, SessionRules, Sms,
};
pub use bootstrap::{Applied, MigrateError, bootstrap, migrate, migrate_with};
pub use client::{Context, ServiceError, Session, User};
pub use config::{Backend, Config, ConfigError, S3Key};
pub use db::Caller;
pub use functions::{Access, EdgeFunctions};
pub use gateway::ClientAddr;
pub use keys::{PUBLISHABLE_PREFIX, SECRET_PREFIX, generate as generate_key};
pub use meta::typescript;
pub use signing::{SigningKeys, generate as generate_signing_key};
pub use sqlx;

use auth::Auth;
use background::Background;
use functions::{Edge, Functions, Gate, Native};
use gateway::Addressing;
use graphql::Graphql;
use jwt::Jwt;
use keys::ApiKeys;
use meta::Meta;
use notices::Notices;
use plain_urls::{Peer, PlainUrls, measure};
use proxy::Proxy;
use realtime::{Connections, Realtime};
use rest::Rest;
use storage::Storage;
use studio::Studio;

/// A backend being put together; [`Ferrumbase::serve`] runs it.
pub struct Ferrumbase {
    context: Context,
    addressing: Arc<Addressing>,
    functions: Functions,
    connections: Connections,
    keys: Arc<ApiKeys>,
    studio: Option<Studio>,
    background: Background,
    site: Router,
    shutdown_grace: u32,
    /// Bytes of a file, and of all that is unfinished.
    upload_limits: (u64, u64),
}

impl Ferrumbase {
    /// Connects to nothing yet, so it needs no database to be up. Must run inside a Tokio runtime.
    pub fn new(config: Config) -> Result<Self, sqlx::Error> {
        let pool = db::pool(
            config.database_url.as_str(),
            config.max_connections,
            &config.encryption_keys,
        )?;
        let jwt = Jwt::new(&config.jwt_secret, &config.previous_jwt_secrets, &config.jwt_keys);
        let keys = Arc::new(ApiKeys::new(&config, jwt.clone()));

        let notices = Notices::listen(config.database_url.to_string());
        let background = Background::start(&config, &pool, notices.clone())?;

        let mut native_auth = None;
        let auth = match &config.auth {
            Backend::Native => {
                let url = config.database_url_as("supabase_auth_admin");
                let pool = db::pool(&url, config.max_connections, &config.encryption_keys)?;
                let auth = Arc::new(Auth::new(&config, pool, jwt.clone()));
                native_auth = Some(auth.clone());
                auth.router()
            }
            Backend::Proxy(upstream) => proxied(upstream),
        };
        let rest = match &config.rest {
            Backend::Native => {
                Rest::new(&config, pool.clone(), jwt.clone(), notices.schema.clone()).router()
            }
            Backend::Proxy(upstream) => proxied(upstream),
        }
        .layer(from_fn(gateway::guard_unfiltered));
        let graphql = Graphql::new(&config, pool.clone(), jwt.clone());
        let rest = rest.layer(from_fn_with_state(graphql.clone(), graphql::over_rpc));
        let storage = Storage::new(&config, pool.clone(), jwt.clone()).router();
        let meta = Meta::new(&config, pool.clone())?.router();
        let realtime = Realtime::new(&config, pool.clone(), jwt.clone());
        let connections = realtime.connections();

        // Beside the API, since that is where RFC 8414 has others look.
        let described = match native_auth.as_ref().filter(|auth| auth.lets_applications_in()) {
            Some(auth) => {
                let description = Json(auth.description());
                Router::new().route(auth::ELSEWHERE, get(async move || description))
            }
            None => Router::new(),
        };
        let services = Router::new()
            .nest_service("/auth/v1", auth)
            .nest_service("/rest/v1", rest)
            .nest_service("/graphql/v1", graphql.router())
            .nest_service("/storage/v1", storage)
            .nest_service("/realtime/v1", realtime.router())
            .nest_service("/pg", meta.layer(from_fn(gateway::guard_secret)))
            .merge(described)
            .layer(from_fn(gateway::guard_description))
            .layer(from_fn_with_state(keys.clone(), gateway::authorize));
        let studio = config.studio.then(|| Studio::new(&config, pool.clone(), connections.clone()));
        let edge = config.edge_functions.clone();
        let gate = Gate::new(jwt.clone(), keys.clone());
        let edge = edge.map(|edge| Edge::new(edge, &config, &jwt, &keys, gate.clone()));
        let native = Native::new(gate, config.function_timeout);
        let secrets = Arc::new(config.secrets_of_functions());
        let upstreams = config.function_upstreams.into_iter();
        Ok(Self {
            shutdown_grace: config.shutdown_grace,
            keys,
            studio,
            upload_limits: (config.file_size_limit, config.resumable_limit),
            site: Router::new().fallback(no_route),
            context: Context {
                secrets,
                work: native.work().clone(),
                public_url: config.public_url.clone(),
                site_url: config.site_url,
                publishable_key: config.publishable_keys[0].clone(),
                secret_key: config.secret_keys[0].clone(),
                auth: native_auth,
                services,
                pool,
            },
            addressing: Arc::new(Addressing {
                trust_forwarded_for: config.trust_forwarded_for,
                public_url: config.public_url,
            }),
            functions: Functions {
                upstreams: upstreams.map(|(name, upstream)| (name, Proxy::new(upstream))).collect(),
                edge,
                native,
            },
            connections,
            background,
        })
    }

    /// What handlers get; also for calling the services without serving them.
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// Mounts an application's own handlers at `/functions/v1/<name>`.
    pub fn function(
        mut self,
        name: &str,
        access: Access,
        build: impl FnOnce(Context) -> Router,
    ) -> Self {
        let handler = build(self.context.clone());
        self.functions.native.mount(name, access, handler);
        self
    }

    /// Answers every path that is not the API's, such as the application's own pages.
    pub fn site(mut self, site: Router) -> Self {
        self.site = site;
        self
    }

    /// The whole backend as one router, to serve beside an application's own routes.
    ///
    /// [`Ferrumbase::serve`] also takes URLs that should have been percent-encoded, as `data->>key` should; a server
    /// this router is mounted in may refuse those before they get here. Give it connection info for `SocketAddr`,
    /// or every request seems to come from this machine.
    pub fn router(self) -> Router {
        let Context { services, pool, .. } = self.context;
        let studio =
            self.studio.map(|studio| studio.router(self.keys, self.functions.native.names()));
        let functions = Router::new()
            .nest_service("/functions/v1", self.functions.router())
            .layer(from_fn(gateway::functions_cors));
        services
            .route("/healthz", get(move || health(pool)))
            // It goes on for as long as the router is there.
            .layer(Extension(self.background))
            .fallback_service(self.site)
            .layer(gateway::cors())
            .layer(from_fn_with_state(self.upload_limits, gateway::describe_uploads))
            .merge(functions)
            .merge(studio.unwrap_or_default())
            .layer(from_fn_with_state(self.addressing, gateway::address))
    }

    /// Serves until the process is asked to stop, then finishes the requests under way, as far as
    /// [`Config::shutdown_grace`] allows.
    ///
    /// A request to stop is heard from the moment this is called, so call it before saying that the server is up.
    pub fn serve(self, listener: TcpListener) -> impl Future<Output = std::io::Result<()>> {
        let stopped = stopped();
        async move {
            let connections = self.connections.clone();
            let edge = self.functions.edge.clone();
            let native = self.functions.native.work().clone();
            let last = native.clone();
            let background = self.background.clone();
            let sockets = connections.clone();
            let (asked, stopping) = tokio::sync::oneshot::channel();
            let ends = Arc::new(AtomicBool::new(false));
            let listener = PlainUrls { listener, stopping: ends.clone() };
            let grace = Duration::from_secs(self.shutdown_grace.into());
            let stop = async move {
                stopped.await;
                ends.store(true, Ordering::Relaxed);
                let deadline = Instant::now() + grace;
                // Functions first, since what they are doing may need the rest of this server. The rest needs some time after.
                let soon = deadline - grace / 10;
                let edge = async {
                    if let Some(edge) = edge {
                        edge.stop(soon).await;
                    }
                };
                tokio::join!(edge, native.stop(soon), background.stop(soon));
                sockets.stop();
                let _ = asked.send(deadline);
            };
            // A client that never finishes its request would otherwise keep the server from ending.
            let overdue = async move {
                let deadline = stopping.await.unwrap_or_else(|_| Instant::now());
                tokio::time::sleep_until(deadline.into()).await;
            };
            let service =
                self.router().layer(from_fn(measure)).into_make_service_with_connect_info::<Peer>();
            let serving = axum::serve(listener, service).with_graceful_shutdown(stop);
            let served = async {
                serving.await?;
                // What the last answers began, and pages of the application's own.
                last.finished().await;
                std::io::Result::Ok(())
            };
            tokio::select! {
                served = served => served?,
                () = overdue => tracing::warn!("gave up on requests still under way"),
            }
            connections.stopped().await;
            Ok(())
        }
    }
}

fn proxied(upstream: &axum::http::Uri) -> Router {
    let proxy = Proxy::new(upstream.clone());
    Router::new().fallback(any(async move |request| proxy.forward(request).await))
}

async fn health(pool: PgPool) -> Response {
    match sqlx::query("select 1").execute(&pool).await {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(error) => {
            tracing::error!(%error, "database unreachable");
            let body = json!({ "status": "database unreachable" });
            (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
        }
    }
}

async fn no_route() -> Response {
    let body = json!({ "message": "no Route matched with those values" });
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

/// Ctrl-C, or what a service manager sends, from the moment this is called.
fn stopped() -> impl Future<Output = ()> {
    use tokio::signal::unix::{SignalKind, signal};
    let of = |kind| signal(kind).expect("the runtime handles signals");
    let (mut interrupt, mut terminate) = (of(SignalKind::interrupt()), of(SignalKind::terminate()));
    async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    }
}
