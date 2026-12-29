//! `/realtime/v1`: channels over WebSocket, where clients broadcast to each other and see who is present.
//!
//! It speaks Phoenix's protocol, as supabase-js does. Channels live in this process's memory, and in that of others that
//! share them.

mod broadcast;
mod changes;
mod connection;
mod database;
mod feed;
mod frames;
mod hub;
mod peers;
mod rate;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::create_response_with_body;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use crate::config::Config;
use crate::db::Caller;
use crate::jwt::{Jwt, JwtError};
use changes::Changes;
use connection::Connection;
use database::Database;
use feed::Feed;
use frames::Protocol;
use hub::{Hub, Outbox};
use peers::{Peers, Share};
use rate::Allowances;

/// Messages a client may lag behind by, when each is as long as it may be.
const BACKLOG: usize = 16;
/// Messages in one request, when each is as long as it may be; fewer than the backlog, which they enter at once.
const BATCH: usize = 4;
/// A frame holds more than one byte at a time only while one is on its way.
const BUFFER: usize = 4096;

pub struct Realtime {
    hub: Arc<Hub>,
    database: Database,
    feed: Arc<Feed>,
    changes: Arc<Changes>,
    /// What goes on beside the requests, for as long as there may be any.
    _tasks: Vec<AbortOnDropHandle<()>>,
    jwt: Jwt,
    connections: Connections,
    /// For broadcasts over HTTP; a connection has its own.
    allowances: Allowances,
    max_events: u32,
    max_message_size: usize,
    persists: bool,
}

type Shared = State<Arc<Realtime>>;

/// The open sockets, which outlive the requests that opened them.
#[derive(Clone)]
pub struct Connections {
    places: Arc<Semaphore>,
    max: u32,
    stopping: CancellationToken,
    share: Option<Arc<Share>>,
    /// Tells the other servers, until they know that everybody is gone.
    _peers: Option<Arc<AbortOnDropHandle<()>>>,
}

impl Connections {
    fn new(max: u32, share: Option<Arc<Share>>, peers: Option<Peers>) -> Self {
        Self {
            places: Arc::new(Semaphore::new(max as usize)),
            max,
            stopping: CancellationToken::new(),
            share,
            _peers: peers.map(|all| Arc::new(AbortOnDropHandle::new(tokio::spawn(all.run())))),
        }
    }

    /// How many are open now.
    pub fn open(&self) -> usize {
        self.max as usize - self.places.available_permits()
    }

    /// Asks every client to come back later.
    pub fn stop(&self) {
        self.stopping.cancel();
    }

    /// Waits for them to have been told, and the other servers that they are gone.
    pub async fn stopped(&self) {
        const PATIENCE: Duration = Duration::from_secs(5);
        let told = async {
            let _ = self.places.acquire_many(self.max).await;
            if let Some(share) = &self.share {
                share.told().await;
            }
        };
        let _ = tokio::time::timeout(PATIENCE, told).await;
    }
}

/// Why a token does not do, in the reference's words.
struct Refusal {
    code: &'static str,
    message: &'static str,
}

/// Whose a token this project signed is, and when it expires.
fn verify(jwt: &Jwt, token: &str) -> Result<(Caller, i64), Refusal> {
    let refusal = |code, message| Refusal { code, message };
    let claims: Value = jwt.verify(token).map_err(|error| match error {
        JwtError::Expired => refusal("InvalidJWTToken", "Token has expired"),
        JwtError::Malformed => refusal("MalformedJWT", "The token provided is not a valid JWT"),
        JwtError::Signature => refusal("JwtSignatureError", "Failed to validate JWT signature"),
    })?;
    match (claims["role"].as_str(), claims["exp"].as_f64()) {
        (Some(_), Some(expires)) => Ok((Caller::from_claims(claims), expires as i64)),
        _ => Err(refusal("InvalidJWTToken", "Fields `role` and `exp` are required in JWT")),
    }
}

/// The token of a request, which the gateway has made sure there is.
fn bearer(headers: &HeaderMap) -> &str {
    let value = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok());
    value.and_then(|value| value.strip_prefix("Bearer ")).unwrap_or_default()
}

impl Realtime {
    /// Follows the database in the background. Must run inside a Tokio runtime.
    pub fn new(config: &Config, pool: PgPool, jwt: Jwt) -> Self {
        let max_size = config.realtime_max_message_size;
        let is_shared = config.realtime_shared && config.realtime_max_connections > 0;
        let share = is_shared.then(|| Arc::new(Share::new(max_size.saturating_mul(BACKLOG))));
        let hub = Arc::new(Hub::new(max_size, share.clone()));
        let feed = Arc::new(Feed::new(hub.clone(), config.database_url.as_str(), max_size));
        let url = config.database_url.as_str();
        let max_wal = config.realtime_max_wal;
        let keys = config.encryption_keys.for_vault();
        let changes = Changes::new(hub.clone(), pool.clone(), url, keys, max_size, max_wal);
        let changes = Arc::new(changes);
        let database = Database::new(pool, max_size);
        let tasks = vec![
            tokio::spawn(database.clone().tend()),
            tokio::spawn(feed.clone().run()),
            tokio::spawn(changes.clone().run()),
        ];
        let peers =
            |share: &Arc<Share>| Peers::new(hub.clone(), share.clone(), url, &config.jwt_secret);
        let peers = share.as_ref().map(peers);
        Self {
            hub,
            database,
            feed,
            changes,
            _tasks: tasks.into_iter().map(AbortOnDropHandle::new).collect(),
            jwt,
            connections: Connections::new(config.realtime_max_connections, share, peers),
            allowances: Allowances::default(),
            max_events: config.realtime_max_events,
            max_message_size: max_size,
            persists: config.realtime_persist,
        }
    }

    pub fn connections(&self) -> Connections {
        self.connections.clone()
    }

    pub fn router(self) -> Router {
        if self.connections.max == 0 {
            return Router::new().fallback(off);
        }
        let max_body = self.max_message_size.saturating_mul(BATCH);
        Router::new()
            .route("/websocket", get(connect))
            .route("/api/broadcast", post(broadcast::many))
            .route("/api/broadcast/{topic}/events/{event}", post(broadcast::one))
            .layer(DefaultBodyLimit::max(max_body))
            .fallback(async || (StatusCode::NOT_FOUND, "Not Found"))
            .with_state(Arc::new(self))
    }
}

async fn off() -> Response {
    let message = "Realtime is off: UMBER_REALTIME_MAX_CONNECTIONS is 0";
    let body = json!({ "error": message, "message": message });
    (StatusCode::NOT_IMPLEMENTED, Json(body)).into_response()
}

#[derive(Deserialize)]
struct Version {
    vsn: Option<String>,
}

async fn connect(
    State(realtime): Shared,
    Query(version): Query<Version>,
    mut request: Request,
) -> Response {
    let refuse = |status, message| (status, Json(json!({ "error": message }))).into_response();
    let Ok(answer) = create_response_with_body(&request, Body::empty) else {
        return refuse(StatusCode::BAD_REQUEST, "This route takes WebSockets");
    };
    let protocol = match version.vsn.as_deref() {
        None | Some("1.0.0") => Protocol::V1,
        Some("2.0.0") => Protocol::V2,
        Some(_) => return refuse(StatusCode::FORBIDDEN, "Unsupported protocol version"),
    };
    let connections = &realtime.connections;
    let Ok(place) = connections.places.clone().try_acquire_owned() else {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "Too many connected users");
    };
    let stopping = connections.stopping.clone();
    let backlog = realtime.max_message_size.saturating_mul(BACKLOG);
    let (outbox, inbox) = Outbox::new(protocol, backlog, stopping.child_token());
    let connection = Connection {
        hub: realtime.hub.clone(),
        database: realtime.database.clone(),
        feed: realtime.feed.clone(),
        changes: realtime.changes.clone(),
        jwt: realtime.jwt.clone(),
        token: bearer(request.headers()).to_owned(),
        outbox: Arc::new(outbox),
        max_events: realtime.max_events,
        persists: realtime.persists,
    };
    let config = WebSocketConfig::default()
        .read_buffer_size(BUFFER)
        .write_buffer_size(BUFFER)
        .max_message_size(Some(realtime.max_message_size))
        .max_frame_size(Some(realtime.max_message_size));
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let _place = place;
        // The client may have gone already.
        let Ok(stream) = upgrade.await else { return };
        let stream = TokioIo::new(stream);
        let socket = WebSocketStream::from_raw_socket(stream, Role::Server, Some(config)).await;
        connection.run(socket.split(), inbox, stopping).await;
    });
    answer
}
