//! Broadcasting without a socket, one message or several to a request.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use uuid::Uuid;

use super::database::{BROADCAST, PERSISTENCE, Unavailable};
use super::frames::{Content, Payload};
use super::hub::Topic;
use super::{Realtime, Shared, bearer, verify};
use crate::db::Caller;
use crate::gateway::ClientAddr;

/// They reach every subscriber's queue at once.
const MAX_BATCH: usize = 1000;

fn refuse(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

fn invalid(errors: Value) -> Response {
    (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({ "errors": errors }))).into_response()
}

const TOO_LONG: &str = "Payload size exceeds tenant limit";

impl Realtime {
    /// Whose request it is, if it may send `count` messages now. A secret key's holder may always.
    fn allow(
        &self,
        headers: &HeaderMap,
        address: Option<ClientAddr>,
        count: usize,
    ) -> Result<Caller, Response> {
        let (caller, _) = verify(&self.jwt, bearer(headers))
            .map_err(|_| refuse(StatusCode::UNAUTHORIZED, "Unauthorized"))?;
        let within = |address: ClientAddr| {
            self.allowances.take(address.0, self.max_events, count, Instant::now())
        };
        if caller.role == "service_role" || address.is_none_or(within) {
            Ok(caller)
        } else {
            Err(refuse(StatusCode::TOO_MANY_REQUESTS, "You have exceeded your rate limit"))
        }
    }
}

impl Realtime {
    /// Whether policies let the caller broadcast to a private topic, or have that kept.
    async fn lets(&self, caller: &Caller, topic: &str, what: &str) -> Result<bool, Response> {
        let asked = self.database.allows(caller, topic, &[], Some(what)).await;
        asked.map(|(_, may)| may).map_err(|Unavailable| {
            refuse(StatusCode::UNPROCESSABLE_ENTITY, "Tenant database unavailable")
        })
    }
}

type Address = Option<axum::Extension<ClientAddr>>;

#[derive(Deserialize)]
pub struct Asked {
    private: Option<String>,
    persist: Option<String>,
}

/// The body is the payload: JSON, or bytes as they are.
pub async fn one(
    State(realtime): Shared,
    Path((topic, event)): Path<(String, String)>,
    Query(query): Query<Asked>,
    address: Address,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Response> {
    let caller = realtime.allow(&headers, address.map(|address| address.0), 1)?;
    if body.len() > realtime.max_message_size {
        return Err(invalid(json!({ "payload": [TOO_LONG] })));
    }
    if event.len() > usize::from(u8::MAX) {
        return Err(invalid(json!({ "event": ["should be at most 255 byte(s)"] })));
    }
    let is_private = query.private.as_deref() == Some("true");
    let persist = query.persist.as_deref() == Some("true");
    if persist && !is_private {
        return Err(invalid(json!({ "persist": ["can only be used on private channels"] })));
    }
    let kind = headers.get(header::CONTENT_TYPE).map_or(&b""[..], |kind| kind.as_bytes());
    let json = if kind.starts_with(b"application/octet-stream") {
        None
    } else if kind.starts_with(b"application/json") {
        let body = if body.is_empty() { b"{}" } else { &body[..] };
        let value: Value = serde_json::from_slice(body)
            .map_err(|_| refuse(StatusCode::BAD_REQUEST, "Bad Request"))?;
        if !value.is_object() {
            let message = "Payload must be a JSON object";
            return Err(refuse(StatusCode::UNPROCESSABLE_ENTITY, message));
        }
        Some(value.to_string())
    } else {
        let message = "Unsupported Media Type. Use application/json or application/octet-stream";
        let body = Json(json!({ "error": message }));
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, body).into_response());
    };
    let topic = Topic { private: is_private, name: topic };
    if topic.private && !realtime.lets(&caller, &topic.name, BROADCAST).await? {
        return Err(refuse(StatusCode::FORBIDDEN, "Unauthorized"));
    }
    let keep = persist && realtime.lets(&caller, &topic.name, PERSISTENCE).await?;
    let say = async move {
        let content = json.as_deref().map_or(Content::Bytes(&body), Content::Json);
        let mut transaction = None;
        // It goes out either way, as with the reference. Kept first, whoever joins meanwhile does not miss it.
        if keep {
            let kept = realtime.database.keep(&topic.name, &event, &content).await;
            transaction = kept.unwrap_or_else(|error| {
                tracing::warn!(%error, topic = topic.name, "a broadcast could not be kept");
                None
            });
        }
        let message = Payload::Broadcast(&event, content);
        realtime.hub.broadcast_kept(&topic, transaction, &message);
    };
    // Whoever asked may leave meanwhile, and what is kept is to be heard too.
    tokio::spawn(say).await.expect("saying it does not panic");
    Ok(StatusCode::ACCEPTED)
}

/// `{"messages": [{"topic", "event", "payload", "private", "id"}, …]}`: all of them, or none if one will not do.
pub async fn many(
    State(realtime): Shared,
    address: Address,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Response> {
    let body: Value = serde_json::from_slice(&body)
        .map_err(|_| refuse(StatusCode::BAD_REQUEST, "Bad Request"))?;
    let messages = match &body["messages"] {
        Value::Array(messages) => &messages[..],
        Value::Null => &[],
        _ => return Err(invalid(json!({ "messages": ["is invalid"] }))),
    };
    let caller = realtime.allow(&headers, address.map(|address| address.0), messages.len())?;
    if messages.is_empty() {
        return Err(invalid(json!({ "messages": ["can't be blank"] })));
    }
    if messages.len() > MAX_BATCH {
        let message = "Too many messages to broadcast, please reduce the batch size";
        return Err(refuse(StatusCode::TOO_MANY_REQUESTS, message));
    }
    let problems: Vec<_> =
        messages.iter().map(|one| problems(one, realtime.max_message_size)).collect();
    if problems.iter().any(|problems| !problems.is_empty()) {
        return Err(invalid(json!({ "messages": problems })));
    }
    // As the reference does, those to topics the caller may not use are left out without a word.
    let mut allowed = HashMap::new();
    for message in messages.iter().filter(|message| is_private(message) == Some(true)) {
        let topic = message["topic"].as_str().unwrap_or_default();
        if !allowed.contains_key(topic) {
            allowed.insert(topic, realtime.lets(&caller, topic, BROADCAST).await?);
        }
    }
    for message in messages {
        let name = message["topic"].as_str().unwrap_or_default();
        let topic = Topic { private: is_private(message) == Some(true), name: name.to_owned() };
        if topic.private && !allowed[name] {
            continue;
        }
        let (event, payload) = (&message["event"], &message["payload"]);
        let mut whole = json!({ "type": "broadcast", "event": event, "payload": payload });
        if let Value::String(id) = &message["id"] {
            whole["meta"] = json!({ "id": id });
        }
        realtime.hub.broadcast(&topic, None, &Payload::Json(&whole.to_string()));
    }
    Ok(StatusCode::ACCEPTED)
}

/// None when it says neither; words count too, as with the reference.
fn is_private(message: &Value) -> Option<bool> {
    match &message["private"] {
        Value::Null => Some(false),
        Value::Bool(private) => Some(*private),
        word => word.as_str()?.parse().ok(),
    }
}

/// What is wrong with a message, by field.
fn problems(message: &Value, max_size: usize) -> Map<String, Value> {
    let mut problems = Map::new();
    let mut check = |field: &str, valid: fn(&Value) -> bool| {
        let value = &message[field];
        let problem = match value {
            Value::Null => "can't be blank",
            value if value == "" => "can't be blank",
            value if !valid(value) => "is invalid",
            _ => return,
        };
        problems.insert(field.into(), json!([problem]));
    };
    check("topic", Value::is_string);
    check("event", Value::is_string);
    check("payload", Value::is_object);
    if message["payload"].to_string().len() > max_size {
        problems.insert("payload".into(), json!([TOO_LONG]));
    }
    let id = &message["id"];
    if !id.is_null() && !id.as_str().is_some_and(|id| Uuid::try_parse(id).is_ok()) {
        problems.insert("id".into(), json!(["is invalid"]));
    }
    if is_private(message).is_none() {
        problems.insert("private".into(), json!(["is invalid"]));
    }
    problems
}
