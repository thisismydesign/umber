//! Broadcasting without a socket, one message or several to a request.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::frames::{Content, Payload};
use super::{Realtime, Shared, bearer, verify};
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
const PRIVATE: &str = "Private channels are not supported by Ferrumbase";

impl Realtime {
    /// Checks the caller's token, and that it may send `count` messages now. A secret key's holder may always.
    fn allow(
        &self,
        headers: &HeaderMap,
        address: Option<ClientAddr>,
        count: usize,
    ) -> Result<(), Response> {
        let (role, _) = verify(&self.jwt, bearer(headers))
            .map_err(|_| refuse(StatusCode::UNAUTHORIZED, "Unauthorized"))?;
        let within = |address: ClientAddr| {
            self.allowances.take(address.0, self.max_events, count, Instant::now())
        };
        if role == "service_role" || address.is_none_or(within) {
            Ok(())
        } else {
            Err(refuse(StatusCode::TOO_MANY_REQUESTS, "You have exceeded your rate limit"))
        }
    }
}

type Address = Option<axum::Extension<ClientAddr>>;

#[derive(Deserialize)]
pub struct Privacy {
    private: Option<String>,
}

/// The body is the payload: JSON, or bytes as they are.
pub async fn one(
    State(realtime): Shared,
    Path((topic, event)): Path<(String, String)>,
    Query(query): Query<Privacy>,
    address: Address,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, Response> {
    realtime.allow(&headers, address.map(|address| address.0), 1)?;
    if query.private.as_deref() == Some("true") {
        return Err(refuse(StatusCode::NOT_IMPLEMENTED, PRIVATE));
    }
    if body.len() > realtime.max_message_size {
        return Err(invalid(json!({ "payload": [TOO_LONG] })));
    }
    if event.len() > usize::from(u8::MAX) {
        return Err(invalid(json!({ "event": ["should be at most 255 byte(s)"] })));
    }
    let kind = headers.get(header::CONTENT_TYPE).map_or(&b""[..], |kind| kind.as_bytes());
    let json;
    let content = if kind.starts_with(b"application/octet-stream") {
        Content::Bytes(&body)
    } else if kind.starts_with(b"application/json") {
        let body = if body.is_empty() { b"{}" } else { &body[..] };
        let value: Value = serde_json::from_slice(body)
            .map_err(|_| refuse(StatusCode::BAD_REQUEST, "Bad Request"))?;
        if !value.is_object() {
            let message = "Payload must be a JSON object";
            return Err(refuse(StatusCode::UNPROCESSABLE_ENTITY, message));
        }
        json = value.to_string();
        Content::Json(&json)
    } else {
        let message = "Unsupported Media Type. Use application/json or application/octet-stream";
        let body = Json(json!({ "error": message }));
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, body).into_response());
    };
    let topic = format!("realtime:{topic}");
    realtime.hub.broadcast(&topic, None, &Payload::Broadcast(&event, content));
    Ok(StatusCode::ACCEPTED)
}

/// `{"messages": [{"topic", "event", "payload", "private"}, …]}`: all of them, or none if one will not do.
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
    realtime.allow(&headers, address.map(|address| address.0), messages.len())?;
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
    if messages.iter().any(|message| message["private"] == true) {
        return Err(refuse(StatusCode::NOT_IMPLEMENTED, PRIVATE));
    }
    for message in messages {
        let topic = format!("realtime:{}", message["topic"].as_str().unwrap_or_default());
        let (event, payload) = (&message["event"], &message["payload"]);
        let whole = json!({ "type": "broadcast", "event": event, "payload": payload });
        realtime.hub.broadcast(&topic, None, &Payload::Json(&whole.to_string()));
    }
    Ok(StatusCode::ACCEPTED)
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
    let private = &message["private"];
    if !private.is_null() && !private.is_boolean() {
        problems.insert("private".into(), json!(["is invalid"]));
    }
    problems
}
