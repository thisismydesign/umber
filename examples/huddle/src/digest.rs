//! What `supabase/functions/digest` does on Deno, in Rust: the same question, the same answer.

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use ferrumbase::Context;
use serde_json::{Value, json};
use uuid::Uuid;

pub fn router(context: Context) -> Router {
    Router::new().route("/", post(answer)).with_state(context)
}

async fn answer(State(context): State<Context>, headers: HeaderMap, body: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let Some(list) = body["list"].as_str().and_then(|list| list.parse::<Uuid>().ok()) else {
        return refuse(StatusCode::BAD_REQUEST, "Which list?");
    };
    let path = format!(
        "/rest/v1/lists?select=name,tasks(title,due,assigned:profiles!assignee(name))&id=eq.{list}\
         &tasks.done=eq.false&tasks.order=due.asc.nullslast"
    );
    // Asks with the caller's own token, so that row security shows them their lists and nobody else's.
    let anonymous = HeaderValue::from_static("");
    let caller = headers.get(header::AUTHORIZATION).unwrap_or(&anonymous);
    let request = Request::get(path)
        .header("apikey", &context.publishable_key)
        .header(header::AUTHORIZATION, caller)
        .body(Body::empty())
        .expect("an id and a header that came in make a request");
    let answer = context.send(request).await;
    if !answer.status().is_success() {
        return answer;
    }
    let rows = to_bytes(answer.into_body(), usize::MAX).await.unwrap_or_default();
    let rows: Value = serde_json::from_slice(&rows).unwrap_or_default();
    match rows[0]["name"].as_str().zip(rows[0]["tasks"].as_array()) {
        Some((name, tasks)) => {
            digest(name, tasks, &Utc::now().date_naive().to_string()).into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, "No such list"),
    }
}

fn refuse(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "message": message }))).into_response()
}

fn digest(name: &str, tasks: &[Value], today: &str) -> String {
    let mut parts = [("Late:", vec![]), ("Nobody's yet:", vec![]), ("Next:", vec![])];
    for task in tasks {
        let (due, assigned) = (task["due"].as_str(), task["assigned"]["name"].as_str());
        let part = match assigned {
            _ if due.is_some_and(|due| due < today) => 0,
            None => 1,
            Some(_) => 2,
        };
        let said: Vec<_> = [task["title"].as_str(), due, assigned].into_iter().flatten().collect();
        parts[part].1.push(format!("- {}", said.join(", ")));
    }
    let count = if tasks.is_empty() { "nothing".into() } else { tasks.len().to_string() };
    let mut lines = vec![format!("{name}: {count} to do")];
    for (part, tasks) in parts.into_iter().filter(|(_, tasks)| !tasks.is_empty()) {
        lines.push(part.into());
        lines.extend(tasks);
    }
    lines.join("\n")
}
