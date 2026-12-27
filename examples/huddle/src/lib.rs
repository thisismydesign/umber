//! Huddle's page, and what a browser cannot ask the services for itself: a list's calendar feed, and its digest.

mod digest;

use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{NaiveDate, Utc};
use ferrumbase::sqlx;
use ferrumbase::{Access, Caller, Context, Ferrumbase};
use serde_json::json;
use uuid::Uuid;

/// What depends on how the server is set up.
#[derive(Clone, Copy, Default)]
pub struct Offers {
    /// The Edge Function `digest` runs on Deno; without, `digest.rs` stands in for it.
    pub deno: bool,
    /// Letting other applications in.
    pub applications: bool,
}

/// Mounts the page, and the calendar at `/functions/v1/calendar/<token>`.
pub fn extend(app: Ferrumbase, offers: Offers) -> Ferrumbase {
    let site = site(app.context(), offers);
    let app = app.site(site).function("calendar", Access::Public, |context| {
        Router::new().route("/{token}", get(calendar)).with_state(context)
    });
    if offers.deno { app } else { app.function("digest", Access::Session, digest::router) }
}

/// Puts in the vault what the database needs to ask this server to remove a photo.
pub async fn fill_vault(context: &Context, secret_key: &str) -> Result<(), sqlx::Error> {
    let mut tx = context.begin(&Caller::service()).await?;
    let secrets = [("huddle url", &*context.public_url), ("huddle key", secret_key)];
    for (name, secret) in secrets {
        sqlx::query(
            "select coalesce(
               (select vault.update_secret(id, $2)::text from vault.secrets where name = $1),
               vault.create_secret($2, $1)::text
             )",
        )
        .bind(name)
        .bind(secret)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

fn site(context: &Context, offers: Offers) -> Router {
    let config = Json(json!({
        "key": context.publishable_key, "applications": offers.applications,
    }));
    let typed = |kind: &'static str| [(header::CONTENT_TYPE, kind)];
    let (script, style) = (move || typed("text/javascript"), move || typed("text/css"));
    let page = (script(), include_str!("../web/app.js"));
    let style = (style(), include_str!("../web/style.css"));
    // Nobody lays it, unseen, over a page of theirs to have "Let it in" clicked.
    let alone = [(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")];
    let index = async move || (alone, Html(include_str!("../web/index.html")));
    Router::new()
        .route("/", get(index.clone()))
        .route("/consent", get(index))
        .route("/app.js", get(async move || page))
        .route("/style.css", get(async move || style))
        .route("/config.json", get(async move || config))
        .route("/supabase.js", get(async move || (script(), module(SUPABASE).await)))
        .route("/tus.js", get(async move || (script(), module(TUS).await)))
}

const SUPABASE: &str = "@supabase/supabase-js/dist/umd/supabase.js";
const TUS: &str = "tus-js-client/dist/tus.min.js";

/// A library as `pnpm install` left it, so the page needs no other site.
async fn module(path: &str) -> String {
    let path = format!("{}/../../node_modules/{path}", env!("CARGO_MANIFEST_DIR"));
    let missing = "throw new Error('Run `pnpm install` first')";
    tokio::fs::read_to_string(path).await.unwrap_or(missing.into())
}

/// Id, title, notes and day.
type Due = (Uuid, String, String, NaiveDate);

/// Open tasks with a date, for a calendar to subscribe to. It cannot sign in, so the address is the secret.
async fn calendar(State(context): State<Context>, Path(token): Path<String>) -> Response {
    match due(&context, token.trim_end_matches(".ics")).await {
        Ok(Some((name, tasks))) => {
            let kind = [(header::CONTENT_TYPE, "text/calendar; charset=utf-8")];
            (kind, feed(&name, &tasks)).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "No such calendar").into_response(),
        Err(error) => {
            tracing::error!(%error, "no calendar");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn due(context: &Context, token: &str) -> Result<Option<(String, Vec<Due>)>, sqlx::Error> {
    let mut tx = context.begin(&Caller::service()).await?;
    let list: Option<(Uuid, String)> =
        sqlx::query_as("select id, name from public.lists join public.list_keys on id = list_id where calendar_token = $1")
            .bind(token)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((list, name)) = list else { return Ok(None) };
    let tasks = sqlx::query_as(
        "select id, title, notes, due from public.tasks
         where list_id = $1 and due is not null and not done order by due, created_at",
    )
    .bind(list)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Some((name, tasks)))
}

/// iCalendar, RFC 5545: whole-day events, lines ended by CRLF.
fn feed(name: &str, tasks: &[Due]) -> String {
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut lines = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Ferrumbase//Huddle//EN".into(),
        format!("X-WR-CALNAME:{}", escaped(name)),
    ];
    for (id, title, notes, day) in tasks {
        lines.extend([
            "BEGIN:VEVENT".into(),
            format!("UID:{}@huddle", id),
            format!("DTSTAMP:{stamp}"),
            format!("DTSTART;VALUE=DATE:{}", day.format("%Y%m%d")),
            format!("SUMMARY:{}", escaped(title)),
            format!("DESCRIPTION:{}", escaped(notes)),
            "END:VEVENT".into(),
        ]);
    }
    lines.push("END:VCALENDAR\r\n".into());
    lines.join("\r\n")
}

fn escaped(text: &str) -> String {
    let mut text = text.replace("\r\n", "\n");
    for (plain, quoted) in [("\\", r"\\"), (";", r"\;"), (",", r"\,"), ("\n", r"\n"), ("\r", r"\n")]
    {
        text = text.replace(plain, quoted);
    }
    text
}
