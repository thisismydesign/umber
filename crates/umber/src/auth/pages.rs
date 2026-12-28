//! Lists that come a page at a time.

use axum::Json;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;

use super::error::AuthError;

#[derive(Deserialize)]
pub struct Page {
    page: Option<String>,
    per_page: Option<String>,
    pub filter: Option<String>,
    pub query: Option<String>,
    sort: Option<String>,
}

fn number(text: &Option<String>, default: i64) -> Result<i64, AuthError> {
    match text.as_deref() {
        None | Some("") => Ok(default),
        Some(text) => {
            let number = text.parse::<u32>().ok().map(i64::from).filter(|number| *number > 0);
            number.ok_or_else(|| AuthError::invalid("Bad Pagination Parameters"))
        }
    }
}

impl Page {
    pub fn size(&self) -> Result<i64, AuthError> {
        number(&self.per_page, 50)
    }

    pub fn start(&self) -> Result<i64, AuthError> {
        Ok((number(&self.page, 1)? - 1) * self.size()?)
    }

    /// Whether the oldest come first.
    pub fn ascending(&self) -> Result<bool, AuthError> {
        let Some(sort) = &self.sort else { return Ok(false) };
        let (field, way) = sort.split_once(' ').unwrap_or((sort, "desc"));
        let problem = match way.to_ascii_lowercase().as_str() {
            _ if field != "created_at" => format!("bad field for sort '{field}'"),
            "asc" => return Ok(true),
            "desc" => return Ok(false),
            _ => format!("bad direction for sort '{way}', only 'asc' and 'desc' allowed"),
        };
        Err(AuthError::invalid(format!("Bad Sort Parameters: {problem}")))
    }
}

/// `body` with the numbers of the pages there are, which auth-js reads out of its headers.
pub fn paged(path: &str, asked: &Page, total: i64, body: Value) -> Result<Response, AuthError> {
    let (page, per_page) = (number(&asked.page, 1)?, asked.size()?);
    let last = ((total + per_page - 1) / per_page).max(1);
    let mut kept = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in [("filter", &asked.filter), ("query", &asked.query), ("sort", &asked.sort)]
    {
        if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
            kept.append_pair(name, value);
        }
    }
    let kept = kept.finish();
    let kept = if kept.is_empty() { kept } else { format!("{kept}&") };
    let link = |page: i64, rel: &str| {
        format!("</admin/{path}?{kept}page={page}&per_page={per_page}>; rel=\"{rel}\"")
    };
    let mut links = vec![link(last, "last")];
    if page < last {
        links.insert(0, link(page + 1, "next"));
    }
    let headers = [(header::LINK.as_str(), links.join(", ")), ("x-total-count", total.to_string())];
    Ok((headers, Json(body)).into_response())
}
