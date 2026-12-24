//! What Stash tells agents about itself.

use ferrumbase::Context;
use serde_json::{Map, Value, json};

/// Every address an agent needs, under the names the documents use.
pub fn endpoints(context: &Context) -> Value {
    let supabase = &context.public_url;
    let base = format!("{supabase}/functions/v1/stash");
    json!({
        "signup": format!("{base}/signup"),
        "token": format!("{base}/token"),
        "tokenRefresh": format!("{supabase}/auth/v1/token?grant_type=refresh_token"),
        "rest": format!("{supabase}/rest/v1"),
        "storage": format!("{supabase}/storage/v1"),
        "user": format!("{supabase}/auth/v1/user"),
        "restOpenapi": format!("{base}/rest-openapi.json"),
        "openapi": format!("{base}/openapi.json"),
        "instructions": format!("{base}/agent"),
        "publishableKey": context.publishable_key,
        "site": context.site_url,
        "shareLink": format!("{}/s/<share_token>", context.site_url),
    })
}

pub fn instructions(context: &Context) -> String {
    fill(include_str!("agent.md"), endpoints(context))
}

pub fn openapi(context: &Context) -> Value {
    let filled = fill(
        include_str!("openapi.json"),
        json!({
            "base": format!("{}/functions/v1/stash", context.public_url),
            "supabase": context.public_url,
            "publishableKey": context.publishable_key,
        }),
    );
    serde_json::from_str(&filled).expect("the template is JSON, and addresses need no escaping")
}

fn fill(template: &str, values: Value) -> String {
    let values = values.as_object().into_iter().flatten();
    values.fold(template.to_owned(), |text, (name, value)| {
        text.replace(&format!("{{{{{name}}}}}"), value.as_str().unwrap_or_default())
    })
}

/// The REST API's description, cut down to what a session may use, as callers outside see it.
pub fn boards(context: &Context, mut description: Value) -> Value {
    const PATHS: [&str; 3] = ["boards", "rpc/share_board", "rpc/unshare_board"];
    let pick = |part: &Value| -> Map<String, Value> {
        let entries = part.as_object().into_iter().flatten();
        let wanted = entries.filter(|(name, _)| PATHS.contains(&name.trim_start_matches('/')));
        wanted.map(|(name, value)| (name.clone(), value.clone())).collect()
    };
    let (scheme, host) = context.public_url.split_once("://").unwrap_or_default();
    let session = format!(
        "Bearer <access_token>; see {}/functions/v1/stash/openapi.json for getting a session",
        context.public_url
    );
    description["paths"] = json!(pick(&description["paths"]));
    description["definitions"] = json!(pick(&description["definitions"]));
    description["host"] = json!(host);
    description["basePath"] = json!("/rest/v1");
    description["schemes"] = json!([scheme]);
    description["info"] = json!({
        "title": "Stash data",
        "version": "1",
        "description": "The user's own boards. Create with POST, change with PATCH ?id=eq.<id>; share and unshare through the rpc paths.",
    });
    description["securityDefinitions"] = json!({
        "apikey": {
            "type": "apiKey", "in": "header", "name": "apikey",
            "description": format!("Always {}", context.publishable_key),
        },
        "session": {
            "type": "apiKey", "in": "header", "name": "Authorization", "description": session,
        },
    });
    description["security"] = json!([{ "apikey": [], "session": [] }]);
    description
}
