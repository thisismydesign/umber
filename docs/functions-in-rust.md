# Functions in Rust

Edge Functions run on Deno as they are. One written in Rust runs in the server itself instead, on the server's own web framework, [axum](https://docs.rs/axum): no Deno, no process of its own, no start to wait for. Both kinds may be in use at once, so a project can move one function at a time, and clients call either the same way.

What Deno gives and this does not:

- **Walls.** The function is part of the server. It reads every file and variable the server does, nothing limits its memory, and `abort` or a full memory ends everything. Only code of one's own belongs here.
- **Changes without a build.** A function that changes means building the server and starting it again.

## Setting up

The released `umber` binary cannot load Rust, so the project builds a server of its own. `umber migrate`, `keys` and `gen` go on as before; the project's server takes the place of `umber serve` and reads [the same variables](deploy.md#variables).

```toml
# Cargo.toml
[package]
name = "server"
version = "0.1.0"
edition = "2024"

[dependencies]
anyhow = "1"
axum = "0.8"
serde_json = "1"
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
umber-backend = "0.2" # `umber` in code

# Cargo does not take these over from a dependency, and without them REST answers wrongly in places. For versions after
# 0.2.0, which would cut CSV short with them.
[patch.crates-io]
postrust-auth = { git = "https://github.com/thisismydesign/postrust", branch = "umber-5.1.0" }
postrust-core = { git = "https://github.com/thisismydesign/postrust", branch = "umber-5.1.0" }
postrust-engine = { git = "https://github.com/thisismydesign/postrust", branch = "umber-5.1.0" }
```

```rust
// src/main.rs
use axum::{Extension, Json, Router, extract::State, http::StatusCode, routing::post};
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;
use umber::{Access, Caller, Config, Context, Umber, sqlx};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,postrust_core=warn,sqlx=warn"));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let app = Umber::new(Config::from_env()?)?
        // Beside those in UMBER_FUNCTIONS_DIR, and before one of the same name.
        .function("hello", Access::Session, |context| {
            Router::new().route("/", post(hello)).with_state(context)
        });
    let address = std::env::var("UMBER_LISTEN").unwrap_or("127.0.0.1:8000".into());
    app.serve(tokio::net::TcpListener::bind(address).await?).await?;
    Ok(())
}

async fn hello(
    State(context): State<Context>,
    Extension(caller): Extension<Caller>,
) -> Result<Json<Value>, StatusCode> {
    let role = role(&context, &caller).await.map_err(|error| {
        tracing::error!(%error, "no greeting");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(json!({ "role": role, "user": caller.user_id() })))
}

async fn role(context: &Context, caller: &Caller) -> Result<String, sqlx::Error> {
    // As the caller, so row security holds.
    let mut tx = context.begin(caller).await?;
    sqlx::query_scalar("select current_user::text").fetch_one(&mut *tx).await
}
```

It SHOULD be started with `MALLOC_TRIM_THRESHOLD_=131072`; see [what it needs](deploy.md#what-it-needs). [Huddle](../examples/huddle) has the same function for [Deno](../examples/huddle/supabase/functions/digest/index.ts) and in [Rust](../examples/huddle/src/digest.rs), and uses the second where there is no Deno.

## What becomes what

| On Deno | In Rust |
| --- | --- |
| `Deno.serve(handler)` | An axum `Router`. Paths begin below the function's name: `/hello/deep` is `/deep` |
| `verify_jwt = true`, the default | `Access::Session`, with the same refusals; who calls is in `Extension<Caller>`. The publishable key is enough, as on Deno: where somebody has to be signed in, check `caller.user_id()` |
| `verify_jwt = false` | `Access::Public` |
| `Deno.env.get("MINE")` | `context.secret("MINE")`, from `UMBER_FUNCTIONS_ENV_FILE`. Where `UMBER_FUNCTIONS_DIR` is set, also from `[edge_runtime.secrets]`, and from the directory's `.env` if no other file is named; never from a function's own `.env` |
| `SUPABASE_URL` | `context.public_url` |
| `SUPABASE_PUBLISHABLE_KEYS`, `SUPABASE_ANON_KEY` | `context.publishable_key` |
| `SUPABASE_SECRET_KEYS`, `SUPABASE_SERVICE_ROLE_KEY` | `context.secret_key` |
| `SUPABASE_DB_URL` | `context.begin(&Caller::service())`, on the server's own connections |
| `createClient` with the caller's token, for data | `context.begin(&caller)` and SQL, in a transaction: nothing is kept without `commit()` |
| `createClient` for anything else | `context.send(request)` asks `/auth/v1`, `/rest/v1`, `/storage/v1` and the others, but no function, without a network. The request brings its `apikey`, and `Authorization` to act for a user. Its limits per address count this machine, unless the request has the caller's `ClientAddr` among its extensions; `create_user`, `mint_session`, `sign_object` and more for what is common |
| `EdgeRuntime.waitUntil(promise)` | `context.wait_until(future)` |
| `fetch` | A client from crates.io, such as `reqwest` |
| `console.log` | `tracing::info!`, which names the function, but for what runs in a thread or task that the handler started itself |

As on Deno, a function goes on when its caller leaves, has `UMBER_FUNCTIONS_TIMEOUT` to begin its answer, answers `500`, `WORKER_ERROR` when it panics, and may finish its answers and what it does in the background when the server stops. Preflights are answered for it; any other `OPTIONS` needs credentials like the rest.

What to watch for:

- A transaction holds one of `UMBER_MAX_CONNECTIONS`, which all requests share. It MUST NOT stay open while the function waits for something else, such as another site.
- Code that computes or blocks for long MUST go to `tokio::task::spawn_blocking`: other requests share its thread, and nothing stops it after five seconds. Nothing stops it there either, and the process does not end before it, so it MUST end by itself.
- axum takes bodies of up to 2 MB as `Json`, `Bytes` or `String`; `DefaultBodyLimit` changes that. `Json` also wants the content type to be named, which `request.json()` does not.
- Work in the background has no limit of 400 seconds. It ends with the server, which waits for it as long as `UMBER_SHUTDOWN_GRACE` allows, and there is no `beforeunload`.
- A WebSocket ends without a word when the server stops, and nothing waits for what its task does but for `wait_until`.
- A request that does not arrive whole in time gets the function's `504`, not `408`.
- A state in the `Router` lasts as long as the server, and all requests share it.
