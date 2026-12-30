//! `umber serve` with the function that Supabase is measured with, `compat/supabase/functions/open`, as far as it is
//! called.

use axum::Router;
use axum::http::{Method, header::ACCESS_CONTROL_EXPOSE_HEADERS};
use axum::routing::any;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use umber::{Access, Config, Umber};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::new("info,postrust_core=warn,sqlx=warn");
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let app = Umber::new(Config::from_env()?)?
        .function("open", Access::Public, |_| Router::new().route("/method", any(method)));
    app.serve(TcpListener::bind(std::env::var("UMBER_LISTEN")?).await?).await?;
    Ok(())
}

async fn method(method: Method) -> impl axum::response::IntoResponse {
    ([(ACCESS_CONTROL_EXPOSE_HEADERS, "x-mine")], method.to_string())
}
