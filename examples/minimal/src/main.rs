//! Ferrumbase with one handler of its own, at `/functions/v1/hello`.

use axum::Router;
use axum::routing::get;
use ferrumbase::{Access, Config, Ferrumbase};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let app = Ferrumbase::new(Config::from_env()?)?.function("hello", Access::Public, |context| {
        let site = context.site_url.clone();
        Router::new().route("/", get(async move || format!("Hello from {site}")))
    });
    app.serve(TcpListener::bind("127.0.0.1:8000").await?).await?;
    Ok(())
}
