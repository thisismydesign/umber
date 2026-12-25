use std::net::SocketAddr;
use std::path::Path;

use ferrumbase::{Config, Ferrumbase, bootstrap, migrate};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let config = Config::from_env()?;
    if let Ok(admin) = std::env::var("ADMIN_DATABASE_URL") {
        bootstrap(&admin, &config.database_url).await?;
        migrate(&admin, &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations")).await?;
    }
    let address = std::env::var("FERRUMBASE_LISTEN").unwrap_or("127.0.0.1:8000".into());
    let listener = TcpListener::bind(&address).await?;
    println!("Huddle is at {}", config.public_url);
    let site = huddle::site(Ferrumbase::new(config)?);
    axum::serve(listener, site.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
