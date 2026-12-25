use ferrumbase::{Config, Ferrumbase};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let address = std::env::var("FERRUMBASE_LISTEN").unwrap_or("127.0.0.1:8000".into());
    let app = huddle::extend(Ferrumbase::new(Config::from_env()?)?);
    app.serve(TcpListener::bind(address).await?).await?;
    Ok(())
}
