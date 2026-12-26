use ferrumbase::{Config, Ferrumbase};
use huddle::Offers;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let address = std::env::var("FERRUMBASE_LISTEN").unwrap_or("127.0.0.1:8000".into());
    let config = Config::from_env()?;
    let offers = Offers {
        digest: config.edge_functions.is_some(),
        applications: config.auth_rules.oauth_server.enabled,
    };
    let secret_key = config.secret_keys[0].clone();
    let app = huddle::extend(Ferrumbase::new(config)?, offers);
    if let Err(error) = huddle::fill_vault(app.context(), &secret_key).await {
        tracing::warn!(%error, "photos of tasks that are removed will stay");
    }
    app.serve(TcpListener::bind(address).await?).await?;
    Ok(())
}
