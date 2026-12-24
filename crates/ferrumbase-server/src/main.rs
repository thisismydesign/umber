//! The standalone server: the library with nothing mounted under `/functions/v1` but other processes.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use ferrumbase::{Config, Ferrumbase, PUBLISHABLE_PREFIX, SECRET_PREFIX, generate_key};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
Usage: ferrumbase <command>

  keys                   print a new JWT secret and API keys, as environment variables
  migrate [directory]    prepare the database, then apply the directory's migrations
  serve                  serve the API on FERRUMBASE_LISTEN (default 127.0.0.1:8000)

`migrate` logs in with ADMIN_DATABASE_URL, a superuser; `serve` with DATABASE_URL, the authenticator.
See docs/deploy.md for every variable.";

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,postrust_core=warn,sqlx=warn"));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(arguments: &[String]) -> Result<()> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["keys"] => {
            println!("FERRUMBASE_JWT_SECRET={}", generate_key(""));
            println!("FERRUMBASE_PUBLISHABLE_KEYS={}", generate_key(PUBLISHABLE_PREFIX));
            println!("FERRUMBASE_SECRET_KEYS={}", generate_key(SECRET_PREFIX));
        }
        ["migrate"] => prepare(None).await?,
        ["migrate", directory] => prepare(Some(directory.into())).await?,
        ["serve"] => serve().await?,
        ["help" | "--help" | "-h"] => println!("{USAGE}"),
        _ => bail!(USAGE),
    }
    Ok(())
}

async fn prepare(directory: Option<PathBuf>) -> Result<()> {
    let admin = std::env::var("ADMIN_DATABASE_URL").context("ADMIN_DATABASE_URL is required")?;
    let service = std::env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let service = service.parse().context("DATABASE_URL")?;
    ferrumbase::bootstrap(&admin, &service).await?;
    println!("The database is ready");
    if let Some(directory) = directory {
        for name in ferrumbase::migrate(&admin, &directory).await? {
            println!("Applied {name}");
        }
    }
    Ok(())
}

async fn serve() -> Result<()> {
    let address = std::env::var("FERRUMBASE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8000".into());
    let app = Ferrumbase::new(Config::from_env()?)?;
    let listener =
        TcpListener::bind(&address).await.with_context(|| format!("cannot listen on {address}"))?;
    println!("Listening on http://{}", listener.local_addr()?);
    app.serve(listener).await?;
    Ok(())
}
