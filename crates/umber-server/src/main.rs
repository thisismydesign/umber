//! The standalone server: the library with nothing mounted under `/functions/v1` but other processes.

use std::convert::Infallible;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, anyhow, bail};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;
use umber::{
    Config, ConfigError, EncryptionKeys, Language, MigrateError, PUBLISHABLE_PREFIX, SECRET_PREFIX,
    Umber, generate_key, generate_signing_key,
};

const USAGE: &str = "\
Usage: umber <command>

  keys signing           print a new key that signs sessions, for UMBER_JWT_KEYS
  keys                   print a new JWT secret and API keys, as environment variables
  migrate [directory]    prepare the database, then apply the directory's migrations
  gen types typescript|go|python|swift [--schema a,b] [--swift-access-control public]
                         print the types of the database, as the Supabase CLI does
  serve                  serve the API on UMBER_LISTEN (default 127.0.0.1:8000)

`migrate` and `gen` log in with ADMIN_DATABASE_URL, a superuser; `serve` with DATABASE_URL, the authenticator.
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
            println!("UMBER_JWT_SECRET={}", generate_key(""));
            println!("UMBER_PUBLISHABLE_KEYS={}", generate_key(PUBLISHABLE_PREFIX));
            println!("UMBER_SECRET_KEYS={}", generate_key(SECRET_PREFIX));
            println!("UMBER_S3_ACCESS_KEY_ID={}", generate_key(""));
            println!("UMBER_S3_SECRET_ACCESS_KEY={}", generate_key(""));
        }
        ["keys", "signing"] => println!("{}", generate_signing_key()),
        ["migrate"] => prepare(None).await?,
        ["migrate", directory] => prepare(Some(directory.into())).await?,
        ["gen", "types", language, ref options @ ..] => describe(language, options).await?,
        ["serve"] => {
            give_memory_back(&arguments);
            serve().await?;
        }
        ["help" | "--help" | "-h"] => println!("{USAGE}"),
        _ => bail!(USAGE),
    }
    Ok(())
}

async fn prepare(directory: Option<PathBuf>) -> Result<()> {
    let admin = std::env::var("ADMIN_DATABASE_URL").context("ADMIN_DATABASE_URL is required")?;
    let service = std::env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let service = service.parse().context("DATABASE_URL")?;
    let keys = std::env::var("UMBER_ENCRYPTION_KEYS").unwrap_or_default();
    let keys = EncryptionKeys::parse(&keys)?;
    // They say all there is to say, so what is behind them would only repeat it.
    let told = |error: MigrateError| anyhow!("{error}");
    umber::bootstrap(&admin, &service).await.map_err(told)?;
    println!("The database is ready");
    if let Some(directory) = directory {
        for migration in umber::migrate_with(&keys, &admin, &directory).await.map_err(told)? {
            println!("Applied {}", migration.name);
            for extension in migration.without {
                println!("  without extension {extension}, whose work this server does");
            }
        }
    }
    Ok(())
}

async fn describe(language: &str, options: &[&str]) -> Result<()> {
    let mut language = Language::named(language).context(USAGE)?;
    let mut schemas = None;
    for option in options.chunks(2) {
        match *option {
            ["--schema" | "-s", names] => schemas = Some(names.to_owned()),
            ["--swift-access-control", control] => {
                language = language.with_access(control).map_err(|problem| anyhow!(problem))?;
            }
            _ => bail!(USAGE),
        }
    }
    let admin = std::env::var("ADMIN_DATABASE_URL").context("ADMIN_DATABASE_URL is required")?;
    let schemas = schemas.or_else(|| std::env::var("UMBER_SCHEMAS").ok());
    let schemas = schemas.unwrap_or_else(|| "public".into());
    let schemas: Vec<_> = schemas.split(',').map(|each| each.trim().to_owned()).collect();
    print!("{}", umber::types(&admin, language, &schemas).await?);
    Ok(())
}

/// Without it glibc keeps most of what it was given back after a burst of large images. It reads this once, at start.
const TRIM: &str = "MALLOC_TRIM_THRESHOLD_";

/// Says that it has been tried. The loader takes [`TRIM`] away from a program that gains rights from its file, such as
/// that to listen on port 80, every time; this one it leaves.
const RESTARTED: &str = "UMBER_RESTARTED";

/// Becomes the same program with [`TRIM`] set, once, and goes on without where that is not to be had.
fn give_memory_back(arguments: &[&str]) {
    if [TRIM, RESTARTED].iter().any(|name| std::env::var_os(name).is_some()) {
        return;
    }
    let restarted: std::io::Result<Infallible> = std::env::current_exe().and_then(|program| {
        let mut again = Command::new(program);
        Err(again.args(arguments).env(TRIM, "131072").env(RESTARTED, "1").exec())
    });
    let Err(error) = restarted;
    tracing::warn!(%error, "cannot start again with {TRIM}, so memory may stay in use");
    // `exec` lets a client that hangs up end the process, and leaves it so when it fails. With a handler it does not.
    let _ = signal(SignalKind::pipe());
}

/// The library takes these for handlers in Rust too, of which there are none here.
fn configuration() -> Result<Config, ConfigError> {
    let config = Config::from_env()?;
    let is_set = |name: &&str| std::env::var(name).is_ok_and(|value| !value.trim().is_empty());
    let of_functions = ["UMBER_FUNCTIONS_ENV_FILE", "UMBER_FUNCTIONS_TIMEOUT"];
    match of_functions.into_iter().find(is_set) {
        Some(name) if config.edge_functions.is_none() => Err(ConfigError::Unread(name.into())),
        _ => Ok(config),
    }
}

async fn serve() -> Result<()> {
    let address = std::env::var("UMBER_LISTEN").unwrap_or_else(|_| "127.0.0.1:8000".into());
    let app = Umber::new(configuration()?)?;
    let listener =
        TcpListener::bind(&address).await.context("cannot listen where UMBER_LISTEN says")?;
    let address = listener.local_addr()?;
    let serving = app.serve(listener);
    println!("Listening on http://{address}");
    serving.await?;
    Ok(())
}
