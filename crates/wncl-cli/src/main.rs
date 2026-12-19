use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use wncl_core::config::WnclConfig;
use wncl_core::diagnostics::{CheckStatus, CheckTarget, run_checks, summarize};
use wncl_core::{WnclClient, WnclError};

/// WNCL: Web-only Network Compatibility Layer.
///
/// Environment: HTTPS_PROXY / HTTP_PROXY / NO_PROXY are honoured
/// unless disabled in the config file. Proxy credentials are never
/// printed; `config show` and diagnostics redact them.
#[derive(Parser)]
#[command(name = "wncl", version, about)]
struct Cli {
    /// Path to a TOML config file (see config.example.toml).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run network capability diagnostics.
    Check {
        /// Probe group to run (default: all).
        target: Option<Target>,
    },
    /// Send an HTTP(S) GET request through WNCL.
    Request {
        /// http:// or https:// URL.
        url: String,
    },
    /// Inspect configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a full diagnostic report.
    Diagnose,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show the effective configuration, secrets redacted.
    Show,
}

#[derive(Clone, Copy, ValueEnum)]
enum Target {
    Proxy,
    Tls,
    Http2,
    Websocket,
    Doh,
}

impl From<Target> for CheckTarget {
    fn from(t: Target) -> Self {
        match t {
            Target::Proxy => CheckTarget::Proxy,
            Target::Tls => CheckTarget::Tls,
            Target::Http2 => CheckTarget::Http2,
            Target::Websocket => CheckTarget::WebSocket,
            Target::Doh => CheckTarget::Doh,
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("wncl: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, WnclError> {
    let config = WnclConfig::load(cli.config.as_deref())?;
    let client = WnclClient::new(config)?;
    match cli.command {
        Command::Check { target } => {
            let target = target.map(CheckTarget::from).unwrap_or(CheckTarget::All);
            Ok(print_checks(&client, target).await)
        }
        Command::Diagnose => Ok(print_checks(&client, CheckTarget::All).await),
        Command::Request { url } => {
            let resp = client.get(&url).await?;
            println!("{} {}", resp.version, resp.status);
            for (k, v) in &resp.headers {
                println!("{k}: {v}");
            }
            println!();
            print!("{}", resp.body_text());
            if !resp.body.ends_with(b"\n") {
                println!();
            }
            Ok(if resp.status < 400 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Config {
            action: ConfigAction::Show,
        } => {
            show_config(&client);
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn print_checks(client: &WnclClient, target: CheckTarget) -> ExitCode {
    println!("WNCL Network Diagnostics");
    println!();
    let results = run_checks(client, target).await;
    let mut failed = false;
    for r in &results {
        println!("[{}] {} - {}", r.status.label(), r.name, r.detail);
        failed |= r.status == CheckStatus::Fail;
    }
    println!();
    println!("{}", summarize(&results));
    // BLOCKED/UNAVAILABLE describe the environment, not a failure
    // of this tool, so they do not fail the command.
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn show_config(client: &WnclClient) {
    let cfg = client.config();
    let proxy = client.proxy();
    println!("[network]");
    println!("proxy_from_env = {}", cfg.network.proxy_from_env);
    match proxy.redacted() {
        Some(url) => println!("proxy = \"{url}\" (redacted)"),
        None => println!("proxy = <none>"),
    }
    println!(
        "connect_timeout_secs = {}",
        cfg.network.connect_timeout_secs
    );
    println!(
        "request_timeout_secs = {}",
        cfg.network.request_timeout_secs
    );
    println!(
        "pool_idle_timeout_secs = {}",
        cfg.network.pool_idle_timeout_secs
    );
    println!("max_retries = {}", cfg.network.max_retries);
    println!();
    println!("[http]");
    println!("prefer_http2 = {}", cfg.http.prefer_http2);
    println!("user_agent = \"{}\"", cfg.http.user_agent);
    println!("max_body_bytes = {}", cfg.http.max_body_bytes);
    println!();
    println!("[websocket]");
    println!("enabled = {}", cfg.websocket.enabled);
    println!(
        "heartbeat_interval_secs = {}",
        cfg.websocket.heartbeat_interval_secs
    );
    println!("reconnect = {}", cfg.websocket.reconnect);
    println!(
        "max_reconnect_attempts = {}",
        cfg.websocket.max_reconnect_attempts
    );
    println!();
    println!("[doh]");
    println!("enabled = {}", cfg.doh.enabled);
    println!(
        "endpoint = \"{}\"",
        wncl_core::proxy::redact_url(&cfg.doh.endpoint)
    );
    println!();
    println!("[logging]");
    println!("level = \"{}\"", cfg.logging.level);
}
