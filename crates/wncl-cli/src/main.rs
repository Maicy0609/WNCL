use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use wncl_core::config::WnclConfig;
use wncl_core::diagnostics::{CheckStatus, CheckTarget, render_report, run_checks, summarize};
use wncl_core::{Method, WnclRequest};
use wncl_core::{WnclClient, WnclError};

/// WNCL: Web-only Network Compatibility Layer.
///
/// Environment: HTTPS_PROXY / HTTP_PROXY / ALL_PROXY / NO_PROXY and
/// WNCL_LOG are honoured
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
    /// Send an HTTP(S) request through WNCL.
    Request {
        /// http:// or https:// URL.
        url: String,
        /// HTTP method (GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS).
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
        /// Extra header "Name: value" (repeatable).
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Request body text.
        #[arg(short = 'd', long = "data")]
        data: Option<String>,
    },
    /// Inspect configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print a full diagnostic report, optionally writing it to a file.
    Diagnose {
        /// Write the redacted markdown report to this path.
        #[arg(long)]
        output: Option<PathBuf>,
    },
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
    // Logs go to stderr so stdout stays machine-readable; the level
    // comes from config, WNCL_LOG overrides it.
    // Scope the level to WNCL targets; dependency debug logs can
    // carry headers, so they stay at warn unless WNCL_LOG says more.
    let filter = std::env::var("WNCL_LOG").unwrap_or_else(|_| {
        format!(
            "warn,wncl_core={},wncl={}",
            config.logging.level, config.logging.level
        )
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .try_init();
    let client = WnclClient::new(config)?;
    match cli.command {
        Command::Check { target } => {
            let target = target.map(CheckTarget::from).unwrap_or(CheckTarget::All);
            Ok(print_checks(&client, target).await)
        }
        Command::Diagnose { output } => {
            let results = run_checks(&client, CheckTarget::All).await;
            let report = render_report(&results, client.proxy().redacted().as_deref());
            print!("{report}");
            if let Some(path) = output {
                if path.exists() {
                    return Err(WnclError::InvalidConfig(format!(
                        "refusing to overwrite {}",
                        path.display()
                    )));
                }
                std::fs::write(&path, &report)
                    .map_err(|e| WnclError::Transport(format!("write {}: {e}", path.display())))?;
                eprintln!("report written to {}", path.display());
            }
            Ok(if results.iter().any(|r| r.status == CheckStatus::Fail) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            })
        }
        Command::Request {
            url,
            method,
            headers,
            data,
        } => {
            let mut req = WnclRequest::new(Method::parse(&method)?, url);
            for h in &headers {
                let (k, v) = h.split_once(':').ok_or_else(|| {
                    WnclError::InvalidConfig("bad header, want Name: value".into())
                })?;
                req = req.header(k.trim(), v.trim());
            }
            if let Some(data) = data {
                req = req.body(data.into_bytes());
            }
            let resp = client.request(req).await?;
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
    println!(
        "reconnect_initial_backoff_ms = {}",
        cfg.websocket.reconnect_initial_backoff_ms
    );
    println!(
        "reconnect_max_backoff_ms = {}",
        cfg.websocket.reconnect_max_backoff_ms
    );
    println!("max_message_bytes = {}", cfg.websocket.max_message_bytes);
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
