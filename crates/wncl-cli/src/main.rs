mod discovery;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use wncl_core::diagnostics::{
    CheckResult, CheckStatus, CheckTarget, render_report, run_checks, summarize,
};
use wncl_core::proxy::redact_text;
use wncl_core::{Method, WnclClient, WnclError, WnclRequest};

use discovery::ConfigSource;

/// Exit code contract (also documented in `--help` and
/// docs/ARCHITECTURE.md; scripts may rely on these):
/// 0 = success, 1 = a check failed / HTTP status >= 400 / transport
/// failure, 2 = usage or configuration error.
const EXIT_OK: u8 = 0;
const EXIT_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;

const LONG_ABOUT: &str = "\
WNCL: Web-only Network Compatibility Layer.

Environment variables:
  HTTPS_PROXY / https_proxy   proxy for https:// URLs
  HTTP_PROXY / http_proxy     proxy for http:// URLs
  ALL_PROXY / all_proxy       fallback proxy for both schemes
  NO_PROXY / no_proxy         hosts that bypass the proxy
  WNCL_CONFIG                 config file path (overridden by --config)
  WNCL_LOG                    log filter, overrides logging.level
                              (e.g. WNCL_LOG=debug)

Proxy variables are honoured unless network.proxy_from_env = false
in the config file. Proxy credentials are never printed; `config
show` and diagnostics redact them.

Config file discovery (first match wins): --config, then
WNCL_CONFIG, then ./wncl.toml, then
$XDG_CONFIG_HOME/wncl/config.toml, then ~/.config/wncl/config.toml,
then built-in defaults. `config show` prints the source it used.

Exit codes: 0 success; 1 a check failed, HTTP status >= 400, or a
transport failure; 2 usage or configuration error. BLOCKED and
UNAVAILABLE check results describe the environment, not a failure,
and do not by themselves make the exit code non-zero.";

/// WNCL: Web-only Network Compatibility Layer.
#[derive(Parser)]
#[command(name = "wncl", version, about, long_about = LONG_ABOUT)]
struct Cli {
    /// Path to a TOML config file (see config.example.toml).
    /// Overrides WNCL_CONFIG and config file discovery.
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
        /// Write the redacted report to this path (refuses to overwrite).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Report format for stdout and --output.
        #[arg(long, value_enum, default_value_t = ReportFormat::Md)]
        format: ReportFormat,
    },
    /// Query DNS over HTTPS (WNCL-internal; does not change system DNS).
    Doh {
        /// Domain name to query.
        name: String,
        /// Record type: A, AAAA, CNAME, TXT, MX, NS, SOA, PTR, SRV, CAA.
        #[arg(long = "type", default_value = "A")]
        record_type: String,
    },
    /// Estimate server time from an HTTPS Date header, or from a
    /// JSON time field with --json-url. Not NTP: the printed
    /// uncertainty bounds the estimate.
    Time {
        /// https:// URL whose Date header is sampled.
        #[arg(default_value = "https://example.com/", conflicts_with = "json_url")]
        url: String,
        /// https:// URL returning JSON with a current-clock field.
        #[arg(long = "json-url")]
        json_url: Option<String>,
        /// Dot-separated JSON field path holding the time
        /// (e.g. data.now, items.0.updated_at). Without it,
        /// well-known keys (unixtime, timestamp, datetime, ...) are
        /// detected. The field must be the provider's current
        /// clock; a historical timestamp yields a meaningless offset.
        #[arg(long, requires = "json_url")]
        field: Option<String>,
        /// Encoding of the JSON time field.
        #[arg(long, value_enum, default_value_t = TimeFormat::Auto, requires = "json_url")]
        format: TimeFormat,
        /// Samples to take (1-15, serial); above 1 the median
        /// offset and spread are reported.
        #[arg(long, default_value_t = 1)]
        samples: usize,
    },
    /// Print a shell completion script to stdout.
    Completions {
        /// Shell to generate completions for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show the effective configuration and its source, secrets redacted.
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

#[derive(Clone, Copy, ValueEnum)]
enum TimeFormat {
    /// Detect: number = Unix seconds/millis by magnitude,
    /// string = RFC 3339 / ISO 8601.
    Auto,
    /// Unix seconds.
    UnixSeconds,
    /// Unix milliseconds.
    UnixMillis,
    /// RFC 3339 string with offset or Z.
    Rfc3339,
}

impl From<TimeFormat> for wncl_core::JsonTimeFormat {
    fn from(f: TimeFormat) -> Self {
        match f {
            TimeFormat::Auto => wncl_core::JsonTimeFormat::Auto,
            TimeFormat::UnixSeconds => wncl_core::JsonTimeFormat::UnixSeconds,
            TimeFormat::UnixMillis => wncl_core::JsonTimeFormat::UnixMillis,
            TimeFormat::Rfc3339 => wncl_core::JsonTimeFormat::Rfc3339,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    /// Human-readable markdown table.
    Md,
    /// Machine-readable JSON.
    Json,
}

#[tokio::main]
async fn main() -> ExitCode {
    // Rust ignores SIGPIPE, turning `wncl config show | head`
    // into a broken-pipe panic. Restore the default Unix
    // behaviour so piping into head/less exits quietly.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // Clap exits 2 on usage errors and 0 on --help/--version,
    // which already matches the exit code contract.
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("wncl: {err}");
            ExitCode::from(exit_code_for_error(&err))
        }
    }
}

fn exit_code_for_error(err: &WnclError) -> u8 {
    match err {
        // The invocation or the configuration is wrong; retrying
        // unchanged cannot help, and scripts should not treat this
        // as a network verdict.
        WnclError::InvalidConfig(_) | WnclError::InvalidUrl(_) => EXIT_USAGE,
        _ => EXIT_FAILED,
    }
}

fn exit_code_for_status(status: u16) -> u8 {
    if status >= 400 { EXIT_FAILED } else { EXIT_OK }
}

fn exit_code_for_checks(results: &[CheckResult]) -> u8 {
    // BLOCKED/UNAVAILABLE describe the environment, not a failure
    // of this tool, so they do not fail the command.
    if results.iter().any(|r| r.status == CheckStatus::Fail) {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

async fn run(cli: Cli) -> Result<u8, WnclError> {
    // Completions must work even with a broken config or proxy
    // environment, so they are served before anything is loaded.
    if let Command::Completions { shell } = cli.command {
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "wncl", &mut std::io::stdout());
        return Ok(EXIT_OK);
    }

    // WNCL_CONFIG is handled inside discovery (not clap's env
    // support) so the source label can tell --config and the
    // environment variable apart.
    let loaded = discovery::load(cli.config.as_deref())?;
    let config = loaded.config;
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
        Command::Diagnose { output, format } => {
            // Refuse to overwrite before probing: a doomed export
            // should not cost a round of network checks.
            if let Some(path) = &output
                && path.exists()
            {
                return Err(WnclError::InvalidConfig(format!(
                    "refusing to overwrite {}",
                    path.display()
                )));
            }
            let results = run_checks(&client, CheckTarget::All).await;
            let report = render_diagnose(&results, &client, &loaded.source, format);
            print!("{report}");
            if let Some(path) = output {
                std::fs::write(&path, &report)
                    .map_err(|e| WnclError::Transport(format!("write {}: {e}", path.display())))?;
                eprintln!("report written to {}", path.display());
            }
            Ok(exit_code_for_checks(&results))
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
            Ok(exit_code_for_status(resp.status))
        }
        Command::Config {
            action: ConfigAction::Show,
        } => {
            show_config(&client, &loaded.source);
            Ok(EXIT_OK)
        }
        Command::Doh { name, record_type } => {
            let record_type = match record_type.to_ascii_uppercase().as_str() {
                "A" => wncl_core::RecordType::A,
                "AAAA" => wncl_core::RecordType::Aaaa,
                "CNAME" => wncl_core::RecordType::Cname,
                "TXT" => wncl_core::RecordType::Txt,
                "MX" => wncl_core::RecordType::Mx,
                "NS" => wncl_core::RecordType::Ns,
                "SOA" => wncl_core::RecordType::Soa,
                "PTR" => wncl_core::RecordType::Ptr,
                "SRV" => wncl_core::RecordType::Srv,
                "CAA" => wncl_core::RecordType::Caa,
                other => {
                    return Err(WnclError::InvalidConfig(format!(
                        "unknown record type {other}"
                    )));
                }
            };
            let doh = wncl_core::DohClient::new(client.clone())?;
            let resp = doh.query(&name, record_type).await?;
            for record in &resp.answers {
                println!(
                    "{} {:?} ttl={} {:?}",
                    record.name, record.record_type, record.ttl, record.data
                );
            }
            if resp.answers.is_empty() {
                println!("no answers (status {})", resp.status);
            }
            Ok(EXIT_OK)
        }
        Command::Time {
            url,
            json_url,
            field,
            format,
            samples,
        } => {
            let time = wncl_core::TimeAdapter::new(client.clone());
            let interval = std::time::Duration::from_millis(500);
            if samples == 1 {
                let sample = match &json_url {
                    Some(json_url) => {
                        let mut source = wncl_core::JsonTimeSource::new(json_url.clone())
                            .with_format(format.into());
                        if let Some(field) = &field {
                            source = source.with_field_path(field.clone());
                        }
                        time.sample_json_with(&source).await?
                    }
                    None => time.sample_date_header(&url).await?,
                };
                println!(
                    "server_unix={:.3} offset_secs={:.3} uncertainty_secs=±{:.3} rtt_ms={:.1} source={}",
                    sample.server_unix_secs,
                    sample.offset_secs,
                    sample.uncertainty_secs,
                    sample.rtt.as_secs_f64() * 1000.0,
                    sample.source
                );
            } else {
                let estimate = match &json_url {
                    Some(json_url) => {
                        let mut source = wncl_core::JsonTimeSource::new(json_url.clone())
                            .with_format(format.into());
                        if let Some(field) = &field {
                            source = source.with_field_path(field.clone());
                        }
                        time.estimate_offset_json(&source, samples, interval)
                            .await?
                    }
                    None => time.estimate_offset(&url, samples, interval).await?,
                };
                println!(
                    "server_unix={:.3} offset_secs={:.3} uncertainty_secs=±{:.3} samples={} spread_secs={:.3} median_rtt_ms={:.1} source={}",
                    estimate.estimated_server_unix_secs(),
                    estimate.offset_secs,
                    estimate.uncertainty_secs,
                    estimate.samples,
                    estimate.spread_secs,
                    estimate.median_rtt.as_secs_f64() * 1000.0,
                    estimate.source
                );
            }
            Ok(EXIT_OK)
        }
        Command::Completions { .. } => unreachable!("handled before config load"),
    }
}

async fn print_checks(client: &WnclClient, target: CheckTarget) -> u8 {
    println!("WNCL Network Diagnostics");
    println!();
    let results = run_checks(client, target).await;
    for r in &results {
        println!("[{}] {} - {}", r.status.label(), r.name, r.detail);
    }
    println!();
    println!("{}", summarize(&results));
    exit_code_for_checks(&results)
}

#[derive(Serialize)]
struct JsonReport {
    tool: &'static str,
    version: &'static str,
    /// Redacted proxy URL, or null when no proxy is configured.
    proxy: Option<String>,
    config_source: String,
    summary: JsonSummary,
    checks: Vec<JsonCheck>,
    note: &'static str,
}

#[derive(Serialize)]
struct JsonSummary {
    passed: usize,
    failed: usize,
    blocked: usize,
    unavailable: usize,
}

#[derive(Serialize)]
struct JsonCheck {
    name: String,
    status: &'static str,
    detail: String,
}

fn render_diagnose(
    results: &[CheckResult],
    client: &WnclClient,
    source: &ConfigSource,
    format: ReportFormat,
) -> String {
    match format {
        ReportFormat::Md => {
            let mut report = render_report(results, client.proxy().redacted().as_deref());
            report.push_str(&format!("Config source: {}\n", source.describe()));
            report
        }
        ReportFormat::Json => {
            let count = |s: CheckStatus| results.iter().filter(|r| r.status == s).count();
            let report = JsonReport {
                tool: "wncl",
                version: env!("CARGO_PKG_VERSION"),
                proxy: client.proxy().redacted(),
                config_source: source.describe(),
                summary: JsonSummary {
                    passed: count(CheckStatus::Pass),
                    failed: count(CheckStatus::Fail),
                    blocked: count(CheckStatus::Blocked),
                    unavailable: count(CheckStatus::Unavailable),
                },
                checks: results
                    .iter()
                    .map(|r| JsonCheck {
                        name: r.name.clone(),
                        status: r.status.label(),
                        // Details can embed error text with URLs;
                        // redact before anything leaves the process.
                        detail: redact_text(&r.detail),
                    })
                    .collect(),
                note: "BLOCKED is an environment policy result, not a software failure.",
            };
            let mut text = serde_json::to_string_pretty(&report)
                .unwrap_or_else(|_| "{\"error\":\"report serialization failed\"}".to_string());
            text.push('\n');
            text
        }
    }
}

fn show_config(client: &WnclClient, source: &ConfigSource) {
    let cfg = client.config();
    let proxy = client.proxy();
    println!("# config source: {}", source.describe());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_contract() {
        assert_eq!(exit_code_for_status(200), 0);
        assert_eq!(exit_code_for_status(399), 0);
        assert_eq!(exit_code_for_status(400), 1);
        assert_eq!(exit_code_for_status(503), 1);
        assert_eq!(
            exit_code_for_error(&WnclError::InvalidConfig("x".into())),
            2
        );
        assert_eq!(exit_code_for_error(&WnclError::InvalidUrl("x".into())), 2);
        assert_eq!(exit_code_for_error(&WnclError::Transport("x".into())), 1);
        assert_eq!(exit_code_for_error(&WnclError::ProxyAuthentication), 1);
    }

    #[test]
    fn blocked_and_unavailable_do_not_fail_checks() {
        let mk = |status| CheckResult {
            name: "x".into(),
            status,
            detail: String::new(),
        };
        assert_eq!(exit_code_for_checks(&[mk(CheckStatus::Pass)]), 0);
        assert_eq!(exit_code_for_checks(&[mk(CheckStatus::Blocked)]), 0);
        assert_eq!(exit_code_for_checks(&[mk(CheckStatus::Unavailable)]), 0);
        assert_eq!(exit_code_for_checks(&[mk(CheckStatus::Fail)]), 1);
    }

    #[test]
    fn help_documents_env_and_exit_codes() {
        for needle in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "WNCL_CONFIG",
            "WNCL_LOG",
            "Exit codes: 0",
            "wncl.toml",
            "XDG_CONFIG_HOME",
        ] {
            assert!(LONG_ABOUT.contains(needle), "help missing {needle}");
        }
    }
}
