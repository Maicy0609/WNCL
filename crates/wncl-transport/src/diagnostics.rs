use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::WnclClient;
use crate::connect::connect_tunnel;
use crate::error::WnclError;
use crate::proxy::{redact_text, redact_url};

/// Outcome of one diagnostic probe. `Blocked` is an environment
/// policy result, not a software failure, and must not be reported
/// as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Blocked,
    Unavailable,
}

impl CheckStatus {
    pub fn label(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Blocked => "BLOCKED",
            CheckStatus::Unavailable => "UNAVAILABLE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

impl CheckResult {
    pub(crate) fn new(name: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            status,
            detail: detail.into(),
        }
    }
}

/// Which probe group to run; `All` is the full `wncl check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckTarget {
    All,
    Proxy,
    Tls,
    Http2,
    WebSocket,
    Doh,
}

const PROBE_URL: &str = "https://example.com/";

pub async fn run_checks(client: &WnclClient, target: CheckTarget) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let want = |t: CheckTarget| target == CheckTarget::All || target == t;
    let timeout = Duration::from_secs(client.config().network.connect_timeout_secs);

    if want(CheckTarget::Proxy) {
        results.push(check_proxy(client));
    }

    // CONNECT + TLS probes share one tunnel: CONNECT proves the
    // proxy path and its authentication, TLS proves the endpoint.
    if want(CheckTarget::Proxy) || want(CheckTarget::Tls) {
        let (connect_result, tls_result) = check_connect_and_tls(client, timeout).await;
        if want(CheckTarget::Proxy) {
            results.push(connect_result.0);
            results.push(connect_result.1);
        }
        if want(CheckTarget::Tls) {
            results.push(tls_result);
        }
    }

    // One HTTPS probe feeds the HTTPS and HTTP/2 verdicts so the
    // diagnostics stay cheap and rate-limit friendly.
    if want(CheckTarget::Tls) || want(CheckTarget::Http2) || target == CheckTarget::All {
        match client.get(PROBE_URL).await {
            Ok(resp) => {
                if target == CheckTarget::All || want(CheckTarget::Tls) {
                    results.push(CheckResult::new(
                        "HTTPS Request",
                        if resp.status < 400 {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        format!("{} -> {} ({})", PROBE_URL, resp.status, resp.version),
                    ));
                }
                if want(CheckTarget::Http2) {
                    results.push(CheckResult::new(
                        "HTTP/2",
                        if resp.is_http2() {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Unavailable
                        },
                        format!("negotiated {}", resp.version),
                    ));
                }
            }
            Err(err) => {
                if target == CheckTarget::All || want(CheckTarget::Tls) {
                    results.push(CheckResult::new(
                        "HTTPS Request",
                        CheckStatus::Fail,
                        redact_text(&err.to_string()),
                    ));
                }
                if want(CheckTarget::Http2) {
                    results.push(CheckResult::new(
                        "HTTP/2",
                        CheckStatus::Unavailable,
                        "HTTPS probe failed",
                    ));
                }
            }
        }
    }

    if want(CheckTarget::Doh) {
        results.push(check_doh(client).await);
    }

    if want(CheckTarget::WebSocket) {
        results.push(crate::websocket::check_websocket(client).await);
    }

    if target == CheckTarget::All {
        results.push(probe_raw_tcp(timeout).await);
        results.push(probe_raw_udp(timeout).await);
        results.push(probe_icmp());
        results.push(CheckResult::new(
            "HTTP/3",
            CheckStatus::Unavailable,
            "requires UDP/QUIC; not available through Web-only egress",
        ));
    }

    results
}

/// Returns ((CONNECT result, proxy-auth result), TLS result).
async fn check_connect_and_tls(
    client: &WnclClient,
    timeout: Duration,
) -> ((CheckResult, CheckResult), CheckResult) {
    let Some(proxy_url) = client.proxy().https_url().map(str::to_string) else {
        let na =
            |name: &str| CheckResult::new(name, CheckStatus::Unavailable, "no proxy configured");
        return (
            (na("HTTP CONNECT :443"), na("Proxy Authentication")),
            na("TLS"),
        );
    };
    match connect_tunnel(&proxy_url, "example.com", 443, timeout).await {
        Ok(stream) => {
            let connect = CheckResult::new(
                "HTTP CONNECT :443",
                CheckStatus::Pass,
                "tunnel to example.com:443 established",
            );
            let auth = CheckResult::new(
                "Proxy Authentication",
                CheckStatus::Pass,
                if client.proxy().has_credentials() {
                    "credentials accepted (redacted)"
                } else {
                    "no credentials required"
                },
            );
            let tls = tls_handshake(stream, "example.com", timeout).await;
            ((connect, auth), tls)
        }
        Err(WnclError::ProxyAuthentication) => (
            (
                CheckResult::new("HTTP CONNECT :443", CheckStatus::Fail, "proxy returned 407"),
                CheckResult::new(
                    "Proxy Authentication",
                    CheckStatus::Fail,
                    "credentials rejected (407)",
                ),
            ),
            CheckResult::new("TLS", CheckStatus::Unavailable, "CONNECT failed"),
        ),
        Err(err) => (
            (
                CheckResult::new(
                    "HTTP CONNECT :443",
                    CheckStatus::Fail,
                    redact_text(&err.to_string()),
                ),
                CheckResult::new(
                    "Proxy Authentication",
                    CheckStatus::Unavailable,
                    "CONNECT failed before auth verdict",
                ),
            ),
            CheckResult::new("TLS", CheckStatus::Unavailable, "CONNECT failed"),
        ),
    }
}

/// TLS client connector shared by diagnostics and the WSS
/// transport, so both verify certificates exactly the same way.
pub(crate) fn tls_connector() -> tokio_rustls::TlsConnector {
    // System roots first: a Web-only egress proxy may present its
    // own CA installed in the OS store (reqwest verifies the same
    // way via the platform verifier). WebPKI roots are the fallback.
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        roots.roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap_or_else(|_| panic!("aws-lc-rs provider supports default protocol versions"))
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn tls_handshake(
    stream: tokio::net::TcpStream,
    server_name: &str,
    timeout: Duration,
) -> CheckResult {
    let connector = tls_connector();
    let name = match rustls::pki_types::ServerName::try_from(server_name.to_string()) {
        Ok(n) => n,
        Err(e) => return CheckResult::new("TLS", CheckStatus::Fail, e.to_string()),
    };
    match tokio::time::timeout(timeout, connector.connect(name, stream)).await {
        Ok(Ok(tls)) => {
            let version = tls
                .get_ref()
                .1
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "unknown".into());
            CheckResult::new(
                "TLS",
                CheckStatus::Pass,
                format!("handshake ok, {version}, certificate verified"),
            )
        }
        Ok(Err(e)) => CheckResult::new("TLS", CheckStatus::Fail, redact_text(&e.to_string())),
        Err(_) => CheckResult::new("TLS", CheckStatus::Fail, "handshake timed out"),
    }
}

/// Direct TCP to an approved IP, bypassing the proxy. In a fake-IP
/// sandbox connect() can fake-succeed, so the verdict comes from
/// what the peer says: a policy message, reset, or silence means
/// BLOCKED; a real HTTP response means raw TCP actually works.
async fn probe_raw_tcp(timeout: Duration) -> CheckResult {
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect("1.1.1.1:80").await?;
        stream
            .write_all(b"GET / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n")
            .await?;
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await?;
        Ok::<String, std::io::Error>(String::from_utf8_lossy(&buf[..n]).into_owned())
    };
    match tokio::time::timeout(timeout.min(Duration::from_secs(5)), probe).await {
        Ok(Ok(text)) if text.starts_with("HTTP/") => CheckResult::new(
            "Raw TCP",
            CheckStatus::Pass,
            "direct TCP answered HTTP (not blocked here)",
        ),
        Ok(Ok(text)) if text.is_empty() => CheckResult::new(
            "Raw TCP",
            CheckStatus::Blocked,
            "direct connection closed without data (policy)",
        ),
        Ok(Ok(text)) => CheckResult::new(
            "Raw TCP",
            CheckStatus::Blocked,
            format!(
                "intercepted: {}",
                redact_text(text.lines().next().unwrap_or_default())
                    .chars()
                    .take(120)
                    .collect::<String>()
            ),
        ),
        Ok(Err(e)) => CheckResult::new(
            "Raw TCP",
            CheckStatus::Blocked,
            format!("direct TCP failed: {}", redact_text(&e.to_string())),
        ),
        Err(_) => CheckResult::new(
            "Raw TCP",
            CheckStatus::Blocked,
            "direct TCP timed out (blocked or unreachable)",
        ),
    }
}

async fn probe_raw_udp(timeout: Duration) -> CheckResult {
    let probe = async {
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect("1.1.1.1:53").await?;
        // Minimal DNS query for example.com A.
        let query: [u8; 29] = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        socket.send(&query).await?;
        let mut buf = [0u8; 512];
        let n = socket.recv(&mut buf).await?;
        // A real DNS answer has our ID and the QR (response) bit;
        // an interceptor echoing the query has neither verdict.
        let valid = n >= 12 && buf[0] == 0x12 && buf[1] == 0x34 && buf[2] & 0x80 != 0;
        Ok::<(usize, bool), std::io::Error>((n, valid))
    };
    match tokio::time::timeout(timeout.min(Duration::from_secs(5)), probe).await {
        Ok(Ok((n, true))) => CheckResult::new(
            "Raw UDP",
            CheckStatus::Pass,
            format!(
                "direct UDP DNS answered {n} bytes (may be interceptor; does not prove general UDP)"
            ),
        ),
        Ok(Ok((n, false))) => CheckResult::new(
            "Raw UDP",
            CheckStatus::Blocked,
            format!("intercepted: {n} bytes, not a DNS answer"),
        ),
        Ok(Err(e)) => CheckResult::new(
            "Raw UDP",
            CheckStatus::Blocked,
            format!("direct UDP failed: {}", redact_text(&e.to_string())),
        ),
        Err(_) => CheckResult::new(
            "Raw UDP",
            CheckStatus::Blocked,
            "direct UDP timed out (blocked or unreachable)",
        ),
    }
}

fn probe_icmp() -> CheckResult {
    // Raw ICMP needs privileges WNCL does not request; report the
    // environment verdict without pretending to have probed.
    CheckResult::new(
        "ICMP",
        CheckStatus::Unavailable,
        "no raw-socket privilege; not probed",
    )
}

/// Render a redacted markdown diagnostic report for `wncl diagnose`.
pub fn render_report(results: &[CheckResult], proxy_redacted: Option<&str>) -> String {
    let mut out = String::from("# WNCL Diagnostic Report\n\n");
    if let Some(proxy) = proxy_redacted {
        out.push_str(&format!("Proxy: `{proxy}` (redacted)\n\n"));
    }
    out.push_str("| Check | Status | Detail |\n|---|---|---|\n");
    for r in results {
        out.push_str(&format!(
            "| {} | {} | {} |\n",
            r.name,
            r.status.label(),
            redact_text(&r.detail).replace('|', "\\|")
        ));
    }
    out.push_str(&format!("\n{}\n", summarize(results)));
    out.push_str("\nBLOCKED is an environment policy result, not a software failure.\n");
    out
}

fn check_proxy(client: &WnclClient) -> CheckResult {
    let proxy = client.proxy();
    match proxy.redacted() {
        Some(url) => CheckResult::new(
            "HTTP Proxy",
            CheckStatus::Pass,
            format!(
                "{url} (from {}, credentials {})",
                if proxy.from_env() {
                    "environment"
                } else {
                    "config"
                },
                if proxy.has_credentials() {
                    "present, redacted"
                } else {
                    "none"
                }
            ),
        ),
        None => CheckResult::new(
            "HTTP Proxy",
            CheckStatus::Unavailable,
            "no proxy configured; direct connections only",
        ),
    }
}

async fn check_doh(client: &WnclClient) -> CheckResult {
    let cfg = client.config();
    if !cfg.doh.enabled {
        return CheckResult::new("DoH Query", CheckStatus::Unavailable, "disabled in config");
    }
    // Transport-level probe only: the full DoH adapter lives in
    // wncl-adapters (which depends on this crate, not vice versa),
    // so diagnostics verify the endpoint with a plain JSON query
    // and check the answer shape instead of trusting HTTP 200.
    let sep = if cfg.doh.endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!("{}{sep}name=example.com&type=A", cfg.doh.endpoint);
    match client
        .get_with_headers(&url, &[("accept", "application/dns-json")])
        .await
    {
        Ok(resp) if resp.status == 200 => {
            let answers: Vec<String> = resp
                .json()
                .ok()
                .and_then(|v| v.get("Answer").and_then(|a| a.as_array()).cloned())
                .unwrap_or_default()
                .iter()
                .filter(|a| a.get("type").and_then(|t| t.as_u64()) == Some(1))
                .filter_map(|a| a.get("data").and_then(|d| d.as_str()))
                .filter(|d| d.parse::<std::net::Ipv4Addr>().is_ok())
                .map(str::to_string)
                .collect();
            let status_ok = resp
                .json()
                .ok()
                .and_then(|v| v.get("Status").and_then(|x| x.as_u64()))
                == Some(0);
            if answers.is_empty() || !status_ok {
                CheckResult::new(
                    "DoH Query",
                    CheckStatus::Fail,
                    format!(
                        "{} answered with no A records",
                        redact_url(&cfg.doh.endpoint)
                    ),
                )
            } else {
                CheckResult::new(
                    "DoH Query",
                    CheckStatus::Pass,
                    format!(
                        "{} answered example.com A: {}",
                        redact_url(&cfg.doh.endpoint),
                        answers.join(", ")
                    ),
                )
            }
        }
        Ok(resp) => CheckResult::new(
            "DoH Query",
            CheckStatus::Fail,
            format!("endpoint answered {}", resp.status),
        ),
        Err(err) => CheckResult::new(
            "DoH Query",
            CheckStatus::Fail,
            redact_text(&err.to_string()),
        ),
    }
}

pub fn summarize(results: &[CheckResult]) -> String {
    let count = |s: CheckStatus| results.iter().filter(|r| r.status == s).count();
    format!(
        "Summary: {} passed, {} failed, {} blocked, {} unavailable",
        count(CheckStatus::Pass),
        count(CheckStatus::Fail),
        count(CheckStatus::Blocked),
        count(CheckStatus::Unavailable),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_counts() {
        let results = vec![
            CheckResult::new("a", CheckStatus::Pass, ""),
            CheckResult::new("b", CheckStatus::Blocked, ""),
            CheckResult::new("c", CheckStatus::Unavailable, ""),
        ];
        assert_eq!(
            summarize(&results),
            "Summary: 1 passed, 0 failed, 1 blocked, 1 unavailable"
        );
    }
}
