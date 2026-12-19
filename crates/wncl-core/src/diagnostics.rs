use crate::client::WnclClient;
use crate::proxy::redact_url;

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
    fn new(name: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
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

    if want(CheckTarget::Proxy) {
        results.push(check_proxy(client));
    }

    // One HTTPS probe feeds the TLS and HTTP/2 verdicts so the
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
                results.push(CheckResult::new(
                    "HTTPS Request",
                    CheckStatus::Fail,
                    err.to_string(),
                ));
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
        // Stage 3 work: WSS needs the CONNECT tunnel layer first.
        results.push(CheckResult::new(
            "WebSocket Upgrade",
            CheckStatus::Unavailable,
            "not implemented yet (stage 3)",
        ));
    }

    if target == CheckTarget::All {
        // Policy-blocked transports are reported, not probed: raw
        // socket probes in a fake-IP sandbox give misleading results.
        for name in ["Raw TCP", "Raw UDP", "ICMP"] {
            results.push(CheckResult::new(
                name,
                CheckStatus::Blocked,
                "environment policy (Web-only egress)",
            ));
        }
        results.push(CheckResult::new(
            "HTTP/3",
            CheckStatus::Unavailable,
            "requires UDP, which the environment blocks",
        ));
    }

    results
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
    let url = format!("{}?name=example.com&type=A", cfg.doh.endpoint);
    match client
        .get_with_headers(&url, &[("accept", "application/dns-json")])
        .await
    {
        Ok(resp) if resp.status == 200 => CheckResult::new(
            "DoH Query",
            CheckStatus::Pass,
            format!("{} answered 200", redact_url(&cfg.doh.endpoint)),
        ),
        Ok(resp) => CheckResult::new(
            "DoH Query",
            CheckStatus::Fail,
            format!("endpoint answered {}", resp.status),
        ),
        Err(err) => CheckResult::new("DoH Query", CheckStatus::Fail, err.to_string()),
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
