use std::error::Error as _;
use std::fmt;
use std::time::Duration;

use crate::config::WnclConfig;
use crate::error::WnclError;
use crate::proxy::{ProxySettings, redact_text, redact_url};
use crate::retry::RetryPolicy;

/// Transport-independent response. Public API deliberately does not
/// leak reqwest types, so the transport can change without breaking
/// callers.
#[derive(Debug, Clone)]
pub struct WnclResponse {
    pub status: u16,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl WnclResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_http2(&self) -> bool {
        self.version.starts_with("HTTP/2")
    }
}

/// The unified WNCL client. Adapters share one instance so proxy
/// handling, connection pooling, and error policy stay consistent.
#[derive(Clone)]
pub struct WnclClient {
    inner: reqwest::Client,
    config: WnclConfig,
    proxy: ProxySettings,
    retry: RetryPolicy,
}

impl fmt::Debug for WnclClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Config and proxy Debug impls already redact credentials.
        f.debug_struct("WnclClient")
            .field("config", &self.config)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl WnclClient {
    pub fn new(config: WnclConfig) -> Result<Self, WnclError> {
        config.validate()?;
        let proxy = ProxySettings::resolve(&config);
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(config.network.connect_timeout_secs))
            .timeout(Duration::from_secs(config.network.request_timeout_secs))
            .pool_idle_timeout(Duration::from_secs(config.network.pool_idle_timeout_secs))
            .user_agent(&config.http.user_agent);
        if !config.http.prefer_http2 {
            builder = builder.http1_only();
        }
        // No resolved proxy means direct connections only; disable
        // reqwest's own env lookup so config stays authoritative.
        builder = builder.no_proxy();
        let no_proxy = proxy.no_proxy().and_then(reqwest::NoProxy::from_string);
        if let Some(url) = proxy.http_url() {
            let p = reqwest::Proxy::http(url)
                .map_err(|e| {
                    WnclError::InvalidConfig(format!("proxy URL: {}", redact_text(&e.to_string())))
                })?
                .no_proxy(no_proxy.clone());
            builder = builder.proxy(p);
        }
        if let Some(url) = proxy.https_url() {
            let p = reqwest::Proxy::https(url)
                .map_err(|e| {
                    WnclError::InvalidConfig(format!("proxy URL: {}", redact_text(&e.to_string())))
                })?
                .no_proxy(no_proxy);
            builder = builder.proxy(p);
        }
        let inner = builder
            .build()
            .map_err(|e| WnclError::Transport(e.to_string()))?;
        let retry = RetryPolicy::from_max_retries(config.network.max_retries);
        Ok(Self {
            inner,
            config,
            proxy,
            retry,
        })
    }

    pub fn config(&self) -> &WnclConfig {
        &self.config
    }

    pub fn proxy(&self) -> &ProxySettings {
        &self.proxy
    }

    pub async fn get(&self, url: &str) -> Result<WnclResponse, WnclError> {
        self.get_with_headers(url, &[]).await
    }

    pub async fn get_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<WnclResponse, WnclError> {
        validate_url(url)?;
        let mut attempt = 0;
        loop {
            match self.send_once(url, headers, None).await {
                Ok(resp) if resp.status >= 500 => {
                    // 5xx is retryable for idempotent GET, but the
                    // final response (with body) is still returned
                    // once retries are exhausted.
                    let err = WnclError::HttpStatus {
                        status: resp.status,
                    };
                    if self.retry.should_retry(&err, attempt, true) {
                        let delay = resp
                            .header("retry-after")
                            .and_then(|v| v.parse::<u64>().ok())
                            .map(|secs| {
                                self.retry.delay_for(
                                    attempt,
                                    &WnclError::RateLimited {
                                        retry_after_secs: Some(secs),
                                    },
                                )
                            })
                            .unwrap_or_else(|| self.retry.delay_for(attempt, &err));
                        tokio::time::sleep(delay).await;
                        attempt += 1;
                    } else {
                        return Ok(resp);
                    }
                }
                Ok(resp) => return Ok(resp),
                Err(err) if self.retry.should_retry(&err, attempt, true) => {
                    tokio::time::sleep(self.retry.delay_for(attempt, &err)).await;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// POST is never auto-retried: it may already have executed on
    /// the server before the failure was observed.
    pub async fn post(&self, url: &str, body: Vec<u8>) -> Result<WnclResponse, WnclError> {
        validate_url(url)?;
        self.send_once(url, &[], Some(body)).await
    }

    async fn send_once(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<WnclResponse, WnclError> {
        let mut req = match &body {
            Some(bytes) => self.inner.post(url).body(bytes.clone()),
            None => self.inner.get(url),
        };
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send().await.map_err(map_reqwest_error)?;
        let status = resp.status().as_u16();
        if status == 407 {
            return Err(WnclError::ProxyAuthentication);
        }
        if status == 429 {
            let retry_after_secs = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok());
            return Err(WnclError::RateLimited { retry_after_secs });
        }
        let version = format!("{:?}", resp.version());
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let limit = self.config.http.max_body_bytes;
        let mut body_bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_error)? {
            if body_bytes.len() + chunk.len() > limit {
                return Err(WnclError::BodyTooLarge { limit });
            }
            body_bytes.extend_from_slice(&chunk);
        }
        Ok(WnclResponse {
            status,
            version,
            headers,
            body: body_bytes,
        })
    }
}

fn validate_url(url: &str) -> Result<(), WnclError> {
    let lower = url.to_ascii_lowercase();
    if (lower.starts_with("https://") || lower.starts_with("http://"))
        && url.split("://").nth(1).is_some_and(|rest| !rest.is_empty())
    {
        Ok(())
    } else {
        // WNCL only speaks Web protocols; anything else is a caller
        // bug, not something to tunnel around. The URL is redacted
        // because it may carry credentials.
        Err(WnclError::InvalidUrl(format!(
            "only http/https URLs are supported: {}",
            redact_url(url)
        )))
    }
}

fn map_reqwest_error(e: reqwest::Error) -> WnclError {
    // Classify from the whole source chain: TLS, DNS, and proxy-auth
    // failures all surface as generic connect errors at the top
    // level, and misclassifying proxy auth as retryable could hammer
    // the proxy account.
    let mut chain = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        chain.push_str(": ");
        chain.push_str(&s.to_string());
        src = s.source();
    }
    let lower = chain.to_ascii_lowercase();
    let msg = redact_text(&chain);
    if lower.contains("407") || lower.contains("proxy authentication") {
        WnclError::ProxyAuthentication
    } else if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
    {
        WnclError::TlsError(msg)
    } else if lower.contains("dns") || lower.contains("failed to lookup") {
        WnclError::DnsError(msg)
    } else if e.is_timeout() {
        WnclError::ConnectTimeout(msg)
    } else if e.is_connect() {
        WnclError::ProxyUnavailable(msg)
    } else {
        WnclError::Transport(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_web_urls() {
        assert!(validate_url("https://example.com").is_ok());
        assert!(validate_url("http://example.com").is_ok());
        assert!(matches!(
            validate_url("ssh://git@example.com/repo.git"),
            Err(WnclError::InvalidUrl(_))
        ));
    }

    #[test]
    fn response_helpers() {
        let resp = WnclResponse {
            status: 200,
            version: "HTTP/2.0".into(),
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"ok".to_vec(),
        };
        assert!(resp.is_http2());
        assert_eq!(resp.header("content-type"), Some("text/plain"));
        assert_eq!(resp.body_text(), "ok");
    }
}
