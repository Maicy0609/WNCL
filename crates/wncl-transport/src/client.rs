use std::error::Error as _;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

/// HTTP method. Idempotency follows RFC 9110 and drives retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl Method {
    pub fn is_idempotent(&self) -> bool {
        matches!(
            self,
            Method::Get | Method::Head | Method::Put | Method::Delete | Method::Options
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
            Method::Options => "OPTIONS",
        }
    }

    pub fn parse(s: &str) -> Result<Self, WnclError> {
        match s.to_ascii_uppercase().as_str() {
            "GET" => Ok(Method::Get),
            "HEAD" => Ok(Method::Head),
            "POST" => Ok(Method::Post),
            "PUT" => Ok(Method::Put),
            "PATCH" => Ok(Method::Patch),
            "DELETE" => Ok(Method::Delete),
            "OPTIONS" => Ok(Method::Options),
            other => Err(WnclError::InvalidConfig(format!("unknown method {other}"))),
        }
    }
}

/// One HTTP request through the unified client.
#[derive(Clone)]
pub struct WnclRequest {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for WnclRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Headers may carry Authorization; body may carry secrets.
        f.debug_struct("WnclRequest")
            .field("method", &self.method)
            .field("url", &redact_url(&self.url))
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.as_ref().map(|b| b.len()))
            .finish()
    }
}

impl WnclRequest {
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn body(mut self, body: Vec<u8>) -> Self {
        self.body = Some(body);
        self
    }

    pub fn json(mut self, value: &serde_json::Value) -> Self {
        self.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        self.headers
            .push(("content-type".into(), "application/json".into()));
        self.body = Some(value.to_string().into_bytes());
        self
    }
}

/// Cooperative cancellation for in-flight requests.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        loop {
            // Register the waiter before checking the flag, or a
            // cancel landing between check and wait is lost.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Streaming response: headers up front, body chunks over a channel
/// so large downloads never need full buffering. Note: no retries,
/// no body-size cap, and 429 is returned as a response, unlike the
/// buffered request path; the caller owns those policies here.
pub struct WnclStreamResponse {
    pub status: u16,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub chunks: tokio::sync::mpsc::Receiver<Result<Vec<u8>, WnclError>>,
}

impl fmt::Debug for WnclStreamResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WnclStreamResponse")
            .field("status", &self.status)
            .field("version", &self.version)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl WnclResponse {
    pub fn json(&self) -> Result<serde_json::Value, WnclError> {
        serde_json::from_slice(&self.body)
            .map_err(|e| WnclError::Transport(format!("invalid JSON response: {e}")))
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
            match self.send_once(Method::Get, url, headers, None).await {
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
        self.send_once(Method::Post, url, &[], Some(body)).await
    }

    pub async fn get_json(&self, url: &str) -> Result<serde_json::Value, WnclError> {
        let resp = self
            .get_with_headers(url, &[("accept", "application/json")])
            .await?;
        if resp.status >= 400 {
            return Err(WnclError::HttpStatus {
                status: resp.status,
            });
        }
        resp.json()
    }

    pub async fn post_json(
        &self,
        url: &str,
        value: &serde_json::Value,
    ) -> Result<WnclResponse, WnclError> {
        self.request(WnclRequest::new(Method::Post, url).json(value))
            .await
    }

    /// Send an arbitrary request. Retries follow method idempotency:
    /// GET/HEAD/PUT/DELETE/OPTIONS may retry, POST/PATCH never do.
    pub async fn request(&self, req: WnclRequest) -> Result<WnclResponse, WnclError> {
        self.request_cancellable(req, None).await
    }

    pub async fn request_cancellable(
        &self,
        req: WnclRequest,
        cancel: Option<CancelToken>,
    ) -> Result<WnclResponse, WnclError> {
        validate_url(&req.url)?;
        tracing::debug!(
            method = req.method.as_str(),
            url = %redact_url(&req.url),
            "wncl request"
        );
        let idempotent = req.method.is_idempotent();
        let mut attempt = 0;
        loop {
            if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
                return Err(WnclError::Cancelled);
            }
            let send = self.send_request_once(&req);
            let result = match &cancel {
                Some(token) => {
                    tokio::select! {
                        r = send => r,
                        _ = token.cancelled() => {
                            return Err(WnclError::Cancelled);
                        }
                    }
                }
                None => send.await,
            };
            match result {
                Ok(resp) if resp.status >= 500 && idempotent => {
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
                        self.sleep_cancellable(delay, &cancel).await?;
                        attempt += 1;
                    } else {
                        return Ok(resp);
                    }
                }
                Ok(resp) => return Ok(resp),
                Err(err) if self.retry.should_retry(&err, attempt, idempotent) => {
                    let delay = self.retry.delay_for(attempt, &err);
                    self.sleep_cancellable(delay, &cancel).await?;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Send a request whose body arrives chunk by chunk over a
    /// channel, so large uploads never need full buffering. The
    /// producer owns chunking and backpressure: a bounded channel
    /// keeps memory proportional to channel capacity, not body
    /// size. Sending an `Err` chunk aborts the body stream; the
    /// server sees a truncated request.
    ///
    /// No automatic retries, whatever the method: the stream is
    /// consumed once and cannot be replayed. `req.body` must be
    /// `None` — the channel is the body. Callers that know the
    /// total length should set `Content-Length` themselves;
    /// without it the body goes out chunked (HTTP/1.1) or as
    /// DATA frames (HTTP/2).
    pub async fn request_with_body_stream(
        &self,
        req: WnclRequest,
        chunks: tokio::sync::mpsc::Receiver<Result<Vec<u8>, WnclError>>,
        cancel: Option<CancelToken>,
    ) -> Result<WnclResponse, WnclError> {
        validate_url(&req.url)?;
        if req.body.is_some() {
            return Err(WnclError::InvalidConfig(
                "request_with_body_stream takes its body from the channel; \
                 req.body must be None"
                    .into(),
            ));
        }
        if cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
            return Err(WnclError::Cancelled);
        }
        tracing::debug!(
            method = req.method.as_str(),
            url = %redact_url(&req.url),
            "wncl request (streaming body)"
        );
        let stream = futures_util::stream::unfold(chunks, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        let mut builder = self.inner.request(
            reqwest::Method::from_bytes(req.method.as_str().as_bytes())
                .map_err(|e| WnclError::InvalidConfig(e.to_string()))?,
            &req.url,
        );
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        builder = builder.body(reqwest::Body::wrap_stream(stream));
        let send = async {
            let resp = builder.send().await.map_err(map_reqwest_error)?;
            self.read_response(resp).await
        };
        match &cancel {
            Some(token) => {
                tokio::select! {
                    r = send => r,
                    _ = token.cancelled() => Err(WnclError::Cancelled),
                }
            }
            None => send.await,
        }
    }

    async fn sleep_cancellable(
        &self,
        delay: Duration,
        cancel: &Option<CancelToken>,
    ) -> Result<(), WnclError> {
        match cancel {
            Some(token) => {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => Ok(()),
                    _ = token.cancelled() => Err(WnclError::Cancelled),
                }
            }
            None => {
                tokio::time::sleep(delay).await;
                Ok(())
            }
        }
    }

    /// Streaming GET for large bodies. The caller owns chunk
    /// consumption; dropping the receiver stops the transfer.
    pub async fn get_stream(&self, url: &str) -> Result<WnclStreamResponse, WnclError> {
        self.request_stream(WnclRequest::new(Method::Get, url))
            .await
    }

    pub async fn request_stream(&self, req: WnclRequest) -> Result<WnclStreamResponse, WnclError> {
        validate_url(&req.url)?;
        let mut builder = self.inner.request(
            reqwest::Method::from_bytes(req.method.as_str().as_bytes())
                .map_err(|e| WnclError::InvalidConfig(e.to_string()))?,
            &req.url,
        );
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = &req.body {
            builder = builder.body(body.clone());
        }
        let mut resp = builder.send().await.map_err(map_reqwest_error)?;
        let status = resp.status().as_u16();
        if status == 407 {
            return Err(WnclError::ProxyAuthentication);
        }
        let version = format!("{:?}", resp.version());
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, WnclError>>(16);
        tokio::spawn(async move {
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if tx.send(Ok(chunk.to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(map_reqwest_error(e))).await;
                        break;
                    }
                }
            }
        });
        Ok(WnclStreamResponse {
            status,
            version,
            headers,
            chunks: rx,
        })
    }

    /// Open a WebSocket to an approved application message
    /// service, sharing this client's proxy and config. Options
    /// come from the `[websocket]` config section.
    pub async fn connect_websocket(
        &self,
        url: &str,
    ) -> Result<crate::websocket::WnclWebSocket, WnclError> {
        crate::websocket::WnclWebSocket::connect(self, url).await
    }

    pub async fn connect_websocket_with_options(
        &self,
        url: &str,
        options: crate::websocket::WsOptions,
    ) -> Result<crate::websocket::WnclWebSocket, WnclError> {
        crate::websocket::WnclWebSocket::connect_with_options(self, url, options).await
    }

    async fn send_request_once(&self, req: &WnclRequest) -> Result<WnclResponse, WnclError> {
        let headers: Vec<(&str, &str)> = req
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.send_once(req.method, &req.url, &headers, req.body.clone())
            .await
    }

    async fn read_response(&self, mut resp: reqwest::Response) -> Result<WnclResponse, WnclError> {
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

    async fn send_once(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<WnclResponse, WnclError> {
        let mut req = self.inner.request(
            reqwest::Method::from_bytes(method.as_str().as_bytes())
                .map_err(|e| WnclError::InvalidConfig(e.to_string()))?,
            url,
        );
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(bytes) = body {
            req = req.body(bytes);
        }
        let resp = req.send().await.map_err(map_reqwest_error)?;
        self.read_response(resp).await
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

    #[tokio::test]
    async fn body_stream_rejects_buffered_body_without_network() {
        let mut cfg = WnclConfig::default();
        cfg.network.proxy_from_env = false;
        let client = WnclClient::new(cfg).unwrap();
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let req = WnclRequest::new(Method::Post, "https://example.com/upload").body(b"x".to_vec());
        let err = client
            .request_with_body_stream(req, rx, None)
            .await
            .unwrap_err();
        assert!(matches!(err, WnclError::InvalidConfig(_)), "got {err:?}");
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
