//! WebSocket/WSS transport (stage 3 / M6).
//!
//! tokio-tungstenite has no HTTP-proxy support, so WNCL owns the
//! connection layer: CONNECT tunnel through the environment proxy
//! (or a direct connection when no proxy applies), TLS with system
//! roots for `wss://`, then the WebSocket upgrade via
//! `client_async`. Public types are WNCL's own; no
//! tokio-tungstenite type leaks into the API.
//!
//! Boundary (README capability table): WSS is for already-approved
//! application message services. This module is a message client,
//! not an arbitrary TCP/UDP forwarding channel.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::{CapacityError, Error as WsError};
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Message, WebSocketConfig};

use crate::client::WnclClient;
use crate::config::WnclConfig;
use crate::connect::connect_tunnel;
use crate::diagnostics::{CheckResult, CheckStatus, tls_connector};
use crate::error::WnclError;
use crate::proxy::{redact_text, redact_url};

/// One WebSocket message, in WNCL's own terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<WsClose>),
}

/// Close code and reason from a close frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsClose {
    pub code: u16,
    pub reason: String,
}

/// Reconnect policy. Reconnect only ever happens when a policy is
/// explicitly supplied (here or via `websocket.reconnect = true` in
/// config): silently re-establishing a session can duplicate
/// application messages, so it is never the silent default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// Exponential backoff for retry `attempt` (0-based), capped.
    pub fn delay_for(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Per-connection WebSocket options.
#[derive(Clone)]
pub struct WsOptions {
    /// Heartbeat ping interval; `None` disables the heartbeat.
    /// The heartbeat is driven from `recv()`: a caller that never
    /// receives never pings (use `ping()` explicitly instead).
    pub heartbeat_interval: Option<Duration>,
    /// How long to wait for a pong before declaring the
    /// connection dead.
    pub pong_timeout: Duration,
    /// `None` (the default) means no automatic reconnect.
    pub reconnect: Option<ReconnectPolicy>,
    /// Hard cap on one message, both directions.
    pub max_message_bytes: usize,
    /// Budget for each connection stage (tunnel, TLS, upgrade).
    pub connect_timeout: Duration,
    /// Extra upgrade-request headers (e.g. Authorization). Values
    /// are credentials: they never appear in `Debug` or logs.
    pub headers: Vec<(String, String)>,
}

impl Default for WsOptions {
    fn default() -> Self {
        Self {
            heartbeat_interval: Some(Duration::from_secs(30)),
            pong_timeout: Duration::from_secs(10),
            reconnect: None,
            max_message_bytes: 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            headers: Vec::new(),
        }
    }
}

impl fmt::Debug for WsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsOptions")
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("pong_timeout", &self.pong_timeout)
            .field("reconnect", &self.reconnect)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl WsOptions {
    /// Options derived from the `[websocket]` / `[network]` config.
    pub fn from_config(config: &WnclConfig) -> Self {
        let ws = &config.websocket;
        Self {
            heartbeat_interval: (ws.heartbeat_interval_secs > 0)
                .then(|| Duration::from_secs(ws.heartbeat_interval_secs)),
            reconnect: ws.reconnect.then_some(ReconnectPolicy {
                max_attempts: ws.max_reconnect_attempts,
                initial_backoff: Duration::from_millis(ws.reconnect_initial_backoff_ms),
                max_backoff: Duration::from_millis(ws.reconnect_max_backoff_ms),
            }),
            max_message_bytes: ws.max_message_bytes,
            connect_timeout: Duration::from_secs(config.network.connect_timeout_secs),
            ..Self::default()
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn validate(&self) -> Result<(), WnclError> {
        let bad = |msg: &str| WnclError::InvalidConfig(msg.to_string());
        if self.max_message_bytes == 0 || self.max_message_bytes > 64 * 1024 * 1024 {
            return Err(bad(
                "websocket max_message_bytes must be within 1..=67108864",
            ));
        }
        if self.connect_timeout.is_zero() || self.pong_timeout.is_zero() {
            return Err(bad("websocket timeouts must be non-zero"));
        }
        if self.heartbeat_interval.is_some_and(|d| d.is_zero()) {
            return Err(bad("websocket heartbeat_interval must be non-zero"));
        }
        if let Some(policy) = &self.reconnect
            && (policy.max_attempts > 20 || policy.initial_backoff > policy.max_backoff)
        {
            return Err(bad(
                "websocket reconnect policy: attempts <= 20 and initial <= max backoff",
            ));
        }
        for (name, value) in &self.headers {
            validate_header(name, value)?;
        }
        Ok(())
    }
}

fn validate_header(name: &str, value: &str) -> Result<(), WnclError> {
    // Handshake-owned headers must not be overridden, and CR/LF in
    // either part would smuggle extra headers into the upgrade.
    let lower = name.to_ascii_lowercase();
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token
        || matches!(lower.as_str(), "host" | "connection" | "upgrade")
        || lower.starts_with("sec-websocket-")
        || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(WnclError::InvalidConfig(format!(
            "invalid websocket header: {name}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ParsedWsUrl {
    secure: bool,
    host: String,
    port: u16,
}

fn parse_ws_url(url: &str) -> Result<ParsedWsUrl, WnclError> {
    let invalid = |why: &str| WnclError::InvalidUrl(format!("{why}: {}", redact_url(url)));
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(invalid("whitespace/control in websocket URL"));
    }
    let (secure, rest) = if let Some(rest) = strip_scheme(url, "wss") {
        (true, rest)
    } else if let Some(rest) = strip_scheme(url, "ws") {
        (false, rest)
    } else {
        // WNCL only speaks Web protocols; anything else is a caller
        // bug, not something to tunnel around.
        return Err(invalid("only ws:// and wss:// URLs are supported"));
    };
    if rest.contains('#') {
        return Err(invalid("fragment not allowed in websocket URL"));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.contains('@') {
        // Credentials belong in an Authorization header, not in a
        // URL that ends up in logs and diagnostics.
        return Err(invalid("userinfo not allowed in websocket URL"));
    }
    let (host, port) = if let Some(end) = authority.strip_prefix('[').and_then(|r| r.find(']')) {
        let host = &authority[1..=end];
        let port = match &authority[end + 2..] {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or_else(|| invalid("bad port in websocket URL"))?,
            ),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                Some(
                    p.parse::<u16>()
                        .map_err(|_| invalid("bad port in websocket URL"))?,
                ),
            ),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(invalid("bad host in websocket URL"));
    }
    Ok(ParsedWsUrl {
        secure,
        host,
        port: port.unwrap_or(if secure { 443 } else { 80 }),
    })
}

fn strip_scheme<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    let (head, rest) = url.split_once("://")?;
    head.eq_ignore_ascii_case(scheme).then_some(rest)
}

/// Whether `host` must bypass the proxy: loopback always does, plus
/// `NO_PROXY` entries (exact host or domain suffix, `*` for all).
fn bypass_proxy(host: &str, no_proxy: Option<&str>) -> bool {
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host == "::1" || host.starts_with("127.") {
        return true;
    }
    let Some(list) = no_proxy else { return false };
    list.split(',').map(str::trim).any(|entry| {
        if entry == "*" {
            return true;
        }
        // Entries may carry a port; host matching ignores it.
        let entry = match entry.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => entry,
        };
        let entry = entry.trim_start_matches('.').to_ascii_lowercase();
        !entry.is_empty() && (host == entry || host.ends_with(&format!(".{entry}")))
    })
}

/// Which path a connection to `host` would take, for diagnostics.
fn connection_path(client: &WnclClient, parsed: &ParsedWsUrl) -> &'static str {
    if bypass_proxy(&parsed.host, client.proxy().no_proxy()) {
        "direct (no_proxy/loopback)"
    } else if client.proxy().is_configured() {
        "CONNECT tunnel via proxy"
    } else {
        "direct (no proxy configured)"
    }
}

/// Plain or TLS stream, so one WebSocket type covers ws and wss.
enum EitherStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for EitherStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            EitherStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            EitherStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for EitherStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            EitherStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            EitherStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            EitherStream::Plain(s) => Pin::new(s).poll_flush(cx),
            EitherStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            EitherStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            EitherStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

type WsStream = WebSocketStream<EitherStream>;

fn map_ws_error(err: WsError, max_message_bytes: usize) -> WnclError {
    match err {
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            WnclError::WebSocketClosed("connection closed".into())
        }
        WsError::Capacity(CapacityError::MessageTooLong { max_size, .. }) => {
            WnclError::BodyTooLarge { limit: max_size }
        }
        WsError::Capacity(_) => WnclError::BodyTooLarge {
            limit: max_message_bytes,
        },
        WsError::Http(resp) => WnclError::HttpStatus {
            status: resp.status().as_u16(),
        },
        WsError::Tls(e) => WnclError::TlsError(redact_text(&e.to_string())),
        other => WnclError::Transport(redact_text(&other.to_string())),
    }
}

/// Establish one connection: tunnel/direct, TLS if wss, upgrade.
async fn establish(
    client: &WnclClient,
    url: &str,
    parsed: &ParsedWsUrl,
    options: &WsOptions,
) -> Result<WsStream, WnclError> {
    let timeout = options.connect_timeout;
    let proxy_url = if bypass_proxy(&parsed.host, client.proxy().no_proxy()) {
        None
    } else if parsed.secure {
        client
            .proxy()
            .https_url()
            .or_else(|| client.proxy().http_url())
    } else {
        client
            .proxy()
            .http_url()
            .or_else(|| client.proxy().https_url())
    };
    tracing::debug!(
        url = %redact_url(url),
        path = connection_path(client, parsed),
        "wncl websocket connect"
    );
    // Note connect_tunnel's buffered-bytes limitation: if the proxy
    // ever sends tunnel bytes together with the CONNECT response it
    // fails loudly instead of corrupting the stream (see
    // connect.rs); for TLS-first peers that cannot happen, since
    // the server speaks only after our ClientHello.
    let tcp = match proxy_url {
        Some(proxy) => connect_tunnel(proxy, &parsed.host, parsed.port, timeout).await?,
        None => tokio::time::timeout(
            timeout,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| WnclError::ConnectTimeout(format!("tcp connect {}", parsed.host)))?
        .map_err(|e| WnclError::Transport(redact_text(&e.to_string())))?,
    };
    let stream = if parsed.secure {
        let name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
            .map_err(|e| WnclError::TlsError(e.to_string()))?;
        let tls = tokio::time::timeout(timeout, tls_connector().connect(name, tcp))
            .await
            .map_err(|_| WnclError::ConnectTimeout("TLS handshake".into()))?
            .map_err(|e| WnclError::TlsError(redact_text(&e.to_string())))?;
        EitherStream::Tls(Box::new(tls))
    } else {
        EitherStream::Plain(tcp)
    };
    let mut request = url
        .into_client_request()
        .map_err(|e| map_ws_error(e, options.max_message_bytes))?;
    for (name, value) in &options.headers {
        let name = tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| WnclError::InvalidConfig(format!("invalid websocket header: {name}")))?;
        let value = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(value)
            .map_err(|_| WnclError::InvalidConfig("invalid websocket header value".into()))?;
        request.headers_mut().insert(name, value);
    }
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(options.max_message_bytes);
    config.max_frame_size = Some(options.max_message_bytes);
    let (ws, _response) = tokio::time::timeout(
        timeout,
        tokio_tungstenite::client_async_with_config(request, stream, Some(config)),
    )
    .await
    .map_err(|_| WnclError::ConnectTimeout("websocket upgrade".into()))?
    .map_err(|e| map_ws_error(e, options.max_message_bytes))?;
    Ok(ws)
}

/// A WebSocket client for one approved application message service.
///
/// Sends are never silently replayed: if a send fails mid-flight
/// the error is returned and the connection is marked lost. With an
/// explicitly enabled reconnect policy the *next* operation (or a
/// `recv()` already waiting) re-establishes the session first.
pub struct WnclWebSocket {
    client: WnclClient,
    url: String,
    parsed: ParsedWsUrl,
    options: WsOptions,
    stream: Option<WsStream>,
    /// Terminal: explicit close or a graceful peer close frame.
    /// A terminal socket never reconnects.
    closed: bool,
    next_id: u64,
    /// Messages buffered while waiting for a request/response
    /// match; `recv()` drains these first.
    pending: VecDeque<WsMessage>,
    next_ping: Option<Instant>,
    awaiting_pong_since: Option<Instant>,
}

impl fmt::Debug for WnclWebSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WnclWebSocket")
            .field("url", &redact_url(&self.url))
            .field("connected", &self.stream.is_some())
            .field("closed", &self.closed)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl WnclWebSocket {
    /// Connect with options from the client's `[websocket]` config.
    pub async fn connect(client: &WnclClient, url: &str) -> Result<Self, WnclError> {
        let options = WsOptions::from_config(client.config());
        Self::connect_with_options(client, url, options).await
    }

    pub async fn connect_with_options(
        client: &WnclClient,
        url: &str,
        options: WsOptions,
    ) -> Result<Self, WnclError> {
        if !client.config().websocket.enabled {
            return Err(WnclError::InvalidConfig(
                "websocket disabled in config".into(),
            ));
        }
        options.validate()?;
        let parsed = parse_ws_url(url)?;
        let stream = establish(client, url, &parsed, &options).await?;
        Ok(Self {
            client: client.clone(),
            url: url.to_string(),
            parsed,
            next_ping: options.heartbeat_interval.map(|d| Instant::now() + d),
            options,
            stream: Some(stream),
            closed: false,
            next_id: 1,
            pending: VecDeque::new(),
            awaiting_pong_since: None,
        })
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Next message ID for request/response correlation.
    pub fn next_message_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    pub async fn send_text(&mut self, text: &str) -> Result<(), WnclError> {
        self.check_size(text.len())?;
        self.send_wire(Message::Text(text.into())).await
    }

    pub async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), WnclError> {
        self.check_size(data.len())?;
        self.send_wire(Message::Binary(data.into())).await
    }

    pub async fn send_message(&mut self, message: WsMessage) -> Result<(), WnclError> {
        match message {
            WsMessage::Text(text) => self.send_text(&text).await,
            WsMessage::Binary(data) => self.send_binary(data).await,
            WsMessage::Ping(payload) => self.ping(payload).await,
            WsMessage::Pong(payload) => {
                check_control_size(&payload)?;
                self.send_wire(Message::Pong(payload.into())).await
            }
            WsMessage::Close(frame) => match frame {
                Some(frame) => self.close_with(frame.code, &frame.reason).await,
                None => self.close().await,
            },
        }
    }

    /// Send a ping and arm the pong deadline.
    pub async fn ping(&mut self, payload: Vec<u8>) -> Result<(), WnclError> {
        check_control_size(&payload)?;
        self.send_wire(Message::Ping(payload.into())).await?;
        if self.awaiting_pong_since.is_none() {
            self.awaiting_pong_since = Some(Instant::now());
        }
        Ok(())
    }

    fn check_size(&self, len: usize) -> Result<(), WnclError> {
        if len > self.options.max_message_bytes {
            Err(WnclError::BodyTooLarge {
                limit: self.options.max_message_bytes,
            })
        } else {
            Ok(())
        }
    }

    async fn send_wire(&mut self, message: Message) -> Result<(), WnclError> {
        self.ensure_connected().await?;
        let limit = self.options.max_message_bytes;
        let stream = self.stream.as_mut().expect("ensure_connected");
        match stream.send(message).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // The message may or may not have reached the
                // peer; never replay it silently.
                self.mark_lost();
                Err(map_ws_error(e, limit))
            }
        }
    }

    /// Receive the next message. Incoming pings are answered with
    /// a pong automatically and also returned. With reconnect
    /// explicitly enabled, a lost connection is re-established
    /// (bounded attempts, exponential backoff) and receiving
    /// continues; a graceful close frame is returned as
    /// `WsMessage::Close` and never reconnects.
    pub async fn recv(&mut self) -> Result<WsMessage, WnclError> {
        if let Some(message) = self.pending.pop_front() {
            return Ok(message);
        }
        self.recv_wire().await
    }

    async fn recv_wire(&mut self) -> Result<WsMessage, WnclError> {
        loop {
            self.ensure_connected().await?;
            let deadline = [
                self.next_ping,
                self.awaiting_pong_since
                    .map(|since| since + self.options.pong_timeout),
            ]
            .into_iter()
            .flatten()
            .min();
            enum Event {
                Message(Option<Result<Message, WsError>>),
                Wake,
            }
            let event = {
                let stream = self.stream.as_mut().expect("ensure_connected");
                match deadline {
                    Some(at) => tokio::select! {
                        message = stream.next() => Event::Message(message),
                        _ = tokio::time::sleep_until(at) => Event::Wake,
                    },
                    None => Event::Message(stream.next().await),
                }
            };
            match event {
                Event::Wake => {
                    let pong_expired = self
                        .awaiting_pong_since
                        .is_some_and(|since| since + self.options.pong_timeout <= Instant::now());
                    if pong_expired {
                        self.mark_lost();
                        let err = WnclError::WebSocketClosed(
                            "pong timeout; connection declared dead".into(),
                        );
                        if self.try_reconnect().await? {
                            continue;
                        }
                        return Err(err);
                    }
                    // Heartbeat due. A failed ping send is a lost
                    // connection, handled like any other loss.
                    if let Err(err) = self.ping(b"wncl".to_vec()).await {
                        if self.try_reconnect().await? {
                            continue;
                        }
                        return Err(err);
                    }
                    self.next_ping = self.options.heartbeat_interval.map(|d| Instant::now() + d);
                }
                Event::Message(None) => {
                    self.mark_lost();
                    let err = WnclError::WebSocketClosed("connection closed by peer".into());
                    if self.try_reconnect().await? {
                        continue;
                    }
                    return Err(err);
                }
                Event::Message(Some(Err(e))) => {
                    let err = map_ws_error(e, self.options.max_message_bytes);
                    self.mark_lost();
                    if reconnectable(&err) && self.try_reconnect().await? {
                        continue;
                    }
                    return Err(err);
                }
                Event::Message(Some(Ok(message))) => match message {
                    Message::Text(text) => {
                        let text = text.to_string();
                        self.check_size(text.len())?;
                        return Ok(WsMessage::Text(text));
                    }
                    Message::Binary(data) => {
                        let data = data.to_vec();
                        self.check_size(data.len())?;
                        return Ok(WsMessage::Binary(data));
                    }
                    Message::Ping(payload) => {
                        let payload = payload.to_vec();
                        // Protocol requires a pong with the same
                        // payload; answer before surfacing the ping.
                        self.send_wire(Message::Pong(payload.clone().into()))
                            .await?;
                        return Ok(WsMessage::Ping(payload));
                    }
                    Message::Pong(payload) => {
                        self.awaiting_pong_since = None;
                        return Ok(WsMessage::Pong(payload.to_vec()));
                    }
                    Message::Close(frame) => {
                        // Graceful close: flush our automatic close
                        // reply, then this socket is terminal.
                        if let Some(stream) = self.stream.as_mut() {
                            let _ = stream.flush().await;
                        }
                        self.stream = None;
                        self.closed = true;
                        return Ok(WsMessage::Close(frame.map(|f| WsClose {
                            code: f.code.into(),
                            reason: f.reason.to_string(),
                        })));
                    }
                    // Raw frames are never yielded by the reader.
                    Message::Frame(_) => continue,
                },
            }
        }
    }

    /// Request/response helper over a JSON envelope
    /// (`{"id":N,"payload":"..."}`): assigns the next message ID,
    /// sends, and waits for the envelope with the same ID.
    /// Unrelated messages arriving meanwhile are buffered for
    /// `recv()`, not dropped. Only works with peers that speak
    /// this envelope (see `encode_envelope`/`decode_envelope`).
    pub async fn request_text(
        &mut self,
        payload: &str,
        timeout: Duration,
    ) -> Result<(u64, String), WnclError> {
        let id = self.next_message_id();
        self.send_text(&encode_envelope(id, payload)).await?;
        let deadline = Instant::now() + timeout;
        // A matching reply may already be buffered from an earlier
        // wait that timed out on a different ID.
        if let Some(pos) = self.pending.iter().position(|m| {
            matches!(m, WsMessage::Text(t) if decode_envelope(t).is_some_and(|(mid, _)| mid == id))
        }) {
            let message = self.pending.remove(pos).expect("position");
            if let WsMessage::Text(text) = message {
                let (_, payload) = decode_envelope(&text).expect("matched above");
                return Ok((id, payload));
            }
            unreachable!("matched text envelope");
        }
        loop {
            let message = tokio::time::timeout_at(deadline, self.recv_wire())
                .await
                .map_err(|_| WnclError::Transport(format!("websocket request {id} timed out")))??;
            match &message {
                WsMessage::Text(text) => {
                    if let Some((mid, payload)) = decode_envelope(text)
                        && mid == id
                    {
                        return Ok((id, payload));
                    }
                    self.pending.push_back(message);
                }
                WsMessage::Close(_) => {
                    return Err(WnclError::WebSocketClosed(
                        "closed while waiting for response".into(),
                    ));
                }
                _ => self.pending.push_back(message),
            }
        }
    }

    /// Graceful close handshake (code 1000), waiting briefly for
    /// the peer's close reply. Idempotent; never reconnects after.
    pub async fn close(&mut self) -> Result<(), WnclError> {
        self.close_with(1000, "").await
    }

    pub async fn close_with(&mut self, code: u16, reason: &str) -> Result<(), WnclError> {
        if !(1000..=4999).contains(&code) || matches!(code, 1004 | 1005 | 1006 | 1015) {
            return Err(WnclError::InvalidConfig(format!(
                "invalid websocket close code {code}"
            )));
        }
        if reason.len() > 123 {
            return Err(WnclError::InvalidConfig(
                "websocket close reason too long".into(),
            ));
        }
        self.closed = true;
        let Some(stream) = self.stream.as_mut() else {
            return Ok(());
        };
        let frame = CloseFrame {
            code: code.into(),
            reason: reason.into(),
        };
        let limit = self.options.max_message_bytes;
        let sent = stream.send(Message::Close(Some(frame))).await;
        // Wait briefly for the peer's close reply / EOF; data
        // messages arriving meanwhile are buffered, not dropped.
        let wait = self.options.connect_timeout.min(Duration::from_secs(2));
        let deadline = Instant::now() + wait;
        loop {
            let next = {
                let stream = self.stream.as_mut().expect("stream present");
                tokio::time::timeout_at(deadline, stream.next()).await
            };
            match next {
                Ok(Some(Ok(Message::Text(text)))) => {
                    self.pending.push_back(WsMessage::Text(text.to_string()));
                }
                Ok(Some(Ok(Message::Binary(data)))) => {
                    self.pending.push_back(WsMessage::Binary(data.to_vec()));
                }
                // Close reply, EOF, error, or timeout: done either way.
                _ => break,
            }
        }
        self.stream = None;
        sent.map_err(|e| map_ws_error(e, limit))
    }

    fn mark_lost(&mut self) {
        self.stream = None;
        self.awaiting_pong_since = None;
        self.next_ping = None;
    }

    async fn ensure_connected(&mut self) -> Result<(), WnclError> {
        if self.stream.is_some() {
            return Ok(());
        }
        if self.closed {
            return Err(WnclError::WebSocketClosed("socket is closed".into()));
        }
        if self.try_reconnect().await? {
            return Ok(());
        }
        Err(WnclError::WebSocketClosed(
            "connection lost and reconnect is not enabled".into(),
        ))
    }

    /// Re-establish if a reconnect policy was explicitly enabled.
    /// Returns whether the socket is connected again.
    async fn try_reconnect(&mut self) -> Result<bool, WnclError> {
        let Some(policy) = self.options.reconnect else {
            return Ok(false);
        };
        if self.closed {
            return Ok(false);
        }
        let mut last_err = None;
        for attempt in 0..policy.max_attempts {
            tokio::time::sleep(policy.delay_for(attempt)).await;
            tracing::debug!(
                url = %redact_url(&self.url),
                attempt = attempt + 1,
                max_attempts = policy.max_attempts,
                "wncl websocket reconnect"
            );
            match establish(&self.client, &self.url, &self.parsed, &self.options).await {
                Ok(stream) => {
                    self.stream = Some(stream);
                    self.awaiting_pong_since = None;
                    self.next_ping = self.options.heartbeat_interval.map(|d| Instant::now() + d);
                    return Ok(true);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err
            .unwrap_or_else(|| WnclError::WebSocketClosed("reconnect attempts exhausted".into())))
    }
}

fn check_control_size(payload: &[u8]) -> Result<(), WnclError> {
    if payload.len() > 125 {
        Err(WnclError::InvalidConfig(
            "websocket ping/pong payload must be <= 125 bytes".into(),
        ))
    } else {
        Ok(())
    }
}

/// Only transient-looking losses are worth a reconnect; auth, TLS,
/// oversize, and HTTP-status failures would just repeat.
fn reconnectable(err: &WnclError) -> bool {
    matches!(
        err,
        WnclError::WebSocketClosed(_)
            | WnclError::Transport(_)
            | WnclError::ConnectTimeout(_)
            | WnclError::ProxyUnavailable(_)
    )
}

/// Encode the request/response envelope `{"id":N,"payload":"..."}`.
pub fn encode_envelope(id: u64, payload: &str) -> String {
    serde_json::json!({ "id": id, "payload": payload }).to_string()
}

/// Decode an envelope produced by `encode_envelope`.
pub fn decode_envelope(text: &str) -> Option<(u64, String)> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let id = value.get("id")?.as_u64()?;
    let payload = value.get("payload")?.as_str()?.to_string();
    Some((id, payload))
}

const ECHO_URL: &str = "wss://ws.postman-echo.com/raw";

/// Real WebSocket probe: one connection to an approved echo
/// service, one message, expect the echo back. Single attempt,
/// bounded wait; failures are reported honestly, never as PASS.
pub async fn check_websocket(client: &WnclClient) -> CheckResult {
    if !client.config().websocket.enabled {
        return CheckResult::new(
            "WebSocket Upgrade",
            CheckStatus::Unavailable,
            "disabled in config",
        );
    }
    let parsed = parse_ws_url(ECHO_URL).expect("constant echo URL parses");
    let path = connection_path(client, &parsed);
    let mut options = WsOptions::from_config(client.config());
    // A diagnostic must not silently retry or heartbeat; one shot.
    options.reconnect = None;
    options.heartbeat_interval = None;
    let probe = async {
        let mut ws = WnclWebSocket::connect_with_options(client, ECHO_URL, options).await?;
        let payload = format!(
            "wncl-diagnostic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        ws.send_text(&payload).await?;
        // Some echo services greet first; accept the echo within a
        // few messages, under one overall deadline.
        let wait = Duration::from_secs(client.config().network.request_timeout_secs)
            .min(Duration::from_secs(15));
        let deadline = Instant::now() + wait;
        let mut echoed = false;
        for _ in 0..5 {
            match tokio::time::timeout_at(deadline, ws.recv()).await {
                Ok(Ok(WsMessage::Text(text))) if text == payload => {
                    echoed = true;
                    break;
                }
                Ok(Ok(WsMessage::Close(_))) => break,
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(WnclError::ConnectTimeout(
                        "waiting for websocket echo".into(),
                    ));
                }
            }
        }
        let _ = ws.close().await;
        if echoed {
            Ok(())
        } else {
            Err(WnclError::Transport(
                "echo service did not return the probe message".into(),
            ))
        }
    };
    match probe.await {
        Ok(()) => CheckResult::new(
            "WebSocket Upgrade",
            CheckStatus::Pass,
            format!("{ECHO_URL} echo ok via {path}"),
        ),
        Err(err) => CheckResult::new(
            "WebSocket Upgrade",
            CheckStatus::Fail,
            format!("{ECHO_URL} via {path}: {}", redact_text(&err.to_string())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn direct_client() -> WnclClient {
        let mut config = WnclConfig::default();
        config.network.proxy_from_env = false;
        WnclClient::new(config).unwrap()
    }

    fn fast_options() -> WsOptions {
        WsOptions {
            heartbeat_interval: None,
            connect_timeout: Duration::from_secs(5),
            ..WsOptions::default()
        }
    }

    /// Echo server: reflects text/binary, answers pings via the
    /// protocol layer while polled. Returns its ws:// URL.
    async fn spawn_echo_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(message)) = ws.next().await {
                        match message {
                            Message::Text(_) | Message::Binary(_) => {
                                if ws.send(message).await.is_err() {
                                    break;
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                });
            }
        });
        format!("ws://{addr}/echo")
    }

    #[tokio::test]
    async fn echo_text_and_binary() {
        let url = spawn_echo_server().await;
        let client = direct_client();
        let mut ws = WnclWebSocket::connect_with_options(&client, &url, fast_options())
            .await
            .unwrap();
        ws.send_text("hello").await.unwrap();
        assert_eq!(ws.recv().await.unwrap(), WsMessage::Text("hello".into()));
        ws.send_binary(vec![1, 2, 3]).await.unwrap();
        assert_eq!(ws.recv().await.unwrap(), WsMessage::Binary(vec![1, 2, 3]));
        ws.close().await.unwrap();
        assert!(!ws.is_connected());
        // Terminal: no silent resurrection after explicit close.
        assert!(matches!(
            ws.recv().await,
            Err(WnclError::WebSocketClosed(_))
        ));
    }

    #[tokio::test]
    async fn ping_gets_pong_and_server_ping_is_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pong_tx, pong_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            ws.send(Message::Ping(b"server".to_vec().into()))
                .await
                .unwrap();
            let mut pong_tx = Some(pong_tx);
            while let Some(Ok(message)) = ws.next().await {
                match message {
                    Message::Pong(payload) => {
                        if let Some(tx) = pong_tx.take() {
                            let _ = tx.send(payload.to_vec());
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });
        let client = direct_client();
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), fast_options())
                .await
                .unwrap();
        // Server ping surfaces and is auto-answered.
        assert_eq!(
            ws.recv().await.unwrap(),
            WsMessage::Ping(b"server".to_vec())
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), pong_rx)
                .await
                .unwrap()
                .unwrap(),
            b"server".to_vec()
        );
        ws.ping(b"client".to_vec()).await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            WsMessage::Pong(b"client".to_vec())
        );
        ws.close().await.unwrap();
    }

    #[tokio::test]
    async fn heartbeat_pings_and_pong_timeout_kills_dead_peer() {
        // Live peer: heartbeat ping is answered, recv surfaces pong.
        let url = spawn_echo_server().await;
        let client = direct_client();
        let options = WsOptions {
            heartbeat_interval: Some(Duration::from_millis(50)),
            pong_timeout: Duration::from_secs(2),
            ..fast_options()
        };
        let mut ws = WnclWebSocket::connect_with_options(&client, &url, options)
            .await
            .unwrap();
        let message = tokio::time::timeout(Duration::from_secs(5), ws.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(message, WsMessage::Pong(b"wncl".to_vec()));
        ws.close().await.unwrap();

        // Dead peer: accepts the upgrade, then never polls, so no
        // pong ever comes back.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let options = WsOptions {
            heartbeat_interval: Some(Duration::from_millis(50)),
            pong_timeout: Duration::from_millis(150),
            ..fast_options()
        };
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(5), ws.recv())
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, WnclError::WebSocketClosed(_)), "{err:?}");
        assert!(!ws.is_connected());
    }

    #[tokio::test]
    async fn message_size_limit_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Oversized for the client's 16-byte cap.
            let _ = ws.send(Message::Text("x".repeat(64).into())).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let client = direct_client();
        let options = WsOptions {
            max_message_bytes: 16,
            ..fast_options()
        };
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        // Outgoing oversize is rejected locally, connection intact.
        assert!(matches!(
            ws.send_text(&"y".repeat(17)).await,
            Err(WnclError::BodyTooLarge { limit: 16 })
        ));
        assert!(ws.is_connected());
        // Incoming oversize is a hard error, not a truncated read.
        assert!(matches!(
            ws.recv().await,
            Err(WnclError::BodyTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn reconnect_only_when_explicitly_enabled() {
        // Server: first connection echoes once then drops the TCP
        // connection abruptly; second connection greets unsolicited.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            if let Some(Ok(message)) = ws.next().await {
                let _ = ws.send(message).await;
            }
            drop(ws); // abrupt drop, no close frame
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws.send(Message::Text("welcome-back".into())).await;
            while let Some(Ok(message)) = ws.next().await {
                if matches!(message, Message::Close(_)) {
                    break;
                }
                let _ = ws.send(message).await;
            }
        });
        let client = direct_client();
        let options = WsOptions {
            reconnect: Some(ReconnectPolicy {
                max_attempts: 3,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(50),
            }),
            ..fast_options()
        };
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        ws.send_text("one").await.unwrap();
        assert_eq!(ws.recv().await.unwrap(), WsMessage::Text("one".into()));
        // Drop is detected, session re-established, greeting read.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), ws.recv())
                .await
                .unwrap()
                .unwrap(),
            WsMessage::Text("welcome-back".into())
        );
        ws.close().await.unwrap();
    }

    #[tokio::test]
    async fn no_reconnect_by_default_and_exhaustion_is_honest() {
        // Default options: a dropped connection stays dropped.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            drop(ws);
        });
        let client = direct_client();
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), fast_options())
                .await
                .unwrap();
        // Abrupt drop surfaces as closed or a transport reset,
        // depending on timing; either way it stays dropped.
        assert!(matches!(
            ws.recv().await,
            Err(WnclError::WebSocketClosed(_)) | Err(WnclError::Transport(_))
        ));
        assert!(matches!(
            ws.send_text("again").await,
            Err(WnclError::WebSocketClosed(_))
        ));

        // Reconnect enabled but the server is gone for good:
        // bounded attempts, then the real error surfaces.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            drop(ws);
            drop(listener);
        });
        let options = WsOptions {
            reconnect: Some(ReconnectPolicy {
                max_attempts: 2,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(20),
            }),
            ..fast_options()
        };
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(10), ws.recv())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(err, WnclError::Transport(_)),
            "expected connect-refused transport error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn graceful_close_frame_is_terminal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: 1001.into(),
                    reason: "going away".into(),
                })))
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let client = direct_client();
        // Even with reconnect enabled, a graceful close must not
        // resurrect the session.
        let options = WsOptions {
            reconnect: Some(ReconnectPolicy::default()),
            ..fast_options()
        };
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            WsMessage::Close(Some(WsClose {
                code: 1001,
                reason: "going away".into()
            }))
        );
        assert!(matches!(
            ws.recv().await,
            Err(WnclError::WebSocketClosed(_))
        ));
    }

    #[tokio::test]
    async fn request_response_envelope_buffers_unrelated() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(message)) = ws.next().await {
                match message {
                    Message::Text(text) => {
                        // Unrelated notice first, then the envelope
                        // echoed back as the response.
                        let _ = ws.send(Message::Text("notice".into())).await;
                        let _ = ws.send(Message::Text(text)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });
        let client = direct_client();
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), fast_options())
                .await
                .unwrap();
        let (id, payload) = ws
            .request_text("hello", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!((id, payload.as_str()), (1, "hello"));
        // The interleaved notice was buffered, not dropped.
        assert_eq!(ws.recv().await.unwrap(), WsMessage::Text("notice".into()));
        ws.close().await.unwrap();
    }

    #[tokio::test]
    async fn custom_headers_reach_the_upgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<String>>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tx = Some(tx);
            let ws = tokio_tungstenite::accept_hdr_async(
                stream,
                move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(
                            req.headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string),
                        );
                    }
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            drop(ws);
        });
        let client = direct_client();
        let options = fast_options().header("authorization", "Bearer test-token");
        // Debug must not leak the credential value.
        assert!(!format!("{options:?}").contains("test-token"));
        let mut ws =
            WnclWebSocket::connect_with_options(&client, &format!("ws://{addr}/"), options)
                .await
                .unwrap();
        assert_eq!(rx.await.unwrap().as_deref(), Some("Bearer test-token"));
        ws.close().await.unwrap();
    }

    #[tokio::test]
    async fn websocket_over_connect_tunnel() {
        // Mock proxy: answers CONNECT (ignoring the target host,
        // which is deliberately not loopback so the client must
        // tunnel) and pipes to a local echo server.
        let echo_url = spawn_echo_server().await;
        let echo_addr: std::net::SocketAddr = echo_url
            .strip_prefix("ws://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = proxy_listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                head.push_str(&line);
                if n == 0 || line == "\r\n" {
                    break;
                }
            }
            assert!(head.starts_with("CONNECT ws.example:80"), "{head}");
            drop(reader);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut upstream = TcpStream::connect(echo_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        });
        let mut config = WnclConfig::default();
        config.network.proxy_from_env = false;
        config.network.proxy_url = Some(format!("http://{proxy_addr}"));
        let client = WnclClient::new(config).unwrap();
        let mut ws =
            WnclWebSocket::connect_with_options(&client, "ws://ws.example/echo", fast_options())
                .await
                .unwrap();
        ws.send_text("through-tunnel").await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            WsMessage::Text("through-tunnel".into())
        );
        ws.close().await.unwrap();
    }

    #[test]
    fn url_validation() {
        assert!(parse_ws_url("wss://ws.postman-echo.com/raw").is_ok());
        assert_eq!(parse_ws_url("ws://127.0.0.1:9000/x").unwrap().port, 9000);
        assert_eq!(parse_ws_url("wss://example.com").unwrap().port, 443);
        for bad in [
            "https://example.com/",
            "ssh://git@example.com/repo",
            "wss://user:pass@example.com/",
            "wss://example.com/#frag",
            "wss:///path",
            "wss://exa mple.com/",
        ] {
            assert!(parse_ws_url(bad).is_err(), "{bad}");
        }
        // The error must not echo the credential back.
        let err = parse_ws_url("wss://user:pass@example.com/").unwrap_err();
        assert!(!err.to_string().contains("pass"), "{err}");
    }

    #[test]
    fn no_proxy_matching() {
        assert!(bypass_proxy("localhost", None));
        assert!(bypass_proxy("127.0.0.1", None));
        assert!(bypass_proxy("api.example.com", Some("example.com")));
        assert!(bypass_proxy("example.com", Some(".example.com:443")));
        assert!(bypass_proxy("anything.test", Some("*")));
        assert!(!bypass_proxy("example.com", Some("other.com")));
        assert!(!bypass_proxy("notexample.com", Some("example.com")));
    }

    #[test]
    fn envelope_roundtrip_and_backoff() {
        assert_eq!(
            decode_envelope(&encode_envelope(7, "hi")),
            Some((7, "hi".to_string()))
        );
        assert_eq!(decode_envelope("not json"), None);
        assert_eq!(decode_envelope(r#"{"id":"7","payload":"hi"}"#), None);
        let policy = ReconnectPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
        };
        assert_eq!(policy.delay_for(0), Duration::from_millis(100));
        assert_eq!(policy.delay_for(1), Duration::from_millis(200));
        assert_eq!(policy.delay_for(9), Duration::from_millis(250));
    }

    #[test]
    fn header_validation() {
        assert!(validate_header("authorization", "Bearer x").is_ok());
        assert!(validate_header("host", "evil").is_err());
        assert!(validate_header("sec-websocket-key", "x").is_err());
        assert!(validate_header("x-test", "a\r\nInjected: 1").is_err());
    }
}
