//! HTTP CONNECT tunnel through the environment proxy.
//!
//! reqwest handles CONNECT internally for HTTPS, but WebSocket and
//! TLS diagnostics need the raw tunnel: tokio-tungstenite has no
//! proxy support, so WNCL owns this layer. It only ever tunnels to
//! an explicitly requested Web endpoint; it is not a general-purpose
//! forwarding service.

use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::error::WnclError;
use crate::proxy::redact_url;

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl std::fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Hand-written: derived Debug would print the proxy password.
        f.debug_struct("ProxyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username.as_ref().map(|_| "***"))
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish()
    }
}

impl ProxyEndpoint {
    pub fn parse(proxy_url: &str) -> Result<Self, WnclError> {
        // Only plain HTTP proxies: sending Basic credentials to an
        // https/socks endpoint we do not speak would leak them.
        let rest = match proxy_url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some(_) => {
                return Err(WnclError::InvalidConfig(format!(
                    "only http:// proxies are supported: {}",
                    redact_url(proxy_url)
                )));
            }
            None => proxy_url,
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((info, hp)) => (Some(info), hp),
            None => (None, authority),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (
                h.trim_matches(['[', ']']).to_string(),
                p.parse::<u16>().map_err(|_| {
                    WnclError::InvalidConfig(format!("bad proxy port in {}", redact_url(proxy_url)))
                })?,
            ),
            None => (hostport.trim_matches(['[', ']']).to_string(), 80),
        };
        if host.is_empty() {
            return Err(WnclError::InvalidConfig(format!(
                "missing proxy host in {}",
                redact_url(proxy_url)
            )));
        }
        let (username, password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
                None => (Some(percent_decode(info)), None),
            },
            None => (None, None),
        };
        Ok(Self {
            host,
            port,
            username,
            password,
        })
    }

    fn authorization(&self) -> Option<String> {
        self.username.as_ref().map(|u| {
            let raw = format!("{}:{}", u, self.password.as_deref().unwrap_or_default());
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(raw)
            )
        })
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Open a CONNECT tunnel to `target_host:target_port` via the proxy.
/// The returned stream is positioned at the first tunneled byte.
pub async fn connect_tunnel(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, WnclError> {
    if target_host.is_empty()
        || !target_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(WnclError::InvalidUrl(format!(
            "bad CONNECT target host: {target_host:?}"
        )));
    }
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let endpoint = ProxyEndpoint::parse(proxy_url)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let stream = tokio::time::timeout(
        timeout,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| WnclError::ConnectTimeout("proxy connect".into()))?
    .map_err(|e| WnclError::ProxyUnavailable(e.to_string()))?;

    let mut reader = BufReader::new(stream);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = endpoint.authorization() {
        request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    request.push_str("Proxy-Connection: Keep-Alive\r\n\r\n");
    tokio::time::timeout_at(deadline, reader.get_mut().write_all(request.as_bytes()))
        .await
        .map_err(|_| WnclError::ConnectTimeout("proxy CONNECT write".into()))?
        .map_err(|e| WnclError::ProxyUnavailable(e.to_string()))?;

    // Read the status line and headers; anything after the blank
    // line belongs to the tunnel and must not be consumed. BufReader
    // may buffer tunnel bytes, so hand back its buffer contents by
    // checking `buffer()` before unwrapping.
    let mut status_line = String::new();
    tokio::time::timeout_at(deadline, reader.read_line(&mut status_line))
        .await
        .map_err(|_| WnclError::ConnectTimeout("proxy CONNECT response".into()))?
        .map_err(|e| WnclError::ProxyUnavailable(e.to_string()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // Total deadline plus a header byte cap: per-line timeouts
    // would let a slow-drip proxy hold the tunnel open forever.
    let mut header_bytes = status_line.len();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout_at(deadline, reader.read_line(&mut line))
            .await
            .map_err(|_| WnclError::ConnectTimeout("proxy CONNECT headers".into()))?
            .map_err(|e| WnclError::ProxyUnavailable(e.to_string()))?;
        header_bytes += n;
        if header_bytes > 64 * 1024 {
            return Err(WnclError::ProxyUnavailable(
                "CONNECT response headers too large".into(),
            ));
        }
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    if status == 407 {
        return Err(WnclError::ProxyAuthentication);
    }
    if !(200..300).contains(&status) {
        return Err(WnclError::ProxyUnavailable(format!(
            "CONNECT {authority} -> {status}"
        )));
    }
    if !reader.buffer().is_empty() {
        // Tunnel bytes arrived with the headers. TcpStream cannot
        // unread them; this is rare for CONNECT (server speaks
        // first only after TLS ClientHello), so fail loudly rather
        // than silently corrupting the stream.
        return Err(WnclError::Transport(
            "proxy sent tunnel bytes with CONNECT response".into(),
        ));
    }
    Ok(reader.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_endpoint() {
        let e = ProxyEndpoint::parse("http://user:p%40ss@proxy.example:3128").unwrap();
        assert_eq!(e.host, "proxy.example");
        assert_eq!(e.port, 3128);
        assert_eq!(e.username.as_deref(), Some("user"));
        assert_eq!(e.password.as_deref(), Some("p@ss"));
        assert!(e.authorization().unwrap().starts_with("Basic "));
    }

    #[test]
    fn rejects_non_http_proxy_scheme() {
        assert!(ProxyEndpoint::parse("socks5://user:pass@proxy.example:1080").is_err());
        assert!(ProxyEndpoint::parse("https://proxy.example:8443").is_err());
    }

    #[test]
    fn debug_redacts_password() {
        let e = ProxyEndpoint::parse("http://user:pass@proxy.example:3128").unwrap();
        assert!(!format!("{e:?}").contains("\"pass\""));
    }

    #[tokio::test]
    async fn tunnel_establishes_and_echoes() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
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
            assert!(head.starts_with("CONNECT example.com:443"), "{head}");
            // user:pass base64, asserted exactly.
            assert!(
                head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"),
                "{head}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
        });
        let mut tunnel = connect_tunnel(
            &format!("http://user:pass@{addr}"),
            "example.com",
            443,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tunnel.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn tunnel_407_is_authentication_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let err = connect_tunnel(
            &format!("http://{addr}"),
            "example.com",
            443,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, WnclError::ProxyAuthentication), "{err:?}");
    }

    #[test]
    fn parses_schemeless() {
        let e = ProxyEndpoint::parse("proxy.example:8080").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("proxy.example", 8080));
        assert!(e.authorization().is_none());
    }
}
