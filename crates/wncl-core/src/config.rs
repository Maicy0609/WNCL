use std::fmt;

use serde::Deserialize;

use crate::proxy::redact_url;

use crate::error::WnclError;

/// WNCL configuration. Secrets never live here: proxy credentials and
/// API tokens come from the environment or a credential store.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WnclConfig {
    pub network: NetworkConfig,
    pub http: HttpConfig,
    pub websocket: WebSocketConfig,
    pub doh: DohConfig,
    pub logging: LoggingConfig,
}

impl fmt::Debug for WnclConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Hand-written because the derived impl would print the raw
        // proxy_url, credentials included.
        f.debug_struct("WnclConfig")
            .field("network", &self.network)
            .field("http", &self.http)
            .field("websocket", &self.websocket)
            .field("doh", &self.doh)
            .field("logging", &self.logging)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub proxy_from_env: bool,
    /// Explicit proxy URL. Prefer the environment so credentials do
    /// not land in a config file; display code must redact this.
    pub proxy_url: Option<String>,
    pub connect_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub pool_idle_timeout_secs: u64,
    pub max_retries: u32,
}

impl fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("proxy_from_env", &self.proxy_from_env)
            .field("proxy_url", &self.proxy_url.as_deref().map(redact_url))
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("pool_idle_timeout_secs", &self.pool_idle_timeout_secs)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            proxy_from_env: true,
            proxy_url: None,
            connect_timeout_secs: 10,
            request_timeout_secs: 30,
            pool_idle_timeout_secs: 90,
            max_retries: 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    pub prefer_http2: bool,
    pub user_agent: String,
    /// Hard cap so a hostile or broken endpoint cannot exhaust memory.
    pub max_body_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            prefer_http2: true,
            user_agent: concat!("WNCL/", env!("CARGO_PKG_VERSION")).to_string(),
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSocketConfig {
    pub enabled: bool,
    /// 0 disables the heartbeat ping.
    pub heartbeat_interval_secs: u64,
    /// Reconnect is opt-in: silently re-establishing a session can
    /// duplicate application messages, so it only happens when the
    /// user (or caller, via `WsOptions`) explicitly enables it.
    pub reconnect: bool,
    pub max_reconnect_attempts: u32,
    pub reconnect_initial_backoff_ms: u64,
    pub reconnect_max_backoff_ms: u64,
    /// Hard cap on one message, both directions.
    pub max_message_bytes: usize,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            heartbeat_interval_secs: 30,
            reconnect: false,
            max_reconnect_attempts: 5,
            reconnect_initial_backoff_ms: 500,
            reconnect_max_backoff_ms: 30_000,
            max_message_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DohConfig {
    pub enabled: bool,
    pub endpoint: String,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: "https://cloudflare-dns.com/dns-query".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

impl WnclConfig {
    pub fn from_toml_str(text: &str) -> Result<Self, WnclError> {
        // Only the parser message, never the echoed source line: a
        // config line may contain a proxy URL with credentials.
        let cfg: Self =
            toml::from_str(text).map_err(|e| WnclError::InvalidConfig(e.message().to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), WnclError> {
        let n = &self.network;
        let bad = |msg: &str| WnclError::InvalidConfig(msg.to_string());
        if !(1..=600).contains(&n.connect_timeout_secs)
            || !(1..=3600).contains(&n.request_timeout_secs)
        {
            return Err(bad("timeouts out of range"));
        }
        if n.max_retries > 10 {
            return Err(bad("max_retries must be <= 10"));
        }
        if self.http.max_body_bytes < 1024 {
            return Err(bad("max_body_bytes must be >= 1024"));
        }
        if !matches!(
            self.logging.level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            return Err(bad("logging.level must be trace/debug/info/warn/error"));
        }
        let ws = &self.websocket;
        if ws.heartbeat_interval_secs > 3600 {
            return Err(bad("websocket.heartbeat_interval_secs must be <= 3600"));
        }
        if ws.max_reconnect_attempts > 20 {
            return Err(bad("websocket.max_reconnect_attempts must be <= 20"));
        }
        if ws.reconnect_initial_backoff_ms > ws.reconnect_max_backoff_ms
            || ws.reconnect_max_backoff_ms > 300_000
        {
            return Err(bad(
                "websocket reconnect backoff must satisfy initial <= max <= 300000 ms",
            ));
        }
        if !(1024..=64 * 1024 * 1024).contains(&ws.max_message_bytes) {
            return Err(bad(
                "websocket.max_message_bytes must be within 1024..=67108864",
            ));
        }
        if self.doh.enabled && !self.doh.endpoint.starts_with("https://") {
            // DoH over plain HTTP would leak every query.
            return Err(bad("doh.endpoint must be https://"));
        }
        Ok(())
    }

    pub fn load(path: Option<&std::path::Path>) -> Result<Self, WnclError> {
        match path {
            None => Ok(Self::default()),
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| WnclError::InvalidConfig(format!("read {}: {e}", p.display())))?;
                Self::from_toml_str(&text)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_example() {
        let cfg = WnclConfig::default();
        assert!(cfg.network.proxy_from_env);
        assert_eq!(cfg.network.max_retries, 3);
        assert!(cfg.http.prefer_http2);
        assert!(cfg.doh.endpoint.starts_with("https://"));
    }

    #[test]
    fn parses_partial_toml() {
        let cfg = WnclConfig::from_toml_str("[network]\nmax_retries = 5\n").unwrap();
        assert_eq!(cfg.network.max_retries, 5);
        assert_eq!(cfg.network.connect_timeout_secs, 10);
    }

    #[test]
    fn rejects_unknown_fields_and_bad_ranges() {
        assert!(WnclConfig::from_toml_str("[network]\nmax_retrie = 5\n").is_err());
        assert!(WnclConfig::from_toml_str("[network]\nmax_retries = 99\n").is_err());
        assert!(
            WnclConfig::from_toml_str("[doh]\nendpoint = \"http://example.com/dns\"\n").is_err()
        );
    }

    #[test]
    fn debug_redacts_proxy_url() {
        let cfg = WnclConfig::from_toml_str(
            "[network]\nproxy_url = \"http://user:pass@proxy.example:3128\"\n",
        )
        .unwrap();
        assert!(!format!("{cfg:?}").contains("pass"));
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config.example.toml");
        let cfg = WnclConfig::from_toml_str(text).unwrap();
        assert_eq!(cfg.logging.level, "info");
    }
}
