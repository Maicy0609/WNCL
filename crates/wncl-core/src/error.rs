use thiserror::Error;

/// Unified WNCL error categories.
///
/// The category drives retry and reporting policy, so callers match on
/// the variant instead of parsing transport error strings.
#[derive(Debug, Error)]
pub enum WnclError {
    #[error("proxy authentication failed; check proxy credentials")]
    ProxyAuthentication,
    #[error("proxy unavailable: {0}")]
    ProxyUnavailable(String),
    #[error("connection timed out: {0}")]
    ConnectTimeout(String),
    #[error("TLS error: {0}")]
    TlsError(String),
    #[error("HTTP status {status}")]
    HttpStatus { status: u16 },
    /// A provider API (mail / database / time service) rejected the
    /// request. `message` is the provider's own explanation, already
    /// redacted and truncated by the adapter; it never contains the
    /// credential that was sent.
    #[error("provider error (HTTP {status}): {message}")]
    ProviderError { status: u16, message: String },
    #[error("rate limited")]
    RateLimited { retry_after_secs: Option<u64> },
    #[error("DNS error: {0}")]
    DnsError(String),
    #[error("WebSocket closed: {0}")]
    WebSocketClosed(String),
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("response body exceeds {limit} byte limit")]
    BodyTooLarge { limit: usize },
    #[error("cancelled")]
    Cancelled,
    #[error("file I/O error: {0}")]
    Io(String),
    #[error("SHA-256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("file exceeds {limit} byte limit")]
    FileTooLarge { limit: u64 },
    #[error("transport error: {0}")]
    Transport(String),
}

impl WnclError {
    /// Whether retrying can plausibly succeed. Callers must still only
    /// retry idempotent or replayable requests; a POST may already
    /// have executed on the server.
    pub fn is_retryable(&self) -> bool {
        match self {
            WnclError::ProxyUnavailable(_)
            | WnclError::ConnectTimeout(_)
            | WnclError::RateLimited { .. } => true,
            WnclError::HttpStatus { status } => *status >= 500,
            WnclError::ProviderError { status, .. } => *status >= 500,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_categories() {
        assert!(WnclError::ProxyUnavailable("x".into()).is_retryable());
        assert!(WnclError::HttpStatus { status: 503 }.is_retryable());
        assert!(!WnclError::HttpStatus { status: 404 }.is_retryable());
        assert!(!WnclError::ProxyAuthentication.is_retryable());
        assert!(!WnclError::TlsError("x".into()).is_retryable());
    }
}
