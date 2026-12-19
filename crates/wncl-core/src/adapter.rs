//! Shared plumbing for the P2 adapters (time / mail / database).
//!
//! Every adapter talks to a provider HTTPS API through the unified
//! [`crate::WnclClient`]; none of them creates its own HTTP client or
//! reads proxy configuration. The helpers here enforce the rules all
//! of them share: endpoints are HTTPS (plain HTTP only for loopback
//! mocks), credentials come from environment variables only, and
//! provider error bodies are redacted and truncated before they can
//! reach logs or reports.

use crate::error::WnclError;
use crate::proxy::redact_text;

/// Validate a provider endpoint and return it without a trailing
/// slash, so adapters can append paths predictably.
///
/// Plain HTTP is accepted only for loopback hosts: that is what local
/// mock servers and local development instances use, and it keeps a
/// mis-typed `http://` production endpoint from silently sending the
/// API token in cleartext. URLs carrying userinfo are rejected
/// outright — credentials belong in headers from the environment,
/// never embedded in a URL that may be logged.
pub(crate) fn validate_endpoint(url: &str, what: &str) -> Result<String, WnclError> {
    let bad = |msg: &str| WnclError::InvalidConfig(format!("{what} endpoint: {msg}"));
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("contains whitespace or control characters"));
    }
    if url.contains('#') {
        return Err(bad("must not contain a fragment"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| bad("must be an absolute http(s) URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(bad("only http/https URLs are supported"));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(bad("missing host"));
    }
    if authority.contains('@') {
        return Err(bad(
            "must not embed credentials; tokens come from the environment",
        ));
    }
    if scheme == "http" && !is_loopback_authority(authority) {
        return Err(bad(
            "plain http is only allowed for loopback (local mock/dev); use https",
        ));
    }
    Ok(url.trim_end_matches('/').to_string())
}

fn is_loopback_authority(authority: &str) -> bool {
    // Strip an optional :port. IPv6 loopback is written [::1]:port.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Read a required credential from the environment. The error names
/// the variable, never any value, so it is safe to surface verbatim.
pub(crate) fn token_from_env(var: &str) -> Result<String, WnclError> {
    match std::env::var(var) {
        Ok(value) => check_token(var, value),
        Err(_) => Err(WnclError::InvalidConfig(format!(
            "environment variable {var} is not set; adapter tokens are read from the environment only"
        ))),
    }
}

/// Read an optional credential; `Ok(None)` when unset or empty.
pub(crate) fn optional_token_from_env(var: &str) -> Result<Option<String>, WnclError> {
    match std::env::var(var) {
        Ok(value) if !value.trim().is_empty() => check_token(var, value).map(Some),
        _ => Ok(None),
    }
}

fn check_token(var: &str, value: String) -> Result<String, WnclError> {
    let token = value.trim().to_string();
    if token.is_empty() {
        return Err(WnclError::InvalidConfig(format!(
            "environment variable {var} is empty"
        )));
    }
    // The token goes into an Authorization/apikey header; whitespace
    // or control characters would either break the header or enable
    // header injection, so reject instead of silently mangling.
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(WnclError::InvalidConfig(format!(
            "environment variable {var} contains whitespace or control characters"
        )));
    }
    Ok(token)
}

/// Map a provider's non-2xx response to [`WnclError::ProviderError`].
///
/// Common error shapes are recognised (`message`, `error` as string
/// or object, `error_description`, PostgREST's
/// `code`/`message`/`details`/`hint`). Whatever is extracted is
/// redacted and truncated: provider bodies are untrusted text and
/// must not leak credentials or flood logs. The raw body is never
/// included wholesale.
pub(crate) fn provider_error(status: u16, body: &[u8]) -> WnclError {
    let message = extract_provider_message(body)
        .map(|m| truncate(&redact_text(&m), 300))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| format!("provider returned HTTP {status}"));
    WnclError::ProviderError { status, message }
}

fn extract_provider_message(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let obj = value.as_object()?;
    // PostgREST shape: {code, message, details, hint}.
    if let Some(message) = obj.get("message").and_then(|v| v.as_str()) {
        let mut parts = Vec::new();
        if let Some(code) = obj.get("code").and_then(|v| v.as_str()) {
            if !code.is_empty() {
                parts.push(code.to_string());
            }
        }
        parts.push(message.to_string());
        for key in ["details", "hint"] {
            if let Some(extra) = obj.get(key).and_then(|v| v.as_str()) {
                if !extra.is_empty() {
                    parts.push(extra.to_string());
                }
            }
        }
        return Some(parts.join(": "));
    }
    // {"error": "text"} or {"error": {"message": "text", ...}}.
    if let Some(error) = obj.get("error") {
        if let Some(text) = error.as_str() {
            return Some(text.to_string());
        }
        if let Some(text) = error.get("message").and_then(|v| v.as_str()) {
            return Some(text.to_string());
        }
    }
    for key in ["error_description", "name", "detail"] {
        if let Some(text) = obj.get(key).and_then(|v| v.as_str()) {
            return Some(text.to_string());
        }
    }
    None
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Percent-encode a query component. Unreserved characters plus the
/// PostgREST syntax characters `* , ( )` pass through (select lists,
/// `in.(...)`, `like` patterns); everything else — notably `&`, `=`,
/// `?`, `#`, spaces — is encoded so a filter value cannot smuggle in
/// extra query parameters.
pub(crate) fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'*'
            | b','
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation() {
        assert_eq!(
            validate_endpoint("https://api.example.com/v1/", "mail").unwrap(),
            "https://api.example.com/v1"
        );
        // Loopback http is the local mock/dev escape hatch.
        assert!(validate_endpoint("http://127.0.0.1:8080/emails", "mail").is_ok());
        assert!(validate_endpoint("http://localhost:3000/rest/v1", "database").is_ok());
        assert!(validate_endpoint("http://[::1]:3000/rest/v1", "database").is_ok());
        // Cleartext to a real host would leak the token.
        assert!(validate_endpoint("http://api.example.com/v1", "mail").is_err());
        // Embedded credentials are never acceptable.
        assert!(validate_endpoint("https://user:pass@api.example.com/v1", "mail").is_err());
        assert!(validate_endpoint("ftp://example.com", "mail").is_err());
        assert!(validate_endpoint("https://example.com/#frag", "mail").is_err());
        assert!(validate_endpoint("example.com/v1", "mail").is_err());
    }

    #[test]
    fn provider_error_shapes_and_redaction() {
        let err = provider_error(422, br#"{"message":"Invalid `to` field"}"#);
        assert!(matches!(
            err,
            WnclError::ProviderError { status: 422, ref message } if message.contains("Invalid")
        ));
        let err = provider_error(
            401,
            br#"{"code":"42501","message":"permission denied","details":"RLS","hint":null}"#,
        );
        let text = err.to_string();
        assert!(text.contains("42501"), "{text}");
        assert!(text.contains("permission denied"), "{text}");
        assert!(text.contains("RLS"), "{text}");
        // Credentials echoed by a provider must not survive.
        let err = provider_error(
            400,
            br#"{"error":"bad key https://x.example/?api_key=sekrit123"}"#,
        );
        assert!(!err.to_string().contains("sekrit123"), "{err}");
        // Non-JSON body: status only, no raw body dump.
        let err = provider_error(502, b"<html>gateway exploded with details</html>");
        assert!(err.to_string().contains("502"), "{err}");
        assert!(!err.to_string().contains("exploded"), "{err}");
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(percent_encode_query("eq.1"), "eq.1");
        assert_eq!(percent_encode_query("in.(1,2)"), "in.(1,2)");
        assert_eq!(percent_encode_query("a&b=c d"), "a%26b%3Dc%20d");
        assert_eq!(percent_encode_query("中文"), "%E4%B8%AD%E6%96%87");
    }
}
