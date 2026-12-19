use std::fmt;

use crate::config::WnclConfig;

/// Resolved proxy settings. Raw URLs may embed credentials, so they
/// stay private: only redacted views may reach logs or reports, and
/// `Debug` is implemented by hand for the same reason.
#[derive(Clone, Default)]
pub struct ProxySettings {
    http_url: Option<String>,
    https_url: Option<String>,
    no_proxy: Option<String>,
    from_env: bool,
}

impl fmt::Debug for ProxySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxySettings")
            .field("http_url", &self.http_url.as_deref().map(redact_url))
            .field("https_url", &self.https_url.as_deref().map(redact_url))
            .field("no_proxy", &self.no_proxy)
            .field("from_env", &self.from_env)
            .finish()
    }
}

impl ProxySettings {
    pub fn resolve(config: &WnclConfig) -> Self {
        if let Some(url) = &config.network.proxy_url {
            return Self {
                http_url: Some(url.clone()),
                https_url: Some(url.clone()),
                no_proxy: env_first(&["NO_PROXY", "no_proxy"]),
                from_env: false,
            };
        }
        if config.network.proxy_from_env {
            // Scheme-specific variables first; ALL_PROXY is the
            // fallback both schemes share. Both cases are checked
            // because tools disagree on which they honour.
            let all = env_first(&["ALL_PROXY", "all_proxy"]);
            let https = env_first(&["HTTPS_PROXY", "https_proxy"]).or_else(|| all.clone());
            let http = env_first(&["HTTP_PROXY", "http_proxy"]).or(all);
            return Self {
                http_url: http,
                https_url: https,
                no_proxy: env_first(&["NO_PROXY", "no_proxy"]),
                from_env: true,
            };
        }
        Self::default()
    }

    /// Raw value may embed credentials: never log it. Exposed
    /// for sibling WNCL crates (git proxy injection) only.
    #[doc(hidden)]
    pub fn http_url(&self) -> Option<&str> {
        self.http_url.as_deref()
    }

    /// Raw value may embed credentials: never log it. Exposed
    /// for sibling WNCL crates (git proxy injection) only.
    #[doc(hidden)]
    pub fn https_url(&self) -> Option<&str> {
        self.https_url.as_deref()
    }

    /// Raw value may embed credentials: never log it. Exposed
    /// for sibling WNCL crates (git proxy injection) only.
    #[doc(hidden)]
    pub fn no_proxy(&self) -> Option<&str> {
        self.no_proxy.as_deref()
    }

    pub fn from_env(&self) -> bool {
        self.from_env
    }

    pub fn is_configured(&self) -> bool {
        self.http_url.is_some() || self.https_url.is_some()
    }

    pub fn has_credentials(&self) -> bool {
        [&self.http_url, &self.https_url]
            .into_iter()
            .flatten()
            .any(|u| userinfo(u).is_some())
    }

    pub fn redacted(&self) -> Option<String> {
        // HTTPS is the primary path in a Web-only environment; fall
        // back to the HTTP proxy for display when only it is set.
        self.https_url
            .as_deref()
            .or(self.http_url.as_deref())
            .map(redact_url)
    }
}

fn env_first(keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.trim().is_empty())
}

fn userinfo(url: &str) -> Option<&str> {
    // Scheme-less authorities ("user:pass@host:3128") are common in
    // proxy variables, so do not require "://".
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    authority.rsplit_once('@').map(|(info, _)| info)
}

/// Redact credentials and sensitive parameters (query and fragment)
/// from a URL so it is safe for logs and diagnostic reports.
pub fn redact_url(url: &str) -> String {
    let mut out = url.to_string();
    if let Some(info) = userinfo(url)
        && !info.is_empty()
    {
        out = out.replacen(&format!("{info}@"), "***@", 1);
    }
    for sep in ['?', '#'] {
        if let Some((base, params)) = out.split_once(sep) {
            let redacted: Vec<String> = params
                .split(['&', ';'])
                .map(|pair| match pair.split_once('=') {
                    Some((k, _)) if is_sensitive_key(k) => format!("{k}=***"),
                    _ => pair.to_string(),
                })
                .collect();
            out = format!("{base}{sep}{}", redacted.join("&"));
        }
    }
    out
}

/// Redact any URL-looking tokens inside free text (transport error
/// messages embed target URLs, which may carry credentials).
pub fn redact_text(text: &str) -> String {
    text.split_whitespace()
        .map(|tok| {
            if tok.contains("://") || tok.contains('@') {
                redact_url(tok.trim_matches(|c| matches!(c, '(' | ')' | ',' | '"')))
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_sensitive_key(key: &str) -> bool {
    // Percent-decoded comparison catches "api%5Fkey" style keys.
    let decoded = percent_decode(key).to_ascii_lowercase();
    [
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "auth",
        "signature",
        "sig",
        "credential",
        "session",
        "cookie",
        "jwt",
        "code",
    ]
    .iter()
    .any(|s| decoded == *s || decoded.contains(s))
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Byte-wise hex check: slicing &str here would panic on
        // non-ASCII input after '%'.
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap(), 16)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_userinfo() {
        assert_eq!(
            redact_url("http://user:pass@proxy.example:3128"),
            "http://***@proxy.example:3128"
        );
        assert_eq!(
            redact_url("https://example.com/path"),
            "https://example.com/path"
        );
    }

    #[test]
    fn redacts_schemeless_and_fragment() {
        assert_eq!(
            redact_url("user:pass@proxy.example:3128"),
            "***@proxy.example:3128"
        );
        assert_eq!(
            redact_url("https://example.com/cb#access_token=abc&x=1"),
            "https://example.com/cb#access_token=***&x=1"
        );
        assert_eq!(
            redact_url("https://example.com/?api%5Fkey=abc"),
            "https://example.com/?api%5Fkey=***"
        );
    }

    #[test]
    fn redacts_sensitive_query() {
        assert_eq!(
            redact_url("https://example.com/?q=1&access_token=abc&name=x"),
            "https://example.com/?q=1&access_token=***&name=x"
        );
    }

    #[test]
    fn debug_never_shows_credentials() {
        let p = ProxySettings {
            https_url: Some("http://user:pass@proxy.example:3128".into()),
            ..Default::default()
        };
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("pass"), "debug leaked: {dbg}");
        assert!(p.has_credentials());
        assert_eq!(p.redacted().unwrap(), "http://***@proxy.example:3128");
    }

    #[test]
    fn redact_text_covers_embedded_urls() {
        let msg = "error sending request for url (https://user:pass@example.com/?token=abc)";
        let out = redact_text(msg);
        assert!(!out.contains("pass"), "{out}");
        assert!(!out.contains("abc"), "{out}");
    }
}
