//! GitHub REST API adapter.
//!
//! All requests go through the shared [`WnclClient`], so proxy
//! handling, retries, and error classification stay unified; this
//! module only adds GitHub specifics: the `Accept` / API-version
//! headers, bearer-token authentication from the environment,
//! `Link`-header pagination, and rate-limit mapping
//! (403/429 + `x-ratelimit-*` / `Retry-After` →
//! [`WnclError::RateLimited`]).
//!
//! The token is only ever sent to the configured API base URL:
//! pagination URLs returned by the server are validated against
//! that base before the `Authorization` header is attached, so a
//! hostile or compromised response cannot redirect the token to
//! another host.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::client::{Method, WnclClient, WnclRequest, WnclResponse};
use crate::error::WnclError;

/// Default GitHub REST API base URL.
pub const GITHUB_API_BASE: &str = "https://api.github.com";
/// REST API version pinned in the `X-GitHub-Api-Version` header.
pub const GITHUB_API_VERSION: &str = "2022-11-28";
/// Environment variables the adapter reads its token from, in order.
pub const GITHUB_TOKEN_ENV_VARS: [&str; 2] = ["WNCL_GITHUB_TOKEN", "GITHUB_TOKEN"];

/// Rate-limit state reported by GitHub (`x-ratelimit-*` headers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    /// Unix epoch seconds when the window resets.
    pub reset_epoch_secs: Option<u64>,
}

/// Pagination links parsed from a `Link` header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaginationLinks {
    pub next: Option<String>,
    pub prev: Option<String>,
    pub first: Option<String>,
    pub last: Option<String>,
}

/// Parse an RFC 8288 `Link` header as GitHub emits it:
/// `<url>; rel="next", <url>; rel="last"`.
pub fn parse_link_header(header: &str) -> PaginationLinks {
    let mut links = PaginationLinks::default();
    for part in header.split(',') {
        let part = part.trim();
        let Some((url_part, params)) = part.split_once(';') else {
            continue;
        };
        let url = url_part
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>');
        if url.is_empty() {
            continue;
        }
        for param in params.split(';') {
            let Some((key, value)) = param.trim().split_once('=') else {
                continue;
            };
            if key.trim() != "rel" {
                continue;
            }
            let slot = match value.trim().trim_matches('"') {
                "next" => &mut links.next,
                "prev" => &mut links.prev,
                "first" => &mut links.first,
                "last" => &mut links.last,
                _ => continue,
            };
            *slot = Some(url.to_string());
        }
    }
    links
}

/// One page of a list endpoint, with pagination and rate-limit
/// metadata from the response headers.
#[derive(Debug, Clone)]
pub struct GitHubPage<T> {
    pub items: Vec<T>,
    pub links: PaginationLinks,
    pub rate_limit: Option<RateLimit>,
}

/// Repository metadata (`GET /repos/{owner}/{repo}`), reduced to the
/// fields callers commonly need; unknown fields are ignored so API
/// additions do not break parsing.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRepo {
    pub full_name: String,
    pub html_url: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub fork: bool,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub stargazers_count: u64,
    #[serde(default)]
    pub forks_count: u64,
    #[serde(default)]
    pub open_issues_count: u64,
    /// Repository size in KiB, as GitHub reports it.
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub pushed_at: Option<String>,
    #[serde(default)]
    pub owner: Option<GitHubUser>,
}

/// A GitHub user as embedded in other resources.
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubUser {
    pub login: String,
    #[serde(default)]
    pub html_url: Option<String>,
}

/// One release (`GET /repos/{owner}/{repo}/releases`).
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubRelease {
    pub id: u64,
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    pub html_url: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub author: Option<GitHubUser>,
}

/// Raw result of a generic GET: parsed JSON plus header metadata.
#[derive(Debug, Clone)]
pub struct GitHubResponse {
    pub status: u16,
    pub json: serde_json::Value,
    pub links: PaginationLinks,
    pub rate_limit: Option<RateLimit>,
}

/// GitHub API client bound to a shared [`WnclClient`].
#[derive(Clone)]
pub struct GitHubClient {
    client: WnclClient,
    token: Option<String>,
    base_url: String,
    api_version: String,
}

impl fmt::Debug for GitHubClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubClient")
            .field("base_url", &self.base_url)
            .field("api_version", &self.api_version)
            .field("has_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl GitHubClient {
    /// Create a client for `https://api.github.com`, reading the
    /// token from `WNCL_GITHUB_TOKEN` / `GITHUB_TOKEN`. Without a
    /// token, public endpoints still work at the lower anonymous
    /// rate limit.
    pub fn new(client: WnclClient) -> Self {
        let token = GITHUB_TOKEN_ENV_VARS
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .find(|v| !v.trim().is_empty());
        Self {
            client,
            token,
            base_url: GITHUB_API_BASE.to_string(),
            api_version: GITHUB_API_VERSION.to_string(),
        }
    }

    /// Override the token (e.g. from a credential store).
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token.filter(|t| !t.is_empty());
        self
    }

    /// Point at a GitHub Enterprise API base (`https://host/api/v3`)
    /// or a local mock (`http://127.0.0.1:port`, loopback only —
    /// plain HTTP elsewhere would expose the token).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Result<Self, WnclError> {
        self.base_url = validate_base_url(&base_url.into())?;
        Ok(self)
    }

    pub fn with_api_version(mut self, version: impl Into<String>) -> Self {
        self.api_version = version.into();
        self
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `GET /repos/{owner}/{repo}`.
    pub async fn repo(&self, owner: &str, repo: &str) -> Result<GitHubRepo, WnclError> {
        let path = format!(
            "/repos/{}/{}",
            encode_segment(&validate_owner(owner)?),
            encode_segment(&validate_repo_name(repo)?)
        );
        let resp = self.get_path(&path).await?;
        serde_json::from_value(resp.json)
            .map_err(|e| WnclError::Transport(format!("invalid GitHub repo response: {e}")))
    }

    /// `GET /repos/{owner}/{repo}/releases?page=&per_page=`.
    /// `per_page` must be within GitHub's 1..=100 bound.
    pub async fn list_releases(
        &self,
        owner: &str,
        repo: &str,
        page: u32,
        per_page: u32,
    ) -> Result<GitHubPage<GitHubRelease>, WnclError> {
        if page == 0 {
            return Err(WnclError::InvalidConfig("page must be at least 1".into()));
        }
        if !(1..=100).contains(&per_page) {
            return Err(WnclError::InvalidConfig(
                "per_page must be within 1..=100".into(),
            ));
        }
        let path = format!(
            "/repos/{}/{}/releases?page={page}&per_page={per_page}",
            encode_segment(&validate_owner(owner)?),
            encode_segment(&validate_repo_name(repo)?)
        );
        let resp = self.get_path(&path).await?;
        let items: Vec<GitHubRelease> = serde_json::from_value(resp.json)
            .map_err(|e| WnclError::Transport(format!("invalid GitHub releases response: {e}")))?;
        Ok(GitHubPage {
            items,
            links: resp.links,
            rate_limit: resp.rate_limit,
        })
    }

    /// Follow a pagination `next` URL from a previous page. The URL
    /// must belong to the configured API base, or the request (and
    /// its `Authorization` header) is refused.
    pub async fn list_releases_next(
        &self,
        page: &GitHubPage<GitHubRelease>,
    ) -> Result<Option<GitHubPage<GitHubRelease>>, WnclError> {
        let Some(next) = &page.links.next else {
            return Ok(None);
        };
        let resp = self.get_url(next).await?;
        let items: Vec<GitHubRelease> = serde_json::from_value(resp.json)
            .map_err(|e| WnclError::Transport(format!("invalid GitHub releases response: {e}")))?;
        Ok(Some(GitHubPage {
            items,
            links: resp.links,
            rate_limit: resp.rate_limit,
        }))
    }

    /// Generic read-only GET against an API path such as
    /// `/repos/{owner}/{repo}/tags`. Paths must be absolute and stay
    /// on the configured base.
    pub async fn get_path(&self, path: &str) -> Result<GitHubResponse, WnclError> {
        if !path.starts_with('/') || path.starts_with("//") || path.contains("://") {
            return Err(WnclError::InvalidUrl(format!(
                "GitHub API path must be absolute and stay on the API base: {path:?}"
            )));
        }
        if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(WnclError::InvalidUrl(format!(
                "GitHub API path contains whitespace: {path:?}"
            )));
        }
        self.get_url(&format!("{}{path}", self.base_url)).await
    }

    /// GET an absolute API URL (e.g. a pagination link). Refused
    /// unless it is under the configured base URL, so the token can
    /// never be sent to another host.
    pub async fn get_url(&self, url: &str) -> Result<GitHubResponse, WnclError> {
        self.validate_api_url(url)?;
        let mut req = WnclRequest::new(Method::Get, url.to_string())
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", self.api_version.clone());
        if let Some(token) = &self.token {
            if token.chars().any(|c| c.is_control()) {
                return Err(WnclError::InvalidConfig(
                    "GitHub token contains control characters".into(),
                ));
            }
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let resp = self.client.request(req).await?;
        Self::interpret(resp)
    }

    fn validate_api_url(&self, url: &str) -> Result<(), WnclError> {
        let under_base = url == self.base_url
            || url
                .strip_prefix(&self.base_url)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?'));
        if !under_base {
            return Err(WnclError::InvalidUrl(format!(
                "refusing to send GitHub credentials outside the API base {}: {}",
                self.base_url,
                crate::proxy::redact_url(url)
            )));
        }
        Ok(())
    }

    fn interpret(resp: WnclResponse) -> Result<GitHubResponse, WnclError> {
        let links = resp
            .header("link")
            .map(parse_link_header)
            .unwrap_or_default();
        let rate_limit = parse_rate_limit(&resp);
        if resp.status >= 400 {
            return Err(map_error_response(&resp, now_epoch_secs()));
        }
        let json = if resp.body.is_empty() {
            serde_json::Value::Null
        } else {
            resp.json()?
        };
        Ok(GitHubResponse {
            status: resp.status,
            json,
            links,
            rate_limit,
        })
    }
}

fn validate_base_url(base: &str) -> Result<String, WnclError> {
    let base = base.trim_end_matches('/');
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| WnclError::InvalidUrl(format!("API base URL has no scheme: {base}")))?;
    if rest.contains('@') || base.contains('?') || base.contains('#') {
        return Err(WnclError::InvalidUrl(
            "API base URL must not embed credentials or a query string".into(),
        ));
    }
    let host = rest.split('/').next().unwrap_or_default();
    let host_name = host
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
        .map_or(host, |(h, _)| h);
    match scheme {
        "https" if !host_name.is_empty() => Ok(base.to_string()),
        // Plain HTTP only for loopback mocks in tests; a token must
        // never cross the network unencrypted.
        "http" if matches!(host_name, "127.0.0.1" | "localhost" | "[::1]") => Ok(base.to_string()),
        _ => Err(WnclError::InvalidUrl(format!(
            "GitHub API base must be https:// (http:// only for loopback): {base}"
        ))),
    }
}

fn validate_owner(owner: &str) -> Result<String, WnclError> {
    // GitHub logins: alphanumeric or single hyphens, max 39 chars,
    // not starting or ending with a hyphen.
    let ok = !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if ok {
        Ok(owner.to_string())
    } else {
        Err(WnclError::InvalidConfig(format!(
            "invalid GitHub owner name: {owner:?}"
        )))
    }
}

fn validate_repo_name(repo: &str) -> Result<String, WnclError> {
    let ok = !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(repo.to_string())
    } else {
        Err(WnclError::InvalidConfig(format!(
            "invalid GitHub repository name: {repo:?}"
        )))
    }
}

/// Percent-encode one path segment (unreserved characters pass
/// through). Names are validated before this, so it is defence in
/// depth rather than the only barrier.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn parse_rate_limit(resp: &WnclResponse) -> Option<RateLimit> {
    let parse = |name: &str| resp.header(name).and_then(|v| v.trim().parse::<u64>().ok());
    let limit = parse("x-ratelimit-limit");
    let remaining = parse("x-ratelimit-remaining");
    let reset = parse("x-ratelimit-reset");
    if limit.is_none() && remaining.is_none() && reset.is_none() {
        None
    } else {
        Some(RateLimit {
            limit,
            remaining,
            reset_epoch_secs: reset,
        })
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Map an error response to the unified error categories. GitHub
/// signals rate limiting with 403 or 429 plus `Retry-After`, an
/// exhausted `x-ratelimit-remaining`, or a "rate limit" message in
/// the body; a bare 403 is a plain forbidden, not a rate limit.
fn map_error_response(resp: &WnclResponse, now_epoch: u64) -> WnclError {
    let retry_after = resp
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let remaining = resp
        .header("x-ratelimit-remaining")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let reset = resp
        .header("x-ratelimit-reset")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let body_mentions_rate_limit = resp.body_text().to_ascii_lowercase().contains("rate limit");
    let rate_limited = resp.status == 429
        || (resp.status == 403
            && (retry_after.is_some() || remaining == Some(0) || body_mentions_rate_limit));
    if rate_limited {
        let retry_after_secs =
            retry_after.or_else(|| reset.map(|reset| reset.saturating_sub(now_epoch)));
        WnclError::RateLimited { retry_after_secs }
    } else {
        WnclError::HttpStatus {
            status: resp.status,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WnclConfig;
    use std::sync::{Arc, Mutex};

    fn client_no_proxy() -> WnclClient {
        let mut cfg = WnclConfig::default();
        cfg.network.proxy_from_env = false;
        cfg.network.max_retries = 0;
        WnclClient::new(cfg).unwrap()
    }

    fn response(status: u16, headers: &[(&str, &str)], body: &str) -> WnclResponse {
        WnclResponse {
            status,
            version: "HTTP/2".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn parses_link_header() {
        let links = parse_link_header(
            "<https://api.github.com/repos/o/r/releases?page=2>; rel=\"next\", \
             <https://api.github.com/repos/o/r/releases?page=5>; rel=\"last\"",
        );
        assert_eq!(
            links.next.as_deref(),
            Some("https://api.github.com/repos/o/r/releases?page=2")
        );
        assert_eq!(
            links.last.as_deref(),
            Some("https://api.github.com/repos/o/r/releases?page=5")
        );
        assert_eq!(links.prev, None);
        assert_eq!(parse_link_header("garbage"), PaginationLinks::default());
    }

    #[test]
    fn maps_rate_limits() {
        // 403 + exhausted quota + reset time.
        let err = map_error_response(
            &response(
                403,
                &[
                    ("x-ratelimit-remaining", "0"),
                    ("x-ratelimit-reset", "1700003600"),
                ],
                r#"{"message":"API rate limit exceeded"}"#,
            ),
            1_700_000_000,
        );
        assert!(
            matches!(
                err,
                WnclError::RateLimited {
                    retry_after_secs: Some(3600)
                }
            ),
            "{err:?}"
        );
        // 429 + Retry-After wins over reset arithmetic.
        let err = map_error_response(
            &response(429, &[("retry-after", "42")], "{}"),
            1_700_000_000,
        );
        assert!(matches!(
            err,
            WnclError::RateLimited {
                retry_after_secs: Some(42)
            }
        ));
        // Secondary rate limit: 403 with Retry-After only.
        let err = map_error_response(
            &response(403, &[("retry-after", "60")], "{}"),
            1_700_000_000,
        );
        assert!(matches!(
            err,
            WnclError::RateLimited {
                retry_after_secs: Some(60)
            }
        ));
        // Bare 403 is forbidden, not a rate limit.
        let err = map_error_response(&response(403, &[], r#"{"message":"Forbidden"}"#), 0);
        assert!(matches!(err, WnclError::HttpStatus { status: 403 }));
        let err = map_error_response(&response(404, &[], "{}"), 0);
        assert!(matches!(err, WnclError::HttpStatus { status: 404 }));
    }

    #[test]
    fn validates_names_and_base_url() {
        assert!(validate_owner("octocat").is_ok());
        assert!(validate_owner("-bad").is_err());
        assert!(validate_owner("bad/name").is_err());
        assert!(validate_owner("").is_err());
        assert!(validate_repo_name("Hello-World").is_ok());
        assert!(validate_repo_name("..").is_err());
        assert!(validate_repo_name("a/b").is_err());

        let gh = GitHubClient::new(client_no_proxy());
        assert!(gh.clone().with_base_url("http://example.com").is_err());
        assert!(
            gh.clone()
                .with_base_url("https://user:pass@api.example.com")
                .is_err()
        );
        let gh = gh.with_base_url("https://ghe.example.com/api/v3/").unwrap();
        assert_eq!(gh.base_url(), "https://ghe.example.com/api/v3");
    }

    #[tokio::test]
    async fn refuses_to_send_token_off_base() {
        let gh = GitHubClient::new(client_no_proxy()).with_token(Some("secret-token-123".into()));
        assert!(!format!("{gh:?}").contains("secret-token-123"));
        // Suffix trick and plain foreign host are both refused
        // before any network traffic.
        for url in [
            "https://api.github.com.evil.example/repos/o/r",
            "https://evil.example/repos/o/r",
            "https://api.github.com@evil.example/repos/o/r",
        ] {
            let err = gh.get_url(url).await.unwrap_err();
            assert!(matches!(err, WnclError::InvalidUrl(_)), "{url}: {err:?}");
            assert!(!err.to_string().contains("secret-token-123"));
        }
        assert!(gh.get_path("//evil.example/x").await.is_err());
        assert!(gh.get_path("repos/o/r").await.is_err());
    }

    /// Local mock API: verifies headers, pagination parsing, and
    /// rate-limit metadata without touching the network.
    #[tokio::test]
    async fn mock_api_releases_round_trip() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured2 = captured.clone();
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
            *captured2.lock().unwrap() = head;
            let body = r#"[{"id":1,"tag_name":"v1.0.0","name":"First","draft":false,"prerelease":false,"html_url":"https://github.com/o/r/releases/v1.0.0","published_at":"2026-01-01T00:00:00Z","author":{"login":"octocat"}}]"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 link: <http://{addr}/repos/o/r/releases?page=2&per_page=1>; rel=\"next\"\r\n\
                 x-ratelimit-limit: 5000\r\nx-ratelimit-remaining: 4999\r\n\
                 x-ratelimit-reset: 1700003600\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let gh = GitHubClient::new(client_no_proxy())
            .with_token(Some("secret-token-123".into()))
            .with_base_url(format!("http://{addr}"))
            .unwrap();
        let page = gh.list_releases("o", "r", 1, 1).await.unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].tag_name, "v1.0.0");
        assert_eq!(
            page.items[0].author.as_ref().map(|a| a.login.as_str()),
            Some("octocat")
        );
        assert!(page.links.next.as_deref().unwrap().contains("page=2"));
        assert_eq!(page.rate_limit.unwrap().remaining, Some(4999));

        let head = captured.lock().unwrap().to_ascii_lowercase();
        assert!(
            head.starts_with("get /repos/o/r/releases?page=1&per_page=1"),
            "{head}"
        );
        assert!(
            head.contains("accept: application/vnd.github+json"),
            "{head}"
        );
        assert!(
            head.contains(&format!("x-github-api-version: {GITHUB_API_VERSION}")),
            "{head}"
        );
        assert!(
            head.contains("authorization: bearer secret-token-123"),
            "{head}"
        );
    }

    #[tokio::test]
    async fn mock_api_rate_limit_maps_to_rate_limited() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 || line == "\r\n" {
                    break;
                }
            }
            let body = r#"{"message":"API rate limit exceeded"}"#;
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nx-ratelimit-remaining: 0\r\n\
                 retry-after: 120\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
        });

        let gh = GitHubClient::new(client_no_proxy())
            .with_token(None)
            .with_base_url(format!("http://{addr}"))
            .unwrap();
        let err = gh.repo("octocat", "Hello-World").await.unwrap_err();
        assert!(
            matches!(
                err,
                WnclError::RateLimited {
                    retry_after_secs: Some(120)
                }
            ),
            "{err:?}"
        );
    }
}
