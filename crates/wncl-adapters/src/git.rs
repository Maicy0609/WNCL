//! Git HTTPS adapter: drives the system `git` binary.
//!
//! WNCL replaces Git SSH with Git HTTPS (see the README capability
//! boundary), so this adapter only accepts `https://` remotes plus
//! local paths / `file://` (for local bare repositories and tests).
//! SSH-style URLs are rejected with the HTTPS equivalent spelled out.
//!
//! Credential handling, by construction:
//!
//! * The token comes from `WNCL_GIT_TOKEN` / `GITHUB_TOKEN` (or an
//!   explicit builder call) and reaches git only through the child
//!   process environment: a credential-helper script injected via
//!   `GIT_CONFIG_*` environment variables echoes
//!   `$WNCL_GIT_TOKEN`. The token value itself never appears in argv,
//!   in a URL, on disk, or in logs / `Debug` output.
//! * Proxy settings come from the shared [`WnclClient`] (adapters do
//!   not read proxy configuration on their own) and are injected the
//!   same way: `http.proxy` / `https.proxy` via `GIT_CONFIG_*` plus
//!   the conventional `https_proxy` environment variables. Proxy
//!   credentials therefore stay out of argv and logs too.
//! * Child output is redacted (exact secret values plus URL
//!   credentials) before it can reach an error message.
//! * `protocol.allow=never` with only `https` (and `file` for local
//!   targets) re-enabled means a repository whose configured remote
//!   is SSH or `ext::` cannot smuggle a non-Web transport past the
//!   URL validation applied to explicit arguments.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::client::WnclClient;
use crate::error::WnclError;

/// Environment variables the adapter reads its token from, in order.
pub const GIT_TOKEN_ENV_VARS: [&str; 2] = ["WNCL_GIT_TOKEN", "GITHUB_TOKEN"];
/// Environment variable for the HTTPS username paired with the token.
pub const GIT_USERNAME_ENV_VAR: &str = "WNCL_GIT_USERNAME";

const DEFAULT_USERNAME: &str = "x-access-token";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// What kind of remote a validated git URL points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitRemoteKind {
    /// `https://` remote; proxy and token injection apply.
    Https,
    /// Local path or `file://` URL; no proxy, no token.
    Local,
}

/// Validate a git remote URL / local path for WNCL use.
///
/// Accepts `https://` URLs without embedded credentials, `file://`
/// URLs, and local paths. Rejects SSH (`ssh://`, `git@host:path`),
/// plain `http://`, other schemes, and URLs with embedded
/// credentials or query strings (a common place tokens hide), with
/// the HTTPS alternative in the message where one can be derived.
pub fn validate_git_url(url: &str) -> Result<GitRemoteKind, WnclError> {
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(WnclError::InvalidUrl(
            "git URL is empty or contains whitespace".into(),
        ));
    }
    if url.starts_with('-') {
        // Would be parsed as a git option, not a repository.
        return Err(WnclError::InvalidUrl(format!(
            "git URL must not start with '-': {url}"
        )));
    }
    if let Some((scheme, rest)) = url.split_once("://") {
        return match scheme.to_ascii_lowercase().as_str() {
            "https" => validate_https_url(url, rest).map(|()| GitRemoteKind::Https),
            "file" => validate_file_url(url, rest).map(|()| GitRemoteKind::Local),
            "http" => Err(WnclError::InvalidUrl(format!(
                "plain http:// git remotes leak credentials; use {} instead",
                https_alternative(url).unwrap_or_else(|| "the https:// equivalent".into())
            ))),
            "ssh" | "git+ssh" | "ssh+git" | "git" => Err(ssh_rejection(url)),
            other => Err(WnclError::InvalidUrl(format!(
                "git transport '{other}' is not supported by WNCL; \
                 use an https:// remote URL"
            ))),
        };
    }
    if is_scp_like(url) {
        return Err(ssh_rejection(url));
    }
    if url.contains("::") {
        // e.g. ext::sh -c ... — a command transport, never a repo.
        return Err(WnclError::InvalidUrl(format!(
            "git transport in '{url}' is not supported by WNCL; \
             use an https:// remote URL"
        )));
    }
    if url.starts_with('~') {
        return Err(WnclError::InvalidUrl(format!(
            "'~' is not expanded for git paths; use an absolute path instead of {url}"
        )));
    }
    Ok(GitRemoteKind::Local)
}

fn validate_https_url(url: &str, rest: &str) -> Result<(), WnclError> {
    if url.contains('?') || url.contains('#') {
        return Err(WnclError::InvalidUrl(
            "https git URLs must not carry a query string or fragment \
             (tokens belong in WNCL_GIT_TOKEN, not the URL)"
                .into(),
        ));
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return Err(WnclError::InvalidUrl(format!(
            "git URL must not embed credentials; remove the userinfo and \
             set WNCL_GIT_TOKEN instead: {}",
            https_alternative(url).unwrap_or_else(|| "https://<host>/<path>".into())
        )));
    }
    let host = authority
        .rsplit_once(':')
        .filter(|(h, p)| !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map_or(authority, |(h, _)| h);
    if host.is_empty() {
        return Err(WnclError::InvalidUrl(format!(
            "https git URL has no host: {url}"
        )));
    }
    if path.trim_matches('/').is_empty() {
        return Err(WnclError::InvalidUrl(format!(
            "https git URL has no repository path: {url}"
        )));
    }
    Ok(())
}

fn validate_file_url(url: &str, rest: &str) -> Result<(), WnclError> {
    if url.contains('?') || url.contains('#') {
        return Err(WnclError::InvalidUrl(format!(
            "file:// git URL must not carry a query string or fragment: {url}"
        )));
    }
    // file:///abs/path or file://localhost/abs/path only.
    let path = rest
        .strip_prefix("localhost/")
        .map(|p| format!("/{p}"))
        .or_else(|| rest.strip_prefix('/').map(|p| format!("/{p}")));
    match path {
        Some(p) if p.len() > 1 => Ok(()),
        _ => Err(WnclError::InvalidUrl(format!(
            "file:// git URL must be file:///absolute/path: {url}"
        ))),
    }
}

/// `user@host:path` (scp-like SSH syntax). A Windows drive path
/// (`C:\repo`) and plain local paths with a colon deep inside are
/// not scp-like.
fn is_scp_like(url: &str) -> bool {
    let Some((before, _)) = url.split_once(':') else {
        return false;
    };
    if before.len() == 1 && before.chars().all(|c| c.is_ascii_alphabetic()) {
        return false; // Windows drive letter
    }
    !before.contains('/') && (before.contains('@') || before.contains('.'))
}

fn ssh_rejection(url: &str) -> WnclError {
    match https_alternative(url) {
        Some(https) => WnclError::InvalidUrl(format!(
            "SSH git remotes are not available in a Web-only environment; \
             use the HTTPS equivalent instead: {https}"
        )),
        None => WnclError::InvalidUrl(
            "SSH git remotes are not available in a Web-only environment; \
             use the https:// equivalent of the remote URL instead"
                .into(),
        ),
    }
}

/// Derive the `https://` equivalent of an SSH / HTTP git URL, with
/// any userinfo stripped. `None` when the shape is not recognised.
fn https_alternative(url: &str) -> Option<String> {
    if let Some((scheme, rest)) = url.split_once("://") {
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "ssh" | "git+ssh" | "ssh+git" | "git" | "http" | "https"
        ) {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        // Drop an explicit SSH port; HTTPS uses its own default.
        let host = host_port
            .rsplit_once(':')
            .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
            .map_or(host_port, |(h, _)| h);
        if host.is_empty() || path.is_empty() {
            return None;
        }
        return Some(format!("https://{host}/{path}"));
    }
    // scp-like: user@host:path (path may start with / or ~/)
    let (before, path) = url.split_once(':')?;
    let host = before.rsplit_once('@').map_or(before, |(_, h)| h);
    let path = path.trim_start_matches('/').trim_start_matches("~/");
    if host.is_empty() || path.is_empty() {
        return None;
    }
    Some(format!("https://{host}/{path}"))
}

fn validate_ref_name(kind: &str, name: &str) -> Result<(), WnclError> {
    let bad = name.is_empty()
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with(".lock")
        || name.contains("..")
        || name.contains("//")
        || name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c));
    if bad {
        return Err(WnclError::InvalidConfig(format!(
            "invalid git {kind} name: {name:?}"
        )));
    }
    Ok(())
}

fn validate_remote_name(name: &str) -> Result<(), WnclError> {
    if name.is_empty()
        || name.starts_with('-')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(WnclError::InvalidConfig(format!(
            "invalid git remote name: {name:?}"
        )));
    }
    Ok(())
}

fn validate_refspec(refspec: &str) -> Result<(), WnclError> {
    let body = refspec.strip_prefix('+').unwrap_or(refspec);
    if body.is_empty() {
        return Err(WnclError::InvalidConfig("empty git refspec".into()));
    }
    for side in body.split(':') {
        if side.is_empty() {
            // ":branch" deletes a remote branch; that is a deliberate
            // destructive operation, not a default push.
            return Err(WnclError::InvalidConfig(format!(
                "git refspec with an empty side (branch deletion) is not \
                 supported by this adapter: {refspec:?}"
            )));
        }
        validate_ref_name("refspec", side)?;
    }
    Ok(())
}

fn validate_repo_path(path: &Path) -> Result<(), WnclError> {
    if path.as_os_str().is_empty() {
        return Err(WnclError::InvalidConfig("empty repository path".into()));
    }
    Ok(())
}

/// Options for [`GitAdapter::clone_repo`].
#[derive(Debug, Clone, Default)]
pub struct CloneOptions {
    /// Branch (or tag) to check out instead of the remote HEAD.
    pub branch: Option<String>,
    /// Shallow-clone depth; must be at least 1 when set.
    pub depth: Option<u32>,
    /// Clone as a bare repository.
    pub bare: bool,
}

/// Options for [`GitAdapter::push`].
#[derive(Debug, Clone, Default)]
pub struct PushOptions {
    /// Set the upstream tracking branch (`-u`).
    pub set_upstream: bool,
    /// `--force-with-lease`: the only force mode offered, because a
    /// plain `--force` can silently discard other people's commits.
    pub force_with_lease: bool,
}

/// Options for [`GitAdapter::pull`].
#[derive(Debug, Clone)]
pub struct PullOptions {
    /// Fast-forward only (default): automation should not create
    /// surprise merge commits or stop on a conflicted merge.
    pub ff_only: bool,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self { ff_only: true }
    }
}

/// A fully constructed git invocation: the dry-run form of every
/// adapter operation. `args` never contains credentials; secrets
/// live only in the (private) environment map, and both `Debug` and
/// [`GitCommand::describe`] redact them.
#[derive(Clone)]
pub struct GitCommand {
    operation: String,
    program: PathBuf,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    env: Vec<(String, String)>,
    env_remove: Vec<String>,
}

impl GitCommand {
    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn args(&self) -> &[String] {
        &self.args
    }

    pub fn cwd(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Names of environment variables set for the child. Values are
    /// deliberately not exposed: some of them carry credentials.
    pub fn env_keys(&self) -> Vec<&str> {
        self.env.iter().map(|(k, _)| k.as_str()).collect()
    }

    /// One-line, log-safe rendering: program, arguments (credential
    /// free by construction), and environment variable names only.
    pub fn describe(&self) -> String {
        let mut out = self.program.display().to_string();
        for arg in &self.args {
            out.push(' ');
            out.push_str(arg);
        }
        if !self.env.is_empty() {
            out.push_str("  [env: ");
            out.push_str(&self.env_keys().join(", "));
            out.push(']');
        }
        out
    }
}

impl fmt::Debug for GitCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitCommand")
            .field("operation", &self.operation)
            .field("program", &self.program)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env_keys", &self.env_keys())
            .finish_non_exhaustive()
    }
}

/// Captured output of a successful git invocation. Both streams are
/// already redacted.
#[derive(Debug, Clone)]
pub struct GitOutput {
    pub operation: String,
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// True when a stream exceeded the adapter's output cap and was
    /// truncated; parsers refuse truncated output.
    pub truncated: bool,
}

/// One `git status --porcelain=v1` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitStatusEntry {
    /// Index (staged) status code, e.g. `'M'`, `'A'`, `'?'`.
    pub index_status: char,
    /// Worktree status code.
    pub worktree_status: char,
    pub path: String,
    /// Original path for renames/copies.
    pub orig_path: Option<String>,
}

/// Parsed `git status` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitStatus {
    /// Current branch, or `None` for a detached HEAD.
    pub branch: Option<String>,
    pub entries: Vec<GitStatusEntry>,
}

impl GitStatus {
    pub fn is_clean(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One ref from `git ls-remote`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRef {
    pub oid: String,
    pub name: String,
}

/// Parse `git status --porcelain=v1 -z --branch` output. The `-z`
/// form keeps paths with spaces intact; rename entries carry the
/// original path as the following NUL-separated field.
pub fn parse_status_porcelain_z(text: &str) -> GitStatus {
    let mut branch = None;
    let mut entries = Vec::new();
    let mut fields = text.split('\0').filter(|f| !f.is_empty()).peekable();
    while let Some(field) = fields.next() {
        if let Some(rest) = field.strip_prefix("## ") {
            branch = parse_branch_header(rest);
            continue;
        }
        let mut chars = field.chars();
        let (Some(index_status), Some(worktree_status), Some(' ')) =
            (chars.next(), chars.next(), chars.next())
        else {
            continue;
        };
        let path = chars.collect::<String>();
        let orig_path = if matches!(index_status, 'R' | 'C') || matches!(worktree_status, 'R' | 'C')
        {
            fields.next().map(str::to_string)
        } else {
            None
        };
        entries.push(GitStatusEntry {
            index_status,
            worktree_status,
            path,
            orig_path,
        });
    }
    GitStatus { branch, entries }
}

fn parse_branch_header(rest: &str) -> Option<String> {
    if rest.starts_with("HEAD") {
        return None; // detached HEAD
    }
    let name = rest
        .strip_prefix("No commits yet on ")
        .unwrap_or(rest)
        .split("...")
        .next()
        .unwrap_or(rest)
        .split(" [")
        .next()
        .unwrap_or(rest)
        .trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Parse `git ls-remote` output (`<oid>\t<ref>` per line).
pub fn parse_ls_remote(text: &str) -> Vec<GitRef> {
    text.lines()
        .filter_map(|line| {
            let (oid, name) = line.split_once('\t')?;
            let oid = oid.trim();
            if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            Some(GitRef {
                oid: oid.to_string(),
                name: name.trim().to_string(),
            })
        })
        .collect()
}

/// Which transports a command may use, and therefore whether proxy /
/// token injection applies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NetworkNeed {
    /// Purely local operation (status, rev-parse).
    None,
    Https,
    Local,
    /// Named remote: the URL lives in the repository config, so both
    /// https and file must be allowed (ssh stays blocked).
    UnknownRemote,
}

/// Git adapter bound to a shared [`WnclClient`] for proxy settings.
#[derive(Clone)]
pub struct GitAdapter {
    client: WnclClient,
    git_program: PathBuf,
    token: Option<String>,
    username: String,
    timeout: Duration,
    max_output_bytes: usize,
}

impl fmt::Debug for GitAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitAdapter")
            .field("git_program", &self.git_program)
            .field("has_token", &self.token.is_some())
            .field("username", &self.username)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl GitAdapter {
    /// Create an adapter reading the token from `WNCL_GIT_TOKEN` /
    /// `GITHUB_TOKEN` and the username from `WNCL_GIT_USERNAME`
    /// (default `x-access-token`, which GitHub accepts for tokens).
    pub fn new(client: WnclClient) -> Self {
        let token = GIT_TOKEN_ENV_VARS
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .find(|v| !v.trim().is_empty());
        let username = std::env::var(GIT_USERNAME_ENV_VAR)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_USERNAME.to_string());
        Self {
            client,
            git_program: PathBuf::from("git"),
            token,
            username,
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }

    /// Override the token (e.g. from a credential store). `None`
    /// disables token authentication; public clones still work.
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token.filter(|t| !t.is_empty());
        self
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = username.into();
        self
    }

    /// Use a specific git binary instead of `git` from `PATH`.
    pub fn with_git_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.git_program = program.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    // -- command construction (dry-run) --------------------------------

    pub fn build_clone(
        &self,
        url: &str,
        dest: &Path,
        options: &CloneOptions,
    ) -> Result<GitCommand, WnclError> {
        let kind = validate_git_url(url)?;
        validate_repo_path(dest)?;
        if dest.to_string_lossy().starts_with('-') {
            return Err(WnclError::InvalidConfig(format!(
                "clone destination must not start with '-': {}",
                dest.display()
            )));
        }
        if let Some(branch) = &options.branch {
            validate_ref_name("branch", branch)?;
        }
        if options.depth == Some(0) {
            return Err(WnclError::InvalidConfig(
                "clone depth must be at least 1".into(),
            ));
        }
        let mut args = vec!["clone".to_string()];
        if options.bare {
            args.push("--bare".into());
        }
        if let Some(branch) = &options.branch {
            args.push("--branch".into());
            args.push(branch.clone());
        }
        if let Some(depth) = options.depth {
            args.push("--depth".into());
            args.push(depth.to_string());
        }
        args.push("--".into());
        args.push(url.to_string());
        args.push(dest.to_string_lossy().into_owned());
        self.command("clone", args, None, need_for(kind))
    }

    pub fn build_fetch(
        &self,
        repo: &Path,
        remote: Option<&str>,
        branch: Option<&str>,
    ) -> Result<GitCommand, WnclError> {
        let (remote, need) = self.classify_remote(remote.unwrap_or("origin"))?;
        if let Some(branch) = branch {
            validate_ref_name("branch", branch)?;
        }
        let mut args = repo_args(repo, "fetch")?;
        args.push("--".into());
        args.push(remote);
        if let Some(branch) = branch {
            args.push(branch.to_string());
        }
        self.command("fetch", args, None, need)
    }

    pub fn build_pull(
        &self,
        repo: &Path,
        remote: Option<&str>,
        branch: Option<&str>,
        options: &PullOptions,
    ) -> Result<GitCommand, WnclError> {
        let (remote, need) = self.classify_remote(remote.unwrap_or("origin"))?;
        if let Some(branch) = branch {
            validate_ref_name("branch", branch)?;
        }
        let mut args = repo_args(repo, "pull")?;
        if options.ff_only {
            args.push("--ff-only".into());
        }
        args.push("--".into());
        args.push(remote);
        if let Some(branch) = branch {
            args.push(branch.to_string());
        }
        self.command("pull", args, None, need)
    }

    /// `remote` may be a configured remote name, an `https://` URL,
    /// or a local path / `file://` URL (e.g. a local bare repo).
    /// A bare name is treated as a configured remote, matching git;
    /// write `./name` to force a local directory of that name (which
    /// also keeps the token out of the child environment).
    pub fn build_push(
        &self,
        repo: &Path,
        remote: &str,
        refspec: Option<&str>,
        options: &PushOptions,
    ) -> Result<GitCommand, WnclError> {
        let (remote, need) = self.classify_remote(remote)?;
        if let Some(refspec) = refspec {
            validate_refspec(refspec)?;
        }
        let mut args = repo_args(repo, "push")?;
        if options.set_upstream {
            args.push("--set-upstream".into());
        }
        if options.force_with_lease {
            args.push("--force-with-lease".into());
        }
        args.push("--".into());
        args.push(remote);
        if let Some(refspec) = refspec {
            args.push(refspec.to_string());
        }
        self.command("push", args, None, need)
    }

    pub fn build_status(&self, repo: &Path) -> Result<GitCommand, WnclError> {
        let mut args = repo_args(repo, "status")?;
        args.extend([
            "--porcelain=v1".into(),
            "-z".into(),
            "--branch".into(),
            "--untracked-files=normal".into(),
        ]);
        self.command("status", args, None, NetworkNeed::None)
    }

    pub fn build_ls_remote(
        &self,
        url: &str,
        pattern: Option<&str>,
    ) -> Result<GitCommand, WnclError> {
        let kind = validate_git_url(url)?;
        if let Some(pattern) = pattern {
            let bad = pattern.starts_with('-')
                || pattern
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || "~^:?[]\\".contains(c));
            if bad {
                return Err(WnclError::InvalidConfig(format!(
                    "invalid ls-remote pattern: {pattern:?}"
                )));
            }
        }
        let mut args = vec!["ls-remote".to_string(), "--".into(), url.to_string()];
        if let Some(pattern) = pattern {
            args.push(pattern.to_string());
        }
        self.command("ls-remote", args, None, need_for(kind))
    }

    pub fn build_rev_parse_head(&self, repo: &Path) -> Result<GitCommand, WnclError> {
        let mut args = repo_args(repo, "rev-parse")?;
        args.extend(["--verify".into(), "HEAD".into()]);
        self.command("rev-parse", args, None, NetworkNeed::None)
    }

    fn classify_remote(&self, remote: &str) -> Result<(String, NetworkNeed), WnclError> {
        // Backslash covers Windows paths (C:\repo\bare.git), which
        // contain no '/' and would otherwise be misread as a remote
        // name and rejected by validate_remote_name.
        let looks_like_url_or_path = remote.contains("://")
            || remote.contains('/')
            || remote.contains('\\')
            || is_scp_like(remote)
            || remote.contains("::");
        if looks_like_url_or_path {
            let kind = validate_git_url(remote)?;
            Ok((remote.to_string(), need_for(kind)))
        } else {
            validate_remote_name(remote)?;
            Ok((remote.to_string(), NetworkNeed::UnknownRemote))
        }
    }

    fn command(
        &self,
        operation: &str,
        args: Vec<String>,
        cwd: Option<PathBuf>,
        need: NetworkNeed,
    ) -> Result<GitCommand, WnclError> {
        if self.timeout.is_zero() {
            return Err(WnclError::InvalidConfig(
                "git timeout must not be zero".into(),
            ));
        }
        let mut env: Vec<(String, String)> = Vec::new();
        // Inherited variables that could redirect the repository,
        // prompt for credentials, invoke SSH, or trace credentials
        // into a log. The adapter's own configuration is authoritative.
        let mut env_remove: Vec<String> = [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_SSH_VARIANT",
            "GIT_TRACE",
            "GIT_TRACE_PACKET",
            "GIT_TRACE_CURL",
            "GIT_TRACE_REFS",
            "GIT_TRACE_SETUP",
            "GITHUB_TOKEN",
            "WNCL_GIT_TOKEN",
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "no_proxy",
            "NO_PROXY",
            "GIT_CONFIG_COUNT",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        env.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));

        let mut config: Vec<(String, String)> = Vec::new();
        if need != NetworkNeed::None {
            config.push(("protocol.allow".into(), "never".into()));
            if matches!(need, NetworkNeed::Https | NetworkNeed::UnknownRemote) {
                config.push(("protocol.https.allow".into(), "always".into()));
            }
            if matches!(need, NetworkNeed::Local | NetworkNeed::UnknownRemote) {
                config.push(("protocol.file.allow".into(), "always".into()));
            }
        }

        if matches!(need, NetworkNeed::Https | NetworkNeed::UnknownRemote) {
            let proxy = self.client.proxy();
            if let Some(url) = proxy.https_url().or_else(|| proxy.http_url()) {
                // Via GIT_CONFIG_* environment, never argv: the proxy
                // URL may embed credentials.
                config.push(("http.proxy".into(), url.to_string()));
                config.push(("https.proxy".into(), url.to_string()));
                env.push(("https_proxy".into(), url.to_string()));
                env.push(("HTTPS_PROXY".into(), url.to_string()));
                let http = proxy.http_url().unwrap_or(url);
                env.push(("http_proxy".into(), http.to_string()));
                env.push(("HTTP_PROXY".into(), http.to_string()));
                if let Some(no_proxy) = proxy.no_proxy() {
                    env.push(("no_proxy".into(), no_proxy.to_string()));
                    env.push(("NO_PROXY".into(), no_proxy.to_string()));
                }
            }
            if let Some(token) = &self.token {
                if token.chars().any(|c| c.is_control()) {
                    return Err(WnclError::InvalidConfig(
                        "git token contains control characters".into(),
                    ));
                }
                if self.username.is_empty()
                    || !self
                        .username
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
                {
                    return Err(WnclError::InvalidConfig(format!(
                        "invalid git username: {:?}",
                        self.username
                    )));
                }
                // The helper script names the variable; the value
                // travels only in the child environment.
                config.push((
                    "credential.helper".into(),
                    format!(
                        "!f() {{ echo username={}; echo \"password=$WNCL_GIT_TOKEN\"; }}; f",
                        self.username
                    ),
                ));
                env.push(("WNCL_GIT_TOKEN".into(), token.clone()));
            }
        }

        if !config.is_empty() {
            env.push(("GIT_CONFIG_COUNT".into(), config.len().to_string()));
            for (i, (key, value)) in config.into_iter().enumerate() {
                env.push((format!("GIT_CONFIG_KEY_{i}"), key));
                env.push((format!("GIT_CONFIG_VALUE_{i}"), value));
            }
        }
        // Variables we set must not also be in the removal list
        // (Command applies removals and sets in call order, but keep
        // the dry-run form unambiguous).
        let set_keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        env_remove.retain(|k| !set_keys.contains(&k.as_str()));

        Ok(GitCommand {
            operation: operation.to_string(),
            program: self.git_program.clone(),
            args,
            cwd,
            env,
            env_remove,
        })
    }

    // -- execution ------------------------------------------------------

    /// Run a constructed command. Blocking; use
    /// [`GitAdapter::execute_async`] from async code.
    pub fn execute(&self, cmd: &GitCommand) -> Result<GitOutput, WnclError> {
        tracing::debug!(command = %cmd.describe(), "wncl git");
        let mut command = Command::new(&cmd.program);
        command
            .args(&cmd.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(cwd) = &cmd.cwd {
            command.current_dir(cwd);
        }
        for key in &cmd.env_remove {
            command.env_remove(key);
        }
        for (key, value) in &cmd.env {
            command.env(key, value);
        }
        let mut child = command.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                WnclError::Transport(format!(
                    "git binary not found ({}); install git or set \
                     GitAdapter::with_git_program",
                    cmd.program.display()
                ))
            } else {
                WnclError::Transport(format!("failed to run git {}: {e}", cmd.operation))
            }
        })?;

        let cap = self.max_output_bytes;
        let stdout_thread = child.stdout.take().map(|s| spawn_reader(s, cap));
        let stderr_thread = child.stderr.take().map(|s| spawn_reader(s, cap));

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let (_, stderr, _) = collect(stdout_thread, stderr_thread);
                        return Err(WnclError::Transport(format!(
                            "git {} timed out after {:?}: {}",
                            cmd.operation,
                            self.timeout,
                            self.redact(&tail(&stderr, 500))
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    return Err(WnclError::Transport(format!(
                        "waiting for git {} failed: {e}",
                        cmd.operation
                    )));
                }
            }
        };
        let (stdout, stderr, truncated) = collect(stdout_thread, stderr_thread);
        let output = GitOutput {
            operation: cmd.operation.clone(),
            status: status.code(),
            stdout: self.redact(&stdout),
            stderr: self.redact(&stderr),
            truncated,
        };
        if status.success() {
            Ok(output)
        } else {
            let mut message = format!(
                "git {} failed (exit {}): {}",
                cmd.operation,
                status
                    .code()
                    .map_or_else(|| "signal".to_string(), |c| c.to_string()),
                tail(output.stderr.trim(), 2000)
            );
            if output.stderr.contains("transport '") && output.stderr.contains("not allowed") {
                message.push_str(
                    "\nWNCL only allows HTTPS (and local file) git remotes; \
                     replace the SSH remote with its https:// equivalent",
                );
            }
            if output.stderr.contains("Authentication failed")
                || output.stderr.contains("could not read Username")
                || output.stderr.contains("terminal prompts disabled")
            {
                message.push_str(
                    "\nset WNCL_GIT_TOKEN or GITHUB_TOKEN for HTTPS \
                     authentication (never embed the token in the URL)",
                );
            }
            Err(WnclError::Transport(message))
        }
    }

    /// Async wrapper: git is a subprocess, so it runs on a blocking
    /// thread rather than stalling the runtime.
    pub async fn execute_async(&self, cmd: GitCommand) -> Result<GitOutput, WnclError> {
        let adapter = self.clone();
        tokio::task::spawn_blocking(move || adapter.execute(&cmd))
            .await
            .map_err(|e| WnclError::Transport(format!("git task failed: {e}")))?
    }

    pub fn clone_repo(
        &self,
        url: &str,
        dest: &Path,
        options: &CloneOptions,
    ) -> Result<GitOutput, WnclError> {
        self.execute(&self.build_clone(url, dest, options)?)
    }

    pub fn fetch(
        &self,
        repo: &Path,
        remote: Option<&str>,
        branch: Option<&str>,
    ) -> Result<GitOutput, WnclError> {
        self.execute(&self.build_fetch(repo, remote, branch)?)
    }

    pub fn pull(
        &self,
        repo: &Path,
        remote: Option<&str>,
        branch: Option<&str>,
        options: &PullOptions,
    ) -> Result<GitOutput, WnclError> {
        self.execute(&self.build_pull(repo, remote, branch, options)?)
    }

    pub fn push(
        &self,
        repo: &Path,
        remote: &str,
        refspec: Option<&str>,
        options: &PushOptions,
    ) -> Result<GitOutput, WnclError> {
        self.execute(&self.build_push(repo, remote, refspec, options)?)
    }

    pub fn status(&self, repo: &Path) -> Result<GitStatus, WnclError> {
        let output = self.execute(&self.build_status(repo)?)?;
        if output.truncated {
            return Err(WnclError::Transport(
                "git status output exceeded the output cap".into(),
            ));
        }
        Ok(parse_status_porcelain_z(&output.stdout))
    }

    pub fn ls_remote(&self, url: &str, pattern: Option<&str>) -> Result<Vec<GitRef>, WnclError> {
        let output = self.execute(&self.build_ls_remote(url, pattern)?)?;
        if output.truncated {
            return Err(WnclError::Transport(
                "git ls-remote output exceeded the output cap".into(),
            ));
        }
        Ok(parse_ls_remote(&output.stdout))
    }

    pub fn rev_parse_head(&self, repo: &Path) -> Result<String, WnclError> {
        let output = self.execute(&self.build_rev_parse_head(repo)?)?;
        let oid = output.stdout.trim().to_string();
        if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(WnclError::Transport(format!(
                "unexpected git rev-parse output: {}",
                tail(&oid, 200)
            )));
        }
        Ok(oid)
    }

    /// Exact secret values that must never survive into output, plus
    /// generic URL redaction as a second layer.
    fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        let mut secrets: Vec<String> = Vec::new();
        if let Some(token) = &self.token {
            secrets.push(token.clone());
        }
        for url in [
            self.client.proxy().https_url(),
            self.client.proxy().http_url(),
        ]
        .into_iter()
        .flatten()
        {
            secrets.push(url.to_string());
            if let Some(password) = url_password(url) {
                secrets.push(password);
            }
        }
        for secret in secrets.iter().filter(|s| !s.is_empty()) {
            out = out.replace(secret.as_str(), "***");
        }
        redact_urls_preserving_whitespace(&out)
    }
}

/// Redact URL credentials token by token without touching the
/// whitespace between tokens: git's structured output (`ls-remote`
/// tabs, `status -z` NULs and leading status spaces) must survive
/// redaction byte for byte, unlike the free-text redactor used for
/// error messages.
fn redact_urls_preserving_whitespace(text: &str) -> String {
    fn flush(token: &str, out: &mut String) {
        // A bare `user:pass@host` (scheme-less proxy) counts too,
        // but a plain `name@example.com` path must not be mangled.
        let schemeless_credentials = token
            .split_once('@')
            .is_some_and(|(before, _)| before.contains(':') && !before.contains('/'));
        if token.contains("://") || schemeless_credentials {
            out.push_str(&crate::proxy::redact_url(token));
        } else {
            out.push_str(token);
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    for c in text.chars() {
        if c.is_whitespace() || c == '\0' {
            flush(&token, &mut out);
            token.clear();
            out.push(c);
        } else {
            token.push(c);
        }
    }
    flush(&token, &mut out);
    out
}

fn need_for(kind: GitRemoteKind) -> NetworkNeed {
    match kind {
        GitRemoteKind::Https => NetworkNeed::Https,
        GitRemoteKind::Local => NetworkNeed::Local,
    }
}

fn repo_args(repo: &Path, operation: &str) -> Result<Vec<String>, WnclError> {
    validate_repo_path(repo)?;
    Ok(vec![
        "-C".into(),
        repo.to_string_lossy().into_owned(),
        operation.to_string(),
    ])
}

fn url_password(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (_, password) = userinfo.split_once(':')?;
    if password.is_empty() {
        None
    } else {
        Some(password.to_string())
    }
}

fn tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let skip = count - max_chars;
    format!("…{}", text.chars().skip(skip).collect::<String>())
}

fn spawn_reader<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> std::thread::JoinHandle<(String, bool)> {
    std::thread::spawn(move || {
        let mut kept: Vec<u8> = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    // Keep draining past the cap so git never blocks
                    // on a full pipe; just stop storing.
                    if kept.len() < cap {
                        let take = (cap - kept.len()).min(n);
                        kept.extend_from_slice(&buf[..take]);
                        truncated |= take < n;
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        (String::from_utf8_lossy(&kept).into_owned(), truncated)
    })
}

fn collect(
    stdout: Option<std::thread::JoinHandle<(String, bool)>>,
    stderr: Option<std::thread::JoinHandle<(String, bool)>>,
) -> (String, String, bool) {
    let (stdout, t1) = stdout.and_then(|h| h.join().ok()).unwrap_or_default();
    let (stderr, t2) = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    (stdout, stderr, t1 || t2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WnclConfig;

    fn adapter_with_proxy_and_token() -> GitAdapter {
        let mut cfg = WnclConfig::default();
        cfg.network.proxy_url = Some("http://proxyuser:proxypass@proxy.example:3128".into());
        let client = WnclClient::new(cfg).unwrap();
        GitAdapter::new(client).with_token(Some("secret-token-123".into()))
    }

    fn env_value<'a>(cmd: &'a GitCommand, key: &str) -> Option<&'a str> {
        cmd.env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn rejects_ssh_with_https_alternative() {
        for (url, expected) in [
            (
                "git@github.com:octocat/Hello-World.git",
                "https://github.com/octocat/Hello-World.git",
            ),
            (
                "ssh://git@github.com/octocat/Hello-World.git",
                "https://github.com/octocat/Hello-World.git",
            ),
            (
                "ssh://git@github.com:22/octocat/Hello-World.git",
                "https://github.com/octocat/Hello-World.git",
            ),
            (
                "git://github.com/octocat/Hello-World.git",
                "https://github.com/octocat/Hello-World.git",
            ),
        ] {
            let err = validate_git_url(url).unwrap_err();
            assert!(err.to_string().contains(expected), "{url}: {err}");
        }
    }

    #[test]
    fn rejects_embedded_credentials_and_http_and_ext() {
        let err = validate_git_url("https://user:secret-token-123@github.com/o/r.git").unwrap_err();
        assert!(!err.to_string().contains("secret-token-123"), "{err}");
        assert!(err.to_string().contains("WNCL_GIT_TOKEN"), "{err}");
        assert!(validate_git_url("https://github.com/o/r.git?token=abc").is_err());
        let err = validate_git_url("http://github.com/o/r.git").unwrap_err();
        assert!(
            err.to_string().contains("https://github.com/o/r.git"),
            "{err}"
        );
        assert!(validate_git_url("ext::sh -c evil").is_err());
        assert!(validate_git_url("--upload-pack=touch /tmp/x").is_err());
        assert!(validate_git_url("https://github.com").is_err());
    }

    #[test]
    fn accepts_https_and_local() {
        assert_eq!(
            validate_git_url("https://github.com/octocat/Hello-World.git").unwrap(),
            GitRemoteKind::Https
        );
        assert_eq!(
            validate_git_url("/tmp/bare.git").unwrap(),
            GitRemoteKind::Local
        );
        assert_eq!(
            validate_git_url("./bare.git").unwrap(),
            GitRemoteKind::Local
        );
        assert_eq!(
            validate_git_url("file:///tmp/bare.git").unwrap(),
            GitRemoteKind::Local
        );
        assert!(validate_git_url("file://evil.example/tmp/bare.git").is_err());
    }

    #[test]
    fn clone_command_keeps_secrets_out_of_argv_and_logs() {
        let adapter = adapter_with_proxy_and_token();
        let cmd = adapter
            .build_clone(
                "https://github.com/octocat/Hello-World.git",
                Path::new("/tmp/hw"),
                &CloneOptions::default(),
            )
            .unwrap();
        let argv = cmd.args().join(" ");
        assert!(!argv.contains("secret-token-123"), "{argv}");
        assert!(!argv.contains("proxypass"), "{argv}");
        assert!(!cmd.describe().contains("secret-token-123"));
        assert!(!cmd.describe().contains("proxypass"));
        assert!(!format!("{cmd:?}").contains("secret-token-123"));
        assert!(!format!("{adapter:?}").contains("secret-token-123"));
        // Proxy and credential helper travel via the environment.
        assert_eq!(
            env_value(&cmd, "https_proxy"),
            Some("http://proxyuser:proxypass@proxy.example:3128")
        );
        assert_eq!(env_value(&cmd, "WNCL_GIT_TOKEN"), Some("secret-token-123"));
        let config_values: Vec<&str> = cmd
            .env
            .iter()
            .filter(|(k, _)| k.starts_with("GIT_CONFIG_VALUE_"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(
            config_values
                .iter()
                .any(|v| v.starts_with("http://proxyuser:")),
            "{config_values:?}"
        );
        let helper = config_values
            .iter()
            .find(|v| v.contains("credential") || v.contains("WNCL_GIT_TOKEN"))
            .expect("credential helper config present");
        assert!(helper.contains("$WNCL_GIT_TOKEN"), "{helper}");
        assert!(!helper.contains("secret-token-123"), "{helper}");
        assert!(
            config_values.contains(&"never"),
            "protocol.allow=never present: {config_values:?}"
        );
    }

    #[test]
    fn local_push_gets_no_token_or_proxy() {
        let adapter = adapter_with_proxy_and_token();
        let cmd = adapter
            .build_push(
                Path::new("/tmp/repo"),
                "/tmp/bare.git",
                Some("main"),
                &PushOptions::default(),
            )
            .unwrap();
        assert_eq!(env_value(&cmd, "WNCL_GIT_TOKEN"), None);
        assert_eq!(env_value(&cmd, "https_proxy"), None);
        assert!(cmd.env_remove.iter().any(|k| k == "GITHUB_TOKEN"));
        assert_eq!(
            cmd.args(),
            ["-C", "/tmp/repo", "push", "--", "/tmp/bare.git", "main"]
        );
    }

    #[test]
    fn status_command_is_local_only() {
        let adapter = adapter_with_proxy_and_token();
        let cmd = adapter.build_status(Path::new("/tmp/repo")).unwrap();
        assert_eq!(env_value(&cmd, "WNCL_GIT_TOKEN"), None);
        assert_eq!(env_value(&cmd, "GIT_CONFIG_COUNT"), None);
    }

    #[test]
    fn windows_path_remote_is_local_not_a_remote_name() {
        // Regression: C:\\...\\bare.git contains no '/', so it was
        // misclassified as a remote name and rejected on Windows CI.
        let adapter = adapter_with_proxy_and_token();
        let cmd = adapter
            .build_push(
                Path::new("/tmp/repo"),
                r"C:\Users\runner\Temp\bare.git",
                Some("main"),
                &PushOptions::default(),
            )
            .unwrap();
        assert!(cmd.args().iter().any(|a| a.contains("bare.git")));
        // Local push must not receive the token.
        assert_eq!(env_value(&cmd, "WNCL_GIT_TOKEN"), None);
    }

    #[test]
    fn named_remote_push_allows_https_and_file_but_not_ssh() {
        let adapter = adapter_with_proxy_and_token();
        let cmd = adapter
            .build_push(
                Path::new("/tmp/repo"),
                "origin",
                Some("main"),
                &PushOptions {
                    set_upstream: true,
                    force_with_lease: false,
                },
            )
            .unwrap();
        assert!(cmd.args().iter().any(|a| a == "--set-upstream"));
        // Token is injected: the configured remote may be HTTPS.
        assert_eq!(env_value(&cmd, "WNCL_GIT_TOKEN"), Some("secret-token-123"));
        let err = adapter
            .build_push(
                Path::new("/tmp/repo"),
                "git@github.com:o/r.git",
                Some("main"),
                &PushOptions::default(),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("https://github.com/o/r.git"),
            "{err}"
        );
    }

    #[test]
    fn validates_branches_and_refspecs() {
        let adapter = adapter_with_proxy_and_token();
        assert!(
            adapter
                .build_clone(
                    "https://github.com/o/r.git",
                    Path::new("/tmp/x"),
                    &CloneOptions {
                        branch: Some("--upload-pack=evil".into()),
                        ..Default::default()
                    },
                )
                .is_err()
        );
        assert!(
            adapter
                .build_push(
                    Path::new("/tmp/repo"),
                    "origin",
                    Some(":main"),
                    &PushOptions::default(),
                )
                .is_err(),
            "branch deletion refspec rejected"
        );
        assert!(
            adapter
                .build_push(
                    Path::new("/tmp/repo"),
                    "origin",
                    Some("main:refs/heads/main"),
                    &PushOptions::default(),
                )
                .is_ok()
        );
    }

    #[test]
    fn parses_status_and_ls_remote() {
        let status = parse_status_porcelain_z(
            "## main...origin/main [ahead 1]\0 M src/lib.rs\0?? new file.txt\0R  renamed.txt\0old.txt\0",
        );
        assert_eq!(status.branch.as_deref(), Some("main"));
        assert_eq!(status.entries.len(), 3);
        assert_eq!(status.entries[1].path, "new file.txt");
        assert_eq!(status.entries[2].orig_path.as_deref(), Some("old.txt"));
        assert!(!status.is_clean());
        assert!(
            parse_status_porcelain_z("## HEAD (no branch)\0")
                .branch
                .is_none()
        );
        assert_eq!(
            parse_status_porcelain_z("## No commits yet on trunk\0")
                .branch
                .as_deref(),
            Some("trunk")
        );

        let refs = parse_ls_remote(
            "e4b8472a232000082fd1b642ea41d435d7395929\tHEAD\n\
             e4b8472a232000082fd1b642ea41d435d7395929\trefs/heads/main\n\
             garbage line\n",
        );
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[1].name, "refs/heads/main");
    }

    #[test]
    fn redacts_secrets_from_output() {
        let adapter = adapter_with_proxy_and_token();
        let out = adapter.redact(
            "fatal: unable to access 'https://github.com/o/r.git/': \
             proxy http://proxyuser:proxypass@proxy.example:3128 \
             token secret-token-123",
        );
        assert!(!out.contains("proxypass"), "{out}");
        assert!(!out.contains("secret-token-123"), "{out}");
        // Structured output survives redaction byte for byte:
        // ls-remote tabs, status leading spaces and NUL separators.
        let structured = "e4b8472a232000082fd1b642ea41d435d7395929\trefs/heads/main\n\
                          ## main\0 M src/lib.rs\0?? user@example.com.txt\0";
        assert_eq!(adapter.redact(structured), structured);
        assert_eq!(parse_ls_remote(&adapter.redact(structured)).len(), 1);
    }

    /// Local end-to-end: init a repo with system git, then clone /
    /// push / fetch / pull / status through the adapter against a
    /// local bare repository. No network involved.
    #[test]
    fn local_bare_repository_round_trip() {
        let base = std::env::temp_dir().join(format!(
            "wncl-git-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = base.join("src");
        let bare = base.join("bare.git");
        let dst = base.join("dst");
        std::fs::create_dir_all(&src).unwrap();
        let run = |args: &[&str], cwd: &Path| {
            let out = Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "WNCL Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "WNCL Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init", "-q", "-b", "main"], &src);
        std::fs::write(src.join("f.txt"), "hello\n").unwrap();
        run(&["add", "."], &src);
        run(&["commit", "-qm", "init"], &src);
        run(
            &["init", "-q", "-b", "main", "--bare", bare.to_str().unwrap()],
            &base,
        );

        let mut cfg = WnclConfig::default();
        cfg.network.proxy_from_env = false;
        let adapter = GitAdapter::new(WnclClient::new(cfg).unwrap()).with_token(None);

        // Push to the local bare repo, clone it back, inspect.
        adapter
            .push(
                &src,
                bare.to_str().unwrap(),
                Some("main"),
                &PushOptions::default(),
            )
            .unwrap();
        let refs = adapter.ls_remote(bare.to_str().unwrap(), None).unwrap();
        assert!(refs.iter().any(|r| r.name == "refs/heads/main"), "{refs:?}");
        adapter
            .clone_repo(bare.to_str().unwrap(), &dst, &CloneOptions::default())
            .unwrap();
        // Windows git may check out CRLF (core.autocrlf); the
        // round-trip assertion is about content, not line endings.
        assert_eq!(
            std::fs::read_to_string(dst.join("f.txt"))
                .unwrap()
                .replace("\r\n", "\n"),
            "hello\n"
        );
        let status = adapter.status(&dst).unwrap();
        assert_eq!(status.branch.as_deref(), Some("main"));
        assert!(status.is_clean(), "{status:?}");
        assert_eq!(
            adapter.rev_parse_head(&src).unwrap(),
            adapter.rev_parse_head(&dst).unwrap()
        );

        // Second commit: push from src, fetch + pull in dst.
        std::fs::write(src.join("f.txt"), "hello again\n").unwrap();
        run(&["commit", "-qam", "second"], &src);
        adapter
            .push(
                &src,
                bare.to_str().unwrap(),
                Some("main"),
                &PushOptions::default(),
            )
            .unwrap();
        adapter.fetch(&dst, Some("origin"), None).unwrap();
        adapter
            .pull(&dst, Some("origin"), Some("main"), &PullOptions::default())
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dst.join("f.txt"))
                .unwrap()
                .replace("\r\n", "\n"),
            "hello again\n"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
