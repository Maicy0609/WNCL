//! File adapter (M5): HTTPS download with Range resume and
//! multipart/form-data upload, built on the unified [`WnclClient`].
//!
//! Downloads stream through [`WnclClient::request_stream`] chunk by
//! chunk, so memory use does not grow with file size. Bytes land in
//! `<dest>.part` next to the destination (same directory, hence same
//! filesystem) and are atomically renamed onto `dest` only after the
//! transfer completes and the optional SHA-256 check passes; a failed
//! or cancelled download therefore never leaves a truncated file at
//! `dest`, and the retained `.part` file is what the next call resumes
//! from with a `Range` request.
//!
//! Uploads stream too: a producer task reads the file in
//! [`UploadOptions::chunk_bytes`] pieces and feeds them through a
//! bounded channel into
//! [`WnclClient::request_with_body_stream`], so memory stays
//! proportional to the chunk size, not the file size. Before
//! sending, a disk file is pre-scanned chunk by chunk for its
//! SHA-256 (checked against [`UploadOptions::expected_sha256`]
//! before any byte leaves) and for boundary collisions; while
//! streaming it is hashed again, so a file that changes mid-upload
//! aborts the request instead of silently sending different bytes
//! than were verified. [`UploadOptions::max_bytes`] still caps the
//! total payload. The multipart framing is constructed by hand to
//! avoid a heavy dependency, and no transport-library type appears
//! in this API. [`build_multipart_body`] remains for callers that
//! explicitly want the assembled bytes; it is whole-block by
//! design.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse};
use crate::error::WnclError;
use crate::proxy::redact_url;

/// Default download size cap. Large enough for real artifacts, small
/// enough that a hostile or broken endpoint cannot fill the disk;
/// raise it explicitly via [`DownloadOptions::max_bytes`].
pub const DEFAULT_DOWNLOAD_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default upload size cap on the total multipart payload. Uploads
/// stream, so this bounds what is sent, not what is held in memory;
/// raise it explicitly via [`UploadOptions::max_bytes`].
pub const DEFAULT_UPLOAD_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default streaming-upload chunk size: one disk read and one body
/// chunk per piece.
pub const DEFAULT_UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct DownloadOptions {
    /// Expected SHA-256 of the complete file, lowercase or uppercase
    /// hex. `None` skips verification (the actual digest is still
    /// reported in [`DownloadReport::sha256`]).
    pub expected_sha256: Option<String>,
    /// Hard cap on the complete file size in bytes.
    pub max_bytes: u64,
    /// Extra request headers (e.g. Authorization). A caller-supplied
    /// `Range` header is replaced: resume state owns it.
    pub headers: Vec<(String, String)>,
    pub cancel: Option<CancelToken>,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            expected_sha256: None,
            max_bytes: DEFAULT_DOWNLOAD_MAX_BYTES,
            headers: Vec::new(),
            cancel: None,
        }
    }
}

impl fmt::Debug for DownloadOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Header values may carry Authorization; names only.
        f.debug_struct("DownloadOptions")
            .field("expected_sha256", &self.expected_sha256)
            .field("max_bytes", &self.max_bytes)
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

impl DownloadOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn expected_sha256(mut self, hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(hex.into());
        self
    }

    pub fn max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn cancel(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }
}

#[derive(Debug, Clone)]
pub struct DownloadReport {
    pub path: PathBuf,
    /// Complete file size in bytes.
    pub bytes: u64,
    /// SHA-256 of the complete file, lowercase hex.
    pub sha256: String,
    /// Bytes already present in `.part` that were reused (0 on a
    /// fresh download or when the server ignored `Range`).
    pub resumed_from: u64,
    /// Final HTTP status (200, 206, or 416 when the `.part` file was
    /// already complete).
    pub status: u16,
}

#[derive(Clone)]
pub struct UploadOptions {
    /// Hard cap on the total multipart payload in bytes.
    pub max_bytes: u64,
    /// Expected SHA-256 of the single file part, lowercase or
    /// uppercase hex. Verified before sending; `None` skips the
    /// check (the file is still hashed during the pre-scan so a
    /// mid-upload change is caught). Setting this with zero or
    /// multiple file parts is an error: there would be no single
    /// digest to compare against.
    pub expected_sha256: Option<String>,
    /// Streaming chunk size in bytes (one disk read / body chunk).
    pub chunk_bytes: usize,
    /// Extra request headers. Caller-supplied `Content-Type` /
    /// `Content-Length` are replaced by the multipart values.
    pub headers: Vec<(String, String)>,
    pub cancel: Option<CancelToken>,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_UPLOAD_MAX_BYTES,
            expected_sha256: None,
            chunk_bytes: DEFAULT_UPLOAD_CHUNK_BYTES,
            headers: Vec::new(),
            cancel: None,
        }
    }
}

impl fmt::Debug for UploadOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadOptions")
            .field("max_bytes", &self.max_bytes)
            .field("expected_sha256", &self.expected_sha256)
            .field("chunk_bytes", &self.chunk_bytes)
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

impl UploadOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    pub fn expected_sha256(mut self, hex: impl Into<String>) -> Self {
        self.expected_sha256 = Some(hex.into());
        self
    }

    pub fn chunk_bytes(mut self, chunk_bytes: usize) -> Self {
        self.chunk_bytes = chunk_bytes;
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn cancel(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }
}

/// One plain form field in a multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartField {
    pub name: String,
    pub value: String,
}

impl MultipartField {
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// One file part in a multipart upload. `data` is already held in
/// memory by the caller; it is still sent chunk by chunk rather
/// than assembled into a whole multipart body. For a file on disk,
/// [`upload_file_multipart`] streams it without loading it.
#[derive(Clone)]
pub struct MultipartFile {
    pub field_name: String,
    pub file_name: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

impl fmt::Debug for MultipartFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultipartFile")
            .field("field_name", &self.field_name)
            .field("file_name", &self.file_name)
            .field("content_type", &self.content_type)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl MultipartFile {
    pub fn new(
        field_name: impl Into<String>,
        file_name: impl Into<String>,
        content_type: impl Into<String>,
        data: Vec<u8>,
    ) -> Self {
        Self {
            field_name: field_name.into(),
            file_name: file_name.into(),
            content_type: content_type.into(),
            data,
        }
    }
}

/// SHA-256 of `data` as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn io_err(context: &str, e: std::io::Error) -> WnclError {
    WnclError::Io(format!("{context}: {e}"))
}

/// The partial-download path for `dest`: `<dest>.part` alongside it.
fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".part");
    PathBuf::from(s)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse `Content-Range: bytes <start>-<end>/<total|*>` and the 416
/// form `bytes */<total>`. Returns `(start, total)`, either of which
/// may be absent; `None` if the header is not a byte range at all.
fn parse_content_range(value: &str) -> Option<(Option<u64>, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let total = if total.trim() == "*" {
        None
    } else {
        Some(total.trim().parse().ok()?)
    };
    let start = if range.trim() == "*" {
        None
    } else {
        Some(range.split_once('-')?.0.trim().parse().ok()?)
    };
    Some((start, total))
}

async fn hash_existing_part(part: &Path, hasher: &mut Sha256) -> Result<(), WnclError> {
    let mut file = tokio::fs::File::open(part)
        .await
        .map_err(|e| io_err(&format!("open {}", part.display()), e))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| io_err(&format!("read {}", part.display()), e))?;
        if n == 0 {
            return Ok(());
        }
        hasher.update(&buf[..n]);
    }
}

/// Download `url` to `dest`, resuming from `dest.part` if present.
///
/// `progress(downloaded, total)` is called with the resumed offset
/// first, then after every chunk; `total` is `None` when the server
/// does not disclose a length. On transport error, cancellation,
/// incomplete body, or size-limit excess the `.part` file is kept so
/// a later call can resume; on checksum mismatch it is deleted,
/// because its bytes are known-wrong and would poison a resume.
/// `dest` itself is only ever replaced atomically on success.
///
/// The streaming transport path performs no automatic retries (see
/// [`WnclClient::request_stream`]); resume is the recovery mechanism.
pub async fn download_file(
    client: &WnclClient,
    url: &str,
    dest: &Path,
    options: &DownloadOptions,
    mut progress: impl FnMut(u64, Option<u64>) + Send,
) -> Result<DownloadReport, WnclError> {
    if dest.file_name().is_none() {
        return Err(WnclError::InvalidConfig(format!(
            "download destination has no file name: {}",
            dest.display()
        )));
    }
    let expected = match &options.expected_sha256 {
        Some(hex) => {
            let lower = hex.trim().to_ascii_lowercase();
            if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(WnclError::InvalidConfig(
                    "expected_sha256 must be 64 hex characters".into(),
                ));
            }
            Some(lower)
        }
        None => None,
    };
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| io_err(&format!("create {}", parent.display()), e))?;
    }
    let part = part_path(dest);
    tracing::debug!(
        url = %redact_url(url),
        dest = %dest.display(),
        "wncl download"
    );

    // At most two requests: the second only after a 416 tells us the
    // retained .part cannot be a prefix of the current resource.
    for attempt in 0..2 {
        let existing = match tokio::fs::metadata(&part).await {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => {
                return Err(WnclError::Io(format!(
                    "partial path is not a file: {}",
                    part.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(io_err(&format!("stat {}", part.display()), e)),
        };
        if existing > options.max_bytes {
            return Err(WnclError::FileTooLarge {
                limit: options.max_bytes,
            });
        }

        let mut req = WnclRequest::new(Method::Get, url);
        for (k, v) in &options.headers {
            if !k.eq_ignore_ascii_case("range") {
                req.headers.push((k.clone(), v.clone()));
            }
        }
        if existing > 0 {
            req.headers
                .push(("range".into(), format!("bytes={existing}-")));
        }
        let mut stream = match &options.cancel {
            Some(token) => {
                tokio::select! {
                    r = client.request_stream(req) => r?,
                    _ = token.cancelled() => return Err(WnclError::Cancelled),
                }
            }
            None => client.request_stream(req).await?,
        };
        let status = stream.status;
        let content_length = header_value(&stream.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let content_range =
            header_value(&stream.headers, "content-range").and_then(parse_content_range);

        if status == 416 {
            let total = content_range.and_then(|(_, t)| t);
            if existing > 0 && total == Some(existing) {
                // The .part is already the complete file; verify and
                // promote it without transferring a body.
                let mut hasher = Sha256::new();
                hash_existing_part(&part, &mut hasher).await?;
                let sha256 = hex_encode(&hasher.finalize());
                verify_checksum(&expected, &sha256, &part).await?;
                progress(existing, total);
                promote(&part, dest).await?;
                return Ok(DownloadReport {
                    path: dest.to_path_buf(),
                    bytes: existing,
                    sha256,
                    resumed_from: existing,
                    status,
                });
            }
            if attempt == 0 && existing > 0 {
                // Retained bytes are not a prefix of this resource
                // (e.g. it shrank); discard and restart fresh once.
                tokio::fs::remove_file(&part)
                    .await
                    .map_err(|e| io_err(&format!("remove {}", part.display()), e))?;
                continue;
            }
            return Err(WnclError::HttpStatus { status });
        }
        if status != 200 && status != 206 {
            return Err(WnclError::HttpStatus { status });
        }

        // 206 appends to the retained prefix; 200 means the server
        // ignored Range, so the prefix is discarded and we restart.
        let (resumed_from, total) = if status == 206 {
            let (start, range_total) = content_range.unwrap_or((None, None));
            if let Some(start) = start
                && start != existing
            {
                return Err(WnclError::Transport(format!(
                    "Content-Range start {start} does not match resume offset {existing}"
                )));
            }
            (
                existing,
                range_total.or_else(|| content_length.map(|n| existing + n)),
            )
        } else {
            (0, content_length)
        };
        if let Some(total) = total
            && total > options.max_bytes
        {
            return Err(WnclError::FileTooLarge {
                limit: options.max_bytes,
            });
        }

        let mut hasher = Sha256::new();
        if resumed_from > 0 {
            hash_existing_part(&part, &mut hasher).await?;
        }
        let mut file = if resumed_from > 0 {
            tokio::fs::OpenOptions::new().append(true).open(&part).await
        } else {
            tokio::fs::File::create(&part).await
        }
        .map_err(|e| io_err(&format!("open {}", part.display()), e))?;

        let mut downloaded = resumed_from;
        progress(downloaded, total);
        loop {
            let chunk = match &options.cancel {
                Some(token) => {
                    tokio::select! {
                        c = stream.chunks.recv() => c,
                        _ = token.cancelled() => {
                            let _ = file.flush().await;
                            return Err(WnclError::Cancelled);
                        }
                    }
                }
                None => stream.chunks.recv().await,
            };
            let Some(chunk) = chunk else { break };
            let chunk = chunk?;
            if downloaded + chunk.len() as u64 > options.max_bytes {
                let _ = file.flush().await;
                return Err(WnclError::FileTooLarge {
                    limit: options.max_bytes,
                });
            }
            file.write_all(&chunk)
                .await
                .map_err(|e| io_err(&format!("write {}", part.display()), e))?;
            hasher.update(&chunk);
            downloaded += chunk.len() as u64;
            progress(downloaded, total);
        }
        if let Some(total) = total
            && downloaded != total
        {
            // Keep .part: the next call resumes where this stopped.
            let _ = file.flush().await;
            return Err(WnclError::Transport(format!(
                "incomplete download: got {downloaded} of {total} bytes"
            )));
        }
        file.flush()
            .await
            .map_err(|e| io_err(&format!("flush {}", part.display()), e))?;
        file.sync_all()
            .await
            .map_err(|e| io_err(&format!("sync {}", part.display()), e))?;
        drop(file);

        let sha256 = hex_encode(&hasher.finalize());
        verify_checksum(&expected, &sha256, &part).await?;
        promote(&part, dest).await?;
        return Ok(DownloadReport {
            path: dest.to_path_buf(),
            bytes: downloaded,
            sha256,
            resumed_from,
            status,
        });
    }
    unreachable!("download loop returns within two attempts")
}

async fn verify_checksum(
    expected: &Option<String>,
    actual: &str,
    part: &Path,
) -> Result<(), WnclError> {
    if let Some(expected) = expected
        && expected != actual
    {
        // Known-wrong bytes must not seed a later resume.
        let _ = tokio::fs::remove_file(part).await;
        return Err(WnclError::ChecksumMismatch {
            expected: expected.clone(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

async fn promote(part: &Path, dest: &Path) -> Result<(), WnclError> {
    tokio::fs::rename(part, dest).await.map_err(|e| {
        io_err(
            &format!("rename {} to {}", part.display(), dest.display()),
            e,
        )
    })
}

fn validate_disposition_value(kind: &str, value: &str) -> Result<(), WnclError> {
    // Quotes or line breaks would let a name break out of its header
    // and forge extra parts; reject instead of escaping ambiguously.
    if value.is_empty() || value.contains(['"', '\r', '\n']) {
        return Err(WnclError::InvalidConfig(format!(
            "multipart {kind} must be non-empty and contain no quote or line break"
        )));
    }
    Ok(())
}

static BOUNDARY_COUNTER: AtomicU64 = AtomicU64::new(0);

fn generate_boundary(payloads: &[&[u8]]) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut boundary = format!(
        "----wncl-{:x}-{:x}-{:x}",
        std::process::id(),
        nanos,
        BOUNDARY_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    // A boundary occurring inside a payload would corrupt parsing on
    // the server; lengthen until it cannot appear.
    while payloads
        .iter()
        .any(|p| contains_subslice(p, boundary.as_bytes()))
    {
        boundary.push('x');
    }
    boundary
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn field_header(boundary: &str, field: &MultipartField) -> String {
    format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n",
        field.name
    )
}

fn file_header(boundary: &str, field_name: &str, file_name: &str, content_type: &str) -> String {
    let content_type = if content_type.trim().is_empty() {
        "application/octet-stream"
    } else {
        content_type.trim()
    };
    format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; \
         filename=\"{file_name}\"\r\nContent-Type: {content_type}\r\n\r\n"
    )
}

fn closing_boundary(boundary: &str) -> String {
    format!("--{boundary}--\r\n")
}

fn validate_field(field: &MultipartField) -> Result<(), WnclError> {
    validate_disposition_value("field name", &field.name)
}

fn validate_file_meta(
    field_name: &str,
    file_name: &str,
    content_type: &str,
) -> Result<(), WnclError> {
    validate_disposition_value("field name", field_name)?;
    validate_disposition_value("file name", file_name)?;
    if content_type.contains(['\r', '\n']) {
        return Err(WnclError::InvalidConfig(
            "multipart content type must contain no line break".into(),
        ));
    }
    Ok(())
}

/// Assemble a `multipart/form-data` body by hand. Returns the
/// boundary and the complete payload; the caller sets
/// `Content-Type: multipart/form-data; boundary=<boundary>`.
///
/// Whole-block by design: prefer [`upload_multipart`] /
/// [`upload_file_multipart`], which stream the same framing chunk
/// by chunk without assembling it.
pub fn build_multipart_body(
    fields: &[MultipartField],
    files: &[MultipartFile],
    max_bytes: u64,
) -> Result<(String, Vec<u8>), WnclError> {
    if fields.is_empty() && files.is_empty() {
        return Err(WnclError::InvalidConfig(
            "multipart upload needs at least one field or file".into(),
        ));
    }
    for field in fields {
        validate_field(field)?;
    }
    for file in files {
        validate_file_meta(&file.field_name, &file.file_name, &file.content_type)?;
    }
    // Bound the allocation before assembling: overhead per part is
    // small and fixed-shape, payload sizes are known up front.
    let payload_bytes: u64 = fields
        .iter()
        .map(|f| f.value.len() as u64)
        .chain(files.iter().map(|f| f.data.len() as u64))
        .sum();
    let overhead = 512u64 * (fields.len() + files.len() + 1) as u64;
    if payload_bytes.saturating_add(overhead) > max_bytes {
        return Err(WnclError::FileTooLarge { limit: max_bytes });
    }

    let mut payloads: Vec<&[u8]> = fields.iter().map(|f| f.value.as_bytes()).collect();
    payloads.extend(files.iter().map(|f| f.data.as_slice()));
    let boundary = generate_boundary(&payloads);

    let mut body = Vec::with_capacity((payload_bytes + overhead) as usize);
    for field in fields {
        body.extend_from_slice(field_header(&boundary, field).as_bytes());
        body.extend_from_slice(field.value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    for file in files {
        body.extend_from_slice(
            file_header(
                &boundary,
                &file.field_name,
                &file.file_name,
                &file.content_type,
            )
            .as_bytes(),
        );
        body.extend_from_slice(&file.data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(closing_boundary(&boundary).as_bytes());
    if body.len() as u64 > max_bytes {
        return Err(WnclError::FileTooLarge { limit: max_bytes });
    }
    Ok((boundary, body))
}

/// Where one file part's bytes come from. Disk files are read in
/// chunks twice (pre-scan, then streaming) and never loaded whole.
#[derive(Clone)]
enum PartSource {
    Memory(Arc<[u8]>),
    File {
        path: PathBuf,
        len: u64,
        /// SHA-256 from the pre-scan; the producer re-hashes while
        /// streaming and aborts if the file changed under it.
        sha256: Option<String>,
    },
}

#[derive(Clone)]
struct UploadPart {
    field_name: String,
    file_name: String,
    content_type: String,
    len: u64,
    source: PartSource,
}

impl UploadPart {
    fn header(&self, boundary: &str) -> String {
        file_header(
            boundary,
            &self.field_name,
            &self.file_name,
            &self.content_type,
        )
    }
}

/// Exact multipart payload length for the given framing, so the
/// streaming request can announce `Content-Length` up front.
fn multipart_total_len(fields: &[MultipartField], parts: &[UploadPart], boundary: &str) -> u64 {
    let mut total = closing_boundary(boundary).len() as u64;
    for field in fields {
        total += field_header(boundary, field).len() as u64 + field.value.len() as u64 + 2;
    }
    for part in parts {
        total += part.header(boundary).len() as u64 + part.len + 2;
    }
    total
}

/// Pre-scan a disk file chunk by chunk: byte count, SHA-256, and
/// whether `boundary` occurs anywhere in it (including straddling
/// a chunk edge). Aborts early once `max_bytes` is exceeded, so a
/// file that grew after its stat check cannot stream unbounded.
async fn scan_file(
    path: &Path,
    boundary: &str,
    chunk_bytes: usize,
    max_bytes: u64,
) -> Result<(u64, String, bool), WnclError> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| io_err(&format!("open {}", path.display()), e))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut collision = false;
    // Tail of the previous chunk, kept so a boundary split across
    // reads is still detected.
    let mut tail: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; chunk_bytes];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| io_err(&format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        total += n as u64;
        if total > max_bytes {
            return Err(WnclError::FileTooLarge { limit: max_bytes });
        }
        hasher.update(chunk);
        if !collision {
            let mut window = std::mem::take(&mut tail);
            window.extend_from_slice(chunk);
            collision = contains_subslice(&window, boundary.as_bytes());
            let keep = boundary.len().saturating_sub(1).min(window.len());
            tail = window[window.len() - keep..].to_vec();
        }
    }
    Ok((total, hex_encode(&hasher.finalize()), collision))
}

type ChunkSender = tokio::sync::mpsc::Sender<Result<Vec<u8>, WnclError>>;

/// Producer task body: emit the multipart framing and payloads as
/// bounded chunks. A send failure means the receiver is gone (the
/// server answered early, or the request was cancelled); that is
/// not itself an upload error, so the producer just stops and the
/// request result decides. Real producer failures are recorded in
/// `failure` (so the caller sees the precise error category) and
/// also sent as an `Err` chunk to abort the body stream.
async fn produce_multipart(
    tx: ChunkSender,
    fields: Vec<MultipartField>,
    parts: Vec<UploadPart>,
    boundary: String,
    chunk_bytes: usize,
    failure: Arc<Mutex<Option<WnclError>>>,
) {
    async fn send(tx: &ChunkSender, chunk: Vec<u8>) -> Result<(), ()> {
        tx.send(Ok(chunk)).await.map_err(|_| ())
    }
    async fn send_sliced(tx: &ChunkSender, data: &[u8], chunk_bytes: usize) -> Result<(), ()> {
        for slice in data.chunks(chunk_bytes.max(1)) {
            send(tx, slice.to_vec()).await?;
        }
        Ok(())
    }
    async fn fail(
        tx: &ChunkSender,
        failure: &Arc<Mutex<Option<WnclError>>>,
        err: WnclError,
    ) -> Result<(), ()> {
        let message = err.to_string();
        *failure.lock().unwrap() = Some(err);
        let _ = tx
            .send(Err(WnclError::Transport(format!(
                "upload stream aborted: {message}"
            ))))
            .await;
        Err(())
    }

    let run = async {
        for field in &fields {
            send(&tx, field_header(&boundary, field).into_bytes()).await?;
            send_sliced(&tx, field.value.as_bytes(), chunk_bytes).await?;
            send(&tx, b"\r\n".to_vec()).await?;
        }
        for part in &parts {
            send(&tx, part.header(&boundary).into_bytes()).await?;
            match &part.source {
                PartSource::Memory(data) => {
                    send_sliced(&tx, data, chunk_bytes).await?;
                }
                PartSource::File { path, len, sha256 } => {
                    let mut file = match tokio::fs::File::open(path).await {
                        Ok(f) => f,
                        Err(e) => {
                            return fail(
                                &tx,
                                &failure,
                                io_err(&format!("open {}", path.display()), e),
                            )
                            .await;
                        }
                    };
                    let mut hasher = Sha256::new();
                    let mut sent: u64 = 0;
                    let mut buf = vec![0u8; chunk_bytes];
                    loop {
                        let n = match file.read(&mut buf).await {
                            Ok(n) => n,
                            Err(e) => {
                                return fail(
                                    &tx,
                                    &failure,
                                    io_err(&format!("read {}", path.display()), e),
                                )
                                .await;
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                        sent += n as u64;
                        if sent > *len {
                            return fail(
                                &tx,
                                &failure,
                                WnclError::Io(format!(
                                    "upload file grew while streaming: {}",
                                    path.display()
                                )),
                            )
                            .await;
                        }
                        send(&tx, buf[..n].to_vec()).await?;
                    }
                    let actual = hex_encode(&hasher.finalize());
                    if sent != *len || sha256.as_deref().is_some_and(|want| want != actual) {
                        return fail(
                            &tx,
                            &failure,
                            WnclError::Io(format!(
                                "upload file changed while streaming: {} \
                                 (pre-scan {len} bytes sha256 {}, streamed {sent} bytes \
                                 sha256 {actual})",
                                path.display(),
                                sha256.as_deref().unwrap_or("-")
                            )),
                        )
                        .await;
                    }
                }
            }
            send(&tx, b"\r\n".to_vec()).await?;
        }
        send(&tx, closing_boundary(&boundary).into_bytes()).await
    };
    let _ = run.await;
}

/// Shared streaming-upload path for in-memory and on-disk parts.
async fn upload_parts(
    client: &WnclClient,
    url: &str,
    fields: &[MultipartField],
    mut parts: Vec<UploadPart>,
    options: &UploadOptions,
) -> Result<WnclResponse, WnclError> {
    if fields.is_empty() && parts.is_empty() {
        return Err(WnclError::InvalidConfig(
            "multipart upload needs at least one field or file".into(),
        ));
    }
    if options.chunk_bytes == 0 || options.chunk_bytes > 16 * 1024 * 1024 {
        // The chunk buffer is allocated up front; an unbounded
        // value would defeat the point of streaming.
        return Err(WnclError::InvalidConfig(
            "upload chunk_bytes must be between 1 and 16 MiB".into(),
        ));
    }
    if options.cancel.as_ref().is_some_and(|c| c.is_cancelled()) {
        return Err(WnclError::Cancelled);
    }
    let expected = match &options.expected_sha256 {
        Some(hex) => {
            let lower = hex.trim().to_ascii_lowercase();
            if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(WnclError::InvalidConfig(
                    "expected_sha256 must be 64 hex characters".into(),
                ));
            }
            if parts.len() != 1 {
                return Err(WnclError::InvalidConfig(
                    "expected_sha256 requires exactly one file part".into(),
                ));
            }
            Some(lower)
        }
        None => None,
    };
    for field in fields {
        validate_field(field)?;
    }
    for part in &parts {
        validate_file_meta(&part.field_name, &part.file_name, &part.content_type)?;
    }
    // Rough cap check before touching disk: payload plus fixed
    // per-part overhead. The exact total is checked again below.
    let payload_bytes: u64 = fields
        .iter()
        .map(|f| f.value.len() as u64)
        .chain(parts.iter().map(|p| p.len))
        .sum();
    let overhead = 512u64 * (fields.len() + parts.len() + 1) as u64;
    if payload_bytes.saturating_add(overhead) > options.max_bytes {
        return Err(WnclError::FileTooLarge {
            limit: options.max_bytes,
        });
    }

    // Boundary must not occur in any payload. In-memory payloads
    // are checked directly; disk files are pre-scanned (which also
    // yields the SHA-256 verified below). A collision lengthens
    // the boundary and rescans — vanishingly rare, but a corrupt
    // parse on the server is worse than a second read.
    // Arc clones, not borrows: the scan loop below mutates `parts`
    // (recording pre-scan digests) while re-checking these.
    let memory_payloads: Vec<Arc<[u8]>> = parts
        .iter()
        .filter_map(|part| match &part.source {
            PartSource::Memory(data) => Some(data.clone()),
            PartSource::File { .. } => None,
        })
        .collect();
    let initial_payloads: Vec<&[u8]> = fields
        .iter()
        .map(|f| f.value.as_bytes())
        .chain(memory_payloads.iter().map(|d| &**d))
        .collect();
    let mut boundary = generate_boundary(&initial_payloads);
    let mut boundary_resolved = false;
    for _ in 0..32 {
        // A lengthened boundary must be re-checked against every
        // payload, in-memory ones included.
        let mut collision = fields
            .iter()
            .any(|f| contains_subslice(f.value.as_bytes(), boundary.as_bytes()))
            || memory_payloads
                .iter()
                .any(|p| contains_subslice(p, boundary.as_bytes()));
        for part in &mut parts {
            if let PartSource::File { path, len, sha256 } = &mut part.source {
                let (scanned_len, scanned_sha, hit) =
                    scan_file(path, &boundary, options.chunk_bytes, options.max_bytes).await?;
                if scanned_len != *len {
                    return Err(WnclError::Io(format!(
                        "upload file changed size before streaming: {} \
                         (stat {len} bytes, scanned {scanned_len} bytes)",
                        path.display()
                    )));
                }
                *sha256 = Some(scanned_sha);
                collision |= hit;
            }
        }
        if !collision {
            boundary_resolved = true;
            break;
        }
        boundary.push('x');
    }
    if !boundary_resolved {
        // 32 lengthenings make this unreachable in practice; fail
        // rather than send a body the server would mis-parse.
        return Err(WnclError::InvalidConfig(
            "could not find a multipart boundary absent from the upload".into(),
        ));
    }

    // Checksum gate: verified from the pre-scan / in-memory digest
    // before any byte is sent.
    if let Some(expected) = &expected {
        let actual = match &parts[0].source {
            PartSource::Memory(data) => sha256_hex(data),
            PartSource::File { sha256, .. } => sha256.clone().unwrap_or_default(),
        };
        if &actual != expected {
            return Err(WnclError::ChecksumMismatch {
                expected: expected.clone(),
                actual,
            });
        }
    }

    let total_len = multipart_total_len(fields, &parts, &boundary);
    if total_len > options.max_bytes {
        return Err(WnclError::FileTooLarge {
            limit: options.max_bytes,
        });
    }
    tracing::debug!(
        url = %redact_url(url),
        body_len = total_len,
        chunk_bytes = options.chunk_bytes,
        "wncl multipart upload (streaming)"
    );

    // Bounded channel: at most a few chunks in flight, so memory
    // is proportional to chunk size even if the network stalls.
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, WnclError>>(4);
    let failure: Arc<Mutex<Option<WnclError>>> = Arc::new(Mutex::new(None));
    let producer = tokio::spawn(produce_multipart(
        tx,
        fields.to_vec(),
        parts,
        boundary.clone(),
        options.chunk_bytes,
        failure.clone(),
    ));

    let mut req = WnclRequest::new(Method::Post, url);
    for (k, v) in &options.headers {
        if !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length") {
            req.headers.push((k.clone(), v.clone()));
        }
    }
    req.headers.push((
        "content-type".into(),
        format!("multipart/form-data; boundary={boundary}"),
    ));
    req.headers
        .push(("content-length".into(), total_len.to_string()));
    let result = client
        .request_with_body_stream(req, rx, options.cancel.clone())
        .await;
    // The producer ends when the body is fully sent, aborted, or
    // dropped (early response / cancellation); joining it here
    // cannot deadlock because the request future above has already
    // resolved and released the receiver side.
    let _ = producer.await;
    if let Some(err) = failure.lock().unwrap().take() {
        return Err(err);
    }
    result
}

/// Upload fields and in-memory files as one `multipart/form-data`
/// POST, streamed chunk by chunk (see module docs). POST is never
/// auto-retried, so a failure here is reported, not replayed.
pub async fn upload_multipart(
    client: &WnclClient,
    url: &str,
    fields: &[MultipartField],
    files: &[MultipartFile],
    options: &UploadOptions,
) -> Result<WnclResponse, WnclError> {
    let parts = files
        .iter()
        .map(|f| UploadPart {
            field_name: f.field_name.clone(),
            file_name: f.file_name.clone(),
            content_type: f.content_type.clone(),
            len: f.data.len() as u64,
            source: PartSource::Memory(Arc::from(f.data.as_slice())),
        })
        .collect();
    upload_parts(client, url, fields, parts, options).await
}

/// Upload one file from disk as a multipart part, plus optional
/// plain fields. The file is streamed in
/// [`UploadOptions::chunk_bytes`] pieces and never loaded whole;
/// its size is checked against the cap before reading, and its
/// SHA-256 is verified before sending when
/// [`UploadOptions::expected_sha256`] is set.
pub async fn upload_file_multipart(
    client: &WnclClient,
    url: &str,
    field_name: &str,
    path: &Path,
    fields: &[MultipartField],
    options: &UploadOptions,
) -> Result<WnclResponse, WnclError> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| io_err(&format!("stat {}", path.display()), e))?;
    if !meta.is_file() {
        return Err(WnclError::Io(format!(
            "upload path is not a file: {}",
            path.display()
        )));
    }
    if meta.len() > options.max_bytes {
        return Err(WnclError::FileTooLarge {
            limit: options.max_bytes,
        });
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let part = UploadPart {
        field_name: field_name.to_string(),
        file_name,
        content_type: guess_content_type(path).to_string(),
        len: meta.len(),
        source: PartSource::File {
            path: path.to_path_buf(),
            len: meta.len(),
            sha256: None,
        },
    };
    upload_parts(client, url, fields, vec![part], options).await
}

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        // FIPS 180-4 example digest for "abc".
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_content_range_forms() {
        assert_eq!(
            parse_content_range("bytes 100-199/500"),
            Some((Some(100), Some(500)))
        );
        assert_eq!(parse_content_range("bytes */500"), Some((None, Some(500))));
        assert_eq!(
            parse_content_range("bytes 100-199/*"),
            Some((Some(100), None))
        );
        assert_eq!(parse_content_range("items 0-1/2"), None);
    }

    #[test]
    fn multipart_body_shape_and_boundary() {
        let fields = [MultipartField::text("title", "hello")];
        let files = [MultipartFile::new(
            "file",
            "a.txt",
            "text/plain",
            b"file-bytes".to_vec(),
        )];
        let (boundary, body) = build_multipart_body(&fields, &files, 1 << 20).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.starts_with(&format!("--{boundary}\r\n")));
        assert!(text.contains("name=\"title\"\r\n\r\nhello\r\n"));
        assert!(text.contains("name=\"file\"; filename=\"a.txt\""));
        assert!(text.contains("Content-Type: text/plain\r\n\r\nfile-bytes\r\n"));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn multipart_rejects_header_injection_and_oversize() {
        let bad = [MultipartFile::new(
            "file",
            "a\"\r\nX-Evil: 1",
            "text/plain",
            b"x".to_vec(),
        )];
        assert!(build_multipart_body(&[], &bad, 1 << 20).is_err());
        let big = [MultipartFile::new("file", "a.bin", "", vec![0u8; 4096])];
        assert!(matches!(
            build_multipart_body(&[], &big, 1024),
            Err(WnclError::FileTooLarge { limit: 1024 })
        ));
        assert!(build_multipart_body(&[], &[], 1024).is_err());
    }

    #[test]
    fn part_path_appends_suffix() {
        assert_eq!(
            part_path(Path::new("/tmp/a.tar.gz")),
            PathBuf::from("/tmp/a.tar.gz.part")
        );
    }

    #[tokio::test]
    async fn producer_streams_bounded_chunks_that_reassemble() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let fields = vec![MultipartField::text("title", "hello")];
        let parts = vec![UploadPart {
            field_name: "file".into(),
            file_name: "a.bin".into(),
            content_type: "application/octet-stream".into(),
            len: data.len() as u64,
            source: PartSource::Memory(Arc::from(data.as_slice())),
        }];
        let boundary = "----wncl-test-boundary".to_string();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let failure = Arc::new(Mutex::new(None));
        let producer = tokio::spawn(produce_multipart(
            tx,
            fields.clone(),
            parts.clone(),
            boundary.clone(),
            1024,
            failure.clone(),
        ));
        let mut chunks = Vec::new();
        while let Some(chunk) = rx.recv().await {
            chunks.push(chunk.unwrap());
        }
        producer.await.unwrap();
        assert!(failure.lock().unwrap().is_none());
        // 10_000 payload bytes at 1024/chunk plus framing chunks:
        // proof the body was not assembled as one block.
        assert!(chunks.len() >= 12, "got {} chunks", chunks.len());
        assert!(
            chunks.iter().all(|c| c.len() <= 1024),
            "chunk sizes: {:?}",
            chunks.iter().map(|c| c.len()).collect::<Vec<_>>()
        );
        let joined: Vec<u8> = chunks.concat();
        let mut expected = Vec::new();
        expected.extend_from_slice(field_header(&boundary, &fields[0]).as_bytes());
        expected.extend_from_slice(b"hello\r\n");
        expected.extend_from_slice(parts[0].header(&boundary).as_bytes());
        expected.extend_from_slice(&data);
        expected.extend_from_slice(b"\r\n");
        expected.extend_from_slice(closing_boundary(&boundary).as_bytes());
        assert_eq!(joined, expected);
        assert_eq!(
            joined.len() as u64,
            multipart_total_len(&fields, &parts, &boundary)
        );
    }

    #[tokio::test]
    async fn scan_file_detects_boundary_straddling_chunks() {
        let dir = std::env::temp_dir().join(format!("wncl-scan-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("data.bin");
        let data = b"abc----wncl-boundaryxyz";
        std::fs::write(&path, data).unwrap();
        // Chunk size 4 splits the boundary across several reads.
        let (len, sha, collision) = scan_file(&path, "----wncl-boundary", 4, 1 << 20)
            .await
            .unwrap();
        assert_eq!(len, data.len() as u64);
        assert_eq!(sha, sha256_hex(data));
        assert!(collision);
        let (_, _, clean) = scan_file(&path, "----wncl-absent", 4, 1 << 20)
            .await
            .unwrap();
        assert!(!clean);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn options_debug_redacts_header_values() {
        let opts = DownloadOptions::new().header("authorization", "Bearer secret-value");
        assert!(!format!("{opts:?}").contains("secret-value"));
    }
}
