//! Live file-adapter checks against approved public endpoints.
//! Ignored by default (needs network + the environment proxy);
//! run explicitly, serially and rate-limited:
//! `cargo test --test file_live -- --ignored --nocapture`
//!
//! Range target choice (probed 2026-12-20): wikipedia.org and
//! crates.io answered `Range: bytes=0-0` with 200 + full body
//! (Range ignored), and github.com HTML pages answer 206 with
//! `Content-Range: bytes 0-0/*` but are dynamic. The static
//! `https://github.com/robots.txt` answers 206 with a total, so
//! the resume splice can be verified byte-exactly against a whole
//! download. No redirects are involved and no other host is
//! contacted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wncl_core::config::WnclConfig;
use wncl_core::{
    DownloadOptions, Method, MultipartField, UploadOptions, WnclClient, WnclRequest, download_file,
    sha256_hex, upload_file_multipart,
};

/// Serialize the live tests even under cargo's parallel runner:
/// one request at a time, with pauses, is the rate limit.
async fn live_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

fn live_client() -> WnclClient {
    let mut cfg = WnclConfig::default();
    cfg.network.max_retries = 0;
    cfg.network.request_timeout_secs = 60;
    WnclClient::new(cfg).unwrap()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wncl-file-live-{}-{tag}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
#[ignore = "live network check against github.com"]
async fn range_resume_against_github_robots_txt() {
    let _guard = live_lock().await;
    let client = live_client();
    let url = "https://github.com/robots.txt";

    // 1) Probe: the server must honor Range with a disclosed total
    //    before we trust it for a resume splice.
    let probe = client
        .request(WnclRequest::new(Method::Get, url).header("range", "bytes=0-0"))
        .await
        .unwrap();
    assert_eq!(probe.status, 206, "Range probe must return 206");
    assert_eq!(probe.body.len(), 1);
    let content_range = probe
        .header("content-range")
        .expect("206 must carry Content-Range")
        .to_string();
    let total: u64 = content_range
        .rsplit('/')
        .next()
        .and_then(|t| t.trim().parse().ok())
        .expect("Content-Range must disclose a numeric total");
    println!("probe GET {url} Range: bytes=0-0 -> 206 Content-Range: {content_range}");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 2) Whole download: the reference bytes and digest.
    let dir = TempDir::new("range");
    let full_dest = dir.path("robots-full.txt");
    let full = download_file(
        &client,
        url,
        &full_dest,
        &DownloadOptions::new().max_bytes(8 * 1024 * 1024),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(full.status, 200);
    assert_eq!(full.bytes, total);
    assert_eq!(full.resumed_from, 0);
    println!(
        "whole download -> {} status={} bytes={} sha256={}",
        full_dest.display(),
        full.status,
        full.bytes,
        full.sha256
    );
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 3) Resume: seed .part with the first half, then let the
    //    adapter Range-request the rest and splice. The digest
    //    gate runs inside download_file; equality with the whole
    //    download is asserted again here.
    let half = (total / 2) as usize;
    let full_bytes = std::fs::read(&full_dest).unwrap();
    let resumed_dest = dir.path("robots-resumed.txt");
    std::fs::write(dir.path("robots-resumed.txt.part"), &full_bytes[..half]).unwrap();
    let resumed = download_file(
        &client,
        url,
        &resumed_dest,
        &DownloadOptions::new()
            .max_bytes(8 * 1024 * 1024)
            .expected_sha256(full.sha256.clone()),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(resumed.status, 206, "resume must be a 206 splice");
    assert_eq!(resumed.resumed_from, half as u64);
    assert_eq!(resumed.bytes, total);
    assert_eq!(resumed.sha256, full.sha256);
    assert_eq!(std::fs::read(&resumed_dest).unwrap(), full_bytes);
    println!(
        "resume from {half} -> status={} resumed_from={} bytes={} sha256={} (matches whole)",
        resumed.status, resumed.resumed_from, resumed.bytes, resumed.sha256
    );
}

#[tokio::test]
#[ignore = "live network check against httpbin.org"]
async fn multipart_upload_echo_from_httpbin() {
    let _guard = live_lock().await;
    let client = live_client();
    let url = "https://httpbin.org/post";

    // Deterministic ASCII payload (~148 KiB): httpbin echoes file
    // parts as JSON strings, so text survives the round trip
    // byte-exactly and the digest can be checked on the echo.
    let mut content = String::new();
    for i in 0..4000 {
        content.push_str(&format!("wncl-live-line-{i:05}-0123456789abcdef\n"));
    }
    let sha = sha256_hex(content.as_bytes());
    let dir = TempDir::new("multipart");
    let path = dir.path("wncl-live.txt");
    std::fs::write(&path, &content).unwrap();

    let fields = [
        MultipartField::text("sha256", sha.clone()),
        MultipartField::text("note", "wncl streaming upload live test"),
    ];
    let resp = upload_file_multipart(
        &client,
        url,
        "file",
        &path,
        &fields,
        &UploadOptions::new()
            .chunk_bytes(8192)
            .expected_sha256(sha.clone()),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200, "httpbin echo status");
    let json = resp.json().unwrap();
    let echoed = json["files"]["file"]
        .as_str()
        .expect("httpbin must echo the file part");
    assert_eq!(echoed.len(), content.len());
    assert_eq!(echoed, content);
    assert_eq!(sha256_hex(echoed.as_bytes()), sha);
    assert_eq!(json["form"]["sha256"].as_str(), Some(sha.as_str()));
    assert_eq!(
        json["form"]["note"].as_str(),
        Some("wncl streaming upload live test")
    );
    println!(
        "POST {url} multipart file={} bytes chunk_bytes=8192 -> status={} \
         echoed_bytes={} sha256={} (echo digest matches)",
        content.len(),
        resp.status,
        echoed.len(),
        sha
    );
}
