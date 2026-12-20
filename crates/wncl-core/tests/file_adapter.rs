//! Local mock-server tests for the file adapter: loopback only, no
//! external network. The server is scripted per test and records the
//! requests it saw so Range / multipart assertions run on real wire
//! bytes.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wncl_core::config::WnclConfig;
use wncl_core::{
    DownloadOptions, MultipartField, MultipartFile, UploadOptions, WnclClient, WnclError,
    download_file, sha256_hex, upload_file_multipart, upload_multipart,
};

type Handler = Arc<dyn Fn(&str, &[u8]) -> Vec<u8> + Send + Sync>;

fn direct_client() -> WnclClient {
    let mut cfg = WnclConfig::default();
    cfg.network.proxy_from_env = false;
    cfg.network.max_retries = 0;
    WnclClient::new(cfg).unwrap()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wncl-file-test-{}-{tag}-{}",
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

/// Spawn a loopback server; returns its base URL and the recorded
/// (head, body) requests.
async fn spawn_server(handler: Handler) -> (String, Arc<Mutex<Vec<(String, Vec<u8>)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let seen = seen2.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    head.push_str(&line);
                    if n == 0 || line == "\r\n" {
                        break;
                    }
                }
                let content_length = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    reader.read_exact(&mut body).await.unwrap();
                }
                let response = handler(&head, &body);
                seen.lock().unwrap().push((head, body));
                let stream = reader.get_mut();
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn response(status: &str, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn payload() -> Vec<u8> {
    (0..10_000u32).map(|i| (i % 251) as u8).collect()
}

fn range_start(head: &str) -> Option<usize> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("range") {
            v.trim()
                .strip_prefix("bytes=")?
                .strip_suffix('-')?
                .parse()
                .ok()
        } else {
            None
        }
    })
}

#[tokio::test]
async fn download_fresh_with_checksum_and_progress() {
    let data = payload();
    let data2 = data.clone();
    let (base, _seen) =
        spawn_server(Arc::new(move |_head, _body| response("200 OK", "", &data2))).await;
    let dir = TempDir::new("fresh");
    let dest = dir.path("file.bin");
    let progress = Arc::new(Mutex::new(Vec::new()));
    let progress2 = progress.clone();
    let report = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(sha256_hex(&data)),
        move |done, total| progress2.lock().unwrap().push((done, total)),
    )
    .await
    .unwrap();
    assert_eq!(report.bytes, data.len() as u64);
    assert_eq!(report.resumed_from, 0);
    assert_eq!(report.sha256, sha256_hex(&data));
    assert_eq!(std::fs::read(&dest).unwrap(), data);
    // Atomic promotion consumed the .part file.
    assert!(!dir.path("file.bin.part").exists());
    let progress = progress.lock().unwrap();
    assert_eq!(progress.first(), Some(&(0, Some(data.len() as u64))));
    assert_eq!(
        progress.last(),
        Some(&(data.len() as u64, Some(data.len() as u64)))
    );
}

#[tokio::test]
async fn download_resumes_with_range_206() {
    let data = payload();
    let data2 = data.clone();
    let (base, seen) = spawn_server(Arc::new(move |head, _body| {
        let start = range_start(head).expect("resume must send Range");
        response(
            "206 Partial Content",
            &format!(
                "content-range: bytes {start}-{}/{}\r\n",
                data2.len() - 1,
                data2.len()
            ),
            &data2[start..],
        )
    }))
    .await;
    let dir = TempDir::new("resume");
    let dest = dir.path("file.bin");
    std::fs::write(dir.path("file.bin.part"), &data[..4000]).unwrap();
    let report = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(sha256_hex(&data)),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(report.status, 206);
    assert_eq!(report.resumed_from, 4000);
    assert_eq!(std::fs::read(&dest).unwrap(), data);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0]
            .0
            .to_ascii_lowercase()
            .contains("range: bytes=4000-"),
        "{}",
        seen[0].0
    );
}

#[tokio::test]
async fn download_restarts_when_server_ignores_range() {
    let data = payload();
    let data2 = data.clone();
    let (base, _seen) =
        spawn_server(Arc::new(move |_head, _body| response("200 OK", "", &data2))).await;
    let dir = TempDir::new("ignore-range");
    let dest = dir.path("file.bin");
    // Stale prefix that is NOT part of the real file: a 200 must
    // truncate it, not append after it.
    std::fs::write(dir.path("file.bin.part"), b"stale-stale-stale").unwrap();
    let report = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(sha256_hex(&data)),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(report.resumed_from, 0);
    assert_eq!(std::fs::read(&dest).unwrap(), data);
}

#[tokio::test]
async fn download_416_promotes_already_complete_part() {
    let data = payload();
    let total = data.len();
    let (base, _seen) = spawn_server(Arc::new(move |_head, _body| {
        response(
            "416 Range Not Satisfiable",
            &format!("content-range: bytes */{total}\r\n"),
            b"",
        )
    }))
    .await;
    let dir = TempDir::new("complete");
    let dest = dir.path("file.bin");
    std::fs::write(dir.path("file.bin.part"), &data).unwrap();
    let report = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(sha256_hex(&data)),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(report.status, 416);
    assert_eq!(report.resumed_from, total as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), data);
}

#[tokio::test]
async fn download_416_oversize_part_restarts_fresh() {
    let data = payload();
    let data2 = data.clone();
    let total = data.len();
    let (base, seen) = spawn_server(Arc::new(move |head, _body| {
        if range_start(head).is_some() {
            response(
                "416 Range Not Satisfiable",
                &format!("content-range: bytes */{total}\r\n"),
                b"",
            )
        } else {
            response("200 OK", "", &data2)
        }
    }))
    .await;
    let dir = TempDir::new("oversize-part");
    let dest = dir.path("file.bin");
    let mut stale = data.clone();
    stale.extend_from_slice(b"extra");
    std::fs::write(dir.path("file.bin.part"), &stale).unwrap();
    let report = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(sha256_hex(&data)),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(report.bytes, total as u64);
    assert_eq!(std::fs::read(&dest).unwrap(), data);
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn download_checksum_mismatch_errors_and_cleans_up() {
    let data = payload();
    let data2 = data.clone();
    let (base, _seen) =
        spawn_server(Arc::new(move |_head, _body| response("200 OK", "", &data2))).await;
    let dir = TempDir::new("checksum");
    let dest = dir.path("file.bin");
    let wrong = sha256_hex(b"not the file");
    let err = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().expected_sha256(wrong.clone()),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            &err,
            WnclError::ChecksumMismatch { expected, actual }
                if *expected == wrong && *actual == sha256_hex(&data)
        ),
        "got {err:?}"
    );
    assert!(!dest.exists(), "dest must not appear on mismatch");
    assert!(
        !dir.path("file.bin.part").exists(),
        "known-wrong .part must be deleted"
    );
}

#[tokio::test]
async fn download_size_limit_errors_and_keeps_dest_absent() {
    let data = payload();
    let data2 = data.clone();
    let (base, _seen) =
        spawn_server(Arc::new(move |_head, _body| response("200 OK", "", &data2))).await;
    let dir = TempDir::new("too-large");
    let dest = dir.path("file.bin");
    let err = download_file(
        &direct_client(),
        &format!("{base}/file.bin"),
        &dest,
        &DownloadOptions::new().max_bytes(1024),
        |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, WnclError::FileTooLarge { limit: 1024 }),
        "got {err:?}"
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn upload_multipart_wire_format() {
    let (base, seen) = spawn_server(Arc::new(|_head, _body| {
        response("201 Created", "", b"stored")
    }))
    .await;
    let fields = [MultipartField::text("title", "hello world")];
    let files = [MultipartFile::new(
        "file",
        "note.txt",
        "text/plain",
        b"file-bytes-here".to_vec(),
    )];
    let resp = upload_multipart(
        &direct_client(),
        &format!("{base}/upload"),
        &fields,
        &files,
        &UploadOptions::new(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(resp.body_text(), "stored");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (head, body) = &seen[0];
    assert!(head.starts_with("POST /upload"), "{head}");
    // Extract the boundary the client announced and verify the body
    // is actually framed by it, part by part.
    let boundary = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-type")
                .then(|| v.trim().strip_prefix("multipart/form-data; boundary="))?
                .map(str::to_string)
        })
        .expect("multipart content-type with boundary");
    let text = String::from_utf8_lossy(body);
    assert!(text.starts_with(&format!("--{boundary}\r\n")), "{text}");
    assert!(text.contains("Content-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n"));
    assert!(text.contains(
        "Content-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\n\
         Content-Type: text/plain\r\n\r\nfile-bytes-here\r\n"
    ));
    assert!(text.ends_with(&format!("--{boundary}--\r\n")), "{text}");
    // Announced length must match the wire body exactly.
    let announced: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .unwrap();
    assert_eq!(announced, body.len());
}

fn boundary_of(head: &str) -> String {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-type")
                .then(|| v.trim().strip_prefix("multipart/form-data; boundary="))?
                .map(str::to_string)
        })
        .expect("multipart content-type with boundary")
}

/// Extract one file part's payload bytes from a captured body.
fn file_payload<'a>(body: &'a [u8], boundary: &str, file_name: &str) -> &'a [u8] {
    let marker = format!("filename=\"{file_name}\"");
    let pos = body
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
        .expect("file part present");
    let rest = &body[pos..];
    let start = rest
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("part header terminator")
        + 4;
    let tail = format!("\r\n--{boundary}");
    let end = rest[start..]
        .windows(tail.len())
        .position(|w| w == tail.as_bytes())
        .expect("part closing boundary");
    &rest[start..start + end]
}

#[tokio::test]
async fn upload_file_multipart_streams_from_disk() {
    let (base, seen) = spawn_server(Arc::new(|_head, _body| {
        response("201 Created", "", b"stored")
    }))
    .await;
    // 100_000 bytes at 4096/chunk: many body chunks, none of them
    // the whole file. Chunk boundedness itself is asserted on the
    // producer in the wncl-adapters unit tests; here the wire
    // result must be byte-exact with an announced Content-Length
    // (no chunked framing) despite the streaming body.
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let dir = TempDir::new("upload-stream");
    let path = dir.path("big.bin");
    std::fs::write(&path, &data).unwrap();
    let fields = [MultipartField::text("note", "streamed")];
    let resp = upload_file_multipart(
        &direct_client(),
        &format!("{base}/upload"),
        "file",
        &path,
        &fields,
        &UploadOptions::new()
            .chunk_bytes(4096)
            .expected_sha256(sha256_hex(&data)),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 201);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (head, body) = &seen[0];
    let boundary = boundary_of(head);
    assert_eq!(file_payload(body, &boundary, "big.bin"), data.as_slice());
    assert_eq!(
        sha256_hex(file_payload(body, &boundary, "big.bin")),
        sha256_hex(&data)
    );
    let announced: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())?
        })
        .expect("content-length announced for streaming body");
    assert_eq!(announced, body.len());
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "known length must not fall back to chunked: {head}"
    );
}

#[tokio::test]
async fn upload_checksum_mismatch_sends_nothing() {
    let (base, seen) = spawn_server(Arc::new(|_head, _body| {
        response("201 Created", "", b"stored")
    }))
    .await;
    let dir = TempDir::new("upload-checksum");
    let path = dir.path("data.bin");
    std::fs::write(&path, payload()).unwrap();
    let wrong = sha256_hex(b"not the file");
    let err = upload_file_multipart(
        &direct_client(),
        &format!("{base}/upload"),
        "file",
        &path,
        &[],
        &UploadOptions::new().expected_sha256(wrong.clone()),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            &err,
            WnclError::ChecksumMismatch { expected, actual }
                if *expected == wrong && *actual == sha256_hex(&payload())
        ),
        "got {err:?}"
    );
    // The digest is verified from the pre-scan, before any request.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(seen.lock().unwrap().is_empty(), "no request must be sent");
}

#[tokio::test]
async fn upload_multipart_memory_payload_streams_in_chunks() {
    let (base, seen) = spawn_server(Arc::new(|_head, _body| response("200 OK", "", b"ok"))).await;
    let data: Vec<u8> = (0..50_000u32).map(|i| (i % 241) as u8).collect();
    let files = [MultipartFile::new(
        "file",
        "mem.bin",
        "application/octet-stream",
        data.clone(),
    )];
    let resp = upload_multipart(
        &direct_client(),
        &format!("{base}/upload"),
        &[],
        &files,
        &UploadOptions::new()
            .chunk_bytes(1024)
            .expected_sha256(sha256_hex(&data)),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 200);
    let seen = seen.lock().unwrap();
    let (head, body) = &seen[0];
    let boundary = boundary_of(head);
    assert_eq!(file_payload(body, &boundary, "mem.bin"), data.as_slice());
}
