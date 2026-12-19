//! Local mock-proxy tests: no external network, the "proxy" and
//! "origin" are loopback listeners scripted per test.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wncl_core::config::WnclConfig;
use wncl_core::{WnclClient, WnclError};

fn config_with_proxy(proxy_url: String) -> WnclConfig {
    let mut cfg = WnclConfig::default();
    cfg.network.proxy_url = Some(proxy_url);
    cfg.network.max_retries = 2;
    cfg
}

async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        head.push_str(&line);
        if n == 0 || line == "\r\n" {
            break;
        }
    }
    head
}

#[tokio::test]
async fn http_proxy_forwards_and_returns_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_request_head(&mut stream).await;
        assert!(head.starts_with("GET http://example.com/"), "{head}");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let client = WnclClient::new(config_with_proxy(format!("http://{addr}"))).unwrap();
    let resp = client.get("http://example.com/").await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), "ok");
}

#[tokio::test]
async fn proxy_407_is_authentication_error_not_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits2.fetch_add(1, Ordering::SeqCst);
            let _ = read_request_head(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let client = WnclClient::new(config_with_proxy(format!("http://{addr}"))).unwrap();
    let err = client.get("http://example.com/").await.unwrap_err();
    assert!(matches!(err, WnclError::ProxyAuthentication), "got {err:?}");
    // Auth failures must not be hammered by retries.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn get_retries_on_503_then_succeeds() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let n = hits2.fetch_add(1, Ordering::SeqCst);
            let _ = read_request_head(&mut stream).await;
            let resp: &[u8] = if n == 0 {
                b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nretry-after: 0\r\nconnection: close\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"
            };
            let _ = stream.write_all(resp).await;
        }
    });
    let client = WnclClient::new(config_with_proxy(format!("http://{addr}"))).unwrap();
    let resp = client.get("http://example.com/").await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn post_is_never_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits2.fetch_add(1, Ordering::SeqCst);
            // Drain head + body loosely; reply 503 either way.
            let mut buf = [0u8; 4096];
            let _ = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let client = WnclClient::new(config_with_proxy(format!("http://{addr}"))).unwrap();
    let resp = client
        .post("http://example.com/submit", b"payload".to_vec())
        .await
        .unwrap();
    assert_eq!(resp.status, 503);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
