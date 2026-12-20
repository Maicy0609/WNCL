//! Local mock-DoH tests: the "provider" is a loopback HTTP server
//! scripted per test, so the full adapter path (request encoding,
//! response parsing, cache, error mapping) runs with no external
//! network. Loopback `http://` endpoints are the one place the
//! adapter accepts plain HTTP, precisely for this.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wncl_core::config::WnclConfig;
use wncl_core::doh::{
    DohClient, DohQueryOptions, DohTransport, RecordData, RecordType,
    encode_wire_query_with_options,
};
use wncl_core::{WnclClient, WnclError};

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(body: &str) -> Self {
        Self {
            status: 200,
            content_type: "application/dns-json",
            body: body.as_bytes().to_vec(),
        }
    }

    fn wire(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type: "application/dns-message",
            body,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: Vec::new(),
        }
    }
}

struct Mock {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<Recorded>>>,
}

impl Mock {
    fn hit_count(&self) -> usize {
        self.hits.lock().unwrap().len()
    }

    fn recorded(&self) -> Vec<Recorded> {
        self.hits.lock().unwrap().clone()
    }
}

/// Spawn a mock provider. `responder` sees each request and its
/// 0-based hit index, so tests can script fail-then-succeed.
async fn spawn_mock<F>(responder: F) -> Mock
where
    F: Fn(&Recorded, usize) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let responder = Arc::new(responder);
    let hits_loop = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = hits_loop.clone();
            let responder = responder.clone();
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
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let content_length: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                let recorded = Recorded {
                    method,
                    path,
                    headers,
                    body,
                };
                let index = {
                    let mut guard = hits.lock().unwrap();
                    guard.push(recorded.clone());
                    guard.len() - 1
                };
                let response = responder(&recorded, index);
                let head = format!(
                    "HTTP/1.1 {} X\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    response.status,
                    response.content_type,
                    response.body.len()
                );
                let _ = reader.get_mut().write_all(head.as_bytes()).await;
                let _ = reader.get_mut().write_all(&response.body).await;
            });
        }
    });
    Mock { addr, hits }
}

fn doh_client(mock: &Mock, transport: DohTransport, max_retries: u32) -> DohClient {
    let mut cfg = WnclConfig::default();
    // Direct loopback only: the sandbox proxy must not see these.
    cfg.network.proxy_from_env = false;
    cfg.network.max_retries = max_retries;
    let client = WnclClient::new(cfg).unwrap();
    DohClient::with_endpoint(client, format!("http://{}/dns-query", mock.addr))
        .unwrap()
        .with_transport(transport)
}

/// Wire-format A answer for example.com (192.0.2.1, TEST-NET-1).
fn wire_a_response() -> Vec<u8> {
    let msg = vec![
        0x00, 0x00, 0x81, 0x80, // ID, QR+RD+RA
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // QD/AN/NS/AR
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01, // question A IN
        0xc0, 0x0c, // answer name = pointer to question
        0x00, 0x01, 0x00, 0x01, // A IN
        0x00, 0x00, 0x01, 0x2c, // TTL 300
        0x00, 0x04, 192, 0, 2, 1,
    ];
    msg
}

const JSON_A: &str = r#"{"Status":0,"TC":false,"RD":true,"RA":true,
    "Question":[{"name":"example.com","type":1}],
    "Answer":[{"name":"example.com","type":1,"TTL":300,"data":"192.0.2.1"}]}"#;

#[tokio::test]
async fn json_query_then_cache_hit() {
    let mock = spawn_mock(|_, _| MockResponse::json(JSON_A)).await;
    let doh = doh_client(&mock, DohTransport::Json, 0);

    let resp = doh.query("example.com", RecordType::A).await.unwrap();
    assert_eq!(resp.addresses().len(), 1);
    // Different case + trailing dot is the same cache key.
    let cached = doh.query("EXAMPLE.COM.", RecordType::A).await.unwrap();
    assert_eq!(cached.answers, resp.answers);
    assert_eq!(mock.hit_count(), 1, "second query must hit the cache");

    let recorded = mock.recorded();
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(
        recorded[0].path, "/dns-query?name=example.com&type=A&cd=0&do=0",
        "JSON API query parameters"
    );
    assert_eq!(
        recorded[0].headers.get("accept").map(String::as_str),
        Some("application/dns-json")
    );

    // query_uncached bypasses the cache but refreshes it.
    doh.query_uncached("example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(mock.hit_count(), 2);
}

#[tokio::test]
async fn wire_get_encodes_dns_parameter() {
    let mock = spawn_mock(|_, _| MockResponse::wire(wire_a_response())).await;
    let doh = doh_client(&mock, DohTransport::WireGet, 0);

    let resp = doh.query("example.com", RecordType::A).await.unwrap();
    assert_eq!(
        resp.answers[0].data,
        RecordData::A("192.0.2.1".parse().unwrap())
    );

    let recorded = mock.recorded();
    let encoded = recorded[0]
        .path
        .strip_prefix("/dns-query?dns=")
        .expect("wire GET must use ?dns=");
    assert!(!encoded.contains(['=', '+', '/']), "base64url, unpadded");
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .unwrap();
    assert_eq!(
        decoded,
        encode_wire_query_with_options("example.com", RecordType::A, DohQueryOptions::default(),)
            .unwrap()
    );
    assert_eq!(
        recorded[0].headers.get("accept").map(String::as_str),
        Some("application/dns-message")
    );
}

#[tokio::test]
async fn wire_post_retries_then_succeeds() {
    // First attempt 503, second succeeds. The unified client never
    // retries POST; the adapter does, because DNS queries are
    // replayable. max_retries=2 also proves the attempt budget.
    let mock = spawn_mock(|_, index| {
        if index == 0 {
            MockResponse::status(503)
        } else {
            MockResponse::wire(wire_a_response())
        }
    })
    .await;
    let doh = doh_client(&mock, DohTransport::WirePost, 2);

    let resp = doh.query("example.com", RecordType::A).await.unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(mock.hit_count(), 2);

    let recorded = mock.recorded();
    assert_eq!(recorded[0].method, "POST");
    assert_eq!(
        recorded[0].headers.get("content-type").map(String::as_str),
        Some("application/dns-message")
    );
    assert_eq!(
        recorded[0].body,
        encode_wire_query_with_options("example.com", RecordType::A, DohQueryOptions::default(),)
            .unwrap()
    );
}

#[tokio::test]
async fn http_error_maps_to_dns_error() {
    let mock = spawn_mock(|_, _| MockResponse::status(400)).await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let err = doh.query("example.com", RecordType::A).await.unwrap_err();
    assert!(matches!(err, WnclError::DnsError(_)), "got {err:?}");
    assert!(err.to_string().contains("400"), "{err}");
}

#[tokio::test]
async fn servfail_maps_to_dns_error() {
    let mock = spawn_mock(|_, _| {
        MockResponse::json(r#"{"Status":2,"Question":[{"name":"example.com","type":1}]}"#)
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let err = doh.query("example.com", RecordType::A).await.unwrap_err();
    assert!(matches!(err, WnclError::DnsError(_)), "got {err:?}");
    assert!(err.to_string().contains("SERVFAIL"), "{err}");
}

#[tokio::test]
async fn nxdomain_is_an_answer_and_is_negative_cached() {
    // RFC 2308: NXDOMAIN with an SOA in authority caches for
    // min(SOA TTL, SOA minimum); the provider is asked once.
    let mock = spawn_mock(|_, _| {
        MockResponse::json(
            r#"{"Status":3,"Question":[{"name":"nope.example.com","type":1}],
               "Authority":[{"name":"example.com","type":6,"TTL":600,
               "data":"ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 120"}]}"#,
        )
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let resp = doh.query("nope.example.com", RecordType::A).await.unwrap();
    assert!(resp.is_nxdomain());
    assert!(resp.answers.is_empty());
    let cached = doh.query("nope.example.com", RecordType::A).await.unwrap();
    assert!(cached.is_nxdomain());
    assert_eq!(mock.hit_count(), 1, "second query must hit negative cache");
    assert_eq!(doh.cache_len(), 1);
    // query_uncached still bypasses.
    doh.query_uncached("nope.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(mock.hit_count(), 2);
}

#[tokio::test]
async fn nodata_is_negative_cached_and_can_be_disabled() {
    let mock = spawn_mock(|_, _| {
        MockResponse::json(
            r#"{"Status":0,"Question":[{"name":"example.com","type":1}],
               "Authority":[{"name":"example.com","type":6,"TTL":300,
               "data":"ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300"}]}"#,
        )
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let resp = doh.query("example.com", RecordType::A).await.unwrap();
    assert!(resp.is_nodata());
    doh.query("example.com", RecordType::A).await.unwrap();
    assert_eq!(mock.hit_count(), 1);

    let doh = doh_client(&mock, DohTransport::Json, 0).with_negative_caching(false);
    doh.query("example.com", RecordType::A).await.unwrap();
    doh.query("example.com", RecordType::A).await.unwrap();
    assert_eq!(
        mock.hit_count(),
        3,
        "negative caching off: asked every time"
    );
    assert_eq!(doh.cache_len(), 0);
}

#[tokio::test]
async fn json_cd_do_params_and_ad_cd_bits() {
    let mock = spawn_mock(|_, _| {
        MockResponse::json(
            r#"{"Status":0,"AD":true,"CD":true,
               "Question":[{"name":"example.com","type":1}],
               "Answer":[{"name":"example.com","type":1,"TTL":60,"data":"192.0.2.1"}]}"#,
        )
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0)
        .with_dnssec_ok(true)
        .with_checking_disabled(true);
    let resp = doh.query("example.com", RecordType::A).await.unwrap();
    assert!(resp.authenticated_data);
    assert!(resp.checking_disabled);
    assert_eq!(
        mock.recorded()[0].path,
        "/dns-query?name=example.com&type=A&cd=1&do=1"
    );
}

#[tokio::test]
async fn idna_unicode_name_queries_punycode() {
    let mock = spawn_mock(|_, _| {
        MockResponse::json(
            r#"{"Status":0,"Question":[{"name":"xn--mnchen-3ya.de","type":1}],
               "Answer":[{"name":"xn--mnchen-3ya.de","type":1,"TTL":300,"data":"192.0.2.1"}]}"#,
        )
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let resp = doh.query("münchen.de", RecordType::A).await.unwrap();
    assert_eq!(resp.addresses().len(), 1);
    assert_eq!(
        mock.recorded()[0].path,
        "/dns-query?name=xn--mnchen-3ya.de&type=A&cd=0&do=0"
    );
    // Punycode spelling hits the same cache entry.
    doh.query("xn--mnchen-3ya.de", RecordType::A).await.unwrap();
    assert_eq!(mock.hit_count(), 1);
}

#[tokio::test]
async fn wire_query_carries_edns_opt_with_do_bit() {
    let mock = spawn_mock(|_, _| MockResponse::wire(wire_a_response())).await;
    let doh = doh_client(&mock, DohTransport::WirePost, 0)
        .with_dnssec_ok(true)
        .with_edns_udp_payload_size(4096);
    doh.query("example.com", RecordType::A).await.unwrap();
    let body = &mock.recorded()[0].body;
    // ARCOUNT=1 and the trailing OPT: root, 41, CLASS 4096,
    // TTL with DO bit, RDLEN 0.
    assert_eq!(&body[10..12], &[0x00, 0x01]);
    assert_eq!(
        &body[body.len() - 11..],
        &[
            0x00, 0x00, 41, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00
        ]
    );
}

#[tokio::test]
async fn mismatched_question_is_rejected() {
    let mock = spawn_mock(|_, _| {
        MockResponse::json(
            r#"{"Status":0,"Question":[{"name":"other.example.com","type":1}],
               "Answer":[{"name":"other.example.com","type":1,"TTL":60,
               "data":"192.0.2.9"}]}"#,
        )
    })
    .await;
    let doh = doh_client(&mock, DohTransport::Json, 0);
    let err = doh.query("example.com", RecordType::A).await.unwrap_err();
    assert!(matches!(err, WnclError::DnsError(_)), "got {err:?}");
    assert!(err.to_string().contains("mismatch"), "{err}");
    assert_eq!(doh.cache_len(), 0, "mismatched answer must not be cached");
}
