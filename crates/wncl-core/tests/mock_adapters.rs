//! Local mock tests for the M7 adapters (time / mail / database):
//! no external network, a loopback listener plays the provider and
//! every request is captured for assertion. Real-provider tests for
//! mail/database need maintainer credentials and are not faked here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wncl_core::config::WnclConfig;
use wncl_core::database::TableQuery;
use wncl_core::time::format_http_date;
use wncl_core::{DatabaseAdapter, MailAdapter, MailMessage, TimeAdapter, WnclClient, WnclError};

fn direct_client() -> WnclClient {
    let mut cfg = WnclConfig::default();
    cfg.network.proxy_from_env = false;
    cfg.network.max_retries = 0;
    cfg.network.request_timeout_secs = 5;
    WnclClient::new(cfg).unwrap()
}

/// One scripted mock response: (status, extra headers, body).
type MockResponse = (u16, Vec<(&'static str, String)>, String);

/// Scripted mock provider: answers each connection with the next
/// scripted response and records raw requests.
async fn mock_provider(responses: Vec<MockResponse>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured2 = captured.clone();
    tokio::spawn(async move {
        for (status, headers, body) in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let request = read_request(&mut stream).await;
            captured2.lock().unwrap().push(request);
            let mut raw = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                body.len()
            );
            for (name, value) in headers {
                raw.push_str(&format!("{name}: {value}\r\n"));
            }
            raw.push_str("\r\n");
            raw.push_str(&body);
            let _ = stream.write_all(raw.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), captured)
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some(head_end) = text.find("\r\n\r\n") {
            let content_length = text[..head_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= head_end + 4 + content_length {
                break;
            }
        }
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn set_env(var: &str, value: &str) {
    // SAFETY: each test uses its own variable name and sets it
    // before constructing the adapter; no other thread reads it.
    unsafe { std::env::set_var(var, value) }
}

#[tokio::test]
async fn mail_send_against_mock() {
    set_env("WNCL_TEST_MAIL_TOKEN_SEND", "test-mail-token");
    let (base, captured) = mock_provider(vec![(
        200,
        vec![("content-type", "application/json".into())],
        r#"{"id":"msg_123"}"#.into(),
    )])
    .await;
    let mail = MailAdapter::with_token_env(
        direct_client(),
        &format!("{base}/emails"),
        "WNCL_TEST_MAIL_TOKEN_SEND",
    )
    .unwrap();
    // The token must never show up in Debug output.
    assert!(!format!("{mail:?}").contains("test-mail-token"));

    let message = MailMessage::new(
        "WNCL <noreply@example.com>",
        vec!["user@example.org".into()],
        "hello",
    )
    .with_text("body text");
    let receipt = mail
        .send_with_idempotency_key(&message, "test-key-1")
        .await
        .unwrap();
    assert_eq!(receipt.id.as_deref(), Some("msg_123"));
    assert_eq!(receipt.status, 200);

    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let req = &requests[0];
    assert!(req.starts_with("POST /emails "), "{req}");
    assert!(
        req.to_ascii_lowercase()
            .contains("authorization: bearer test-mail-token"),
        "{req}"
    );
    assert!(
        req.to_ascii_lowercase()
            .contains("idempotency-key: test-key-1"),
        "{req}"
    );
    assert!(
        req.contains(r#""from":"WNCL <noreply@example.com>""#),
        "{req}"
    );
    assert!(req.contains(r#""to":["user@example.org"]"#), "{req}");
    assert!(req.contains(r#""subject":"hello""#), "{req}");
    assert!(req.contains(r#""text":"body text""#), "{req}");
}

#[tokio::test]
async fn mail_errors_mapped_and_missing_token() {
    // Missing env var: error names the variable, sends nothing.
    let err = MailAdapter::with_token_env(
        direct_client(),
        "https://api.example.com/emails",
        "WNCL_TEST_MAIL_TOKEN_UNSET_XYZ",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("WNCL_TEST_MAIL_TOKEN_UNSET_XYZ"),
        "{err}"
    );

    set_env("WNCL_TEST_MAIL_TOKEN_ERR", "test-mail-token");
    let (base, _captured) = mock_provider(vec![(
        422,
        vec![("content-type", "application/json".into())],
        r#"{"message":"Invalid `to` field. The email address needs to follow the `email@example.com` format."}"#
            .into(),
    )])
    .await;
    let mail = MailAdapter::with_token_env(
        direct_client(),
        &format!("{base}/emails"),
        "WNCL_TEST_MAIL_TOKEN_ERR",
    )
    .unwrap();
    let message =
        MailMessage::new("a@example.com", vec!["b@example.org".into()], "hi").with_text("x");
    let err = mail.send(&message).await.unwrap_err();
    assert!(
        matches!(err, WnclError::ProviderError { status: 422, ref message } if message.contains("Invalid")),
        "got {err:?}"
    );
    assert!(!err.to_string().contains("test-mail-token"));
}

#[tokio::test]
async fn database_crud_against_mock() {
    set_env("WNCL_TEST_DB_KEY_CRUD", "test-db-key");
    let json = || vec![("content-type", "application/json".to_string())];
    let (base, captured) = mock_provider(vec![
        // select_with_count
        (
            200,
            vec![
                ("content-type", "application/json".into()),
                ("content-range", "0-1/42".into()),
            ],
            r#"[{"id":1,"title":"a"},{"id":2,"title":"b"}]"#.into(),
        ),
        // insert returning
        (201, json(), r#"[{"id":3,"title":"c"}]"#.into()),
        // update returning
        (200, json(), r#"[{"id":3,"title":"c2"}]"#.into()),
        // upsert minimal
        (201, json(), String::new()),
        // delete returning
        (200, json(), r#"[{"id":3}]"#.into()),
    ])
    .await;
    let db = DatabaseAdapter::with_token_envs(
        direct_client(),
        &format!("{base}/rest/v1"),
        "WNCL_TEST_DB_KEY_CRUD",
        "WNCL_TEST_DB_BEARER_UNSET_CRUD",
    )
    .unwrap();
    assert!(!format!("{db:?}").contains("test-db-key"));

    let result = db
        .select_with_count(
            &TableQuery::new("notes")
                .select("id,title")
                .eq("owner", "maicy")
                .limit(2),
        )
        .await
        .unwrap();
    assert_eq!(result.rows.len(), 2);
    assert_eq!(result.total, Some(42));

    let inserted = db
        .insert("notes", &serde_json::json!({"title": "c"}), true)
        .await
        .unwrap();
    assert_eq!(inserted[0]["id"], 3);

    let updated = db
        .update(
            "notes",
            &[("id", "eq.3")],
            &serde_json::json!({"title": "c2"}),
            true,
        )
        .await
        .unwrap();
    assert_eq!(updated[0]["title"], "c2");

    let upserted = db
        .upsert(
            "notes",
            &serde_json::json!([{"id": 3, "title": "c3"}]),
            Some("id"),
            false,
        )
        .await
        .unwrap();
    assert!(upserted.is_empty());

    let deleted = db.delete("notes", &[("id", "eq.3")], true).await.unwrap();
    assert_eq!(deleted.len(), 1);

    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 5);
    let lower: Vec<String> = requests.iter().map(|r| r.to_ascii_lowercase()).collect();
    assert!(
        requests[0].starts_with("GET /rest/v1/notes?select=id,title&owner=eq.maicy&limit=2 "),
        "{}",
        requests[0]
    );
    assert!(lower[0].contains("apikey: test-db-key"), "{}", requests[0]);
    assert!(
        lower[0].contains("authorization: bearer test-db-key"),
        "{}",
        requests[0]
    );
    assert!(lower[0].contains("prefer: count=exact"), "{}", requests[0]);
    assert!(
        requests[1].starts_with("POST /rest/v1/notes "),
        "{}",
        requests[1]
    );
    assert!(
        lower[1].contains("prefer: return=representation"),
        "{}",
        requests[1]
    );
    assert!(requests[1].contains(r#"{"title":"c"}"#), "{}", requests[1]);
    assert!(
        requests[2].starts_with("PATCH /rest/v1/notes?id=eq.3 "),
        "{}",
        requests[2]
    );
    assert!(
        requests[3].starts_with("POST /rest/v1/notes?on_conflict=id "),
        "{}",
        requests[3]
    );
    assert!(
        lower[3].contains("prefer: resolution=merge-duplicates,return=minimal"),
        "{}",
        requests[3]
    );
    assert!(
        requests[4].starts_with("DELETE /rest/v1/notes?id=eq.3 "),
        "{}",
        requests[4]
    );
}

#[tokio::test]
async fn database_error_mapped_and_unfiltered_delete_refused() {
    set_env("WNCL_TEST_DB_KEY_ERR", "test-db-key");
    let (base, captured) = mock_provider(vec![(
        401,
        vec![("content-type", "application/json".into())],
        r#"{"code":"42501","message":"permission denied for table notes","details":null,"hint":null}"#
            .into(),
    )])
    .await;
    let db = DatabaseAdapter::with_token_envs(
        direct_client(),
        &format!("{base}/rest/v1"),
        "WNCL_TEST_DB_KEY_ERR",
        "WNCL_TEST_DB_BEARER_UNSET_ERR",
    )
    .unwrap();
    let err = db.select(&TableQuery::new("notes")).await.unwrap_err();
    assert!(
        matches!(err, WnclError::ProviderError { status: 401, ref message } if message.contains("42501")),
        "got {err:?}"
    );

    // Refused locally: no second request reaches the mock.
    let err = db.delete("notes", &[], false).await.unwrap_err();
    assert!(matches!(err, WnclError::InvalidConfig(_)), "got {err:?}");
    assert_eq!(captured.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn time_date_header_median_against_mock() {
    let now = wncl_core::time::local_unix_secs() as i64;
    let date = |secs: i64| vec![("date", format_http_date(secs))];
    let (base, captured) = mock_provider(vec![
        (200, date(now), String::new()),
        (200, date(now), String::new()),
        (200, date(now + 100), String::new()), // one skewed sample
        (200, date(now), String::new()),
    ])
    .await;
    let time = TimeAdapter::new(direct_client());
    let sample = time.sample_date_header(&format!("{base}/")).await.unwrap();
    assert!(sample.offset_secs.abs() < 2.0, "{sample:?}");
    assert!(sample.uncertainty_secs >= 0.5, "{sample:?}");

    let estimate = time
        .estimate_offset(&format!("{base}/"), 3, Duration::from_millis(200))
        .await
        .unwrap();
    assert_eq!(estimate.samples, 3);
    // Median shrugs off the +100s outlier; spread still reports it.
    assert!(estimate.offset_secs.abs() < 2.0, "{estimate:?}");
    assert!(estimate.spread_secs > 90.0, "{estimate:?}");

    let requests = captured.lock().unwrap();
    assert!(
        requests.iter().all(|r| r.starts_with("HEAD / ")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn time_json_and_head_fallback_against_mock() {
    let now = wncl_core::time::local_unix_secs() as i64;
    let (base, captured) = mock_provider(vec![
        (
            200,
            vec![("content-type", "application/json".into())],
            format!(r#"{{"unixtime":{now}}}"#),
        ),
        // HEAD refused, then GET succeeds with a Date header.
        (405, vec![], String::new()),
        (200, vec![("date", format_http_date(now))], "ok".into()),
    ])
    .await;
    let time = TimeAdapter::new(direct_client());
    let sample = time.sample_json(&format!("{base}/time")).await.unwrap();
    assert!(sample.offset_secs.abs() < 2.0, "{sample:?}");

    let sample = time.sample_date_header(&format!("{base}/")).await.unwrap();
    assert!(sample.offset_secs.abs() < 2.0, "{sample:?}");

    let requests = captured.lock().unwrap();
    assert!(requests[0].starts_with("GET /time "), "{}", requests[0]);
    assert!(requests[1].starts_with("HEAD / "), "{}", requests[1]);
    assert!(requests[2].starts_with("GET / "), "{}", requests[2]);
}

#[tokio::test]
async fn time_json_source_against_mock() {
    use wncl_core::{JsonTimeFormat, JsonTimeSource};

    let now = wncl_core::time::local_unix_secs() as i64;
    let json = |body: String| (200, vec![("content-type", "application/json".into())], body);
    let (base, captured) = mock_provider(vec![
        // Nested Unix-millis field.
        json(format!(r#"{{"data":{{"now_ms":{}}}}}"#, now * 1000)),
        // RFC 3339 field for the multi-sample estimate (x3, one skewed).
        json(format!(r#"{{"clock":{{"utc":"{}"}}}}"#, rfc3339_utc(now))),
        json(format!(
            r#"{{"clock":{{"utc":"{}"}}}}"#,
            rfc3339_utc(now + 100)
        )),
        json(format!(r#"{{"clock":{{"utc":"{}"}}}}"#, rfc3339_utc(now))),
        // Missing field, then an implausible value.
        json(r#"{"data":{}}"#.into()),
        json(r#"{"data":{"now_ms":42}}"#.into()),
    ])
    .await;
    let time = TimeAdapter::new(direct_client());

    let millis = JsonTimeSource::new(format!("{base}/t"))
        .with_field_path("data.now_ms")
        .with_format(JsonTimeFormat::UnixMillis);
    let sample = time.sample_json_with(&millis).await.unwrap();
    assert!(sample.offset_secs.abs() < 2.0, "{sample:?}");
    // Millisecond granularity: uncertainty is RTT-bound, far below
    // the ±0.5 s a whole-second field would force.
    assert!(sample.uncertainty_secs < 0.5, "{sample:?}");

    let rfc = JsonTimeSource::new(format!("{base}/t"))
        .with_field_path("clock.utc")
        .with_format(JsonTimeFormat::Rfc3339);
    let estimate = time
        .estimate_offset_json(&rfc, 3, Duration::from_millis(200))
        .await
        .unwrap();
    assert_eq!(estimate.samples, 3);
    assert!(estimate.offset_secs.abs() < 2.0, "{estimate:?}");
    assert!(estimate.spread_secs > 90.0, "{estimate:?}");
    assert!(estimate.uncertainty_secs >= 0.5, "{estimate:?}");

    let err = time.sample_json_with(&millis).await.unwrap_err();
    assert!(err.to_string().contains("data.now_ms"), "{err}");
    let err = time.sample_json_with(&millis).await.unwrap_err();
    assert!(err.to_string().contains("implausible"), "{err}");

    assert_eq!(captured.lock().unwrap().len(), 6);
}

/// Format Unix seconds as an RFC 3339 UTC string via the adapter's
/// own IMF-fixdate formatter's inverse path is overkill; build it
/// from the civil date the test already trusts.
fn rfc3339_utc(unix_secs: i64) -> String {
    // Reuse format_http_date ("Sun, 06 Nov 1994 08:49:37 GMT") and
    // translate month names, avoiding a second calendar here.
    let http = format_http_date(unix_secs);
    let parts: Vec<&str> = http.split(' ').collect();
    let month = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        _ => 12,
    };
    format!("{}-{:02}-{}T{}Z", parts[3], month, parts[1], parts[4])
}
