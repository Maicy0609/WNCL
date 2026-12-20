//! Live time-adapter check against an approved public endpoint.
//! Ignored by default (needs network + the environment proxy);
//! run explicitly:
//! `cargo test --test time_live -- --ignored --nocapture`

use std::time::Duration;

use wncl_core::{TimeAdapter, WnclClient, WnclConfig};

#[tokio::test]
#[ignore = "live network check against example.com"]
async fn date_header_offset_from_example_com() {
    let client = WnclClient::new(WnclConfig::default()).unwrap();
    let time = TimeAdapter::new(client);
    let estimate = time
        .estimate_offset("https://example.com/", 3, Duration::from_millis(500))
        .await
        .unwrap();
    println!(
        "example.com Date-header estimate: offset={:.3}s samples={} \
         median_rtt={:?} spread={:.3}s uncertainty=±{:.3}s source={}",
        estimate.offset_secs,
        estimate.samples,
        estimate.median_rtt,
        estimate.spread_secs,
        estimate.uncertainty_secs,
        estimate.source
    );
    assert_eq!(estimate.samples, 3);
    // The sandbox clock should be within a few seconds of the
    // server's; a wild value means parsing or sampling is broken.
    assert!(estimate.offset_secs.abs() < 30.0, "{estimate:?}");
    assert!(estimate.spread_secs < 5.0, "{estimate:?}");
}

/// JSON parse-chain check against an approved domain. crates.io's
/// `crate.updated_at` is a *historical* timestamp (when the crate
/// last changed), not the server's current clock: this validates
/// endpoint + field-path + RFC 3339 parsing end to end and must
/// never be read as clock-offset evidence. A genuine JSON clock
/// source still needs a maintainer-approved domain/provider.
#[tokio::test]
#[ignore = "live network check against crates.io (parse chain only, not a clock)"]
async fn json_field_parse_chain_from_crates_io() {
    use wncl_core::{JsonTimeFormat, JsonTimeSource};

    let client = WnclClient::new(WnclConfig::default()).unwrap();
    let time = TimeAdapter::new(client);
    let source = JsonTimeSource::new("https://crates.io/api/v1/crates/serde")
        .with_field_path("crate.updated_at")
        .with_format(JsonTimeFormat::Rfc3339);
    let sample = time.sample_json_with(&source).await.unwrap();
    println!(
        "crates.io crate.updated_at parse chain: server_unix={:.3} \
         offset_secs={:.3} (historical stamp, offset meaningless) \
         uncertainty=±{:.3}s rtt={:?} source={}",
        sample.server_unix_secs,
        sample.offset_secs,
        sample.uncertainty_secs,
        sample.rtt,
        sample.source
    );
    // A real, past, plausible timestamp parsed through the chain.
    assert!(sample.server_unix_secs > 946_684_800.0, "{sample:?}");
    assert!(
        sample.server_unix_secs < wncl_core::time::local_unix_secs() + 86_400.0,
        "{sample:?}"
    );
    assert!(sample.uncertainty_secs >= 0.0, "{sample:?}");
}
