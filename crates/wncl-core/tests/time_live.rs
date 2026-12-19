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
