//! DoH query through the unified client (WNCL-internal DNS only;
//! this does not take over the system resolver).
//!
//! Run: `cargo run -p wncl-core --example doh`

use wncl_core::doh::{DohClient, RecordType};
use wncl_core::{WnclClient, WnclConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    let doh = DohClient::new(client)?;
    let resp = doh.query("example.com", RecordType::A).await?;
    for record in &resp.answers {
        println!("{} {:?} ttl={}", record.name, record.data, record.ttl);
    }
    Ok(())
}
