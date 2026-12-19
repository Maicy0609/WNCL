//! Minimal WNCL usage: one unified client, proxy handled inside.
//!
//! Run: `cargo run -p wncl-core --example basic`

use wncl_core::{WnclClient, WnclConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = WnclClient::new(WnclConfig::default())?;
    let resp = client.get("https://example.com/").await?;
    println!(
        "{} {} ({} bytes)",
        resp.version,
        resp.status,
        resp.body.len()
    );
    Ok(())
}
