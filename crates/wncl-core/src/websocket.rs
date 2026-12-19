//! WebSocket transport (stage 3 / M6). Until the CONNECT-tunnel
//! WSS client lands, diagnostics report it honestly as unavailable
//! rather than faking a pass.

use crate::client::WnclClient;
use crate::diagnostics::{CheckResult, CheckStatus};

pub async fn check_websocket(_client: &WnclClient) -> CheckResult {
    CheckResult::new(
        "WebSocket Upgrade",
        CheckStatus::Unavailable,
        "not implemented yet (M6)",
    )
}
