//! Property tests for the two parsers that face untrusted text:
//! URL redaction (must never leak a planted secret) and TOML config
//! parsing (must never panic).

use proptest::prelude::*;
use wncl_core::config::WnclConfig;
use wncl_core::proxy::{redact_text, redact_url};

proptest! {
    #[test]
    fn redaction_never_leaks_planted_secret(
        user in "[a-z]{1,12}",
        secret in "SECRET[A-Za-z0-9]{8,24}",
        host in "[a-z]{1,10}",
        key in prop::sample::select(vec![
            "token", "access_token", "password", "api_key", "secret",
            "authorization", "session", "signature",
        ]),
    ) {
        let url = format!(
            "https://{user}:{secret}@{host}.example.com/path?{key}={secret}&q=1#{key}={secret}"
        );
        let out = redact_url(&url);
        prop_assert!(!out.contains(&secret), "leaked in {out}");
        let text = redact_text(&format!("error for url ({url})"));
        prop_assert!(!text.contains(&secret), "leaked in {text}");
    }

    #[test]
    fn config_parse_never_panics(text in "(?s).{0,200}") {
        // Ok or Err are both fine; a panic is not.
        let _ = WnclConfig::from_toml_str(&text);
    }

    #[test]
    fn redact_url_never_panics(text in "(?s).{0,200}") {
        let _ = redact_url(&text);
        let _ = redact_text(&text);
    }
}
