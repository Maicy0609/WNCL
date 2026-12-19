//! Mail adapter: sending through a provider's HTTPS API.
//!
//! This is **not SMTP** and does not pretend to be: there is no
//! generic way to deliver mail over HTTPS, only provider APIs
//! (Resend-style `POST /emails` with a Bearer token is the shape
//! implemented here). Receiving mail, SMTP submission, and providers
//! with incompatible request shapes are out of scope.
//!
//! The API token is read from the environment (`WNCL_MAIL_TOKEN` by
//! default) at construction and never appears in `Debug` output,
//! logs, or error messages. Sending is a POST, so the unified client
//! never auto-retries it — a retry after an ambiguous failure could
//! deliver the message twice. Callers who retry should pass an
//! idempotency key where the provider supports one.

use std::fmt;

use crate::adapter::{provider_error, token_from_env, validate_endpoint};
use crate::client::{Method, WnclClient, WnclRequest};
use crate::error::WnclError;
use crate::proxy::redact_url;

/// Default environment variable holding the provider API token.
pub const MAIL_TOKEN_ENV: &str = "WNCL_MAIL_TOKEN";

const MAX_RECIPIENTS: usize = 50;
const MAX_SUBJECT_CHARS: usize = 998;
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// One outgoing message, Resend-style fields.
#[derive(Debug, Clone)]
pub struct MailMessage {
    /// Sender, bare address or `Name <addr@example.com>`.
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub reply_to: Option<String>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
}

impl MailMessage {
    pub fn new(from: impl Into<String>, to: Vec<String>, subject: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            to,
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            subject: subject.into(),
            text: None,
            html: None,
        }
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = Some(text.into());
        self
    }

    pub fn with_html(mut self, html: impl Into<String>) -> Self {
        self.html = Some(html.into());
        self
    }

    pub fn with_cc(mut self, cc: Vec<String>) -> Self {
        self.cc = cc;
        self
    }

    pub fn with_bcc(mut self, bcc: Vec<String>) -> Self {
        self.bcc = bcc;
        self
    }

    pub fn with_reply_to(mut self, reply_to: impl Into<String>) -> Self {
        self.reply_to = Some(reply_to.into());
        self
    }

    /// Local validation before anything is sent: bounded sizes, no
    /// CR/LF in header-ish fields (header injection), at least one
    /// recipient and one body. Address checking is deliberately
    /// shallow (must contain `@` with text on both sides); the
    /// provider is the authority on deliverability.
    pub fn validate(&self) -> Result<(), WnclError> {
        let bad = |msg: &str| WnclError::InvalidConfig(format!("mail message: {msg}"));
        check_address(&self.from).map_err(|_| bad("invalid from address"))?;
        if self.to.is_empty() {
            return Err(bad("at least one recipient is required"));
        }
        let recipients = self.to.len() + self.cc.len() + self.bcc.len();
        if recipients > MAX_RECIPIENTS {
            return Err(bad("too many recipients"));
        }
        for addr in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            check_address(addr).map_err(|_| bad("invalid recipient address"))?;
        }
        if let Some(reply_to) = &self.reply_to {
            check_address(reply_to).map_err(|_| bad("invalid reply_to address"))?;
        }
        if self.subject.chars().any(|c| c == '\r' || c == '\n') {
            return Err(bad("subject must not contain CR/LF"));
        }
        if self.subject.chars().count() > MAX_SUBJECT_CHARS {
            return Err(bad("subject too long"));
        }
        if self.text.is_none() && self.html.is_none() {
            return Err(bad("a text or html body is required"));
        }
        let body_bytes =
            self.text.as_ref().map_or(0, |t| t.len()) + self.html.as_ref().map_or(0, |h| h.len());
        if body_bytes > MAX_BODY_BYTES {
            return Err(bad("body too large"));
        }
        Ok(())
    }

    /// The provider JSON shape. Empty optionals are omitted rather
    /// than sent as nulls, which some providers reject.
    pub fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("from".into(), self.from.clone().into());
        obj.insert("to".into(), self.to.clone().into());
        if !self.cc.is_empty() {
            obj.insert("cc".into(), self.cc.clone().into());
        }
        if !self.bcc.is_empty() {
            obj.insert("bcc".into(), self.bcc.clone().into());
        }
        if let Some(reply_to) = &self.reply_to {
            obj.insert("reply_to".into(), reply_to.clone().into());
        }
        obj.insert("subject".into(), self.subject.clone().into());
        if let Some(text) = &self.text {
            obj.insert("text".into(), text.clone().into());
        }
        if let Some(html) = &self.html {
            obj.insert("html".into(), html.clone().into());
        }
        serde_json::Value::Object(obj)
    }
}

fn check_address(addr: &str) -> Result<(), ()> {
    if addr
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_control())
    {
        return Err(());
    }
    // Accept "Name <addr@host>" as well as the bare address.
    let bare = match (addr.rfind('<'), addr.rfind('>')) {
        (Some(open), Some(close)) if open < close => &addr[open + 1..close],
        _ => addr.trim(),
    };
    let (local, domain) = bare.split_once('@').ok_or(())?;
    if local.is_empty()
        || domain.is_empty()
        || bare.contains(char::is_whitespace)
        || !domain.contains('.')
    {
        return Err(());
    }
    Ok(())
}

/// Provider acknowledgement of a sent message.
#[derive(Debug, Clone)]
pub struct MailReceipt {
    /// Provider message id when the response carried one
    /// (`id`, `message_id`, or nested `data.id`). `None` on a 2xx
    /// response without a recognisable id: the mail was accepted,
    /// so this is success, not an invitation to resend.
    pub id: Option<String>,
    pub status: u16,
}

/// Mail adapter over the shared [`WnclClient`].
#[derive(Clone)]
pub struct MailAdapter {
    client: WnclClient,
    endpoint: String,
    token: String,
}

impl fmt::Debug for MailAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailAdapter")
            .field("endpoint", &redact_url(&self.endpoint))
            .field("token", &"***")
            .finish_non_exhaustive()
    }
}

impl MailAdapter {
    /// Endpoint is the provider's send URL (e.g.
    /// `https://api.resend.com/emails`); token from
    /// [`MAIL_TOKEN_ENV`].
    pub fn from_env(client: WnclClient, endpoint: &str) -> Result<Self, WnclError> {
        Self::with_token_env(client, endpoint, MAIL_TOKEN_ENV)
    }

    /// Same, with a caller-chosen token variable name.
    pub fn with_token_env(
        client: WnclClient,
        endpoint: &str,
        token_env: &str,
    ) -> Result<Self, WnclError> {
        Ok(Self {
            client,
            endpoint: validate_endpoint(endpoint, "mail")?,
            token: token_from_env(token_env)?,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn send(&self, message: &MailMessage) -> Result<MailReceipt, WnclError> {
        self.send_inner(message, None).await
    }

    /// Send with a provider idempotency key, so a caller-side retry
    /// after a timeout does not deliver twice (where supported).
    pub async fn send_with_idempotency_key(
        &self,
        message: &MailMessage,
        key: &str,
    ) -> Result<MailReceipt, WnclError> {
        if key.is_empty()
            || key.len() > 256
            || key.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(WnclError::InvalidConfig(
                "idempotency key must be 1..=256 chars without whitespace".into(),
            ));
        }
        self.send_inner(message, Some(key)).await
    }

    async fn send_inner(
        &self,
        message: &MailMessage,
        idempotency_key: Option<&str>,
    ) -> Result<MailReceipt, WnclError> {
        message.validate()?;
        let mut req = WnclRequest::new(Method::Post, self.endpoint.clone())
            .header("authorization", format!("Bearer {}", self.token))
            .header("accept", "application/json")
            .json(&message.to_json());
        if let Some(key) = idempotency_key {
            req = req.header("idempotency-key", key.to_string());
        }
        // POST: the client never auto-retries, so an ambiguous
        // failure surfaces instead of risking a duplicate delivery.
        // A 429 surfaces as WnclError::RateLimited from the client.
        let resp = self.client.request(req).await?;
        if resp.status >= 400 {
            return Err(provider_error(resp.status, &resp.body));
        }
        Ok(MailReceipt {
            id: extract_message_id(&resp.body),
            status: resp.status,
        })
    }
}

fn extract_message_id(body: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    for path in [&["id"][..], &["message_id"][..], &["data", "id"][..]] {
        let mut cur = &value;
        let mut found = true;
        for key in path {
            match cur.get(key) {
                Some(next) => cur = next,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if found {
            if let Some(id) = cur.as_str() {
                return Some(id.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> MailMessage {
        MailMessage::new(
            "WNCL <noreply@example.com>",
            vec!["user@example.org".into()],
            "hello",
        )
        .with_text("body")
    }

    #[test]
    fn json_shape_omits_empty_optionals() {
        let json = message().to_json();
        assert_eq!(json["from"], "WNCL <noreply@example.com>");
        assert_eq!(json["to"][0], "user@example.org");
        assert_eq!(json["subject"], "hello");
        assert_eq!(json["text"], "body");
        assert!(json.get("html").is_none());
        assert!(json.get("cc").is_none());
        assert!(json.get("reply_to").is_none());

        let full = message()
            .with_html("<p>body</p>")
            .with_cc(vec!["cc@example.org".into()])
            .with_reply_to("reply@example.com");
        let json = full.to_json();
        assert_eq!(json["html"], "<p>body</p>");
        assert_eq!(json["cc"][0], "cc@example.org");
        assert_eq!(json["reply_to"], "reply@example.com");
    }

    #[test]
    fn validation_rejects_injection_and_empties() {
        assert!(message().validate().is_ok());
        let mut bad = message();
        bad.subject = "hi\r\nBcc: victim@example.org".into();
        assert!(bad.validate().is_err());
        let mut bad = message();
        bad.to = vec!["not-an-address".into()];
        assert!(bad.validate().is_err());
        let mut bad = message();
        bad.text = None;
        assert!(bad.validate().is_err());
        let mut bad = message();
        bad.to = (0..51).map(|i| format!("u{i}@example.org")).collect();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn receipt_id_shapes() {
        assert_eq!(
            extract_message_id(br#"{"id":"abc-123"}"#).as_deref(),
            Some("abc-123")
        );
        assert_eq!(
            extract_message_id(br#"{"data":{"id":"xyz"}}"#).as_deref(),
            Some("xyz")
        );
        assert_eq!(extract_message_id(b"not json"), None);
        assert_eq!(extract_message_id(br#"{"ok":true}"#), None);
    }
}
