//! DNS-over-HTTPS (DoH) adapter.
//!
//! WNCL cannot use raw UDP/TCP DNS in a Web-only environment, so DNS
//! lookups for WNCL's own applications go over HTTPS instead. This
//! adapter only answers WNCL's own queries; it does not take over
//! the operating system's resolver (see the README capability
//! boundary).
//!
//! Two wire encodings are supported because providers differ:
//! the JSON API (`application/dns-json`, Cloudflare/Google style)
//! and RFC 8484 wire format (`application/dns-message`, via GET
//! `?dns=` or POST). All requests go through the shared
//! [`WnclClient`]; the adapter never builds its own HTTP client or
//! reads proxy configuration, so pooling, proxy auth, and error
//! classification stay unified.
//!
//! Names are normalised to lowercase without a trailing dot (the
//! root is `"."`). Unicode names are converted to punycode
//! (`xn--…`) with UTS #46 IDNA processing (the `idna` crate,
//! MIT OR Apache-2.0, already in the dependency tree via `url`)
//! before querying, so `münchen.de` and `xn--mnchen-3ya.de` are
//! the same query and the same cache key.
//!
//! EDNS0 (RFC 6891): wire-format queries carry an OPT record
//! advertising a UDP payload size and the DNSSEC OK (DO) bit;
//! the JSON API sends the equivalent `do`/`cd` parameters. The
//! response OPT (extended RCODE, version, DO) is surfaced as
//! [`DnsResponse::edns`], and the header AD/CD bits as
//! [`DnsResponse::authenticated_data`] /
//! [`DnsResponse::checking_disabled`]. This adapter does not
//! validate DNSSEC itself: AD is the resolver's assertion, only
//! as trustworthy as the HTTPS endpoint.
//!
//! Error policy: DNS-layer failures (non-200 from the endpoint,
//! malformed answers, error rcodes other than NXDOMAIN) map to
//! [`WnclError::DnsError`]. Transport failures keep their original
//! category (proxy auth, rate limiting, TLS, ...) because retry and
//! reporting policy depend on that distinction. NXDOMAIN is a
//! definitive answer, not a failure, so it returns a response with
//! `status == 3` and no answers. Negative answers (NXDOMAIN and
//! NODATA) are cached per RFC 2308: for `min(SOA TTL, SOA
//! minimum)` when the authority section carries an SOA, else a
//! short configurable default.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::Deserialize;

use crate::client::{Method, WnclClient, WnclRequest};
use crate::error::WnclError;
use crate::proxy::redact_url;
use crate::retry::RetryPolicy;

/// DNS record types this adapter understands. Anything else is
/// preserved as [`RecordType::Unknown`] with raw rdata so answers
/// are never silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Txt,
    Mx,
    Ns,
    Soa,
    Ptr,
    Srv,
    Caa,
    /// EDNS0 OPT pseudo-record (RFC 6891). In responses it is
    /// extracted into [`DnsResponse::edns`] instead of appearing
    /// in `additionals`; the variant exists so the type code
    /// round-trips and stray OPTs elsewhere stay representable.
    Opt,
    Unknown(u16),
}

impl RecordType {
    pub fn code(&self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ns => 2,
            RecordType::Cname => 5,
            RecordType::Soa => 6,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Srv => 33,
            RecordType::Caa => 257,
            RecordType::Opt => 41,
            RecordType::Unknown(code) => *code,
        }
    }

    pub fn from_code(code: u16) -> Self {
        match code {
            1 => RecordType::A,
            2 => RecordType::Ns,
            5 => RecordType::Cname,
            6 => RecordType::Soa,
            12 => RecordType::Ptr,
            15 => RecordType::Mx,
            16 => RecordType::Txt,
            28 => RecordType::Aaaa,
            33 => RecordType::Srv,
            41 => RecordType::Opt,
            257 => RecordType::Caa,
            other => RecordType::Unknown(other),
        }
    }

    /// Presentation name, e.g. `AAAA`; unknown types use the
    /// RFC 3597 `TYPE###` form.
    pub fn name(&self) -> String {
        match self {
            RecordType::A => "A".into(),
            RecordType::Aaaa => "AAAA".into(),
            RecordType::Cname => "CNAME".into(),
            RecordType::Txt => "TXT".into(),
            RecordType::Mx => "MX".into(),
            RecordType::Ns => "NS".into(),
            RecordType::Soa => "SOA".into(),
            RecordType::Ptr => "PTR".into(),
            RecordType::Srv => "SRV".into(),
            RecordType::Caa => "CAA".into(),
            RecordType::Opt => "OPT".into(),
            RecordType::Unknown(code) => format!("TYPE{code}"),
        }
    }

    /// Parse a presentation name (case-insensitive) or `TYPE###`.
    pub fn parse(text: &str) -> Result<Self, WnclError> {
        let upper = text.trim().to_ascii_uppercase();
        let known = match upper.as_str() {
            "A" => Some(RecordType::A),
            "AAAA" => Some(RecordType::Aaaa),
            "CNAME" => Some(RecordType::Cname),
            "TXT" => Some(RecordType::Txt),
            "MX" => Some(RecordType::Mx),
            "NS" => Some(RecordType::Ns),
            "SOA" => Some(RecordType::Soa),
            "PTR" => Some(RecordType::Ptr),
            "SRV" => Some(RecordType::Srv),
            "CAA" => Some(RecordType::Caa),
            "OPT" => Some(RecordType::Opt),
            _ => None,
        };
        if let Some(rt) = known {
            return Ok(rt);
        }
        if let Some(digits) = upper.strip_prefix("TYPE")
            && let Ok(code) = digits.parse::<u16>()
        {
            return Ok(RecordType::from_code(code));
        }
        Err(WnclError::DnsError(format!("unknown record type {text:?}")))
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name())
    }
}

/// Parsed rdata. Domain-valued fields are normalised like record
/// names (lowercase, no trailing dot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Ns(String),
    Ptr(String),
    /// TXT character-strings, in order. Join them for the usual
    /// single-string view; chunk boundaries are preserved because
    /// some protocols (DKIM) sign over them.
    Txt(Vec<String>),
    Mx {
        preference: u16,
        exchange: String,
    },
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: i32,
        retry: i32,
        expire: i32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Caa {
        flags: u8,
        tag: String,
        value: String,
    },
    /// Raw rdata for types this adapter does not parse (wire
    /// format), or the presentation string bytes (JSON API).
    Unknown(Vec<u8>),
}

impl RecordData {
    /// The joined TXT string, if this is a TXT record.
    pub fn txt_string(&self) -> Option<String> {
        match self {
            RecordData::Txt(chunks) => Some(chunks.concat()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: RecordType,
    /// DNS class; 1 (IN) for everything the JSON API returns.
    pub class: u16,
    pub ttl: u32,
    pub data: RecordData,
}

/// EDNS0 parameters from a response's OPT record (RFC 6891
/// §6.1). The JSON API has no OPT, so JSON responses carry
/// `edns: None` and only the AD/CD header bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdnsInfo {
    /// Requestor's UDP payload size from the OPT CLASS field
    /// (in a response: the responder's advertised size).
    pub udp_payload_size: u16,
    /// EDNS version (0 for RFC 6891).
    pub version: u8,
    /// DNSSEC OK (DO) bit: the responder will include DNSSEC
    /// records (RRSIG/NSEC/…) in answers.
    pub dnssec_ok: bool,
    /// Upper 8 bits of the extended RCODE; already folded into
    /// [`DnsResponse::status`], kept here for diagnostics.
    pub extended_rcode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub record_type: RecordType,
}

/// One DNS answer message, transport-independent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    /// RCODE: 0 NOERROR, 3 NXDOMAIN, others are mapped to
    /// [`WnclError::DnsError`] by [`DohClient::query`] before a
    /// response is returned.
    pub status: u16,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    /// AD bit: the resolver asserts the answer was DNSSEC
    /// validated. Trust it only as far as the endpoint.
    pub authenticated_data: bool,
    /// CD bit: checking was disabled for this query.
    pub checking_disabled: bool,
    /// EDNS0 OPT from the response (wire format only).
    pub edns: Option<EdnsInfo>,
    pub question: Option<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

impl DnsResponse {
    pub fn is_nxdomain(&self) -> bool {
        self.status == 3
    }

    /// NODATA: the name exists but has no records of the asked
    /// type (NOERROR with an empty answer section, RFC 2308).
    /// A CNAME-only answer is not NODATA.
    pub fn is_nodata(&self) -> bool {
        self.status == 0 && self.answers.is_empty()
    }

    pub fn is_negative(&self) -> bool {
        self.is_nxdomain() || self.is_nodata()
    }

    pub fn answers_of(&self, record_type: RecordType) -> impl Iterator<Item = &DnsRecord> {
        self.answers
            .iter()
            .filter(move |r| r.record_type == record_type)
    }

    /// A/AAAA addresses from the answer section, in answer order.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|r| match r.data {
                RecordData::A(ip) => Some(IpAddr::V4(ip)),
                RecordData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            })
            .collect()
    }

    /// Shortest answer TTL; this bounds how long the whole answer
    /// may be cached, because a CNAME chain is only as fresh as
    /// its stalest link.
    fn min_answer_ttl(&self) -> Option<u32> {
        self.answers.iter().map(|r| r.ttl).min()
    }

    /// How long this response may be cached, if at all.
    /// Positive answers live for their shortest answer TTL.
    /// Negative answers follow RFC 2308: `min(SOA TTL, SOA
    /// minimum)` from the authority section, capped so a zone
    /// cannot pin a stale NXDOMAIN for days; without an SOA the
    /// caller's short default applies (0 disables that
    /// fallback). A computed lifetime of 0 means do not cache.
    fn cache_lifetime(
        &self,
        negative_caching: bool,
        default_negative_ttl: Duration,
    ) -> Option<Duration> {
        if self.is_negative() {
            if !negative_caching {
                return None;
            }
            let soa = self.authorities.iter().find_map(|r| match &r.data {
                RecordData::Soa { minimum, .. } => Some((r.ttl, *minimum)),
                _ => None,
            });
            let lifetime = match soa {
                Some((ttl, minimum)) => Duration::from_secs(u64::from(ttl.min(minimum))),
                None => default_negative_ttl,
            };
            let lifetime = lifetime.min(MAX_NEGATIVE_CACHE_TTL);
            return (!lifetime.is_zero()).then_some(lifetime);
        }
        if self.status != 0 {
            return None;
        }
        match self.min_answer_ttl() {
            // TTL 0 means "do not cache" (RFC 1035).
            Some(ttl) if ttl > 0 => Some(Duration::from_secs(u64::from(ttl)).min(MAX_CACHE_TTL)),
            _ => None,
        }
    }
}

/// Per-query EDNS/DNSSEC options for [`DohClient`] and
/// [`encode_wire_query_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DohQueryOptions {
    /// Send an EDNS0 OPT record in wire-format queries. The
    /// JSON API has no OPT; this only affects wire transports.
    pub edns_enabled: bool,
    /// UDP payload size advertised in the OPT CLASS field.
    /// Clamped to 512..=4096 when encoding: below 512 is
    /// meaningless (RFC 6891 §6.2.3) and huge values invite
    /// fragmentation on the resolver's upstream path. 1232 is
    /// the DNS Flag Day 2020 recommendation.
    pub edns_udp_payload_size: u16,
    /// DNSSEC OK: ask for DNSSEC records (RRSIG etc.) — the DO
    /// bit in OPT, `do=1` in the JSON API. Off by default
    /// because RRSIGs bloat every answer.
    pub dnssec_ok: bool,
    /// Checking Disabled: ask the resolver not to validate
    /// DNSSEC — the CD header bit, `cd=1` in the JSON API.
    pub checking_disabled: bool,
}

impl Default for DohQueryOptions {
    fn default() -> Self {
        Self {
            edns_enabled: true,
            edns_udp_payload_size: 1232,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }
}

/// How queries are encoded on the HTTPS request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DohTransport {
    /// `GET ?name=..&type=..` with `Accept: application/dns-json`.
    /// Default because it is what `wncl check doh` has always used
    /// and it is the easiest to debug.
    #[default]
    Json,
    /// RFC 8484 wire format in `GET ?dns=<base64url>`. Idempotent,
    /// so the unified client retries it like any GET.
    WireGet,
    /// RFC 8484 wire format as a POST body. DNS queries have no
    /// side effects, so the adapter retries this itself even
    /// though the unified client never retries POST in general.
    WirePost,
}

const DEFAULT_CACHE_CAPACITY: usize = 1024;
/// Cap cached lifetime even if a server hands out a huge TTL: a
/// day-old answer in a long-lived process is a debugging trap, and
/// `Instant + Duration` must never overflow on a hostile TTL.
const MAX_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Cap negative caching at an hour even if a zone's SOA allows
/// longer: a name created right after an NXDOMAIN should not
/// stay invisible to a long-lived process all day.
const MAX_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60 * 60);
/// Negative-cache lifetime when the authority section has no
/// SOA to derive one from (some JSON providers omit it).
const DEFAULT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);

struct CacheEntry {
    response: DnsResponse,
    inserted_at: Instant,
    expires_at: Instant,
}

/// In-memory TTL cache keyed by (normalised name, record type,
/// DO, CD): an answer fetched without DNSSEC records must not
/// serve a later DO=1 query, and a CD=1 answer was explicitly
/// not validated. Positive and negative (RFC 2308) answers are
/// both cached; see [`DnsResponse::cache_lifetime`].
type CacheKey = (String, RecordType, bool, bool);

/// Everything [`DnsCache::put`] needs to decide a lifetime,
/// bundled so the call stays readable.
#[derive(Clone, Copy)]
struct CachePolicy {
    options: DohQueryOptions,
    negative_caching: bool,
    default_negative_ttl: Duration,
}

struct DnsCache {
    entries: HashMap<CacheKey, CacheEntry>,
    capacity: usize,
}

impl DnsCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
        }
    }

    fn get(
        &mut self,
        name: &str,
        record_type: RecordType,
        options: DohQueryOptions,
        now: Instant,
    ) -> Option<DnsResponse> {
        let key = cache_key(name, record_type, options);
        let entry = self.entries.get(&key)?;
        if now >= entry.expires_at {
            self.entries.remove(&key);
            return None;
        }
        // Report TTLs as they stand now, not as they were when
        // fetched, so callers never over-trust a cached answer.
        let elapsed = now.duration_since(entry.inserted_at).as_secs();
        let mut response = entry.response.clone();
        for record in response
            .answers
            .iter_mut()
            .chain(response.authorities.iter_mut())
            .chain(response.additionals.iter_mut())
        {
            record.ttl = record
                .ttl
                .saturating_sub(elapsed.min(u64::from(u32::MAX)) as u32);
        }
        Some(response)
    }

    fn put(
        &mut self,
        name: &str,
        record_type: RecordType,
        policy: CachePolicy,
        response: DnsResponse,
        now: Instant,
    ) {
        if self.capacity == 0 {
            return;
        }
        let Some(lifetime) =
            response.cache_lifetime(policy.negative_caching, policy.default_negative_ttl)
        else {
            return;
        };
        let Some(expires_at) = now.checked_add(lifetime) else {
            return;
        };
        let key = cache_key(name, record_type, policy.options);
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            // Prefer dropping expired entries; only evict a live
            // one (the oldest) when everything is still fresh.
            self.entries.retain(|_, e| e.expires_at > now);
            if self.entries.len() >= self.capacity
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.inserted_at)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                response,
                inserted_at: now,
                expires_at,
            },
        );
    }
}

fn cache_key(name: &str, record_type: RecordType, options: DohQueryOptions) -> CacheKey {
    (
        name.to_string(),
        record_type,
        options.dnssec_ok,
        options.checking_disabled,
    )
}

/// DoH adapter bound to one endpoint and the shared client.
///
/// Concurrent identical queries are not coalesced (no
/// singleflight); each fetches and the last writer wins the cache
/// slot. That is acceptable for v0.1 query volumes and keeps the
/// locking trivial.
pub struct DohClient {
    client: WnclClient,
    endpoint: String,
    transport: DohTransport,
    options: DohQueryOptions,
    negative_caching: bool,
    default_negative_ttl: Duration,
    cache: Mutex<DnsCache>,
}

impl fmt::Debug for DohClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The endpoint may carry a provider token in its path or
        // query, so it is redacted like every other URL we print.
        f.debug_struct("DohClient")
            .field("endpoint", &redact_url(&self.endpoint))
            .field("transport", &self.transport)
            .field("options", &self.options)
            .field("cache_len", &self.cache_len())
            .finish_non_exhaustive()
    }
}

impl DohClient {
    /// Adapter using `config.doh.endpoint` from the shared
    /// client's configuration (Cloudflare by default).
    pub fn new(client: WnclClient) -> Result<Self, WnclError> {
        if !client.config().doh.enabled {
            return Err(WnclError::InvalidConfig("doh is disabled in config".into()));
        }
        let endpoint = client.config().doh.endpoint.clone();
        Self::with_endpoint(client, endpoint)
    }

    /// Adapter using an explicit endpoint. HTTPS is required
    /// because plain HTTP would leak every query; `http://` is
    /// accepted only for loopback hosts so local mock servers can
    /// be tested without weakening the real path.
    pub fn with_endpoint(client: WnclClient, endpoint: String) -> Result<Self, WnclError> {
        validate_endpoint(&endpoint)?;
        Ok(Self {
            client,
            endpoint,
            transport: DohTransport::default(),
            options: DohQueryOptions::default(),
            negative_caching: true,
            default_negative_ttl: DEFAULT_NEGATIVE_CACHE_TTL,
            cache: Mutex::new(DnsCache::new(DEFAULT_CACHE_CAPACITY)),
        })
    }

    pub fn with_transport(mut self, transport: DohTransport) -> Self {
        self.transport = transport;
        self
    }

    pub fn set_transport(&mut self, transport: DohTransport) {
        self.transport = transport;
    }

    /// Cache capacity in entries; 0 disables caching.
    pub fn with_cache_capacity(mut self, capacity: usize) -> Self {
        self.cache = Mutex::new(DnsCache::new(capacity));
        self
    }

    /// Replace all EDNS/DNSSEC query options at once.
    pub fn with_options(mut self, options: DohQueryOptions) -> Self {
        self.options = options;
        self
    }

    pub fn set_options(&mut self, options: DohQueryOptions) {
        self.options = options;
    }

    pub fn options(&self) -> DohQueryOptions {
        self.options
    }

    /// Ask for DNSSEC records (DO bit / JSON `do=1`).
    pub fn with_dnssec_ok(mut self, dnssec_ok: bool) -> Self {
        self.options.dnssec_ok = dnssec_ok;
        self
    }

    /// Disable resolver-side DNSSEC checking (CD bit / `cd=1`).
    pub fn with_checking_disabled(mut self, checking_disabled: bool) -> Self {
        self.options.checking_disabled = checking_disabled;
        self
    }

    /// UDP payload size advertised in the EDNS0 OPT record
    /// (clamped to 512..=4096).
    pub fn with_edns_udp_payload_size(mut self, size: u16) -> Self {
        self.options.edns_udp_payload_size = size.clamp(512, 4096);
        self
    }

    /// Enable/disable RFC 2308 negative caching (on by default).
    pub fn with_negative_caching(mut self, enabled: bool) -> Self {
        self.negative_caching = enabled;
        self
    }

    /// Fallback negative-cache lifetime when a negative answer
    /// carries no SOA. Zero disables only that fallback;
    /// SOA-derived lifetimes still apply.
    pub fn with_default_negative_ttl(mut self, ttl: Duration) -> Self {
        self.default_negative_ttl = ttl;
        self
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn transport(&self) -> DohTransport {
        self.transport
    }

    pub fn cache_len(&self) -> usize {
        self.lock_cache().entries.len()
    }

    pub fn clear_cache(&self) {
        self.lock_cache().entries.clear();
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, DnsCache> {
        // A poisoned lock only means some thread panicked while
        // holding it; the map itself is still structurally sound,
        // and failing every later query would be worse.
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Query one record type for `name`, serving from the TTL
    /// cache when a fresh answer exists.
    pub async fn query(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<DnsResponse, WnclError> {
        let name = normalize_name(name)?;
        if let Some(cached) =
            self.lock_cache()
                .get(&name, record_type, self.options, Instant::now())
        {
            return Ok(cached);
        }
        self.fetch_and_cache(&name, record_type).await
    }

    /// Like [`Self::query`] but always asks the endpoint; the
    /// fresh answer still replaces the cache entry.
    pub async fn query_uncached(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<DnsResponse, WnclError> {
        let name = normalize_name(name)?;
        self.fetch_and_cache(&name, record_type).await
    }

    async fn fetch_and_cache(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<DnsResponse, WnclError> {
        let response = self.fetch(name, record_type).await?;
        check_rcode(&response, name, record_type)?;
        // A mismatched question means the answer is not for us
        // (broken provider, captive portal, ...); trusting it
        // would poison the cache under the wrong key.
        if let Some(question) = &response.question
            && (question.name != name || question.record_type != record_type)
        {
            return Err(WnclError::DnsError(format!(
                "DoH answer question mismatch: asked {name} {record_type}, \
                 got {} {}",
                question.name, question.record_type
            )));
        }
        self.lock_cache().put(
            name,
            record_type,
            CachePolicy {
                options: self.options,
                negative_caching: self.negative_caching,
                default_negative_ttl: self.default_negative_ttl,
            },
            response.clone(),
            Instant::now(),
        );
        Ok(response)
    }

    async fn fetch(&self, name: &str, record_type: RecordType) -> Result<DnsResponse, WnclError> {
        match self.transport {
            DohTransport::Json => {
                // cd/do are always sent explicitly (0 or 1) so
                // the request on the wire matches the configured
                // options instead of provider defaults.
                let url = append_query(
                    &self.endpoint,
                    &[
                        ("name", name.to_string()),
                        ("type", record_type.name()),
                        ("cd", bool_param(self.options.checking_disabled)),
                        ("do", bool_param(self.options.dnssec_ok)),
                    ],
                );
                let resp = self
                    .client
                    .request(
                        WnclRequest::new(Method::Get, url).header("accept", "application/dns-json"),
                    )
                    .await?;
                self.ensure_http_ok(resp.status)?;
                parse_json_response(&resp.body)
            }
            DohTransport::WireGet => {
                let query = encode_wire_query_with_options(name, record_type, self.options)?;
                let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&query);
                let url = append_query(&self.endpoint, &[("dns", encoded)]);
                let resp = self
                    .client
                    .request(
                        WnclRequest::new(Method::Get, url)
                            .header("accept", "application/dns-message"),
                    )
                    .await?;
                self.ensure_http_ok(resp.status)?;
                parse_wire_response(&resp.body)
            }
            DohTransport::WirePost => self.fetch_wire_post(name, record_type).await,
        }
    }

    async fn fetch_wire_post(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<DnsResponse, WnclError> {
        let query = encode_wire_query_with_options(name, record_type, self.options)?;
        // The unified client never retries POST because a generic
        // POST may have side effects; a DNS query is replayable by
        // definition, so the adapter applies the same retry policy
        // the client uses for idempotent methods.
        let policy = RetryPolicy::from_max_retries(self.client.config().network.max_retries);
        let mut attempt = 0;
        loop {
            let request = WnclRequest::new(Method::Post, self.endpoint.clone())
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(query.clone());
            match self.client.request(request).await {
                Ok(resp) if resp.status >= 500 => {
                    let err = WnclError::HttpStatus {
                        status: resp.status,
                    };
                    if policy.should_retry(&err, attempt, true) {
                        tokio::time::sleep(policy.delay_for(attempt, &err)).await;
                        attempt += 1;
                    } else {
                        // Retries exhausted: surface the HTTP
                        // failure as a DNS-layer error.
                        self.ensure_http_ok(resp.status)?;
                        return parse_wire_response(&resp.body);
                    }
                }
                Ok(resp) => {
                    self.ensure_http_ok(resp.status)?;
                    return parse_wire_response(&resp.body);
                }
                Err(err) if policy.should_retry(&err, attempt, true) => {
                    tokio::time::sleep(policy.delay_for(attempt, &err)).await;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn ensure_http_ok(&self, status: u16) -> Result<(), WnclError> {
        if status == 200 {
            Ok(())
        } else {
            // 407/429 never reach here: the unified client maps
            // them to ProxyAuthentication/RateLimited first.
            Err(WnclError::DnsError(format!(
                "DoH endpoint {} answered HTTP {status}",
                redact_url(&self.endpoint)
            )))
        }
    }
}

fn bool_param(value: bool) -> String {
    if value { "1".into() } else { "0".into() }
}

fn validate_endpoint(endpoint: &str) -> Result<(), WnclError> {
    let bad = |msg: &str| WnclError::InvalidConfig(format!("doh endpoint: {msg}"));
    if endpoint.chars().any(char::is_whitespace) || endpoint.contains('#') {
        return Err(bad("must not contain whitespace or a fragment"));
    }
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or_else(|| bad("must be an https:// URL"))?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty() {
        return Err(bad("missing host"));
    }
    match scheme.to_ascii_lowercase().as_str() {
        "https" => Ok(()),
        "http" if is_loopback_host(host) => Ok(()),
        "http" => Err(bad("must be https:// (plain HTTP would leak queries); \
             http:// is only allowed for loopback")),
        _ => Err(bad("must be an https:// URL")),
    }
}

fn is_loopback_host(host: &str) -> bool {
    // Strip an optional :port; IPv6 literals keep their brackets
    // until here so the port split cannot mangle them.
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default()
    };
    bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validate and normalise a query name: lowercase ASCII
/// (punycode for Unicode names), no trailing dot, root as `"."`.
/// Unicode input goes through UTS #46 IDNA processing via the
/// `idna` crate (MIT OR Apache-2.0; already in the dependency
/// tree through `url`, pinned in Cargo.lock) — hand-rolling
/// punycode + nameprep mapping would inevitably diverge from
/// what resolvers accept.
pub fn normalize_name(name: &str) -> Result<String, WnclError> {
    let trimmed = name.trim();
    if trimmed == "." {
        return Ok(".".into());
    }
    // IDNA also treats U+3002/U+FF0E/U+FF61 as label separators,
    // so a trailing one is a trailing dot too.
    let bare = trimmed
        .strip_suffix(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .unwrap_or(trimmed);
    if bare.is_empty() {
        return Err(WnclError::DnsError("empty DNS name".into()));
    }
    let ascii = if bare.is_ascii() {
        bare.to_string()
    } else {
        idna_to_ascii(bare)?
    };
    if ascii.len() > 253 {
        return Err(WnclError::DnsError(format!(
            "DNS name too long ({} > 253): {ascii}",
            ascii.len()
        )));
    }
    for label in ascii.split('.') {
        if label.is_empty() {
            return Err(WnclError::DnsError(format!(
                "DNS name has an empty label: {ascii}"
            )));
        }
        if label.len() > 63 {
            return Err(WnclError::DnsError(format!(
                "DNS label too long ({} > 63) in {ascii}",
                label.len()
            )));
        }
        // Underscores are legal in owner names (_dmarc, _sip._tcp)
        // and a bare * is a wildcard; everything else follows
        // hostname rules so a typo fails here, not at the provider.
        let valid = label == "*"
            || label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid || label.starts_with('-') || label.ends_with('-') {
            return Err(WnclError::DnsError(format!(
                "invalid DNS label {label:?} in {ascii}"
            )));
        }
    }
    Ok(ascii.to_ascii_lowercase())
}

/// UTS #46 conversion of a non-ASCII name to punycode ASCII.
/// Names containing owner-name labels IDNA would reject
/// (`_dmarc`, `*`) are converted label by label so a Unicode
/// label can still sit under them; plain names convert as a
/// whole so cross-label rules (bidi, joining) are checked.
fn idna_to_ascii(name: &str) -> Result<String, WnclError> {
    let bad = || WnclError::DnsError(format!("invalid IDNA name {name:?}"));
    let separators = ['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'];
    if name
        .split(separators)
        .any(|label| label == "*" || label.contains('_'))
    {
        let mut labels = Vec::new();
        for label in name.split(separators) {
            if label.is_ascii() {
                labels.push(label.to_string());
            } else {
                labels.push(idna::domain_to_ascii(label).map_err(|_| bad())?);
            }
        }
        Ok(labels.join("."))
    } else {
        idna::domain_to_ascii(name).map_err(|_| bad())
    }
}

/// Normalise a name coming back from a provider. Unlike
/// [`normalize_name`] this never fails: a weird answer name is
/// data to report, not a caller bug to reject.
fn normalize_answer_name(name: &str) -> String {
    let bare = name.trim().strip_suffix('.').unwrap_or(name.trim());
    if bare.is_empty() {
        ".".into()
    } else {
        bare.to_ascii_lowercase()
    }
}

fn append_query(endpoint: &str, params: &[(&str, String)]) -> String {
    let mut url = endpoint.to_string();
    let separator = if url.contains('?') {
        if url.ends_with('?') || url.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    url.push_str(separator);
    let pairs: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect();
    url.push_str(&pairs.join("&"));
    url
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn rcode_name(status: u16) -> &'static str {
    match status {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "unknown rcode",
    }
}

fn check_rcode(
    response: &DnsResponse,
    name: &str,
    record_type: RecordType,
) -> Result<(), WnclError> {
    match response.status {
        // NXDOMAIN is a definitive "does not exist", returned to
        // the caller rather than disguised as a transport failure.
        0 | 3 => Ok(()),
        status => Err(WnclError::DnsError(format!(
            "DNS server returned {} ({status}) for {name} {record_type}",
            rcode_name(status)
        ))),
    }
}

// ---------------------------------------------------------------------------
// JSON API (application/dns-json)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct JsonResponse {
    // Status is required: a body without it is not a DNS answer
    // (error page, captive portal), and defaulting to NOERROR
    // would fabricate success.
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "TC", default)]
    truncated: bool,
    #[serde(rename = "RD", default)]
    recursion_desired: bool,
    #[serde(rename = "RA", default)]
    recursion_available: bool,
    #[serde(rename = "AD", default)]
    authenticated_data: bool,
    #[serde(rename = "CD", default)]
    checking_disabled: bool,
    #[serde(rename = "Question", default)]
    question: Vec<JsonQuestion>,
    #[serde(rename = "Answer", default)]
    answers: Vec<JsonRecord>,
    #[serde(rename = "Authority", default)]
    authorities: Vec<JsonRecord>,
    #[serde(rename = "Additional", default)]
    additionals: Vec<JsonRecord>,
}

#[derive(Deserialize)]
struct JsonQuestion {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
}

#[derive(Deserialize)]
struct JsonRecord {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
    #[serde(rename = "TTL", default)]
    ttl: u32,
    data: String,
}

/// Parse an `application/dns-json` response body.
pub fn parse_json_response(body: &[u8]) -> Result<DnsResponse, WnclError> {
    let raw: JsonResponse = serde_json::from_slice(body)
        .map_err(|e| WnclError::DnsError(format!("invalid DoH JSON response: {e}")))?;
    let convert = |records: Vec<JsonRecord>| -> Result<Vec<DnsRecord>, WnclError> {
        records
            .into_iter()
            .map(|r| {
                let record_type = RecordType::from_code(r.record_type);
                Ok(DnsRecord {
                    name: normalize_answer_name(&r.name),
                    record_type,
                    class: 1,
                    ttl: r.ttl,
                    data: parse_json_rdata(record_type, &r.data)?,
                })
            })
            .collect()
    };
    Ok(DnsResponse {
        status: raw.status,
        truncated: raw.truncated,
        recursion_desired: raw.recursion_desired,
        recursion_available: raw.recursion_available,
        authenticated_data: raw.authenticated_data,
        checking_disabled: raw.checking_disabled,
        edns: None, // the JSON API has no OPT record
        question: raw.question.into_iter().next().map(|q| DnsQuestion {
            name: normalize_answer_name(&q.name),
            record_type: RecordType::from_code(q.record_type),
        }),
        answers: convert(raw.answers)?,
        authorities: convert(raw.authorities)?,
        additionals: convert(raw.additionals)?,
    })
}

fn parse_json_rdata(record_type: RecordType, data: &str) -> Result<RecordData, WnclError> {
    let data = data.trim();
    let bad =
        |what: &str| WnclError::DnsError(format!("invalid {record_type} rdata ({what}): {data:?}"));
    let parse_num = |text: &str, what: &str| -> Result<u64, WnclError> {
        text.parse::<u64>().map_err(|_| bad(what))
    };
    match record_type {
        RecordType::A => data
            .parse::<Ipv4Addr>()
            .map(RecordData::A)
            .map_err(|_| bad("not an IPv4 address")),
        RecordType::Aaaa => data
            .parse::<Ipv6Addr>()
            .map(RecordData::Aaaa)
            .map_err(|_| bad("not an IPv6 address")),
        RecordType::Cname => Ok(RecordData::Cname(normalize_answer_name(data))),
        RecordType::Ns => Ok(RecordData::Ns(normalize_answer_name(data))),
        RecordType::Ptr => Ok(RecordData::Ptr(normalize_answer_name(data))),
        RecordType::Txt => Ok(RecordData::Txt(parse_json_txt(data))),
        RecordType::Mx => {
            let mut parts = data.split_whitespace();
            let preference = parts.next().ok_or_else(|| bad("missing preference"))?;
            let exchange = parts.next().ok_or_else(|| bad("missing exchange"))?;
            Ok(RecordData::Mx {
                preference: u16::try_from(parse_num(preference, "preference")?)
                    .map_err(|_| bad("preference out of range"))?,
                exchange: normalize_answer_name(exchange),
            })
        }
        RecordType::Soa => {
            let parts: Vec<&str> = data.split_whitespace().collect();
            if parts.len() != 7 {
                return Err(bad("want mname rname serial refresh retry expire minimum"));
            }
            let signed = |text: &str, what: &str| -> Result<i32, WnclError> {
                text.parse::<i32>().map_err(|_| bad(what))
            };
            Ok(RecordData::Soa {
                mname: normalize_answer_name(parts[0]),
                rname: normalize_answer_name(parts[1]),
                serial: u32::try_from(parse_num(parts[2], "serial")?)
                    .map_err(|_| bad("serial out of range"))?,
                refresh: signed(parts[3], "refresh")?,
                retry: signed(parts[4], "retry")?,
                expire: signed(parts[5], "expire")?,
                minimum: u32::try_from(parse_num(parts[6], "minimum")?)
                    .map_err(|_| bad("minimum out of range"))?,
            })
        }
        RecordType::Srv => {
            let parts: Vec<&str> = data.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(bad("want priority weight port target"));
            }
            let field = |text: &str, what: &str| -> Result<u16, WnclError> {
                u16::try_from(parse_num(text, what)?).map_err(|_| bad(what))
            };
            Ok(RecordData::Srv {
                priority: field(parts[0], "priority")?,
                weight: field(parts[1], "weight")?,
                port: field(parts[2], "port")?,
                target: normalize_answer_name(parts[3]),
            })
        }
        RecordType::Caa => {
            // Presentation form: `0 issue "letsencrypt.org"`. The
            // value may contain spaces/semicolons, so only the
            // first two fields are split off.
            let (flags, rest) = data
                .split_once(char::is_whitespace)
                .ok_or_else(|| bad("missing tag"))?;
            let rest = rest.trim_start();
            let (tag, value) = match rest.split_once(char::is_whitespace) {
                Some((tag, value)) => (tag, value.trim()),
                None => (rest, ""),
            };
            if tag.is_empty() {
                return Err(bad("missing tag"));
            }
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value)
                .replace("\\\"", "\"")
                .replace("\\\\", "\\");
            Ok(RecordData::Caa {
                flags: u8::try_from(parse_num(flags, "flags")?)
                    .map_err(|_| bad("flags out of range"))?,
                tag: tag.to_ascii_lowercase(),
                value,
            })
        }
        // OPT has no JSON presentation; preserve raw if seen.
        RecordType::Opt | RecordType::Unknown(_) => {
            Ok(RecordData::Unknown(data.as_bytes().to_vec()))
        }
    }
}

/// Split JSON TXT presentation form into character-strings:
/// `"chunk one" "chunk two"` with `\"`, `\\`, and `\DDD` escapes.
/// Unquoted data (some providers) is one chunk as-is.
fn parse_json_txt(data: &str) -> Vec<String> {
    if !data.contains('"') {
        return vec![data.to_string()];
    }
    let mut chunks = Vec::new();
    let mut chars = data.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue; // whitespace between chunks
        }
        let mut chunk = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some(d @ '0'..='9') => {
                        // \DDD decimal escape, exactly three digits.
                        let mut code = d.to_digit(10).unwrap_or(0);
                        for _ in 0..2 {
                            match chars.peek().and_then(|p| p.to_digit(10)) {
                                Some(next) => {
                                    code = code * 10 + next;
                                    chars.next();
                                }
                                None => break,
                            }
                        }
                        chunk.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    Some(other) => chunk.push(other),
                    None => chunk.push('\\'),
                },
                other => chunk.push(other),
            }
        }
        chunks.push(chunk);
    }
    if chunks.is_empty() {
        vec![data.to_string()]
    } else {
        chunks
    }
}

// ---------------------------------------------------------------------------
// RFC 8484 wire format (application/dns-message)
// ---------------------------------------------------------------------------

/// Encode a one-question DNS query message with default
/// options except EDNS disabled, preserving the exact bytes
/// this function has always produced. Prefer
/// [`encode_wire_query_with_options`] for new code.
pub fn encode_wire_query(name: &str, record_type: RecordType) -> Result<Vec<u8>, WnclError> {
    encode_wire_query_with_options(
        name,
        record_type,
        DohQueryOptions {
            edns_enabled: false,
            ..DohQueryOptions::default()
        },
    )
}

/// Encode a one-question DNS query message. The ID is 0 and RD
/// is set, per RFC 8484 §4.1: a fixed ID lets HTTP caches serve
/// the answer, and the HTTPS connection already authenticates
/// the server, so the ID buys no spoof protection here.
///
/// With EDNS enabled (the [`DohClient`] default) an OPT record
/// (RFC 6891 §6.1) is appended: root name, TYPE 41, CLASS =
/// advertised UDP payload size, TTL = extended-rcode/version/
/// flags with the DO bit from `options.dnssec_ok`, empty RDATA.
/// HTTPS has no 512-byte limit, but the OPT is how DO is
/// signalled and how the resolver knows large DNSSEC answers
/// are acceptable upstream. `options.checking_disabled` sets
/// the CD header bit.
pub fn encode_wire_query_with_options(
    name: &str,
    record_type: RecordType,
    options: DohQueryOptions,
) -> Result<Vec<u8>, WnclError> {
    let name = normalize_name(name)?;
    let mut flags = 0x0100u16; // RD
    if options.checking_disabled {
        flags |= 0x0010; // CD
    }
    let arcount = u16::from(options.edns_enabled);
    let mut msg = Vec::with_capacity(12 + name.len() + 6 + 11);
    msg.extend_from_slice(&0u16.to_be_bytes()); // ID
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT
    if name != "." {
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
    }
    msg.push(0);
    msg.extend_from_slice(&record_type.code().to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    if options.edns_enabled {
        msg.push(0); // OPT owner name is the root
        msg.extend_from_slice(&RecordType::Opt.code().to_be_bytes());
        msg.extend_from_slice(&options.edns_udp_payload_size.clamp(512, 4096).to_be_bytes());
        // TTL: extended RCODE (0) | version (0) | flags (DO).
        let opt_ttl = if options.dnssec_ok { 0x0000_8000u32 } else { 0 };
        msg.extend_from_slice(&opt_ttl.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    }
    Ok(msg)
}

/// Parse a DNS response message, including name compression
/// pointers (RFC 1035 §4.1.4).
pub fn parse_wire_response(msg: &[u8]) -> Result<DnsResponse, WnclError> {
    let malformed = |what: &str| WnclError::DnsError(format!("malformed DNS message: {what}"));
    if msg.len() < 12 {
        return Err(malformed("shorter than the 12-byte header"));
    }
    let flags = read_u16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return Err(malformed("QR bit clear: this is a query, not a response"));
    }
    let opcode = (flags >> 11) & 0x0f;
    if opcode != 0 {
        return Err(WnclError::DnsError(format!(
            "unsupported DNS opcode {opcode} in response"
        )));
    }
    let qdcount = usize::from(read_u16(msg, 4)?);
    let ancount = usize::from(read_u16(msg, 6)?);
    let nscount = usize::from(read_u16(msg, 8)?);
    let arcount = usize::from(read_u16(msg, 10)?);

    let mut pos = 12;
    let mut question = None;
    for i in 0..qdcount {
        let (name, next) = read_name(msg, pos)?;
        let qtype = read_u16(msg, next)?;
        let _qclass = read_u16(msg, next + 2)?;
        pos = next + 4;
        if i == 0 {
            question = Some(DnsQuestion {
                name,
                record_type: RecordType::from_code(qtype),
            });
        }
    }
    let read_records = |pos: &mut usize, count: usize| -> Result<Vec<DnsRecord>, WnclError> {
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let (name, next) = read_name(msg, *pos)?;
            let record_type = RecordType::from_code(read_u16(msg, next)?);
            let class = read_u16(msg, next + 2)?;
            let ttl = read_u32(msg, next + 4)?;
            let rdlen = usize::from(read_u16(msg, next + 8)?);
            let rdata_start = next + 10;
            let rdata_end = rdata_start
                .checked_add(rdlen)
                .filter(|end| *end <= msg.len())
                .ok_or_else(|| malformed("rdata overruns the message"))?;
            let data = parse_wire_rdata(msg, rdata_start, rdata_end, record_type)?;
            records.push(DnsRecord {
                name,
                record_type,
                class,
                ttl,
                data,
            });
            *pos = rdata_end;
        }
        Ok(records)
    };
    let answers = read_records(&mut pos, ancount)?;
    let authorities = read_records(&mut pos, nscount)?;
    let mut additionals = read_records(&mut pos, arcount)?;

    // Extract the EDNS0 OPT pseudo-record (RFC 6891 §6.1): its
    // CLASS is the UDP payload size and its TTL packs extended
    // RCODE / version / flags (DO). It is not a real record, so
    // it leaves `additionals` and lands in `edns`; the extended
    // RCODE folds into `status` (e.g. BADVERS = 16).
    let mut edns = None;
    let mut extended_rcode = 0u8;
    if let Some(index) = additionals
        .iter()
        .position(|r| r.record_type == RecordType::Opt)
    {
        let opt = additionals.remove(index);
        if additionals.iter().any(|r| r.record_type == RecordType::Opt) {
            return Err(malformed("multiple OPT records"));
        }
        extended_rcode = (opt.ttl >> 24) as u8;
        edns = Some(EdnsInfo {
            udp_payload_size: opt.class,
            version: (opt.ttl >> 16) as u8,
            dnssec_ok: opt.ttl & 0x8000 != 0,
            extended_rcode,
        });
    }

    Ok(DnsResponse {
        status: (u16::from(extended_rcode) << 4) | (flags & 0x000f),
        truncated: flags & 0x0200 != 0,
        recursion_desired: flags & 0x0100 != 0,
        recursion_available: flags & 0x0080 != 0,
        authenticated_data: flags & 0x0020 != 0,
        checking_disabled: flags & 0x0010 != 0,
        edns,
        question,
        answers,
        authorities,
        additionals,
    })
}

fn read_u16(msg: &[u8], offset: usize) -> Result<u16, WnclError> {
    let bytes = msg
        .get(offset..offset + 2)
        .ok_or_else(|| WnclError::DnsError("malformed DNS message: truncated".into()))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(msg: &[u8], offset: usize) -> Result<u32, WnclError> {
    let bytes = msg
        .get(offset..offset + 4)
        .ok_or_else(|| WnclError::DnsError("malformed DNS message: truncated".into()))?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a possibly-compressed domain name at `offset`. Returns the
/// normalised name and the offset just past the name *at its
/// original location* (past the first pointer, if any).
fn read_name(msg: &[u8], offset: usize) -> Result<(String, usize), WnclError> {
    let malformed = |what: &str| WnclError::DnsError(format!("malformed DNS name: {what}"));
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut wire_len = 1usize; // root terminator
    let mut jumps = 0usize;
    loop {
        let len = *msg
            .get(pos)
            .ok_or_else(|| malformed("runs past the end of the message"))?;
        match len & 0xc0 {
            0xc0 => {
                let second = *msg
                    .get(pos + 1)
                    .ok_or_else(|| malformed("truncated compression pointer"))?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(second);
                // RFC 1035 pointers reference a *prior* occurrence.
                // Enforcing target < pos makes each jump strictly
                // decrease, so pointer loops are impossible by
                // construction; the jump cap is belt and braces.
                if target >= pos {
                    return Err(malformed("compression pointer does not point backwards"));
                }
                jumps += 1;
                if jumps > 128 {
                    return Err(malformed("too many compression pointers"));
                }
                if next.is_none() {
                    next = Some(pos + 2);
                }
                pos = target;
            }
            0x00 => {
                if len == 0 {
                    if next.is_none() {
                        next = Some(pos + 1);
                    }
                    break;
                }
                let start = pos + 1;
                let end = start + usize::from(len);
                let label = msg
                    .get(start..end)
                    .ok_or_else(|| malformed("label overruns the message"))?;
                wire_len += 1 + usize::from(len);
                if wire_len > 255 {
                    return Err(malformed("name longer than 255 wire bytes"));
                }
                labels.push(escape_label(label));
                pos = end;
            }
            _ => return Err(malformed("reserved label type (0x40/0x80)")),
        }
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Ok((name, next.unwrap_or(pos + 1)))
}

/// Presentation-format a label: lowercase ASCII, with bytes that
/// cannot appear literally escaped as `\DDD` so no information is
/// lost to lossy UTF-8 conversion.
fn escape_label(label: &[u8]) -> String {
    let mut out = String::with_capacity(label.len());
    for &byte in label {
        match byte {
            b'A'..=b'Z' => out.push((byte + 32) as char),
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'*' => out.push(byte as char),
            b'.' => out.push_str("\\."),
            b'\\' => out.push_str("\\\\"),
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
    out
}

fn parse_wire_rdata(
    msg: &[u8],
    start: usize,
    end: usize,
    record_type: RecordType,
) -> Result<RecordData, WnclError> {
    let malformed =
        |what: &str| WnclError::DnsError(format!("malformed {record_type} rdata: {what}"));
    let exact = |pos: usize| -> Result<(), WnclError> {
        if pos == end {
            Ok(())
        } else {
            Err(malformed("length does not match rdlen"))
        }
    };
    let name_at = |pos: usize| -> Result<(String, usize), WnclError> {
        let (name, next) = read_name(msg, pos)?;
        if next > end {
            return Err(malformed("name overruns rdlen"));
        }
        Ok((name, next))
    };
    match record_type {
        RecordType::A => {
            let bytes: [u8; 4] = msg[start..end]
                .try_into()
                .map_err(|_| malformed("A rdata must be 4 bytes"))?;
            Ok(RecordData::A(Ipv4Addr::from(bytes)))
        }
        RecordType::Aaaa => {
            let bytes: [u8; 16] = msg[start..end]
                .try_into()
                .map_err(|_| malformed("AAAA rdata must be 16 bytes"))?;
            Ok(RecordData::Aaaa(Ipv6Addr::from(bytes)))
        }
        RecordType::Cname => {
            let (name, next) = name_at(start)?;
            exact(next)?;
            Ok(RecordData::Cname(name))
        }
        RecordType::Ns => {
            let (name, next) = name_at(start)?;
            exact(next)?;
            Ok(RecordData::Ns(name))
        }
        RecordType::Ptr => {
            let (name, next) = name_at(start)?;
            exact(next)?;
            Ok(RecordData::Ptr(name))
        }
        RecordType::Mx => {
            let preference = read_u16(msg, start)?;
            let (exchange, next) = name_at(start + 2)?;
            exact(next)?;
            Ok(RecordData::Mx {
                preference,
                exchange,
            })
        }
        RecordType::Soa => {
            let (mname, pos) = name_at(start)?;
            let (rname, pos) = name_at(pos)?;
            if pos + 20 != end {
                return Err(malformed("SOA timers must be 20 bytes"));
            }
            Ok(RecordData::Soa {
                mname,
                rname,
                serial: read_u32(msg, pos)?,
                refresh: read_u32(msg, pos + 4)? as i32,
                retry: read_u32(msg, pos + 8)? as i32,
                expire: read_u32(msg, pos + 12)? as i32,
                minimum: read_u32(msg, pos + 16)?,
            })
        }
        RecordType::Srv => {
            let priority = read_u16(msg, start)?;
            let weight = read_u16(msg, start + 2)?;
            let port = read_u16(msg, start + 4)?;
            let (target, next) = name_at(start + 6)?;
            exact(next)?;
            Ok(RecordData::Srv {
                priority,
                weight,
                port,
                target,
            })
        }
        RecordType::Txt => {
            let mut chunks = Vec::new();
            let mut pos = start;
            while pos < end {
                let len = usize::from(msg[pos]);
                let chunk_end = pos + 1 + len;
                if chunk_end > end {
                    return Err(malformed("TXT chunk overruns rdlen"));
                }
                // TXT payloads are usually UTF-8 but not required
                // to be; lossy conversion keeps the record usable
                // instead of failing the whole answer.
                chunks.push(String::from_utf8_lossy(&msg[pos + 1..chunk_end]).into_owned());
                pos = chunk_end;
            }
            if chunks.is_empty() {
                return Err(malformed("TXT rdata is empty"));
            }
            Ok(RecordData::Txt(chunks))
        }
        RecordType::Caa => {
            if end - start < 2 {
                return Err(malformed("CAA rdata too short"));
            }
            let flags = msg[start];
            let tag_len = usize::from(msg[start + 1]);
            let tag_end = start + 2 + tag_len;
            if tag_len == 0 || tag_end > end {
                return Err(malformed("CAA tag overruns rdlen"));
            }
            let tag = String::from_utf8_lossy(&msg[start + 2..tag_end]).to_ascii_lowercase();
            let value = String::from_utf8_lossy(&msg[tag_end..end]).into_owned();
            Ok(RecordData::Caa { flags, tag, value })
        }
        // OPT rdata (options) is preserved raw; the pseudo-
        // record fields are extracted in parse_wire_response.
        RecordType::Opt | RecordType::Unknown(_) => {
            Ok(RecordData::Unknown(msg[start..end].to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WnclConfig;

    // -- wire fixture builders -------------------------------------
    // Hand-built messages, so tests need no network and the exact
    // bytes under test are visible. 192.0.2.0/24 is TEST-NET-1
    // (RFC 5737), reserved for documentation like this.

    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        if name != "." {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
        out
    }

    fn wire_rr(name: &[u8], record_type: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = name.to_vec();
        out.extend_from_slice(&record_type.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    /// Response to `qname qtype` with the given answer RRs.
    fn wire_response(qname: &str, qtype: u16, answers: &[Vec<u8>]) -> Vec<u8> {
        wire_response_sections(qname, qtype, answers, &[], &[])
    }

    fn wire_response_sections(
        qname: &str,
        qtype: u16,
        answers: &[Vec<u8>],
        authorities: &[Vec<u8>],
        additionals: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, NOERROR
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend_from_slice(&(authorities.len() as u16).to_be_bytes());
        msg.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
        msg.extend_from_slice(&wire_name(qname));
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for rr in answers.iter().chain(authorities).chain(additionals) {
            msg.extend_from_slice(rr);
        }
        msg
    }

    /// Compression pointer to the question name (offset 12).
    const PTR_QUESTION: [u8; 2] = [0xc0, 0x0c];

    fn a_answer(ttl: u32) -> Vec<u8> {
        wire_rr(&PTR_QUESTION, 1, ttl, &[192, 0, 2, 1])
    }

    // -- record types & names --------------------------------------

    #[test]
    fn record_type_codes_and_names_round_trip() {
        for rt in [
            RecordType::A,
            RecordType::Aaaa,
            RecordType::Cname,
            RecordType::Txt,
            RecordType::Mx,
            RecordType::Ns,
            RecordType::Soa,
            RecordType::Ptr,
            RecordType::Srv,
            RecordType::Caa,
            RecordType::Opt,
        ] {
            assert_eq!(RecordType::from_code(rt.code()), rt);
            assert_eq!(RecordType::parse(&rt.name()).unwrap(), rt);
            assert_eq!(RecordType::parse(&rt.name().to_lowercase()).unwrap(), rt);
        }
        assert_eq!(RecordType::Aaaa.code(), 28);
        assert_eq!(RecordType::Caa.code(), 257);
        assert_eq!(RecordType::Opt.code(), 41);
        assert_eq!(RecordType::from_code(65), RecordType::Unknown(65));
        assert_eq!(
            RecordType::parse("TYPE65").unwrap(),
            RecordType::Unknown(65)
        );
        assert_eq!(RecordType::Unknown(65).name(), "TYPE65");
        assert!(RecordType::parse("BOGUS").is_err());
    }

    #[test]
    fn normalize_name_rules() {
        assert_eq!(normalize_name("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            normalize_name("_dmarc.example.com").unwrap(),
            "_dmarc.example.com"
        );
        assert_eq!(
            normalize_name("_sip._tcp.example.com").unwrap(),
            "_sip._tcp.example.com"
        );
        assert_eq!(normalize_name("*.example.com").unwrap(), "*.example.com");
        assert_eq!(normalize_name(".").unwrap(), ".");
        // IDNA: Unicode converts to punycode, and the punycode
        // form is the same name (same cache key).
        assert_eq!(normalize_name("münchen.de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(normalize_name("MÜNCHEN.DE.").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(
            normalize_name("xn--mnchen-3ya.de").unwrap(),
            "xn--mnchen-3ya.de"
        );
        assert_eq!(
            normalize_name("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        // Ideographic full stop is an IDNA label separator.
        assert_eq!(normalize_name("münchen。de").unwrap(), "xn--mnchen-3ya.de");
        // Unicode label under an underscore owner label.
        assert_eq!(
            normalize_name("_dmarc.münchen.de").unwrap(),
            "_dmarc.xn--mnchen-3ya.de"
        );
        for bad in [
            "",
            "a..b",
            "-bad.example.com",
            "bad-.example.com",
            "exa mple.com",
            &format!("{}.example.com", "a".repeat(64)),
        ] {
            assert!(normalize_name(bad).is_err(), "accepted {bad:?}");
        }
        // Invalid IDNA (disallowed code point / empty label).
        assert!(normalize_name("mün chen.de").is_err());
        assert!(normalize_name("münchen..de").is_err());
    }

    // -- wire encoding ---------------------------------------------

    #[test]
    fn encode_wire_query_exact_bytes() {
        let msg = encode_wire_query("example.com", RecordType::A).unwrap();
        let expected: &[u8] = &[
            0x00, 0x00, // ID 0 (RFC 8484)
            0x01, 0x00, // RD
            0x00, 0x01, // QDCOUNT
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
        ];
        assert_eq!(msg, expected);
        // The GET form must be unpadded base64url.
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&msg);
        assert!(!encoded.contains(['=', '+', '/']), "{encoded}");
        assert!(encode_wire_query("bad name", RecordType::A).is_err());
    }

    #[test]
    fn encode_wire_query_edns_opt_and_dnssec_bits() {
        let options = DohQueryOptions {
            dnssec_ok: true,
            checking_disabled: true,
            ..DohQueryOptions::default()
        };
        let msg = encode_wire_query_with_options("example.com", RecordType::A, options).unwrap();
        // Header: RD+CD, QDCOUNT 1, ARCOUNT 1 (the OPT).
        assert_eq!(&msg[2..4], &[0x01, 0x10]);
        assert_eq!(&msg[10..12], &[0x00, 0x01]);
        // OPT: root name, TYPE 41, CLASS 1232, TTL DO bit, RDLEN 0.
        let opt = &msg[msg.len() - 11..];
        assert_eq!(
            opt,
            &[
                0x00, 0x00, 41, 0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00
            ]
        );
        // DO/CD off by default; payload size clamps to 512..=4096.
        let msg = encode_wire_query_with_options(
            "example.com",
            RecordType::A,
            DohQueryOptions {
                edns_udp_payload_size: 64,
                ..DohQueryOptions::default()
            },
        )
        .unwrap();
        assert_eq!(&msg[2..4], &[0x01, 0x00]);
        assert_eq!(&msg[msg.len() - 8..msg.len() - 6], &[0x02, 0x00]); // 512
        let msg =
            encode_wire_query_with_options("münchen.de", RecordType::A, DohQueryOptions::default())
                .unwrap();
        assert!(
            msg.windows(b"xn--mnchen-3ya".len())
                .any(|w| w == b"xn--mnchen-3ya"),
            "wire query must carry punycode"
        );
    }

    #[test]
    fn wire_response_edns_opt_and_ad_cd_bits() {
        // AD+CD set in header flags; OPT additional with DO and
        // extended RCODE 1 (=> status 16, BADVERS).
        let opt_rr = {
            let mut rr = vec![0x00]; // root
            rr.extend_from_slice(&41u16.to_be_bytes());
            rr.extend_from_slice(&1232u16.to_be_bytes()); // CLASS = UDP size
            rr.extend_from_slice(&0x0100_8000u32.to_be_bytes()); // ext-rcode 1, DO
            rr.extend_from_slice(&0u16.to_be_bytes());
            rr
        };
        let mut msg = wire_response_sections(
            "example.com",
            1,
            &[a_answer(300)],
            &[],
            std::slice::from_ref(&opt_rr),
        );
        msg[2] = 0x81;
        msg[3] = 0xb0; // RA + AD + CD
        let resp = parse_wire_response(&msg).unwrap();
        assert!(resp.authenticated_data);
        assert!(resp.checking_disabled);
        assert_eq!(resp.status, 16);
        assert_eq!(
            resp.edns,
            Some(EdnsInfo {
                udp_payload_size: 1232,
                version: 0,
                dnssec_ok: true,
                extended_rcode: 1,
            })
        );
        assert!(
            resp.additionals.is_empty(),
            "OPT is extracted, not a record"
        );
        // Two OPT records are malformed.
        let msg = wire_response_sections("example.com", 1, &[], &[], &[opt_rr.clone(), opt_rr]);
        assert!(parse_wire_response(&msg).is_err());
    }

    #[test]
    fn json_ad_cd_bits_pass_through() {
        let body = br#"{"Status":0,"AD":true,"CD":true,
            "Question":[{"name":"example.com","type":1}],
            "Answer":[{"name":"example.com","type":1,"TTL":60,"data":"192.0.2.1"},
                      {"name":"example.com","type":46,"TTL":60,"data":"A 13 2 60 1 2 3 example.com. AA=="}]}"#;
        let resp = parse_json_response(body).unwrap();
        assert!(resp.authenticated_data);
        assert!(resp.checking_disabled);
        assert_eq!(resp.edns, None);
        // RRSIG (46) is preserved as unknown rdata, never dropped.
        assert_eq!(resp.answers[1].record_type, RecordType::Unknown(46));
    }

    // -- wire parsing ----------------------------------------------

    #[test]
    fn wire_a_answer_with_compression_pointer() {
        let msg = wire_response("example.com", 1, &[a_answer(300)]);
        let resp = parse_wire_response(&msg).unwrap();
        assert_eq!(resp.status, 0);
        assert!(resp.recursion_available);
        assert_eq!(
            resp.question,
            Some(DnsQuestion {
                name: "example.com".into(),
                record_type: RecordType::A
            })
        );
        assert_eq!(resp.answers.len(), 1);
        let answer = &resp.answers[0];
        assert_eq!(answer.name, "example.com");
        assert_eq!(answer.ttl, 300);
        assert_eq!(answer.data, RecordData::A(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(resp.addresses(), vec![IpAddr::from([192, 0, 2, 1])]);
    }

    #[test]
    fn wire_suffix_pointer_and_cname_chain() {
        // Question www.example.com: "example" label starts at
        // 12 + 1 + 3 = 16, so 0xc010 points at example.com.
        let cname = wire_rr(&PTR_QUESTION, 5, 60, &[0xc0, 0x10]);
        let a = wire_rr(&[0xc0, 0x10], 1, 60, &[192, 0, 2, 2]);
        let msg = wire_response("www.example.com", 1, &[cname, a]);
        let resp = parse_wire_response(&msg).unwrap();
        assert_eq!(
            resp.answers[0].data,
            RecordData::Cname("example.com".into())
        );
        assert_eq!(resp.answers[1].name, "example.com");
        assert_eq!(
            resp.answers[1].data,
            RecordData::A(Ipv4Addr::new(192, 0, 2, 2))
        );
    }

    #[test]
    fn wire_all_record_types() {
        let cases: Vec<(u16, Vec<u8>, RecordData)> = vec![
            (
                28,
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
                    .octets()
                    .to_vec(),
                RecordData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ),
            (
                2,
                wire_name("ns1.example.com"),
                RecordData::Ns("ns1.example.com".into()),
            ),
            (
                12,
                wire_name("host.example.com"),
                RecordData::Ptr("host.example.com".into()),
            ),
            (
                15,
                [vec![0, 10], wire_name("mail.example.com")].concat(),
                RecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.com".into(),
                },
            ),
            (
                16,
                b"\x05hello\x05world".to_vec(),
                RecordData::Txt(vec!["hello".into(), "world".into()]),
            ),
            (
                33,
                [vec![0, 10, 0, 60, 0x1f, 0x90], wire_name("sip.example.com")].concat(),
                RecordData::Srv {
                    priority: 10,
                    weight: 60,
                    port: 8080,
                    target: "sip.example.com".into(),
                },
            ),
            (
                257,
                b"\x00\x05issueletsencrypt.org".to_vec(),
                RecordData::Caa {
                    flags: 0,
                    tag: "issue".into(),
                    value: "letsencrypt.org".into(),
                },
            ),
        ];
        for (code, rdata, expected) in cases {
            let msg = wire_response(
                "example.com",
                code,
                &[wire_rr(&PTR_QUESTION, code, 120, &rdata)],
            );
            let resp = parse_wire_response(&msg).unwrap();
            assert_eq!(resp.answers[0].data, expected, "type {code}");
        }
        // SOA separately: two names + five 32-bit timers.
        let mut soa_rdata = wire_name("ns1.example.com");
        soa_rdata.extend_from_slice(&wire_name("hostmaster.example.com"));
        for value in [2026121901u32, 7200, 3600, 1209600, 300] {
            soa_rdata.extend_from_slice(&value.to_be_bytes());
        }
        let msg = wire_response(
            "example.com",
            6,
            &[wire_rr(&PTR_QUESTION, 6, 300, &soa_rdata)],
        );
        let resp = parse_wire_response(&msg).unwrap();
        assert_eq!(
            resp.answers[0].data,
            RecordData::Soa {
                mname: "ns1.example.com".into(),
                rname: "hostmaster.example.com".into(),
                serial: 2026121901,
                refresh: 7200,
                retry: 3600,
                expire: 1209600,
                minimum: 300,
            }
        );
        assert_eq!(
            RecordData::Txt(vec!["hello".into(), "world".into()]).txt_string(),
            Some("helloworld".into())
        );
    }

    #[test]
    fn wire_sections_and_unknown_types_preserved() {
        let unknown = wire_rr(&PTR_QUESTION, 65, 60, &[0x00, 0x01, 0x02]);
        let authority = wire_rr(&PTR_QUESTION, 2, 3600, &wire_name("ns1.example.com"));
        let additional = wire_rr(&wire_name("ns1.example.com"), 1, 3600, &[192, 0, 2, 53]);
        let msg =
            wire_response_sections("example.com", 65, &[unknown], &[authority], &[additional]);
        let resp = parse_wire_response(&msg).unwrap();
        assert_eq!(resp.answers[0].record_type, RecordType::Unknown(65));
        assert_eq!(
            resp.answers[0].data,
            RecordData::Unknown(vec![0x00, 0x01, 0x02])
        );
        assert_eq!(resp.authorities.len(), 1);
        assert_eq!(resp.additionals[0].name, "ns1.example.com");
    }

    #[test]
    fn wire_malformed_messages_are_dns_errors() {
        // Shorter than a header.
        assert!(matches!(
            parse_wire_response(&[0u8; 8]),
            Err(WnclError::DnsError(_))
        ));
        // QR bit clear (a query echoed back).
        let mut query = encode_wire_query("example.com", RecordType::A).unwrap();
        query[2] = 0x01;
        assert!(parse_wire_response(&query).is_err());
        // Pointer loop: answer name points at itself. Question is
        // 12 + 13 + 4 = 29 bytes, so the answer starts at 29.
        let self_pointer = wire_rr(&[0xc0, 29], 1, 60, &[192, 0, 2, 1]);
        let msg = wire_response("example.com", 1, &[self_pointer]);
        assert!(parse_wire_response(&msg).is_err());
        // Forward pointer (into the answer itself, past its start).
        let forward = wire_rr(&[0xc0, 40], 1, 60, &[192, 0, 2, 1]);
        let msg = wire_response("example.com", 1, &[forward]);
        assert!(parse_wire_response(&msg).is_err());
        // Reserved label type 0x40.
        let reserved = wire_rr(&[0x40, 0x00], 1, 60, &[192, 0, 2, 1]);
        let msg = wire_response("example.com", 1, &[reserved]);
        assert!(parse_wire_response(&msg).is_err());
        // rdlen overruns the message.
        let mut msg = wire_response("example.com", 1, &[a_answer(60)]);
        let last = msg.len() - 1;
        msg.truncate(last);
        assert!(parse_wire_response(&msg).is_err());
        // A rdata of the wrong length.
        let bad_a = wire_rr(&PTR_QUESTION, 1, 60, &[192, 0, 2, 1, 9]);
        let msg = wire_response("example.com", 1, &[bad_a]);
        assert!(parse_wire_response(&msg).is_err());
    }

    // -- JSON parsing ----------------------------------------------

    #[test]
    fn json_a_and_cname_answers() {
        let body = br#"{
            "Status": 0, "TC": false, "RD": true, "RA": true,
            "AD": false, "CD": false,
            "Question": [{"name": "www.example.com", "type": 1}],
            "Answer": [
                {"name": "www.example.com", "type": 5, "TTL": 60,
                 "data": "example.com."},
                {"name": "example.com", "type": 1, "TTL": 300,
                 "data": "192.0.2.1"}
            ]
        }"#;
        let resp = parse_json_response(body).unwrap();
        assert_eq!(resp.status, 0);
        assert_eq!(
            resp.answers[0].data,
            RecordData::Cname("example.com".into())
        );
        assert_eq!(resp.answers[1].ttl, 300);
        assert_eq!(resp.addresses(), vec![IpAddr::from([192, 0, 2, 1])]);
        assert_eq!(resp.answers_of(RecordType::A).count(), 1);
    }

    #[test]
    fn json_all_record_types() {
        let cases: Vec<(u16, &str, RecordData)> = vec![
            (
                28,
                "2001:db8::1",
                RecordData::Aaaa("2001:db8::1".parse().unwrap()),
            ),
            (
                2,
                "ns1.example.com.",
                RecordData::Ns("ns1.example.com".into()),
            ),
            (
                12,
                "host.example.com.",
                RecordData::Ptr("host.example.com".into()),
            ),
            (
                15,
                "10 mail.example.com.",
                RecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.com".into(),
                },
            ),
            (
                6,
                "ns1.example.com. hostmaster.example.com. 2026121901 7200 3600 1209600 300",
                RecordData::Soa {
                    mname: "ns1.example.com".into(),
                    rname: "hostmaster.example.com".into(),
                    serial: 2026121901,
                    refresh: 7200,
                    retry: 3600,
                    expire: 1209600,
                    minimum: 300,
                },
            ),
            (
                33,
                "10 60 8080 sip.example.com.",
                RecordData::Srv {
                    priority: 10,
                    weight: 60,
                    port: 8080,
                    target: "sip.example.com".into(),
                },
            ),
            (
                257,
                "0 issue \"letsencrypt.org\"",
                RecordData::Caa {
                    flags: 0,
                    tag: "issue".into(),
                    value: "letsencrypt.org".into(),
                },
            ),
            (
                16,
                "\"v=spf1 -all\" \"second chunk\"",
                RecordData::Txt(vec!["v=spf1 -all".into(), "second chunk".into()]),
            ),
        ];
        for (code, data, expected) in cases {
            let body = format!(
                r#"{{"Status":0,"Question":[{{"name":"example.com","type":{code}}}],
                    "Answer":[{{"name":"example.com","type":{code},"TTL":120,
                    "data":{}}}]}}"#,
                serde_json::to_string(data).unwrap()
            );
            let resp = parse_json_response(body.as_bytes()).unwrap();
            assert_eq!(resp.answers[0].data, expected, "type {code}");
        }
    }

    #[test]
    fn json_txt_escapes_and_unquoted() {
        assert_eq!(
            parse_json_txt(r#""a\"b" "c\\d" "\065""#),
            vec!["a\"b".to_string(), "c\\d".to_string(), "A".to_string()]
        );
        assert_eq!(parse_json_txt("plain"), vec!["plain".to_string()]);
    }

    #[test]
    fn json_nxdomain_and_malformed() {
        let body = br#"{"Status": 3,
            "Question": [{"name": "nope.example.com", "type": 1}]}"#;
        let resp = parse_json_response(body).unwrap();
        assert!(resp.is_nxdomain());
        assert!(resp.answers.is_empty());
        assert!(check_rcode(&resp, "nope.example.com", RecordType::A).is_ok());

        // No Status: not a DNS answer at all.
        assert!(parse_json_response(br#"{"Answer": []}"#).is_err());
        assert!(parse_json_response(b"<html>portal</html>").is_err());
        // Bad rdata is a DnsError, never a panic.
        let body = br#"{"Status":0,"Answer":[
            {"name":"example.com","type":1,"TTL":60,"data":"not-an-ip"}]}"#;
        assert!(matches!(
            parse_json_response(body),
            Err(WnclError::DnsError(_))
        ));
        let body = br#"{"Status":0,"Answer":[
            {"name":"example.com","type":15,"TTL":60,"data":"10"}]}"#;
        assert!(parse_json_response(body).is_err());
    }

    #[test]
    fn rcode_mapping() {
        let mut resp = parse_json_response(br#"{"Status": 2}"#).unwrap();
        let err = check_rcode(&resp, "example.com", RecordType::A).unwrap_err();
        assert!(matches!(err, WnclError::DnsError(_)));
        assert!(err.to_string().contains("SERVFAIL"), "{err}");
        resp.status = 5;
        assert!(check_rcode(&resp, "example.com", RecordType::A).is_err());
        resp.status = 0;
        assert!(check_rcode(&resp, "example.com", RecordType::A).is_ok());
    }

    // -- cache ------------------------------------------------------

    fn cached_response(ttl: u32) -> DnsResponse {
        DnsResponse {
            status: 0,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            authenticated_data: false,
            checking_disabled: false,
            edns: None,
            question: None,
            answers: vec![DnsRecord {
                name: "example.com".into(),
                record_type: RecordType::A,
                class: 1,
                ttl,
                data: RecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    fn put(cache: &mut DnsCache, name: &str, resp: DnsResponse, now: Instant) {
        cache.put(
            name,
            RecordType::A,
            CachePolicy {
                options: DohQueryOptions::default(),
                negative_caching: true,
                default_negative_ttl: DEFAULT_NEGATIVE_CACHE_TTL,
            },
            resp,
            now,
        );
    }

    fn get(cache: &mut DnsCache, name: &str, now: Instant) -> Option<DnsResponse> {
        cache.get(name, RecordType::A, DohQueryOptions::default(), now)
    }

    fn negative_response(status: u16, soa: Option<(u32, u32)>) -> DnsResponse {
        let mut resp = cached_response(300);
        resp.status = status;
        resp.answers.clear();
        if let Some((ttl, minimum)) = soa {
            resp.authorities.push(DnsRecord {
                name: "example.com".into(),
                record_type: RecordType::Soa,
                class: 1,
                ttl,
                data: RecordData::Soa {
                    mname: "ns1.example.com".into(),
                    rname: "hostmaster.example.com".into(),
                    serial: 1,
                    refresh: 7200,
                    retry: 3600,
                    expire: 1209600,
                    minimum,
                },
            });
        }
        resp
    }

    #[test]
    fn cache_hit_expiry_and_ttl_countdown() {
        let mut cache = DnsCache::new(16);
        let t0 = Instant::now();
        put(&mut cache, "example.com", cached_response(300), t0);
        let hit = get(&mut cache, "example.com", t0 + Duration::from_secs(10)).unwrap();
        assert_eq!(hit.answers[0].ttl, 290);
        // Key includes the record type and the DO/CD options.
        assert!(
            cache
                .get(
                    "example.com",
                    RecordType::Aaaa,
                    DohQueryOptions::default(),
                    t0
                )
                .is_none()
        );
        assert!(
            cache
                .get(
                    "example.com",
                    RecordType::A,
                    DohQueryOptions {
                        dnssec_ok: true,
                        ..DohQueryOptions::default()
                    },
                    t0,
                )
                .is_none(),
            "answer without DNSSEC records must not serve DO=1"
        );
        // Expired entries miss and are dropped.
        assert!(get(&mut cache, "example.com", t0 + Duration::from_secs(301)).is_none());
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn cache_skips_zero_ttl() {
        let mut cache = DnsCache::new(16);
        let t0 = Instant::now();
        put(&mut cache, "example.com", cached_response(0), t0);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn negative_cache_soa_ttl_and_default() {
        let t0 = Instant::now();
        // NXDOMAIN with SOA: lifetime = min(SOA TTL 600, minimum 120).
        let mut cache = DnsCache::new(16);
        put(
            &mut cache,
            "nope.example.com",
            negative_response(3, Some((600, 120))),
            t0,
        );
        let hit = get(&mut cache, "nope.example.com", t0 + Duration::from_secs(60)).unwrap();
        assert!(hit.is_nxdomain());
        assert_eq!(hit.authorities[0].ttl, 540, "SOA TTL counts down too");
        assert!(
            get(
                &mut cache,
                "nope.example.com",
                t0 + Duration::from_secs(121)
            )
            .is_none()
        );

        // NODATA (NOERROR, no answers) caches the same way.
        let mut cache = DnsCache::new(16);
        put(
            &mut cache,
            "example.com",
            negative_response(0, Some((300, 300))),
            t0,
        );
        let hit = get(&mut cache, "example.com", t0 + Duration::from_secs(10)).unwrap();
        assert!(hit.is_nodata());

        // No SOA: short default (60s) applies.
        let mut cache = DnsCache::new(16);
        put(
            &mut cache,
            "nope.example.com",
            negative_response(3, None),
            t0,
        );
        assert!(get(&mut cache, "nope.example.com", t0 + Duration::from_secs(59)).is_some());
        assert!(get(&mut cache, "nope.example.com", t0 + Duration::from_secs(61)).is_none());

        // SOA minimum 0 => do not cache; huge SOA caps at 1h.
        let mut cache = DnsCache::new(16);
        put(
            &mut cache,
            "nope.example.com",
            negative_response(3, Some((600, 0))),
            t0,
        );
        assert!(cache.entries.is_empty());
        put(
            &mut cache,
            "nope.example.com",
            negative_response(3, Some((86400, 86400))),
            t0,
        );
        assert!(
            get(
                &mut cache,
                "nope.example.com",
                t0 + Duration::from_secs(3599)
            )
            .is_some()
        );
        assert!(
            get(
                &mut cache,
                "nope.example.com",
                t0 + Duration::from_secs(3601)
            )
            .is_none()
        );

        // Negative caching disabled, and zero default without SOA.
        let mut cache = DnsCache::new(16);
        cache.put(
            "nope.example.com",
            RecordType::A,
            CachePolicy {
                options: DohQueryOptions::default(),
                negative_caching: false,
                default_negative_ttl: DEFAULT_NEGATIVE_CACHE_TTL,
            },
            negative_response(3, Some((600, 120))),
            t0,
        );
        cache.put(
            "gone.example.com",
            RecordType::A,
            CachePolicy {
                options: DohQueryOptions::default(),
                negative_caching: true,
                default_negative_ttl: Duration::ZERO,
            },
            negative_response(3, None),
            t0,
        );
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn cache_capacity_evicts_oldest_live_entry() {
        let mut cache = DnsCache::new(2);
        let t0 = Instant::now();
        put(&mut cache, "a.example.com", cached_response(300), t0);
        put(
            &mut cache,
            "b.example.com",
            cached_response(300),
            t0 + Duration::from_secs(1),
        );
        put(
            &mut cache,
            "c.example.com",
            cached_response(300),
            t0 + Duration::from_secs(2),
        );
        assert_eq!(cache.entries.len(), 2);
        assert!(get(&mut cache, "a.example.com", t0).is_none());
        assert!(get(&mut cache, "c.example.com", t0).is_some());
    }

    // -- endpoint / client construction -----------------------------

    #[test]
    fn endpoint_validation() {
        assert!(validate_endpoint("https://cloudflare-dns.com/dns-query").is_ok());
        assert!(validate_endpoint("https://1.1.1.1/dns-query").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:8080/dns-query").is_ok());
        assert!(validate_endpoint("http://[::1]:8080/dns-query").is_ok());
        assert!(validate_endpoint("http://localhost/dns-query").is_ok());
        for bad in [
            "http://cloudflare-dns.com/dns-query",
            "dns://example.com",
            "https://",
            "https://example.com/dns#frag",
            "not a url",
        ] {
            assert!(validate_endpoint(bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn append_query_and_percent_encoding() {
        assert_eq!(
            append_query(
                "https://cloudflare-dns.com/dns-query",
                &[("name", "example.com".into()), ("type", "A".into())]
            ),
            "https://cloudflare-dns.com/dns-query?name=example.com&type=A"
        );
        assert_eq!(
            append_query("https://example.com/dns?token=1", &[("name", "a b".into())]),
            "https://example.com/dns?token=1&name=a%20b"
        );
    }

    #[test]
    fn client_from_config_and_disabled() {
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::new(client).unwrap();
        assert_eq!(doh.endpoint(), "https://cloudflare-dns.com/dns-query");
        assert_eq!(doh.transport(), DohTransport::Json);

        let mut cfg = WnclConfig::default();
        cfg.doh.enabled = false;
        let client = WnclClient::new(cfg).unwrap();
        assert!(matches!(
            DohClient::new(client),
            Err(WnclError::InvalidConfig(_))
        ));
    }

    #[test]
    fn debug_redacts_endpoint_credentials() {
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::with_endpoint(
            client,
            "https://user:secret-token@dns.example.com/dns-query?api_key=abc123".into(),
        )
        .unwrap();
        let debug = format!("{doh:?}");
        assert!(!debug.contains("secret-token"), "{debug}");
        assert!(!debug.contains("abc123"), "{debug}");
    }

    // -- live queries (manual, rate-limited) ------------------------
    // Ignored by default: the gate must not depend on the network
    // or on which domains the environment approves. Run serially:
    //   cargo test -p wncl-core --locked live_ -- --ignored --test-threads=1 --nocapture

    #[tokio::test]
    #[ignore = "live network query to cloudflare-dns.com"]
    async fn live_wire_get_cloudflare() {
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::new(client)
            .unwrap()
            .with_transport(DohTransport::WireGet);
        let resp = doh.query("example.com", RecordType::A).await.unwrap();
        println!(
            "cloudflare wire-get example.com A: status={} answers={:?}",
            resp.status,
            resp.addresses()
        );
        assert_eq!(resp.status, 0);
        assert!(!resp.addresses().is_empty());
    }

    #[tokio::test]
    #[ignore = "live network query to cloudflare-dns.com"]
    async fn live_json_dnssec_ad_cloudflare() {
        // cloudflare.com is DNSSEC-signed; with do=1 the JSON API
        // returns RRSIGs and asserts AD. Serial, single query.
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::new(client).unwrap().with_dnssec_ok(true);
        let resp = doh.query("cloudflare.com", RecordType::A).await.unwrap();
        println!(
            "cloudflare json do=1 cloudflare.com A: status={} AD={} CD={} answers={:?}",
            resp.status,
            resp.authenticated_data,
            resp.checking_disabled,
            resp.addresses()
        );
        assert_eq!(resp.status, 0);
        assert!(resp.authenticated_data, "expected AD for signed zone");
        assert!(!resp.addresses().is_empty());
    }

    #[tokio::test]
    #[ignore = "live network query to 1.1.1.1"]
    async fn live_idna_munchen_1111() {
        // Unicode name in, punycode on the wire; endpoint is the
        // approved 1.1.1.1.
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::with_endpoint(client, "https://1.1.1.1/dns-query".into())
            .unwrap()
            .with_transport(DohTransport::WireGet);
        let resp = doh.query("münchen.de", RecordType::A).await.unwrap();
        println!(
            "1.1.1.1 wire-get münchen.de A: status={} question={:?} edns={:?} answers={:?}",
            resp.status,
            resp.question,
            resp.edns,
            resp.addresses()
        );
        assert_eq!(resp.status, 0);
        assert_eq!(
            resp.question.as_ref().map(|q| q.name.as_str()),
            Some("xn--mnchen-3ya.de")
        );
        assert!(!resp.addresses().is_empty());
    }

    #[tokio::test]
    #[ignore = "live network query to 1.1.1.1"]
    async fn live_wire_post_1111() {
        let client = WnclClient::new(WnclConfig::default()).unwrap();
        let doh = DohClient::with_endpoint(client, "https://1.1.1.1/dns-query".into())
            .unwrap()
            .with_transport(DohTransport::WirePost);
        let resp = doh.query("example.com", RecordType::A).await.unwrap();
        println!(
            "1.1.1.1 wire-post example.com A: status={} answers={:?}",
            resp.status,
            resp.addresses()
        );
        assert_eq!(resp.status, 0);
        assert!(!resp.addresses().is_empty());
    }
}
