//! Time adapter: server time over HTTPS.
//!
//! This is **not NTP**. It estimates the offset between the local
//! clock and a server's clock from either the HTTP `Date` response
//! header (RFC 9110 IMF-fixdate, one-second granularity) or a JSON
//! time API ([`JsonTimeSource`]: configurable endpoint, JSON field
//! path, and Unix-seconds / Unix-milliseconds / RFC 3339 format).
//! Accuracy is bounded by round-trip time plus the source
//! granularity, which every result reports as an uncertainty instead
//! of pretending to NTP-grade precision. Nothing here sets the
//! system clock; callers decide what to do with the estimate.
//!
//! Sampling is deliberately gentle: requests are serial, spaced by a
//! caller-chosen interval with a floor, and capped in count, so
//! checking the time never hammers the endpoint.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::adapter::validate_endpoint;
use crate::client::{Method, WnclClient, WnclRequest};
use crate::error::WnclError;
use crate::proxy::redact_url;

/// Default endpoint for [`TimeAdapter::estimate_offset_default`]:
/// a stable HTTPS origin whose `Date` header is the time source.
pub const DEFAULT_TIME_URL: &str = "https://example.com/";

/// Minimum spacing between samples, whatever the caller asks for.
const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(200);
/// Hard cap on samples per estimate.
const MAX_SAMPLES: usize = 15;

/// One observation of a server's clock.
#[derive(Debug, Clone)]
pub struct TimeSample {
    /// Server time as Unix seconds (fractional where the source
    /// provides it; `Date` headers land on whole seconds).
    pub server_unix_secs: f64,
    /// Estimated server-minus-local offset in seconds at the moment
    /// of the sample. Positive means the server is ahead.
    pub offset_secs: f64,
    /// Round-trip time of the request that produced the sample.
    pub rtt: Duration,
    /// ± uncertainty in seconds: half the RTT plus, for `Date`
    /// headers, the one-second granularity.
    pub uncertainty_secs: f64,
    /// Redacted URL the sample came from.
    pub source: String,
}

/// Median offset over several samples.
#[derive(Debug, Clone)]
pub struct ClockOffset {
    /// Median server-minus-local offset in seconds.
    pub offset_secs: f64,
    /// Number of samples that went into the estimate.
    pub samples: usize,
    /// Median round-trip time across samples.
    pub median_rtt: Duration,
    /// Spread between the smallest and largest sample offset; a
    /// large spread means the estimate should not be trusted.
    pub spread_secs: f64,
    /// Best single-sample uncertainty among the samples.
    pub uncertainty_secs: f64,
    /// Redacted URL sampled.
    pub source: String,
}

impl ClockOffset {
    /// Estimated current server time as Unix seconds, applying the
    /// measured offset to the local clock right now.
    pub fn estimated_server_unix_secs(&self) -> f64 {
        local_unix_secs() + self.offset_secs
    }
}

/// How a JSON time field is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JsonTimeFormat {
    /// Detect from the value: a number (or numeric string) is Unix
    /// seconds, or milliseconds when its magnitude says so
    /// (> 10^12); any other string is parsed as RFC 3339 / ISO 8601.
    #[default]
    Auto,
    /// Unix seconds (number or numeric string, fraction allowed).
    UnixSeconds,
    /// Unix milliseconds (number or numeric string).
    UnixMillis,
    /// RFC 3339 timestamp string; an explicit offset or `Z` is
    /// required, a naive local time is rejected rather than guessed.
    Rfc3339,
}

/// A configurable JSON time source: which endpoint to GET, which
/// field of the JSON body holds the time, and how it is encoded.
///
/// `field_path` is dot-separated (`data.now`, `items.0.updated_at`;
/// a numeric segment indexes an array, a leading `$.` is optional).
/// Without a field path the well-known key names documented on
/// [`parse_json_time`] are tried, which keeps simple time APIs
/// zero-config while still allowing arbitrary provider shapes.
///
/// The field must actually be the provider's *current* clock for
/// the offset to mean anything: pointing this at a historical
/// timestamp (a record's `updated_at`, say) parses fine and yields
/// a huge, meaningless offset. WNCL cannot tell the difference, so
/// choosing a genuine clock field is the caller's responsibility.
#[derive(Debug, Clone)]
pub struct JsonTimeSource {
    /// HTTPS endpoint returning the JSON body (plain HTTP only for
    /// loopback mocks, like every adapter endpoint).
    pub endpoint: String,
    /// Dot-separated field path, or `None` for well-known keys.
    pub field_path: Option<String>,
    /// Encoding of the field value.
    pub format: JsonTimeFormat,
}

impl JsonTimeSource {
    /// Source at `endpoint` with well-known-key detection and
    /// [`JsonTimeFormat::Auto`].
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            field_path: None,
            format: JsonTimeFormat::Auto,
        }
    }

    /// Read the time from `path` instead of a well-known key.
    pub fn with_field_path(mut self, path: impl Into<String>) -> Self {
        self.field_path = Some(path.into());
        self
    }

    /// Pin the field encoding instead of auto-detecting it.
    pub fn with_format(mut self, format: JsonTimeFormat) -> Self {
        self.format = format;
        self
    }
}

/// HTTPS time adapter over the shared [`WnclClient`].
#[derive(Debug, Clone)]
pub struct TimeAdapter {
    client: WnclClient,
}

impl TimeAdapter {
    pub fn new(client: WnclClient) -> Self {
        Self { client }
    }

    /// One sample from the `Date` header of `url` (HEAD request,
    /// falling back to GET if the server refuses HEAD).
    pub async fn sample_date_header(&self, url: &str) -> Result<TimeSample, WnclError> {
        let url = validate_endpoint(url, "time")?;
        let (resp, before, after) = self.timed_request(Method::Head, &url).await?;
        let (resp, before, after) = if matches!(resp.status, 405 | 501) {
            // Some origins refuse HEAD; the Date header on a GET is
            // the same clock, just a heavier request.
            self.timed_request(Method::Get, &url).await?
        } else {
            (resp, before, after)
        };
        if resp.status >= 400 {
            return Err(WnclError::HttpStatus {
                status: resp.status,
            });
        }
        let date = resp.header("date").ok_or_else(|| {
            WnclError::Transport(format!("no Date header from {}", redact_url(&url)))
        })?;
        let server_secs = parse_http_date(date)? as f64;
        // The header is truncated to whole seconds, so the server's
        // clock at response time was somewhere in [date, date+1);
        // the midpoint is the least-biased point estimate.
        Ok(sample_from(
            server_secs + 0.5,
            before,
            after,
            0.5,
            redact_url(&url),
        ))
    }

    /// One sample from a JSON time API at `url`, detecting a
    /// well-known field (see [`parse_json_time`]). For an arbitrary
    /// provider shape use [`Self::sample_json_with`].
    pub async fn sample_json(&self, url: &str) -> Result<TimeSample, WnclError> {
        self.sample_json_with(&JsonTimeSource::new(url)).await
    }

    /// One sample from a configurable JSON time source: GET the
    /// endpoint, read the configured field path, parse it in the
    /// configured format. The uncertainty is half the round-trip
    /// time plus half the field's own granularity (a whole-second
    /// value contributes ±0.5 s, a millisecond value ±0.5 ms), so a
    /// single sample never claims more precision than it has.
    pub async fn sample_json_with(&self, source: &JsonTimeSource) -> Result<TimeSample, WnclError> {
        let url = validate_endpoint(&source.endpoint, "time")?;
        // Validate the path before spending a request on it.
        if let Some(path) = &source.field_path {
            field_path_segments(path)?;
        }
        let req = WnclRequest::new(Method::Get, url.clone()).header("accept", "application/json");
        let before = local_unix_secs();
        let resp = self.client.request(req).await?;
        let after = local_unix_secs();
        if resp.status >= 400 {
            return Err(crate::adapter::provider_error(resp.status, &resp.body));
        }
        let value = resp.json()?;
        let parsed = parse_json_time_source(&value, source).map_err(|err| match err {
            // Keep the endpoint in the message: with several
            // configured sources, "field missing" alone does not say
            // which provider shape changed.
            WnclError::Transport(msg) => {
                WnclError::Transport(format!("{msg} (from {})", redact_url(&url)))
            }
            other => other,
        })?;
        Ok(sample_from(
            parsed.unix_secs,
            before,
            after,
            parsed.granularity_secs,
            redact_url(&url),
        ))
    }

    /// Estimate the clock offset from `samples` serial `Date`-header
    /// samples spaced by `interval` (floored at 200 ms, count capped
    /// at 15). The median shrugs off one slow or skewed response.
    pub async fn estimate_offset(
        &self,
        url: &str,
        samples: usize,
        interval: Duration,
    ) -> Result<ClockOffset, WnclError> {
        self.estimate(samples, interval, || self.sample_date_header(url))
            .await
    }

    /// Estimate the clock offset from `samples` serial JSON samples
    /// of `source`, with the same spacing floor, count cap, median
    /// and uncertainty reporting as [`Self::estimate_offset`].
    pub async fn estimate_offset_json(
        &self,
        source: &JsonTimeSource,
        samples: usize,
        interval: Duration,
    ) -> Result<ClockOffset, WnclError> {
        self.estimate(samples, interval, || self.sample_json_with(source))
            .await
    }

    async fn estimate<F, Fut>(
        &self,
        samples: usize,
        interval: Duration,
        mut sample: F,
    ) -> Result<ClockOffset, WnclError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<TimeSample, WnclError>>,
    {
        if samples == 0 || samples > MAX_SAMPLES {
            return Err(WnclError::InvalidConfig(format!(
                "samples must be 1..={MAX_SAMPLES}"
            )));
        }
        let interval = interval.max(MIN_SAMPLE_INTERVAL);
        let mut collected = Vec::with_capacity(samples);
        for i in 0..samples {
            if i > 0 {
                tokio::time::sleep(interval).await;
            }
            collected.push(sample().await?);
        }
        Ok(summarise(collected))
    }

    /// Five samples, one second apart, against
    /// [`DEFAULT_TIME_URL`].
    pub async fn estimate_offset_default(&self) -> Result<ClockOffset, WnclError> {
        self.estimate_offset(DEFAULT_TIME_URL, 5, Duration::from_secs(1))
            .await
    }

    async fn timed_request(
        &self,
        method: Method,
        url: &str,
    ) -> Result<(crate::client::WnclResponse, f64, f64), WnclError> {
        let before = local_unix_secs();
        let resp = self
            .client
            .request(WnclRequest::new(method, url.to_string()))
            .await?;
        let after = local_unix_secs();
        Ok((resp, before, after))
    }
}

fn sample_from(
    server_unix_secs: f64,
    local_before: f64,
    local_after: f64,
    granularity_secs: f64,
    source: String,
) -> TimeSample {
    // The server stamped its time somewhere between our send and
    // receive; the local midpoint is the symmetric estimate.
    let local_mid = (local_before + local_after) / 2.0;
    let rtt_secs = (local_after - local_before).max(0.0);
    TimeSample {
        server_unix_secs,
        offset_secs: server_unix_secs - local_mid,
        rtt: Duration::from_secs_f64(rtt_secs),
        uncertainty_secs: rtt_secs / 2.0 + granularity_secs,
        source,
    }
}

fn summarise(mut samples: Vec<TimeSample>) -> ClockOffset {
    debug_assert!(!samples.is_empty());
    let source = samples[0].source.clone();
    let count = samples.len();
    let uncertainty_secs = samples
        .iter()
        .map(|s| s.uncertainty_secs)
        .fold(f64::INFINITY, f64::min);
    samples.sort_by(|a, b| a.offset_secs.total_cmp(&b.offset_secs));
    let offset_secs = median_sorted(samples.iter().map(|s| s.offset_secs).collect());
    let spread_secs = samples[samples.len() - 1].offset_secs - samples[0].offset_secs;
    let mut rtts: Vec<f64> = samples.iter().map(|s| s.rtt.as_secs_f64()).collect();
    rtts.sort_by(|a, b| a.total_cmp(b));
    ClockOffset {
        offset_secs,
        samples: count,
        median_rtt: Duration::from_secs_f64(median_sorted(rtts)),
        spread_secs,
        uncertainty_secs,
        source,
    }
}

fn median_sorted(values: Vec<f64>) -> f64 {
    let n = values.len();
    if n % 2 == 1 {
        values[n / 2]
    } else {
        (values[n / 2 - 1] + values[n / 2]) / 2.0
    }
}

/// Local clock as Unix seconds (fractional).
pub fn local_unix_secs() -> f64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs_f64(),
        Err(e) => -e.duration().as_secs_f64(),
    }
}

/// Extract Unix seconds from a JSON time API response.
///
/// Recognised shapes (first match wins):
/// - numeric `unixtime`, `unix_time`, `unixTime`, `timestamp`,
///   `currentUnixTime`, `epoch`, `now` — seconds, or milliseconds
///   when the magnitude says so (> 10^12);
/// - string `datetime`, `utc_datetime`, `dateTime`, `currentDateTime`,
///   `iso8601`, `time` — ISO 8601 with offset or `Z` (a naive value
///   is read as UTC, which is documented rather than guessed
///   silently: providers returning local naive time will be off by
///   their zone offset).
pub fn parse_json_time(value: &serde_json::Value) -> Option<f64> {
    let obj = value.as_object()?;
    for key in [
        "unixtime",
        "unix_time",
        "unixTime",
        "timestamp",
        "currentUnixTime",
        "epoch",
        "now",
    ] {
        if let Some(n) = obj.get(key).and_then(|v| v.as_f64()) {
            // Milliseconds since epoch passed 10^12 in 2001; seconds
            // will not reach it until 33658. Magnitude is a safe
            // discriminator for any plausible clock.
            return Some(if n.abs() > 1e12 { n / 1000.0 } else { n });
        }
        if let Some(n) = obj
            .get(key)
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<f64>().ok())
        {
            return Some(if n.abs() > 1e12 { n / 1000.0 } else { n });
        }
    }
    for key in [
        "datetime",
        "utc_datetime",
        "dateTime",
        "currentDateTime",
        "iso8601",
        "time",
    ] {
        if let Some(text) = obj.get(key).and_then(|v| v.as_str())
            && let Some(secs) = parse_iso8601(text)
        {
            return Some(secs);
        }
    }
    None
}

/// A parsed JSON time value, centred in its granularity interval:
/// a provider that truncates to whole seconds stamped some instant
/// in `[value, value+1)`, so the midpoint is the least-biased point
/// estimate and half the interval is irreducible uncertainty.
#[derive(Debug, Clone, Copy)]
pub struct ParsedJsonTime {
    /// Server time as Unix seconds (midpoint of the granularity
    /// interval).
    pub unix_secs: f64,
    /// Half the field's granularity in seconds: 0.5 for a
    /// whole-second value, 0.0005 for a millisecond value, 0 when
    /// the value carries a fraction of unknown precision.
    pub granularity_secs: f64,
}

/// Plausible range for a *current-clock* field: 2000-01-01 to
/// 2100-01-01 UTC. Outside it the value is almost certainly a
/// seconds/milliseconds mix-up or not a clock at all, and reporting
/// a multi-decade offset would be worse than an honest error.
const PLAUSIBLE_MIN_UNIX_SECS: f64 = 946_684_800.0;
const PLAUSIBLE_MAX_UNIX_SECS: f64 = 4_102_444_800.0;

/// Split a configured field path into segments, rejecting shapes
/// that cannot mean anything (`""`, `a..b`, `.a`, `a.`). A leading
/// `$.` is accepted and stripped.
fn field_path_segments(path: &str) -> Result<Vec<&str>, WnclError> {
    let trimmed = path.strip_prefix("$.").unwrap_or(path);
    if trimmed.is_empty() || trimmed.split('.').any(|seg| seg.is_empty()) {
        return Err(WnclError::InvalidConfig(format!(
            "invalid JSON time field path {path:?}: want dot-separated segments like \"data.now\""
        )));
    }
    Ok(trimmed.split('.').collect())
}

/// Resolve `path` against `value`: object keys by name, array
/// elements by numeric segment. `None` when any step is absent or
/// the container type does not match the segment.
fn json_at_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for segment in field_path_segments(path).ok()? {
        current = match current {
            serde_json::Value::Object(map) => map.get(segment)?,
            serde_json::Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

/// Extract and parse the time field of `value` as configured by
/// `source`. Missing fields and unparseable or implausible values
/// are distinct errors, so a provider shape change is diagnosable
/// from the message alone.
pub fn parse_json_time_source(
    value: &serde_json::Value,
    source: &JsonTimeSource,
) -> Result<ParsedJsonTime, WnclError> {
    let field = match &source.field_path {
        Some(path) => {
            field_path_segments(path)?;
            json_at_path(value, path).ok_or_else(|| {
                WnclError::Transport(format!("JSON time field {path:?} not present in response"))
            })?
        }
        None if source.format == JsonTimeFormat::Auto => {
            // Preserve the original well-known-key behaviour exactly.
            let secs = parse_json_time(value)
                .ok_or_else(|| WnclError::Transport("unrecognised JSON time shape".to_string()))?;
            return centred(secs, secs.fract() == 0.0);
        }
        None => well_known_field(value)
            .ok_or_else(|| WnclError::Transport("unrecognised JSON time shape".to_string()))?,
    };
    parse_json_time_value(field, source.format)
}

/// First well-known time field present in `value`, in the same
/// priority order as [`parse_json_time`].
fn well_known_field(value: &serde_json::Value) -> Option<&serde_json::Value> {
    let obj = value.as_object()?;
    [
        "unixtime",
        "unix_time",
        "unixTime",
        "timestamp",
        "currentUnixTime",
        "epoch",
        "now",
        "datetime",
        "utc_datetime",
        "dateTime",
        "currentDateTime",
        "iso8601",
        "time",
    ]
    .iter()
    .find_map(|key| obj.get(*key))
}

/// Parse one JSON value as a time in `format`. See
/// [`JsonTimeFormat`] for what each format accepts.
pub fn parse_json_time_value(
    field: &serde_json::Value,
    format: JsonTimeFormat,
) -> Result<ParsedJsonTime, WnclError> {
    let invalid =
        |what: &str| WnclError::Transport(format!("invalid JSON time value {field}: {what}"));
    match format {
        JsonTimeFormat::UnixSeconds => {
            let n = numeric_field(field).ok_or_else(|| invalid("want Unix seconds"))?;
            centred(n, n.fract() == 0.0)
        }
        JsonTimeFormat::UnixMillis => {
            let n = numeric_field(field).ok_or_else(|| invalid("want Unix milliseconds"))?;
            // An integer millisecond value was truncated to 1 ms:
            // centre it and carry ±0.5 ms, not ±0.5 s.
            let whole_ms = n.fract() == 0.0;
            let parsed = centred(n / 1000.0, false)?;
            Ok(ParsedJsonTime {
                unix_secs: parsed.unix_secs + if whole_ms { 0.0005 } else { 0.0 },
                granularity_secs: if whole_ms { 0.0005 } else { 0.0 },
            })
        }
        JsonTimeFormat::Rfc3339 => {
            let text = field
                .as_str()
                .ok_or_else(|| invalid("want an RFC 3339 string"))?;
            parse_rfc3339(text).ok_or_else(|| invalid("not an RFC 3339 timestamp with offset"))
        }
        JsonTimeFormat::Auto => {
            if let Some(n) = numeric_field(field) {
                // Magnitude discriminator, as in parse_json_time.
                if n.abs() > 1e12 {
                    parse_json_time_value(field, JsonTimeFormat::UnixMillis)
                } else {
                    centred(n, n.fract() == 0.0)
                }
            } else if let Some(text) = field.as_str() {
                parse_rfc3339(text)
                    .or_else(|| {
                        // Lenient fallback for naive ISO 8601 (read
                        // as UTC, documented on parse_json_time);
                        // explicit Rfc3339 stays strict.
                        parse_iso8601(text).and_then(|secs| centred(secs, secs.fract() == 0.0).ok())
                    })
                    .ok_or_else(|| invalid("not a Unix timestamp or ISO 8601 string"))
            } else {
                Err(invalid("want a number or timestamp string"))
            }
        }
    }
}

/// Numeric field value: a JSON number, or a string that parses as
/// one. Non-finite results (a string `"inf"`) are rejected.
fn numeric_field(field: &serde_json::Value) -> Option<f64> {
    let n = match field {
        serde_json::Value::Number(_) => field.as_f64()?,
        serde_json::Value::String(text) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    n.is_finite().then_some(n)
}

/// Centre a whole-second value in its truncation interval and
/// enforce the plausible-clock range.
fn centred(unix_secs: f64, whole_second: bool) -> Result<ParsedJsonTime, WnclError> {
    if !unix_secs.is_finite()
        || !(PLAUSIBLE_MIN_UNIX_SECS..PLAUSIBLE_MAX_UNIX_SECS).contains(&unix_secs)
    {
        return Err(WnclError::Transport(format!(
            "implausible JSON time value {unix_secs}: outside 2000..2100, \
             check for a seconds/milliseconds mix-up or a non-clock field"
        )));
    }
    Ok(ParsedJsonTime {
        unix_secs: unix_secs + if whole_second { 0.5 } else { 0.0 },
        granularity_secs: if whole_second { 0.5 } else { 0.0 },
    })
}

/// Strict RFC 3339: `YYYY-MM-DDTHH:MM:SS(.fraction)?` with `Z` or a
/// `±HH:MM` offset. Granularity follows the fraction digits: no
/// fraction means whole-second truncation (±0.5 s), `.123` means
/// millisecond truncation (±0.5 ms), and so on.
fn parse_rfc3339(text: &str) -> Option<ParsedJsonTime> {
    let bytes = text.as_bytes();
    // RFC 3339 allows lowercase t/z; a space separator is only an
    // agreement between parties, not the grammar, so reject it here.
    if bytes.len() < 20 || !matches!(bytes[10], b'T' | b't') {
        return None;
    }
    let has_offset = matches!(bytes[bytes.len() - 1], b'Z' | b'z')
        || (bytes.len() >= 6
            && matches!(bytes[bytes.len() - 6], b'+' | b'-')
            && bytes[bytes.len() - 3] == b':');
    if !has_offset {
        return None;
    }
    let secs = parse_iso8601(&text.replacen('t', "T", 1))?;
    let fraction_digits = text
        .split_once('.')
        .map(|(_, rest)| rest.chars().take_while(|c| c.is_ascii_digit()).count())
        .unwrap_or(0);
    let granularity = 0.5 * 10f64.powi(-(fraction_digits as i32));
    let parsed = centred(secs, false).ok()?;
    Some(ParsedJsonTime {
        unix_secs: parsed.unix_secs + granularity,
        granularity_secs: granularity,
    })
}

/// Parse an ISO 8601 timestamp: `YYYY-MM-DD[T ]HH:MM:SS(.fff)?`
/// followed by `Z`, `±HH:MM`, `±HHMM`, or `±HH`. No suffix means UTC
/// (see [`parse_json_time`]).
pub fn parse_iso8601(text: &str) -> Option<f64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let num = |from: usize, len: usize| -> Option<i64> { text.get(from..from + len)?.parse().ok() };
    let year = num(0, 4)?;
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let month = num(5, 2)? as u32;
    let day = num(8, 2)? as u32;
    if bytes[10] != b'T' && bytes[10] != b' ' {
        return None;
    }
    let hour = num(11, 2)? as u32;
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let minute = num(14, 2)? as u32;
    let second = num(17, 2)? as u32;
    let mut idx = 19;
    let mut frac = 0.0;
    if bytes.get(idx) == Some(&b'.') {
        let start = idx + 1;
        let mut end = start;
        while bytes.get(end).is_some_and(|b| b.is_ascii_digit()) {
            end += 1;
        }
        if end == start {
            return None;
        }
        frac = format!("0.{}", &text[start..end]).parse().ok()?;
        idx = end;
    }
    let offset_secs: i64 = match bytes.get(idx) {
        None => 0,
        Some(b'Z') | Some(b'z') => {
            if idx + 1 != bytes.len() {
                return None;
            }
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let rest = &text[idx + 1..];
            let (oh, om) = if let Some((h, m)) = rest.split_once(':') {
                (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
            } else if rest.len() == 4 {
                (rest[..2].parse().ok()?, rest[2..].parse().ok()?)
            } else if rest.len() == 2 {
                (rest.parse().ok()?, 0)
            } else {
                return None;
            };
            if oh > 23 || om > 59 {
                return None;
            }
            let total = oh * 3600 + om * 60;
            if *sign == b'-' { -total } else { total }
        }
        _ => return None,
    };
    let base = unix_from_civil(year, month, day, hour, minute, second)?;
    Some(base as f64 + frac - offset_secs as f64)
}

/// Parse an HTTP `Date` header value to Unix seconds.
///
/// IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) is the required
/// format; the obsolete RFC 850 and asctime formats are also
/// accepted because RFC 9110 tells recipients to parse all three.
/// The weekday name is validated but not cross-checked against the
/// date — a server that gets the weekday wrong still knows the time.
pub fn parse_http_date(text: &str) -> Result<i64, WnclError> {
    let invalid = || WnclError::Transport(format!("invalid HTTP date: {text:?}"));
    let text = text.trim();
    if let Some(secs) = parse_imf_fixdate(text) {
        return Ok(secs);
    }
    if let Some(secs) = parse_rfc850_date(text) {
        return Ok(secs);
    }
    if let Some(secs) = parse_asctime_date(text) {
        return Ok(secs);
    }
    Err(invalid())
}

/// Format Unix seconds as an IMF-fixdate `Date` header value.
pub fn format_http_date(unix_secs: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix_secs.div_euclid(86_400);
    let tod = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was a Thursday.
    let weekday = WEEKDAYS[days.rem_euclid(7) as usize];
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        MONTHS[(month - 1) as usize],
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn parse_imf_fixdate(text: &str) -> Option<i64> {
    // Sun, 06 Nov 1994 08:49:37 GMT
    let (weekday, rest) = text.split_once(", ")?;
    if !is_weekday_short(weekday) {
        return None;
    }
    let mut parts = rest.split(' ');
    let day: u32 = parts.next()?.parse().ok()?;
    let month = month_number(parts.next()?)?;
    let year: i64 = parts.next()?.parse().ok()?;
    let (h, m, s) = parse_time_of_day(parts.next()?)?;
    if !matches!(parts.next(), Some("GMT" | "UTC")) || parts.next().is_some() {
        return None;
    }
    unix_from_civil(year, month, day, h, m, s)
}

fn parse_rfc850_date(text: &str) -> Option<i64> {
    // Sunday, 06-Nov-94 08:49:37 GMT
    let (weekday, rest) = text.split_once(", ")?;
    if !matches!(
        weekday,
        "Monday" | "Tuesday" | "Wednesday" | "Thursday" | "Friday" | "Saturday" | "Sunday"
    ) {
        return None;
    }
    let mut parts = rest.split(' ');
    let date = parts.next()?;
    let mut dparts = date.split('-');
    let day: u32 = dparts.next()?.parse().ok()?;
    let month = month_number(dparts.next()?)?;
    let yy: i64 = dparts.next()?.parse().ok()?;
    if dparts.next().is_some() || !(0..=99).contains(&yy) {
        return None;
    }
    let (h, m, s) = parse_time_of_day(parts.next()?)?;
    if !matches!(parts.next(), Some("GMT" | "UTC")) || parts.next().is_some() {
        return None;
    }
    // Two-digit years mean the most recent past year with those
    // digits (RFC 9110 §5.6.7).
    let now_year = civil_from_days(local_unix_secs() as i64 / 86_400).0;
    let mut year = (now_year / 100) * 100 + yy;
    if year > now_year {
        year -= 100;
    }
    unix_from_civil(year, month, day, h, m, s)
}

fn parse_asctime_date(text: &str) -> Option<i64> {
    // Sun Nov  6 08:49:37 1994  (day is space-padded)
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 5 || !is_weekday_short(parts[0]) {
        return None;
    }
    let month = month_number(parts[1])?;
    let day: u32 = parts[2].parse().ok()?;
    let (h, m, s) = parse_time_of_day(parts[3])?;
    let year: i64 = parts[4].parse().ok()?;
    unix_from_civil(year, month, day, h, m, s)
}

fn is_weekday_short(s: &str) -> bool {
    matches!(s, "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun")
}

fn month_number(s: &str) -> Option<u32> {
    Some(match s {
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
        "Dec" => 12,
        _ => return None,
    })
}

fn parse_time_of_day(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((h, m, sec))
}

/// Civil date/time (UTC) to Unix seconds, validating every field.
/// A leap second (`:60`) is clamped to `:59` rather than rejected.
fn unix_from_civil(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if !(1900..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second.min(59) as i64)
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's civil-calendar algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((month + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_imf_fixdate() {
        // RFC 9110 example instant.
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").unwrap(),
            784_111_777
        );
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT").unwrap(), 0);
        assert_eq!(
            parse_http_date("Fri, 31 Dec 1999 23:59:60 GMT").unwrap(),
            946_684_799 // leap second clamped
        );
    }

    #[test]
    fn parses_obsolete_formats() {
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT").unwrap(),
            784_111_777
        );
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994").unwrap(),
            784_111_777
        );
    }

    #[test]
    fn rejects_invalid_dates() {
        for bad in [
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "Sun, 06 Foo 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
            "Sun, 29 Feb 1994 08:49:37 GMT", // 1994 not a leap year
            "06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 PST",
            "garbage",
            "",
        ] {
            assert!(parse_http_date(bad).is_err(), "accepted {bad:?}");
        }
        // 2000 is a leap year (divisible by 400).
        assert!(parse_http_date("Tue, 29 Feb 2000 00:00:00 GMT").is_ok());
    }

    #[test]
    fn format_roundtrips() {
        for secs in [0, 784_111_777, 946_684_800, 1_700_000_000, 4_102_444_800] {
            let text = format_http_date(secs);
            assert_eq!(parse_http_date(&text).unwrap(), secs, "{text}");
        }
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
    }

    #[test]
    fn parses_json_shapes() {
        let v = serde_json::json!({"unixtime": 1700000000});
        assert_eq!(parse_json_time(&v), Some(1_700_000_000.0));
        let v = serde_json::json!({"timestamp": 1700000000000i64});
        assert_eq!(parse_json_time(&v), Some(1_700_000_000.0));
        let v = serde_json::json!({"datetime": "2023-11-14T22:13:20.000+00:00"});
        assert_eq!(parse_json_time(&v), Some(1_700_000_000.0));
        let v = serde_json::json!({"utc_datetime": "2023-11-15T06:13:20+08:00"});
        assert_eq!(parse_json_time(&v), Some(1_700_000_000.0));
        let v = serde_json::json!({"dateTime": "2023-11-14T22:13:20Z"});
        assert_eq!(parse_json_time(&v), Some(1_700_000_000.0));
        assert_eq!(parse_json_time(&serde_json::json!({"nope": 1})), None);
        assert_eq!(parse_json_time(&serde_json::json!([1, 2])), None);
    }

    #[test]
    fn json_source_field_paths() {
        let v = serde_json::json!({"data": {"now": 1700000000}});
        let src = JsonTimeSource::new("https://example.com/t").with_field_path("data.now");
        let parsed = parse_json_time_source(&v, &src).unwrap();
        // Whole-second value centred, ±0.5 s granularity.
        assert_eq!(parsed.unix_secs, 1_700_000_000.5);
        assert_eq!(parsed.granularity_secs, 0.5);

        // Array index segment and optional $. prefix.
        let v = serde_json::json!({"items": [{"updated_at": "2023-11-14T22:13:20Z"}]});
        let src = JsonTimeSource::new("https://example.com/t")
            .with_field_path("$.items.0.updated_at")
            .with_format(JsonTimeFormat::Rfc3339);
        let parsed = parse_json_time_source(&v, &src).unwrap();
        assert_eq!(parsed.unix_secs, 1_700_000_000.5);
        assert_eq!(parsed.granularity_secs, 0.5);

        // Missing field is its own error, naming the path.
        let src = JsonTimeSource::new("https://example.com/t").with_field_path("data.missing");
        let err = parse_json_time_source(&v, &src).unwrap_err();
        assert!(err.to_string().contains("data.missing"), "{err}");

        // Malformed paths are config errors, not parse failures.
        for bad in ["", "a..b", ".a", "a.", "$."] {
            let src = JsonTimeSource::new("https://example.com/t").with_field_path(bad);
            let err = parse_json_time_source(&v, &src).unwrap_err();
            assert!(
                matches!(err, WnclError::InvalidConfig(_)),
                "{bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn json_source_formats() {
        let at = |value: serde_json::Value, format: JsonTimeFormat| {
            parse_json_time_value(&value, format)
        };
        // Unix seconds, fractional: no granularity claimed.
        let p = at(
            serde_json::json!(1700000000.25),
            JsonTimeFormat::UnixSeconds,
        )
        .unwrap();
        assert_eq!((p.unix_secs, p.granularity_secs), (1_700_000_000.25, 0.0));
        // Unix milliseconds, integer: centred at ±0.5 ms.
        let p = at(
            serde_json::json!(1700000000123i64),
            JsonTimeFormat::UnixMillis,
        )
        .unwrap();
        assert!((p.unix_secs - 1_700_000_000.123_5).abs() < 1e-6, "{p:?}");
        assert_eq!(p.granularity_secs, 0.0005);
        // Numeric strings work in both.
        assert!(at(serde_json::json!("1700000000"), JsonTimeFormat::UnixSeconds).is_ok());
        assert!(
            at(
                serde_json::json!("1700000000000"),
                JsonTimeFormat::UnixMillis
            )
            .is_ok()
        );
        // RFC 3339 with fraction: granularity follows the digits.
        let p = at(
            serde_json::json!("2023-11-14T22:13:20.123+00:00"),
            JsonTimeFormat::Rfc3339,
        )
        .unwrap();
        assert!((p.unix_secs - 1_700_000_000.123_5).abs() < 1e-6, "{p:?}");
        assert_eq!(p.granularity_secs, 0.0005);
        // Auto: magnitude picks millis, strings fall through to dates.
        let p = at(serde_json::json!(1700000000000i64), JsonTimeFormat::Auto).unwrap();
        assert_eq!(p.granularity_secs, 0.0005);
        let p = at(
            serde_json::json!("2023-11-14T22:13:20Z"),
            JsonTimeFormat::Auto,
        )
        .unwrap();
        assert_eq!(p.unix_secs, 1_700_000_000.5);
    }

    #[test]
    fn json_source_rejects_invalid_values() {
        let at = |value: serde_json::Value, format: JsonTimeFormat| {
            parse_json_time_value(&value, format)
        };
        // Seconds/milliseconds mix-ups land outside the plausible
        // clock range in both directions.
        assert!(
            at(
                serde_json::json!(1700000000000i64),
                JsonTimeFormat::UnixSeconds
            )
            .is_err()
        );
        assert!(at(serde_json::json!(1700000000), JsonTimeFormat::UnixMillis).is_err());
        // Wrong types and garbage.
        assert!(at(serde_json::json!("soon"), JsonTimeFormat::Auto).is_err());
        assert!(at(serde_json::json!(true), JsonTimeFormat::Auto).is_err());
        assert!(at(serde_json::json!(null), JsonTimeFormat::UnixSeconds).is_err());
        assert!(at(serde_json::json!({"t": 1}), JsonTimeFormat::Auto).is_err());
        assert!(at(serde_json::json!("inf"), JsonTimeFormat::UnixSeconds).is_err());
        assert!(at(serde_json::json!(-5), JsonTimeFormat::Auto).is_err());
        // Strict RFC 3339: naive and space-separated are rejected,
        // even though Auto's lenient fallback accepts naive-as-UTC.
        assert!(
            at(
                serde_json::json!("2023-11-14T22:13:20"),
                JsonTimeFormat::Rfc3339
            )
            .is_err()
        );
        assert!(
            at(
                serde_json::json!("2023-11-14 22:13:20Z"),
                JsonTimeFormat::Rfc3339
            )
            .is_err()
        );
        assert!(
            at(
                serde_json::json!("2023-11-14T22:13:20"),
                JsonTimeFormat::Auto
            )
            .is_ok()
        );
        // A number is not an RFC 3339 string.
        assert!(at(serde_json::json!(1700000000), JsonTimeFormat::Rfc3339).is_err());
    }

    #[test]
    fn iso8601_offsets_and_fraction() {
        assert_eq!(parse_iso8601("1970-01-01T08:00:00+08:00"), Some(0.0));
        assert_eq!(parse_iso8601("1970-01-01T00:00:00.500Z"), Some(0.5));
        assert_eq!(parse_iso8601("1970-01-01 00:00:00"), Some(0.0));
        assert_eq!(parse_iso8601("1970-13-01T00:00:00Z"), None);
        assert_eq!(parse_iso8601("not a date"), None);
    }

    #[test]
    fn median_and_spread() {
        let mk = |offset: f64| TimeSample {
            server_unix_secs: 0.0,
            offset_secs: offset,
            rtt: Duration::from_millis(100),
            uncertainty_secs: 0.55,
            source: "https://example.com/".into(),
        };
        let summary = summarise(vec![mk(0.1), mk(5.0), mk(0.2), mk(0.15), mk(-0.1)]);
        assert_eq!(summary.samples, 5);
        assert!((summary.offset_secs - 0.15).abs() < 1e-9);
        assert!((summary.spread_secs - 5.1).abs() < 1e-9);
        let even = summarise(vec![mk(0.0), mk(1.0)]);
        assert!((even.offset_secs - 0.5).abs() < 1e-9);
    }
}
