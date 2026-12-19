//! Database adapter: a hosted database's REST/Data API.
//!
//! This is **not a database wire protocol**: there is no PostgreSQL
//! or MySQL connection here, only the HTTPS REST surface a provider
//! exposes — PostgREST-style table endpoints
//! (`GET /rest/v1/{table}?select=...&col=eq.value`), as used by
//! Supabase and plain PostgREST deployments. Transactions, arbitrary
//! SQL, and providers without such an API are out of scope; what the
//! API can do is bounded by the provider's row-level security and
//! the key's role.
//!
//! Credentials come from the environment only: `WNCL_DB_API_KEY`
//! (sent as the `apikey` header) and optionally
//! `WNCL_DB_BEARER_TOKEN` (sent as `Authorization: Bearer ...`,
//! defaulting to the API key, which is the Supabase pattern; set it
//! separately for a user JWT). Neither appears in `Debug` output or
//! error messages.
//!
//! Safety rails: table and column names are restricted to plain
//! identifiers so they cannot break out of the URL path, filter
//! values are percent-encoded, limits are bounded, and unfiltered
//! update/delete are refused — pass an explicit filter (even a
//! tautology like `id=gt.0`) if touching every row is really meant.

use std::fmt;

use crate::adapter::{
    optional_token_from_env, percent_encode_query, provider_error, token_from_env,
    validate_endpoint,
};
use crate::client::{Method, WnclClient, WnclRequest};
use crate::error::WnclError;
use crate::proxy::redact_url;

/// Default environment variable holding the API key (`apikey` header).
pub const DB_API_KEY_ENV: &str = "WNCL_DB_API_KEY";
/// Optional environment variable holding a separate Bearer token.
pub const DB_BEARER_ENV: &str = "WNCL_DB_BEARER_TOKEN";

const MAX_LIMIT: u32 = 10_000;
const MAX_ROWS_PER_WRITE: usize = 1_000;

/// A table query: select list, filters, ordering, pagination.
/// Build with the chained methods, then hand to
/// [`DatabaseAdapter::select`] / [`DatabaseAdapter::select_with_count`].
#[derive(Debug, Clone)]
pub struct TableQuery {
    table: String,
    select: Option<String>,
    filters: Vec<(String, String)>,
    order: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
}

impl TableQuery {
    pub fn new(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            select: None,
            filters: Vec::new(),
            order: None,
            limit: None,
            offset: None,
        }
    }

    /// Column list, e.g. `"id,name"` or `"*"` (default: all columns).
    pub fn select(mut self, columns: impl Into<String>) -> Self {
        self.select = Some(columns.into());
        self
    }

    /// Raw PostgREST filter expression for a column, e.g.
    /// `filter("age", "gte.18")`. Prefer the typed helpers below;
    /// this is the escape hatch for operators they do not cover.
    /// Values containing commas need PostgREST quoting (`"a,b"`)
    /// because commas separate `in.(...)` items.
    pub fn filter(mut self, column: impl Into<String>, expr: impl Into<String>) -> Self {
        self.filters.push((column.into(), expr.into()));
        self
    }

    pub fn eq(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("eq.{value}"))
    }

    pub fn neq(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("neq.{value}"))
    }

    pub fn gt(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("gt.{value}"))
    }

    pub fn gte(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("gte.{value}"))
    }

    pub fn lt(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("lt.{value}"))
    }

    pub fn lte(self, column: &str, value: &str) -> Self {
        self.filter(column, format!("lte.{value}"))
    }

    /// SQL `LIKE` with `*` as the wildcard (PostgREST spelling).
    pub fn like(self, column: &str, pattern: &str) -> Self {
        self.filter(column, format!("like.{pattern}"))
    }

    pub fn ilike(self, column: &str, pattern: &str) -> Self {
        self.filter(column, format!("ilike.{pattern}"))
    }

    pub fn is_null(self, column: &str) -> Self {
        self.filter(column, "is.null")
    }

    pub fn in_list(self, column: &str, values: &[&str]) -> Self {
        self.filter(column, format!("in.({})", values.join(",")))
    }

    pub fn order_by(mut self, column: &str, ascending: bool) -> Self {
        self.order = Some(format!(
            "{}.{}",
            column,
            if ascending { "asc" } else { "desc" }
        ));
        self
    }

    /// Row cap, 1..=10000 (validated when the query is sent).
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }

    pub fn table(&self) -> &str {
        &self.table
    }

    fn validate(&self) -> Result<(), WnclError> {
        check_identifier(&self.table, "table")?;
        for (column, _) in &self.filters {
            check_identifier(column, "column")?;
        }
        if let Some(limit) = self.limit {
            if limit == 0 || limit > MAX_LIMIT {
                return Err(WnclError::InvalidConfig(format!(
                    "limit must be 1..={MAX_LIMIT}"
                )));
            }
        }
        Ok(())
    }

    /// Full request URL against a base endpoint. Exposed so callers
    /// and tests can inspect exactly what will be requested.
    pub fn build_url(&self, base: &str) -> Result<String, WnclError> {
        self.validate()?;
        let mut params: Vec<String> = Vec::new();
        if let Some(select) = &self.select {
            params.push(format!("select={}", percent_encode_query(select)));
        }
        for (column, expr) in &self.filters {
            params.push(format!("{column}={}", percent_encode_query(expr)));
        }
        if let Some(order) = &self.order {
            params.push(format!("order={}", percent_encode_query(order)));
        }
        if let Some(limit) = self.limit {
            params.push(format!("limit={limit}"));
        }
        if let Some(offset) = self.offset {
            params.push(format!("offset={offset}"));
        }
        Ok(join_url(base, &self.table, &params))
    }
}

/// Rows plus the total count when the provider reported one
/// (`Prefer: count=exact` + `Content-Range`).
#[derive(Debug, Clone)]
pub struct QueryResult {
    pub rows: Vec<serde_json::Value>,
    pub total: Option<u64>,
}

/// Database REST adapter over the shared [`WnclClient`].
#[derive(Clone)]
pub struct DatabaseAdapter {
    client: WnclClient,
    endpoint: String,
    api_key: String,
    bearer: String,
}

impl fmt::Debug for DatabaseAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseAdapter")
            .field("endpoint", &redact_url(&self.endpoint))
            .field("api_key", &"***")
            .field("bearer", &"***")
            .finish_non_exhaustive()
    }
}

impl DatabaseAdapter {
    /// Endpoint is the REST base (e.g.
    /// `https://<project>.supabase.co/rest/v1`); credentials from
    /// [`DB_API_KEY_ENV`] and optionally [`DB_BEARER_ENV`].
    pub fn from_env(client: WnclClient, endpoint: &str) -> Result<Self, WnclError> {
        Self::with_token_envs(client, endpoint, DB_API_KEY_ENV, DB_BEARER_ENV)
    }

    /// Same, with caller-chosen credential variable names.
    pub fn with_token_envs(
        client: WnclClient,
        endpoint: &str,
        api_key_env: &str,
        bearer_env: &str,
    ) -> Result<Self, WnclError> {
        let api_key = token_from_env(api_key_env)?;
        let bearer = optional_token_from_env(bearer_env)?.unwrap_or_else(|| api_key.clone());
        Ok(Self {
            client,
            endpoint: validate_endpoint(endpoint, "database")?,
            api_key,
            bearer,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn select(&self, query: &TableQuery) -> Result<Vec<serde_json::Value>, WnclError> {
        Ok(self.select_inner(query, false).await?.rows)
    }

    /// Select with an exact total count (`Prefer: count=exact`).
    pub async fn select_with_count(&self, query: &TableQuery) -> Result<QueryResult, WnclError> {
        self.select_inner(query, true).await
    }

    async fn select_inner(
        &self,
        query: &TableQuery,
        count: bool,
    ) -> Result<QueryResult, WnclError> {
        let url = query.build_url(&self.endpoint)?;
        let mut req = self.request(Method::Get, url);
        if count {
            req = req.header("prefer", "count=exact");
        }
        let resp = self.client.request(req).await?;
        if resp.status >= 400 {
            return Err(provider_error(resp.status, &resp.body));
        }
        let total = resp
            .header("content-range")
            .and_then(parse_content_range_total);
        Ok(QueryResult {
            rows: parse_rows(&resp.body)?,
            total,
        })
    }

    /// Insert one row object or an array of them. With
    /// `returning`, the inserted rows come back
    /// (`Prefer: return=representation`); without, the provider
    /// answers 201 with no body and the result is empty.
    pub async fn insert(
        &self,
        table: &str,
        rows: &serde_json::Value,
        returning: bool,
    ) -> Result<Vec<serde_json::Value>, WnclError> {
        self.write_rows(Method::Post, table, &[], rows, returning, None)
            .await
    }

    /// Insert-or-merge on conflict (`Prefer:
    /// resolution=merge-duplicates`, optional `on_conflict` columns).
    pub async fn upsert(
        &self,
        table: &str,
        rows: &serde_json::Value,
        on_conflict: Option<&str>,
        returning: bool,
    ) -> Result<Vec<serde_json::Value>, WnclError> {
        let mut params = Vec::new();
        if let Some(columns) = on_conflict {
            params.push(format!("on_conflict={}", percent_encode_query(columns)));
        }
        self.write_rows(
            Method::Post,
            table,
            &params,
            rows,
            returning,
            Some("resolution=merge-duplicates"),
        )
        .await
    }

    /// PATCH rows matching `filters` (column, expression) pairs —
    /// at least one filter is required.
    pub async fn update(
        &self,
        table: &str,
        filters: &[(&str, &str)],
        patch: &serde_json::Value,
        returning: bool,
    ) -> Result<Vec<serde_json::Value>, WnclError> {
        let params = filter_params(filters, "update")?;
        if !patch.is_object() {
            return Err(WnclError::InvalidConfig(
                "update patch must be a JSON object".into(),
            ));
        }
        self.write_rows(Method::Patch, table, &params, patch, returning, None)
            .await
    }

    /// DELETE rows matching `filters` — at least one filter is
    /// required, so a whole table cannot be emptied by accident.
    pub async fn delete(
        &self,
        table: &str,
        filters: &[(&str, &str)],
        returning: bool,
    ) -> Result<Vec<serde_json::Value>, WnclError> {
        check_identifier(table, "table")?;
        let params = filter_params(filters, "delete")?;
        let url = join_url(&self.endpoint, table, &params);
        let req = self
            .request(Method::Delete, url)
            .header("prefer", prefer_return(returning));
        let resp = self.client.request(req).await?;
        if resp.status >= 400 {
            return Err(provider_error(resp.status, &resp.body));
        }
        if resp.body.is_empty() {
            return Ok(Vec::new());
        }
        parse_rows(&resp.body)
    }

    async fn write_rows(
        &self,
        method: Method,
        table: &str,
        params: &[String],
        body: &serde_json::Value,
        returning: bool,
        extra_prefer: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, WnclError> {
        check_identifier(table, "table")?;
        check_write_body(body)?;
        let url = join_url(&self.endpoint, table, params);
        let mut prefer = prefer_return(returning).to_string();
        if let Some(extra) = extra_prefer {
            prefer = format!("{extra},{prefer}");
        }
        // POST/PATCH are never auto-retried by the client, so a
        // write cannot silently execute twice.
        let req = self
            .request(method, url)
            .header("prefer", prefer)
            .json(body);
        let resp = self.client.request(req).await?;
        if resp.status >= 400 {
            return Err(provider_error(resp.status, &resp.body));
        }
        if resp.body.is_empty() {
            return Ok(Vec::new());
        }
        parse_rows(&resp.body)
    }

    fn request(&self, method: Method, url: String) -> WnclRequest {
        WnclRequest::new(method, url)
            .header("apikey", self.api_key.clone())
            .header("authorization", format!("Bearer {}", self.bearer))
            .header("accept", "application/json")
    }
}

fn prefer_return(returning: bool) -> &'static str {
    if returning {
        "return=representation"
    } else {
        "return=minimal"
    }
}

fn join_url(base: &str, table: &str, params: &[String]) -> String {
    if params.is_empty() {
        format!("{base}/{table}")
    } else {
        format!("{base}/{table}?{}", params.join("&"))
    }
}

fn filter_params(filters: &[(&str, &str)], what: &str) -> Result<Vec<String>, WnclError> {
    if filters.is_empty() {
        return Err(WnclError::InvalidConfig(format!(
            "{what} requires at least one filter; refusing to touch every row"
        )));
    }
    let mut params = Vec::with_capacity(filters.len());
    for (column, expr) in filters {
        check_identifier(column, "column")?;
        params.push(format!("{column}={}", percent_encode_query(expr)));
    }
    Ok(params)
}

fn check_write_body(body: &serde_json::Value) -> Result<(), WnclError> {
    match body {
        serde_json::Value::Object(_) => Ok(()),
        serde_json::Value::Array(rows) => {
            if rows.is_empty() || rows.len() > MAX_ROWS_PER_WRITE {
                return Err(WnclError::InvalidConfig(format!(
                    "write batch must be 1..={MAX_ROWS_PER_WRITE} rows"
                )));
            }
            if rows.iter().any(|r| !r.is_object()) {
                return Err(WnclError::InvalidConfig(
                    "every row in a write batch must be a JSON object".into(),
                ));
            }
            Ok(())
        }
        _ => Err(WnclError::InvalidConfig(
            "write body must be a JSON object or array of objects".into(),
        )),
    }
}

/// Table/column names go into the URL path and query keys verbatim,
/// so restrict them to plain identifiers. Schema-qualified or
/// quoted names are a provider-side concern (search path / views).
fn check_identifier(name: &str, what: &str) -> Result<(), WnclError> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit());
    if valid {
        Ok(())
    } else {
        Err(WnclError::InvalidConfig(format!(
            "invalid {what} name {name:?}: plain [A-Za-z_][A-Za-z0-9_]* only"
        )))
    }
}

fn parse_rows(body: &[u8]) -> Result<Vec<serde_json::Value>, WnclError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| WnclError::Transport(format!("invalid JSON response: {e}")))?;
    match value {
        serde_json::Value::Array(rows) => Ok(rows),
        // A singular object (e.g. return=representation on some
        // deployments) is one row, not an error.
        serde_json::Value::Object(_) => Ok(vec![value]),
        _ => Err(WnclError::Transport(
            "database response was not a row array".into(),
        )),
    }
}

/// `Content-Range: 0-24/137` → `Some(137)`; `*/137` likewise;
/// `0-24/*` (count not computed) → `None`.
fn parse_content_range_total(value: &str) -> Option<u64> {
    value.rsplit('/').next()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_postgrest_url() {
        let query = TableQuery::new("notes")
            .select("id,title")
            .eq("owner", "maicy")
            .gte("created_at", "2026-01-01")
            .order_by("created_at", false)
            .limit(20)
            .offset(40);
        assert_eq!(
            query.build_url("https://db.example/rest/v1").unwrap(),
            "https://db.example/rest/v1/notes?select=id,title&owner=eq.maicy\
             &created_at=gte.2026-01-01&order=created_at.desc&limit=20&offset=40"
        );
    }

    #[test]
    fn filter_values_cannot_smuggle_parameters() {
        let query = TableQuery::new("notes").eq("title", "a&limit=1#x");
        let url = query.build_url("https://db.example/rest/v1").unwrap();
        assert!(url.contains("title=eq.a%26limit%3D1%23x"), "{url}");
    }

    #[test]
    fn rejects_bad_identifiers_and_limits() {
        assert!(
            TableQuery::new("notes;drop")
                .build_url("https://x")
                .is_err()
        );
        assert!(TableQuery::new("a/b").build_url("https://x").is_err());
        assert!(
            TableQuery::new("notes")
                .eq("a b", "1")
                .build_url("https://x")
                .is_err()
        );
        assert!(
            TableQuery::new("notes")
                .limit(0)
                .build_url("https://x")
                .is_err()
        );
        assert!(
            TableQuery::new("notes")
                .limit(100_000)
                .build_url("https://x")
                .is_err()
        );
    }

    #[test]
    fn unfiltered_writes_refused() {
        assert!(filter_params(&[], "delete").is_err());
        assert!(filter_params(&[("id", "eq.1")], "delete").is_ok());
    }

    #[test]
    fn content_range_totals() {
        assert_eq!(parse_content_range_total("0-24/137"), Some(137));
        assert_eq!(parse_content_range_total("*/0"), Some(0));
        assert_eq!(parse_content_range_total("0-24/*"), None);
        assert_eq!(parse_content_range_total("garbage"), None);
    }

    #[test]
    fn write_body_validation() {
        assert!(check_write_body(&serde_json::json!({"a": 1})).is_ok());
        assert!(check_write_body(&serde_json::json!([{"a": 1}, {"a": 2}])).is_ok());
        assert!(check_write_body(&serde_json::json!([])).is_err());
        assert!(check_write_body(&serde_json::json!([1, 2])).is_err());
        assert!(check_write_body(&serde_json::json!("text")).is_err());
    }
}
