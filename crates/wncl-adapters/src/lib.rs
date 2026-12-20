//! WNCL application adapters: each turns an application need into
//! Web API calls over the shared [`wncl_transport::WnclClient`].
//! Adapters never create their own HTTP client or read proxy
//! configuration; see the repository README for the capability
//! boundary (what is equivalent, what is not, what is unsupported).

pub(crate) mod adapter;
pub mod database;
pub mod doh;
pub mod files;
pub mod git;
pub mod github;
pub mod mail;
pub mod time;

// Re-exported so adapter modules keep addressing transport types
// through `crate::` exactly as they did inside wncl-core.
#[cfg(test)]
pub(crate) use wncl_transport::config;
pub use wncl_transport::{WnclClient, WnclConfig, WnclError};
pub(crate) use wncl_transport::{client, error, proxy, retry};

pub use database::{DatabaseAdapter, QueryResult, TableQuery};
pub use doh::{
    DnsQuestion, DnsRecord, DnsResponse, DohClient, DohQueryOptions, DohTransport, EdnsInfo,
    RecordData, RecordType,
};
pub use files::{
    DownloadOptions, DownloadReport, MultipartField, MultipartFile, UploadOptions,
    build_multipart_body, download_file, sha256_hex, upload_file_multipart, upload_multipart,
};
pub use git::GitAdapter;
pub use github::GitHubClient;
pub use mail::{MailAdapter, MailMessage, MailReceipt};
pub use time::{
    ClockOffset, JsonTimeFormat, JsonTimeSource, ParsedJsonTime, TimeAdapter, TimeSample,
};
