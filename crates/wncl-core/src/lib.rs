//! WNCL core: unified Web-only network client.
//!
//! Applications call [`WnclClient`] and never see proxy addresses,
//! proxy credentials, or transport-library types. See the repository
//! README for the capability boundary this crate implements.

pub(crate) mod adapter;
pub mod client;
pub mod config;
pub(crate) mod connect;
pub mod database;
pub mod diagnostics;
pub mod doh;
pub mod error;
pub mod files;
pub mod git;
pub mod github;
pub mod mail;
pub mod proxy;
pub mod retry;
pub mod time;
pub mod websocket;

pub use client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse, WnclStreamResponse};
pub use config::WnclConfig;
pub use database::{DatabaseAdapter, QueryResult, TableQuery};
pub use doh::{
    DnsQuestion, DnsRecord, DnsResponse, DohClient, DohTransport, RecordData, RecordType,
};
pub use error::WnclError;
pub use files::{
    DownloadOptions, DownloadReport, MultipartField, MultipartFile, UploadOptions,
    build_multipart_body, download_file, sha256_hex, upload_file_multipart, upload_multipart,
};
pub use git::GitAdapter;
pub use github::GitHubClient;
pub use mail::{MailAdapter, MailMessage, MailReceipt};
pub use time::{ClockOffset, TimeAdapter, TimeSample};
pub use websocket::{ReconnectPolicy, WnclWebSocket, WsClose, WsMessage, WsOptions};
