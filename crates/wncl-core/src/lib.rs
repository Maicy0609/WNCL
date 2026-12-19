//! WNCL core: unified Web-only network client.
//!
//! Applications call [`WnclClient`] and never see proxy addresses,
//! proxy credentials, or transport-library types. See the repository
//! README for the capability boundary this crate implements.

pub mod client;
pub mod config;
pub(crate) mod connect;
pub mod diagnostics;
pub mod doh;
pub mod error;
pub mod files;
pub mod proxy;
pub mod retry;
pub mod websocket;

pub use client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse, WnclStreamResponse};
pub use config::WnclConfig;
pub use doh::{
    DnsQuestion, DnsRecord, DnsResponse, DohClient, DohTransport, RecordData, RecordType,
};
pub use error::WnclError;
pub use files::{
    DownloadOptions, DownloadReport, MultipartField, MultipartFile, UploadOptions,
    build_multipart_body, download_file, sha256_hex, upload_file_multipart, upload_multipart,
};
pub use websocket::{ReconnectPolicy, WnclWebSocket, WsClose, WsMessage, WsOptions};
