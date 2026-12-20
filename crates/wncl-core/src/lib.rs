//! WNCL core facade: one dependency for the whole compatibility
//! layer. Transport (`wncl-transport`) and application adapters
//! (`wncl-adapters`) are re-exported here so downstream code can
//! keep using `wncl_core::…` paths; depend on the sub-crates
//! directly when only one layer is needed.
//!
//! Applications call [`WnclClient`] and never see proxy addresses,
//! proxy credentials, or transport-library types. See the
//! repository README for the capability boundary.

pub use wncl_adapters::{
    ClockOffset, DatabaseAdapter, DnsQuestion, DnsRecord, DnsResponse, DohClient, DohQueryOptions,
    DohTransport, DownloadOptions, DownloadReport, EdnsInfo, GitAdapter, GitHubClient,
    JsonTimeFormat, JsonTimeSource, MailAdapter, MailMessage, MailReceipt, MultipartField,
    MultipartFile, ParsedJsonTime, QueryResult, RecordData, RecordType, TableQuery, TimeAdapter,
    TimeSample, UploadOptions, build_multipart_body, download_file, sha256_hex,
    upload_file_multipart, upload_multipart,
};
pub use wncl_transport::{client, config, diagnostics, error, proxy, retry, websocket};

pub use wncl_adapters::{
    ClockOffset, DatabaseAdapter, DnsQuestion, DnsRecord, DnsResponse, DohClient, DohQueryOptions,
    DohTransport, DownloadOptions, DownloadReport, EdnsInfo, GitAdapter, GitHubClient,
    JsonTimeFormat, JsonTimeSource, MailAdapter, MailMessage, MailReceipt, MultipartField,
    MultipartFile, ParsedJsonTime, QueryResult, RecordData, RecordType, TableQuery, TimeAdapter,
    TimeSample, UploadOptions, build_multipart_body, download_file, sha256_hex,
    upload_file_multipart, upload_multipart,
};
pub use wncl_transport::{
    CancelToken, Method, ReconnectPolicy, WnclClient, WnclConfig, WnclError, WnclRequest,
    WnclResponse, WnclStreamResponse, WnclWebSocket, WsClose, WsMessage, WsOptions,
};
