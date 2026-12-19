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
pub mod error;
pub mod mail;
pub mod proxy;
pub mod retry;
pub mod time;
pub(crate) mod websocket;

pub use client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse, WnclStreamResponse};
pub use config::WnclConfig;
pub use database::{DatabaseAdapter, QueryResult, TableQuery};
pub use error::WnclError;
pub use mail::{MailAdapter, MailMessage, MailReceipt};
pub use time::{ClockOffset, TimeAdapter, TimeSample};
