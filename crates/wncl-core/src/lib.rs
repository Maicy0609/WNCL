//! WNCL core: unified Web-only network client.
//!
//! Applications call [`WnclClient`] and never see proxy addresses,
//! proxy credentials, or transport-library types. See the repository
//! README for the capability boundary this crate implements.

pub mod client;
pub mod config;
pub(crate) mod connect;
pub mod diagnostics;
pub mod error;
pub mod git;
pub mod github;
pub mod proxy;
pub mod retry;
pub(crate) mod websocket;

pub use client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse, WnclStreamResponse};
pub use config::WnclConfig;
pub use error::WnclError;
pub use git::GitAdapter;
pub use github::GitHubClient;
