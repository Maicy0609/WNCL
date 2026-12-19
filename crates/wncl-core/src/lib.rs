//! WNCL core: unified Web-only network client.
//!
//! Applications call [`WnclClient`] and never see proxy addresses,
//! proxy credentials, or transport-library types. See the repository
//! README for the capability boundary this crate implements.

pub mod client;
pub mod config;
pub mod diagnostics;
pub mod error;
pub mod proxy;
pub mod retry;

pub use client::{WnclClient, WnclResponse};
pub use config::WnclConfig;
pub use error::WnclError;
