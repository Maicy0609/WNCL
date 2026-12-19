//! WNCL transport layer: the unified Web-only client, proxy and
//! CONNECT handling, WSS, and network diagnostics.
//!
//! Applications normally depend on `wncl-core` (the facade) or on
//! this crate directly when they only need transport. Proxy
//! addresses, credentials, and transport-library types never leak
//! through the public API.

pub mod client;
pub mod config;
pub(crate) mod connect;
pub mod diagnostics;
pub mod error;
pub mod proxy;
pub mod retry;
pub mod websocket;

pub use client::{CancelToken, Method, WnclClient, WnclRequest, WnclResponse, WnclStreamResponse};
pub use config::WnclConfig;
pub use error::WnclError;
pub use websocket::{ReconnectPolicy, WnclWebSocket, WsClose, WsMessage, WsOptions};
