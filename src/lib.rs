//! varco: a credential-gated layer-3 relay over pinned TLS on TCP or WebSocket.
pub mod core;
pub mod embed;
pub mod launch;
pub mod server;
pub use varco_core::{credential, proto, tls};
