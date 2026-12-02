//! Caching DNS forwarder library.
//!
//! The binary in `main.rs` is a thin wrapper around these modules.  Keeping
//! them in a library makes the parsers reachable from the `fuzz/` targets.

pub mod cache;
pub mod config;
pub mod control;
pub mod hosts;
pub mod rules;
pub mod server;
pub mod tls;
pub mod upstream;
