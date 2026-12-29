//! Beam v2 protocol core.
//!
//! Designed for single-server, multi-identity (`name + key`) personal tunnels
//! over `TCP + TLS 1.3` with a configurable SNI (default `whatsapp.net`):
//! - No cover forwarding (unauthenticated or replayed connections close silently).
//! - No padding or protobuf overhead.
//! - Hybrid channels: interactive TCP/UDP/DNS share a control tunnel; bulk TCP
//!   streams promote to a separate connection once they cross [`BULK_THRESHOLD_BYTES`].
//! - Priority scheduling keeps UDP/control traffic ahead of bulk bytes.
//! - Adaptive keepalive balances responsiveness (active) and battery life (screen off).
//! - Default server egress stays fail-closed via [`crate::address::is_private_egress_ip`].

pub mod auth;
pub mod client;
pub mod direct;
pub mod frame;
pub mod keepalive;
pub mod link;
pub mod mux;
pub mod server;
pub(crate) mod socket_budget;
pub mod tls;

/// Current Beam v2 wire protocol version.
pub const PROTOCOL_VERSION: u8 = 3;

/// Default TLS SNI for Beam v2 connections (configurable per deployment/link).
pub const DEFAULT_SNI: &str = "whatsapp.net";

/// Default side-by-side test listener port while v1 stays on 443.
pub const DEFAULT_TEST_PORT: u16 = 8443;

/// Initial TCP stream threshold after which a flow promotes to a bulk connection.
pub const BULK_THRESHOLD_BYTES: usize = 256 * 1024;

/// Maximum payload bytes carried in a single [`frame::Frame`].
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024;

pub use frame::MAX_TLS_ALIGNED_STREAM_PAYLOAD;

/// Maximum number of configured identities per server.
pub const MAX_USERS: usize = 64;

/// Default replay-protection window in seconds.
pub const REPLAY_WINDOW_SECS: u64 = 60;

/// Maximum entries retained in the replay cache.
pub const MAX_REPLAY_ENTRIES: usize = 16_384;

/// Maximum lifetime for temporary verbose diagnostics (15 minutes).
pub const DEBUG_LOG_TTL_SECS: u64 = 15 * 60;

/// Pre-shared symmetric key length for each identity (bytes).
pub const AUTH_KEY_LEN: usize = 32;

/// Random nonce length carried in [`frame::AuthHello`] (bytes).
pub const NONCE_LEN: usize = 16;

/// HMAC-SHA256 tag length carried in [`frame::AuthHello`] (bytes).
pub const TAG_LEN: usize = 32;

/// Maximum UTF-8 byte length of an identity label.
pub const MAX_NAME_LEN: usize = 64;

/// Maximum UTF-8 byte length of a domain target name.
pub const MAX_TARGET_LEN: usize = 255;

#[cfg(test)]
mod tests {
    #[test]
    fn protocol_version_is_pinned() {
        assert_eq!(super::PROTOCOL_VERSION, 3);
    }
}
