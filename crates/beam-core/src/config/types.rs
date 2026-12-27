//! Configuration value types.
//!
//! The raw types in this module mirror the TOML schema and are private to the
//! crate. Public types only exist after validation has succeeded.

use std::fmt;
use std::net::SocketAddr;

use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Validated beam configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// v1 listener configuration; `None` for a v2-only server.
    pub server: Option<ServerConfig>,
    /// The single v1 VLESS user; `None` for a v2-only server.
    pub user: Option<UserConfig>,
    /// v1 REALITY authentication material and cover destination; `None` for a v2-only server.
    pub reality: Option<RealityConfig>,
    /// Logging configuration.
    pub log: LogConfig,
    /// Resource limits and timeouts.
    pub limits: LimitsConfig,
    /// Optional side-by-side or v2-only Beam v2 listener configuration.
    pub v2: Option<V2Config>,
}

/// Listener configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Address the server binds and listens on.
    pub listen: SocketAddr,
    /// Whether outbound target dials may use loopback, private, link-local, or
    /// unspecified addresses. Defaults to false (fail-closed).
    pub allow_private_egress: bool,
}

/// The single configured VLESS user.
#[derive(Clone, PartialEq, Eq)]
pub struct UserConfig {
    /// User UUID. Redacted in `Debug` output.
    pub id: Uuid,
    /// VLESS flow.
    pub flow: Flow,
}

impl fmt::Debug for UserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserConfig")
            .field("id", &Redacted)
            .field("flow", &self.flow)
            .finish()
    }
}

/// Supported VLESS flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// XTLS Vision.
    XtlsRprxVision,
}

impl Flow {
    /// The value used on the wire and in the configuration file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XtlsRprxVision => "xtls-rprx-vision",
        }
    }
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// REALITY configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct RealityConfig {
    /// X25519 private key. Redacted in `Debug` output and zeroized on drop.
    pub private_key: Zeroizing<[u8; 32]>,
    /// Accepted short IDs as lowercase or uppercase hexadecimal strings.
    pub short_ids: Vec<String>,
    /// Accepted SNI values.
    pub server_names: Vec<String>,
    /// Cover destination.
    pub dest: HostPort,
}

impl fmt::Debug for RealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityConfig")
            .field("private_key", &Redacted)
            .field("short_ids", &RedactedList(self.short_ids.len()))
            .field("server_names", &self.server_names)
            .field("dest", &self.dest)
            .finish()
    }
}

/// A validated host and port pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    /// Host name or IP literal. IPv6 literals are stored without brackets.
    pub host: String,
    /// Port in the range `1..=65535`.
    pub port: u16,
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Logging configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Maximum log level.
    pub level: LogLevel,
}

/// Supported log levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Errors, warnings, and informational messages.
    Info,
    /// Debug diagnostics.
    Debug,
    /// Full trace diagnostics.
    Trace,
}

impl LogLevel {
    /// The value used in the configuration file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resource limits and timeouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Maximum concurrent connections.
    pub max_connections: u32,
    /// Maximum concurrent UDP destinations.
    pub max_udp_destinations: u32,
    /// Maximum pre-auth handshakes from one source address.
    pub max_preauth_per_ip: u32,
    /// Maximum process-wide XUDP sessions (active and retained).
    pub max_xudp_sessions: u32,
    /// Best-effort per-session XUDP UDP receive buffer request.
    pub xudp_recv_buffer_bytes: u32,
    /// Listener backlog passed to `listen(2)`.
    pub listen_backlog: u32,
    /// Graceful shutdown drain in milliseconds.
    pub shutdown_drain_ms: u64,
    /// Handshake timeout in milliseconds.
    pub handshake_timeout_ms: u64,
    /// Idle timeout in milliseconds.
    pub idle_timeout_ms: u64,
}

/// Optional side-by-side Beam v2 listener configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Config {
    /// Address the Beam v2 listener binds and listens on.
    pub listen: SocketAddr,
    /// TLS SNI hostname (defaults to `whatsapp.net`).
    pub sni: String,
    /// Replay-protection window in seconds (`1..=300`).
    pub replay_window_secs: u64,
    /// Whether outbound v2 TCP/UDP egress may use non-global addresses. Defaults to false.
    pub allow_private_egress: bool,
    /// Optional TLS certificate chain path; must be set together with `key_path`.
    pub cert_path: Option<String>,
    /// Optional TLS private key path; must be set together with `cert_path`.
    pub key_path: Option<String>,
    /// Configured v2 client identities (`name + key`).
    pub users: Vec<V2UserConfig>,
}

/// A single Beam v2 client identity (`name + key`).
#[derive(Clone, PartialEq, Eq)]
pub struct V2UserConfig {
    /// Unique human-readable identity label.
    pub name: String,
    /// Pre-shared 32-byte key. Redacted in `Debug` output and zeroized on drop.
    pub key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for V2UserConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V2UserConfig")
            .field("name", &self.name)
            .field("key", &Redacted)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawConfig {
    #[serde(default)]
    pub(crate) server: Option<RawServer>,
    #[serde(default)]
    pub(crate) user: Option<RawUser>,
    #[serde(default)]
    pub(crate) reality: Option<RawReality>,
    pub(crate) log: RawLog,
    pub(crate) limits: RawLimits,
    #[serde(default)]
    pub(crate) v2: Option<RawV2>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawV2 {
    pub(crate) listen: String,
    #[serde(default = "default_v2_sni")]
    pub(crate) sni: String,
    #[serde(default = "default_v2_replay_window_secs")]
    pub(crate) replay_window_secs: u64,
    #[serde(default)]
    pub(crate) allow_private_egress: bool,
    #[serde(default)]
    pub(crate) cert_path: Option<String>,
    #[serde(default)]
    pub(crate) key_path: Option<String>,
    #[serde(default)]
    pub(crate) users: Vec<RawV2User>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawV2User {
    pub(crate) name: String,
    #[serde(deserialize_with = "deserialize_secret")]
    pub(crate) key: Zeroizing<String>,
}

fn default_v2_sni() -> String {
    crate::v2::DEFAULT_SNI.to_owned()
}

fn default_v2_replay_window_secs() -> u64 {
    crate::v2::REPLAY_WINDOW_SECS
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawServer {
    pub(crate) listen: String,
    #[serde(default)]
    pub(crate) allow_private_egress: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawUser {
    pub(crate) id: String,
    pub(crate) flow: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawReality {
    #[serde(deserialize_with = "deserialize_secret")]
    pub(crate) private_key: Zeroizing<String>,
    pub(crate) short_ids: Vec<String>,
    pub(crate) server_names: Vec<String>,
    pub(crate) dest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLog {
    pub(crate) level: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawLimits {
    pub(crate) max_connections: u32,
    pub(crate) max_udp_destinations: u32,
    #[serde(default = "default_max_preauth_per_ip")]
    pub(crate) max_preauth_per_ip: u32,
    #[serde(default = "default_max_xudp_sessions")]
    pub(crate) max_xudp_sessions: u32,
    #[serde(default = "default_xudp_recv_buffer_bytes")]
    pub(crate) xudp_recv_buffer_bytes: u32,
    #[serde(default = "default_listen_backlog")]
    pub(crate) listen_backlog: u32,
    #[serde(default = "default_shutdown_drain_ms")]
    pub(crate) shutdown_drain_ms: u64,
    pub(crate) handshake_timeout_ms: u64,
    pub(crate) idle_timeout_ms: u64,
}

fn default_max_preauth_per_ip() -> u32 {
    128
}

fn default_max_xudp_sessions() -> u32 {
    256
}

fn default_xudp_recv_buffer_bytes() -> u32 {
    128 * 1024
}

fn default_listen_backlog() -> u32 {
    1024
}

fn default_shutdown_drain_ms() -> u64 {
    2_000
}

fn deserialize_secret<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

struct RedactedList(usize);

impl fmt::Debug for RedactedList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted; {} entries>", self.0)
    }
}
