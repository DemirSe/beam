//! Configuration loading and validation.
//!
//! Parsing is split into two stages: TOML is deserialized into private raw
//! types, then every value is validated before the public [`Config`] is
//! constructed. Errors never include secret values.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::types::{
    Config, Flow, HostPort, LimitsConfig, LogConfig, LogLevel, RawConfig, RawLimits, RealityConfig,
    ServerConfig, UserConfig,
};

/// Maximum config file size read by [`Config::from_path`]: 256 KiB, matching `crate::bounded_read`.
/// Real configs are far below it.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

/// Conservative ceiling for the maximum possible XUDP receive buffers. Linux
/// doubles the requested SO_RCVBUF, so the estimate is sessions × requested ×
/// 2. Production 1024 × 128 KiB uses 256 MiB; configs that cannot fit this
/// budget are rejected instead of passing --check and later OOMing.
const MAX_XUDP_SOCKET_BUDGET: u64 = 512 * 1024 * 1024;

/// Conservative estimate for one `HashSet<SocketAddr>` entry: the address,
/// hash-table control bytes, bucket and allocator overhead. It is an estimate,
/// not a measured resident size.
const PACKETADDR_DESTINATION_ENTRY_BYTES: u64 = 128;

/// Worst-case memory for every destination table in the legacy UDP pool.
/// The pool has `max_xudp_sessions` streams, each with at most
/// `max_udp_destinations` entries.
const MAX_PACKETADDR_TABLE_BUDGET: u64 = 512 * 1024 * 1024;

/// Combined ceiling for the XUDP socket buffers and the packetaddr tables.
/// Each component has its own 512 MiB cap above, so without this bound an
/// accepted config can reserve 1 GiB. 640 MiB keeps the documented
/// `max_udp_destinations = 16384` and `tests/stress/config_matrix.py`
/// `packetaddr-budget` cases valid. Like the two caps, it is an estimate,
/// not a measured resident size.
const MAX_COMBINED_UDP_MEMORY_BUDGET: u64 = 640 * 1024 * 1024;

/// Errors produced while loading a configuration file.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("failed to read configuration file `{path}`: {source}")]
    Read {
        /// Path that could not be read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file was not valid TOML or did not match the schema.
    ///
    /// Only a location and a generic schema message are kept. The parser's
    /// rendered message is intentionally discarded because type errors can
    /// include the offending value, and source lines can contain secrets.
    #[error("invalid TOML configuration: {message}")]
    Toml {
        /// Sanitized parser location/message.
        message: String,
    },
    /// The file was valid TOML but failed semantic validation.
    #[error("invalid configuration: {0}")]
    Validation(#[from] ValidationError),
}

/// Semantic validation failures.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    /// `server.listen` is not a socket address.
    #[error("server.listen must be an IP socket address written as `IP:PORT`")]
    Listen,
    /// `user.id` is not a UUID.
    #[error("user.id must be a valid UUID")]
    UserId,
    /// `user.flow` is not supported.
    #[error("user.flow must be `xtls-rprx-vision`")]
    Flow,
    /// `reality.private_key` is not a 32-byte base64url key.
    #[error("reality.private_key must be 32 bytes encoded as unpadded base64url")]
    PrivateKey,
    /// No short IDs were configured.
    #[error("reality.short_ids must not be empty")]
    ShortIdsEmpty,
    /// A `reality.short_ids` entry is malformed.
    #[error("reality.short_ids[{index}] must be an even number of 2 to 16 hexadecimal characters")]
    ShortId {
        /// Zero-based position of the invalid entry.
        index: usize,
    },
    /// No server names were configured.
    #[error("reality.server_names must not be empty")]
    ServerNamesEmpty,
    /// A `reality.server_names` entry is not a plausible DNS name.
    #[error("reality.server_names[{index}] is not a plausible DNS name")]
    ServerName {
        /// Zero-based position of the invalid entry.
        index: usize,
    },
    /// `reality.dest` is not a usable `host:port` pair.
    #[error(
        "reality.dest must be host:port with a valid DNS name or IP literal and port 1..=65535 (IPv6 literals must use brackets, and brackets are reserved for IPv6)"
    )]
    Dest,
    /// `log.level` is unknown.
    #[error("log.level must be one of: error, warn, info, debug, trace")]
    LogLevel,
    /// A limit or timeout is zero.
    #[error("limits.{name} must be greater than zero")]
    ZeroLimit {
        /// Name of the invalid field.
        name: &'static str,
    },
    /// A limit is outside its supported range.
    #[error("limits.{name} must be at most {max}")]
    LimitTooLarge {
        /// Name of the invalid field.
        name: &'static str,
        /// Largest supported value.
        max: u32,
    },
    /// A limit is below its supported minimum.
    #[error("limits.{name} must be between {min} and {max}")]
    LimitOutOfRange {
        /// Name of the invalid field.
        name: &'static str,
        /// Smallest supported value.
        min: u32,
        /// Largest supported value.
        max: u32,
    },
    /// The configured TCP/UDP limits need more descriptors than the service
    /// file limit can safely provide.
    #[error(
        "configured connection limits need about {estimated} file descriptors, above the safe limit {limit}"
    )]
    FdBudget {
        /// Conservative descriptor estimate.
        estimated: u64,
        /// Safe descriptor budget after headroom.
        limit: u64,
    },

    /// The maximum XUDP socket buffers cannot fit the host memory budget.
    #[error(
        "limits.max_xudp_sessions * limits.xudp_recv_buffer_bytes needs about {bytes} bytes, above the {max}-byte budget"
    )]
    XudpBufferBudget {
        /// Estimated kernel buffer bytes, including the kernel's SO_RCVBUF
        /// doubling.
        bytes: u64,
        /// Supported budget.
        max: u64,
    },

    /// The aggregate packetaddr destination tables cannot fit the memory budget.
    #[error(
        "limits.max_udp_destinations * limits.max_xudp_sessions needs about {bytes} bytes for {entries} packetaddr destinations, above the {max}-byte budget"
    )]
    PacketaddrTableBudget {
        /// Product of the two configured limits.
        entries: u64,
        /// Estimated table bytes at `PACKETADDR_DESTINATION_ENTRY_BYTES` per entry.
        bytes: u64,
        /// Supported budget.
        max: u64,
    },

    /// The XUDP socket buffers and packetaddr tables together exceed the budget.
    #[error(
        "limits.max_xudp_sessions * limits.xudp_recv_buffer_bytes and limits.max_udp_destinations * limits.max_xudp_sessions need about {bytes} bytes together ({xudp_bytes} + {packetaddr_bytes}), above the {max}-byte combined budget"
    )]
    CombinedUdpBudget {
        /// Estimated XUDP kernel buffer bytes.
        xudp_bytes: u64,
        /// Estimated packetaddr table bytes.
        packetaddr_bytes: u64,
        /// Sum of the two estimates.
        bytes: u64,
        /// Supported combined budget.
        max: u64,
    },
}

impl Config {
    /// Checks derived descriptor demand against the service's soft limit.
    ///
    /// The estimate is intentionally conservative: a Vision Direct relay can
    /// own several duplicated descriptors, XUDP keeps a socket per active
    /// session, and a legacy/packetaddr UDP stream keeps one or two relay
    /// sockets (`beam::legacy_udp_stream_limit` sizes that pool from
    /// `max_xudp_sessions`). This catches configurations that pass scalar
    /// validation but would hit EMFILE under the service's `LimitNOFILE`.
    pub fn validate_fd_budget(&self, fd_limit: u64) -> Result<(), ValidationError> {
        let estimated = u64::from(self.limits.max_connections)
            .saturating_mul(12)
            // XUDP session sockets.
            .saturating_add(u64::from(self.limits.max_xudp_sessions).saturating_mul(2))
            // Legacy/packetaddr relay sockets: the pool holds
            // `max_xudp_sessions` streams, and packetaddr binds one socket per
            // address family.
            .saturating_add(u64::from(self.limits.max_xudp_sessions).saturating_mul(2))
            .saturating_add(128);
        let safe = fd_limit.saturating_sub(fd_limit / 4).max(1);
        if estimated > safe {
            return Err(ValidationError::FdBudget {
                estimated,
                limit: safe,
            });
        }
        Ok(())
    }

    /// Parse and validate a configuration from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(input).map_err(|error| ConfigError::Toml {
            message: sanitized_toml_error(&error, input),
        })?;
        Self::try_from(raw).map_err(ConfigError::Validation)
    }

    /// Read, parse, and validate a configuration file synchronously.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = crate::bounded_read::read_bounded_text(
            path,
            MAX_CONFIG_BYTES,
            "config file is larger than the 256 KiB bound",
        )
        .map_err(|source| ConfigError::Read {
            path: format_path(path),
            source,
        })?;
        let contents = Zeroizing::new(contents);
        Self::from_toml_str(contents.as_str())
    }
}

/// Formats a filesystem path for diagnostics with an injective escape so that
/// non-UTF-8 Unix paths (escaped as `\xNN`), control characters (`\n`, `\r`,
/// `\t`, `\u{...}`), and literal backslashes (`\\`) never collide or inject
/// terminal/log control sequences.
#[must_use]
pub fn format_path(path: &Path) -> String {
    fn push_escaped_str(out: &mut String, text: &str) {
        for ch in text.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{{{:x}}}", c as u32);
                }
                other => out.push(other),
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;

        let bytes = path.as_os_str().as_bytes();
        let mut out = String::with_capacity(bytes.len());
        for chunk in bytes.utf8_chunks() {
            push_escaped_str(&mut out, chunk.valid());
            for &byte in chunk.invalid() {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
        out
    }

    #[cfg(not(unix))]
    {
        let display = path.display().to_string();
        let mut out = String::with_capacity(display.len());
        push_escaped_str(&mut out, &display);
        out
    }
}

impl FromStr for Config {
    type Err = ConfigError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::from_toml_str(input)
    }
}

/// Returns a sanitized TOML error message without copying user values.
///
/// `toml::de::Error::message()` is not safe to print in general: type
/// mismatches render the offending value (for example a secret pasted into a
/// numeric field). The span gives operators enough information to find a typo
/// without copying source text into logs, and a missing required root section
/// is matched against a fixed schema allowlist so only static section names
/// are ever reported.
fn sanitized_toml_error(error: &toml::de::Error, input: &str) -> String {
    const ROOT_SECTIONS: [&str; 5] = ["server", "user", "reality", "log", "limits"];

    let missing_section = error
        .message()
        .strip_prefix("missing field `")
        .and_then(|rest| rest.strip_suffix('`'))
        .and_then(|name| {
            ROOT_SECTIONS
                .iter()
                .copied()
                .find(|section| *section == name)
        });

    let Some(span) = error.span() else {
        return match missing_section {
            Some(section) => format!("TOML schema error: missing required section `[{section}]`"),
            None => "TOML syntax or schema error".to_owned(),
        };
    };
    let offset = span.start.min(input.len());
    let prefix = &input[..offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix
        .rsplit_once('\n')
        .map_or(offset, |(_, tail)| tail.len())
        + 1;
    match missing_section {
        Some(section) => {
            format!(
                "TOML schema error: missing required section `[{section}]` at line {line}, column {column}"
            )
        }
        None => format!("TOML syntax or schema error at line {line}, column {column}"),
    }
}

impl TryFrom<RawConfig> for Config {
    type Error = ValidationError;

    fn try_from(raw: RawConfig) -> Result<Self, Self::Error> {
        let RawConfig {
            server,
            user,
            reality,
            log,
            limits,
        } = raw;

        let listen: SocketAddr = server.listen.parse().map_err(|_| ValidationError::Listen)?;
        if listen.port() == 0 {
            return Err(ValidationError::Listen);
        }
        let id = Uuid::parse_str(&user.id).map_err(|_| ValidationError::UserId)?;
        let flow = parse_flow(&user.flow)?;
        let private_key = decode_private_key(reality.private_key.as_str())?;
        let short_ids = validate_short_ids(reality.short_ids)?;
        let server_names = validate_server_names(reality.server_names)?;
        let dest = parse_dest(&reality.dest)?;
        let level = parse_log_level(&log.level)?;
        let limits = validate_limits(limits)?;

        Ok(Self {
            server: ServerConfig { listen },
            user: UserConfig { id, flow },
            reality: RealityConfig {
                private_key,
                short_ids,
                server_names,
                dest,
            },
            log: LogConfig { level },
            limits,
        })
    }
}

fn parse_flow(value: &str) -> Result<Flow, ValidationError> {
    match value {
        "xtls-rprx-vision" => Ok(Flow::XtlsRprxVision),
        _ => Err(ValidationError::Flow),
    }
}

fn decode_private_key(encoded: &str) -> Result<Zeroizing<[u8; 32]>, ValidationError> {
    if encoded.contains('=') {
        return Err(ValidationError::PrivateKey);
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ValidationError::PrivateKey)?;
    let decoded = Zeroizing::new(decoded);
    let key: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| ValidationError::PrivateKey)?;

    Ok(Zeroizing::new(key))
}

fn validate_short_ids(short_ids: Vec<String>) -> Result<Vec<String>, ValidationError> {
    if short_ids.is_empty() {
        return Err(ValidationError::ShortIdsEmpty);
    }

    for (index, short_id) in short_ids.iter().enumerate() {
        let length_ok = (2..=16).contains(&short_id.len()) && short_id.len().is_multiple_of(2);
        let hex_ok = short_id.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !length_ok || !hex_ok {
            return Err(ValidationError::ShortId { index });
        }
    }

    Ok(short_ids)
}

fn validate_server_names(server_names: Vec<String>) -> Result<Vec<String>, ValidationError> {
    if server_names.is_empty() {
        return Err(ValidationError::ServerNamesEmpty);
    }

    for (index, name) in server_names.iter().enumerate() {
        if !is_plausible_dns_name(name) {
            return Err(ValidationError::ServerName { index });
        }
    }

    Ok(server_names)
}

/// Returns true when `name` is a plausible ASCII DNS name.
///
/// This is the rule `reality.server_names` uses. `beam generate` applies it to
/// `--sni`, so a generated fragment never carries a name that `--check` rejects.
/// IP literals are rejected because TLS SNI only permits DNS hostnames (RFC 6066).
pub fn is_plausible_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_DNS_NAME_LEN || name.parse::<std::net::IpAddr>().is_ok()
    {
        return false;
    }

    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_DNS_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// Returns true when `name` consists solely of legacy numeric IPv4 parts
/// separated by dots (decimal, octal, or `0x`/`0X` hexadecimal such as
/// `999.0.0.1`, `127.1`, `0177.0.0.1`, `0x7f.0.0.1`, or `0x7f000001`).
///
/// `std::net::Ipv4Addr` accepts only canonical dotted-decimal addresses, while
/// `getaddrinfo`/`inet_aton` can interpret shorthand or hexadecimal forms as
/// numeric IPv4 literals. Rejecting them here keeps `reality.dest` aligned
/// with canonical IPv4 syntax and avoids accepting mistyped numeric addresses.
pub(crate) fn looks_like_legacy_numeric_ipv4(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|label| {
            if let Some(hex) = label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
            {
                !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            } else {
                !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit())
            }
        })
}

fn parse_dest(value: &str) -> Result<HostPort, ValidationError> {
    let (host, port, bracketed) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or(ValidationError::Dest)?;
        let port = rest.strip_prefix(':').ok_or(ValidationError::Dest)?;
        (host, port, true)
    } else {
        let (host, port) = value.rsplit_once(':').ok_or(ValidationError::Dest)?;
        if host.contains(':') {
            return Err(ValidationError::Dest);
        }
        (host, port, false)
    };

    if host.is_empty()
        || host
            .chars()
            .any(|character| character.is_ascii_whitespace() || character.is_ascii_control())
    {
        return Err(ValidationError::Dest);
    }

    if bracketed {
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ValidationError::Dest);
        }
    } else if host.parse::<std::net::Ipv4Addr>().is_err() {
        let dns_name = host.strip_suffix('.').unwrap_or(host);
        if looks_like_legacy_numeric_ipv4(dns_name) || !is_plausible_dns_name(dns_name) {
            return Err(ValidationError::Dest);
        }
    }

    let port: u16 = port.parse().map_err(|_| ValidationError::Dest)?;
    if port == 0 {
        return Err(ValidationError::Dest);
    }

    Ok(HostPort {
        host: host.to_owned(),
        port,
    })
}

fn parse_log_level(value: &str) -> Result<LogLevel, ValidationError> {
    match value {
        "error" => Ok(LogLevel::Error),
        "warn" => Ok(LogLevel::Warn),
        "info" => Ok(LogLevel::Info),
        "debug" => Ok(LogLevel::Debug),
        "trace" => Ok(LogLevel::Trace),
        _ => Err(ValidationError::LogLevel),
    }
}

fn validate_limits(raw: RawLimits) -> Result<LimitsConfig, ValidationError> {
    if raw.max_connections == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "max_connections",
        });
    }
    if raw.max_connections > 65_536 {
        return Err(ValidationError::LimitTooLarge {
            name: "max_connections",
            max: 65_536,
        });
    }
    if raw.max_udp_destinations == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "max_udp_destinations",
        });
    }
    if raw.max_udp_destinations > 65_536 {
        return Err(ValidationError::LimitTooLarge {
            name: "max_udp_destinations",
            max: 65_536,
        });
    }
    if raw.max_preauth_per_ip == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "max_preauth_per_ip",
        });
    }
    if raw.max_preauth_per_ip > 65_536 {
        return Err(ValidationError::LimitTooLarge {
            name: "max_preauth_per_ip",
            max: 65_536,
        });
    }
    if raw.max_xudp_sessions == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "max_xudp_sessions",
        });
    }
    if raw.max_xudp_sessions > 65_536 {
        return Err(ValidationError::LimitTooLarge {
            name: "max_xudp_sessions",
            max: 65_536,
        });
    }
    if !(16 * 1024..=4 * 1024 * 1024).contains(&raw.xudp_recv_buffer_bytes) {
        return Err(ValidationError::LimitOutOfRange {
            name: "xudp_recv_buffer_bytes",
            min: 16 * 1024,
            max: 4 * 1024 * 1024,
        });
    }
    let xudp_socket_budget = u64::from(raw.max_xudp_sessions)
        .saturating_mul(u64::from(raw.xudp_recv_buffer_bytes))
        .saturating_mul(2);
    if xudp_socket_budget > MAX_XUDP_SOCKET_BUDGET {
        return Err(ValidationError::XudpBufferBudget {
            bytes: xudp_socket_budget,
            max: MAX_XUDP_SOCKET_BUDGET,
        });
    }
    let packetaddr_entries =
        u64::from(raw.max_udp_destinations).saturating_mul(u64::from(raw.max_xudp_sessions));
    let packetaddr_table_bytes =
        packetaddr_entries.saturating_mul(PACKETADDR_DESTINATION_ENTRY_BYTES);
    if packetaddr_table_bytes > MAX_PACKETADDR_TABLE_BUDGET {
        return Err(ValidationError::PacketaddrTableBudget {
            entries: packetaddr_entries,
            bytes: packetaddr_table_bytes,
            max: MAX_PACKETADDR_TABLE_BUDGET,
        });
    }
    // Both components pass on their own; the sum is what an accepted config
    // can reserve, so it needs its own bound.
    let combined_udp_budget = xudp_socket_budget.saturating_add(packetaddr_table_bytes);
    if combined_udp_budget > MAX_COMBINED_UDP_MEMORY_BUDGET {
        return Err(ValidationError::CombinedUdpBudget {
            xudp_bytes: xudp_socket_budget,
            packetaddr_bytes: packetaddr_table_bytes,
            bytes: combined_udp_budget,
            max: MAX_COMBINED_UDP_MEMORY_BUDGET,
        });
    }
    if raw.listen_backlog == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "listen_backlog",
        });
    }
    if raw.listen_backlog > u32::from(u16::MAX) {
        return Err(ValidationError::LimitTooLarge {
            name: "listen_backlog",
            max: u32::from(u16::MAX),
        });
    }
    if raw.shutdown_drain_ms == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "shutdown_drain_ms",
        });
    }
    // Cap at 10 s so a drain still leaves margin under the unit's
    // `TimeoutStopSec=20s` (`deploy/beam.service`) after the ~3 s runtime
    // shutdown backstop. Default stays 2000 ms (`default_shutdown_drain_ms`).
    if raw.shutdown_drain_ms > 10_000 {
        return Err(ValidationError::LimitTooLarge {
            name: "shutdown_drain_ms",
            max: 10_000,
        });
    }
    // A timeout above one day can only be an operator typo. Reject it here so
    // `--check` and startup agree, instead of letting a derived UDP
    // constructor fail later or letting a relay live forever.
    const MAX_TIMEOUT_MS: u32 = 86_400_000;
    // A sub-100 ms handshake or sub-second idle value is always an operator
    // mistake on a real network; accepting it makes --check report a healthy
    // configuration that fails every useful connection at runtime.
    const MIN_HANDSHAKE_TIMEOUT_MS: u64 = 100;
    const MIN_IDLE_TIMEOUT_MS: u64 = 1_000;
    if raw.handshake_timeout_ms == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "handshake_timeout_ms",
        });
    }
    if raw.handshake_timeout_ms < MIN_HANDSHAKE_TIMEOUT_MS {
        return Err(ValidationError::LimitOutOfRange {
            name: "handshake_timeout_ms",
            min: MIN_HANDSHAKE_TIMEOUT_MS as u32,
            max: MAX_TIMEOUT_MS,
        });
    }
    if raw.handshake_timeout_ms > u64::from(MAX_TIMEOUT_MS) {
        return Err(ValidationError::LimitTooLarge {
            name: "handshake_timeout_ms",
            max: MAX_TIMEOUT_MS,
        });
    }
    if raw.idle_timeout_ms == 0 {
        return Err(ValidationError::ZeroLimit {
            name: "idle_timeout_ms",
        });
    }
    if raw.idle_timeout_ms < MIN_IDLE_TIMEOUT_MS {
        return Err(ValidationError::LimitOutOfRange {
            name: "idle_timeout_ms",
            min: MIN_IDLE_TIMEOUT_MS as u32,
            max: MAX_TIMEOUT_MS,
        });
    }
    if raw.idle_timeout_ms > u64::from(MAX_TIMEOUT_MS) {
        return Err(ValidationError::LimitTooLarge {
            name: "idle_timeout_ms",
            max: MAX_TIMEOUT_MS,
        });
    }

    // Resume orphan grace is always `5..=120` s (the 60 s default always
    // passes, so stock configs stay valid). The session cap is bounded only
    // when resume is enabled: the 64 default must not reject small stock
    // configs (`max_connections = 64` allows only 16 resumable sessions).
    if !(5..=120).contains(&raw.resume_orphan_grace_secs) {
        return Err(ValidationError::LimitOutOfRange {
            name: "resume_orphan_grace_secs",
            min: 5,
            max: 120,
        });
    }
    if raw.enable_resume {
        if raw.max_resumable_sessions == 0 {
            return Err(ValidationError::ZeroLimit {
                name: "max_resumable_sessions",
            });
        }
        let max_resumable_allowed = (raw.max_connections as usize / 4).max(1);
        if raw.max_resumable_sessions > max_resumable_allowed {
            return Err(ValidationError::LimitTooLarge {
                name: "max_resumable_sessions",
                max: u32::try_from(max_resumable_allowed).unwrap_or(u32::MAX),
            });
        }
    }

    Ok(LimitsConfig {
        max_connections: raw.max_connections,
        max_udp_destinations: raw.max_udp_destinations,
        max_preauth_per_ip: raw.max_preauth_per_ip,
        max_xudp_sessions: raw.max_xudp_sessions,
        xudp_recv_buffer_bytes: raw.xudp_recv_buffer_bytes,
        listen_backlog: raw.listen_backlog,
        shutdown_drain_ms: raw.shutdown_drain_ms,
        handshake_timeout_ms: raw.handshake_timeout_ms,
        idle_timeout_ms: raw.idle_timeout_ms,
        enable_resume: raw.enable_resume,
        max_resumable_sessions: raw.max_resumable_sessions,
        resume_orphan_grace_secs: raw.resume_orphan_grace_secs,
    })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    fn private_key() -> String {
        URL_SAFE_NO_PAD.encode([0x5a_u8; 32])
    }

    fn config_toml(private_key: &str) -> String {
        format!(
            r#"
[server]
listen = "127.0.0.1:443"

[user]
id = "00000000-0000-0000-0000-000000000000"
flow = "xtls-rprx-vision"

[reality]
private_key = "{private_key}"
short_ids = ["0123456789abcdef"]
server_names = ["whatsapp.net"]
dest = "whatsapp.net:443"

[log]
level = "warn"

[limits]
max_connections = 1024
max_udp_destinations = 2048
max_preauth_per_ip = 128
max_xudp_sessions = 256
listen_backlog = 1024
shutdown_drain_ms = 2000
handshake_timeout_ms = 60000
idle_timeout_ms = 300000
"#
        )
    }

    fn valid_config() -> Config {
        Config::from_toml_str(&config_toml(&private_key())).expect("test config must be valid")
    }

    #[test]
    fn parses_valid_config() {
        let config = valid_config();

        assert_eq!(config.server.listen, "127.0.0.1:443".parse().unwrap());
        assert_eq!(config.user.id, Uuid::nil());
        assert_eq!(config.user.flow, Flow::XtlsRprxVision);
        assert_eq!(&*config.reality.private_key, &[0x5a_u8; 32]);
        assert_eq!(config.reality.short_ids, vec!["0123456789abcdef"]);
        assert_eq!(config.reality.server_names, vec!["whatsapp.net"]);
        assert_eq!(config.reality.dest.host, "whatsapp.net");
        assert_eq!(config.reality.dest.port, 443);
        assert_eq!(config.log.level, LogLevel::Warn);
        assert_eq!(config.limits.max_connections, 1024);
        assert_eq!(config.limits.max_udp_destinations, 2048);
        assert_eq!(config.limits.max_preauth_per_ip, 128);
        assert_eq!(config.limits.max_xudp_sessions, 256);
        assert_eq!(config.limits.listen_backlog, 1024);
        assert_eq!(config.limits.shutdown_drain_ms, 2_000);
        assert_eq!(config.limits.handshake_timeout_ms, 60_000);
        assert_eq!(config.limits.idle_timeout_ms, 300_000);
        assert!(!config.limits.enable_resume);
        assert_eq!(config.limits.max_resumable_sessions, 64);
        assert_eq!(config.limits.resume_orphan_grace_secs, 60);
    }

    #[test]
    fn resume_defaults_keep_stock_config_valid_and_disabled() {
        // The stock fixture omits all resume fields; a small
        // `max_connections` must also stay valid because the 64-session
        // default is only bounded once resume is explicitly enabled.
        let small =
            config_toml(&private_key()).replace("max_connections = 1024", "max_connections = 64");
        let config = Config::from_toml_str(&small).expect("small stock config must stay valid");
        assert!(!config.limits.enable_resume);
        assert_eq!(config.limits.max_resumable_sessions, 64);
        assert_eq!(config.limits.resume_orphan_grace_secs, 60);
    }

    #[test]
    fn resume_bounds_accepted_at_edges_when_enabled() {
        let key = private_key();
        // `max_connections = 1024` allows at most 256 resumable sessions.
        for (sessions, grace) in [(1usize, 5u64), (256, 120), (64, 60)] {
            let input = config_toml(&key).replace(
                "idle_timeout_ms = 300000",
                &format!(
                    "idle_timeout_ms = 300000\nenable_resume = true\nmax_resumable_sessions = {sessions}\nresume_orphan_grace_secs = {grace}"
                ),
            );
            let config = Config::from_toml_str(&input).unwrap_or_else(|error| {
                panic!("sessions={sessions} grace={grace} must pass: {error}")
            });
            assert!(config.limits.enable_resume);
            assert_eq!(config.limits.max_resumable_sessions, sessions);
            assert_eq!(config.limits.resume_orphan_grace_secs, grace);
        }
    }

    #[test]
    fn resume_rejects_zero_and_over_quarter_sessions_when_enabled() {
        let key = private_key();
        let zero = config_toml(&key).replace(
            "idle_timeout_ms = 300000",
            "idle_timeout_ms = 300000\nenable_resume = true\nmax_resumable_sessions = 0",
        );
        let error = Config::from_toml_str(&zero).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation(ValidationError::ZeroLimit {
                    name: "max_resumable_sessions"
                })
            ),
            "{error}"
        );

        for sessions in [257usize, 4096] {
            let input = config_toml(&key).replace(
                "idle_timeout_ms = 300000",
                &format!(
                    "idle_timeout_ms = 300000\nenable_resume = true\nmax_resumable_sessions = {sessions}"
                ),
            );
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::LimitTooLarge {
                        name: "max_resumable_sessions",
                        max: 256
                    })
                ),
                "sessions={sessions}: {error}"
            );
        }

        // Enabling with the 64 default on a 64-connection config exceeds 64/4.
        let small = config_toml(&key)
            .replace("max_connections = 1024", "max_connections = 64")
            .replace(
                "idle_timeout_ms = 300000",
                "idle_timeout_ms = 300000\nenable_resume = true",
            );
        let error = Config::from_toml_str(&small).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation(ValidationError::LimitTooLarge {
                    name: "max_resumable_sessions",
                    max: 16
                })
            ),
            "{error}"
        );
    }

    #[test]
    fn resume_session_cap_not_bounded_while_disabled() {
        let input = config_toml(&private_key()).replace(
            "idle_timeout_ms = 300000",
            "idle_timeout_ms = 300000\nmax_resumable_sessions = 4096",
        );
        let config = Config::from_toml_str(&input).expect("disabled resume must not bind the cap");
        assert!(!config.limits.enable_resume);
        assert_eq!(config.limits.max_resumable_sessions, 4096);
    }

    #[test]
    fn resume_rejects_grace_outside_5_to_120_secs() {
        let key = private_key();
        for grace in [0u64, 4, 121, 3600] {
            let input = config_toml(&key).replace(
                "idle_timeout_ms = 300000",
                &format!("idle_timeout_ms = 300000\nresume_orphan_grace_secs = {grace}"),
            );
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::LimitOutOfRange {
                        name: "resume_orphan_grace_secs",
                        min: 5,
                        max: 120
                    })
                ),
                "grace={grace}: {error}"
            );
        }
    }

    #[test]
    fn rejects_limits_above_the_file_descriptor_budget() {
        let config = valid_config();
        assert!(config.validate_fd_budget(65_536).is_ok());
        let error = config
            .validate_fd_budget(1_000)
            .expect_err("low descriptor limit must fail");
        assert!(matches!(error, ValidationError::FdBudget { .. }));
    }

    #[test]
    fn shutdown_drain_ms_accepts_10000_and_rejects_10001() {
        let key = private_key();
        let at_cap =
            config_toml(&key).replace("shutdown_drain_ms = 2000", "shutdown_drain_ms = 10000");
        let config = Config::from_toml_str(&at_cap).expect("10000 ms drain must be accepted");
        assert_eq!(config.limits.shutdown_drain_ms, 10_000);

        let over_cap =
            config_toml(&key).replace("shutdown_drain_ms = 2000", "shutdown_drain_ms = 10001");
        let error = Config::from_toml_str(&over_cap).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation(ValidationError::LimitTooLarge {
                    name: "shutdown_drain_ms",
                    max: 10_000,
                })
            ),
            "{error}"
        );
    }

    #[test]
    fn supports_from_str_and_path_loading() {
        let parsed: Config = config_toml(&private_key()).parse().unwrap();
        assert_eq!(parsed, valid_config());

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("beam.toml");
        std::fs::write(&path, config_toml(&private_key())).unwrap();

        let loaded = Config::from_path(&path).unwrap();
        assert_eq!(loaded, valid_config());
    }

    #[test]
    fn rejects_unknown_fields() {
        let key = private_key();
        let nested = config_toml(&key).replace(
            "[server]\nlisten = \"127.0.0.1:443\"",
            "[server]\nlisten = \"127.0.0.1:443\"\nunexpected = true",
        );
        let error = Config::from_toml_str(&nested).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");

        let top_level = format!("{}\n[unexpected]\nvalue = true\n", config_toml(&key));
        let error = Config::from_toml_str(&top_level).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
    }

    #[test]
    fn rejects_wrong_types_without_leaking_values() {
        const CANARY: &str = "SUPERSECRET-CANARY-0123456789";
        let key = private_key();
        let replacements = [
            (
                "max_connections = 1024",
                format!("max_connections = \"{CANARY}\""),
            ),
            (
                "max_udp_destinations = 2048",
                format!("max_udp_destinations = \"{CANARY}\""),
            ),
            (
                "max_preauth_per_ip = 128",
                format!("max_preauth_per_ip = \"{CANARY}\""),
            ),
            (
                "max_xudp_sessions = 256",
                format!("max_xudp_sessions = \"{CANARY}\""),
            ),
            (
                "listen_backlog = 1024",
                format!("listen_backlog = \"{CANARY}\""),
            ),
            (
                "shutdown_drain_ms = 2000",
                format!("shutdown_drain_ms = \"{CANARY}\""),
            ),
            (
                "handshake_timeout_ms = 60000",
                format!("handshake_timeout_ms = \"{CANARY}\""),
            ),
            (
                "idle_timeout_ms = 300000",
                format!("idle_timeout_ms = \"{CANARY}\""),
            ),
            (
                "listen = \"127.0.0.1:443\"",
                format!("listen = [\"{CANARY}\"]"),
            ),
            (
                "id = \"00000000-0000-0000-0000-000000000000\"",
                format!("id = [\"{CANARY}\"]"),
            ),
            (
                "short_ids = [\"0123456789abcdef\"]",
                format!("short_ids = \"{CANARY}\""),
            ),
            (
                "server_names = [\"whatsapp.net\"]",
                format!("server_names = \"{CANARY}\""),
            ),
            (
                "dest = \"whatsapp.net:443\"",
                format!("dest = [\"{CANARY}\"]"),
            ),
            ("level = \"warn\"", format!("level = [\"{CANARY}\"]")),
        ];
        for (old, new) in replacements {
            let input = config_toml(&key).replace(old, &new);
            assert_ne!(
                input,
                config_toml(&key),
                "replacement for {old:?} did not apply"
            );
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
            assert!(!error.to_string().contains(CANARY), "{error}");
        }
    }

    #[test]
    fn rejects_port_zero_listener() {
        let input = config_toml(&private_key())
            .replace("listen = \"127.0.0.1:443\"", "listen = \"127.0.0.1:0\"");
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::Listen)
        ));
    }

    #[test]
    fn rejects_invalid_uuid() {
        let input = config_toml(&private_key()).replace(
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-0000-0000",
        );
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::UserId)
        ));
    }

    #[test]
    fn rejects_wrong_key_length_without_leaking_it() {
        let key = URL_SAFE_NO_PAD.encode([0x11_u8; 31]);
        let error = Config::from_toml_str(&config_toml(&key)).unwrap_err();

        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::PrivateKey)
        ));
        assert!(!error.to_string().contains(&key), "{error}");
    }

    #[test]
    fn rejects_invalid_base64_without_leaking_it() {
        let key = "not_base64!";
        let error = Config::from_toml_str(&config_toml(key)).unwrap_err();

        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::PrivateKey)
        ));
        assert!(!error.to_string().contains(key), "{error}");
    }

    #[test]
    fn rejects_padded_empty_and_long_private_keys() {
        // P2/P5/P6: padded encoding, 33 decoded bytes, and empty input all
        // fail as PrivateKey with no key material in the error.
        let padded = format!("{}=", URL_SAFE_NO_PAD.encode([0x11_u8; 32]));
        let long = URL_SAFE_NO_PAD.encode([0x11_u8; 33]);
        for key in [padded.as_str(), long.as_str(), ""] {
            let error = Config::from_toml_str(&config_toml(key)).unwrap_err();
            assert!(
                matches!(error, ConfigError::Validation(ValidationError::PrivateKey)),
                "key {key:?} must be rejected as PrivateKey: {error}"
            );
            assert!(
                key.is_empty() || !error.to_string().contains(key),
                "{error}"
            );
        }
    }

    #[test]
    fn rejects_empty_short_ids() {
        let input = config_toml(&private_key())
            .replace("short_ids = [\"0123456789abcdef\"]", "short_ids = []");
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::ShortIdsEmpty)
        ));
    }

    #[test]
    fn rejects_bad_short_ids() {
        let key = private_key();
        for short_id in ["0", "zz", "123", "0123456789abcdef00"] {
            let input =
                config_toml(&key).replace("\"0123456789abcdef\"", &format!("\"{short_id}\""));
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::ShortId { index: 0 })
                ),
                "short id {short_id:?} was accepted"
            );
        }
    }

    #[test]
    fn rejects_empty_server_names() {
        let input = config_toml(&private_key())
            .replace("server_names = [\"whatsapp.net\"]", "server_names = []");
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::ServerNamesEmpty)
        ));
    }

    #[test]
    fn rejects_implausible_server_names() {
        for bad in [
            "bad..example",
            "127.0.0.1",
            "203.0.113.10",
            "::1",
            "2001:db8::1",
        ] {
            let input = config_toml(&private_key()).replace(
                "server_names = [\"whatsapp.net\"]",
                &format!("server_names = [\"{bad}\"]"),
            );
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::ServerName { index: 0 })
                ),
                "server_name {bad:?} must be rejected, got {error:?}"
            );
        }
        for good in ["whatsapp.net", "123.example.com", "node.123", "localhost"] {
            assert!(is_plausible_dns_name(good), "{good:?} must be accepted");
        }
    }

    #[test]
    fn rejects_bad_destinations() {
        let key = private_key();
        for dest in [
            "whatsapp.net",
            "whatsapp.net:0",
            "whatsapp.net:65536",
            ":443",
            "[::1:443",
            "2001:db8::1:443",
            "[127.0.0.1]:443",
            "[whatsapp.net]:443",
            "bad..example:443",
            ".example.com:443",
            "example.com..:443",
            ".:443",
            "-bad.example:443",
            "bad-.example:443",
            "bad_host:443",
            "bad/host:443",
            "127.0.0.1.:443",
            "999.0.0.1:443",
            "127.1:443",
            "192.168.1:443",
            "2130706433:443",
            "127.1.:443",
            "0x7f.0.0.1:443",
            "0x7f000001:443",
            "0X7F.1:443",
            "0177.0.0.1:443",
        ] {
            let input = config_toml(&key)
                .replace("dest = \"whatsapp.net:443\"", &format!("dest = \"{dest}\""));
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(error, ConfigError::Validation(ValidationError::Dest)),
                "destination {dest:?} was accepted"
            );
            let message = error.to_string();
            assert!(
                message.contains("IPv6 literals must use brackets")
                    && message.contains("brackets are reserved for IPv6"),
                "dest error message should explain bracket rules: {message}"
            );
        }
    }

    #[test]
    fn accepts_valid_ipv4_ipv6_dns_and_fqdn_destinations() {
        let key = private_key();
        for (dest, expected_host, expected_port, expected_display) in [
            ("127.0.0.1:443", "127.0.0.1", 443, "127.0.0.1:443"),
            ("[2001:db8::1]:443", "2001:db8::1", 443, "[2001:db8::1]:443"),
            ("whatsapp.net:443", "whatsapp.net", 443, "whatsapp.net:443"),
            (
                "whatsapp.net.:443",
                "whatsapp.net.",
                443,
                "whatsapp.net.:443",
            ),
            ("localhost:8443", "localhost", 8443, "localhost:8443"),
            ("node.123:443", "node.123", 443, "node.123:443"),
            (
                "0xdead.example.com:443",
                "0xdead.example.com",
                443,
                "0xdead.example.com:443",
            ),
        ] {
            let input = config_toml(&key)
                .replace("dest = \"whatsapp.net:443\"", &format!("dest = \"{dest}\""));
            let config = Config::from_toml_str(&input)
                .unwrap_or_else(|error| panic!("destination {dest:?} should be accepted: {error}"));
            assert_eq!(config.reality.dest.host, expected_host);
            assert_eq!(config.reality.dest.port, expected_port);
            assert_eq!(config.reality.dest.to_string(), expected_display);
        }
    }

    #[test]
    fn missing_root_section_reports_section_without_leaking_secrets() {
        const CANARY: &str = "SUPERSECRET-CANARY-MISSING-SECTION";
        let full = config_toml(&private_key()).replace("0123456789abcdef", CANARY);
        let sections = [
            ("server", "[server]\nlisten = \"127.0.0.1:443\"\n"),
            (
                "user",
                "[user]\nid = \"00000000-0000-0000-0000-000000000000\"\nflow = \"xtls-rprx-vision\"\n",
            ),
            ("log", "[log]\nlevel = \"warn\"\n"),
            (
                "limits",
                "[limits]\nmax_connections = 1024\nmax_udp_destinations = 2048\nmax_preauth_per_ip = 128\nmax_xudp_sessions = 256\nlisten_backlog = 1024\nshutdown_drain_ms = 2000\nhandshake_timeout_ms = 60000\nidle_timeout_ms = 300000\n",
            ),
        ];
        for (name, block) in sections {
            let without = full.replace(block, "");
            assert_ne!(without, full, "failed to remove section [{name}]");
            let error = Config::from_toml_str(&without).unwrap_err();
            let rendered = error.to_string();
            assert!(
                matches!(error, ConfigError::Toml { .. }),
                "expected Toml error for missing [{name}], got {error:?}"
            );
            assert!(
                rendered.contains(&format!("missing required section `[{name}]`")),
                "error for missing [{name}] should identify the section: {rendered}"
            );
            assert!(!rendered.contains(CANARY), "{rendered}");
        }

        // Also test missing [reality] with a canary in [user].
        let without_reality = format!(
            "[server]\nlisten = \"127.0.0.1:443\"\n\n[user]\nid = \"{CANARY}\"\nflow = \"xtls-rprx-vision\"\n\n[log]\nlevel = \"warn\"\n\n[limits]\nmax_connections = 1024\nmax_udp_destinations = 2048\nhandshake_timeout_ms = 60000\nidle_timeout_ms = 300000\n"
        );
        let error = Config::from_toml_str(&without_reality).unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("missing required section `[reality]`"),
            "error for missing [reality] should identify the section: {rendered}"
        );
        assert!(!rendered.contains(CANARY), "{rendered}");
    }

    #[test]
    fn short_id_error_message_states_even_length_requirement() {
        let error = ValidationError::ShortId { index: 0 };
        let rendered = error.to_string();
        assert!(
            rendered.contains("even number") && rendered.contains("2 to 16"),
            "unexpected ShortId message: {rendered}"
        );
    }

    #[test]
    fn rejects_zero_limits() {
        let key = private_key();
        for (name, value) in [
            ("max_connections", "1024"),
            ("max_udp_destinations", "2048"),
            ("max_preauth_per_ip", "128"),
            ("max_xudp_sessions", "256"),
            ("listen_backlog", "1024"),
            ("shutdown_drain_ms", "2000"),
            ("handshake_timeout_ms", "60000"),
            ("idle_timeout_ms", "300000"),
        ] {
            let input =
                config_toml(&key).replace(&format!("{name} = {value}"), &format!("{name} = 0"));
            let error = Config::from_toml_str(&input).unwrap_err();
            match error {
                ConfigError::Validation(ValidationError::ZeroLimit { name: got }) => {
                    assert_eq!(got, name);
                }
                other => panic!("unexpected error for {name}: {other}"),
            }
        }
    }

    #[test]
    fn rejects_an_oversized_listen_backlog() {
        let input =
            config_toml(&private_key()).replace("listen_backlog = 1024", "listen_backlog = 65536");
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::LimitTooLarge {
                name: "listen_backlog",
                max: 65535
            })
        ));
    }

    #[test]
    fn rejects_xudp_socket_buffer_budget_overflow() {
        let input = config_toml(&private_key()).replace(
            "max_xudp_sessions = 256",
            "max_xudp_sessions = 1024\nxudp_recv_buffer_bytes = 4194304",
        );
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::XudpBufferBudget {
                bytes: 8_589_934_592,
                max: 536_870_912
            })
        ));
    }

    #[test]
    fn packetaddr_destination_table_budget_boundary() {
        let key = private_key();
        // 16,384 destinations at the default 256 sessions is exactly the
        // 512 MiB table cap, which is the largest table a valid config can ask
        // for; with the default 64 MiB of XUDP buffers it also stays under the
        // combined budget, so only the component cap decides.
        let at_budget = config_toml(&key).replace(
            "max_udp_destinations = 2048",
            "max_udp_destinations = 16384",
        );
        assert!(Config::from_toml_str(&at_budget).is_ok());

        // Above the component cap the packetaddr check still fires first, so
        // the error type and order are unchanged.
        let over_budget = config_toml(&key).replace(
            "max_udp_destinations = 2048",
            "max_udp_destinations = 16385",
        );
        let error = Config::from_toml_str(&over_budget).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Validation(ValidationError::PacketaddrTableBudget {
                    entries: 4_194_560,
                    bytes: 536_903_680,
                    max: 536_870_912
                })
            ),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn combined_xudp_packetaddr_budget_boundary() {
        let key = private_key();
        // 268,435,456 bytes of XUDP buffers plus 402,653,184 bytes of
        // packetaddr tables is exactly the 640 MiB combined budget.
        let at_budget = config_toml(&key)
            .replace(
                "max_xudp_sessions = 256",
                "max_xudp_sessions = 1024\nxudp_recv_buffer_bytes = 131072",
            )
            .replace("max_udp_destinations = 2048", "max_udp_destinations = 3072");
        assert!(
            Config::from_toml_str(&at_budget).is_ok(),
            "a config at the combined budget must validate"
        );

        // One more destination adds 1024 * 128 bytes, the smallest step above
        // the cap for this shape; each component stays under its own cap, so
        // only the combined check can reject it.
        let over_budget =
            at_budget.replace("max_udp_destinations = 3072", "max_udp_destinations = 3073");
        let error = Config::from_toml_str(&over_budget).unwrap_err();
        let message = error.to_string();
        // The message must name both components, the aggregate, and the cap.
        for expected in ["268435456", "402784256", "671219712", "671088640"] {
            assert!(
                message.contains(expected),
                "combined budget error omits {expected}: {message}"
            );
        }
        assert!(
            message.contains("combined budget"),
            "combined budget error is not named: {message}"
        );
    }

    #[test]
    fn rejects_timeouts_above_one_day() {
        for (name, value) in [
            ("handshake_timeout_ms", "60000"),
            ("idle_timeout_ms", "300000"),
        ] {
            let input = config_toml(&private_key())
                .replace(&format!("{name} = {value}"), &format!("{name} = 86400001"));
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::LimitTooLarge {
                        name: got,
                        max: 86_400_000
                    }) if got == name
                ),
                "unexpected error for {name}: {error}"
            );
        }
    }

    #[test]
    fn rejects_sub_minimum_timeouts() {
        for (name, value, min) in [
            ("handshake_timeout_ms", "60000", 100),
            ("idle_timeout_ms", "300000", 1_000),
        ] {
            let input = config_toml(&private_key())
                .replace(&format!("{name} = {value}"), &format!("{name} = 1"));
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::LimitOutOfRange {
                        name: got,
                        min: got_min,
                        ..
                    }) if got == name && got_min == min
                ),
                "unexpected error for {name}: {error}"
            );
        }
    }

    #[test]
    fn debug_redacts_secrets() {
        let key = private_key();
        let config = Config::from_toml_str(&config_toml(&key)).unwrap();
        let debug = format!("{config:?}");

        assert!(!debug.contains(&key), "{debug}");
        assert!(
            !debug.contains("00000000-0000-0000-0000-000000000000"),
            "{debug}"
        );
        assert!(!debug.contains("0123456789abcdef"), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
    }

    #[test]
    fn from_path_accepts_file_at_cap_and_rejects_above_it() {
        fn padded_to(target_len: usize) -> String {
            let base = config_toml(&private_key());
            let pad_len = target_len - base.len() - 2;
            format!("{base}\n#{}", "x".repeat(pad_len))
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("beam.toml");

        let at_cap = padded_to(MAX_CONFIG_BYTES as usize);
        assert_eq!(at_cap.len(), MAX_CONFIG_BYTES as usize);
        std::fs::write(&path, &at_cap).unwrap();
        assert_eq!(Config::from_path(&path).unwrap(), valid_config());

        let over_cap = padded_to(MAX_CONFIG_BYTES as usize + 1);
        std::fs::write(&path, &over_cap).unwrap();
        let error = Config::from_path(&path).unwrap_err();
        match &error {
            ConfigError::Read { source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
            }
            other => panic!("oversized config must fail as Read, got {other:?}"),
        }
        assert!(
            !error.to_string().contains("xxxx"),
            "oversized-config error must not contain file content: {error}"
        );
    }

    #[test]
    fn from_path_invalid_utf8_error_debug_must_not_contain_file_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("beam.toml");
        let mut bytes = b"SECRETKEY".to_vec();
        bytes.push(0xff);
        std::fs::write(&path, &bytes).unwrap();
        let error = Config::from_path(&path).unwrap_err();
        match &error {
            ConfigError::Read { source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
            }
            other => panic!("invalid utf8 config must fail as Read, got {other:?}"),
        }
        let debug = format!("{error:?}");
        assert!(!debug.contains("SECRETKEY"), "{debug}");
        assert!(!debug.contains("83, 69, 67"), "{debug}");
        assert!(
            debug.contains("stream did not contain valid UTF-8"),
            "{debug}"
        );
    }

    #[test]
    fn shipped_example_config_is_under_the_cap() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let len = std::fs::metadata(&path)
            .expect("example config exists")
            .len();
        assert!(len <= MAX_CONFIG_BYTES, "example is {len} bytes");
    }

    #[cfg(unix)]
    #[test]
    fn from_path_read_error_escapes_non_utf8_and_control_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let missing = Path::new(OsStr::from_bytes(b"/nonexistent/beam-\xff-\n\x1b.toml"));
        let err = Config::from_path(missing).unwrap_err();
        let rendered = err.to_string();
        assert!(
            rendered.contains("/nonexistent/beam-\\xff-\\n\\u{1b}.toml"),
            "unexpected rendered error: {rendered}"
        );
        assert!(
            !rendered.contains('\u{fffd}') && !rendered.contains('\x1b'),
            "lossy or raw control char in error: {rendered:?}"
        );
    }
}
