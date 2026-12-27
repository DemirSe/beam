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
    Config, Flow, HostPort, LimitsConfig, LogConfig, LogLevel, RawConfig, RawLimits, RawV2,
    RealityConfig, ServerConfig, UserConfig, V2Config, V2UserConfig,
};

/// Maximum config file size read by [`Config::from_path`]: 256 KiB, matching `crate::bounded_read`.
/// Real configs are far below it.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

/// Identity values published in `config.example.toml`.
///
/// Validation rejects these published placeholders so a copied example cannot
/// start with a known sample identity. The private key is compared after
/// X25519 clamping, matching how the key schedule uses it.
const SAMPLE_PRIVATE_KEY: [u8; 32] = [0x5a; 32];
const SAMPLE_SHORT_ID: &str = "0123456789abcdef";
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Conservative ceiling for the maximum possible XUDP receive buffers. Linux
/// doubles the requested SO_RCVBUF, so the estimate is sessions × requested ×
/// 2. Production 1024 × 128 KiB uses 256 MiB; configs that cannot fit this
/// budget are rejected instead of passing --check and later OOMing.
const MAX_XUDP_SOCKET_BUDGET: u64 = 512 * 1024 * 1024;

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
    /// `user.id` is the nil UUID from the published sample identity.
    #[error("user.id must not use the nil UUID from the published sample identity")]
    UserIdNil,
    /// `user.flow` is not supported.
    #[error("user.flow must be `xtls-rprx-vision`")]
    Flow,
    /// `reality.private_key` is not a 32-byte base64url key.
    #[error("reality.private_key must be 32 bytes encoded as unpadded base64url")]
    PrivateKey,
    /// `reality.private_key` is the published sample key.
    #[error("reality.private_key must not use the published sample identity key")]
    SamplePrivateKey,
    /// No short IDs were configured.
    #[error("reality.short_ids must not be empty")]
    ShortIdsEmpty,
    /// A `reality.short_ids` entry is malformed.
    #[error("reality.short_ids[{index}] must be an even number of 2 to 16 hexadecimal characters")]
    ShortId {
        /// Zero-based position of the invalid entry.
        index: usize,
    },
    /// A `reality.short_ids` entry is the published sample short ID.
    #[error("reality.short_ids[{index}] must not use the published sample identity short ID")]
    SampleShortId {
        /// Zero-based position of the sample entry.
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

    /// `v2.listen` is not a socket address or uses port 0.
    #[error("v2.listen must be an IP socket address written as `IP:PORT` with port 1..=65535")]
    V2Listen,
    /// `v2.listen` conflicts with `server.listen`.
    #[error("v2.listen must differ from server.listen")]
    V2ListenConflict,
    /// `v2.sni` is not a plausible DNS name.
    #[error("v2.sni must be a plausible DNS name")]
    V2Sni,
    /// `v2.replay_window_secs` is outside the supported range (`1..=300`).
    #[error("v2.replay_window_secs must be between 1 and {max}")]
    V2ReplayWindowOutOfRange {
        /// Maximum supported replay window in seconds.
        max: u64,
    },
    /// A `v2.users[i].key` is not canonical unpadded base64url for 32 bytes.
    #[error("v2.users[{index}].key must be 32 bytes encoded as unpadded base64url")]
    V2UserKey {
        /// Zero-based position of the invalid entry.
        index: usize,
    },
    /// `v2.users` failed identity validation (empty, too many, invalid/duplicate name, weak/duplicate key).
    #[error("v2.users: {source}")]
    V2Users {
        /// Validation failure from [`crate::v2::auth::IdentityStore`].
        #[source]
        source: crate::v2::auth::AuthConfigError,
    },
    /// Only one of `v2.cert_path` and `v2.key_path` was configured.
    #[error("v2.cert_path and v2.key_path must be set together")]
    V2TlsPairIncomplete,
    /// `v2.cert_path` or `v2.key_path` is empty or contains control characters.
    #[error("v2.cert_path and v2.key_path must be non-empty and contain no control characters")]
    V2TlsPathInvalid,
    /// The v1 sections were only partially configured, or skipped without `[v2]`.
    #[error(
        "set all of [server], [user], and [reality], or omit all three for a v2-only config with [v2]"
    )]
    V1SectionsIncomplete,
}

impl Config {
    /// Returns the v1 listener sections, or `None` for a v2-only config.
    pub fn v1(&self) -> Option<(&ServerConfig, &UserConfig, &RealityConfig)> {
        match (&self.server, &self.user, &self.reality) {
            (Some(server), Some(user), Some(reality)) => Some((server, user, reality)),
            _ => None,
        }
    }

    /// Checks derived descriptor demand against the service's soft limit.
    ///
    /// The estimate is intentionally conservative: a Vision Direct relay can
    /// own several duplicated descriptors, and XUDP keeps a socket per active
    /// session. This catches configurations that pass scalar validation but
    /// would hit EMFILE under the service's `LimitNOFILE`.
    pub fn validate_fd_budget(&self, fd_limit: u64) -> Result<(), ValidationError> {
        let estimated = u64::from(self.limits.max_connections)
            .saturating_mul(12)
            // XUDP session sockets.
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
        // Preserve the existing v1-only missing-section diagnostics when no
        // v2-only mode can apply.
        if raw.v2.is_none() {
            let missing = if raw.server.is_none() {
                Some("server")
            } else if raw.user.is_none() {
                Some("user")
            } else if raw.reality.is_none() {
                Some("reality")
            } else {
                None
            };
            if let Some(section) = missing {
                return Err(ConfigError::Toml {
                    message: format!("TOML schema error: missing required section `[{section}]`"),
                });
            }
        }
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
            v2,
        } = raw;

        let raw_v1 = match (server, user, reality) {
            (Some(server), Some(user), Some(reality)) => Some((server, user, reality)),
            (None, None, None) => None,
            _ => return Err(ValidationError::V1SectionsIncomplete),
        };
        let (server, user, reality) = match raw_v1 {
            Some((raw_server, raw_user, raw_reality)) => {
                let listen: SocketAddr = raw_server
                    .listen
                    .parse()
                    .map_err(|_| ValidationError::Listen)?;
                if listen.port() == 0 {
                    return Err(ValidationError::Listen);
                }
                let id = Uuid::parse_str(&raw_user.id).map_err(|_| ValidationError::UserId)?;
                if id.is_nil() || raw_user.id.eq_ignore_ascii_case(NIL_UUID) {
                    return Err(ValidationError::UserIdNil);
                }
                let flow = parse_flow(&raw_user.flow)?;
                let private_key = decode_private_key(raw_reality.private_key.as_str())?;
                let short_ids = validate_short_ids(raw_reality.short_ids)?;
                let server_names = validate_server_names(raw_reality.server_names)?;
                let dest = parse_dest(&raw_reality.dest)?;
                (
                    Some(ServerConfig {
                        listen,
                        allow_private_egress: raw_server.allow_private_egress,
                    }),
                    Some(UserConfig { id, flow }),
                    Some(RealityConfig {
                        private_key,
                        short_ids,
                        server_names,
                        dest,
                    }),
                )
            }
            None => (None, None, None),
        };
        let level = parse_log_level(&log.level)?;
        let limits = validate_limits(limits)?;
        if server.is_none() && v2.is_none() {
            return Err(ValidationError::V1SectionsIncomplete);
        }
        let v1_listen = server.as_ref().map(|server| server.listen);
        let v2 = v2
            .map(|raw_v2| validate_v2(raw_v2, v1_listen))
            .transpose()?;

        Ok(Self {
            server,
            user,
            reality,
            log: LogConfig { level },
            limits,
            v2,
        })
    }
}

const MAX_V2_REPLAY_WINDOW_SECS: u64 = 300;

fn validate_v2(raw: RawV2, v1_listen: Option<SocketAddr>) -> Result<V2Config, ValidationError> {
    let listen: SocketAddr = raw.listen.parse().map_err(|_| ValidationError::V2Listen)?;
    if listen.port() == 0 {
        return Err(ValidationError::V2Listen);
    }
    if v1_listen == Some(listen) {
        return Err(ValidationError::V2ListenConflict);
    }
    if !is_plausible_dns_name(&raw.sni) {
        return Err(ValidationError::V2Sni);
    }
    if !(1..=MAX_V2_REPLAY_WINDOW_SECS).contains(&raw.replay_window_secs) {
        return Err(ValidationError::V2ReplayWindowOutOfRange {
            max: MAX_V2_REPLAY_WINDOW_SECS,
        });
    }
    let (cert_path, key_path) = match (raw.cert_path, raw.key_path) {
        (None, None) => (None, None),
        (Some(cert), Some(key)) => {
            validate_tls_path(&cert)?;
            validate_tls_path(&key)?;
            (Some(cert), Some(key))
        }
        _ => return Err(ValidationError::V2TlsPairIncomplete),
    };

    let mut users = Vec::with_capacity(raw.users.len());
    let mut identities = Vec::with_capacity(raw.users.len());
    for (index, raw_user) in raw.users.into_iter().enumerate() {
        let encoded = raw_user.key;
        if encoded.contains('=') {
            return Err(ValidationError::V2UserKey { index });
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded.as_str())
            .map_err(|_| ValidationError::V2UserKey { index })?;
        let decoded = Zeroizing::new(decoded);
        let key: [u8; crate::v2::AUTH_KEY_LEN] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| ValidationError::V2UserKey { index })?;
        let key = Zeroizing::new(key);
        identities.push(crate::v2::auth::UserIdentity {
            name: raw_user.name.clone(),
            key: key.clone(),
        });
        users.push(V2UserConfig {
            name: raw_user.name,
            key,
        });
    }
    // Reuse the core identity validator so empty lists, MAX_USERS, invalid/
    // duplicate names, duplicate keys, and weak keys share a single rule.
    crate::v2::auth::IdentityStore::from_identities(identities)
        .map_err(|source| ValidationError::V2Users { source })?;

    Ok(V2Config {
        listen,
        sni: raw.sni,
        replay_window_secs: raw.replay_window_secs,
        allow_private_egress: raw.allow_private_egress,
        cert_path,
        key_path,
        users,
    })
}

fn validate_tls_path(path: &str) -> Result<(), ValidationError> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err(ValidationError::V2TlsPathInvalid);
    }
    Ok(())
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
    if is_sample_private_key(&key) {
        return Err(ValidationError::SamplePrivateKey);
    }

    Ok(Zeroizing::new(key))
}

/// Compares every bit that X25519 clamping keeps from the published sample key.
fn is_sample_private_key(key: &[u8; 32]) -> bool {
    key.iter().zip(SAMPLE_PRIVATE_KEY).enumerate().fold(
        0u8,
        |difference, (index, (actual, sample))| {
            let mask = match index {
                0 => 0xf8,
                31 => 0x3f,
                _ => 0xff,
            };
            difference | ((actual ^ sample) & mask)
        },
    ) == 0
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
        if short_id.eq_ignore_ascii_case(SAMPLE_SHORT_ID) {
            return Err(ValidationError::SampleShortId { index });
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
    })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    const TEST_UUID: &str = "1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c";
    const TEST_SHORT_ID: &str = "deadbeefcafebabe";

    fn private_key() -> String {
        URL_SAFE_NO_PAD.encode([0x11_u8; 32])
    }

    fn config_toml(private_key: &str) -> String {
        format!(
            r#"
[server]
listen = "127.0.0.1:443"

[user]
id = "{TEST_UUID}"
flow = "xtls-rprx-vision"

[reality]
private_key = "{private_key}"
short_ids = ["{TEST_SHORT_ID}"]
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
        let (server, user, reality) = config.v1().expect("v1 sections present");

        assert_eq!(server.listen, "127.0.0.1:443".parse().unwrap());
        assert!(!server.allow_private_egress);
        assert_eq!(user.id, Uuid::parse_str(TEST_UUID).unwrap());
        assert_eq!(user.flow, Flow::XtlsRprxVision);
        assert_eq!(&*reality.private_key, &[0x11_u8; 32]);
        assert_eq!(reality.short_ids, vec![TEST_SHORT_ID]);
        assert_eq!(reality.server_names, vec!["whatsapp.net"]);
        assert_eq!(reality.dest.host, "whatsapp.net");
        assert_eq!(reality.dest.port, 443);
        assert!(config.v2.is_none());
        assert_eq!(config.log.level, LogLevel::Warn);
        assert_eq!(config.limits.max_connections, 1024);
        assert_eq!(config.limits.max_udp_destinations, 2048);
        assert_eq!(config.limits.max_preauth_per_ip, 128);
        assert_eq!(config.limits.max_xudp_sessions, 256);
        assert_eq!(config.limits.listen_backlog, 1024);
        assert_eq!(config.limits.shutdown_drain_ms, 2_000);
        assert_eq!(config.limits.handshake_timeout_ms, 60_000);
        assert_eq!(config.limits.idle_timeout_ms, 300_000);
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
                "id = \"1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c\"",
                format!("id = [\"{CANARY}\"]"),
            ),
            (
                "short_ids = [\"deadbeefcafebabe\"]",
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
        let input = config_toml(&private_key()).replace(TEST_UUID, "00000000-0000-0000-0000");
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::UserId)
        ));
    }

    #[test]
    fn rejects_published_sample_identity() {
        let nil_input = config_toml(&private_key()).replace(TEST_UUID, NIL_UUID);
        let error = Config::from_toml_str(&nil_input).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::UserIdNil)
        ));
        assert!(error.to_string().contains("sample identity"));

        let sample_key = URL_SAFE_NO_PAD.encode(SAMPLE_PRIVATE_KEY);
        let error = Config::from_toml_str(&config_toml(&sample_key)).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::SamplePrivateKey)
        ));
        assert!(error.to_string().contains("sample identity"));
        assert!(!error.to_string().contains(&sample_key));

        // Clamping-equivalent keys must be rejected too.
        let mut clamped = SAMPLE_PRIVATE_KEY;
        clamped[0] = (SAMPLE_PRIVATE_KEY[0] & 0xf8) | 0x07;
        clamped[31] = (SAMPLE_PRIVATE_KEY[31] & 0x3f) | 0xc0;
        let clamped_key = URL_SAFE_NO_PAD.encode(clamped);
        let error = Config::from_toml_str(&config_toml(&clamped_key)).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::SamplePrivateKey)
        ));

        let sample_short = config_toml(&private_key()).replace(TEST_SHORT_ID, SAMPLE_SHORT_ID);
        let error = Config::from_toml_str(&sample_short).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::SampleShortId { index: 0 })
        ));
        assert!(!error.to_string().contains(SAMPLE_SHORT_ID));

        let later_slot = config_toml(&private_key()).replace(
            &format!("short_ids = [\"{TEST_SHORT_ID}\"]"),
            "short_ids = [\"deadbeef\", \"0123456789ABCDEF\"]",
        );
        let error = Config::from_toml_str(&later_slot).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::SampleShortId { index: 1 })
        ));
    }

    #[test]
    fn allow_private_egress_defaults_to_false_and_can_be_enabled() {
        let input = config_toml(&private_key()).replace(
            "[server]\nlisten = \"127.0.0.1:443\"",
            "[server]\nlisten = \"127.0.0.1:443\"\nallow_private_egress = true",
        );
        assert_ne!(input, config_toml(&private_key()));
        let config = Config::from_toml_str(&input).unwrap();
        assert!(
            config
                .v1()
                .expect("v1 sections present")
                .0
                .allow_private_egress
        );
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
        let input = config_toml(&private_key()).replace(
            &format!("short_ids = [\"{TEST_SHORT_ID}\"]"),
            "short_ids = []",
        );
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
            let input = config_toml(&key)
                .replace(&format!("\"{TEST_SHORT_ID}\""), &format!("\"{short_id}\""));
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
            let reality = config.v1().expect("v1 sections present").2;
            assert_eq!(reality.dest.host, expected_host);
            assert_eq!(reality.dest.port, expected_port);
            assert_eq!(reality.dest.to_string(), expected_display);
        }
    }

    #[test]
    fn missing_root_section_reports_section_without_leaking_secrets() {
        const CANARY: &str = "SUPERSECRET-CANARY-MISSING-SECTION";
        let full = config_toml(&private_key()).replace(TEST_SHORT_ID, CANARY);
        let sections = [
            ("server", "[server]\nlisten = \"127.0.0.1:443\"\n"),
            (
                "user",
                "[user]\nid = \"1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c\"\nflow = \"xtls-rprx-vision\"\n",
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
        assert!(!debug.contains(TEST_UUID), "{debug}");
        assert!(!debug.contains(TEST_SHORT_ID), "{debug}");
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

    #[test]
    fn shipped_example_config_is_rejected_for_sample_identity() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let error = Config::from_path(&path).expect_err("the published sample must not validate");
        assert!(matches!(
            error,
            ConfigError::Validation(
                ValidationError::UserIdNil
                    | ValidationError::SamplePrivateKey
                    | ValidationError::SampleShortId { .. }
            )
        ));
        assert!(error.to_string().contains("sample identity"));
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

    #[test]
    fn optional_v2_section_validates_defaults_and_redacts_key() {
        let key1 = URL_SAFE_NO_PAD.encode([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32,
        ]);
        let input = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{key1}\"\n",
            config_toml(&private_key())
        );
        let config = Config::from_toml_str(&input).expect("valid v2 config");
        let v2 = config.v2.as_ref().expect("v2 section parsed");
        assert_eq!(v2.listen.port(), 8443);
        assert_eq!(v2.sni, "whatsapp.net");
        assert_eq!(v2.replay_window_secs, 60);
        assert!(!v2.allow_private_egress);
        assert_eq!(v2.users.len(), 1);
        assert_eq!(v2.users[0].name, "phone");
        let debug = format!("{v2:?}");
        assert!(!debug.contains(&key1));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn optional_v2_section_rejects_invalid_settings() {
        use crate::v2::auth::AuthConfigError;

        let good_key = URL_SAFE_NO_PAD.encode([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32,
        ]);
        let weak_key = URL_SAFE_NO_PAD.encode([0x42u8; 32]);

        // Empty users list.
        let empty_users = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n",
            config_toml(&private_key())
        );
        assert!(matches!(
            Config::from_toml_str(&empty_users).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::NoIdentities
            })
        ));

        // Weak key.
        let weak = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{weak_key}\"\n",
            config_toml(&private_key())
        );
        assert!(matches!(
            Config::from_toml_str(&weak).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::WeakKey
            })
        ));

        // Conflict with server.listen.
        let conflict = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
            config_toml(&private_key())
        );
        assert!(matches!(
            Config::from_toml_str(&conflict).unwrap_err(),
            ConfigError::Validation(ValidationError::V2ListenConflict)
        ));

        // Replay window boundaries: 0 rejected, 300 accepted, 301 rejected.
        for bad_window in [0u64, 301] {
            let replay_bad = format!(
                "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\nreplay_window_secs = {bad_window}\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
                config_toml(&private_key())
            );
            assert!(matches!(
                Config::from_toml_str(&replay_bad).unwrap_err(),
                ConfigError::Validation(ValidationError::V2ReplayWindowOutOfRange { max: 300 })
            ));
        }
        for ok_window in [1u64, 300] {
            let replay_ok = format!(
                "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\nreplay_window_secs = {ok_window}\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
                config_toml(&private_key())
            );
            assert_eq!(
                Config::from_toml_str(&replay_ok)
                    .expect("replay window boundary is valid")
                    .v2
                    .unwrap()
                    .replay_window_secs,
                ok_window
            );
        }

        // Absent [v2] stays None for v1 configs.
        let v1_only = Config::from_toml_str(&config_toml(&private_key())).expect("v1 config");
        assert!(v1_only.v2.is_none());

        // Malformed listen & port 0.
        for bad_listen in ["not-an-addr", "127.0.0.1:0"] {
            let cfg = format!(
                "{}\n\n[v2]\nlisten = \"{bad_listen}\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
                config_toml(&private_key())
            );
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2Listen)
            ));
        }

        // Invalid SNI (empty, IP literal, bad char).
        for bad_sni in ["", "1.2.3.4", "bad_sni.example"] {
            let cfg = format!(
                "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\nsni = \"{bad_sni}\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
                config_toml(&private_key())
            );
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2Sni)
            ));
        }

        // Invalid base64url key: padding, invalid char, wrong length.
        let padded_key = format!("{good_key}=");
        for bad_key in [padded_key.as_str(), "not!valid!base64", "AQIDBA"] {
            let cfg = format!(
                "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{bad_key}\"\n",
                config_toml(&private_key())
            );
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2UserKey { index: 0 })
            ));
        }

        // Duplicate name and duplicate key.
        let key2 = URL_SAFE_NO_PAD.encode([
            9u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32,
        ]);
        let dup_name = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{key2}\"\n",
            config_toml(&private_key())
        );
        assert!(matches!(
            Config::from_toml_str(&dup_name).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::DuplicateName
            })
        ));
        let dup_key = format!(
            "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n\n[[v2.users]]\nname = \"laptop\"\nkey = \"{good_key}\"\n",
            config_toml(&private_key())
        );
        assert!(matches!(
            Config::from_toml_str(&dup_key).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::DuplicateKey
            })
        ));
    }

    #[test]
    fn optional_v2_tls_paths_validate_pair_and_clean_strings() {
        let good_key = URL_SAFE_NO_PAD.encode([
            1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32,
        ]);
        let build = |extra: &str| {
            format!(
                "{}\n\n[v2]\nlisten = \"127.0.0.1:8443\"\n{extra}\n[[v2.users]]\nname = \"phone\"\nkey = \"{good_key}\"\n",
                config_toml(&private_key())
            )
        };

        // Omitted paths default to None and keep existing configs valid.
        let config = Config::from_toml_str(&build("")).expect("omitted v2 tls paths valid");
        let v2 = config.v2.as_ref().expect("v2 section parsed");
        assert_eq!(v2.cert_path, None);
        assert_eq!(v2.key_path, None);

        // Both valid paths are accepted and preserved.
        let config = Config::from_toml_str(&build(
            "cert_path = \"/etc/beam/cert.pem\"\nkey_path = \"/etc/beam/key.pem\"\n",
        ))
        .expect("both tls paths valid");
        let v2 = config.v2.as_ref().expect("v2 section parsed");
        assert_eq!(v2.cert_path.as_deref(), Some("/etc/beam/cert.pem"));
        assert_eq!(v2.key_path.as_deref(), Some("/etc/beam/key.pem"));

        // Only cert_path is rejected as an incomplete pair.
        assert!(matches!(
            Config::from_toml_str(&build("cert_path = \"/etc/beam/cert.pem\"\n")).unwrap_err(),
            ConfigError::Validation(ValidationError::V2TlsPairIncomplete)
        ));

        // Only key_path is rejected as an incomplete pair.
        assert!(matches!(
            Config::from_toml_str(&build("key_path = \"/etc/beam/key.pem\"\n")).unwrap_err(),
            ConfigError::Validation(ValidationError::V2TlsPairIncomplete)
        ));

        // Empty strings and control characters are rejected.
        // TOML escape sequences decode to control characters in the config value.
        for bad_cert in ["", "bad\\u001bpath", "bad\\u000apath"] {
            let cfg = build(&format!(
                "cert_path = \"{bad_cert}\"\nkey_path = \"/etc/beam/key.pem\"\n"
            ));
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2TlsPathInvalid)
            ));
        }
        for bad_key in ["", "bad\\u001bpath", "bad\\u007fpath"] {
            let cfg = build(&format!(
                "cert_path = \"/etc/beam/cert.pem\"\nkey_path = \"{bad_key}\"\n"
            ));
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2TlsPathInvalid)
            ));
        }
    }

    fn v2_only_toml() -> String {
        r#"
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

[v2]
listen = "127.0.0.1:8443"

[[v2.users]]
name = "phone"
key = "AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8"
"#
        .to_owned()
    }

    #[test]
    fn v2_only_config_validates_without_v1_sections() {
        let config = Config::from_toml_str(&v2_only_toml()).expect("v2-only config must validate");
        assert!(config.v1().is_none());
        assert!(config.server.is_none());
        assert!(config.user.is_none());
        assert!(config.reality.is_none());
        assert_eq!(config.log.level, LogLevel::Warn);
        assert_eq!(config.limits.max_connections, 1024);
        let v2 = config.v2.as_ref().expect("v2 section present");
        assert_eq!(v2.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(v2.users.len(), 1);
    }

    #[test]
    fn v2_only_config_still_requires_log_limits_and_valid_v2() {
        let base = v2_only_toml();
        let log_block = "[log]\nlevel = \"warn\"\n\n";
        let limits_block = concat!(
            "[limits]\n",
            "max_connections = 1024\n",
            "max_udp_destinations = 2048\n",
            "max_preauth_per_ip = 128\n",
            "max_xudp_sessions = 256\n",
            "listen_backlog = 1024\n",
            "shutdown_drain_ms = 2000\n",
            "handshake_timeout_ms = 60000\n",
            "idle_timeout_ms = 300000\n\n",
        );
        for (name, input) in [
            ("log", base.replace(log_block, "")),
            ("limits", base.replace(limits_block, "")),
        ] {
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(matches!(error, ConfigError::Toml { .. }), "{name}: {error}");
            assert!(
                error
                    .to_string()
                    .contains(&format!("missing required section `[{name}]`")),
                "{name}: {error}"
            );
        }

        let no_users = base.split("[[v2.users]]").next().unwrap();
        let error = Config::from_toml_str(no_users).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::V2Users {
                source: crate::v2::auth::AuthConfigError::NoIdentities
            })
        ));
    }

    #[test]
    fn rejects_partial_v1_sections_and_configs_without_v1_or_v2() {
        let base = v2_only_toml();
        let partial_blocks = [
            ("server", "[server]\nlisten = \"127.0.0.1:443\"\n\n"),
            (
                "user",
                "[user]\nid = \"1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c\"\nflow = \"xtls-rprx-vision\"\n\n",
            ),
            (
                "reality",
                "[reality]\nprivate_key = \"ERERERERERERERERERERERERERERERERERERERERERE\"\nshort_ids = [\"deadbeefcafebabe\"]\nserver_names = [\"whatsapp.net\"]\ndest = \"whatsapp.net:443\"\n\n",
            ),
        ];
        for (name, block) in partial_blocks {
            let input = format!("{block}{base}");
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(
                    error,
                    ConfigError::Validation(ValidationError::V1SectionsIncomplete)
                ),
                "{name}: {error}"
            );
        }
        let server_and_user = format!(
            "[server]\nlisten = \"127.0.0.1:443\"\n\n[user]\nid = \"{TEST_UUID}\"\nflow = \"xtls-rprx-vision\"\n\n{base}"
        );
        assert!(matches!(
            Config::from_toml_str(&server_and_user).unwrap_err(),
            ConfigError::Validation(ValidationError::V1SectionsIncomplete)
        ));

        let v2_offset = base.find("[v2]").expect("v2 section in v2-only fixture");
        let without_v2 = &base[..v2_offset];
        let error = Config::from_toml_str(without_v2).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
        assert!(
            error
                .to_string()
                .contains("missing required section `[server]`"),
            "{error}"
        );

        let server_without_v2 = format!("[server]\nlisten = \"127.0.0.1:443\"\n\n{without_v2}");
        let error = Config::from_toml_str(&server_without_v2).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
        assert!(
            error
                .to_string()
                .contains("missing required section `[user]`"),
            "{error}"
        );
    }
}
