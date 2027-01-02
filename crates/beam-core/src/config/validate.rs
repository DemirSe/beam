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
use zeroize::Zeroizing;

use super::types::{
    Config, LimitsConfig, LogConfig, LogLevel, RawConfig, RawLimits, RawV2, V2Config, V2UserConfig,
};

/// Maximum config file size read by [`Config::from_path`]: 256 KiB, matching `crate::bounded_read`.
/// Real configs are far below it.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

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
    /// The configured connection limits need more descriptors than the service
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
    /// `v2.listen` is not a socket address or uses port 0.
    #[error("v2.listen must be an IP socket address written as `IP:PORT` with port 1..=65535")]
    V2Listen,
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
}

impl Config {
    /// Checks derived descriptor demand against the service's soft limit.
    ///
    /// The v2 estimate is intentionally conservative: each connection can own
    /// a TLS socket, a Direct stream, and relay descriptors, and pre-auth
    /// slots reserve descriptors before authentication. This catches
    /// configurations that pass scalar validation but would hit EMFILE under
    /// the service's `LimitNOFILE`.
    pub fn validate_fd_budget(&self, fd_limit: u64) -> Result<(), ValidationError> {
        let max_pending = self.limits.max_connections.clamp(16, 256);
        let effective_preauth = self.limits.max_preauth_per_ip.min(max_pending);
        let estimated = u64::from(self.limits.max_connections)
            .saturating_mul(4)
            .saturating_add(u64::from(effective_preauth))
            .saturating_add(256);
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
    const ROOT_SECTIONS: [&str; 3] = ["log", "limits", "v2"];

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
        let RawConfig { log, limits, v2 } = raw;
        let level = parse_log_level(&log.level)?;
        let limits = validate_limits(limits)?;
        let v2 = validate_v2(v2)?;

        Ok(Self {
            log: LogConfig { level },
            limits,
            v2,
        })
    }
}

const MAX_V2_REPLAY_WINDOW_SECS: u64 = 300;

fn validate_v2(raw: RawV2) -> Result<V2Config, ValidationError> {
    let listen: SocketAddr = raw.listen.parse().map_err(|_| ValidationError::V2Listen)?;
    if listen.port() == 0 {
        return Err(ValidationError::V2Listen);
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
        ktls: raw.ktls,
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

/// Returns true when `name` is a plausible ASCII DNS name.
///
/// This is the rule `v2.sni` uses. IP literals are rejected because TLS SNI
/// only permits DNS hostnames (RFC 6066).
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
    // `--check` and startup agree, instead of letting a derived constructor
    // fail later or letting a relay live forever.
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

    let mut deprecated = Vec::new();
    if raw.max_udp_destinations.is_some() {
        deprecated.push("max_udp_destinations");
    }
    if raw.max_xudp_sessions.is_some() {
        deprecated.push("max_xudp_sessions");
    }
    if raw.xudp_recv_buffer_bytes.is_some() {
        deprecated.push("xudp_recv_buffer_bytes");
    }

    Ok(LimitsConfig {
        max_connections: raw.max_connections,
        max_preauth_per_ip: raw.max_preauth_per_ip,
        listen_backlog: raw.listen_backlog,
        shutdown_drain_ms: raw.shutdown_drain_ms,
        handshake_timeout_ms: raw.handshake_timeout_ms,
        idle_timeout_ms: raw.idle_timeout_ms,
        deprecated,
    })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    const GOOD_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESEhMUFRYXGBkaGxwdHh8";
    const SECOND_KEY: &str = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8";

    fn config_toml(key: &str) -> String {
        format!(
            "[log]\n\
             level = \"warn\"\n\
             \n\
             [limits]\n\
             max_connections = 1024\n\
             max_preauth_per_ip = 128\n\
             listen_backlog = 1024\n\
             shutdown_drain_ms = 2000\n\
             handshake_timeout_ms = 60000\n\
             idle_timeout_ms = 300000\n\
             \n\
             [v2]\n\
             listen = \"127.0.0.1:8443\"\n\
             sni = \"whatsapp.net\"\n\
             \n\
             [[v2.users]]\n\
             name = \"phone\"\n\
             key = \"{key}\"\n"
        )
    }

    fn valid_config() -> Config {
        Config::from_toml_str(&config_toml(GOOD_KEY)).expect("test config must be valid")
    }

    #[test]
    fn parses_valid_v2_only_config() {
        let config = valid_config();
        assert_eq!(config.log.level, LogLevel::Warn);
        assert_eq!(config.limits.max_connections, 1024);
        assert_eq!(config.limits.max_preauth_per_ip, 128);
        assert_eq!(config.limits.listen_backlog, 1024);
        assert_eq!(config.limits.shutdown_drain_ms, 2_000);
        assert_eq!(config.limits.handshake_timeout_ms, 60_000);
        assert_eq!(config.limits.idle_timeout_ms, 300_000);
        assert_eq!(config.v2.listen, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(config.v2.sni, "whatsapp.net");
        assert_eq!(config.v2.replay_window_secs, 60);
        assert!(!config.v2.allow_private_egress);
        assert!(config.v2.ktls);
        assert_eq!(config.v2.cert_path, None);
        assert_eq!(config.v2.key_path, None);
        assert_eq!(config.v2.users.len(), 1);
        assert_eq!(config.v2.users[0].name, "phone");
    }

    #[test]
    fn parses_explicit_v2_fields_and_limits_defaults() {
        let input = config_toml(GOOD_KEY)
            .replace(
                "max_preauth_per_ip = 128\nlisten_backlog = 1024\nshutdown_drain_ms = 2000\n",
                "",
            )
            .replace(
                "sni = \"whatsapp.net\"",
                "sni = \"example.com\"\n\
                 replay_window_secs = 30\n\
                 allow_private_egress = true\n\
                 ktls = false\n\
                 cert_path = \"/etc/beam/cert.pem\"\n\
                 key_path = \"/etc/beam/key.pem\"",
            );
        let config = Config::from_toml_str(&input).expect("explicit v2 config must validate");
        assert_eq!(config.limits.max_preauth_per_ip, 128);
        assert_eq!(config.limits.listen_backlog, 1024);
        assert_eq!(config.limits.shutdown_drain_ms, 2_000);
        assert_eq!(config.v2.sni, "example.com");
        assert_eq!(config.v2.replay_window_secs, 30);
        assert!(config.v2.allow_private_egress);
        assert!(!config.v2.ktls);
        assert_eq!(config.v2.cert_path.as_deref(), Some("/etc/beam/cert.pem"));
        assert_eq!(config.v2.key_path.as_deref(), Some("/etc/beam/key.pem"));
    }

    #[test]
    fn validate_fd_budget_rejects_above_the_limit() {
        let config = valid_config();
        assert!(config.validate_fd_budget(65_536).is_ok());
        let error = config
            .validate_fd_budget(1_000)
            .expect_err("low descriptor limit must fail");
        assert!(matches!(error, ValidationError::FdBudget { .. }));
    }

    #[test]
    fn validate_fd_budget_clamps_preauth_per_ip_to_pending_slots() {
        let mut config = valid_config();
        config.limits.max_connections = 1_024;
        config.limits.max_preauth_per_ip = 65_536;
        assert!(config.validate_fd_budget(65_536).is_ok());
    }

    #[test]
    fn shutdown_drain_ms_accepts_10000_and_rejects_10001() {
        let at_cap =
            config_toml(GOOD_KEY).replace("shutdown_drain_ms = 2000", "shutdown_drain_ms = 10000");
        let config = Config::from_toml_str(&at_cap).expect("10000 ms drain must be accepted");
        assert_eq!(config.limits.shutdown_drain_ms, 10_000);

        let over_cap =
            config_toml(GOOD_KEY).replace("shutdown_drain_ms = 2000", "shutdown_drain_ms = 10001");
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
        let parsed: Config = config_toml(GOOD_KEY).parse().unwrap();
        assert_eq!(parsed, valid_config());

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("beam.toml");
        std::fs::write(&path, config_toml(GOOD_KEY)).unwrap();

        let loaded = Config::from_path(&path).unwrap();
        assert_eq!(loaded, valid_config());
    }

    #[test]
    fn rejects_unknown_fields() {
        let nested = config_toml(GOOD_KEY).replace(
            "[v2]\nlisten = \"127.0.0.1:8443\"",
            "[v2]\nlisten = \"127.0.0.1:8443\"\nunexpected = true",
        );
        let error = Config::from_toml_str(&nested).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");

        let top_level = format!("{}\n[unexpected]\nvalue = true\n", config_toml(GOOD_KEY));
        let error = Config::from_toml_str(&top_level).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
    }

    #[test]
    fn rejects_removed_v1_sections() {
        let base = config_toml(GOOD_KEY);
        let v1_blocks = [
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
        for (name, block) in v1_blocks {
            let input = format!("{block}{base}");
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(error, ConfigError::Toml { .. }),
                "{name} section must be rejected: {error}"
            );
        }

        let v1_only = "[server]\nlisten = \"127.0.0.1:443\"\n\n\
             [user]\nid = \"1b4e28ba-2fa1-4d6b-8a3c-1f9d6e2b7a0c\"\nflow = \"xtls-rprx-vision\"\n\n\
             [reality]\nprivate_key = \"ERERERERERERERERERERERERERERERERERERERERERE\"\nshort_ids = [\"deadbeefcafebabe\"]\nserver_names = [\"whatsapp.net\"]\ndest = \"whatsapp.net:443\"\n\n\
             [log]\nlevel = \"warn\"\n\n\
             [limits]\nmax_connections = 1024\nhandshake_timeout_ms = 60000\nidle_timeout_ms = 300000\n";
        let error = Config::from_toml_str(v1_only).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
    }

    #[test]
    fn accepts_ignores_and_lists_deprecated_v1_limits() {
        let base = config_toml(GOOD_KEY);
        let cases = [
            ("max_udp_destinations = 64\n", "max_udp_destinations"),
            ("max_xudp_sessions = 256\n", "max_xudp_sessions"),
            (
                "xudp_recv_buffer_bytes = 131072\n",
                "xudp_recv_buffer_bytes",
            ),
        ];
        for (line, name) in cases {
            let input = base.replace(
                "max_connections = 1024\n",
                &format!("max_connections = 1024\n{line}"),
            );
            let config = Config::from_toml_str(&input).expect("deprecated limit must be accepted");
            assert_eq!(config.limits.deprecated, [name]);
            assert_eq!(config.limits.max_connections, 1024);
            assert_eq!(config.limits.max_preauth_per_ip, 128);
            assert_eq!(config.limits.listen_backlog, 1024);
            assert_eq!(config.limits.shutdown_drain_ms, 2_000);
            assert_eq!(config.limits.handshake_timeout_ms, 60_000);
            assert_eq!(config.limits.idle_timeout_ms, 300_000);
        }

        let all = base.replace(
            "max_connections = 1024\n",
            "max_connections = 1024\nmax_udp_destinations = 64\nmax_xudp_sessions = 256\nxudp_recv_buffer_bytes = 131072\n",
        );
        let config = Config::from_toml_str(&all).expect("all deprecated limits must be accepted");
        assert_eq!(
            config.limits.deprecated,
            [
                "max_udp_destinations",
                "max_xudp_sessions",
                "xudp_recv_buffer_bytes"
            ]
        );
        assert!(valid_config().limits.deprecated.is_empty());
    }

    #[test]
    fn rejects_unknown_limits() {
        let input = config_toml(GOOD_KEY).replace(
            "max_connections = 1024\n",
            "max_connections = 1024\nunknown_limit = 64\n",
        );
        let error = Config::from_toml_str(&input).unwrap_err();
        assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
    }

    #[test]
    fn missing_required_sections_identify_the_section_without_leaking_secrets() {
        const CANARY: &str = "SUPERSECRET-CANARY-MISSING-SECTION";
        let full = config_toml(GOOD_KEY).replace(GOOD_KEY, CANARY);
        let log_block = "[log]\nlevel = \"warn\"\n\n";
        let limits_block = "[limits]\n\
             max_connections = 1024\n\
             max_preauth_per_ip = 128\n\
             listen_backlog = 1024\n\
             shutdown_drain_ms = 2000\n\
             handshake_timeout_ms = 60000\n\
             idle_timeout_ms = 300000\n\n";
        let v2_block = "[v2]\n\
             listen = \"127.0.0.1:8443\"\n\
             sni = \"whatsapp.net\"\n\
             \n\
             [[v2.users]]\n\
             name = \"phone\"\n\
             key = \"SUPERSECRET-CANARY-MISSING-SECTION\"\n";
        for (name, block) in [
            ("log", log_block),
            ("limits", limits_block),
            ("v2", v2_block),
        ] {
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
    }

    #[test]
    fn rejects_wrong_types_without_leaking_values() {
        const CANARY: &str = "SUPERSECRET-CANARY-0123456789";
        let replacements = [
            (
                "max_connections = 1024",
                format!("max_connections = \"{CANARY}\""),
            ),
            (
                "max_preauth_per_ip = 128",
                format!("max_preauth_per_ip = \"{CANARY}\""),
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
                "listen = \"127.0.0.1:8443\"",
                format!("listen = [\"{CANARY}\"]"),
            ),
            ("sni = \"whatsapp.net\"", format!("sni = [\"{CANARY}\"]")),
            ("level = \"warn\"", format!("level = [\"{CANARY}\"]")),
            ("name = \"phone\"", format!("name = [\"{CANARY}\"]")),
            (
                &format!("key = \"{GOOD_KEY}\""),
                format!("key = [\"{CANARY}\"]"),
            ),
        ];
        for (old, new) in replacements {
            let base = config_toml(GOOD_KEY);
            let input = base.replace(old, &new);
            assert_ne!(input, base, "replacement for {old:?} did not apply");
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(matches!(error, ConfigError::Toml { .. }), "{error}");
            assert!(!error.to_string().contains(CANARY), "{error}");
        }
    }

    #[test]
    fn rejects_port_zero_and_invalid_v2_listener() {
        for bad_listen in ["127.0.0.1:0", "not-an-addr", "127.0.0.1:70000"] {
            let input = config_toml(GOOD_KEY).replace(
                "listen = \"127.0.0.1:8443\"",
                &format!("listen = \"{bad_listen}\""),
            );
            let error = Config::from_toml_str(&input).unwrap_err();
            assert!(
                matches!(error, ConfigError::Validation(ValidationError::V2Listen)),
                "{bad_listen}: {error}"
            );
        }
    }

    #[test]
    fn rejects_invalid_v2_settings() {
        use crate::v2::auth::AuthConfigError;

        let weak_key = URL_SAFE_NO_PAD.encode([0x42u8; 32]);

        // Empty users list.
        let empty_users = config_toml(GOOD_KEY).replace(
            &format!("[[v2.users]]\nname = \"phone\"\nkey = \"{GOOD_KEY}\"\n"),
            "",
        );
        assert_ne!(config_toml(GOOD_KEY), empty_users);
        assert!(matches!(
            Config::from_toml_str(&empty_users).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::NoIdentities
            })
        ));

        // Weak key.
        let error = Config::from_toml_str(&config_toml(&weak_key)).unwrap_err();
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::WeakKey
            })
        ));
        assert!(!error.to_string().contains(&weak_key));

        // Replay window boundaries: 0 rejected, 300 accepted, 301 rejected.
        for bad_window in [0u64, 301] {
            let replay_bad = config_toml(GOOD_KEY).replace(
                "sni = \"whatsapp.net\"",
                &format!("sni = \"whatsapp.net\"\nreplay_window_secs = {bad_window}"),
            );
            assert!(matches!(
                Config::from_toml_str(&replay_bad).unwrap_err(),
                ConfigError::Validation(ValidationError::V2ReplayWindowOutOfRange { max: 300 })
            ));
        }
        for ok_window in [1u64, 300] {
            let replay_ok = config_toml(GOOD_KEY).replace(
                "sni = \"whatsapp.net\"",
                &format!("sni = \"whatsapp.net\"\nreplay_window_secs = {ok_window}"),
            );
            assert_eq!(
                Config::from_toml_str(&replay_ok)
                    .expect("replay window boundary is valid")
                    .v2
                    .replay_window_secs,
                ok_window
            );
        }

        // Invalid SNI (empty, IP literal, bad char).
        for bad_sni in ["", "1.2.3.4", "bad_sni.example"] {
            let cfg = config_toml(GOOD_KEY)
                .replace("sni = \"whatsapp.net\"", &format!("sni = \"{bad_sni}\""));
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2Sni)
            ));
        }

        // Invalid base64url key: padding, invalid char, wrong length.
        let padded_key = format!("{GOOD_KEY}=");
        for bad_key in [padded_key.as_str(), "not!valid!base64", "AQIDBA"] {
            let cfg = config_toml(bad_key);
            assert!(matches!(
                Config::from_toml_str(&cfg).unwrap_err(),
                ConfigError::Validation(ValidationError::V2UserKey { index: 0 })
            ));
        }

        // Duplicate name and duplicate key.
        let dup_name = format!(
            "{}\n[[v2.users]]\nname = \"phone\"\nkey = \"{SECOND_KEY}\"\n",
            config_toml(GOOD_KEY)
        );
        assert!(matches!(
            Config::from_toml_str(&dup_name).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::DuplicateName
            })
        ));
        let dup_key = format!(
            "{}\n[[v2.users]]\nname = \"laptop\"\nkey = \"{GOOD_KEY}\"\n",
            config_toml(GOOD_KEY)
        );
        assert!(matches!(
            Config::from_toml_str(&dup_key).unwrap_err(),
            ConfigError::Validation(ValidationError::V2Users {
                source: AuthConfigError::DuplicateKey
            })
        ));
    }

    #[test]
    fn v2_tls_paths_validate_pair_and_clean_strings() {
        let build = |extra: &str| {
            config_toml(GOOD_KEY).replace(
                "sni = \"whatsapp.net\"",
                &format!("sni = \"whatsapp.net\"\n{extra}"),
            )
        };

        // Both valid paths are accepted and preserved.
        let config = Config::from_toml_str(&build(
            "cert_path = \"/etc/beam/cert.pem\"\nkey_path = \"/etc/beam/key.pem\"\n",
        ))
        .expect("both tls paths valid");
        assert_eq!(config.v2.cert_path.as_deref(), Some("/etc/beam/cert.pem"));
        assert_eq!(config.v2.key_path.as_deref(), Some("/etc/beam/key.pem"));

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

    #[test]
    fn rejects_unknown_log_level() {
        let input = config_toml(GOOD_KEY).replace("level = \"warn\"", "level = \"verbose\"");
        assert!(matches!(
            Config::from_toml_str(&input).unwrap_err(),
            ConfigError::Validation(ValidationError::LogLevel)
        ));
    }

    #[test]
    fn rejects_zero_limits() {
        for (name, value) in [
            ("max_connections", "1024"),
            ("max_preauth_per_ip", "128"),
            ("listen_backlog", "1024"),
            ("shutdown_drain_ms", "2000"),
            ("handshake_timeout_ms", "60000"),
            ("idle_timeout_ms", "300000"),
        ] {
            let input =
                config_toml(GOOD_KEY).replace(&format!("{name} = {value}"), &format!("{name} = 0"));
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
            config_toml(GOOD_KEY).replace("listen_backlog = 1024", "listen_backlog = 65536");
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
    fn rejects_timeouts_above_one_day() {
        for (name, value) in [
            ("handshake_timeout_ms", "60000"),
            ("idle_timeout_ms", "300000"),
        ] {
            let input = config_toml(GOOD_KEY)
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
            let input =
                config_toml(GOOD_KEY).replace(&format!("{name} = {value}"), &format!("{name} = 1"));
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
        let config = Config::from_toml_str(&config_toml(GOOD_KEY)).unwrap();
        let debug = format!("{config:?}");

        assert!(!debug.contains(GOOD_KEY), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
    }

    #[test]
    fn dns_name_validation() {
        for bad in [
            "bad..example",
            "127.0.0.1",
            "203.0.113.10",
            "::1",
            "2001:db8::1",
            "",
        ] {
            assert!(!is_plausible_dns_name(bad), "{bad:?} must be rejected");
        }
        for good in ["whatsapp.net", "123.example.com", "node.123", "localhost"] {
            assert!(is_plausible_dns_name(good), "{good:?} must be accepted");
        }
    }

    #[test]
    fn from_path_accepts_file_at_cap_and_rejects_above_it() {
        fn padded_to(target_len: usize) -> String {
            let base = config_toml(GOOD_KEY);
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
    fn shipped_example_config_is_rejected_for_weak_key() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let error = Config::from_path(&path).expect_err("the published sample must not validate");
        assert!(matches!(
            error,
            ConfigError::Validation(ValidationError::V2Users {
                source: crate::v2::auth::AuthConfigError::WeakKey
            })
        ));
    }

    #[test]
    fn shipped_client_example_v2_link_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.client.example.toml");
        let text = std::fs::read_to_string(&path).expect("client example exists");
        let doc: toml::Value = toml::from_str(&text).expect("client example is valid TOML");
        let link = doc
            .get("v2_link")
            .and_then(toml::Value::as_str)
            .expect("client example has v2_link");
        let parsed = crate::v2::link::parse(link).expect("client example v2_link parses");
        assert_eq!(parsed.host, "203.0.113.10");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.sni, "whatsapp.net");
        assert!(parsed.pin.is_some());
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
