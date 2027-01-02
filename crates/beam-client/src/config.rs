//! Strict TOML configuration for `beam-client`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use std::sync::Arc;

use beam_core::socket::SocketProtector;
use beam_core::v2::client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_STREAMS_PER_LANE, V2ClientConfig,
};
use beam_core::v2::link::{self, BeamV2Link};
use beam_tun::{
    DnsConfig, DnsUpstream, IpNet, RoutePolicy, TcpStackConfig, TunEngineConfig, UdpBridgeConfig,
};
use serde::Deserialize;

/// Maximum config file size read by [`ClientFileConfig::load`]: 256 KiB,
/// matching `beam_core::bounded_read`. Real configs are far below it.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Caller deadline for a config load whose `v2_link` host is a hostname:
/// the OS resolver has no deadline of its own, so the bounded entry points
/// abandon the wait after this long (the blocked thread keeps running to
/// the end of its resolver call and its result is dropped).
pub const HOSTNAME_RESOLUTION_DEADLINE: Duration = Duration::from_secs(10);

const TCP_STACK_BUFFER_BUDGET_BYTES: usize = 256 * 1024 * 1024;
const MIN_TCP_SOCKET_BUFFER_BYTES: usize = 64 * 1024;
const MAX_TCP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound for a v2 TLS/auth handshake.
const V2_MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound for a v2 client I/O deadline, matching the 24 h validation cap.
const V2_MAX_IO_TIMEOUT: Duration = Duration::from_secs(86_400);

/// Maximum number of `[tun] bypass_cidrs` entries.
const MAX_BYPASS_CIDRS: usize = 16;

/// Control-lane stream slots reserved for DoH and interactive streams on v2.
const V2_CONTROL_STREAM_RESERVE: usize = 32;

/// Derives the v2 UDP session cap from the active per-lane stream cap and
/// returns whether the request was clamped. At low lane caps the whole lane
/// stays reserved for DoH/control, so the cap never underflows or starves DoH.
fn clamp_v2_udp_sessions(requested: usize, max_streams_per_lane: usize) -> (usize, bool) {
    let reserve = V2_CONTROL_STREAM_RESERVE.min(max_streams_per_lane);
    let cap = max_streams_per_lane.saturating_sub(reserve);
    let clamped = requested.min(cap);
    (clamped, clamped < requested)
}

/// Derives per-direction TCP socket buffer size from `max_tcp_connections`
/// against a 256 MiB aggregate TCP stack budget, clamped to `64 KiB..=4 MiB`,
/// keeping memory safely under systemd's `MemoryHigh=384M` / `MemoryMax=512M`.
fn derive_tcp_socket_buffer_bytes(max_tcp_connections: usize) -> usize {
    let directions = max_tcp_connections.max(1).saturating_mul(2);
    (TCP_STACK_BUFFER_BUDGET_BYTES / directions)
        .clamp(MIN_TCP_SOCKET_BUFFER_BYTES, MAX_TCP_SOCKET_BUFFER_BYTES)
}

/// Top-level `beam-client` TOML configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFileConfig {
    /// Beam v2 `beam2://` link with a required certificate pin.
    #[serde(default)]
    pub v2_link: Option<String>,
    /// Whether Linux Direct connections may upgrade to kTLS (default true).
    #[serde(default = "default_true")]
    pub ktls: bool,
    #[serde(default)]
    pub tun: TunSection,
    #[serde(default)]
    pub dns: DnsSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub log: LogSection,
}

impl fmt::Debug for ClientFileConfig {
    /// Never prints `v2_link` because it carries the shared key and pin.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFileConfig")
            .field("v2_link", &self.v2_link.as_ref().map(|_| "<redacted>"))
            .field("ktls", &self.ktls)
            .field("tun", &self.tun)
            .field("dns", &self.dns)
            .field("limits", &self.limits)
            .field("log", &self.log)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunSection {
    #[serde(default = "default_tun_name")]
    pub name: String,
    #[serde(default = "default_tun_cidr")]
    pub address: String,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    #[serde(default = "default_true")]
    pub auto_route: bool,
    #[serde(default = "default_true")]
    pub reject_quic: bool,
    #[serde(default = "default_true")]
    pub drop_private_destinations: bool,
    /// Windows WFP kill-switch blocking non-excluded physical traffic (no-op on Linux).
    #[serde(default = "default_true")]
    pub strict_kill_switch: bool,
    /// Automatically connect when the Windows Service starts (no-op on Linux).
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    /// IPv4 LAN CIDRs kept outside the tunnel (canonical network addresses
    /// only, at most [`MAX_BYPASS_CIDRS`] entries).
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
}

impl Default for TunSection {
    fn default() -> Self {
        Self {
            name: default_tun_name(),
            address: default_tun_cidr(),
            mtu: default_mtu(),
            auto_route: true,
            reject_quic: true,
            drop_private_destinations: true,
            strict_kill_switch: true,
            auto_connect: true,
            bypass_cidrs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dns_upstream")]
    pub upstream: String,
    #[serde(default = "default_dns_cache_size")]
    pub cache_size: usize,
    #[serde(default = "default_dns_timeout_ms")]
    pub query_timeout_ms: u64,
    /// Seconds past TTL a cached answer may still be served stale
    /// (RFC 8767) while one background refresh runs; `0` disables it.
    #[serde(default = "default_dns_stale_grace_secs")]
    pub stale_grace_secs: u64,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: default_dns_upstream(),
            cache_size: default_dns_cache_size(),
            query_timeout_ms: default_dns_timeout_ms(),
            stale_grace_secs: default_dns_stale_grace_secs(),
        }
    }
}

/// User-tunable limits.
#[derive(Clone, Debug)]
pub struct LimitsSection {
    pub max_tcp_connections: usize,
    pub max_udp_sessions: usize,
    pub handshake_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    /// Whether `handshake_timeout_ms` was explicitly set in TOML; an omitted
    /// value keeps the v2 client's own 10 s default.
    handshake_timeout_overridden: bool,
    /// Whether `idle_timeout_ms` was explicitly set in TOML; an omitted value
    /// keeps the v2 client's own 10 s I/O default.
    idle_timeout_overridden: bool,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_tcp_connections: default_max_tcp(),
            max_udp_sessions: default_max_udp(),
            handshake_timeout_ms: default_handshake_timeout_ms(),
            idle_timeout_ms: default_idle_timeout_ms(),
            handshake_timeout_overridden: false,
            idle_timeout_overridden: false,
        }
    }
}

impl<'de> Deserialize<'de> for LimitsSection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawLimits {
            #[serde(default = "default_max_tcp")]
            max_tcp_connections: usize,
            #[serde(default = "default_max_udp")]
            max_udp_sessions: usize,
            #[serde(default)]
            handshake_timeout_ms: Option<u64>,
            #[serde(default)]
            idle_timeout_ms: Option<u64>,
        }

        let raw = RawLimits::deserialize(deserializer)?;
        Ok(Self {
            max_tcp_connections: raw.max_tcp_connections,
            max_udp_sessions: raw.max_udp_sessions,
            handshake_timeout_ms: raw
                .handshake_timeout_ms
                .unwrap_or_else(default_handshake_timeout_ms),
            idle_timeout_ms: raw.idle_timeout_ms.unwrap_or_else(default_idle_timeout_ms),
            handshake_timeout_overridden: raw.handshake_timeout_ms.is_some(),
            idle_timeout_overridden: raw.idle_timeout_ms.is_some(),
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSection {
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

/// WinTun adapter alias on Windows; the kernel-style interface name elsewhere.
#[cfg(windows)]
fn default_tun_name() -> String {
    "Beam".to_owned()
}
#[cfg(not(windows))]
fn default_tun_name() -> String {
    "beamtun0".to_owned()
}
fn default_tun_cidr() -> String {
    "172.19.0.1/30".to_owned()
}
fn default_mtu() -> usize {
    1500
}
fn default_true() -> bool {
    true
}
fn default_max_tcp() -> usize {
    256
}
fn default_max_udp() -> usize {
    256
}
fn default_handshake_timeout_ms() -> u64 {
    10_000
}
fn default_idle_timeout_ms() -> u64 {
    300_000
}
fn default_log_level() -> String {
    "info".to_owned()
}
fn default_dns_upstream() -> String {
    "https://1.1.1.1/dns-query".to_owned()
}
fn default_dns_cache_size() -> usize {
    4096
}
fn default_dns_timeout_ms() -> u64 {
    4_000
}
fn default_dns_stale_grace_secs() -> u64 {
    300
}

/// Errors returned while loading or validating `beam-client` configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Toml(String),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Extracts only a validated unknown-field name from a TOML parser message.
///
/// Parser messages can embed the offending value, which may be a pasted
/// credential. Only a short identifier-shaped field name is safe to keep.
fn toml_unknown_field_name(message: &str) -> Option<&str> {
    let rest = message
        .strip_prefix("unknown field `")
        .or_else(|| message.strip_prefix("unknown field \""))?;
    let end = rest.find(['`', '"'])?;
    let name = &rest[..end];
    (!name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(name)
}

/// Builds a sanitized `Toml` error carrying only a safe field name and the
/// source position. The parser's rendered message can contain the offending
/// value (for example a pasted key or link), so it is never propagated.
fn toml_parse_error(err: toml::de::Error, input: &str) -> ConfigError {
    let position = err.span().and_then(|span| {
        let before = input.get(..span.start)?;
        let line = before.matches('\n').count() + 1;
        let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
        Some((line, column))
    });
    let detail = match (position, toml_unknown_field_name(err.message())) {
        (Some((line, column)), Some(name)) => {
            format!("unknown field `{name}` at line {line}, column {column}")
        }
        (Some((line, column)), None) => {
            format!("TOML syntax or schema error at line {line}, column {column}")
        }
        (None, Some(name)) => format!("unknown field `{name}`"),
        (None, None) => "TOML syntax or schema error".to_owned(),
    };
    ConfigError::Toml(detail)
}

/// Fixed timeout error for a config load abandoned at the deadline.
fn resolution_timed_out() -> ConfigError {
    ConfigError::Invalid(
        "v2_link hostname resolution timed out; check DNS or use an IP literal".to_owned(),
    )
}

/// Runs `work` on a detached thread and waits at most `deadline` for it.
///
/// On expiry the thread is abandoned, not killed: a blocked OS resolver
/// call cannot be cancelled, so it runs to its own end and its result is
/// dropped when the channel receiver is gone.
const MAX_IN_FLIGHT_CONFIG_LOADS: usize = 8;
static IN_FLIGHT_CONFIG_LOADS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct ConfigLoadGuard;

impl ConfigLoadGuard {
    fn acquire() -> Result<Self, ConfigError> {
        let prev = IN_FLIGHT_CONFIG_LOADS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if prev >= MAX_IN_FLIGHT_CONFIG_LOADS {
            IN_FLIGHT_CONFIG_LOADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            return Err(ConfigError::Invalid(
                "too many config resolutions already in flight".to_owned(),
            ));
        }
        Ok(Self)
    }
}

impl Drop for ConfigLoadGuard {
    fn drop(&mut self) {
        IN_FLIGHT_CONFIG_LOADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn run_bounded<T, F>(deadline: Duration, work: F) -> Result<T, ConfigError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ConfigError> + Send + 'static,
{
    let guard = ConfigLoadGuard::acquire()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _guard = guard;
        let _ = tx.send(work());
    });
    match rx.recv_timeout(deadline) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(resolution_timed_out()),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(ConfigError::Invalid(
            "config load thread ended without a result".to_owned(),
        )),
    }
}

/// Async form of [`run_bounded`]: `spawn_blocking` raced against
/// [`HOSTNAME_RESOLUTION_DEADLINE`]; the blocking thread is abandoned on
/// expiry, not killed.
// The Windows service is the production caller; on other targets only the
// tests exercise it.
#[cfg_attr(not(windows), allow(dead_code))]
async fn run_blocking_bounded<T, F>(work: F) -> Result<T, ConfigError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ConfigError> + Send + 'static,
{
    let guard = ConfigLoadGuard::acquire()?;
    match tokio::time::timeout(
        HOSTNAME_RESOLUTION_DEADLINE,
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            work()
        }),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(join_err)) => Err(ConfigError::Invalid(format!(
            "config load task failed: {join_err}"
        ))),
        Err(_) => Err(resolution_timed_out()),
    }
}

/// Validated runtime configuration ready for `beam-tun`.
pub struct ValidatedConfig {
    pub tun_name: String,
    pub tun_cidr: String,
    /// Validated IPv4 LAN CIDRs that stay outside the tunnel.
    #[allow(dead_code)] // consumed by the Linux/Windows route guards
    pub bypass_cidrs: Vec<IpNet>,
    pub tun_dns_peer: Option<Ipv4Addr>,
    pub mtu: usize,
    pub auto_route: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub strict_kill_switch: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub auto_connect: bool,
    pub log_level: String,
    /// Every dial candidate IP (deduped); element 0 is the primary.
    #[allow(dead_code)]
    pub server_ips: Vec<IpAddr>,
    pub engine: TunEngineConfig,
    pub tcp_stack: TcpStackConfig,
    /// Parsed v2 link retained so the transport can be rebuilt with socket
    /// protectors after the Windows auto-route decision.
    v2_link: BeamV2Link,
}

impl fmt::Debug for ValidatedConfig {
    /// Never prints the v2 link or its key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedConfig")
            .field("tun_name", &self.tun_name)
            .field("tun_cidr", &self.tun_cidr)
            .field("bypass_cidrs", &self.bypass_cidrs)
            .field("tun_dns_peer", &self.tun_dns_peer)
            .field("mtu", &self.mtu)
            .field("auto_route", &self.auto_route)
            .field("strict_kill_switch", &self.strict_kill_switch)
            .field("auto_connect", &self.auto_connect)
            .field("log_level", &self.log_level)
            .field("server_ips", &self.server_ips)
            .field("engine", &self.engine)
            .field("tcp_stack", &self.tcp_stack)
            .finish()
    }
}

impl ValidatedConfig {
    /// Returns the primary server address in dial order.
    #[allow(dead_code)] // used by the CLI summary and IPC status paths
    pub fn primary_server_addr(&self) -> Option<SocketAddr> {
        self.engine.server_candidates().first().copied()
    }

    /// Rebuilds the v2 transport with the given socket protectors and refreshes
    /// route exclusions from the current candidate set.
    ///
    /// The Windows service calls this after deciding on `auto_route`.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set_socket_protectors(
        &mut self,
        protector_v4: Option<SocketProtector>,
        protector_v6: Option<SocketProtector>,
    ) -> Result<(), ConfigError> {
        let mut client = V2ClientConfig::from_link(&self.v2_link)
            .map_err(|err| ConfigError::Invalid(format!("v2_link: {err}")))?;
        let existing = self.engine.transport.client();
        client.connect_timeout = existing.connect_timeout;
        client.handshake_timeout = existing.handshake_timeout;
        client.io_timeout = existing.io_timeout;
        client.upstream_tcp_user_timeout = existing.upstream_tcp_user_timeout;
        client.max_streams_per_lane = existing.max_streams_per_lane;
        client.ktls = existing.ktls;
        client.socket_protector = protector_v4;
        client.socket_protector_v6 = protector_v6;
        let candidates = self.engine.server_candidates();
        let transport = Arc::new(beam_tun::V2EngineConfig::new(client, candidates));
        self.server_ips = transport.server_candidate_ips();
        self.engine.route.exclude_ips = self.server_ips.clone().into();
        self.engine.transport = transport;
        Ok(())
    }
}

impl ClientFileConfig {
    /// Loads and validates a TOML configuration file from disk.
    pub fn load(path: &Path) -> Result<ValidatedConfig, ConfigError> {
        // Both warnings below: eprintln! covers the pre-subscriber foreground
        // path; tracing::warn! reaches the service log once installed.
        if let Some(warning) = check_config_permissions(path) {
            eprintln!("{warning}");
            tracing::warn!("{warning}");
        }
        let raw = beam_core::bounded_read::read_bounded_text(
            path,
            MAX_CONFIG_BYTES,
            "config file is larger than the 256 KiB bound",
        )?;
        let cfg = Self::parse_toml(&raw)?;
        cfg.validate()
    }

    /// Parses TOML configuration text and rejects legacy `[server]` sections
    /// with a clear error instead of the generic unknown-field message.
    fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        match toml::from_str(raw) {
            Ok(cfg) => Ok(cfg),
            Err(err) => {
                let message = err.message();
                if message.contains("unknown field `server`")
                    || message.contains("unknown field \"server\"")
                {
                    Err(ConfigError::Invalid(
                        "config must not contain [server]; use v2_link with a beam2:// link"
                            .to_owned(),
                    ))
                } else {
                    Err(toml_parse_error(err, raw))
                }
            }
        }
    }

    /// Parses and validates TOML configuration text.
    pub fn parse_and_validate(raw: &str) -> Result<ValidatedConfig, ConfigError> {
        let cfg = Self::parse_toml(raw)?;
        cfg.validate()
    }

    /// Loads a config file under the caller deadline
    /// [`HOSTNAME_RESOLUTION_DEADLINE`].
    ///
    /// A hostname `v2_link` resolves through the blocking OS
    /// resolver, which has no caller-controlled deadline (resolv.conf
    /// timeout x attempts x search-domain expansion can be minutes on a
    /// broken resolver). The load runs on a detached thread and the wait
    /// is bounded: on expiry the thread is abandoned, not killed, and
    /// this returns a fixed timeout error. Its resolver call ends on its
    /// own and the value it computes is dropped.
    pub fn load_bounded(path: &Path) -> Result<ValidatedConfig, ConfigError> {
        let owned = path.to_path_buf();
        run_bounded(HOSTNAME_RESOLUTION_DEADLINE, move || Self::load(&owned))
    }

    /// Parses and validates config text under [`HOSTNAME_RESOLUTION_DEADLINE`];
    /// see [`Self::load_bounded`] for the abandon-on-timeout semantics.
    pub fn parse_and_validate_bounded(raw: &str) -> Result<ValidatedConfig, ConfigError> {
        let owned = raw.to_owned();
        run_bounded(HOSTNAME_RESOLUTION_DEADLINE, move || {
            Self::parse_and_validate(&owned)
        })
    }

    /// Async form of [`Self::load_bounded`]: the load runs on
    /// `spawn_blocking` raced against [`HOSTNAME_RESOLUTION_DEADLINE`], so a
    /// Tokio worker never blocks on the OS resolver. On expiry the blocking
    /// thread is abandoned (not killed); see [`Self::load_bounded`].
    #[cfg_attr(not(windows), allow(dead_code))]
    pub async fn load_bounded_async(path: &Path) -> Result<ValidatedConfig, ConfigError> {
        let owned = path.to_path_buf();
        run_blocking_bounded(move || Self::load(&owned)).await
    }

    fn validate(self) -> Result<ValidatedConfig, ConfigError> {
        // The lossy `EnvFilter::new` in the foreground runners silently falls
        // back to error-only for a bad directive; reject it here so `--check`
        // catches the typo.
        if !log_level_is_valid(&self.log.level) {
            return Err(ConfigError::Invalid(
                "log.level must be a tracing level or filter directive (e.g. \"info\" or \"beam_client=info\")"
                    .into(),
            ));
        }
        beam_sys::validate_ifname(&self.tun.name)
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;

        validate_ipv4_cidr(&self.tun.address)?;
        let bypass_cidrs = validate_bypass_cidrs(&self.tun.bypass_cidrs, &self.tun.address)?;

        if !(576..=9000).contains(&self.tun.mtu) {
            return Err(ConfigError::Invalid(format!(
                "tun.mtu {} must be between 576 and 9000",
                self.tun.mtu
            )));
        }

        if self.limits.max_tcp_connections == 0 || self.limits.max_tcp_connections > 4096 {
            return Err(ConfigError::Invalid(
                "limits.max_tcp_connections must be in 1..=4096".into(),
            ));
        }
        if self.limits.max_udp_sessions == 0 || self.limits.max_udp_sessions > 4096 {
            return Err(ConfigError::Invalid(
                "limits.max_udp_sessions must be in 1..=4096".into(),
            ));
        }
        if !(100..=86_400_000).contains(&self.limits.handshake_timeout_ms) {
            return Err(ConfigError::Invalid(
                "limits.handshake_timeout_ms must be in 100..=86400000".into(),
            ));
        }
        if !(1000..=86_400_000).contains(&self.limits.idle_timeout_ms) {
            return Err(ConfigError::Invalid(
                "limits.idle_timeout_ms must be in 1000..=86400000".into(),
            ));
        }

        let ClientFileConfig {
            v2_link,
            ktls,
            tun,
            dns,
            limits,
            log,
        } = self;

        let Some(v2_link) = v2_link else {
            return Err(ConfigError::Invalid(
                "config must specify v2_link (beam2:// link); [server] is not supported".into(),
            ));
        };

        IpNet::parse_cidr(&tun.address)
            .ok_or_else(|| ConfigError::Invalid("tun.address must be valid IPv4 CIDR".into()))?;
        let (tun_dns_peer, dns_cfg) = build_dns_settings(&dns, &tun.address)?;
        if let Some(DnsConfig {
            upstream: DnsUpstream::Doh { host, .. },
            ..
        }) = &dns_cfg
            && matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_)))
        {
            return Err(ConfigError::Invalid(
                "dns.upstream: v2 DoH does not support IPv6 literal hosts; use an IPv4 literal or hostname".into(),
            ));
        }

        // Link errors carry static reasons, never the input bytes.
        let parsed = link::parse(v2_link.trim())
            .map_err(|err| ConfigError::Invalid(format!("v2_link: {err}")))?;
        // `from_link` refuses a missing or malformed 43-char `pin=`.
        let mut v2_client = V2ClientConfig::from_link(&parsed)
            .map_err(|err| ConfigError::Invalid(format!("v2_link: {err}")))?
            .with_ktls(ktls);
        // Apply `[limits]` overrides on top of the v2 client defaults:
        // omitted fields keep connect 5 s, handshake 5 s, I/O 10 s,
        // and 128 streams per lane. Explicit overrides are capped so a
        // large v2 timeout or connection limit cannot park lanes or
        // exceed the server's default stream limit.
        if limits.handshake_timeout_overridden {
            let handshake =
                Duration::from_millis(limits.handshake_timeout_ms).min(V2_MAX_HANDSHAKE_TIMEOUT);
            v2_client.connect_timeout = handshake.min(DEFAULT_CONNECT_TIMEOUT);
            v2_client.handshake_timeout = handshake;
        }
        if limits.idle_timeout_overridden {
            v2_client.io_timeout =
                Duration::from_millis(limits.idle_timeout_ms).min(V2_MAX_IO_TIMEOUT);
        }
        v2_client.max_streams_per_lane =
            limits.max_tcp_connections.min(DEFAULT_MAX_STREAMS_PER_LANE);

        // Resolve last, after every cheap synchronous validation above,
        // and before the TUN exists: after `auto_route` installs the
        // default route the platform resolver would loop through our own
        // tunnel and DNS interceptor.
        let server_candidates = resolve_server_candidates(&parsed.host, parsed.port)?;
        if server_candidates.is_empty() {
            return Err(ConfigError::Invalid(
                "v2_link host resolved to no usable address".into(),
            ));
        }
        let transport = Arc::new(beam_tun::V2EngineConfig::new(
            v2_client,
            server_candidates.clone(),
        ));
        let server_ips = transport.server_candidate_ips();

        let max_tcp_connections = {
            let clamped = limits.max_tcp_connections.min(DEFAULT_MAX_STREAMS_PER_LANE);
            if limits.max_tcp_connections > clamped {
                tracing::warn!(
                    requested = limits.max_tcp_connections,
                    clamped,
                    "v2 limits.max_tcp_connections exceeds per-lane stream cap; clamping"
                );
            }
            clamped
        };
        let lane_cap = transport.client().max_streams_per_lane;
        let (max_udp_sessions, was_clamped) =
            clamp_v2_udp_sessions(limits.max_udp_sessions, lane_cap);
        if was_clamped {
            tracing::warn!(
                requested = limits.max_udp_sessions,
                clamped = max_udp_sessions,
                lane_cap,
                "v2 limits.max_udp_sessions exceeds Control-lane DoH headroom; clamping"
            );
        }

        let route = RoutePolicy {
            reject_quic: tun.reject_quic,
            drop_private_destinations: tun.drop_private_destinations,
            exclude_ips: server_ips.clone().into(),
            intercept_dns: dns_cfg.is_some(),
        };

        let engine = TunEngineConfig {
            transport,
            route,
            max_tcp_connections,
            // Same as `client.io_timeout`, so Linux write and read deadlines
            // stay as they were; read timeouts are exactly the classic cap.
            tcp_relay_idle_timeout: Some(Duration::from_millis(limits.idle_timeout_ms)),
            udp: UdpBridgeConfig {
                max_sessions: max_udp_sessions,
                idle_timeout: Duration::from_millis(limits.idle_timeout_ms.min(60_000)),
            },
            dns: dns_cfg,
            network_reset: None,
        };

        let tcp_stack = TcpStackConfig {
            mtu: tun.mtu,
            max_connections: max_tcp_connections,
            socket_buffer_bytes: derive_tcp_socket_buffer_bytes(max_tcp_connections),
            handshake_timeout_ms: limits.handshake_timeout_ms,
            idle_timeout_ms: limits.idle_timeout_ms,
        };

        Ok(ValidatedConfig {
            tun_name: tun.name,
            tun_cidr: tun.address,
            bypass_cidrs,
            tun_dns_peer,
            mtu: tun.mtu,
            auto_route: tun.auto_route,
            strict_kill_switch: tun.strict_kill_switch,
            auto_connect: tun.auto_connect,
            log_level: log.level,
            server_ips,
            engine,
            tcp_stack,
            v2_link: parsed,
        })
    }
}

/// Returns `true` when `spec` is a plain tracing level or a comma-separated
/// list of `target=level` directives that `EnvFilter` accepts.
///
/// `EnvFilter::try_new` alone is not enough: it accepts a bare target such as
/// `verbose!!` as a target directive at TRACE level, which the lossy
/// `EnvFilter::new` in the runners then applies as an error-only global
/// filter. A bare directive must therefore be a level name, and a target
/// must be a plain module-path-like name.
fn log_level_is_valid(spec: &str) -> bool {
    fn is_level_name(value: &str) -> bool {
        let value = value.trim();
        [
            "off", "error", "warn", "info", "debug", "trace", "1", "2", "3", "4", "5",
        ]
        .iter()
        .any(|level| value.eq_ignore_ascii_case(level))
    }
    fn is_valid_target(target: &str) -> bool {
        let target = target.trim();
        !target.is_empty()
            && target.split("::").all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
    }

    let spec = spec.trim();
    if spec.is_empty() || tracing_subscriber::EnvFilter::try_new(spec).is_err() {
        return false;
    }
    spec.split(',').all(|directive| {
        let directive = directive.trim();
        if directive.is_empty() {
            return false;
        }
        if is_level_name(directive) {
            return true;
        }
        match directive.split_once('=') {
            Some((target, level)) => is_valid_target(target) && is_level_name(level),
            None => false,
        }
    })
}

/// Resolves a validated `v2_link` host and port to dial candidates.
///
/// IP literals return one candidate; hostnames resolve through the platform
/// resolver to deduplicated, family-interleaved candidates capped at 16.
fn resolve_server_candidates(host: &str, port: u16) -> Result<Vec<SocketAddr>, ConfigError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    beam_core::happy_eyeballs::resolve_candidates_blocking(host, port).map_err(|_| {
        ConfigError::Invalid("v2_link host does not resolve to a usable address".into())
    })
}

fn derive_tun_peer_ipv4(cidr: &str) -> Option<Ipv4Addr> {
    let (addr_str, prefix_str) = cidr.split_once('/')?;
    let ip: Ipv4Addr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix >= 31 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let raw = u32::from(ip);
    let network = raw & mask;
    let broadcast = network | !mask;
    let candidate = if raw.wrapping_add(1) < broadcast {
        raw.wrapping_add(1)
    } else if raw.saturating_sub(1) > network {
        raw.saturating_sub(1)
    } else {
        return None;
    };
    Some(Ipv4Addr::from(candidate))
}

/// Validates the `[dns]` section and builds its runtime configuration.
fn build_dns_settings(
    dns: &DnsSection,
    tun_address: &str,
) -> Result<(Option<Ipv4Addr>, Option<DnsConfig>), ConfigError> {
    let tun_dns_peer = if dns.enabled {
        // Without a peer address the resolver has no tunnel address to
        // answer on, and DNS would stay in the clear while appearing routed.
        Some(derive_tun_peer_ipv4(tun_address).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "tun.address {} has no DNS peer address; with [dns] enabled = true the prefix must be <= /30",
                tun_address
            ))
        })?)
    } else {
        None
    };
    let dns_cfg = if dns.enabled {
        if dns.cache_size > 16_384 {
            return Err(ConfigError::Invalid(
                "dns.cache_size must be <= 16384".into(),
            ));
        }
        if dns.stale_grace_secs > 86_400 {
            return Err(ConfigError::Invalid(
                "dns.stale_grace_secs must be <= 86400 (0 disables serve-stale)".into(),
            ));
        }
        if !(200..=30_000).contains(&dns.query_timeout_ms) {
            return Err(ConfigError::Invalid(
                "dns.query_timeout_ms must be in 200..=30000".into(),
            ));
        }
        let upstream = DnsUpstream::parse(&dns.upstream)
            .map_err(|e| ConfigError::Invalid(format!("dns.upstream: {e}")))?;
        let mut cfg = DnsConfig::new(upstream);
        cfg.cache_size = dns.cache_size;
        cfg.query_timeout = Duration::from_millis(dns.query_timeout_ms);
        cfg.stale_grace = Duration::from_secs(dns.stale_grace_secs);
        cfg.tun_dns_peer = tun_dns_peer;
        Some(cfg)
    } else {
        None
    };
    Ok((tun_dns_peer, dns_cfg))
}

/// Checks whether a secrets-bearing client config file has overly permissive
/// Unix mode bits (world-accessible `0o007` or group-writable `0o020`).
///
/// Mirrors `beam` server's mode check: group-readable (`0640`) is permitted
/// for service deployments while world access (`0644`) and group write (`0660`)
/// return an operator-facing warning string.
#[cfg(unix)]
pub fn check_config_permissions(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    let mode = metadata.permissions().mode();
    let reason = if mode & 0o007 != 0 {
        "is accessible to other users; use 0600, or 0640 with a trusted group"
    } else if mode & 0o020 != 0 {
        "is group-writable; use 0600, or 0640 with a trusted group"
    } else {
        return None;
    };
    Some(format!(
        "warning: config file {} has mode {:03o} and {reason}",
        path.display(),
        mode & 0o777
    ))
}

#[cfg(not(unix))]
pub fn check_config_permissions(_path: &Path) -> Option<String> {
    None
}

fn validate_ipv4_cidr(cidr: &str) -> Result<(), ConfigError> {
    let (addr_str, prefix_str) = cidr.split_once('/').ok_or_else(|| {
        ConfigError::Invalid("tun.address must be IPv4 CIDR (e.g. 172.19.0.1/30)".into())
    })?;
    let _ip: Ipv4Addr = addr_str
        .parse()
        .map_err(|_| ConfigError::Invalid("tun.address has invalid IPv4 address".into()))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| ConfigError::Invalid("tun.address has invalid prefix length".into()))?;
    if !(1..=32).contains(&prefix) {
        return Err(ConfigError::Invalid(
            "tun.address prefix length must be 1..=32".into(),
        ));
    }
    Ok(())
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Parses a canonical IPv4 CIDR: dotted-quad IPv4 address, decimal prefix
/// `1..=32` with no leading zero, and zero host bits. `0.0.0.0/0` is rejected
/// explicitly before the host-bit check.
fn parse_canonical_ipv4_cidr(raw: &str) -> Result<(u32, u8), &'static str> {
    let (addr_str, prefix_str) = raw
        .split_once('/')
        .ok_or("must be an IPv4 CIDR (e.g. 192.168.1.0/24)")?;
    let ip: Ipv4Addr = addr_str
        .parse()
        .map_err(|_| "must be an IPv4 CIDR (e.g. 192.168.1.0/24)")?;
    if prefix_str.is_empty()
        || !prefix_str.bytes().all(|byte| byte.is_ascii_digit())
        || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
    {
        return Err("prefix length must be a decimal integer in 0..=32");
    }
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| "prefix length must be in 0..=32")?;
    if prefix > 32 {
        return Err("prefix length must be in 0..=32");
    }
    let raw_ip = u32::from(ip);
    if prefix == 0 {
        return if raw_ip == 0 {
            Err("0.0.0.0/0 is not allowed")
        } else {
            Err("must use the canonical network address (host bits must be zero)")
        };
    }
    let mask = ipv4_mask(prefix);
    if raw_ip & !mask != 0 {
        return Err("must use the canonical network address (host bits must be zero)");
    }
    Ok((raw_ip, prefix))
}

fn tun_ipv4_subnet(address: &str) -> Result<(u32, u8), ConfigError> {
    let (addr_str, prefix_str) = address.split_once('/').ok_or_else(|| {
        ConfigError::Invalid("tun.address must be IPv4 CIDR (e.g. 172.19.0.1/30)".into())
    })?;
    let ip: Ipv4Addr = addr_str
        .parse()
        .map_err(|_| ConfigError::Invalid("tun.address has invalid IPv4 address".into()))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| ConfigError::Invalid("tun.address has invalid prefix length".into()))?;
    if !(1..=32).contains(&prefix) {
        return Err(ConfigError::Invalid(
            "tun.address prefix length must be 1..=32".into(),
        ));
    }
    Ok((u32::from(ip), prefix))
}

/// Validates `[tun] bypass_cidrs` and returns the canonical parsed networks.
///
/// Entries must be canonical IPv4 CIDRs (network address, no host bits), at
/// most [`MAX_BYPASS_CIDRS`] of them, unique, not `0.0.0.0/0`, and not
/// overlapping the configured `tun.address` IPv4 subnet.
fn validate_bypass_cidrs(entries: &[String], tun_address: &str) -> Result<Vec<IpNet>, ConfigError> {
    if entries.len() > MAX_BYPASS_CIDRS {
        return Err(ConfigError::Invalid(format!(
            "tun.bypass_cidrs supports at most {MAX_BYPASS_CIDRS} entries, got {}",
            entries.len()
        )));
    }
    let (tun_ip, tun_prefix) = tun_ipv4_subnet(tun_address)?;
    let tun_mask = ipv4_mask(tun_prefix);
    let tun_net = tun_ip & tun_mask;
    let mut seen: Vec<(u32, u8)> = Vec::with_capacity(entries.len());
    let mut parsed: Vec<IpNet> = Vec::with_capacity(entries.len());
    for (index, raw) in entries.iter().enumerate() {
        let (network, prefix) = parse_canonical_ipv4_cidr(raw).map_err(|reason| {
            ConfigError::Invalid(format!("tun.bypass_cidrs[{index}] {reason}"))
        })?;
        if seen.contains(&(network, prefix)) {
            return Err(ConfigError::Invalid(format!(
                "tun.bypass_cidrs[{index}] duplicates an earlier CIDR entry"
            )));
        }
        let mask = ipv4_mask(prefix);
        let common = mask & tun_mask;
        if (network & common) == (tun_net & common) {
            return Err(ConfigError::Invalid(format!(
                "tun.bypass_cidrs[{index}] overlaps the configured TUN subnet ({tun_address})"
            )));
        }
        seen.push((network, prefix));
        parsed.push(IpNet::V4 { net: network, mask });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    const EXAMPLE: &str = include_str!("../../../config.client.example.toml");
    const TEST_V2_KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";

    fn test_v2_pin() -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5au8; 32])
    }

    fn test_v2_link(host_port: &str, pin: Option<&str>) -> String {
        let mut link = format!("beam2://{TEST_V2_KEY_B64}@{host_port}?sni=whatsapp.net&name=test");
        if let Some(pin) = pin {
            link.push_str("&pin=");
            link.push_str(pin);
        }
        link
    }

    fn v2_config(link: &str, dns_enabled: bool) -> String {
        format!(
            "v2_link = \"{link}\"\n\n\
             [tun]\nname = \"beamtun0\"\naddress = \"172.19.0.1/30\"\nmtu = 1500\n\
             auto_route = true\nreject_quic = true\n\n\
             [dns]\nenabled = {dns_enabled}\n\n\
             [log]\nlevel = \"info\"\n"
        )
    }

    #[test]
    fn example_client_config_validates() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert_eq!(cfg.tun_name, "beamtun0");
        assert_eq!(cfg.mtu, 1500);
        assert!(cfg.engine.route.reject_quic);
        assert_eq!(cfg.engine.max_tcp_connections, 128);
        assert_eq!(cfg.engine.udp.max_sessions, 96);
        assert_eq!(
            cfg.primary_server_addr().map(|a| a.to_string()).as_deref(),
            Some("203.0.113.10:8443")
        );
        assert_eq!(
            cfg.server_ips,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
        );
        assert!(
            cfg.engine
                .route
                .exclude_ips
                .contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
        );
    }

    #[test]
    fn ktls_defaults_true_and_accepts_false() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert!(cfg.engine.transport.client().ktls);
        let raw = EXAMPLE.replace("# ktls = true", "ktls = false");
        assert_ne!(raw, EXAMPLE, "example must contain the ktls comment");
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("ktls=false valid");
        assert!(!cfg.engine.transport.client().ktls);
        let bad = EXAMPLE.replace("# ktls = true", "ktls = \"yes\"");
        assert!(ClientFileConfig::parse_and_validate(&bad).is_err());
    }

    #[test]
    fn bounded_load_abandons_a_stalled_resolution_at_the_deadline() {
        let started = std::time::Instant::now();
        let err = run_bounded(Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok::<(), ConfigError>(())
        })
        .expect_err("stalled work must time out");
        assert!(started.elapsed() < Duration::from_secs(2));
        match err {
            ConfigError::Invalid(message) => assert!(message.contains("timed out"), "{message}"),
            other => panic!("unexpected error: {other:?}"),
        }
        let value =
            run_bounded(Duration::from_secs(5), || Ok::<u32, ConfigError>(7)).expect("fast work");
        assert_eq!(value, 7);
        assert!(ClientFileConfig::parse_and_validate_bounded(EXAMPLE).is_ok());
    }

    #[tokio::test]
    async fn bounded_async_load_validates_the_example_config() {
        let path = std::env::temp_dir().join(format!(
            "beam-client-bounded-async-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, EXAMPLE).expect("write temp config");
        let loaded = ClientFileConfig::load_bounded_async(&path).await;
        let _ = std::fs::remove_file(&path);
        assert!(loaded.is_ok(), "bounded async load must validate");
        assert_eq!(HOSTNAME_RESOLUTION_DEADLINE, Duration::from_secs(10));
    }

    #[test]
    fn server_section_is_rejected_and_missing_v2_link_is_rejected() {
        let with_server = format!(
            "[server]\naddress = \"203.0.113.10:443\"\nsni = \"whatsapp.net\"\n\
             public_key = \"{}\"\nshort_id = \"00\"\nuser_id = \"{}\"\n\n[tun]\nmtu = 1500\n",
            test_v2_pin(),
            "11111111-2222-3333-4444-555555555555"
        );
        let err = ClientFileConfig::parse_and_validate(&with_server)
            .expect_err("[server] must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("[server]") && message.contains("v2_link"),
            "{message}"
        );

        let both = format!(
            "v2_link = \"{}\"\n{with_server}",
            test_v2_link("127.0.0.1:8443", Some(&test_v2_pin()))
        );
        let err = ClientFileConfig::parse_and_validate(&both)
            .expect_err("[server] plus v2_link must be rejected");
        assert!(err.to_string().contains("[server]"), "{err}");

        let neither = "[tun]\nmtu = 1500\n";
        let err = ClientFileConfig::parse_and_validate(neither)
            .expect_err("missing v2_link must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("v2_link") && message.contains("[server]"),
            "{message}"
        );
    }

    #[test]
    fn hostname_server_resolves_all_candidates_and_excludes_them() {
        let pin = test_v2_pin();
        let link = test_v2_link("localhost:8443", Some(&pin));
        let cfg = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect("hostname config valid");
        let candidates = cfg.engine.server_candidates();
        assert!(!candidates.is_empty(), "localhost must resolve");
        assert!(candidates.len() <= beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES);
        assert!(candidates.iter().all(|addr| addr.port() == 8443));
        let expected_ips = cfg.engine.server_candidate_ips();
        assert_eq!(cfg.server_ips, expected_ips);
        for addr in &candidates {
            assert!(
                cfg.engine.route.exclude_ips.contains(addr.ip()),
                "exclude_ips must cover {}",
                addr.ip()
            );
        }
    }

    #[test]
    fn malformed_server_host_and_port_are_rejected() {
        let pin = test_v2_pin();
        for bad in [
            "beam.example.com",
            "203.0.113.10",
            "203.0.113.10:0",
            "[2001:db8::1]:443",
            "0x7f000001:443",
        ] {
            let link = format!("beam2://{TEST_V2_KEY_B64}@{bad}?sni=whatsapp.net&pin={pin}");
            let raw = v2_config(&link, false);
            assert!(
                ClientFileConfig::parse_and_validate(&raw).is_err(),
                "host {bad:?} must be rejected"
            );
        }
        // The helper keeps literals single and rejects port zero.
        assert_eq!(
            resolve_server_candidates("203.0.113.10", 8443).expect("ip"),
            vec![SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 8443))]
        );
        assert_eq!(
            resolve_server_candidates("2001:db8::1", 8443).expect("v6"),
            vec![SocketAddr::from((
                "2001:db8::1".parse::<Ipv6Addr>().expect("v6"),
                8443
            ))]
        );
    }

    #[test]
    fn dns_stale_grace_defaults_to_300_secs_accepts_zero_and_rejects_excess() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert_eq!(
            cfg.engine.dns.as_ref().expect("dns").stale_grace,
            Duration::from_secs(300)
        );
        let stripped: String = EXAMPLE
            .lines()
            .filter(|line| !line.trim_start().starts_with("stale_grace_secs"))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg = ClientFileConfig::parse_and_validate(&stripped).expect("stripped valid");
        assert_eq!(
            cfg.engine.dns.as_ref().expect("dns").stale_grace,
            Duration::from_secs(300)
        );
        assert_eq!(DnsSection::default().stale_grace_secs, 300);
        let off = EXAMPLE.replace("stale_grace_secs = 300", "stale_grace_secs = 0");
        let cfg = ClientFileConfig::parse_and_validate(&off).expect("zero grace valid");
        assert_eq!(
            cfg.engine.dns.as_ref().expect("dns").stale_grace,
            Duration::ZERO
        );
        let excessive = EXAMPLE.replace("stale_grace_secs = 300", "stale_grace_secs = 86401");
        assert!(ClientFileConfig::parse_and_validate(&excessive).is_err());
    }

    #[test]
    fn tun_dns_peer_is_wired_into_the_engine_dns_config() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        assert_eq!(cfg.tun_dns_peer, Some(peer));
        let dns = cfg.engine.dns.as_ref().expect("example DNS enabled");
        assert_eq!(dns.tun_dns_peer, Some(peer));
        assert_eq!(dns.tun_dns_peer, cfg.tun_dns_peer);
    }

    #[test]
    fn tun_drop_private_destinations_propagates_to_route_policy() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert!(cfg.engine.route.drop_private_destinations);
        let raw = EXAMPLE.replace(
            "reject_quic = true",
            "reject_quic = true\ndrop_private_destinations = false",
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("drop_private=false valid");
        assert!(!cfg.engine.route.drop_private_destinations);
    }

    #[test]
    fn windows_tun_flags_default_true_and_accept_explicit_false() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert!(cfg.strict_kill_switch);
        assert!(cfg.auto_connect);
        assert!(TunSection::default().strict_kill_switch);
        assert!(TunSection::default().auto_connect);
        let raw = EXAMPLE.replace(
            "reject_quic = true",
            "reject_quic = true\nstrict_kill_switch = false\nauto_connect = false",
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("explicit false valid");
        assert!(!cfg.strict_kill_switch);
        assert!(!cfg.auto_connect);
        assert_eq!(
            default_tun_name(),
            if cfg!(windows) { "Beam" } else { "beamtun0" }
        );
    }

    #[test]
    fn removed_config_keys_are_rejected() {
        let tun_key = ["reject", "_ipv6"].concat();
        let raw = EXAMPLE.replace(
            "reject_quic = true",
            &format!("reject_quic = true\n{tun_key} = false"),
        );
        assert_ne!(raw, EXAMPLE);
        assert!(ClientFileConfig::parse_and_validate(&raw).is_err());
        let dns_cases: Vec<(String, &str)> = vec![
            (["local", "_upstream"].concat(), "\"192.168.1.1:53\""),
            (["single", "_label", "_local"].concat(), "true"),
            (["local", "_suffixes"].concat(), "[\"lan\"]"),
            (["ipv4", "_only"].concat(), "true"),
        ];
        for (key, value) in dns_cases {
            let raw = EXAMPLE.replace(
                "upstream = \"https://1.1.1.1/dns-query\"",
                &format!("upstream = \"https://1.1.1.1/dns-query\"\n{key} = {value}"),
            );
            assert_ne!(raw, EXAMPLE, "dns anchor must exist for {key}");
            assert!(ClientFileConfig::parse_and_validate(&raw).is_err());
        }
        let section = ["by", "pass"].concat();
        let raw = format!("{EXAMPLE}\n[{section}]\ncidrs = []\n");
        assert!(ClientFileConfig::parse_and_validate(&raw).is_err());
    }

    #[test]
    fn rejects_invalid_log_level() {
        for level in ["verbose!!", "", "   "] {
            let raw = EXAMPLE.replace("level = \"info\"", &format!("level = \"{level}\""));
            assert_ne!(raw, EXAMPLE);
            assert!(ClientFileConfig::parse_and_validate(&raw).is_err());
        }
    }

    #[test]
    fn accepts_valid_log_level() {
        for level in [
            "INFO",
            "beam_client=info",
            "warn,beam_core::dns=debug",
            "off",
            "beam_client::tun=trace",
        ] {
            let raw = EXAMPLE.replace("level = \"info\"", &format!("level = \"{level}\""));
            assert_ne!(raw, EXAMPLE);
            assert!(ClientFileConfig::parse_and_validate(&raw).is_ok());
        }
    }

    #[test]
    fn rejects_unknown_field() {
        let bad = format!("{EXAMPLE}\nunknown_key = 1\n");
        assert!(ClientFileConfig::parse_and_validate(&bad).is_err());
    }

    #[test]
    fn rejects_invalid_tun_cidr() {
        let bad_cidr = EXAMPLE.replace("172.19.0.1/30", "--flag");
        assert!(ClientFileConfig::parse_and_validate(&bad_cidr).is_err());
    }

    #[test]
    fn parses_dns_section() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("valid config");
        assert!(cfg.engine.dns.is_some());
        assert!(cfg.engine.route.intercept_dns);
        let bad_dns = EXAMPLE.replace(
            "https://1.1.1.1/dns-query",
            "http://insecure.example/dns-query",
        );
        assert!(ClientFileConfig::parse_and_validate(&bad_dns).is_err());
    }

    #[test]
    fn tun_dns_peer_never_returns_subnet_broadcast() {
        assert_eq!(
            derive_tun_peer_ipv4("172.19.0.1/30"),
            Some(Ipv4Addr::new(172, 19, 0, 2))
        );
        assert_eq!(
            derive_tun_peer_ipv4("172.19.0.2/30"),
            Some(Ipv4Addr::new(172, 19, 0, 1))
        );
    }

    #[test]
    fn tcp_socket_buffer_budget_stays_bounded_across_connection_limits() {
        let default_cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config");
        assert_eq!(default_cfg.tcp_stack.max_connections, 128);
        assert_eq!(default_cfg.tcp_stack.socket_buffer_bytes, 1024 * 1024);
        let small = EXAMPLE.replace("max_tcp_connections = 256", "max_tcp_connections = 16");
        let small_cfg = ClientFileConfig::parse_and_validate(&small).expect("small config");
        assert_eq!(small_cfg.tcp_stack.socket_buffer_bytes, 4 * 1024 * 1024);
        let max = EXAMPLE.replace("max_tcp_connections = 256", "max_tcp_connections = 4096");
        let max_cfg = ClientFileConfig::parse_and_validate(&max).expect("max config");
        assert_eq!(max_cfg.tcp_stack.max_connections, 128);
        assert_eq!(max_cfg.tcp_stack.socket_buffer_bytes, 1024 * 1024);
    }

    #[test]
    fn custom_timeouts_propagate_into_tcp_stack_and_client() {
        let custom = EXAMPLE
            .replace(
                "handshake_timeout_ms = 10000",
                "handshake_timeout_ms = 4500",
            )
            .replace("idle_timeout_ms = 300000", "idle_timeout_ms = 90000");
        let cfg = ClientFileConfig::parse_and_validate(&custom).expect("custom timeouts valid");
        assert_eq!(cfg.tcp_stack.handshake_timeout_ms, 4500);
        assert_eq!(cfg.tcp_stack.idle_timeout_ms, 90_000);
        let client = cfg.engine.transport.client();
        assert_eq!(client.handshake_timeout, Duration::from_millis(4500));
        assert_eq!(client.io_timeout, Duration::from_millis(90_000));
    }

    #[cfg(unix)]
    #[test]
    fn config_permission_check_flags_world_accessible_and_group_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("beam-client-perm-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("client.toml");
        std::fs::write(&path, EXAMPLE).expect("write temp config");
        for (mode, expect_warn) in [(0o600, false), (0o640, false), (0o644, true), (0o660, true)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("set permissions");
            let warning = check_config_permissions(&path);
            assert_eq!(warning.is_some(), expect_warn);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_output_redacts_v2_link_key_and_pin() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let raw = v2_config(&link, false);
        let parsed: ClientFileConfig = toml::from_str(&raw).expect("v2 raw parses");
        let rendered = format!("{parsed:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        let validated = ClientFileConfig::parse_and_validate(&raw).expect("v2 valid");
        let validated_rendered = format!("{validated:?}");
        for rendered in [rendered.as_str(), validated_rendered.as_str()] {
            for secret in [link.as_str(), "beam2://", TEST_V2_KEY_B64, pin.as_str()] {
                assert!(
                    !rendered.contains(secret),
                    "leaked {secret} in debug output: {rendered}"
                );
            }
        }
    }

    #[test]
    fn valid_v2_config_parses_and_pre_resolves_candidates() {
        let pin = test_v2_pin();
        let link = test_v2_link("localhost:8443", Some(&pin));
        let cfg = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect("v2 config valid");
        let candidates = cfg.engine.server_candidates();
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|addr| addr.port() == 8443));
        assert_eq!(cfg.primary_server_addr(), candidates.first().copied());
        assert!(cfg.engine.dns.is_none());
        assert_eq!(cfg.tun_dns_peer, None);
        let expected_ips = cfg.engine.server_candidate_ips();
        assert_eq!(cfg.server_ips, expected_ips);
        for ip in &expected_ips {
            assert!(cfg.engine.route.exclude_ips.contains(*ip));
        }
    }

    #[test]
    fn v2_limits_propagate_into_v2_client_config() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let raw = format!(
            "v2_link = \"{link}\"\n\n\
             [tun]\nname = \"beamtun0\"\naddress = \"172.19.0.1/30\"\nmtu = 1500\n\
             auto_route = true\nreject_quic = true\n\n\
             [dns]\nenabled = false\n\n\
             [limits]\nmax_tcp_connections = 64\nmax_udp_sessions = 32\n\
             handshake_timeout_ms = 4500\nidle_timeout_ms = 5000\n\n\
             [log]\nlevel = \"info\"\n"
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("v2 limits config valid");
        let client = cfg.engine.transport.client();
        assert_eq!(client.connect_timeout, Duration::from_millis(4500));
        assert_eq!(client.handshake_timeout, Duration::from_millis(4500));
        assert_eq!(client.io_timeout, Duration::from_millis(5000));
        assert_eq!(client.max_streams_per_lane, 64);
        assert_eq!(cfg.engine.max_tcp_connections, 64);
        assert_eq!(cfg.engine.udp.max_sessions, 32);
        assert_eq!(cfg.tcp_stack.handshake_timeout_ms, 4500);
        assert_eq!(cfg.tcp_stack.idle_timeout_ms, 5000);
    }

    #[test]
    fn v2_limits_keep_safe_defaults_and_respect_bounded_io_timeout() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let defaults = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect("default v2 config valid");
        let client = defaults.engine.transport.client();
        assert_eq!(client.connect_timeout, Duration::from_millis(5_000));
        assert_eq!(client.handshake_timeout, Duration::from_millis(5_000));
        assert_eq!(client.io_timeout, Duration::from_millis(10_000));
        assert_eq!(client.max_streams_per_lane, 128);

        let other = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 64\nhandshake_timeout_ms = 4500\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&other).expect("v2 limits valid");
        assert_eq!(
            cfg.engine.transport.client().io_timeout,
            Duration::from_millis(10_000)
        );

        let large = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 4096\nmax_udp_sessions = 4096\n\
             handshake_timeout_ms = 86400000\nidle_timeout_ms = 300000\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&large).expect("bounded v2 config valid");
        let client = cfg.engine.transport.client();
        assert_eq!(client.connect_timeout, Duration::from_millis(5_000));
        assert_eq!(client.handshake_timeout, Duration::from_millis(10_000));
        assert_eq!(client.io_timeout, Duration::from_millis(300_000));
        assert_eq!(client.max_streams_per_lane, 128);
        assert_eq!(cfg.engine.max_tcp_connections, 128);
        assert_eq!(cfg.engine.udp.max_sessions, 96);
        assert_eq!(cfg.tcp_stack.max_connections, 128);

        let max = v2_config(&link, false)
            .replace("[log]", "[limits]\nidle_timeout_ms = 86400000\n\n[log]");
        let cfg = ClientFileConfig::parse_and_validate(&max).expect("max v2 timeout valid");
        assert_eq!(cfg.engine.transport.client().io_timeout, V2_MAX_IO_TIMEOUT);
    }

    #[test]
    fn v2_udp_cap_tracks_actual_lane_headroom() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let defaults = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect("default v2 config valid");
        assert_eq!(defaults.engine.transport.client().max_streams_per_lane, 128);
        assert_eq!(defaults.engine.udp.max_sessions, 96);

        let low = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 64\nmax_udp_sessions = 256\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&low).expect("64-lane v2 config valid");
        assert_eq!(cfg.engine.transport.client().max_streams_per_lane, 64);
        assert_eq!(cfg.engine.max_tcp_connections, 64);
        assert_eq!(cfg.engine.udp.max_sessions, 32);
        assert_eq!(cfg.engine.udp.max_sessions, 64 - V2_CONTROL_STREAM_RESERVE);

        for (tcp, expected_udp) in [(1, 0), (16, 0), (32, 0), (33, 1)] {
            let raw = v2_config(&link, false).replace(
                "[log]",
                &format!("[limits]\nmax_tcp_connections = {tcp}\nmax_udp_sessions = 4096\n\n[log]"),
            );
            let cfg = ClientFileConfig::parse_and_validate(&raw).expect("low-lane v2 config valid");
            assert_eq!(cfg.engine.transport.client().max_streams_per_lane, tcp);
            assert_eq!(cfg.engine.udp.max_sessions, expected_udp);
            let headroom = tcp - cfg.engine.udp.max_sessions;
            assert_eq!(headroom, V2_CONTROL_STREAM_RESERVE.min(tcp));
        }
        assert_eq!(clamp_v2_udp_sessions(256, 64), (32, true));
        assert_eq!(clamp_v2_udp_sessions(16, 64), (16, false));
        assert_eq!(clamp_v2_udp_sessions(4096, 16), (0, true));
        assert_eq!(clamp_v2_udp_sessions(1, 0), (0, true));
        assert_eq!(
            clamp_v2_udp_sessions(usize::MAX, usize::MAX),
            (usize::MAX - V2_CONTROL_STREAM_RESERVE, true)
        );
    }

    #[test]
    fn v2_rejects_ipv6_literal_doh_upstream_without_echoing_url() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let raw = v2_config(&link, true).replace(
            "[dns]\nenabled = true",
            "[dns]\nenabled = true\nupstream = \"https://[2606:4700:4700::1111]/tok-SECRET/dns-query\"",
        );
        let err = ClientFileConfig::parse_and_validate(&raw)
            .expect_err("v2 DoH IPv6 literal must be rejected");
        let message = err.to_string();
        assert!(message.contains("IPv6"), "{message}");
        for secret in [
            "2606:4700",
            "tok-SECRET",
            "dns-query",
            "[",
            link.as_str(),
            TEST_V2_KEY_B64,
            pin.as_str(),
        ] {
            assert!(!message.contains(secret), "leaked {secret} in {message}");
        }
    }

    #[test]
    fn v2_limits_out_of_range_are_rejected_without_leaking_link() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        for (setting, expected) in [
            (
                "max_tcp_connections = 0",
                "max_tcp_connections must be in 1..=4096",
            ),
            (
                "handshake_timeout_ms = 99",
                "handshake_timeout_ms must be in 100..=86400000",
            ),
            (
                "idle_timeout_ms = 999",
                "idle_timeout_ms must be in 1000..=86400000",
            ),
            (
                "idle_timeout_ms = 86400001",
                "idle_timeout_ms must be in 1000..=86400000",
            ),
        ] {
            let raw =
                v2_config(&link, false).replace("[log]", &format!("[limits]\n{setting}\n\n[log]"));
            let err = ClientFileConfig::parse_and_validate(&raw)
                .expect_err("invalid v2 limits must be rejected");
            let message = err.to_string();
            assert!(message.contains(expected), "{message}");
            for secret in [link.as_str(), TEST_V2_KEY_B64, pin.as_str(), "beam2://"] {
                assert!(
                    !message.contains(secret),
                    "secret leaked in error: {message}"
                );
            }
        }
    }

    #[test]
    fn v2_link_requires_a_certificate_pin() {
        let link = test_v2_link("127.0.0.1:8443", None);
        let err = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect_err("v2 link without pin must be rejected");
        let message = err.to_string();
        assert!(message.contains("pin"), "{message}");
        assert!(!message.contains(TEST_V2_KEY_B64), "{message}");
        assert!(!message.contains(&link), "{message}");
    }

    #[test]
    fn v2_link_accepts_built_in_dns() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let raw = v2_config(&link, true);
        let cfg = ClientFileConfig::parse_and_validate(&raw)
            .expect("v2 config with dns.enabled = true must be accepted");
        assert!(cfg.engine.route.intercept_dns);
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        assert_eq!(cfg.tun_dns_peer, Some(peer));
        let dns = cfg.engine.dns.as_ref().expect("dns config must be built");
        assert_eq!(dns.tun_dns_peer, Some(peer));
        assert_eq!(
            dns.upstream,
            DnsUpstream::Doh {
                host: "1.1.1.1".to_owned(),
                port: 443,
                path: "/dns-query".to_owned(),
            }
        );
        assert_eq!(dns.cache_size, 4096);
        assert_eq!(dns.query_timeout, Duration::from_millis(4000));
        assert_eq!(dns.stale_grace, Duration::from_secs(300));

        for (line, expected) in [
            ("cache_size = 16385", "dns.cache_size must be <= 16384"),
            (
                "stale_grace_secs = 86401",
                "dns.stale_grace_secs must be <= 86400",
            ),
            (
                "query_timeout_ms = 199",
                "dns.query_timeout_ms must be in 200..=30000",
            ),
            (
                "query_timeout_ms = 30001",
                "dns.query_timeout_ms must be in 200..=30000",
            ),
        ] {
            let bad = raw.replace(
                "[dns]\nenabled = true",
                &format!("[dns]\nenabled = true\n{line}"),
            );
            assert_ne!(bad, raw, "dns anchor must exist for {line}");
            let err = ClientFileConfig::parse_and_validate(&bad)
                .expect_err("invalid v2 dns setting must be rejected");
            assert!(err.to_string().contains(expected), "{err}");
        }
        let bad_upstream = raw.replace(
            "[dns]\nenabled = true",
            "[dns]\nenabled = true\nupstream = \"http://dns.example/tok-SECRET\"",
        );
        let err = ClientFileConfig::parse_and_validate(&bad_upstream)
            .expect_err("non-HTTPS upstream must be rejected");
        assert!(err.to_string().contains("dns.upstream"), "{err}");
        assert!(!err.to_string().contains("tok-SECRET"), "{err}");

        let bad_prefix = raw.replace("172.19.0.1/30", "172.19.0.1/31");
        let err = ClientFileConfig::parse_and_validate(&bad_prefix)
            .expect_err("tun.address without a DNS peer must be rejected");
        assert!(err.to_string().contains("prefix must be <= /30"), "{err}");
    }

    #[test]
    fn set_socket_protectors_rebuilds_transport_and_refreshes_exclusions() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let raw = format!("ktls = false\n{}", v2_config(&link, false));
        let mut cfg = ClientFileConfig::parse_and_validate(&raw).expect("valid");
        assert!(!cfg.engine.transport.client().ktls);
        let protector_v4: SocketProtector = Arc::new(|_| Ok(()));
        let protector_v6: SocketProtector = Arc::new(|_| Ok(()));
        let before_candidates = cfg.engine.server_candidates();
        cfg.set_socket_protectors(
            Some(Arc::clone(&protector_v4)),
            Some(Arc::clone(&protector_v6)),
        )
        .expect("rebuild transport");
        let client = cfg.engine.transport.client();
        assert!(
            client
                .socket_protector
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &protector_v4))
        );
        assert!(
            client
                .socket_protector_v6
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &protector_v6))
        );
        assert_eq!(cfg.engine.server_candidates(), before_candidates);
        assert!(!client.ktls, "rebuild must preserve ktls=false");
        for ip in cfg.engine.server_candidate_ips() {
            assert!(cfg.engine.route.exclude_ips.contains(ip));
        }
    }

    #[test]
    fn load_accepts_file_at_cap_and_rejects_above_it() {
        fn padded_to(target_len: usize) -> String {
            let pad_len = target_len - EXAMPLE.len() - 2;
            format!("{EXAMPLE}\n#{}", "x".repeat(pad_len))
        }
        let dir = std::env::temp_dir().join(format!(
            "beam-client-cap-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("client.toml");
        let at_cap = padded_to(MAX_CONFIG_BYTES as usize);
        assert_eq!(at_cap.len(), MAX_CONFIG_BYTES as usize);
        std::fs::write(&path, &at_cap).expect("write temp config");
        assert!(ClientFileConfig::load(&path).is_ok());
        let over_cap = padded_to(MAX_CONFIG_BYTES as usize + 1);
        std::fs::write(&path, &over_cap).expect("write temp config");
        let error = ClientFileConfig::load(&path).expect_err("oversized config must fail");
        match &error {
            ConfigError::Io(source) => assert_eq!(source.kind(), std::io::ErrorKind::InvalidData),
            other => panic!("oversized config must fail as Io, got {other:?}"),
        }
        assert!(!error.to_string().contains("xxxx"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_error_display_and_debug_do_not_contain_source_text() {
        let raw = "v2_link = \"beam2://secret [\n";
        let error = ClientFileConfig::parse_and_validate(raw).expect_err("must fail to parse");
        assert!(matches!(error, ConfigError::Toml(_)), "{error:?}");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains("secret"), "{display}");
        assert!(!debug.contains("secret"), "{debug}");
        assert!(display.contains("at line"), "{display}");
    }

    #[test]
    fn toml_error_redacts_wrong_typed_secret_values() {
        let raw = EXAMPLE.replace("mtu = 1500", "mtu = \"SECRETCANARY\"");
        assert_ne!(raw, EXAMPLE, "example missed the mtu line");
        let error = ClientFileConfig::parse_and_validate(&raw).expect_err("wrong type must fail");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains("SECRETCANARY"), "{display}");
        assert!(!debug.contains("SECRETCANARY"), "{debug}");
        assert!(display.contains("at line"), "{display}");
    }

    #[test]
    fn shipped_example_config_is_under_the_cap() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.client.example.toml");
        let len = std::fs::metadata(&path)
            .expect("example config exists")
            .len();
        assert!(len <= MAX_CONFIG_BYTES, "example is {len} bytes");
    }

    #[test]
    fn validates_tun_cidr_prefix_and_address() {
        assert!(validate_ipv4_cidr("172.19.0.1/30").is_ok());
        assert!(validate_ipv4_cidr("10.0.0.0/8").is_ok());
        assert!(validate_ipv4_cidr("192.168.1.1/32").is_ok());
        assert!(validate_ipv4_cidr("172.19.0.1/0").is_err());
        assert!(validate_ipv4_cidr("172.19.0.1/33").is_err());
        assert!(validate_ipv4_cidr("not-an-ip/30").is_err());
        assert!(validate_ipv4_cidr("172.19.0.1").is_err());
    }

    #[test]
    fn rejects_tun_address_without_dns_peer() {
        for cidr in ["172.19.0.1/31", "172.19.0.1/32"] {
            let raw = EXAMPLE.replace("172.19.0.1/30", cidr);
            let err = ClientFileConfig::parse_and_validate(&raw)
                .expect_err("tun.address without a DNS peer must fail");
            let message = err.to_string();
            assert!(
                message.contains("tun.address") && message.contains("<= /30"),
                "unexpected error for {cidr}: {message}"
            );
        }
        let dns_disabled = EXAMPLE
            .replace("172.19.0.1/30", "172.19.0.1/32")
            .replace("enabled = true", "enabled = false");
        assert!(ClientFileConfig::parse_and_validate(&dns_disabled).is_ok());
    }

    fn config_with_bypass_cidrs(entries: &[&str]) -> String {
        let list = entries
            .iter()
            .map(|entry| format!("{entry:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let anchor = "reject_quic = true";
        let raw = EXAMPLE.replace(anchor, &format!("{anchor}\nbypass_cidrs = [{list}]"));
        assert_ne!(raw, EXAMPLE, "reject_quic anchor must exist");
        raw
    }

    #[test]
    fn bypass_cidrs_defaults_to_empty() {
        assert!(TunSection::default().bypass_cidrs.is_empty());
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example valid");
        assert!(cfg.bypass_cidrs.is_empty());
        let stripped: String = EXAMPLE
            .lines()
            .filter(|line| !line.contains("bypass_cidrs"))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg = ClientFileConfig::parse_and_validate(&stripped).expect("no bypass key valid");
        assert!(cfg.bypass_cidrs.is_empty());
    }

    #[test]
    fn bypass_cidrs_accepts_rfc1918_lan_cidrs() {
        let raw = config_with_bypass_cidrs(&["192.168.1.0/24", "10.0.0.0/8"]);
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("valid LAN bypass");
        assert_eq!(
            cfg.bypass_cidrs,
            vec![
                IpNet::V4 {
                    net: u32::from(Ipv4Addr::new(192, 168, 1, 0)),
                    mask: u32::MAX << 8,
                },
                IpNet::V4 {
                    net: u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                    mask: u32::MAX << 24,
                },
            ]
        );
    }

    #[test]
    fn bypass_cidrs_rejects_more_than_16_entries() {
        let too_many: Vec<String> = (0..=16).map(|i| format!("10.{i}.0.0/16")).collect();
        let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
        let raw = config_with_bypass_cidrs(&refs);
        let err = ClientFileConfig::parse_and_validate(&raw).expect_err("17 entries fail");
        assert!(err.to_string().contains("at most 16"), "{err}");
        let allowed: Vec<String> = (0..16).map(|i| format!("10.{i}.0.0/16")).collect();
        let refs: Vec<&str> = allowed.iter().map(String::as_str).collect();
        let raw = config_with_bypass_cidrs(&refs);
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("16 entries valid");
        assert_eq!(cfg.bypass_cidrs.len(), 16);
    }

    #[test]
    fn bypass_cidrs_rejects_default_route() {
        let raw = config_with_bypass_cidrs(&["0.0.0.0/0"]);
        let err = ClientFileConfig::parse_and_validate(&raw).expect_err("default route fails");
        let message = err.to_string();
        assert!(
            message.contains("tun.bypass_cidrs") && message.contains("0.0.0.0/0"),
            "{message}"
        );
    }

    #[test]
    fn bypass_cidrs_rejects_ipv6() {
        for entry in ["2001:db8::/32", "fd00::/8", "::1/128"] {
            let raw = config_with_bypass_cidrs(&[entry]);
            let err = ClientFileConfig::parse_and_validate(&raw)
                .expect_err("IPv6 bypass entry must fail");
            assert!(err.to_string().contains("tun.bypass_cidrs"), "{err}");
        }
    }

    #[test]
    fn bypass_cidrs_rejects_duplicates() {
        let raw = config_with_bypass_cidrs(&["192.168.1.0/24", "192.168.1.0/24"]);
        let err = ClientFileConfig::parse_and_validate(&raw).expect_err("duplicate must fail");
        assert!(err.to_string().contains("duplicates"), "{err}");
    }

    #[test]
    fn bypass_cidrs_rejects_bad_syntax() {
        for entry in [
            "192.168.1.0",
            "192.168.1.0/33",
            "not-a-cidr",
            "",
            "192.168.1.0/",
            "192.168.1.0/24/4",
            " 192.168.1.0/24",
            "192.168.1.0/24 ",
            "192.168.1.0/024",
            "192.168.1.0/+24",
            "192.168.1.0/-1",
            "192.168.1.0/255.255.255.0",
        ] {
            let raw = config_with_bypass_cidrs(&[entry]);
            let err = ClientFileConfig::parse_and_validate(&raw)
                .expect_err("malformed bypass entry must fail");
            assert!(
                err.to_string().contains("tun.bypass_cidrs"),
                "{entry:?}: {err}"
            );
        }
    }

    #[test]
    fn bypass_cidrs_rejects_non_canonical_host_bits() {
        for entry in ["192.168.1.1/24", "10.1.2.3/8", "172.20.0.1/16"] {
            let raw = config_with_bypass_cidrs(&[entry]);
            let err = ClientFileConfig::parse_and_validate(&raw).expect_err("host bits must fail");
            let message = err.to_string();
            assert!(
                message.contains("tun.bypass_cidrs") && message.contains("canonical"),
                "{entry}: {message}"
            );
        }
    }

    #[test]
    fn bypass_cidrs_rejects_overlap_with_tun_subnet() {
        for entry in [
            "172.19.0.0/30",
            "172.19.0.0/24",
            "172.19.0.0/16",
            "172.16.0.0/12",
            "128.0.0.0/1",
        ] {
            let raw = config_with_bypass_cidrs(&[entry]);
            let err = ClientFileConfig::parse_and_validate(&raw)
                .expect_err("overlapping bypass entry must fail");
            let message = err.to_string();
            assert!(
                message.contains("tun.bypass_cidrs") && message.contains("overlaps"),
                "{entry}: {message}"
            );
        }
        let raw = config_with_bypass_cidrs(&["172.19.0.4/30"]);
        assert!(ClientFileConfig::parse_and_validate(&raw).is_ok());
        let raw = config_with_bypass_cidrs(&["10.1.0.0/24"]);
        let raw = raw.replace("172.19.0.1/30", "10.1.0.1/24");
        let err = ClientFileConfig::parse_and_validate(&raw)
            .expect_err("overlap with configured TUN subnet must fail");
        assert!(err.to_string().contains("overlaps"), "{err}");
    }
}
