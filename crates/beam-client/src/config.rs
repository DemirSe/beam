//! Strict TOML configuration for `beam-client`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use beam_core::client::BeamClientConfig;
use beam_core::reality::RealityClientConfig;
use beam_core::v2::client::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_STREAMS_PER_LANE, V2ClientConfig,
};
use beam_core::v2::link;
use beam_tun::{
    DEFAULT_XUDP_SHARDS, DnsConfig, DnsUpstream, IpNet, RoutePolicy, TcpStackConfig,
    TunEngineConfig, UdpBridgeConfig,
};
use serde::Deserialize;
use uuid::Uuid;

/// Maximum config file size read by [`ClientFileConfig::load`]: 256 KiB,
/// matching `beam_core::bounded_read`. Real configs are far below it.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Caller deadline for a config load whose `server.address` is a hostname:
/// the OS resolver has no deadline of its own, so the bounded entry points
/// abandon the wait after this long (the blocked thread keeps running to
/// the end of its resolver call and its result is dropped).
pub const HOSTNAME_RESOLUTION_DEADLINE: Duration = Duration::from_secs(10);

const TCP_STACK_BUFFER_BUDGET_BYTES: usize = 256 * 1024 * 1024;
const MIN_TCP_SOCKET_BUFFER_BYTES: usize = 64 * 1024;
const MAX_TCP_SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound for a v2 TLS/auth handshake, independent of the 24 h v1 limit.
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
    #[serde(default)]
    pub server: Option<ServerSection>,
    /// Explicit Beam v2 `beam2://` link, mutually exclusive with `[server]`.
    #[serde(default)]
    pub v2_link: Option<String>,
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
            .field("server", &self.server)
            .field("v2_link", &self.v2_link.as_ref().map(|_| "<redacted>"))
            .field("tun", &self.tun)
            .field("dns", &self.dns)
            .field("limits", &self.limits)
            .field("log", &self.log)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Server address (`ip:port` or `hostname:port`). A hostname resolves
    /// once here, before the TUN exists, and every resolved candidate is
    /// raced with Happy Eyeballs and excluded from the tunnel.
    pub address: String,
    /// Cover SNI hostname (e.g. `whatsapp.net`).
    pub sni: String,
    /// Server X25519 public key in base64url (no padding).
    pub public_key: String,
    /// Configured REALITY short id in hex (2..=16 even hex chars).
    pub short_id: String,
    /// VLESS user UUID.
    pub user_id: Uuid,
}

impl fmt::Debug for ServerSection {
    /// Redacts every credential so a debug-printed config cannot leak
    /// `public_key`, `short_id`, or `user_id` into logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerSection")
            .field("address", &self.address)
            .field("sni", &self.sni)
            .field("credentials", &"[REDACTED]")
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

/// User-tunable limits. The XUDP shard count is intentionally not a
/// user knob here: it is fixed by profile (4 on desktop, 2 on mobile,
/// clamped to `1..=8` in `beam-tun`), see `docs/COMPATIBILITY.md`.
#[derive(Clone, Debug)]
pub struct LimitsSection {
    pub max_tcp_connections: usize,
    pub max_udp_sessions: usize,
    pub handshake_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    /// Whether `handshake_timeout_ms` was explicitly set in TOML; an omitted
    /// value keeps the v2 client's own default instead of the v1 10 s default.
    handshake_timeout_overridden: bool,
    /// Whether `idle_timeout_ms` was explicitly set in TOML; an omitted value
    /// keeps the v2 client's 10 s I/O default instead of the v1 300 s default.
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

/// Builds a `Toml` error carrying the parser message and position only.
/// The parser's `Display` quotes the offending source line and its `Debug`
/// embeds the whole input, which can carry credentials (`user_id`,
/// `public_key`); both are printed to stderr on the foreground/`--check`
/// paths, so neither may propagate. The message itself names fields and
/// expectations (e.g. an unknown field), never source values.
fn toml_parse_error(err: toml::de::Error, input: &str) -> ConfigError {
    let message = err.message();
    let location = err
        .span()
        .and_then(|span| {
            let before = input.get(..span.start)?;
            let line = before.matches('\n').count() + 1;
            let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
            Some(format!("{message} at line {line}, column {column}"))
        })
        .unwrap_or_else(|| format!("{message} at unknown position"));
    ConfigError::Toml(location)
}

/// Fixed timeout error for a config load abandoned at the deadline.
fn resolution_timed_out() -> ConfigError {
    ConfigError::Invalid(
        "server.address hostname resolution timed out; check DNS or use an IP literal".to_owned(),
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

/// Validated Beam v2 client state ready to build a [`beam_tun::TunTransport`].
pub struct ValidatedV2Config {
    pub client: V2ClientConfig,
    pub server_candidates: Vec<SocketAddr>,
}

impl fmt::Debug for ValidatedV2Config {
    /// Keeps key material, TLS state, and pins out of diagnostics.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedV2Config")
            .field("client", &"<redacted>")
            .field("server_candidates", &self.server_candidates)
            .finish()
    }
}

/// Validated runtime configuration ready for `beam-tun`.
#[derive(Debug)]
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
    /// Every dial candidate IP (deduped, capped at
    /// `MAX_DIAL_CANDIDATES`); element 0 is the primary. Runtime route guards
    /// derive the same set from `TunTransport::server_candidate_ips`; this
    /// snapshot remains for validation tests and diagnostics.
    #[allow(dead_code)]
    pub server_ips: Vec<IpAddr>,
    pub engine: TunEngineConfig,
    pub tcp_stack: TcpStackConfig,
    /// Present when the config selected Beam v2 via `v2_link`.
    pub v2: Option<ValidatedV2Config>,
}

/// Published placeholder values from `config.client.example.toml`.
const SAMPLE_SERVER_ADDRESS: &str = "203.0.113.10:443";
const SAMPLE_PUBLIC_KEY: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
const SAMPLE_SHORT_ID: &str = "0123456789abcdef";

fn check_sample_placeholders(cfg: &ClientFileConfig) -> Option<String> {
    let server = cfg.server.as_ref()?;
    let mut fields = Vec::new();
    if server.address.trim() == SAMPLE_SERVER_ADDRESS {
        fields.push("server.address");
    }
    if server.public_key.trim() == SAMPLE_PUBLIC_KEY {
        fields.push("server.public_key");
    }
    if server.short_id.trim().eq_ignore_ascii_case(SAMPLE_SHORT_ID) {
        fields.push("server.short_id");
    }
    if server.user_id.is_nil() {
        fields.push("server.user_id");
    }
    if fields.is_empty() {
        None
    } else {
        Some(format!(
            "warning: config still holds published example value(s): {}; replace them before connecting",
            fields.join(", ")
        ))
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
        let cfg: Self = toml::from_str(&raw).map_err(|err| toml_parse_error(err, &raw))?;
        if let Some(warning) = check_sample_placeholders(&cfg) {
            eprintln!("{warning}");
            tracing::warn!("{warning}");
        }
        cfg.validate()
    }

    /// Parses and validates TOML configuration text.
    pub fn parse_and_validate(raw: &str) -> Result<ValidatedConfig, ConfigError> {
        let cfg: Self = toml::from_str(raw).map_err(|err| toml_parse_error(err, raw))?;
        cfg.validate()
    }

    /// Loads a config file under the caller deadline
    /// [`HOSTNAME_RESOLUTION_DEADLINE`].
    ///
    /// A hostname `server.address` resolves through the blocking OS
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
            server,
            v2_link,
            tun,
            dns,
            limits,
            log,
        } = self;

        let (tun_dns_peer, dns_cfg, client, server_ips, exclude_ips, v2) = match (server, v2_link) {
            (Some(server), None) => {
                let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(server.public_key.trim())
                    .map_err(|_| {
                        ConfigError::Invalid("server.public_key is not valid base64url".into())
                    })?;
                let public_key: [u8; 32] = pk_bytes.try_into().map_err(|_| {
                    ConfigError::Invalid("server.public_key must decode to 32 bytes".into())
                })?;
                if public_key == [0u8; 32] {
                    return Err(ConfigError::Invalid(
                        "server.public_key must not be all zeroes".into(),
                    ));
                }

                let reality = RealityClientConfig::new(public_key, &server.short_id, &server.sni)
                    .map_err(|e| ConfigError::Invalid(e.to_string()))?;

                IpNet::parse_cidr(&tun.address).ok_or_else(|| {
                    ConfigError::Invalid("tun.address must be valid IPv4 CIDR".into())
                })?;
                let (tun_dns_peer, dns_cfg) = build_dns_settings(&dns, &tun.address)?;

                // Resolve last, after every cheap synchronous validation above,
                // and before the TUN exists: after `auto_route` installs the
                // default route the platform resolver would loop through our own
                // tunnel and DNS interceptor. The blocking resolver itself has no
                // caller-controlled deadline (glibc bounds it by resolv.conf
                // timeout x attempts x search expansion), so production callers
                // use the bounded entry points (`load_bounded`,
                // `parse_and_validate_bounded`, and their async forms), which
                // abandon the wait after `HOSTNAME_RESOLUTION_DEADLINE` instead
                // of stalling startup, `--check`, or IPC threads on a broken
                // resolver. The abandoned thread is not killed; it finishes its
                // resolver call and drops the result.
                let server_candidates = resolve_server_candidates(&server.address)?;
                let Some(&server_addr) = server_candidates.first() else {
                    return Err(ConfigError::Invalid(
                        "server.address resolved to no usable address".into(),
                    ));
                };
                let mut client =
                    BeamClientConfig::new(server_addr, reality, *server.user_id.as_bytes());
                client.server_addrs = server_candidates[1..].to_vec();
                client.handshake_timeout = Duration::from_millis(limits.handshake_timeout_ms);
                client.idle_timeout = Duration::from_millis(limits.idle_timeout_ms);
                // Linux desktops get the same 256 KiB initial `TCP_NOTSENT_LOWAT`
                // as Android, inside the adaptive `TCP_INFO` tracker's 32-256 KiB
                // clamp. Windows has no `TCP_NOTSENT_LOWAT` / `TCP_INFO`, so it
                // stays `None`.
                #[cfg(target_os = "linux")]
                {
                    client.upstream_tcp_notsent_lowat = Some(256 * 1024);
                }

                let server_ips: Vec<IpAddr> = {
                    let mut ips = Vec::with_capacity(server_candidates.len());
                    for addr in &server_candidates {
                        if !ips.contains(&addr.ip()) {
                            ips.push(addr.ip());
                        }
                    }
                    ips
                };
                // Every candidate is excluded, not just the primary: whichever
                // address wins the Happy Eyeballs race must never route back into
                // the TUN it serves.
                let exclude_ips: Vec<IpAddr> =
                    server_candidates.iter().map(|addr| addr.ip()).collect();

                (tun_dns_peer, dns_cfg, client, server_ips, exclude_ips, None)
            }
            (None, Some(v2_link)) => {
                IpNet::parse_cidr(&tun.address).ok_or_else(|| {
                    ConfigError::Invalid("tun.address must be valid IPv4 CIDR".into())
                })?;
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
                    .map_err(|err| ConfigError::Invalid(format!("v2_link: {err}")))?;
                // Apply `[limits]` overrides on top of the v2 client defaults:
                // omitted fields keep connect 5 s, handshake 5 s, I/O 10 s,
                // and 128 streams per lane. Explicit overrides are capped so a
                // large v1 timeout or connection limit cannot park v2 lanes or
                // exceed the server's default stream limit.
                if limits.handshake_timeout_overridden {
                    let handshake = Duration::from_millis(limits.handshake_timeout_ms)
                        .min(V2_MAX_HANDSHAKE_TIMEOUT);
                    v2_client.connect_timeout = handshake.min(DEFAULT_CONNECT_TIMEOUT);
                    v2_client.handshake_timeout = handshake;
                }
                if limits.idle_timeout_overridden {
                    v2_client.io_timeout =
                        Duration::from_millis(limits.idle_timeout_ms).min(V2_MAX_IO_TIMEOUT);
                }
                v2_client.max_streams_per_lane =
                    limits.max_tcp_connections.min(DEFAULT_MAX_STREAMS_PER_LANE);

                let address = format!("{}:{}", parsed.host, parsed.port);
                let server_candidates = resolve_server_candidates(&address).map_err(|_| {
                    ConfigError::Invalid("v2_link host does not resolve to a usable address".into())
                })?;
                let Some(&server_addr) = server_candidates.first() else {
                    return Err(ConfigError::Invalid(
                        "v2_link host resolved to no usable address".into(),
                    ));
                };

                // `TunEngineConfig` still carries a v1 client shape. The v2
                // transport never dials it, so use a non-secret fail-closed
                // placeholder with the real resolved candidates.
                let reality = RealityClientConfig::new([0u8; 32], "00", parsed.sni.clone())
                    .map_err(|err| ConfigError::Invalid(format!("v2_link: {err}")))?;
                let mut client = BeamClientConfig::new(server_addr, reality, [0u8; 16]);
                client.server_addrs = server_candidates[1..].to_vec();
                client.handshake_timeout = Duration::from_millis(limits.handshake_timeout_ms);
                client.idle_timeout = Duration::from_millis(limits.idle_timeout_ms);
                #[cfg(target_os = "linux")]
                {
                    client.upstream_tcp_notsent_lowat = Some(256 * 1024);
                }

                let server_ips: Vec<IpAddr> = {
                    let mut ips = Vec::with_capacity(server_candidates.len());
                    for addr in &server_candidates {
                        if !ips.contains(&addr.ip()) {
                            ips.push(addr.ip());
                        }
                    }
                    ips
                };
                let exclude_ips = server_ips.clone();
                let v2 = ValidatedV2Config {
                    client: v2_client,
                    server_candidates,
                };
                (
                    tun_dns_peer,
                    dns_cfg,
                    client,
                    server_ips,
                    exclude_ips,
                    Some(v2),
                )
            }
            (Some(_), Some(_)) => {
                return Err(ConfigError::Invalid(
                    "config must specify exactly one of [server] or v2_link".into(),
                ));
            }
            (None, None) => {
                return Err(ConfigError::Invalid(
                    "config must specify [server] or v2_link".into(),
                ));
            }
        };

        let v2_active = v2.is_some();
        let max_tcp_connections = if v2_active {
            let clamped = limits.max_tcp_connections.min(DEFAULT_MAX_STREAMS_PER_LANE);
            if limits.max_tcp_connections > clamped {
                tracing::warn!(
                    requested = limits.max_tcp_connections,
                    clamped,
                    "v2 limits.max_tcp_connections exceeds per-lane stream cap; clamping"
                );
            }
            clamped
        } else {
            limits.max_tcp_connections
        };
        let max_udp_sessions = if let Some(v2) = &v2 {
            let lane_cap = v2.client.max_streams_per_lane;
            let (clamped, was_clamped) = clamp_v2_udp_sessions(limits.max_udp_sessions, lane_cap);
            if was_clamped {
                tracing::warn!(
                    requested = limits.max_udp_sessions,
                    clamped,
                    lane_cap,
                    "v2 limits.max_udp_sessions exceeds Control-lane DoH headroom; clamping"
                );
            }
            clamped
        } else {
            limits.max_udp_sessions
        };

        let route = RoutePolicy {
            reject_quic: tun.reject_quic,
            drop_private_destinations: tun.drop_private_destinations,
            exclude_ips: exclude_ips.into(),
            intercept_dns: dns_cfg.is_some(),
        };

        let engine = TunEngineConfig {
            client,
            route,
            max_tcp_connections,
            // Same as `client.idle_timeout`, so Linux write and read deadlines
            // stay as they were; read timeouts are exactly the classic cap.
            tcp_relay_idle_timeout: Some(Duration::from_millis(limits.idle_timeout_ms)),
            udp: UdpBridgeConfig {
                max_sessions: max_udp_sessions,
                idle_timeout: Duration::from_millis(limits.idle_timeout_ms.min(60_000)),
                max_shards: DEFAULT_XUDP_SHARDS,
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
            v2,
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

/// Resolves a configured `server.address` to its dial candidates.
///
/// An `ip:port` literal returns exactly one candidate (the unchanged fast
/// path). A `hostname:port` resolves through the platform resolver to all
/// usable addresses, deduplicated, family-interleaved, and capped at 16.
fn resolve_server_candidates(address: &str) -> Result<Vec<SocketAddr>, ConfigError> {
    let trimmed = address.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        // `1.2.3.4:0` parses fine but can never dial; reject it here like
        // the hostname path and the link parser do.
        if addr.port() == 0 {
            return Err(ConfigError::Invalid(
                "server.address port must be in 1..=65535".into(),
            ));
        }
        return Ok(vec![addr]);
    }
    let (host, port_text) = trimmed.rsplit_once(':').ok_or_else(|| {
        ConfigError::Invalid("server.address must be ip:port or hostname:port".into())
    })?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port_text
        .parse()
        .ok()
        .filter(|&port| port != 0)
        .ok_or_else(|| ConfigError::Invalid("server.address port must be in 1..=65535".into()))?;
    if host.is_empty() || host.contains(':') {
        return Err(ConfigError::Invalid(
            "server.address must be ip:port or hostname:port".into(),
        ));
    }
    // Reject legacy numeric forms (`2130706433`, `0x7f000001`) that glibc
    // would silently read as 127.0.0.1, and non-LDH labels: same rules as
    // the vless:// link parser.
    if beam_core::client::link::validate_host(host).is_err() {
        return Err(ConfigError::Invalid(
            "server.address must be ip:port or hostname:port".into(),
        ));
    }
    beam_core::happy_eyeballs::resolve_candidates_blocking(host, port).map_err(|_| {
        ConfigError::Invalid("server.address hostname does not resolve to a usable address".into())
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

/// Validates the `[dns]` section and builds its runtime configuration. Both
/// the v1 and v2 branches use this same validation and peer derivation.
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

    const EXAMPLE: &str = include_str!("../../../config.client.example.toml");

    #[test]
    fn example_client_config_validates() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert_eq!(cfg.tun_name, "beamtun0");
        assert_eq!(cfg.mtu, 1500);
        assert!(cfg.engine.route.reject_quic);
    }

    #[test]
    fn bounded_load_abandons_a_stalled_resolution_at_the_deadline() {
        // A stalled unit of work must fail at the deadline, not when the
        // work eventually finishes: the OS resolver has no deadline of
        // its own, so this is the only bound a caller gets.
        let started = std::time::Instant::now();
        let err = run_bounded(Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok::<(), ConfigError>(())
        })
        .expect_err("stalled work must time out");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "wait was abandoned at the deadline, took {:?}",
            started.elapsed()
        );
        match err {
            ConfigError::Invalid(message) => assert!(message.contains("timed out"), "{message}"),
            other => panic!("unexpected error: {other:?}"),
        }
        // Fast work passes through untouched.
        let value =
            run_bounded(Duration::from_secs(5), || Ok::<u32, ConfigError>(7)).expect("fast work");
        assert_eq!(value, 7);
        // The bounded public entry point validates the example config.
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
        // The async race uses the same fixed deadline constant.
        assert_eq!(HOSTNAME_RESOLUTION_DEADLINE, Duration::from_secs(10));
    }

    #[test]
    fn linux_desktop_enables_upstream_tcp_notsent_lowat() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        let expected = if cfg!(target_os = "linux") {
            Some(256 * 1024)
        } else {
            None
        };
        assert_eq!(cfg.engine.client.upstream_tcp_notsent_lowat, expected);
    }

    #[test]
    fn ip_literal_server_address_stays_single_candidate() {
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        let candidates = cfg.engine.client.resolved_server_addrs();
        assert_eq!(candidates.len(), 1);
        assert_eq!(cfg.server_ips[0], candidates[0].ip());
        assert!(cfg.engine.client.server_addrs.is_empty());
        assert!(cfg.engine.route.exclude_ips.contains(cfg.server_ips[0]));
    }

    #[test]
    fn hostname_server_address_resolves_all_candidates_and_excludes_them() {
        let raw = EXAMPLE.replace("203.0.113.10:443", "localhost:8443");
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("hostname config valid");
        let candidates = cfg.engine.client.resolved_server_addrs();
        assert!(!candidates.is_empty(), "localhost must resolve");
        assert!(candidates.len() <= beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES);
        assert!(candidates.iter().all(|addr| addr.port() == 8443));
        assert_eq!(cfg.engine.client.server_addr, candidates[0]);
        assert_eq!(cfg.engine.client.server_addrs, candidates[1..]);
        // The route guards consume `server_ips` (one OS host exclusion each).
        assert_eq!(cfg.server_ips[0], candidates[0].ip());
        let expected_ips: Vec<IpAddr> = {
            let mut ips = Vec::new();
            for addr in &candidates {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            ips
        };
        assert_eq!(cfg.server_ips, expected_ips);
        // No candidate may route back into the TUN.
        for addr in &candidates {
            assert!(
                cfg.engine.route.exclude_ips.contains(addr.ip()),
                "exclude_ips must cover {}",
                addr.ip()
            );
        }
    }

    #[test]
    fn malformed_server_address_is_rejected_without_resolution() {
        for bad in [
            "not-a-socket",
            "localhost:0",
            "203.0.113.10:0",
            "[2001:db8::1]:0",
            "2130706433:443",
            "0x7f000001:443",
            "0177.0.0.1:443",
            "localhost:99999",
            ":443",
        ] {
            let raw = EXAMPLE.replace("203.0.113.10:443", bad);
            assert!(
                ClientFileConfig::parse_and_validate(&raw).is_err(),
                "address {bad:?} must be rejected"
            );
        }
        // The helper itself keeps literals single and caps hostnames.
        assert_eq!(
            resolve_server_candidates("[2001:db8::1]:8443").expect("v6 literal"),
            vec![SocketAddr::from((
                "2001:db8::1".parse::<std::net::Ipv6Addr>().expect("v6"),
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
        // Omitting the key keeps the 300 s default.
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
        // 0 disables serve-stale.
        let off = EXAMPLE.replace("stale_grace_secs = 300", "stale_grace_secs = 0");
        let cfg = ClientFileConfig::parse_and_validate(&off).expect("zero grace valid");
        assert_eq!(
            cfg.engine.dns.as_ref().expect("dns").stale_grace,
            Duration::ZERO
        );
        // Desktop profile keeps the 4-shard XUDP default.
        assert_eq!(cfg.engine.udp.max_shards, DEFAULT_XUDP_SHARDS);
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
        // The example omits the key, so the default stays `true` (drop).
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert!(cfg.engine.route.drop_private_destinations);

        // Explicit `false` stops dropping private/LAN destinations.
        let raw = EXAMPLE.replace(
            "reject_quic = true",
            "reject_quic = true\ndrop_private_destinations = false",
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("drop_private=false valid");
        assert!(!cfg.engine.route.drop_private_destinations);
    }

    #[test]
    fn windows_tun_flags_default_true_and_accept_explicit_false() {
        // The example omits both keys, so Windows-only tun flags default to on.
        let cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config valid");
        assert!(cfg.strict_kill_switch);
        assert!(cfg.auto_connect);
        assert!(TunSection::default().strict_kill_switch);
        assert!(TunSection::default().auto_connect);

        // Explicit `false` parses and reaches the validated config.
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
        // Removed key names are built from fragments so this source file
        // stays free of the removed spellings.
        let tun_key = ["reject", "_ipv6"].concat();
        let raw = EXAMPLE.replace(
            "reject_quic = true",
            &format!("reject_quic = true\n{tun_key} = false"),
        );
        assert_ne!(raw, EXAMPLE);
        assert!(
            ClientFileConfig::parse_and_validate(&raw).is_err(),
            "removed tun key must fail closed"
        );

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
            assert!(
                ClientFileConfig::parse_and_validate(&raw).is_err(),
                "removed dns key {key} must fail closed"
            );
        }

        let section = ["by", "pass"].concat();
        let raw = format!("{EXAMPLE}\n[{section}]\ncidrs = []\n");
        assert!(
            ClientFileConfig::parse_and_validate(&raw).is_err(),
            "removed top-level section must fail closed"
        );
    }

    #[test]
    fn rejects_invalid_log_level() {
        for level in ["verbose!!", "", "   "] {
            let raw = EXAMPLE.replace("level = \"info\"", &format!("level = \"{level}\""));
            assert_ne!(raw, EXAMPLE);
            assert!(
                ClientFileConfig::parse_and_validate(&raw).is_err(),
                "log level {level:?} must be rejected"
            );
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
            assert!(
                ClientFileConfig::parse_and_validate(&raw).is_ok(),
                "log level {level:?} must stay valid"
            );
        }
    }

    #[test]
    fn rejects_unknown_field() {
        let bad = format!("{EXAMPLE}\nunknown_key = 1\n");
        assert!(ClientFileConfig::parse_and_validate(&bad).is_err());
    }

    #[test]
    fn rejects_invalid_tun_cidr_and_zero_public_key() {
        let bad_cidr = EXAMPLE.replace("172.19.0.1/30", "--flag");
        assert!(ClientFileConfig::parse_and_validate(&bad_cidr).is_err());

        let zero_pk = EXAMPLE.replace(
            "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        assert!(ClientFileConfig::parse_and_validate(&zero_pk).is_err());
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
        // derive_tun_peer_ipv4 must never return the subnet broadcast address.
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
        // Default 256 connections -> 512 KiB/dir -> 256 MiB aggregate.
        let default_cfg = ClientFileConfig::parse_and_validate(EXAMPLE).expect("example config");
        assert_eq!(default_cfg.tcp_stack.max_connections, 256);
        assert_eq!(default_cfg.tcp_stack.socket_buffer_bytes, 512 * 1024);
        assert_eq!(
            2 * default_cfg.tcp_stack.max_connections * default_cfg.tcp_stack.socket_buffer_bytes,
            256 * 1024 * 1024
        );

        // Small (16 connections) -> capped at 4 MiB/dir -> 128 MiB aggregate.
        let small = EXAMPLE.replace("max_tcp_connections = 256", "max_tcp_connections = 16");
        let small_cfg = ClientFileConfig::parse_and_validate(&small).expect("small config");
        assert_eq!(small_cfg.tcp_stack.socket_buffer_bytes, 4 * 1024 * 1024);
        assert_eq!(
            2 * small_cfg.tcp_stack.max_connections * small_cfg.tcp_stack.socket_buffer_bytes,
            128 * 1024 * 1024
        );

        // Max (4096 connections) -> clamped at 64 KiB/dir -> 512 MiB aggregate.
        let max = EXAMPLE.replace("max_tcp_connections = 256", "max_tcp_connections = 4096");
        let max_cfg = ClientFileConfig::parse_and_validate(&max).expect("max config");
        assert_eq!(max_cfg.tcp_stack.socket_buffer_bytes, 64 * 1024);
        assert!(
            2 * max_cfg.tcp_stack.max_connections * max_cfg.tcp_stack.socket_buffer_bytes
                <= 512 * 1024 * 1024
        );
    }

    #[test]
    fn custom_timeouts_propagate_into_tcp_stack_config() {
        let custom = EXAMPLE
            .replace(
                "handshake_timeout_ms = 10000",
                "handshake_timeout_ms = 4500",
            )
            .replace("idle_timeout_ms = 300000", "idle_timeout_ms = 90000");
        let cfg = ClientFileConfig::parse_and_validate(&custom).expect("custom timeouts valid");
        assert_eq!(cfg.tcp_stack.handshake_timeout_ms, 4500);
        assert_eq!(cfg.tcp_stack.idle_timeout_ms, 90_000);
        assert_eq!(
            cfg.engine.client.handshake_timeout,
            Duration::from_millis(4500)
        );
        assert_eq!(
            cfg.engine.client.idle_timeout,
            Duration::from_millis(90_000)
        );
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
            assert_eq!(
                warning.is_some(),
                expect_warn,
                "unexpected warning state for mode {mode:03o}: {warning:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_output_redacts_server_credentials() {
        let cfg: ClientFileConfig = toml::from_str(EXAMPLE).expect("example parses");
        let server = cfg.server.as_ref().expect("server section");
        let user_id = server.user_id.to_string();
        let secrets = [
            "user_id",
            "public_key",
            "short_id",
            user_id.as_str(),
            server.public_key.as_str(),
            server.short_id.as_str(),
        ];

        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(rendered.contains("whatsapp.net"), "{rendered}");
        for secret in secrets {
            assert!(!rendered.contains(secret), "leaked {secret} in {rendered}");
        }

        let server_only = format!("{:?}", server);
        for secret in secrets {
            assert!(
                !server_only.contains(secret),
                "leaked {secret} in {server_only}"
            );
        }
    }

    const TEST_V2_KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";

    fn test_v2_pin() -> String {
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
    fn valid_v2_config_parses_and_pre_resolves_candidates() {
        let pin = test_v2_pin();
        let link = test_v2_link("localhost:8443", Some(&pin));
        let raw = v2_config(&link, false);
        let mut cfg = ClientFileConfig::parse_and_validate(&raw).expect("v2 config valid");
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert!(!v2.server_candidates.is_empty());
        assert!(v2.server_candidates.iter().all(|addr| addr.port() == 8443));
        assert_eq!(v2.server_candidates[0], cfg.engine.client.server_addr);
        assert!(cfg.engine.dns.is_none());
        assert_eq!(cfg.tun_dns_peer, None);

        let expected_ips: Vec<IpAddr> = {
            let mut ips = Vec::new();
            for addr in &v2.server_candidates {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            ips
        };
        assert_eq!(cfg.server_ips, expected_ips);
        for ip in &expected_ips {
            assert!(cfg.engine.route.exclude_ips.contains(*ip));
        }

        // The selected transport exposes the v2 candidates, not the v1
        // placeholder client's view.
        let v2 = cfg.v2.take().expect("v2 config");
        let expected_candidates = v2.server_candidates.clone();
        let transport = beam_tun::TunTransport::v2(beam_tun::V2EngineConfig::new(
            v2.client,
            v2.server_candidates,
        ));
        assert!(transport.is_v2());
        assert_eq!(
            transport.server_candidate_ips(&cfg.engine.client),
            expected_ips
        );
        assert_eq!(
            transport.server_candidates(&cfg.engine.client),
            expected_candidates
        );
    }

    #[test]
    fn v2_link_and_server_are_mutually_exclusive_and_required() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));
        let both = format!("v2_link = \"{link}\"\n{EXAMPLE}");
        let err = ClientFileConfig::parse_and_validate(&both)
            .expect_err("both [server] and v2_link must be rejected");
        assert!(err.to_string().contains("exactly one"), "{err}");

        let neither = "[tun]\nmtu = 1500\n";
        let err = ClientFileConfig::parse_and_validate(neither)
            .expect_err("missing [server] and v2_link must be rejected");
        let message = err.to_string();
        assert!(
            message.contains("[server]") && message.contains("v2_link"),
            "{message}"
        );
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
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.connect_timeout, Duration::from_millis(4500));
        assert_eq!(v2.client.handshake_timeout, Duration::from_millis(4500));
        assert_eq!(v2.client.io_timeout, Duration::from_millis(5000));
        assert_eq!(v2.client.max_streams_per_lane, 64);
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
        let v2 = defaults.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.connect_timeout, Duration::from_millis(5_000));
        assert_eq!(v2.client.handshake_timeout, Duration::from_millis(5_000));
        assert_eq!(v2.client.io_timeout, Duration::from_millis(10_000));
        assert_eq!(v2.client.max_streams_per_lane, 128);

        // Omitted idle_timeout_ms keeps the 10 s v2 default even when other
        // limits are set explicitly.
        let other = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 64\nhandshake_timeout_ms = 4500\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&other).expect("v2 limits valid");
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.io_timeout, Duration::from_millis(10_000));

        // Explicit >10 s I/O timeouts are respected within the bounded range.
        let large = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 4096\nmax_udp_sessions = 4096\n\
             handshake_timeout_ms = 86400000\nidle_timeout_ms = 300000\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&large).expect("bounded v2 config valid");
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.connect_timeout, Duration::from_millis(5_000));
        assert_eq!(v2.client.handshake_timeout, Duration::from_millis(10_000));
        assert_eq!(v2.client.io_timeout, Duration::from_millis(300_000));
        assert_eq!(v2.client.max_streams_per_lane, 128);
        assert_eq!(cfg.engine.max_tcp_connections, 128);
        assert_eq!(cfg.engine.udp.max_sessions, 96);
        assert_eq!(cfg.tcp_stack.max_connections, 128);

        let max = v2_config(&link, false)
            .replace("[log]", "[limits]\nidle_timeout_ms = 86400000\n\n[log]");
        let cfg = ClientFileConfig::parse_and_validate(&max).expect("max v2 timeout valid");
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.io_timeout, V2_MAX_IO_TIMEOUT);
        assert_eq!(v2.client.io_timeout, Duration::from_millis(86_400_000));
    }

    #[test]
    fn v1_limits_keep_large_configured_values() {
        let raw = EXAMPLE
            .replace("max_tcp_connections = 256", "max_tcp_connections = 4096")
            .replace("max_udp_sessions = 256", "max_udp_sessions = 4096");
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("large v1 config valid");
        assert!(cfg.v2.is_none());
        assert_eq!(cfg.engine.max_tcp_connections, 4096);
        assert_eq!(cfg.engine.udp.max_sessions, 4096);
        assert_eq!(cfg.tcp_stack.max_connections, 4096);
    }

    #[test]
    fn v1_udp_cap_is_unaffected_by_v2_lane_derivation() {
        let raw = EXAMPLE
            .replace("max_tcp_connections = 256", "max_tcp_connections = 64")
            .replace("max_udp_sessions = 256", "max_udp_sessions = 96");
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("v1 config valid");
        assert!(cfg.v2.is_none());
        assert_eq!(cfg.engine.max_tcp_connections, 64);
        assert_eq!(cfg.engine.udp.max_sessions, 96);
    }

    #[test]
    fn v2_udp_cap_tracks_actual_lane_headroom() {
        let pin = test_v2_pin();
        let link = test_v2_link("127.0.0.1:8443", Some(&pin));

        // Default 128-stream lane cap keeps the existing 96 UDP cap.
        let defaults = ClientFileConfig::parse_and_validate(&v2_config(&link, false))
            .expect("default v2 config valid");
        let v2 = defaults.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.max_streams_per_lane, 128);
        assert_eq!(defaults.engine.udp.max_sessions, 96);

        // A 64-stream lane cap leaves 32 Control-lane slots for DoH/control.
        let low = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 64\nmax_udp_sessions = 256\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&low).expect("64-lane v2 config valid");
        let v2 = cfg.v2.as_ref().expect("v2 selected");
        assert_eq!(v2.client.max_streams_per_lane, 64);
        assert_eq!(cfg.engine.max_tcp_connections, 64);
        assert_eq!(cfg.engine.udp.max_sessions, 32);
        assert_eq!(cfg.engine.udp.max_sessions, 64 - V2_CONTROL_STREAM_RESERVE);

        // Explicit requests below the derived cap stay unchanged.
        let under = v2_config(&link, false).replace(
            "[log]",
            "[limits]\nmax_tcp_connections = 64\nmax_udp_sessions = 16\n\n[log]",
        );
        let cfg = ClientFileConfig::parse_and_validate(&under).expect("under-cap v2 config valid");
        assert_eq!(cfg.engine.udp.max_sessions, 16);

        // Low lane caps never underflow or zero Control headroom. At caps at or
        // below the reserve, every lane slot stays free for DoH/control.
        for (tcp, expected_udp) in [(1, 0), (16, 0), (32, 0), (33, 1)] {
            let raw = v2_config(&link, false).replace(
                "[log]",
                &format!("[limits]\nmax_tcp_connections = {tcp}\nmax_udp_sessions = 4096\n\n[log]"),
            );
            let cfg = ClientFileConfig::parse_and_validate(&raw).expect("low-lane v2 config valid");
            let v2 = cfg.v2.as_ref().expect("v2 selected");
            assert_eq!(v2.client.max_streams_per_lane, tcp);
            assert_eq!(cfg.engine.udp.max_sessions, expected_udp);
            let headroom = v2.client.max_streams_per_lane - cfg.engine.udp.max_sessions;
            assert_eq!(headroom, V2_CONTROL_STREAM_RESERVE.min(tcp));
            assert!(headroom > 0, "Control headroom lost at lane cap {tcp}");
        }

        // Helper reports the warning condition and handles extreme inputs.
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
    fn v1_accepts_ipv6_literal_doh_upstream() {
        let raw = EXAMPLE.replace(
            "https://1.1.1.1/dns-query",
            "https://[2606:4700:4700::1111]/dns-query",
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("v1 IPv6 DoH valid");
        let dns = cfg.engine.dns.as_ref().expect("dns config");
        assert_eq!(
            dns.upstream,
            DnsUpstream::Doh {
                host: "2606:4700:4700::1111".to_owned(),
                port: 443,
                path: "/dns-query".to_owned(),
            }
        );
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
        let raw = v2_config(&link, false);
        let err = ClientFileConfig::parse_and_validate(&raw)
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
        assert!(cfg.v2.is_some(), "v2 transport remains selected");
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

        // Validation and peer derivation match the v1 path.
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
        let message = err.to_string();
        assert!(message.contains("dns.upstream"), "{message}");
        assert!(!message.contains("tok-SECRET"), "{message}");

        let bad_prefix = raw.replace("172.19.0.1/30", "172.19.0.1/31");
        let err = ClientFileConfig::parse_and_validate(&bad_prefix)
            .expect_err("tun.address without a DNS peer must be rejected");
        assert!(err.to_string().contains("prefix must be <= /30"), "{err}");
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
            ConfigError::Io(source) => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
            }
            other => panic!("oversized config must fail as Io, got {other:?}"),
        }
        assert!(
            !error.to_string().contains("xxxx"),
            "oversized-config error must not contain file content: {error}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_error_display_and_debug_do_not_contain_source_text() {
        let raw =
            "[server]\naddress = \"x\"\nuser_id = \"11111111-2222-3333-4444-555555555555\" [\n";
        let error = ClientFileConfig::parse_and_validate(raw).expect_err("must fail to parse");
        assert!(matches!(error, ConfigError::Toml(_)), "{error:?}");
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains("11111111"), "{display}");
        assert!(!debug.contains("11111111"), "{debug}");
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
    fn sample_placeholder_detection_fires_for_example_config() {
        // #294 warning path: load() emits this string via eprintln! and
        // tracing::warn!; detection itself is what is covered here (there is
        // no tracing capture harness in-tree).
        let cfg: ClientFileConfig = toml::from_str(EXAMPLE).expect("example parses");
        let warning = check_sample_placeholders(&cfg).expect("example holds sample values");
        assert!(warning.contains("server.address"), "{warning}");
        assert!(warning.contains("server.user_id"), "{warning}");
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
        // With [dns] enabled the built-in resolver needs a neighbour address
        // inside tun.address; /31 and /32 have none, and the resolver would
        // silently leave DNS in the clear.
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

        // Without the built-in resolver the same prefix is fine.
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

        // An adjacent LAN prefix that does not touch the TUN subnet is valid.
        let raw = config_with_bypass_cidrs(&["172.19.0.4/30"]);
        assert!(ClientFileConfig::parse_and_validate(&raw).is_ok());

        // Overlap is checked against whatever `tun.address` is configured.
        let moved_tun = EXAMPLE.replace("172.19.0.1/30", "10.1.0.1/24");
        let raw = config_with_bypass_cidrs(&["10.1.0.0/24"]);
        let raw = raw.replace("172.19.0.1/30", "10.1.0.1/24");
        assert_ne!(moved_tun, EXAMPLE);
        let err = ClientFileConfig::parse_and_validate(&raw)
            .expect_err("overlap with configured TUN subnet must fail");
        assert!(err.to_string().contains("overlaps"), "{err}");
    }
}
