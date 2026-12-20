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
use beam_tun::{
    DEFAULT_XUDP_SHARDS, DnsConfig, DnsUpstream, IpNet, RoutePolicy, TUN_V6_NET, TcpStackConfig,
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

/// Derives per-direction TCP socket buffer size from `max_tcp_connections`
/// against a 256 MiB aggregate TCP stack budget, clamped to `64 KiB..=4 MiB`,
/// keeping memory safely under systemd's `MemoryHigh=384M` / `MemoryMax=512M`.
fn derive_tcp_socket_buffer_bytes(max_tcp_connections: usize) -> usize {
    let directions = max_tcp_connections.max(1).saturating_mul(2);
    (TCP_STACK_BUFFER_BUDGET_BYTES / directions)
        .clamp(MIN_TCP_SOCKET_BUFFER_BYTES, MAX_TCP_SOCKET_BUFFER_BYTES)
}

/// Top-level `beam-client` TOML configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFileConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub tun: TunSection,
    #[serde(default)]
    pub dns: DnsSection,
    #[serde(default)]
    pub bypass: BypassSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub log: LogSection,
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
    #[serde(default)]
    pub reject_ipv6: bool,
    #[serde(default = "default_true")]
    pub drop_private_destinations: bool,
    /// Windows WFP kill-switch blocking non-bypassed physical traffic (no-op on Linux).
    #[serde(default = "default_true")]
    pub strict_kill_switch: bool,
    /// Automatically connect when the Windows Service starts (no-op on Linux).
    #[serde(default = "default_true")]
    pub auto_connect: bool,
}

impl Default for TunSection {
    fn default() -> Self {
        Self {
            name: default_tun_name(),
            address: default_tun_cidr(),
            mtu: default_mtu(),
            auto_route: true,
            reject_quic: true,
            reject_ipv6: false,
            drop_private_destinations: true,
            strict_kill_switch: true,
            auto_connect: true,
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
    #[serde(default)]
    pub local_upstream: Option<String>,
    #[serde(default = "default_true")]
    pub single_label_local: bool,
    #[serde(default = "default_local_suffixes")]
    pub local_suffixes: Vec<String>,
    #[serde(default = "default_dns_cache_size")]
    pub cache_size: usize,
    #[serde(default = "default_dns_timeout_ms")]
    pub query_timeout_ms: u64,
    /// Seconds past TTL a cached answer may still be served stale
    /// (RFC 8767) while one background refresh runs; `0` disables it.
    #[serde(default = "default_dns_stale_grace_secs")]
    pub stale_grace_secs: u64,
    #[serde(default)]
    pub ipv4_only: bool,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: default_dns_upstream(),
            local_upstream: None,
            single_label_local: true,
            local_suffixes: default_local_suffixes(),
            cache_size: default_dns_cache_size(),
            query_timeout_ms: default_dns_timeout_ms(),
            stale_grace_secs: default_dns_stale_grace_secs(),
            ipv4_only: false,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BypassSection {
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// User-tunable limits. The XUDP shard count is intentionally not a
/// user knob here: it is fixed by profile (4 on desktop, 2 on mobile,
/// clamped to `1..=8` in `beam-tun`), see `docs/COMPATIBILITY.md`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    #[serde(default = "default_max_tcp")]
    pub max_tcp_connections: usize,
    #[serde(default = "default_max_udp")]
    pub max_udp_sessions: usize,
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_tcp_connections: default_max_tcp(),
            max_udp_sessions: default_max_udp(),
            handshake_timeout_ms: default_handshake_timeout_ms(),
            idle_timeout_ms: default_idle_timeout_ms(),
        }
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
fn default_local_suffixes() -> Vec<String> {
    DnsConfig::default_local_suffixes()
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
fn run_bounded<T, F>(deadline: Duration, work: F) -> Result<T, ConfigError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ConfigError> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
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
    match tokio::time::timeout(
        HOSTNAME_RESOLUTION_DEADLINE,
        tokio::task::spawn_blocking(work),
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
#[derive(Clone, Debug)]
pub struct ValidatedConfig {
    pub tun_name: String,
    pub tun_cidr: String,
    pub tun_net: IpNet,
    pub tun_dns_peer: Option<Ipv4Addr>,
    pub mtu: usize,
    pub auto_route: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub strict_kill_switch: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub auto_connect: bool,
    pub log_level: String,
    /// Every dial candidate IP (deduped, capped at
    /// `MAX_DIAL_CANDIDATES`); element 0 is the primary. The route guards
    /// install one OS host bypass per entry so no candidate's SYN can
    /// enter the TUN and be dropped as excluded.
    pub server_ips: Vec<IpAddr>,
    pub fixed_local_dns: Option<IpAddr>,
    pub initial_local_dns: Option<IpAddr>,
    pub bypass_cidrs: Vec<String>,
    pub engine: TunEngineConfig,
    pub tcp_stack: TcpStackConfig,
}

/// Published placeholder values from `config.client.example.toml`.
const SAMPLE_SERVER_ADDRESS: &str = "203.0.113.10:443";
const SAMPLE_PUBLIC_KEY: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
const SAMPLE_SHORT_ID: &str = "0123456789abcdef";

fn check_sample_placeholders(cfg: &ClientFileConfig) -> Option<String> {
    let mut fields = Vec::new();
    if cfg.server.address.trim() == SAMPLE_SERVER_ADDRESS {
        fields.push("server.address");
    }
    if cfg.server.public_key.trim() == SAMPLE_PUBLIC_KEY {
        fields.push("server.public_key");
    }
    if cfg
        .server
        .short_id
        .trim()
        .eq_ignore_ascii_case(SAMPLE_SHORT_ID)
    {
        fields.push("server.short_id");
    }
    if cfg.server.user_id.is_nil() {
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

        let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(self.server.public_key.trim())
            .map_err(|_| ConfigError::Invalid("server.public_key is not valid base64url".into()))?;
        let public_key: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            ConfigError::Invalid("server.public_key must decode to 32 bytes".into())
        })?;
        if public_key == [0u8; 32] {
            return Err(ConfigError::Invalid(
                "server.public_key must not be all zeroes".into(),
            ));
        }

        let reality = RealityClientConfig::new(public_key, &self.server.short_id, &self.server.sni)
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;

        if self.bypass.cidrs.len() > 256 {
            return Err(ConfigError::Invalid(
                "bypass.cidrs must contain at most 256 entries".into(),
            ));
        }
        if self.bypass.domains.len() > 256 {
            return Err(ConfigError::Invalid(
                "bypass.domains must contain at most 256 entries".into(),
            ));
        }
        if !self.bypass.domains.is_empty() && !self.dns.enabled {
            return Err(ConfigError::Invalid(
                "bypass.domains requires dns.enabled = true; the split is only applied by the \
                 built-in DNS interceptor"
                    .into(),
            ));
        }
        let mut parsed_bypass_cidrs = Vec::with_capacity(self.bypass.cidrs.len());
        let mut bypass_cidrs_raw = Vec::with_capacity(self.bypass.cidrs.len());
        for cidr in &self.bypass.cidrs {
            let trimmed = cidr.trim();
            let net = IpNet::parse_cidr(trimmed).ok_or_else(|| {
                ConfigError::Invalid(format!("bypass.cidrs has invalid CIDR: {trimmed}"))
            })?;
            parsed_bypass_cidrs.push(net);
            bypass_cidrs_raw.push(trimmed.to_owned());
        }

        let tun_net = IpNet::parse_cidr(&self.tun.address)
            .ok_or_else(|| ConfigError::Invalid("tun.address must be valid IPv4 CIDR".into()))?;
        let mut fixed_local_dns = None;
        let mut initial_local_dns = None;
        let tun_dns_peer = if self.dns.enabled {
            // Without a peer address the resolver has no tunnel address to
            // answer on, and DNS would stay in the clear while appearing routed.
            Some(derive_tun_peer_ipv4(&self.tun.address).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "tun.address {} has no DNS peer address; with [dns] enabled = true the prefix must be <= /30",
                    self.tun.address
                ))
            })?)
        } else {
            None
        };
        let dns_cfg = if self.dns.enabled {
            if self.dns.cache_size > 16_384 {
                return Err(ConfigError::Invalid(
                    "dns.cache_size must be <= 16384".into(),
                ));
            }
            if self.dns.stale_grace_secs > 86_400 {
                return Err(ConfigError::Invalid(
                    "dns.stale_grace_secs must be <= 86400 (0 disables serve-stale)".into(),
                ));
            }
            if !(200..=30_000).contains(&self.dns.query_timeout_ms) {
                return Err(ConfigError::Invalid(
                    "dns.query_timeout_ms must be in 200..=30000".into(),
                ));
            }
            let upstream = DnsUpstream::parse(&self.dns.upstream)
                .map_err(|e| ConfigError::Invalid(format!("dns.upstream: {e}")))?;
            let (local_upstream, auto_detect) = match self.dns.local_upstream.as_deref() {
                Some(raw) if !raw.trim().is_empty() => {
                    let parsed = parse_dns_socket_addr(raw)?;
                    fixed_local_dns = Some(parsed.ip());
                    (Some(parsed), false)
                }
                _ => (detect_system_local_dns_excluding(Some(tun_net)), true),
            };
            initial_local_dns = local_upstream.map(|s| s.ip());
            let mut cfg = DnsConfig::new(upstream, local_upstream);
            if auto_detect {
                cfg.refresh_local_upstream = Some(std::sync::Arc::new(move || {
                    detect_system_local_dns_excluding(Some(tun_net))
                }));
            }
            cfg.single_label_local = self.dns.single_label_local;
            cfg.local_suffixes = self.dns.local_suffixes;
            cfg.bypass_domains = self.bypass.domains;
            cfg.cache_size = self.dns.cache_size;
            cfg.query_timeout = Duration::from_millis(self.dns.query_timeout_ms);
            cfg.stale_grace = Duration::from_secs(self.dns.stale_grace_secs);
            cfg.ipv4_only = self.dns.ipv4_only;
            cfg.tun_dns_peer = tun_dns_peer;
            Some(cfg)
        } else {
            None
        };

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
        let server_candidates = resolve_server_candidates(&self.server.address)?;
        let Some(&server_addr) = server_candidates.first() else {
            return Err(ConfigError::Invalid(
                "server.address resolved to no usable address".into(),
            ));
        };
        let mut client =
            BeamClientConfig::new(server_addr, reality, *self.server.user_id.as_bytes());
        client.server_addrs = server_candidates[1..].to_vec();
        client.handshake_timeout = Duration::from_millis(self.limits.handshake_timeout_ms);
        client.idle_timeout = Duration::from_millis(self.limits.idle_timeout_ms);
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
        let exclude_ips: Vec<IpAddr> = server_candidates.iter().map(|addr| addr.ip()).collect();

        let route = RoutePolicy {
            reject_quic: self.tun.reject_quic,
            reject_ipv6: self.tun.reject_ipv6,
            drop_private_destinations: self.tun.drop_private_destinations,
            exclude_ips: exclude_ips.into(),
            bypass_cidrs: parsed_bypass_cidrs.into(),
            intercept_dns: dns_cfg.is_some(),
        };

        let engine = TunEngineConfig {
            client,
            route,
            max_tcp_connections: self.limits.max_tcp_connections,
            // Same as `client.idle_timeout`, so Linux write and read deadlines
            // stay as they were; read timeouts are exactly the classic cap.
            tcp_relay_idle_timeout: Some(Duration::from_millis(self.limits.idle_timeout_ms)),
            udp: UdpBridgeConfig {
                max_sessions: self.limits.max_udp_sessions,
                idle_timeout: Duration::from_millis(self.limits.idle_timeout_ms.min(60_000)),
                max_shards: DEFAULT_XUDP_SHARDS,
            },
            dns: dns_cfg,
            network_reset: None,
            enable_resume: false,
            resume_extra_ports: Vec::new(),
        };

        let tcp_stack = TcpStackConfig {
            mtu: self.tun.mtu,
            max_connections: self.limits.max_tcp_connections,
            socket_buffer_bytes: derive_tcp_socket_buffer_bytes(self.limits.max_tcp_connections),
            handshake_timeout_ms: self.limits.handshake_timeout_ms,
            idle_timeout_ms: self.limits.idle_timeout_ms,
        };

        Ok(ValidatedConfig {
            tun_name: self.tun.name,
            tun_cidr: self.tun.address,
            tun_net,
            tun_dns_peer,
            mtu: self.tun.mtu,
            auto_route: self.tun.auto_route,
            strict_kill_switch: self.tun.strict_kill_switch,
            auto_connect: self.tun.auto_connect,
            log_level: self.log.level,
            server_ips,
            fixed_local_dns,
            initial_local_dns,
            bypass_cidrs: bypass_cidrs_raw,
            engine,
            tcp_stack,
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

fn parse_dns_socket_addr(raw: &str) -> Result<SocketAddr, ConfigError> {
    let trimmed = raw.trim();
    let sock = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        sock
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        return Err(ConfigError::Invalid(format!(
            "dns.local_upstream must be IP or IP:port, got: {trimmed}"
        )));
    };
    if sock.ip().is_unspecified() {
        return Err(ConfigError::Invalid(
            "dns.local_upstream must not use an unspecified IP address".into(),
        ));
    }
    if sock.port() == 0 {
        return Err(ConfigError::Invalid(
            "dns.local_upstream must not use port 0".into(),
        ));
    }
    Ok(sock)
}

/// Auto-detects the host's pre-VPN local DNS server, skipping loopback stubs and
/// any address inside `exclude_tun_net` (or the IPv6 TUN subnet `fd00:be:a::/126`)
/// so the TUN's own DNS never self-poisons `local_upstream`.
///
/// Linux reads systemd-resolved's upstream resolv.conf or `/etc/resolv.conf`.
#[cfg(not(windows))]
pub fn detect_system_local_dns_excluding(exclude_tun_net: Option<IpNet>) -> Option<SocketAddr> {
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(content) = std::fs::read_to_string(path)
            && let Some(addr) = parse_resolv_conf_nameserver(&content, exclude_tun_net)
        {
            return Some(addr);
        }
    }
    None
}

/// Windows asks the IP Helper API for the first usable adapter DNS server.
/// `exclude_luid = 0` matches no real adapter LUID, so every up adapter counts.
#[cfg(windows)]
pub fn detect_system_local_dns_excluding(exclude_tun_net: Option<IpNet>) -> Option<SocketAddr> {
    let exclude_v4_net = match exclude_tun_net {
        Some(IpNet::V4 { net, mask }) => Some((Ipv4Addr::from(net), mask.leading_ones() as u8)),
        _ => None,
    };
    beam_sys::windows::iphelper::detect_system_local_dns(0, exclude_v4_net)
        .ok()
        .flatten()
}

#[cfg_attr(windows, allow(dead_code))]
fn is_tun_ipv6(ip: IpAddr) -> bool {
    TUN_V6_NET.contains(ip)
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_resolv_conf_nameserver(
    content: &str,
    exclude_tun_net: Option<IpNet>,
) -> Option<SocketAddr> {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("nameserver") else {
            continue;
        };
        let Some(ip_str) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_loopback()
            || ip.is_unspecified()
            || is_tun_ipv6(ip)
            || exclude_tun_net.is_some_and(|net| net.contains(ip))
        {
            continue;
        }
        return Some(SocketAddr::new(ip, 53));
    }
    None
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
        // The route guards consume `server_ips` (one OS host bypass each).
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

        // Explicit `false` routes private/LAN traffic through the tunnel.
        let raw = EXAMPLE.replace(
            "reject_ipv6 = false",
            "reject_ipv6 = false\ndrop_private_destinations = false",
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
            "reject_ipv6 = false",
            "reject_ipv6 = false\nstrict_kill_switch = false\nauto_connect = false",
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
    fn single_label_local_defaults_true_and_validates_escape_hatch() {
        // The example documents the key, so strip it to test `serde(default)`.
        let base: String = EXAMPLE
            .lines()
            .filter(|line| !line.trim_start().starts_with("single_label_local"))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg = ClientFileConfig::parse_and_validate(&base).expect("stripped example valid");
        assert!(cfg.engine.dns.as_ref().expect("dns").single_label_local);

        let raw = base.replace(
            "ipv4_only = false",
            "ipv4_only = false\nsingle_label_local = false",
        );
        let cfg = ClientFileConfig::parse_and_validate(&raw).expect("explicit false valid");
        assert!(!cfg.engine.dns.as_ref().expect("dns").single_label_local);

        let bad = base.replace(
            "ipv4_only = false",
            "ipv4_only = false\nsingle_label_local = \"false\"",
        );
        assert!(ClientFileConfig::parse_and_validate(&bad).is_err());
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
    fn parses_dns_and_bypass_sections() {
        let with_bypass = EXAMPLE
            .replace(
                "cidrs = []",
                "cidrs = [\"198.51.100.0/24\", \"2001:db8::/32\"]",
            )
            .replace("domains = []", "domains = [\"corp.example\"]");
        let cfg = ClientFileConfig::parse_and_validate(&with_bypass).expect("valid config");
        assert!(cfg.engine.dns.is_some());
        assert!(cfg.engine.route.intercept_dns);
        assert_eq!(cfg.bypass_cidrs.len(), 2);
        assert_eq!(cfg.engine.route.bypass_cidrs.len(), 2);
        assert_eq!(
            cfg.engine.dns.as_ref().expect("dns").bypass_domains,
            vec!["corp.example".to_owned()]
        );

        let bad_cidr = EXAMPLE.replace("cidrs = []", "cidrs = [\"not-a-cidr\"]");
        assert!(ClientFileConfig::parse_and_validate(&bad_cidr).is_err());

        let bad_dns = EXAMPLE.replace(
            "https://1.1.1.1/dns-query",
            "http://insecure.example/dns-query",
        );
        assert!(ClientFileConfig::parse_and_validate(&bad_dns).is_err());
    }

    #[test]
    fn resolv_conf_parser_skips_loopback_and_tun_subnet() {
        let tun_net = IpNet::parse_cidr("172.19.0.1/30").expect("tun cidr");
        let text =
            "# comment\nnameserver 127.0.0.53\nnameserver 172.19.0.2\nnameserver 192.168.1.1\n";
        assert_eq!(
            parse_resolv_conf_nameserver(text, Some(tun_net)),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                53
            ))
        );
        assert_eq!(
            parse_resolv_conf_nameserver(
                "nameserver 127.0.0.1\nnameserver 172.19.0.2\n",
                Some(tun_net)
            ),
            None
        );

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
        let user_id = cfg.server.user_id.to_string();
        let secrets = [
            "user_id",
            "public_key",
            "short_id",
            user_id.as_str(),
            cfg.server.public_key.as_str(),
            cfg.server.short_id.as_str(),
        ];

        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(rendered.contains("whatsapp.net"), "{rendered}");
        for secret in secrets {
            assert!(!rendered.contains(secret), "leaked {secret} in {rendered}");
        }

        let server_only = format!("{:?}", cfg.server);
        for secret in secrets {
            assert!(
                !server_only.contains(secret),
                "leaked {secret} in {server_only}"
            );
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
    fn rejects_zero_port_local_upstream() {
        assert!(parse_dns_socket_addr("192.168.1.1:53").is_ok());
        assert_eq!(
            parse_dns_socket_addr("192.168.1.1")
                .expect("default port")
                .port(),
            53
        );
        assert!(parse_dns_socket_addr("192.168.1.1:0").is_err());
        assert!(parse_dns_socket_addr("[fd00::1]:0").is_err());
        assert!(parse_dns_socket_addr("0.0.0.0:53").is_err());
        assert!(parse_dns_socket_addr("[::]:53").is_err());

        let zero_port = EXAMPLE.replace(
            "# local_upstream = \"192.168.1.1:53\"",
            "local_upstream = \"192.168.1.1:0\"",
        );
        assert!(ClientFileConfig::parse_and_validate(&zero_port).is_err());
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

    #[test]
    fn rejects_bypass_domains_without_dns() {
        let with_domains = EXAMPLE.replace("domains = []", "domains = [\"corp.example\"]");
        assert!(ClientFileConfig::parse_and_validate(&with_domains).is_ok());

        let dns_disabled = with_domains.replace("enabled = true", "enabled = false");
        let err = ClientFileConfig::parse_and_validate(&dns_disabled)
            .expect_err("bypass.domains without dns must fail");
        assert!(
            err.to_string()
                .contains("bypass.domains requires dns.enabled"),
            "{err}"
        );

        let no_domains = EXAMPLE.replace("enabled = true", "enabled = false");
        assert!(ClientFileConfig::parse_and_validate(&no_domains).is_ok());
    }
}
