//! JSON configuration DTO and `vless://` link preview for the Android client.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use beam_core::client::{
    BeamClientConfig, ClientLinkError, ParsedClientLink, SocketProtector, parse_client_link,
};
use beam_core::v2::client::{DEFAULT_MAX_STREAMS_PER_LANE, V2ClientConfig, V2ClientError};
use beam_sys::validate_ifname;
use beam_tun::{
    DnsConfig, DnsUpstream, RoutePolicy, TcpStackConfig, TunEngineConfig, TunTransport,
    UdpBridgeConfig, V2EngineConfig,
};
use serde::Deserialize;
use tokio::sync::watch;

/// Default interface MTU for the `VpnService` TUN: local TUN interface only,
/// so 8192 cuts TUN syscalls per byte without touching the outer socket MSS.
pub const DEFAULT_MTU: usize = 8192;
/// Highest accepted interface MTU.
pub const MAX_MTU: usize = 9000;
/// Lowest accepted interface MTU.
pub const MIN_MTU: usize = 576;
/// Mobile idle timeout for TCP relay writes and idle XUDP mux connections.
/// Relay reads remain uncapped (`tcp_relay_idle_timeout: None`) for push sockets.
pub const MOBILE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Mobile upstream `TCP_USER_TIMEOUT`: bound a dead upstream socket at 60 s,
/// matching the mobile relay write idle so active uploads get the same budget
/// instead of the desktop 30 s default.
pub const MOBILE_UPSTREAM_TCP_USER_TIMEOUT: Duration = Duration::from_secs(60);
/// Mobile upstream `TCP_NOTSENT_LOWAT`: keep the kernel's unsent queue shallow
/// (256 KiB) so a lossy uplink cannot build a megabyte-scale backlog of stale
/// upload bytes. Only unsent bytes are bounded; in-flight/retransmit data and
/// `SO_SNDBUF` autotuning stay untouched.
pub const MOBILE_TCP_NOTSENT_LOWAT: u32 = 256 * 1024;
/// Mobile DNS LRU cache cap (half of desktop's 1024; ~200 KiB worst-case RSS).
pub const MOBILE_DNS_CACHE_SIZE: usize = 512;
/// Longest accepted comma-separated server-IP list. Sixteen IPv6
/// candidates need under 800 bytes; 4 KiB still validates far past the
/// candidate cap while bounding the scan.
pub(crate) const MAX_SERVER_IP_LIST_BYTES: usize = 4096;
/// Lowest accepted mobile TCP connection cap.
pub const MIN_MOBILE_TCP_CONNECTIONS: usize = 64;
/// Highest accepted mobile TCP connection cap (high-RAM devices).
pub const MAX_MOBILE_TCP_CONNECTIONS: usize = 256;
/// Control-lane stream slots reserved for DoH and interactive streams on v2.
const V2_CONTROL_STREAM_RESERVE: usize = 32;

/// Configuration that `BeamNativeBridge.nativeStart` receives as JSON.
///
/// Missing fields take the mobile defaults, so Kotlin only sends what the user
/// changed.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AndroidEngineConfig {
    /// `vless://` REALITY share link of the server.
    pub vless_uri: String,
    /// Optional `beam2://` link. Mutually exclusive with `vless_uri`; when set,
    /// the engine runs the Beam v2 transport and requires a certificate pin.
    #[serde(default)]
    pub v2_uri: Option<String>,
    /// Literal server IPs used instead of resolving the link host.
    ///
    /// A `vless://` link with a hostname would resolve through the platform
    /// resolver after the TUN owns the default route, so that profile must
    /// pass this field. A comma-separated list (`2001:db8::1,203.0.113.7`,
    /// the wire format of the JNI network-change notify) carries every
    /// pre-resolved Happy Eyeballs candidate; duplicates collapse and the
    /// list is capped at 16.
    #[serde(default)]
    pub server_ip: Option<String>,
    /// TUN interface MTU.
    pub mtu: usize,
    /// TUN interface name, kept for validation only.
    ///
    /// `VpnService.Builder` chooses the kernel name before `detachFd()`, so the
    /// engine cannot rename the interface, and `jni_bridge` labels the detached
    /// descriptor `tun0`. Kotlin does not send this field.
    pub tun_name: String,
    /// IPv4 address of the TUN interface, for display and route checks.
    ///
    /// Kotlin is the source of truth for the values: `VpnConfigBuilder`
    /// hardcodes `TUN_IPV4`/`TUN_DNS_IPV4` inside `198.19.0.0/30`. This
    /// crate only validates that both fields parse as IPv4 addresses (and,
    /// in `dns_config`, that the DNS peer parses when DoH is enabled); it
    /// deliberately does not re-impose the `/30` subnet or inequality
    /// checks, so non-default TUN addressing (tests, future builders) is
    /// not rejected here.
    pub tun_ipv4: String,
    /// IPv4 address the engine answers DNS queries on (see `tun_ipv4`).
    pub tun_dns_ipv4: String,
    /// DNS-over-HTTPS endpoint, or empty to run without the DNS interceptor.
    pub doh_url: String,
    /// Seconds past TTL a cached tunneled answer may be served stale
    /// (RFC 8767) while one background refresh runs; `0` disables it.
    pub dns_stale_grace_secs: u64,
    /// Reject UDP/443 with ICMP Port Unreachable so QUIC falls back to TCP.
    pub reject_quic: bool,
    /// Optional TCP connection cap adapted to device RAM (`64..=256`).
    #[serde(default)]
    pub max_tcp_connections: Option<usize>,
    /// Logcat level (`trace`, `debug`, `info`, `warn`, `error`, `off`).
    pub log_level: String,
}

impl Default for AndroidEngineConfig {
    fn default() -> Self {
        Self {
            vless_uri: String::new(),
            v2_uri: None,
            server_ip: None,
            mtu: DEFAULT_MTU,
            tun_name: "tun0".to_owned(),
            // Outside 172.16.0.0/12, which the route policy drops as private.
            tun_ipv4: "198.19.0.1".to_owned(),
            tun_dns_ipv4: "198.19.0.2".to_owned(),
            doh_url: String::new(),
            dns_stale_grace_secs: 300,
            reject_quic: true,
            max_tcp_connections: None,
            log_level: "info".to_owned(),
        }
    }
}

impl std::fmt::Debug for AndroidEngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(value: &str) -> &'static str {
            if value.is_empty() { "" } else { "<redacted>" }
        }
        f.debug_struct("AndroidEngineConfig")
            .field("vless_uri", &redact(&self.vless_uri))
            .field("v2_uri", &self.v2_uri.as_deref().map(redact))
            .field("server_ip", &self.server_ip)
            .field("mtu", &self.mtu)
            .field("tun_name", &self.tun_name)
            .field("tun_ipv4", &self.tun_ipv4)
            .field("tun_dns_ipv4", &self.tun_dns_ipv4)
            .field("doh_url", &self.doh_url)
            .field("dns_stale_grace_secs", &self.dns_stale_grace_secs)
            .field("reject_quic", &self.reject_quic)
            .field("max_tcp_connections", &self.max_tcp_connections)
            .field("log_level", &self.log_level)
            .finish()
    }
}

/// Built engine configuration and its selected transport.
pub struct AndroidEngineParts {
    /// `beam-tun` engine configuration.
    pub config: TunEngineConfig,
    /// Explicit v1 or v2 transport selected from the configured link.
    pub transport: TunTransport,
}

/// Reasons a configuration or link is rejected before the engine starts.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The `vless://` link is malformed.
    #[error("vless link rejected: {0}")]
    Link(#[from] ClientLinkError),
    /// The `beam2://` link is malformed.
    #[error("v2 link rejected: {0}")]
    V2Link(#[from] beam_core::v2::link::LinkError),
    /// The `beam2://` link cannot build a v2 client (for example a missing pin).
    #[error("v2 client rejected: {0}")]
    V2Client(#[from] V2ClientError),
    /// A field is outside its accepted range or format.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// The DNS-over-HTTPS endpoint is not a usable upstream.
    #[error("invalid configuration: dns upstream rejected")]
    Dns,
    /// No usable address for the server host.
    #[error("invalid configuration: server host does not resolve")]
    Unresolved,
}

impl AndroidEngineConfig {
    /// Checks the field ranges that do not need the link.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            return Err(ConfigError::Invalid(format!(
                "mtu {} must be {MIN_MTU}..={MAX_MTU}",
                self.mtu
            )));
        }
        validate_ifname(&self.tun_name).map_err(|error| ConfigError::Invalid(error.to_string()))?;
        self.tun_ipv4
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| ConfigError::Invalid("tun_ipv4 must be an IPv4 address".to_owned()))?;
        self.tun_dns_ipv4
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| ConfigError::Invalid("tun_dns_ipv4 must be an IPv4 address".to_owned()))?;
        if self.dns_stale_grace_secs > 86_400 {
            return Err(ConfigError::Invalid(
                "dns_stale_grace_secs must be <= 86400 (0 disables serve-stale)".to_owned(),
            ));
        }
        if let Some(max_tcp) = self.max_tcp_connections
            && !(MIN_MOBILE_TCP_CONNECTIONS..=MAX_MOBILE_TCP_CONNECTIONS).contains(&max_tcp)
        {
            return Err(ConfigError::Invalid(format!(
                "max_tcp_connections must be between {MIN_MOBILE_TCP_CONNECTIONS} and {MAX_MOBILE_TCP_CONNECTIONS}"
            )));
        }
        if self.log_level.is_empty()
            || self.log_level.len() > 16
            || !self
                .log_level
                .bytes()
                .all(|byte| byte.is_ascii_alphabetic())
        {
            return Err(ConfigError::Invalid(
                "log_level must be 1..=16 ASCII letters".to_owned(),
            ));
        }
        Ok(())
    }

    /// Builds the TCP stack profile, keeping the configured MTU and optional RAM-scaled flow cap.
    pub fn tcp_stack_config(&self) -> TcpStackConfig {
        let mobile = TcpStackConfig::mobile();
        TcpStackConfig {
            mtu: self.mtu,
            max_connections: self.max_tcp_connections.unwrap_or(mobile.max_connections),
            ..mobile
        }
    }

    /// Builds the `beam-tun` engine configuration.
    ///
    /// The protector reaches the selected transport: `BeamClientConfig` for v1
    /// and `V2EngineConfig` for v2. An unprotected upstream socket would loop
    /// back into the TUN interface.
    pub fn build_engine_config(
        &self,
        socket_protector: Option<SocketProtector>,
        network_reset: Option<watch::Receiver<u64>>,
    ) -> Result<TunEngineConfig, ConfigError> {
        self.build_engine_parts(socket_protector, network_reset)
            .map(|parts| parts.config)
    }

    /// Builds the `beam-tun` engine configuration and explicit transport.
    ///
    /// Exactly one of `vless_uri` or `v2_uri` must be set. v1 behavior is
    /// unchanged; v2 requires a certificate pin.
    pub fn build_engine_parts(
        &self,
        socket_protector: Option<SocketProtector>,
        network_reset: Option<watch::Receiver<u64>>,
    ) -> Result<AndroidEngineParts, ConfigError> {
        self.validate()?;
        let has_vless = !self.vless_uri.is_empty();
        let v2_uri = self.v2_uri.as_deref().filter(|uri| !uri.is_empty());
        let (client, transport, dns) = match (has_vless, v2_uri) {
            (true, None) => self.build_v1_transport(socket_protector)?,
            (false, Some(uri)) => self.build_v2_transport(uri, socket_protector)?,
            (true, Some(_)) => {
                return Err(ConfigError::Invalid(
                    "vless_uri and v2_uri are mutually exclusive".to_owned(),
                ));
            }
            (false, None) => {
                return Err(ConfigError::Invalid(
                    "exactly one of vless_uri or v2_uri is required".to_owned(),
                ));
            }
        };

        let is_v2 = transport.is_v2();
        let mut tcp_stack = self.tcp_stack_config();
        if is_v2 {
            // Each v2 lane tracks at most DEFAULT_MAX_STREAMS_PER_LANE streams.
            tcp_stack.max_connections = tcp_stack.max_connections.min(DEFAULT_MAX_STREAMS_PER_LANE);
        }
        // A 64-flow low-RAM phone must not carry the full UDP budget; the
        // high-RAM tier keeps it, and v2 reserves 32 Control-lane slots for
        // DoH and interactive streams.
        let mut udp = UdpBridgeConfig::mobile();
        udp.max_sessions = if is_v2 {
            tcp_stack.max_connections.clamp(
                64,
                DEFAULT_MAX_STREAMS_PER_LANE.saturating_sub(V2_CONTROL_STREAM_RESERVE),
            )
        } else {
            tcp_stack.max_connections.clamp(64, 128)
        };
        let exclude_ips = transport.server_candidate_ips(&client);
        let config = TunEngineConfig {
            client,
            route: RoutePolicy {
                reject_quic: self.reject_quic,
                drop_private_destinations: true,
                // Every candidate is excluded, not just the primary: the
                // Happy Eyeballs winner must never route back into the TUN.
                exclude_ips: exclude_ips.into(),
                intercept_dns: dns.is_some(),
            },
            max_tcp_connections: tcp_stack.max_connections,
            tcp_relay_idle_timeout: None,
            udp,
            dns,
            network_reset,
        };
        Ok(AndroidEngineParts { config, transport })
    }

    fn build_v1_transport(
        &self,
        socket_protector: Option<SocketProtector>,
    ) -> Result<(BeamClientConfig, TunTransport, Option<DnsConfig>), ConfigError> {
        let parsed = parse_client_link(&self.vless_uri)?;
        // A literal override skips `to_socket_addrs`, which would deadlock once
        // the TUN interface owns the default route.
        let server_candidates = self.server_candidates_for(&parsed.host, parsed.port)?;
        let Some((&server_addr, extra_candidates)) = server_candidates.split_first() else {
            return Err(ConfigError::Unresolved);
        };
        let mut client = parsed
            .into_beam_client_config_with_candidates(server_addr, extra_candidates.to_vec())
            .map_err(|_| ConfigError::Invalid("REALITY parameters rejected".to_owned()))?;
        apply_mobile_client_policy(&mut client, socket_protector);
        let dns = self.dns_config()?;
        Ok((client, TunTransport::V1, dns))
    }

    fn build_v2_transport(
        &self,
        uri: &str,
        socket_protector: Option<SocketProtector>,
    ) -> Result<(BeamClientConfig, TunTransport, Option<DnsConfig>), ConfigError> {
        let link = beam_core::v2::link::parse(uri)?;
        if link.pin.is_none() {
            return Err(ConfigError::V2Client(V2ClientError::MissingPin));
        }
        let server_candidates = self.server_candidates_for(&link.host, link.port)?;
        let Some((&server_addr, _)) = server_candidates.split_first() else {
            return Err(ConfigError::Unresolved);
        };
        let mut v2_client = V2ClientConfig::from_link(&link).map_err(ConfigError::V2Client)?;
        apply_mobile_v2_client_policy(&mut v2_client, socket_protector.clone());
        let transport = TunTransport::v2(V2EngineConfig::new(
            v2_client,
            server_candidates.iter().copied(),
        ));
        let mut client = placeholder_v1_client(server_addr)?;
        apply_mobile_client_policy(&mut client, socket_protector);
        let dns = self.dns_config()?;
        Ok((client, transport, dns))
    }

    fn server_candidates_for(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ConfigError> {
        match self.server_ip.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => parse_server_ip_candidates(raw, port),
            _ => resolve_servers(host, port, false),
        }
    }

    fn dns_config(&self) -> Result<Option<DnsConfig>, ConfigError> {
        if self.doh_url.trim().is_empty() {
            return Ok(None);
        }
        let upstream = DnsUpstream::parse(&self.doh_url).map_err(|_| ConfigError::Dns)?;
        let mut dns = DnsConfig::mobile(upstream);
        // Allow up to 16 concurrent DoH lookups with 4 passive pooled sockets
        // so cold page loads resolve in 1-2 waves without adding idle timers.
        dns.pool_max_size = 4;
        dns.pool_max_concurrent = 16;
        dns.cache_size = MOBILE_DNS_CACHE_SIZE;
        dns.stale_grace = Duration::from_secs(self.dns_stale_grace_secs);
        // `validate()` already rejects a malformed peer on the public path,
        // but a bad value here must fail loudly instead of silently running
        // the interceptor without a TUN DNS peer.
        dns.tun_dns_peer = Some(self.tun_dns_ipv4.trim().parse::<Ipv4Addr>().map_err(|_| {
            ConfigError::Invalid("tun_dns_ipv4 must be an IPv4 address".to_owned())
        })?);
        Ok(Some(dns))
    }
}

/// Applies the mobile upstream timeouts and socket protector to the v2 client.
fn apply_mobile_v2_client_policy(
    client: &mut V2ClientConfig,
    socket_protector: Option<SocketProtector>,
) {
    client.socket_protector = socket_protector;
    client.io_timeout = MOBILE_IDLE_TIMEOUT;
    client.upstream_tcp_user_timeout = MOBILE_UPSTREAM_TCP_USER_TIMEOUT;
}

/// Applies the mobile TCP policy to the v1 client config shell.
fn apply_mobile_client_policy(
    client: &mut BeamClientConfig,
    socket_protector: Option<SocketProtector>,
) {
    client.socket_protector = socket_protector;
    // Disable kernel TCP keepalive on mobile: periodic 30 s probes across
    // idle background sockets keep the cellular modem in high-power RRC
    // active state and wake the AP during Android Doze. `TCP_USER_TIMEOUT`
    // still bounds dead sockets on active writes, and `NetworkMonitor`
    // resets flows on network switches.
    client.keepalive_idle = None;
    client.keepalive_interval = None;
    client.keepalive_count = None;
    // Bound stalled TCP relay writes and idle XUDP muxes to 60 s instead of
    // the desktop 300 s default while keeping relay reads uncapped for push.
    client.idle_timeout = MOBILE_IDLE_TIMEOUT;
    // Mobile upstream socket policy: 60 s user timeout, a shallow 256 KiB
    // unsent queue for lossy cellular uplinks, and no pacing ceiling
    // (gated off until A/B shows it does not throttle clean links).
    // Desktop keeps the 30 s timeout, no lowat, and no pacing cap.
    client.upstream_tcp_user_timeout = MOBILE_UPSTREAM_TCP_USER_TIMEOUT;
    client.upstream_tcp_notsent_lowat = Some(MOBILE_TCP_NOTSENT_LOWAT);
    client.upstream_tcp_max_pacing_rate_bps = None;
}

/// Builds an inert v1 client for the v2 `TunEngineConfig` shell.
///
/// The v2 transport never dials this client; it only satisfies the type so the
/// shared engine fields stay identical to the v1 mobile profile.
fn placeholder_v1_client(server_addr: SocketAddr) -> Result<BeamClientConfig, ConfigError> {
    let reality =
        beam_core::reality::RealityClientConfig::new([1_u8; 32], "00", beam_core::v2::DEFAULT_SNI)
            .map_err(|_| ConfigError::Invalid("v2 engine placeholder rejected".to_owned()))?;
    Ok(BeamClientConfig::new(server_addr, reality, [0_u8; 16]))
}

/// Parses the pre-resolved `server_ip` override: one IP or a comma-separated
/// candidate list (the JNI notify wire format).
///
/// Every component must parse; a malformed or empty component rejects the
/// whole config with a fixed message that echoes nothing. Duplicates
/// collapse preserving order, and the result is capped at
/// [`MAX_DIAL_CANDIDATES`](beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES)
/// unique candidates after dedup; components past the cap are still
/// validated before being dropped.
fn parse_server_ip_candidates(raw: &str, port: u16) -> Result<Vec<SocketAddr>, ConfigError> {
    let invalid = || ConfigError::Invalid("server_ip must be an IPv4 or IPv6 address".to_owned());
    if raw.len() > MAX_SERVER_IP_LIST_BYTES {
        return Err(invalid());
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(invalid());
        }
        let ip = part.parse::<IpAddr>().map_err(|_| invalid())?;
        if !ips.contains(&ip) && ips.len() < beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return Err(invalid());
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Resolves the server host to every usable candidate, for Happy Eyeballs.
///
/// An IP-literal host returns one candidate without touching the resolver.
/// With `prefer_ipv4`, IPv4 answers win and IPv6 is used only when no IPv4
/// answer exists (the previous single-address behavior, kept per family).
/// The result is deduplicated, family-interleaved, and capped at 16.
fn resolve_servers(
    host: &str,
    port: u16,
    prefer_ipv4: bool,
) -> Result<Vec<SocketAddr>, ConfigError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Bound both concurrency and wait time so a stalled platform DNS resolver
    // cannot hang VPN startup indefinitely or accumulate detached threads.
    const RESOLVE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
    const MAX_IN_FLIGHT_RESOLVES: usize = 4;
    static IN_FLIGHT_RESOLVES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    struct ResolveGuard;
    impl Drop for ResolveGuard {
        fn drop(&mut self) {
            IN_FLIGHT_RESOLVES.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    let prev = IN_FLIGHT_RESOLVES.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    if prev >= MAX_IN_FLIGHT_RESOLVES {
        IN_FLIGHT_RESOLVES.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return Err(ConfigError::Unresolved);
    }
    let guard = ResolveGuard;
    let host_owned = host.to_owned();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _guard = guard;
        let result = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(|iter| iter.take(64).collect::<Vec<SocketAddr>>())
            .map_err(|_| ConfigError::Unresolved);
        let _ = tx.send(result);
    });
    let resolved: Vec<SocketAddr> = match rx.recv_timeout(RESOLVE_DEADLINE) {
        Ok(result) => result?,
        Err(_) => return Err(ConfigError::Unresolved),
    };
    let usable: Vec<SocketAddr> = if prefer_ipv4 {
        let v4: Vec<SocketAddr> = resolved
            .iter()
            .copied()
            .filter(|addr| addr.is_ipv4())
            .collect();
        if v4.is_empty() { resolved } else { v4 }
    } else {
        resolved
    };
    let ordered = beam_core::happy_eyeballs::interleave_address_families(&usable);
    if ordered.is_empty() {
        return Err(ConfigError::Unresolved);
    }
    Ok(ordered)
}

/// Serializes the non-secret fields of a `vless://` link for the profile UI.
///
/// The UUID, REALITY public key, short id, and the link itself never appear in
/// the output.
pub fn parse_vless_link_json(uri: &str) -> String {
    // No local length bound: `parse_client_link` rejects anything over
    // its own cap before parsing, with static error text that never
    // echoes the link (see the oversized-link test below).
    match parse_client_link(uri) {
        Ok(parsed) => {
            let ParsedClientLink {
                host,
                port,
                server_name,
                label,
                ..
            } = parsed;
            serde_json::json!({
                "ok": true,
                "name": label.unwrap_or_else(|| host.clone()),
                "server": host,
                "port": port,
                "sni": server_name,
            })
            .to_string()
        }
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string()}).to_string(),
    }
}

/// Non-secret metadata extracted from a `beam2://` link.
///
/// Deliberately omits the shared identity key so previews and profile UI code
/// cannot serialize or log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beam2LinkMetadata {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub pin: Option<String>,
}

/// Extracts only the non-secret display metadata from a `beam2://` link.
///
/// The key is discarded as the parsed link is consumed; it never appears in
/// the returned metadata or in error text. Invalid links fail closed.
pub fn parse_beam2_link_metadata(
    link: &str,
) -> Result<Beam2LinkMetadata, beam_core::v2::link::LinkError> {
    let parsed = beam_core::v2::link::parse(link)?;
    Ok(Beam2LinkMetadata {
        name: parsed.name,
        host: parsed.host,
        port: parsed.port,
        sni: parsed.sni,
        pin: parsed.pin,
    })
}

/// Serializes the non-secret metadata of a `beam2://` link for the profile UI.
///
/// The key and the raw link never appear in the output. Invalid links fail
/// closed with `"ok": false` and a static error description.
pub fn parse_beam2_link_json(link: &str) -> String {
    match parse_beam2_link_metadata(link) {
        Ok(metadata) => {
            let mut value = serde_json::json!({
                "ok": true,
                "name": metadata.name,
                "server": metadata.host,
                "port": metadata.port,
                "sni": metadata.sni,
            });
            if let (Some(pin), Some(obj)) = (metadata.pin, value.as_object_mut()) {
                obj.insert("pin".to_owned(), serde_json::Value::String(pin));
            }
            value.to_string()
        }
        Err(error) => serde_json::json!({"ok": false, "error": error.to_string()}).to_string(),
    }
}

/// Asserts that a protector is wired to the upstream engine hook.
#[cfg(test)]
fn shared_protector(config: &TunEngineConfig, protector: &SocketProtector) -> bool {
    config
        .client
        .socket_protector
        .as_ref()
        .is_some_and(|hook| std::sync::Arc::ptr_eq(hook, protector))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST_VLESS_URI;
    use std::net::Ipv6Addr;
    use std::sync::Arc;

    fn mobile_config() -> AndroidEngineConfig {
        AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            doh_url: "https://dns.example/dns-query".to_owned(),
            ..AndroidEngineConfig::default()
        }
    }

    #[test]
    fn defaults_follow_the_mobile_plan() {
        let cfg = AndroidEngineConfig::default();
        assert_eq!(cfg.mtu, 8192);
        assert_eq!(cfg.tun_name, "tun0");
        assert_eq!(cfg.tun_ipv4, "198.19.0.1");
        assert_eq!(cfg.tun_dns_ipv4, "198.19.0.2");
        assert!(cfg.server_ip.is_none());
        assert_eq!(cfg.log_level, "info");
        assert_eq!(cfg.dns_stale_grace_secs, 300);
        assert!(cfg.reject_quic);
        assert!(cfg.doh_url.is_empty());
        cfg.validate().expect("defaults must validate");
    }

    #[test]
    fn json_omitting_fields_takes_mobile_defaults() {
        let cfg: AndroidEngineConfig = serde_json::from_str(&format!(
            r#"{{"vless_uri":"{TEST_VLESS_URI}","tun_name":"beam0"}}"#
        ))
        .expect("minimal config JSON");
        assert_eq!(cfg.tun_name, "beam0");
        assert_eq!(cfg.mtu, DEFAULT_MTU);
        assert!(cfg.reject_quic);
    }

    #[test]
    fn builds_the_mobile_engine_config() {
        let cfg = mobile_config();
        let protector: SocketProtector = Arc::new(|_fd| Ok(()));
        let (_reset_tx, reset_rx) = watch::channel(0_u64);
        let engine = cfg
            .build_engine_config(Some(Arc::clone(&protector)), Some(reset_rx))
            .expect("engine config");

        assert!(shared_protector(&engine, &protector));
        assert!(engine.client.keepalive_idle.is_none());
        assert!(engine.client.keepalive_interval.is_none());
        assert!(engine.client.keepalive_count.is_none());
        assert_eq!(engine.client.idle_timeout, MOBILE_IDLE_TIMEOUT);
        assert_eq!(
            engine.client.upstream_tcp_user_timeout,
            Duration::from_secs(60)
        );
        assert_eq!(engine.client.upstream_tcp_notsent_lowat, Some(256 * 1024));
        assert_eq!(engine.client.upstream_tcp_max_pacing_rate_bps, None);
        assert_eq!(
            engine.client.server_addr,
            "203.0.113.10:443".parse().unwrap()
        );
        assert_eq!(engine.max_tcp_connections, 128);
        assert!(engine.tcp_relay_idle_timeout.is_none());
        assert_eq!(engine.udp.max_sessions, 128);
        assert_eq!(engine.udp.max_shards, beam_tun::MOBILE_XUDP_SHARDS);
        assert!(engine.route.reject_quic);
        assert!(engine.route.intercept_dns);
        assert!(
            engine
                .route
                .exclude_ips
                .contains("203.0.113.10".parse().unwrap())
        );
        assert!(engine.network_reset.is_some());

        let dns = engine.dns.as_ref().expect("dns interceptor");
        assert_eq!(dns.stale_grace, Duration::from_secs(300));
        assert_eq!(dns.cache_size, MOBILE_DNS_CACHE_SIZE);
        assert!(matches!(dns.upstream, DnsUpstream::Doh { .. }));
    }

    #[test]
    fn removed_json_keys_are_rejected() {
        // Removed key names are built from fragments so this source file
        // stays free of the removed spellings.
        let cases: Vec<(String, &str)> = vec![
            (["ipv4", "_only"].concat(), "true"),
            (["reject", "_ipv6"].concat(), "true"),
            (["by", "pass_cidrs"].concat(), "[]"),
        ];
        for (key, value) in cases {
            let json = format!(r#"{{"vless_uri":"{TEST_VLESS_URI}","{key}":{value}}}"#);
            assert!(
                serde_json::from_str::<AndroidEngineConfig>(&json).is_err(),
                "removed key {key} must fail closed"
            );
        }
    }

    #[test]
    fn dns_config_sets_tun_dns_peer_from_tun_dns_ipv4() {
        let cfg = mobile_config();
        let dns = cfg.dns_config().expect("dns config").expect("dns enabled");
        assert_eq!(dns.tun_dns_peer, Some(Ipv4Addr::new(198, 19, 0, 2)));

        // No interceptor without a DoH URL, so there is no peer either.
        let absent = AndroidEngineConfig::default();
        assert!(absent.dns_config().expect("dns config").is_none());

        // A malformed peer with DoH enabled is a hard error, not a silently
        // peer-less interceptor.
        for bad_peer in ["not-an-ip", "::1", ""] {
            let invalid = AndroidEngineConfig {
                tun_dns_ipv4: bad_peer.to_owned(),
                ..mobile_config()
            };
            match invalid.dns_config() {
                Err(ConfigError::Invalid(message)) => {
                    assert!(message.contains("tun_dns_ipv4"), "{message}");
                }
                Err(other) => panic!("unexpected error for {bad_peer:?}: {other:?}"),
                Ok(_) => panic!("tun_dns_ipv4 {bad_peer:?} must be rejected"),
            }
        }

        // Surrounding whitespace is tolerated, as in `validate()`.
        let padded = AndroidEngineConfig {
            tun_dns_ipv4: " 198.19.0.2 ".to_owned(),
            ..mobile_config()
        };
        let dns = padded
            .dns_config()
            .expect("dns config")
            .expect("dns enabled");
        assert_eq!(dns.tun_dns_peer, Some(Ipv4Addr::new(198, 19, 0, 2)));
    }

    #[test]
    fn empty_doh_url_disables_the_dns_interceptor() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        assert!(engine.dns.is_none());
        assert!(!engine.route.intercept_dns);
        assert!(engine.client.socket_protector.is_none());
    }

    #[test]
    fn server_ip_skips_hostname_resolution() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some("203.0.113.10".to_owned()),
            ..AndroidEngineConfig::default()
        };
        // `server.invalid` cannot resolve, so this only passes without a lookup.
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        assert_eq!(
            engine.client.server_addr,
            "203.0.113.10:443".parse().unwrap()
        );
        assert!(
            engine
                .route
                .exclude_ips
                .contains("203.0.113.10".parse().unwrap())
        );
    }

    #[test]
    fn resolve_servers_keeps_ip_literals_single_and_returns_all_hostname_candidates() {
        assert_eq!(
            resolve_servers("203.0.113.10", 443, true).expect("v4 literal"),
            vec![SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443))]
        );
        let hostname = resolve_servers("localhost", 8443, false).expect("localhost");
        assert!(!hostname.is_empty());
        assert!(
            hostname.len() <= beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES,
            "candidates capped: {}",
            hostname.len()
        );
        assert!(hostname.iter().all(|addr| addr.port() == 8443));
        assert!(hostname.iter().any(|addr| addr.ip().is_loopback()));
        // IPv4-only profiles keep only IPv4 when any IPv4 answer exists.
        let v4_only = resolve_servers("localhost", 8443, true).expect("localhost v4");
        assert!(!v4_only.is_empty());
        if hostname.iter().any(|addr| addr.is_ipv4()) {
            assert!(v4_only.iter().all(|addr| addr.is_ipv4()), "{v4_only:?}");
        }
    }

    #[test]
    fn hostname_profile_excludes_every_candidate_ip_from_the_tun() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "localhost"),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        let candidates = engine.client.resolved_server_addrs();
        assert!(!candidates.is_empty(), "localhost must resolve");
        assert_eq!(engine.client.server_addr, candidates[0]);
        assert_eq!(engine.client.server_addrs, candidates[1..]);
        for addr in &candidates {
            assert!(
                engine.route.exclude_ips.contains(addr.ip()),
                "exclude_ips must cover every candidate IP, missing {}",
                addr.ip()
            );
        }
    }

    #[test]
    fn server_ip_is_trimmed_before_parsing() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some(" 203.0.113.10 ".to_owned()),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        assert_eq!(
            engine.client.server_addr,
            "203.0.113.10:443".parse().unwrap()
        );
    }

    #[test]
    fn server_ip_list_yields_every_candidate_and_excludes_them_all() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some("203.0.113.10, 2001:db8::1".to_owned()),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        let candidates = engine.client.resolved_server_addrs();
        assert_eq!(
            candidates,
            vec![
                SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443)),
                SocketAddr::from((Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1), 443)),
            ]
        );
        // The first candidate is the primary; the rest ride in `server_addrs`.
        assert_eq!(engine.client.server_addr, candidates[0]);
        assert_eq!(engine.client.server_addrs, candidates[1..]);
        assert!(
            engine
                .route
                .exclude_ips
                .contains("203.0.113.10".parse().unwrap())
        );
        assert!(
            engine
                .route
                .exclude_ips
                .contains("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn server_ip_list_dedups_and_caps_after_dedup() {
        // Duplicates collapse before the cap, so a repeated first entry
        // cannot starve later distinct candidates.
        let mut parts: Vec<String> = vec!["203.0.113.10".to_owned(); 16];
        parts.push("198.51.100.20".to_owned());
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some(parts.join(",")),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        assert_eq!(
            engine.client.resolved_server_addrs(),
            vec![
                SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 443)),
                SocketAddr::from((Ipv4Addr::new(198, 51, 100, 20), 443)),
            ]
        );

        // More than 16 unique inputs truncate to 16 unique candidates.
        let many: Vec<String> = (1..=20).map(|n| format!("203.0.113.{n}")).collect();
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some(many.join(",")),
            ..AndroidEngineConfig::default()
        };
        let engine = cfg.build_engine_config(None, None).expect("engine config");
        let candidates = engine.client.resolved_server_addrs();
        assert_eq!(candidates.len(), 16);
        assert_eq!(
            candidates[0].ip(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
        );
        assert_eq!(
            candidates[15].ip(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 16))
        );
    }

    #[test]
    fn server_ip_list_rejects_a_malformed_component_without_echoing_it() {
        for bad in [
            "203.0.113.10,bogus",
            "203.0.113.10,",
            ",203.0.113.10",
            "203.0.113.10,,2001:db8::1",
        ] {
            let cfg = AndroidEngineConfig {
                vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
                server_ip: Some(bad.to_owned()),
                ..AndroidEngineConfig::default()
            };
            match cfg.build_engine_config(None, None) {
                Err(error @ ConfigError::Invalid(_)) => {
                    assert!(!error.to_string().contains("bogus"), "{error}");
                    assert!(!error.to_string().contains(bad), "{error}");
                }
                other => panic!("malformed server_ip list {bad:?} must be rejected: {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_invalid_server_ip_without_echoing_it() {
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            server_ip: Some("203.0.113.999".to_owned()),
            ..AndroidEngineConfig::default()
        };
        match cfg.build_engine_config(None, None) {
            Err(error @ ConfigError::Invalid(_)) => {
                assert!(!error.to_string().contains("203.0.113.999"), "{error}");
            }
            other => panic!("invalid server_ip must be rejected: {other:?}"),
        }
    }

    #[test]
    fn tcp_stack_keeps_the_configured_mtu() {
        let cfg = AndroidEngineConfig {
            mtu: 1280,
            ..AndroidEngineConfig::default()
        };
        let stack = cfg.tcp_stack_config();
        assert_eq!(stack.mtu, 1280);
        assert_eq!(
            stack.max_connections,
            TcpStackConfig::mobile().max_connections
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        let cases = [
            AndroidEngineConfig {
                mtu: 500,
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                tun_name: "tun/0".to_owned(),
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                tun_ipv4: "not-an-ip".to_owned(),
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                tun_dns_ipv4: String::new(),
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                log_level: "verbose!".to_owned(),
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                vless_uri: "vless://".to_owned(),
                ..AndroidEngineConfig::default()
            },
            AndroidEngineConfig {
                vless_uri: TEST_VLESS_URI.to_owned(),
                doh_url: "ftp://dns.example".to_owned(),
                ..AndroidEngineConfig::default()
            },
        ];
        for cfg in cases {
            assert!(
                cfg.build_engine_config(None, None).is_err(),
                "{cfg:?} must be rejected"
            );
        }
    }

    #[test]
    fn link_preview_reports_only_non_secret_fields() {
        let json = parse_vless_link_json(TEST_VLESS_URI);
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["ok"], true);
        assert_eq!(value["name"], "beam");
        assert_eq!(value["server"], "203.0.113.10");
        assert_eq!(value["port"], 443);
        assert_eq!(value["sni"], "whatsapp.net");
        assert!(!json.contains("b831381d-6324-4d53-ad4f-8cda48b30811"));
        assert!(!json.contains("WlpaWlpa"));
        assert!(!json.contains("vless://"));
    }

    #[test]
    fn link_preview_rejects_an_oversized_link_without_echoing_it() {
        // Past the inner parser's 2048-byte cap the link is rejected
        // before parsing; the UUID must not echo into the preview JSON.
        let oversized = format!("{}-{}", TEST_VLESS_URI, "A".repeat(4096));
        assert!(oversized.len() > 2048);
        let json = parse_vless_link_json(&oversized);
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["ok"], false);
        assert!(!json.contains("b831381d-6324-4d53-ad4f-8cda48b30811"));
    }

    #[test]
    fn oversized_server_ip_list_is_rejected_without_echoing_it() {
        // Every entry is a valid address, so only the length bound can
        // reject this list (dedup alone would cap it to 16 candidates).
        let many: Vec<String> = (0..400u32)
            .map(|n| format!("203.0.{}.{}", n % 256, n / 256))
            .collect();
        let joined = many.join(",");
        assert!(joined.len() > super::MAX_SERVER_IP_LIST_BYTES);
        let cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.replace("203.0.113.10", "server.invalid"),
            server_ip: Some(joined),
            ..AndroidEngineConfig::default()
        };
        match cfg.build_engine_config(None, None) {
            Err(error @ ConfigError::Invalid(_)) => {
                assert!(!error.to_string().contains("203.0.113"), "{error}");
            }
            other => panic!("oversized server_ip list must be rejected: {other:?}"),
        }
    }

    #[test]
    fn link_preview_reports_rejection_without_the_link() {
        let json = parse_vless_link_json("vless://b831381d-6324-4d53-ad4f-8cda48b30811@:443");
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["ok"], false);
        assert!(value["error"].as_str().is_some_and(|text| !text.is_empty()));
        assert!(!json.contains("b831381d-6324-4d53-ad4f-8cda48b30811"));
    }

    const TEST_BEAM2_KEY: &str = "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw";
    const TEST_BEAM2_LINK: &str = "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@beam.example.com:8443?sni=cdn.example.com&name=my%20server";

    #[test]
    fn beam2_metadata_reports_only_non_secret_fields() {
        let metadata = parse_beam2_link_metadata(TEST_BEAM2_LINK).expect("valid beam2 link");
        assert_eq!(
            metadata,
            Beam2LinkMetadata {
                name: "my server".to_owned(),
                host: "beam.example.com".to_owned(),
                port: 8443,
                sni: "cdn.example.com".to_owned(),
                pin: None,
            }
        );
        let debug = format!("{metadata:?}");
        assert!(!debug.contains(TEST_BEAM2_KEY), "{debug}");

        let json = parse_beam2_link_json(TEST_BEAM2_LINK);
        let value: serde_json::Value = serde_json::from_str(&json).expect("json");
        assert_eq!(value["ok"], true);
        assert_eq!(value["name"], "my server");
        assert_eq!(value["server"], "beam.example.com");
        assert_eq!(value["port"], 8443);
        assert_eq!(value["sni"], "cdn.example.com");
        assert!(value.get("key").is_none());
        assert!(value.get("pin").is_none());
        assert_eq!(value.as_object().expect("object").len(), 5);
        assert!(!json.contains(TEST_BEAM2_KEY));
        assert!(!json.contains("beam2://"));

        let pin = "ERERERERERERERERERERERERERERERERERERERERERE";
        let with_pin = format!("{TEST_BEAM2_LINK}&pin={pin}");
        let pin_json: serde_json::Value =
            serde_json::from_str(&parse_beam2_link_json(&with_pin)).expect("json");
        assert_eq!(pin_json["pin"], pin);
        assert!(pin_json.get("key").is_none());
    }

    #[test]
    fn beam2_metadata_defaults_missing_sni_and_name() {
        let link = format!("beam2://{TEST_BEAM2_KEY}@203.0.113.10:443");
        let metadata = parse_beam2_link_metadata(&link).expect("valid beam2 link");
        assert_eq!(metadata.name, "");
        assert_eq!(metadata.host, "203.0.113.10");
        assert_eq!(metadata.port, 443);
        assert_eq!(metadata.sni, beam_core::v2::DEFAULT_SNI);
    }

    #[test]
    fn beam2_metadata_rejects_invalid_links_without_echoing_key() {
        let weak_key = "A".repeat(43);
        let bad_links = [
            "not-a-beam2-link".to_owned(),
            "vless://example".to_owned(),
            format!("beam2://{TEST_BEAM2_KEY}@beam.example.com:0"),
            format!("beam2://{TEST_BEAM2_KEY}@beam.example.com:443?sni=bad_host"),
            format!("beam2://{weak_key}@beam.example.com:443"),
            format!("{TEST_BEAM2_LINK}-{}", "A".repeat(2048)),
        ];
        for link in bad_links {
            assert!(
                parse_beam2_link_metadata(&link).is_err(),
                "invalid link must fail closed"
            );
            let json = parse_beam2_link_json(&link);
            let value: serde_json::Value = serde_json::from_str(&json).expect("json");
            assert_eq!(value["ok"], false);
            assert!(value["error"].as_str().is_some_and(|text| !text.is_empty()));
            assert!(value.get("key").is_none(), "{value}");
            assert!(!json.contains(TEST_BEAM2_KEY), "{json}");
            assert!(!json.contains(&weak_key), "{json}");
        }
    }

    #[test]
    fn udp_sessions_scale_with_the_tcp_flow_cap() {
        // The low-RAM 64-flow tier must not allocate the full UDP budget.
        let low_ram = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            max_tcp_connections: Some(64),
            ..AndroidEngineConfig::default()
        };
        let engine = low_ram
            .build_engine_config(None, None)
            .expect("engine config");
        assert_eq!(engine.max_tcp_connections, 64);
        assert_eq!(engine.udp.max_sessions, 64);

        // The high-RAM tier keeps the mobile budget without growing past it.
        let high_ram = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            max_tcp_connections: Some(256),
            ..AndroidEngineConfig::default()
        };
        let engine = high_ram
            .build_engine_config(None, None)
            .expect("engine config");
        assert_eq!(engine.max_tcp_connections, 256);
        assert_eq!(engine.udp.max_sessions, 128);
    }

    fn v2_config() -> AndroidEngineConfig {
        AndroidEngineConfig {
            v2_uri: Some(crate::TEST_V2_URI.to_owned()),
            ..AndroidEngineConfig::default()
        }
    }

    #[test]
    fn v2_config_builds_pinned_transport_and_excludes_candidates() {
        let protector: SocketProtector = Arc::new(|_fd| Ok(()));
        let parts = v2_config()
            .build_engine_parts(Some(Arc::clone(&protector)), None)
            .expect("v2 parts");
        let TunTransport::V2(v2) = &parts.transport else {
            panic!("v2_uri must select the v2 transport");
        };
        let expected = SocketAddr::new(IpAddr::from([203, 0, 113, 10]), 8443);
        assert_eq!(v2.server_candidates(), vec![expected]);
        assert_eq!(
            v2.server_candidate_ips(),
            vec![IpAddr::from([203, 0, 113, 10])]
        );
        assert_eq!(v2.server_candidates()[0].port(), 8443);
        assert!(
            v2.client()
                .socket_protector
                .as_ref()
                .is_some_and(|hook| Arc::ptr_eq(hook, &protector))
        );
        assert!(parts.config.dns.is_none());
        assert!(!parts.config.route.intercept_dns);
        assert!(
            parts
                .config
                .route
                .exclude_ips
                .contains(IpAddr::from([203, 0, 113, 10]))
        );
        assert_eq!(parts.config.max_tcp_connections, 128);
        assert_eq!(parts.config.udp.max_sessions, 96);
    }

    #[test]
    fn v2_transport_applies_mobile_timeouts_and_socket_protector() {
        let protector: SocketProtector = Arc::new(|_fd| Ok(()));
        let parts = v2_config()
            .build_engine_parts(Some(Arc::clone(&protector)), None)
            .expect("v2 parts");
        let TunTransport::V2(v2) = &parts.transport else {
            panic!("v2_uri must select the v2 transport");
        };
        let v2_client = v2.client();
        assert_eq!(v2_client.io_timeout, MOBILE_IDLE_TIMEOUT);
        assert_eq!(
            v2_client.upstream_tcp_user_timeout,
            MOBILE_UPSTREAM_TCP_USER_TIMEOUT
        );
        assert!(
            v2_client
                .socket_protector
                .as_ref()
                .is_some_and(|hook| Arc::ptr_eq(hook, &protector))
        );
        assert_eq!(parts.config.client.idle_timeout, MOBILE_IDLE_TIMEOUT);
        assert_eq!(
            parts.config.client.upstream_tcp_user_timeout,
            MOBILE_UPSTREAM_TCP_USER_TIMEOUT
        );
        assert!(
            parts
                .config
                .client
                .socket_protector
                .as_ref()
                .is_some_and(|hook| Arc::ptr_eq(hook, &protector))
        );
    }

    #[test]
    fn v2_stream_caps_clamp_high_ram_budget_while_v1_keeps_it() {
        let high_ram_v2 = AndroidEngineConfig {
            v2_uri: Some(crate::TEST_V2_URI.to_owned()),
            max_tcp_connections: Some(256),
            ..AndroidEngineConfig::default()
        };
        let parts = high_ram_v2
            .build_engine_parts(None, None)
            .expect("v2 parts");
        assert!(parts.transport.is_v2());
        assert_eq!(parts.config.max_tcp_connections, 128);
        assert_eq!(parts.config.udp.max_sessions, 96);

        let high_ram_v1 = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            max_tcp_connections: Some(256),
            ..AndroidEngineConfig::default()
        };
        let parts = high_ram_v1
            .build_engine_parts(None, None)
            .expect("v1 parts");
        assert!(!parts.transport.is_v2());
        assert_eq!(parts.config.max_tcp_connections, 256);
        assert_eq!(parts.config.udp.max_sessions, 128);
    }

    #[test]
    fn v2_uri_and_vless_uri_are_mutually_exclusive() {
        let neither = AndroidEngineConfig::default();
        let both = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            v2_uri: Some(crate::TEST_V2_URI.to_owned()),
            ..AndroidEngineConfig::default()
        };
        for (cfg, expected) in [
            (&neither, "exactly one of vless_uri or v2_uri is required"),
            (&both, "vless_uri and v2_uri are mutually exclusive"),
        ] {
            match cfg.build_engine_config(None, None) {
                Err(ConfigError::Invalid(message)) => {
                    assert_eq!(message, expected);
                    assert!(!message.contains("beam2://"));
                    assert!(!message.contains("vless://"));
                }
                Err(other) => panic!("unexpected error: {other}"),
                Ok(_) => panic!("link selection must be rejected"),
            }
        }
    }

    #[test]
    fn v2_link_without_pin_is_rejected_without_echoing_key() {
        let no_pin = crate::TEST_V2_URI
            .split_once("&pin=")
            .map(|(link, _)| link)
            .expect("fixture pin delimiter");
        let cfg = AndroidEngineConfig {
            v2_uri: Some(no_pin.to_owned()),
            ..AndroidEngineConfig::default()
        };
        match cfg.build_engine_config(None, None) {
            Err(error @ ConfigError::V2Client(V2ClientError::MissingPin)) => {
                let message = error.to_string();
                assert!(message.contains("certificate pin"), "{message}");
                assert!(!message.contains("AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw"));
                assert!(!message.contains("beam2://"));
            }
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("a beam2 link without a pin must be rejected"),
        }
    }

    #[test]
    fn v2_accepts_doh_and_rejects_invalid_upstream() {
        let cfg = AndroidEngineConfig {
            doh_url: "https://dns.example/dns-query".to_owned(),
            ..v2_config()
        };
        let parts = cfg.build_engine_parts(None, None).expect("v2 DoH parts");
        assert!(matches!(parts.transport, TunTransport::V2(_)));
        assert!(parts.config.route.intercept_dns);
        let dns = parts.config.dns.as_ref().expect("dns interceptor");
        assert_eq!(dns.tun_dns_peer, Some(Ipv4Addr::new(198, 19, 0, 2)));
        assert_eq!(dns.pool_max_size, 4);
        assert_eq!(dns.pool_max_concurrent, 16);
        assert_eq!(dns.cache_size, MOBILE_DNS_CACHE_SIZE);
        assert_eq!(dns.stale_grace, Duration::from_secs(300));
        assert!(matches!(dns.upstream, DnsUpstream::Doh { .. }));

        let invalid = AndroidEngineConfig {
            doh_url: "ftp://dns.example".to_owned(),
            ..v2_config()
        };
        match invalid.build_engine_parts(None, None) {
            Err(error @ ConfigError::Dns) => {
                let message = error.to_string();
                assert_eq!(message, "invalid configuration: dns upstream rejected");
                assert!(!message.contains("ftp://"), "{message}");
                assert!(!message.contains("dns.example"), "{message}");
            }
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("v2 must reject an invalid DoH upstream"),
        }
    }

    #[test]
    fn v2_server_ip_candidates_reuse_configured_port_and_exclude_all() {
        let cfg = AndroidEngineConfig {
            v2_uri: Some(crate::TEST_V2_URI.replace("203.0.113.10", "server.invalid")),
            server_ip: Some("203.0.113.10, 2001:db8::1".to_owned()),
            ..AndroidEngineConfig::default()
        };
        let parts = cfg.build_engine_parts(None, None).expect("v2 parts");
        let TunTransport::V2(v2) = &parts.transport else {
            panic!("v2_uri must select the v2 transport");
        };
        let expected = vec![
            SocketAddr::new(IpAddr::from([203, 0, 113, 10]), 8443),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                8443,
            ),
        ];
        assert_eq!(v2.server_candidates(), expected);
        for addr in &expected {
            assert_eq!(addr.port(), 8443);
            assert!(parts.config.route.exclude_ips.contains(addr.ip()));
        }
        assert!(
            !parts
                .config
                .route
                .exclude_ips
                .contains(IpAddr::from([203, 0, 113, 11]))
        );
    }

    #[test]
    fn debug_and_errors_redact_link_secrets() {
        let cfg = v2_config();
        let debug = format!("{cfg:?}");
        for secret in [
            "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw",
            "ERERERERERERERERERERERERERERERERERERERERERE",
            "beam2://",
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
        let v1_debug = format!("{:?}", mobile_config());
        assert!(!v1_debug.contains("b831381d-6324-4d53-ad4f-8cda48b30811"));
        assert!(!v1_debug.contains("WlpaWlpa"));
        assert!(!v1_debug.contains("vless://"));

        let bad = AndroidEngineConfig {
            v2_uri: Some(format!(
                "{}@bad host",
                "beam2://AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw"
            )),
            ..AndroidEngineConfig::default()
        };
        let message = match bad.build_engine_config(None, None) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("malformed v2 link must be rejected"),
        };
        assert!(!message.contains("AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw"));
        assert!(!message.contains("bad host"));
        assert!(!message.contains("beam2://"));
    }

    #[test]
    fn json_accepts_explicit_v2_uri() {
        let cfg: AndroidEngineConfig =
            serde_json::from_str(&format!(r#"{{"v2_uri":"{}"}}"#, crate::TEST_V2_URI))
                .expect("v2 config JSON");
        assert!(cfg.vless_uri.is_empty());
        assert_eq!(cfg.v2_uri.as_deref(), Some(crate::TEST_V2_URI));
    }

    #[test]
    fn max_tcp_connections_defaults_scales_and_validates_bounds() {
        let default_cfg = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            ..AndroidEngineConfig::default()
        };
        assert_eq!(default_cfg.tcp_stack_config().max_connections, 128);

        let high_ram = AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            max_tcp_connections: Some(256),
            ..AndroidEngineConfig::default()
        };
        assert!(high_ram.validate().is_ok());
        assert_eq!(high_ram.tcp_stack_config().max_connections, 256);

        for invalid in [0, 32, 257, 1024] {
            let bad = AndroidEngineConfig {
                vless_uri: TEST_VLESS_URI.to_owned(),
                max_tcp_connections: Some(invalid),
                ..AndroidEngineConfig::default()
            };
            assert!(
                bad.validate().is_err(),
                "max_tcp_connections={invalid} must be rejected"
            );
        }
    }
}
