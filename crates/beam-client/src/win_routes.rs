//! Windows route management: bypass routes, fail-closed split routes, WFP
//! leak protection, and the `routes.state` crash-recovery file.
//!
//! The `routes.state` format and its validators are platform independent, so
//! their unit tests also run on Linux. Everything that talks to IP Helper or
//! WFP is `#[cfg(windows)]`.

// The Windows guard consumes the state helpers; other targets build them for
// the shared `routes.state` unit tests, so unused-item warnings are expected
// there.
#![cfg_attr(not(windows), allow(dead_code))]

use std::net::IpAddr;

/// Upper bound of routes written to or read from `routes.state`, so a corrupt
/// file cannot turn cleanup into an unbounded run.
pub const MAX_PERSISTED_ROUTES: usize = 1024;

/// Maximum `routes.state` size read during cleanup: 256 KiB, matching
/// `beam_core::bounded_read`. Real state files are far below it.
pub const MAX_ROUTES_STATE_BYTES: u64 = 256 * 1024;

/// One route persisted to `routes.state` for crash-recovery cleanup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedWinRoute {
    /// Destination prefix in CIDR notation (`203.0.113.10/32`).
    pub prefix: String,
    /// Next hop, or the unspecified address for an on-link route.
    pub next_hop: IpAddr,
    /// LUID of the interface the route uses.
    pub interface_luid: u64,
    /// Index of the interface the route uses.
    pub interface_index: u32,
    /// Route metric offset.
    pub metric: u32,
}

/// Formats persisted routes as tab-separated lines
/// (`<prefix>\t<next_hop>\t<luid>\t<index>\t<metric>`).
pub fn format_routes_state(routes: &[PersistedWinRoute]) -> String {
    let mut out = String::new();
    for route in routes.iter().take(MAX_PERSISTED_ROUTES) {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            route.prefix, route.next_hop, route.interface_luid, route.interface_index, route.metric
        ));
    }
    out
}

/// Parses persisted routes from state file text.
///
/// Malformed lines are skipped; output is bounded to [`MAX_PERSISTED_ROUTES`].
pub fn parse_routes_state(text: &str) -> Vec<PersistedWinRoute> {
    let mut routes = Vec::new();
    for line in text.lines() {
        if routes.len() >= MAX_PERSISTED_ROUTES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let (Some(prefix), Some(next_hop), Some(luid), Some(index), Some(metric), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        let Some((destination, _prefix_len)) = split_cidr(prefix) else {
            continue;
        };
        let Ok(next_hop) = next_hop.parse::<IpAddr>() else {
            continue;
        };
        if next_hop.is_ipv4() != destination.is_ipv4() {
            continue;
        }
        let (Ok(interface_luid), Ok(interface_index), Ok(metric)) = (
            luid.parse::<u64>(),
            index.parse::<u32>(),
            metric.parse::<u32>(),
        ) else {
            continue;
        };
        if interface_luid == 0 || interface_index == 0 {
            continue;
        }
        routes.push(PersistedWinRoute {
            prefix: prefix.to_owned(),
            next_hop,
            interface_luid,
            interface_index,
            metric,
        });
    }
    routes
}

/// Splits a CIDR string into its address and prefix length.
///
/// Both parts must parse and the prefix length must fit the address family.
fn split_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix_len) = raw.split_once('/')?;
    let address = address.parse::<IpAddr>().ok()?;
    let prefix_len = prefix_len.parse::<u8>().ok()?;
    let limit = if address.is_ipv4() { 32 } else { 128 };
    (prefix_len <= limit).then_some((address, prefix_len))
}

/// Whether IPv6 setup is mandatory for `server_ips`.
///
/// Mandatory only when every candidate is IPv6, i.e. there is no usable
/// IPv4 fallback: a mixed candidate set must not refuse the whole tunnel
/// (or report bypass incomplete forever) just because the host cannot
/// bring IPv6 up, when the IPv4 candidate is dialable. That is the case
/// Happy Eyeballs exists for.
pub fn ipv6_is_mandatory(server_ips: &[IpAddr]) -> bool {
    !server_ips.is_empty() && server_ips.iter().all(|ip| ip.is_ipv6())
}

/// Whether at least one non-loopback candidate can carry a bypass route
/// under the given gateway presence, or there is nothing to route.
///
/// A candidate whose family has no gateway does not make the set
/// unsatisfiable when another non-loopback candidate has one (mirrors the
/// Linux guard, which skips gateway-less families); the set is
/// unsatisfiable only when every non-loopback candidate lacks a gateway.
pub fn candidate_bypass_satisfiable(
    server_ips: &[IpAddr],
    has_v4_gateway: bool,
    has_v6_gateway: bool,
) -> bool {
    let mut any_non_loopback = false;
    for ip in server_ips {
        if ip.is_loopback() {
            continue;
        }
        any_non_loopback = true;
        if (ip.is_ipv4() && has_v4_gateway) || (ip.is_ipv6() && has_v6_gateway) {
            return true;
        }
    }
    !any_non_loopback
}

#[cfg(windows)]
pub use imp::*;

#[cfg(windows)]
mod imp {
    use std::collections::VecDeque;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, LazyLock};
    use std::time::{Duration, Instant};

    use beam_core::client::SocketProtector;
    use beam_sys::bind_socket_to_interface_v4;
    use beam_sys::bind_socket_to_interface_v6;
    use beam_sys::windows::iphelper::{
        InterfaceRoute, PhysicalGateway, PhysicalGateways, add_route, delete_route,
        detect_physical_gateways, flush_dns_cache, luid_to_index, route_exists, routes_exist,
        set_interface_dns, set_interface_mtu_and_metric, set_interface_unicast_ip,
    };
    use beam_sys::windows::wfp::{WfpConfig, WfpGuard};
    use beam_tun::{IpNet, RateLimiter, TUN_V6_NET};
    use tracing::{debug, info, warn};

    use super::{
        MAX_PERSISTED_ROUTES, MAX_ROUTES_STATE_BYTES, PersistedWinRoute,
        candidate_bypass_satisfiable, format_routes_state, ipv6_is_mandatory, parse_routes_state,
        split_cidr,
    };
    use beam_core::bounded_read::read_bounded_text;

    /// IPv4 and IPv6 address assigned to the tunnel interface
    /// (`fd00:be:a::1/126`, inside [`beam_tun::TUN_V6_NET`]).
    const TUN_V6_ADDR: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x00be, 0x000a, 0, 0, 0, 0, 1);
    /// Prefix length of [`TUN_V6_ADDR`].
    const TUN_V6_PREFIX_LEN: u8 = 126;

    /// Interface and route metric of the tunnel and of its bypass routes.
    ///
    /// A low fixed metric makes the tunnel and its more specific bypass routes
    /// win against the automatic metric of the physical adapters.
    const ROUTE_METRIC: u32 = 5;

    /// Dynamic `bypass.domains` entries kept per address family.
    const MAX_DYNAMIC_BYPASS_IPS: usize = 256;
    /// Lifetime of a dynamic `bypass.domains` entry.
    const DYNAMIC_BYPASS_TTL: Duration = Duration::from_secs(3600);

    /// At most 3 route-lookup warnings per 60 s window.
    static ROUTE_CHECK_LOG: LazyLock<RateLimiter> =
        LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(60)));
    /// At most 3 dynamic-bypass cap warnings per 600 s window.
    static DYNAMIC_BYPASS_CAP_LOG: LazyLock<RateLimiter> =
        LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(600)));
    /// At most 1 routes-state write warning per 30 s window.
    static ROUTES_STATE_WRITE_LOG: LazyLock<RateLimiter> =
        LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));

    /// Interface indexes of the physical default gateways, shared with the
    /// socket protectors that bind upstream sockets to them.
    #[derive(Clone, Default)]
    pub struct ActivePhysicalInterface {
        indexes: Arc<(AtomicU32, AtomicU32)>,
    }

    impl ActivePhysicalInterface {
        /// Creates an empty holder: index 0 means "no gateway detected", which
        /// makes every protector fail closed until [`Self::update`] runs.
        pub fn new() -> Self {
            Self::default()
        }

        /// Records the interface indexes of `gateways`; a family without a
        /// gateway resets to 0.
        pub fn update(&self, gateways: &PhysicalGateways) {
            let v4 = gateways.v4.as_ref().map_or(0, |gw| gw.interface_index);
            let v6 = gateways.v6.as_ref().map_or(0, |gw| gw.interface_index);
            self.indexes.0.store(v4, Ordering::Relaxed);
            self.indexes.1.store(v6, Ordering::Relaxed);
        }

        /// Index of the physical IPv4 interface, or 0 when none is known.
        pub fn v4_index(&self) -> u32 {
            self.indexes.0.load(Ordering::Relaxed)
        }

        /// Index of the physical IPv6 interface, or 0 when none is known.
        pub fn v6_index(&self) -> u32 {
            self.indexes.1.load(Ordering::Relaxed)
        }

        /// Builds a protector that pins an upstream socket to the current
        /// physical interface of `family_v6`.
        ///
        /// Without a known index the hook fails with
        /// [`io::ErrorKind::NetworkUnreachable`] instead of dialing: an
        /// unbound socket would follow the default route and can loop back
        /// into the tunnel.
        pub fn make_socket_protector(&self, family_v6: bool) -> SocketProtector {
            let holder = self.clone();
            Arc::new(move |socket| {
                let index = if family_v6 {
                    holder.v6_index()
                } else {
                    holder.v4_index()
                };
                if index == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "no physical interface is known for the upstream socket",
                    ));
                }
                if family_v6 {
                    bind_socket_to_interface_v6(socket, index)
                } else {
                    bind_socket_to_interface_v4(socket, index)
                }
            })
        }
    }

    /// Bypass and split routes, DNS, and WFP policy of one connected session.
    ///
    /// Every route this guard installs is tracked, so both a partial [`setup`]
    /// failure and a normal shutdown roll back exactly those routes. [`Drop`]
    /// removes the WFP session, the bypass and split routes, and the tunnel DNS
    /// server; it removes `routes.state` only once every bypass delete
    /// succeeded, otherwise it rewrites the failed routes for a later cleanup.
    /// Closing the WinTun adapter removes the interface addresses.
    ///
    /// [`setup`]: WindowsRouteGuard::setup
    pub struct WindowsRouteGuard {
        tun_luid: u64,
        tun_index: u32,
        auto_route: bool,
        routes_state_path: PathBuf,
        tun_net: Option<IpNet>,
        /// Every server candidate IP; routed in parallel with the
        /// `server_routes` slots.
        server_ips: Vec<IpAddr>,
        local_dns_ip: Option<IpAddr>,
        active_if: ActivePhysicalInterface,
        current_gw: PhysicalGateways,
        static_bypass: Vec<(IpAddr, u8)>,
        dynamic_bypass_v4: VecDeque<(IpAddr, Instant)>,
        dynamic_bypass_v6: VecDeque<(IpAddr, Instant)>,
        split_routes: Vec<InterfaceRoute>,
        server_routes: Vec<Option<InterfaceRoute>>,
        dns_route: Option<InterfaceRoute>,
        extra_routes: Vec<InterfaceRoute>,
        wfp: Option<WfpGuard>,
    }

    impl WindowsRouteGuard {
        /// Brings the tunnel interface up and, when `auto_route` is set,
        /// installs the fail-closed split routes, the bypass routes for the
        /// server, local DNS, and `bypass.cidrs`, per-interface DNS, and the WFP
        /// leak guard.
        ///
        /// Any error rolls the partially installed state back before it is
        /// returned.
        #[allow(clippy::too_many_arguments)]
        pub fn setup(
            tun_luid: u64,
            tun_cidr: &str,
            mtu: usize,
            auto_route: bool,
            strict_kill_switch: bool,
            server_ips: Vec<IpAddr>,
            initial_local_dns: Option<IpAddr>,
            tun_dns_peer: Option<Ipv4Addr>,
            bypass_cidrs: &[String],
            active_if: ActivePhysicalInterface,
            state_path: PathBuf,
        ) -> io::Result<Self> {
            let (tun_ip, tun_prefix_len) = split_cidr(tun_cidr).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("tunnel address {tun_cidr:?} is not a CIDR"),
                )
            })?;
            let mut static_bypass =
                Vec::with_capacity(bypass_cidrs.len().min(MAX_PERSISTED_ROUTES));
            for raw in bypass_cidrs.iter().take(MAX_PERSISTED_ROUTES) {
                let entry = split_cidr(raw.trim()).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("bypass CIDR {raw:?} is not a CIDR"),
                    )
                })?;
                static_bypass.push(entry);
            }

            let mut guard = Self {
                tun_luid,
                tun_index: luid_to_index(tun_luid)?,
                auto_route,
                routes_state_path: state_path,
                tun_net: IpNet::parse_cidr(tun_cidr),
                server_routes: vec![None; server_ips.len()],
                server_ips,
                local_dns_ip: initial_local_dns,
                active_if,
                current_gw: PhysicalGateways::default(),
                static_bypass,
                dynamic_bypass_v4: VecDeque::new(),
                dynamic_bypass_v6: VecDeque::new(),
                split_routes: Vec::new(),
                dns_route: None,
                extra_routes: Vec::new(),
                wfp: None,
            };
            if let Err(err) = guard.bring_up(
                tun_ip,
                tun_prefix_len,
                mtu,
                tun_dns_peer,
                strict_kill_switch,
            ) {
                // `Drop` deletes the addresses, routes, DNS setting, and
                // filters that were installed before the failure.
                drop(guard);
                return Err(err);
            }
            Ok(guard)
        }

        /// Installs the address, MTU, and (when routing is enabled) the bypass
        /// routes, split routes, DNS, and WFP policy.
        fn bring_up(
            &mut self,
            tun_ip: IpAddr,
            tun_prefix_len: u8,
            mtu: usize,
            tun_dns_peer: Option<Ipv4Addr>,
            strict_kill_switch: bool,
        ) -> io::Result<()> {
            let mtu = u32::try_from(mtu).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("MTU {mtu} does not fit the interface table"),
                )
            })?;
            set_interface_unicast_ip(self.tun_luid, tun_ip, tun_prefix_len)?;
            if let Err(err) =
                set_interface_unicast_ip(self.tun_luid, IpAddr::V6(TUN_V6_ADDR), TUN_V6_PREFIX_LEN)
            {
                if self.wants_ipv6() {
                    return Err(err);
                }
                warn!(
                    error = %err,
                    "IPv6 TUN address setup failed (IPv6 may be disabled on host); continuing IPv4-only"
                );
            }
            set_interface_mtu_and_metric(self.tun_luid, false, mtu, ROUTE_METRIC)?;
            if let Err(err) = set_interface_mtu_and_metric(self.tun_luid, true, mtu, ROUTE_METRIC) {
                if self.wants_ipv6() {
                    return Err(err);
                }
                warn!(
                    error = %err,
                    "IPv6 TUN MTU/metric setup failed (IPv6 may be disabled on host); continuing IPv4-only"
                );
            }
            // Reclaim bypass routes left behind by an unclean exit, whether or
            // not this session routes through the tunnel.
            let _ = cleanup_persisted_routes(&self.routes_state_path);
            // The socket protectors need the physical interface index even when
            // this session installs no routes; the monitor retries detection.
            let gateways = match detect_physical_gateways(self.tun_luid) {
                Ok(gateways) => gateways,
                Err(err) if !self.auto_route => {
                    warn!(error = %err, "physical gateway detection failed; upstream sockets stay fail-closed");
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
            self.active_if.update(&gateways);
            if !self.auto_route {
                return Ok(());
            }

            if gateways.v4.is_none() && gateways.v6.is_none() {
                warn!(
                    "no physical default gateway detected at startup; running fail-closed until the network comes up"
                );
            }
            self.current_gw = gateways;
            self.apply_bypass_routes();
            self.persist_routes_state();
            self.install_split_routes()?;
            if let Some(peer) = tun_dns_peer {
                set_interface_dns(self.tun_luid, &[IpAddr::V4(peer)])?;
                flush_dns_cache()?;
            }
            self.install_wfp(strict_kill_switch, tun_dns_peer.is_some())
        }

        /// Routes `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, and `8000::/1` into the
        /// tunnel, which covers every global destination without replacing the
        /// physical default routes the bypass routes still need.
        fn install_split_routes(&mut self) -> io::Result<()> {
            let v4_splits = [
                tun_route(
                    Ipv4Addr::UNSPECIFIED.into(),
                    1,
                    self.tun_luid,
                    self.tun_index,
                ),
                tun_route(
                    Ipv4Addr::new(128, 0, 0, 0).into(),
                    1,
                    self.tun_luid,
                    self.tun_index,
                ),
            ];
            for route in v4_splits {
                add_route(&route)?;
                self.split_routes.push(route);
            }
            let v6_splits = [
                tun_route(
                    Ipv6Addr::UNSPECIFIED.into(),
                    1,
                    self.tun_luid,
                    self.tun_index,
                ),
                tun_route(
                    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into(),
                    1,
                    self.tun_luid,
                    self.tun_index,
                ),
            ];
            for route in v6_splits {
                match add_route(&route) {
                    Ok(()) => self.split_routes.push(route),
                    Err(err) if !self.wants_ipv6() => {
                        warn!(
                            destination = %route.destination,
                            error = %err,
                            "IPv6 split route setup failed (IPv6 may be disabled on host); continuing IPv4-only"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
            info!(
                luid = self.tun_luid,
                "installed fail-closed split routes through the tunnel"
            );
            Ok(())
        }

        /// Installs the dynamic WFP session that blocks physical DNS and, when
        /// requested, every connection that leaves outside the tunnel.
        fn install_wfp(
            &mut self,
            strict_kill_switch: bool,
            block_physical_dns: bool,
        ) -> io::Result<()> {
            let mut config = WfpConfig::new(self.tun_luid)?;
            config.block_physical_dns = block_physical_dns;
            config.strict_kill_switch = strict_kill_switch;
            config.permit_cidrs = self.permit_cidrs();
            let guard = WfpGuard::install(config)?;
            info!(
                filters = guard.filter_count(),
                strict_kill_switch, block_physical_dns, "installed WFP leak guard"
            );
            self.wfp = Some(guard);
            Ok(())
        }

        /// Destinations that stay reachable outside the tunnel: the server, the
        /// local DNS upstream, and every configured or resolved bypass address.
        fn permit_cidrs(&self) -> Vec<(IpAddr, u8)> {
            let mut out = Vec::with_capacity(
                self.static_bypass.len()
                    + self.dynamic_bypass_v4.len()
                    + self.dynamic_bypass_v6.len()
                    + 2,
            );
            for ip in &self.server_ips {
                if !ip.is_loopback() {
                    out.push((*ip, host_prefix(*ip)));
                }
            }
            // The physical resolver stays permitted machine-wide under
            // strict_kill_switch (the default): Windows DNS Client
            // (Dnscache/SMHNR) queries that address directly, and scoping the
            // permit to this executable stalled `Resolve-DnsName` for ~12 s
            // (b76fb45). Closing this needs a fail-fast DNS block (for example
            // a catch-all NRPT rule) plus a Windows-lab run, not a WFP-only
            // change.
            if let Some(dns_ip) = self
                .local_dns_ip
                .filter(|ip| !ip.is_loopback() && !self.is_in_tun_subnet(*ip))
            {
                out.push((dns_ip, host_prefix(dns_ip)));
            }
            out.extend(self.static_bypass.iter().copied());
            out.extend(
                self.dynamic_bypass_v4
                    .iter()
                    .map(|(ip, _)| (*ip, host_prefix(*ip))),
            );
            out.extend(
                self.dynamic_bypass_v6
                    .iter()
                    .map(|(ip, _)| (*ip, host_prefix(*ip))),
            );
            out.sort_unstable();
            out.dedup();
            out
        }

        /// Pushes the current permit list into WFP when it changed.
        fn sync_wfp_permits(&mut self) {
            let wanted = self.permit_cidrs();
            let Some(wfp) = self.wfp.as_mut() else {
                return;
            };
            if wfp.config().permit_cidrs == wanted {
                return;
            }
            match wfp.update_permit_cidrs(&wanted) {
                Ok(()) => debug!(cidrs = wanted.len(), "updated the WFP permit list"),
                Err(err) => warn!(error = %err, "failed to update the WFP permit list"),
            }
        }

        /// `true` when IPv6 TUN setup is mandatory: every candidate is
        /// IPv6, so there is no IPv4 fallback (see [`ipv6_is_mandatory`]).
        fn wants_ipv6(&self) -> bool {
            ipv6_is_mandatory(&self.server_ips)
        }

        /// Returns `true` when `ip` lies inside the tunnel IPv4 or IPv6 subnet.
        fn is_in_tun_subnet(&self, ip: IpAddr) -> bool {
            self.tun_net.is_some_and(|net| net.contains(ip)) || TUN_V6_NET.contains(ip)
        }

        /// Removes every bypass route this guard installed, keeping the split
        /// routes in place so the tunnel stays fail-closed.
        ///
        /// Returns `false` when a delete failed; the failed routes stay in
        /// their tracked fields so `Drop` can write them back to
        /// `routes.state` for a later cleanup instead of losing them.
        fn clear_bypass_routes(&mut self) -> bool {
            let mut all_removed = true;
            for slot in &mut self.server_routes {
                if let Some(route) = slot.take()
                    && !remove_route(&route)
                {
                    all_removed = false;
                    *slot = Some(route);
                }
            }
            if let Some(route) = self.dns_route.take()
                && !remove_route(&route)
            {
                all_removed = false;
                self.dns_route = Some(route);
            }
            for route in std::mem::take(&mut self.extra_routes) {
                if !remove_route(&route) {
                    all_removed = false;
                    self.extra_routes.push(route);
                }
            }
            all_removed
        }

        /// Reconciles the bypass routes for the current gateways.
        ///
        /// Keeps each server route in place when it already targets the
        /// current gateway and is still present in the routing table,
        /// avoiding a live traffic drop window during dynamic-bypass or
        /// local-DNS updates.
        fn apply_bypass_routes(&mut self) {
            // Per-candidate keep flags aligned with `server_ips` /
            // `server_routes`.
            let mut keep_server: Vec<bool> = Vec::with_capacity(self.server_ips.len());
            for (ip, existing) in self.server_ips.iter().zip(self.server_routes.iter()) {
                let keep = !ip.is_loopback()
                    && matches!(
                        (existing.as_ref(), gateway_for_ip(&self.current_gw, *ip)),
                        (Some(existing), Some(gw))
                            if existing.destination == *ip
                                && existing.prefix_len == host_prefix(*ip)
                                && existing.next_hop == gw.next_hop
                                && existing.interface_luid == gw.interface_luid
                                && route_exists(
                                    existing.destination,
                                    existing.prefix_len,
                                    existing.interface_luid,
                                )
                                .unwrap_or(false)
                    );
                keep_server.push(keep);
            }
            // A failed delete means the route probably still exists
            // (`delete_route` already treats an already-gone row as success):
            // park it back in a tracked list below so the next
            // `persist_routes_state` keeps it in `routes.state`.
            let mut failed: Vec<InterfaceRoute> = Vec::new();
            for (slot, keep) in self.server_routes.iter_mut().zip(keep_server.iter()) {
                if !*keep
                    && let Some(route) = slot.take()
                    && !remove_route(&route)
                {
                    failed.push(route);
                }
            }
            if let Some(route) = self.dns_route.take()
                && !remove_route(&route)
            {
                failed.push(route);
            }
            for route in std::mem::take(&mut self.extra_routes) {
                if !remove_route(&route) {
                    failed.push(route);
                }
            }
            // Install first (needs `&mut self`), then zip the results into
            // their slots: `zip` truncates a desynced vector instead of
            // indexing into it, so a length mismatch can never panic a
            // route-monitor tick.
            let server_ips = self.server_ips.clone();
            let reinstall: Vec<Option<InterfaceRoute>> = server_ips
                .iter()
                .zip(keep_server.iter())
                .map(|(ip, keep)| {
                    if !*keep && !ip.is_loopback() {
                        self.install_bypass(*ip)
                    } else {
                        None
                    }
                })
                .collect();
            for ((slot, keep), route) in self
                .server_routes
                .iter_mut()
                .zip(keep_server.iter())
                .zip(reinstall)
            {
                if !*keep {
                    *slot = route;
                }
            }
            let dns_ip = self.local_dns_ip.filter(|ip| {
                !ip.is_loopback() && !self.server_ips.contains(ip) && !self.is_in_tun_subnet(*ip)
            });
            if let Some(dns_ip) = dns_ip {
                self.dns_route = self.install_bypass(dns_ip);
            }
            for (destination, prefix_len) in self.static_bypass.clone() {
                if let Some(route) = self.install_bypass_with_prefix(destination, prefix_len) {
                    self.extra_routes.push(route);
                }
            }
            let dynamic: Vec<IpAddr> = self
                .dynamic_bypass_v4
                .iter()
                .chain(self.dynamic_bypass_v6.iter())
                .map(|(ip, _)| *ip)
                .collect();
            for ip in dynamic {
                if let Some(route) = self.install_bypass(ip) {
                    info!(ip = %ip, "installed dynamic bypass.domains route");
                    self.extra_routes.push(route);
                }
            }
            // Park each failed removal that the reinstall did not already
            // track under the exact same tuple, so it stays persisted.
            for route in failed {
                let tracked = self.server_routes.iter().flatten().any(|r| r == &route)
                    || self.dns_route.as_ref() == Some(&route)
                    || self.extra_routes.contains(&route);
                if !tracked {
                    self.extra_routes.push(route);
                }
            }
        }

        /// Installs the host route for `destination` on its family's gateway.
        fn install_bypass(&mut self, destination: IpAddr) -> Option<InterfaceRoute> {
            self.install_bypass_with_prefix(destination, host_prefix(destination))
        }

        /// Installs a route for `destination/prefix_len` on its family's
        /// gateway, returning it only when the row was added.
        fn install_bypass_with_prefix(
            &mut self,
            destination: IpAddr,
            prefix_len: u8,
        ) -> Option<InterfaceRoute> {
            let gateway = gateway_for_ip(&self.current_gw, destination)?.clone();
            let route = InterfaceRoute {
                destination,
                prefix_len,
                next_hop: gateway.next_hop,
                interface_luid: gateway.interface_luid,
                interface_index: gateway.interface_index,
                metric: ROUTE_METRIC,
            };
            match add_route(&route) {
                Ok(()) => {
                    debug!(
                        destination = %destination,
                        prefix_len,
                        next_hop = %gateway.next_hop,
                        "installed bypass route"
                    );
                    Some(route)
                }
                Err(err) => {
                    warn!(
                        destination = %destination,
                        prefix_len,
                        next_hop = %gateway.next_hop,
                        error = %err,
                        "failed to install bypass route"
                    );
                    None
                }
            }
        }

        /// Installs a host route for an IP resolved from a `bypass.domains`
        /// entry, bounded to [`MAX_DYNAMIC_BYPASS_IPS`] per family with FIFO
        /// eviction and a [`DYNAMIC_BYPASS_TTL`] lifetime.
        pub fn install_dynamic_bypass_ip(&mut self, ip: IpAddr) {
            if !self.auto_route
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || self.server_ips.contains(&ip)
                || self.is_in_tun_subnet(ip)
            {
                return;
            }
            match ip {
                IpAddr::V4(v4) if v4.is_link_local() || v4.is_broadcast() => return,
                IpAddr::V6(v6) if v6.is_unicast_link_local() => return,
                _ => {}
            }

            let now = Instant::now();
            let queue = match ip {
                IpAddr::V4(_) => &mut self.dynamic_bypass_v4,
                IpAddr::V6(_) => &mut self.dynamic_bypass_v6,
            };
            // A repeated resolution only refreshes the entry, which keeps it
            // newest without touching the routing table.
            if let Some(position) = queue.iter().position(|(known, _)| *known == ip) {
                queue.remove(position);
                queue.push_back((ip, now));
                return;
            }
            let mut evicted = Vec::new();
            while let Some((oldest, added_at)) = queue.front().copied() {
                let at_cap = queue.len() >= MAX_DYNAMIC_BYPASS_IPS;
                let expired = now.saturating_duration_since(added_at) >= DYNAMIC_BYPASS_TTL;
                if !at_cap && !expired {
                    break;
                }
                if at_cap && let Some(suppressed) = DYNAMIC_BYPASS_CAP_LOG.allow() {
                    warn!(
                        cap = MAX_DYNAMIC_BYPASS_IPS,
                        suppressed,
                        "dynamic bypass.domains table is full; evicting the oldest route"
                    );
                }
                queue.pop_front();
                evicted.push(oldest);
            }

            let mut changed = false;
            for oldest in evicted {
                let prefix_len = host_prefix(oldest);
                // Never remove a route that is also explicitly configured in
                // `static_bypass`.
                if self.static_bypass.contains(&(oldest, prefix_len)) {
                    continue;
                }
                let position = self.extra_routes.iter().position(|route| {
                    route.destination == oldest && route.prefix_len == prefix_len
                });
                if let Some(position) = position {
                    let route = self.extra_routes[position].clone();
                    // Keep the entry tracked when the delete fails so
                    // `persist_routes_state` and `Drop` retry it.
                    if remove_route(&route) {
                        let _ = self.extra_routes.remove(position);
                    }
                    changed = true;
                }
            }

            // Only record `ip` in the dynamic bypass table after the OS route
            // install succeeds, so a failed install can be retried and never
            // leaks into WFP permits.
            if let Some(route) = self.install_bypass(ip) {
                let queue = match ip {
                    IpAddr::V4(_) => &mut self.dynamic_bypass_v4,
                    IpAddr::V6(_) => &mut self.dynamic_bypass_v6,
                };
                queue.push_back((ip, now));
                info!(ip = %ip, "installed dynamic bypass.domains route");
                self.extra_routes.push(route);
                changed = true;
            }
            if changed {
                self.sync_wfp_permits();
                self.persist_routes_state();
            }
        }

        /// Migrates every bypass route to `new_gateways`, keeping the tunnel
        /// split routes fail-closed.
        ///
        /// Returns `true` when the reconcile ran; IP Helper failures are logged
        /// per route and retried by the next monitor cycle.
        pub fn update_bypass_gateway(
            &mut self,
            new_gateways: &PhysicalGateways,
            new_local_dns: Option<IpAddr>,
        ) -> bool {
            // The socket protectors follow the physical interfaces of both
            // modes, so this update must never be skipped.
            self.active_if.update(new_gateways);
            if !self.auto_route {
                return true;
            }
            let now = Instant::now();
            let before = self.dynamic_bypass_v4.len() + self.dynamic_bypass_v6.len();
            self.dynamic_bypass_v4.retain(|(_, added_at)| {
                now.saturating_duration_since(*added_at) < DYNAMIC_BYPASS_TTL
            });
            self.dynamic_bypass_v6.retain(|(_, added_at)| {
                now.saturating_duration_since(*added_at) < DYNAMIC_BYPASS_TTL
            });
            let expired = self.dynamic_bypass_v4.len() + self.dynamic_bypass_v6.len() != before;
            // Nothing to migrate: keep the installed routes instead of tearing
            // down and re-adding them on every monitor cycle.
            if !expired
                && *new_gateways == self.current_gw
                && new_local_dns == self.local_dns_ip
                && self.bypass_routes_installed()
            {
                return true;
            }
            self.current_gw = new_gateways.clone();
            self.local_dns_ip = new_local_dns;
            self.apply_bypass_routes();
            self.sync_wfp_permits();
            self.persist_routes_state();
            true
        }

        /// Reports whether the server bypass route and every tracked DNS and
        /// static bypass route are still present in the routing table, loading
        /// `GetIpForwardTable2` once for the entire check.
        ///
        /// A deleted route is detected so the next monitor cycle reinstalls it.
        /// A failed lookup counts as missing (fail-closed).
        pub fn bypass_routes_installed(&self) -> bool {
            if !self.auto_route {
                return true;
            }
            // Fail-closed only when *no* non-loopback candidate has a
            // gateway: a gateway-less family alongside a routed candidate
            // must not report bypass incomplete forever, because Happy
            // Eyeballs can still win on the routed family.
            if !candidate_bypass_satisfiable(
                &self.server_ips,
                self.current_gw.v4.is_some(),
                self.current_gw.v6.is_some(),
            ) {
                return false;
            }
            let mut queries: Vec<(IpAddr, u8, u64)> = Vec::new();
            for ip in &self.server_ips {
                if ip.is_loopback() {
                    continue;
                }
                let Some(gateway) = gateway_for_ip(&self.current_gw, *ip) else {
                    // No gateway for this family: skip it; a sibling
                    // candidate carries the bypass (checked above).
                    continue;
                };
                queries.push((*ip, host_prefix(*ip), gateway.interface_luid));
            }
            if let Some(dns_ip) = self.local_dns_ip.filter(|ip| {
                !ip.is_loopback() && !self.server_ips.contains(ip) && !self.is_in_tun_subnet(*ip)
            }) && let Some(gateway) = gateway_for_ip(&self.current_gw, dns_ip)
            {
                queries.push((dns_ip, host_prefix(dns_ip), gateway.interface_luid));
            }
            for &(destination, prefix_len) in &self.static_bypass {
                if let Some(gateway) = gateway_for_ip(&self.current_gw, destination) {
                    queries.push((destination, prefix_len, gateway.interface_luid));
                }
            }
            for route in self.dns_route.iter().chain(self.extra_routes.iter()) {
                let entry = (route.destination, route.prefix_len, route.interface_luid);
                if !queries.contains(&entry) {
                    queries.push(entry);
                }
            }
            match routes_exist(&queries) {
                Ok(present) => present,
                Err(err) => {
                    if let Some(suppressed) = ROUTE_CHECK_LOG.allow() {
                        warn!(
                            count = queries.len(),
                            error = %err,
                            suppressed,
                            "bypass route table lookup failed; treating routes as missing"
                        );
                    }
                    false
                }
            }
        }

        /// Snapshots the bypass routes this guard installed for crash recovery.
        fn collect_persisted_routes(&self) -> Vec<PersistedWinRoute> {
            let mut out = Vec::new();
            for route in self
                .server_routes
                .iter()
                .flatten()
                .chain(self.dns_route.iter())
                .chain(self.extra_routes.iter())
            {
                if out.len() >= MAX_PERSISTED_ROUTES {
                    break;
                }
                out.push(PersistedWinRoute {
                    prefix: format!("{}/{}", route.destination, route.prefix_len),
                    next_hop: route.next_hop,
                    interface_luid: route.interface_luid,
                    interface_index: route.interface_index,
                    metric: route.metric,
                });
            }
            out
        }

        /// Writes the current bypass routes to `routes.state`.
        fn persist_routes_state(&self) {
            write_routes_state_atomic(&self.routes_state_path, &self.collect_persisted_routes());
        }
    }

    impl Drop for WindowsRouteGuard {
        fn drop(&mut self) {
            // Drop the dynamic WFP session first, so no filter can outlive the
            // routes it permits.
            self.wfp = None;
            let bypass_removed = self.clear_bypass_routes();
            for route in self.split_routes.drain(..) {
                remove_route(&route);
            }
            if let Err(err) = set_interface_dns(self.tun_luid, &[]) {
                debug!(error = %err, "failed to clear the tunnel DNS server on shutdown");
            }
            if let Err(err) = flush_dns_cache() {
                debug!(error = %err, "failed to flush the DNS cache on shutdown");
            }
            if bypass_removed {
                let _ = std::fs::remove_file(&self.routes_state_path);
            } else {
                // A failed delete leaves the route in the table; write the
                // still-tracked routes back so the next start (or
                // `--cleanup-routes`) can retry instead of losing them.
                let failed = self.collect_persisted_routes();
                write_routes_state_atomic(&self.routes_state_path, &failed);
            }
        }
    }

    /// Returns the host prefix length of `ip`.
    fn host_prefix(ip: IpAddr) -> u8 {
        if ip.is_ipv4() { 32 } else { 128 }
    }

    /// Returns the gateway that carries `ip`, or `None` when that family has no
    /// default gateway.
    fn gateway_for_ip(gateways: &PhysicalGateways, ip: IpAddr) -> Option<&PhysicalGateway> {
        if ip.is_ipv4() {
            gateways.v4.as_ref()
        } else {
            gateways.v6.as_ref()
        }
    }

    /// Builds an on-link route through the tunnel interface.
    fn tun_route(
        destination: IpAddr,
        prefix_len: u8,
        interface_luid: u64,
        interface_index: u32,
    ) -> InterfaceRoute {
        InterfaceRoute {
            destination,
            prefix_len,
            next_hop: if destination.is_ipv4() {
                Ipv4Addr::UNSPECIFIED.into()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            },
            interface_luid,
            interface_index,
            metric: ROUTE_METRIC,
        }
    }

    /// Deletes one installed route, logging a failure instead of propagating
    /// it: a stale row must not stop the rest of the rollback.
    ///
    /// Returns `false` when the delete failed, so the caller keeps the route
    /// tracked (`delete_route` already counts an already-gone row as success).
    fn remove_route(route: &InterfaceRoute) -> bool {
        match delete_route(route) {
            Ok(()) => true,
            Err(err) => {
                warn!(
                    destination = %route.destination,
                    prefix_len = route.prefix_len,
                    error = %err,
                    "failed to remove route"
                );
                false
            }
        }
    }

    /// Atomically writes `routes` to `path` when its parent directory exists.
    fn write_routes_state_atomic(path: &Path, routes: &[PersistedWinRoute]) {
        use std::io::Write as _;

        let body = format_routes_state(routes);
        let (tmp, mut file) = match crate::win_ipc::create_temp_sibling(path) {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
                    warn!(path = %path.display(), stage = "create", error = %err, suppressed, "failed to persist routes.state");
                }
                return;
            }
        };
        let written = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(err) = written {
            if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
                warn!(path = %path.display(), stage = "write", error = %err, suppressed, "failed to persist routes.state");
            }
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        if let Err(err) = std::fs::rename(&tmp, path) {
            if let Some(suppressed) = ROUTES_STATE_WRITE_LOG.allow() {
                warn!(path = %path.display(), stage = "rename", error = %err, suppressed, "failed to persist routes.state");
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Reads `path`, deletes every persisted route, and removes the file once
    /// all routes are gone.
    ///
    /// If any `delete_route` call fails, the remaining routes are written back
    /// to `path` so a later `--cleanup-routes` run does not lose track of them,
    /// and the first error is returned. A missing file is not an error.
    pub fn cleanup_persisted_routes(path: &Path) -> io::Result<usize> {
        let content = match read_bounded_text(
            path,
            MAX_ROUTES_STATE_BYTES,
            "routes state file is larger than the 256 KiB bound",
        ) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err),
        };
        let mut removed = 0_usize;
        let mut remaining = Vec::new();
        let mut first_err: Option<io::Error> = None;
        for route in parse_routes_state(&content) {
            let Some((destination, prefix_len)) = split_cidr(&route.prefix) else {
                continue;
            };
            let row = InterfaceRoute {
                destination,
                prefix_len,
                next_hop: route.next_hop,
                interface_luid: route.interface_luid,
                interface_index: route.interface_index,
                metric: route.metric,
            };
            match delete_route(&row) {
                Ok(()) => removed += 1,
                Err(err) => {
                    warn!(
                        prefix = %route.prefix,
                        error = %err,
                        "failed to remove persisted bypass route"
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    remaining.push(route);
                }
            }
        }
        if let Some(err) = first_err {
            write_routes_state_atomic(path, &remaining);
            return Err(err);
        }
        let _ = std::fs::remove_file(path);
        Ok(removed)
    }

    #[cfg(test)]
    mod multi_candidate_tests {
        use super::*;

        fn route(destination: IpAddr, prefix_len: u8) -> InterfaceRoute {
            InterfaceRoute {
                destination,
                prefix_len,
                next_hop: destination,
                interface_luid: 7,
                interface_index: 3,
                metric: ROUTE_METRIC,
            }
        }

        #[test]
        fn permits_and_persists_one_bypass_per_candidate() {
            let v4: IpAddr = Ipv4Addr::new(203, 0, 113, 10).into();
            let v6: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).into();
            let guard = WindowsRouteGuard {
                tun_luid: 0,
                tun_index: 0,
                auto_route: true,
                routes_state_path: PathBuf::new(),
                tun_net: None,
                server_ips: vec![v4, v6],
                local_dns_ip: None,
                active_if: ActivePhysicalInterface::new(),
                current_gw: PhysicalGateways::default(),
                static_bypass: Vec::new(),
                dynamic_bypass_v4: VecDeque::new(),
                dynamic_bypass_v6: VecDeque::new(),
                split_routes: Vec::new(),
                server_routes: vec![Some(route(v4, 32)), Some(route(v6, 128))],
                dns_route: None,
                extra_routes: Vec::new(),
                wfp: None,
            };
            let permits = guard.permit_cidrs();
            assert!(
                permits.contains(&(v4, 32)),
                "v4 permit missing: {permits:?}"
            );
            assert!(
                permits.contains(&(v6, 128)),
                "v6 permit missing: {permits:?}"
            );
            let persisted: Vec<String> = guard
                .collect_persisted_routes()
                .iter()
                .map(|r| r.prefix.clone())
                .collect();
            assert!(
                persisted.contains(&"203.0.113.10/32".to_owned()),
                "{persisted:?}"
            );
            assert!(
                persisted.contains(&"2001:db8::1/128".to_owned()),
                "{persisted:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        MAX_PERSISTED_ROUTES, PersistedWinRoute, candidate_bypass_satisfiable, format_routes_state,
        ipv6_is_mandatory, parse_routes_state, split_cidr,
    };

    fn samples() -> Vec<PersistedWinRoute> {
        vec![
            PersistedWinRoute {
                prefix: "203.0.113.10/32".to_owned(),
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                interface_luid: 0x0000_0000_0012_0001,
                interface_index: 7,
                metric: 5,
            },
            PersistedWinRoute {
                prefix: "198.51.100.0/24".to_owned(),
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                interface_luid: 0x0000_0000_0013_0001,
                interface_index: 9,
                metric: 1,
            },
            PersistedWinRoute {
                prefix: "2001:db8::1/128".to_owned(),
                next_hop: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                interface_luid: 0x0000_0000_0012_0002,
                interface_index: 11,
                metric: 5,
            },
        ]
    }

    #[test]
    fn routes_state_roundtrips_and_rejects_malformed_lines() {
        let routes = samples();
        let encoded = format_routes_state(&routes);
        let with_noise = format!(
            "{encoded}\n\
             bad line\n\
             1.2.3.4/32\t192.168.1.1\t5\t7\n\
             1.2.3.4/33\t192.168.1.1\t5\t7\t5\n\
             2001:db8::/32\t192.168.1.1\t5\t7\t5\n\
             1.2.3.4/32\t192.168.1.1\t0\t7\t5\n\
             1.2.3.4/32\t192.168.1.1\t5\t0\t5\n\
             1.2.3.4/32\t192.168.1.1\t5\t7\tnot-a-metric\n\
             1.2.3.4/32\t192.168.1.1\t5\t7\t5\textra\n"
        );
        assert_eq!(parse_routes_state(&with_noise), routes);
    }

    #[test]
    fn routes_state_is_bounded_in_both_directions() {
        let route = samples().remove(0);
        let line = format_routes_state(std::slice::from_ref(&route));
        let oversized = format_routes_state(&vec![route.clone(); MAX_PERSISTED_ROUTES + 10]);
        assert_eq!(oversized.lines().count(), MAX_PERSISTED_ROUTES);

        let text = line.repeat(MAX_PERSISTED_ROUTES + 10);
        assert_eq!(parse_routes_state(&text).len(), MAX_PERSISTED_ROUTES);
    }

    #[test]
    fn ipv6_is_mandatory_only_without_an_ipv4_fallback() {
        let v4: IpAddr = Ipv4Addr::new(203, 0, 113, 10).into();
        let v6: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).into();
        let loop4: IpAddr = Ipv4Addr::LOCALHOST.into();
        let loop6: IpAddr = Ipv6Addr::LOCALHOST.into();
        assert!(!ipv6_is_mandatory(&[]), "empty set has nothing mandatory");
        assert!(!ipv6_is_mandatory(&[v4]), "v4-only needs no IPv6");
        assert!(
            !ipv6_is_mandatory(&[loop4]),
            "loopback v4-only needs no IPv6"
        );
        assert!(ipv6_is_mandatory(&[v6]), "v6-only has no fallback");
        assert!(
            ipv6_is_mandatory(&[loop6]),
            "loopback v6-only has no fallback"
        );
        assert!(
            !ipv6_is_mandatory(&[v4, v6]),
            "a mixed set keeps its IPv4 fallback"
        );
        assert!(
            !ipv6_is_mandatory(&[loop4, v6]),
            "a loopback v4 still counts as the fallback family"
        );
        assert!(!ipv6_is_mandatory(&[v6, v4]));
    }

    #[test]
    fn candidate_bypass_satisfiable_requires_one_routed_non_loopback() {
        let v4: IpAddr = Ipv4Addr::new(203, 0, 113, 10).into();
        let v6: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).into();
        let loop4: IpAddr = Ipv4Addr::LOCALHOST.into();
        // Nothing to route is vacuously satisfiable.
        assert!(candidate_bypass_satisfiable(&[], false, false));
        assert!(candidate_bypass_satisfiable(&[loop4], false, false));
        // Single candidate without its family gateway: fail closed.
        assert!(!candidate_bypass_satisfiable(&[v4], false, true));
        assert!(!candidate_bypass_satisfiable(&[v6], true, false));
        assert!(!candidate_bypass_satisfiable(&[v4, v6], false, false));
        // One routed sibling carries a gateway-less family.
        assert!(candidate_bypass_satisfiable(&[v4, v6], true, false));
        assert!(candidate_bypass_satisfiable(&[v4, v6], false, true));
        assert!(candidate_bypass_satisfiable(&[loop4, v6], false, true));
        assert!(!candidate_bypass_satisfiable(&[loop4, v6], true, false));
    }

    #[test]
    fn split_cidr_accepts_only_valid_prefixes() {
        assert_eq!(
            split_cidr("10.0.0.0/8"),
            Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8))
        );
        assert_eq!(
            split_cidr("::/1"),
            Some((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1))
        );
        for bad in [
            "10.0.0.1",
            "10.0.0.1/33",
            "fe80::/129",
            "10.0.0.1/abc",
            "/32",
            "10.0.0.1/",
        ] {
            assert!(split_cidr(bad).is_none(), "{bad} must be rejected");
        }
    }
}
