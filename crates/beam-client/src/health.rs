//! Always-on network transition detector, sleep/resume watcher, bounded-backoff
//! server reachability probe, and atomic status file publisher for `linux-tray`.

use std::io::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beam_sys::{NetlinkRouteWatcher, boottime_offset};
use beam_tun::{DropSnapshot, IpNet, RateLimiter, TunnelActivity};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

use crate::config::detect_system_local_dns_excluding;
use crate::health_shared::{
    DEGRADED_WINDOW, INITIAL_OFFLINE_BACKOFF_SECS, PROBE_TIMEOUT, RECENT_ACTIVITY_WINDOW,
    ROUTE_HEALTH_CHECK_INTERVAL, SLEEP_CHECK_INTERVAL, STATE_CONNECTED, STATE_IDLE,
    STATE_RECONNECTING, STATE_WAITING_NETWORK, SameGatewayStall, activity_should_wake_monitor,
    server_has_any_gateway,
};
use crate::linux_tun::{
    LinuxRouteGuard, PhysicalGateways, detect_physical_gateways_excluding,
    reapply_resolved_link_dns_for,
};
use crate::win_ipc::create_temp_sibling;

/// Default runtime status file path (owned by `RuntimeDirectory=beam-client`).
pub const DEFAULT_STATUS_PATH: &str = "/run/beam-client/status";

/// First no-netlink fallback poll interval (unchanged default behavior).
const FALLBACK_POLL_TICK: Duration = Duration::from_secs(2);
/// Upper bound of the backed-off no-netlink fallback poll interval.
const FALLBACK_POLL_MAX_SECS: u64 = 30;
const NETLINK_COALESCE_DELAY: Duration = Duration::from_millis(150);

/// At most 1 status-write warning per 30 s window.
static STATUS_WRITE_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));
/// At most 3 degraded-link warnings per 30 s window.
static DEGRADED_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(30)));

/// Connection health state written to the status file for `beam-tray`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Connected,
    Idle,
    Reconnecting,
    WaitingNetwork,
}

impl LinkState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Idle => "idle",
            Self::Reconnecting => "reconnecting",
            Self::WaitingNetwork => "waiting_network",
        }
    }
}

/// Removes the status file on clean shutdown.
pub struct StatusFileGuard {
    path: PathBuf,
}

impl StatusFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for StatusFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Spawns the always-on network monitor that:
/// 1. Watches physical IPv4/IPv6 default gateway changes and wake-from-sleep
///    jumps (running `ip` commands off Tokio worker threads via `spawn_blocking`).
/// 2. Reconciles bypass routes (including after same-Wi-Fi suspend/resume or
///    brief `<2s` link flaps) while keeping the TUN fail-closed.
/// 3. Increments `network_reset_tx` so `beam-tun` sends immediate TCP RSTs,
///    resets XUDP mux, and refreshes local DNS cache/upstream.
/// 4. Tracks liveness from live tunnel dials (`TunnelActivity`) during active
///    traffic, falling back to jittered reachability probes only when idle or
///    recovering from outages, publishing timestamped status + RTT for `beam-tray`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_network_monitor(
    ifname: String,
    tun_net: IpNet,
    server_candidates: Vec<SocketAddr>,
    auto_route: bool,
    fixed_local_dns: Option<IpAddr>,
    routes: Arc<Mutex<LinuxRouteGuard>>,
    activity: Arc<TunnelActivity>,
    network_reset_tx: watch::Sender<u64>,
    mut shutdown: watch::Receiver<bool>,
    status_path: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Gateway and probe decisions key to the whole candidate set, not
        // only the primary: the primary's family may be gateway-less while
        // a secondary candidate carries every dial.
        let server_addr = server_candidates
            .first()
            .copied()
            .unwrap_or_else(|| SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 443)));
        let mut server_ips: Vec<IpAddr> = Vec::with_capacity(server_candidates.len());
        for addr in &server_candidates {
            if !server_ips.contains(&addr.ip()) {
                server_ips.push(addr.ip());
            }
        }
        let _guard = StatusFileGuard::new(status_path.clone());
        let mut netlink = if auto_route {
            match NetlinkRouteWatcher::open() {
                Ok(watcher) => {
                    // `NetlinkRouteWatcher` owns its `OwnedFd` for its full lifetime.
                    #[allow(deprecated)]
                    match AsyncFd::new(watcher) {
                        Ok(fd) => Some(fd),
                        Err(err) => {
                            warn!(error = %err, "failed to register netlink watcher with Tokio; falling back to polling");
                            None
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "failed to open AF_NETLINK route watcher; falling back to polling");
                    None
                }
            }
        } else {
            None
        };

        let mut last_gw = if auto_route {
            let name = ifname.clone();
            match tokio::task::spawn_blocking(move || detect_physical_gateways_excluding(&name))
                .await
            {
                Ok(Ok(gw)) => gw,
                Ok(Err(err)) => {
                    warn!(error = %err, "physical gateway detection failed at startup; running fail-closed until the monitor retries");
                    PhysicalGateways::default()
                }
                Err(err) => {
                    warn!(error = %err, "physical gateway detection task failed at startup; running fail-closed until the monitor retries");
                    PhysicalGateways::default()
                }
            }
        } else {
            PhysicalGateways::default()
        };
        let mut last_boottime_offset = boottime_offset().ok();
        let mut next_probe_at = Instant::now();
        let mut next_route_check_at = Instant::now() + ROUTE_HEALTH_CHECK_INTERVAL;
        let mut next_route_retry_at: Option<Instant> = None;
        let mut route_retry_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
        let mut offline_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
        let mut generation: u64 = 0;
        let mut check_routes_now = true;
        let mut last_reset_at: Option<Instant> = None;
        let mut same_gateway_stall = SameGatewayStall::default();
        let mut probe_seq: u64 = u64::from(std::process::id());
        let mut fallback_poll_secs = FALLBACK_POLL_TICK.as_secs();
        let mut bypass_ok = true;
        let mut last_published_state: Option<LinkState> = None;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let now_mono = Instant::now();
            let now_boottime_offset = boottime_offset().ok();
            let slept_from_suspend = match (last_boottime_offset, now_boottime_offset) {
                (Some(prev), Some(now)) => detect_boottime_sleep_jump(prev, now),
                _ => false,
            };
            if now_boottime_offset.is_some() {
                last_boottime_offset = now_boottime_offset;
            }

            // Only fork `ip` to inspect gateways/bypass routes when:
            // - initial startup or netlink reported a route/link change,
            // - a previous bypass route install failed and its backoff expired,
            // - the slow periodic route-health tick elapsed,
            // - the host woke from suspend,
            // - we are currently missing a gateway for the server, or
            // - netlink is unavailable (fallback polling mode).
            let server_currently_has_gw =
                server_has_any_gateway(&server_ips, last_gw.v4.is_some(), last_gw.v6.is_some());
            let route_retry_due = next_route_retry_at.is_some_and(|t| now_mono >= t);
            let route_periodic_due = now_mono >= next_route_check_at;
            let should_check_routes = auto_route
                && (check_routes_now
                    || slept_from_suspend
                    || route_retry_due
                    || route_periodic_due
                    || netlink.is_none()
                    || !server_currently_has_gw);
            check_routes_now = false;
            if route_periodic_due {
                next_route_check_at = now_mono + ROUTE_HEALTH_CHECK_INTERVAL;
            }

            let (current_gw, mut bypass_missing, gw_detect_failed) = if should_check_routes {
                let name = ifname.clone();
                let detected =
                    tokio::task::spawn_blocking(move || detect_physical_gateways_excluding(&name))
                        .await;
                let detected = match detected {
                    Ok(result) => result,
                    Err(err) => Err(io::Error::other(format!(
                        "gateway detection task failed: {err}"
                    ))),
                };
                // Tri-state: a transient `ip` failure keeps `last_gw` so no
                // bypass route is wiped and no generation bump fires; the
                // route-retry backoff below re-detects on its own schedule.
                // A legitimate "no default route" stays `Ok` and reconciles.
                let (gw, failed) = gateway_after_detection(detected, &last_gw);
                if failed {
                    warn!(
                        "physical gateway detection failed; keeping last-known gateways and bypass routes"
                    );
                    (gw, false, true)
                } else {
                    let routes_chk = Arc::clone(&routes);
                    let missing = tokio::task::spawn_blocking(move || {
                        if route_periodic_due {
                            // A systemd-resolved restart drops per-link DNS
                            // with no gateway change to trigger a reconcile.
                            // Copy the immutable target under a brief lock,
                            // then run `resolvectl` with no lock held.
                            let target = lock_routes(&routes_chk).resolved_link_dns_target();
                            if let Some((dns_ifname, peer)) = target {
                                reapply_resolved_link_dns_for(&dns_ifname, peer);
                            }
                        }
                        let mut guard = lock_routes(&routes_chk);
                        if route_periodic_due {
                            guard.sweep_expired_dynamic_bypass();
                        }
                        !guard.bypass_routes_installed()
                    })
                    .await
                    .unwrap_or(false);
                    (gw, missing, false)
                }
            } else {
                (last_gw.clone(), false, false)
            };

            let gw_changed = auto_route && current_gw != last_gw;
            let server_has_gw = server_has_any_gateway(
                &server_ips,
                current_gw.v4.is_some(),
                current_gw.v6.is_some(),
            );
            let any_gw = current_gw.v4.is_some() || current_gw.v6.is_some();

            if gw_changed || slept_from_suspend || (any_gw && (bypass_missing || route_retry_due)) {
                info!(
                    gw_changed,
                    slept_from_suspend,
                    bypass_missing,
                    route_retry_due,
                    old_gw = ?last_gw,
                    new_gw = ?current_gw,
                    "network transition, resume, or missing bypass route detected"
                );
                if auto_route {
                    let routes_upd = Arc::clone(&routes);
                    let gw_clone = current_gw.clone();
                    let installed = tokio::task::spawn_blocking(move || {
                        let local_dns = fixed_local_dns.or_else(|| {
                            detect_system_local_dns_excluding(Some(tun_net)).map(|s| s.ip())
                        });
                        // `resolvectl` runs before the guard lock is taken
                        // for route work: copy the immutable target under a
                        // brief lock, drop it, re-apply, then lock.
                        let target = lock_routes(&routes_upd).resolved_link_dns_target();
                        if let Some((dns_ifname, peer)) = target {
                            reapply_resolved_link_dns_for(&dns_ifname, peer);
                        }
                        let mut guard = lock_routes(&routes_upd);
                        // The reconcile reports bypass installation itself;
                        // no second route snapshot is needed here.
                        guard.update_bypass_gateway(&gw_clone, local_dns)
                    })
                    .await
                    .unwrap_or(false);
                    // Advance `last_gw` once we have reconciled for `current_gw` so
                    // `gw_changed` / `network_reset_tx` fires once per actual gateway
                    // transition; incomplete bypass routes are still retried via
                    // `next_route_retry_at`.
                    last_gw = current_gw.clone();
                    bypass_missing = !installed && any_gw;
                    if installed || !any_gw {
                        next_route_retry_at = None;
                        route_retry_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
                    } else {
                        warn!(
                            backoff_secs = route_retry_backoff_secs,
                            "bypass routes incomplete after reconcile; scheduling retry"
                        );
                        next_route_retry_at =
                            Some(Instant::now() + Duration::from_secs(route_retry_backoff_secs));
                        route_retry_backoff_secs = next_offline_backoff(route_retry_backoff_secs);
                    }
                }
                if gw_changed || slept_from_suspend {
                    generation = generation.wrapping_add(1);
                    let _ = network_reset_tx.send(generation);
                    last_reset_at = Some(Instant::now());
                    // A dial that completed just before the reset must not be
                    // read as a fresh signal after it.
                    activity.clear_dial_success();
                    same_gateway_stall.reset();
                }
                offline_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
                next_probe_at = Instant::now();
            } else if should_check_routes && !bypass_missing && !gw_detect_failed {
                next_route_retry_at = None;
                route_retry_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
            }

            if gw_detect_failed && next_route_retry_at.is_none_or(|t| t <= Instant::now()) {
                warn!(
                    backoff_secs = route_retry_backoff_secs,
                    "gateway detection failed; scheduling retry with last-known gateways kept"
                );
                next_route_retry_at =
                    Some(Instant::now() + Duration::from_secs(route_retry_backoff_secs));
                route_retry_backoff_secs = next_offline_backoff(route_retry_backoff_secs);
            }

            // A failed gateway detection skips the route check
            // (`bypass_missing` stays false); do not latch that as healthy.
            bypass_ok = latch_bypass_ok(
                bypass_ok,
                should_check_routes && !gw_detect_failed,
                bypass_missing,
            );
            let mut probe_failed = false;
            if Instant::now() >= next_probe_at {
                let recent_window = match last_reset_at {
                    Some(reset_at) => RECENT_ACTIVITY_WINDOW
                        .min(Instant::now().saturating_duration_since(reset_at)),
                    None => RECENT_ACTIVITY_WINDOW,
                };
                // Authenticated dials are the only trustworthy liveness signal: a
                // bare TCP connect can succeed while REALITY/VLESS dials fail (wrong
                // key, expired short id, broken server), so a consecutive failure
                // streak overrides a successful probe instead of reporting green.
                // The streak uses the shorter degraded window so one brief blip does
                // not keep an idle client red for the whole activity window.
                let degraded_window = recent_window.min(DEGRADED_WINDOW);
                let failure_streak = if degraded_window.is_zero() {
                    0
                } else {
                    activity.recent_failure_streak(degraded_window)
                };
                // `server_has_any_gateway` counts a loopback candidate as
                // has-gateway, so this keeps the old `!is_loopback` guard.
                let no_gateway = auto_route && !server_has_gw;
                let has_gateway = !no_gateway && !gw_detect_failed;
                let since_last_reset =
                    last_reset_at.map(|t| Instant::now().saturating_duration_since(t));
                if let Some((state, reason, rtt_ms)) =
                    activity_tick_decision(no_gateway, failure_streak, recent_window, &activity)
                {
                    if state == LinkState::Connected {
                        same_gateway_stall.reset();
                        offline_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
                        probe_seq = probe_seq.wrapping_add(1);
                        next_probe_at = Instant::now() + next_healthy_probe_interval(probe_seq);
                    } else {
                        probe_failed = true;
                        if reason == "dial_failures"
                            && let Some(suppressed) = DEGRADED_LOG.allow()
                        {
                            let last = activity.recent_failure(degraded_window);
                            warn!(
                                streak = failure_streak,
                                stage = last.map(|f| f.stage.as_str()).unwrap_or("unknown"),
                                kind = last.map(|f| f.kind.as_str()).unwrap_or("unknown"),
                                server = %server_addr,
                                suppressed,
                                "authenticated tunnel dials keep failing; reporting a degraded link"
                            );
                        }
                        next_probe_at = Instant::now() + Duration::from_secs(offline_backoff_secs);
                        offline_backoff_secs = next_offline_backoff(offline_backoff_secs);
                        if same_gateway_stall.observe_tick(
                            false,
                            failure_streak,
                            has_gateway,
                            gw_changed,
                            since_last_reset,
                        ) {
                            generation = generation.wrapping_add(1);
                            let _ = network_reset_tx.send(generation);
                            last_reset_at = Some(Instant::now());
                            activity.clear_dial_success();
                            warn!(
                                generation = generation,
                                "same-gateway stall detected; resetting network generation"
                            );
                        }
                    }
                    last_published_state = Some(state);
                    write_status_atomic(
                        &status_path,
                        &StatusInfo::new(
                            &ifname, state, rtt_ms, reason, generation, bypass_ok, &activity,
                        ),
                    );
                } else {
                    // No live dial signal: fall back to a bounded reachability
                    // probe, trying each candidate in order until one answers.
                    match probe_any_candidate_rtt(&server_candidates).await {
                        Ok(rtt_ms) => {
                            let (state, reason, rtt) = bare_probe_tick_decision(rtt_ms);
                            // A TCP handshake is not an authenticated tunnel dial.
                            same_gateway_stall.reset();
                            last_published_state = Some(state);
                            write_status_atomic(
                                &status_path,
                                &StatusInfo::new(
                                    &ifname, state, rtt, reason, generation, bypass_ok, &activity,
                                ),
                            );
                            offline_backoff_secs = INITIAL_OFFLINE_BACKOFF_SECS;
                            probe_seq = probe_seq.wrapping_add(1);
                            next_probe_at = Instant::now() + next_healthy_probe_interval(probe_seq);
                        }
                        Err(_err) => {
                            probe_failed = true;
                            debug!(%server_addr, backoff_secs = offline_backoff_secs, "retrying after probe failure");
                            let since_last_reset =
                                last_reset_at.map(|t| Instant::now().saturating_duration_since(t));
                            if same_gateway_stall.observe_tick(
                                true,
                                failure_streak,
                                has_gateway,
                                gw_changed,
                                since_last_reset,
                            ) {
                                generation = generation.wrapping_add(1);
                                let _ = network_reset_tx.send(generation);
                                last_reset_at = Some(Instant::now());
                                activity.clear_dial_success();
                                warn!(
                                    generation = generation,
                                    "same-gateway stall detected; resetting network generation"
                                );
                            }
                            last_published_state = Some(LinkState::Reconnecting);
                            write_status_atomic(
                                &status_path,
                                &StatusInfo::new(
                                    &ifname,
                                    LinkState::Reconnecting,
                                    None,
                                    "probe_failed",
                                    generation,
                                    bypass_ok,
                                    &activity,
                                ),
                            );
                            next_probe_at =
                                Instant::now() + Duration::from_secs(offline_backoff_secs);
                            offline_backoff_secs = next_offline_backoff(offline_backoff_secs);
                        }
                    }
                }
            }

            // Grow the no-netlink fallback poll while gateways, bypass routes, and
            // probes stay stable; snap back to 2 s on any instability, and reset it
            // as soon as the netlink watcher drives wakeups again.
            fallback_poll_secs = if auto_route && netlink.is_none() {
                let stable = fallback_poll_stable(
                    gw_changed,
                    slept_from_suspend,
                    bypass_missing,
                    probe_failed,
                );
                next_fallback_poll(fallback_poll_secs, stable)
            } else {
                FALLBACK_POLL_TICK.as_secs()
            };

            // Inner wait loop (mirrors the Windows monitor): a dial-activity
            // wakeup that is not a state transition stays here instead of
            // re-running boottime/gateway/route checks on every dial.
            let mut stop_requested = false;
            loop {
                let wait_dur = {
                    let now = Instant::now();
                    next_wait_duration(
                        next_probe_at.saturating_duration_since(now),
                        next_route_check_at.saturating_duration_since(now),
                        next_route_retry_at
                            .map(|t| t.saturating_duration_since(now))
                            .unwrap_or(Duration::MAX),
                        auto_route,
                        netlink.is_some(),
                        Duration::from_secs(fallback_poll_secs),
                    )
                };

                tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            stop_requested = true;
                            break;
                        }
                    }
                    nl_res = async {
                        match netlink.as_ref() {
                            Some(fd) => fd.readable().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match nl_res {
                            Ok(mut guard) => {
                                match drain_netlink_guard(&mut guard) {
                                    Ok(true) => {
                                        // Coalesce bursts of DHCP/NetworkManager route updates.
                                        sleep(NETLINK_COALESCE_DELAY).await;
                                        if let Ok(status) = guard.get_inner().drain_events_status()
                                            && status.exhausted
                                        {
                                            guard.clear_ready();
                                        }
                                        check_routes_now = true;
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        drop(guard);
                                        warn!(error = %err, "netlink watcher error; falling back to polling");
                                        netlink = None;
                                        check_routes_now = true;
                                    }
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "netlink readiness wait failed; falling back to polling");
                                netlink = None;
                                check_routes_now = true;
                            }
                        }
                        break;
                    }
                    () = activity.notified() => {
                        let recent_window = match last_reset_at {
                            Some(reset_at) => RECENT_ACTIVITY_WINDOW
                                .min(Instant::now().saturating_duration_since(reset_at)),
                            None => RECENT_ACTIVITY_WINDOW,
                        };
                        let degraded_window = recent_window.min(DEGRADED_WINDOW);
                        let failure_streak = if degraded_window.is_zero() {
                            0
                        } else {
                            activity.recent_failure_streak(degraded_window)
                        };
                        let has_recent_rtt = !recent_window.is_zero()
                            && activity.recent_rtt(recent_window).is_some();
                        if activity_notified_should_wake(
                            last_published_state,
                            failure_streak,
                            has_recent_rtt,
                        ) {
                            next_probe_at = Instant::now();
                            break;
                        }
                        // Non-transition dial activity stays inside the wait
                        // loop without re-running route checks.
                    }
                    () = sleep(wait_dur) => break,
                }
            }
            if stop_requested {
                break;
            }
        }
    })
}

/// Locks the route guard, recovering from poison instead of reading as
/// healthy for the rest of the run: a panic while holding the lock must
/// not blind route repair.
fn lock_routes(routes: &Mutex<LinuxRouteGuard>) -> std::sync::MutexGuard<'_, LinuxRouteGuard> {
    routes.lock().unwrap_or_else(|poisoned| {
        warn!("recovering poisoned routes lock; route state may be half-migrated");
        poisoned.into_inner()
    })
}

/// Resolves one gateway detection against the last-known gateways. A
/// transient detection `Err` keeps `last_gw` (second return `true`) so the
/// caller wipes nothing and bumps no generation; a legitimate empty
/// result is `Ok` and reconciles to no-gateway normally.
fn gateway_after_detection(
    detected: Result<PhysicalGateways, io::Error>,
    last_gw: &PhysicalGateways,
) -> (PhysicalGateways, bool) {
    match detected {
        Ok(gw) => (gw, false),
        Err(_) => (last_gw.clone(), true),
    }
}

/// Decides whether a dial-activity notification breaks the wait loop for a
/// probe tick, or is swallowed as non-transition activity. Only a
/// transition away from `last_published_state` wakes the monitor.
fn activity_notified_should_wake(
    last_published_state: Option<LinkState>,
    failure_streak: u64,
    has_recent_rtt: bool,
) -> bool {
    activity_should_wake_monitor(
        last_published_state.map(|state| state.as_str()),
        failure_streak,
        has_recent_rtt,
    )
}

/// Decides one probe tick from the live activity tracker and route state.
///
/// A recent authenticated dial is enough on its own; requiring a prior
/// `connected` tick here would keep a newly started client in `idle` forever.
fn activity_tick_decision(
    no_gateway: bool,
    failure_streak: u64,
    recent_window: Duration,
    activity: &TunnelActivity,
) -> Option<(LinkState, &'static str, Option<u64>)> {
    let recent_rtt = if recent_window.is_zero() {
        None
    } else {
        activity.recent_rtt(recent_window)
    };
    probe_tick_decision(no_gateway, failure_streak, recent_rtt)
}

/// Maps a shared [`crate::health_shared`] state token to [`LinkState`].
fn link_state_from_token(token: &str) -> LinkState {
    match token {
        STATE_CONNECTED => LinkState::Connected,
        STATE_IDLE => LinkState::Idle,
        STATE_RECONNECTING => LinkState::Reconnecting,
        STATE_WAITING_NETWORK => LinkState::WaitingNetwork,
        _ => {
            debug_assert!(false, "unexpected health_shared state token: {token}");
            LinkState::WaitingNetwork
        }
    }
}

/// Decides the link state for one probe tick without doing any I/O.
///
/// The decision lives in [`crate::health_shared`] so the Windows monitor
/// decides identically; this wrapper only maps the shared state token to
/// [`LinkState`].
///
/// Returns `None` when the tick must fall back to a reachability probe. A
/// dial-failure streak wins over a successful probe, and a degraded or
/// waiting state never reports an RTT.
fn probe_tick_decision(
    no_gateway: bool,
    failure_streak: u64,
    recent_rtt: Option<u64>,
) -> Option<(LinkState, &'static str, Option<u64>)> {
    crate::health_shared::probe_tick_decision(no_gateway, failure_streak, recent_rtt)
        .map(|(state, reason, rtt)| (link_state_from_token(state), reason, rtt))
}

/// A bare TCP connect proves only that the server port answers. Report a
/// neutral state, not a failure, so an idle healthy link does not look broken.
fn bare_probe_tick_decision(rtt_ms: u64) -> (LinkState, &'static str, Option<u64>) {
    let (state, reason, rtt) = crate::health_shared::bare_probe_tick_decision(rtt_ms);
    (link_state_from_token(state), reason, rtt)
}

/// The no-netlink fallback poll grows only while nothing changed and no probe
/// failed.
fn fallback_poll_stable(
    gw_changed: bool,
    slept_from_suspend: bool,
    bypass_missing: bool,
    probe_failed: bool,
) -> bool {
    !gw_changed && !slept_from_suspend && !bypass_missing && !probe_failed
}

/// `bypass_ok` reports the result of the last route check. A tick that skips
/// the check keeps that value instead of publishing a false green.
fn latch_bypass_ok(prev: bool, checked: bool, missing: bool) -> bool {
    if checked { !missing } else { prev }
}

/// Computes one monitor sleep. With `auto_route` and no netlink watcher the
/// loop must poll routes, so it is capped at `fallback_poll` (see
/// [`next_fallback_poll`]); otherwise (including `auto_route = false`) it may
/// sleep up to [`SLEEP_CHECK_INTERVAL`] and still wakes for the next probe.
fn next_wait_duration(
    until_probe: Duration,
    until_route_check: Duration,
    until_route_retry: Duration,
    auto_route: bool,
    has_netlink: bool,
    fallback_poll: Duration,
) -> Duration {
    let max_sleep = if auto_route && !has_netlink {
        fallback_poll
    } else {
        SLEEP_CHECK_INTERVAL
    };
    until_probe
        .min(until_route_check)
        .min(until_route_retry)
        .min(max_sleep)
        .max(Duration::from_millis(50))
}

/// Drains queued netlink notifications and clears Tokio edge-triggered
/// readiness whenever the socket reaches `EAGAIN`/`WouldBlock`, preventing a
/// 100% CPU spin loop on an empty netlink queue.
fn drain_netlink_guard(guard: &mut AsyncFdReadyGuard<'_, NetlinkRouteWatcher>) -> io::Result<bool> {
    let status = guard.get_inner().drain_events_status()?;
    if status.exhausted {
        guard.clear_ready();
    }
    Ok(status.saw_event)
}

/// Measures a bare TCP connect RTT to the server.
///
/// The error (and its `kind()`) is returned to the caller and logged at
/// rate-limited `warn` level so a failing probe is diagnosable without
/// flooding the journal.
async fn probe_server_rtt(server_addr: SocketAddr) -> io::Result<u64> {
    let start = Instant::now();
    match timeout(PROBE_TIMEOUT, TcpStream::connect(server_addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(start.elapsed().as_millis() as u64)
        }
        Ok(Err(err)) => Err(err),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "server reachability probe timed out",
        )),
    }
}

/// Probes every candidate in order (each attempt bounded by
/// [`PROBE_TIMEOUT`]) until one connects, so a dead primary on a
/// gateway-less family cannot keep the idle probe red while a secondary
/// candidate answers. Failures are logged per candidate.
async fn probe_any_candidate_rtt(candidates: &[SocketAddr]) -> io::Result<u64> {
    let mut last_err = io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no server candidates to probe",
    );
    for addr in candidates {
        match probe_server_rtt(*addr).await {
            Ok(rtt) => return Ok(rtt),
            Err(err) => {
                log_probe_failure(*addr, &err);
                last_err = err;
            }
        }
    }
    Err(last_err)
}

/// Logs one probe failure, rate-limited, including `error.kind()`.
pub use crate::health_shared::log_probe_failure;

/// Detects a suspend/resume jump when `CLOCK_BOOTTIME - CLOCK_MONOTONIC`
/// advances by at least [`SLEEP_JUMP_THRESHOLD_SECS`].
///
/// Both clocks are monotonic and unaffected by NTP or wall-clock steps, so
/// forward NTP adjustments cannot trigger false network resets.
pub use crate::health_shared::detect_boottime_sleep_jump;

/// Computes the next healthy/idle probe interval with deterministic
/// pseudo-random jitter (`HEALTHY_PROBE_INTERVAL + 0..=15 s`) so idle probes
/// do not emit a fixed-period beacon.
pub use crate::health_shared::next_healthy_probe_interval;

/// Bounded exponential backoff for offline/reconnecting probes.
pub use crate::health_shared::next_offline_backoff;

/// Backs off the no-netlink fallback poll interval while routes stay stable and
/// snaps back to [`FALLBACK_POLL_TICK`] on any instability (gateway change,
/// missing bypass route, probe failure).
pub fn next_fallback_poll(current_secs: u64, stable: bool) -> u64 {
    if !stable {
        return FALLBACK_POLL_TICK.as_secs();
    }
    current_secs
        .saturating_mul(2)
        .clamp(FALLBACK_POLL_TICK.as_secs(), FALLBACK_POLL_MAX_SECS)
}

/// One status-file snapshot consumed by `beam-tray`.
///
/// Unknown keys are ignored by the tray, so new fields are backward compatible.
#[derive(Clone, Debug)]
pub struct StatusInfo<'a> {
    /// Link state.
    pub state: LinkState,
    /// Last measured RTT in milliseconds, if any.
    pub rtt_ms: Option<u64>,
    /// TUN interface name.
    pub ifname: &'a str,
    /// Short machine-readable reason for `state` (`ok`, `probe_failed`, ...).
    pub reason: &'static str,
    /// Network generation counter (incremented on gateway changes and resume).
    pub generation: u64,
    /// Whether every required bypass route is installed.
    pub bypass_ok: bool,
    /// Total failed authenticated upstream dials since start.
    pub dial_failures: u64,
    /// Packet drop counters, when the engine has published them.
    pub drops: Option<DropSnapshot>,
}

impl<'a> StatusInfo<'a> {
    /// Builds a status snapshot from live diagnostics.
    pub fn new(
        ifname: &'a str,
        state: LinkState,
        rtt_ms: Option<u64>,
        reason: &'static str,
        generation: u64,
        bypass_ok: bool,
        activity: &TunnelActivity,
    ) -> Self {
        Self {
            state,
            rtt_ms,
            ifname,
            reason,
            generation,
            bypass_ok,
            dial_failures: activity.dial_failure_count(),
            drops: Some(activity.drop_snapshot()),
        }
    }
}

/// Formats status text consumed by `beam-tray` (includes Unix timestamp & PID
/// so the tray ignores stale files after a crash).
///
/// `beam-tray` matches single keys and ignores unknown ones, so the trailing
/// diagnostic keys (`reason`, `generation`, `bypass_ok`, `dial_failures`,
/// `drops`) are backward compatible with older trays.
pub fn format_status(info: &StatusInfo<'_>) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut out = format!(
        "state={}\nifname={}\nts={ts}\npid={pid}\nreason={}\ngeneration={}\nbypass_ok={}\ndial_failures={}\n",
        info.state.as_str(),
        info.ifname,
        info.reason,
        info.generation,
        u8::from(info.bypass_ok),
        info.dial_failures
    );
    if let Some(rtt) = info.rtt_ms {
        out.push_str(&format!("rtt_ms={rtt}\n"));
    }
    if let Some(drops) = info.drops
        && !drops.is_empty()
    {
        out.push_str(&format!("drops={}\n", drops.as_status_value()));
    }
    out
}

/// Atomically writes and fsyncs the status file if its parent directory exists.
///
/// Every failure step (missing parent, create, write, fsync, rename) is
/// reported at rate-limited `warn` level instead of being dropped silently.
pub fn write_status_atomic(path: &Path, info: &StatusInfo<'_>) {
    if let Err((stage, err)) = write_status_file(path, info)
        && let Some(suppressed) = STATUS_WRITE_LOG.allow()
    {
        warn!(
            path = %path.display(),
            stage,
            error = %err,
            kind = ?err.kind(),
            suppressed,
            "failed to publish client status file"
        );
    }
}

/// Writes the status file, returning the failing stage and error.
fn write_status_file(path: &Path, info: &StatusInfo<'_>) -> Result<(), (&'static str, io::Error)> {
    let Some(parent) = path.parent() else {
        return Err((
            "parent",
            io::Error::new(io::ErrorKind::InvalidInput, "status path has no parent"),
        ));
    };
    if !parent.is_dir() {
        return Err((
            "parent_dir",
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("status directory {} does not exist", parent.display()),
            ),
        ));
    }
    // Unique `create_new` temp name: a predictable `status.tmp` could be a
    // planted symlink that `File::create` would follow and truncate.
    let (tmp, mut file) = create_temp_sibling(path).map_err(|err| ("create", err))?;
    let body = format_status(info);
    if let Err(err) = file.write_all(body.as_bytes()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(("write_all", err));
    }
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(("sync_all", err));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(("rename", err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health_shared::{
        DEGRADED_DIAL_FAILURE_STREAK, HEALTHY_PROBE_INTERVAL, IDLE_PROBE_JITTER_MAX_SECS,
        SLEEP_JUMP_THRESHOLD_SECS,
    };

    #[test]
    fn transient_gateway_detection_failure_preserves_last_gateways() {
        let last = PhysicalGateways {
            v4: Some((Some("192.168.1.1".to_owned()), "eth0".to_owned())),
            v6: None,
        };
        // Transient `ip` failure: keep `last_gw` and flag the failure so
        // the monitor schedules a retry instead of wiping bypass routes
        // or bumping the network generation.
        let (gw, failed) = gateway_after_detection(
            Err(io::Error::new(io::ErrorKind::TimedOut, "ip timed out")),
            &last,
        );
        assert!(failed);
        assert_eq!(gw, last);
        // A legitimate "no default route" is `Ok` and reconciles normally.
        let (gw, failed) = gateway_after_detection(Ok(PhysicalGateways::default()), &last);
        assert!(!failed);
        assert_eq!(gw, PhysicalGateways::default());
    }

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(next_offline_backoff(2), 4);
        assert_eq!(next_offline_backoff(4), 8);
        assert_eq!(next_offline_backoff(8), 10);
        assert_eq!(next_offline_backoff(10), 10);
    }

    #[test]
    fn boottime_sleep_jump_ignores_ntp_and_detects_suspend() {
        // An NTP wall-clock step does not change `CLOCK_BOOTTIME - CLOCK_MONOTONIC`.
        let offset = Duration::from_secs(120);
        assert!(!detect_boottime_sleep_jump(offset, offset));
        assert!(!detect_boottime_sleep_jump(
            offset,
            offset + Duration::from_secs(4)
        ));
        // Backward or zero delta never triggers.
        assert!(!detect_boottime_sleep_jump(
            offset,
            offset - Duration::from_secs(10)
        ));
        // Suspend jump >= 5s triggers.
        assert!(detect_boottime_sleep_jump(
            offset,
            offset + Duration::from_secs(SLEEP_JUMP_THRESHOLD_SECS)
        ));
        assert!(detect_boottime_sleep_jump(
            offset,
            offset + Duration::from_secs(60)
        ));

        // Live kernel clocks should be readable and show no spurious jump across back-to-back reads.
        let t0 = boottime_offset().expect("read CLOCK_BOOTTIME - CLOCK_MONOTONIC");
        let t1 = boottime_offset().expect("read CLOCK_BOOTTIME - CLOCK_MONOTONIC");
        assert!(!detect_boottime_sleep_jump(t0, t1));
    }

    #[test]
    fn monitor_sleep_keeps_the_fast_poll_only_for_netlink_fallback() {
        let probe = Duration::from_secs(10);
        let far = Duration::from_secs(600);

        // No auto-route: no route work to poll, so sleep until the probe.
        assert_eq!(
            next_wait_duration(probe, far, far, false, false, FALLBACK_POLL_TICK),
            probe
        );
        assert_eq!(
            next_wait_duration(far, far, far, false, false, FALLBACK_POLL_TICK),
            SLEEP_CHECK_INTERVAL
        );

        // Auto-route without netlink needs the fallback poll.
        assert_eq!(
            next_wait_duration(probe, far, far, true, false, FALLBACK_POLL_TICK),
            FALLBACK_POLL_TICK
        );

        // A backed-off fallback poll is honored while routes stay stable.
        assert_eq!(
            next_wait_duration(
                far,
                far,
                far,
                true,
                false,
                Duration::from_secs(FALLBACK_POLL_MAX_SECS)
            ),
            Duration::from_secs(FALLBACK_POLL_MAX_SECS)
        );

        // Auto-route with netlink follows the probe schedule.
        assert_eq!(
            next_wait_duration(probe, far, far, true, true, FALLBACK_POLL_TICK),
            probe
        );
        assert_eq!(
            next_wait_duration(far, far, far, true, true, FALLBACK_POLL_TICK),
            SLEEP_CHECK_INTERVAL
        );

        // A due deadline never yields a spin loop.
        assert_eq!(
            next_wait_duration(Duration::ZERO, far, far, true, true, FALLBACK_POLL_TICK),
            Duration::from_millis(50)
        );
    }

    #[test]
    fn fallback_poll_backs_off_while_stable_and_snaps_back() {
        // Stable: 2 s -> 4 s -> ... -> 30 s ceiling.
        let mut secs = FALLBACK_POLL_TICK.as_secs();
        let mut seen = vec![secs];
        for _ in 0..6 {
            secs = next_fallback_poll(secs, true);
            seen.push(secs);
        }
        assert_eq!(seen, vec![2, 4, 8, 16, 30, 30, 30]);

        // Any instability (gateway change, missing bypass route, probe
        // failure) snaps straight back to the 2 s fallback.
        for current in [4, 16, FALLBACK_POLL_MAX_SECS] {
            assert_eq!(next_fallback_poll(current, false), 2);
        }
    }

    #[test]
    fn degraded_state_reports_dial_failures_until_a_dial_succeeds() {
        let activity = TunnelActivity::new();
        assert_eq!(activity.recent_failure_streak(RECENT_ACTIVITY_WINDOW), 0);

        for _ in 0..DEGRADED_DIAL_FAILURE_STREAK {
            activity.record_dial_failure(beam_tun::DialFailure {
                stage: beam_tun::DialFailureStage::RealityHandshake,
                kind: beam_tun::DialFailureKind::Other,
            });
        }
        assert_eq!(activity.dial_failure_count(), 3);
        assert_eq!(
            activity.recent_failure_streak(RECENT_ACTIVITY_WINDOW),
            DEGRADED_DIAL_FAILURE_STREAK,
            "consecutive authenticated dial failures must mark the link degraded"
        );

        // A successful authenticated dial resets the streak and the health state.
        activity.record_dial_success(21);
        assert_eq!(activity.recent_failure_streak(RECENT_ACTIVITY_WINDOW), 0);
        assert_eq!(activity.dial_failure_count(), 3);
        assert_eq!(activity.recent_rtt(RECENT_ACTIVITY_WINDOW), Some(21));

        // A stale failure streak must not keep the link degraded forever.
        activity.record_dial_failure(beam_tun::DialFailure {
            stage: beam_tun::DialFailureStage::TcpConnect,
            kind: beam_tun::DialFailureKind::Refused,
        });
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(activity.recent_failure_streak(Duration::from_millis(1)), 0);
        assert_eq!(activity.recent_failure_streak(RECENT_ACTIVITY_WINDOW), 1);
    }

    #[test]
    fn a_cleared_dial_does_not_survive_a_network_reset() {
        let activity = TunnelActivity::new();
        activity.record_dial_success(21);
        assert_eq!(
            activity_tick_decision(false, 0, RECENT_ACTIVITY_WINDOW, &activity)
                .map(|(state, _, _)| state),
            Some(LinkState::Connected)
        );
        activity.clear_dial_success();
        assert_eq!(
            activity_tick_decision(false, 0, RECENT_ACTIVITY_WINDOW, &activity),
            None
        );
    }

    #[test]
    fn activity_wake_tracks_last_published_state_transitions() {
        // Simulate the Linux monitor's wait-loop + tick state machine: a
        // notification only breaks the wait (and the following tick only
        // republishes) on a transition away from `last_published_state`;
        // non-transition activity neither republishes nor reprobes.
        let activity = TunnelActivity::new();
        let mut last_published_state: Option<LinkState> = None;
        let mut publishes = 0usize;
        let mut probes = 0usize;

        // Inputs the wait loop recomputes from `TunnelActivity` on each
        // notification, mirroring `spawn_network_monitor`.
        let notified_wakes = |last: Option<LinkState>| {
            activity_notified_should_wake(
                last,
                activity.recent_failure_streak(DEGRADED_WINDOW),
                activity.recent_rtt(RECENT_ACTIVITY_WINDOW).is_some(),
            )
        };
        // One probe tick: live dial activity publishes without a bare probe;
        // with no dial signal the tick falls back to a reachability probe.
        let tick = |last: &mut Option<LinkState>, publishes: &mut usize, probes: &mut usize| {
            let streak = activity.recent_failure_streak(DEGRADED_WINDOW);
            match activity_tick_decision(false, streak, RECENT_ACTIVITY_WINDOW, &activity) {
                Some((state, _, _)) => *last = Some(state),
                None => {
                    *probes += 1;
                    let (state, _, _) = bare_probe_tick_decision(12);
                    *last = Some(state);
                }
            }
            *publishes += 1;
        };

        // Startup: no dial signal, so a tick probes and publishes `idle`.
        tick(&mut last_published_state, &mut publishes, &mut probes);
        assert_eq!(last_published_state, Some(LinkState::Idle));
        assert_eq!((publishes, probes), (1, 1));

        // First authenticated dial: transition idle -> connected wakes, and
        // the tick publishes connected without a bare probe.
        activity.record_dial_success(21);
        assert!(notified_wakes(last_published_state));
        tick(&mut last_published_state, &mut publishes, &mut probes);
        assert_eq!(last_published_state, Some(LinkState::Connected));
        assert_eq!((publishes, probes), (2, 1));

        // Steady-state dials are not transitions: no wake, so the wait loop
        // neither republishes nor reprobes.
        activity.record_dial_success(22);
        activity.record_dial_success(23);
        assert!(!notified_wakes(last_published_state));
        assert_eq!(last_published_state, Some(LinkState::Connected));
        assert_eq!((publishes, probes), (2, 1));

        // Degraded transition: the failure streak wakes connected ->
        // reconnecting, and the tick publishes the degraded state.
        for _ in 0..DEGRADED_DIAL_FAILURE_STREAK {
            activity.record_dial_failure(beam_tun::DialFailure {
                stage: beam_tun::DialFailureStage::TcpConnect,
                kind: beam_tun::DialFailureKind::Refused,
            });
        }
        assert!(notified_wakes(last_published_state));
        tick(&mut last_published_state, &mut publishes, &mut probes);
        assert_eq!(last_published_state, Some(LinkState::Reconnecting));
        assert_eq!((publishes, probes), (3, 1));

        // Further failures while already reconnecting do not wake, so
        // nothing is republished or reprobed.
        activity.record_dial_failure(beam_tun::DialFailure {
            stage: beam_tun::DialFailureStage::TcpConnect,
            kind: beam_tun::DialFailureKind::Refused,
        });
        assert!(!notified_wakes(last_published_state));
        assert_eq!(last_published_state, Some(LinkState::Reconnecting));
        assert_eq!((publishes, probes), (3, 1));

        // Recovery: the next success clears the streak, so the transition
        // reconnecting -> connected wakes and republishes.
        activity.record_dial_success(9);
        assert!(notified_wakes(last_published_state));
        tick(&mut last_published_state, &mut publishes, &mut probes);
        assert_eq!(last_published_state, Some(LinkState::Connected));
        assert_eq!((publishes, probes), (4, 1));

        // A fresh client with nothing published wakes on its first dial,
        // and no dial signal never wakes.
        let fresh = TunnelActivity::new();
        fresh.record_dial_success(5);
        assert!(activity_notified_should_wake(
            None,
            fresh.recent_failure_streak(DEGRADED_WINDOW),
            fresh.recent_rtt(RECENT_ACTIVITY_WINDOW).is_some(),
        ));
        assert!(!activity_notified_should_wake(None, 0, false));
    }

    #[test]
    fn fresh_dial_moves_a_startup_client_through_the_health_states() {
        let activity = TunnelActivity::new();
        let tick = |no_gateway| {
            activity_tick_decision(
                no_gateway,
                activity.recent_failure_streak(DEGRADED_WINDOW),
                RECENT_ACTIVITY_WINDOW,
                &activity,
            )
        };

        // Startup: only a bare probe can succeed, so the tick falls back to
        // reachability and must report idle, never connected.
        assert_eq!(tick(false), None);
        let (state, reason, _) = bare_probe_tick_decision(12);
        assert_eq!((state, reason), (LinkState::Idle, "probe_ok"));

        // A fresh authenticated dial after startup is enough for green; it
        // must not need a previous connected tick to open the gate.
        activity.record_dial_success(21);
        assert_eq!(
            tick(false),
            Some((LinkState::Connected, "dial_activity", Some(21)))
        );

        // Fresh dial failures override the still-recent RTT.
        for _ in 0..DEGRADED_DIAL_FAILURE_STREAK {
            activity.record_dial_failure(beam_tun::DialFailure {
                stage: beam_tun::DialFailureStage::TcpConnect,
                kind: beam_tun::DialFailureKind::Refused,
            });
        }
        assert_eq!(activity.recent_rtt(RECENT_ACTIVITY_WINDOW), Some(21));
        assert_eq!(
            tick(false),
            Some((LinkState::Reconnecting, "dial_failures", None))
        );

        // A missing gateway wins over every other signal.
        assert_eq!(
            tick(true),
            Some((LinkState::WaitingNetwork, "no_gateway", None))
        );
    }

    #[test]
    fn probe_tick_decision_maps_degraded_recovery_and_waiting_states() {
        assert_eq!(
            probe_tick_decision(false, DEGRADED_DIAL_FAILURE_STREAK, Some(30)),
            Some((LinkState::Reconnecting, "dial_failures", None)),
            "a failure streak overrides a recent RTT"
        );
        assert_eq!(
            probe_tick_decision(false, DEGRADED_DIAL_FAILURE_STREAK - 1, Some(30)),
            Some((LinkState::Connected, "dial_activity", Some(30)))
        );
        // Recovery: the streak cleared, so live dial activity reports green.
        assert_eq!(
            probe_tick_decision(false, 0, Some(21)),
            Some((LinkState::Connected, "dial_activity", Some(21)))
        );
        assert_eq!(
            probe_tick_decision(true, 0, Some(21)),
            Some((LinkState::WaitingNetwork, "no_gateway", None)),
            "a missing gateway wins over dial activity"
        );
        assert_eq!(
            probe_tick_decision(false, 0, None),
            None,
            "no live dial signal falls back to a probe"
        );

        // The status text of a degraded tick carries no RTT.
        let activity = TunnelActivity::new();
        for _ in 0..DEGRADED_DIAL_FAILURE_STREAK {
            activity.record_dial_failure(beam_tun::DialFailure {
                stage: beam_tun::DialFailureStage::TcpConnect,
                kind: beam_tun::DialFailureKind::Refused,
            });
        }
        let streak = activity.recent_failure_streak(DEGRADED_WINDOW);
        let (state, reason, rtt) = probe_tick_decision(false, streak, Some(12)).expect("decision");
        let text = format_status(&StatusInfo::new(
            "beamtun0", state, rtt, reason, 7, true, &activity,
        ));
        assert!(text.contains("state=reconnecting\n"));
        assert!(text.contains("reason=dial_failures\n"));
        assert!(!text.contains("rtt_ms="), "a degraded link reports no RTT");

        // The same status text after recovery reports green with the RTT.
        activity.record_dial_success(9);
        let streak = activity.recent_failure_streak(DEGRADED_WINDOW);
        let (state, reason, rtt) = probe_tick_decision(false, streak, Some(9)).expect("decision");
        let text = format_status(&StatusInfo::new(
            "beamtun0", state, rtt, reason, 7, true, &activity,
        ));
        assert!(text.contains("state=connected\n"));
        assert!(text.contains("reason=dial_activity\n"));
        assert!(text.contains("rtt_ms=9\n"));
    }

    #[test]
    fn a_failed_probe_snaps_the_fallback_poll_back_to_two_seconds() {
        assert!(fallback_poll_stable(false, false, false, false));
        // Any single instability clears the "stable" flag.
        assert!(!fallback_poll_stable(true, false, false, false));
        assert!(!fallback_poll_stable(false, true, false, false));
        assert!(!fallback_poll_stable(false, false, true, false));
        assert!(!fallback_poll_stable(false, false, false, true));

        // A probe failure must not leave the fallback poll backed off.
        let probe_failed = true;
        let stable = fallback_poll_stable(false, false, false, probe_failed);
        assert_eq!(
            next_fallback_poll(FALLBACK_POLL_MAX_SECS, stable),
            FALLBACK_POLL_TICK.as_secs()
        );
    }

    #[test]
    fn bypass_ok_latches_across_unchecked_ticks() {
        // A tick that checked the routes reports the result of that check.
        assert!(!latch_bypass_ok(true, true, true));
        assert!(latch_bypass_ok(false, true, false));
        // A tick that skipped the check keeps the last reported result instead
        // of publishing a false green.
        assert!(!latch_bypass_ok(false, false, false));
        assert!(latch_bypass_ok(true, false, true));
        // A later checked tick replaces it again.
        assert!(latch_bypass_ok(false, true, false));
    }

    #[tokio::test]
    async fn health_states_distinguish_probe_only_dial_verified_and_failed_links() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind probe target");
        let addr = listener.local_addr().expect("probe addr");
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let rtt = probe_server_rtt(addr).await.expect("tcp probe succeeds");
        let _ = accept.await;
        let activity = TunnelActivity::new();
        assert_eq!(activity.recent_rtt(RECENT_ACTIVITY_WINDOW), None);
        assert_eq!(probe_tick_decision(false, 0, None), None);

        // A successful TCP probe proves reachability, not tunnel liveness.
        let (state, reason, rtt_ms) = bare_probe_tick_decision(rtt);
        assert_eq!(state, LinkState::Idle);
        let text = format_status(&StatusInfo::new(
            "beamtun0", state, rtt_ms, reason, 0, true, &activity,
        ));
        assert!(text.contains("state=idle\n"));
        assert!(text.contains("reason=probe_ok\n"));
        assert!(text.contains("ifname=beamtun0\n"));
        assert!(text.contains("rtt_ms="));
        assert!(!text.contains("state=connected\n"));
        assert!(!text.contains("state=reconnecting\n"));
        assert!(!text.contains("reason=dial_activity\n"));

        // A dial-verified tunnel is the only green state.
        let activity = TunnelActivity::new();
        activity.record_dial_success(21);
        let (state, reason, rtt_ms) =
            probe_tick_decision(false, 0, activity.recent_rtt(RECENT_ACTIVITY_WINDOW))
                .expect("dial activity");
        assert_eq!(state, LinkState::Connected);
        let text = format_status(&StatusInfo::new(
            "beamtun0", state, rtt_ms, reason, 0, true, &activity,
        ));
        assert!(text.contains("state=connected\n"));
        assert!(text.contains("reason=dial_activity\n"));

        // Fresh dial failures stay degraded, even with a reachable server.
        let activity = TunnelActivity::new();
        for _ in 0..DEGRADED_DIAL_FAILURE_STREAK {
            activity.record_dial_failure(beam_tun::DialFailure {
                stage: beam_tun::DialFailureStage::TcpConnect,
                kind: beam_tun::DialFailureKind::Refused,
            });
        }
        let (state, reason, rtt_ms) = probe_tick_decision(
            false,
            activity.recent_failure_streak(DEGRADED_WINDOW),
            Some(21),
        )
        .expect("dial failures");
        assert_eq!(state, LinkState::Reconnecting);
        let text = format_status(&StatusInfo::new(
            "beamtun0", state, rtt_ms, reason, 0, true, &activity,
        ));
        assert!(text.contains("state=reconnecting\n"));
        assert!(text.contains("reason=dial_failures\n"));
        assert!(!text.contains("state=connected\n"));
    }

    #[tokio::test]
    async fn probe_reports_the_underlying_error_kind() {
        // A closed loopback port must surface as a connect refusal. The port is
        // released between bind and connect, so another process can take it and
        // answer with a reset; retry on a fresh port instead of asserting on a
        // race, and still fail if no attempt reports the refusal.
        let mut last_kind = None;
        for _ in 0..5 {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .expect("bind probe target");
            let addr = listener.local_addr().expect("probe addr");
            drop(listener);

            let err = probe_server_rtt(addr).await.expect_err("closed port");
            if err.kind() == io::ErrorKind::ConnectionRefused {
                return;
            }
            last_kind = Some(err.kind());
        }
        assert_eq!(last_kind, Some(io::ErrorKind::ConnectionRefused));
    }

    #[tokio::test]
    async fn probe_any_candidate_skips_a_dead_primary() {
        // Listening second candidate answers after the dead first refuses.
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind probe target");
        let live = listener.local_addr().expect("probe addr");
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        // A just-released loopback port as the dead primary (same retry
        // shape as `probe_reports_the_underlying_error_kind`).
        let dead = {
            let probe_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .expect("bind dead port");
            probe_listener.local_addr().expect("dead addr")
        };
        let rtt = probe_any_candidate_rtt(&[dead, live])
            .await
            .expect("second candidate answers");
        let _ = rtt;
        let _ = accept.await;
        // All candidates dead: the last error surfaces.
        assert!(probe_any_candidate_rtt(&[dead]).await.is_err());
        assert!(probe_any_candidate_rtt(&[]).await.is_err());
    }

    #[test]
    fn healthy_probe_interval_is_jittered_within_bounds() {
        let mut saw_distinct = false;
        let first = next_healthy_probe_interval(1);
        for seed in 1..=32 {
            let interval = next_healthy_probe_interval(seed);
            assert!(interval >= HEALTHY_PROBE_INTERVAL);
            assert!(
                interval
                    <= HEALTHY_PROBE_INTERVAL + Duration::from_secs(IDLE_PROBE_JITTER_MAX_SECS)
            );
            if interval != first {
                saw_distinct = true;
            }
        }
        assert!(saw_distinct, "probe intervals should vary across seeds");
    }

    #[test]
    fn atomic_status_write_and_format() {
        let dir = std::env::temp_dir().join(format!("beam-status-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("status");
        let activity = TunnelActivity::new();
        activity.record_dial_failure(beam_tun::DialFailure {
            stage: beam_tun::DialFailureStage::TcpConnect,
            kind: beam_tun::DialFailureKind::Timeout,
        });
        let info = StatusInfo::new(
            "beamtun0",
            LinkState::Connected,
            Some(37),
            "dial_activity",
            4,
            true,
            &activity,
        );
        write_status_atomic(&path, &info);
        let text = std::fs::read_to_string(&path).expect("read status");
        // Pre-existing keys stay first so an older tray keeps working.
        assert!(text.contains("state=connected\n"));
        assert!(text.contains("rtt_ms=37\n"));
        assert!(text.contains("ifname=beamtun0\n"));
        assert!(text.contains("ts="));
        assert!(text.contains("pid="));
        // New diagnostic keys (ignored by older trays).
        assert!(text.contains("reason=dial_activity\n"));
        assert!(text.contains("generation=4\n"));
        assert!(text.contains("bypass_ok=1\n"));
        assert!(text.contains("dial_failures=1\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_write_reports_the_failing_stage() {
        let dir = std::env::temp_dir().join(format!("beam-status-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("status");
        let info = StatusInfo::new(
            "beamtun0",
            LinkState::Reconnecting,
            None,
            "probe_failed",
            0,
            false,
            &TunnelActivity::new(),
        );
        let (stage, err) = write_status_file(&path, &info).expect_err("missing dir");
        assert_eq!(stage, "parent_dir");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        // `write_status_atomic` must stay silent-but-safe on the same input.
        write_status_atomic(&path, &info);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn netlink_async_fd_clears_readiness_after_drain() {
        let watcher = NetlinkRouteWatcher::open().expect("open netlink route watcher");
        #[allow(deprecated)]
        let fd = AsyncFd::new(watcher).expect("register netlink AsyncFd");

        // `AsyncFd::new` starts optimistically ready; draining an empty queue
        // must clear readiness so `readable().await` blocks instead of spinning.
        for _ in 0..4 {
            match timeout(Duration::from_millis(50), fd.readable()).await {
                Ok(Ok(mut guard)) => {
                    let _ = drain_netlink_guard(&mut guard).expect("drain netlink");
                }
                Ok(Err(err)) => panic!("netlink readable failed: {err}"),
                Err(_elapsed) => return,
            }
        }
        panic!("AsyncFd<NetlinkRouteWatcher> remained permanently ready after draining");
    }

    fn read_bypass_ok(path: &Path) -> Option<u8> {
        let text = std::fs::read_to_string(path).ok()?;
        text.lines()
            .find_map(|line| line.strip_prefix("bypass_ok="))
            .and_then(|value| value.parse().ok())
    }

    #[test]
    fn published_bypass_ok_survives_an_unchecked_tick() {
        let dir = std::env::temp_dir().join(format!("beam-bypass-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("status");
        let activity = TunnelActivity::new();
        let publish = |bypass_ok: bool| {
            write_status_atomic(
                &path,
                &StatusInfo::new(
                    "beamtun0",
                    LinkState::Idle,
                    None,
                    "probe_ok",
                    0,
                    bypass_ok,
                    &activity,
                ),
            );
            read_bypass_ok(&path)
        };

        // A checked tick publishes the state it just read.
        let checked = latch_bypass_ok(true, true, true);
        assert_eq!(
            publish(checked),
            Some(0),
            "a checked tick must report the missing route"
        );

        // The next tick skips the route check, so it must keep that value.
        let unchecked = latch_bypass_ok(checked, false, false);
        assert_eq!(
            publish(unchecked),
            Some(0),
            "an unchecked tick published a green bypass state over a known missing route"
        );

        // The same latch keeps a known-good state from flipping red.
        let unchecked_ok = latch_bypass_ok(true, false, false);
        assert_eq!(publish(unchecked_ok), Some(1));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
