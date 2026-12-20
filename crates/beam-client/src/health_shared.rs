//! Health-monitor facts shared by the Linux (`health`) and Windows
//! (`win_health`) network monitors.
//!
//! Both monitors decide the link state from the same inputs (gateway presence,
//! authenticated-dial failure streak, recent probe RTT), so the thresholds,
//! state tokens, and pure decision helpers live here once. Platform code keeps
//! only its watcher, route guard, probe socket, and status sink.
//!
//! Every helper is pure (no I/O, no timers), so the unit tests below run on any
//! host and cover both monitors.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::Duration;

use beam_tun::RateLimiter;
use tracing::{debug, warn};

/// `connected` state token, shared with the tray and the status file.
pub const STATE_CONNECTED: &str = "connected";
/// `idle` state token: the server answers probes but no tunnel dial ran.
pub const STATE_IDLE: &str = "idle";
/// `reconnecting` state token.
pub const STATE_RECONNECTING: &str = "reconnecting";
/// `waiting_network` state token.
pub const STATE_WAITING_NETWORK: &str = "waiting_network";

/// Consecutive authenticated dial failures that mark the link degraded.
pub const DEGRADED_DIAL_FAILURE_STREAK: u64 = 3;
/// Upper bound of one monitor sleep, so a suspend always wakes the loop.
pub const SLEEP_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Periodic route re-verification even without a change notification.
pub const ROUTE_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// Suspend jump that forces a route reconcile and reset.
pub const SLEEP_JUMP_THRESHOLD_SECS: u64 = 5;
/// Deadline for one reachability probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Base interval of the idle reachability probe.
pub const HEALTHY_PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// Window of live dial activity that suppresses probing.
pub const RECENT_ACTIVITY_WINDOW: Duration = Duration::from_secs(75);
/// Window in which a dial-failure streak keeps the link degraded. Shorter than
/// [`RECENT_ACTIVITY_WINDOW`], so a brief blip does not keep an idle client red.
pub const DEGRADED_WINDOW: Duration = Duration::from_secs(20);
/// Pseudo-random spread added to the healthy probe interval.
pub const IDLE_PROBE_JITTER_MAX_SECS: u64 = 15;
/// First reconnect backoff.
pub const INITIAL_OFFLINE_BACKOFF_SECS: u64 = 2;
/// Largest reconnect backoff.
pub const MAX_OFFLINE_BACKOFF_SECS: u64 = 10;
/// Consecutive failing ticks on an unchanged gateway before a stall reset fires.
pub const SAME_GATEWAY_STALL_TICKS: u64 = 3;
/// Minimum spacing between stall-triggered resets.
pub const SAME_GATEWAY_STALL_RESET_COOLDOWN: Duration = Duration::from_secs(60);

/// At most 3 probe-failure warnings per 30 s window.
static PROBE_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(30)));

/// Whether any server candidate is reachable through a physical gateway.
///
/// Multi-candidate configs key the gateway decision to the whole set, not
/// the primary: `true` when some candidate's family has a gateway. A
/// loopback candidate counts as has-gateway (it needs no physical route),
/// preserving the `!is_loopback` guard in the monitors' `no_gateway`
/// expression. An empty candidate list has no gateway.
pub fn server_has_any_gateway(
    candidates: &[IpAddr],
    has_v4_gateway: bool,
    has_v6_gateway: bool,
) -> bool {
    candidates.iter().any(|ip| {
        ip.is_loopback() || (ip.is_ipv4() && has_v4_gateway) || (ip.is_ipv6() && has_v6_gateway)
    })
}

/// Decides the link state for one probe tick without doing any I/O.
///
/// Returns `None` when the tick must fall back to a reachability probe. A
/// dial-failure streak wins over a successful probe, and a degraded or waiting
/// state never reports an RTT.
pub fn probe_tick_decision(
    no_gateway: bool,
    failure_streak: u64,
    recent_rtt: Option<u64>,
) -> Option<(&'static str, &'static str, Option<u64>)> {
    if no_gateway {
        return Some((STATE_WAITING_NETWORK, "no_gateway", None));
    }
    if failure_streak >= DEGRADED_DIAL_FAILURE_STREAK {
        return Some((STATE_RECONNECTING, "dial_failures", None));
    }
    recent_rtt.map(|rtt| (STATE_CONNECTED, "dial_activity", Some(rtt)))
}

/// A bare TCP connect proves reachability, not an authenticated tunnel dial.
/// Report a neutral state, not a failure, so an idle healthy link does not
/// look broken.
pub fn bare_probe_tick_decision(rtt_ms: u64) -> (&'static str, &'static str, Option<u64>) {
    (STATE_IDLE, "probe_ok", Some(rtt_ms))
}

/// Decides whether a [`beam_tun::TunnelActivity`] wakeup should force an
/// immediate health tick instead of waiting for the periodic probe timer.
///
/// Wakes on state-changing transitions only (first authenticated dial, or a
/// dial-failure streak crossing [`DEGRADED_DIAL_FAILURE_STREAK`]), avoiding
/// wakeup churn during steady-state traffic.
pub fn activity_should_wake_monitor(
    last_published_state: Option<&str>,
    failure_streak: u64,
    has_recent_rtt: bool,
) -> bool {
    if failure_streak >= DEGRADED_DIAL_FAILURE_STREAK {
        return last_published_state != Some(STATE_RECONNECTING);
    }
    has_recent_rtt && last_published_state != Some(STATE_CONNECTED)
}

/// Detects a suspend jump when the accumulated suspend time advances by at
/// least [`SLEEP_JUMP_THRESHOLD_SECS`].
///
/// Both inputs come from monotonic kernel clocks, so a wall-clock or NTP step
/// cannot trigger a false network reset.
pub fn detect_boottime_sleep_jump(previous: Duration, now: Duration) -> bool {
    now.saturating_sub(previous) >= Duration::from_secs(SLEEP_JUMP_THRESHOLD_SECS)
}

/// Computes the next healthy/idle probe interval with deterministic
/// pseudo-random jitter, so idle probes do not emit a fixed-period beacon.
pub fn next_healthy_probe_interval(seed: u64) -> Duration {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let jitter_secs = z % (IDLE_PROBE_JITTER_MAX_SECS + 1);
    HEALTHY_PROBE_INTERVAL + Duration::from_secs(jitter_secs)
}

/// Tracks a silent stall on an unchanged gateway: bare probes failing
/// while authenticated dials keep failing. A reset fires only on a mixed
/// stall (a probe failure was seen and the current tick has a degraded dial
/// streak), so a probe-only or dial-only outage never resets a healthy gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SameGatewayStall {
    consecutive_failing_ticks: u64,
    saw_probe_failure: bool,
}

impl SameGatewayStall {
    /// Clears the failing-tick count and the probe-failure memory.
    pub fn reset(&mut self) {
        self.consecutive_failing_ticks = 0;
        self.saw_probe_failure = false;
    }

    /// Records one probe tick; returns `true` when the caller must reset the
    /// network generation. Gateway changes, a missing gateway, and healthy
    /// ticks clear the stall. When the reset cooldown has not elapsed the
    /// count is kept, so the first qualifying tick after it fires at once.
    pub fn observe_tick(
        &mut self,
        bare_probe_failed: bool,
        dial_failure_streak: u64,
        has_gateway: bool,
        gw_changed: bool,
        since_last_reset: Option<Duration>,
    ) -> bool {
        if gw_changed || !has_gateway {
            self.reset();
            return false;
        }
        if !(bare_probe_failed || dial_failure_streak >= DEGRADED_DIAL_FAILURE_STREAK) {
            self.reset();
            return false;
        }
        self.consecutive_failing_ticks = self.consecutive_failing_ticks.saturating_add(1);
        self.saw_probe_failure |= bare_probe_failed;
        if self.consecutive_failing_ticks >= SAME_GATEWAY_STALL_TICKS
            && self.saw_probe_failure
            && dial_failure_streak >= DEGRADED_DIAL_FAILURE_STREAK
            && since_last_reset.is_none_or(|elapsed| elapsed >= SAME_GATEWAY_STALL_RESET_COOLDOWN)
        {
            self.reset();
            return true;
        }
        false
    }
}

/// Bounded exponential backoff for offline/reconnecting probes.
pub fn next_offline_backoff(current_secs: u64) -> u64 {
    current_secs
        .saturating_mul(2)
        .clamp(INITIAL_OFFLINE_BACKOFF_SECS, MAX_OFFLINE_BACKOFF_SECS)
}

/// Logs one probe failure, rate-limited, including `error.kind()`.
pub fn log_probe_failure(server_addr: SocketAddr, err: &io::Error) {
    debug!(%server_addr, error = %err, kind = ?err.kind(), "server reachability probe failed");
    if let Some(suppressed) = PROBE_LOG.allow() {
        warn!(
            %server_addr,
            error = %err,
            kind = ?err.kind(),
            suppressed,
            "server reachability probe failed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_failures_win_over_a_successful_probe() {
        assert_eq!(
            probe_tick_decision(false, DEGRADED_DIAL_FAILURE_STREAK, Some(10)),
            Some((STATE_RECONNECTING, "dial_failures", None))
        );
        assert_eq!(
            probe_tick_decision(true, 9, Some(10)),
            Some((STATE_WAITING_NETWORK, "no_gateway", None))
        );
        assert_eq!(
            probe_tick_decision(false, 1, Some(10)),
            Some((STATE_CONNECTED, "dial_activity", Some(10)))
        );
        assert_eq!(probe_tick_decision(false, 0, None), None);
    }

    #[test]
    fn server_has_any_gateway_keys_to_any_candidate_not_the_primary() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4: IpAddr = Ipv4Addr::new(203, 0, 113, 10).into();
        let v6: IpAddr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).into();
        let loop4: IpAddr = Ipv4Addr::LOCALHOST.into();
        // Primary IPv6 dead, secondary IPv4 routed: has gateway.
        assert!(server_has_any_gateway(&[v6, v4], true, false));
        assert!(server_has_any_gateway(&[v4, v6], true, false));
        // No routed family at all.
        assert!(!server_has_any_gateway(&[v6, v4], false, false));
        assert!(!server_has_any_gateway(&[v6], true, false));
        assert!(server_has_any_gateway(&[v6], false, true));
        // Loopback counts as has-gateway; empty does not.
        assert!(server_has_any_gateway(&[loop4], false, false));
        assert!(!server_has_any_gateway(&[], true, true));
    }

    #[test]
    fn bare_probe_reports_neutral_idle() {
        assert_eq!(
            bare_probe_tick_decision(12),
            (STATE_IDLE, "probe_ok", Some(12))
        );
    }

    #[test]
    fn activity_wakeup_fires_only_on_state_transitions() {
        assert!(activity_should_wake_monitor(None, 0, true));
        assert!(activity_should_wake_monitor(Some(STATE_IDLE), 0, true));
        assert!(!activity_should_wake_monitor(
            Some(STATE_CONNECTED),
            0,
            true
        ));
        assert!(!activity_should_wake_monitor(
            Some(STATE_CONNECTED),
            0,
            false
        ));
        assert!(activity_should_wake_monitor(
            Some(STATE_CONNECTED),
            DEGRADED_DIAL_FAILURE_STREAK,
            false
        ));
        assert!(!activity_should_wake_monitor(
            Some(STATE_RECONNECTING),
            DEGRADED_DIAL_FAILURE_STREAK,
            false
        ));
    }

    #[test]
    fn backoff_is_bounded() {
        assert_eq!(next_offline_backoff(2), 4);
        assert_eq!(next_offline_backoff(4), 8);
        assert_eq!(next_offline_backoff(8), 10);
        assert_eq!(next_offline_backoff(10), 10);
        assert_eq!(next_offline_backoff(u64::MAX), MAX_OFFLINE_BACKOFF_SECS);
    }

    #[test]
    fn sleep_jump_ignores_clock_steps_and_detects_suspend() {
        let offset = Duration::from_secs(100);
        assert!(!detect_boottime_sleep_jump(offset, offset));
        assert!(!detect_boottime_sleep_jump(
            offset,
            offset + Duration::from_secs(SLEEP_JUMP_THRESHOLD_SECS - 1)
        ));
        assert!(detect_boottime_sleep_jump(
            offset,
            offset + Duration::from_secs(SLEEP_JUMP_THRESHOLD_SECS)
        ));
        // A backward step (NTP) never counts as a suspend.
        assert!(!detect_boottime_sleep_jump(
            offset,
            offset - Duration::from_secs(60)
        ));
    }

    #[test]
    fn healthy_probe_interval_is_jittered_and_bounded() {
        for seed in [0, 1, 7, 12345, u64::MAX] {
            let interval = next_healthy_probe_interval(seed);
            assert!(interval >= HEALTHY_PROBE_INTERVAL, "{interval:?}");
            assert!(
                interval
                    <= HEALTHY_PROBE_INTERVAL + Duration::from_secs(IDLE_PROBE_JITTER_MAX_SECS),
                "{interval:?}"
            );
        }
    }

    #[test]
    fn fires_on_third_consecutive_mixed_tick() {
        let mut stall = SameGatewayStall::default();
        let elapsed = Some(Duration::from_secs(120));
        assert!(!stall.observe_tick(true, 0, true, false, elapsed));
        assert!(!stall.observe_tick(true, 0, true, false, elapsed));
        assert!(stall.observe_tick(false, DEGRADED_DIAL_FAILURE_STREAK, true, false, elapsed));
        assert_eq!(stall, SameGatewayStall::default());
        // Cleared after firing: one fresh qualifying tick only restarts the count.
        assert!(!stall.observe_tick(true, DEGRADED_DIAL_FAILURE_STREAK, true, false, elapsed));
    }

    #[test]
    fn probe_only_stall_never_fires() {
        let mut stall = SameGatewayStall::default();
        for _ in 0..10 {
            assert!(!stall.observe_tick(true, 0, true, false, None));
        }
        assert_eq!(stall.consecutive_failing_ticks, 10);
        assert!(stall.saw_probe_failure);
    }

    #[test]
    fn dial_only_stall_never_fires() {
        let mut stall = SameGatewayStall::default();
        for _ in 0..10 {
            assert!(!stall.observe_tick(false, DEGRADED_DIAL_FAILURE_STREAK, true, false, None));
        }
        assert_eq!(stall.consecutive_failing_ticks, 10);
        assert!(!stall.saw_probe_failure);
    }

    #[test]
    fn healthy_tick_resets() {
        let mut stall = SameGatewayStall::default();
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, 0, true, false, None));
        // One healthy tick clears the count; three fresh ticks are required.
        assert!(!stall.observe_tick(false, 0, true, false, None));
        assert_eq!(stall, SameGatewayStall::default());
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(stall.observe_tick(false, DEGRADED_DIAL_FAILURE_STREAK, true, false, None));
    }

    #[test]
    fn no_gateway_and_gw_change_reset() {
        let mut stall = SameGatewayStall::default();
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, DEGRADED_DIAL_FAILURE_STREAK, false, false, None));
        assert_eq!(stall, SameGatewayStall::default());

        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, DEGRADED_DIAL_FAILURE_STREAK, true, true, None));
        assert_eq!(stall, SameGatewayStall::default());
    }

    #[test]
    fn cooldown_blocks_then_fires() {
        let mut stall = SameGatewayStall::default();
        let blocked = Some(SAME_GATEWAY_STALL_RESET_COOLDOWN - Duration::from_secs(1));
        assert!(!stall.observe_tick(true, 0, true, false, blocked));
        assert!(!stall.observe_tick(true, 0, true, false, blocked));
        assert!(!stall.observe_tick(false, DEGRADED_DIAL_FAILURE_STREAK, true, false, blocked));
        // The count is kept while blocked, so the first tick at the cooldown fires.
        assert_eq!(stall.consecutive_failing_ticks, SAME_GATEWAY_STALL_TICKS);
        assert!(stall.observe_tick(
            false,
            DEGRADED_DIAL_FAILURE_STREAK,
            true,
            false,
            Some(SAME_GATEWAY_STALL_RESET_COOLDOWN)
        ));
        assert_eq!(stall, SameGatewayStall::default());
    }

    #[test]
    fn none_last_reset_is_eligible() {
        let mut stall = SameGatewayStall::default();
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(!stall.observe_tick(true, 0, true, false, None));
        assert!(stall.observe_tick(false, DEGRADED_DIAL_FAILURE_STREAK, true, false, None));
    }
}
