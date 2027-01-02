//! Adaptive shared outer-socket buffer budget for Beam v2 client connections.
//!
//! A phone uplink is commonly 10-25 Mbit/s with a 30-80 ms RTT. A fixed
//! per-socket `SO_SNDBUF` either throttles a single flow or lets several
//! concurrent flows queue several megabytes. This module splits one byte
//! budget across the active heavy (`Bulk`/`Direct`) sockets and rebalances
//! when a socket opens or closes. The kernel doubles `SO_SNDBUF`/`SO_RCVBUF`
//! requests, so the stored budget is the effective kernel buffer size. Low-RTT
//! sockets (loopback/LAN) keep a per-socket receive floor so disabling receive
//! autotuning does not cap their throughput.
//!
//! Each registered socket also keeps an adaptive upper cap of 1.25 times the
//! live BDP. The sample uses `TCP_INFO` (`min_rtt`, `rtt`, `delivery_rate`,
//! `bytes_acked`) and one byte-delta/instant pair per socket. The caps and
//! `TCP_NOTSENT_LOWAT` change only when the new value differs from the last
//! applied value by more than 17%. Sampling runs synchronously from data-path
//! progress in the mux and Direct stream tasks; there are no timers or
//! background tasks. With no data progress there are no samples or wakeups.

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::frame::ChannelKind;
use std::time::{Duration, Instant};

/// Bytes of data-path progress between synchronous socket-budget refreshes.
pub(crate) const REFRESH_BYTES_THRESHOLD: usize = 256 * 1024;

/// Per-direction byte-progress window. The elapsed time starts at the first
/// byte of the window, so an idle gap before the transfer does not dilute the
/// observed throughput.
#[derive(Debug, Default)]
pub(crate) struct ProgressWindow {
    bytes: usize,
    started: Option<Instant>,
}

impl ProgressWindow {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: 0,
            started: None,
        }
    }

    pub(crate) fn record(&mut self, progressed: usize) -> Option<(usize, Duration)> {
        if progressed == 0 {
            return None;
        }
        self.record_at(progressed, Instant::now())
    }

    fn record_at(&mut self, progressed: usize, now: Instant) -> Option<(usize, Duration)> {
        if progressed == 0 {
            return None;
        }
        let started = *self.started.get_or_insert(now);
        let total = self.bytes.saturating_add(progressed);
        if total < REFRESH_BYTES_THRESHOLD {
            self.bytes = total;
            return None;
        }
        self.bytes = 0;
        self.started = None;
        Some((total, now.saturating_duration_since(started)))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::HashMap;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::{Arc, Mutex};

/// Effective receive-window budget shared by active heavy sockets (12 MiB).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const DEFAULT_RECV_BUDGET: usize = 12 * 1024 * 1024;
/// Effective send-buffer budget shared by active heavy sockets (1.5 MiB).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const DEFAULT_SEND_BUDGET: usize = 1536 * 1024;
/// Minimum effective buffer per socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MIN_EFFECTIVE_BUFFER: usize = 8 * 1024;
/// Effective receive floor for a low-RTT heavy socket (loopback/LAN).
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOW_RTT_RECV_FLOOR: usize = 1024 * 1024;
/// RTT threshold in microseconds for the low-RTT receive floor.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOW_RTT_THRESHOLD_US: u32 = 5_000;
/// Effective Control receive-window upper cap (kernel doubles the request).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const CONTROL_RECV_BUFFER: usize = 1536 * 1024;
/// Effective Control send-buffer upper cap (kernel doubles the request).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const CONTROL_SEND_BUFFER: usize = 128 * 1024;
/// Lane `TCP_NOTSENT_LOWAT` bounds in bytes.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CONTROL_LOWAT_MIN: u32 = 16 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CONTROL_LOWAT_MAX: u32 = 32 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const HEAVY_LOWAT_MIN: u32 = 32 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const HEAVY_LOWAT_MAX: u32 = 64 * 1024;
/// Apply a socket option only when it changes by more than this percent.
#[cfg(any(target_os = "linux", target_os = "android"))]
const HYSTERESIS_PERCENT: u64 = 17;

/// Shared receive and send budgets across heavy v2 client sockets.
pub(crate) struct SocketBudget {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    state: Mutex<BudgetState>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct BudgetedSocket {
    fd: OwnedFd,
    lane: ChannelKind,
    low_rtt: bool,
    last_bytes_acked: u64,
    last_rx_target: u64,
    last_tx_target: u64,
    last_applied_recv: usize,
    last_applied_send: usize,
    last_applied_lowat: u32,
    #[cfg(test)]
    refresh_count: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct BudgetState {
    next_id: u64,
    sockets: HashMap<u64, BudgetedSocket>,
    heavy_count: usize,
    recv_budget: usize,
    send_budget: usize,
    low_rtt_recv_floor: usize,
}

impl SocketBudget {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            state: Mutex::new(BudgetState {
                next_id: 1,
                sockets: HashMap::new(),
                heavy_count: 0,
                recv_budget: DEFAULT_RECV_BUDGET,
                send_budget: DEFAULT_SEND_BUDGET,
                low_rtt_recv_floor: LOW_RTT_RECV_FLOOR,
            }),
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(crate) fn with_budgets(recv_budget: usize, send_budget: usize) -> Self {
        Self::with_budgets_and_floor(recv_budget, send_budget, MIN_EFFECTIVE_BUFFER)
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    fn with_budgets_and_floor(
        recv_budget: usize,
        send_budget: usize,
        low_rtt_recv_floor: usize,
    ) -> Self {
        Self {
            state: Mutex::new(BudgetState {
                next_id: 1,
                sockets: HashMap::new(),
                heavy_count: 0,
                recv_budget,
                send_budget,
                low_rtt_recv_floor,
            }),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn register(
        self: &Arc<Self>,
        fd: RawFd,
        lane: ChannelKind,
    ) -> Option<SocketBudgetGuard> {
        let held = match beam_sys::try_clone_fd(fd) {
            Ok(held) => held,
            Err(_) => {
                apply_fallback_lane_caps(fd, lane);
                return None;
            }
        };
        let (low_rtt, last_bytes_acked) = match beam_sys::get_tcp_info(fd) {
            Ok(info) => (is_low_rtt(info.rtt_us, info.min_rtt_us), info.bytes_acked),
            Err(error) => {
                log_tcp_info_once(&error);
                (false, 0)
            }
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        if matches!(lane, ChannelKind::Bulk | ChannelKind::Direct) {
            state.heavy_count = state.heavy_count.saturating_add(1);
        }
        state.sockets.insert(
            id,
            BudgetedSocket {
                fd: held,
                lane,
                low_rtt,
                last_bytes_acked,
                last_rx_target: 0,
                last_tx_target: 0,
                last_applied_recv: 0,
                last_applied_send: 0,
                last_applied_lowat: 0,
                #[cfg(test)]
                refresh_count: 0,
            },
        );
        rebalance(&mut state);
        Some(SocketBudgetGuard {
            budget: Arc::clone(self),
            id,
        })
    }
}

/// Upper and lower `TCP_NOTSENT_LOWAT` bounds for a lane.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn lane_lowat_range(lane: ChannelKind) -> (u32, u32) {
    match lane {
        ChannelKind::Control => (CONTROL_LOWAT_MIN, CONTROL_LOWAT_MAX),
        ChannelKind::Bulk | ChannelKind::Direct => (HEAVY_LOWAT_MIN, HEAVY_LOWAT_MAX),
    }
}

/// Initial post-connect `TCP_NOTSENT_LOWAT` for a lane.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn initial_lowat(lane: ChannelKind) -> u32 {
    lane_lowat_range(lane).1
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static RECV_OPTION_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static SEND_OPTION_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static LOWAT_OPTION_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static TCP_INFO_WARNED: AtomicBool = AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_tcp_info_once(error: &std::io::Error) {
    if !TCP_INFO_WARNED.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, "failed to read TCP_INFO for adaptive v2 socket budget");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn log_lowat_option_error(error: &std::io::Error) {
    if !LOWAT_OPTION_WARNED.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, "failed to apply adaptive v2 TCP_NOTSENT_LOWAT");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_low_rtt(rtt_us: u32, min_rtt_us: u32) -> bool {
    let rtt = if min_rtt_us > 0 { min_rtt_us } else { rtt_us };
    rtt > 0 && rtt <= LOW_RTT_THRESHOLD_US
}

/// Returns true when `next` differs from `previous` by more than 17%.
/// A zero previous value is the first application and always applies.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn exceeds_hysteresis(previous: u64, next: u64) -> bool {
    if previous == 0 {
        return true;
    }
    let difference = previous.abs_diff(next);
    u128::from(difference) * 100 > u128::from(previous) * u128::from(HYSTERESIS_PERCENT)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bytes_per_second(bytes: u64, elapsed: Duration) -> u64 {
    let elapsed_us = elapsed.as_micros();
    if elapsed_us == 0 || bytes == 0 {
        return 0;
    }
    u128::from(bytes)
        .saturating_mul(1_000_000)
        .checked_div(elapsed_us)
        .map_or(0, |rate| u64::try_from(rate).unwrap_or(u64::MAX))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rx_target(info: &beam_sys::TcpInfoSnapshot, observed_rx_bytes: u64, elapsed: Duration) -> u64 {
    if observed_rx_bytes == 0 {
        return 0;
    }
    let rate = bytes_per_second(observed_rx_bytes, elapsed);
    if rate == 0 {
        0
    } else {
        beam_sys::bdp_cap_bytes(info.min_rtt_us, info.rtt_us, rate)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn tx_target(
    info: &beam_sys::TcpInfoSnapshot,
    previous_acked: u64,
    observed_tx_bytes: u64,
    elapsed: Duration,
) -> u64 {
    if observed_tx_bytes == 0 {
        return 0;
    }
    let acked = bytes_per_second(info.bytes_acked.saturating_sub(previous_acked), elapsed);
    let observed = bytes_per_second(observed_tx_bytes, elapsed);
    let rate = info.delivery_rate.max(acked).max(observed);
    if rate == 0 {
        0
    } else {
        beam_sys::bdp_cap_bytes(info.min_rtt_us, info.rtt_us, rate)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn lane_caps(
    lane: ChannelKind,
    low_rtt: bool,
    heavy_count: usize,
    recv_budget: usize,
    send_budget: usize,
    low_rtt_recv_floor: usize,
) -> (usize, usize) {
    match lane {
        ChannelKind::Control => (CONTROL_RECV_BUFFER, CONTROL_SEND_BUFFER),
        ChannelKind::Bulk | ChannelKind::Direct => {
            let count = heavy_count.max(1);
            let share_recv = recv_budget / count;
            let share_send = send_budget / count;
            let recv_max = if low_rtt {
                share_recv.max(low_rtt_recv_floor)
            } else {
                share_recv
            };
            (recv_max, share_send)
        }
    }
}

/// Clamps the adaptive target to the hard minimum and lane cap. A zero target
/// means no usable sample (missing TCP_INFO or zero throughput), so the lane
/// cap is kept as the safe fallback.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn effective_cap(target: u64, lane_max: usize) -> usize {
    let hard_max = lane_max.max(MIN_EFFECTIVE_BUFFER);
    if target == 0 {
        return hard_max;
    }
    let target = usize::try_from(target).unwrap_or(usize::MAX);
    target.clamp(MIN_EFFECTIVE_BUFFER, hard_max)
}

/// Clamps the adaptive receive cap with a hard floor. Low-RTT heavy sockets
/// keep at least the configured receive floor even when a live BDP sample is
/// smaller; Control and non-low-RTT sockets use the minimum effective buffer.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn effective_recv_cap(target: u64, lane_max: usize, floor: usize) -> usize {
    let hard_min = floor.max(MIN_EFFECTIVE_BUFFER);
    let hard_max = lane_max.max(hard_min);
    if target == 0 {
        return hard_max;
    }
    let target = usize::try_from(target).unwrap_or(usize::MAX);
    target.clamp(hard_min, hard_max)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn adaptive_lowat(target: u64, lane: ChannelKind) -> u32 {
    let (min, max) = lane_lowat_range(lane);
    if target == 0 {
        return max;
    }
    let target = u32::try_from(target).unwrap_or(u32::MAX);
    target.clamp(min, max)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_socket_caps(
    socket: &mut BudgetedSocket,
    heavy_count: usize,
    recv_budget: usize,
    send_budget: usize,
    low_rtt_recv_floor: usize,
) {
    let (recv_max, send_max) = lane_caps(
        socket.lane,
        socket.low_rtt,
        heavy_count,
        recv_budget,
        send_budget,
        low_rtt_recv_floor,
    );
    let recv_floor = match socket.lane {
        ChannelKind::Bulk | ChannelKind::Direct if socket.low_rtt => low_rtt_recv_floor,
        _ => MIN_EFFECTIVE_BUFFER,
    };
    let recv_cap = effective_recv_cap(socket.last_rx_target, recv_max, recv_floor);
    let send_cap = effective_cap(socket.last_tx_target, send_max);
    let lowat_cap = adaptive_lowat(socket.last_tx_target, socket.lane);
    let raw = socket.fd.as_raw_fd();

    if exceeds_hysteresis(socket.last_applied_recv as u64, recv_cap as u64) {
        let request = request_for(recv_cap, MIN_EFFECTIVE_BUFFER);
        match beam_sys::set_socket_recv_buffer(raw, request) {
            Ok(()) => socket.last_applied_recv = recv_cap,
            Err(error) => {
                if !RECV_OPTION_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::debug!(%error, "failed to apply adaptive v2 SO_RCVBUF cap");
                }
            }
        }
    }
    if exceeds_hysteresis(socket.last_applied_send as u64, send_cap as u64) {
        let request = request_for(send_cap, MIN_EFFECTIVE_BUFFER);
        match beam_sys::set_socket_send_buffer(raw, request) {
            Ok(()) => socket.last_applied_send = send_cap,
            Err(error) => {
                if !SEND_OPTION_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::debug!(%error, "failed to apply adaptive v2 SO_SNDBUF cap");
                }
            }
        }
    }
    if exceeds_hysteresis(u64::from(socket.last_applied_lowat), u64::from(lowat_cap)) {
        match beam_sys::set_tcp_notsent_lowat(raw, lowat_cap) {
            Ok(()) => socket.last_applied_lowat = lowat_cap,
            Err(error) => log_lowat_option_error(&error),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rebalance(state: &mut BudgetState) {
    let heavy_count = state.heavy_count;
    let recv_budget = state.recv_budget;
    let send_budget = state.send_budget;
    let low_rtt_recv_floor = state.low_rtt_recv_floor;
    for socket in state.sockets.values_mut() {
        apply_socket_caps(
            socket,
            heavy_count,
            recv_budget,
            send_budget,
            low_rtt_recv_floor,
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn request_for(effective: usize, minimum: usize) -> usize {
    // Linux doubles SO_SNDBUF/SO_RCVBUF, so halve the requested value.
    (effective.max(minimum) / 2).max(1)
}

/// Applies best-effort lane caps when budget tracking cannot be registered
/// (for example when `try_clone_fd` fails under EMFILE). Control still gets its
/// documented receive/send caps and lane lowat.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_fallback_lane_caps(fd: RawFd, lane: ChannelKind) {
    let (recv_cap, send_cap) = lane_caps(
        lane,
        false,
        1,
        DEFAULT_RECV_BUDGET,
        DEFAULT_SEND_BUDGET,
        LOW_RTT_RECV_FLOOR,
    );
    if let Err(error) =
        beam_sys::set_socket_recv_buffer(fd, request_for(recv_cap, MIN_EFFECTIVE_BUFFER))
        && !RECV_OPTION_WARNED.swap(true, Ordering::Relaxed)
    {
        tracing::debug!(%error, "failed to apply fallback v2 SO_RCVBUF cap");
    }
    if let Err(error) =
        beam_sys::set_socket_send_buffer(fd, request_for(send_cap, MIN_EFFECTIVE_BUFFER))
        && !SEND_OPTION_WARNED.swap(true, Ordering::Relaxed)
    {
        tracing::debug!(%error, "failed to apply fallback v2 SO_SNDBUF cap");
    }
    if let Err(error) = beam_sys::set_tcp_notsent_lowat(fd, adaptive_lowat(0, lane)) {
        log_lowat_option_error(&error);
    }
}

/// Rebalances the budget when the owning connection closes and provides
/// synchronous refresh on data-path progress.
pub(crate) struct SocketBudgetGuard {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    budget: Arc<SocketBudget>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    id: u64,
}

impl SocketBudgetGuard {
    /// Samples `TCP_INFO` and updates the adaptive caps for this socket.
    /// Callers invoke this only after [`REFRESH_BYTES_THRESHOLD`] bytes of
    /// data-path progress, passing each direction's observed byte count and
    /// transfer elapsed time (anchored at the first byte of the window). On
    /// other targets this is a no-op.
    pub(crate) fn refresh(
        &self,
        rx_bytes: u64,
        rx_elapsed: Duration,
        tx_bytes: u64,
        tx_elapsed: Duration,
    ) {
        let _ = (rx_bytes, rx_elapsed, tx_bytes, tx_elapsed);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let heavy_count = state.heavy_count;
            let recv_budget = state.recv_budget;
            let send_budget = state.send_budget;
            let low_rtt_recv_floor = state.low_rtt_recv_floor;
            let Some(socket) = state.sockets.get_mut(&self.id) else {
                return;
            };
            let raw = socket.fd.as_raw_fd();
            match beam_sys::get_tcp_info(raw) {
                Ok(info) => {
                    if rx_bytes > 0 {
                        socket.last_rx_target = rx_target(&info, rx_bytes, rx_elapsed);
                    }
                    if tx_bytes > 0 {
                        socket.last_tx_target =
                            tx_target(&info, socket.last_bytes_acked, tx_bytes, tx_elapsed);
                    }
                    socket.last_bytes_acked = info.bytes_acked;
                    socket.low_rtt = is_low_rtt(info.rtt_us, info.min_rtt_us);
                }
                Err(error) => {
                    log_tcp_info_once(&error);
                    socket.last_rx_target = 0;
                    socket.last_tx_target = 0;
                }
            }
            #[cfg(test)]
            {
                socket.refresh_count += 1;
            }
            apply_socket_caps(
                socket,
                heavy_count,
                recv_budget,
                send_budget,
                low_rtt_recv_floor,
            );
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(crate) fn refresh_count(&self) -> usize {
        self.budget
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sockets
            .get(&self.id)
            .map_or(0, |socket| socket.refresh_count)
    }
}

impl Drop for SocketBudgetGuard {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(removed) = state.sockets.remove(&self.id)
                && matches!(removed.lane, ChannelKind::Bulk | ChannelKind::Direct)
            {
                state.heavy_count = state.heavy_count.saturating_sub(1);
            }
            rebalance(&mut state);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::time::Duration;

    use beam_sys::{
        TcpInfoSnapshot, get_tcp_notsent_lowat, get_udp_recv_buffer, get_udp_send_buffer,
    };

    use super::{
        CONTROL_RECV_BUFFER, CONTROL_SEND_BUFFER, ChannelKind, MIN_EFFECTIVE_BUFFER,
        ProgressWindow, REFRESH_BYTES_THRESHOLD, SocketBudget, adaptive_lowat, effective_cap,
        effective_recv_cap, exceeds_hysteresis, initial_lowat, lane_caps, lane_lowat_range,
        rebalance, request_for, rx_target, tx_target,
    };

    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let addr = listener.local_addr().expect("listener addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (server, client)
    }

    fn loopback_pair_with_rtt() -> (TcpStream, TcpStream) {
        let (mut server, mut client) = loopback_pair();
        server.write_all(b"a").expect("prime server write");
        let mut byte = [0u8; 1];
        client.read_exact(&mut byte).expect("prime client read");
        client.write_all(b"b").expect("prime client write");
        server.read_exact(&mut byte).expect("prime server read");
        (server, client)
    }

    fn read_sysctl(name: &str) -> usize {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(212_992)
    }

    #[test]
    fn request_for_halves_effective_budget() {
        assert_eq!(request_for(192 * 1024, MIN_EFFECTIVE_BUFFER), 96 * 1024);
        assert_eq!(request_for(0, MIN_EFFECTIVE_BUFFER), 4 * 1024);
        assert_eq!(request_for(0, super::LOW_RTT_RECV_FLOOR), 512 * 1024);
    }

    #[test]
    fn low_rtt_detection_uses_minimum_rtt_with_threshold() {
        use super::is_low_rtt;
        assert!(!is_low_rtt(0, 0));
        assert!(is_low_rtt(40, 0));
        assert!(is_low_rtt(30_000, 4_999));
        assert!(!is_low_rtt(30_000, 5_001));
        assert!(!is_low_rtt(30_000, 0));
    }

    #[test]
    fn effective_cap_clamps_to_hard_min_and_lane_max() {
        assert_eq!(effective_cap(1, 64 * 1024), MIN_EFFECTIVE_BUFFER);
        assert_eq!(effective_cap(u64::MAX, 64 * 1024), 64 * 1024);
        assert_eq!(effective_cap(0, 4 * 1024), MIN_EFFECTIVE_BUFFER);
        assert_eq!(effective_cap(0, 64 * 1024), 64 * 1024);
        assert_eq!(effective_cap(32 * 1024, 64 * 1024), 32 * 1024);
    }

    #[test]
    fn lane_caps_keep_control_independent_and_split_heavy_budget() {
        let (recv, send) = lane_caps(
            ChannelKind::Control,
            false,
            99,
            12 * 1024 * 1024,
            1536 * 1024,
            1024 * 1024,
        );
        assert_eq!((recv, send), (CONTROL_RECV_BUFFER, CONTROL_SEND_BUFFER));

        let (recv, send) = lane_caps(
            ChannelKind::Bulk,
            false,
            2,
            12 * 1024 * 1024,
            1536 * 1024,
            1024 * 1024,
        );
        assert_eq!((recv, send), (6 * 1024 * 1024, 768 * 1024));

        let (recv, send) = lane_caps(
            ChannelKind::Direct,
            true,
            2,
            64 * 1024,
            32 * 1024,
            64 * 1024,
        );
        assert_eq!((recv, send), (64 * 1024, 16 * 1024));
    }

    #[test]
    fn hysteresis_applies_first_value_and_ignores_changes_up_to_17_percent() {
        assert!(exceeds_hysteresis(0, 1000));
        assert!(!exceeds_hysteresis(1000, 1169));
        assert!(!exceeds_hysteresis(1000, 1170));
        assert!(exceeds_hysteresis(1000, 1171));
        assert!(!exceeds_hysteresis(1000, 830));
        assert!(exceeds_hysteresis(1000, 829));
    }

    #[test]
    fn throughput_targets_are_direction_separate_with_fallbacks() {
        let info = TcpInfoSnapshot {
            delivery_rate: 1_000_000,
            bytes_acked: 5_000_000,
            min_rtt_us: 80_000,
            rtt_us: 100_000,
            ..TcpInfoSnapshot::default()
        };
        let one_s = Duration::from_secs(1);
        let zero = Duration::ZERO;
        assert_eq!(rx_target(&info, 0, one_s), 0);
        assert_eq!(tx_target(&info, 4_000_000, 0, one_s), 0);
        assert_eq!(tx_target(&info, 4_000_000, 0, zero), 0);
        assert_eq!(tx_target(&info, 4_000_000, 1, one_s), 100_000);
        assert_eq!(tx_target(&info, 4_000_000, 2_000_000, one_s), 200_000);

        let rx_only = TcpInfoSnapshot {
            rtt_us: 20_000,
            delivery_rate: 9_000_000,
            ..TcpInfoSnapshot::default()
        };
        assert_eq!(rx_target(&rx_only, 400_000, one_s), 10_000);
        assert_eq!(rx_target(&rx_only, 400_000, Duration::from_secs(40)), 250);
        assert_eq!(rx_target(&TcpInfoSnapshot::default(), 400_000, one_s), 0);

        let observed_only = TcpInfoSnapshot {
            delivery_rate: 0,
            bytes_acked: 500_000,
            min_rtt_us: 0,
            rtt_us: 20_000,
            ..TcpInfoSnapshot::default()
        };
        assert_eq!(tx_target(&observed_only, 0, 1, one_s), 12_500);

        // The observed TX byte term alone must size the send target when
        // delivery_rate and bytes_acked delta are both zero.
        let observed_tx_only = TcpInfoSnapshot {
            delivery_rate: 0,
            bytes_acked: 0,
            min_rtt_us: 80_000,
            ..TcpInfoSnapshot::default()
        };
        assert_eq!(tx_target(&observed_tx_only, 0, 2_000_000, one_s), 200_000);

        let huge = TcpInfoSnapshot {
            delivery_rate: u64::MAX,
            bytes_acked: u64::MAX,
            min_rtt_us: u32::MAX,
            rtt_us: 0,
            ..TcpInfoSnapshot::default()
        };
        assert_eq!(
            tx_target(&huge, 0, 1, one_s),
            u64::MAX,
            "overflow must saturate without a panic"
        );
        assert_eq!(tx_target(&TcpInfoSnapshot::default(), 0, 1, one_s), 0);
    }

    #[test]
    fn lowat_ranges_clamp_adaptive_targets() {
        assert_eq!(
            lane_lowat_range(ChannelKind::Control),
            (16 * 1024, 32 * 1024)
        );
        assert_eq!(lane_lowat_range(ChannelKind::Bulk), (32 * 1024, 64 * 1024));
        assert_eq!(
            lane_lowat_range(ChannelKind::Direct),
            (32 * 1024, 64 * 1024)
        );
        for lane in [ChannelKind::Control, ChannelKind::Bulk, ChannelKind::Direct] {
            let (min, max) = lane_lowat_range(lane);
            assert!((min..=max).contains(&initial_lowat(lane)));
            assert_eq!(adaptive_lowat(0, lane), max);
            assert_eq!(adaptive_lowat(1, lane), min);
            assert_eq!(adaptive_lowat(u64::MAX, lane), max);
            assert!(adaptive_lowat(48 * 1024, lane) >= min);
        }
    }

    #[test]
    fn progress_window_triggers_at_threshold_and_excludes_idle_gap() {
        let mut window = ProgressWindow::new();
        assert_eq!(window.record(0), None);
        let base = std::time::Instant::now();
        assert_eq!(window.record_at(REFRESH_BYTES_THRESHOLD - 1, base), None);
        assert_eq!(
            window.record_at(1, base + Duration::from_secs(20)),
            Some((REFRESH_BYTES_THRESHOLD, Duration::from_secs(20)))
        );
        let start = base + Duration::from_secs(100);
        assert_eq!(window.record_at(REFRESH_BYTES_THRESHOLD / 2, start), None);
        assert_eq!(
            window.record_at(
                REFRESH_BYTES_THRESHOLD / 2,
                start + Duration::from_millis(100)
            ),
            Some((REFRESH_BYTES_THRESHOLD, Duration::from_millis(100)))
        );
        let mut single = ProgressWindow::new();
        assert_eq!(
            single.record_at(usize::MAX, base),
            Some((usize::MAX, Duration::ZERO))
        );
    }

    #[test]
    fn low_rtt_receive_floor_is_a_hard_floor() {
        assert_eq!(
            effective_recv_cap(1, 12 * 1024 * 1024, 1024 * 1024),
            1024 * 1024
        );
        assert_eq!(effective_recv_cap(0, 64 * 1024, 64 * 1024), 64 * 1024);
        assert_eq!(
            effective_recv_cap(4 * 1024 * 1024, 12 * 1024 * 1024, 1024 * 1024),
            4 * 1024 * 1024
        );
        assert_eq!(
            effective_recv_cap(1, 64 * 1024, MIN_EFFECTIVE_BUFFER),
            MIN_EFFECTIVE_BUFFER
        );
        assert_eq!(effective_recv_cap(1, 32 * 1024, 64 * 1024), 64 * 1024);
    }

    #[test]
    fn budget_splits_across_sockets_and_rebalances_on_drop() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let (s1, _p1) = loopback_pair();
        let (s2, _p2) = loopback_pair();

        let g1 = budget
            .register(s1.as_raw_fd(), ChannelKind::Bulk)
            .expect("register first");
        let recv1 = get_udp_recv_buffer(s1.as_raw_fd()).expect("read recv");
        let send1 = get_udp_send_buffer(s1.as_raw_fd()).expect("read send");
        assert!(
            (48 * 1024..=80 * 1024).contains(&recv1),
            "unexpected single-socket recv buffer: {recv1}"
        );
        assert!(
            (24 * 1024..=40 * 1024).contains(&send1),
            "unexpected single-socket send buffer: {send1}"
        );
        assert_eq!(
            get_tcp_notsent_lowat(s1.as_raw_fd()).expect("read lowat"),
            initial_lowat(ChannelKind::Bulk)
        );

        let g2 = budget
            .register(s2.as_raw_fd(), ChannelKind::Bulk)
            .expect("register second");
        let recv1_split = get_udp_recv_buffer(s1.as_raw_fd()).expect("read recv 1");
        let recv2_split = get_udp_recv_buffer(s2.as_raw_fd()).expect("read recv 2");
        let send1_split = get_udp_send_buffer(s1.as_raw_fd()).expect("read send 1");
        let send2_split = get_udp_send_buffer(s2.as_raw_fd()).expect("read send 2");
        assert!(recv1_split <= recv1, "split must shrink recv window");
        assert!(
            (24 * 1024..=40 * 1024).contains(&recv1_split),
            "unexpected split recv buffer: {recv1_split}"
        );
        assert!(
            recv1_split.abs_diff(recv2_split) <= 4096,
            "recv split must be balanced: {recv1_split} vs {recv2_split}"
        );
        assert!(
            (12 * 1024..=24 * 1024).contains(&send1_split),
            "unexpected split send buffer: {send1_split}"
        );
        assert!(
            send1_split.abs_diff(send2_split) <= 4096,
            "send split must be balanced: {send1_split} vs {send2_split}"
        );

        drop(g1);
        let recv2 = get_udp_recv_buffer(s2.as_raw_fd()).expect("read recv restored");
        let send2 = get_udp_send_buffer(s2.as_raw_fd()).expect("read send restored");
        assert!(
            recv2 >= recv1_split,
            "dropping one socket must restore the remaining budget"
        );
        assert!(
            send2 >= send1_split,
            "dropping one socket must restore the remaining budget"
        );
        drop(g2);
    }

    #[test]
    fn low_rtt_floor_raises_split_receive_window() {
        let budget = Arc::new(SocketBudget::with_budgets_and_floor(
            64 * 1024,
            32 * 1024,
            64 * 1024,
        ));
        let (s1, _p1) = loopback_pair_with_rtt();
        let (s2, _p2) = loopback_pair_with_rtt();
        let _g1 = budget
            .register(s1.as_raw_fd(), ChannelKind::Bulk)
            .expect("register first");
        let _g2 = budget
            .register(s2.as_raw_fd(), ChannelKind::Bulk)
            .expect("register second");
        let recv = get_udp_recv_buffer(s1.as_raw_fd()).expect("read recv");
        assert!(
            recv >= 48 * 1024,
            "low-RTT floor must raise split share above 32 KiB: {recv}"
        );
    }

    #[test]
    fn control_registration_applies_lowat_and_stays_out_of_heavy_pool() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let (heavy, _hp) = loopback_pair();
        let (control, _cp) = loopback_pair();
        let heavy_guard = budget
            .register(heavy.as_raw_fd(), ChannelKind::Bulk)
            .expect("register heavy");
        let heavy_recv = get_udp_recv_buffer(heavy.as_raw_fd()).expect("read heavy recv");
        assert_eq!(
            budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .heavy_count,
            1
        );
        let control_guard = budget
            .register(control.as_raw_fd(), ChannelKind::Control)
            .expect("register control");
        assert_eq!(
            budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .heavy_count,
            1,
            "Control must not join the heavy count"
        );
        assert_eq!(
            get_udp_recv_buffer(heavy.as_raw_fd()).expect("read heavy recv"),
            heavy_recv,
            "Control registration must not split the heavy pool"
        );
        let (min, max) = lane_lowat_range(ChannelKind::Control);
        let lowat = get_tcp_notsent_lowat(control.as_raw_fd()).expect("read control lowat");
        assert!(
            (min..=max).contains(&lowat),
            "Control lowat out of range: {lowat}"
        );
        let recv = get_udp_recv_buffer(control.as_raw_fd()).expect("read control recv");
        assert!(recv >= MIN_EFFECTIVE_BUFFER);
        drop(control_guard);
        assert_eq!(
            get_udp_recv_buffer(heavy.as_raw_fd()).expect("read heavy recv"),
            heavy_recv
        );
        drop(heavy_guard);
    }

    #[test]
    fn adaptive_registration_applies_lane_lowat_ranges() {
        let budget = Arc::new(SocketBudget::new());
        for (lane, expected) in [
            (ChannelKind::Control, (16 * 1024, 32 * 1024)),
            (ChannelKind::Bulk, (32 * 1024, 64 * 1024)),
            (ChannelKind::Direct, (32 * 1024, 64 * 1024)),
        ] {
            let (socket, _peer) = loopback_pair();
            let guard = budget.register(socket.as_raw_fd(), lane).expect("register");
            let lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
            assert!(
                (expected.0..=expected.1).contains(&lowat),
                "{lane:?} lowat out of range: {lowat}"
            );
            drop(guard);
        }
    }

    #[test]
    fn hysteresis_skips_small_cap_change_and_applies_large_change() {
        // Keep both steps below the default Linux rmem_max clamp (212,992 B)
        // so the assertion is independent of host sysctl settings.
        let budget = Arc::new(SocketBudget::with_budgets(32 * 1024, 32 * 1024));
        let (socket, _peer) = loopback_pair();
        let guard = budget
            .register(socket.as_raw_fd(), ChannelKind::Bulk)
            .expect("register");
        let initial_recv = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
        assert!(
            initial_recv.abs_diff(32 * 1024) <= 4096,
            "initial recv cap mismatch: {initial_recv}"
        );

        {
            let mut state = budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .sockets
                .get_mut(&guard.id)
                .expect("socket")
                .last_rx_target = 29_000;
            rebalance(&mut state);
        }
        assert_eq!(
            get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv"),
            initial_recv,
            "an 11.5 percent change must stay below the hysteresis threshold"
        );

        {
            let mut state = budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .sockets
                .get_mut(&guard.id)
                .expect("socket")
                .last_rx_target = 26_000;
            rebalance(&mut state);
        }
        let shrunk = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
        assert!(
            shrunk.abs_diff(26_000) <= 4096,
            "a 20.6 percent change must apply: {shrunk}"
        );
        drop(guard);
    }

    #[test]
    fn refresh_applies_rx_and_tx_targets_independently_and_drops_state() {
        let one_s = Duration::from_secs(1);
        for rx_only in [true, false] {
            let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 64 * 1024));
            let (socket, _peer) = loopback_pair_with_rtt();
            let guard = budget
                .register(socket.as_raw_fd(), ChannelKind::Bulk)
                .expect("register");
            let initial_recv = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
            let initial_send = get_udp_send_buffer(socket.as_raw_fd()).expect("read send");
            let before_lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
            assert_eq!(before_lowat, initial_lowat(ChannelKind::Bulk));

            if rx_only {
                guard.refresh(REFRESH_BYTES_THRESHOLD as u64, one_s, 0, Duration::ZERO);
            } else {
                guard.refresh(0, Duration::ZERO, REFRESH_BYTES_THRESHOLD as u64, one_s);
            }
            assert_eq!(guard.refresh_count(), 1);
            let info = beam_sys::get_tcp_info(socket.as_raw_fd()).expect("read tcp_info");
            let recv = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
            let send = get_udp_send_buffer(socket.as_raw_fd()).expect("read send");
            let lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
            if rx_only {
                let target = rx_target(&info, REFRESH_BYTES_THRESHOLD as u64, one_s);
                let expected_recv = effective_recv_cap(target, 64 * 1024, MIN_EFFECTIVE_BUFFER)
                    .min(read_sysctl("rmem_max") * 2);
                assert!(
                    recv.abs_diff(expected_recv) <= 8192,
                    "RX progress must size recv to {expected_recv}: {recv}"
                );
                assert_eq!(send, initial_send, "RX progress must not resize send cap");
                assert_eq!(lowat, before_lowat, "RX progress must not change lowat");
            } else {
                let target = tx_target(&info, 0, REFRESH_BYTES_THRESHOLD as u64, one_s);
                let expected_send =
                    effective_cap(target, 64 * 1024).min(read_sysctl("wmem_max") * 2);
                assert!(
                    send.abs_diff(expected_send) <= 8192,
                    "TX progress must size send to {expected_send}: {send}"
                );
                assert_eq!(recv, initial_recv, "TX progress must not resize recv cap");
                assert_eq!(
                    lowat,
                    adaptive_lowat(target, ChannelKind::Bulk),
                    "TX progress must size lowat from TX target"
                );
            }
            drop(guard);
            let state = budget
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(state.sockets.is_empty());
            assert_eq!(state.heavy_count, 0);
        }
    }

    #[test]
    fn repeated_register_and_drop_keeps_bounded_state() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let (socket, _peer) = loopback_pair();
        for _ in 0..32 {
            let guard = budget
                .register(socket.as_raw_fd(), ChannelKind::Bulk)
                .expect("register");
            assert_eq!(
                budget
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .sockets
                    .len(),
                1
            );
            drop(guard);
            assert!(
                budget
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .sockets
                    .is_empty()
            );
        }
    }

    #[test]
    fn invalid_descriptor_returns_no_guard() {
        let budget = Arc::new(SocketBudget::new());
        assert!(budget.register(-1, ChannelKind::Bulk).is_none());
    }

    #[test]
    fn fallback_lane_caps_apply_control_caps_without_tracking() {
        let (socket, _peer) = loopback_pair();
        super::apply_fallback_lane_caps(socket.as_raw_fd(), ChannelKind::Control);
        let recv = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
        let send = get_udp_send_buffer(socket.as_raw_fd()).expect("read send");
        let expected_recv = CONTROL_RECV_BUFFER.min(read_sysctl("rmem_max") * 2);
        let expected_send = CONTROL_SEND_BUFFER.min(read_sysctl("wmem_max") * 2);
        assert!(
            recv.abs_diff(expected_recv) <= 8192,
            "fallback Control recv mismatch: {recv} vs {expected_recv}"
        );
        assert!(
            send.abs_diff(expected_send) <= 8192,
            "fallback Control send mismatch: {send} vs {expected_send}"
        );
        let lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
        let (min, max) = lane_lowat_range(ChannelKind::Control);
        assert!(
            (min..=max).contains(&lowat),
            "fallback lowat out of range: {lowat}"
        );
    }
}
