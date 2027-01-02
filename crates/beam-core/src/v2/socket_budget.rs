//! Fixed shared outer-socket buffer budget for Beam v2 client connections.
//!
//! A phone uplink is commonly 10-25 Mbit/s with a 30-80 ms RTT. A fixed
//! per-socket `SO_SNDBUF` either throttles a single flow or lets several
//! concurrent flows queue several megabytes. This module splits one fixed
//! byte budget across the active heavy (`Bulk`/`Direct`) sockets and
//! rebalances when a socket opens or closes. The kernel doubles
//! `SO_SNDBUF`/`SO_RCVBUF` requests, so the stored budget is the effective
//! kernel buffer size. Low-RTT sockets (loopback/LAN) keep a per-socket
//! receive floor so disabling receive autotuning does not cap their
//! throughput.
//!
//! `TCP_INFO` is read once at registration to detect low-RTT sockets. Lane
//! caps and `TCP_NOTSENT_LOWAT` stay fixed for the socket lifetime; data-path
//! progress never changes them.

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::frame::ChannelKind;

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
/// Fixed `TCP_NOTSENT_LOWAT` for Control sockets.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CONTROL_LOWAT: u32 = 32 * 1024;
/// Fixed `TCP_NOTSENT_LOWAT` for every heavy (`Bulk`/`Direct`) socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
const HEAVY_LOWAT: u32 = 256 * 1024;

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
    last_applied_recv: usize,
    last_applied_send: usize,
    last_applied_lowat: u32,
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
        let low_rtt = match beam_sys::get_tcp_info(fd) {
            Ok(info) => is_low_rtt(info.rtt_us, info.min_rtt_us),
            Err(error) => {
                log_tcp_info_once(&error);
                false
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
                last_applied_recv: 0,
                last_applied_send: 0,
                last_applied_lowat: 0,
            },
        );
        rebalance(&mut state);
        Some(SocketBudgetGuard {
            budget: Arc::clone(self),
            id,
        })
    }
}

/// Fixed `TCP_NOTSENT_LOWAT` bounds for a lane.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn lane_lowat_range(lane: ChannelKind) -> (u32, u32) {
    let lowat = match lane {
        ChannelKind::Control => CONTROL_LOWAT,
        ChannelKind::Bulk | ChannelKind::Direct => HEAVY_LOWAT,
    };
    (lowat, lowat)
}

/// Fixed post-connect `TCP_NOTSENT_LOWAT` for a lane.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn initial_lowat(lane: ChannelKind) -> u32 {
    lane_lowat_range(lane).0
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
        tracing::debug!(%error, "failed to read TCP_INFO for v2 socket registration");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn log_lowat_option_error(error: &std::io::Error) {
    if !LOWAT_OPTION_WARNED.swap(true, Ordering::Relaxed) {
        tracing::debug!(%error, "failed to apply v2 TCP_NOTSENT_LOWAT");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_low_rtt(rtt_us: u32, min_rtt_us: u32) -> bool {
    let rtt = if min_rtt_us > 0 { min_rtt_us } else { rtt_us };
    rtt > 0 && rtt <= LOW_RTT_THRESHOLD_US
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
            let recv_floor = if low_rtt {
                low_rtt_recv_floor.max(MIN_EFFECTIVE_BUFFER)
            } else {
                MIN_EFFECTIVE_BUFFER
            };
            (
                share_recv.max(recv_floor),
                share_send.max(MIN_EFFECTIVE_BUFFER),
            )
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_socket_caps(
    socket: &mut BudgetedSocket,
    heavy_count: usize,
    recv_budget: usize,
    send_budget: usize,
    low_rtt_recv_floor: usize,
) {
    let (recv_cap, send_cap) = lane_caps(
        socket.lane,
        socket.low_rtt,
        heavy_count,
        recv_budget,
        send_budget,
        low_rtt_recv_floor,
    );
    let lowat_cap = initial_lowat(socket.lane);
    let raw = socket.fd.as_raw_fd();

    if socket.last_applied_recv != recv_cap {
        let request = request_for(recv_cap, MIN_EFFECTIVE_BUFFER);
        match beam_sys::set_socket_recv_buffer(raw, request) {
            Ok(()) => socket.last_applied_recv = recv_cap,
            Err(error) => {
                if !RECV_OPTION_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::debug!(%error, "failed to apply v2 SO_RCVBUF cap");
                }
            }
        }
    }
    if socket.last_applied_send != send_cap {
        let request = request_for(send_cap, MIN_EFFECTIVE_BUFFER);
        match beam_sys::set_socket_send_buffer(raw, request) {
            Ok(()) => socket.last_applied_send = send_cap,
            Err(error) => {
                if !SEND_OPTION_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::debug!(%error, "failed to apply v2 SO_SNDBUF cap");
                }
            }
        }
    }
    if socket.last_applied_lowat != lowat_cap {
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
    if let Err(error) = beam_sys::set_tcp_notsent_lowat(fd, initial_lowat(lane)) {
        log_lowat_option_error(&error);
    }
}

/// Rebalances the budget when the owning connection closes.
pub(crate) struct SocketBudgetGuard {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    budget: Arc<SocketBudget>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    id: u64,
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

    use beam_sys::{get_tcp_notsent_lowat, get_udp_recv_buffer, get_udp_send_buffer};

    use super::{
        CONTROL_LOWAT, CONTROL_RECV_BUFFER, CONTROL_SEND_BUFFER, ChannelKind, DEFAULT_RECV_BUDGET,
        DEFAULT_SEND_BUDGET, HEAVY_LOWAT, LOW_RTT_RECV_FLOOR, MIN_EFFECTIVE_BUFFER, SocketBudget,
        initial_lowat, lane_caps, lane_lowat_range, request_for,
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
    fn default_budgets_match_documented_literals() {
        assert_eq!(DEFAULT_RECV_BUDGET, 12 * 1024 * 1024);
        assert_eq!(DEFAULT_SEND_BUDGET, 1536 * 1024);
        assert_eq!(CONTROL_RECV_BUFFER, 1536 * 1024);
        assert_eq!(CONTROL_SEND_BUFFER, 128 * 1024);
        assert_eq!(CONTROL_LOWAT, 32 * 1024);
        assert_eq!(HEAVY_LOWAT, 256 * 1024);
        assert_eq!(LOW_RTT_RECV_FLOOR, 1024 * 1024);
        assert_eq!(MIN_EFFECTIVE_BUFFER, 8 * 1024);
        assert_eq!(
            lane_caps(
                ChannelKind::Control,
                true,
                64,
                DEFAULT_RECV_BUDGET,
                DEFAULT_SEND_BUDGET,
                LOW_RTT_RECV_FLOOR
            ),
            (1536 * 1024, 128 * 1024)
        );
        assert_eq!(
            lane_caps(
                ChannelKind::Bulk,
                false,
                1,
                DEFAULT_RECV_BUDGET,
                DEFAULT_SEND_BUDGET,
                LOW_RTT_RECV_FLOOR
            ),
            (12 * 1024 * 1024, 1536 * 1024)
        );
        assert_eq!(
            lane_caps(
                ChannelKind::Direct,
                false,
                4,
                DEFAULT_RECV_BUDGET,
                DEFAULT_SEND_BUDGET,
                LOW_RTT_RECV_FLOOR
            ),
            (3 * 1024 * 1024, 384 * 1024)
        );
        assert_eq!(
            lane_caps(
                ChannelKind::Direct,
                true,
                32,
                DEFAULT_RECV_BUDGET,
                DEFAULT_SEND_BUDGET,
                LOW_RTT_RECV_FLOOR
            ),
            (1024 * 1024, 48 * 1024)
        );
        let budget = SocketBudget::new();
        let state = budget
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(state.recv_budget, 12 * 1024 * 1024);
        assert_eq!(state.send_budget, 1536 * 1024);
        assert_eq!(state.low_rtt_recv_floor, 1024 * 1024);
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

        let (recv, send) = lane_caps(
            ChannelKind::Bulk,
            false,
            usize::MAX,
            DEFAULT_RECV_BUDGET,
            DEFAULT_SEND_BUDGET,
            1024 * 1024,
        );
        assert_eq!((recv, send), (MIN_EFFECTIVE_BUFFER, MIN_EFFECTIVE_BUFFER));
    }

    #[test]
    fn lane_lowat_is_fixed_per_lane() {
        assert_eq!(CONTROL_LOWAT, 32 * 1024);
        assert_eq!(HEAVY_LOWAT, 256 * 1024);
        assert_eq!(
            lane_lowat_range(ChannelKind::Control),
            (CONTROL_LOWAT, CONTROL_LOWAT)
        );
        assert_eq!(
            lane_lowat_range(ChannelKind::Bulk),
            (HEAVY_LOWAT, HEAVY_LOWAT)
        );
        assert_eq!(
            lane_lowat_range(ChannelKind::Direct),
            (HEAVY_LOWAT, HEAVY_LOWAT)
        );
        assert_eq!(initial_lowat(ChannelKind::Control), 32 * 1024);
        assert_eq!(initial_lowat(ChannelKind::Bulk), 256 * 1024);
        assert_eq!(initial_lowat(ChannelKind::Direct), 256 * 1024);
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
    fn control_registration_applies_fixed_caps_and_stays_out_of_heavy_pool() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let (heavy, _hp) = loopback_pair();
        let (control, _cp) = loopback_pair();
        let heavy_guard = budget
            .register(heavy.as_raw_fd(), ChannelKind::Bulk)
            .expect("register heavy");
        let heavy_recv = get_udp_recv_buffer(heavy.as_raw_fd()).expect("read heavy recv");
        let heavy_send = get_udp_send_buffer(heavy.as_raw_fd()).expect("read heavy send");
        let heavy_lowat = get_tcp_notsent_lowat(heavy.as_raw_fd()).expect("read heavy lowat");
        assert_eq!(heavy_lowat, initial_lowat(ChannelKind::Bulk));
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
        assert_eq!(
            get_udp_send_buffer(heavy.as_raw_fd()).expect("read heavy send"),
            heavy_send,
            "Control registration must not split the heavy pool"
        );
        assert_eq!(
            get_tcp_notsent_lowat(heavy.as_raw_fd()).expect("read heavy lowat"),
            heavy_lowat
        );
        let lowat = get_tcp_notsent_lowat(control.as_raw_fd()).expect("read control lowat");
        assert_eq!(lowat, initial_lowat(ChannelKind::Control));
        let recv = get_udp_recv_buffer(control.as_raw_fd()).expect("read control recv");
        let send = get_udp_send_buffer(control.as_raw_fd()).expect("read control send");
        let expected_recv = CONTROL_RECV_BUFFER.min(read_sysctl("rmem_max") * 2);
        let expected_send = CONTROL_SEND_BUFFER.min(read_sysctl("wmem_max") * 2);
        assert!(
            recv.abs_diff(expected_recv) <= 8192,
            "Control recv mismatch: {recv} vs {expected_recv}"
        );
        assert!(
            send.abs_diff(expected_send) <= 8192,
            "Control send mismatch: {send} vs {expected_send}"
        );
        drop(control_guard);
        assert_eq!(
            get_udp_recv_buffer(heavy.as_raw_fd()).expect("read heavy recv"),
            heavy_recv
        );
        drop(heavy_guard);
    }

    #[test]
    fn registration_applies_fixed_lane_lowat() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        for (lane, expected) in [
            (ChannelKind::Control, CONTROL_LOWAT),
            (ChannelKind::Bulk, HEAVY_LOWAT),
            (ChannelKind::Direct, HEAVY_LOWAT),
        ] {
            let (socket, _peer) = loopback_pair();
            let guard = budget.register(socket.as_raw_fd(), lane).expect("register");
            let lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
            assert_eq!(lowat, expected, "{lane:?} lowat mismatch");
            drop(guard);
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
    fn fallback_lane_caps_apply_fixed_caps_without_tracking() {
        for (lane, expected_recv_cap, expected_send_cap) in [
            (
                ChannelKind::Control,
                CONTROL_RECV_BUFFER,
                CONTROL_SEND_BUFFER,
            ),
            (ChannelKind::Bulk, DEFAULT_RECV_BUDGET, DEFAULT_SEND_BUDGET),
            (
                ChannelKind::Direct,
                DEFAULT_RECV_BUDGET,
                DEFAULT_SEND_BUDGET,
            ),
        ] {
            let (socket, _peer) = loopback_pair();
            super::apply_fallback_lane_caps(socket.as_raw_fd(), lane);
            let recv = get_udp_recv_buffer(socket.as_raw_fd()).expect("read recv");
            let send = get_udp_send_buffer(socket.as_raw_fd()).expect("read send");
            let expected_recv = expected_recv_cap.min(read_sysctl("rmem_max") * 2);
            let expected_send = expected_send_cap.min(read_sysctl("wmem_max") * 2);
            assert!(
                recv.abs_diff(expected_recv) <= 8192,
                "{lane:?} fallback recv mismatch: {recv} vs {expected_recv}"
            );
            assert!(
                send.abs_diff(expected_send) <= 8192,
                "{lane:?} fallback send mismatch: {send} vs {expected_send}"
            );
            let lowat = get_tcp_notsent_lowat(socket.as_raw_fd()).expect("read lowat");
            assert_eq!(
                lowat,
                initial_lowat(lane),
                "{lane:?} fallback lowat mismatch"
            );
        }
    }
}
