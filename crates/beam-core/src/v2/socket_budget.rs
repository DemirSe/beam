//! Shared outer-socket buffer budget for Beam v2 client connections.
//!
//! A phone uplink is commonly 10-25 Mbit/s with a 30-80 ms RTT. A fixed
//! per-socket `SO_SNDBUF` either throttles a single flow or lets several
//! concurrent flows queue several megabytes. This module splits one byte
//! budget across the active heavy (`Bulk`/`Direct`) sockets and rebalances
//! when a socket opens or closes. The kernel doubles `SO_SNDBUF`/`SO_RCVBUF`
//! requests, so the stored budget is the effective kernel buffer size. Low-RTT
//! sockets (loopback/LAN) keep a per-socket receive floor so disabling receive
//! autotuning does not cap their throughput.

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

/// Shared receive and send budgets across heavy v2 client sockets.
pub(crate) struct SocketBudget {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    state: Mutex<BudgetState>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct BudgetedSocket {
    fd: OwnedFd,
    low_rtt: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct BudgetState {
    next_id: u64,
    sockets: HashMap<u64, BudgetedSocket>,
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
                recv_budget,
                send_budget,
                low_rtt_recv_floor,
            }),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn register(self: &Arc<Self>, fd: RawFd) -> Option<SocketBudgetGuard> {
        let held = beam_sys::try_clone_fd(fd).ok()?;
        let low_rtt = socket_is_low_rtt(fd);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state
            .sockets
            .insert(id, BudgetedSocket { fd: held, low_rtt });
        rebalance(&state);
        Some(SocketBudgetGuard {
            budget: Arc::clone(self),
            id,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static RECV_OPTION_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android"))]
static SEND_OPTION_WARNED: AtomicBool = AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn socket_is_low_rtt(fd: RawFd) -> bool {
    let Ok(info) = beam_sys::get_tcp_info(fd) else {
        return false;
    };
    is_low_rtt(info.rtt_us, info.min_rtt_us)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_low_rtt(rtt_us: u32, min_rtt_us: u32) -> bool {
    let rtt = if min_rtt_us > 0 { min_rtt_us } else { rtt_us };
    rtt > 0 && rtt <= LOW_RTT_THRESHOLD_US
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn rebalance(state: &BudgetState) {
    let count = state.sockets.len().max(1);
    let share = state.recv_budget / count;
    let send_request = request_for(state.send_budget / count, MIN_EFFECTIVE_BUFFER);
    for socket in state.sockets.values() {
        let raw = socket.fd.as_raw_fd();
        let floor = if socket.low_rtt {
            state.low_rtt_recv_floor
        } else {
            MIN_EFFECTIVE_BUFFER
        };
        let recv_request = request_for(share, floor);
        if let Err(error) = beam_sys::set_socket_recv_buffer(raw, recv_request)
            && !RECV_OPTION_WARNED.swap(true, Ordering::Relaxed)
        {
            tracing::debug!(%error, "failed to apply shared v2 SO_RCVBUF budget");
        }
        if let Err(error) = beam_sys::set_socket_send_buffer(raw, send_request)
            && !SEND_OPTION_WARNED.swap(true, Ordering::Relaxed)
        {
            tracing::debug!(%error, "failed to apply shared v2 SO_SNDBUF budget");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn request_for(effective: usize, minimum: usize) -> usize {
    // Linux doubles SO_SNDBUF/SO_RCVBUF, so halve the requested value.
    (effective.max(minimum) / 2).max(1)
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
            state.sockets.remove(&self.id);
            rebalance(&state);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    use beam_sys::{get_udp_recv_buffer, get_udp_send_buffer};

    use super::{SocketBudget, request_for};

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

    #[test]
    fn request_for_halves_effective_budget() {
        assert_eq!(
            request_for(192 * 1024, super::MIN_EFFECTIVE_BUFFER),
            96 * 1024
        );
        assert_eq!(request_for(0, super::MIN_EFFECTIVE_BUFFER), 4 * 1024);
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
    fn budget_splits_across_sockets_and_rebalances_on_drop() {
        let budget = Arc::new(SocketBudget::with_budgets(64 * 1024, 32 * 1024));
        let (s1, _p1) = loopback_pair();
        let (s2, _p2) = loopback_pair();

        let g1 = budget.register(s1.as_raw_fd()).expect("register first");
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

        let g2 = budget.register(s2.as_raw_fd()).expect("register second");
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
        let _g1 = budget.register(s1.as_raw_fd()).expect("register first");
        let _g2 = budget.register(s2.as_raw_fd()).expect("register second");
        let recv = get_udp_recv_buffer(s1.as_raw_fd()).expect("read recv");
        assert!(
            recv >= 48 * 1024,
            "low-RTT floor must raise split share above 32 KiB: {recv}"
        );
    }

    #[test]
    fn invalid_descriptor_returns_no_guard() {
        let budget = Arc::new(SocketBudget::new());
        assert!(budget.register(-1).is_none());
    }
}
