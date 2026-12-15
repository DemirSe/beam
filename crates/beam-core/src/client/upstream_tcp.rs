//! Upstream TCP socket tuning for established client candidates.
//!
//! Options are applied after `connect` succeeds and before any TLS/VLESS bytes
//! flow. Every option is best-effort: a failed or unsupported socket option is
//! logged at `debug!` and never fails the dial.
//!
//! The BBR congestion-control probe runs at most once per process and logs its
//! outcome exactly once at `info!`. A single `TCP_INFO` snapshot is sampled at
//! most once per process and only when debug logging is enabled.

#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::io;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::sync::OnceLock;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android"))]
use tracing::Level;

#[cfg(any(target_os = "linux", target_os = "android", test))]
use beam_sys::TcpInfoSnapshot;

use super::BeamClientConfig;

/// Default upstream `TCP_USER_TIMEOUT`, matching historical behavior.
pub(crate) const DEFAULT_UPSTREAM_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);

/// Options applied to every established upstream TCP candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UpstreamTcpOptions {
    /// `TCP_USER_TIMEOUT` expressed in milliseconds.
    pub(crate) user_timeout: Duration,
    /// Optional `TCP_NOTSENT_LOWAT` cap in bytes.
    pub(crate) notsent_lowat: Option<u32>,
    /// Optional `SO_MAX_PACING_RATE` ceiling in bits per second.
    pub(crate) max_pacing_rate_bps: Option<u32>,
}

impl UpstreamTcpOptions {
    pub(crate) fn from_config(config: &BeamClientConfig) -> Self {
        Self {
            user_timeout: config.upstream_tcp_user_timeout,
            notsent_lowat: config.upstream_tcp_notsent_lowat,
            max_pacing_rate_bps: config.upstream_tcp_max_pacing_rate_bps,
        }
    }
}

impl Default for UpstreamTcpOptions {
    fn default() -> Self {
        Self {
            user_timeout: DEFAULT_UPSTREAM_TCP_USER_TIMEOUT,
            notsent_lowat: None,
            max_pacing_rate_bps: None,
        }
    }
}

/// Outcome of the once-per-process congestion-control probe.
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CongestionProbeOutcome {
    /// The socket already used BBR; the probe did not change it.
    AlreadyBbr,
    /// BBR was selected and the readback confirmed it.
    Enabled,
    /// The kernel rejected the probe (or the readback failed).
    Unavailable {
        /// Kernel errno, when the failure carried one.
        errno: Option<i32>,
    },
    /// `TCP_CONGESTION` accepted the write but read back a different name.
    ReadbackMismatch {
        /// Algorithm name the kernel reported after the write.
        current: String,
    },
}

/// Applies post-connect upstream TCP tuning to `fd` on Linux and Android.
///
/// Every option failure is logged at `debug!` and never aborts the dial.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn apply_post_connect_tuning(fd: std::os::fd::RawFd, options: &UpstreamTcpOptions) {
    if let Err(error) = beam_sys::set_tcp_user_timeout(fd, options.user_timeout) {
        tracing::debug!(
            error = %error,
            timeout = ?options.user_timeout,
            "failed to set upstream TCP_USER_TIMEOUT"
        );
    }
    apply_notsent_lowat(fd, options.notsent_lowat);
    apply_bbr_probe(fd);
    apply_max_pacing_rate(fd, options.max_pacing_rate_bps);
    maybe_log_tcp_info_snapshot(fd);
}

/// Applies the Windows subset of upstream TCP tuning to `fd`.
///
/// `TCP_NOTSENT_LOWAT`, congestion-control, pacing, and `TCP_INFO` helpers are
/// Linux/Android only; Windows keeps `TCP_USER_TIMEOUT` and ignores the gated
/// options without issuing a WinSock call for them.
#[cfg(target_os = "windows")]
pub(crate) fn apply_post_connect_tuning(
    fd: std::os::windows::io::RawSocket,
    options: &UpstreamTcpOptions,
) {
    if let Err(error) = beam_sys::set_tcp_user_timeout(fd, options.user_timeout) {
        tracing::debug!(
            error = %error,
            timeout = ?options.user_timeout,
            "failed to set upstream TCP_USER_TIMEOUT"
        );
    }
    if options.notsent_lowat.is_some() || options.max_pacing_rate_bps.is_some() {
        tracing::debug!(
            notsent_lowat = ?options.notsent_lowat,
            max_pacing_rate_bps = ?options.max_pacing_rate_bps,
            "upstream TCP lowat/pacing tuning is only supported on Linux and Android"
        );
    }
}

/// Fallback for unsupported platforms: does nothing.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
pub(crate) fn apply_post_connect_tuning(_fd: std::os::fd::RawFd, _options: &UpstreamTcpOptions) {}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_notsent_lowat(fd: std::os::fd::RawFd, requested: Option<u32>) {
    let Some(bytes) = requested else {
        return;
    };
    if let Err(error) = beam_sys::set_tcp_notsent_lowat(fd, bytes) {
        log_lowat_diagnostic_once(|| {
            tracing::debug!(
                error = %error,
                bytes,
                "failed to set upstream TCP_NOTSENT_LOWAT"
            );
        });
        return;
    }
    match beam_sys::get_tcp_notsent_lowat(fd) {
        Ok(observed) if observed == bytes => {}
        Ok(observed) => log_lowat_diagnostic_once(|| {
            tracing::debug!(
                requested = bytes,
                observed,
                "upstream TCP_NOTSENT_LOWAT readback mismatch"
            );
        }),
        Err(error) => log_lowat_diagnostic_once(|| {
            tracing::debug!(
                error = %error,
                requested = bytes,
                "failed to read back upstream TCP_NOTSENT_LOWAT"
            );
        }),
    }
}

/// Guards the once-per-process `TCP_NOTSENT_LOWAT` diagnostic log so a kernel
/// that denies or clamps the option does not log on every dial.
#[cfg(any(target_os = "linux", target_os = "android"))]
static NOTSENT_LOWAT_DIAGNOSTIC_LOGGED: AtomicBool = AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_lowat_diagnostic_once(log: impl FnOnce()) {
    log_lowat_diagnostic_once_with(&NOTSENT_LOWAT_DIAGNOSTIC_LOGGED, log);
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn log_lowat_diagnostic_once_with(slot: &AtomicBool, log: impl FnOnce()) -> bool {
    if slot
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        log();
        true
    } else {
        false
    }
}

/// Once-per-process BBR probe cache.
#[cfg(any(target_os = "linux", target_os = "android"))]
static BBR_PROBE: OnceLock<CongestionProbeOutcome> = OnceLock::new();

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_bbr_probe(fd: std::os::fd::RawFd) {
    apply_bbr_probe_with(
        &BBR_PROBE,
        || beam_sys::get_tcp_congestion(fd),
        |name| beam_sys::set_tcp_congestion(fd, name),
        log_bbr_probe_outcome,
    );
}

/// Runs the probe at most once per `cache`, logs its outcome once, and applies
/// the confirmed cached choice to later sockets.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn apply_bbr_probe_with<G, S, L>(cache: &OnceLock<CongestionProbeOutcome>, get: G, set: S, log: L)
where
    G: FnMut() -> io::Result<String>,
    S: Fn(&str) -> io::Result<()>,
    L: FnOnce(&CongestionProbeOutcome),
{
    let (outcome, probed_here) = probe_bbr_cache_with(cache, get, &set, log);
    if !probed_here {
        apply_cached_congestion_control(&outcome, set);
    }
}

/// Runs the probe at most once per `cache` and logs its outcome once.
///
/// Returns the cached outcome and whether this call populated the cache. The
/// injectable closures make every outcome deterministic in tests.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn probe_bbr_cache_with<G, S, L>(
    cache: &OnceLock<CongestionProbeOutcome>,
    get: G,
    set: S,
    log: L,
) -> (CongestionProbeOutcome, bool)
where
    G: FnMut() -> io::Result<String>,
    S: Fn(&str) -> io::Result<()>,
    L: FnOnce(&CongestionProbeOutcome),
{
    let mut probed_here = false;
    let outcome = cache.get_or_init(|| {
        probed_here = true;
        let outcome = run_congestion_probe(get, &set);
        log(&outcome);
        outcome
    });
    (outcome.clone(), probed_here)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn run_congestion_probe<G, S>(mut get: G, set: &S) -> CongestionProbeOutcome
where
    G: FnMut() -> io::Result<String>,
    S: Fn(&str) -> io::Result<()>,
{
    if matches!(get(), Ok(current) if current == "bbr") {
        return CongestionProbeOutcome::AlreadyBbr;
    }
    if let Err(error) = set("bbr") {
        return CongestionProbeOutcome::Unavailable {
            errno: error.raw_os_error(),
        };
    }
    match get() {
        Ok(current) if current == "bbr" => CongestionProbeOutcome::Enabled,
        Ok(current) => CongestionProbeOutcome::ReadbackMismatch { current },
        Err(error) => CongestionProbeOutcome::Unavailable {
            errno: error.raw_os_error(),
        },
    }
}

/// Best-effort BBR application on later sockets after a successful probe.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn apply_cached_congestion_control<S>(outcome: &CongestionProbeOutcome, set: S)
where
    S: Fn(&str) -> io::Result<()>,
{
    if !matches!(
        outcome,
        CongestionProbeOutcome::AlreadyBbr | CongestionProbeOutcome::Enabled
    ) {
        return;
    }
    if let Err(error) = set("bbr") {
        tracing::debug!(error = %error, "failed to set cached BBR congestion control");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_bbr_probe_outcome(outcome: &CongestionProbeOutcome) {
    let (label, errno, readback): (&'static str, Option<i32>, Option<&str>) = match outcome {
        CongestionProbeOutcome::AlreadyBbr => ("already_bbr", None, Some("bbr")),
        CongestionProbeOutcome::Enabled => ("enabled", None, Some("bbr")),
        CongestionProbeOutcome::Unavailable { errno } => ("unavailable", *errno, None),
        CongestionProbeOutcome::ReadbackMismatch { current } => {
            ("readback_mismatch", None, Some(current.as_str()))
        }
    };
    tracing::info!(
        outcome = label,
        errno = ?errno,
        readback = ?readback,
        "upstream TCP congestion control probe finished"
    );
}

/// Applies the optional `SO_MAX_PACING_RATE` ceiling in bytes per second.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_max_pacing_rate(fd: std::os::fd::RawFd, requested_bps: Option<u32>) {
    let Some(bps) = requested_bps else {
        return;
    };
    // `SO_MAX_PACING_RATE` takes bytes per second; the config field is bits
    // per second, so round down to whole bytes.
    let bytes_per_second = bps / 8;
    if bytes_per_second == 0 {
        tracing::debug!(
            bps,
            "upstream SO_MAX_PACING_RATE is below one byte per second; skipped"
        );
        return;
    }
    if let Err(error) = beam_sys::set_tcp_max_pacing_rate(fd, bytes_per_second) {
        tracing::debug!(
            error = %error,
            bps,
            bytes_per_second,
            "failed to set upstream SO_MAX_PACING_RATE"
        );
        return;
    }
    match beam_sys::get_tcp_max_pacing_rate(fd) {
        Ok(observed) => tracing::debug!(
            bps,
            requested_bytes_per_second = bytes_per_second,
            observed,
            "applied upstream SO_MAX_PACING_RATE"
        ),
        Err(error) => tracing::debug!(
            error = %error,
            bps,
            requested_bytes_per_second = bytes_per_second,
            "failed to read back upstream SO_MAX_PACING_RATE"
        ),
    }
}

/// Guards the one-shot `TCP_INFO` snapshot.
#[cfg(any(target_os = "linux", target_os = "android"))]
static TCP_INFO_SNAPSHOT_TAKEN: AtomicBool = AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn maybe_log_tcp_info_snapshot(fd: std::os::fd::RawFd) {
    log_tcp_info_snapshot_once_with(
        &TCP_INFO_SNAPSHOT_TAKEN,
        tracing::enabled!(Level::DEBUG),
        || beam_sys::get_tcp_info(fd),
        log_tcp_info_snapshot,
    );
}

/// Samples and logs at most one snapshot through `slot` when debug is enabled.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn log_tcp_info_snapshot_once_with(
    slot: &AtomicBool,
    debug_enabled: bool,
    sample: impl FnOnce() -> io::Result<TcpInfoSnapshot>,
    log: impl FnOnce(&TcpInfoSnapshot),
) {
    if !debug_enabled {
        return;
    }
    if slot
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    match sample() {
        Ok(snapshot) => log(&snapshot),
        Err(error) => {
            tracing::debug!(error = %error, "failed to sample upstream TCP_INFO snapshot");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn log_tcp_info_snapshot(info: &TcpInfoSnapshot) {
    tracing::debug!(
        returned_len = info.returned_len,
        complete = info.complete,
        state = info.state,
        rtt_us = info.rtt_us,
        min_rtt_us = info.min_rtt_us,
        snd_cwnd = info.snd_cwnd,
        snd_ssthresh = info.snd_ssthresh,
        notsent_bytes = info.notsent_bytes,
        snd_wnd = info.snd_wnd,
        unacked = info.unacked,
        retrans = info.retrans,
        total_retrans = info.total_retrans,
        delivery_rate = info.delivery_rate,
        pacing_rate = info.pacing_rate,
        max_pacing_rate = info.max_pacing_rate,
        rwnd_limited_us = info.rwnd_limited_us,
        sndbuf_limited_us = info.sndbuf_limited_us,
        "upstream TCP_INFO snapshot"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn default_options_match_desktop_defaults() {
        let options = UpstreamTcpOptions::default();
        assert_eq!(options.user_timeout, Duration::from_secs(30));
        assert_eq!(options.notsent_lowat, None);
        assert_eq!(options.max_pacing_rate_bps, None);
    }

    fn run_probe_scenario(
        gets: Vec<io::Result<&'static str>>,
        sets: Vec<io::Result<()>>,
        expected: CongestionProbeOutcome,
        expected_get_calls: usize,
        expected_set_calls: usize,
        cached_should_set: bool,
    ) {
        let cache = OnceLock::new();
        let get_queue = RefCell::new(std::collections::VecDeque::from(gets));
        let set_queue = RefCell::new(std::collections::VecDeque::from(sets));
        let get_calls = AtomicUsize::new(0);
        let set_calls = AtomicUsize::new(0);
        let log_calls = AtomicUsize::new(0);
        let logged = RefCell::new(Vec::new());

        // Several sockets share the cache: only the first call probes and logs.
        for attempt in 0..4 {
            let (outcome, probed_here) = probe_bbr_cache_with(
                &cache,
                || {
                    get_calls.fetch_add(1, Ordering::SeqCst);
                    let next = get_queue.borrow_mut().pop_front().expect("get mock queue");
                    next.map(str::to_owned)
                },
                |name| {
                    assert_eq!(name, "bbr");
                    set_calls.fetch_add(1, Ordering::SeqCst);
                    set_queue.borrow_mut().pop_front().expect("set mock queue")
                },
                |outcome| {
                    log_calls.fetch_add(1, Ordering::SeqCst);
                    logged.borrow_mut().push(outcome.clone());
                },
            );
            assert_eq!(outcome, expected, "attempt {attempt}");
            assert_eq!(probed_here, attempt == 0, "attempt {attempt}");
        }
        assert_eq!(get_calls.load(Ordering::SeqCst), expected_get_calls);
        assert_eq!(set_calls.load(Ordering::SeqCst), expected_set_calls);
        assert_eq!(log_calls.load(Ordering::SeqCst), 1);
        assert_eq!(logged.borrow().as_slice(), std::slice::from_ref(&expected));

        // A later socket applies cached BBR only when the probe confirmed it.
        let per_socket_sets = AtomicUsize::new(0);
        apply_cached_congestion_control(&expected, |name| {
            assert_eq!(name, "bbr");
            per_socket_sets.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::other("per-socket failure is logged, not fatal"))
        });
        assert_eq!(
            per_socket_sets.load(Ordering::SeqCst),
            usize::from(cached_should_set)
        );
    }

    #[test]
    fn bbr_probe_cache_probes_once_and_logs_once() {
        run_probe_scenario(
            vec![Ok("bbr")],
            vec![],
            CongestionProbeOutcome::AlreadyBbr,
            1,
            0,
            true,
        );
        run_probe_scenario(
            vec![Ok("cubic"), Ok("bbr")],
            vec![Ok(())],
            CongestionProbeOutcome::Enabled,
            2,
            1,
            true,
        );
        run_probe_scenario(
            vec![Ok("cubic")],
            vec![Err(io::Error::from_raw_os_error(2))],
            CongestionProbeOutcome::Unavailable { errno: Some(2) },
            1,
            1,
            false,
        );
        run_probe_scenario(
            vec![Ok("cubic")],
            vec![Err(io::Error::from_raw_os_error(1))],
            CongestionProbeOutcome::Unavailable { errno: Some(1) },
            1,
            1,
            false,
        );
        run_probe_scenario(
            vec![Ok("cubic"), Ok("cubic")],
            vec![Ok(())],
            CongestionProbeOutcome::ReadbackMismatch {
                current: "cubic".to_owned(),
            },
            2,
            1,
            false,
        );
    }

    #[test]
    fn bbr_cached_helper_applies_confirmed_choice_to_later_sockets() {
        fn run(
            gets: Vec<io::Result<&'static str>>,
            set_ok: bool,
            expected_get_calls: usize,
            expected_set_calls: usize,
        ) {
            let cache = OnceLock::new();
            let get_queue = RefCell::new(std::collections::VecDeque::from(gets));
            let get_calls = AtomicUsize::new(0);
            let set_calls = AtomicUsize::new(0);
            let log_calls = AtomicUsize::new(0);
            for _ in 0..3 {
                apply_bbr_probe_with(
                    &cache,
                    || {
                        get_calls.fetch_add(1, Ordering::SeqCst);
                        get_queue
                            .borrow_mut()
                            .pop_front()
                            .expect("later sockets must use the cache")
                            .map(str::to_owned)
                    },
                    |name| {
                        assert_eq!(name, "bbr");
                        set_calls.fetch_add(1, Ordering::SeqCst);
                        if set_ok {
                            Ok(())
                        } else {
                            Err(io::Error::from_raw_os_error(2))
                        }
                    },
                    |_| {
                        log_calls.fetch_add(1, Ordering::SeqCst);
                    },
                );
            }
            assert_eq!(get_calls.load(Ordering::SeqCst), expected_get_calls);
            assert_eq!(set_calls.load(Ordering::SeqCst), expected_set_calls);
            assert_eq!(log_calls.load(Ordering::SeqCst), 1);
        }

        // Already BBR: one probe read, later sockets apply the cached choice.
        run(vec![Ok("bbr")], true, 1, 2);
        // Cubic -> BBR switch: probe reads twice, later sockets only set.
        run(vec![Ok("cubic"), Ok("bbr")], true, 2, 3);
        // Unavailable: only the probe attempts a set, later sockets skip it.
        run(vec![Ok("cubic")], false, 1, 1);
    }

    #[test]
    fn notsent_lowat_diagnostic_logs_once() {
        let slot = AtomicBool::new(false);
        let logs = AtomicUsize::new(0);
        for _ in 0..8 {
            log_lowat_diagnostic_once_with(&slot, || {
                logs.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(logs.load(Ordering::SeqCst), 1);
        assert!(slot.load(Ordering::Acquire));

        let other = AtomicBool::new(false);
        let other_logs = AtomicUsize::new(0);
        assert!(log_lowat_diagnostic_once_with(&other, || {
            other_logs.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!log_lowat_diagnostic_once_with(&other, || {
            other_logs.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(other_logs.load(Ordering::SeqCst), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn upstream_options_apply_only_when_configured() {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let client = TcpStream::connect(listener.local_addr().expect("listener addr"))
            .expect("connect loopback");
        let _server = listener.accept().expect("accept loopback");
        let fd = client.as_raw_fd();

        let defaults = UpstreamTcpOptions::default();
        assert_eq!(defaults.user_timeout, Duration::from_secs(30));
        assert_eq!(defaults.notsent_lowat, None);
        assert_eq!(defaults.max_pacing_rate_bps, None);
        // A fresh loopback socket starts with lowat unset and pacing unlimited.
        assert_eq!(beam_sys::get_tcp_notsent_lowat(fd).expect("read lowat"), 0);
        assert_eq!(
            beam_sys::get_tcp_max_pacing_rate(fd).expect("read pacing"),
            u64::MAX
        );

        apply_post_connect_tuning(fd, &defaults);
        assert_eq!(
            beam_sys::get_tcp_user_timeout(fd).expect("read user timeout"),
            Duration::from_secs(30)
        );
        assert_eq!(beam_sys::get_tcp_notsent_lowat(fd).expect("read lowat"), 0);
        assert_eq!(
            beam_sys::get_tcp_max_pacing_rate(fd).expect("read pacing"),
            u64::MAX
        );

        let configured = UpstreamTcpOptions {
            user_timeout: Duration::from_secs(60),
            notsent_lowat: Some(64 * 1024),
            max_pacing_rate_bps: Some(20_000_000),
        };
        apply_post_connect_tuning(fd, &configured);
        assert_eq!(
            beam_sys::get_tcp_user_timeout(fd).expect("read user timeout"),
            Duration::from_secs(60)
        );
        assert_eq!(
            beam_sys::get_tcp_notsent_lowat(fd).expect("read lowat"),
            64 * 1024
        );
        assert_eq!(
            beam_sys::get_tcp_max_pacing_rate(fd).expect("read pacing"),
            20_000_000 / 8
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    struct DebugSubscriber;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl tracing::Subscriber for DebugSubscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::DEBUG
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn production_bbr_probe_uses_process_cache_and_tcp_info_uses_process_slot() {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let client =
            TcpStream::connect(listener.local_addr().expect("listener addr")).expect("connect");
        let _server = listener.accept().expect("accept loopback");
        let fd = client.as_raw_fd();

        apply_bbr_probe(fd);
        assert!(
            BBR_PROBE.get().is_some(),
            "production apply_bbr_probe must populate the process cache"
        );
        let cached = BBR_PROBE.get().expect("process cache populated");
        apply_bbr_probe(fd);
        assert!(
            std::ptr::eq(cached, BBR_PROBE.get().expect("process cache populated")),
            "later sockets must reuse the same process cache entry"
        );

        tracing::subscriber::with_default(DebugSubscriber, || {
            maybe_log_tcp_info_snapshot(fd);
        });
        assert!(
            TCP_INFO_SNAPSHOT_TAKEN.load(Ordering::Acquire),
            "debug-enabled production snapshot must consume the process slot"
        );
    }

    #[test]
    fn tcp_info_snapshot_is_logged_at_most_once() {
        let slot = AtomicBool::new(false);
        let samples = AtomicUsize::new(0);
        let logs = AtomicUsize::new(0);
        for _ in 0..32 {
            log_tcp_info_snapshot_once_with(
                &slot,
                true,
                || {
                    samples.fetch_add(1, Ordering::SeqCst);
                    Ok(TcpInfoSnapshot::default())
                },
                |_info| {
                    logs.fetch_add(1, Ordering::SeqCst);
                },
            );
        }
        assert_eq!(samples.load(Ordering::SeqCst), 1);
        assert_eq!(logs.load(Ordering::SeqCst), 1);
        assert!(slot.load(Ordering::Acquire));

        // Debug disabled: nothing is sampled and the slot stays free.
        let disabled_slot = AtomicBool::new(false);
        log_tcp_info_snapshot_once_with(
            &disabled_slot,
            false,
            || panic!("sample must not run when debug is disabled"),
            |_| panic!("log must not run when debug is disabled"),
        );
        assert!(!disabled_slot.load(Ordering::Acquire));

        // A failed sample still consumes the one-shot slot.
        let error_slot = AtomicBool::new(false);
        let error_samples = AtomicUsize::new(0);
        for _ in 0..8 {
            log_tcp_info_snapshot_once_with(
                &error_slot,
                true,
                || {
                    error_samples.fetch_add(1, Ordering::SeqCst);
                    Err(io::Error::other("TCP_INFO unavailable"))
                },
                |_| panic!("log must not run when sampling fails"),
            );
        }
        assert_eq!(error_samples.load(Ordering::SeqCst), 1);
        assert!(error_slot.load(Ordering::Acquire));
    }
}
