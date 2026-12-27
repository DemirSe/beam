//! Owner of the mobile `beam-tun` engine: runtime, channels, and telemetry.
//!
//! The engine runs on its own bounded multi-worker runtime (2 workers) for
//! the life of a `VpnService` session. State is derived from lock-free
//! telemetry on demand, so an idle tunnel holds no timer and no wakeup.

use std::cell::Cell;
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use beam_core::client::SocketProtector;
use beam_sys::LinuxTun;
use beam_tun::engine::run_tun_engine_with_telemetry_and_candidate_epoch_and_transport;
use beam_tun::{EngineTelemetry, ProxyTcpStack, TunTransport, V2EngineConfig};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::watch;

use crate::config::{AndroidEngineConfig, ConfigError};
use crate::tun::AndroidTun;

/// No tunnel is running.
pub const STATE_DISCONNECTED: u8 = 0;
/// The VPN service is preparing the TUN session before the engine starts.
pub const STATE_CONNECTING: u8 = 1;
/// The engine is running and has not hit a recent dial-failure streak.
pub const STATE_CONNECTED: u8 = 2;
/// At least three consecutive upstream dials failed; cleared only by a fresh
/// dial success. A network reset preserves the streak, so a tunnel that was
/// degraded before the reset stays degraded until a fresh dial succeeds.
pub const STATE_DEGRADED: u8 = 3;
/// Shutdown is in progress.
pub const STATE_DISCONNECTING: u8 = 4;

/// Shutdown deadline before the runtime is dropped.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(2);
/// Consecutive dial failures that mark the link as degraded.
pub const DEGRADED_FAILURE_STREAK: u64 = 3;
/// Max age of a dial RTT reported to the UI.
const RTT_MAX_AGE: Duration = Duration::from_secs(30);

/// Minimum and maximum Tokio worker threads for the mobile engine runtime.
/// Idle workers park with zero periodic wakeups, and clamping to 2 workers
/// keeps active bursts from waking 4 big cores unnecessarily.
const MIN_WORKER_THREADS: usize = 2;
const MAX_WORKER_THREADS: usize = 2;

fn android_worker_threads_from(available: usize) -> usize {
    available.clamp(MIN_WORKER_THREADS, MAX_WORKER_THREADS)
}

fn android_worker_threads() -> usize {
    android_worker_threads_from(
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(MIN_WORKER_THREADS),
    )
}

/// Callback invoked on every state change with a code and a short label.
///
/// Invoked after the lifecycle lock is released but while holding the
/// callback-dispatch lock, so transitions and callback delivery stay
/// strictly ordered without blocking lifecycle polls behind a slow callback;
/// callbacks must not synchronously re-enter [`AndroidEngine`].
pub type StateCallback = Arc<dyn Fn(u8, &str) + Send + Sync>;

/// Short label for a state code, safe to show in a notification.
pub const fn state_label(state: u8) -> &'static str {
    match state {
        STATE_CONNECTING => "connecting",
        STATE_CONNECTED => "connected",
        STATE_DEGRADED => "degraded",
        STATE_DISCONNECTING => "disconnecting",
        _ => "disconnected",
    }
}

/// Values needed to start one engine instance.
pub struct AndroidEngineStart {
    /// TUN device for this session. Ownership transfers here, so a rejected
    /// start drops the device and closes its descriptor.
    pub tun: LinuxTun,
    /// JSON-derived configuration of this session.
    pub config: AndroidEngineConfig,
    /// `VpnService.protect(fd)` hook for upstream and local-DNS sockets.
    pub socket_protector: Option<SocketProtector>,
    /// Optional state-transition callback.
    pub on_state: Option<StateCallback>,
}

/// Reasons the engine could not start.
#[derive(Debug, thiserror::Error)]
pub enum AndroidEngineError {
    /// The detached TUN descriptor or the TUN setup failed.
    #[error("TUN setup failed: {0}")]
    Tun(#[from] io::Error),
    /// The configuration was rejected before any socket opened.
    #[error("engine configuration rejected: {0}")]
    Config(#[from] ConfigError),
    /// The Tokio runtime could not start.
    #[error("runtime start failed: {0}")]
    Runtime(io::Error),
}

/// Counter tuple that the last rendered telemetry JSON was built from.
///
/// An unchanged poll reuses the cached string instead of formatting again,
/// so the steady-state dashboard poll avoids re-rendering the JSON.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct TelemetryFingerprint {
    flows: u64,
    sessions: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    dial_failures: u64,
    drops: u64,
    last_rtt_ms: Option<u64>,
    state: u8,
    consecutive_dial_failures: u64,
    tcp_limit_drops: u64,
    dial_throttled_drops: u64,
    tun_tx_full_drops: u64,
    udp_drops: u64,
    pool_hits: u64,
    pool_misses: u64,
    warm_attempted: u64,
    warm_spawned: u64,
    warm_consumed: u64,
    warm_wasted: u64,
    pool_late_failures: u64,
}

/// Synchronized lifecycle state of an [`AndroidEngine`].
///
/// Serializing state transitions together with callback dispatch guarantees
/// that `stop()` or an unexpected task exit can never race with
/// [`AndroidEngine::refresh_state`] to clobber `STATE_DISCONNECTED` or deliver
/// callbacks out of order. Never held across a callback or across
/// `runtime.shutdown_timeout()`.
struct LifecycleState {
    state: u8,
    stopped: bool,
    exited: bool,
}

/// A running mobile tunnel: runtime, control channels, and live telemetry.
pub struct AndroidEngine {
    runtime: Mutex<Option<Runtime>>,
    shutdown_tx: watch::Sender<bool>,
    /// Path epoch: bumped only on a real physical network change. The
    /// engine resets TCP flows, XUDP sessions, the DNS cache, and the
    /// REALITY pool, then allows one gated warm refill.
    path_epoch_tx: watch::Sender<u64>,
    /// Candidate epoch: bumped only when the server dial candidates were
    /// re-resolved (e.g. after a handover). The engine swaps
    /// `exclude_ips` and future dial candidates and resets nothing.
    candidate_epoch_tx: watch::Sender<u64>,
    /// Whole Happy Eyeballs candidate snapshot (primary first), replaced
    /// wholesale under one lock on every network-change re-resolution, so
    /// readers never see a torn primary/extras pair.
    server_candidates_override: Arc<RwLock<Vec<SocketAddr>>>,
    /// Shared v2 candidate list when the v2 transport is active, updated on
    /// network-change and candidate-only re-resolution.
    v2_config: Option<Arc<V2EngineConfig>>,
    /// Configured upstream port from the selected transport's candidates.
    server_port: u16,
    telemetry: Arc<EngineTelemetry>,
    telemetry_cache: Mutex<(Option<TelemetryFingerprint>, String)>,
    lifecycle: Arc<Mutex<LifecycleState>>,
    /// Serializes callback delivery. Always taken before `lifecycle`, and
    /// held across the (lock-free) callback invocation, so publishes stay
    /// ordered while `refresh_state` polls can skip it when unchanged.
    callback_dispatch: Arc<Mutex<()>>,
    on_state: Option<StateCallback>,
}

/// Locks a mutex, recovering the guard if a panic poisoned it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A state transition ready to deliver to the callback.
struct PendingCallback {
    state: u8,
    detail: &'static str,
}

/// Records `state` in the lifecycle state, returning the callback to fire
/// unless the state is unchanged. Caller holds the lifecycle lock.
fn take_transition(
    lifecycle: &mut LifecycleState,
    state: u8,
    detail: &'static str,
) -> Option<PendingCallback> {
    if lifecycle.state == state {
        return None;
    }
    lifecycle.state = state;
    Some(PendingCallback { state, detail })
}

/// Runs `transition` under the dispatch and lifecycle locks, then invokes the
/// callback after dropping the lifecycle lock.
///
/// The dispatch lock is taken first and held across the callback, so
/// concurrent publishers can neither overtake an in-flight callback nor
/// deliver theirs out of order, while readers that only need the current
/// state never wait on it. Returns the resulting state.
fn dispatch_publish(
    dispatch: &Mutex<()>,
    lifecycle: &Mutex<LifecycleState>,
    on_state: Option<&StateCallback>,
    transition: impl FnOnce(&mut LifecycleState) -> Option<PendingCallback>,
) -> u8 {
    let _dispatch_guard = lock(dispatch);
    let mut guard = lock(lifecycle);
    let pending = transition(&mut guard);
    let state = guard.state;
    drop(guard);
    if let Some(pending) = pending
        && let Some(callback) = on_state
    {
        callback(pending.state, pending.detail);
    }
    state
}

/// Spawns the engine task and publishes `STATE_DISCONNECTED` when it ends.
///
/// `task` resolves to the detail string for the disconnect callback. The
/// watcher task awaits the engine task's `JoinHandle`, so a panicked engine
/// task also marks the engine exited instead of reporting CONNECTED forever.
fn spawn_engine_task<Fut>(
    runtime: &Runtime,
    lifecycle: Arc<Mutex<LifecycleState>>,
    callback_dispatch: Arc<Mutex<()>>,
    on_state: Option<StateCallback>,
    task: Fut,
) where
    Fut: Future<Output = &'static str> + Send + 'static,
{
    let handle = runtime.spawn(task);
    runtime.spawn(async move {
        let detail = match handle.await {
            Ok(detail) => detail,
            Err(err) if err.is_panic() => {
                tracing::error!("beam-tun engine task panicked");
                "engine panic"
            }
            // Cancelled (runtime teardown); `stop()` publishes the final
            // state itself, so this detail is only a fallback.
            Err(_) => "engine error",
        };
        dispatch_publish(&callback_dispatch, &lifecycle, on_state.as_ref(), |guard| {
            guard.exited = true;
            if guard.stopped {
                None
            } else {
                take_transition(guard, STATE_DISCONNECTED, detail)
            }
        });
    });
}

impl AndroidEngine {
    /// Takes the TUN device and starts the engine on a bounded multi-worker runtime.
    pub fn start(start: AndroidEngineStart) -> Result<Self, AndroidEngineError> {
        let AndroidEngineStart {
            tun,
            config,
            socket_protector,
            on_state,
        } = start;

        // Validate and build engine configuration before spawning the Tokio
        // runtime so invalid configs close `tun` without creating worker threads.
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (path_epoch_tx, path_epoch_rx) = watch::channel(0_u64);
        let (candidate_epoch_tx, candidate_epoch_rx) = watch::channel(0_u64);
        let crate::config::AndroidEngineParts {
            config: mut engine_config,
            transport,
        } = config.build_engine_parts(socket_protector, Some(path_epoch_rx))?;
        let server_candidates = transport.server_candidates(&engine_config.client);
        let Some(&first_candidate) = server_candidates.first() else {
            return Err(ConfigError::Unresolved.into());
        };
        let server_port = first_candidate.port();
        let server_candidates_override = Arc::new(RwLock::new(server_candidates));
        engine_config.client.server_candidates_override =
            Some(Arc::clone(&server_candidates_override));
        let v2_config = match &transport {
            TunTransport::V1 => None,
            TunTransport::V2(config) => Some(Arc::clone(config)),
        };
        let telemetry = Arc::new(if engine_config.dns.is_some() {
            EngineTelemetry::with_dns()
        } else {
            EngineTelemetry::new()
        });
        let stack = ProxyTcpStack::new(config.tcp_stack_config());

        let runtime = Builder::new_multi_thread()
            .worker_threads(android_worker_threads())
            .max_blocking_threads(4)
            .thread_name("beam-android")
            .enable_io()
            .enable_time()
            .build()
            .map_err(AndroidEngineError::Runtime)?;

        // `AsyncFd` registers with the current runtime, so the device must be
        // created inside the runtime context. The guard ends before the runtime
        // moves into `Self`.
        let enter = runtime.enter();
        let tun = AndroidTun::new(tun, config.mtu)?;
        drop(enter);

        let lifecycle = Arc::new(Mutex::new(LifecycleState {
            state: STATE_DISCONNECTED,
            stopped: false,
            exited: false,
        }));
        let callback_dispatch = Arc::new(Mutex::new(()));

        // Publish CONNECTED before spawning so an immediate task exit cannot
        // race ahead and then get overwritten by startup notification.
        dispatch_publish(&callback_dispatch, &lifecycle, on_state.as_ref(), |guard| {
            take_transition(guard, STATE_CONNECTED, "")
        });

        let task_telemetry = (*telemetry).clone();
        spawn_engine_task(
            &runtime,
            Arc::clone(&lifecycle),
            Arc::clone(&callback_dispatch),
            on_state.clone(),
            async move {
                match run_tun_engine_with_telemetry_and_candidate_epoch_and_transport(
                    tun,
                    stack,
                    engine_config,
                    transport,
                    shutdown_rx,
                    task_telemetry,
                    Some(candidate_epoch_rx),
                )
                .await
                {
                    Ok(()) => {
                        tracing::info!("beam-tun engine stopped");
                        "engine stopped"
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "beam-tun engine stopped with an error");
                        "engine error"
                    }
                }
            },
        );

        Ok(Self {
            runtime: Mutex::new(Some(runtime)),
            shutdown_tx,
            path_epoch_tx,
            candidate_epoch_tx,
            server_candidates_override,
            v2_config,
            server_port,
            telemetry,
            telemetry_cache: Mutex::new((None, String::new())),
            lifecycle,
            callback_dispatch,
            on_state,
        })
    }

    /// Updates whether the Android screen is interactive (screen on/off).
    /// When `false`, speculative REALITY pool pre-warming pauses while existing
    /// push/notification connections remain untouched.
    pub fn set_interactive(&self, interactive: bool) {
        self.telemetry.activity.set_interactive(interactive);
    }

    /// Updates whether Android battery-saver mode is active. While active,
    /// speculative REALITY pool pre-warming pauses; user dials are unaffected.
    pub fn set_battery_saver(&self, battery_saver: bool) {
        self.telemetry.activity.set_battery_saver(battery_saver);
    }

    /// Bumps the network-reset generation so the engine resets TCP flows,
    /// XUDP sessions, and the local DNS cache after a network switch.
    pub fn notify_network_change(&self) {
        self.notify_network_change_with_server_ip(None);
    }

    /// Port of the current primary candidate, from the configured transport.
    fn current_server_port(&self) -> u16 {
        self.server_candidates_override
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first()
            .map_or(self.server_port, SocketAddr::port)
    }

    /// Updates the upstream server IP (preserving the configured port) when a
    /// freshly resolved address is provided, then bumps the network-reset
    /// generation so active flows re-dial over the new network. Single-IP
    /// form of [`Self::notify_network_change_with_server_addrs`]; the new
    /// address becomes the first candidate and clears the extra candidates.
    pub fn notify_network_change_with_server_ip(&self, new_server_ip: Option<&str>) {
        // Same bound as the list and config paths, applied to the raw
        // string before trim/parse: the singular JNI entry must not
        // hand an unbounded string to either.
        let bounded = match new_server_ip {
            Some(raw) if raw.len() > crate::config::MAX_SERVER_IP_LIST_BYTES => {
                tracing::warn!("ignoring oversized server_ip update on network change");
                None
            }
            other => other,
        };
        let candidates = match bounded.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => match raw.parse::<IpAddr>() {
                Ok(ip) => {
                    let port = self.current_server_port();
                    vec![SocketAddr::new(ip, port)]
                }
                Err(_) => {
                    tracing::warn!("ignoring invalid server_ip update on network change");
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        self.notify_network_change_with_server_addrs(candidates);
    }

    /// Stores a deduped, capped candidate set as the override future
    /// dials race. Returns false (storing nothing) for an empty list.
    fn store_server_candidates(&self, candidates: Vec<SocketAddr>) -> bool {
        if candidates.is_empty() {
            return false;
        }
        // Deduplicate by `SocketAddr` preserving order *before* the
        // cap, so duplicates cannot consume cap slots and starve a
        // later distinct candidate (and the stored list stays bounded
        // at the cap regardless of the caller's input size).
        let mut deduped: Vec<SocketAddr> = Vec::with_capacity(
            candidates
                .len()
                .min(beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES),
        );
        for addr in candidates {
            if deduped.len() >= beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES {
                break;
            }
            if !deduped.contains(&addr) {
                deduped.push(addr);
            }
        }
        *self
            .server_candidates_override
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = deduped.clone();
        if let Some(v2) = self.v2_config.as_ref() {
            v2.update_server_candidates(deduped);
        }
        true
    }

    fn bump_path_epoch(&self) {
        self.path_epoch_tx.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
    }

    fn bump_candidate_epoch(&self) {
        self.candidate_epoch_tx.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
    }

    /// Updates the server candidates when a freshly resolved list is
    /// provided, then bumps the path epoch. An empty list only bumps the
    /// path epoch. The engine swaps the whole candidate set into
    /// `exclude_ips`, resets flows/pool/DNS, and races every candidate
    /// with Happy Eyeballs.
    pub fn notify_network_change_with_server_addrs(&self, candidates: Vec<SocketAddr>) {
        self.store_server_candidates(candidates);
        // Deliberately do NOT clear the consecutive dial-failure streak here
        // (or in the engine's network-reset handler): that handler clears
        // only the DialGate outage backoff and invalidates the REALITY pool,
        // so a fresh dial proceeds immediately as a probe while a tunnel
        // that was `STATE_DEGRADED` before the handover stays degraded until
        // that first fresh dial succeeds. Pooled successes do not clear the
        // streak, and the reset invalidates the pool first anyway.
        self.bump_path_epoch();
        self.refresh_state();
    }

    /// Candidate-only update: stores a freshly resolved candidate set and
    /// bumps only the candidate epoch. The engine swaps `exclude_ips` and
    /// future dial candidates; active TCP/UDP flows, the DNS cache, and
    /// the REALITY pool stay untouched (no second RST wave after a
    /// handover whose path reset already fired). An empty list stores
    /// and bumps nothing.
    pub fn update_server_candidates(&self, candidates: Vec<SocketAddr>) {
        if self.store_server_candidates(candidates) {
            self.bump_candidate_epoch();
        }
        self.refresh_state();
    }

    /// Parses a comma-separated candidate list (`2001:db8::1,203.0.113.7`):
    /// every address keeps the configured port, unparseable entries are
    /// skipped, and scanning stops at the candidate cap.
    fn parse_server_ip_list(&self, server_ips: Option<&str>) -> Vec<SocketAddr> {
        // Bound the scan: a list of only invalid entries never reaches the
        // candidate cap, so without this an arbitrarily long JNI string
        // would be split and parsed in full. An oversized list parses as
        // empty (path epoch still bumps for a network change; a
        // candidate-only update stores and bumps nothing).
        if server_ips.is_some_and(|s| s.len() > crate::config::MAX_SERVER_IP_LIST_BYTES) {
            tracing::warn!("ignoring oversized server_ip list on network change");
            return Vec::new();
        }
        match server_ips.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let port = self.current_server_port();
                // Stop after the cap of *unique* candidates: scanning a
                // hostile or buggy list must stay bounded, and duplicates
                // must not consume cap slots (the `_with_server_addrs`
                // dedup is the second line of defence).
                let mut parsed: Vec<SocketAddr> = Vec::new();
                for part in raw.split(',') {
                    if parsed.len() >= beam_core::happy_eyeballs::MAX_DIAL_CANDIDATES {
                        break;
                    }
                    if let Ok(ip) = part.trim().parse::<IpAddr>() {
                        let addr = SocketAddr::new(ip, port);
                        if !parsed.contains(&addr) {
                            parsed.push(addr);
                        }
                    }
                }
                if parsed.is_empty() {
                    tracing::warn!("ignoring invalid server_ip list on network change");
                }
                parsed
            }
            None => Vec::new(),
        }
    }

    /// Comma-separated-IP form of
    /// [`Self::notify_network_change_with_server_addrs`] for the JNI bridge.
    /// A list with no usable entry only bumps the path epoch.
    pub fn notify_network_change_with_server_ips(&self, server_ips: Option<&str>) {
        let candidates = self.parse_server_ip_list(server_ips);
        self.notify_network_change_with_server_addrs(candidates);
    }

    /// Candidate-only, comma-separated-IP form of
    /// [`Self::update_server_candidates`] for the JNI bridge
    /// (`nativeUpdateServerIps`): post-handover re-resolution updates dial
    /// candidates without a flow reset.
    pub fn update_server_ips(&self, server_ips: Option<&str>) {
        let candidates = self.parse_server_ip_list(server_ips);
        self.update_server_candidates(candidates);
    }

    /// Derives CONNECTED/DEGRADED from the consecutive dial-failure streak.
    fn derived_state(&self) -> u8 {
        if self.telemetry.activity.consecutive_failure_count() >= DEGRADED_FAILURE_STREAK {
            STATE_DEGRADED
        } else {
            STATE_CONNECTED
        }
    }

    /// Returns the current state code after re-deriving it from telemetry.
    ///
    /// A running engine is [`STATE_CONNECTED`] until a consecutive dial-failure
    /// streak marks it [`STATE_DEGRADED`], or the engine task exits and marks
    /// it [`STATE_DISCONNECTED`]. Once degraded, the engine stays degraded
    /// until a fresh upstream dial succeeds; a network reset preserves the
    /// streak (it clears only the dial-gate backoff and the pool).
    pub fn refresh_state(&self) -> u8 {
        // Fast path under the lifecycle lock only: a poll that finds the
        // derived state unchanged must not queue behind a slow callback
        // still in flight on another thread.
        {
            let guard = lock(&self.lifecycle);
            if guard.stopped || guard.exited {
                return guard.state;
            }
            if guard.state == self.derived_state() {
                return guard.state;
            }
        }
        dispatch_publish(
            &self.callback_dispatch,
            &self.lifecycle,
            self.on_state.as_ref(),
            |guard| {
                if guard.stopped || guard.exited {
                    return None;
                }
                let state = self.derived_state();
                take_transition(guard, state, state_label(state))
            },
        )
    }

    /// Serializes one telemetry snapshot for the UI.
    ///
    /// The payload holds counters only: no server address, UUID, key, or link.
    /// A value the engine cannot measure yet is JSON `null`, never a fake `0`.
    pub fn telemetry_json(&self) -> String {
        let drops = self.telemetry.drops.snapshot();
        // Every drop counter in `DropSnapshot` counts toward `drops` except
        // `reassembled`, which is a success count. Saturating adds keep a
        // (practically unreachable) overflow from panicking on this path.
        let udp_drops = drops
            .udp_mux_q
            .saturating_add(drops.udp_session_queue_full)
            .saturating_add(drops.udp_pending_full)
            .saturating_add(drops.udp_payload_invalid)
            .saturating_add(drops.udp_session_table_full)
            .saturating_add(drops.udp_dropped);
        let total_drops = drops
            .tun_tx_full
            .saturating_add(drops.ip_parse)
            .saturating_add(drops.fragment)
            .saturating_add(drops.reassembly_dropped)
            .saturating_add(drops.reassembly_timeout)
            .saturating_add(drops.reassembly_table_full)
            .saturating_add(drops.route)
            .saturating_add(drops.tcp_limit)
            .saturating_add(drops.dial_throttled)
            .saturating_add(drops.tcp_rx_overflow)
            .saturating_add(udp_drops);
        let activity = &self.telemetry.activity;
        // Warm-pool counters (all-zero when no pool is attached): consumed
        // counts only successful pooled VLESS opens; wasted is every spawned
        // stream that was parked but never consumed (TTL, peer-gone,
        // invalidated, or failed open), so `warm_wasted / warm_spawned` is
        // the true wasted-warm ratio.
        let warm = activity.warm_pool_stats().unwrap_or_default();
        let last_rtt_ms = activity.recent_rtt(RTT_MAX_AGE);
        let state = self.refresh_state();
        let fingerprint = TelemetryFingerprint {
            flows: activity.active_tcp_flows(),
            sessions: activity.active_udp_sessions(),
            bytes_tx: activity.bytes_tx(),
            bytes_rx: activity.bytes_rx(),
            dial_failures: activity.dial_failure_count(),
            drops: total_drops,
            last_rtt_ms,
            state,
            consecutive_dial_failures: activity.consecutive_failure_count(),
            tcp_limit_drops: drops.tcp_limit,
            dial_throttled_drops: drops.dial_throttled,
            tun_tx_full_drops: drops.tun_tx_full,
            udp_drops,
            pool_hits: activity.pool_hits(),
            pool_misses: activity.pool_misses(),
            warm_attempted: warm.warm_attempted,
            warm_spawned: warm.warm_spawned,
            warm_consumed: warm.warm_consumed,
            warm_wasted: warm.warm_wasted(),
            pool_late_failures: activity.pool_late_failures(),
        };
        let mut cache = self
            .telemetry_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.0 == Some(fingerprint) {
            return cache.1.clone();
        }
        let mut out = String::with_capacity(384);
        let _ = write!(
            out,
            "{{\"active_tcp_flows\":{},\"active_udp_sessions\":{},\"bytes_tx\":{},\"bytes_rx\":{},\"dial_failures\":{},\"drops\":{},\"last_rtt_ms\":",
            fingerprint.flows,
            fingerprint.sessions,
            fingerprint.bytes_tx,
            fingerprint.bytes_rx,
            fingerprint.dial_failures,
            fingerprint.drops,
        );
        match fingerprint.last_rtt_ms {
            Some(rtt) => {
                let _ = write!(out, "{rtt}");
            }
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"state\":{state},\"consecutive_dial_failures\":{},\"tcp_limit_drops\":{},\"dial_throttled_drops\":{},\"tun_tx_full_drops\":{},\"udp_drops\":{},\"pool_hits\":{},\"pool_misses\":{},\"warm_attempted\":{},\"warm_spawned\":{},\"warm_consumed\":{},\"warm_wasted\":{},\"pool_late_failures\":{}}}",
            fingerprint.consecutive_dial_failures,
            fingerprint.tcp_limit_drops,
            fingerprint.dial_throttled_drops,
            fingerprint.tun_tx_full_drops,
            fingerprint.udp_drops,
            fingerprint.pool_hits,
            fingerprint.pool_misses,
            fingerprint.warm_attempted,
            fingerprint.warm_spawned,
            fingerprint.warm_consumed,
            fingerprint.warm_wasted,
            fingerprint.pool_late_failures,
        );
        cache.0 = Some(fingerprint);
        cache.1 = out.clone();
        out
    }

    /// Stops the engine and waits at most [`SHUTDOWN_DEADLINE`] for teardown.
    pub fn stop(&self) {
        let already_stopped = Cell::new(false);
        dispatch_publish(
            &self.callback_dispatch,
            &self.lifecycle,
            self.on_state.as_ref(),
            |guard| {
                if guard.stopped {
                    already_stopped.set(true);
                    return None;
                }
                guard.stopped = true;
                if !guard.exited || guard.state != STATE_DISCONNECTED {
                    take_transition(guard, STATE_DISCONNECTING, state_label(STATE_DISCONNECTING))
                } else {
                    None
                }
            },
        );
        if already_stopped.get() {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        let runtime = match self.runtime.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(runtime) = runtime {
            runtime.shutdown_timeout(SHUTDOWN_DEADLINE);
        }
        // The spawned task's own stop line is lost when the deadline drops it,
        // so the stop is logged here where the caller always reaches it.
        tracing::info!("android engine stopped");
        dispatch_publish(
            &self.callback_dispatch,
            &self.lifecycle,
            self.on_state.as_ref(),
            |guard| take_transition(guard, STATE_DISCONNECTED, state_label(STATE_DISCONNECTED)),
        );
    }

    #[cfg(test)]
    fn current_state(&self) -> u8 {
        self.lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .state
    }
}

impl Drop for AndroidEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST_VLESS_URI;
    use beam_tun::{DialFailure, DialFailureKind, DialFailureStage};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    fn detached_socket() -> (LinuxTun, std::os::unix::net::UnixStream) {
        use std::os::fd::IntoRawFd;
        let (local, peer) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        let tun =
            LinuxTun::from_detached_fd(local.into_raw_fd(), "tun0").expect("detached descriptor");
        (tun, peer)
    }

    fn test_config() -> AndroidEngineConfig {
        AndroidEngineConfig {
            vless_uri: TEST_VLESS_URI.to_owned(),
            ..AndroidEngineConfig::default()
        }
    }

    /// Builds an engine over a socket pair. The returned peer keeps the
    /// descriptor open until the test ends.
    fn test_engine(
        on_state: Option<StateCallback>,
    ) -> (AndroidEngine, std::os::unix::net::UnixStream) {
        let (tun, peer) = detached_socket();
        let engine = AndroidEngine::start(AndroidEngineStart {
            tun,
            config: test_config(),
            socket_protector: None,
            on_state,
        })
        .expect("engine start over a socket pair");
        (engine, peer)
    }

    #[test]
    fn start_reports_connected_and_stop_reports_disconnected() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, label| {
            if let Ok(mut states) = recorder.lock() {
                states.push((state, label.to_owned()));
            }
        });

        let (engine, _peer) = test_engine(Some(callback));
        engine.refresh_state();

        let states = seen.lock().expect("state log").clone();
        assert_eq!(states.first(), Some(&(STATE_CONNECTED, String::new())));
        assert_eq!(engine.refresh_state(), STATE_CONNECTED);

        engine.stop();
        let states = seen.lock().expect("state log").clone();
        assert!(states.contains(&(STATE_DISCONNECTING, "disconnecting".to_owned())));
        assert_eq!(
            states.last(),
            Some(&(STATE_DISCONNECTED, "disconnected".to_owned()))
        );
    }

    #[test]
    fn degraded_state_follows_the_dial_failure_streak() {
        let (engine, _peer) = test_engine(None);
        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }
        assert_eq!(engine.refresh_state(), STATE_DEGRADED);

        engine.telemetry.activity.record_dial_success(42);
        assert_eq!(engine.refresh_state(), STATE_CONNECTED);

        // An explicit `reset_failure_streak` call still clears a degraded
        // streak; a network reset deliberately does not (covered by
        // `network_change_keeps_degraded_until_a_fresh_dial_succeeds`).
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }
        assert_eq!(engine.refresh_state(), STATE_DEGRADED);
        engine.telemetry.activity.reset_failure_streak();
        assert_eq!(engine.refresh_state(), STATE_CONNECTED);

        let value: serde_json::Value =
            serde_json::from_str(&engine.telemetry_json()).expect("telemetry JSON");
        assert_eq!(value["last_rtt_ms"], 42);
        engine.stop();
    }

    #[test]
    fn network_change_keeps_degraded_until_a_fresh_dial_succeeds() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, _label| {
            if let Ok(mut states) = recorder.lock() {
                states.push(state);
            }
        });
        let (engine, _peer) = test_engine(Some(callback));
        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }
        assert_eq!(engine.refresh_state(), STATE_DEGRADED);

        engine.notify_network_change();

        // The reset must not pre-clear the streak: no flash to CONNECTED.
        assert_eq!(engine.current_state(), STATE_DEGRADED);
        assert_eq!(
            engine.telemetry.activity.consecutive_failure_count(),
            DEGRADED_FAILURE_STREAK
        );
        let states = seen.lock().expect("state log").clone();
        assert!(
            !states
                .windows(2)
                .any(|w| w == [STATE_DEGRADED, STATE_CONNECTED]),
            "network reset must not flash CONNECTED in {states:?}"
        );

        // A pooled success also must not clear the streak.
        engine.telemetry.activity.record_pooled_dial_success();
        assert_eq!(engine.refresh_state(), STATE_DEGRADED);

        // Only a fresh dial success clears it.
        engine.telemetry.activity.record_dial_success(11);
        assert_eq!(engine.refresh_state(), STATE_CONNECTED);
        let states = seen.lock().expect("state log").clone();
        assert!(
            states
                .windows(2)
                .any(|w| w == [STATE_DEGRADED, STATE_CONNECTED]),
            "expected DEGRADED -> CONNECTED after a fresh dial in {states:?}"
        );
        engine.stop();
    }

    #[test]
    fn v2_engine_keeps_configured_port_on_network_change() {
        let (tun, _peer) = detached_socket();
        let engine = AndroidEngine::start(AndroidEngineStart {
            tun,
            config: AndroidEngineConfig {
                v2_uri: Some(crate::TEST_V2_URI.to_owned()),
                ..AndroidEngineConfig::default()
            },
            socket_protector: None,
            on_state: None,
        })
        .expect("v2 engine start");
        let snapshot = || {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        assert_eq!(
            snapshot(),
            vec![SocketAddr::new(
                "203.0.113.10".parse::<IpAddr>().expect("v4"),
                8443
            )]
        );
        engine.notify_network_change_with_server_ip(Some("2001:db8::42"));
        assert_eq!(
            snapshot(),
            vec![SocketAddr::new(
                "2001:db8::42".parse::<IpAddr>().expect("v6"),
                8443
            )]
        );
        engine.stop();
    }

    #[test]
    fn v2_candidate_updates_reach_shared_config_and_empty_keeps_prior() {
        let (tun, _peer) = detached_socket();
        let engine = AndroidEngine::start(AndroidEngineStart {
            tun,
            config: AndroidEngineConfig {
                v2_uri: Some(crate::TEST_V2_URI.to_owned()),
                ..AndroidEngineConfig::default()
            },
            socket_protector: None,
            on_state: None,
        })
        .expect("v2 engine start");
        let v2 = engine.v2_config.as_ref().expect("v2 config").clone();
        assert_eq!(
            v2.server_candidates(),
            vec![SocketAddr::new(
                "203.0.113.10".parse::<IpAddr>().expect("v4"),
                8443
            )]
        );
        assert_eq!(
            v2.server_candidate_ips(),
            vec!["203.0.113.10".parse::<IpAddr>().expect("v4")]
        );
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 0);
        assert_eq!(*engine.path_epoch_tx.borrow(), 0);

        engine.update_server_ips(Some("203.0.113.77, 2001:db8::9"));
        let updated = vec![
            SocketAddr::new("203.0.113.77".parse::<IpAddr>().expect("v4"), 8443),
            SocketAddr::new("2001:db8::9".parse::<IpAddr>().expect("v6"), 8443),
        ];
        let updated_ips = vec![updated[0].ip(), updated[1].ip()];
        assert_eq!(v2.server_candidates(), updated);
        assert_eq!(v2.server_candidate_ips(), updated_ips);
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(*engine.path_epoch_tx.borrow(), 0);

        engine.update_server_ips(Some("bogus"));
        engine.update_server_ips(None);
        assert_eq!(v2.server_candidates(), updated);
        assert_eq!(v2.server_candidate_ips(), updated_ips);
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(*engine.path_epoch_tx.borrow(), 0);

        engine.notify_network_change_with_server_ip(Some("198.51.100.7"));
        assert_eq!(
            v2.server_candidates(),
            vec![SocketAddr::new(
                "198.51.100.7".parse::<IpAddr>().expect("v4"),
                8443
            )]
        );
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(*engine.path_epoch_tx.borrow(), 1);
        engine.stop();
    }

    #[test]
    fn v1_candidate_updates_leave_v2_inactive() {
        let (engine, _peer) = test_engine(None);
        assert!(engine.v2_config.is_none());
        let original = engine
            .server_candidates_override
            .read()
            .expect("candidates override read")
            .clone();
        assert_eq!(original[0].port(), 443);

        engine.update_server_ips(Some("203.0.113.88"));
        assert_eq!(
            *engine
                .server_candidates_override
                .read()
                .expect("candidates override read"),
            vec![SocketAddr::new(
                "203.0.113.88".parse::<IpAddr>().expect("v4"),
                443
            )]
        );
        assert!(engine.v2_config.is_none());
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(*engine.path_epoch_tx.borrow(), 0);
        engine.stop();
    }

    #[test]
    fn stop_finishes_within_the_shutdown_deadline() {
        let (engine, _peer) = test_engine(None);
        let stopped_at = Instant::now();
        engine.stop();
        assert!(
            stopped_at.elapsed() < SHUTDOWN_DEADLINE + Duration::from_secs(1),
            "stop took {:?}",
            stopped_at.elapsed()
        );
        assert_eq!(engine.refresh_state(), STATE_DISCONNECTED);
    }

    #[test]
    fn telemetry_json_has_every_field_and_no_secrets() {
        let (engine, _peer) = test_engine(None);
        let json = engine.telemetry_json();
        let value: serde_json::Value = serde_json::from_str(&json).expect("telemetry JSON");

        for key in [
            "active_tcp_flows",
            "active_udp_sessions",
            "bytes_tx",
            "bytes_rx",
            "dial_failures",
            "drops",
            "state",
            "consecutive_dial_failures",
            "tcp_limit_drops",
            "dial_throttled_drops",
            "tun_tx_full_drops",
            "udp_drops",
            "pool_hits",
            "pool_misses",
            "warm_attempted",
            "warm_spawned",
            "warm_consumed",
            "warm_wasted",
            "pool_late_failures",
        ] {
            assert!(value.get(key).is_some_and(|field| field.is_u64()), "{key}");
        }
        for key in [
            "consecutive_dial_failures",
            "tcp_limit_drops",
            "dial_throttled_drops",
            "tun_tx_full_drops",
            "udp_drops",
            "pool_hits",
            "pool_misses",
            "warm_attempted",
            "warm_spawned",
            "warm_consumed",
            "warm_wasted",
            "pool_late_failures",
        ] {
            assert_eq!(value[key], 0, "{key}");
        }
        assert!(
            value
                .get("last_rtt_ms")
                .is_some_and(|field| field.is_null()),
            "last_rtt_ms"
        );
        assert_eq!(value["state"], u64::from(STATE_CONNECTED));
        assert_eq!(value["bytes_tx"], 0);
        assert_eq!(value["bytes_rx"], 0);
        assert_eq!(value["drops"], 0);
        assert!(!json.contains("vless"));
        assert!(!json.contains("203.0.113.10"));
        assert!(!json.contains("b831381d"));
        engine.stop();
    }

    #[test]
    fn unchanged_telemetry_reuses_the_cached_render() {
        let (engine, _peer) = test_engine(None);
        let first = engine.telemetry_json();
        let second = engine.telemetry_json();
        assert_eq!(first, second);
        // A counter change must invalidate the cache.
        engine.telemetry.activity.record_dial_success(7);
        let third = engine.telemetry_json();
        assert_ne!(second, third);
        assert!(third.contains("\"last_rtt_ms\":7"));
        // Pool counters are part of the fingerprint too.
        engine.telemetry.activity.record_pool_hit();
        let fourth = engine.telemetry_json();
        assert_ne!(third, fourth);
        assert!(fourth.contains("\"pool_hits\":1"));
        engine.stop();
    }

    #[test]
    fn telemetry_json_splits_drops_pool_and_streak_and_invalidates_cache() {
        let (engine, _peer) = test_engine(None);
        let baseline = engine.telemetry_json();

        // A pool-counter-only change must not serve the cached render.
        engine.telemetry.activity.record_pool_hit();
        engine.telemetry.activity.record_pool_miss();
        engine.telemetry.activity.record_pool_miss();
        let pooled = engine.telemetry_json();
        assert_ne!(pooled, baseline);
        let value: serde_json::Value = serde_json::from_str(&pooled).expect("telemetry JSON");
        assert_eq!(value["pool_hits"], 1);
        assert_eq!(value["pool_misses"], 2);
        assert_eq!(value["consecutive_dial_failures"], 0);
        assert_eq!(value["drops"], 0);

        // Split drop counters, plus the reassembly / dial-throttled / UDP
        // categories that must fold into the total `drops` count.
        engine.telemetry.drops.tcp_limit.incr();
        engine.telemetry.drops.dial_throttled.add(2);
        engine.telemetry.drops.tun_tx_full.add(3);
        engine.telemetry.drops.udp_mux_q.add(4);
        engine.telemetry.drops.udp_dropped.add(5);
        engine.telemetry.drops.reassembly_dropped.add(6);
        engine.telemetry.drops.reassembly_timeout.add(7);
        engine.telemetry.drops.reassembly_table_full.add(8);
        // Successful reassemblies are not drops and must not be counted.
        engine.telemetry.drops.reassembled.add(100);
        let dropped = engine.telemetry_json();
        assert_ne!(dropped, pooled);
        let value: serde_json::Value = serde_json::from_str(&dropped).expect("telemetry JSON");
        assert_eq!(value["tcp_limit_drops"], 1);
        assert_eq!(value["dial_throttled_drops"], 2);
        assert_eq!(value["tun_tx_full_drops"], 3);
        assert_eq!(value["udp_drops"], 9);
        assert_eq!(value["drops"], 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8);

        // The consecutive streak is reported and marks the state degraded.
        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }
        let streaked = engine.telemetry_json();
        assert_ne!(streaked, dropped);
        let value: serde_json::Value = serde_json::from_str(&streaked).expect("telemetry JSON");
        assert_eq!(value["consecutive_dial_failures"], DEGRADED_FAILURE_STREAK);
        assert_eq!(value["dial_failures"], DEGRADED_FAILURE_STREAK);
        assert_eq!(value["state"], u64::from(STATE_DEGRADED));
        assert_eq!(streaked, engine.telemetry_json());
        engine.stop();
    }

    #[test]
    fn network_change_bumps_the_reset_generation() {
        let (engine, _peer) = test_engine(None);
        // The engine owns the receiver; sending must never fail or panic.
        engine.notify_network_change();
        engine.notify_network_change();
        assert_eq!(*engine.path_epoch_tx.borrow(), 2);
        engine.stop();
    }

    #[test]
    fn oversized_server_ip_list_is_ignored_without_storing_candidates() {
        let (engine, _peer) = test_engine(None);
        let snapshot = || {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let before = snapshot();
        // 2000 copies of one valid address exceed the length bound; without
        // it the list would dedup to that single new candidate and store it.
        let huge = vec!["203.0.113.7"; 2000].join(",");
        assert!(huge.len() > crate::config::MAX_SERVER_IP_LIST_BYTES);

        engine.update_server_ips(Some(&huge));
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 0);
        assert_eq!(snapshot(), before);

        // The network-change form still bumps only the path epoch.
        engine.notify_network_change_with_server_ips(Some(&huge));
        assert_eq!(*engine.path_epoch_tx.borrow(), 1);
        assert_eq!(snapshot(), before);
        engine.stop();
    }

    #[test]
    fn oversized_singular_server_ip_is_ignored_without_storing_candidates() {
        let (engine, _peer) = test_engine(None);
        let snapshot = || {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let before = snapshot();
        // The singular form shares the list bound, applied before
        // trim: a valid address padded past the cap is ignored whole
        // (without the bound it would trim, parse, and be stored).
        let huge = format!("{:>5000}", "203.0.113.7");
        assert!(huge.len() > crate::config::MAX_SERVER_IP_LIST_BYTES);

        engine.notify_network_change_with_server_ip(Some(&huge));
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 0);
        assert_eq!(snapshot(), before);
        assert_eq!(*engine.path_epoch_tx.borrow(), 1);
        engine.stop();
    }

    #[test]
    fn candidate_update_bumps_only_candidate_epoch_path_bumps_only_path() {
        let (engine, _peer) = test_engine(None);
        let snapshot = || {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let port = snapshot()[0].port();
        assert_eq!(*engine.path_epoch_tx.borrow(), 0);
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 0);

        // Candidate-only update (post-handover re-resolution): candidates
        // change, but the path epoch that drives flow/pool/DNS resets in
        // beam-tun must not move, so no second RST wave can fire.
        engine.update_server_ips(Some("203.0.113.99,2001:db8::9"));
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(
            *engine.path_epoch_tx.borrow(),
            0,
            "candidate update must not bump the path epoch"
        );
        let updated = snapshot();
        assert_eq!(updated.len(), 2);
        assert_eq!(
            updated[0],
            SocketAddr::new("203.0.113.99".parse().expect("v4"), port)
        );
        assert!(updated[1].is_ipv6());

        // An unusable candidate list bumps neither epoch.
        engine.update_server_ips(Some("bogus"));
        assert_eq!(*engine.candidate_epoch_tx.borrow(), 1);
        assert_eq!(snapshot(), updated);

        // A real path change bumps only the path epoch (the candidate
        // store still updates, without a candidate-epoch bump).
        engine.notify_network_change_with_server_ips(Some("198.51.100.9"));
        assert_eq!(*engine.path_epoch_tx.borrow(), 1);
        assert_eq!(
            *engine.candidate_epoch_tx.borrow(),
            1,
            "path change must not bump the candidate epoch"
        );
        assert_eq!(
            snapshot(),
            vec![SocketAddr::new("198.51.100.9".parse().expect("v4"), port)]
        );
        engine.stop();
    }

    #[test]
    fn rejected_config_closes_the_detached_descriptor() {
        use std::io::Read as _;

        let (tun, mut peer) = detached_socket();
        peer.set_nonblocking(true).expect("non-blocking peer");
        let start = AndroidEngineStart {
            tun,
            config: AndroidEngineConfig {
                vless_uri: "not-a-vless-link".to_owned(),
                ..AndroidEngineConfig::default()
            },
            socket_protector: None,
            on_state: None,
        };
        assert!(matches!(
            AndroidEngine::start(start),
            Err(AndroidEngineError::Config(_))
        ));
        // EOF rather than `WouldBlock` proves the failed start closed the fd
        // that the JNI layer detached from `VpnService`.
        assert_eq!(peer.read(&mut [0_u8; 1]).expect("peer read"), 0);
    }

    #[test]
    fn state_callback_runs_once_per_transition() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let callback: StateCallback = Arc::new(move |_state, _label| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        let (engine, _peer) = test_engine(Some(callback));
        let after_start = calls.load(Ordering::Relaxed);
        assert_eq!(after_start, 1, "start reports connected once");
        engine.refresh_state();
        assert_eq!(
            calls.load(Ordering::Relaxed),
            after_start,
            "same state repeats nothing"
        );
        engine.stop();
        assert_eq!(calls.load(Ordering::Relaxed), after_start + 2);
    }

    #[test]
    fn unexpected_engine_exit_publishes_disconnected() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, label| {
            if let Ok(mut states) = recorder.lock() {
                states.push((state, label.to_owned()));
            }
        });

        let (engine, peer) = test_engine(Some(callback));
        // Closing the peer end causes `AndroidTun::recv` to return UnexpectedEof,
        // simulating a fatal TUN device error while the service is still attached.
        drop(peer);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if engine.refresh_state() == STATE_DISCONNECTED {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(engine.refresh_state(), STATE_DISCONNECTED);
        let states_before_stop = seen.lock().expect("state log").clone();
        assert_eq!(
            states_before_stop.last(),
            Some(&(STATE_DISCONNECTED, "engine error".to_owned()))
        );
        engine.stop();
        // Stopping an already-exited engine must not emit a bogus
        // DISCONNECTING -> DISCONNECTED pair after the fatal exit.
        let states_after_stop = seen.lock().expect("state log").clone();
        assert_eq!(states_after_stop, states_before_stop);
    }

    #[test]
    fn android_worker_threads_clamps_to_mobile_bounds() {
        assert_eq!(android_worker_threads_from(1), 2);
        assert_eq!(android_worker_threads_from(2), 2);
        assert_eq!(android_worker_threads_from(3), 2);
        assert_eq!(android_worker_threads_from(4), 2);
        assert_eq!(android_worker_threads_from(16), 2);
    }

    #[test]
    fn network_change_updates_server_ip_override_and_ignores_invalid() {
        let (engine, _peer) = test_engine(None);
        let snapshot = || {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let original = snapshot()[0];
        assert_eq!(original.port(), 443);

        engine.notify_network_change_with_server_ip(Some("2001:db8::42"));
        let updated = snapshot()[0];
        assert_eq!(
            updated,
            SocketAddr::new("2001:db8::42".parse().expect("v6"), original.port())
        );

        // The single-IP form clears extra candidates (one-candidate list).
        assert_eq!(
            snapshot().len(),
            1,
            "single-IP form replaces the whole list"
        );

        // Invalid IP strings must be ignored without corrupting the stored address.
        engine.notify_network_change_with_server_ip(Some("not-an-ip"));
        assert_eq!(snapshot(), vec![updated]);
        engine.stop();
    }

    #[test]
    fn network_change_updates_all_server_candidates() {
        let (engine, _peer) = test_engine(None);
        let snapshot = |engine: &AndroidEngine| {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let port = snapshot(&engine)[0].port();
        let first_ip: IpAddr = "2001:db8::42".parse().expect("v6");
        let first = SocketAddr::new(first_ip, port);
        let extras: Vec<SocketAddr> = ["203.0.113.7", "198.51.100.9"]
            .iter()
            .map(|ip| SocketAddr::new(ip.parse().expect("v4"), port))
            .collect();
        let mut candidates = vec![first];
        candidates.extend(extras.iter().copied());
        let expected_all: Vec<SocketAddr> = std::iter::once(first)
            .chain(extras.iter().copied())
            .collect();
        engine.notify_network_change_with_server_addrs(candidates);
        assert_eq!(snapshot(&engine), expected_all);

        // Comma-separated JNI form keeps the configured port on every entry.
        engine.notify_network_change_with_server_ips(Some("203.0.113.5, 2001:db8::7"));
        let now = snapshot(&engine);
        assert_eq!(now[0].ip(), "203.0.113.5".parse::<IpAddr>().expect("v4"));
        assert_eq!(now.len(), 2);
        assert_eq!(now[1].port(), port);
        assert!(now[1].is_ipv6());

        // A list with no usable entry leaves the candidates untouched.
        engine.notify_network_change_with_server_ips(Some("bogus"));
        assert_eq!(snapshot(&engine), now);
        engine.stop();
    }

    #[test]
    fn network_change_dedups_before_the_candidate_cap() {
        let (engine, _peer) = test_engine(None);
        let snapshot = |engine: &AndroidEngine| {
            engine
                .server_candidates_override
                .read()
                .expect("candidates override read")
                .clone()
        };
        let port = snapshot(&engine)[0].port();
        // 16 copies of one IP must not starve the second distinct IP, via
        // either the `SocketAddr` form or the comma-string JNI form.
        let repeated = SocketAddr::new("203.0.113.7".parse().expect("v4"), port);
        let second = SocketAddr::new("198.51.100.9".parse().expect("v4"), port);
        let mut candidates = vec![repeated; 16];
        candidates.push(second);
        engine.notify_network_change_with_server_addrs(candidates);
        assert_eq!(snapshot(&engine), vec![repeated, second]);

        let list = std::iter::repeat_n(repeated.ip().to_string(), 16)
            .chain(std::iter::once(second.ip().to_string()))
            .collect::<Vec<_>>()
            .join(",");
        engine.notify_network_change_with_server_ips(Some(&list));
        assert_eq!(snapshot(&engine), vec![repeated, second]);
        engine.stop();
    }

    #[test]
    fn stop_cannot_overtake_in_flight_refresh_state_callback() {
        use std::sync::mpsc;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, _label| {
            if state == STATE_DEGRADED {
                let _ = entered_tx.send(());
                // Hold the in-flight refresh callback briefly so an unlocked
                // concurrent `stop()` can overtake it and emit DISCONNECTED first.
                std::thread::sleep(Duration::from_millis(40));
            }
            if let Ok(mut states) = recorder.lock() {
                states.push(state);
            }
        });

        let (engine, _peer) = test_engine(Some(callback));
        let engine = Arc::new(engine);
        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }

        let refresher = Arc::clone(&engine);
        let handle = std::thread::spawn(move || refresher.refresh_state());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("refresh_state must enter DEGRADED callback");
        engine.stop();
        let _ = handle.join();

        let states = seen.lock().expect("state log").clone();
        assert_eq!(
            states.last(),
            Some(&STATE_DISCONNECTED),
            "terminal state must be DISCONNECTED, got {states:?}"
        );
        let first_terminal = states
            .iter()
            .position(|&s| s == STATE_DISCONNECTING || s == STATE_DISCONNECTED)
            .expect("stop must publish terminal state");
        assert!(
            states[first_terminal..]
                .iter()
                .all(|&s| s == STATE_DISCONNECTING || s == STATE_DISCONNECTED),
            "non-terminal state published after shutdown began: {states:?}"
        );
        assert_eq!(engine.refresh_state(), STATE_DISCONNECTED);
    }

    #[test]
    fn concurrent_refresh_state_and_stop_never_clobber_disconnected() {
        use std::sync::Barrier;

        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };

        for _ in 0..25 {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let recorder = Arc::clone(&seen);
            let callback: StateCallback = Arc::new(move |state, _label| {
                if let Ok(mut states) = recorder.lock() {
                    states.push(state);
                }
            });
            let (engine, _peer) = test_engine(Some(callback));
            let engine = Arc::new(engine);
            let barrier = Arc::new(Barrier::new(2));

            let refresher = Arc::clone(&engine);
            let b1 = Arc::clone(&barrier);
            let t = std::thread::spawn(move || {
                b1.wait();
                for i in 0..64 {
                    if i % 2 == 0 {
                        for _ in 0..DEGRADED_FAILURE_STREAK {
                            refresher.telemetry.activity.record_dial_failure(failure);
                        }
                    } else {
                        refresher.telemetry.activity.record_dial_success(10);
                    }
                    let _ = refresher.refresh_state();
                }
            });

            barrier.wait();
            engine.stop();
            t.join().expect("refresher thread");

            assert_eq!(engine.refresh_state(), STATE_DISCONNECTED);
            let states = seen.lock().expect("state log").clone();
            assert_eq!(
                states.last(),
                Some(&STATE_DISCONNECTED),
                "DISCONNECTED must remain final state, got {states:?}"
            );
            let first_terminal = states
                .iter()
                .position(|&s| s == STATE_DISCONNECTING || s == STATE_DISCONNECTED)
                .expect("stop must publish terminal state");
            assert!(
                states[first_terminal..]
                    .iter()
                    .all(|&s| s == STATE_DISCONNECTING || s == STATE_DISCONNECTED),
                "non-terminal state appeared after shutdown: {states:?}"
            );
        }
    }

    #[test]
    fn panicked_engine_task_publishes_disconnected() {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime");
        let lifecycle = Arc::new(Mutex::new(LifecycleState {
            state: STATE_CONNECTED,
            stopped: false,
            exited: false,
        }));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, label| {
            if let Ok(mut states) = recorder.lock() {
                states.push((state, label.to_owned()));
            }
        });
        spawn_engine_task(
            &runtime,
            Arc::clone(&lifecycle),
            Arc::new(Mutex::new(())),
            Some(callback),
            async { panic!("stub engine panic") },
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let guard = lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.exited && guard.state == STATE_DISCONNECTED {
                break;
            }
            drop(guard);
            std::thread::sleep(Duration::from_millis(10));
        }

        let guard = lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(guard.exited, "panicked task must mark the engine exited");
        assert_eq!(guard.state, STATE_DISCONNECTED);
        drop(guard);
        let states = seen.lock().expect("state log").clone();
        assert_eq!(
            states.last(),
            Some(&(STATE_DISCONNECTED, "engine panic".to_owned()))
        );
    }

    #[test]
    fn completed_engine_task_publishes_its_detail() {
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime");
        let lifecycle = Arc::new(Mutex::new(LifecycleState {
            state: STATE_CONNECTED,
            stopped: false,
            exited: false,
        }));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let callback: StateCallback = Arc::new(move |state, label| {
            if let Ok(mut states) = recorder.lock() {
                states.push((state, label.to_owned()));
            }
        });
        spawn_engine_task(
            &runtime,
            Arc::clone(&lifecycle),
            Arc::new(Mutex::new(())),
            Some(callback),
            async { "engine stopped" },
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let guard = lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.exited && guard.state == STATE_DISCONNECTED {
                break;
            }
            drop(guard);
            std::thread::sleep(Duration::from_millis(10));
        }

        let states = seen.lock().expect("state log").clone();
        assert_eq!(
            states.last(),
            Some(&(STATE_DISCONNECTED, "engine stopped".to_owned()))
        );
    }

    #[test]
    fn refresh_state_unchanged_does_not_wait_for_in_flight_callback() {
        use std::sync::mpsc;

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let callback_release = Arc::clone(&release_rx);
        let callback: StateCallback = Arc::new(move |state, _label| {
            if state == STATE_DEGRADED {
                let _ = entered_tx.send(());
                // Hold the in-flight callback open until the test releases it.
                let receiver = callback_release
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = receiver.recv();
            }
        });

        let (engine, _peer) = test_engine(Some(callback));
        let engine = Arc::new(engine);
        let failure = DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        };
        for _ in 0..DEGRADED_FAILURE_STREAK {
            engine.telemetry.activity.record_dial_failure(failure);
        }

        let refresher = Arc::clone(&engine);
        let refresher_handle = std::thread::spawn(move || refresher.refresh_state());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("refresh_state must enter the DEGRADED callback");

        // The state is already DEGRADED and telemetry has not changed, so a
        // poll must return it at once instead of queueing behind the slow
        // callback still holding the publication path.
        let (poll_tx, poll_rx) = mpsc::channel();
        let poller = Arc::clone(&engine);
        let poll_handle = std::thread::spawn(move || {
            let _ = poll_tx.send(poller.refresh_state());
        });
        let poll_result = poll_rx.recv_timeout(Duration::from_secs(1));

        let _ = release_tx.send(());
        let refresher_state = refresher_handle.join().expect("refresher thread");
        poll_handle.join().expect("poll thread");
        engine.stop();

        assert_eq!(refresher_state, STATE_DEGRADED);
        assert_eq!(
            poll_result.expect("unchanged refresh_state must not wait for the callback"),
            STATE_DEGRADED
        );
    }
}
