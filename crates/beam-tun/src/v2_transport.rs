//! Beam v2 transport boundary for the TUN engine.
//!
//! Provides a lazy, reconnecting [`V2Transport`] around
//! `beam_core::v2::mux::V2MuxClient`, plus a UDP NAT bridge that maps local
//! TUN UDP flows onto per-flow v2 UDP streams. IPv4-mapped and IPv4-compatible
//! IPv6 destinations normalize to IPv4 like the router; genuine IPv6
//! destinations fail closed because Beam v2 streams are IPv4-only.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use beam_core::socket::SocketProtector;
use beam_core::v2::client::{V2ClientConfig, V2ClientError};
use beam_core::v2::direct::{DirectError, V2DirectTcpStream};
use beam_core::v2::frame::TargetAddr;
use beam_core::v2::link::BeamV2Link;
use beam_core::v2::mux::{
    KeepalivePower, V2MuxClient, V2MuxError, V2TcpStream as MuxTcpStream, V2UdpReply, V2UdpStream,
};
use beam_core::v2::{MAX_FRAME_PAYLOAD, MAX_TARGET_LEN};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{debug, warn};

use crate::engine::{DialFailure, DialFailureKind, DialFailureStage, DialGate, TunnelActivity};
use crate::ratelimit::RateLimiter;
use crate::router::normalize_destination;
use crate::stats::DropCounters;
use crate::udp::{ReplyBufPool, UdpBridgeConfig, build_ip_udp_packet_into};

const V2_UDP_SESSION_QUEUE: usize = 32;
const V2_UDP_OUT_BURST: usize = 8;
const V2_UDP_REPLY_FORM_MAX: usize = 32;
const V2_UDP_REPLY_BUF_RETAIN_CAP: usize = 16 * 1024;
const V2_SWEEP_CACHE_REFRESH_MS: u64 = 250;
const V2_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Minimum delay between failed v2 UDP stream opens for one NAT flow.
const V2_UDP_OPEN_BACKOFF: Duration = Duration::from_millis(400);
/// Cooldown after a server explicitly reports `DirectError::Unsupported`.
const DIRECT_UNSUPPORTED_TTL: Duration = Duration::from_secs(60);
/// Short backoff after an ambiguous pre-`AuthAck` Direct close, reset, or auth
/// rejection, so one transient failure does not disable Direct for 60 s.
const DIRECT_AMBIGUOUS_TTL: Duration = Duration::from_secs(5);
/// Lifetime of one unused pre-opened Direct stream before it is closed.
const DIRECT_PREOPEN_TTL: Duration = Duration::from_secs(20);

/// At most one v2 mux connect-failure warning per 30 s window.
static V2_CONNECT_FAILURE_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));
/// At most one v2 UDP session-limit warning per 30 s window.
static V2_UDP_SESSION_LIMIT_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));

/// Deduplicated IPv4/IPv6 candidate IPs in caller order.
pub(crate) fn candidate_ips(candidates: &[SocketAddr]) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let ip = candidate.ip();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// Normalizes an IPv4-mapped or IPv4-compatible IPv6 target to IPv4 using the
/// exact rule of [`crate::router::RoutePolicy`]. Genuine IPv6 stays unchanged
/// and is rejected by [`TargetAddr::try_from`].
fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match normalize_destination(addr.ip()) {
        IpAddr::V4(ip) => SocketAddr::new(IpAddr::V4(ip), addr.port()),
        IpAddr::V6(_) => addr,
    }
}

/// Maps a v2 IPv4 reply source back to the address form of the local
/// destination so mapped/compatible IPv6 UDP flows receive IPv6 replies that
/// match their flow tuple.
fn reply_source_ip(original_dst: IpAddr, target_ip: IpAddr) -> IpAddr {
    let IpAddr::V6(original) = original_dst else {
        return target_ip;
    };
    let IpAddr::V4(v4) = target_ip else {
        return target_ip;
    };
    if original.to_ipv4_mapped().is_some() {
        return IpAddr::V6(v4.to_ipv6_mapped());
    }
    let octets = original.octets();
    if !original.is_loopback()
        && !original.is_unspecified()
        && octets[..12].iter().all(|&byte| byte == 0)
    {
        let v4 = v4.octets();
        return IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, v4[0], v4[1], v4[2], v4[3],
        ]));
    }
    target_ip
}

/// Reply source address form for one IPv6 local UDP flow peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V2UdpReplyForm {
    Mapped,
    Compatible,
}

impl V2UdpReplyForm {
    /// Classifies a pre-normalization destination into mapped or compatible IPv6.
    fn from_destination(dst: SocketAddr) -> Self {
        let IpAddr::V6(original) = dst.ip() else {
            return Self::Mapped;
        };
        if original.to_ipv4_mapped().is_some() {
            return Self::Mapped;
        }
        let octets = original.octets();
        if !original.is_loopback()
            && !original.is_unspecified()
            && octets[..12].iter().all(|&byte| byte == 0)
        {
            Self::Compatible
        } else {
            Self::Mapped
        }
    }

    /// Maps an IPv4 reply source into this IPv6 source form.
    fn reply_source(self, target_ip: IpAddr) -> IpAddr {
        // Representative original destination for the shared reply_source_ip rule.
        let original = match self {
            Self::Mapped => IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)),
            Self::Compatible => IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2)),
        };
        match reply_source_ip(original, target_ip) {
            IpAddr::V6(ip) => IpAddr::V6(ip),
            IpAddr::V4(ip) => IpAddr::V6(ip.to_ipv6_mapped()),
        }
    }
}

type V2UdpQueueItem = (SocketAddr, Vec<u8>, V2UdpReplyForm);

fn remember_reply_form(
    forms: &mut HashMap<SocketAddr, V2UdpReplyForm>,
    peer: SocketAddr,
    form: V2UdpReplyForm,
) {
    if forms.len() >= V2_UDP_REPLY_FORM_MAX
        && !forms.contains_key(&peer)
        && let Some(evicted) = forms.keys().next().copied()
    {
        forms.remove(&evicted);
    }
    forms.insert(peer, form);
}

/// Beam v2 engine configuration: client identity/TLS state plus pre-resolved
/// server candidates. Key material and socket protectors stay redacted in
/// [`fmt::Debug`].
pub struct V2EngineConfig {
    client: Arc<V2ClientConfig>,
    server_candidates: Arc<RwLock<Vec<SocketAddr>>>,
    candidates_generation: AtomicU64,
}

impl V2EngineConfig {
    /// Builds a v2 engine config from a [`V2ClientConfig`] and pre-resolved
    /// server candidates (tried in order).
    pub fn new(client: V2ClientConfig, candidates: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            client: Arc::new(client),
            server_candidates: Arc::new(RwLock::new(candidates.into_iter().collect())),
            candidates_generation: AtomicU64::new(0),
        }
    }

    /// Builds a v2 engine config from a validated `beam2://` link, optional
    /// socket protector, and pre-resolved server candidates.
    pub fn from_link(
        link: &BeamV2Link,
        candidates: impl IntoIterator<Item = SocketAddr>,
        protector: Option<SocketProtector>,
    ) -> Result<Self, V2ClientError> {
        let mut client = V2ClientConfig::from_link(link)?;
        if let Some(protector) = protector {
            client.socket_protector = Some(protector);
        }
        Ok(Self::new(client, candidates))
    }

    /// Builds a v2 engine config from a shared [`V2ClientConfig`].
    pub fn from_shared(
        client: Arc<V2ClientConfig>,
        candidates: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self {
            client,
            server_candidates: Arc::new(RwLock::new(candidates.into_iter().collect())),
            candidates_generation: AtomicU64::new(0),
        }
    }

    /// Returns the wrapped client configuration.
    pub fn client(&self) -> &Arc<V2ClientConfig> {
        &self.client
    }

    /// Returns a snapshot of the pre-resolved server candidates in dial order.
    pub fn server_candidates(&self) -> Vec<SocketAddr> {
        self.server_candidates
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Replaces the server candidates used by future v2 dials and route
    /// exclusion. An empty list keeps the previous candidates.
    pub fn update_server_candidates(&self, candidates: Vec<SocketAddr>) -> bool {
        if candidates.is_empty() {
            return false;
        }
        *self
            .server_candidates
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = candidates;
        self.candidates_generation.fetch_add(1, Ordering::AcqRel);
        true
    }

    fn candidates_generation(&self) -> u64 {
        self.candidates_generation.load(Ordering::Acquire)
    }

    /// Returns deduplicated candidate IPs for route exclusion.
    pub fn server_candidate_ips(&self) -> Vec<IpAddr> {
        candidate_ips(&self.server_candidates())
    }

    /// Maximum concurrently tracked streams per lane.
    pub fn max_streams_per_lane(&self) -> usize {
        self.client.max_streams_per_lane
    }

    /// TCP connect timeout.
    pub fn connect_timeout(&self) -> Duration {
        self.client.connect_timeout
    }

    /// TLS and authentication handshake timeout.
    pub fn handshake_timeout(&self) -> Duration {
        self.client.handshake_timeout
    }

    /// Frame write and TLS shutdown timeout (the v2 relay write fallback).
    pub fn idle_timeout(&self) -> Duration {
        self.client.io_timeout
    }
}

impl fmt::Debug for V2EngineConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let candidates = self.server_candidates();
        formatter
            .debug_struct("V2EngineConfig")
            .field("client", &self.client)
            .field("server_candidates", &candidates)
            .finish()
    }
}

struct PreopenedDirect {
    id: u64,
    target: TargetAddr,
    stream: V2DirectTcpStream,
    created_at: tokio::time::Instant,
    generation: u64,
    mux_generation: u64,
    candidates_generation: u64,
    expiry_abort: Option<tokio::task::AbortHandle>,
}

struct DirectPreopenFlight {
    id: u64,
    abort: tokio::task::AbortHandle,
}

#[derive(Default)]
struct DirectPreopenState {
    next_id: u64,
    cached: Option<PreopenedDirect>,
    in_flight: Option<DirectPreopenFlight>,
}

struct V2TransportInner {
    config: Arc<V2EngineConfig>,
    activity: Option<Arc<TunnelActivity>>,
    keepalive: Arc<KeepalivePower>,
    /// Mirrors `set_interactive` so screen-off cancels pre-open even when the
    /// caller updates only the transport.
    interactive: AtomicBool,
    drops: Arc<DropCounters>,
    dial_gate: Option<Arc<DialGate>>,
    state: tokio::sync::Mutex<Option<Arc<V2MuxClient>>>,
    connect_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
    /// Broadcasts reset-generation changes so guarded warm reconnects cancel.
    generation_tx: watch::Sender<u64>,
    /// Bumped on every Control mux install, reset, or dead-mux drop so
    /// dependent pools can invalidate stale streams.
    mux_generation: Arc<AtomicU64>,
    /// Bounded cooldown cache for unavailable Bulk-Direct.
    direct_cooldown: Mutex<Option<DirectCooldown>>,
    /// At most one speculative Direct connection, cached or in flight.
    direct_preopen: Mutex<DirectPreopenState>,
    #[cfg(test)]
    fail_next_bulk_closed: AtomicBool,
    #[cfg(test)]
    post_connect_delay_ms: AtomicU64,
}

#[derive(Clone, Copy)]
struct DirectCooldown {
    until: tokio::time::Instant,
    candidates_generation: u64,
}

impl V2TransportInner {
    fn bump_generation(&self) {
        let next = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        let _ = self.generation_tx.send_replace(next);
    }

    fn direct_cooldown_active(&self) -> bool {
        let generation = self.config.candidates_generation();
        let now = tokio::time::Instant::now();
        let mut cache = self
            .direct_cooldown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *cache {
            Some(entry) if entry.candidates_generation == generation && now < entry.until => true,
            Some(_) => {
                *cache = None;
                false
            }
            None => false,
        }
    }

    fn record_direct_cooldown(&self, ttl: Duration) {
        let now = tokio::time::Instant::now();
        let until = now.checked_add(ttl).unwrap_or(now);
        let generation = self.config.candidates_generation();
        let mut cache = self
            .direct_cooldown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Never shorten an active cooldown from a concurrent Direct attempt.
        if cache
            .as_ref()
            .is_some_and(|entry| entry.candidates_generation == generation && entry.until > until)
        {
            return;
        }
        *cache = Some(DirectCooldown {
            until,
            candidates_generation: generation,
        });
    }

    fn clear_direct_cooldown(&self) {
        *self
            .direct_cooldown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }

    fn preopen_allowed(&self) -> bool {
        self.interactive.load(Ordering::Acquire)
            && self
                .activity
                .as_deref()
                .is_none_or(|activity| activity.is_interactive() && !activity.is_battery_saver())
    }

    fn cached_preopen_valid(&self, cached: &PreopenedDirect, now: tokio::time::Instant) -> bool {
        now.saturating_duration_since(cached.created_at) < DIRECT_PREOPEN_TTL
            && cached.generation == self.generation.load(Ordering::Acquire)
            && cached.mux_generation == self.mux_generation.load(Ordering::Acquire)
            && cached.candidates_generation == self.config.candidates_generation()
            && self.preopen_allowed()
    }

    fn cancel_direct_preopen(&self) {
        let (flight, cached) = {
            let mut state = self
                .direct_preopen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (state.in_flight.take(), state.cached.take())
        };
        if let Some(flight) = flight {
            flight.abort.abort();
        }
        if let Some(cached) = cached {
            if let Some(abort) = cached.expiry_abort {
                abort.abort();
            }
            drop(cached.stream);
        }
    }

    fn maybe_start_direct_preopen(
        self: &Arc<Self>,
        target: TargetAddr,
        mux: Weak<V2MuxClient>,
        generation: u64,
        mux_generation: u64,
    ) {
        if self.config.client().is_huge_target(&target) {
            return;
        }
        if !self.preopen_allowed() {
            self.cancel_direct_preopen();
            return;
        }
        if self.direct_cooldown_active()
            || self.generation.load(Ordering::Acquire) != generation
            || self.mux_generation.load(Ordering::Acquire) != mux_generation
        {
            return;
        }
        let Some(mux) = mux.upgrade() else {
            return;
        };
        if mux.is_closed() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut state = self
            .direct_preopen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.preopen_allowed()
            || self.direct_cooldown_active()
            || self.generation.load(Ordering::Acquire) != generation
            || self.mux_generation.load(Ordering::Acquire) != mux_generation
            || state.cached.is_some()
            || state.in_flight.is_some()
        {
            return;
        }
        let candidates_generation = self.config.candidates_generation();
        state.next_id = state.next_id.wrapping_add(1).max(1);
        let id = state.next_id;
        let weak_inner = Arc::downgrade(self);
        let task_target = target.clone();
        let task = runtime.spawn(async move {
            let result = mux.open_direct_tcp(task_target.clone()).await;
            let Some(inner) = weak_inner.upgrade() else {
                return;
            };
            inner.finish_direct_preopen(
                id,
                task_target,
                generation,
                mux_generation,
                candidates_generation,
                result,
            );
        });
        state.in_flight = Some(DirectPreopenFlight {
            id,
            abort: task.abort_handle(),
        });
    }

    fn finish_direct_preopen(
        self: &Arc<Self>,
        id: u64,
        target: TargetAddr,
        generation: u64,
        mux_generation: u64,
        candidates_generation: u64,
        result: Result<V2DirectTcpStream, DirectError>,
    ) {
        let mut state = self
            .direct_preopen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !state
            .in_flight
            .as_ref()
            .is_some_and(|flight| flight.id == id)
        {
            return;
        }
        state.in_flight = None;
        match result {
            Ok(stream) => {
                let valid = state.cached.is_none()
                    && self.generation.load(Ordering::Acquire) == generation
                    && self.mux_generation.load(Ordering::Acquire) == mux_generation
                    && self.config.candidates_generation() == candidates_generation
                    && self.preopen_allowed();
                if !valid {
                    drop(state);
                    drop(stream);
                    debug!(?target, "dropping stale pre-opened v2 Direct stream");
                    return;
                }
                let weak_inner = Arc::downgrade(self);
                let expiry = tokio::spawn(async move {
                    tokio::time::sleep(DIRECT_PREOPEN_TTL).await;
                    if let Some(inner) = weak_inner.upgrade() {
                        inner.expire_direct_preopen(id);
                    }
                });
                state.cached = Some(PreopenedDirect {
                    id,
                    target: target.clone(),
                    stream,
                    created_at: tokio::time::Instant::now(),
                    generation,
                    mux_generation,
                    candidates_generation,
                    expiry_abort: Some(expiry.abort_handle()),
                });
                drop(state);
                debug!(?target, "pre-opened v2 Direct stream");
            }
            Err(error) => {
                if matches!(error, DirectError::Limit) {
                    self.config.client().mark_huge_target(&target);
                }
                let valid = self.generation.load(Ordering::Acquire) == generation
                    && self.mux_generation.load(Ordering::Acquire) == mux_generation
                    && self.config.candidates_generation() == candidates_generation
                    && self.preopen_allowed();
                if valid && let Some(ttl) = direct_fallback_cooldown(&error) {
                    // Keep the pre-open state lock while recording so reset or
                    // candidate updates (which cancel under this lock before
                    // clearing the cooldown) serialize with this failure.
                    self.record_direct_cooldown(ttl);
                }
                drop(state);
                if valid {
                    debug!(?target, error = %error, "pre-opened v2 Direct stream failed");
                } else {
                    debug!(?target, error = %error, "ignoring stale pre-opened v2 Direct failure");
                }
            }
        }
    }

    fn expire_direct_preopen(&self, id: u64) {
        let cached = {
            let mut state = self
                .direct_preopen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.cached.as_ref().is_some_and(|cached| cached.id == id) {
                state.cached.take()
            } else {
                None
            }
        };
        if let Some(cached) = cached {
            drop(cached.stream);
            debug!(target = ?cached.target, "expired pre-opened v2 Direct stream");
        }
    }

    fn take_direct_preopen(&self, target: &TargetAddr) -> Option<V2DirectTcpStream> {
        if self.config.client().is_huge_target(target) {
            self.cancel_direct_preopen();
            return None;
        }
        if !self.preopen_allowed() {
            self.cancel_direct_preopen();
            return None;
        }
        let now = tokio::time::Instant::now();
        let (cached, valid) = {
            let mut state = self
                .direct_preopen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match state.cached.as_ref() {
                Some(cached) if &cached.target == target => {
                    let valid = self.cached_preopen_valid(cached, now);
                    (state.cached.take(), valid)
                }
                Some(cached) if !self.cached_preopen_valid(cached, now) => {
                    (state.cached.take(), false)
                }
                _ => (None, false),
            }
        };
        let cached = cached?;
        if let Some(abort) = cached.expiry_abort {
            abort.abort();
        }
        if valid {
            debug!(?target, "using pre-opened v2 Direct stream");
            Some(cached.stream)
        } else {
            drop(cached.stream);
            None
        }
    }
}

impl Drop for V2TransportInner {
    fn drop(&mut self) {
        self.cancel_direct_preopen();
    }
}

/// Lazily connected, reconnecting wrapper around [`V2MuxClient`].
#[derive(Clone)]
pub struct V2Transport {
    inner: Arc<V2TransportInner>,
}

/// How a dropped cold Connect future is accounted to link health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V2Cancellation {
    /// The dial future was abandoned while running the single outage probe:
    /// record a TCP timeout failure so outage probing cannot stall silently.
    RecordFailure,
    /// A normal/fresh caller, warm reconnect, or budgeted open cancelled
    /// before completion (for example a network reset or shutdown): never
    /// record a false dial failure against link health. Caller deadlines are
    /// accounted by their open wrapper.
    Ignore,
}

#[derive(Clone)]
struct V2ConnectOptions {
    admission: Option<V2GateAdmission>,
    expected_generation: Option<u64>,
    cancellation: V2Cancellation,
    record_outcome: bool,
    connect_resolved: Option<Arc<AtomicBool>>,
}

impl V2ConnectOptions {
    fn normal(admission: Option<V2GateAdmission>) -> Self {
        Self {
            admission,
            expected_generation: None,
            // Only an abandoned outage probe counts as a failed dial; normal
            // cold opens are cancelled by network reset or shutdown.
            cancellation: if admission == Some(V2GateAdmission::OutageProbe) {
                V2Cancellation::RecordFailure
            } else {
                V2Cancellation::Ignore
            },
            record_outcome: true,
            connect_resolved: None,
        }
    }

    fn caller_deadline(
        admission: Option<V2GateAdmission>,
        connect_resolved: Arc<AtomicBool>,
    ) -> Self {
        Self {
            cancellation: V2Cancellation::Ignore,
            connect_resolved: Some(connect_resolved),
            ..Self::normal(admission)
        }
    }

    fn outage_probe() -> Self {
        Self {
            admission: Some(V2GateAdmission::OutageProbe),
            expected_generation: None,
            // The outer probe guard covers the whole Control+Bulk operation;
            // keep the inner Control guard silent so cancellation records
            // exactly one failure.
            cancellation: V2Cancellation::Ignore,
            // The probe records success only after a fresh Bulk handshake and
            // records failure itself on every path.
            record_outcome: false,
            connect_resolved: None,
        }
    }

    fn warm(expected_generation: u64) -> Self {
        Self {
            admission: Some(V2GateAdmission::Warm),
            expected_generation: Some(expected_generation),
            cancellation: V2Cancellation::Ignore,
            record_outcome: false,
            connect_resolved: None,
        }
    }

    fn mark_connect_resolved(&self) {
        if let Some(resolved) = self.connect_resolved.as_deref() {
            resolved.store(true, Ordering::Release);
        }
    }
}

/// Records a cancelled fresh connect as a failed dial when the caller asked
/// for cancellation accounting.
struct V2ConnectGuard<'a> {
    inner: &'a V2TransportInner,
    generation: u64,
    cancellation: V2Cancellation,
    armed: bool,
}

impl V2ConnectGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for V2ConnectGuard<'_> {
    fn drop(&mut self) {
        if !self.armed || self.cancellation == V2Cancellation::Ignore {
            return;
        }
        if self.inner.generation.load(Ordering::Acquire) != self.generation {
            return;
        }
        if let Some(tracker) = self.inner.activity.as_ref() {
            tracker.record_dial_failure(DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            });
            debug!("beam v2 connect cancelled before completion");
        }
    }
}

/// Records one dial failure if the whole outage probe future is dropped
/// before it reaches an explicit success or failure path (for example on
/// network reset or shutdown during the Bulk handshake).
struct V2OutageProbeGuard<'a> {
    transport: &'a V2Transport,
    armed: bool,
}

impl V2OutageProbeGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for V2OutageProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.transport
            .record_outage_probe_failure(&V2MuxError::Timeout);
        debug!("beam v2 outage probe cancelled before completion");
    }
}

/// Engine dial-gate admission already held by a caller of
/// [`V2Transport::open_tcp_admitted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum V2GateAdmission {
    /// Normal permit acquired while the server was healthy; re-check the
    /// outage streak after waiting on the connect lock.
    Normal,
    /// The single outage probe; already owns this backoff window's slot.
    OutageProbe,
    /// Guarded warm reconnect: reject during an outage without counting a
    /// throttled user flow or consuming the outage-probe slot.
    Warm,
}

#[derive(Clone, Copy)]
enum V2TcpLane {
    Control,
    Bulk,
    Routed,
}

/// A TCP stream opened by the v2 transport boundary.
///
/// Heavy proxied destinations use [`Self::Direct`] when the server supports
/// Bulk-Direct; all other flows stay on a mux lane.
pub enum V2TcpStream {
    /// Stream multiplexed over the `Control` or `Bulk` lane.
    Mux(Box<MuxTcpStream>),
    /// Dedicated `Bulk-Direct` stream on its own TLS 1.3 connection.
    Direct(Box<V2DirectTcpStream>),
}

impl AsyncRead for V2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for V2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Mux(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::Direct(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl fmt::Debug for V2Transport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("V2Transport")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl V2Transport {
    /// Creates a transport for `config`, recording dial outcomes into
    /// `activity` and drops into `drops`.
    pub fn new(
        config: Arc<V2EngineConfig>,
        activity: Option<Arc<TunnelActivity>>,
        drops: Arc<DropCounters>,
    ) -> Self {
        Self::new_with_gate(config, activity, drops, None)
    }

    pub(crate) fn new_with_gate(
        config: Arc<V2EngineConfig>,
        activity: Option<Arc<TunnelActivity>>,
        drops: Arc<DropCounters>,
        dial_gate: Option<Arc<DialGate>>,
    ) -> Self {
        let keepalive = Arc::new(KeepalivePower::new());
        let interactive = activity
            .as_ref()
            .is_none_or(|tracker| tracker.is_interactive());
        if let Some(tracker) = activity.as_ref() {
            keepalive.set_screen_off(!tracker.is_interactive());
        }
        Self {
            inner: Arc::new(V2TransportInner {
                config,
                activity,
                keepalive,
                interactive: AtomicBool::new(interactive),
                drops,
                dial_gate,
                state: tokio::sync::Mutex::new(None),
                connect_lock: tokio::sync::Mutex::new(()),
                generation: AtomicU64::new(0),
                generation_tx: watch::channel(0u64).0,
                mux_generation: Arc::new(AtomicU64::new(0)),
                direct_cooldown: Mutex::new(None),
                direct_preopen: Mutex::new(DirectPreopenState::default()),
                #[cfg(test)]
                fail_next_bulk_closed: AtomicBool::new(false),
                #[cfg(test)]
                post_connect_delay_ms: AtomicU64::new(0),
            }),
        }
    }

    /// Returns the wrapped engine configuration.
    pub fn config(&self) -> &Arc<V2EngineConfig> {
        &self.inner.config
    }

    /// Returns the configured server candidates in dial order.
    pub fn server_candidates(&self) -> Vec<SocketAddr> {
        self.inner.config.server_candidates()
    }

    /// Replaces the server candidates used by future v2 dials. An empty list
    /// keeps the previous candidates.
    pub fn update_server_candidates(&self, candidates: Vec<SocketAddr>) -> bool {
        let updated = self.inner.config.update_server_candidates(candidates);
        if updated {
            self.inner.cancel_direct_preopen();
            self.inner.clear_direct_cooldown();
        }
        updated
    }

    /// Returns deduplicated candidate IPs for route exclusion.
    pub fn server_candidate_ips(&self) -> Vec<IpAddr> {
        self.inner.config.server_candidate_ips()
    }

    /// Updates the shared keepalive mode for current and future mux lanes.
    pub fn set_interactive(&self, interactive: bool) {
        self.inner.interactive.store(interactive, Ordering::Release);
        if !interactive {
            self.inner.cancel_direct_preopen();
        }
        self.inner.keepalive.set_screen_off(!interactive);
    }

    /// Monotonic generation of the installed Control mux.
    pub fn mux_generation(&self) -> u64 {
        self.inner.mux_generation.load(Ordering::Acquire)
    }

    pub(crate) fn mux_generation_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.inner.mux_generation)
    }

    /// Current reset generation, bumped by [`Self::reset`] and dead-mux drops.
    pub(crate) fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Subscribes to reset-generation changes for warm reconnect cancellation.
    pub(crate) fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.inner.generation_tx.subscribe()
    }

    /// Locks the connect lock for tests that queue a dial behind an in-flight
    /// v2 connect.
    #[cfg(test)]
    pub(crate) async fn lock_connect_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.connect_lock.lock().await
    }

    #[cfg(test)]
    pub(crate) fn fail_next_bulk_open_closed_for_test(&self) {
        self.inner
            .fail_next_bulk_closed
            .store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn set_post_connect_delay_for_test(&self, delay: Duration) {
        self.inner.post_connect_delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }

    /// Returns `true` while a live mux is connected.
    pub async fn is_connected(&self) -> bool {
        let guard = self.inner.state.lock().await;
        guard.as_ref().is_some_and(|mux| !mux.is_closed())
    }

    /// Drops the active mux and bumps the generation so in-flight connects do
    /// not install a stale mux. The next flow connects again lazily.
    pub async fn reset(&self) {
        let old = {
            let mut guard = self.inner.state.lock().await;
            self.inner.bump_generation();
            self.inner.mux_generation.fetch_add(1, Ordering::AcqRel);
            guard.take()
        };
        // Cancel/await any in-flight pre-open before clearing the cooldown so
        // a stale pre-open failure cannot repopulate it after the reset.
        self.inner.cancel_direct_preopen();
        self.inner.clear_direct_cooldown();
        if let Some(mux) = old {
            mux.abort();
        }
    }

    async fn current_mux_with_generation(&self) -> Option<(Arc<V2MuxClient>, u64)> {
        let guard = self.inner.state.lock().await;
        let mux = guard.as_ref()?;
        if mux.is_closed() {
            None
        } else {
            Some((
                Arc::clone(mux),
                self.inner.mux_generation.load(Ordering::Acquire),
            ))
        }
    }

    /// Returns a live mux, connecting lazily and replacing a closed one.
    pub async fn ensure_connected(&self) -> Result<Arc<V2MuxClient>, V2MuxError> {
        self.ensure_connected_inner(V2ConnectOptions::normal(None))
            .await
            .map(|(mux, _)| mux)
    }

    /// Warms the Control mux for `expected_generation` after a reset without
    /// updating user dial-health counters. Fails closed when a newer
    /// generation supersedes the request or an outage is active.
    pub(crate) async fn warm_connect(&self, expected_generation: u64) -> Result<(), V2MuxError> {
        self.ensure_connected_inner(V2ConnectOptions::warm(expected_generation))
            .await
            .map(|_| ())
    }

    fn reject_normal_during_outage(
        &self,
        admission: Option<V2GateAdmission>,
    ) -> Result<(), V2MuxError> {
        if matches!(
            admission,
            Some(V2GateAdmission::Normal | V2GateAdmission::Warm)
        ) && self
            .inner
            .dial_gate
            .as_ref()
            .is_some_and(|gate| gate.outage_active(self.inner.activity.as_deref()))
        {
            if admission == Some(V2GateAdmission::Normal) {
                self.inner.drops.dial_throttled.incr();
            }
            return Err(V2MuxError::Closed);
        }
        Ok(())
    }

    async fn ensure_connected_inner(
        &self,
        options: V2ConnectOptions,
    ) -> Result<(Arc<V2MuxClient>, u64), V2MuxError> {
        if options
            .expected_generation
            .is_some_and(|expected| self.inner.generation.load(Ordering::Acquire) != expected)
        {
            return Err(V2MuxError::Closed);
        }
        // Check before reusing a live Control mux so a Normal flow cannot start
        // a fresh Bulk dial during an outage and clear the failure streak.
        self.reject_normal_during_outage(options.admission)?;
        if let Some(mux) = self.current_mux_with_generation().await {
            options.mark_connect_resolved();
            return Ok(mux);
        }
        let _connecting = self.inner.connect_lock.lock().await;
        if options
            .expected_generation
            .is_some_and(|expected| self.inner.generation.load(Ordering::Acquire) != expected)
        {
            return Err(V2MuxError::Closed);
        }
        self.reject_normal_during_outage(options.admission)?;
        if let Some(mux) = self.current_mux_with_generation().await {
            options.mark_connect_resolved();
            return Ok(mux);
        }
        let dead = {
            let mut guard = self.inner.state.lock().await;
            let dead = guard.take();
            if dead.is_some() {
                self.inner.mux_generation.fetch_add(1, Ordering::AcqRel);
            }
            dead
        };
        if dead.is_some() {
            self.inner.cancel_direct_preopen();
        }
        if let Some(dead) = dead {
            dead.abort();
        }

        // An outage may have begun while a normal flow waited on the connect
        // lock; reject it before dialing instead of running a full handshake
        // alongside the single outage probe. The probe already owns its slot.
        self.reject_normal_during_outage(options.admission)?;

        let generation = self.inner.generation.load(Ordering::Acquire);
        if options
            .expected_generation
            .is_some_and(|expected| expected != generation)
        {
            return Err(V2MuxError::Closed);
        }
        let _probe_permit = match options.admission {
            Some(_) => None,
            None => match self.inner.dial_gate.as_ref() {
                Some(gate) => match gate.admit_fresh_dial(self.inner.activity.as_deref()) {
                    crate::engine::DialAdmission::Allowed(permit) => permit,
                    crate::engine::DialAdmission::Rejected => {
                        self.inner.drops.dial_throttled.incr();
                        return Err(V2MuxError::Closed);
                    }
                },
                None => None,
            },
        };

        let mut connect_guard = V2ConnectGuard {
            inner: &self.inner,
            generation,
            cancellation: options.cancellation,
            armed: true,
        };
        let started = Instant::now();
        let candidate_count = self.inner.config.server_candidates().len();
        let result = V2MuxClient::connect_shared_candidates_with_keepalive(
            Arc::clone(&self.inner.config.server_candidates),
            Arc::clone(self.inner.config.client()),
            Arc::clone(&self.inner.keepalive),
        )
        .await;
        match result {
            Ok(mux) => {
                options.mark_connect_resolved();
                #[cfg(test)]
                {
                    let delay_ms = self.inner.post_connect_delay_ms.load(Ordering::Acquire);
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
                let mut guard = self.inner.state.lock().await;
                if self.inner.generation.load(Ordering::Acquire) != generation {
                    connect_guard.disarm();
                    drop(guard);
                    mux.close().await;
                    return Err(V2MuxError::Closed);
                }
                let mux = Arc::new(mux);
                let next_mux_generation = self
                    .inner
                    .mux_generation
                    .load(Ordering::Acquire)
                    .saturating_add(1);
                let weak_inner = Arc::downgrade(&self.inner);
                let weak_mux = Arc::downgrade(&mux);
                let hook_generation = generation;
                mux.set_control_flow_hook(Arc::new(move |target| {
                    if let Some(inner) = weak_inner.upgrade()
                        && inner.generation.load(Ordering::Acquire) == hook_generation
                        && inner.mux_generation.load(Ordering::Acquire) == next_mux_generation
                    {
                        inner.maybe_start_direct_preopen(
                            target,
                            weak_mux.clone(),
                            hook_generation,
                            next_mux_generation,
                        );
                    }
                }));
                *guard = Some(Arc::clone(&mux));
                self.inner
                    .mux_generation
                    .store(next_mux_generation, Ordering::Release);
                let mux_generation = next_mux_generation;
                drop(guard);
                if options.record_outcome {
                    if let Some(gate) = self.inner.dial_gate.as_ref() {
                        gate.record_success();
                    }
                    if let Some(tracker) = self.inner.activity.as_ref() {
                        let rtt_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        tracker.record_dial_success(rtt_ms);
                    }
                }
                connect_guard.disarm();
                Ok((mux, mux_generation))
            }
            Err(err) => {
                connect_guard.disarm();
                if options.record_outcome {
                    if self.inner.generation.load(Ordering::Acquire) == generation
                        && let Some(tracker) = self.inner.activity.as_ref()
                    {
                        tracker.record_dial_failure(v2_connect_failure(&err));
                    }
                    if let Some(suppressed) = V2_CONNECT_FAILURE_LOG.allow() {
                        warn!(
                            error = %err,
                            candidates = candidate_count,
                            suppressed,
                            "failed to connect Beam v2 mux to server"
                        );
                    }
                } else if options.admission == Some(V2GateAdmission::OutageProbe) {
                    debug!(error = %err, "outage probe Control connect failed");
                } else {
                    debug!(error = %err, "warm Beam v2 mux connect failed");
                }
                Err(err)
            }
        }
    }

    async fn drop_mux_if_current(&self, expected: &Arc<V2MuxClient>) {
        let old = {
            let mut guard = self.inner.state.lock().await;
            if guard.as_ref().is_some_and(|mux| Arc::ptr_eq(mux, expected)) {
                self.inner.bump_generation();
                self.inner.mux_generation.fetch_add(1, Ordering::AcqRel);
                guard.take()
            } else {
                None
            }
        };
        if old.is_some() {
            self.inner.cancel_direct_preopen();
        }
        if let Some(old) = old {
            old.abort();
        }
    }

    /// Opens a relay TCP stream on the lazy `Bulk` lane, validating the target
    /// before any connect. IPv6 and port-0 targets fail closed. A closed mux is
    /// replaced once and the open retried.
    pub async fn open_tcp(&self, dst: SocketAddr) -> Result<V2TcpStream, V2MuxError> {
        let target = TargetAddr::try_from(normalize_socket_addr(dst))?;
        self.open_tcp_target_inner(target, V2TcpLane::Bulk, V2ConnectOptions::normal(None))
            .await
            .map(|(stream, _)| stream)
    }

    /// Opens a proxied TCP stream for a caller that already passed the engine
    /// [`DialGate`] (and holds its permit for the dial's duration), so the
    /// outage probe is not consumed twice.
    ///
    /// Normal flows use Control-first destination-aware routing. The single
    /// outage probe requires a genuinely fresh `Bulk` handshake so it
    /// validates a new connection; a live `Bulk` lane is dropped first, and a
    /// concurrent cold open that races the probe is retried with a bounded
    /// fresh attempt count instead of accepting a reused lane.
    pub(crate) async fn open_tcp_admitted(
        &self,
        dst: SocketAddr,
        admission: V2GateAdmission,
    ) -> Result<V2TcpStream, V2MuxError> {
        let target = TargetAddr::try_from(normalize_socket_addr(dst))?;
        if admission == V2GateAdmission::OutageProbe {
            return self.open_outage_probe(target).await;
        }
        self.open_tcp_target_inner(
            target,
            V2TcpLane::Routed,
            V2ConnectOptions::normal(Some(admission)),
        )
        .await
        .map(|(stream, _)| stream)
    }

    fn record_outage_probe_failure(&self, err: &V2MuxError) {
        if let Some(tracker) = self.inner.activity.as_ref() {
            tracker.record_dial_failure(v2_connect_failure(err));
        }
    }

    async fn open_outage_probe(&self, target: TargetAddr) -> Result<V2TcpStream, V2MuxError> {
        validate_tcp_target(&target)?;
        let mut probe_guard = V2OutageProbeGuard {
            transport: self,
            armed: true,
        };
        let has_live_bulk = self
            .current_mux_with_generation()
            .await
            .is_some_and(|(mux, _)| mux.bulk_epoch() > 0);
        if has_live_bulk {
            self.reset().await;
        }
        let options = V2ConnectOptions::outage_probe();
        let started = Instant::now();
        const PROBE_ATTEMPTS: usize = 2;
        let mut last_err = V2MuxError::Closed;
        for attempt in 0..PROBE_ATTEMPTS {
            let (mux, _) = match self.ensure_connected_inner(options.clone()).await {
                Ok(connected) => connected,
                Err(err) => {
                    probe_guard.disarm();
                    self.record_outage_probe_failure(&err);
                    return Err(err);
                }
            };
            match mux.open_bulk_tcp_with_fresh(target.clone()).await {
                Ok((stream, true)) => {
                    probe_guard.disarm();
                    if let Some(gate) = self.inner.dial_gate.as_ref() {
                        gate.record_success();
                    }
                    if let Some(tracker) = self.inner.activity.as_ref() {
                        let rtt_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        tracker.record_dial_success(rtt_ms);
                    }
                    return Ok(V2TcpStream::Mux(Box::new(stream)));
                }
                Ok((stream, false)) => {
                    drop(stream);
                    self.drop_mux_if_current(&mux).await;
                    last_err = V2MuxError::Closed;
                }
                Err(V2MuxError::Closed) => {
                    self.drop_mux_if_current(&mux).await;
                    last_err = V2MuxError::Closed;
                }
                Err(err) => {
                    probe_guard.disarm();
                    self.record_outage_probe_failure(&err);
                    return Err(err);
                }
            }
            if attempt + 1 == PROBE_ATTEMPTS {
                break;
            }
        }
        probe_guard.disarm();
        self.record_outage_probe_failure(&last_err);
        Err(last_err)
    }

    /// Opens an interactive TCP stream on the `Control` lane. The stream does
    /// not use the relay `Bulk` lane, so downloads cannot delay it.
    #[cfg(test)]
    pub(crate) async fn open_control_tcp_target(
        &self,
        target: TargetAddr,
    ) -> Result<V2TcpStream, V2MuxError> {
        self.open_tcp_target_inner(target, V2TcpLane::Control, V2ConnectOptions::normal(None))
            .await
            .map(|(stream, _)| stream)
    }

    /// Opens a Control-lane stream with the paired `mux_generation` for a
    /// caller with its own outer deadline shorter than the v2 connect timeout
    /// (DoH query budget). The open is bounded by `deadline` and returns
    /// [`V2MuxError::Timeout`] when it elapses. A deadline expiry records one
    /// TCP connect timeout failure only if no connect result (fresh connect or
    /// live mux reuse) was resolved before it; an early external cancellation
    /// before the deadline records nothing.
    pub(crate) async fn open_control_tcp_target_with_generation_budgeted(
        &self,
        target: TargetAddr,
        deadline: tokio::time::Instant,
    ) -> Result<(V2TcpStream, u64), V2MuxError> {
        let connect_resolved = Arc::new(AtomicBool::new(false));
        let options = V2ConnectOptions::caller_deadline(None, Arc::clone(&connect_resolved));
        match tokio::time::timeout_at(
            deadline,
            self.open_tcp_target_inner(target, V2TcpLane::Control, options),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                if !connect_resolved.load(Ordering::Acquire)
                    && let Some(tracker) = self.inner.activity.as_ref()
                {
                    tracker.record_dial_failure(DialFailure {
                        stage: DialFailureStage::TcpConnect,
                        kind: DialFailureKind::Timeout,
                    });
                }
                Err(V2MuxError::Timeout)
            }
        }
    }

    async fn open_tcp_target_inner(
        &self,
        target: TargetAddr,
        lane: V2TcpLane,
        options: V2ConnectOptions,
    ) -> Result<(V2TcpStream, u64), V2MuxError> {
        validate_tcp_target(&target)?;
        let started = Instant::now();
        for attempt in 0..2 {
            let (mux, mux_generation) = self.ensure_connected_inner(options.clone()).await?;
            let huge_target = self.inner.config.client().is_huge_target(&target);
            if matches!(lane, V2TcpLane::Routed)
                && !huge_target
                && mux.is_destination_heavy(&target)
            {
                if let Some(stream) = self.inner.take_direct_preopen(&target) {
                    if let Some(gate) = self.inner.dial_gate.as_ref() {
                        gate.record_success();
                    }
                    if let Some(tracker) = self.inner.activity.as_ref() {
                        let rtt_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        tracker.record_dial_success(rtt_ms);
                    }
                    return Ok((V2TcpStream::Direct(Box::new(stream)), mux_generation));
                }
                if !self.inner.direct_cooldown_active() {
                    self.inner.cancel_direct_preopen();
                    match mux.open_direct_tcp(target.clone()).await {
                        Ok(stream) => {
                            if let Some(gate) = self.inner.dial_gate.as_ref() {
                                gate.record_success();
                            }
                            if let Some(tracker) = self.inner.activity.as_ref() {
                                let rtt_ms = u64::try_from(started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                                tracker.record_dial_success(rtt_ms);
                            }
                            return Ok((V2TcpStream::Direct(Box::new(stream)), mux_generation));
                        }
                        Err(error)
                            if matches!(
                                error,
                                DirectError::Unsupported
                                    | DirectError::Ambiguous
                                    | DirectError::Limit
                            ) =>
                        {
                            if matches!(error, DirectError::Limit) {
                                self.inner.config.client().mark_huge_target(&target);
                            }
                            if let Some(ttl) = direct_fallback_cooldown(&error) {
                                self.inner.record_direct_cooldown(ttl);
                            }
                            debug!(
                                ?target,
                                error = %error,
                                "v2 Bulk-Direct unavailable; falling back to mux"
                            );
                        }
                        Err(error) => {
                            let err = map_direct_error(error);
                            if is_upstream_dial_failure(&err)
                                && let Some(tracker) = self.inner.activity.as_ref()
                            {
                                tracker.record_dial_failure(v2_connect_failure(&err));
                            }
                            return Err(err);
                        }
                    }
                }
            }
            let result: Result<(MuxTcpStream, bool), V2MuxError> = match lane {
                V2TcpLane::Control => mux
                    .open_tcp(target.clone())
                    .await
                    .map(|stream| (stream, false)),
                V2TcpLane::Bulk => {
                    let forced_closed = {
                        #[cfg(test)]
                        {
                            self.inner
                                .fail_next_bulk_closed
                                .swap(false, Ordering::AcqRel)
                        }
                        #[cfg(not(test))]
                        {
                            false
                        }
                    };
                    if forced_closed {
                        Err(V2MuxError::Closed)
                    } else {
                        mux.open_bulk_tcp_with_fresh(target.clone()).await
                    }
                }
                V2TcpLane::Routed if self.inner.config.client().is_huge_target(&target) => {
                    mux.open_bulk_tcp_with_fresh(target.clone()).await
                }
                V2TcpLane::Routed => mux.open_tcp_routed(target.clone()).await,
            };
            match result {
                Ok((stream, fresh_bulk_handshake)) => {
                    if fresh_bulk_handshake {
                        if let Some(gate) = self.inner.dial_gate.as_ref() {
                            gate.record_success();
                        }
                        if let Some(tracker) = self.inner.activity.as_ref() {
                            let rtt_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                            tracker.record_dial_success(rtt_ms);
                        }
                    }
                    return Ok((V2TcpStream::Mux(Box::new(stream)), mux_generation));
                }
                Err(V2MuxError::Closed) if attempt == 0 => {
                    if matches!(lane, V2TcpLane::Bulk | V2TcpLane::Routed) && !mux.is_closed() {
                        continue;
                    }
                    self.drop_mux_if_current(&mux).await;
                }
                Err(err) => {
                    if is_upstream_dial_failure(&err)
                        && let Some(tracker) = self.inner.activity.as_ref()
                    {
                        tracker.record_dial_failure(v2_connect_failure(&err));
                    }
                    return Err(err);
                }
            }
        }
        Err(V2MuxError::Closed)
    }

    /// Opens one per-flow UDP stream, validating the target before any connect.
    pub async fn open_udp(&self, dst: SocketAddr) -> Result<V2UdpConnection, V2MuxError> {
        let dst = normalize_socket_addr(dst);
        let _ = TargetAddr::try_from(dst)?;
        for attempt in 0..2 {
            let (mux, _) = self
                .ensure_connected_inner(V2ConnectOptions::normal(None))
                .await?;
            match mux.open_udp_addr(dst) {
                Ok(stream) => {
                    let stream_id = stream.stream_id();
                    return Ok(V2UdpConnection {
                        mux,
                        stream,
                        stream_id,
                    });
                }
                Err(V2MuxError::Closed) if attempt == 0 => {
                    self.drop_mux_if_current(&mux).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(V2MuxError::Closed)
    }
}

/// One UDP stream owned by a NAT flow.
pub struct V2UdpConnection {
    mux: Arc<V2MuxClient>,
    stream: V2UdpStream,
    stream_id: u32,
}

impl V2UdpConnection {
    /// Returns this flow's wire stream identifier.
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    fn mux_handle(&self) -> V2UdpHandle {
        V2UdpHandle {
            mux: Arc::clone(&self.mux),
            stream_id: self.stream_id,
        }
    }

    /// Sends one datagram without blocking.
    pub fn send(&self, data: Vec<u8>) -> Result<(), V2MuxError> {
        self.stream.send(data.into())
    }

    /// Sends one datagram to `target` without blocking.
    pub fn send_to(&self, target: SocketAddr, data: Vec<u8>) -> Result<(), V2MuxError> {
        let target = TargetAddr::try_from(normalize_socket_addr(target))?;
        self.stream.send_to(target, data.into())
    }

    /// Receives the next reply datagram for this flow.
    pub async fn recv(&mut self) -> Result<Option<V2UdpReply>, io::Error> {
        self.stream.recv().await
    }

    /// Unregisters the stream with `close_udp(StreamClose(Normal))`.
    pub async fn close(self) -> Result<(), V2MuxError> {
        let result = self.mux.close_udp(self.stream_id).await;
        drop(self.stream);
        result
    }
}

#[derive(Clone)]
struct V2UdpHandle {
    mux: Arc<V2MuxClient>,
    stream_id: u32,
}

fn spawn_close_udp(handle: V2UdpHandle) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    runtime.spawn(async move {
        let _ =
            tokio::time::timeout(V2_CLOSE_TIMEOUT, handle.mux.close_udp(handle.stream_id)).await;
    });
}

fn validate_tcp_target(target: &TargetAddr) -> Result<(), V2MuxError> {
    match target {
        TargetAddr::Ipv4(_, port) if *port != 0 => Ok(()),
        TargetAddr::Ipv4(_, _) => Err(V2MuxError::InvalidTarget),
        TargetAddr::Domain(domain, port)
            if *port != 0
                && !domain.is_empty()
                && domain.len() <= MAX_TARGET_LEN
                && !domain
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control()) =>
        {
            Ok(())
        }
        TargetAddr::Domain(_, _) => Err(V2MuxError::InvalidTarget),
    }
}

fn is_upstream_dial_failure(err: &V2MuxError) -> bool {
    matches!(err, V2MuxError::Client(_) | V2MuxError::Timeout)
}

fn direct_fallback_cooldown(error: &DirectError) -> Option<Duration> {
    match error {
        DirectError::Unsupported => Some(DIRECT_UNSUPPORTED_TTL),
        DirectError::Ambiguous => Some(DIRECT_AMBIGUOUS_TTL),
        DirectError::Limit
        | DirectError::Rejected
        | DirectError::InvalidTarget
        | DirectError::Client(_) => None,
    }
}

fn map_direct_error(error: DirectError) -> V2MuxError {
    match error {
        DirectError::Unsupported
        | DirectError::Ambiguous
        | DirectError::Limit
        | DirectError::Rejected => V2MuxError::Closed,
        DirectError::InvalidTarget => V2MuxError::InvalidTarget,
        DirectError::Client(client) => V2MuxError::Client(client),
    }
}

fn v2_connect_failure(err: &V2MuxError) -> DialFailure {
    match err {
        V2MuxError::Client(client) => match client {
            V2ClientError::Timeout => DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            },
            V2ClientError::Io(error) => {
                DialFailure::from_io_error(error, DialFailureStage::TcpConnect)
            }
            V2ClientError::VersionMismatch { .. }
            | V2ClientError::AuthRejected
            | V2ClientError::UnexpectedFrame
            | V2ClientError::Frame(_) => DialFailure {
                stage: DialFailureStage::TlsHandshake,
                kind: DialFailureKind::Other,
            },
            V2ClientError::InvalidSni | V2ClientError::MissingPin | V2ClientError::InvalidPin => {
                DialFailure {
                    stage: DialFailureStage::Upstream,
                    kind: DialFailureKind::Other,
                }
            }
        },
        V2MuxError::Timeout => DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Timeout,
        },
        V2MuxError::Closed
        | V2MuxError::LimitReached
        | V2MuxError::QueueFull
        | V2MuxError::Ipv6Unsupported
        | V2MuxError::InvalidTarget
        | V2MuxError::PayloadTooLarge => DialFailure {
            stage: DialFailureStage::Upstream,
            kind: DialFailureKind::Other,
        },
    }
}

struct V2NatEntry {
    tx: mpsc::Sender<V2UdpQueueItem>,
    last_active_ms: Arc<AtomicU64>,
    finished: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
    opened: Arc<Mutex<Option<V2UdpHandle>>>,
}

struct V2UdpSessionGuard {
    active_sessions: Option<Arc<AtomicU64>>,
    finished: Arc<AtomicBool>,
    bridge_finished: Arc<AtomicBool>,
    waker: Arc<Notify>,
}

impl V2UdpSessionGuard {
    fn enter(
        active_sessions: Option<Arc<AtomicU64>>,
        finished: Arc<AtomicBool>,
        bridge_finished: Arc<AtomicBool>,
        waker: Arc<Notify>,
    ) -> Self {
        if let Some(counter) = active_sessions.as_ref() {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            active_sessions,
            finished,
            bridge_finished,
            waker,
        }
    }
}

impl Drop for V2UdpSessionGuard {
    fn drop(&mut self) {
        if let Some(counter) = self.active_sessions.as_ref() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
        self.finished.store(true, Ordering::Release);
        self.bridge_finished.store(true, Ordering::Release);
        self.waker.notify_one();
    }
}

#[derive(Clone, Copy, Default)]
struct V2SweepCache {
    deadline_ms: Option<u64>,
    computed_ms: u64,
    valid: bool,
}

impl V2SweepCache {
    fn invalidate(&mut self) {
        self.valid = false;
    }

    fn needs_refresh(&self, now_ms: u64) -> bool {
        !self.valid || now_ms >= self.computed_ms.saturating_add(V2_SWEEP_CACHE_REFRESH_MS)
    }

    fn is_due(&self, now_ms: u64) -> bool {
        self.valid && self.deadline_ms.is_some_and(|deadline| deadline <= now_ms)
    }

    fn delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.deadline_ms
            .map(|deadline| deadline.saturating_sub(now_ms))
    }
}

enum V2UdpEvent {
    Out(Option<V2UdpQueueItem>),
    Reply(Result<Option<V2UdpReply>, io::Error>),
}

/// NAT bridge mapping TUN UDP flows onto per-flow [`V2UdpStream`]s over a
/// shared [`V2Transport`]. Sessions are keyed by local source `SocketAddr`;
/// each stream sends per-datagram targets from one server UDP socket
/// (full-cone NAT).
pub struct V2UdpNatBridge {
    start: Instant,
    transport: V2Transport,
    config: UdpBridgeConfig,
    tun_tx: mpsc::Sender<Vec<u8>>,
    waker: Arc<Notify>,
    drops: Arc<DropCounters>,
    active_sessions: Option<Arc<AtomicU64>>,
    sessions: HashMap<SocketAddr, V2NatEntry>,
    reply_pool: Arc<ReplyBufPool>,
    sweep_cache: V2SweepCache,
    finished_sessions: Arc<AtomicBool>,
}

impl V2UdpNatBridge {
    /// Creates a v2 UDP NAT bridge writing synthesized reply packets into
    /// `tun_tx` and waking the engine loop via `waker`.
    pub fn new(
        transport: V2Transport,
        bridge_config: UdpBridgeConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
        waker: Arc<Notify>,
        drops: Arc<DropCounters>,
        active_sessions: Option<Arc<AtomicU64>>,
    ) -> Self {
        Self {
            start: Instant::now(),
            transport,
            config: bridge_config,
            tun_tx,
            waker,
            drops,
            active_sessions,
            sessions: HashMap::new(),
            reply_pool: Arc::new(ReplyBufPool::default()),
            sweep_cache: V2SweepCache::default(),
            finished_sessions: Arc::new(AtomicBool::new(false)),
        }
    }

    /// No background connect is required before datagrams: each flow task
    /// lazily connects and opens its stream.
    pub fn poll_connect(&mut self) {}

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Current number of live NAT flows.
    pub fn sessions_len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns a TUN reply packet buffer to the bounded spare pool.
    pub fn recycle_reply_buf(&self, buf: Vec<u8>) {
        self.reply_pool.put(buf);
    }

    /// Shares the reply buffer pool with another reply producer (DNS).
    pub(crate) fn reply_pool(&self) -> Arc<ReplyBufPool> {
        Arc::clone(&self.reply_pool)
    }

    pub(crate) fn clear_reply_pool(&self) {
        self.reply_pool.clear();
    }

    pub(crate) fn has_reply_pool_buffers(&self) -> bool {
        !self.reply_pool.is_empty()
    }

    fn remove_session(&mut self, key: &SocketAddr) -> Option<V2NatEntry> {
        let removed = self.sessions.remove(key);
        if removed.is_some() {
            self.sweep_cache.invalidate();
        }
        removed
    }

    fn abort_entry(entry: V2NatEntry, drops: &DropCounters) {
        let queued = entry.tx.max_capacity().saturating_sub(entry.tx.capacity()) as u64;
        if queued > 0 {
            drops.udp_dropped.add(queued);
        }
        entry.task.abort();
        let handle = entry.opened.lock().ok().and_then(|mut slot| slot.take());
        if let Some(handle) = handle {
            spawn_close_udp(handle);
        }
    }

    /// Routes one outbound UDP datagram from `src` to `dst`.
    pub fn handle_datagram(&mut self, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD {
            self.drops.udp_payload_invalid.incr();
            return;
        }
        let reply_form = V2UdpReplyForm::from_destination(dst);
        let dst = normalize_socket_addr(dst);
        if TargetAddr::try_from(dst).is_err() {
            self.drops.udp_dropped.incr();
            return;
        }
        let key = src;
        let now_ms = self.now_ms();
        if let Some(entry) = self.sessions.get_mut(&key) {
            if !entry.tx.is_closed()
                && !entry.task.is_finished()
                && !entry.finished.load(Ordering::Acquire)
            {
                match entry.tx.try_send((dst, payload.to_vec(), reply_form)) {
                    Ok(()) => {}
                    Err(_) => self.drops.udp_session_queue_full.incr(),
                }
                return;
            }
            if let Some(dead) = self.remove_session(&key) {
                Self::abort_entry(dead, &self.drops);
            }
        }

        if self.sessions.len() >= self.config.max_sessions {
            self.sweep_idle();
            if self.sessions.len() >= self.config.max_sessions {
                self.drops.udp_session_table_full.incr();
                if let Some(suppressed) = V2_UDP_SESSION_LIMIT_LOG.allow() {
                    debug!(
                        max_sessions = self.config.max_sessions,
                        suppressed, "v2 UDP NAT session table full; dropping datagrams"
                    );
                }
                return;
            }
        }

        let (tx, mut rx) = mpsc::channel::<V2UdpQueueItem>(V2_UDP_SESSION_QUEUE);
        if tx.try_send((dst, payload.to_vec(), reply_form)).is_err() {
            self.drops.udp_session_queue_full.incr();
        }
        let last_active_ms = Arc::new(AtomicU64::new(now_ms));
        let task_active = Arc::clone(&last_active_ms);
        let finished = Arc::new(AtomicBool::new(false));
        let opened = Arc::new(Mutex::new(None));
        let task_opened = Arc::clone(&opened);
        let transport = self.transport.clone();
        let tun_tx = self.tun_tx.clone();
        let task_drops = Arc::clone(&self.drops);
        let reply_pool = Arc::clone(&self.reply_pool);
        let start = self.start;
        let guard = V2UdpSessionGuard::enter(
            self.active_sessions.clone(),
            Arc::clone(&finished),
            Arc::clone(&self.finished_sessions),
            Arc::clone(&self.waker),
        );
        let task = tokio::spawn(async move {
            let _guard = guard;
            let mut reply_buf = reply_pool.take();
            let mut conn: Option<V2UdpConnection> = None;
            let mut reopen_after: Option<Instant> = None;
            let mut reply_forms: HashMap<SocketAddr, V2UdpReplyForm> = HashMap::new();

            'session: loop {
                if conn.is_none() {
                    let Some((first_target, first, first_form)) = rx.recv().await else {
                        break;
                    };
                    if let Some(deadline) = reopen_after
                        && Instant::now() < deadline
                    {
                        let mut dropped = 1u64;
                        while rx.try_recv().is_ok() {
                            dropped += 1;
                        }
                        task_drops.udp_dropped.add(dropped);
                        continue;
                    }
                    match transport.open_udp(dst).await {
                        Ok(active) => {
                            reopen_after = None;
                            if let Ok(mut slot) = task_opened.lock() {
                                *slot = Some(active.mux_handle());
                            }
                            task_active
                                .store(start.elapsed().as_millis() as u64, Ordering::Release);
                            remember_reply_form(&mut reply_forms, first_target, first_form);
                            if !send_udp_datagram(Some(&active), first_target, first, &task_drops) {
                                let _ =
                                    tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close()).await;
                                if let Ok(mut slot) = task_opened.lock() {
                                    *slot = None;
                                }
                                reopen_after = udp_backoff_deadline();
                                let mut dropped = 0u64;
                                while rx.try_recv().is_ok() {
                                    dropped += 1;
                                }
                                task_drops.udp_dropped.add(dropped);
                                continue 'session;
                            }
                            conn = Some(active);
                        }
                        Err(err) => {
                            debug!(%dst, error = %err, "v2 UDP stream open failed");
                            reopen_after = udp_backoff_deadline();
                            let mut dropped = 1u64;
                            while rx.try_recv().is_ok() {
                                dropped += 1;
                            }
                            task_drops.udp_dropped.add(dropped);
                            continue 'session;
                        }
                    }
                }

                let event = {
                    let Some(active) = conn.as_mut() else {
                        break;
                    };
                    tokio::select! {
                        maybe_out = rx.recv() => V2UdpEvent::Out(maybe_out),
                        reply = active.recv() => V2UdpEvent::Reply(reply),
                    }
                };
                match event {
                    V2UdpEvent::Out(Some((target, data, reply_form))) => {
                        task_active.store(start.elapsed().as_millis() as u64, Ordering::Release);
                        remember_reply_form(&mut reply_forms, target, reply_form);
                        if !send_udp_datagram(conn.as_ref(), target, data, &task_drops) {
                            if let Some(active) = conn.take() {
                                let _ =
                                    tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close()).await;
                            }
                            if let Ok(mut slot) = task_opened.lock() {
                                *slot = None;
                            }
                            reopen_after = udp_backoff_deadline();
                            let mut dropped = 0u64;
                            while rx.try_recv().is_ok() {
                                dropped += 1;
                            }
                            task_drops.udp_dropped.add(dropped);
                            continue 'session;
                        }
                        // Bound the outbound burst so a continuous upload
                        // cannot starve inbound reply polling.
                        for _ in 1..V2_UDP_OUT_BURST {
                            let Ok((next_target, next_data, next_form)) = rx.try_recv() else {
                                break;
                            };
                            task_active
                                .store(start.elapsed().as_millis() as u64, Ordering::Release);
                            remember_reply_form(&mut reply_forms, next_target, next_form);
                            if !send_udp_datagram(
                                conn.as_ref(),
                                next_target,
                                next_data,
                                &task_drops,
                            ) {
                                if let Some(active) = conn.take() {
                                    let _ = tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close())
                                        .await;
                                }
                                if let Ok(mut slot) = task_opened.lock() {
                                    *slot = None;
                                }
                                reopen_after = udp_backoff_deadline();
                                let mut dropped = 0u64;
                                while rx.try_recv().is_ok() {
                                    dropped += 1;
                                }
                                task_drops.udp_dropped.add(dropped);
                                continue 'session;
                            }
                        }
                    }
                    V2UdpEvent::Out(None) => break,
                    V2UdpEvent::Reply(Ok(Some(reply))) => {
                        let (target_ip, src_port) = match &reply.target {
                            TargetAddr::Ipv4(ip, port) => (IpAddr::V4(*ip), *port),
                            TargetAddr::Domain(_, _) => {
                                task_drops.udp_dropped.incr();
                                continue;
                            }
                        };
                        task_active.store(start.elapsed().as_millis() as u64, Ordering::Release);
                        let src_ip = if src.ip().is_ipv4() {
                            target_ip
                        } else {
                            let peer = SocketAddr::new(target_ip, src_port);
                            reply_forms
                                .get(&peer)
                                .copied()
                                .unwrap_or(V2UdpReplyForm::Mapped)
                                .reply_source(target_ip)
                        };
                        if build_ip_udp_packet_into(
                            &mut reply_buf,
                            src_ip,
                            src_port,
                            src.ip(),
                            src.port(),
                            reply.data.as_ref(),
                        )
                        .is_some()
                        {
                            match tun_tx.try_send(std::mem::take(&mut reply_buf)) {
                                Ok(()) => reply_buf = reply_pool.take(),
                                Err(err) => {
                                    task_drops.tun_tx_full.incr();
                                    reply_buf = err.into_inner();
                                    if reply_buf.capacity() > V2_UDP_REPLY_BUF_RETAIN_CAP {
                                        reply_buf = reply_pool.take();
                                    }
                                }
                            }
                        } else {
                            task_drops.udp_dropped.incr();
                        }
                    }
                    V2UdpEvent::Reply(Ok(None)) => {
                        if let Some(active) = conn.take() {
                            let _ = tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close()).await;
                        }
                        if let Ok(mut slot) = task_opened.lock() {
                            *slot = None;
                        }
                        reopen_after = udp_backoff_deadline();
                        continue 'session;
                    }
                    V2UdpEvent::Reply(Err(err)) => {
                        debug!(%dst, error = %err, "v2 UDP stream closed");
                        if let Some(active) = conn.take() {
                            let _ = tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close()).await;
                        }
                        if let Ok(mut slot) = task_opened.lock() {
                            *slot = None;
                        }
                        reopen_after = udp_backoff_deadline();
                        continue 'session;
                    }
                }
            }

            let handle = task_opened.lock().ok().and_then(|mut slot| slot.take());
            if let Some(active) = conn {
                let _ = tokio::time::timeout(V2_CLOSE_TIMEOUT, active.close()).await;
            } else if let Some(handle) = handle {
                let _ =
                    tokio::time::timeout(V2_CLOSE_TIMEOUT, handle.mux.close_udp(handle.stream_id))
                        .await;
            }
            let mut dropped = 0u64;
            while rx.try_recv().is_ok() {
                dropped += 1;
            }
            task_drops.udp_dropped.add(dropped);
            reply_pool.put(reply_buf);
        });

        self.sessions.insert(
            key,
            V2NatEntry {
                tx,
                last_active_ms,
                finished,
                task,
                opened,
            },
        );
        self.sweep_cache.invalidate();
    }

    fn refresh_sweep_cache(&mut self, now_ms: u64) {
        let idle_ms = self.config.idle_timeout.as_millis() as u64;
        let mut deadline_ms: Option<u64> = None;
        for entry in self.sessions.values() {
            if entry.finished.load(Ordering::Acquire) || entry.task.is_finished() {
                deadline_ms = Some(now_ms);
                break;
            }
            let deadline = entry
                .last_active_ms
                .load(Ordering::Acquire)
                .saturating_add(idle_ms);
            deadline_ms = Some(deadline_ms.map_or(deadline, |min| min.min(deadline)));
        }
        self.sweep_cache = V2SweepCache {
            deadline_ms,
            computed_ms: now_ms,
            valid: true,
        };
    }

    /// Expires idle/finished NAT flows and calls `close_udp` for their streams.
    pub fn sweep_idle(&mut self) {
        let now_ms = self.now_ms();
        let idle_ms = self.config.idle_timeout.as_millis() as u64;
        let keys: Vec<SocketAddr> = self.sessions.keys().copied().collect();
        let mut removed = Vec::new();
        for key in keys {
            let alive = self.sessions.get(&key).is_some_and(|entry| {
                let last = entry.last_active_ms.load(Ordering::Acquire);
                !entry.finished.load(Ordering::Acquire)
                    && !entry.task.is_finished()
                    && now_ms.saturating_sub(last) < idle_ms
            });
            if !alive && let Some(entry) = self.sessions.remove(&key) {
                removed.push(entry);
            }
        }
        for entry in removed {
            let queued = entry.tx.max_capacity().saturating_sub(entry.tx.capacity()) as u64;
            if queued > 0 {
                self.drops.udp_dropped.add(queued);
            }
            let opened = entry.opened.lock().ok().and_then(|mut slot| slot.take());
            entry.task.abort();
            if let Some(handle) = opened {
                spawn_close_udp(handle);
            }
        }
        self.sweep_cache.invalidate();
    }

    /// Runs one idle sweep when due and returns the next sweep delay.
    pub fn sweep_if_due(&mut self) -> (bool, Option<u64>) {
        if self.finished_sessions.swap(false, Ordering::AcqRel) {
            self.sweep_cache.invalidate();
        }
        let now_ms = self.now_ms();
        if !self.sweep_cache.is_due(now_ms) && self.sweep_cache.needs_refresh(now_ms) {
            self.refresh_sweep_cache(now_ms);
        }
        if self.sweep_cache.is_due(now_ms) {
            self.sweep_idle();
            return (true, self.next_sweep_delay_ms());
        }
        (false, self.next_sweep_delay_ms())
    }

    /// Next timer delay needed for flow expiry or finished-task reaping.
    pub fn next_sweep_delay_ms(&mut self) -> Option<u64> {
        if self.finished_sessions.swap(false, Ordering::AcqRel) {
            self.sweep_cache.invalidate();
        }
        let now_ms = self.now_ms();
        if self.sweep_cache.valid {
            self.sweep_cache.delay_ms(now_ms)
        } else {
            self.refresh_sweep_cache(now_ms);
            self.sweep_cache.delay_ms(now_ms)
        }
    }

    /// Aborts every NAT flow, counts queued drops, and closes each stream.
    pub fn reset(&mut self) {
        let entries: Vec<V2NatEntry> = self.sessions.drain().map(|(_, entry)| entry).collect();
        for entry in entries {
            let queued = entry.tx.max_capacity().saturating_sub(entry.tx.capacity()) as u64;
            if queued > 0 {
                self.drops.udp_dropped.add(queued);
            }
            let opened = entry.opened.lock().ok().and_then(|mut slot| slot.take());
            entry.task.abort();
            if let Some(handle) = opened {
                spawn_close_udp(handle);
            }
        }
        self.sweep_cache.invalidate();
    }
}

impl Drop for V2UdpNatBridge {
    fn drop(&mut self) {
        let entries: Vec<V2NatEntry> = self.sessions.drain().map(|(_, entry)| entry).collect();
        for entry in entries {
            let queued = entry.tx.max_capacity().saturating_sub(entry.tx.capacity()) as u64;
            if queued > 0 {
                self.drops.udp_dropped.add(queued);
            }
            let opened = entry.opened.lock().ok().and_then(|mut slot| slot.take());
            entry.task.abort();
            if let Some(handle) = opened {
                spawn_close_udp(handle);
            }
        }
    }
}

fn udp_backoff_deadline() -> Option<Instant> {
    let now = Instant::now();
    Some(now.checked_add(V2_UDP_OPEN_BACKOFF).unwrap_or(now))
}

fn send_udp_datagram(
    conn: Option<&V2UdpConnection>,
    target: SocketAddr,
    data: Vec<u8>,
    drops: &DropCounters,
) -> bool {
    let Some(active) = conn else {
        drops.udp_dropped.incr();
        return false;
    };
    match active.send_to(target, data) {
        Ok(()) => true,
        Err(V2MuxError::QueueFull) => {
            drops.udp_mux_q.incr();
            true
        }
        Err(V2MuxError::PayloadTooLarge) => {
            drops.udp_payload_invalid.incr();
            true
        }
        Err(V2MuxError::Closed) => {
            drops.udp_dropped.incr();
            false
        }
        Err(err) => {
            debug!(error = %err, "v2 UDP send failed");
            drops.udp_dropped.incr();
            false
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Starts a loopback v2 server with a generated cert and returns its
    /// engine config plus the accept-loop task handle.
    pub(crate) async fn start_test_v2_server()
    -> (SocketAddr, Arc<V2EngineConfig>, tokio::task::JoinHandle<()>) {
        start_test_v2_server_with_direct_cap(None).await
    }

    /// Starts a loopback v2 server with an optional per-user Direct cap.
    pub(crate) async fn start_test_v2_server_with_direct_cap(
        max_direct_per_user: Option<usize>,
    ) -> (SocketAddr, Arc<V2EngineConfig>, tokio::task::JoinHandle<()>) {
        start_test_v2_server_inner(max_direct_per_user, None, None).await
    }

    /// Starts a loopback v2 server whose second TCP connection is reset
    /// immediately after accept, before the TLS handshake can complete.
    pub(crate) async fn start_test_v2_server_resetting_second_connection()
    -> (SocketAddr, Arc<V2EngineConfig>, tokio::task::JoinHandle<()>) {
        start_test_v2_server_inner(None, Some(2), None).await
    }

    /// Starts a loopback v2 server that handles the first connection and
    /// holds the second connection open without a TLS reply. The receiver
    /// signals when the second connection is accepted.
    pub(crate) async fn start_test_v2_server_stalling_second_connection() -> (
        SocketAddr,
        Arc<V2EngineConfig>,
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (stalled_tx, stalled_rx) = tokio::sync::oneshot::channel();
        let (addr, config, task) =
            start_test_v2_server_inner(None, None, Some((2, stalled_tx))).await;
        (addr, config, task, stalled_rx)
    }

    async fn start_test_v2_server_inner(
        max_direct_per_user: Option<usize>,
        reset_connection: Option<usize>,
        stall_connection: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
    ) -> (SocketAddr, Arc<V2EngineConfig>, tokio::task::JoinHandle<()>) {
        use beam_core::v2::auth::{IdentityStore, UserIdentity};
        use beam_core::v2::server::{V2ServerConfig, handle_connection};
        use beam_core::v2::tls::{build_server_config, encode_cert_pin, generate_self_signed};
        use tokio::net::TcpListener;

        const KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
        const SNI: &str = "whatsapp.net";
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test v2 server");
        let addr = listener.local_addr().expect("test v2 server addr");
        let (cert, key) = generate_self_signed(SNI).expect("self-signed cert");
        let pin = encode_cert_pin(&cert);
        let tls = build_server_config(cert, key).expect("server TLS config");
        let link = format!("beam2://{KEY_B64}@{addr}?sni={SNI}&pin={pin}");
        let parsed = beam_core::v2::link::parse(&link).expect("parse test v2 link");
        let identity = UserIdentity {
            name: "test".to_owned(),
            key: parsed.key.clone(),
        };
        let identities =
            Arc::new(IdentityStore::from_identities(vec![identity]).expect("identity store"));
        let mut server_config =
            V2ServerConfig::new(tls, identities).with_allow_private_egress(true);
        if let Some(cap) = max_direct_per_user {
            server_config = server_config.with_max_direct_per_user(cap);
        }
        let server_config = Arc::new(server_config);
        let task = tokio::spawn(async move {
            let mut accepted = 0usize;
            let mut stall_connection = stall_connection;
            let mut held = Vec::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepted += 1;
                if reset_connection == Some(accepted) {
                    let _ = stream.set_zero_linger();
                    drop(stream);
                    continue;
                }
                if stall_connection
                    .as_ref()
                    .is_some_and(|(index, _)| *index == accepted)
                {
                    if let Some((_, tx)) = stall_connection.take() {
                        let _ = tx.send(());
                    }
                    held.push(stream);
                    continue;
                }
                let config = Arc::clone(&server_config);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, config).await;
                });
            }
        });
        let config =
            Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 engine config"));
        (addr, config, task)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use tokio::time::timeout;

    const TEST_V2_LINK: &str = "beam2://\
AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw@203.0.113.10:8443?sni=whatsapp.net&\
pin=ERERERERERERERERERERERERERERERERERERERERERE";

    #[test]
    fn candidate_ips_deduplicates_in_order() {
        let a: SocketAddr = "127.0.0.1:443".parse().expect("v4 addr");
        let b: SocketAddr = "127.0.0.2:443".parse().expect("v4 addr");
        let c: SocketAddr = "127.0.0.1:8443".parse().expect("v4 addr");
        assert_eq!(
            candidate_ips(&[a, b, c]),
            vec![a.ip(), b.ip()],
            "duplicate candidate IPs collapse while preserving order"
        );
    }

    #[test]
    fn interactivity_updates_shared_v2_keepalive_power() {
        let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("test v2 link");
        let addr: SocketAddr = "203.0.113.10:8443".parse().expect("candidate");
        let config = Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 config"));
        let activity = Arc::new(TunnelActivity::new());
        activity.set_interactive(false);
        let transport = V2Transport::new(
            config,
            Some(Arc::clone(&activity)),
            Arc::new(DropCounters::default()),
        );
        assert!(transport.inner.keepalive.is_screen_off());
        transport.set_interactive(true);
        assert!(!transport.inner.keepalive.is_screen_off());
        transport.set_interactive(false);
        assert!(transport.inner.keepalive.is_screen_off());
    }

    #[test]
    fn candidate_update_replaces_shared_v2_candidates_and_rejects_empty() {
        let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("test v2 link");
        let first: SocketAddr = "203.0.113.10:8443".parse().expect("first candidate");
        let second: SocketAddr = "[2001:db8::1]:8443".parse().expect("second candidate");
        let next: SocketAddr = "198.51.100.7:8443".parse().expect("next candidate");

        let config =
            Arc::new(V2EngineConfig::from_link(&parsed, [first, second], None).expect("v2 config"));
        let v2 = V2Transport::new(Arc::clone(&config), None, Arc::new(DropCounters::default()));
        assert_eq!(config.server_candidates(), vec![first, second]);
        assert_eq!(config.server_candidate_ips(), vec![first.ip(), second.ip()]);

        assert!(v2.update_server_candidates(vec![next]));
        assert_eq!(config.server_candidates(), vec![next]);
        assert_eq!(config.server_candidate_ips(), vec![next.ip()]);
        assert_eq!(v2.server_candidates(), vec![next]);
        assert_eq!(v2.server_candidate_ips(), vec![next.ip()]);

        assert!(!config.update_server_candidates(Vec::new()));
        assert_eq!(config.server_candidates(), vec![next]);
        assert_eq!(v2.server_candidates(), vec![next]);
    }

    #[test]
    fn v2_connect_failure_maps_stages_and_kinds() {
        assert_eq!(DialFailureStage::TlsHandshake.as_str(), "tls_handshake");
        assert_eq!(
            v2_connect_failure(&V2MuxError::Timeout),
            DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            }
        );
        assert_eq!(
            v2_connect_failure(&V2MuxError::Client(V2ClientError::Timeout)),
            DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            }
        );
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert_eq!(
            v2_connect_failure(&V2MuxError::Client(V2ClientError::Io(refused))),
            DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            }
        );
        assert_eq!(
            v2_connect_failure(&V2MuxError::Client(V2ClientError::AuthRejected)),
            DialFailure {
                stage: DialFailureStage::TlsHandshake,
                kind: DialFailureKind::Other,
            }
        );
        assert_eq!(
            v2_connect_failure(&V2MuxError::Closed),
            DialFailure {
                stage: DialFailureStage::Upstream,
                kind: DialFailureKind::Other,
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_control_tcp_target_validates_and_round_trips() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind echo");
            let echo_addr = listener.local_addr().expect("echo addr");
            let echo_task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            for invalid in [
                TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 0),
                TargetAddr::Domain(String::new(), 53),
                TargetAddr::Domain("bad host".to_owned(), 53),
            ] {
                assert!(matches!(
                    transport.open_control_tcp_target(invalid).await,
                    Err(V2MuxError::InvalidTarget)
                ));
            }
            assert!(
                !transport.is_connected().await,
                "invalid targets must fail before any connect"
            );

            let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo_addr.port());
            let mut stream = transport
                .open_control_tcp_target(target)
                .await
                .expect("open control tcp");
            stream
                .write_all(b"control-tcp")
                .await
                .expect("write control tcp");
            let mut received = [0u8; 11];
            stream
                .read_exact(&mut received)
                .await
                .expect("read control tcp");
            assert_eq!(&received, b"control-tcp");

            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routed_tcp_control_first_and_heavy_destination_direct() {
        use beam_core::v2::BULK_THRESHOLD_BYTES;
        use beam_core::v2::frame::TargetAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let (sink, sink_task) = spawn_test_sink().await;
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            let echo_target = TargetAddr::try_from(echo).expect("echo target");
            let sink_target = TargetAddr::try_from(sink).expect("sink target");

            let mut small = transport
                .open_tcp_admitted(echo, V2GateAdmission::Normal)
                .await
                .expect("small control flow");
            small.write_all(b"interactive").await.expect("write small");
            let mut reply = [0u8; 11];
            small
                .read_exact(&mut reply)
                .await
                .expect("read small reply");
            assert_eq!(&reply, b"interactive");

            let mux = transport.ensure_connected().await.expect("connect mux");
            assert_eq!(mux.bulk_epoch(), 0, "small flow must not create Bulk lane");
            assert_eq!(mux.control_stream_count(), 1);
            assert!(!mux.is_destination_heavy(&echo_target));

            let mut heavy = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("heavy control flow");
            assert_eq!(mux.bulk_epoch(), 0);
            assert_eq!(mux.control_stream_count(), 2);
            let chunk = vec![0x5au8; 16 * 1024];
            let mut remaining = BULK_THRESHOLD_BYTES;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                heavy
                    .write_all(&chunk[..n])
                    .await
                    .expect("write heavy bytes");
                remaining -= n;
            }
            assert!(
                mux.is_destination_heavy(&sink_target),
                "256 KiB must mark destination heavy"
            );
            heavy
                .write_all(b"still-open")
                .await
                .expect("in-flight Control stream must stay open");
            assert_eq!(
                mux.control_stream_count(),
                2,
                "in-flight Control stream must not be replaced"
            );

            let mut heavy_next = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("heavy destination Direct flow");
            assert_eq!(
                mux.bulk_epoch(),
                0,
                "heavy destination must use Direct without creating a Bulk lane"
            );
            assert_eq!(
                mux.control_stream_count(),
                2,
                "heavy flow must not consume a Control slot"
            );
            heavy_next
                .write_all(b"direct-data")
                .await
                .expect("write heavy Direct flow");

            let mut small_next = transport
                .open_tcp_admitted(echo, V2GateAdmission::Normal)
                .await
                .expect("second small flow");
            assert_eq!(
                mux.bulk_epoch(),
                0,
                "Control flow must not create a Bulk lane"
            );
            assert_eq!(
                mux.control_stream_count(),
                3,
                "destination A must still open on Control"
            );
            small_next.write_all(b"a").await.expect("write A");
            let mut a_reply = [0u8; 1];
            small_next.read_exact(&mut a_reply).await.expect("read A");
            assert_eq!(&a_reply, b"a");

            drop(small_next);
            drop(small);
            drop(heavy);
            drop(heavy_next);
            transport.reset().await;
            echo_task.abort();
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn routed_tcp_control_headroom_falls_back_to_bulk() {
        use beam_core::v2::client::V2ClientConfig;
        use beam_core::v2::frame::TargetAddr;
        use beam_core::v2::mux::CONTROL_RESERVED_STREAMS;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let limit = CONTROL_RESERVED_STREAMS + 3;
            let source = config.client();
            let client = V2ClientConfig::new(
                Arc::clone(&source.tls),
                source.sni.clone(),
                source.key.clone(),
            )
            .with_max_streams_per_lane(limit);
            let config = Arc::new(V2EngineConfig::new(client, config.server_candidates()));
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            let mux = transport.ensure_connected().await.expect("connect mux");
            let target = TargetAddr::try_from(echo).expect("echo target");

            let mut held = Vec::new();
            for _ in 0..limit - CONTROL_RESERVED_STREAMS {
                held.push(
                    transport
                        .open_control_tcp_target(target.clone())
                        .await
                        .expect("forced Control flow"),
                );
            }
            assert_eq!(mux.control_stream_count(), 3);

            let mut fallback = transport
                .open_tcp_admitted(echo, V2GateAdmission::Normal)
                .await
                .expect("headroom fallback Bulk flow");
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "exhausted Control headroom must route new TCP to Bulk"
            );
            assert_eq!(
                mux.control_stream_count(),
                3,
                "fallback Bulk flow must not consume a reserved Control slot"
            );

            let doh_like = transport
                .open_control_tcp_target(target.clone())
                .await
                .expect("reserved Control slot must remain usable");
            assert_eq!(mux.control_stream_count(), 4);
            drop(doh_like);
            assert_eq!(mux.control_stream_count(), 3);

            drop(held.pop().expect("held Control stream"));
            assert_eq!(mux.control_stream_count(), 2);
            let mut routed_control = transport
                .open_tcp_admitted(echo, V2GateAdmission::Normal)
                .await
                .expect("restored Control headroom flow");
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "restored Control open must not create a fresh Bulk lane"
            );
            assert_eq!(mux.control_stream_count(), 3);
            routed_control
                .write_all(b"ok")
                .await
                .expect("write routed Control");
            fallback
                .write_all(b"bulk-ok")
                .await
                .expect("write fallback Bulk");

            drop(routed_control);
            drop(fallback);
            drop(held);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reset_aborts_mux_immediately_while_handles_hold_arc() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            let mux = transport.ensure_connected().await.expect("connect mux");
            let stream = transport
                .open_tcp(SocketAddr::from(([127, 0, 0, 1], 9)))
                .await
                .expect("open tcp");
            let udp = transport
                .open_udp(SocketAddr::from(([127, 0, 0, 1], 9)))
                .await
                .expect("open udp");
            assert!(!mux.is_closed());

            // Keep the mux and UDP handle Arcs alive across reset: abort must
            // not wait for ownership of every stream/handle.
            transport.reset().await;
            assert!(mux.is_closed(), "reset must abort the mux promptly");
            assert!(!transport.is_connected().await);
            drop(stream);
            udp.close()
                .await
                .expect("closing a UDP stream after mux abort is a no-op");
            drop(mux);
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    async fn spawn_test_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo");
        let addr = listener.local_addr().expect("echo addr");
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    async fn spawn_test_sink() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sink");
        let addr = listener.local_addr().expect("sink addr");
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
            }
        });
        (addr, task)
    }

    async fn spawn_counting_sink() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind counting sink");
        let addr = listener.local_addr().expect("counting sink addr");
        let total = Arc::new(AtomicUsize::new(0));
        let task_total = Arc::clone(&total);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let total = Arc::clone(&task_total);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                total.fetch_add(n, Ordering::AcqRel);
                            }
                        }
                    }
                });
            }
        });
        (addr, total, task)
    }

    async fn spawn_counting_accept_sink() -> (
        SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind accept-counting sink");
        let addr = listener.local_addr().expect("accept-counting sink addr");
        let total = Arc::new(AtomicUsize::new(0));
        let accepts = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let task_total = Arc::clone(&total);
        let task_accepts = Arc::clone(&accepts);
        let task_active = Arc::clone(&active);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                task_accepts.fetch_add(1, Ordering::AcqRel);
                task_active.fetch_add(1, Ordering::AcqRel);
                let total = Arc::clone(&task_total);
                let active = Arc::clone(&task_active);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16 * 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                total.fetch_add(n, Ordering::AcqRel);
                            }
                        }
                    }
                    active.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });
        (addr, total, accepts, active, task)
    }

    async fn write_heavy_control_flow(transport: &V2Transport, sink: SocketAddr) -> V2TcpStream {
        use tokio::io::AsyncWriteExt;
        let mut stream = transport
            .open_tcp_admitted(sink, V2GateAdmission::Normal)
            .await
            .expect("open Control flow");
        let chunk = vec![0x5a; 16 * 1024];
        for _ in 0..16 {
            stream.write_all(&chunk).await.expect("write heavy bytes");
        }
        stream
    }

    async fn wait_for_preopen_cache(transport: &V2Transport, target: &TargetAddr) {
        timeout(Duration::from_secs(5), async {
            loop {
                let ready = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .cached
                    .as_ref()
                    .is_some_and(|cached| &cached.target == target);
                if ready {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-open cache timeout");
    }

    async fn wait_for_sink_bytes(total: &AtomicUsize, expected: usize) {
        timeout(Duration::from_secs(5), async {
            while total.load(Ordering::Acquire) < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("sink byte timeout");
    }

    async fn wait_for_preopen_idle(transport: &V2Transport) {
        timeout(Duration::from_secs(5), async {
            loop {
                let idle = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .in_flight
                    .is_none();
                if idle {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-open idle timeout");
    }

    async fn wait_for_counter_equal(counter: &AtomicUsize, expected: usize, what: &str) {
        timeout(Duration::from_secs(5), async {
            while counter.load(Ordering::Acquire) != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(what);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_fresh_open_records_success_once_and_clears_outage() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );

            let mux = transport
                .ensure_connected()
                .await
                .expect("connect control mux");
            assert_eq!(mux.bulk_epoch(), 0);
            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            assert!(gate.outage_active(Some(&activity)));

            let stream = transport.open_tcp(echo).await.expect("fresh bulk open");
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "fresh Bulk open must install a new lane epoch"
            );
            assert!(
                !gate.outage_active(Some(&activity)),
                "fresh Bulk success must clear the outage gate"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert!(activity.last_success_age().is_some());
            assert!(!mux.is_closed());

            activity.record_dial_failure(failure);
            assert_eq!(activity.consecutive_failure_count(), 1);
            let stream2 = transport.open_tcp(echo).await.expect("reused bulk open");
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "reused Bulk open must keep the lane epoch"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                1,
                "reused Bulk open must not record another dial success"
            );
            drop(stream2);
            drop(stream);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_local_limit_on_warm_lane_keeps_outage_and_records_nothing() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let client = V2ClientConfig::new(
                Arc::clone(&config.client().tls),
                config.client().sni.clone(),
                config.client().key.clone(),
            )
            .with_max_streams_per_lane(1);
            let limited_config = Arc::new(V2EngineConfig::new(client, config.server_candidates()));
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                limited_config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );
            let mux = transport
                .ensure_connected()
                .await
                .expect("connect control mux");
            let first_stream = transport.open_tcp(echo).await.expect("fresh bulk open");
            assert_eq!(mux.bulk_epoch(), 1);

            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            assert!(gate.outage_active(Some(&activity)));
            let failures_before = activity.dial_failure_count();

            let err = match transport.open_tcp(echo).await {
                Ok(_) => panic!("warm bulk lane limit must reject"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::LimitReached));
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "local limit must reuse the warm Bulk lane"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                crate::engine::OUTAGE_BACKOFF_STREAK,
                "local limit must not record a dial success"
            );
            assert_eq!(
                activity.dial_failure_count(),
                failures_before,
                "local limit must not record an upstream dial failure"
            );
            assert!(
                gate.outage_active(Some(&activity)),
                "local limit must not clear the outage gate"
            );

            drop(first_stream);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_closed_retries_same_mux_and_keeps_control_alive() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let mux = transport.ensure_connected().await.expect("connect mux");
            let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, echo.port());
            let mut control = transport
                .open_control_tcp_target(target)
                .await
                .expect("open control stream");
            control
                .write_all(b"control-a")
                .await
                .expect("write control");
            let mut control_buf = [0u8; 9];
            tokio::time::timeout(Duration::from_secs(5), control.read_exact(&mut control_buf))
                .await
                .expect("control read timeout")
                .expect("read control");
            assert_eq!(&control_buf, b"control-a");

            let warm_bulk = transport.open_tcp(echo).await.expect("initial bulk");
            let bulk_epoch = mux.bulk_epoch();
            activity.record_dial_failure(DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            });
            assert_eq!(activity.consecutive_failure_count(), 1);

            transport.fail_next_bulk_open_closed_for_test();
            let mut bulk = tokio::time::timeout(Duration::from_secs(5), transport.open_tcp(echo))
                .await
                .expect("bulk retry timeout")
                .expect("Bulk Closed retry must succeed");
            assert!(
                !mux.is_closed(),
                "Bulk Closed must not abort the live Control lane"
            );
            let current = transport.ensure_connected().await.expect("current mux");
            assert!(Arc::ptr_eq(&mux, &current), "retry must keep the same mux");
            assert_eq!(
                mux.bulk_epoch(),
                bulk_epoch,
                "reused Bulk retry must not create a new lane"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                1,
                "reused Bulk retry must not record a dial success"
            );

            control
                .write_all(b"control-b")
                .await
                .expect("write control after retry");
            let mut control_buf = [0u8; 9];
            tokio::time::timeout(Duration::from_secs(5), control.read_exact(&mut control_buf))
                .await
                .expect("control read timeout")
                .expect("read control after retry");
            assert_eq!(&control_buf, b"control-b");

            bulk.write_all(b"bulk-ok").await.expect("write bulk");
            let mut bulk_buf = [0u8; 7];
            tokio::time::timeout(Duration::from_secs(5), bulk.read_exact(&mut bulk_buf))
                .await
                .expect("bulk read timeout")
                .expect("read bulk");
            assert_eq!(&bulk_buf, b"bulk-ok");

            drop(bulk);
            drop(warm_bulk);
            drop(control);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn normal_admission_rejected_during_outage_with_live_mux() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            let drops = Arc::new(DropCounters::default());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::clone(&drops),
                Some(Arc::clone(&gate)),
            );
            let mux = transport
                .ensure_connected()
                .await
                .expect("connect control mux");
            assert_eq!(mux.bulk_epoch(), 0, "Bulk lane is cold/closed");
            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            assert!(gate.outage_active(Some(&activity)));
            let throttled_before = drops.dial_throttled.get();

            let err = match transport
                .open_tcp_admitted(echo, V2GateAdmission::Normal)
                .await
            {
                Ok(_) => panic!("Normal admission must be rejected during outage"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::Closed));
            assert_eq!(drops.dial_throttled.get(), throttled_before + 1);
            assert_eq!(
                mux.bulk_epoch(),
                0,
                "rejected Normal flow must not dial a fresh Bulk lane"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                crate::engine::OUTAGE_BACKOFF_STREAK,
                "rejected Normal flow must not clear the outage streak"
            );
            assert!(gate.outage_active(Some(&activity)));
            assert!(!mux.is_closed(), "live Control mux must stay usable");

            let mut probe = transport
                .open_tcp_admitted(echo, V2GateAdmission::OutageProbe)
                .await
                .expect("OutageProbe must remain allowed");
            assert_eq!(mux.bulk_epoch(), 1, "OutageProbe dials the Bulk lane");
            assert_eq!(drops.dial_throttled.get(), throttled_before + 1);
            assert!(
                !gate.outage_active(Some(&activity)),
                "fresh Bulk success must clear the outage gate"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);
            probe.write_all(b"probe-ok").await.expect("write probe");
            let mut buf = [0u8; 8];
            tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut buf))
                .await
                .expect("probe read timeout")
                .expect("read probe");
            assert_eq!(&buf, b"probe-ok");

            drop(probe);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outage_probe_replaces_live_bulk_lane_and_clears_outage() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );
            let old_mux = transport
                .ensure_connected()
                .await
                .expect("connect control mux");
            let warm_bulk = transport.open_tcp(echo).await.expect("open live bulk lane");
            assert_eq!(old_mux.bulk_epoch(), 1);
            let old_mux_generation = transport.mux_generation();

            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            assert!(gate.outage_active(Some(&activity)));
            let failures_before = activity.dial_failure_count();

            let mut probe = transport
                .open_tcp_admitted(echo, V2GateAdmission::OutageProbe)
                .await
                .expect("outage probe must dial a fresh mux and Bulk lane");
            assert!(
                transport.mux_generation() > old_mux_generation,
                "probe must install a new mux generation"
            );
            let current = transport.ensure_connected().await.expect("new mux");
            assert!(!Arc::ptr_eq(&old_mux, &current));
            assert!(old_mux.is_closed(), "probe must drop the old mux");
            assert_eq!(current.bulk_epoch(), 1, "probe must dial a fresh Bulk lane");
            assert!(!gate.outage_active(Some(&activity)));
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert_eq!(activity.dial_failure_count(), failures_before);

            probe.write_all(b"probe-fresh").await.expect("write probe");
            let mut buf = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut buf))
                .await
                .expect("probe read timeout")
                .expect("read probe");
            assert_eq!(&buf, b"probe-fresh");

            drop(probe);
            drop(warm_bulk);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outage_probe_bulk_failure_after_control_connect_keeps_outage_active() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) =
                test_support::start_test_v2_server_resetting_second_connection().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );
            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            assert!(gate.outage_active(Some(&activity)));
            let failures_before = activity.dial_failure_count();
            let target = SocketAddr::from(([127, 0, 0, 1], 9));

            let probe = transport
                .open_tcp_admitted(target, V2GateAdmission::OutageProbe)
                .await;
            assert!(
                probe.is_err(),
                "Bulk failure after Control success must fail the probe"
            );
            assert!(
                gate.outage_active(Some(&activity)),
                "failed probe must not clear the outage gate"
            );
            assert_eq!(
                activity.dial_failure_count(),
                failures_before + 1,
                "failed probe must record one dial failure"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                crate::engine::OUTAGE_BACKOFF_STREAK + 1,
                "failed probe must not reset the failure streak"
            );

            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn budgeted_control_open_deadline_records_timeout_dial_failure() {
        use beam_core::v2::link;
        use tokio::net::TcpListener;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind blackhole listener");
            let addr = listener.local_addr().expect("blackhole addr");
            let hold = tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                }
            });
            let link_str = TEST_V2_LINK.replace("203.0.113.10:8443", &addr.to_string());
            let parsed = link::parse(&link_str).expect("parse test link");
            let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
            client.connect_timeout = Duration::from_secs(5);
            client.handshake_timeout = Duration::from_secs(5);
            let config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [addr]));
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
            let started = Instant::now();
            let err = match transport
                .open_control_tcp_target_with_generation_budgeted(target, deadline)
                .await
            {
                Ok(_) => panic!("blackholed connect must hit the caller deadline"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::Timeout));
            assert!(
                started.elapsed() >= Duration::from_millis(100),
                "deadline must bound the connect, took {:?}",
                started.elapsed()
            );
            assert_eq!(activity.dial_failure_count(), 1);
            assert_eq!(activity.consecutive_failure_count(), 1);
            assert_eq!(
                activity.last_failure(),
                Some(DialFailure {
                    stage: DialFailureStage::TcpConnect,
                    kind: DialFailureKind::Timeout,
                })
            );
            hold.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn budgeted_open_waiting_on_connect_lock_records_timeout_failure() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("parse test link");
            let addr: SocketAddr = "203.0.113.10:8443".parse().expect("candidate");
            let config =
                Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 config"));
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let connect_lock = transport.lock_connect_for_test().await;
            let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
            let err = match transport
                .open_control_tcp_target_with_generation_budgeted(target, deadline)
                .await
            {
                Ok(_) => panic!("locked connect must hit the deadline"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::Timeout));
            assert_eq!(
                activity.dial_failure_count(),
                1,
                "deadline before connect must record one dial failure"
            );
            assert_eq!(activity.consecutive_failure_count(), 1);
            assert_eq!(
                activity.last_failure(),
                Some(DialFailure {
                    stage: DialFailureStage::TcpConnect,
                    kind: DialFailureKind::Timeout,
                })
            );
            drop(connect_lock);
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn budgeted_open_deadline_after_connect_does_not_record_dial_failure() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            transport.set_post_connect_delay_for_test(Duration::from_secs(5));
            let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            let err = match transport
                .open_control_tcp_target_with_generation_budgeted(target, deadline)
                .await
            {
                Ok(_) => panic!("post-connect delay must hit the caller deadline"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::Timeout));
            assert_eq!(
                activity.dial_failure_count(),
                0,
                "deadline after successful connect must not record a dial failure"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert_eq!(activity.last_failure(), None);
            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_budgeted_open_before_deadline_does_not_record_dial_failure() {
        use beam_core::v2::link;
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind blackhole listener");
            let addr = listener.local_addr().expect("blackhole addr");
            let (accepted_tx, accepted_rx) = oneshot::channel();
            let hold = tokio::spawn(async move {
                let mut held = Vec::new();
                let mut accepted_tx = Some(accepted_tx);
                while let Ok((stream, _)) = listener.accept().await {
                    if let Some(tx) = accepted_tx.take() {
                        let _ = tx.send(());
                    }
                    held.push(stream);
                }
            });
            let link_str = TEST_V2_LINK.replace("203.0.113.10:8443", &addr.to_string());
            let parsed = link::parse(&link_str).expect("parse test link");
            let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
            client.connect_timeout = Duration::from_secs(5);
            client.handshake_timeout = Duration::from_secs(5);
            let config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [addr]));
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let open = tokio::spawn({
                let transport = transport.clone();
                async move {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    transport
                        .open_control_tcp_target_with_generation_budgeted(
                            TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443),
                            deadline,
                        )
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), accepted_rx)
                .await
                .expect("connect did not reach server")
                .expect("accept signal");
            open.abort();
            let _ = open.await;

            assert_eq!(
                activity.dial_failure_count(),
                0,
                "early budgeted cancellation must not record a failed dial"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);
            hold.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_cold_bulk_opens_record_dial_success_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let mux = transport
                .ensure_connected()
                .await
                .expect("connect control mux");
            assert_eq!(mux.bulk_epoch(), 0, "Bulk lane is cold");
            activity.record_dial_failure(DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            });
            assert_eq!(activity.consecutive_failure_count(), 1);

            let first_transport = transport.clone();
            let second_transport = transport.clone();
            let (first, second) = tokio::join!(
                tokio::spawn(async move { first_transport.open_tcp(echo).await }),
                tokio::spawn(async move { second_transport.open_tcp(echo).await }),
            );
            let mut first = first
                .expect("first task join")
                .expect("first cold Bulk open");
            let mut second = second
                .expect("second task join")
                .expect("second cold Bulk open");
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "concurrent cold Bulk opens must share one fresh handshake"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                0,
                "the single fresh Bulk handshake records dial success"
            );
            assert!(activity.last_success_age().is_some());

            first.write_all(b"first").await.expect("write first");
            let mut first_buf = [0u8; 5];
            tokio::time::timeout(Duration::from_secs(5), first.read_exact(&mut first_buf))
                .await
                .expect("first read timeout")
                .expect("read first");
            assert_eq!(&first_buf, b"first");
            second.write_all(b"second").await.expect("write second");
            let mut second_buf = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut second_buf))
                .await
                .expect("second read timeout")
                .expect("read second");
            assert_eq!(&second_buf, b"second");

            drop(first);
            drop(second);
            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_outage_probe_connect_records_dial_failure() {
        use beam_core::v2::link;
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind blackhole listener");
            let addr = listener.local_addr().expect("blackhole addr");
            let (accepted_tx, accepted_rx) = oneshot::channel();
            let hold = tokio::spawn(async move {
                let mut held = Vec::new();
                let mut accepted_tx = Some(accepted_tx);
                while let Ok((stream, _)) = listener.accept().await {
                    if let Some(tx) = accepted_tx.take() {
                        let _ = tx.send(());
                    }
                    held.push(stream);
                }
            });
            let link_str = TEST_V2_LINK.replace("203.0.113.10:8443", &addr.to_string());
            let parsed = link::parse(&link_str).expect("parse test link");
            let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
            client.connect_timeout = Duration::from_secs(5);
            client.handshake_timeout = Duration::from_secs(5);
            let config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [addr]));
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );
            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            let failures_before = activity.dial_failure_count();
            assert!(gate.outage_active(Some(&activity)));

            let connect = tokio::spawn({
                let transport = transport.clone();
                async move {
                    transport
                        .open_tcp_admitted(addr, V2GateAdmission::OutageProbe)
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), accepted_rx)
                .await
                .expect("connect did not reach server")
                .expect("accept signal");
            connect.abort();
            let _ = connect.await;

            assert_eq!(
                activity.dial_failure_count(),
                failures_before + 1,
                "cancelled outage probe must record one failed dial"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                crate::engine::OUTAGE_BACKOFF_STREAK + 1,
                "cancelled probe must rebuild the outage streak"
            );
            assert!(gate.outage_active(Some(&activity)));
            hold.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_outage_probe_bulk_handshake_records_one_dial_failure() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task, stalled_rx) =
                test_support::start_test_v2_server_stalling_second_connection().await;
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );
            let failure = DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            };
            for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
                activity.record_dial_failure(failure);
            }
            let failures_before = activity.dial_failure_count();
            assert!(gate.outage_active(Some(&activity)));
            let target = SocketAddr::from(([127, 0, 0, 1], 9));
            let probe = tokio::spawn({
                let transport = transport.clone();
                async move {
                    transport
                        .open_tcp_admitted(target, V2GateAdmission::OutageProbe)
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), stalled_rx)
                .await
                .expect("Bulk handshake did not start")
                .expect("second connection signal");
            probe.abort();
            let _ = probe.await;

            assert_eq!(
                activity.dial_failure_count(),
                failures_before + 1,
                "aborted Bulk probe must record exactly one dial failure"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                crate::engine::OUTAGE_BACKOFF_STREAK + 1,
                "aborted Bulk probe must extend the failure streak once"
            );
            assert_eq!(
                activity.last_failure(),
                Some(DialFailure {
                    stage: DialFailureStage::TcpConnect,
                    kind: DialFailureKind::Timeout,
                })
            );
            assert!(
                gate.outage_active(Some(&activity)),
                "aborted Bulk probe must keep the outage gate active"
            );

            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_normal_open_does_not_record_dial_failure() {
        use beam_core::v2::link;
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind blackhole listener");
            let addr = listener.local_addr().expect("blackhole addr");
            let (accepted_tx, accepted_rx) = oneshot::channel();
            let hold = tokio::spawn(async move {
                let mut held = Vec::new();
                let mut accepted_tx = Some(accepted_tx);
                while let Ok((stream, _)) = listener.accept().await {
                    if let Some(tx) = accepted_tx.take() {
                        let _ = tx.send(());
                    }
                    held.push(stream);
                }
            });
            let link_str = TEST_V2_LINK.replace("203.0.113.10:8443", &addr.to_string());
            let parsed = link::parse(&link_str).expect("parse test link");
            let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
            client.connect_timeout = Duration::from_secs(5);
            client.handshake_timeout = Duration::from_secs(5);
            let config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [addr]));
            let activity = Arc::new(TunnelActivity::new());
            let gate = Arc::new(DialGate::new(4, Instant::now()));
            let transport = V2Transport::new_with_gate(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
                Some(Arc::clone(&gate)),
            );

            let open = tokio::spawn({
                let transport = transport.clone();
                async move {
                    transport
                        .open_tcp_admitted(addr, V2GateAdmission::Normal)
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), accepted_rx)
                .await
                .expect("connect did not reach server")
                .expect("accept signal");
            open.abort();
            let _ = open.await;

            assert_eq!(
                activity.dial_failure_count(),
                0,
                "reset-cancelled normal open must not record a failed dial"
            );
            assert_eq!(
                activity.consecutive_failure_count(),
                0,
                "reset-cancelled normal open must not extend the outage streak"
            );
            assert!(!gate.outage_active(Some(&activity)));
            hold.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_nat_bridge_services_replies_under_outbound_flood() {
        use tokio::net::UdpSocket;

        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let echo = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp echo");
            let echo_addr = echo.local_addr().expect("udp echo addr");
            let echo_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((len, peer)) = echo.recv_from(&mut buf).await else {
                        break;
                    };
                    let _ = echo.send_to(&buf[..len], peer).await;
                }
            });
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            let (tun_tx, mut tun_rx) = mpsc::channel(64);
            let bridge = V2UdpNatBridge::new(
                transport,
                UdpBridgeConfig::default(),
                tun_tx,
                Arc::new(Notify::new()),
                Arc::new(DropCounters::default()),
                None,
            );
            let bridge = Arc::new(Mutex::new(bridge));
            let src = SocketAddr::from(([10, 0, 0, 2], 40_000));
            let stop = Arc::new(AtomicBool::new(false));
            let feeder_bridge = Arc::clone(&bridge);
            let feeder_stop = Arc::clone(&stop);
            let runtime = tokio::runtime::Handle::current();
            let feeder = std::thread::spawn(move || {
                let _entered = runtime.enter();
                let mut guard = feeder_bridge.lock().unwrap_or_else(|p| p.into_inner());
                while !feeder_stop.load(Ordering::Acquire) {
                    guard.handle_datagram(src, echo_addr, b"flood");
                }
            });

            let reply = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let packet = tun_rx.recv().await.expect("tun reply channel open");
                    let Some(ip) = crate::packet::parse_ip(&packet) else {
                        continue;
                    };
                    let Some(udp) = crate::packet::parse_udp(ip.payload) else {
                        continue;
                    };
                    return udp.payload.to_vec();
                }
            })
            .await;

            stop.store(true, Ordering::Release);
            feeder.join().expect("feeder join");
            bridge.lock().unwrap_or_else(|p| p.into_inner()).reset();
            echo_task.abort();
            server_task.abort();
            assert_eq!(
                reply.expect("inbound reply starved by continuous outbound traffic"),
                b"flood"
            );
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn socket_normalization_matches_router_mapped_and_compatible_rules() {
        for (literal, expected) in [
            ("[::ffff:8.8.8.8]:443", "8.8.8.8:443"),
            ("[::8.8.4.4]:53", "8.8.4.4:53"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
            ("[::1]:443", "[::1]:443"),
            ("[::]:443", "[::]:443"),
        ] {
            let input: SocketAddr = literal.parse().expect("input socket");
            let expected: SocketAddr = expected.parse().expect("expected socket");
            assert_eq!(normalize_socket_addr(input), expected, "{literal}");
        }
        assert_eq!(
            reply_source_ip(
                "::ffff:127.0.0.1".parse().expect("mapped"),
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            ),
            "::ffff:127.0.0.1".parse::<IpAddr>().expect("mapped")
        );
        assert_eq!(
            reply_source_ip(
                "::127.0.0.1".parse().expect("compatible"),
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            ),
            "::127.0.0.1".parse::<IpAddr>().expect("compatible")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mapped_and_compatible_tcp_targets_work_and_genuine_ipv6_stays_rejected() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::time::timeout(Duration::from_secs(10), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (echo, echo_task) = spawn_test_echo().await;
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            for (label, target) in [
                (
                    "mapped",
                    format!("[::ffff:127.0.0.1]:{}", echo.port())
                        .parse::<SocketAddr>()
                        .expect("mapped target"),
                ),
                (
                    "compatible",
                    format!("[::127.0.0.1]:{}", echo.port())
                        .parse::<SocketAddr>()
                        .expect("compatible target"),
                ),
            ] {
                let mut stream = timeout(Duration::from_secs(5), transport.open_tcp(target))
                    .await
                    .expect("mapped TCP open timeout")
                    .unwrap_or_else(|err| panic!("{label} TCP target must open: {err}"));
                stream
                    .write_all(label.as_bytes())
                    .await
                    .expect("write mapped TCP");
                let mut received = vec![0u8; label.len()];
                timeout(Duration::from_secs(5), stream.read_exact(&mut received))
                    .await
                    .expect("mapped TCP read timeout")
                    .expect("read mapped TCP");
                assert_eq!(received, label.as_bytes(), "{label} TCP round trip");
            }

            for rejected in ["[2001:db8::1]:443", "[::1]:443", "[::]:443"] {
                let target: SocketAddr = rejected.parse().expect("rejected socket");
                assert!(
                    matches!(
                        transport.open_tcp(target).await,
                        Err(V2MuxError::Ipv6Unsupported)
                    ),
                    "{rejected} TCP target must stay Ipv6Unsupported"
                );
                assert!(
                    matches!(
                        transport.open_udp(target).await,
                        Err(V2MuxError::Ipv6Unsupported)
                    ),
                    "{rejected} UDP target must stay Ipv6Unsupported"
                );
            }

            transport.reset().await;
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_mapped_ipv6_target_round_trips_and_genuine_ipv6_is_dropped() {
        use tokio::net::UdpSocket;

        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let echo = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind udp echo");
            let echo_addr = echo.local_addr().expect("udp echo addr");
            let echo_task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((len, peer)) = echo.recv_from(&mut buf).await else {
                        break;
                    };
                    let _ = echo.send_to(&buf[..len], peer).await;
                }
            });
            let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
            let drops = Arc::new(DropCounters::default());
            let (tun_tx, mut tun_rx) = mpsc::channel(16);
            let mut bridge = V2UdpNatBridge::new(
                transport,
                UdpBridgeConfig::default(),
                tun_tx,
                Arc::new(Notify::new()),
                Arc::clone(&drops),
                None,
            );
            let src: SocketAddr = "[fd00:be:a::2]:40000".parse().expect("v6 source");
            let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", echo_addr.port())
                .parse()
                .expect("mapped dst");
            bridge.handle_datagram(src, mapped, b"mapped-udp");
            let reply = timeout(Duration::from_secs(3), async {
                loop {
                    let packet = tun_rx.recv().await.expect("tun reply channel open");
                    let Some(ip) = crate::packet::parse_ip(&packet) else {
                        continue;
                    };
                    let Some(udp) = crate::packet::parse_udp(ip.payload) else {
                        continue;
                    };
                    return (ip.src_ip, ip.dst_ip, udp.dst_port, udp.payload.to_vec());
                }
            })
            .await
            .expect("mapped UDP reply timeout");
            assert_eq!(
                reply.0,
                IpAddr::V6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                "reply source keeps the mapped IPv6 flow form"
            );
            assert_eq!(
                reply.1,
                src.ip(),
                "reply destination returns to local IPv6 source"
            );
            assert_eq!(reply.2, src.port());
            assert_eq!(reply.3, b"mapped-udp");

            let dropped_before = drops.snapshot().udp_dropped;
            let genuine: SocketAddr = "[2001:db8::1]:53".parse().expect("genuine v6");
            bridge.handle_datagram(src, genuine, b"genuine-v6");
            assert_eq!(
                drops.snapshot().udp_dropped,
                dropped_before + 1,
                "genuine IPv6 UDP target must be dropped"
            );
            bridge.reset();
            echo_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[test]
    fn direct_error_classification_uses_long_explicit_and_short_ambiguous_backoff() {
        assert_eq!(
            direct_fallback_cooldown(&DirectError::Unsupported),
            Some(DIRECT_UNSUPPORTED_TTL)
        );
        assert_eq!(
            direct_fallback_cooldown(&DirectError::Ambiguous),
            Some(DIRECT_AMBIGUOUS_TTL)
        );
        assert_eq!(direct_fallback_cooldown(&DirectError::Limit), None);
        assert_eq!(direct_fallback_cooldown(&DirectError::Rejected), None);
        assert_eq!(DIRECT_UNSUPPORTED_TTL, Duration::from_secs(60));
        assert_eq!(DIRECT_AMBIGUOUS_TTL, Duration::from_secs(5));

        for error in [
            DirectError::Unsupported,
            DirectError::Ambiguous,
            DirectError::Limit,
            DirectError::Rejected,
            DirectError::InvalidTarget,
        ] {
            let mapped = map_direct_error(error);
            assert!(
                !is_upstream_dial_failure(&mapped),
                "non-client Direct errors must not count as upstream dial failures"
            );
        }
        assert!(is_upstream_dial_failure(&map_direct_error(
            DirectError::Client(V2ClientError::Timeout)
        )));
    }

    #[tokio::test(start_paused = true)]
    async fn direct_cooldown_respects_ttl_and_never_shortens_active_cooldown() {
        let parsed = beam_core::v2::link::parse(TEST_V2_LINK).expect("test v2 link");
        let addr: SocketAddr = "203.0.113.10:8443".parse().expect("candidate");
        let config = Arc::new(V2EngineConfig::from_link(&parsed, [addr], None).expect("v2 config"));
        let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));

        transport
            .inner
            .record_direct_cooldown(DIRECT_UNSUPPORTED_TTL);
        assert!(transport.inner.direct_cooldown_active());
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(transport.inner.direct_cooldown_active());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!transport.inner.direct_cooldown_active());

        transport.inner.record_direct_cooldown(DIRECT_AMBIGUOUS_TTL);
        assert!(transport.inner.direct_cooldown_active());
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(transport.inner.direct_cooldown_active());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!transport.inner.direct_cooldown_active());

        transport
            .inner
            .record_direct_cooldown(DIRECT_UNSUPPORTED_TTL);
        tokio::time::advance(Duration::from_secs(1)).await;
        transport.inner.record_direct_cooldown(DIRECT_AMBIGUOUS_TTL);
        tokio::time::advance(Duration::from_secs(55)).await;
        assert!(
            transport.inner.direct_cooldown_active(),
            "a short backoff must not shorten an active long cooldown"
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(!transport.inner.direct_cooldown_active());
    }

    async fn open_and_mark_heavy(transport: &V2Transport, sink: SocketAddr) -> V2TcpStream {
        use beam_core::v2::BULK_THRESHOLD_BYTES;
        use tokio::io::AsyncWriteExt;

        let mut stream = transport
            .open_tcp_admitted(sink, V2GateAdmission::Normal)
            .await
            .expect("open heavy control flow");
        let chunk = vec![0x5au8; 16 * 1024];
        let mut remaining = BULK_THRESHOLD_BYTES;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            stream
                .write_all(&chunk[..n])
                .await
                .expect("write heavy bytes");
            remaining -= n;
        }
        stream
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_limit_falls_back_to_bulk_without_global_cooldown_then_retries() {
        use beam_core::v2::direct::open_direct_tcp;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(20), async {
            let (addr, config, server_task) =
                test_support::start_test_v2_server_with_direct_cap(Some(1)).await;
            let (sink_a, sink_a_task) = spawn_test_sink().await;
            let (sink_b, sink_b_task) = spawn_test_sink().await;
            let (hold_target, hold_task) = spawn_test_echo().await;
            let activity = Arc::new(TunnelActivity::new());
            activity.set_battery_saver(true);
            let transport = V2Transport::new(
                Arc::clone(&config),
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target_a = TargetAddr::try_from(sink_a).expect("target A");
            let target_b = TargetAddr::try_from(sink_b).expect("target B");

            let heavy_a = open_and_mark_heavy(&transport, sink_a).await;
            let heavy_b = open_and_mark_heavy(&transport, sink_b).await;
            let mux = transport.ensure_connected().await.expect("connect mux");
            assert!(mux.is_destination_heavy(&target_a));
            assert!(mux.is_destination_heavy(&target_b));

            let held = open_direct_tcp(
                addr,
                config.client().as_ref(),
                TargetAddr::try_from(hold_target).expect("hold target"),
            )
            .await
            .expect("hold the single Direct slot");

            let mut fallback = tokio::time::timeout(
                Duration::from_secs(5),
                transport.open_tcp_admitted(sink_a, V2GateAdmission::Normal),
            )
            .await
            .expect("Limit flow timeout")
            .expect("Limit flow must fall back to Bulk");
            assert!(matches!(fallback, V2TcpStream::Mux(_)));
            assert_eq!(mux.bulk_epoch(), 1, "Limit fallback must open Bulk lane");
            assert!(
                !transport.inner.direct_cooldown_active(),
                "DirectAck::Limit must not set a global Direct cooldown"
            );
            assert_eq!(activity.dial_failure_count(), 0);
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert!(
                transport.config().client().is_huge_target(&target_a),
                "DirectError::Limit must mark the target temporarily huge"
            );
            fallback
                .write_all(b"limit-bulk")
                .await
                .expect("write fallback flow");
            drop(fallback);

            drop(held);
            let mut direct = None;
            for _ in 0..200 {
                let flow = tokio::time::timeout(
                    Duration::from_secs(5),
                    transport.open_tcp_admitted(sink_b, V2GateAdmission::Normal),
                )
                .await
                .expect("retry flow timeout")
                .expect("retry flow must open");
                if matches!(flow, V2TcpStream::Direct(_)) {
                    direct = Some(flow);
                    break;
                }
                drop(flow);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut direct =
                direct.expect("Direct must retry and succeed after Limit without a 60 s cooldown");
            direct
                .write_all(b"direct-ok")
                .await
                .expect("write direct flow");
            assert_eq!(activity.dial_failure_count(), 0);
            assert!(!transport.inner.direct_cooldown_active());

            drop(direct);
            drop(heavy_a);
            drop(heavy_b);
            transport.reset().await;
            hold_task.abort();
            sink_a_task.abort();
            sink_b_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn huge_target_skips_direct_and_uses_bulk() {
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, sink_total, _accepts, _active, sink_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            activity.set_battery_saver(true);
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");
            let mut heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024).await;
            let mux = transport.ensure_connected().await.expect("connect mux");
            assert!(mux.is_destination_heavy(&target));
            assert_eq!(mux.bulk_epoch(), 0);

            transport.config().client().mark_huge_target(&target);
            let mut flow = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("huge target flow must open");
            assert!(
                matches!(flow, V2TcpStream::Mux(_)),
                "huge target must skip Direct and use the Bulk mux"
            );
            assert_eq!(
                mux.bulk_epoch(),
                1,
                "huge target must create the Bulk lane instead of Direct"
            );
            flow.write_all(b"bulk-resume")
                .await
                .expect("write bulk resume flow");
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024 + 11).await;
            assert!(
                transport.config().client().is_huge_target(&target),
                "temporary huge mark must remain until TTL expiry"
            );

            drop(flow);
            heavy
                .write_all(b"alive")
                .await
                .expect("original flow alive");
            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_target_rejection_does_not_record_dial_failure() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, sink_task) = spawn_test_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            activity.set_battery_saver(true);
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");
            let heavy = open_and_mark_heavy(&transport, sink).await;
            let mux = transport.ensure_connected().await.expect("connect mux");
            assert!(mux.is_destination_heavy(&target));

            sink_task.abort();
            let _ = sink_task.await;
            let err = match tokio::time::timeout(
                Duration::from_secs(5),
                transport.open_tcp_admitted(sink, V2GateAdmission::Normal),
            )
            .await
            .expect("rejection flow timeout")
            {
                Ok(_) => panic!("Direct target rejection must fail"),
                Err(err) => err,
            };
            assert!(matches!(err, V2MuxError::Closed));
            assert_eq!(
                activity.dial_failure_count(),
                0,
                "Direct target rejection must not increment dial failure counters"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert!(!transport.inner.direct_cooldown_active());

            drop(heavy);
            transport.reset().await;
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_handshake_reset_falls_back_to_mux_and_sets_ambiguous_cooldown() {
        use beam_core::v2::BULK_THRESHOLD_BYTES;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(15), async {
            let (_addr, config, server_task) =
                test_support::start_test_v2_server_resetting_second_connection().await;
            let (sink, sink_total, sink_task) = spawn_counting_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            activity.set_battery_saver(true);
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );

            let heavy = open_and_mark_heavy(&transport, sink).await;
            let mux = transport.ensure_connected().await.expect("connect mux");

            // The Direct TLS handshake is reset; the heavy flow must fall back
            // to the healthy mux Bulk lane instead of failing the flow.
            let mut fallback = tokio::time::timeout(
                Duration::from_secs(5),
                transport.open_tcp_admitted(sink, V2GateAdmission::Normal),
            )
            .await
            .expect("fallback flow timeout")
            .expect("handshake reset must fall back to mux");
            assert!(matches!(fallback, V2TcpStream::Mux(_)));
            assert_eq!(mux.bulk_epoch(), 1, "fallback must open the Bulk lane");
            assert!(
                transport.inner.direct_cooldown_active(),
                "handshake reset must set the Ambiguous cooldown"
            );
            assert_eq!(
                activity.dial_failure_count(),
                0,
                "ambiguous Direct fallback must not record a dial failure"
            );
            assert_eq!(activity.consecutive_failure_count(), 0);

            fallback
                .write_all(b"fallback-ok")
                .await
                .expect("write fallback flow");
            tokio::time::timeout(Duration::from_secs(5), async {
                while sink_total.load(Ordering::Acquire) < BULK_THRESHOLD_BYTES + 11 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("fallback payload must reach the sink");

            drop(fallback);
            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_triggers_once_and_reuses_stream_for_heavy_target() {
        use tokio::io::AsyncWriteExt;

        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, sink_total, accepts, active, sink_task) = spawn_counting_accept_sink().await;
            let (sink_b, sink_b_total, _accepts_b, _active_b, sink_b_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");

            let mut heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_preopen_cache(&transport, &target).await;
            assert!(
                transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .in_flight
                    .is_none(),
                "completed pre-open must clear the in-flight slot"
            );
            heavy
                .write_all(b"alive")
                .await
                .expect("active Control flow must stay usable");
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024 + 5).await;

            // A second heavy destination cannot start another pre-open while
            // the cache slot is occupied.
            let target_b = TargetAddr::try_from(sink_b).expect("sink b target");
            let mut heavy_b = write_heavy_control_flow(&transport, sink_b).await;
            wait_for_sink_bytes(&sink_b_total, 16 * 16 * 1024).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(
                    state
                        .cached
                        .as_ref()
                        .is_some_and(|cached| cached.target == target),
                    "only the first target may own the single pre-open slot"
                );
                assert!(state.in_flight.is_none());
            }
            assert!(!target_b.eq(&target));

            let mut direct = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("heavy flow must take pre-opened Direct");
            assert!(matches!(direct, V2TcpStream::Direct(_)));
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(state.cached.is_none(), "take must empty the cache");
                assert!(state.in_flight.is_none());
            }
            direct.write_all(b"ok").await.expect("write Direct flow");
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024 + 7).await;
            wait_for_counter_equal(&accepts, 2, "Direct accept timeout").await;
            wait_for_counter_equal(&active, 2, "Direct active timeout").await;
            assert_eq!(
                accepts.load(Ordering::Acquire),
                2,
                "reused pre-opened Direct must not dial the target again"
            );
            assert_eq!(active.load(Ordering::Acquire), 2);

            heavy_b
                .write_all(b"b")
                .await
                .expect("second Control flow stays usable");
            drop(direct);
            drop(heavy_b);
            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            sink_b_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_gated_by_battery_saver_and_screen_off() {
        use tokio::io::AsyncWriteExt;

        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, sink_total, accepts, _active, sink_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            activity.set_battery_saver(true);
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");
            let mut heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024).await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(state.cached.is_none(), "battery saver must not cache");
                assert!(state.in_flight.is_none(), "battery saver must not dial");
            }
            assert_eq!(
                accepts.load(Ordering::Acquire),
                1,
                "battery saver must not open a Direct connection"
            );
            assert!(transport.inner.take_direct_preopen(&target).is_none());

            activity.set_battery_saver(false);
            activity.set_interactive(false);
            transport.set_interactive(false);
            let (sink2, sink2_total, accepts2, _active2, sink_task2) =
                spawn_counting_accept_sink().await;
            let mut heavy2 = write_heavy_control_flow(&transport, sink2).await;
            wait_for_sink_bytes(&sink2_total, 16 * 16 * 1024).await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(state.cached.is_none(), "screen-off must not cache");
                assert!(state.in_flight.is_none(), "screen-off must not dial");
            }
            assert_eq!(
                accepts2.load(Ordering::Acquire),
                1,
                "screen-off must not open a Direct connection"
            );

            heavy.write_all(b"alive").await.expect("battery flow alive");
            heavy2
                .write_all(b"alive")
                .await
                .expect("screen-off flow alive");
            drop(heavy);
            drop(heavy2);
            transport.reset().await;
            sink_task.abort();
            sink_task2.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn battery_saver_change_is_observed_on_next_preopen_access() {
        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, _total, accepts, active, sink_task) = spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");
            let heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_preopen_cache(&transport, &target).await;
            wait_for_counter_equal(&accepts, 2, "pre-opened Direct accept timeout").await;
            wait_for_counter_equal(&active, 2, "pre-opened Direct active timeout").await;

            activity.set_battery_saver(true);
            assert!(
                transport.inner.take_direct_preopen(&target).is_none(),
                "battery-saver access must reject and drop the cached stream"
            );
            assert!(
                transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .cached
                    .is_none(),
                "battery-saver access must clear the cache"
            );
            timeout(Duration::from_secs(5), async {
                while active.load(Ordering::Acquire) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("battery-saver access must close cached direct socket");
            assert_eq!(accepts.load(Ordering::Acquire), 2);

            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn direct_preopen_expires_after_ttl_and_closes_stream() {
        timeout(Duration::from_secs(60), async {
            let (_addr, config, server_task) = test_support::start_test_v2_server().await;
            let (sink, _sink_total, accepts, active, sink_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let target = TargetAddr::try_from(sink).expect("sink target");
            let heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_preopen_cache(&transport, &target).await;
            wait_for_counter_equal(&accepts, 2, "pre-opened Direct accept timeout").await;
            wait_for_counter_equal(&active, 2, "pre-opened Direct active timeout").await;

            tokio::time::pause();
            tokio::time::advance(DIRECT_PREOPEN_TTL + Duration::from_secs(1)).await;
            timeout(Duration::from_secs(5), async {
                loop {
                    let cached = transport
                        .inner
                        .direct_preopen
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .cached
                        .is_some();
                    if !cached && active.load(Ordering::Acquire) == 1 {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("TTL expiry must drop cached stream and close it");

            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_limit_failure_leaves_active_flow_usable() {
        use tokio::io::AsyncWriteExt;

        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) =
                test_support::start_test_v2_server_with_direct_cap(Some(0)).await;
            let (sink, sink_total, accepts, _active, sink_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let mut heavy = write_heavy_control_flow(&transport, sink).await;
            wait_for_preopen_idle(&transport).await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(state.cached.is_none());
            }
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024).await;
            wait_for_counter_equal(&accepts, 1, "Control sink accept timeout").await;
            assert_eq!(
                accepts.load(Ordering::Acquire),
                1,
                "Limit pre-open must not dial the target"
            );
            heavy
                .write_all(b"alive")
                .await
                .expect("active flow must survive pre-open Limit");
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024 + 5).await;
            assert_eq!(activity.dial_failure_count(), 0);
            assert_eq!(activity.consecutive_failure_count(), 0);
            assert!(!transport.inner.direct_cooldown_active());

            let fallback = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("Limit must fall back to mux");
            assert!(matches!(fallback, V2TcpStream::Mux(_)));
            drop(fallback);
            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_ambiguous_failure_sets_cooldown_without_breaking_flow() {
        use tokio::io::AsyncWriteExt;

        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task) =
                test_support::start_test_v2_server_resetting_second_connection().await;
            let (sink, sink_total, accepts, _active, sink_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let mut heavy = write_heavy_control_flow(&transport, sink).await;
            timeout(Duration::from_secs(5), async {
                loop {
                    if transport.inner.direct_cooldown_active() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("ambiguous pre-open must set the short cooldown");
            wait_for_preopen_idle(&transport).await;
            assert!(
                transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .cached
                    .is_none()
            );
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024).await;
            wait_for_counter_equal(&accepts, 1, "Control sink accept timeout").await;
            assert_eq!(accepts.load(Ordering::Acquire), 1);
            heavy
                .write_all(b"alive")
                .await
                .expect("active flow must survive pre-open reset");
            wait_for_sink_bytes(&sink_total, 16 * 16 * 1024 + 5).await;
            assert_eq!(activity.dial_failure_count(), 0);
            assert_eq!(activity.consecutive_failure_count(), 0);
            let fallback = transport
                .open_tcp_admitted(sink, V2GateAdmission::Normal)
                .await
                .expect("cooldown must fall back to mux");
            assert!(matches!(fallback, V2TcpStream::Mux(_)));
            drop(fallback);
            drop(heavy);
            transport.reset().await;
            sink_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_max_one_in_flight_and_cancel_on_reset() {
        timeout(Duration::from_secs(20), async {
            let (_addr, config, server_task, stalled_rx) =
                test_support::start_test_v2_server_stalling_second_connection().await;
            let (sink, _sink_total, _accepts, _active, sink_task) =
                spawn_counting_accept_sink().await;
            let (sink_b, sink_b_total, _accepts_b, _active_b, sink_b_task) =
                spawn_counting_accept_sink().await;
            let activity = Arc::new(TunnelActivity::new());
            let transport = V2Transport::new(
                config,
                Some(Arc::clone(&activity)),
                Arc::new(DropCounters::default()),
            );
            let heavy = write_heavy_control_flow(&transport, sink).await;
            stalled_rx.await.expect("second connection stalled");
            let first_id = {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let flight = state.in_flight.as_ref().expect("pre-open in flight");
                assert!(state.cached.is_none());
                flight.id
            };
            let _heavy_b = write_heavy_control_flow(&transport, sink_b).await;
            wait_for_sink_bytes(&sink_b_total, 16 * 16 * 1024).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let flight = state.in_flight.as_ref().expect("first flight remains");
                assert_eq!(flight.id, first_id, "a second pre-open must not start");
                assert!(state.cached.is_none());
            }
            transport.reset().await;
            {
                let state = transport
                    .inner
                    .direct_preopen
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(state.in_flight.is_none(), "reset must cancel in-flight");
                assert!(state.cached.is_none());
            }
            drop(heavy);
            drop(_heavy_b);
            sink_task.abort();
            sink_b_task.abort();
            server_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_preopen_failure_does_not_record_cooldown_after_candidate_update() {
        let (_addr, config, server_task) = test_support::start_test_v2_server().await;
        let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
        let target = TargetAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 443);
        let generation = transport.inner.generation.load(Ordering::Acquire);
        let mux_generation = transport.inner.mux_generation.load(Ordering::Acquire);
        let candidates_generation = transport.inner.config.candidates_generation();
        let task = tokio::spawn(async {});
        {
            let mut state = transport
                .inner
                .direct_preopen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.next_id = 7;
            state.in_flight = Some(DirectPreopenFlight {
                id: 7,
                abort: task.abort_handle(),
            });
        }
        // Simulate the candidate update racing the in-flight failure: the
        // candidates generation advances before the old failure completes.
        let replacement = transport.server_candidates()[0];
        assert!(
            transport
                .config()
                .update_server_candidates(vec![replacement])
        );
        transport.inner.finish_direct_preopen(
            7,
            target,
            generation,
            mux_generation,
            candidates_generation,
            Err(DirectError::Unsupported),
        );
        assert!(
            !transport.inner.direct_cooldown_active(),
            "stale pre-open failure must not block Direct on new candidates"
        );
        assert!(
            transport
                .inner
                .direct_preopen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .in_flight
                .is_none()
        );
        task.abort();
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_preopen_rejects_stale_cache_and_cancels_on_screen_off_candidates_and_drop() {
        timeout(Duration::from_secs(25), async {
            // Screen-off cancels a ready cached stream.
            {
                let (_addr, config, server_task) = test_support::start_test_v2_server().await;
                let (sink, _total, accepts, active, sink_task) = spawn_counting_accept_sink().await;
                let activity = Arc::new(TunnelActivity::new());
                let transport =
                    V2Transport::new(config, Some(activity), Arc::new(DropCounters::default()));
                let target = TargetAddr::try_from(sink).expect("sink target");
                let heavy = write_heavy_control_flow(&transport, sink).await;
                wait_for_preopen_cache(&transport, &target).await;
                wait_for_counter_equal(&accepts, 2, "pre-opened Direct accept timeout").await;
                wait_for_counter_equal(&active, 2, "pre-opened Direct active timeout").await;
                transport.set_interactive(false);
                {
                    let state = transport
                        .inner
                        .direct_preopen
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    assert!(state.cached.is_none(), "screen-off must drop cache");
                }
                timeout(Duration::from_secs(5), async {
                    while active.load(Ordering::Acquire) != 1 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("screen-off must close cached direct socket");
                drop(heavy);
                transport.reset().await;
                sink_task.abort();
                server_task.abort();
            }

            // Stale generation and candidate checks reject a cached stream.
            {
                let (_addr, config, server_task) = test_support::start_test_v2_server().await;
                let (sink, _total, accepts, _active, sink_task) =
                    spawn_counting_accept_sink().await;
                let activity = Arc::new(TunnelActivity::new());
                let transport =
                    V2Transport::new(config, Some(activity), Arc::new(DropCounters::default()));
                let target = TargetAddr::try_from(sink).expect("sink target");
                let heavy = write_heavy_control_flow(&transport, sink).await;
                wait_for_preopen_cache(&transport, &target).await;
                {
                    let mut state = transport
                        .inner
                        .direct_preopen
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let cached = state.cached.as_mut().expect("cached stream");
                    cached.generation = cached.generation.wrapping_sub(1);
                }
                assert!(transport.inner.take_direct_preopen(&target).is_none());
                assert!(
                    transport
                        .inner
                        .direct_preopen
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .cached
                        .is_none()
                );

                // Trigger another cached stream and cancel it via candidates update.
                let (sink2, _total2, accepts2, active2, sink_task2) =
                    spawn_counting_accept_sink().await;
                let target2 = TargetAddr::try_from(sink2).expect("sink2 target");
                let heavy2 = write_heavy_control_flow(&transport, sink2).await;
                wait_for_preopen_cache(&transport, &target2).await;
                wait_for_counter_equal(&accepts2, 2, "sink2 pre-open accept timeout").await;
                wait_for_counter_equal(&active2, 2, "sink2 pre-open active timeout").await;
                assert_eq!(
                    accepts2.load(Ordering::Acquire),
                    2,
                    "sink2 must have its pre-opened Direct connection before cancel"
                );
                let candidate = transport.server_candidates()[0];
                assert!(transport.update_server_candidates(vec![candidate]));
                assert!(
                    transport
                        .inner
                        .direct_preopen
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .cached
                        .is_none(),
                    "candidate update must drop cache"
                );
                timeout(Duration::from_secs(5), async {
                    while active2.load(Ordering::Acquire) != 1 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("candidate update must close cached direct socket");
                assert_eq!(accepts.load(Ordering::Acquire), 2);
                assert_eq!(accepts2.load(Ordering::Acquire), 2);

                // Transport drop cancels cache and releases the inner strong refs.
                let (sink3, _total3, _accepts3, active3, sink_task3) =
                    spawn_counting_accept_sink().await;
                let target3 = TargetAddr::try_from(sink3).expect("sink3 target");
                let transport3 = V2Transport::new(
                    transport.config().clone(),
                    Some(Arc::new(TunnelActivity::new())),
                    Arc::new(DropCounters::default()),
                );
                let heavy3 = write_heavy_control_flow(&transport3, sink3).await;
                wait_for_preopen_cache(&transport3, &target3).await;
                let weak = Arc::downgrade(&transport3.inner);
                drop(transport3);
                assert!(weak.upgrade().is_none(), "drop must release inner");
                timeout(Duration::from_secs(5), async {
                    while active3.load(Ordering::Acquire) != 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("transport drop must close cached direct socket and lanes");
                drop(heavy3);
                drop(heavy);
                drop(heavy2);
                sink_task.abort();
                sink_task2.abort();
                sink_task3.abort();
                server_task.abort();
            }
        })
        .await
        .expect("test timed out");
    }
}
