//! Server-side resumable session registry (Phase C).
//!
//! The registry owns every live `beam-resume-v1` session on the server.
//! Each session keeps: a CSPRNG `session_id` (lookup key) and 256-bit
//! `token` (authentication secret, compared in constant time and never
//! logged), a monotonic `epoch` that increments on every successful
//! resume, one bounded server-to-client [`ReplayRing`], the caller's
//! authenticated connection permit, and a cancelable one-shot orphan
//! grace deadline that exists only while the session is `Suspended`.
//!
//! Resume authentication fails with a single generic
//! [`RegistryError::AuthFailed`] for unknown ids, token mismatches,
//! stale epochs, and closed sessions alike, so a probe gets no oracle.
//! A successful resume rotates the token, increments the epoch, clears
//! the grace deadline, and bumps the attach generation; a session loop
//! watching [`Session::subscribe_attach`] sees the bump and detaches any
//! stale transport it still owns.
//!
//! The permit is generic (`P`) so the server can store its existing
//! admission permit (`IpPermit` / `OwnedSemaphorePermit`) without a
//! circular dependency. Dropping the permit happens exactly on
//! `Closed` (explicit close or grace expiry).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::ring::{ReplayRing, RingError};

/// Session lookup key (16 random bytes).
pub type SessionId = [u8; 16];
/// 256-bit session authentication token.
pub type SessionToken = [u8; 32];

/// Default maximum concurrent resumable sessions.
pub const DEFAULT_MAX_SESSIONS: usize = 64;
/// Default per-direction replay window in bytes.
pub const DEFAULT_WINDOW_BYTES: usize = 32_768;
/// Default orphan grace once a session suspends.
pub const DEFAULT_ORPHAN_GRACE: Duration = Duration::from_secs(60);

const MAX_SESSIONS_LIMIT: usize = 4096;
const MAX_ORPHAN_GRACE: Duration = Duration::from_secs(3600);
const ID_GENERATION_ATTEMPTS: usize = 8;

/// Validated registry limits.
///
/// The server config layer is expected to narrow `orphan_grace` further
/// to the documented `5..=120s` range; the registry itself only rejects
/// zero and absurd values so tests can arm millisecond-scale graces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeConfig {
    max_sessions: usize,
    window_bytes: usize,
    orphan_grace: Duration,
}

impl Default for ResumeConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            window_bytes: DEFAULT_WINDOW_BYTES,
            orphan_grace: DEFAULT_ORPHAN_GRACE,
        }
    }
}

impl ResumeConfig {
    /// Builds a validated config.
    pub fn new(
        max_sessions: usize,
        window_bytes: usize,
        orphan_grace: Duration,
    ) -> Result<Self, RegistryError> {
        if max_sessions == 0 || max_sessions > MAX_SESSIONS_LIMIT {
            return Err(RegistryError::InvalidConfig {
                reason: "max_sessions out of range",
            });
        }
        if window_bytes == 0 || window_bytes > ReplayRing::MAX_CAPACITY_FOR_REGISTRY {
            return Err(RegistryError::InvalidConfig {
                reason: "window_bytes out of range",
            });
        }
        if orphan_grace.is_zero() || orphan_grace > MAX_ORPHAN_GRACE {
            return Err(RegistryError::InvalidConfig {
                reason: "orphan_grace out of range",
            });
        }
        Ok(Self {
            max_sessions,
            window_bytes,
            orphan_grace,
        })
    }

    /// Maximum concurrent sessions.
    pub const fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// Per-direction replay window in bytes.
    pub const fn window_bytes(&self) -> usize {
        self.window_bytes
    }

    /// Orphan grace armed on `Suspended`.
    pub const fn orphan_grace(&self) -> Duration {
        self.orphan_grace
    }
}

/// Errors from registry operations. No variant contains a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// Registry limits were invalid.
    #[error("invalid resume config: {reason}")]
    InvalidConfig {
        /// Static reason text.
        reason: &'static str,
    },
    /// `max_sessions` sessions are already registered.
    #[error("resume session budget exhausted")]
    SessionsFull,
    /// Generic resume authentication failure (unknown id, bad token,
    /// stale epoch, or closed session — deliberately indistinguishable).
    #[error("resume authentication failed")]
    AuthFailed,
    /// The session is closed.
    #[error("resume session is closed")]
    SessionClosed,
    /// The client-to-server byte counter would overflow `u64`.
    #[error("resume byte counter overflow")]
    CounterOverflow,
    /// The system random source failed.
    #[error("resume entropy source failed")]
    Entropy,
    /// A replay-ring operation failed.
    #[error("resume ring error")]
    Ring(#[from] RingError),
}

/// Lifecycle state of one resumable session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// A transport is attached (or opening).
    Active,
    /// Transport lost; the one-shot grace deadline is armed.
    Suspended,
    /// Terminal. The permit has been released.
    Closed,
}

/// A validated resume request (mirrors the `RESUME_REQ` wire fields).
pub struct ResumeRequest {
    /// Session identifier from `OPEN_OK`.
    pub session_id: SessionId,
    /// Presented session token. Secret.
    pub token: SessionToken,
    /// Epoch the client expects next (`current + 1`).
    pub epoch: u32,
    /// Client's received offset into the server-to-client stream.
    pub client_recv_offset: u64,
}

impl fmt::Debug for ResumeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResumeRequest")
            .field("session_id", &self.session_id)
            .field("token", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .field("client_recv_offset", &self.client_recv_offset)
            .finish()
    }
}

/// Result of a successful [`ResumeRegistry::create`].
pub struct CreatedSession<P> {
    /// Handle to the registered session (keeps the permit alive).
    pub session: Arc<Session<P>>,
    /// New session identifier, for `OPEN_OK`.
    pub session_id: SessionId,
    /// Fresh session token, for `OPEN_OK`. Secret.
    pub token: SessionToken,
    /// Initial epoch (0), for `OPEN_OK`.
    pub epoch: u32,
    /// Granted replay window in bytes, for `OPEN_OK`.
    pub granted_window: u32,
}

impl<P> fmt::Debug for CreatedSession<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedSession")
            .field("session", &self.session)
            .field("session_id", &self.session_id)
            .field("token", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .field("granted_window", &self.granted_window)
            .finish_non_exhaustive()
    }
}

/// Result of a successful [`ResumeRegistry::resume`].
pub struct ResumedSession<P> {
    /// Handle to the (same) registered session.
    pub session: Arc<Session<P>>,
    /// Rotated epoch, for `RESUME_OK`.
    pub new_epoch: u32,
    /// Rotated token, for `RESUME_OK`. Secret.
    pub new_token: SessionToken,
    /// Server's received client-to-server offset, for `RESUME_OK`.
    pub server_recv_offset: u64,
    /// Attach generation assigned atomically with the rotation.
    pub attach_generation: u64,
    /// Unacknowledged server-to-client bytes from `client_recv_offset`.
    pub replay: Vec<u8>,
}

impl<P> fmt::Debug for ResumedSession<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResumedSession")
            .field("session", &self.session)
            .field("new_epoch", &self.new_epoch)
            .field("new_token", &"[REDACTED]")
            .field("server_recv_offset", &self.server_recv_offset)
            .field("attach_generation", &self.attach_generation)
            .field("replay_len", &self.replay.len())
            .finish_non_exhaustive()
    }
}

struct SessionInner<P> {
    token: Zeroizing<SessionToken>,
    epoch: u32,
    state: SessionState,
    ring: ReplayRing,
    permit: Option<P>,
    client_send_end: u64,
    attach_generation: u64,
    suspend_deadline: Option<Instant>,
}

/// One resumable session. Clone the `Arc` to hand the session to its
/// single-owner task; the permit inside lives until `Closed`.
pub struct Session<P> {
    id: SessionId,
    inner: Mutex<SessionInner<P>>,
    state_tx: watch::Sender<SessionState>,
    attach_tx: watch::Sender<Option<u64>>,
    orphan_grace: Duration,
}

impl<P> Session<P> {
    fn lock_inner(&self) -> MutexGuard<'_, SessionInner<P>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Session identifier.
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// Current lifecycle state.
    pub fn state(&self) -> SessionState {
        self.lock_inner().state
    }

    /// Current epoch (0 at open, +1 per successful resume).
    pub fn epoch(&self) -> u32 {
        self.lock_inner().epoch
    }

    /// Orphan grace configured for this session.
    pub const fn orphan_grace(&self) -> Duration {
        self.orphan_grace
    }

    /// Current attach generation. The opening transport is generation 1;
    /// every successful resume increments it. A session loop detaches a
    /// transport whose generation is no longer current.
    pub fn current_attach_generation(&self) -> u64 {
        self.lock_inner().attach_generation
    }

    /// Returns `true` if `generation` is the live attach generation.
    pub fn is_current_generation(&self, generation: u64) -> bool {
        generation != 0 && generation == self.current_attach_generation()
    }

    /// Subscribes to attach-generation changes (`Some(gen)` per owner).
    pub fn subscribe_attach(&self) -> watch::Receiver<Option<u64>> {
        self.attach_tx.subscribe()
    }

    /// Subscribes to lifecycle state changes.
    pub fn subscribe_state(&self) -> watch::Receiver<SessionState> {
        self.state_tx.subscribe()
    }

    /// Grace deadline while `Suspended`; `None` in every other state.
    pub fn grace_deadline(&self) -> Option<Instant> {
        let inner = self.lock_inner();
        match inner.state {
            SessionState::Suspended => inner.suspend_deadline,
            _ => None,
        }
    }

    /// Total client-to-server bytes the server has accepted so far.
    pub fn client_send_end(&self) -> u64 {
        self.lock_inner().client_send_end
    }

    /// Oldest unacknowledged server-to-client offset.
    pub fn base_offset(&self) -> u64 {
        self.lock_inner().ring.base_offset()
    }

    /// Next server-to-client byte offset.
    pub fn end_offset(&self) -> u64 {
        self.lock_inner().ring.end_offset()
    }

    /// Queues server-to-client bytes for delivery/replay; returns the
    /// offset at which they start.
    pub fn push_server_data(&self, data: &[u8]) -> Result<u64, RegistryError> {
        Ok(self.lock_inner().ring.push(data)?)
    }

    /// Acknowledges server-to-client bytes up to `cumulative_offset`
    /// (the peer's cumulative accepted offset).
    pub fn ack_server_data(&self, cumulative_offset: u64) -> Result<usize, RegistryError> {
        Ok(self.lock_inner().ring.ack(cumulative_offset)?)
    }

    /// Copies the unacknowledged tail starting at `offset`.
    pub fn replay_from(&self, offset: u64) -> Result<Vec<u8>, RegistryError> {
        Ok(self.lock_inner().ring.replay_from(offset)?)
    }

    /// Records `len` newly accepted client-to-server bytes and returns
    /// the new counter (`RESUME_OK.server_recv_offset` source).
    pub fn note_client_bytes(&self, len: usize) -> Result<u64, RegistryError> {
        let added = u64::try_from(len).map_err(|_| RegistryError::CounterOverflow)?;
        let mut inner = self.lock_inner();
        let end = inner
            .client_send_end
            .checked_add(added)
            .ok_or(RegistryError::CounterOverflow)?;
        inner.client_send_end = end;
        Ok(end)
    }

    /// Moves the session to `Suspended` and arms the single one-shot
    /// grace deadline. Idempotent while suspended (the original deadline
    /// is kept). No timer runs in `Active` or `Closed`.
    pub fn suspend(&self) -> Result<(), RegistryError> {
        let mut notify = None;
        {
            let mut inner = self.lock_inner();
            match inner.state {
                SessionState::Closed => return Err(RegistryError::SessionClosed),
                SessionState::Suspended => {}
                SessionState::Active => {
                    inner.state = SessionState::Suspended;
                    // An unrepresentable deadline (absurd grace near the
                    // `Instant` ceiling) expires immediately: a `None`
                    // deadline while Suspended would make every grace
                    // wait hang forever and leak the session, its target
                    // socket, and its connection permit.
                    let deadline = Instant::now()
                        .checked_add(self.orphan_grace)
                        .unwrap_or_else(Instant::now);
                    inner.suspend_deadline = Some(deadline);
                    notify = Some(SessionState::Suspended);
                }
            }
        }
        if let Some(state) = notify {
            self.state_tx.send_replace(state);
        }
        Ok(())
    }

    /// Moves the session to `Closed`, zeroizes the token, and drops the
    /// connection permit. Idempotent.
    pub fn close(&self) {
        let mut notify = false;
        {
            let mut inner = self.lock_inner();
            if inner.state != SessionState::Closed {
                inner.state = SessionState::Closed;
                inner.suspend_deadline = None;
                inner.token.iter_mut().for_each(|byte| *byte = 0);
                // Free the replay buffer now; a closed session never
                // replays, and the `Arc` may outlive this call.
                inner.ring = ReplayRing::new();
                drop(inner.permit.take());
                notify = true;
            }
        }
        if notify {
            self.state_tx.send_replace(SessionState::Closed);
        }
    }

    /// Takes the connection permit for a Phase D promotion and closes
    /// the session without dropping the permit. The caller holds the
    /// permit for the promoted relay's lifetime. Returns `None` if the
    /// session was already closed (its permit already dropped).
    pub fn take_permit_and_close(&self) -> Option<P> {
        let mut permit = None;
        let mut notify = false;
        {
            let mut inner = self.lock_inner();
            if inner.state != SessionState::Closed {
                inner.state = SessionState::Closed;
                inner.suspend_deadline = None;
                inner.token.iter_mut().for_each(|byte| *byte = 0);
                // Free the replay buffer (up to the 32 KiB window)
                // immediately, even while this session `Arc` finishes
                // dropping: promotion must not keep ring memory alive.
                inner.ring = ReplayRing::new();
                permit = inner.permit.take();
                notify = true;
            }
        }
        if notify {
            self.state_tx.send_replace(SessionState::Closed);
        }
        permit
    }

    /// Resolves when the armed grace deadline passes, the session is
    /// resumed, or the session closes — whichever comes first. This is
    /// the session loop's single `sleep_until`; it installs no periodic
    /// timer and returns immediately for a closed session.
    pub async fn wait_until_grace_expired(&self) {
        let mut rx = self.state_tx.subscribe();
        loop {
            let (state, deadline) = {
                let inner = self.lock_inner();
                (inner.state, inner.suspend_deadline)
            };
            match state {
                SessionState::Closed => return,
                SessionState::Active => {
                    if rx.changed().await.is_err() {
                        return;
                    }
                }
                SessionState::Suspended => {
                    let Some(deadline) = deadline else {
                        if rx.changed().await.is_err() {
                            return;
                        }
                        continue;
                    };
                    if Instant::now() >= deadline {
                        return;
                    }
                    tokio::time::sleep_until(deadline).await;
                }
            }
        }
    }
}

impl<P> fmt::Debug for Session<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock_inner();
        formatter
            .debug_struct("Session")
            .field("session_id", &self.id)
            .field("epoch", &inner.epoch)
            .field("state", &inner.state)
            .field("token", &"[REDACTED]")
            .field("base_offset", &inner.ring.base_offset())
            .field("end_offset", &inner.ring.end_offset())
            .field("attach_generation", &inner.attach_generation)
            .finish_non_exhaustive()
    }
}

/// Constant-time token comparison. The only sanctioned way to test a
/// presented token; never use `==` on token bytes.
pub fn token_matches(stored: &SessionToken, presented: &SessionToken) -> bool {
    bool::from(stored[..].ct_eq(&presented[..]))
}

fn fill_random(bytes: &mut [u8]) -> Result<(), RegistryError> {
    // Same aws-lc-rs CSPRNG the identity module uses; no new dependency.
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(bytes)
        .map_err(|_| RegistryError::Entropy)
}

/// Server-side registry of live resumable sessions, bounded by
/// [`ResumeConfig::max_sessions`].
pub struct ResumeRegistry<P = ()> {
    config: ResumeConfig,
    sessions: Mutex<HashMap<SessionId, Arc<Session<P>>>>,
}

impl<P> ResumeRegistry<P> {
    /// Creates a registry from a validated config.
    pub fn new(config: ResumeConfig) -> Self {
        Self {
            config,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Registry config.
    pub const fn config(&self) -> &ResumeConfig {
        &self.config
    }

    /// Number of registered sessions.
    pub fn len(&self) -> usize {
        self.lock_sessions().len()
    }

    /// Returns `true` when no sessions are registered.
    pub fn is_empty(&self) -> bool {
        self.lock_sessions().is_empty()
    }

    /// Looks up a session by id, returning a handle that keeps the
    /// session (and its permit) alive.
    pub fn get(&self, session_id: &SessionId) -> Option<Arc<Session<P>>> {
        self.lock_sessions().get(session_id).cloned()
    }

    /// Returns `true` if a session with this id is registered.
    pub fn contains(&self, session_id: &SessionId) -> bool {
        self.lock_sessions().contains_key(session_id)
    }

    fn lock_sessions(&self) -> MutexGuard<'_, HashMap<SessionId, Arc<Session<P>>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<P> Default for ResumeRegistry<P> {
    fn default() -> Self {
        Self::new(ResumeConfig::default())
    }
}

impl<P: Send + 'static> ResumeRegistry<P> {
    /// Registers a fresh session for an authenticated `OPEN`, holding
    /// `permit` until the session closes. The session starts `Active`
    /// at epoch 0 with attach generation 1.
    ///
    /// Fails with [`RegistryError::SessionsFull`] at the configured cap
    /// (the caller then answers `OPEN_DENIED` and the client falls back
    /// to stock Vision).
    /// Like [`Self::create`], but records `granted_window` (bytes) as
    /// the window granted to the client in `OPEN_OK`. The caller clamps
    /// it to the registry window; the replay ring itself always holds
    /// at most the configured window.
    pub fn create_with_granted_window(
        &self,
        permit: P,
        granted_window: u32,
    ) -> Result<CreatedSession<P>, RegistryError> {
        if granted_window == 0 {
            return Err(RegistryError::InvalidConfig {
                reason: "granted_window must be non-zero",
            });
        }
        // Bounded id generation: a CSPRNG collision retries a few times
        // rather than looping or overwriting a live session. The permit
        // moves into the session only once a free id is confirmed; on
        // any error path it drops here, releasing the caller's slot.
        let mut permit = Some(permit);
        for _ in 0..ID_GENERATION_ATTEMPTS {
            if self.lock_sessions().len() >= self.config.max_sessions {
                return Err(RegistryError::SessionsFull);
            }
            let mut session_id = [0u8; 16];
            let mut token = [0u8; 32];
            fill_random(&mut session_id)?;
            fill_random(&mut token)?;
            if self.lock_sessions().contains_key(&session_id) {
                continue;
            }
            let Some(permit) = permit.take() else {
                return Err(RegistryError::Entropy);
            };

            let ring = ReplayRing::with_capacity(self.config.window_bytes)?;
            let (state_tx, _) = watch::channel(SessionState::Active);
            let (attach_tx, _) = watch::channel(Some(1u64));
            let session = Arc::new(Session {
                id: session_id,
                inner: Mutex::new(SessionInner {
                    token: Zeroizing::new(token),
                    epoch: 0,
                    state: SessionState::Active,
                    ring,
                    permit: Some(permit),
                    client_send_end: 0,
                    attach_generation: 1,
                    suspend_deadline: None,
                }),
                state_tx,
                attach_tx,
                orphan_grace: self.config.orphan_grace,
            });

            let mut sessions = self.lock_sessions();
            if sessions.len() >= self.config.max_sessions {
                return Err(RegistryError::SessionsFull);
            }
            if sessions.contains_key(&session_id) {
                // A concurrent insert claimed this id after the check;
                // the constructed session (and its permit) drops here.
                return Err(RegistryError::Entropy);
            }
            sessions.insert(session_id, Arc::clone(&session));
            drop(sessions);

            return Ok(CreatedSession {
                session,
                session_id,
                token,
                epoch: 0,
                granted_window,
            });
        }
        Err(RegistryError::Entropy)
    }

    /// Registers a fresh session granting the configured window.
    ///
    /// Fails with [`RegistryError::SessionsFull`] at the configured cap
    /// (the caller then answers `OPEN_DENIED` and the client falls back
    /// to stock Vision).
    pub fn create(&self, permit: P) -> Result<CreatedSession<P>, RegistryError> {
        // `window_bytes` is validated to at most 1 MiB, so it always
        // fits the `u32` wire field.
        let granted = u32::try_from(self.config.window_bytes).unwrap_or(u32::MAX);
        self.create_with_granted_window(permit, granted)
    }

    /// Authenticates a `RESUME_REQ` and, on success, atomically rotates
    /// the token, increments the epoch, clears any grace deadline,
    /// bumps the attach generation (detaching the stale transport), and
    /// returns the unacknowledged replay tail.
    ///
    /// Acceptance requires all of: known id, constant-time token match,
    /// `req.epoch == current_epoch + 1`, session not closed, and
    /// `client_recv_offset` inside the ring range. Every authentication
    /// failure returns the same [`RegistryError::AuthFailed`].
    pub fn resume(&self, req: &ResumeRequest) -> Result<ResumedSession<P>, RegistryError> {
        let session = self
            .lock_sessions()
            .get(&req.session_id)
            .cloned()
            .ok_or(RegistryError::AuthFailed)?;

        // Rotate under the session lock so token, epoch, state, attach
        // generation, and the replay snapshot change atomically. Every
        // fallible check (epoch, generation, offset range, entropy)
        // runs BEFORE any mutation, so a failure cannot leave a
        // half-rotated session behind.
        let mut new_token = [0u8; 32];
        let (new_epoch, server_recv_offset, attach_generation, replay) = {
            let mut inner = session.lock_inner();
            if inner.state == SessionState::Closed {
                return Err(RegistryError::AuthFailed);
            }
            if !bool::from(inner.token[..].ct_eq(&req.token[..])) {
                return Err(RegistryError::AuthFailed);
            }
            let expected = inner
                .epoch
                .checked_add(1)
                .ok_or(RegistryError::AuthFailed)?;
            if req.epoch != expected {
                return Err(RegistryError::AuthFailed);
            }
            // The next attach generation is validated before any
            // mutation, so overflow cannot strand a rotated token.
            let generation = inner
                .attach_generation
                .checked_add(1)
                .ok_or(RegistryError::AuthFailed)?;
            // Offset range is checked against the live ring before any
            // mutation, so a bad offset cannot rotate the token.
            let replay = inner.ring.replay_from(req.client_recv_offset)?;
            fill_random(&mut new_token)?;
            inner.token = Zeroizing::new(new_token);
            inner.epoch = expected;
            inner.state = SessionState::Active;
            inner.suspend_deadline = None;
            inner.attach_generation = generation;
            let server_recv_offset = inner.client_send_end;
            drop(inner);
            session.state_tx.send_replace(SessionState::Active);
            session.attach_tx.send_replace(Some(generation));
            (expected, server_recv_offset, generation, replay)
        };

        Ok(ResumedSession {
            session,
            new_epoch,
            new_token,
            server_recv_offset,
            attach_generation,
            replay,
        })
    }

    /// Suspends a session, arming its one-shot grace deadline.
    pub fn suspend(&self, session_id: &SessionId) -> Result<(), RegistryError> {
        let session = self
            .lock_sessions()
            .get(session_id)
            .cloned()
            .ok_or(RegistryError::AuthFailed)?;
        session.suspend()
    }

    /// Unregisters a session for Phase D promotion and returns its
    /// connection permit WITHOUT dropping it: the registry slot and
    /// replay ring are freed immediately while the caller keeps the
    /// permit alive for the promoted raw/splice relay. Returns `None`
    /// for an unknown session.
    pub fn promote_remove(&self, session_id: &SessionId) -> Option<P> {
        let session = self.lock_sessions().remove(session_id)?;
        session.take_permit_and_close()
    }

    /// Closes and unregisters a session, releasing its permit.
    /// Returns `true` if a session was registered.
    pub fn close(&self, session_id: &SessionId) -> bool {
        let session = self.lock_sessions().remove(session_id);
        match session {
            Some(session) => {
                session.close();
                true
            }
            None => false,
        }
    }

    /// Closes and unregisters every `Suspended` session whose grace
    /// deadline is at or before `now`, releasing their permits.
    /// Returns the expired session ids. Intended to be called by a
    /// session loop after its one-shot sleep fires — there is no
    /// periodic sweeper here.
    pub fn expire_sessions(&self, now: Instant) -> Vec<SessionId> {
        let expired: Vec<Arc<Session<P>>> = {
            let mut sessions = self.lock_sessions();
            let ids: Vec<SessionId> = sessions
                .iter()
                .filter(|(_, session)| {
                    let inner = session.lock_inner();
                    inner.state == SessionState::Suspended
                        && inner
                            .suspend_deadline
                            .is_some_and(|deadline| deadline <= now)
                })
                .map(|(id, _)| *id)
                .collect();
            ids.iter().filter_map(|id| sessions.remove(id)).collect()
        };
        let mut ids = Vec::with_capacity(expired.len());
        for session in &expired {
            ids.push(session.id);
            session.close();
        }
        ids
    }
}

impl<P> fmt::Debug for ResumeRegistry<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResumeRegistry")
            .field("config", &self.config)
            .field("sessions", &self.lock_sessions().len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Permit stand-in that records drops, proving permit lifetime.
    struct CountingPermit(Arc<AtomicUsize>);

    impl Drop for CountingPermit {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn drop_counter() -> Arc<AtomicUsize> {
        Arc::new(AtomicUsize::new(0))
    }

    fn registry_with(max_sessions: usize, grace: Duration) -> ResumeRegistry<CountingPermit> {
        ResumeRegistry::new(
            ResumeConfig::new(max_sessions, DEFAULT_WINDOW_BYTES, grace)
                .expect("valid test config"),
        )
    }

    fn resume_req(
        created: &CreatedSession<CountingPermit>,
        token: SessionToken,
        epoch: u32,
        offset: u64,
    ) -> ResumeRequest {
        ResumeRequest {
            session_id: created.session_id,
            token,
            epoch,
            client_recv_offset: offset,
        }
    }

    #[test]
    fn config_validation_bounds() {
        assert!(ResumeConfig::new(0, 1024, Duration::from_secs(60)).is_err());
        assert!(ResumeConfig::new(5000, 1024, Duration::from_secs(60)).is_err());
        assert!(ResumeConfig::new(1, 0, Duration::from_secs(60)).is_err());
        assert!(
            ResumeConfig::new(
                1,
                ReplayRing::MAX_CAPACITY_FOR_REGISTRY + 1,
                Duration::from_secs(60)
            )
            .is_err()
        );
        assert!(ResumeConfig::new(1, 1024, Duration::ZERO).is_err());
        assert!(ResumeConfig::new(1, 1024, Duration::from_secs(7200)).is_err());
        let ok = ResumeConfig::new(64, 32_768, Duration::from_secs(60)).expect("valid");
        assert_eq!(ok.max_sessions(), 64);
        assert_eq!(ok.window_bytes(), 32_768);
        assert_eq!(ok.orphan_grace(), Duration::from_secs(60));
        assert_eq!(ResumeConfig::default().max_sessions(), DEFAULT_MAX_SESSIONS);
    }

    #[test]
    fn create_registers_active_session_at_epoch_zero() {
        let drops = drop_counter();
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drops.clone()))
            .expect("create");
        assert_eq!(created.epoch, 0);
        assert_eq!(created.granted_window, DEFAULT_WINDOW_BYTES as u32);
        assert_ne!(created.session_id, [0u8; 16]);
        assert_ne!(created.token, [0u8; 32]);
        assert_eq!(created.session.id(), created.session_id);
        assert_eq!(created.session.state(), SessionState::Active);
        assert_eq!(created.session.epoch(), 0);
        assert_eq!(created.session.current_attach_generation(), 1);
        assert_eq!(created.session.grace_deadline(), None);
        assert_eq!(registry.len(), 1);
        assert!(registry.contains(&created.session_id));
        assert_eq!(drops.load(Ordering::SeqCst), 0, "permit must be held");

        // A second session gets fresh id/token material.
        let other = registry
            .create(CountingPermit(drop_counter()))
            .expect("second create");
        assert_ne!(other.session_id, created.session_id);
        assert_ne!(other.token, created.token);
    }

    #[test]
    fn create_denies_when_budget_is_full() {
        let registry = registry_with(2, Duration::from_secs(60));
        let _first = registry
            .create(CountingPermit(drop_counter()))
            .expect("first");
        let _second = registry
            .create(CountingPermit(drop_counter()))
            .expect("second");
        assert_eq!(
            registry.create(CountingPermit(drop_counter())).map(|_| ()),
            Err(RegistryError::SessionsFull)
        );
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn resume_rotates_token_increments_epoch_and_replays() {
        let drops = drop_counter();
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drops.clone()))
            .expect("create");

        // Server queued bytes; client received only the first 3 of 10.
        assert_eq!(
            created
                .session
                .push_server_data(b"0123456789")
                .expect("push"),
            0
        );
        assert_eq!(created.session.note_client_bytes(4).expect("note"), 4);

        let req = resume_req(&created, created.token, 1, 3);
        let resumed = registry.resume(&req).expect("resume");
        assert_eq!(resumed.new_epoch, 1);
        assert_eq!(resumed.attach_generation, 2);
        assert_ne!(resumed.new_token, created.token);
        assert_ne!(resumed.new_token, [0u8; 32]);
        assert_eq!(resumed.server_recv_offset, 4);
        assert_eq!(resumed.replay, b"3456789");
        assert_eq!(created.session.epoch(), 1);
        assert_eq!(created.session.current_attach_generation(), 2);
        assert!(created.session.is_current_generation(2));
        assert!(
            !created.session.is_current_generation(1),
            "stale transport detached"
        );
        assert_eq!(created.session.state(), SessionState::Active);

        // Attach subscribers observe the generation bump.
        let attach_rx = created.session.subscribe_attach();
        assert_eq!(*attach_rx.borrow(), Some(2));

        // The rotated token resumes again at the next epoch.
        let req2 = resume_req(&created, resumed.new_token, 2, 10);
        let resumed2 = registry.resume(&req2).expect("second resume");
        assert_eq!(resumed2.new_epoch, 2);
        assert_ne!(resumed2.new_token, resumed.new_token);
        assert!(resumed2.replay.is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 0, "permit survives resumes");
    }

    #[test]
    fn resume_rejects_stale_epoch_and_replayed_token() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        let resumed = registry
            .resume(&resume_req(&created, created.token, 1, 0))
            .expect("first resume");

        // Replaying the pre-rotation request fails generically.
        assert_eq!(
            registry
                .resume(&resume_req(&created, created.token, 1, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
        // Correct new token but the old epoch (stale replay) also fails.
        assert_eq!(
            registry
                .resume(&resume_req(&created, resumed.new_token, 1, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
        // Future epoch fails the same way (no oracle distinguishes them).
        assert_eq!(
            registry
                .resume(&resume_req(&created, resumed.new_token, 3, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
        // Failed resumes do not disturb the live session.
        assert_eq!(created.session.epoch(), 1);
        assert!(
            registry
                .resume(&resume_req(&created, resumed.new_token, 2, 0))
                .is_ok()
        );
    }

    #[test]
    fn resume_rejects_token_mismatch_and_unknown_id() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");

        let mut wrong = created.token;
        wrong[31] ^= 0x01;
        assert!(!token_matches(&created.token, &wrong));
        assert!(token_matches(&created.token, &created.token));
        assert_eq!(
            registry
                .resume(&resume_req(&created, wrong, 1, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );

        let mut unknown = resume_req(&created, created.token, 1, 0);
        unknown.session_id = [0xee; 16];
        assert_eq!(
            registry.resume(&unknown).map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
        // Session untouched by both failures.
        assert_eq!(created.session.epoch(), 0);
        assert!(
            registry
                .resume(&resume_req(&created, created.token, 1, 0))
                .is_ok()
        );
    }

    #[test]
    fn resume_rejects_out_of_range_client_offset_without_rotating() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        created.session.push_server_data(b"abcd").expect("push");
        created.session.ack_server_data(2).expect("ack");

        // Below the ring base (already acknowledged).
        let err = registry
            .resume(&resume_req(&created, created.token, 1, 1))
            .expect_err("below base rejected");
        assert!(matches!(
            err,
            RegistryError::Ring(RingError::OffsetOutOfRange { .. })
        ));
        // Above the ring end (never sent).
        let err = registry
            .resume(&resume_req(&created, created.token, 1, 5))
            .expect_err("above end rejected");
        assert!(matches!(
            err,
            RegistryError::Ring(RingError::OffsetOutOfRange { .. })
        ));

        // Token and epoch were not rotated by the rejected resumes.
        assert_eq!(created.session.epoch(), 0);
        let resumed = registry
            .resume(&resume_req(&created, created.token, 1, 4))
            .expect("in-range resume still works");
        assert!(resumed.replay.is_empty());
    }

    #[test]
    fn resume_rejects_when_epoch_would_overflow() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        {
            let mut inner = created.session.lock_inner();
            inner.epoch = u32::MAX;
        }
        assert_eq!(
            registry
                .resume(&resume_req(&created, created.token, 0, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
    }

    #[test]
    fn resume_rejects_when_attach_generation_would_overflow_without_rotating() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        {
            let mut inner = created.session.lock_inner();
            inner.attach_generation = u64::MAX;
        }
        assert_eq!(
            registry
                .resume(&resume_req(&created, created.token, 1, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
        // Nothing rotated: epoch, generation, and token are untouched.
        assert_eq!(created.session.epoch(), 0);
        assert_eq!(created.session.current_attach_generation(), u64::MAX);
        assert!(token_matches(
            &created.session.lock_inner().token,
            &created.token
        ));
    }

    #[test]
    fn create_with_granted_window_records_the_grant() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create_with_granted_window(CountingPermit(drop_counter()), 16_384)
            .expect("create");
        assert_eq!(created.granted_window, 16_384);
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn suspend_arms_one_deadline_and_resume_clears_it() {
        let registry = registry_with(4, Duration::from_secs(30));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        assert_eq!(
            created.session.grace_deadline(),
            None,
            "no timer while active"
        );

        created.session.suspend().expect("suspend");
        let deadline = created.session.grace_deadline().expect("deadline armed");
        assert_eq!(created.session.state(), SessionState::Suspended);

        // Re-suspending keeps the original one-shot deadline.
        created.session.suspend().expect("re-suspend");
        assert_eq!(created.session.grace_deadline(), Some(deadline));

        // A valid resume clears the deadline (timer cancelled).
        registry
            .resume(&resume_req(&created, created.token, 1, 0))
            .expect("resume");
        assert_eq!(created.session.grace_deadline(), None);
        assert_eq!(created.session.state(), SessionState::Active);
    }

    #[test]
    fn suspend_with_unrepresentable_grace_gets_an_immediate_deadline() {
        let (state_tx, _) = watch::channel(SessionState::Active);
        let (attach_tx, _) = watch::channel(Some(1u64));
        let session = Session {
            id: [1u8; 16],
            inner: Mutex::new(SessionInner {
                token: Zeroizing::new([0u8; 32]),
                epoch: 0,
                state: SessionState::Active,
                ring: ReplayRing::new(),
                permit: Some(()),
                client_send_end: 0,
                attach_generation: 1,
                suspend_deadline: None,
            }),
            state_tx,
            attach_tx,
            orphan_grace: Duration::from_secs(u64::MAX),
        };
        session.suspend().expect("suspend");
        let deadline = session
            .grace_deadline()
            .expect("a suspended session always carries a deadline");
        assert!(
            deadline <= Instant::now(),
            "the fallback deadline must already be due"
        );
    }

    #[test]
    fn expiry_closes_only_overdue_suspended_sessions() {
        let drops = drop_counter();
        let registry = registry_with(4, Duration::from_millis(50));
        let suspended = registry
            .create(CountingPermit(drops.clone()))
            .expect("create suspended");
        let active = registry
            .create(CountingPermit(drop_counter()))
            .expect("create active");
        suspended.session.suspend().expect("suspend");

        // Not yet overdue: nothing expires, permit still held.
        assert!(registry.expire_sessions(Instant::now()).is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        // Past the deadline: suspended session expires and drops its
        // permit; the active session is untouched.
        let later = Instant::now() + Duration::from_secs(3600);
        let expired = registry.expire_sessions(later);
        assert_eq!(expired, vec![suspended.session_id]);
        assert_eq!(suspended.session.state(), SessionState::Closed);
        assert_eq!(active.session.state(), SessionState::Active);
        assert!(!registry.contains(&suspended.session_id));
        assert_eq!(drops.load(Ordering::SeqCst), 1, "permit released on close");

        // A closed session can no longer be resumed.
        assert_eq!(
            registry
                .resume(&resume_req(&suspended, suspended.token, 1, 0))
                .map(|_| ()),
            Err(RegistryError::AuthFailed)
        );
    }

    #[test]
    fn close_releases_permit_once_and_is_idempotent() {
        let drops = drop_counter();
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drops.clone()))
            .expect("create");

        assert!(registry.close(&created.session_id));
        assert_eq!(created.session.state(), SessionState::Closed);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(
            !registry.close(&created.session_id),
            "second close finds nothing"
        );
        created.session.close();
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "permit dropped exactly once"
        );

        drop(created);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn promote_remove_frees_slot_without_dropping_permit() {
        let drops = drop_counter();
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drops.clone()))
            .expect("create");
        let id = created.session_id;
        created
            .session
            .push_server_data(&[0x5a; 64])
            .expect("push buffered data");
        assert_eq!(created.session.end_offset(), 64);

        let permit = registry.promote_remove(&id).expect("permit taken");
        assert_eq!(registry.len(), 0, "slot freed immediately");
        assert_eq!(
            created.session.base_offset(),
            0,
            "ring cleared on promotion"
        );
        assert_eq!(created.session.end_offset(), 0, "ring cleared on promotion");
        assert!(
            created
                .session
                .replay_from(0)
                .expect("replay cleared ring")
                .is_empty(),
            "no buffered bytes survive promotion"
        );
        assert!(!registry.contains(&id));
        assert_eq!(created.session.state(), SessionState::Closed);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            0,
            "permit still held by caller"
        );

        assert!(
            registry.promote_remove(&id).is_none(),
            "second take finds nothing"
        );
        drop(permit);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            1,
            "permit dropped exactly once, by caller"
        );
    }

    #[test]
    fn session_data_plane_helpers_delegate_to_ring() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        assert_eq!(created.session.push_server_data(b"hello").expect("push"), 0);
        assert_eq!(created.session.ack_server_data(2).expect("ack"), 2);
        assert_eq!(created.session.replay_from(2).expect("replay"), b"llo");
        assert!(created.session.ack_server_data(99).is_err());
        assert!(created.session.replay_from(1).is_err());
        assert_eq!(created.session.note_client_bytes(3).expect("note"), 3);
        assert_eq!(created.session.note_client_bytes(2).expect("note"), 5);
        assert_eq!(created.session.client_send_end(), 5);
        assert_eq!(created.session.base_offset(), 2);
        assert_eq!(created.session.end_offset(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn grace_wait_resolves_at_deadline_and_on_close() {
        let registry = registry_with(4, Duration::from_secs(45));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");

        // Active: wait blocks (no timer armed) until suspend + advance.
        created.session.suspend().expect("suspend");
        tokio::time::timeout(
            Duration::from_secs(600),
            created.session.wait_until_grace_expired(),
        )
        .await
        .expect("grace wait resolves when the one-shot deadline passes");

        // Closed resolves immediately.
        created.session.close();
        tokio::time::timeout(
            Duration::from_secs(1),
            created.session.wait_until_grace_expired(),
        )
        .await
        .expect("closed session resolves at once");
    }

    #[test]
    fn debug_output_redacts_tokens_everywhere() {
        let registry = registry_with(4, Duration::from_secs(60));
        let created = registry
            .create(CountingPermit(drop_counter()))
            .expect("create");
        let sentinel = [0xcd; 32];

        let rendered = format!("{created:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(
            !rendered.contains(&format!("{:?}", created.token)),
            "{rendered}"
        );

        // Fixed session id: random bytes could contain 205 (0xcd) by
        // chance and make the decimal check below flaky.
        let req = ResumeRequest {
            session_id: [0x11; 16],
            token: sentinel,
            epoch: 1,
            client_recv_offset: 0,
        };
        let rendered = format!("{req:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(!rendered.contains("205"), "{rendered}"); // 0xcd decimal
        assert!(!rendered.contains(&format!("{:?}", sentinel)), "{rendered}");

        let rendered = format!("{:?}", created.session);
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(
            !rendered.contains(&format!("{:?}", created.token)),
            "{rendered}"
        );

        let resumed = registry
            .resume(&resume_req(&created, created.token, 1, 0))
            .expect("resume");
        let rendered = format!("{resumed:?}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(
            !rendered.contains(&format!("{:?}", resumed.new_token)),
            "{rendered}"
        );
    }
}
