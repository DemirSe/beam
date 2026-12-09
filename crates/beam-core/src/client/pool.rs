//! Activity-gated, zero-idle-battery pre-warmed REALITY TLS connection pool.
//!
//! The pool parks fully handshaked [`TlsStream`]s (TCP + REALITY TLS 1.3 done,
//! no VLESS bytes sent yet) so a follow-up TCP flow can skip the outer
//! handshake and go straight to [`super::open_vless_on_tls`]. This skips the
//! outer-handshake latency while preserving the cover SNI and Vision Direct zero-copy
//! `splice` path, because the pooled stream is byte-identical to a fresh dial.
//!
//! Zero idle wakeups by construction: there are no timers, no background tasks,
//! and no refill loop. A pooled stream is only created when activity explicitly
//! claims a [`WarmGuard`], and at most `max_idle` sockets may rest parked until
//! next use, [`RealityPool::invalidate`], or shutdown. Entries expire by `ttl`
//! (default 3 s, below `beam generate`'s 5 s server `handshake_timeout_ms`),
//! are pruned under lock on every pool access, and are also probed with
//! [`TlsStream::is_peer_gone_at_rest`] before reuse so a server-side FIN or RST
//! triggers a transparent fresh dial instead of a broken write.

use std::collections::VecDeque;
use std::sync::{
    Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use rand::SeedableRng;
use rand::rngs::SmallRng;

use super::{
    BeamClientConfig, BeamTcpStream, ClientError, dial_tcp_at, open_vless_on_tls_at, vision_seed,
};
use crate::address::NetLocation;
use crate::tls::stream::TlsStream;
use crate::vision::VisionStream;
use crate::vless::{Addons, Command};

/// Default pooled-stream time to live: 3 s, below `beam generate`'s 5 s server
/// `handshake_timeout_ms` even with typical RTT. Combined with
/// [`TlsStream::is_peer_gone_at_rest`], even shorter server timeouts fall back
/// cleanly on FIN/RST.
pub const DEFAULT_POOL_TTL: Duration = Duration::from_secs(3);

/// Default cap on concurrent in-flight warms.
pub const DEFAULT_MAX_IN_FLIGHT_WARMS: usize = 2;

/// One parked, fully handshaked REALITY TLS stream awaiting its VLESS header.
struct PooledTls {
    stream: TlsStream,
    created_at: Instant,
    generation: u64,
}

/// Pre-warmed REALITY TLS connection pool with zero idle wakeups.
///
/// Share one instance per server (e.g. per [`BeamClientConfig`]). All methods
/// are synchronous and lock-free except for a brief mutex hold that never
/// crosses an `.await`, so the pool is safe to use from any async task.
pub struct RealityPool {
    max_idle: usize,
    ttl: Duration,
    max_in_flight_warms: usize,
    generation: AtomicU64,
    in_flight_warms: AtomicUsize,
    entries: Mutex<VecDeque<PooledTls>>,
}

fn prune_expired(entries: &mut VecDeque<PooledTls>, generation: u64, ttl: Duration) -> usize {
    entries.retain(|p| p.generation == generation && p.created_at.elapsed() < ttl);
    entries.len()
}

impl RealityPool {
    /// Creates a pool holding at most `max_idle` streams, each living at most
    /// `ttl`. `max_idle == 0` disables pooling entirely. The in-flight warm
    /// cap defaults to 2, capped to `max_idle`.
    pub fn new(max_idle: usize, ttl: Duration) -> Self {
        Self {
            max_idle,
            ttl,
            max_in_flight_warms: max_idle.min(DEFAULT_MAX_IN_FLIGHT_WARMS),
            generation: AtomicU64::new(0),
            in_flight_warms: AtomicUsize::new(0),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Pops the freshest (LIFO) live, non-expired entry of the current
    /// generation. Expired, stale-generation, or peer-closed (FIN/RST) entries
    /// are dropped immediately. Returns `None` when no healthy stream is
    /// parked, so the caller dials fresh.
    pub fn take(&self) -> Option<TlsStream> {
        let mut entries = self.entries.lock().ok()?;
        let generation = self.generation.load(Ordering::Acquire);
        while let Some(pooled) = entries.pop_back() {
            if pooled.generation != generation {
                continue;
            }
            if pooled.created_at.elapsed() >= self.ttl {
                continue;
            }
            if pooled.stream.is_peer_gone_at_rest() {
                continue;
            }
            return Some(pooled.stream);
        }
        None
    }

    /// Claims permission to warm one stream: succeeds only when pooling is
    /// enabled, `live_idle + in-flight < max_idle`, and
    /// `in-flight < max_in_flight_warms`. The caller dials with
    /// [`dial_reality_tls`] and inserts the result via
    /// [`WarmGuard::finish`]; dropping the guard without finishing (warm
    /// cancelled or failed) releases the slot automatically.
    pub fn try_claim_warm(&self) -> Option<WarmGuard<'_>> {
        if self.max_idle == 0 {
            return None;
        }
        // Reserve an in-flight slot first so concurrent callers cannot both
        // observe the same idle count and over-admit.
        let new_in_flight = self
            .in_flight_warms
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.max_in_flight_warms).then_some(current + 1)
            })
            .ok()?
            + 1;
        let Ok(mut entries) = self.entries.lock() else {
            self.in_flight_warms.fetch_sub(1, Ordering::AcqRel);
            return None;
        };
        let generation = self.generation.load(Ordering::Acquire);
        let live_idle = prune_expired(&mut entries, generation, self.ttl);
        if live_idle.saturating_add(new_in_flight) > self.max_idle {
            drop(entries);
            self.in_flight_warms.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(WarmGuard {
            pool: self,
            generation,
        })
    }

    /// Drops every idle entry and rejects `finish` calls from guards claimed
    /// before this call. Use on network reset or shutdown.
    pub fn invalidate(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            self.generation.fetch_add(1, Ordering::AcqRel);
            entries.clear();
        } else {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Cheap check whether claiming a warm slot is currently possible, so
    /// callers can skip spawning a background task when the pool is full or
    /// disabled. Prunes expired entries so stale corpses never block warming.
    pub fn can_warm(&self) -> bool {
        if self.max_idle == 0 {
            return false;
        }
        let in_flight = self.in_flight_warms.load(Ordering::Acquire);
        if in_flight >= self.max_in_flight_warms {
            return false;
        }
        let Ok(mut entries) = self.entries.lock() else {
            return false;
        };
        let generation = self.generation.load(Ordering::Acquire);
        let live_idle = prune_expired(&mut entries, generation, self.ttl);
        live_idle.saturating_add(in_flight) < self.max_idle
    }

    /// Returns the number of live (unexpired) parked idle streams.
    pub fn idle_len(&self) -> usize {
        let Ok(mut entries) = self.entries.lock() else {
            return 0;
        };
        let generation = self.generation.load(Ordering::Acquire);
        prune_expired(&mut entries, generation, self.ttl)
    }
}

/// Permission to warm one pooled stream, obtained from
/// [`RealityPool::try_claim_warm`]. Dropping the guard without calling
/// [`WarmGuard::finish`] releases the in-flight slot.
pub struct WarmGuard<'a> {
    pool: &'a RealityPool,
    generation: u64,
}

impl WarmGuard<'_> {
    /// Parks `stream` in the pool when this guard's generation still matches
    /// and the pool has room; otherwise drops `stream`. Either way the
    /// in-flight slot is released when `self` drops at the end of this call.
    pub fn finish(self, stream: TlsStream) {
        if let Ok(mut entries) = self.pool.entries.lock() {
            let current_gen = self.pool.generation.load(Ordering::Acquire);
            if self.generation == current_gen {
                let live = prune_expired(&mut entries, current_gen, self.pool.ttl);
                if live < self.pool.max_idle {
                    entries.push_back(PooledTls {
                        stream,
                        created_at: Instant::now(),
                        generation: self.generation,
                    });
                }
            }
        }
    }
}

impl Drop for WarmGuard<'_> {
    fn drop(&mut self) {
        self.pool.in_flight_warms.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Opens a Vision TCP flow, reusing a warmed [`TlsStream`] when one is pooled.
///
/// On a pooled stream the VLESS header is written directly; if that fails
/// (e.g. the server closed the idle stream during a network blip) the stream
/// is dropped and a fresh [`dial_tcp_at`] under the same shared deadline is
/// used instead, so each handshake stage reports its own timeout. The returned flag is
/// `true` when the pooled stream was reused, `false` after a fresh dial.
pub async fn connect_tcp_vision_pooled(
    config: &BeamClientConfig,
    destination: NetLocation,
    pool: &RealityPool,
) -> Result<(BeamTcpStream, bool), ClientError> {
    let deadline = tokio::time::Instant::now() + config.handshake_timeout;
    if let Some(tls) = pool.take() {
        match open_vless_on_tls_at(
            tls,
            config,
            Command::Tcp,
            Addons::vision(),
            Some(destination.clone()),
            deadline,
        )
        .await
        {
            Ok(vless) => {
                let rng = SmallRng::seed_from_u64(vision_seed());
                let stream = VisionStream::new(vless, config.user_id, Vec::new(), rng);
                return Ok((stream, true));
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "pooled REALITY stream failed VLESS open; falling back to fresh dial"
                );
            }
        }
    }
    dial_tcp_at(config, destination, deadline)
        .await
        .map(|stream| (stream, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_starts_empty_and_disabled_pool_stays_empty() {
        let pool = RealityPool::new(0, DEFAULT_POOL_TTL);
        assert_eq!(pool.idle_len(), 0);
        assert!(pool.take().is_none());
        assert!(pool.try_claim_warm().is_none());
    }

    #[test]
    fn warm_slots_are_released_on_cancel() {
        let pool = RealityPool::new(1, DEFAULT_POOL_TTL);
        {
            let _guard = pool.try_claim_warm().expect("first claim");
            assert!(
                pool.try_claim_warm().is_none(),
                "a second claim must fail while one warm is in flight"
            );
        }
        assert!(
            pool.try_claim_warm().is_some(),
            "dropping the guard must free its in-flight slot"
        );
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn warm_claims_are_capped_below_idle_capacity() {
        let pool = RealityPool::new(3, DEFAULT_POOL_TTL);
        let first = pool.try_claim_warm().expect("first warm slot");
        let _second = pool.try_claim_warm().expect("second warm slot");
        assert!(
            pool.try_claim_warm().is_none(),
            "in-flight warms must stay capped at 2 even with idle room left"
        );
        drop(first);
        assert!(
            pool.try_claim_warm().is_some(),
            "dropping a claim must free its slot"
        );
        assert_eq!(pool.idle_len(), 0);
    }

    // Portable (non-gated) coverage for `TlsStream::is_peer_gone_at_rest`:
    // `server_tests` below needs `crate::tls::server`, which is Linux/Android
    // only, so Windows CI would otherwise never exercise this probe.
    async fn plain_tls_pair(
        rst_on_close: bool,
    ) -> (TlsStream, tokio::sync::oneshot::Receiver<TlsStream>) {
        use std::net::Ipv4Addr;

        use rustls::{ClientConnection, ServerConnection};
        use tokio::net::{TcpListener, TcpStream};

        use crate::tls::test_support::{test_client_config, test_server_config};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback addr");
        let mut server_config = test_server_config();
        if let Some(config) = std::sync::Arc::get_mut(&mut server_config) {
            // No session tickets: any post-handshake bytes would look like a
            // peer-gone socket to the probe, exactly as on the beam server.
            config.send_tls13_tickets = 0;
        }
        let (server_tx, server_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept pair");
            #[cfg(unix)]
            if rst_on_close {
                socket.set_zero_linger().expect("zero linger");
            }
            #[cfg(not(unix))]
            let _ = rst_on_close;
            let conn = ServerConnection::new(server_config).expect("server connection");
            let tls = TlsStream::accept(socket, conn, Vec::new())
                .await
                .expect("server handshake");
            let _ = server_tx.send(tls);
        });
        let socket = TcpStream::connect(addr).await.expect("client connect");
        let conn = ClientConnection::new(
            test_client_config(),
            "localhost".try_into().expect("server name"),
        )
        .expect("client connection");
        let client = TlsStream::connect(socket, conn)
            .await
            .expect("client handshake");
        (client, server_rx)
    }

    async fn wait_until_peer_gone(stream: &TlsStream) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if stream.is_peer_gone_at_rest() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("peer closure must become visible promptly");
    }

    #[tokio::test]
    async fn peer_gone_probe_classifies_healthy_fin_and_rst() {
        let (client, server_rx) = plain_tls_pair(false).await;
        let _server = tokio::time::timeout(Duration::from_secs(5), server_rx)
            .await
            .expect("server handshake")
            .expect("server stream");
        assert!(
            !client.is_peer_gone_at_rest(),
            "a healthy idle peer must not look gone"
        );
        drop(_server);
        wait_until_peer_gone(&client).await;
        assert!(client.is_peer_gone_at_rest(), "a peer FIN must look gone");
        drop(client);

        #[cfg(unix)]
        {
            let (client, server_rx) = plain_tls_pair(true).await;
            let server = tokio::time::timeout(Duration::from_secs(5), server_rx)
                .await
                .expect("server handshake")
                .expect("server stream");
            assert!(
                !client.is_peer_gone_at_rest(),
                "a healthy idle peer must not look gone before the RST"
            );
            drop(server);
            wait_until_peer_gone(&client).await;
            assert!(client.is_peer_gone_at_rest(), "a peer RST must look gone");
        }
    }
}

// `crate::tls::server` is Linux/Android-only (its relay path relies on
// `splice`), so the REALITY-server integration tests below cannot build on
// Windows. The portable probe test in `mod tests` above covers
// `TlsStream::is_peer_gone_at_rest` on every target.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod server_tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio::time::{sleep, timeout};
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::address::Address;
    use crate::client::dial_reality_tls;
    use crate::reality::RealityClientConfig;
    use crate::tls::server::{ConnectionOutcome, TlsServerConfig, handle_connection};
    use crate::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};

    const SERVER_SECRET: [u8; 32] = [0x37; 32];
    const USER_ID: [u8; 16] = [0xaa; 16];
    const SHORT_ID_HEX: &str = "0123456789abcdef";
    const COVER_SNI: &str = "whatsapp.net";
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn server_public_key() -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(SERVER_SECRET)).to_bytes()
    }

    fn test_server_config() -> Arc<TlsServerConfig> {
        Arc::new(
            TlsServerConfig::new(
                SERVER_SECRET,
                vec![SHORT_ID_HEX.to_string()],
                vec![COVER_SNI.to_string()],
                [0, 0, 0],
                [255, 255, 255],
                Some(Duration::from_secs(300)),
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 1,
                },
                Duration::from_secs(5),
                TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
                USER_ID,
            )
            .expect("server config"),
        )
    }

    fn test_client_config(server_addr: SocketAddr) -> BeamClientConfig {
        let reality = RealityClientConfig::new(server_public_key(), SHORT_ID_HEX, COVER_SNI)
            .expect("reality");
        let mut config = BeamClientConfig::new(server_addr, reality, USER_ID);
        config.handshake_timeout = Duration::from_secs(5);
        config
    }

    /// Loopback REALITY server: accepts forever, logs peer addrs in accept
    /// order and one outcome per connection.
    struct BeamHarness {
        addr: SocketAddr,
        peers: Arc<Mutex<Vec<SocketAddr>>>,
        outcomes: Arc<Mutex<Vec<(SocketAddr, ConnectionOutcome)>>>,
        task: JoinHandle<()>,
    }

    impl BeamHarness {
        async fn start() -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let addr = listener.local_addr().expect("beam addr");
            let config = test_server_config();
            let peers = Arc::new(Mutex::new(Vec::new()));
            let outcomes = Arc::new(Mutex::new(Vec::new()));
            let task = tokio::spawn({
                let config = Arc::clone(&config);
                let peers = Arc::clone(&peers);
                let outcomes = Arc::clone(&outcomes);
                async move {
                    loop {
                        let (sock, peer) = match listener.accept().await {
                            Ok(accepted) => accepted,
                            Err(_) => break,
                        };
                        peers.lock().expect("peers").push(peer);
                        let config = Arc::clone(&config);
                        let outcomes = Arc::clone(&outcomes);
                        tokio::spawn(async move {
                            if let Ok(outcome) = handle_connection(sock, config).await {
                                outcomes.lock().expect("outcomes").push((peer, outcome));
                            }
                        });
                    }
                }
            });
            Self {
                addr,
                peers,
                outcomes,
                task,
            }
        }

        fn client_config(&self) -> BeamClientConfig {
            test_client_config(self.addr)
        }

        async fn warm(&self) -> TlsStream {
            dial_reality_tls(&self.client_config())
                .await
                .expect("warm REALITY TLS")
        }

        fn authenticated_peers(&self) -> Vec<SocketAddr> {
            self.outcomes
                .lock()
                .expect("outcomes")
                .iter()
                .filter(|(_, outcome)| {
                    *outcome
                        == (ConnectionOutcome::Authenticated {
                            command: Command::Tcp,
                        })
                })
                .map(|(peer, _)| *peer)
                .collect()
        }

        fn shutdown(self) {
            self.task.abort();
        }
    }

    async fn start_echo_target() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo target");
        let port = listener.local_addr().expect("echo addr").port();
        let task = tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let count = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(count) => count,
                        };
                        if sock.write_all(&buf[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (port, task)
    }

    async fn wait_for_authenticated(harness: &BeamHarness) {
        timeout(TEST_TIMEOUT, async {
            loop {
                if !harness.authenticated_peers().is_empty() {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server must authenticate the flow");
    }

    #[tokio::test]
    async fn pool_respects_max_idle() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            for _ in 0..2 {
                let tls = harness.warm().await;
                pool.try_claim_warm().expect("claim").finish(tls);
            }
            assert_eq!(pool.idle_len(), 2);
            assert!(
                pool.try_claim_warm().is_none(),
                "claims must stop once idle reaches max_idle"
            );

            assert!(pool.take().is_some(), "take must yield a warmed stream");
            assert_eq!(pool.idle_len(), 1);
            assert!(pool.take().is_some());
            assert_eq!(pool.idle_len(), 0, "pool must rest with 0 open sockets");
            assert!(pool.take().is_none());

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_returns_freshest_entry_first() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            // Warm A then B; the pool must hand back B first (LIFO).
            let first = harness.warm().await;
            pool.try_claim_warm().expect("claim A").finish(first);
            let second = harness.warm().await;
            pool.try_claim_warm().expect("claim B").finish(second);
            let accepted = harness.peers.lock().expect("peers").clone();
            assert_eq!(accepted.len(), 2);

            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&config, destination, &pool)
                .await
                .expect("pooled connect");
            assert!(used, "a warmed stream must be reused");
            assert_eq!(pool.idle_len(), 1, "one warmed stream must remain");

            let payload: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.expect("echo write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("echo read");
            assert_eq!(back, payload, "pooled relay must be byte-exact");
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;
            assert_eq!(
                harness.authenticated_peers(),
                vec![accepted[1]],
                "the last warmed connection must carry the flow"
            );

            harness.shutdown();
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_parks_entry_with_long_ttl() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1, "the warmed stream must stay parked");
            assert!(pool.take().is_some(), "the parked stream must be reusable");
            assert_eq!(pool.idle_len(), 0);

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pool_drops_expired_entries() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, Duration::from_millis(50));

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);

            // Poll with a deadline instead of one fixed sleep plus an
            // immediate `idle_len == 1` assert: under CI load the parked
            // entry can pass a 50 ms TTL before a fixed-sleep assert runs.
            // The parked-with-long-TTL case is covered separately above.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while pool.idle_len() > 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the expired entry must be pruned promptly"
                );
                sleep(Duration::from_millis(5)).await;
            }
            assert!(
                pool.take().is_none(),
                "entries past ttl must be dropped, not reused"
            );
            assert_eq!(pool.idle_len(), 0);

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn invalidate_drops_entries_and_rejects_stale_guards() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let pool = RealityPool::new(2, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            let stale = pool.try_claim_warm().expect("pre-reset claim");

            pool.invalidate();
            assert_eq!(pool.idle_len(), 0);
            assert!(pool.take().is_none());

            let warmed_after_reset = harness.warm().await;
            stale.finish(warmed_after_reset);
            assert_eq!(
                pool.idle_len(),
                0,
                "a guard claimed before invalidate must not repopulate the pool"
            );
            assert!(pool.take().is_none());

            // The pool stays usable after a reset.
            let fresh = harness.warm().await;
            pool.try_claim_warm()
                .expect("post-reset claim")
                .finish(fresh);
            assert_eq!(pool.idle_len(), 1);
            assert!(pool.take().is_some());

            harness.shutdown();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_reuse_relays_data_byte_exact() {
        timeout(TEST_TIMEOUT, async {
            let harness = BeamHarness::start().await;
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let tls = harness.warm().await;
            pool.try_claim_warm().expect("claim").finish(tls);

            let config = harness.client_config();
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&config, destination, &pool)
                .await
                .expect("pooled connect");
            assert!(used, "the warmed TlsStream must be reused");
            assert_eq!(pool.idle_len(), 0, "reuse must drain the pool");

            let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            wait_for_authenticated(&harness).await;

            harness.shutdown();
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_falls_back_when_warmed_stream_dies() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let beam_addr = beam_listener.local_addr().expect("beam addr");
            let server_config = test_server_config();
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let client_config = test_client_config(beam_addr);
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };

            // Healthy entry first: it sits at the bottom of the LIFO stack.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (healthy_sock, _) = beam_listener.accept().await.expect("accept healthy");
            tokio::spawn(handle_connection(healthy_sock, Arc::clone(&server_config)));
            let healthy = dial.await.expect("dial join").expect("warm healthy");
            pool.try_claim_warm()
                .expect("claim healthy")
                .finish(healthy);

            // Doomed entry on top, against a manually accepted connection.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept warm");
            server_sock.set_zero_linger().expect("RST on close");
            let doomed = tokio::spawn(handle_connection(server_sock, Arc::clone(&server_config)));
            let tls = dial.await.expect("dial join").expect("warm");
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 2);

            // The server side dies with RST, as on a network blip; the warmed
            // stream is now unusable but the client cannot know yet.
            doomed.abort();
            sleep(Duration::from_millis(300)).await;

            // Direct take assertion before testing fallback: `take` must
            // skip the RST-dead freshest entry and return the healthy second
            // entry underneath it. Prove the returned stream is the healthy
            // one by opening VLESS on it and relaying a byte-exact echo.
            let taken = pool
                .take()
                .expect("take must return the healthy second entry");
            assert_eq!(pool.idle_len(), 0, "dead entry dropped, healthy taken");
            let vless = open_vless_on_tls_at(
                taken,
                &client_config,
                Command::Tcp,
                Addons::vision(),
                Some(destination.clone()),
                tokio::time::Instant::now() + client_config.handshake_timeout,
            )
            .await
            .expect("the healthy second entry must open VLESS");
            let rng = SmallRng::seed_from_u64(vision_seed());
            let mut healthy_stream =
                VisionStream::new(vless, client_config.user_id, Vec::new(), rng);
            let healthy_payload = b"healthy-second-take";
            healthy_stream
                .write_all(healthy_payload)
                .await
                .expect("healthy write");
            let mut healthy_back = vec![0u8; healthy_payload.len()];
            healthy_stream
                .read_exact(&mut healthy_back)
                .await
                .expect("healthy read");
            assert_eq!(&healthy_back, healthy_payload);
            healthy_stream.shutdown().await.expect("shutdown");
            drop(healthy_stream);

            // Fallback phase: a fresh RST-doomed entry alone in the pool.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept doomed");
            server_sock.set_zero_linger().expect("RST on close");
            let doomed = tokio::spawn(handle_connection(server_sock, Arc::clone(&server_config)));
            let tls = dial.await.expect("dial join").expect("warm doomed");
            pool.try_claim_warm().expect("claim doomed").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            doomed.abort();
            sleep(Duration::from_millis(300)).await;

            // The fresh dial the fallback needs lands on this accept.
            let serve_fresh = tokio::spawn({
                let config = Arc::clone(&server_config);
                async move {
                    let (sock, _) = beam_listener.accept().await.expect("accept fresh");
                    handle_connection(sock, config).await
                }
            });
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&client_config, destination, &pool)
                .await
                .expect("fallback connect");
            assert!(!used, "the dead stream must trigger a fresh dial");

            let payload = b"fallback-echo-probe";
            stream.write_all(payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(&back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            let outcome = serve_fresh.await.expect("serve fresh").expect("outcome");
            assert_eq!(
                outcome,
                ConnectionOutcome::Authenticated {
                    command: Command::Tcp
                }
            );
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn pooled_falls_back_when_server_closes_idle_stream_with_fin() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let beam_addr = beam_listener.local_addr().expect("beam addr");
            // Server closes idle pre-VLESS streams cleanly (TCP FIN, no RST)
            // after 150 ms — simulating a server handshake_timeout_ms shorter
            // than the pool's TTL.
            let short_timeout_server = Arc::new(
                TlsServerConfig::new(
                    SERVER_SECRET,
                    vec![SHORT_ID_HEX.to_string()],
                    vec![COVER_SNI.to_string()],
                    [0, 0, 0],
                    [255, 255, 255],
                    Some(Duration::from_secs(300)),
                    NetLocation {
                        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                        port: 1,
                    },
                    Duration::from_millis(150),
                    TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
                    USER_ID,
                )
                .expect("short-timeout server config"),
            );
            let normal_server = test_server_config();
            let (echo_port, echo_task) = start_echo_target().await;
            let pool = RealityPool::new(3, DEFAULT_POOL_TTL);

            let client_config = test_client_config(beam_addr);
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept warm");
            let fin_task = tokio::spawn(handle_connection(
                server_sock,
                Arc::clone(&short_timeout_server),
            ));
            let tls = dial.await.expect("dial join").expect("warm");
            pool.try_claim_warm().expect("claim").finish(tls);
            assert_eq!(pool.idle_len(), 1);

            // Wait for the server's 150 ms VLESS header deadline to expire and
            // send a clean FIN (not RST).
            let _ = fin_task.await;
            sleep(Duration::from_millis(50)).await;

            // Direct take assertion before testing fallback: the FIN-closed
            // entry alone in the pool must be rejected by `take` itself.
            assert!(
                pool.take().is_none(),
                "a peer-FIN stream must be rejected directly by take()"
            );
            assert_eq!(pool.idle_len(), 0);

            // Fallback phase: a fresh FIN-doomed entry alone in the pool.
            let dial = tokio::spawn({
                let config = client_config.clone();
                async move { dial_reality_tls(&config).await }
            });
            let (server_sock, _) = beam_listener.accept().await.expect("accept doomed");
            let fin_task = tokio::spawn(handle_connection(
                server_sock,
                Arc::clone(&short_timeout_server),
            ));
            let tls = dial.await.expect("dial join").expect("warm doomed");
            pool.try_claim_warm().expect("claim doomed").finish(tls);
            assert_eq!(pool.idle_len(), 1);
            let _ = fin_task.await;
            sleep(Duration::from_millis(50)).await;

            // Fresh dial must land here because take() detects peer FIN.
            let serve_fresh = tokio::spawn({
                let config = Arc::clone(&normal_server);
                async move {
                    let (sock, _) = beam_listener.accept().await.expect("accept fresh");
                    handle_connection(sock, config).await
                }
            });
            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            };
            let (mut stream, used) = connect_tcp_vision_pooled(&client_config, destination, &pool)
                .await
                .expect("fallback connect after FIN");
            assert!(
                !used,
                "a stream closed with peer FIN must be rejected and dialed fresh"
            );

            let payload = b"fin-fallback-ok";
            stream.write_all(payload).await.expect("write");
            let mut back = vec![0u8; payload.len()];
            stream.read_exact(&mut back).await.expect("read");
            assert_eq!(&back, payload);
            stream.shutdown().await.expect("shutdown");
            drop(stream);

            let outcome = serve_fresh.await.expect("serve fresh").expect("outcome");
            assert_eq!(
                outcome,
                ConnectionOutcome::Authenticated {
                    command: Command::Tcp
                }
            );
            echo_task.abort();
        })
        .await
        .expect("test timed out");
    }

    #[tokio::test]
    async fn expired_entries_are_pruned_by_idle_len_and_can_warm() {
        timeout(TEST_TIMEOUT, async {
            let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind beam");
            let addr = beam_listener.local_addr().expect("beam addr");
            let server_config = test_server_config();
            let server_task = tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((sock, _)) = beam_listener.accept().await else {
                        break;
                    };
                    let cfg = Arc::clone(&server_config);
                    tokio::spawn(async move {
                        let _ = handle_connection(sock, cfg).await;
                    });
                }
            });
            let config = test_client_config(addr);

            // Parked/full assertions use a long TTL: asserting them under a
            // 60 ms TTL flaked whenever CI scheduling parked the second
            // stream past the first stream's deadline.
            let parked = RealityPool::new(2, DEFAULT_POOL_TTL);
            let s1 = dial_reality_tls(&config).await.expect("warm 1");
            let s2 = dial_reality_tls(&config).await.expect("warm 2");
            parked.try_claim_warm().expect("claim 1").finish(s1);
            parked.try_claim_warm().expect("claim 2").finish(s2);
            assert_eq!(parked.idle_len(), 2);
            assert!(!parked.can_warm());
            drop(parked);

            // Expiry pruning uses a short TTL but polls with a deadline for
            // the post-TTL state instead of trusting one fixed sleep.
            let pool = RealityPool::new(2, Duration::from_millis(50));
            let s3 = dial_reality_tls(&config).await.expect("warm 3");
            let s4 = dial_reality_tls(&config).await.expect("warm 4");
            pool.try_claim_warm().expect("claim 3").finish(s3);
            pool.try_claim_warm().expect("claim 4").finish(s4);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while pool.idle_len() > 0 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "expired entries must be pruned promptly"
                );
                sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(pool.idle_len(), 0);
            assert!(pool.can_warm());
            assert!(pool.try_claim_warm().is_some());

            server_task.abort();
        })
        .await
        .expect("test timed out");
    }
}
