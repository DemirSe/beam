//! Built-in DNS interceptor for `beam-tun`:
//! - Resolves regular queries through the `beam` tunnel via DoH (HTTPS/POST).
//! - Caches answers in a bounded LRU TTL cache with instant `tx_id` rewriting.
//! - Zero panics / zero `unwrap` on network input.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use beam_core::address::{Address, NetLocation};
use beam_core::client::{BeamClientConfig, RealityPool, connect_tcp_vision_pooled, dial_tcp};
use beam_core::v2::client::V2ClientError;
use beam_core::v2::frame::{FrameError, TargetAddr};
use beam_core::v2::mux::V2MuxError;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tracing::{debug, error, info, warn};

use crate::engine::{DialAdmission, DialFailure, DialFailureStage, DialGate, TunnelActivity};
use crate::packet::{PayloadPatch, build_ip_udp_packet_patched_into};
use crate::ratelimit::RateLimiter;
use crate::stack::TunTcpStream;
use crate::stats::{DnsCounters, DnsSnapshot};
use crate::udp::ReplyBufPool;
use crate::v2_transport::V2Transport;

const MAX_DNS_QUERY_BYTES: usize = 1232;
/// Maximum DNS response size accepted from DoH upstreams
/// (e.g. large TXT, DNSSEC, or SVCB responses).
const MAX_DOH_RESPONSE_BYTES: usize = 16_384;
/// Maximum DNS response size delivered over UDP back to the local TUN stub
/// (RFC 9715 / IPv6 minimum-MTU fragmentation-safe ceiling).
const MAX_UDP_DNS_RESPONSE_BYTES: usize = 1232;
/// Classic RFC 1035 UDP DNS payload limit when the client query omits EDNS0 OPT.
const CLASSIC_UDP_DNS_RESPONSE_BYTES: usize = 512;
const MAX_HTTP_HEADER_BYTES: usize = 8192;
const MAX_INFLIGHT_DNS_QUERIES: usize = 128;
const DEFAULT_CACHE_SIZE: usize = 4096;
const MAX_CACHE_SIZE: usize = 16_384;
const MIN_CACHE_TTL_SECS: u32 = 5;
const MAX_CACHE_TTL_SECS: u32 = 3600;
const NEGATIVE_CACHE_TTL_SECS: u32 = 15;
const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
/// Shared cap and idle TTL for the DoH keep-alive pool
/// ([`KeepAlivePool`]): it carries at most 8 idle streams on desktop and
/// expire entries passively after 30 s. Idle size and query concurrency are
/// separate budgets: idle sockets are the standing RAM/radio cost, while
/// concurrency only exists transiently during a burst.
const MAX_DNS_POOL_SIZE: usize = 8;
const DNS_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
/// Concurrent pooled queries on desktop. A 64-name burst (A+AAAA) queues
/// behind eight handshakes; 16 cuts the queue to one wave while `put` still
/// parks at most [`MAX_DNS_POOL_SIZE`] idle streams.
const MAX_DNS_POOL_CONCURRENT: usize = 16;
/// Cap for one stale pooled DoH attempt. A half-open keep-alive stream can
/// accept the request bytes and never reply; bounding each pooled attempt
/// leaves enough of `query_timeout` for the fresh-dial fallback.
const DOH_POOLED_ATTEMPT_TIMEOUT_CAP: Duration = Duration::from_secs(1);
/// Concurrent pooled queries on the mobile profile: above the old shared
/// value of 4 so a page-load burst still parallelizes, below desktop so a
/// burst of REALITY handshakes stays bounded on a low-end phone.
const MOBILE_DNS_POOL_CONCURRENT: usize = 8;
/// Default serve-stale grace after `expires_at` for positive tunneled
/// answers (RFC 8767): an expired entry inside the grace is served at once
/// with TTL 0 while one coalesced background refresh revalidates it, and an
/// upstream error inside the grace serves stale instead of SERVFAIL.
/// `Duration::ZERO` disables serve-stale. Mirrors the proven server-side
/// pattern in `beam-core/src/dns.rs` (shorter than sing-box optimistic DNS).
const DEFAULT_STALE_GRACE: Duration = Duration::from_secs(300);
/// Base cooldown before a new background refresh after a failed one,
/// mirroring `beam-core/src/dns.rs`, so a persistent upstream outage
/// cannot turn stale hits into a refresh storm (one attempt per key per
/// cooldown). Consecutive failures back off exponentially from this base
/// (see [`stale_refresh_failure_cooldown`]) so a hot domain does not
/// hammer the in-flight semaphore every base interval during an outage.
const STALE_REFRESH_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
/// Cap for the exponential stale-refresh failure cooldown.
const STALE_REFRESH_FAILURE_COOLDOWN_MAX: Duration = Duration::from_secs(60);

/// Bounded exponential cooldown after `consecutive_failures` failed
/// background refreshes for one cache key (the count includes the latest
/// failure, and `0` is treated as the first):
/// 5 s -> 10 s -> 20 s -> 40 s -> 60 s (cap), resetting to the base on the
/// next successful refresh (a fresh cache insert).
fn stale_refresh_failure_cooldown(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(4);
    let secs = STALE_REFRESH_FAILURE_COOLDOWN
        .as_secs()
        .saturating_mul(1u64 << shift)
        .min(STALE_REFRESH_FAILURE_COOLDOWN_MAX.as_secs());
    Duration::from_secs(secs)
}
/// UDP-payload-limit half of the transport-neutral in-flight key used for
/// background stale refreshes, so a miss on either transport can join one
/// refresh instead of spawning a duplicate leader per transport switch.
const STALE_REFRESH_KEY_UDP_LIMIT: u16 = u16::MAX;
/// Pool-slot wait budget for a background stale refresh: its caller already
/// has an answer, so it must not queue FIFO ahead of foreground queries
/// for the whole `query_timeout`. Expiry fails the refresh (and snoozes).
const BG_REFRESH_SLOT_WAIT: Duration = Duration::from_millis(200);
/// Upper clamp for embedder-supplied pool budgets, so `usize::MAX` can never
/// reach `Semaphore::new` (which panics above its permit ceiling) or pin an
/// unbounded idle pool (C-14).
const DNS_POOL_BUDGET_UPPER_LIMIT: usize = 64;
/// Android `VpnService` profile: two pooled connections with a 60 s idle
/// TTL. The pool is passive (zero timers, zero idle wakeups; expiry is
/// checked lazily on reuse), so the longer TTL only bounds how long two
/// idle sockets may rest in the bounded RAM budget — it never wakes the
/// CPU. Longer rests also keep a warm DoH connection across the gaps
/// between background app bursts, where screen-on work is bursty.
const MOBILE_DNS_POOL_SIZE: usize = 2;
const MOBILE_DNS_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
/// Stale replies discarded while waiting for the reply to the current query.
const MAX_DNS_NAME_LEN: usize = 255;
const MAX_DNS_LABELS: usize = 128;
const MAX_POINTER_HOPS: usize = 16;
const MAX_RR_COUNT: usize = 128;
/// Minimal RFC 6891 EDNS0 OPT pseudo-RR (root `.`, TYPE=41, UDP payload=1232,
/// extended RCODE/version/flags=0, RDLENGTH=0).
/// At most 3 upstream DNS failure warnings per 30 s window.
static DNS_UPSTREAM_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(30)));
/// At most 2 concurrency-limit SERVFAIL warnings per 30 s window.
static DNS_BUSY_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(2, Duration::from_secs(30)));
/// At most 1 cache/pool mutex-poison error per 30 s window.
static DNS_POISON_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1, Duration::from_secs(30)));

const EDNS0_OPT_RR: [u8; 11] = [
    0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Upstream DNS transport used for tunneled queries. Only DNS-over-HTTPS
/// is supported; plain TCP/UDP upstreams are rejected by [`DnsUpstream::parse`].
#[derive(Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    /// DNS-over-HTTPS (`POST /path`, `application/dns-message`) over `beam`.
    Doh {
        host: String,
        port: u16,
        path: String,
    },
}

impl DnsUpstream {
    /// Short transport name used in structured logs (`doh`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Doh { .. } => "doh",
        }
    }

    /// Parses a DNS upstream URI. Only `https://host[:port]/path`
    /// ([`DnsUpstream::Doh`]) is supported; `tcp://`, `udp://`, and bare
    /// `ip:port` upstreams are rejected.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("dns upstream must not be empty".into());
        }
        if s.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("dns upstream must not contain whitespace or control chars".into());
        }
        if let Some(rest) = s.strip_prefix("https://") {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/dns-query"),
            };
            if authority.is_empty() || authority.contains('@') {
                return Err("invalid DoH authority".into());
            }
            let (host, port) = split_host_port(authority, 443)?;
            if host.is_empty() || host.len() > 255 {
                return Err("invalid DoH host".into());
            }
            if ServerName::try_from(host.to_owned()).is_err() {
                return Err("invalid DoH TLS server name".into());
            }
            if !path.starts_with('/') || path.len() > 512 {
                return Err("invalid DoH path".into());
            }
            return Ok(Self::Doh {
                host: host.to_owned(),
                port,
                path: path.to_owned(),
            });
        }
        // Do not echo the raw value: it can contain a DoH token, path, or
        // userinfo.
        Err("unsupported DNS upstream (only https:// DoH upstreams are supported)".into())
    }
}

#[cfg(test)]
mod upstream_redaction_tests {
    use super::DnsUpstream;

    #[test]
    fn upstream_parse_errors_do_not_echo_secret_input() {
        let token = "tok-9f3b-SECRET";
        let secret = "hunter2";
        let inputs = [
            format!("http://dns.example/{token}"),
            format!("tcp://user:{secret}@dns.example/{token}"),
            token.to_owned(),
            format!("https://user:{secret}@dns.example/{token}"),
            format!("https://evil.example/\r\n{token}"),
            format!("https://[bad-{token}]/dns-query"),
        ];
        for raw in inputs {
            let err = DnsUpstream::parse(&raw).expect_err("input must be rejected");
            for leaked in [token, secret, "user:"] {
                assert!(!err.contains(leaked), "error leaked {leaked:?}: {err}");
            }
        }
    }

    #[test]
    fn invalid_doh_tls_server_name_does_not_echo_host_or_token() {
        let token = "tok-9f3b-SECRET";
        let cases = [
            (
                format!("-{token}.example"),
                format!("https://-{token}.example/dns-query"),
            ),
            (
                format!("bad..{token}.example"),
                format!("https://bad..{token}.example/dns-query"),
            ),
            ("bad..host".to_owned(), format!("https://bad..host/{token}")),
        ];
        for (host, raw) in cases {
            let err = DnsUpstream::parse(&raw).expect_err("invalid TLS server name must reject");
            assert_eq!(err, "invalid DoH TLS server name");
            for leaked in [token, host.as_str()] {
                assert!(
                    !err.contains(leaked),
                    "error leaked {leaked:?} for input {raw}: {err}"
                );
            }
        }
    }
}

#[cfg(test)]
mod doh_v2_target_tests {
    use super::{Ipv4Addr, TargetAddr, doh_v2_target};
    use std::io;

    #[test]
    fn maps_ipv4_literal_hostname_and_rejects_redacted_ipv6() {
        assert_eq!(
            doh_v2_target("192.0.2.7", 443).expect("IPv4 target"),
            TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 7), 443)
        );
        assert_eq!(
            doh_v2_target("dns.example", 8443).expect("domain target"),
            TargetAddr::Domain("dns.example".to_owned(), 8443)
        );

        let host = "2001:db8::dead:beef";
        let err = doh_v2_target(host, 443).expect_err("IPv6 literal must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            !message.contains("2001:db8"),
            "error leaked host: {message}"
        );
        assert!(
            !message.contains("dead:beef"),
            "error leaked host: {message}"
        );
    }
}

#[cfg(test)]
mod doh_v2_dial_error_tests {
    use super::*;
    use crate::stats::{DnsCounters, DropCounters};
    use crate::v2_transport::{V2EngineConfig, V2Transport};
    use beam_core::v2::client::V2ClientConfig;
    use beam_core::v2::link;
    use beam_core::v2::tls::{encode_cert_pin, generate_self_signed};

    const KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
    const SNI: &str = "whatsapp.net";

    fn build_query(tx_id: u16, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&tx_id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&1u16.to_be_bytes()); // A
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out
    }

    #[test]
    fn maps_v2_dial_error_kinds_without_leaking_link_material() {
        assert_eq!(
            map_v2_doh_dial_error(V2MuxError::Timeout).kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            map_v2_doh_dial_error(V2MuxError::Client(V2ClientError::Timeout)).kind(),
            io::ErrorKind::TimedOut
        );
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert_eq!(
            map_v2_doh_dial_error(V2MuxError::Client(V2ClientError::Io(refused))).kind(),
            io::ErrorKind::ConnectionRefused
        );
        let frame_io = FrameError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"));
        assert_eq!(
            map_v2_doh_dial_error(V2MuxError::Client(V2ClientError::Frame(frame_io))).kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            map_v2_doh_dial_error(V2MuxError::Closed).kind(),
            io::ErrorKind::NotConnected
        );
        let message =
            map_v2_doh_dial_error(V2MuxError::Client(V2ClientError::AuthRejected)).to_string();
        assert!(!message.contains("beam2://"));
        assert!(!message.contains(KEY_B64));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_doh_dial_timeout_counts_timeout_and_servfail() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind blackhole listener");
        let server_addr = listener.local_addr().expect("blackhole addr");
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let (cert, _key) = generate_self_signed(SNI).expect("self-signed cert");
        let pin = encode_cert_pin(&cert);
        let link_str = format!("beam2://{KEY_B64}@{server_addr}?sni={SNI}&pin={pin}");
        let parsed = link::parse(&link_str).expect("parse test link");
        let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
        client.connect_timeout = Duration::from_millis(200);
        client.handshake_timeout = Duration::from_millis(50);
        client.io_timeout = Duration::from_millis(100);
        let v2_config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [server_addr]));
        let transport = V2Transport::new(v2_config, None, Arc::new(DropCounters::default()));

        let reality =
            beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", SNI)
                .expect("reality config");
        let client_cfg = BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            reality,
            [2u8; 16],
        );
        let (tun_tx, mut tun_rx) = mpsc::channel(8);
        let counters = Arc::new(DnsCounters::default());
        let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
            host: "dns.example".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        });
        dns_cfg.query_timeout = Duration::from_secs(2);
        let interceptor =
            DnsInterceptor::with_counters(client_cfg, dns_cfg, tun_tx, Arc::clone(&counters))
                .with_v2_transport(transport);

        let wire = build_query(0x5151, "timeout.example");
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_321);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
        interceptor.handle_query(src, dst, &wire);

        let reply = timeout(Duration::from_secs(3), tun_rx.recv())
            .await
            .expect("SERVFAIL reply timeout")
            .expect("reply packet");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
            .expect("udp");
        assert_eq!(udp.payload[3] & 0x0f, 2, "RCODE must be SERVFAIL");
        let stats = counters.snapshot();
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.servfail_upstream, 1);
        assert_eq!(stats.timeout, 1, "v2 dial timeout must increment timeout");

        hold.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dns_deadline_cancelling_v2_connect_records_timeout_dial_failure() {
        use crate::engine::{
            DialFailure, DialFailureKind, DialFailureStage, DialGate, OUTAGE_BACKOFF_STREAK,
        };
        use tokio::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind blackhole listener");
        let server_addr = listener.local_addr().expect("blackhole addr");
        let hold = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let (cert, _key) = generate_self_signed(SNI).expect("self-signed cert");
        let pin = encode_cert_pin(&cert);
        let link_str = format!("beam2://{KEY_B64}@{server_addr}?sni={SNI}&pin={pin}");
        let parsed = link::parse(&link_str).expect("parse test link");
        let mut client = V2ClientConfig::from_link(&parsed).expect("v2 client config");
        client.connect_timeout = Duration::from_secs(5);
        client.handshake_timeout = Duration::from_secs(5);
        client.io_timeout = Duration::from_secs(5);
        let v2_config = Arc::new(V2EngineConfig::from_shared(Arc::new(client), [server_addr]));
        let activity = Arc::new(crate::engine::TunnelActivity::new());
        for _ in 0..OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Refused,
            });
        }
        let gate = Arc::new(DialGate::new(1, Instant::now()));
        let transport = V2Transport::new_with_gate(
            v2_config,
            Some(Arc::clone(&activity)),
            Arc::new(DropCounters::default()),
            Some(Arc::clone(&gate)),
        );

        let reality =
            beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", SNI)
                .expect("reality config");
        let client_cfg = BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            reality,
            [2u8; 16],
        );
        let (tun_tx, mut tun_rx) = mpsc::channel(8);
        let counters = Arc::new(DnsCounters::default());
        let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
            host: "dns.example".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        });
        dns_cfg.query_timeout = Duration::from_millis(150);
        let interceptor =
            DnsInterceptor::with_counters(client_cfg, dns_cfg, tun_tx, Arc::clone(&counters))
                .with_v2_transport(transport);
        let wire = build_query(0x5152, "deadline.example");
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_322);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
        interceptor.handle_query(src, dst, &wire);

        let reply = timeout(Duration::from_secs(3), tun_rx.recv())
            .await
            .expect("SERVFAIL reply timeout")
            .expect("reply packet");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
            .expect("udp");
        assert_eq!(udp.payload[3] & 0x0f, 2, "RCODE must be SERVFAIL");
        let stats = counters.snapshot();
        assert_eq!(stats.timeout, 1);
        assert_eq!(stats.servfail_upstream, 1);
        assert_eq!(
            activity.dial_failure_count(),
            OUTAGE_BACKOFF_STREAK + 1,
            "DoH deadline must record a genuine dial timeout failure"
        );
        assert_eq!(
            activity.consecutive_failure_count(),
            OUTAGE_BACKOFF_STREAK + 1,
            "DoH deadline must extend the failure streak"
        );
        assert_eq!(
            activity.last_failure(),
            Some(DialFailure {
                stage: DialFailureStage::TcpConnect,
                kind: DialFailureKind::Timeout,
            })
        );
        assert_eq!(
            gate.available_permits(),
            1,
            "deadline expiry must not consume a dial permit"
        );
        hold.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mux_generation_bump_invalidates_pooled_doh_streams() {
        let (_addr, config, server_task) =
            crate::v2_transport::test_support::start_test_v2_server().await;
        let transport = V2Transport::new(config, None, Arc::new(DropCounters::default()));
        let mux = transport.ensure_connected().await.expect("connect mux");
        let connected_generation = transport.mux_generation();
        assert!(connected_generation > 0);

        let reality =
            beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", SNI)
                .expect("reality config");
        let client_cfg = BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            reality,
            [2u8; 16],
        );
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let interceptor = DnsInterceptor::new(
            client_cfg,
            DnsConfig::new(DnsUpstream::Doh {
                host: "dns.example".to_owned(),
                port: 443,
                path: "/dns-query".to_owned(),
            }),
            tun_tx,
        )
        .with_v2_transport(transport.clone());

        let _ = interceptor.seed_idle_doh_pool_for_test();
        let inflight_gen = interceptor
            .checkout_doh_stream_for_test()
            .expect("seeded stream");
        let _ = interceptor.seed_idle_doh_pool_for_test();
        assert!(interceptor.has_idle_keepalive_pools());

        transport.reset().await;
        assert!(transport.mux_generation() > connected_generation);
        assert!(
            !interceptor.has_idle_keepalive_pools(),
            "mux bump must drop stale idle DoH streams"
        );
        assert!(interceptor.checkout_doh_stream_for_test().is_none());
        assert!(
            !interceptor.return_doh_stream_for_test(inflight_gen),
            "in-flight stream from the old mux must not re-enter the pool"
        );
        drop(mux);
        server_task.abort();
    }
}

impl std::fmt::Display for DnsUpstream {
    /// Renders the upstream without the DoH path: profile IDs and tokens live in
    /// that path, and this string reaches startup logs and `--check` stdout.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Doh { host, port, .. } => write!(f, "https://{host}:{port}"),
        }
    }
}

impl std::fmt::Debug for DnsUpstream {
    /// Mirrors [`std::fmt::Display`] redaction so `{:?}` logs can never leak a
    /// DoH profile ID or token embedded in `path`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Doh { host, port, .. } => f
                .debug_struct("Doh")
                .field("host", host)
                .field("port", port)
                .field("path", &"<redacted>")
                .finish(),
        }
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(&str, u16), String> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "unclosed IPv6 bracket in DoH authority".to_owned())?;
        let host = &bracketed[..end];
        if host.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal in DoH authority".into());
        }
        let rest = &bracketed[end + 1..];
        if rest.is_empty() {
            return Ok((host, default_port));
        }
        let port_str = rest
            .strip_prefix(':')
            .ok_or_else(|| "expected :port after IPv6 literal".to_owned())?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid DoH port".to_owned())?;
        if port == 0 {
            return Err("DoH port must be non-zero".into());
        }
        return Ok((host, port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid DoH port".to_owned())?;
        if port == 0 {
            return Err("DoH port must be non-zero".into());
        }
        return Ok((host, port));
    }
    Ok((authority, default_port))
}

/// Configuration for the built-in [`DnsInterceptor`].
#[derive(Clone)]
pub struct DnsConfig {
    /// Upstream resolver reached through the `beam` tunnel.
    pub upstream: DnsUpstream,
    /// Derived TUN peer address advertised as the interface DNS server.
    /// Only this peer's TCP/53 traffic is served locally.
    pub tun_dns_peer: Option<Ipv4Addr>,
    /// Maximum cached DNS responses (`0` disables caching).
    pub cache_size: usize,
    /// Maximum idle DoH pool entries.
    pub pool_max_size: usize,
    /// Concurrent pooled DoH queries (one permit per query).
    pub pool_max_concurrent: usize,
    /// Idle lifetime after which a pooled connection is discarded passively.
    pub pool_idle_ttl: Duration,
    /// Per-query upstream timeout.
    pub query_timeout: Duration,
    /// Serve-stale grace after a positive tunneled answer expires
    /// (RFC 8767 stale-while-revalidate). Inside the grace the cached
    /// answer is served immediately with TTL 0 and refreshed in the
    /// background; on upstream error it is served instead of SERVFAIL.
    /// `Duration::ZERO` disables serve-stale. Never applies to negative
    /// (NXDOMAIN/NODATA) answers.
    pub stale_grace: Duration,
    /// Optional extra trust anchors for DoH TLS verification (used in tests).
    pub custom_root_certs: Vec<CertificateDer<'static>>,
}

impl std::fmt::Debug for DnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsConfig")
            .field("upstream", &self.upstream)
            .field("tun_dns_peer", &self.tun_dns_peer)
            .field("cache_size", &self.cache_size)
            .field("pool_max_size", &self.pool_max_size)
            .field("pool_max_concurrent", &self.pool_max_concurrent)
            .field("pool_idle_ttl", &self.pool_idle_ttl)
            .field("query_timeout", &self.query_timeout)
            .field("stale_grace", &self.stale_grace)
            .field("custom_root_certs_len", &self.custom_root_certs.len())
            .finish()
    }
}

impl DnsConfig {
    /// Creates a new [`DnsConfig`] with sensible defaults.
    pub fn new(upstream: DnsUpstream) -> Self {
        Self {
            upstream,
            tun_dns_peer: None,
            cache_size: DEFAULT_CACHE_SIZE,
            pool_max_size: MAX_DNS_POOL_SIZE,
            pool_max_concurrent: MAX_DNS_POOL_CONCURRENT,
            pool_idle_ttl: DNS_POOL_IDLE_TTL,
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            stale_grace: DEFAULT_STALE_GRACE,
            custom_root_certs: Vec::new(),
        }
    }

    /// Low-RAM always-on profile for Android `VpnService`: two idle DoH
    /// connections with a 60 s idle TTL and 8 concurrent pooled queries
    /// (idle sockets are the standing cost; concurrency is transient),
    /// and the desktop cache, timeout, and serve-stale defaults.
    pub fn mobile(upstream: DnsUpstream) -> Self {
        Self {
            pool_max_size: MOBILE_DNS_POOL_SIZE,
            pool_max_concurrent: MOBILE_DNS_POOL_CONCURRENT,
            pool_idle_ttl: MOBILE_DNS_POOL_IDLE_TTL,
            ..Self::new(upstream)
        }
    }

    /// Builder-style setter for [`Self::stale_grace`] so embedders can
    /// adjust serve-stale without a struct update; `Duration::ZERO`
    /// disables it. Existing constructors keep their defaults.
    pub fn with_stale_grace(mut self, stale_grace: Duration) -> Self {
        self.stale_grace = stale_grace;
        self
    }
}

/// Parsed DNS query header and first question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// EDNS0 `DO` (DNSSEC OK) bit, part of the cache key because an upstream
    /// answer differs with and without DNSSEC records.
    pub dnssec_ok: bool,
    /// `CD` (checking disabled) bit, also part of the cache key: a CD=1
    /// answer was returned without validation and must not serve CD=0 stubs.
    pub checking_disabled: bool,
}

/// Zero-panic RFC 1035 DNS query parser.
pub fn parse_dns_query(wire: &[u8]) -> Option<DnsQuery> {
    parse_dns_query_bounded(wire, MAX_DNS_QUERY_BYTES)
}

fn parse_dns_query_bounded(wire: &[u8], max_len: usize) -> Option<DnsQuery> {
    if wire.len() < 12 || wire.len() > max_len {
        return None;
    }
    let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    // QR bit (0x8000) must be 0 for a query.
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    if qdcount != 1 {
        return None;
    }
    // Oversized sections cannot be scanned for EDNS0 without clamping, which
    // could mis-locate the OPT record; reject them as malformed instead.
    if [6usize, 8, 10]
        .iter()
        .any(|&at| usize::from(u16::from_be_bytes([wire[at], wire[at + 1]])) > MAX_RR_COUNT)
    {
        return None;
    }
    let (qname, next_offset) = parse_dns_name(wire, 12)?;
    if next_offset.checked_add(4)? > wire.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([wire[next_offset], wire[next_offset + 1]]);
    let qclass = u16::from_be_bytes([wire[next_offset + 2], wire[next_offset + 3]]);
    Some(DnsQuery {
        tx_id,
        qname,
        qtype,
        qclass,
        dnssec_ok: query_edns0_bounded(wire, max_len).is_some_and(|(_, dnssec_ok)| dnssec_ok),
        checking_disabled: (flags & 0x0010) != 0,
    })
}

/// Allocation-free parsed DNS query for the cache-hit fast path.
///
/// [`parse_dns_query`] returns an owned [`DnsQuery`], which heap-allocates
/// the QNAME on every query — including cache hits that never store anything.
/// This borrowed form lowers the QNAME into a stack buffer instead, so
/// [`DnsInterceptor::answer_query`] can probe the [`DnsCache`] and serve a
/// hit without any per-query heap allocation besides the reply packet itself.
///
/// The validation bounds are identical to [`parse_dns_name`]: a wire the
/// owned parser accepts parses here with the same lowercase name, type,
/// class, and DNSSEC bit, and vice versa.
pub struct BorrowedDnsQuery {
    /// Query transaction ID, echoed back in the reply.
    pub tx_id: u16,
    /// Question type (e.g. 1 for A, 28 for AAAA).
    pub qtype: u16,
    /// Question class (almost always 1 for IN).
    pub qclass: u16,
    /// EDNS0 `DO` bit, part of the cache key.
    pub dnssec_ok: bool,
    /// `CD` bit (`flags & 0x0010`), part of the cache key.
    pub checking_disabled: bool,
    /// Safe UDP reply size for this query (see [`udp_dns_response_limit`]),
    /// computed from the same single EDNS0 scan that yields `dnssec_ok` so
    /// the reply path never walks the question section twice.
    pub udp_limit: usize,
    // Up to `MAX_DNS_NAME_LEN` UTF-8 bytes before the final label, plus at most
    // 63 non-ASCII bytes that expand to 2 UTF-8 bytes each (`<= 318` bytes).
    buf: [u8; MAX_DNS_NAME_LEN + 64],
    len: usize,
}

impl BorrowedDnsQuery {
    /// Lowercase dotted QNAME (`""` for the root). Every byte written to `buf`
    /// is either ASCII or a valid 2-byte UTF-8 Latin-1 scalar (`U+0080..=U+00FF`),
    /// matching `(ch as char).to_ascii_lowercase()` in [`parse_dns_name`], so
    /// UTF-8 decoding cannot fail.
    pub fn qname(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }
}

/// Parses a DNS query without heap-allocating the QNAME. See
/// [`BorrowedDnsQuery`] for the contract.
pub fn parse_dns_query_borrowed(wire: &[u8]) -> Option<BorrowedDnsQuery> {
    parse_dns_query_borrowed_bounded(wire, MAX_DNS_QUERY_BYTES)
}

fn parse_dns_query_borrowed_bounded(wire: &[u8], max_len: usize) -> Option<BorrowedDnsQuery> {
    if wire.len() < 12 || wire.len() > max_len {
        return None;
    }
    let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    // QR bit (0x8000) must be 0 for a query.
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    if qdcount != 1 {
        return None;
    }
    if [6usize, 8, 10]
        .iter()
        .any(|&at| usize::from(u16::from_be_bytes([wire[at], wire[at + 1]])) > MAX_RR_COUNT)
    {
        return None;
    }
    let mut query = BorrowedDnsQuery {
        tx_id,
        qtype: 0,
        qclass: 0,
        dnssec_ok: false,
        checking_disabled: (flags & 0x0010) != 0,
        udp_limit: CLASSIC_UDP_DNS_RESPONSE_BYTES,
        buf: [0u8; MAX_DNS_NAME_LEN + 64],
        len: 0,
    };
    let mut pos = 12usize;
    let mut end_offset = None;
    let mut labels = 0usize;
    let mut hops = 0usize;
    loop {
        let b = *wire.get(pos)?;
        if b == 0 {
            let next_offset = end_offset.unwrap_or(pos + 1);
            if next_offset.checked_add(4)? > wire.len() {
                return None;
            }
            query.qtype = u16::from_be_bytes([wire[next_offset], wire[next_offset + 1]]);
            query.qclass = u16::from_be_bytes([wire[next_offset + 2], wire[next_offset + 3]]);
            // One EDNS0 scan yields both the cache-key bit and the reply
            // size cap; `udp_limit` matches `udp_dns_response_limit(wire)`.
            let (udp_limit, dnssec_ok) = query_edns0_bounded(wire, max_len).map_or(
                (CLASSIC_UDP_DNS_RESPONSE_BYTES, false),
                |(payload, dnssec)| (payload.min(MAX_UDP_DNS_RESPONSE_BYTES), dnssec),
            );
            query.udp_limit = udp_limit;
            query.dnssec_ok = dnssec_ok;
            return Some(query);
        }
        if (b & 0xc0) == 0xc0 {
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return None;
            }
            let b2 = *wire.get(pos + 1)?;
            let ptr = usize::from(u16::from_be_bytes([b & 0x3f, b2]));
            if ptr >= wire.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (b & 0xc0) != 0 {
            // Reserved label type.
            return None;
        }
        let len = usize::from(b);
        if len > 63 {
            return None;
        }
        labels += 1;
        if labels > MAX_DNS_LABELS {
            return None;
        }
        let label_start = pos + 1;
        let label_end = label_start.checked_add(len)?;
        let label = wire.get(label_start..label_end)?;
        // Mirrors `parse_dns_name` exactly: the dot counts toward the limit,
        // and bytes >= 0x80 expand to 2 UTF-8 bytes, so the expanded length
        // is what the bound measures. `get_mut` (not indexing) turns an
        // off-by-one into `None`, never a panic on network input.
        if query.len > 0 {
            *query.buf.get_mut(query.len)? = b'.';
            query.len += 1;
        }
        let expanded = label.iter().fold(0usize, |acc, &ch| {
            acc.saturating_add(if ch >= 0x80 { 2 } else { 1 })
        });
        if query.len.saturating_add(expanded) > MAX_DNS_NAME_LEN {
            return None;
        }
        for &ch in label {
            if ch < 0x80 {
                *query.buf.get_mut(query.len)? = ch.to_ascii_lowercase();
                query.len += 1;
            } else {
                // Mirrors `(ch as char).to_ascii_lowercase()` in `parse_dns_name`:
                // bytes `0x80..=0xff` encode as 2-byte UTF-8 (`U+0080..=U+00FF`).
                *query.buf.get_mut(query.len)? = 0xc0 | (ch >> 6);
                *query.buf.get_mut(query.len + 1)? = 0x80 | (ch & 0x3f);
                query.len += 2;
            }
        }
        pos = label_end;
    }
}

/// Returns `true` when the response has `QR=1`, `QDCOUNT=1`, and its question
/// matches the query. `expected_tx_id` is `None` only for DoH.
///
/// An upstream resolver is untrusted: a wrong ID, extra questions, or a
/// different name, type, or class is rejected before delivery or caching.
fn response_question_matches(query: &DnsQuery, resp: &[u8], expected_tx_id: Option<u16>) -> bool {
    if resp.len() < 12 || resp.len() > MAX_DOH_RESPONSE_BYTES {
        return false;
    }
    if expected_tx_id.is_some_and(|expected| u16::from_be_bytes([resp[0], resp[1]]) != expected) {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 {
        return false;
    }
    if u16::from_be_bytes([resp[4], resp[5]]) != 1 {
        return false;
    }
    let Some((qname, next)) = parse_dns_name(resp, 12) else {
        return false;
    };
    let Some(after) = next.checked_add(4) else {
        return false;
    };
    if after > resp.len() {
        return false;
    }
    let qtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
    let qclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
    qname.eq_ignore_ascii_case(&query.qname) && qtype == query.qtype && qclass == query.qclass
}

/// Parses a response only after its transport-scoped ID and question match.
#[cfg(test)]
fn validated_response_meta(
    query: &DnsQuery,
    resp: &[u8],
    expected_tx_id: Option<u16>,
) -> Option<(Option<u32>, Vec<IpAddr>)> {
    if !response_question_matches(query, resp, expected_tx_id) {
        return None;
    }
    Some(parse_dns_response_meta(resp))
}

/// Validates a response like `validated_response_meta` but returns only the
/// cache TTL: `None` rejects the response (ID/question mismatch),
/// `Some(None)` accepts it as uncacheable, and `Some(Some(ttl))` accepts it
/// cacheably. It shares [`parse_dns_response_meta_inner`] with
/// `collect_ips = false`, so no IP list or owner set is built while parsing
/// the answer/authority/additional sections (only the question name is checked
/// by `response_question_matches`).
fn validated_response_ttl(
    query: &DnsQuery,
    resp: &[u8],
    expected_tx_id: Option<u16>,
) -> Option<Option<u32>> {
    if !response_question_matches(query, resp, expected_tx_id) {
        return None;
    }
    Some(parse_dns_response_meta_inner(resp, false).0)
}

/// Parses a domain name at `start` (supporting RFC 1035 compression pointers
/// with strict hop and length limits). Returns `(lowercase_name, offset_after_name)`.
fn parse_dns_name(wire: &[u8], start: usize) -> Option<(String, usize)> {
    // Reserve the whole remaining question up front so a long QNAME grows the
    // buffer once instead of once per label.
    let mut name = String::with_capacity(wire.len().saturating_sub(start).min(MAX_DNS_NAME_LEN));
    let mut pos = start;
    let mut end_offset = None;
    let mut labels = 0usize;
    let mut hops = 0usize;

    loop {
        let b = *wire.get(pos)?;
        if b == 0 {
            let final_offset = end_offset.unwrap_or(pos + 1);
            return Some((name, final_offset));
        }
        if (b & 0xc0) == 0xc0 {
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return None;
            }
            let b2 = *wire.get(pos + 1)?;
            let ptr = usize::from(u16::from_be_bytes([b & 0x3f, b2]));
            if ptr >= wire.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (b & 0xc0) != 0 {
            // Reserved label type.
            return None;
        }
        let len = usize::from(b);
        if len > 63 {
            return None;
        }
        labels += 1;
        if labels > MAX_DNS_LABELS {
            return None;
        }
        let label_start = pos + 1;
        let label_end = label_start.checked_add(len)?;
        let label = wire.get(label_start..label_end)?;
        if !name.is_empty() {
            name.push('.');
        }
        // Match `skip_dns_name`: bytes >= 0x80 expand to a 2-byte UTF-8
        // char, so the expanded length is what the bound measures.
        let expanded = label.iter().fold(0usize, |acc, &ch| {
            acc.saturating_add(if ch >= 0x80 { 2 } else { 1 })
        });
        if name.len().saturating_add(expanded) > MAX_DNS_NAME_LEN {
            return None;
        }
        for &ch in label {
            name.push((ch as char).to_ascii_lowercase());
        }
        pos = label_end;
    }
}

/// Walks the domain name at `start` with the same bounds and validation as
/// [`parse_dns_name`] and returns the offset just past it.
///
/// Unlike [`parse_dns_name`] it builds no `String`, so callers that only need
/// the offset (the EDNS0 scan runs on every parsed query) allocate nothing.
fn skip_dns_name(wire: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut end_offset = None;
    let mut labels = 0usize;
    let mut hops = 0usize;
    // Mirrors `parse_dns_name`'s `name.len()`, dots included.
    let mut name_len = 0usize;

    loop {
        let b = *wire.get(pos)?;
        if b == 0 {
            return Some(end_offset.unwrap_or(pos + 1));
        }
        if (b & 0xc0) == 0xc0 {
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return None;
            }
            let b2 = *wire.get(pos + 1)?;
            let ptr = usize::from(u16::from_be_bytes([b & 0x3f, b2]));
            if ptr >= wire.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if (b & 0xc0) != 0 {
            // Reserved label type.
            return None;
        }
        let len = usize::from(b);
        if len > 63 {
            return None;
        }
        labels += 1;
        if labels > MAX_DNS_LABELS {
            return None;
        }
        let label_start = pos + 1;
        let label_end = label_start.checked_add(len)?;
        let label = wire.get(label_start..label_end)?;
        if name_len > 0 {
            name_len += 1;
        }
        // Match `parse_dns_name`: bytes >= 0x80 expand to a 2-byte UTF-8
        // char, so the expanded length is what the bound measures.
        let expanded = label.iter().fold(0usize, |acc, &ch| {
            acc.saturating_add(if ch >= 0x80 { 2 } else { 1 })
        });
        if name_len.saturating_add(expanded) > MAX_DNS_NAME_LEN {
            return None;
        }
        name_len = name_len.saturating_add(expanded);
        pos = label_end;
    }
}

/// Returns `true` when the DNS header sets `TC=1`. The caller still checks the
/// length and `QR` bits; this only reads the flag.
fn is_truncated_response(wire: &[u8]) -> bool {
    wire.len() >= 4 && (wire[2] & 0x02) != 0
}

/// Extracts `(cache_ttl_secs, resolved_ips)` from an RFC 1035 DNS response.
/// Never panics on malformed input.
pub fn parse_dns_response_meta(wire: &[u8]) -> (Option<u32>, Vec<IpAddr>) {
    parse_dns_response_meta_inner(wire, true)
}

/// Shared core of [`parse_dns_response_meta`]. With `collect_ips = false` it
/// computes only the cache TTL: names are skipped instead of built and no
/// records, owner set, or IP list is allocated, while every bound,
/// truncation, and RCODE rule (hence every returned TTL) stays identical.
fn parse_dns_response_meta_inner(wire: &[u8], collect_ips: bool) -> (Option<u32>, Vec<IpAddr>) {
    if wire.len() < 12 || wire.len() > MAX_DOH_RESPONSE_BYTES {
        return (None, Vec::new());
    }
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    if (flags & 0x8000) == 0 {
        return (None, Vec::new());
    }
    // Never cache truncated (`TC=1`) responses.
    let truncated = is_truncated_response(wire);
    let rcode = flags & 0x000f;
    let count_at = |at: usize| usize::from(u16::from_be_bytes([wire[at], wire[at + 1]]));
    let (qdcount, ancount, nscount, arcount) =
        (count_at(4), count_at(6), count_at(8), count_at(10));
    if [qdcount, ancount, nscount, arcount]
        .iter()
        .any(|&c| c > MAX_RR_COUNT)
    {
        return (None, Vec::new());
    }

    let mut pos = 12usize;
    let mut qnames: Vec<String> = if collect_ips {
        Vec::with_capacity(qdcount)
    } else {
        Vec::new()
    };
    for _ in 0..qdcount {
        let next = if collect_ips {
            let Some((qname, next)) = parse_dns_name(wire, pos) else {
                return (None, Vec::new());
            };
            qnames.push(qname);
            next
        } else {
            let Some(next) = skip_dns_name(wire, pos) else {
                return (None, Vec::new());
            };
            next
        };
        let Some(after_q) = next.checked_add(4) else {
            return (None, Vec::new());
        };
        if after_q > wire.len() {
            return (None, Vec::new());
        }
        pos = after_q;
    }

    let mut min_ttl: Option<u32> = None;
    // (owner, type, class, rdata_start, rdata_end) per answer record.
    let mut records: Vec<(String, u16, u16, usize, usize)> = if collect_ips {
        Vec::with_capacity(ancount)
    } else {
        Vec::new()
    };
    for _ in 0..ancount {
        let (owner, next) = if collect_ips {
            let Some((owner, next)) = parse_dns_name(wire, pos) else {
                return (None, Vec::new());
            };
            (Some(owner), next)
        } else {
            let Some(next) = skip_dns_name(wire, pos) else {
                return (None, Vec::new());
            };
            (None, next)
        };
        let Some(rd_header_end) = next.checked_add(10) else {
            return (None, Vec::new());
        };
        if rd_header_end > wire.len() {
            return (None, Vec::new());
        }
        let rtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
        let rclass = u16::from_be_bytes([wire[next + 2], wire[next + 3]]);
        let ttl = u32::from_be_bytes([
            wire[next + 4],
            wire[next + 5],
            wire[next + 6],
            wire[next + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([wire[next + 8], wire[next + 9]]));
        let Some(rdata_end) = rd_header_end.checked_add(rdlength) else {
            return (None, Vec::new());
        };
        if rdata_end > wire.len() {
            return (None, Vec::new());
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        if let Some(owner) = owner {
            records.push((owner, rtype, rclass, rd_header_end, rdata_end));
        }
        pos = rdata_end;
    }

    // A truncated answer is partial: never cache it and never trust its IPs.
    if truncated {
        return (None, Vec::new());
    }

    let ttl = match rcode {
        0 => match min_ttl {
            // RFC 1035 §3.2.1: a TTL of 0 tells the receiver not to cache.
            Some(0) => None,
            Some(t) => Some(t.clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS)),
            None => Some(NEGATIVE_CACHE_TTL_SECS), // Cache NOERROR NODATA briefly
        },
        3 => Some(NEGATIVE_CACHE_TTL_SECS), // NXDOMAIN
        _ => None,                          // Do not cache SERVFAIL/REFUSED
    };
    if !collect_ips {
        return (ttl, Vec::new());
    }

    // Collect IPs only from records owned by the qname or by a CNAME-chain
    // target reachable from it, so a wrong-owner record cannot poison the
    // cache entry.
    let mut allowed: HashSet<String> = qnames.into_iter().collect();
    loop {
        let mut changed = false;
        for (owner, rtype, rclass, rdata_start, rdata_end) in &records {
            if *rtype == 5
                && *rclass == 1
                && allowed.contains(owner)
                && let Some((target, next)) = parse_dns_name(wire, *rdata_start)
                && next <= *rdata_end
                && allowed.insert(target)
            {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut ips = Vec::new();
    if rcode == 0 {
        for (owner, rtype, rclass, rdata_start, rdata_end) in &records {
            if *rclass != 1 || !allowed.contains(owner) {
                continue;
            }
            let rdata = &wire[*rdata_start..*rdata_end];
            if *rtype == 1 && rdata.len() == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            } else if *rtype == 28 && rdata.len() == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
    }

    (ttl, ips)
}

/// Returns `(offset, original TTL)` for every RR TTL field in the AN, NS and AR
/// sections of a DNS response. The EDNS0 OPT (type 41) is skipped because its
/// TTL word holds the extended RCODE and flags, not a lifetime.
///
/// `None` when any bound fails, so a malformed answer is cached and served
/// exactly as before instead of being dropped.
pub fn response_ttl_fields(wire: &[u8]) -> Option<Arc<[(u32, u32)]>> {
    if wire.len() < 12 || wire.len() > MAX_DOH_RESPONSE_BYTES {
        return None;
    }
    let count_at = |at: usize| usize::from(u16::from_be_bytes([wire[at], wire[at + 1]]));
    let (qdcount, ancount, nscount, arcount) =
        (count_at(4), count_at(6), count_at(8), count_at(10));
    if [qdcount, ancount, nscount, arcount]
        .iter()
        .any(|&c| c > MAX_RR_COUNT)
    {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(wire, pos)?;
        let after_q = next.checked_add(4)?;
        if after_q > wire.len() {
            return None;
        }
        pos = after_q;
    }

    let rrs = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(MAX_RR_COUNT.saturating_mul(3));
    let mut fields: Vec<(u32, u32)> = Vec::with_capacity(rrs);
    for _ in 0..rrs {
        let next = skip_dns_name(wire, pos)?;
        let rd_header_end = next.checked_add(10)?;
        if rd_header_end > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([wire[next + 8], wire[next + 9]]));
        let rdata_end = rd_header_end.checked_add(rdlength)?;
        if rdata_end > wire.len() {
            return None;
        }
        if rtype != 41 {
            let ttl = u32::from_be_bytes([
                wire[next + 4],
                wire[next + 5],
                wire[next + 6],
                wire[next + 7],
            ]);
            fields.push((u32::try_from(next.checked_add(4)?).ok()?, ttl));
        }
        pos = rdata_end;
    }
    Some(Arc::from(fields.as_slice()))
}

/// Builds a minimal RFC 1035 `SERVFAIL` reply matching `query_wire`'s `tx_id`
/// and question section.
pub fn build_servfail_response(query_wire: &[u8]) -> Option<Vec<u8>> {
    build_servfail_response_bounded(query_wire, MAX_DNS_QUERY_BYTES)
}

fn build_servfail_response_bounded(query_wire: &[u8], max_len: usize) -> Option<Vec<u8>> {
    if query_wire.len() < 12 || query_wire.len() > max_len {
        return None;
    }
    let (_, q_end) = parse_dns_name(query_wire, 12)?;
    let question_end = q_end.checked_add(4)?;
    if question_end > query_wire.len() {
        return None;
    }
    build_empty_dns_response(query_wire, question_end, 2, max_len)
}

/// Builds a minimal 12-byte `SERVFAIL` reply for an oversized UDP query.
///
/// Unlike [`build_servfail_response_bounded`], this reads only the fixed
/// 12-byte header: it copies the transaction ID and RD bit, sets QR=1 and
/// RCODE=2, and zeroes every count, so an oversized query still gets an
/// immediate answer instead of a silent drop timeout. Returns `None` for a
/// short wire or a response (QR=1), which must never be answered.
fn build_oversized_servfail_response(query_wire: &[u8]) -> Option<Vec<u8>> {
    if query_wire.len() < 12 || query_wire[2] & 0x80 != 0 {
        return None;
    }
    let mut resp = [0u8; 12];
    resp[0] = query_wire[0];
    resp[1] = query_wire[1];
    resp[2] = 0x80 | (query_wire[2] & 0x01); // QR=1, RD copied
    resp[3] = 0x80 | 2; // RA=1, RCODE=SERVFAIL
    Some(resp.to_vec())
}

/// Builds a minimal `NOERROR` (0 answers) response matching `query_wire`'s
/// `tx_id` and question (used to suppress `AAAA` records).
pub fn build_empty_noerror_response(query_wire: &[u8]) -> Option<Vec<u8>> {
    build_empty_noerror_response_bounded(query_wire, MAX_DNS_QUERY_BYTES)
}

fn build_empty_noerror_response_bounded(query_wire: &[u8], max_len: usize) -> Option<Vec<u8>> {
    if query_wire.len() < 12 || query_wire.len() > max_len {
        return None;
    }
    // `skip_dns_name` has `parse_dns_name`'s bounds but builds no name.
    let next_offset = skip_dns_name(query_wire, 12)?;
    let question_end = next_offset.checked_add(4)?;
    if question_end > query_wire.len() {
        return None;
    }
    build_empty_dns_response(query_wire, question_end, 0, max_len)
}

/// Builds a minimal RFC 1035 `NOERROR` response with `TC=1` (truncated)
/// matching `query_wire`'s `tx_id`, question section, and optional EDNS0 OPT
/// record so local UDP stubs fall back cleanly to TCP.
pub fn build_truncated_response(query_wire: &[u8]) -> Option<Vec<u8>> {
    build_truncated_response_with_rcode(query_wire, 0, MAX_DNS_QUERY_BYTES)
}

fn build_truncated_response_with_rcode(
    query_wire: &[u8],
    rcode: u8,
    max_len: usize,
) -> Option<Vec<u8>> {
    if query_wire.len() < 12 || query_wire.len() > max_len {
        return None;
    }
    let (_, q_end) = parse_dns_name(query_wire, 12)?;
    let question_end = q_end.checked_add(4)?;
    if question_end > query_wire.len() {
        return None;
    }
    build_synthetic_dns_response(query_wire, question_end, rcode, true, max_len)
}

/// Returns the client's advertised RFC 6891 EDNS0 UDP payload size (clamped to
/// at least 512 bytes per RFC 6891 §6.2.3) if `query_wire` carries an `OPT`
/// (type 41) pseudo-RR in its Additional section. Strictly bounded and never
/// panics.
fn query_edns0_udp_payload_size(query_wire: &[u8]) -> Option<usize> {
    query_edns0(query_wire).map(|(payload_size, _)| payload_size)
}

/// Returns `(advertised_udp_payload_size, dnssec_ok)` for the query's first
/// EDNS0 `OPT` (type 41) pseudo-RR. Strictly bounded and never panics.
fn query_edns0(query_wire: &[u8]) -> Option<(usize, bool)> {
    query_edns0_bounded(query_wire, MAX_DNS_QUERY_BYTES)
}

fn query_edns0_bounded(query_wire: &[u8], max_len: usize) -> Option<(usize, bool)> {
    let next = edns0_opt_offset(query_wire, max_len)?;
    let class = query_wire.get(next + 2..next + 4)?;
    let advertised = usize::from(u16::from_be_bytes([class[0], class[1]]));
    // RFC 3225: DO is the top bit of the OPT TTL flags word.
    let dnssec_ok = *query_wire.get(next + 6)? & 0x80 != 0;
    Some((advertised.max(CLASSIC_UDP_DNS_RESPONSE_BYTES), dnssec_ok))
}

/// Returns the offset of the fixed part of the first EDNS0 `OPT` (type 41)
/// pseudo-RR in `query_wire`'s Additional section, or `None` when there is none
/// or any bound fails. Strictly bounded and never panics.
fn edns0_opt_offset(query_wire: &[u8], max_len: usize) -> Option<usize> {
    if query_wire.len() < 12 || query_wire.len() > max_len {
        return None;
    }
    let count_at =
        |at: usize| usize::from(u16::from_be_bytes([query_wire[at], query_wire[at + 1]]));
    let (qdcount, ancount, nscount, arcount) =
        (count_at(4), count_at(6), count_at(8), count_at(10));
    if [qdcount, ancount, nscount, arcount]
        .iter()
        .any(|&c| c > MAX_RR_COUNT)
    {
        return None;
    }
    if arcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(query_wire, pos)?;
        let after_q = next.checked_add(4)?;
        if after_q > query_wire.len() {
            return None;
        }
        pos = after_q;
    }

    for _ in 0..ancount.saturating_add(nscount) {
        let next = skip_dns_name(query_wire, pos)?;
        let rd_header_end = next.checked_add(10)?;
        if rd_header_end > query_wire.len() {
            return None;
        }
        let rdlength = usize::from(u16::from_be_bytes([
            query_wire[next + 8],
            query_wire[next + 9],
        ]));
        let rdata_end = rd_header_end.checked_add(rdlength)?;
        if rdata_end > query_wire.len() {
            return None;
        }
        pos = rdata_end;
    }

    for _ in 0..arcount {
        let next = skip_dns_name(query_wire, pos)?;
        let rd_header_end = next.checked_add(10)?;
        if rd_header_end > query_wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([query_wire[next], query_wire[next + 1]]);
        if rtype == 41 {
            return Some(next);
        }
        let rdlength = usize::from(u16::from_be_bytes([
            query_wire[next + 8],
            query_wire[next + 9],
        ]));
        let rdata_end = rd_header_end.checked_add(rdlength)?;
        if rdata_end > query_wire.len() {
            return None;
        }
        pos = rdata_end;
    }

    None
}

/// Computes the safe UDP DNS reply size limit for `query_wire`, respecting the
/// client's EDNS0 UDP payload size (or classic 512 bytes when EDNS0 is absent)
/// while never exceeding [`MAX_UDP_DNS_RESPONSE_BYTES`] for MTU safety.
fn udp_dns_response_limit(query_wire: &[u8]) -> usize {
    match query_edns0_udp_payload_size(query_wire) {
        Some(client_max) => client_max.min(MAX_UDP_DNS_RESPONSE_BYTES),
        None => CLASSIC_UDP_DNS_RESPONSE_BYTES,
    }
}

/// Returns `resp` unchanged if it fits within the client's safe UDP DNS reply
/// limit, or synthesizes a `TC=1` truncated DNS response so the stub retries
/// cleanly over TCP. Takes a slice so an oversized cached reply truncates
/// without cloning up to [`MAX_DOH_RESPONSE_BYTES`] first.
fn fit_response_for_udp(query_wire: &[u8], resp: &[u8]) -> Option<Vec<u8>> {
    if resp.len() <= udp_dns_response_limit(query_wire) {
        return Some(resp.to_vec());
    }
    let rcode = resp.get(3).map_or(0, |b| b & 0x0f);
    build_truncated_response_with_rcode(query_wire, rcode, MAX_DNS_QUERY_BYTES)
}

fn build_empty_dns_response(
    query_wire: &[u8],
    question_end: usize,
    rcode: u8,
    max_len: usize,
) -> Option<Vec<u8>> {
    build_synthetic_dns_response(query_wire, question_end, rcode, false, max_len)
}

fn build_synthetic_dns_response(
    query_wire: &[u8],
    question_end: usize,
    rcode: u8,
    truncated: bool,
    max_len: usize,
) -> Option<Vec<u8>> {
    let has_opt = query_edns0_bounded(query_wire, max_len).is_some();
    let mut resp = Vec::with_capacity(question_end + if has_opt { EDNS0_OPT_RR.len() } else { 0 });
    resp.extend_from_slice(&query_wire[..2]); // tx_id
    let rd = query_wire[2] & 0x01;
    let tc = if truncated { 0x02 } else { 0x00 };
    resp.push(0x80 | tc | rd); // QR=1, optional TC=1, RD preserved
    resp.push(0x80 | (rcode & 0x0f)); // RA=1, RCODE
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&(if has_opt { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(&query_wire[12..question_end]);
    if has_opt {
        resp.extend_from_slice(&EDNS0_OPT_RR);
    }
    Some(resp)
}

/// Non-name part of a [`DnsCache`] key: the `qname` lives in the outer
/// `HashMap<String, _>` so lookups borrow it as `&str` with zero allocation,
/// while this `Copy` remainder keys the small inner map by value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CacheRest {
    qtype: u16,
    qclass: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
}

impl CacheRest {
    fn of(query: &DnsQuery) -> Self {
        Self {
            qtype: query.qtype,
            qclass: query.qclass,
            dnssec_ok: query.dnssec_ok,
            checking_disabled: query.checking_disabled,
        }
    }
}

struct CacheEntry {
    /// Shared wire response; the `tx_id` and the RR TTLs are patched at reply
    /// time so a cache hit never clones the whole DNS message (#168).
    wire: Arc<[u8]>,
    /// `(offset, original TTL)` of every RR TTL field that must age on a hit.
    ttl_fields: Arc<[(u32, u32)]>,
    /// When the answer was stored, so a hit serves `original - elapsed`.
    inserted_at: Instant,
    expires_at: Instant,
    /// Serve-stale deadline (RFC 8767): `expires_at + stale_grace` for
    /// positive tunneled answers, otherwise equal to `expires_at` so the
    /// entry is never served stale. Retained (and counted against the
    /// entry/byte caps) until this instant, with no background timer.
    stale_until: Instant,
    /// Earliest time a background stale refresh may start: `expires_at`
    /// minus a quarter of the original TTL (the refresh-ahead window), pushed
    /// out by the exponential failure cooldown (see
    /// [`stale_refresh_failure_cooldown`]) after a failed refresh.
    next_refresh_at: Instant,
    /// Consecutive failed background refreshes for this entry. Incremented
    /// by every snooze and reset to `0` when a successful refresh replaces
    /// the entry through [`DnsCache::insert`].
    refresh_failures: u32,
    last_used: u64,
}

/// One cache hit: the shared answer, its ageable TTL fields, and the whole
/// seconds since it was stored.
pub struct CacheHit {
    /// Shared wire answer; it still carries the responder's `tx_id`.
    pub wire: Arc<[u8]>,
    /// `(offset, original TTL)` of every RR TTL field that must age.
    pub ttl_fields: Arc<[(u32, u32)]>,
    /// Whole seconds since the answer was stored.
    pub elapsed_secs: u32,
    /// `true` when the answer is past `expires_at` but inside its
    /// serve-stale grace; its RR TTLs patch to 0.
    pub is_stale: bool,
    /// `true` when this fresh hit has at most 25% of its original TTL left,
    /// so a proactive background refresh should start to keep a hot domain
    /// fresh. Always `false` for stale hits.
    pub refresh_ahead: bool,
}

/// `true` when `wire` may be served stale: a positive (NOERROR, at least
/// one answer record) tunneled answer.
/// NXDOMAIN, NODATA, error rcodes, truncated or malformed wires are never
/// stale-eligible, so they keep expiring synchronously as before.
fn stale_eligible(wire: &[u8]) -> bool {
    if wire.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    if flags & 0x8000 == 0 || flags & 0x000f != 0 || flags & 0x0200 != 0 {
        return false;
    }
    u16::from_be_bytes([wire[6], wire[7]]) > 0
}

/// Bytes charged against the cache byte cap for one entry: the shared wire
/// plus its TTL-field table (8 B per field), so the cap bounds both.
fn entry_bytes(entry: &CacheEntry) -> usize {
    entry
        .wire
        .len()
        .saturating_add(entry.ttl_fields.len().saturating_mul(8))
}

/// `true` when the answer section holds at least one non-OPT RR owned by
/// `qname`. Header-only eligibility would admit OPT-only answers and
/// records owned by unrelated names; neither may be served stale.
fn stale_answer_present(wire: &[u8], qname: &str) -> bool {
    if wire.len() < 12 {
        return false;
    }
    let count_at = |at: usize| usize::from(u16::from_be_bytes([wire[at], wire[at + 1]]));
    let (qdcount, ancount) = (count_at(4), count_at(6));
    if ancount == 0 || qdcount > MAX_RR_COUNT || ancount > MAX_RR_COUNT {
        return false;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(wire, pos) else {
            return false;
        };
        let Some(after_q) = next.checked_add(4) else {
            return false;
        };
        if after_q > wire.len() {
            return false;
        }
        pos = after_q;
    }
    for _ in 0..ancount {
        let Some((owner, next)) = parse_dns_name(wire, pos) else {
            return false;
        };
        let Some(rd_header_end) = next.checked_add(10) else {
            return false;
        };
        if rd_header_end > wire.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([wire[next], wire[next + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([wire[next + 8], wire[next + 9]]));
        let Some(rdata_end) = rd_header_end.checked_add(rdlength) else {
            return false;
        };
        if rdata_end > wire.len() {
            return false;
        }
        if rtype != 41 && owner.eq_ignore_ascii_case(qname) {
            return true;
        }
        pos = rdata_end;
    }
    false
}

/// Bounded LRU + TTL DNS response cache.
///
/// Two-level index: the outer map is keyed by `qname`, so [`DnsCache::get`]
/// borrows the query name as `&str` with zero allocation on the hot hit path;
/// only [`DnsCache::insert`] (the miss path) clones the name it must store.
pub struct DnsCache {
    max_entries: usize,
    max_bytes: usize,
    stale_grace: Duration,
    seq: u64,
    len: usize,
    bytes: usize,
    entries: HashMap<String, HashMap<CacheRest, CacheEntry>>,
}

impl DnsCache {
    /// Creates a new bounded cache (`max_entries == 0` disables caching).
    pub fn new(max_entries: usize) -> Self {
        Self::with_stale_grace(max_entries, Duration::ZERO)
    }

    /// Cache whose positive tunneled answers stay serve-stale-capable for
    /// `stale_grace` past expiry. `Duration::ZERO` matches [`Self::new`].
    pub fn with_stale_grace(max_entries: usize, stale_grace: Duration) -> Self {
        let cap = max_entries.min(MAX_CACHE_SIZE);
        Self {
            max_entries: cap,
            stale_grace,
            max_bytes: cap.saturating_mul(4096),
            seq: 0,
            len: 0,
            bytes: 0,
            entries: HashMap::with_capacity(cap.min(256)),
        }
    }

    /// Asserts in debug builds that `len` mirrors the inner maps exactly.
    /// A release build compiles this to nothing.
    fn debug_check_len(&self) {
        debug_assert_eq!(
            self.len,
            self.entries.values().map(HashMap::len).sum::<usize>(),
            "DnsCache.len must mirror its inner entries"
        );
        debug_assert_eq!(
            self.bytes,
            self.entries
                .values()
                .flat_map(HashMap::values)
                .map(entry_bytes)
                .sum::<usize>(),
            "DnsCache.bytes must mirror its entry wires plus TTL fields"
        );
    }

    /// Looks up a cached response.
    ///
    /// The returned buffer still carries the original responder's `tx_id`; the
    /// caller patches bytes `0..2` when it builds the reply packet.
    pub fn get(&mut self, query: &DnsQuery, now: Instant) -> Option<Arc<[u8]>> {
        self.get_hit(query, now).map(|hit| hit.wire)
    }

    /// Looks up a cached response together with its age, so the caller can serve
    /// the remaining TTLs without mutating the shared buffer.
    pub fn get_hit(&mut self, query: &DnsQuery, now: Instant) -> Option<CacheHit> {
        self.get_hit_borrowed_cd(
            query.qname.as_str(),
            query.qtype,
            query.qclass,
            query.dnssec_ok,
            query.checking_disabled,
            now,
        )
    }

    /// Borrows the QNAME (`&str`) (so the [`BorrowedDnsQuery`] fast path
    /// probes the cache with zero allocation) with an explicit `CD` bit.
    /// There is deliberately no CD-less wrapper: a caller that does not
    /// pass its query's real CD bit must not silently receive CD=0 entries.
    /// Serves
    /// fresh hits and, for stale-eligible entries, hits inside the
    /// serve-stale grace (`CacheHit::is_stale`, TTLs patch to 0); entries
    /// past `stale_until` are evicted and reported as misses.
    pub fn get_hit_borrowed_cd(
        &mut self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
    ) -> Option<CacheHit> {
        self.get_hit_inner(
            qname,
            qtype,
            qclass,
            dnssec_ok,
            checking_disabled,
            now,
            false,
        )
    }

    /// Stale-only peek for serve-stale-on-error: returns the hit only when
    /// the entry is past `expires_at` but still inside its grace. Fresh
    /// entries return `None` (the caller already has a usable answer);
    /// entries past `stale_until` are evicted as on a normal miss.
    pub(crate) fn get_stale_hit_borrowed_cd(
        &mut self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
    ) -> Option<CacheHit> {
        self.get_hit_inner(
            qname,
            qtype,
            qclass,
            dnssec_ok,
            checking_disabled,
            now,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn get_hit_inner(
        &mut self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
        stale_only: bool,
    ) -> Option<CacheHit> {
        if self.max_entries == 0 {
            return None;
        }
        // Zero-allocation borrowed lookup: `String: Borrow<str>` for the outer
        // map, `Copy` key by value for the inner map.
        let rest = CacheRest {
            qtype,
            qclass,
            dnssec_ok,
            checking_disabled,
        };
        // Single outer+inner lookup: one `qname` hash on every path.
        let inner = self.entries.get_mut(qname)?;
        let entry = inner.get_mut(&rest)?;
        if now >= entry.stale_until {
            let expired = inner.remove(&rest);
            self.bytes = self
                .bytes
                .saturating_sub(expired.map_or(0, |e| entry_bytes(&e)));
            self.len = self.len.saturating_sub(1);
            let became_empty = inner.is_empty();
            if became_empty {
                self.entries.remove(qname);
            }
            self.debug_check_len();
            return None;
        }
        let is_stale = now >= entry.expires_at;
        if stale_only && !is_stale {
            return None;
        }
        let refresh_ahead = if is_stale {
            false
        } else {
            let original = entry
                .expires_at
                .saturating_duration_since(entry.inserted_at);
            !original.is_zero() && entry.expires_at.saturating_duration_since(now) <= original / 4
        };
        self.seq = self.seq.wrapping_add(1);
        entry.last_used = self.seq;
        Some(CacheHit {
            wire: Arc::clone(&entry.wire),
            ttl_fields: Arc::clone(&entry.ttl_fields),
            elapsed_secs: u32::try_from(now.saturating_duration_since(entry.inserted_at).as_secs())
                .unwrap_or(u32::MAX),
            is_stale,
            refresh_ahead,
        })
    }

    /// `true` when the entry exists, is stale for serving, and its
    /// failure-cooldown has elapsed, so a background refresh may start.
    /// Coalescing through the in-flight map still applies on top of this.
    #[cfg(test)]
    pub(crate) fn stale_refresh_due(
        &self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
    ) -> bool {
        let Some(entry) = self.entries.get(qname).and_then(|inner| {
            inner.get(&CacheRest {
                qtype,
                qclass,
                dnssec_ok,
                checking_disabled,
            })
        }) else {
            return false;
        };
        now >= entry.expires_at && now < entry.stale_until && now >= entry.next_refresh_at
    }

    /// `true` when a background refresh is due for a fresh entry inside its
    /// refresh-ahead window (at most 25% of the original TTL remaining), or
    /// for an entry that is stale inside its serve-stale grace, and the
    /// failure cooldown has elapsed. Coalescing through the in-flight map
    /// still applies on top of this, so at most one refresh runs per key.
    pub(crate) fn background_refresh_due(
        &self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
    ) -> bool {
        let Some(entry) = self.entries.get(qname).and_then(|inner| {
            inner.get(&CacheRest {
                qtype,
                qclass,
                dnssec_ok,
                checking_disabled,
            })
        }) else {
            return false;
        };
        if now >= entry.stale_until || now < entry.next_refresh_at {
            return false;
        }
        if now >= entry.expires_at {
            return true;
        }
        let original = entry
            .expires_at
            .saturating_duration_since(entry.inserted_at);
        !original.is_zero() && entry.expires_at.saturating_duration_since(now) <= original / 4
    }

    /// Snoozes the next background refresh after a failure so repeated
    /// stale hits during an outage spawn at most one retry per cooldown.
    /// The cooldown grows exponentially with consecutive failures
    /// (5 s -> 10 s -> 20 s -> 40 s -> 60 s cap) and resets when a
    /// successful refresh inserts a fresh entry.
    pub(crate) fn snooze_stale_refresh(
        &mut self,
        qname: &str,
        qtype: u16,
        qclass: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        now: Instant,
    ) {
        let Some(entry) = self.entries.get_mut(qname).and_then(|inner| {
            inner.get_mut(&CacheRest {
                qtype,
                qclass,
                dnssec_ok,
                checking_disabled,
            })
        }) else {
            return;
        };
        entry.refresh_failures = entry.refresh_failures.saturating_add(1);
        let cooldown = stale_refresh_failure_cooldown(entry.refresh_failures);
        entry.next_refresh_at = now.checked_add(cooldown).unwrap_or(now);
    }

    /// Inserts a DNS response with `ttl_secs`, evicting expired or LRU entries
    /// if the cache is full.
    pub fn insert(&mut self, query: &DnsQuery, wire: Arc<[u8]>, ttl_secs: u32, now: Instant) {
        if self.max_entries == 0
            || wire.len() < 12
            || wire.len() > MAX_DOH_RESPONSE_BYTES
            || wire.len() > self.max_bytes
        {
            return;
        }
        let wire_len = wire.len();
        // Computed before eviction accounting and the stale gate below: an
        // unparseable wire stores no TTL fields (fresh serving is unchanged)
        // but must never become stale-eligible, or its original TTLs would
        // be served unpatched inside the grace.
        let ttl_fields = response_ttl_fields(&wire);
        let entry_len =
            wire_len.saturating_add(ttl_fields.as_ref().map_or(0, |f| f.len().saturating_mul(8)));
        if entry_len > self.max_bytes {
            return;
        }
        let rest = CacheRest::of(query);
        // Remove any existing entry for this key first so replacement and
        // eviction share one accounting path.
        let mut became_empty = false;
        if let Some(inner) = self.entries.get_mut(query.qname.as_str()) {
            if let Some(old) = inner.remove(&rest) {
                self.len = self.len.saturating_sub(1);
                self.bytes = self.bytes.saturating_sub(entry_bytes(&old));
            }
            became_empty = inner.is_empty();
        }
        if became_empty {
            self.entries.remove(query.qname.as_str());
        }
        if self.len >= self.max_entries || self.bytes.saturating_add(entry_len) > self.max_bytes {
            // Count survivors inside the retain instead of a second O(n) pass.
            let (mut survivors, mut survivor_bytes) = (0usize, 0usize);
            self.entries.retain(|_, inner| {
                inner.retain(|_, v| {
                    // Stale-but-serveable entries survive eviction sweeps;
                    // they still count against both caps below.
                    if now < v.stale_until {
                        survivors += 1;
                        survivor_bytes = survivor_bytes.saturating_add(entry_bytes(v));
                        true
                    } else {
                        false
                    }
                });
                !inner.is_empty()
            });
            self.len = survivors;
            self.bytes = survivor_bytes;
        }
        while self.len >= self.max_entries || self.bytes.saturating_add(entry_len) > self.max_bytes
        {
            let mut oldest: Option<(&String, CacheRest)> = None;
            let mut oldest_used = u64::MAX;
            for (name, inner) in &self.entries {
                for (r, entry) in inner {
                    if entry.last_used < oldest_used {
                        oldest_used = entry.last_used;
                        oldest = Some((name, *r));
                    }
                }
            }
            let Some((name, evict_rest)) = oldest else {
                break;
            };
            // One clone of the winning name, after the scan.
            let name = name.to_owned();
            let mut empty = false;
            if let Some(inner) = self.entries.get_mut(name.as_str()) {
                if let Some(old) = inner.remove(&evict_rest) {
                    self.len = self.len.saturating_sub(1);
                    self.bytes = self.bytes.saturating_sub(entry_bytes(&old));
                }
                empty = inner.is_empty();
            }
            if empty {
                self.entries.remove(name.as_str());
            }
        }
        self.seq = self.seq.wrapping_add(1);
        let ttl = Duration::from_secs(u64::from(ttl_secs));
        let expires_at = now + ttl;
        // Proactive refresh-ahead starts once only the last quarter of the
        // original TTL remains, so hot domains are refreshed before expiry.
        let refresh_ahead_at = expires_at.checked_sub(ttl / 4).unwrap_or(now);
        // Only positive tunneled answers may be served stale, and the
        // wire check excludes NXDOMAIN (rcode 3) and NODATA/NXDOMAIN-shaped
        // NOERROR answers with no answer records. Stale additionally needs
        // patchable TTL fields (a truncated NS/AR tail yields none) and a
        // real answer RR: one owned by the qname, or a CNAME-chain address
        // answer (`parse_dns_response_meta` IPs are owner-filtered).
        let stale_until = if stale_eligible(&wire)
            && ttl_fields.as_ref().is_some_and(|f| !f.is_empty())
            && (stale_answer_present(&wire, &query.qname)
                || !parse_dns_response_meta(&wire).1.is_empty())
        {
            expires_at
                .checked_add(self.stale_grace)
                .unwrap_or(expires_at)
        } else {
            expires_at
        };
        let entry = CacheEntry {
            ttl_fields: ttl_fields.unwrap_or_default(),
            wire,
            inserted_at: now,
            expires_at,
            stale_until,
            next_refresh_at: refresh_ahead_at,
            // A fresh insert is a successful resolution: the consecutive
            // failure count (and with it the exponential cooldown) resets.
            refresh_failures: 0,
            last_used: self.seq,
        };
        // Update a known name through `get_mut`: only the first entry of a name
        // allocates an owned key, and a new qtype under a known name allocates
        // nothing at all.
        if let Some(inner) = self.entries.get_mut(query.qname.as_str()) {
            inner.insert(rest, entry);
        } else {
            self.entries
                .insert(query.qname.clone(), HashMap::from([(rest, entry)]));
        }
        self.len += 1;
        self.bytes = self.bytes.saturating_add(entry_len);
        self.debug_check_len();
    }

    /// Clears all cached entries.
    pub fn clear_all(&mut self) {
        self.entries.clear();
        self.len = 0;
        self.bytes = 0;
        self.debug_check_len();
    }
}

// Pooled DoH streams are only used through
// `AsyncRead`/`AsyncWrite`, and boxing keeps the pool type constructible
// in tests without a live REALITY+TLS handshake. Wire behavior is
// unchanged (the dial site boxes the completed TLS stream).
type DohTlsStream = Box<dyn TcpDnsIo>;

/// Logs a rate-limited `error!` when a DNS cache/pool mutex is poisoned.
///
/// Poisoning means another thread panicked while holding the lock; the
/// interceptor keeps serving (dropping the pooled state) instead of stalling.
fn log_pool_poisoned(what: &str) {
    if let Some(suppressed) = DNS_POISON_LOG.allow() {
        error!(
            pool = what,
            suppressed, "DNS cache/pool mutex poisoned; continuing without the cached state"
        );
    }
}

struct PooledConn<S> {
    stream: S,
    last_used: Instant,
}

/// Passive, bounded keep-alive pool for DoH (HTTP/1.1) connections.
///
/// Uses zero background timers or reaper tasks so idle battery consumption is
/// strictly zero; stale entries are discarded passively on borrow or cleared
/// immediately on network transitions. A monotonic generation counter prevents
/// connections dialed before a network transition from being returned to the
/// pool after `clear()`.
///
/// Concurrency is bounded by `slots` ([`DnsConfig::pool_max_concurrent`]
/// permits): each query holds one slot across `take -> (dial if empty) ->
/// request I/O -> put`, so a cold burst performs at most `max_concurrent`
/// concurrent REALITY handshakes, up to that many queries run I/O in parallel,
/// and a waiter that acquires a freed slot immediately reuses the warm
/// connection the previous holder `put()` before releasing its permit.
struct KeepAlivePool<S = DohTlsStream> {
    state: Mutex<KeepAlivePoolState<S>>,
    slots: Semaphore,
    /// Idle entries kept by this pool ([`DnsConfig::pool_max_size`]).
    max_idle: usize,
    /// Idle lifetime of a pooled connection.
    idle_ttl: Duration,
    pool_name: &'static str,
}

struct KeepAlivePoolState<S> {
    idle: Vec<PooledConn<S>>,
    generation: u64,
    /// Bumped only by explicit `clear()` calls so a fresh dial can reject
    /// streams that cross a network transition or screen-off clear.
    clear_generation: u64,
    /// Underlying v2 Control mux generation attached by the interceptor.
    source_generation: Option<Arc<AtomicU64>>,
    synced_source_generation: u64,
}

impl<S> KeepAlivePool<S> {
    /// Creates a pool with the final idle and concurrency budgets already
    /// clamped to `1..=64`, so `Semaphore::new` can never panic on an
    /// embedder-supplied `usize::MAX` (C-14). Concurrency is set directly
    /// here instead of via a post-construction builder.
    fn new(
        pool_name: &'static str,
        max_idle: usize,
        max_concurrent: usize,
        idle_ttl: Duration,
    ) -> Self {
        let max_idle = max_idle.clamp(1, DNS_POOL_BUDGET_UPPER_LIMIT);
        let max_concurrent = max_concurrent.clamp(1, DNS_POOL_BUDGET_UPPER_LIMIT);
        Self {
            state: Mutex::new(KeepAlivePoolState {
                idle: Vec::new(),
                generation: 0,
                clear_generation: 0,
                source_generation: None,
                synced_source_generation: 0,
            }),
            slots: Semaphore::new(max_concurrent),
            max_idle,
            idle_ttl,
            pool_name,
        }
    }

    /// Attaches a transport generation; every later pool access updates any
    /// stale idle entries and rejects old in-flight returns under the same
    /// mutex, with no `.await` held across the lock.
    fn set_source_generation(&self, source: Arc<AtomicU64>) {
        match self.state.lock() {
            Ok(mut state) => {
                state.synced_source_generation = source.load(Ordering::Acquire);
                state.source_generation = Some(source);
            }
            Err(_) => log_pool_poisoned(self.pool_name),
        }
    }

    fn sync_source_locked(state: &mut KeepAlivePoolState<S>) {
        let Some(source) = state.source_generation.as_ref() else {
            return;
        };
        let current = source.load(Ordering::Acquire);
        if state.synced_source_generation == current {
            return;
        }
        state.synced_source_generation = current;
        state.generation = state.generation.wrapping_add(1);
        state.idle.clear();
    }

    #[cfg(test)]
    fn generation(&self) -> u64 {
        match self.state.lock() {
            Ok(mut state) => {
                Self::sync_source_locked(&mut state);
                state.generation
            }
            Err(_) => {
                log_pool_poisoned(self.pool_name);
                0
            }
        }
    }

    fn clear_generation(&self) -> u64 {
        match self.state.lock() {
            Ok(state) => state.clear_generation,
            Err(_) => {
                log_pool_poisoned(self.pool_name);
                0
            }
        }
    }

    /// Acquires one concurrency slot, optionally bounded by `wait` so a
    /// background refresh gives up instead of queueing behind foreground
    /// queries. `None` waits unbounded; production callers must bound it
    /// first (see `run_io_after_bounded_slot`).
    async fn acquire_slot(
        &self,
        wait: Option<Duration>,
    ) -> io::Result<tokio::sync::SemaphorePermit<'_>> {
        let acquired = match wait {
            Some(wait) => timeout(wait, self.slots.acquire()).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "DNS pool slot wait timed out")
            })?,
            None => self.slots.acquire().await,
        };
        acquired.map_err(|_| io::Error::other("DNS pool closed"))
    }

    fn take(&self, now: Instant) -> (Option<S>, u64) {
        let Ok(mut state) = self.state.lock() else {
            log_pool_poisoned(self.pool_name);
            return (None, 0);
        };
        Self::sync_source_locked(&mut state);
        let generation = state.generation;
        while let Some(entry) = state.idle.pop() {
            if now.saturating_duration_since(entry.last_used) < self.idle_ttl {
                return (Some(entry.stream), generation);
            }
        }
        (None, generation)
    }

    fn put(&self, stream: S, expected_generation: u64, now: Instant) {
        let Ok(mut state) = self.state.lock() else {
            log_pool_poisoned(self.pool_name);
            return;
        };
        Self::sync_source_locked(&mut state);
        if state.generation != expected_generation {
            return;
        }
        Self::push_idle_locked(&mut state, stream, now, self.max_idle, self.idle_ttl);
    }

    /// Returns a freshly dialed stream to the pool unless an explicit clear
    /// or mux replacement happened during its dial.
    fn put_fresh(
        &self,
        stream: S,
        expected_clear_generation: u64,
        expected_mux_generation: u64,
        now: Instant,
    ) {
        let Ok(mut state) = self.state.lock() else {
            log_pool_poisoned(self.pool_name);
            return;
        };
        Self::sync_source_locked(&mut state);
        if state.clear_generation != expected_clear_generation {
            return;
        }
        if state.source_generation.is_some()
            && state.synced_source_generation != expected_mux_generation
        {
            return;
        }
        Self::push_idle_locked(&mut state, stream, now, self.max_idle, self.idle_ttl);
    }

    fn push_idle_locked(
        state: &mut KeepAlivePoolState<S>,
        stream: S,
        now: Instant,
        max_idle: usize,
        idle_ttl: Duration,
    ) {
        state
            .idle
            .retain(|entry| now.saturating_duration_since(entry.last_used) < idle_ttl);
        if state.idle.len() < max_idle {
            state.idle.push(PooledConn {
                stream,
                last_used: now,
            });
        }
    }

    fn clear(&self) {
        match self.state.lock() {
            Ok(mut state) => {
                Self::sync_source_locked(&mut state);
                state.generation = state.generation.wrapping_add(1);
                state.clear_generation = state.clear_generation.wrapping_add(1);
                state.idle.clear();
            }
            Err(_) => log_pool_poisoned(self.pool_name),
        }
    }

    fn len(&self) -> usize {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        Self::sync_source_locked(&mut state);
        state.idle.len()
    }

    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.slots.available_permits()
    }
}

trait TcpDnsIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> TcpDnsIo for T {}

/// Delivery target for one resolved DNS response.
///
/// UDP keeps the existing size fit and zero-copy tx_id patch; TCP sends the
/// full answer through a oneshot to the stream task.
enum DnsReplySink {
    Udp {
        src: SocketAddr,
        dst: SocketAddr,
        tun_tx: mpsc::Sender<Vec<u8>>,
        reply_pool: Option<Arc<ReplyBufPool>>,
    },
    Tcp(Option<oneshot::Sender<Vec<u8>>>),
}

impl DnsReplySink {
    fn send(
        &mut self,
        wire: &[u8],
        reply: &[u8],
        patch: PayloadPatch<'_>,
        fit_for_udp: bool,
        counters: &DnsCounters,
    ) {
        match self {
            Self::Udp {
                src,
                dst,
                tun_tx,
                reply_pool,
            } => {
                if fit_for_udp {
                    if let Some(reply) = fit_response_for_udp(wire, reply) {
                        send_udp_reply(
                            tun_tx,
                            counters,
                            *src,
                            *dst,
                            &reply,
                            PayloadPatch::default(),
                            reply_pool.as_deref(),
                        );
                    }
                } else {
                    send_udp_reply(
                        tun_tx,
                        counters,
                        *src,
                        *dst,
                        reply,
                        patch,
                        reply_pool.as_deref(),
                    );
                }
            }
            Self::Tcp(sender) => {
                let reply = patch_reply(reply, patch);
                if let Some(sender) = sender.take() {
                    let _ = sender.send(reply);
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InFlightKey {
    qname: String,
    qtype: u16,
    qclass: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
    is_tcp: bool,
    /// Effective UDP response ceiling (`0` for TCP), so a 512 B no-EDNS0
    /// leader's `TC=1` reply is never broadcast to an EDNS0 follower.
    udp_payload_limit: u16,
    net_gen: u64,
}

/// Transport-neutral in-flight key for background stale refreshes:
/// `is_tcp` false and the [`STALE_REFRESH_KEY_UDP_LIMIT`] ceiling, so a
/// foreground miss on either transport can join the refresh (and a
/// foreground registration can find it) instead of dialing a duplicate
/// leader per transport switch.
fn transport_neutral_in_flight_key(query: &DnsQuery, net_gen: u64) -> InFlightKey {
    InFlightKey {
        qname: query.qname.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
        dnssec_ok: query.dnssec_ok,
        checking_disabled: query.checking_disabled,
        is_tcp: false,
        udp_payload_limit: STALE_REFRESH_KEY_UDP_LIMIT,
        net_gen,
    }
}

#[derive(Clone)]
enum CoalescedReply {
    /// Validated upstream DNS response; followers patch their own `tx_id`.
    Answer(Arc<[u8]>),
    /// Upstream failed or mismatched; followers emit their own SERVFAIL.
    Servfail,
}

type InFlightMap = HashMap<InFlightKey, watch::Receiver<Option<CoalescedReply>>>;

/// Removes an in-flight DNS coalescing entry on completion, cancellation, or panic.
struct InFlightGuard {
    map: Arc<Mutex<InFlightMap>>,
    key: Option<InFlightKey>,
}

impl InFlightGuard {
    fn remove_now(&mut self) {
        if let Some(key) = self.key.take() {
            match self.map.lock() {
                Ok(mut map) => {
                    map.remove(&key);
                }
                Err(_) => log_pool_poisoned("dns_in_flight"),
            }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

async fn wait_coalesced_reply(
    rx: &mut watch::Receiver<Option<CoalescedReply>>,
) -> Option<CoalescedReply> {
    if let Some(reply) = rx.borrow().clone() {
        return Some(reply);
    }
    loop {
        if rx.changed().await.is_err() {
            return rx.borrow().clone();
        }
        if let Some(reply) = rx.borrow().clone() {
            return Some(reply);
        }
    }
}

/// Shared engine outage gate for fresh tunneled DNS dials.
///
/// Cloned into every spawned query so `dial_doh_stream` admits through the same
/// [`DialGate`] the TCP relay uses: during a sustained outage only one
/// probe per backoff interval dials, every other fresh DNS dial fails
/// fast, and a fresh-handshake success clears the outage while a failure
/// rebuilds the [`TunnelActivity`] streak that keeps the gate closed.
/// Warm keep-alive reuse (the DoH pool and cache hits) never reaches a
/// dial function, so it is never gated.
#[derive(Clone)]
struct DialGateHandle {
    gate: Arc<DialGate>,
    activity: Option<Arc<TunnelActivity>>,
}

impl DialGateHandle {
    /// Admits one fresh tunneled dial, holding the outage-probe permit
    /// (when taken) for the dial's duration. Healthy admissions take no
    /// permit and add no wait.
    fn admit(&self) -> io::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        match self.gate.admit_fresh_dial(self.activity.as_deref()) {
            DialAdmission::Allowed(permit) => Ok(permit),
            DialAdmission::Rejected => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "tunneled DNS dial throttled by outage backoff",
            )),
        }
    }

    /// Records a fresh-handshake success: clears the gate's outage clock
    /// and the activity failure streak, like a relay dial success.
    fn record_fresh_success(&self, started: Instant) {
        self.gate.record_success();
        if let Some(tracker) = self.activity.as_ref() {
            tracker.record_dial_success(
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            );
        }
    }

    /// Records a REALITY-pool reuse: refreshes the last-success stamp
    /// without clearing the streak or the gate clock, mirroring relay
    /// pooled dials (the handshake happened earlier).
    fn record_pooled_success(&self) {
        if let Some(tracker) = self.activity.as_ref() {
            tracker.record_pooled_dial_success();
        }
    }

    /// Records a failed fresh dial. The probe slot was already advanced
    /// at admission, so the cooldown stays active; the streak rebuild
    /// keeps the gate in outage for later dials.
    fn record_failure(&self, failure: DialFailure) {
        if let Some(tracker) = self.activity.as_ref() {
            tracker.record_dial_failure(failure);
        }
    }
}

/// Non-blocking DNS interceptor embedded in `beam-tun`'s engine loop.
pub struct DnsInterceptor {
    // `Arc`-shared so a cache miss clones two pointers instead of copying
    // the whole `BeamClientConfig` on every miss.
    client_config: Arc<BeamClientConfig>,
    dns_config: Arc<DnsConfig>,
    /// Pre-formatted static DoH request prefix.
    /// Embeds the secret DoH path, so [`DohPrefix`] cannot be printed.
    doh_prefix: Option<DohPrefix>,
    tls_config: Arc<ClientConfig>,
    doh_pool: Arc<KeepAlivePool<DohTlsStream>>,
    /// Optional shared REALITY warm pool used for DoH dials with cold
    /// fallback on pool miss/error.
    reality_pool: Option<Arc<RealityPool>>,
    /// Optional shared engine outage gate for fresh tunneled DNS dials
    /// (`None` in standalone use, so behavior is unchanged there).
    dial_gate: Option<Arc<DialGate>>,
    /// Activity tracker paired with `dial_gate`: its failure streak is
    /// the gate's outage signal, and fresh DNS dial outcomes are
    /// recorded into it exactly like relay dials.
    dial_activity: Option<Arc<TunnelActivity>>,
    /// Optional v2 transport. When set, DoH dials open a Control-lane v2
    /// TCP stream instead of using the v1 client, REALITY pool, or gate.
    v2_transport: Option<V2Transport>,
    cache: Arc<Mutex<DnsCache>>,
    in_flight: Arc<Mutex<InFlightMap>>,
    inflight: Arc<Semaphore>,
    /// Followers ride an existing leader without a leader permit, bounded by
    /// this separate semaphore so identical bursts coalesce instead of
    /// burning leader permits.
    inflight_followers: Arc<Semaphore>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    /// Shared engine reply buffer pool (when wired); `None` in standalone use.
    reply_pool: Option<Arc<ReplyBufPool>>,
    counters: Arc<DnsCounters>,
    /// Bumped by [`DnsInterceptor::on_network_change`] so every in-flight query
    /// aborts at once and releases its pool and inflight permits.
    net_gen: watch::Sender<u64>,
}

impl DnsInterceptor {
    /// Creates a new [`DnsInterceptor`] writing synthesized UDP/53 replies into `tun_tx`.
    pub fn new(
        client_config: BeamClientConfig,
        dns_config: DnsConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        let interceptor = Self::with_pool(
            client_config,
            dns_config,
            tun_tx,
            Arc::new(DnsCounters::default()),
        );
        info!(
            upstream = %interceptor.dns_config.upstream,
            upstream_kind = interceptor.dns_config.upstream.kind(),
            cache_size = interceptor.dns_config.cache_size,
            "DNS interceptor configured"
        );
        interceptor
    }

    /// Creates a [`DnsInterceptor`] that shares `counters` instead of owning
    /// fresh ones, so external telemetry can poll live DNS health.
    pub fn with_counters(
        client_config: BeamClientConfig,
        dns_config: DnsConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
        counters: Arc<DnsCounters>,
    ) -> Self {
        let interceptor = Self::with_pool(client_config, dns_config, tun_tx, counters);
        info!(
            upstream = %interceptor.dns_config.upstream,
            upstream_kind = interceptor.dns_config.upstream.kind(),
            cache_size = interceptor.dns_config.cache_size,
            "DNS interceptor configured"
        );
        interceptor
    }

    /// Builder: route tunneled DoH dials through `pool`, reusing warmed
    /// REALITY streams and falling back to a fresh dial on a pool miss or
    /// failed pooled open. Existing behavior is unchanged when this builder
    /// is not called.
    pub fn with_reality_pool(mut self, pool: Arc<RealityPool>) -> Self {
        self.reality_pool = Some(pool);
        self
    }

    /// Builder: gate fresh tunneled DNS dials through the engine's shared
    /// outage [`DialGate`], with `activity` as the streak source and
    /// outcome sink. `activity: None` keeps the gate's concurrency permits
    /// but never engages outage backoff (no streak to read). Existing
    /// behavior is unchanged when this builder is not called.
    pub(crate) fn with_dial_gate(
        mut self,
        gate: Arc<DialGate>,
        activity: Option<Arc<TunnelActivity>>,
    ) -> Self {
        self.dial_gate = Some(gate);
        self.dial_activity = activity;
        self
    }

    /// Builder: route tunneled DoH dials through `transport` on the v2
    /// `Control` lane instead of the v1 REALITY client. The v2 transport
    /// owns the Control connect gate, so the v1 client, `RealityPool`, and
    /// `DialGateHandle` are not used in this mode.
    pub fn with_v2_transport(mut self, transport: V2Transport) -> Self {
        self.doh_pool
            .set_source_generation(transport.mux_generation_counter());
        self.v2_transport = Some(transport);
        self
    }

    /// Builder: reuse the engine's bounded TUN reply buffer pool for
    /// synthesized UDP/53 replies so written packets recycle their buffers.
    pub(crate) fn with_reply_pool(mut self, pool: Arc<ReplyBufPool>) -> Self {
        self.reply_pool = Some(pool);
        self
    }

    /// Test seam: reports whether this interceptor was wired to `pool`.
    #[cfg(test)]
    pub(crate) fn shares_reply_pool(&self, pool: &Arc<ReplyBufPool>) -> bool {
        self.reply_pool
            .as_ref()
            .is_some_and(|own| Arc::ptr_eq(own, pool))
    }

    /// Clones the shared outage-gate handle for one spawned query, or
    /// `None` when no gate is attached (standalone use).
    fn dial_gate_handle(&self) -> Option<DialGateHandle> {
        self.dial_gate.as_ref().map(|gate| DialGateHandle {
            gate: Arc::clone(gate),
            activity: self.dial_activity.clone(),
        })
    }

    fn with_pool(
        client_config: BeamClientConfig,
        dns_config: DnsConfig,
        tun_tx: mpsc::Sender<Vec<u8>>,
        counters: Arc<DnsCounters>,
    ) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in &dns_config.custom_root_certs {
            let _ = roots.add(cert.clone());
        }
        let tls_config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let doh_prefix = match &dns_config.upstream {
            DnsUpstream::Doh { host, port, path } => {
                let host_header = format_http_host_header(host, *port);
                Some(build_doh_request_prefix(path, &host_header))
            }
        };
        let cache = Arc::new(Mutex::new(DnsCache::with_stale_grace(
            dns_config.cache_size,
            dns_config.stale_grace,
        )));
        // Copied before `dns_config` moves into the `Arc` below, and
        // upper-clamped so an embedder-supplied `usize::MAX` budget can
        // neither panic `Semaphore::new` nor pin unbounded idle sockets.
        let (pool_max_concurrent, pool_max_size, pool_idle_ttl) = (
            dns_config
                .pool_max_concurrent
                .clamp(1, DNS_POOL_BUDGET_UPPER_LIMIT),
            dns_config
                .pool_max_size
                .clamp(1, DNS_POOL_BUDGET_UPPER_LIMIT),
            dns_config.pool_idle_ttl,
        );
        Self {
            client_config: Arc::new(client_config),
            dns_config: Arc::new(dns_config),
            doh_prefix,
            tls_config,
            doh_pool: Arc::new(KeepAlivePool::new(
                "doh_pool",
                pool_max_size,
                pool_max_concurrent,
                pool_idle_ttl,
            )),
            reality_pool: None,
            dial_gate: None,
            dial_activity: None,
            v2_transport: None,
            cache,
            in_flight: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES)),
            inflight_followers: Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES)),
            tun_tx,
            reply_pool: None,
            counters,
            net_gen: watch::channel(0u64).0,
        }
    }

    /// Returns the shared DNS outcome counters for telemetry snapshots.
    pub fn counters(&self) -> &Arc<DnsCounters> {
        &self.counters
    }

    /// Returns a snapshot of the DNS outcome counters for diagnostics.
    pub fn stats(&self) -> DnsSnapshot {
        self.counters.snapshot()
    }

    /// Serve-stale hits served so far (TTL patched to 0).
    pub fn stale_hits(&self) -> u64 {
        self.counters.stale_hits.get()
    }

    /// Background refresh leaders spawned so far (stale or refresh-ahead,
    /// one per coalesced refresh after the failure cooldown).
    pub fn stale_refresh_spawned(&self) -> u64 {
        self.counters.stale_refresh_spawned.get()
    }

    /// Drops pooled DoH connections and aborts in-flight queries on
    /// network transitions. Tunneled cache entries are kept.
    pub fn on_network_change(&self) {
        // Bump the generation first: every spawned query selects on this watch
        // channel, so it aborts at once instead of holding its pool socket and
        // inflight permit until `query_timeout` expires.
        self.net_gen.send_modify(|g| *g = g.wrapping_add(1));
        match self.in_flight.lock() {
            Ok(mut map) => map.clear(),
            Err(_) => log_pool_poisoned("dns_in_flight"),
        }
        self.doh_pool.clear();
    }

    /// Drops every idle keep-alive pool entry (DoH)
    /// without touching the cache, in-flight map, or network generation, so
    /// screen-off releases the outer TLS/UDP sockets instead of pinning them
    /// in RAM overnight. In-flight queries keep their sockets; the pool
    /// generation bump rejects their return to the pool.
    pub(crate) fn clear_keepalive_pools(&self) {
        self.doh_pool.clear();
    }

    /// `true` when any keep-alive pool holds an idle socket worth
    /// reclaiming on idle (in-flight sockets are not in the pools).
    pub(crate) fn has_idle_keepalive_pools(&self) -> bool {
        self.doh_pool.len() > 0
    }

    /// Test seam: seeds one idle DoH stream and returns its pool
    /// generation so tests can simulate an in-flight checkout across clear.
    #[cfg(test)]
    pub(crate) fn seed_idle_doh_pool_for_test(&self) -> u64 {
        let (client, _server) = tokio::io::duplex(64);
        let stream: DohTlsStream = Box::new(client);
        let generation = self.doh_pool.generation();
        self.doh_pool.put(stream, generation, Instant::now());
        generation
    }

    /// Test seam: checks out one idle DoH stream as if in flight and
    /// returns the generation it must use when returned to the pool.
    #[cfg(test)]
    pub(crate) fn checkout_doh_stream_for_test(&self) -> Option<u64> {
        let (stream, generation) = self.doh_pool.take(Instant::now());
        stream.map(|_| generation)
    }

    /// Test seam: returns a stream to the DoH pool under `generation` and
    /// reports whether the pool accepted it.
    #[cfg(test)]
    pub(crate) fn return_doh_stream_for_test(&self, generation: u64) -> bool {
        let before = self.doh_pool.len();
        let (client, _server) = tokio::io::duplex(64);
        let stream: DohTlsStream = Box::new(client);
        self.doh_pool.put(stream, generation, Instant::now());
        self.doh_pool.len() > before
    }

    /// Handles one intercepted UDP/53 query packet without blocking the TUN loop.
    pub fn handle_query(&self, src: SocketAddr, dst: SocketAddr, wire: &[u8]) {
        self.answer_query(
            dst,
            wire,
            DnsReplySink::Udp {
                src,
                dst,
                tun_tx: self.tun_tx.clone(),
                reply_pool: self.reply_pool.clone(),
            },
            MAX_DNS_QUERY_BYTES,
        );
    }

    /// Serves RFC 1035 DNS-over-TCP queries on one accepted TUN stream.
    ///
    /// Each query is length-prefixed and bounded to [`MAX_DOH_RESPONSE_BYTES`].
    /// Queries run sequentially on the stream. Every read and write has the
    /// configured query deadline; EOF, a bad prefix, a timeout, or a write
    /// error ends the task.
    pub(crate) async fn serve_tcp_stream(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        mut stream: TunTcpStream,
    ) {
        debug!(peer = %src, dst = %dst, "serving DNS over TCP on TUN peer");
        let frame_timeout = self.dns_config.query_timeout;
        let wait_timeout = frame_timeout
            .saturating_mul(2)
            .saturating_add(Duration::from_millis(100));
        loop {
            let mut len_buf = [0u8; 2];
            let query_len = match timeout(frame_timeout, stream.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => usize::from(u16::from_be_bytes(len_buf)),
                Ok(Err(_)) | Err(_) => return,
            };
            if query_len == 0 || query_len > MAX_DOH_RESPONSE_BYTES {
                self.counters.dropped_malformed.incr();
                return;
            }

            let mut wire = vec![0u8; query_len];
            if !matches!(
                timeout(frame_timeout, stream.read_exact(&mut wire)).await,
                Ok(Ok(_))
            ) {
                return;
            }
            if parse_dns_query_borrowed_bounded(&wire, MAX_DOH_RESPONSE_BYTES).is_none() {
                self.counters.dropped_malformed.incr();
                return;
            }

            let (reply_tx, reply_rx) = oneshot::channel();
            self.answer_query(
                dst,
                &wire,
                DnsReplySink::Tcp(Some(reply_tx)),
                MAX_DOH_RESPONSE_BYTES,
            );
            let reply = match timeout(wait_timeout, reply_rx).await {
                Ok(Ok(reply)) => reply,
                _ => build_servfail_response_bounded(&wire, MAX_DOH_RESPONSE_BYTES)
                    .unwrap_or_default(),
            };
            if reply.is_empty() || reply.len() > MAX_DOH_RESPONSE_BYTES {
                return;
            }
            if !write_tcp_reply(&mut stream, &reply, frame_timeout).await {
                return;
            }
        }
    }

    /// Spawns the single coalesced background refresh for a cache hit, if
    /// one is due: either a refresh-ahead hit with at most 25% of the
    /// original TTL left, or a stale hit inside its serve-stale grace, past
    /// the failure cooldown, and absent from the in-flight map. The caller
    /// already received the cached answer, so this task only revalidates the
    /// cache entry and wakes any followers that joined a newer query.
    /// The in-flight key is transport-neutral (`is_tcp` false, limit
    /// [`STALE_REFRESH_KEY_UDP_LIMIT`]) so misses on either transport can
    /// join this refresh; the hit's own transport never enters the key.
    fn maybe_spawn_background_refresh(&self, wire: &[u8], fast: &BorrowedDnsQuery, start_gen: u64) {
        if wire.len() > MAX_DNS_QUERY_BYTES {
            return;
        }
        {
            let Ok(cache) = self.cache.lock() else {
                log_pool_poisoned("dns_cache");
                return;
            };
            if !cache.background_refresh_due(
                fast.qname(),
                fast.qtype,
                fast.qclass,
                fast.dnssec_ok,
                fast.checking_disabled,
                Instant::now(),
            ) {
                return;
            }
        }
        let Ok(permit) = Arc::clone(&self.inflight).try_acquire_owned() else {
            return;
        };
        let query = DnsQuery {
            tx_id: fast.tx_id,
            qname: fast.qname().to_owned(),
            qtype: fast.qtype,
            qclass: fast.qclass,
            dnssec_ok: fast.dnssec_ok,
            checking_disabled: fast.checking_disabled,
        };
        let key = transport_neutral_in_flight_key(&query, start_gen);
        let (tx, rx) = watch::channel(None);
        {
            let Ok(mut map) = self.in_flight.lock() else {
                log_pool_poisoned("dns_in_flight");
                return;
            };
            // A foreground leader registers under its transport-specific
            // key, not this neutral one, so scan for any leader
            // for the same question on this network generation (the
            // neutral key itself matches too): whichever side registers
            // second must not spawn a duplicate leader.
            let leader_in_flight = map.keys().any(|existing| {
                existing.net_gen == key.net_gen
                    && existing.qname == key.qname
                    && existing.qtype == key.qtype
                    && existing.qclass == key.qclass
                    && existing.dnssec_ok == key.dnssec_ok
                    && existing.checking_disabled == key.checking_disabled
            });
            if leader_in_flight {
                return;
            }
            map.insert(key.clone(), rx);
        }
        self.counters.stale_refresh_spawned.incr();
        let mut guard = InFlightGuard {
            map: Arc::clone(&self.in_flight),
            key: Some(key),
        };
        let client_cfg = Arc::clone(&self.client_config);
        let dns_cfg = Arc::clone(&self.dns_config);
        let doh_prefix = self.doh_prefix.clone();
        let tls_cfg = Arc::clone(&self.tls_config);
        let doh_pool = Arc::clone(&self.doh_pool);
        let reality_pool = self.reality_pool.clone();
        let dial_gate = self.dial_gate_handle();
        let v2_transport = self.v2_transport.clone();
        let cache = Arc::clone(&self.cache);
        let counters = Arc::clone(&self.counters);
        let expected_tx_id = None;
        let wire_owned = wire.to_vec();
        let mut net_gen_rx = self.net_gen.subscribe();
        tokio::spawn(async move {
            let _permit = permit;
            let result = tokio::select! {
                biased;
                _ = net_gen_rx.changed() => return,
                res = resolve_tunneled_gated(
                    &client_cfg,
                    &dns_cfg.upstream,
                    &tls_cfg,
                    &doh_pool,
                    reality_pool.as_deref(),
                    dial_gate.as_ref(),
                    v2_transport.as_ref(),
                    &wire_owned,
                    dns_cfg.query_timeout,
                    doh_prefix.as_deref(),
                    Some(BG_REFRESH_SLOT_WAIT),
                ) => res,
            };
            if *net_gen_rx.borrow() != start_gen {
                return;
            }
            let snooze = |cache: &Arc<Mutex<DnsCache>>| match cache.lock() {
                Ok(mut guard) => guard.snooze_stale_refresh(
                    &query.qname,
                    query.qtype,
                    query.qclass,
                    query.dnssec_ok,
                    query.checking_disabled,
                    Instant::now(),
                ),
                Err(_) => log_pool_poisoned("dns_cache"),
            };
            let notify = |guard: &mut InFlightGuard,
                          tx: &watch::Sender<Option<CoalescedReply>>,
                          reply: CoalescedReply| {
                guard.remove_now();
                let _ = tx.send(Some(reply));
            };
            match result {
                Ok(mut resp) if resp.len() >= 12 && resp.len() <= MAX_DOH_RESPONSE_BYTES => {
                    let Some(maybe_ttl) = validated_response_ttl(&query, &resp, expected_tx_id)
                    else {
                        counters.servfail_mismatch.incr();
                        debug!(
                            qname = %query.qname,
                            stage = "stale_refresh_mismatch",
                            "background stale refresh rejected; keeping the stale entry"
                        );
                        snooze(&cache);
                        notify(&mut guard, &tx, CoalescedReply::Servfail);
                        return;
                    };
                    let id = query.tx_id.to_be_bytes();
                    resp[0] = id[0];
                    resp[1] = id[1];
                    let shared_wire: Arc<[u8]> = Arc::from(resp.as_slice());
                    match maybe_ttl {
                        Some(ttl) => match cache.lock() {
                            Ok(mut locked) => {
                                if *net_gen_rx.borrow() == start_gen {
                                    locked.insert(
                                        &query,
                                        Arc::clone(&shared_wire),
                                        ttl,
                                        Instant::now(),
                                    );
                                }
                            }
                            Err(_) => log_pool_poisoned("dns_cache"),
                        },
                        // Validated but uncacheable (error rcode, TTL-0
                        // record, truncated answer): snooze like every
                        // other failure, or the next stale hit respawns a
                        // refresh at once and defeats the cooldown. A
                        // net-gen skip above needs no snooze: the network
                        // change itself re-arms refresh.
                        None => snooze_stale_entry(&cache, &query),
                    }
                    notify(&mut guard, &tx, CoalescedReply::Answer(shared_wire));
                }
                Ok(_) => {
                    counters.servfail_upstream.incr();
                    snooze(&cache);
                    notify(&mut guard, &tx, CoalescedReply::Servfail);
                }
                Err(err) => {
                    counters.servfail_upstream.incr();
                    if err.kind() == io::ErrorKind::TimedOut {
                        counters.timeout.incr();
                    }
                    debug!(
                        qname = %query.qname,
                        stage = "stale_refresh_failed",
                        error = %err,
                        "background stale refresh failed; keeping the stale entry"
                    );
                    snooze(&cache);
                    notify(&mut guard, &tx, CoalescedReply::Servfail);
                }
            }
        });
    }

    fn answer_query(
        &self,
        _dst: SocketAddr,
        wire: &[u8],
        mut target: DnsReplySink,
        max_query_bytes: usize,
    ) {
        // Borrowed parse first: a cache hit is served below without ever
        // allocating the owned QNAME `String`. Only a miss allocates one,
        // when the owned `DnsQuery` is built for the slow path.
        let Some(fast) = parse_dns_query_borrowed_bounded(wire, max_query_bytes) else {
            self.counters.dropped_malformed.incr();
            // An oversized UDP query (above the 1232-byte bound) still has a
            // readable header, so answer it with an immediate SERVFAIL
            // instead of a silent drop that stalls the stub for seconds.
            // The malformed counter above already counted it.
            if wire.len() > max_query_bytes
                && matches!(target, DnsReplySink::Udp { .. })
                && let Some(sf) = build_oversized_servfail_response(wire)
            {
                target.send(wire, &sf, PayloadPatch::default(), false, &self.counters);
            }
            return;
        };

        // Subscribe so a handover before task start still cancels the query.
        let mut net_gen_rx = self.net_gen.subscribe();
        let start_gen = *net_gen_rx.borrow();

        // Immediately answer tunneled `AAAA` (type 28) queries with an
        // empty `NOERROR` response: this client is IPv4-only, so IPv6
        // answers would only stall dual-stack apps on unreachable IPv6.
        if fast.qtype == 28 {
            if let Some(empty) = build_empty_noerror_response_bounded(wire, max_query_bytes) {
                target.send(wire, &empty, PayloadPatch::default(), false, &self.counters);
            }
            return;
        }

        // Fast path: synchronous cache hit (0 ms latency). The hit shares the
        // cached wire buffer and patches only the `tx_id` and the RR TTLs
        // (#168), so a stale answer never keeps its original lifetime.
        let cached = match self.cache.lock() {
            Ok(mut cache) => cache.get_hit_borrowed_cd(
                fast.qname(),
                fast.qtype,
                fast.qclass,
                fast.dnssec_ok,
                fast.checking_disabled,
                Instant::now(),
            ),
            Err(_) => {
                log_pool_poisoned("dns_cache");
                None
            }
        };
        if let Some(cached) = cached {
            self.counters.hits.incr();
            // Reply first: everything below is best-effort bookkeeping
            // that must not delay the already-cached answer. It reads
            // only `cached`, so running it after the send is semantically
            // identical.
            // On UDP (wires <= 1232 B), `fast.udp_limit` matches
            // `udp_dns_response_limit`; TCP ignores `fit_for_udp`.
            let fits_udp = cached.wire.len() <= fast.udp_limit;
            target.send(
                wire,
                &cached.wire,
                PayloadPatch {
                    tx_id: Some(fast.tx_id),
                    ttl_fields: &cached.ttl_fields,
                    elapsed_secs: cached.elapsed_secs,
                    zero_ttl: cached.is_stale,
                },
                !fits_udp,
                &self.counters,
            );
            if cached.is_stale {
                // Stale-while-revalidate: the caller already has the
                // answer (TTL patched to 0 above); refresh in the
                // background, coalesced to one leader per key.
                self.counters.stale_hits.incr();
            }
            // Refresh-ahead keeps hot domains fresh before expiry; stale
            // hits revalidate inside the serve-stale grace. Both share
            // the same singleflight coalescing (at most one leader per
            // key).
            if cached.is_stale || cached.refresh_ahead {
                self.maybe_spawn_background_refresh(wire, &fast, start_gen);
            }
            return;
        }

        // Cache miss: build the owned query once for the slow path (in-flight
        // coalescing, the spawned resolver, and the cache insert).
        let query = DnsQuery {
            tx_id: fast.tx_id,
            qname: fast.qname().to_owned(),
            qtype: fast.qtype,
            qclass: fast.qclass,
            dnssec_ok: fast.dnssec_ok,
            checking_disabled: fast.checking_disabled,
        };

        let wire_owned = wire.to_vec();
        let is_tcp = matches!(&target, DnsReplySink::Tcp(_));
        // Same single-scan cap the hit path uses; TCP replies are
        // length-prefixed, so they carry no UDP ceiling in the key.
        let udp_payload_limit = if is_tcp {
            0
        } else {
            u16::try_from(fast.udp_limit).unwrap_or(u16::MAX)
        };
        let in_flight_key = InFlightKey {
            qname: query.qname.clone(),
            qtype: query.qtype,
            qclass: query.qclass,
            dnssec_ok: query.dnssec_ok,
            checking_disabled: query.checking_disabled,
            is_tcp,
            udp_payload_limit,
            net_gen: start_gen,
        };
        // TCP-sized queries skip coalescing (existing carve-out). Otherwise
        // check the in-flight map BEFORE taking a leader permit, so an
        // identical burst coalesces onto one leader instead of burning a
        // leader permit per query; followers are bounded separately.
        let coalescible = wire.len() <= MAX_DNS_QUERY_BYTES;
        let mut follower_rx: Option<watch::Receiver<Option<CoalescedReply>>> = None;
        if coalescible {
            match self.in_flight.lock() {
                Ok(map) => follower_rx = map.get(&in_flight_key).cloned(),
                Err(_) => log_pool_poisoned("dns_in_flight"),
            }
        }
        // A background stale refresh runs under the transport-neutral key,
        // so a miss on the other transport joins it instead of dialing a
        // duplicate leader.
        if coalescible && follower_rx.is_none() {
            let neutral_key = transport_neutral_in_flight_key(&query, start_gen);
            match self.in_flight.lock() {
                Ok(map) => follower_rx = map.get(&neutral_key).cloned(),
                Err(_) => log_pool_poisoned("dns_in_flight"),
            }
        }
        let permit_result = if follower_rx.is_some() {
            Arc::clone(&self.inflight_followers).try_acquire_owned()
        } else {
            Arc::clone(&self.inflight).try_acquire_owned()
        };
        let Ok(mut permit) = permit_result else {
            self.counters.servfail_concurrency.incr();
            debug!(qname = %query.qname, "DNS concurrency limit reached; replying with SERVFAIL");
            if let Some(suppressed) = DNS_BUSY_LOG.allow() {
                warn!(
                    qtype = query.qtype,
                    inflight_limit = MAX_INFLIGHT_DNS_QUERIES,
                    stage = "concurrency_limit",
                    suppressed,
                    "DNS concurrency limit reached; replying with SERVFAIL"
                );
            }
            if let Some(sf) = build_servfail_response_bounded(wire, max_query_bytes) {
                target.send(wire, &sf, PayloadPatch::default(), false, &self.counters);
            }
            return;
        };
        self.counters.misses.incr();

        let mut leader_notify = None;
        let mut race_loser = false;
        if coalescible && follower_rx.is_none() {
            match self.in_flight.lock() {
                Ok(mut map) => {
                    // A leader may have registered since the peek above,
                    // under either the transport-specific key checked at
                    // the peek or the transport-neutral key a background
                    // refresh registered in between: check both before
                    // registering as a leader, or the foreground query
                    // dials a duplicate of the running refresh.
                    let neutral_rx = map
                        .get(&transport_neutral_in_flight_key(&query, start_gen))
                        .cloned();
                    if let Some(rx) = map.get(&in_flight_key).cloned().or(neutral_rx) {
                        follower_rx = Some(rx);
                        race_loser = true;
                    } else {
                        let (tx, rx) = watch::channel(None);
                        map.insert(in_flight_key.clone(), rx);
                        leader_notify = Some((
                            tx,
                            InFlightGuard {
                                map: Arc::clone(&self.in_flight),
                                key: Some(in_flight_key),
                            },
                        ));
                    }
                }
                Err(_) => log_pool_poisoned("dns_in_flight"),
            }
        }
        if race_loser {
            // This task took a leader permit at the peek but a leader
            // registered in between, so it is a follower: release the leader
            // permit and take a follower permit instead of holding a leader
            // slot until the leader answers (or the timeout expires).
            drop(permit);
            match Arc::clone(&self.inflight_followers).try_acquire_owned() {
                Ok(follower_permit) => permit = follower_permit,
                Err(_) => {
                    self.counters.servfail_concurrency.incr();
                    if let Some(suppressed) = DNS_BUSY_LOG.allow() {
                        warn!(
                            qtype = query.qtype,
                            inflight_limit = MAX_INFLIGHT_DNS_QUERIES,
                            stage = "concurrency_limit",
                            suppressed,
                            "DNS concurrency limit reached; replying with SERVFAIL"
                        );
                    }
                    if let Some(sf) = build_servfail_response_bounded(wire, max_query_bytes) {
                        target.send(wire, &sf, PayloadPatch::default(), false, &self.counters);
                    }
                    return;
                }
            }
        }
        if let Some(mut follower_rx) = follower_rx {
            let counters = Arc::clone(&self.counters);
            let cache = Arc::clone(&self.cache);
            tokio::spawn(async move {
                let _permit = permit;
                let outcome = tokio::select! {
                    biased;
                    _ = net_gen_rx.changed() => return,
                    outcome = wait_coalesced_reply(&mut follower_rx) => outcome,
                };
                if *net_gen_rx.borrow() != start_gen {
                    return;
                }
                match outcome {
                    Some(CoalescedReply::Answer(shared_wire)) => {
                        let fits_udp = shared_wire.len() <= fast.udp_limit;
                        target.send(
                            &wire_owned,
                            &shared_wire,
                            PayloadPatch {
                                tx_id: Some(query.tx_id),
                                ttl_fields: &[],
                                elapsed_secs: 0,
                                zero_ttl: false,
                            },
                            !fits_udp,
                            &counters,
                        );
                    }
                    Some(CoalescedReply::Servfail) | None => {
                        // Serve-stale-on-error: a follower that joined a
                        // failing leader still gets the stale answer when
                        // one is inside its grace.
                        if let Some(hit) = stale_fallback_hit(&cache, &query) {
                            counters.stale_hits.incr();
                            let fits_udp = hit.wire.len() <= fast.udp_limit;
                            target.send(
                                &wire_owned,
                                &hit.wire,
                                PayloadPatch {
                                    tx_id: Some(query.tx_id),
                                    ttl_fields: &hit.ttl_fields,
                                    elapsed_secs: hit.elapsed_secs,
                                    // Stale-fallback hits are past expiry by
                                    // construction; force every TTL to 0.
                                    zero_ttl: true,
                                },
                                !fits_udp,
                                &counters,
                            );
                        } else if let Some(sf) =
                            build_servfail_response_bounded(&wire_owned, max_query_bytes)
                        {
                            target.send(
                                &wire_owned,
                                &sf,
                                PayloadPatch::default(),
                                false,
                                &counters,
                            );
                        }
                    }
                }
            });
            return;
        }

        // Two `Arc` clones: no `String` or `BeamClientConfig` copies per miss.
        let client_cfg = Arc::clone(&self.client_config);
        let dns_cfg = Arc::clone(&self.dns_config);
        let doh_prefix = self.doh_prefix.clone();
        let tls_cfg = Arc::clone(&self.tls_config);
        let doh_pool = Arc::clone(&self.doh_pool);
        let reality_pool = self.reality_pool.clone();
        let dial_gate = self.dial_gate_handle();
        let v2_transport = self.v2_transport.clone();
        let cache = Arc::clone(&self.cache);
        let counters = Arc::clone(&self.counters);
        let stale_udp_limit = fast.udp_limit;
        let upstream_kind = dns_cfg.upstream.kind();
        let expected_tx_id = None;

        tokio::spawn(async move {
            let _permit = permit;
            let mut leader_notify = leader_notify;
            let result = tokio::select! {
                biased;
                // A network change cancels the in-flight query immediately.
                _ = net_gen_rx.changed() => return,
                res = resolve_tunneled_gated(
                    &client_cfg,
                    &dns_cfg.upstream,
                    &tls_cfg,
                    &doh_pool,
                    reality_pool.as_deref(),
                    dial_gate.as_ref(),
                    v2_transport.as_ref(),
                    &wire_owned,
                    dns_cfg.query_timeout,
                    doh_prefix.as_deref(),
                    None,
                ) => res,
            };
            // Never deliver or cache an answer that a handover has superseded.
            if *net_gen_rx.borrow() != start_gen {
                return;
            }

            let mut stale_fallback: Option<CacheHit> = None;
            let reply_wire = match result {
                Ok(mut resp) if resp.len() >= 12 && resp.len() <= MAX_DOH_RESPONSE_BYTES => {
                    let Some(maybe_ttl) = validated_response_ttl(&query, &resp, expected_tx_id)
                    else {
                        counters.servfail_mismatch.incr();
                        debug!(
                            qname = %query.qname,
                            "DNS response ID or question does not match the query; replying with SERVFAIL"
                        );
                        if let Some(suppressed) = DNS_UPSTREAM_LOG.allow() {
                            warn!(
                                qtype = query.qtype,
                                upstream_kind,
                                stage = "response_mismatch",
                                suppressed,
                                "DNS response rejected; replying with SERVFAIL"
                            );
                        }
                        if let Some((tx, mut guard)) = leader_notify.take() {
                            guard.remove_now();
                            let _ = tx.send(Some(CoalescedReply::Servfail));
                        }
                        if let Some(resp) =
                            build_servfail_response_bounded(&wire_owned, max_query_bytes)
                        {
                            target.send(
                                &wire_owned,
                                &resp,
                                PayloadPatch::default(),
                                false,
                                &counters,
                            );
                        }
                        return;
                    };
                    // Rewrite tx_id to match the client query (DoH keeps
                    // ID 0 on the wire).
                    let id = query.tx_id.to_be_bytes();
                    resp[0] = id[0];
                    resp[1] = id[1];
                    let shared_wire: Arc<[u8]> = Arc::from(resp.as_slice());
                    if let Some(ttl) = maybe_ttl {
                        match cache.lock() {
                            // Re-check inside the lock: a network change that
                            // cleared the cache first must not be undone by an
                            // insert that was waiting on this same lock.
                            Ok(mut guard) => {
                                if *net_gen_rx.borrow() == start_gen {
                                    guard.insert(
                                        &query,
                                        Arc::clone(&shared_wire),
                                        ttl,
                                        Instant::now(),
                                    );
                                }
                            }
                            Err(_) => log_pool_poisoned("dns_cache"),
                        }
                    }
                    if let Some((tx, mut guard)) = leader_notify.take() {
                        guard.remove_now();
                        let _ = tx.send(Some(CoalescedReply::Answer(shared_wire)));
                    }
                    Some(resp)
                }
                Ok(_) => {
                    // Serve-stale-on-error for an entry that expired while
                    // this leader was in flight (RFC 8767).
                    if let Some(hit) = stale_fallback_hit(&cache, &query) {
                        counters.stale_hits.incr();
                        debug!(
                            qname = %query.qname,
                            stage = "stale_on_error",
                            "upstream answer unusable; serving stale answer instead of SERVFAIL"
                        );
                        snooze_stale_entry(&cache, &query);
                        stale_fallback = Some(hit);
                        None
                    } else {
                        counters.servfail_upstream.incr();
                        build_servfail_response_bounded(&wire_owned, max_query_bytes)
                    }
                }
                Err(err) => {
                    // Serve-stale-on-error: timeout or transport failure
                    // while a stale entry is still inside its grace serves
                    // that entry (TTL patched to 0 at send) not SERVFAIL.
                    if let Some(hit) = stale_fallback_hit(&cache, &query) {
                        if err.kind() == io::ErrorKind::TimedOut {
                            counters.timeout.incr();
                        }
                        counters.stale_hits.incr();
                        debug!(
                            qname = %query.qname,
                            stage = "stale_on_error",
                            error = %err,
                            "DNS resolution failed; serving stale answer instead of SERVFAIL"
                        );
                        snooze_stale_entry(&cache, &query);
                        stale_fallback = Some(hit);
                        None
                    } else {
                        counters.servfail_upstream.incr();
                        let stage = if err.kind() == io::ErrorKind::TimedOut {
                            counters.timeout.incr();
                            "timeout"
                        } else {
                            upstream_kind
                        };
                        debug!(
                            qname = %query.qname,
                            stage,
                            error = %err,
                            kind = ?err.kind(),
                            "DNS resolution failed"
                        );
                        if let Some(suppressed) = DNS_UPSTREAM_LOG.allow() {
                            warn!(
                                qtype = query.qtype,
                                upstream_kind,
                                stage,
                                error = %err,
                                kind = ?err.kind(),
                                suppressed,
                                "DNS resolution failed; replying with SERVFAIL"
                            );
                        }
                        build_servfail_response_bounded(&wire_owned, max_query_bytes)
                    }
                }
            };

            if let Some((tx, mut guard)) = leader_notify.take() {
                guard.remove_now();
                let _ = tx.send(Some(CoalescedReply::Servfail));
            }
            if let Some(hit) = &stale_fallback {
                let fits_udp = hit.wire.len() <= stale_udp_limit;
                target.send(
                    &wire_owned,
                    &hit.wire,
                    PayloadPatch {
                        tx_id: Some(query.tx_id),
                        ttl_fields: &hit.ttl_fields,
                        elapsed_secs: hit.elapsed_secs,
                        // Stale-fallback hits are past expiry by
                        // construction; force every TTL to 0.
                        zero_ttl: true,
                    },
                    !fits_udp,
                    &counters,
                );
            } else if let Some(resp) = reply_wire {
                target.send(&wire_owned, &resp, PayloadPatch::default(), true, &counters);
            }
        });
    }
}

/// Pushes the entry's next background refresh out by the failure cooldown
/// after a failed foreground or background attempt, so repeated stale
/// hits during an outage retry at most once per cooldown.
fn snooze_stale_entry(cache: &Arc<Mutex<DnsCache>>, query: &DnsQuery) {
    match cache.lock() {
        Ok(mut locked) => locked.snooze_stale_refresh(
            &query.qname,
            query.qtype,
            query.qclass,
            query.dnssec_ok,
            query.checking_disabled,
            Instant::now(),
        ),
        Err(_) => log_pool_poisoned("dns_cache"),
    }
}

/// Stale entry available to serve after an upstream failure (RFC 8767
/// serve-stale-on-error), or `None` when no entry is inside its grace.
fn stale_fallback_hit(cache: &Arc<Mutex<DnsCache>>, query: &DnsQuery) -> Option<CacheHit> {
    match cache.lock() {
        Ok(mut locked) => locked.get_stale_hit_borrowed_cd(
            &query.qname,
            query.qtype,
            query.qclass,
            query.dnssec_ok,
            query.checking_disabled,
            Instant::now(),
        ),
        Err(_) => {
            log_pool_poisoned("dns_cache");
            None
        }
    }
}

/// Copies `wire` and applies `patch` to the copy, so a cache hit never mutates
/// the shared cached buffer.
fn patch_reply(wire: &[u8], patch: PayloadPatch<'_>) -> Vec<u8> {
    let mut out = wire.to_vec();
    if let Some(tx_id) = patch.tx_id
        && out.len() >= 2
    {
        out[0..2].copy_from_slice(&tx_id.to_be_bytes());
    }
    for &(offset, original) in patch.ttl_fields {
        let Ok(offset) = usize::try_from(offset) else {
            continue;
        };
        let Some(end) = offset.checked_add(4) else {
            continue;
        };
        let Some(slot) = out.get_mut(offset..end) else {
            continue;
        };
        // Stale replies zero every TTL; aging alone is not enough because
        // expiry tracks only the minimum answer TTL (see PayloadPatch).
        let remaining = if patch.zero_ttl {
            0
        } else {
            original.saturating_sub(patch.elapsed_secs)
        };
        slot.copy_from_slice(&remaining.to_be_bytes());
    }
    out
}

/// Builds and queues one synthesized UDP/53 reply, counting `tun_tx` drops.
///
/// `patch` rewrites the `tx_id` and the RR TTLs while the packet is assembled,
/// so a cache hit never clones its shared wire buffer. When `reply_pool` is
/// supplied, the packet is built into a recycled buffer and returned on drop.
fn send_udp_reply(
    tun_tx: &mpsc::Sender<Vec<u8>>,
    counters: &DnsCounters,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    patch: PayloadPatch<'_>,
    reply_pool: Option<&ReplyBufPool>,
) {
    let mut pkt = reply_pool.map(ReplyBufPool::take).unwrap_or_default();
    match build_ip_udp_packet_patched_into(
        &mut pkt,
        dst.ip(),
        dst.port(),
        src.ip(),
        src.port(),
        payload,
        patch,
    ) {
        Some(()) => match tun_tx.try_send(pkt) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(pkt))
            | Err(mpsc::error::TrySendError::Closed(pkt)) => {
                counters.tun_tx_dropped.incr();
                if let Some(pool) = reply_pool {
                    pool.put(pkt);
                }
            }
        },
        // A payload the packet builder cannot frame is dropped like a full
        // channel so the loss shows up in diagnostics instead of silently.
        None => {
            counters.tun_tx_dropped.incr();
            if let Some(pool) = reply_pool {
                pool.put(pkt);
            }
        }
    }
}

/// Writes one framed DNS-over-TCP reply under a bounded deadline.
async fn write_tcp_reply(stream: &mut TunTcpStream, reply: &[u8], deadline: Duration) -> bool {
    let Ok(len) = u16::try_from(reply.len()) else {
        return false;
    };
    timeout(deadline, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(reply).await?;
        stream.flush().await
    })
    .await
    .is_ok_and(|result| result.is_ok())
}
#[allow(clippy::too_many_arguments)]
async fn resolve_tunneled_gated(
    client_cfg: &BeamClientConfig,
    upstream: &DnsUpstream,
    tls_cfg: &Arc<ClientConfig>,
    doh_pool: &Arc<KeepAlivePool<DohTlsStream>>,
    reality_pool: Option<&RealityPool>,
    dial_gate: Option<&DialGateHandle>,
    v2_transport: Option<&V2Transport>,
    query: &[u8],
    query_timeout: Duration,
    doh_prefix: Option<&[u8]>,
    slot_wait: Option<Duration>,
) -> io::Result<Vec<u8>> {
    let DnsUpstream::Doh { host, port, path } = upstream;
    // DoH acquires a pool slot with its own bounded wait, then gets a
    // fresh `query_timeout` and absolute deadline for I/O
    // (`run_io_after_bounded_slot`).
    resolve_doh_over_beam(
        client_cfg,
        tls_cfg,
        doh_pool,
        reality_pool,
        dial_gate,
        v2_transport,
        host,
        *port,
        path,
        doh_prefix,
        query,
        slot_wait,
        query_timeout,
    )
    .await
}

/// Acquires one pool slot with a bounded wait, then runs `io` under a
/// fresh `query_timeout`.
///
/// The slot wait and the I/O timeout are separate budgets: `None` (a
/// foreground query) waits at most `query_timeout` for a slot, and an
/// explicit `slot_wait` (a background refresh) waits at most that long.
/// Once the slot is held, `io` gets the full `query_timeout` for its
/// network I/O, so a wave-2 query that queued behind a cold burst does
/// not expire SERVFAIL while still queued. Total time stays bounded by
/// the slot wait plus `query_timeout`; neither wait is unbounded. The
/// `io` future is not polled until the slot is held, so its timeout
/// starts fresh at acquisition.
async fn run_io_after_bounded_slot<S, Fut, T, F>(
    pool: &KeepAlivePool<S>,
    slot_wait: Option<Duration>,
    query_timeout: Duration,
    io: F,
) -> io::Result<T>
where
    F: FnOnce(tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let effective_slot_wait = slot_wait.unwrap_or(query_timeout);
    let _slot = pool.acquire_slot(Some(effective_slot_wait)).await?;
    let deadline = tokio::time::Instant::now() + query_timeout;
    timeout_at(deadline, io(deadline))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunneled DNS query timed out"))?
}

/// Trailing half of a DoH HTTP/1.1 request after the `Content-Length` value.
const DOH_REQUEST_SUFFIX: &[u8] = b"\r\nConnection: keep-alive\r\n\r\n";

/// Decimal digits that `Content-Length` can need at most (`u64::MAX` has 20).
const MAX_CONTENT_LENGTH_DIGITS: usize = 20;

/// Pre-formatted leading half of a DoH HTTP/1.1 request, up to (but not
/// including) the `Content-Length` value.
///
/// The bytes embed the secret DoH `path`, which is why this type has a manual
/// [`Debug`] impl: printing it, directly or through a containing struct, can
/// never leak the path.
#[derive(Clone)]
struct DohPrefix(Arc<[u8]>);

impl std::fmt::Debug for DohPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl std::ops::Deref for DohPrefix {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Builds the static leading half of a DoH HTTP/1.1 request, up to (but not
/// including) the `Content-Length` value. Pre-formatted once per interceptor
/// so a cache miss never re-allocates the header prefix.
///
/// The bytes embed the secret DoH `path`: never log them, and never expose
/// them via `Debug`/`Display` ([`DnsUpstream`] redacts the path everywhere).
fn build_doh_request_prefix(path: &str, host_header: &str) -> DohPrefix {
    let mut prefix = Vec::with_capacity(path.len() + host_header.len() + 128);
    prefix.extend_from_slice(b"POST ");
    prefix.extend_from_slice(path.as_bytes());
    prefix.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    prefix.extend_from_slice(host_header.as_bytes());
    prefix.extend_from_slice(
        b"\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: ",
    );
    DohPrefix(Arc::from(prefix))
}

/// Formats `len` as decimal ASCII into `buf` without allocating; returns the
/// used tail. `buf` must hold at least 20 bytes (`u64::MAX` is 20 digits), so
/// the indexing below can never run out of bounds for any `usize` value.
fn decimal_len_bytes(len: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut idx = buf.len();
    if len == 0 {
        idx -= 1;
        buf[idx] = b'0';
        return &buf[idx..];
    }
    let mut n = len;
    while n > 0 {
        idx -= 1;
        buf[idx] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[idx..]
}

/// Assembles one DoH HTTP/1.1 request into a single buffer so the caller can
/// send it with one write (one TLS record) instead of four.
fn build_doh_request(prefix: &[u8], query: &[u8]) -> Vec<u8> {
    let mut request = Vec::with_capacity(
        prefix.len() + DOH_REQUEST_SUFFIX.len() + MAX_CONTENT_LENGTH_DIGITS + query.len(),
    );
    request.extend_from_slice(prefix);
    let mut len_buf = [0u8; MAX_CONTENT_LENGTH_DIGITS];
    request.extend_from_slice(decimal_len_bytes(query.len(), &mut len_buf));
    request.extend_from_slice(DOH_REQUEST_SUFFIX);
    request.extend_from_slice(query);
    request
}

async fn send_doh_http_request<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    prefix: &[u8],
    query: &[u8],
) -> io::Result<(Vec<u8>, bool)> {
    let request = build_doh_request(prefix, query);
    stream.write_all(&request).await?;
    stream.flush().await?;
    read_doh_http_response_keepalive(stream).await
}

/// Budget for one pooled DoH attempt: at most a quarter of the query
/// timeout, so two pooled tries leave at least half for a fresh dial and
/// its response, and at most [`DOH_POOLED_ATTEMPT_TIMEOUT_CAP`].
fn pooled_doh_attempt_timeout(query_timeout: Duration) -> Duration {
    (query_timeout / 4).min(DOH_POOLED_ATTEMPT_TIMEOUT_CAP)
}

/// Sends one request on a pooled DoH stream under its own bounded timeout,
/// so a half-open keep-alive connection cannot consume the whole query budget.
async fn send_doh_pooled_http_request<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    prefix: &[u8],
    query: &[u8],
    attempt_timeout: Duration,
) -> io::Result<(Vec<u8>, bool)> {
    timeout(
        attempt_timeout,
        send_doh_http_request(stream, prefix, query),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "pooled DoH attempt timed out"))?
}

/// Dials a fresh tunneled stream and completes the TLS handshake for a DoH upstream.
///
/// In v2 mode the dial opens a Control-lane v2 TCP stream bounded by the
/// caller `deadline` and never uses the v1 client, REALITY pool, or v1 dial
/// gate. In v1 mode, when `dial_gate` is attached the whole dial (REALITY +
/// DoH TLS) is admitted through the shared outage gate first and holds the
/// probe permit until the TLS handshake settles. A fresh REALITY success
/// clears the outage; a pooled reuse only refreshes the success stamp; a
/// failure feeds the activity streak.
#[allow(clippy::too_many_arguments)]
async fn dial_doh_stream(
    client_cfg: &BeamClientConfig,
    tls_cfg: &Arc<ClientConfig>,
    reality_pool: Option<&RealityPool>,
    dial_gate: Option<&DialGateHandle>,
    v2_transport: Option<&V2Transport>,
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> io::Result<(DohTlsStream, u64)> {
    if let Some(transport) = v2_transport {
        return dial_doh_stream_v2(transport, tls_cfg, host, port, deadline).await;
    }
    let _probe_permit = match dial_gate {
        Some(handle) => handle.admit()?,
        None => None,
    };
    let started = Instant::now();
    let address = if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => Address::Ipv4(v4),
            IpAddr::V6(v6) => Address::Ipv6(v6),
        }
    } else {
        Address::Domain(host.to_owned())
    };
    let dest = NetLocation { address, port };
    let beam_result = match reality_pool {
        Some(pool) => connect_tcp_vision_pooled(client_cfg, dest, pool).await,
        None => dial_tcp(client_cfg, dest)
            .await
            .map(|stream| (stream, false)),
    };
    let (beam_stream, used_pool) = match beam_result {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(handle) = dial_gate {
                handle.record_failure(DialFailure::from_client_error(&err));
            }
            return Err(io::Error::other(err.to_string()));
        }
    };

    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH TLS server name"))?;
    let connector = TlsConnector::from(Arc::clone(tls_cfg));
    match connector.connect(server_name, beam_stream).await {
        Ok(tls) => {
            if let Some(handle) = dial_gate {
                if used_pool {
                    handle.record_pooled_success();
                } else {
                    handle.record_fresh_success(started);
                }
            }
            Ok((Box::new(tls), 0))
        }
        Err(err) => {
            if let Some(handle) = dial_gate {
                handle.record_failure(DialFailure::from_io_error(&err, DialFailureStage::Upstream));
            }
            Err(err)
        }
    }
}

/// Maps a DoH upstream host/port to a v2 target, rejecting IPv6 literals.
/// Error messages never echo the host.
fn doh_v2_target(host: &str, port: u16) -> io::Result<TargetAddr> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok(TargetAddr::Ipv4(ip, port)),
        Ok(IpAddr::V6(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "beam v2 DoH upstream does not support IPv6 targets",
        )),
        Err(_) => Ok(TargetAddr::Domain(host.to_owned(), port)),
    }
}

/// Maps a v2 Control-lane dial failure to an `io::Error`, preserving timeout
/// and underlying I/O kinds so DoH callers count and label them correctly.
/// Messages come from the redacted v2 error types and never include link or
/// key material.
fn map_v2_doh_dial_error(err: V2MuxError) -> io::Error {
    let kind = match &err {
        V2MuxError::Timeout | V2MuxError::Client(V2ClientError::Timeout) => io::ErrorKind::TimedOut,
        V2MuxError::Client(V2ClientError::Io(source)) => source.kind(),
        V2MuxError::Client(V2ClientError::Frame(FrameError::Io(source))) => source.kind(),
        V2MuxError::Closed => io::ErrorKind::NotConnected,
        V2MuxError::LimitReached | V2MuxError::QueueFull => io::ErrorKind::WouldBlock,
        V2MuxError::InvalidTarget => io::ErrorKind::InvalidInput,
        V2MuxError::Ipv6Unsupported => io::ErrorKind::Unsupported,
        V2MuxError::PayloadTooLarge => io::ErrorKind::InvalidData,
        V2MuxError::Client(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, err.to_string())
}

/// Opens a Control-lane v2 TCP stream to the DoH target and completes TLS
/// over it. Hostnames travel as v2 domain targets so the server resolves them.
async fn dial_doh_stream_v2(
    transport: &V2Transport,
    tls_cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> io::Result<(DohTlsStream, u64)> {
    let target = doh_v2_target(host, port)?;
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DoH TLS server name"))?;
    let (stream, mux_generation) = transport
        .open_control_tcp_target_with_generation_budgeted(target, deadline)
        .await
        .map_err(map_v2_doh_dial_error)?;
    let connector = TlsConnector::from(Arc::clone(tls_cfg));
    connector
        .connect(server_name, stream)
        .await
        .map(|tls| (Box::new(tls) as DohTlsStream, mux_generation))
        .map_err(|err| io::Error::other(format!("beam v2 DoH TLS handshake failed: {err}")))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_doh_over_beam(
    client_cfg: &BeamClientConfig,
    tls_cfg: &Arc<ClientConfig>,
    doh_pool: &Arc<KeepAlivePool<DohTlsStream>>,
    reality_pool: Option<&RealityPool>,
    dial_gate: Option<&DialGateHandle>,
    v2_transport: Option<&V2Transport>,
    host: &str,
    port: u16,
    path: &str,
    prefix: Option<&[u8]>,
    query: &[u8],
    slot_wait: Option<Duration>,
    query_timeout: Duration,
) -> io::Result<Vec<u8>> {
    // Fast path: reuse the interceptor-wide pre-formatted header prefix, so a
    // cache miss performs zero header allocations. The fallback rebuilds the
    // prefix only when none was supplied (e.g. direct unit-test use).
    let owned_prefix: DohPrefix;
    let prefix: &[u8] = match prefix {
        Some(cached) => cached,
        None => {
            owned_prefix = build_doh_request_prefix(path, &format_http_host_header(host, port));
            &owned_prefix
        }
    };

    // Bounded slot held across `take -> (dial if empty) -> request I/O ->
    // put`: at most `pool_max_concurrent` concurrent REALITY+TLS handshakes,
    // up to that many queries run I/O in parallel, and `put()` happens
    // before the permit is released so waiters reuse warm connections.
    // The slot wait is bounded separately; I/O gets a fresh timeout and
    // absolute deadline so v2 connects count a deadline expiry as a failure.
    run_io_after_bounded_slot(doh_pool, slot_wait, query_timeout, |deadline| {
        resolve_doh_with_slot(
            client_cfg,
            tls_cfg,
            doh_pool,
            reality_pool,
            dial_gate,
            v2_transport,
            host,
            port,
            prefix,
            query,
            query_timeout,
            deadline,
        )
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_doh_with_slot(
    client_cfg: &BeamClientConfig,
    tls_cfg: &Arc<ClientConfig>,
    doh_pool: &Arc<KeepAlivePool<DohTlsStream>>,
    reality_pool: Option<&RealityPool>,
    dial_gate: Option<&DialGateHandle>,
    v2_transport: Option<&V2Transport>,
    host: &str,
    port: u16,
    prefix: &[u8],
    query: &[u8],
    query_timeout: Duration,
    deadline: tokio::time::Instant,
) -> io::Result<Vec<u8>> {
    let (pooled, pooled_gen) = doh_pool.take(Instant::now());
    let (mut tls, dial_gen, dial_mux_gen, from_pool) = match pooled {
        Some(tls) => (tls, pooled_gen, 0, true),
        None => {
            let fresh_clear_gen = doh_pool.clear_generation();
            let (tls, fresh_mux_gen) = dial_doh_stream(
                client_cfg,
                tls_cfg,
                reality_pool,
                dial_gate,
                v2_transport,
                host,
                port,
                deadline,
            )
            .await?;
            (tls, fresh_clear_gen, fresh_mux_gen, false)
        }
    };
    let pooled_attempt_timeout = pooled_doh_attempt_timeout(query_timeout);
    let first_result = if from_pool {
        send_doh_pooled_http_request(&mut tls, prefix, query, pooled_attempt_timeout).await
    } else {
        send_doh_http_request(&mut tls, prefix, query).await
    };
    match first_result {
        Ok((body, reusable)) => {
            if reusable {
                if from_pool {
                    doh_pool.put(tls, dial_gen, Instant::now());
                } else {
                    doh_pool.put_fresh(tls, dial_gen, dial_mux_gen, Instant::now());
                }
            }
            Ok(body)
        }
        Err(err) if from_pool => {
            debug!(error = %err, "pooled DoH connection stale; taking once more before fresh dial");
            // Stale-pool retry: take once more so a warm connection
            // returned concurrently is reused instead of dialing.
            let (pooled2, gen2) = doh_pool.take(Instant::now());
            if let Some(mut retry) = pooled2 {
                match send_doh_pooled_http_request(
                    &mut retry,
                    prefix,
                    query,
                    pooled_attempt_timeout,
                )
                .await
                {
                    Ok((body, reusable)) => {
                        if reusable {
                            doh_pool.put(retry, gen2, Instant::now());
                        }
                        return Ok(body);
                    }
                    Err(retry_err) => {
                        debug!(error = %retry_err, "retry pooled DoH connection stale; dialing fresh");
                    }
                }
            }
            let fresh_clear_gen = doh_pool.clear_generation();
            let (mut fresh, fresh_mux_gen) = dial_doh_stream(
                client_cfg,
                tls_cfg,
                reality_pool,
                dial_gate,
                v2_transport,
                host,
                port,
                deadline,
            )
            .await?;
            let (body, reusable) = send_doh_http_request(&mut fresh, prefix, query).await?;
            if reusable {
                doh_pool.put_fresh(fresh, fresh_clear_gen, fresh_mux_gen, Instant::now());
            }
            Ok(body)
        }
        Err(err) => Err(err),
    }
}

/// Formats an RFC 9110 §7.2 `Host` header value, bracketing IPv6 literals.
pub fn format_http_host_header(host: &str, port: u16) -> String {
    let needs_brackets = host.contains(':') && !host.starts_with('[');
    match (needs_brackets, port == 443) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_owned(),
        (false, false) => format!("{host}:{port}"),
    }
}

/// Parses an HTTP/1.1 DoH response from `stream` (supporting incremental
/// `Transfer-Encoding: chunked`, strict `Content-Length`, or bounded EOF).
pub async fn read_doh_http_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<Vec<u8>> {
    read_doh_http_response_keepalive(stream)
        .await
        .map(|(body, _)| body)
}

async fn read_doh_http_response_keepalive<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before DoH HTTP response headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_crlf_crlf(&buf) {
            break idx;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH HTTP headers exceeded bound",
            ));
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 DoH HTTP headers"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let is_http_11 = status_line.starts_with("HTTP/1.1");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(io::Error::other(format!(
            "DoH HTTP status {status_code} != 200"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = !is_http_11;
    let mut content_type_valid = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid DoH Content-Length",
                    ));
                }
                let parsed = val.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid DoH Content-Length")
                })?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting DoH Content-Length headers",
                    ));
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("content-type") {
                let media_type = val.split(';').next().unwrap_or("").trim();
                if !media_type.eq_ignore_ascii_case("application/dns-message") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected DoH Content-Type: {media_type}"),
                    ));
                }
                content_type_valid = true;
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            } else if key.eq_ignore_ascii_case("connection")
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            {
                conn_close = true;
            }
        }
    }
    if !content_type_valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing DoH Content-Type header",
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();

    // RFC 9112 §6.3: Transfer-Encoding takes precedence over Content-Length.
    if chunked {
        loop {
            match try_decode_chunked_body_with_len(&body)? {
                Some((decoded, consumed)) => {
                    // Only reuse if no unexpected pipelined bytes remain.
                    let reusable = !conn_close && consumed == body.len();
                    return Ok((decoded, reusable));
                }
                None => {
                    if body.len() > MAX_DOH_RESPONSE_BYTES + 512 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunked DoH stream exceeded bound",
                        ));
                    }
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before terminal chunk in DoH body",
                        ));
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }

    if let Some(len) = content_length {
        if !(12..=MAX_DOH_RESPONSE_BYTES).contains(&len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DoH Content-Length out of bounds",
            ));
        }
        let mut extra_bytes = body.len() > len;
        while body.len() < len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading DoH body",
                ));
            }
            if body.len() + n > len {
                extra_bytes = true;
            }
            let take = n.min(len - body.len());
            body.extend_from_slice(&tmp[..take]);
        }
        body.truncate(len);
        return Ok((body, !conn_close && !extra_bytes));
    }

    // Read until EOF (bounded) for close-delimited responses without Content-Length.
    while body.len() <= MAX_DOH_RESPONSE_BYTES {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }

    if body.len() <= MAX_DOH_RESPONSE_BYTES {
        Ok((body, false))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DoH response body exceeded bound",
        ))
    }
}

fn find_crlf_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Incrementally decodes an HTTP/1.1 chunked body.
/// Returns `Ok(Some(body))` once the terminal `0\r\n` chunk and trailing CRLF
/// have arrived, `Ok(None)` when more bytes are needed, or `Err` on malformed data.
pub fn try_decode_chunked_body(raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
    Ok(try_decode_chunked_body_with_len(raw)?.map(|(body, _consumed)| body))
}

fn try_decode_chunked_body_with_len(raw: &[u8]) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size UTF-8"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size hex"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            // Require terminating CRLF (or trailers ending in \r\n\r\n).
            if raw[pos..].starts_with(b"\r\n") {
                return Ok(Some((out, pos + 2)));
            }
            if let Some(end) = find_crlf_crlf(&raw[pos..]) {
                return Ok(Some((out, pos + end + 4)));
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked DoH body exceeded bound",
            ));
        }
        let Some(data_end) = pos.checked_add(chunk_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            ));
        };
        let Some(after_crlf) = data_end.checked_add(2) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length overflow",
            ));
        };
        if after_crlf > raw.len() {
            return Ok(None);
        }
        if &raw[data_end..after_crlf] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = after_crlf;
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pool_concurrency_tests {
    use super::*;

    fn mobile_pool() -> KeepAlivePool<()> {
        let cfg = DnsConfig::mobile(DnsUpstream::Doh {
            host: "1.1.1.1".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        });
        // Mirrors how `DnsInterceptor::new` wires the pool from the config.
        KeepAlivePool::new(
            "concurrency_test_pool",
            cfg.pool_max_size,
            cfg.pool_max_concurrent,
            cfg.pool_idle_ttl,
        )
    }

    #[test]
    fn mobile_dns_pool_runs_eight_concurrent_queries_but_keeps_two_idle() {
        let pool = mobile_pool();
        assert_eq!(
            pool.available_permits(),
            MOBILE_DNS_POOL_CONCURRENT,
            "mobile raises concurrency above the old shared 4 without raising idle"
        );
        assert_eq!(pool.max_idle, MOBILE_DNS_POOL_SIZE);

        let now = Instant::now();
        let generation = pool.generation();
        for _ in 0..MOBILE_DNS_POOL_CONCURRENT {
            pool.put((), generation, now);
        }
        assert_eq!(
            pool.len(),
            MOBILE_DNS_POOL_SIZE,
            "only the low-RAM idle budget may stay parked on mobile"
        );
    }

    #[tokio::test]
    async fn queued_query_gets_fresh_io_timeout_after_slot_frees() {
        // Regression: the slot wait and the I/O timeout are separate
        // budgets. A wave-2 query queued behind a held slot still gets
        // its full `query_timeout` for I/O once the slot frees, instead
        // of expiring SERVFAIL while queued. The slot wait itself stays
        // bounded (`None` waits at most `query_timeout`).
        let pool = Arc::new(KeepAlivePool::<()>::new(
            "slot_io_timeout_test",
            1,
            1,
            Duration::from_secs(30),
        ));
        let query_timeout = Duration::from_millis(400);
        let held = pool.slots.acquire().await.expect("only slot");
        let queued_pool = Arc::clone(&pool);
        let started = Instant::now();
        let queued = tokio::spawn(async move {
            run_io_after_bounded_slot(&queued_pool, None, query_timeout, |_deadline| async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok::<(), io::Error>(())
            })
            .await
        });
        // Free the slot after 250 ms: inside the slot-wait budget, but
        // queue (250 ms) + I/O (300 ms) exceeds one shared 400 ms budget.
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(held);
        timeout(Duration::from_secs(5), queued)
            .await
            .expect("queued query must stay bounded")
            .expect("queued task")
            .expect("queued I/O gets a fresh query_timeout after the slot");
        assert!(
            started.elapsed() > query_timeout,
            "slot wait plus I/O proves separate budgets: {:?}",
            started.elapsed()
        );

        // Bounded wait: a slot that never frees expires, never hangs.
        let held = pool.slots.acquire().await.expect("only slot again");
        let err = timeout(
            Duration::from_secs(2),
            run_io_after_bounded_slot(&pool, None, Duration::from_millis(50), |_deadline| async {
                Ok::<(), io::Error>(())
            }),
        )
        .await
        .expect("slot wait must return")
        .expect_err("slot wait must expire while the only slot is held");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(held);
    }
}

#[cfg(test)]
mod dial_gate_tests {
    use super::*;
    use crate::engine::DialFailureKind;

    fn refused_failure() -> DialFailure {
        DialFailure {
            stage: DialFailureStage::TcpConnect,
            kind: DialFailureKind::Refused,
        }
    }

    fn dummy_client_cfg() -> BeamClientConfig {
        let dummy_reality = beam_core::reality::RealityClientConfig::new(
            [1u8; 32],
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        // Loopback port 1 refuses fast on Unix; Windows retries the refused
        // SYN for ~2 s, so bound the dial below the 1 s outage-probe cooldown
        // to keep the gated-fast-fail assertion deterministic.
        let mut config = BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            dummy_reality,
            [2u8; 16],
        );
        config.handshake_timeout = Duration::from_millis(100);
        config
    }

    fn doh_upstream() -> DnsUpstream {
        DnsUpstream::Doh {
            host: "dns.example".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        }
    }

    fn gated_interceptor(
        gate: Arc<DialGate>,
        activity: Arc<TunnelActivity>,
    ) -> (DnsInterceptor, Arc<BeamClientConfig>) {
        let client_cfg = dummy_client_cfg();
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let interceptor =
            DnsInterceptor::new(client_cfg.clone(), DnsConfig::new(doh_upstream()), tun_tx)
                .with_dial_gate(gate, Some(activity));
        (interceptor, Arc::new(client_cfg))
    }

    #[tokio::test]
    async fn tunneled_dns_dials_fast_fail_during_outage_cooldown_without_dialing() {
        let activity = Arc::new(TunnelActivity::new());
        for _ in 0..crate::engine::OUTAGE_BACKOFF_STREAK {
            activity.record_dial_failure(refused_failure());
        }
        let gate = Arc::new(DialGate::new(2, Instant::now()));
        let (interceptor, client_cfg) = gated_interceptor(Arc::clone(&gate), Arc::clone(&activity));
        let handle = interceptor.dial_gate_handle().expect("gate attached");

        // The first dial is the single outage probe: it really dials, the
        // refused loopback port fails it, and the failure is recorded.
        let probe_err = timeout(
            Duration::from_secs(5),
            dial_doh_stream(
                &client_cfg,
                &interceptor.tls_config,
                None,
                Some(&handle),
                None,
                "dns.example",
                443,
                tokio::time::Instant::now() + Duration::from_secs(4),
            ),
        )
        .await
        .expect("probe dial is bounded")
        .map(|_| ())
        .expect_err("probe to a refused loopback port fails");
        assert!(
            !probe_err.to_string().contains("outage backoff"),
            "probe must dial, not gate-reject: {probe_err}"
        );
        assert_eq!(
            activity.dial_failure_count(),
            crate::engine::OUTAGE_BACKOFF_STREAK + 1,
            "probe failure recorded"
        );

        // Cooldown: fresh tunneled dials fast-fail at once, without
        // dialing and without recording a new failure.
        let failures_before = activity.dial_failure_count();
        let started = Instant::now();
        let doh_err = timeout(
            Duration::from_secs(2),
            dial_doh_stream(
                &client_cfg,
                &interceptor.tls_config,
                None,
                Some(&handle),
                None,
                "dns.example",
                443,
                tokio::time::Instant::now() + Duration::from_secs(4),
            ),
        )
        .await
        .expect("gated DoH dial is bounded")
        .map(|_| ())
        .expect_err("gated DoH dial fails fast");
        assert_gate_error(&doh_err);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "gate rejection is immediate, took {:?}",
            started.elapsed()
        );
        assert_eq!(
            activity.dial_failure_count(),
            failures_before,
            "rejected dials must not dial or record failures"
        );

        // Recovery: a fresh success clears the gate and the streak, so
        // the next dial proceeds (and its refused failure is recorded).
        handle.record_fresh_success(Instant::now());
        assert_eq!(activity.consecutive_failure_count(), 0);
        let after_err = timeout(
            Duration::from_secs(5),
            dial_doh_stream(
                &client_cfg,
                &interceptor.tls_config,
                None,
                Some(&handle),
                None,
                "dns.example",
                443,
                tokio::time::Instant::now() + Duration::from_secs(4),
            ),
        )
        .await
        .expect("recovered dial is bounded")
        .map(|_| ())
        .expect_err("recovered dial reaches the refused port");
        assert!(
            !after_err.to_string().contains("outage backoff"),
            "recovered dial must dial, not gate-reject: {after_err}"
        );
        assert_eq!(activity.consecutive_failure_count(), 1);
    }

    fn assert_gate_error(err: &io::Error) {
        assert!(
            err.to_string().contains("outage backoff"),
            "expected outage gate rejection, got: {err}"
        );
    }

    #[tokio::test]
    async fn tunneled_dns_dials_proceed_when_healthy_or_ungated() {
        let activity = Arc::new(TunnelActivity::new());
        let gate = Arc::new(DialGate::new(2, Instant::now()));
        let (interceptor, client_cfg) = gated_interceptor(Arc::clone(&gate), Arc::clone(&activity));
        let handle = interceptor.dial_gate_handle().expect("gate attached");

        // Healthy streak: repeated fresh dials all reach the dial path.
        for _ in 0..2 {
            let err = timeout(
                Duration::from_secs(5),
                dial_doh_stream(
                    &client_cfg,
                    &interceptor.tls_config,
                    None,
                    Some(&handle),
                    None,
                    "dns.example",
                    443,
                    tokio::time::Instant::now() + Duration::from_secs(4),
                ),
            )
            .await
            .expect("healthy dial is bounded")
            .map(|_| ())
            .expect_err("healthy dial reaches the refused port");
            assert!(
                !err.to_string().contains("outage backoff"),
                "healthy dial must not gate-reject: {err}"
            );
        }
        assert_eq!(activity.dial_failure_count(), 2);

        // Standalone interceptor (no gate attached): unchanged behavior.
        let client_cfg = dummy_client_cfg();
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        let plain = DnsInterceptor::new(client_cfg.clone(), DnsConfig::new(doh_upstream()), tun_tx);
        assert!(plain.dial_gate_handle().is_none());
        let err = timeout(
            Duration::from_secs(5),
            dial_doh_stream(
                &client_cfg,
                &plain.tls_config,
                None,
                plain.dial_gate_handle().as_ref(),
                None,
                "dns.example",
                443,
                tokio::time::Instant::now() + Duration::from_secs(4),
            ),
        )
        .await
        .expect("ungated dial is bounded")
        .map(|_| ())
        .expect_err("ungated dial reaches the refused port");
        assert!(!err.to_string().contains("outage backoff"));
    }
}
