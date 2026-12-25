//! End-to-end loopback responsiveness tests for the `beam-core` server.
//!
//! These tests exercise real `beam_core::client` -> `beam_core::tls::server`
//! paths over loopback without root, TUN, or external network access. Run with
//! `-- --nocapture` to print the per-scenario latency summary (min/p50/p95/max).

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use beam_core::address::{Address, NetLocation};
use beam_core::client::{BeamClientConfig, XudpClient, XudpClientConfig, dial_tcp};
use beam_core::metrics::Metrics;
use beam_core::reality::RealityClientConfig;
use beam_core::tls::server::{TlsServerConfig, handle_connection};
use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SERVER_SECRET: [u8; 32] = [0x42; 32];
const USER_ID: [u8; 16] = [0xbb; 16];
const SHORT_ID_HEX: &str = "0123456789abcdef";
const COVER_SNI: &str = "whatsapp.net";
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

fn server_public_key() -> [u8; 32] {
    let key = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &SERVER_SECRET,
    )
    .expect("test server key");
    key.compute_public_key()
        .expect("test server public")
        .as_ref()
        .try_into()
        .expect("32-byte public key")
}

fn client_config(server_addr: SocketAddr) -> BeamClientConfig {
    let reality = RealityClientConfig::new(server_public_key(), SHORT_ID_HEX, COVER_SNI)
        .expect("reality client config");
    BeamClientConfig::new(server_addr, reality, USER_ID)
}

struct LatencySummary {
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    max_ms: f64,
}

fn summarize(samples: &[Duration]) -> LatencySummary {
    assert!(!samples.is_empty(), "need at least one latency sample");
    let mut sorted: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = |pct: usize| -> usize { ((sorted.len() - 1) * pct).div_ceil(100) };
    LatencySummary {
        min_ms: sorted[0],
        p50_ms: sorted[idx(50)],
        p95_ms: sorted[idx(95)],
        max_ms: sorted[sorted.len() - 1],
    }
}

fn report(label: &str, samples: &[Duration]) -> LatencySummary {
    let summary = summarize(samples);
    eprintln!(
        "[responsiveness] {label:<38} n={:<3} min={:6.2}ms  p50={:6.2}ms  p95={:6.2}ms  max={:6.2}ms",
        samples.len(),
        summary.min_ms,
        summary.p50_ms,
        summary.p95_ms,
        summary.max_ms,
    );
    summary
}

/// Spawns a looping `beam-core` accept loop matching `crates/beam/src/main.rs`
/// (`TCP_NODELAY` on accepted sockets). Stops cleanly when dropped.
struct TestServer {
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    _cover: TcpListener,
    accept_task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        Self::start_with_splice_permits(None).await
    }

    async fn start_with_splice_permits(splice_permits: Option<Arc<Semaphore>>) -> Self {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam");
        let addr = listener.local_addr().expect("beam addr");
        let mut cfg = TlsServerConfig::new(
            SERVER_SECRET,
            vec![SHORT_ID_HEX.to_string()],
            vec![COVER_SNI.to_string()],
            [0, 0, 0],
            [255, 255, 255],
            Some(Duration::from_secs(300)),
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: cover_port,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            USER_ID,
        )
        .expect("server config")
        .with_allow_private_egress(true);
        if let Some(permits) = splice_permits {
            cfg = cfg.with_splice_limiter(permits);
        }
        let metrics = cfg.metrics();
        let cfg = Arc::new(cfg);

        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let cfg = Arc::clone(&cfg);
                tokio::spawn(async move {
                    let _ = handle_connection(sock, cfg).await;
                });
            }
        });

        Self {
            addr,
            metrics,
            _cover: cover,
            accept_task,
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Spawns a looping TCP echo server on loopback.
async fn start_tcp_echo_target() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo target");
    let port = listener.local_addr().expect("echo addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, task)
}

#[derive(Debug)]
struct AcceptAnyInnerCert;

impl ServerCertVerifier for AcceptAnyInnerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn make_inner_tls_pair() -> (TlsAcceptor, TlsConnector) {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519");
    let params = rcgen::CertificateParams::new(vec!["inner.example".to_string()]).expect("params");
    let cert = params.self_signed(&key_pair).expect("self signed");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls 1.3")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("inner server cert");

    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls 1.3")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyInnerCert))
    .with_no_client_auth();

    (
        TlsAcceptor::from(Arc::new(server_cfg)),
        TlsConnector::from(Arc::new(client_cfg)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_tcp_ttfb_plain_and_vision() {
    timeout(TEST_TIMEOUT, async {
        let server = TestServer::start().await;
        let (echo_port, echo_task) = start_tcp_echo_target().await;
        let client_cfg = client_config(server.addr);

        // 1. Plain TCP cold TTFB (20 connections).
        let mut plain_samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let start = Instant::now();
            let mut stream = dial_tcp(
                &client_cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: echo_port,
                },
            )
            .await
            .expect("plain dial_tcp");
            stream.write_all(b"p").await.expect("write ping");
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await.expect("read pong");
            assert_eq!(&byte, b"p");
            plain_samples.push(start.elapsed());
            let _ = stream.shutdown().await;
        }
        report("cold_tcp_ttfb_plain", &plain_samples);

        // 2. Vision TLS-in-TLS cold TTFB (10 connections).
        let (inner_acceptor, inner_connector) = make_inner_tls_pair();
        let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind inner tls target");
        let tls_port = tls_listener.local_addr().expect("inner tls addr").port();
        let tls_target = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = tls_listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let acceptor = inner_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        let _ = tls.write_all(&buf[..n]).await;
                        let _ = tls.flush().await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });

        let mut vision_samples = Vec::with_capacity(10);
        let sni = ServerName::try_from("inner.example").expect("inner sni");
        for _ in 0..10 {
            let start = Instant::now();
            let stream = dial_tcp(
                &client_cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: tls_port,
                },
            )
            .await
            .expect("vision dial_tcp");
            let mut inner = inner_connector
                .connect(sni.clone(), stream)
                .await
                .expect("inner tls connect");
            inner.write_all(b"v").await.expect("inner write");
            inner.flush().await.expect("inner flush");
            let mut byte = [0u8; 1];
            inner.read_exact(&mut byte).await.expect("inner read");
            assert_eq!(&byte, b"v");
            vision_samples.push(start.elapsed());
            let _ = inner.shutdown().await;
        }
        report("cold_tcp_ttfb_vision_tls13", &vision_samples);

        tls_target.abort();
        echo_task.abort();
    })
    .await
    .expect("cold_tcp_ttfb_plain_and_vision timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_domain_burst_responsiveness() {
    timeout(TEST_TIMEOUT, async {
        let server = TestServer::start().await;
        let (echo_port, echo_task) = start_tcp_echo_target().await;
        let client_cfg = Arc::new(client_config(server.addr));

        const BURST: usize = 24;
        let burst_start = Instant::now();
        let mut handles = Vec::with_capacity(BURST);
        for idx in 0..BURST {
            let cfg = Arc::clone(&client_cfg);
            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let mut stream = dial_tcp(
                    &cfg,
                    NetLocation {
                        address: Address::Domain("localhost".to_string()),
                        port: echo_port,
                    },
                )
                .await
                .expect("domain burst dial_tcp");
                let token = [idx as u8; 16];
                stream.write_all(&token).await.expect("burst write");
                let mut echoed = [0u8; 16];
                stream.read_exact(&mut echoed).await.expect("burst read");
                assert_eq!(echoed, token);
                let elapsed = start.elapsed();
                let _ = stream.shutdown().await;
                elapsed
            }));
        }

        let mut samples = Vec::with_capacity(BURST);
        for handle in handles {
            samples.push(handle.await.expect("burst worker join"));
        }
        let total_wall = burst_start.elapsed();
        report("parallel_domain_burst_24x_localhost", &samples);
        eprintln!(
            "[responsiveness] parallel_domain_burst_24x_wall         total={:6.2}ms",
            total_wall.as_secs_f64() * 1000.0
        );

        echo_task.abort();
    })
    .await
    .expect("parallel_domain_burst_responsiveness timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_latency_under_heavy_download() {
    timeout(TEST_TIMEOUT, async {
        let server = TestServer::start().await;
        let (echo_port, echo_task) = start_tcp_echo_target().await;
        let client_cfg = Arc::new(client_config(server.addr));

        // 1. Idle baseline: 20 interactive 64-byte ping/pongs on one open stream.
        let mut probe = dial_tcp(
            &client_cfg,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            },
        )
        .await
        .expect("probe dial_tcp");

        let ping = [0x5au8; 64];
        let mut pong = [0u8; 64];
        let mut idle_samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let start = Instant::now();
            probe.write_all(&ping).await.expect("idle write");
            probe.read_exact(&mut pong).await.expect("idle read");
            assert_eq!(pong, ping);
            idle_samples.push(start.elapsed());
        }
        report("interactive_rtt_64b_idle_baseline", &idle_samples);

        // 2. Start a bulk download target that streams continuously until the
        // interactive probes finish, guaranteeing true overlap under load.
        const BULK_STREAMS: usize = 4;
        let stop_bulk = Arc::new(AtomicBool::new(false));
        let bulk_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind bulk target");
        let bulk_port = bulk_listener.local_addr().expect("bulk addr").port();
        let target_stop = Arc::clone(&stop_bulk);
        let bulk_target = tokio::spawn(async move {
            let chunk = vec![0x33u8; 64 * 1024];
            loop {
                let Ok((mut sock, _)) = bulk_listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let chunk = chunk.clone();
                let stop = Arc::clone(&target_stop);
                tokio::spawn(async move {
                    while !stop.load(Ordering::Relaxed) {
                        if sock.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let bulk_started = Arc::new(Notify::new());
        let bulk_wall_start = Instant::now();
        let mut bulk_handles = Vec::with_capacity(BULK_STREAMS);
        for i in 0..BULK_STREAMS {
            let cfg = Arc::clone(&client_cfg);
            let started = Arc::clone(&bulk_started);
            let stop = Arc::clone(&stop_bulk);
            bulk_handles.push(tokio::spawn(async move {
                let mut stream = dial_tcp(
                    &cfg,
                    NetLocation {
                        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                        port: bulk_port,
                    },
                )
                .await
                .expect("bulk dial_tcp");
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                let mut signaled = false;
                loop {
                    let n = stream.read(&mut buf).await.expect("bulk read");
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if !signaled && i == 0 {
                        started.notify_one();
                        signaled = true;
                    }
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
                total
            }));
        }

        // Wait until bulk traffic is actively flowing, then run 30 interactive probes.
        bulk_started.notified().await;
        let mut loaded_samples = Vec::with_capacity(30);
        for _ in 0..30 {
            let start = Instant::now();
            probe.write_all(&ping).await.expect("loaded write");
            probe.read_exact(&mut pong).await.expect("loaded read");
            assert_eq!(pong, ping);
            loaded_samples.push(start.elapsed());
        }

        // Stop bulk streams only after all 30 interactive probes completed.
        stop_bulk.store(true, Ordering::Relaxed);
        let mut total_bytes = 0usize;
        for handle in bulk_handles {
            let stream_bytes = handle.await.expect("bulk worker join");
            assert!(
                stream_bytes > 0,
                "each background bulk stream must transfer bytes during the probe window"
            );
            total_bytes += stream_bytes;
        }
        let bulk_elapsed = bulk_wall_start.elapsed();
        let total_mib = total_bytes as f64 / (1024.0 * 1024.0);

        report("interactive_rtt_64b_under_bulk_load", &loaded_samples);
        eprintln!(
            "[responsiveness] bulk_download_4x_overlap               total={:6.2}ms  moved={:5.1} MiB  rate={:6.1} MiB/s",
            bulk_elapsed.as_secs_f64() * 1000.0,
            total_mib,
            total_mib / bulk_elapsed.as_secs_f64(),
        );

        let _ = probe.shutdown().await;
        bulk_target.abort();
        echo_task.abort();
    })
    .await
    .expect("interactive_latency_under_heavy_download timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abrupt_disconnect_churn_recovery() {
    timeout(TEST_TIMEOUT, async {
        let server = TestServer::start().await;
        let (echo_port, echo_task) = start_tcp_echo_target().await;
        let client_cfg = Arc::new(client_config(server.addr));

        // 1. Open 16 streams, write partial traffic, then abruptly drop them without shutdown.
        let mut doomed = Vec::with_capacity(16);
        for _ in 0..16 {
            let mut stream = dial_tcp(
                &client_cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: echo_port,
                },
            )
            .await
            .expect("doomed dial_tcp");
            stream.write_all(b"in-flight").await.expect("doomed write");
            doomed.push(stream);
        }
        drop(doomed);

        // 2. Immediately open 16 fresh connections and verify clean echo + latency.
        let mut handles = Vec::with_capacity(16);
        for idx in 0..16u8 {
            let cfg = Arc::clone(&client_cfg);
            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let mut stream = dial_tcp(
                    &cfg,
                    NetLocation {
                        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                        port: echo_port,
                    },
                )
                .await
                .expect("recovery dial_tcp");
                let msg = [idx; 32];
                stream.write_all(&msg).await.expect("recovery write");
                let mut reply = [0u8; 32];
                stream.read_exact(&mut reply).await.expect("recovery read");
                assert_eq!(reply, msg);
                let elapsed = start.elapsed();
                let _ = stream.shutdown().await;
                elapsed
            }));
        }

        let mut recovery_samples = Vec::with_capacity(16);
        for handle in handles {
            recovery_samples.push(handle.await.expect("recovery join"));
        }
        report("abrupt_churn_16x_recovery_ttfb", &recovery_samples);

        echo_task.abort();
    })
    .await
    .expect("abrupt_disconnect_churn_recovery timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xudp_interactive_latency_and_burst() {
    timeout(TEST_TIMEOUT, async {
        let udp_target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind udp echo");
        let udp_port = udp_target.local_addr().expect("udp addr").port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = udp_target.recv_from(&mut buf).await else {
                    break;
                };
                if udp_target.send_to(&buf[..n], peer).await.is_err() {
                    break;
                }
            }
        });

        let server = TestServer::start().await;
        let client_cfg = client_config(server.addr);
        let mux = XudpClient::connect(&client_cfg, XudpClientConfig::default())
            .await
            .expect("XudpClient::connect");

        // 1. 50 sequential interactive 64-byte UDP probes (gaming/voice/DNS feel).
        let mut session = mux
            .open_session(NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: udp_port,
            })
            .expect("open interactive udp session");
        let payload = [0x77u8; 64];
        let mut rtt_samples = Vec::with_capacity(50);
        for _ in 0..50 {
            let start = Instant::now();
            session.send(&payload).await.expect("udp send");
            let reply = session.recv().await.expect("udp recv");
            assert_eq!(reply.payload, payload);
            rtt_samples.push(start.elapsed());
        }
        report("xudp_interactive_rtt_64b_50x", &rtt_samples);
        session.close().await.expect("close interactive session");

        // 2. 20 concurrent new domain UDP sessions at once (DNS/QUIC burst).
        let mut burst_samples = Vec::with_capacity(20);
        let mut handles = Vec::with_capacity(20);
        for idx in 0..20u8 {
            let mut s = mux
                .open_session(NetLocation {
                    address: Address::Domain("localhost".to_string()),
                    port: udp_port,
                })
                .expect("open burst udp session");
            handles.push(tokio::spawn(async move {
                let start = Instant::now();
                let msg = [idx; 48];
                s.send(&msg).await.expect("burst udp send");
                let reply = s.recv().await.expect("burst udp recv");
                assert_eq!(reply.payload, msg);
                let elapsed = start.elapsed();
                s.close().await.expect("close burst session");
                elapsed
            }));
        }
        for handle in handles {
            burst_samples.push(handle.await.expect("burst udp join"));
        }
        report("xudp_domain_burst_20x_localhost", &burst_samples);

        mux.close().await;
        udp_task.abort();
    })
    .await
    .expect("xudp_interactive_latency_and_burst timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vision_idle_connections_do_not_exhaust_splice_permits() {
    timeout(TEST_TIMEOUT, async {
        const PERMIT_BUDGET: usize = 4;
        const IDLE_CONNS: usize = 8;
        const BULK_BYTES: usize = 256 * 1024;

        let splice_permits = Arc::new(Semaphore::new(PERMIT_BUDGET));
        let server = TestServer::start_with_splice_permits(Some(Arc::clone(&splice_permits))).await;
        let client_cfg = client_config(server.addr);

        let (inner_acceptor, inner_connector) = make_inner_tls_pair();
        let tls_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind inner tls target");
        let tls_port = tls_listener.local_addr().expect("inner tls addr").port();

        // Target protocol over inner TLS 1.3:
        // - b'I': echo 1 byte and stay open idle until peer closes.
        // - b'B': send BULK_BYTES of deterministic pattern, then wait for peer close
        //   so the test can observe the live splice permit before teardown.
        let tls_target = tokio::spawn(async move {
            let bulk_payload: Vec<u8> = (0..BULK_BYTES).map(|i| (i % 251) as u8).collect();
            loop {
                let Ok((sock, _)) = tls_listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let acceptor = inner_acceptor.clone();
                let payload = bulk_payload.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let mut cmd = [0u8; 1];
                    if tls.read_exact(&mut cmd).await.is_err() {
                        return;
                    }
                    match cmd[0] {
                        b'I' => {
                            if tls.write_all(b"i").await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                            let mut drain = [0u8; 64];
                            while let Ok(n) = tls.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                        b'B' => {
                            if tls.write_all(&payload).await.is_err() || tls.flush().await.is_err()
                            {
                                return;
                            }
                            let mut drain = [0u8; 64];
                            while let Ok(n) = tls.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                        b'U' => {
                            let mut got = vec![0u8; BULK_BYTES];
                            if tls.read_exact(&mut got).await.is_err() {
                                return;
                            }
                            let ok = got
                                .iter()
                                .enumerate()
                                .all(|(idx, byte)| *byte == (idx % 251) as u8);
                            let reply = if ok { b"u" } else { b"x" };
                            if tls.write_all(reply).await.is_err() || tls.flush().await.is_err() {
                                return;
                            }
                            let mut drain = [0u8; 64];
                            while let Ok(n) = tls.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                });
            }
        });

        let sni = ServerName::try_from("inner.example").expect("inner sni");
        let mut idle_streams = Vec::with_capacity(IDLE_CONNS);
        for _ in 0..IDLE_CONNS {
            let stream = dial_tcp(
                &client_cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: tls_port,
                },
            )
            .await
            .expect("idle dial_tcp");
            let mut inner = inner_connector
                .connect(sni.clone(), stream)
                .await
                .expect("idle inner tls connect");
            inner.write_all(b"I").await.expect("idle cmd write");
            inner.flush().await.expect("idle cmd flush");
            let mut ack = [0u8; 1];
            inner.read_exact(&mut ack).await.expect("idle ack read");
            assert_eq!(&ack, b"i");
            idle_streams.push(inner);
        }

        // Give server tasks a brief moment to settle after Vision handoff.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let idle_available = splice_permits.available_permits();
        let idle_exhausted = server.metrics.snapshot().splice_permit_exhausted;
        eprintln!(
            "[responsiveness] vision_idle_8x_splice_permits          available={idle_available}/{PERMIT_BUDGET}  exhausted={idle_exhausted}",
        );

        // Now start a real 256 KiB download while all 8 idle keep-alive flows stay open.
        let bulk_stream = dial_tcp(
            &client_cfg,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: tls_port,
            },
        )
        .await
        .expect("bulk dial_tcp");
        let mut bulk_inner = inner_connector
            .connect(sni.clone(), bulk_stream)
            .await
            .expect("bulk inner tls connect");
        bulk_inner.write_all(b"B").await.expect("bulk cmd write");
        bulk_inner.flush().await.expect("bulk cmd flush");

        let mut received = vec![0u8; BULK_BYTES];
        bulk_inner
            .read_exact(&mut received)
            .await
            .expect("bulk payload read");
        for (idx, byte) in received.iter().enumerate() {
            assert_eq!(*byte, (idx % 251) as u8, "bulk byte mismatch at {idx}");
        }

        // Wait briefly for server splice promotion to be observable while bulk is open.
        let mut observed_promoted = false;
        for _ in 0..20 {
            if splice_permits.available_permits() == PERMIT_BUDGET - 1 {
                observed_promoted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let bulk_available = splice_permits.available_permits();
        let bulk_exhausted = server.metrics.snapshot().splice_permit_exhausted;
        eprintln!(
            "[responsiveness] vision_bulk_256k_with_8_idle           available={bulk_available}/{PERMIT_BUDGET}  exhausted={bulk_exhausted}",
        );

        assert_eq!(
            idle_available, PERMIT_BUDGET,
            "idle keep-alive Vision connections must not consume splice permits"
        );
        assert_eq!(
            idle_exhausted, 0,
            "idle keep-alive Vision connections must not exhaust splice permits"
        );
        assert!(
            observed_promoted,
            "bulk download direction (>64 KiB) must promote to one splice permit (got available={bulk_available}/{PERMIT_BUDGET})"
        );
        assert_eq!(
            bulk_exhausted, 0,
            "bulk download must acquire a splice permit without exhaustion"
        );

        drop(bulk_inner);
        // Verify download permit is released once the bulk connection closes.
        let mut released = false;
        for _ in 0..50 {
            if splice_permits.available_permits() == PERMIT_BUDGET {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(released, "bulk splice permit must be released on close");

        // Also verify upload-direction (>64 KiB) Vision promotion while idle flows stay open.
        let upload_stream = dial_tcp(
            &client_cfg,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: tls_port,
            },
        )
        .await
        .expect("upload dial_tcp");
        let mut upload_inner = inner_connector
            .connect(sni, upload_stream)
            .await
            .expect("upload inner tls connect");
        let upload_payload: Vec<u8> = (0..BULK_BYTES).map(|i| (i % 251) as u8).collect();
        upload_inner.write_all(b"U").await.expect("upload cmd");
        upload_inner
            .write_all(&upload_payload)
            .await
            .expect("upload payload");
        upload_inner.flush().await.expect("upload flush");
        let mut upload_ack = [0u8; 1];
        upload_inner
            .read_exact(&mut upload_ack)
            .await
            .expect("upload ack");
        assert_eq!(
            &upload_ack, b"u",
            "upload bytes must arrive intact across the splice promotion boundary"
        );

        let mut observed_upload_promoted = false;
        for _ in 0..20 {
            if splice_permits.available_permits() == PERMIT_BUDGET - 1 {
                observed_upload_promoted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            observed_upload_promoted,
            "bulk upload direction (>64 KiB) must promote to one splice permit"
        );
        assert_eq!(
            server.metrics.snapshot().splice_permit_exhausted,
            0,
            "bulk upload must acquire a splice permit without exhaustion"
        );

        drop(upload_inner);
        drop(idle_streams);
        let mut upload_released = false;
        for _ in 0..50 {
            if splice_permits.available_permits() == PERMIT_BUDGET {
                upload_released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            upload_released,
            "upload splice permit must be released on close"
        );
        tls_target.abort();
    })
    .await
    .expect("vision_idle_connections_do_not_exhaust_splice_permits timed out");
}
