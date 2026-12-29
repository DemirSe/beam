//! Rootless integration tests for the Beam v2 `beam-tun` transport boundary.
//!
//! Each test runs against in-process v1/v2 listeners on loopback only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use beam_core::client::BeamClientConfig;
use beam_core::reality::RealityClientConfig;
use beam_core::v2::auth::{IdentityStore, UserIdentity};
use beam_core::v2::frame::ChannelKind;
use beam_core::v2::link;
use beam_core::v2::mux::V2MuxError;
use beam_core::v2::server::{ConnectionOutcome, V2ServerConfig, handle_connection};
use beam_core::v2::tls::{build_server_config, encode_cert_pin, generate_self_signed};
use beam_tun::device::{MemoryTun, TunDevice};
use beam_tun::packet::{
    IP_PROTO_TCP, IP_PROTO_UDP, TCP_ACK, TCP_PSH, TCP_SYN, build_ip_tcp_packet_slices,
    build_ipv4_udp_packet, parse_ip, parse_ipv4, parse_tcp, parse_udp,
};
use beam_tun::{
    DnsConfig, DnsUpstream, DropCounters, ExcludeIps, ProxyTcpStack, RoutePolicy, TcpStackConfig,
    TunEngineConfig, TunTransport, TunnelActivity, UdpBridgeConfig, V2EngineConfig, V2Transport,
    V2UdpNatBridge, run_tun_engine_with_activity_and_transport, run_tun_engine_with_transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::time::timeout;

const TEST_KEY_B64: &str = "ERgfJi00O0JJUFdeZWxzeoGIj5adpKuyucDHztXc4-o";
const TEST_SNI: &str = "whatsapp.net";
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

fn make_server_config(addr: SocketAddr) -> (String, Arc<V2ServerConfig>) {
    make_server_config_with_direct_cap(addr, None)
}

fn make_server_config_with_direct_cap(
    addr: SocketAddr,
    max_direct_per_user: Option<usize>,
) -> (String, Arc<V2ServerConfig>) {
    let (cert, key) = generate_self_signed(TEST_SNI).expect("self-signed cert");
    let pin = encode_cert_pin(&cert);
    let tls = build_server_config(cert, key).expect("server TLS config");
    let link_str = format!(
        "beam2://{TEST_KEY_B64}@{}:{}?sni={TEST_SNI}&pin={pin}",
        addr.ip(),
        addr.port()
    );
    let parsed = link::parse(&link_str).expect("test link");
    let identity = UserIdentity {
        name: "test".to_owned(),
        key: parsed.key,
    };
    let identities =
        Arc::new(IdentityStore::from_identities(vec![identity]).expect("identity store"));
    let mut server = V2ServerConfig::new(tls, identities).with_allow_private_egress(true);
    if let Some(max_direct_per_user) = max_direct_per_user {
        server = server.with_max_direct_per_user(max_direct_per_user);
    }
    (link_str, Arc::new(server))
}

struct TestV2Server {
    addr: SocketAddr,
    link: String,
    config: Arc<V2ServerConfig>,
    accepted: Arc<AtomicUsize>,
    control_accepted: Arc<AtomicUsize>,
    bulk_accepted: Arc<AtomicUsize>,
    direct_accepted: Arc<AtomicUsize>,
    connections: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    kill_tx: broadcast::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl TestV2Server {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v2 test server");
        let addr = listener.local_addr().expect("v2 server addr");
        let (link, config) = make_server_config(addr);
        Self::from_listener(listener, link, config).await
    }

    async fn start_with_zero_direct_cap() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v2 test server");
        let addr = listener.local_addr().expect("v2 server addr");
        let (link, config) = make_server_config_with_direct_cap(addr, Some(0));
        Self::from_listener(listener, link, config).await
    }

    async fn start_sibling(&self) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sibling v2 test server");
        Self::from_listener(listener, self.link.clone(), Arc::clone(&self.config)).await
    }

    async fn from_listener(
        listener: TcpListener,
        link: String,
        config: Arc<V2ServerConfig>,
    ) -> Self {
        let addr = listener.local_addr().expect("v2 server addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accept_count = Arc::clone(&accepted);
        let control_accepted = Arc::new(AtomicUsize::new(0));
        let bulk_accepted = Arc::new(AtomicUsize::new(0));
        let direct_accepted = Arc::new(AtomicUsize::new(0));
        let control_count = Arc::clone(&control_accepted);
        let bulk_count = Arc::clone(&bulk_accepted);
        let direct_count = Arc::clone(&direct_accepted);
        let connections = Arc::new(std::sync::Mutex::new(Vec::new()));
        let loop_connections = Arc::clone(&connections);
        let loop_config = Arc::clone(&config);
        let (kill_tx, _) = broadcast::channel::<()>(8);
        let accept_kill = kill_tx.subscribe();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accept_count.fetch_add(1, Ordering::AcqRel);
                let config = Arc::clone(&loop_config);
                let control_count = Arc::clone(&control_count);
                let bulk_count = Arc::clone(&bulk_count);
                let direct_count = Arc::clone(&direct_count);
                let mut kill = accept_kill.resubscribe();
                let handle = tokio::spawn(async move {
                    let mut conn = Box::pin(handle_connection(stream, config));
                    tokio::select! {
                        result = conn.as_mut() => {
                            if let Ok(ConnectionOutcome::Accepted { channel, .. }) = result {
                                match channel {
                                    ChannelKind::Control => {
                                        control_count.fetch_add(1, Ordering::AcqRel);
                                    }
                                    ChannelKind::Bulk => {
                                        bulk_count.fetch_add(1, Ordering::AcqRel);
                                    }
                                    ChannelKind::Direct => {
                                        direct_count.fetch_add(1, Ordering::AcqRel);
                                    }
                                }
                            }
                        }
                        _ = kill.recv() => {}
                    }
                });
                if let Ok(mut handles) = loop_connections.lock() {
                    handles.push(handle.abort_handle());
                }
            }
        });
        Self {
            addr,
            link,
            config,
            accepted,
            control_accepted,
            bulk_accepted,
            direct_accepted,
            connections,
            kill_tx,
            task,
        }
    }

    fn engine_config(&self) -> V2EngineConfig {
        let parsed = link::parse(&self.link).expect("parse link");
        V2EngineConfig::from_link(&parsed, [self.addr], None).expect("v2 engine config")
    }

    fn kill_connections(&self) {
        let _ = self.kill_tx.send(());
    }

    fn abort_connection(&self, index: usize) {
        if let Ok(handles) = self.connections.lock()
            && let Some(handle) = handles.get(index)
        {
            handle.abort();
        }
    }
}

impl Drop for TestV2Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind TCP echo");
    let addr = listener.local_addr().expect("TCP echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP echo");
    let addr = socket.local_addr().expect("UDP echo addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if socket.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    addr
}

async fn spawn_recording_udp_echo() -> (SocketAddr, mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>)
{
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind recording UDP echo");
    let addr = socket.local_addr().expect("recording UDP echo addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if tx.send((buf[..n].to_vec(), peer)).is_err() {
                break;
            }
            if socket.send_to(&buf[..n], peer).await.is_err() {
                break;
            }
        }
    });
    (addr, rx)
}

async fn recv_tun_udp(tun_rx: &mut mpsc::Receiver<Vec<u8>>) -> (IpAddr, IpAddr, u16, u16, Vec<u8>) {
    loop {
        let packet = timeout(TEST_TIMEOUT, tun_rx.recv())
            .await
            .expect("tun UDP reply timeout")
            .expect("tun reply channel open");
        let Some(ip) = parse_ip(&packet) else {
            continue;
        };
        if ip.protocol != IP_PROTO_UDP {
            continue;
        }
        let Some(udp) = parse_udp(ip.payload) else {
            continue;
        };
        return (
            ip.src_ip,
            ip.dst_ip,
            udp.src_port,
            udp.dst_port,
            udp.payload.to_vec(),
        );
    }
}

fn build_dns_query(tx_id: u16, name: &str) -> Vec<u8> {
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

fn dns_answer_a(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2] = 0x81; // QR=1, RD=1
    out[3] = 0x80; // RA=1, NOERROR
    out[6] = 0;
    out[7] = 1; // ANCOUNT=1
    out.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname at offset 12
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

async fn read_doh_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&buf[..header_end]);
            let mut content_length = 0usize;
            for line in header.lines() {
                if let Some((key, value)) = line.split_once(':')
                    && key.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().ok()?;
                }
            }
            let body_start = header_end + 4;
            if buf.len() >= body_start + content_length {
                return Some(buf[body_start..body_start + content_length].to_vec());
            }
        }
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
}

struct TestDohServer {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestDohServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock_doh_server() -> (TestDohServer, rustls::pki_types::CertificateDer<'static>) {
    let (cert, key) = generate_self_signed("127.0.0.1").expect("DoH mock cert");
    let server_config = build_server_config(cert.clone(), key).expect("DoH mock TLS");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock DoH");
    let addr = listener.local_addr().expect("mock DoH addr");
    let requests = Arc::new(AtomicUsize::new(0));
    let connections = Arc::new(AtomicUsize::new(0));
    let request_count = Arc::clone(&requests);
    let conn_count = Arc::clone(&connections);
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::AcqRel);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&server_config));
            let request_count = Arc::clone(&request_count);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Some(query) = read_doh_request(&mut tls).await else {
                        break;
                    };
                    request_count.fetch_add(1, Ordering::AcqRel);
                    let mut body = dns_answer_a(&query, Ipv4Addr::new(203, 0, 113, 7), 60);
                    body[0] = 0;
                    body[1] = 0; // RFC 8484: DoH answers carry ID 0
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    if tls.write_all(head.as_bytes()).await.is_err()
                        || tls.write_all(&body).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (
        TestDohServer {
            addr,
            requests,
            connections,
            task,
        },
        cert,
    )
}

async fn tcp_round_trip(transport: &V2Transport, dst: SocketAddr, payload: &[u8]) {
    let mut stream = timeout(TEST_TIMEOUT, transport.open_tcp(dst))
        .await
        .expect("open timeout")
        .expect("open stream");
    stream.write_all(payload).await.expect("write payload");
    let mut received = vec![0u8; payload.len()];
    timeout(TEST_TIMEOUT, stream.read_exact(&mut received))
        .await
        .expect("read timeout")
        .expect("read payload");
    assert_eq!(received, payload);
    let _ = stream.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_transport_tcp_round_trip_ipv6_and_reconnect() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let echo = spawn_tcp_echo().await;
        let activity = Arc::new(TunnelActivity::new());
        let drops = Arc::new(DropCounters::default());
        let config = Arc::new(server.engine_config());

        assert_eq!(config.server_candidates(), vec![server.addr]);
        assert_eq!(config.server_candidate_ips(), vec![server.addr.ip()]);
        let debug = format!("{:?}", *config);
        assert!(debug.contains("server_candidates"));
        assert!(!debug.contains(TEST_KEY_B64));

        let transport = V2Transport::new(
            Arc::clone(&config),
            Some(Arc::clone(&activity)),
            Arc::clone(&drops),
        );
        tcp_round_trip(&transport, echo, b"v2-direct-tcp").await;
        assert!(activity.last_success_age().is_some());
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);

        // IPv6 fails closed before any connect or panic.
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), echo.port());
        let err = match transport.open_tcp(v6).await {
            Ok(_) => panic!("IPv6 must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, V2MuxError::Ipv6Unsupported));
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);
        assert_eq!(activity.dial_failure_count(), 0);

        // A dead mux is detected and replaced by the next flow.
        server.kill_connections();
        timeout(TEST_TIMEOUT, async {
            while transport.is_connected().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dead mux must be detected");
        tcp_round_trip(&transport, echo, b"v2-after-dead-mux").await;
        assert!(server.accepted.load(Ordering::Acquire) >= 4);

        // An explicit network reset drops the mux; the next flow reconnects.
        transport.reset().await;
        assert!(!transport.is_connected().await);
        tcp_round_trip(&transport, echo, b"v2-after-reset").await;
        assert!(server.accepted.load(Ordering::Acquire) >= 6);

        let v1 = BeamClientConfig::new(
            server.addr,
            RealityClientConfig::new([1u8; 32], "0123456789abcdef", TEST_SNI).expect("reality"),
            [2u8; 16],
        );
        assert_eq!(TunTransport::V1.server_candidates(&v1), vec![server.addr]);
        assert_eq!(
            TunTransport::V2(config).server_candidate_ips(&v1),
            vec![server.addr.ip()]
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_tcp_relay_uses_bulk_lane_and_control_stays_available() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let tcp_echo = spawn_tcp_echo().await;
        let udp_echo = spawn_udp_echo().await;
        let transport = V2Transport::new(
            Arc::new(server.engine_config()),
            None,
            Arc::new(DropCounters::default()),
        );

        tcp_round_trip(&transport, tcp_echo, b"relay-goes-to-bulk").await;
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);

        let mux = timeout(TEST_TIMEOUT, transport.ensure_connected())
            .await
            .expect("mux timeout")
            .expect("connected mux");
        let mut relay = timeout(TEST_TIMEOUT, transport.open_tcp(tcp_echo))
            .await
            .expect("open timeout")
            .expect("open relay stream");
        timeout(Duration::from_secs(3), mux.ping(Duration::from_secs(2)))
            .await
            .expect("ping timeout")
            .expect("control ping must work");
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);

        let mut udp = timeout(TEST_TIMEOUT, transport.open_udp(udp_echo))
            .await
            .expect("open udp timeout")
            .expect("open udp stream");
        udp.send(b"control-udp".to_vec()).expect("send udp");
        let reply = timeout(TEST_TIMEOUT, udp.recv())
            .await
            .expect("udp recv timeout")
            .expect("udp recv")
            .expect("udp reply");
        assert_eq!(reply.data.as_ref(), &b"control-udp"[..]);
        udp.close().await.expect("close udp");

        relay.write_all(b"still-bulk").await.expect("write relay");
        let mut received = [0u8; 10];
        timeout(TEST_TIMEOUT, relay.read_exact(&mut received))
            .await
            .expect("read relay timeout")
            .expect("read relay");
        assert_eq!(&received, b"still-bulk");
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);

        // Closing the mux lets the server report the lane of each connection.
        transport.reset().await;
        timeout(TEST_TIMEOUT, async {
            loop {
                if server.control_accepted.load(Ordering::Acquire) == 1
                    && server.bulk_accepted.load(Ordering::Acquire) == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server lane counters timeout");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_candidate_update_retargets_subsequent_dials() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let echo = spawn_tcp_echo().await;
        let dead_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind dead candidate");
        let dead = dead_listener.local_addr().expect("dead candidate addr");
        drop(dead_listener);

        let parsed = link::parse(&server.link).expect("parse link");
        let config =
            Arc::new(V2EngineConfig::from_link(&parsed, [dead], None).expect("v2 engine config"));
        let transport =
            V2Transport::new(Arc::clone(&config), None, Arc::new(DropCounters::default()));

        let failed = timeout(TEST_TIMEOUT, transport.open_tcp(echo))
            .await
            .expect("dead candidate open timeout");
        assert!(failed.is_err(), "dead candidate must fail to connect");
        assert_eq!(server.accepted.load(Ordering::Acquire), 0);

        assert!(config.update_server_candidates(vec![server.addr]));
        assert_eq!(transport.server_candidates(), vec![server.addr]);
        assert_eq!(transport.server_candidate_ips(), vec![server.addr.ip()]);
        tcp_round_trip(&transport, echo, b"v2-after-candidate-update").await;
        assert_eq!(server.accepted.load(Ordering::Acquire), 2);

        assert!(!config.update_server_candidates(Vec::new()));
        assert_eq!(transport.server_candidates(), vec![server.addr]);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_racing_candidate_update_reaches_bulk() {
    timeout(Duration::from_secs(10), async {
        let server_a = TestV2Server::start().await;
        let server_b = server_a.start_sibling().await;
        let echo = spawn_tcp_echo().await;

        let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stall proxy");
        let proxy_addr = proxy_listener.local_addr().expect("stall proxy addr");
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let release = Arc::new(Notify::new());
        let proxy_task = {
            let release = Arc::clone(&release);
            let target_a = server_a.addr;
            tokio::spawn(async move {
                let Ok((mut client, _)) = proxy_listener.accept().await else {
                    return;
                };
                let _ = accepted_tx.send(());
                release.notified().await;
                let Ok(mut upstream) = tokio::net::TcpStream::connect(target_a).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            })
        };

        let parsed = link::parse(&server_a.link).expect("parse link");
        let config = Arc::new(
            V2EngineConfig::from_link(&parsed, [proxy_addr], None).expect("v2 engine config"),
        );
        let transport =
            V2Transport::new(Arc::clone(&config), None, Arc::new(DropCounters::default()));

        let dial_transport = transport.clone();
        let open_task = tokio::spawn(async move { dial_transport.open_tcp(echo).await });
        timeout(Duration::from_secs(2), accepted_rx)
            .await
            .expect("proxy accept timeout")
            .expect("proxy accepted signal");

        assert!(config.update_server_candidates(vec![server_b.addr]));
        assert_eq!(config.server_candidates(), vec![server_b.addr]);
        assert!(!config.update_server_candidates(Vec::new()));
        assert_eq!(config.server_candidates(), vec![server_b.addr]);

        release.notify_one();

        let payload: &[u8] = b"v2-racing-candidate-update";
        let mut stream = timeout(TEST_TIMEOUT, open_task)
            .await
            .expect("open timeout")
            .expect("open task join")
            .expect("open stream");
        stream.write_all(payload).await.expect("write payload");
        let mut received = vec![0u8; payload.len()];
        timeout(TEST_TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("read timeout")
            .expect("read payload");
        assert_eq!(received, payload);
        let _ = stream.shutdown().await;

        timeout(Duration::from_secs(3), async {
            loop {
                if server_a.accepted.load(Ordering::Acquire) >= 1
                    && server_b.accepted.load(Ordering::Acquire) >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("accepted counters timeout");
        assert_eq!(server_a.accepted.load(Ordering::Acquire), 1);
        assert_eq!(server_b.accepted.load(Ordering::Acquire), 1);

        transport.reset().await;
        timeout(Duration::from_secs(3), async {
            loop {
                if server_a.control_accepted.load(Ordering::Acquire) == 1
                    && server_b.bulk_accepted.load(Ordering::Acquire) == 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("lane counters timeout");
        assert_eq!(server_a.control_accepted.load(Ordering::Acquire), 1);
        assert_eq!(server_a.bulk_accepted.load(Ordering::Acquire), 0);
        assert_eq!(server_b.control_accepted.load(Ordering::Acquire), 0);
        assert_eq!(server_b.bulk_accepted.load(Ordering::Acquire), 1);

        proxy_task.abort();
        let _ = proxy_task.await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_bulk_reconnect_uses_updated_candidates_while_control_stays_live() {
    timeout(TEST_TIMEOUT * 2, async {
        let server_a = TestV2Server::start().await;
        let server_b = server_a.start_sibling().await;
        let echo = spawn_tcp_echo().await;
        let parsed = link::parse(&server_a.link).expect("parse link");
        let config = Arc::new(
            V2EngineConfig::from_link(&parsed, [server_a.addr], None).expect("v2 engine config"),
        );
        let transport =
            V2Transport::new(Arc::clone(&config), None, Arc::new(DropCounters::default()));

        tcp_round_trip(&transport, echo, b"v2-bulk-on-a").await;
        assert_eq!(server_a.accepted.load(Ordering::Acquire), 2);
        assert_eq!(server_b.accepted.load(Ordering::Acquire), 0);
        let mux = transport.ensure_connected().await.expect("live mux");
        assert_eq!(mux.bulk_epoch(), 1);

        assert!(config.update_server_candidates(vec![server_b.addr]));
        assert_eq!(config.server_candidates(), vec![server_b.addr]);

        // Drop only the Bulk connection on A; the Control lane stays live.
        server_a.abort_connection(1);
        let mut stream = None;
        for _ in 0..100 {
            if let Ok(candidate) = transport.open_tcp(echo).await
                && mux.bulk_epoch() == 2
            {
                stream = Some(candidate);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut stream = stream.expect("Bulk lane must reconnect");
        assert_eq!(server_a.accepted.load(Ordering::Acquire), 2);
        assert_eq!(server_b.accepted.load(Ordering::Acquire), 1);
        timeout(Duration::from_secs(3), mux.ping(Duration::from_secs(2)))
            .await
            .expect("ping timeout")
            .expect("Control lane must stay live");
        stream
            .write_all(b"v2-bulk-on-b")
            .await
            .expect("write payload");
        let mut received = [0u8; 12];
        timeout(TEST_TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("read timeout")
            .expect("read payload");
        assert_eq!(&received, b"v2-bulk-on-b");
        let _ = stream.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_bridge_round_trip_idle_cleanup_and_drops() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let udp_echo = spawn_udp_echo().await;
        let activity = Arc::new(TunnelActivity::new());
        let drops = Arc::new(DropCounters::default());
        let config = Arc::new(server.engine_config());
        let transport = V2Transport::new(config, Some(Arc::clone(&activity)), Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(16);
        let active_sessions = Arc::new(AtomicU64::new(0));
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig {
                max_sessions: 1,
                idle_timeout: Duration::from_millis(80),
                max_shards: 1,
            },
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            Some(Arc::clone(&active_sessions)),
        );

        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 44_100);
        let dst = udp_echo;
        bridge.handle_datagram(src, dst, b"v2-udp-roundtrip");

        let pkt = timeout(TEST_TIMEOUT, tun_rx.recv())
            .await
            .expect("UDP reply timeout")
            .expect("UDP reply channel");
        let ip = parse_ipv4(&pkt).expect("reply IPv4");
        assert_eq!(ip.protocol, IP_PROTO_UDP);
        assert_eq!(ip.src_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(ip.dst_ip, Ipv4Addr::new(172, 19, 0, 1));
        let udp = parse_udp(ip.payload).expect("reply UDP");
        assert_eq!(udp.src_port, dst.port());
        assert_eq!(udp.dst_port, 44_100);
        assert_eq!(udp.payload, b"v2-udp-roundtrip");
        assert_eq!(active_sessions.load(Ordering::Acquire), 1);

        // Session table is bounded; overflow is counted and dropped.
        let src2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 44_101);
        bridge.handle_datagram(src2, dst, b"overflow");
        assert_eq!(bridge.sessions_len(), 1);
        assert_eq!(drops.snapshot().udp_session_table_full, 1);

        // Malformed datagrams are counted.
        bridge.handle_datagram(src2, dst, b"");
        assert_eq!(drops.snapshot().udp_payload_invalid, 1);

        // Idle sweep closes the flow and releases the active-session counter.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (swept, _) = bridge.sweep_if_due();
        assert!(swept, "idle flow should be swept");
        assert_eq!(bridge.sessions_len(), 0);
        timeout(Duration::from_secs(3), async {
            while active_sessions.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("active UDP counter must return to zero");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_bridge_backs_off_failed_opens_and_recovers() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let udp_echo = spawn_udp_echo().await;
        let dead_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind dead candidate");
        let dead_addr = dead_listener.local_addr().expect("dead candidate addr");
        drop(dead_listener);

        let activity = Arc::new(TunnelActivity::new());
        let drops = Arc::new(DropCounters::default());
        let transport = V2Transport::new(
            Arc::new(server.engine_config()),
            Some(Arc::clone(&activity)),
            Arc::clone(&drops),
        );
        assert!(transport.update_server_candidates(vec![dead_addr]));

        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport.clone(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 44_200);
        let dst = udp_echo;
        bridge.handle_datagram(src, dst, b"first");
        timeout(Duration::from_secs(5), async {
            while activity.dial_failure_count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("first open failure must record a dial failure");
        assert_eq!(activity.dial_failure_count(), 1);

        for _ in 0..10 {
            bridge.handle_datagram(src, dst, b"during-backoff");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            activity.dial_failure_count(),
            1,
            "datagrams during backoff must not spawn new open attempts"
        );
        assert_eq!(
            bridge.sessions_len(),
            1,
            "failed flow stays bound during backoff"
        );
        assert!(
            drops.snapshot().udp_dropped > 0,
            "datagrams dropped during failed open must be counted"
        );

        transport.update_server_candidates(vec![server.addr]);
        bridge.handle_datagram(src, dst, b"still-backoff");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            activity.dial_failure_count(),
            1,
            "no retry before backoff expires"
        );

        tokio::time::sleep(Duration::from_millis(400)).await;
        bridge.handle_datagram(src, dst, b"recovered");
        let reply = timeout(Duration::from_secs(3), async {
            loop {
                let packet = tun_rx.recv().await.expect("tun reply channel open");
                let Some(ip) = parse_ipv4(&packet) else {
                    continue;
                };
                if ip.protocol != IP_PROTO_UDP {
                    continue;
                }
                let Some(udp) = parse_udp(ip.payload) else {
                    continue;
                };
                if udp.payload == b"recovered" {
                    return udp.payload.to_vec();
                }
            }
        })
        .await
        .expect("recovered flow reply timeout");
        assert_eq!(reply, b"recovered");
        assert_eq!(
            activity.dial_failure_count(),
            1,
            "recovered open must not record another failure"
        );
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_bridge_server_rejection_backs_off_and_recovers() {
    timeout(TEST_TIMEOUT * 2, async {
        let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind rejecting v2 server");
        let server_addr = server_listener.local_addr().expect("server addr");
        let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind counting proxy");
        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");

        let (cert, key) = generate_self_signed(TEST_SNI).expect("self-signed cert");
        let pin = encode_cert_pin(&cert);
        let tls = build_server_config(cert, key).expect("server TLS config");
        let link_str = format!(
            "beam2://{TEST_KEY_B64}@{}:{}?sni={TEST_SNI}&pin={pin}",
            proxy_addr.ip(),
            proxy_addr.port()
        );
        let parsed = link::parse(&link_str).expect("test link");
        let identity = UserIdentity {
            name: "test".to_owned(),
            key: parsed.key.clone(),
        };
        let identities =
            Arc::new(IdentityStore::from_identities(vec![identity]).expect("identity store"));
        let server_config = Arc::new(
            V2ServerConfig::new(tls, identities)
                .with_allow_private_egress(true)
                .with_max_streams_per_conn(1),
        );
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = server_listener.accept().await else {
                    break;
                };
                let config = Arc::clone(&server_config);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, config).await;
                });
            }
        });

        let client_to_server = Arc::new(AtomicUsize::new(0));
        let proxy_bytes = Arc::clone(&client_to_server);
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = proxy_listener.accept().await else {
                    break;
                };
                let Ok(upstream) = tokio::net::TcpStream::connect(server_addr).await else {
                    continue;
                };
                let (mut client_r, mut client_w) = client.into_split();
                let (mut upstream_r, mut upstream_w) = upstream.into_split();
                let proxy_bytes = Arc::clone(&proxy_bytes);
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match client_r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                proxy_bytes.fetch_add(n, Ordering::AcqRel);
                                if upstream_w.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = upstream_w.shutdown().await;
                });
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    loop {
                        match upstream_r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if client_w.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = client_w.shutdown().await;
                });
            }
        });

        let udp_echo = spawn_udp_echo().await;
        let tcp_echo = spawn_tcp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport = V2Transport::new(
            Arc::new(
                V2EngineConfig::from_link(&parsed, [proxy_addr], None).expect("v2 engine config"),
            ),
            None,
            Arc::clone(&drops),
        );
        let mux = timeout(TEST_TIMEOUT, transport.ensure_connected())
            .await
            .expect("mux timeout")
            .expect("connect mux");
        let held = timeout(
            TEST_TIMEOUT,
            mux.open_tcp(beam_core::v2::frame::TargetAddr::try_from(tcp_echo).expect("tcp target")),
        )
        .await
        .expect("held tcp open timeout")
        .expect("hold the only server stream slot");
        assert_eq!(mux.control_stream_count(), 1);

        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport.clone(),
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 44_300);
        let dst = udp_echo;
        bridge.handle_datagram(src, dst, b"first");

        // Let the server reject the first UDP stream with StreamClose(Rejected).
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            mux.control_stream_count(),
            1,
            "rejected UDP stream must be closed"
        );
        let baseline = client_to_server.load(Ordering::Acquire);
        let dropped_before = drops.snapshot().udp_dropped;
        for _ in 0..10 {
            bridge.handle_datagram(src, dst, b"during-backoff");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            client_to_server.load(Ordering::Acquire),
            baseline,
            "datagrams during server-rejection backoff must not open a stream per datagram"
        );
        assert_eq!(
            mux.control_stream_count(),
            1,
            "no replacement UDP stream may open during backoff"
        );
        assert!(
            drops.snapshot().udp_dropped >= dropped_before + 10,
            "datagrams dropped during backoff must be counted"
        );

        // Releasing the held stream frees the server slot; after the backoff
        // expires the same flow reopens and delivers a reply.
        drop(held);
        tokio::time::sleep(Duration::from_millis(450)).await;
        bridge.handle_datagram(src, dst, b"recovered");
        let reply = timeout(Duration::from_secs(3), async {
            loop {
                let packet = tun_rx.recv().await.expect("tun reply channel open");
                let Some(ip) = parse_ipv4(&packet) else {
                    continue;
                };
                if ip.protocol != IP_PROTO_UDP {
                    continue;
                }
                let Some(udp) = parse_udp(ip.payload) else {
                    continue;
                };
                if udp.payload == b"recovered" {
                    return udp.payload.to_vec();
                }
            }
        })
        .await
        .expect("recovered UDP reply timeout");
        assert_eq!(reply, b"recovered");

        bridge.reset();
        transport.reset().await;
        server_task.abort();
        proxy_task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_full_cone_shares_one_external_port_across_targets() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo_a, mut seen_a) = spawn_recording_udp_echo().await;
        let (echo_b, mut seen_b) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src = SocketAddr::from(([172, 19, 0, 1], 44_100));

        bridge.handle_datagram(src, echo_a, b"to-a");
        let (seen_payload_a, peer_a) = timeout(TEST_TIMEOUT, seen_a.recv())
            .await
            .expect("echo A timeout")
            .expect("echo A channel open");
        assert_eq!(seen_payload_a, b"to-a");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(payload, b"to-a");
        assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(src_port, echo_a.port());
        assert_eq!(dst_ip, src.ip());
        assert_eq!(dst_port, src.port());
        assert_eq!(bridge.sessions_len(), 1);

        bridge.handle_datagram(src, echo_b, b"to-b");
        let (seen_payload_b, peer_b) = timeout(TEST_TIMEOUT, seen_b.recv())
            .await
            .expect("echo B timeout")
            .expect("echo B channel open");
        assert_eq!(seen_payload_b, b"to-b");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(payload, b"to-b");
        assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(src_port, echo_b.port());
        assert_eq!(dst_ip, src.ip());
        assert_eq!(dst_port, src.port());
        assert_eq!(
            peer_a, peer_b,
            "one local source must share one server socket"
        );
        assert_eq!(bridge.sessions_len(), 1);
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_full_cone_delivers_unsolicited_peer_reply() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo_a, mut seen_a) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src = SocketAddr::from(([172, 19, 0, 1], 44_200));

        bridge.handle_datagram(src, echo_a, b"open-a");
        let (_, mapped_peer) = timeout(TEST_TIMEOUT, seen_a.recv())
            .await
            .expect("echo A timeout")
            .expect("echo A channel open");
        let (_, _, _, _, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(payload, b"open-a");

        let peer_c = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind peer C");
        let c_addr = peer_c.local_addr().expect("peer C addr");
        peer_c
            .send_to(b"from-c", mapped_peer)
            .await
            .expect("send from peer C");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(dst_ip, src.ip());
        assert_eq!(src_port, c_addr.port());
        assert_eq!(dst_port, src.port());
        assert_eq!(payload, b"from-c");
        assert_eq!(bridge.sessions_len(), 1);
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_full_cone_isolates_separate_local_sources() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo_a, mut seen_a) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src1 = SocketAddr::from(([172, 19, 0, 1], 44_300));
        let src2 = SocketAddr::from(([172, 19, 0, 2], 44_301));

        bridge.handle_datagram(src1, echo_a, b"from-s1");
        bridge.handle_datagram(src2, echo_a, b"from-s2");
        let mut peers = Vec::new();
        for _ in 0..2 {
            let (payload, peer) = timeout(TEST_TIMEOUT, seen_a.recv())
                .await
                .expect("echo A timeout")
                .expect("echo A channel open");
            peers.push((payload, peer));
        }
        let peer1 = peers
            .iter()
            .find(|(payload, _)| payload == b"from-s1")
            .expect("echo must see source 1")
            .1;
        let peer2 = peers
            .iter()
            .find(|(payload, _)| payload == b"from-s2")
            .expect("echo must see source 2")
            .1;
        assert_ne!(
            peer1.port(),
            peer2.port(),
            "separate local sources must use distinct external ports"
        );

        for _ in 0..2 {
            let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
            assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(src_port, echo_a.port());
            match payload.as_slice() {
                b"from-s1" => {
                    assert_eq!(dst_ip, src1.ip());
                    assert_eq!(dst_port, src1.port());
                }
                b"from-s2" => {
                    assert_eq!(dst_ip, src2.ip());
                    assert_eq!(dst_port, src2.port());
                }
                other => panic!("unexpected reply payload: {other:?}"),
            }
        }
        assert_eq!(bridge.sessions_len(), 2);
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_mapped_and_compatible_ipv6_reply_forms_and_genuine_ipv6_drop() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo, mut seen) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src_mapped: SocketAddr = "[fd00:be:a::2]:44400".parse().expect("mapped source");
        let src_compat: SocketAddr = "[fd00:be:a::3]:44401".parse().expect("compat source");
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", echo.port())
            .parse()
            .expect("mapped destination");
        let compatible: SocketAddr = format!("[::127.0.0.1]:{}", echo.port())
            .parse()
            .expect("compatible destination");

        bridge.handle_datagram(src_mapped, mapped, b"mapped");
        let (payload, _) = timeout(TEST_TIMEOUT, seen.recv())
            .await
            .expect("mapped echo timeout")
            .expect("mapped echo channel open");
        assert_eq!(payload, b"mapped");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            "mapped destination keeps mapped reply source"
        );
        assert_eq!(dst_ip, src_mapped.ip());
        assert_eq!(src_port, echo.port());
        assert_eq!(dst_port, src_mapped.port());
        assert_eq!(payload, b"mapped");

        bridge.handle_datagram(src_compat, compatible, b"compatible");
        let (payload, _) = timeout(TEST_TIMEOUT, seen.recv())
            .await
            .expect("compatible echo timeout")
            .expect("compatible echo channel open");
        assert_eq!(payload, b"compatible");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            IpAddr::V6(
                "::127.0.0.1"
                    .parse::<Ipv6Addr>()
                    .expect("compatible source")
            ),
            "compatible destination keeps compatible reply source"
        );
        assert_eq!(dst_ip, src_compat.ip());
        assert_eq!(src_port, echo.port());
        assert_eq!(dst_port, src_compat.port());
        assert_eq!(payload, b"compatible");
        assert_eq!(bridge.sessions_len(), 2);

        let dropped_before = drops.snapshot().udp_dropped;
        let genuine_src: SocketAddr = "[fd00:be:a::4]:44402".parse().expect("genuine source");
        let genuine_dst: SocketAddr = "[2001:db8::1]:53".parse().expect("genuine destination");
        bridge.handle_datagram(genuine_src, genuine_dst, b"genuine-v6");
        assert_eq!(
            drops.snapshot().udp_dropped,
            dropped_before + 1,
            "genuine IPv6 destination must be dropped"
        );
        assert_eq!(
            bridge.sessions_len(),
            2,
            "genuine IPv6 destination must not create a session"
        );
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_ipv6_source_keeps_reply_form_per_destination() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo_a, mut seen_a) = spawn_recording_udp_echo().await;
        let (echo_b, mut seen_b) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src: SocketAddr = "[fd00:be:a::5]:44500".parse().expect("IPv6 source");
        let mapped_a: SocketAddr = format!("[::ffff:127.0.0.1]:{}", echo_a.port())
            .parse()
            .expect("mapped destination A");
        let compatible_b: SocketAddr = format!("[::127.0.0.1]:{}", echo_b.port())
            .parse()
            .expect("compatible destination B");

        bridge.handle_datagram(src, mapped_a, b"to-mapped-a");
        let (payload, _) = timeout(TEST_TIMEOUT, seen_a.recv())
            .await
            .expect("echo A timeout")
            .expect("echo A channel open");
        assert_eq!(payload, b"to-mapped-a");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            "mapped destination A keeps mapped reply source"
        );
        assert_eq!(dst_ip, src.ip());
        assert_eq!(src_port, echo_a.port());
        assert_eq!(dst_port, src.port());
        assert_eq!(payload, b"to-mapped-a");

        bridge.handle_datagram(src, compatible_b, b"to-compatible-b");
        let (payload, _) = timeout(TEST_TIMEOUT, seen_b.recv())
            .await
            .expect("echo B timeout")
            .expect("echo B channel open");
        assert_eq!(payload, b"to-compatible-b");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            "::127.0.0.1".parse::<IpAddr>().expect("compatible source"),
            "compatible destination B keeps compatible reply source"
        );
        assert_eq!(dst_ip, src.ip());
        assert_eq!(src_port, echo_b.port());
        assert_eq!(dst_port, src.port());
        assert_eq!(payload, b"to-compatible-b");
        assert_eq!(bridge.sessions_len(), 1);
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_unsolicited_ipv6_peer_defaults_to_mapped_reply_source() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (echo_b, mut seen_b) = spawn_recording_udp_echo().await;
        let drops = Arc::new(DropCounters::default());
        let transport =
            V2Transport::new(Arc::new(server.engine_config()), None, Arc::clone(&drops));
        let (tun_tx, mut tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig::default(),
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src: SocketAddr = "[fd00:be:a::6]:44600".parse().expect("IPv6 source");
        let compatible_b: SocketAddr = format!("[::127.0.0.1]:{}", echo_b.port())
            .parse()
            .expect("compatible destination B");

        bridge.handle_datagram(src, compatible_b, b"open-compatible");
        let (payload, mapped_peer) = timeout(TEST_TIMEOUT, seen_b.recv())
            .await
            .expect("echo B timeout")
            .expect("echo B channel open");
        assert_eq!(payload, b"open-compatible");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            "::127.0.0.1".parse::<IpAddr>().expect("compatible source"),
            "recorded compatible peer keeps compatible reply source"
        );
        assert_eq!(dst_ip, src.ip());
        assert_eq!(src_port, echo_b.port());
        assert_eq!(dst_port, src.port());
        assert_eq!(payload, b"open-compatible");

        let peer_c = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind peer C");
        let c_addr = peer_c.local_addr().expect("peer C addr");
        peer_c
            .send_to(b"from-c", mapped_peer)
            .await
            .expect("send from peer C");
        let (src_ip, dst_ip, src_port, dst_port, payload) = recv_tun_udp(&mut tun_rx).await;
        assert_eq!(
            src_ip,
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            "unsolicited peer defaults to mapped reply source"
        );
        assert_eq!(dst_ip, src.ip());
        assert_eq!(src_port, c_addr.port());
        assert_eq!(dst_port, src.port());
        assert_eq!(payload, b"from-c");
        assert_eq!(bridge.sessions_len(), 1);
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_udp_backoff_datagrams_do_not_refresh_idle_timeout() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let dead_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind dead candidate");
        let dead_addr = dead_listener.local_addr().expect("dead candidate addr");
        drop(dead_listener);
        let activity = Arc::new(TunnelActivity::new());
        let drops = Arc::new(DropCounters::default());
        let transport = V2Transport::new(
            Arc::new(server.engine_config()),
            Some(Arc::clone(&activity)),
            Arc::clone(&drops),
        );
        assert!(transport.update_server_candidates(vec![dead_addr]));
        let (tun_tx, _tun_rx) = mpsc::channel(16);
        let mut bridge = V2UdpNatBridge::new(
            transport,
            UdpBridgeConfig {
                max_sessions: 4,
                idle_timeout: Duration::from_millis(120),
                max_shards: 1,
            },
            tun_tx,
            Arc::new(Notify::new()),
            Arc::clone(&drops),
            None,
        );
        let src = SocketAddr::from(([172, 19, 0, 1], 44_500));
        let dst = SocketAddr::from(([127, 0, 0, 1], 9));
        bridge.handle_datagram(src, dst, b"first");
        timeout(Duration::from_secs(5), async {
            while activity.dial_failure_count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("failed open must record a dial failure");
        assert_eq!(bridge.sessions_len(), 1);

        let started = tokio::time::Instant::now();
        while started.elapsed() < Duration::from_millis(200) {
            bridge.handle_datagram(src, dst, b"during-backoff");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(bridge.sessions_len(), 1);
        bridge.sweep_idle();
        assert_eq!(
            bridge.sessions_len(),
            0,
            "failed-backoff datagrams must not keep the session alive"
        );
        bridge.reset();
    })
    .await
    .expect("test timed out");
}

async fn spawn_recording_tcp_sink() -> (SocketAddr, Arc<AtomicUsize>, Arc<std::sync::Mutex<Vec<u8>>>)
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind recording TCP sink");
    let addr = listener.local_addr().expect("recording TCP sink addr");
    let total = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let task_total = Arc::clone(&total);
    let task_received = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let total = Arc::clone(&task_total);
            let received = Arc::clone(&task_received);
            tokio::spawn(async move {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            total.fetch_add(n, Ordering::AcqRel);
                            received
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .extend_from_slice(&buf[..n]);
                        }
                    }
                }
            });
        }
    });
    (addr, total, received)
}

async fn engine_tcp_send_chunks(
    host_tun: &mut MemoryTun,
    src_port: u16,
    iss: u32,
    dst: SocketAddr,
    chunks: &[Vec<u8>],
) {
    let src_ip = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    let segment = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
        build_ip_tcp_packet_slices(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            seq,
            ack,
            flags,
            65_535,
            &[],
            data,
            &[],
        )
        .expect("build TCP segment")
    };
    host_tun
        .send(&segment(iss, 0, TCP_SYN, &[]))
        .await
        .expect("send SYN");

    let mut buf = vec![0u8; 4096];
    let mut server_seq = None;
    timeout(TEST_TIMEOUT, async {
        while server_seq.is_none() {
            let n = host_tun.recv(&mut buf).await.expect("recv SYN-ACK");
            let Some(ip) = parse_ip(&buf[..n]) else {
                continue;
            };
            if ip.protocol != IP_PROTO_TCP || ip.src_ip != dst.ip() {
                continue;
            }
            let Some(tcp) = parse_tcp(ip.payload) else {
                continue;
            };
            if tcp.src_port == dst.port() && tcp.dst_port == src_port && tcp.flags & TCP_SYN != 0 {
                server_seq = Some(tcp.seq);
            }
        }
    })
    .await
    .expect("SYN-ACK timeout");
    let server_seq = server_seq.expect("server sequence").wrapping_add(1);
    host_tun
        .send(&segment(iss.wrapping_add(1), server_seq, TCP_ACK, &[]))
        .await
        .expect("send ACK");
    let mut seq = iss.wrapping_add(1);
    for chunk in chunks {
        host_tun
            .send(&segment(seq, server_seq, TCP_PSH | TCP_ACK, chunk))
            .await
            .expect("send chunk");
        seq = seq.wrapping_add(chunk.len() as u32);
    }
}

async fn wait_for_sink_bytes(total: &AtomicUsize, target: usize, label: &str) {
    timeout(TEST_TIMEOUT, async {
        while total.load(Ordering::Acquire) < target {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} timeout"));
}

async fn wait_for_counter(counter: &AtomicUsize, expected: usize, label: &str) {
    timeout(TEST_TIMEOUT, async {
        while counter.load(Ordering::Acquire) != expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} timeout"));
}

async fn stop_engine(
    shutdown_tx: watch::Sender<bool>,
    engine_task: tokio::task::JoinHandle<Result<(), beam_tun::EngineError>>,
) {
    let _ = shutdown_tx.send(true);
    engine_task
        .await
        .expect("engine task join")
        .expect("engine stopped cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_heavy_destination_opens_direct_channel_when_supported() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (sink, sink_total, sink_received) = spawn_recording_tcp_sink().await;
        let (engine_tun, mut host_tun) = MemoryTun::pair(65_535, 256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let activity = Arc::new(TunnelActivity::new());
        let engine_task = tokio::spawn(run_tun_engine_with_activity_and_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            base_engine_config(None),
            TunTransport::v2(server.engine_config()),
            shutdown_rx,
            Some(Arc::clone(&activity)),
        ));

        // The first flow stays on Control and marks the destination heavy.
        let heavy_chunk = vec![0xa5u8; 60_000];
        let heavy_chunks = vec![heavy_chunk; 5];
        engine_tcp_send_chunks(&mut host_tun, 47_000, 1_000, sink, &heavy_chunks).await;
        wait_for_sink_bytes(&sink_total, 5 * 60_000, "heavy control flow").await;
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            1,
            "first flow must open only the Control lane"
        );

        // The next flow to the same destination uses Bulk-Direct.
        engine_tcp_send_chunks(
            &mut host_tun,
            47_001,
            2_000,
            sink,
            &[b"direct-path".to_vec()],
        )
        .await;
        wait_for_sink_bytes(&sink_total, 5 * 60_000 + 11, "direct flow").await;
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            2,
            "heavy destination must open one Direct connection"
        );
        assert!(
            sink_received
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .ends_with(b"direct-path"),
            "payload must arrive over the Direct stream"
        );

        stop_engine(shutdown_tx, engine_task).await;
        wait_for_counter(&server.control_accepted, 1, "control counter").await;
        wait_for_counter(&server.direct_accepted, 1, "direct counter").await;
        assert_eq!(
            server.bulk_accepted.load(Ordering::Acquire),
            0,
            "direct flow must not create a Bulk connection"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_direct_limit_falls_back_to_bulk_without_global_cooldown() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start_with_zero_direct_cap().await;
        let (sink_a, sink_a_total, sink_a_received) = spawn_recording_tcp_sink().await;
        let (sink_b, sink_b_total, sink_b_received) = spawn_recording_tcp_sink().await;
        let (engine_tun, mut host_tun) = MemoryTun::pair(65_535, 256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let activity = Arc::new(TunnelActivity::new());
        let engine_task = tokio::spawn(run_tun_engine_with_activity_and_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            base_engine_config(None),
            TunTransport::v2(server.engine_config()),
            shutdown_rx,
            Some(Arc::clone(&activity)),
        ));

        let heavy_chunk = vec![0x5au8; 60_000];
        let heavy_chunks = vec![heavy_chunk; 5];
        engine_tcp_send_chunks(&mut host_tun, 47_100, 1_000, sink_a, &heavy_chunks).await;
        wait_for_sink_bytes(&sink_a_total, 5 * 60_000, "heavy control flow A").await;
        engine_tcp_send_chunks(&mut host_tun, 47_103, 1_000, sink_b, &heavy_chunks).await;
        wait_for_sink_bytes(&sink_b_total, 5 * 60_000, "heavy control flow B").await;
        assert_eq!(server.accepted.load(Ordering::Acquire), 1);

        // First heavy flow tries Direct, gets Limit, then falls back to Bulk.
        engine_tcp_send_chunks(
            &mut host_tun,
            47_101,
            2_000,
            sink_a,
            &[b"first-bulk".to_vec()],
        )
        .await;
        wait_for_sink_bytes(&sink_a_total, 5 * 60_000 + 10, "first fallback flow").await;
        wait_for_counter(&server.accepted, 3, "direct plus bulk dial").await;
        wait_for_counter(&server.direct_accepted, 1, "limited direct counter").await;
        assert!(
            sink_a_received
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .ends_with(b"first-bulk"),
            "fallback flow must deliver through the Bulk mux"
        );

        // A second heavy destination still tries Direct; Limit is not cached
        // as a global unsupported server.
        engine_tcp_send_chunks(
            &mut host_tun,
            47_102,
            3_000,
            sink_b,
            &[b"second-bulk".to_vec()],
        )
        .await;
        wait_for_sink_bytes(&sink_b_total, 5 * 60_000 + 11, "second fallback flow").await;
        wait_for_counter(&server.accepted, 4, "second direct attempt").await;
        wait_for_counter(&server.direct_accepted, 2, "second limited direct counter").await;
        assert_eq!(
            activity.dial_failure_count(),
            0,
            "Direct Limit must not increment dial failure counters"
        );
        assert_eq!(activity.consecutive_failure_count(), 0);
        assert!(
            sink_b_received
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .ends_with(b"second-bulk"),
            "second flow must deliver through the reused Bulk lane"
        );

        stop_engine(shutdown_tx, engine_task).await;
        wait_for_counter(&server.control_accepted, 1, "control counter").await;
        wait_for_counter(&server.bulk_accepted, 1, "bulk counter").await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_small_flow_stays_on_control_without_direct_or_bulk() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (sink, sink_total, _) = spawn_recording_tcp_sink().await;
        let (engine_tun, mut host_tun) = MemoryTun::pair(1500, 128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine_task = tokio::spawn(run_tun_engine_with_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            base_engine_config(None),
            TunTransport::v2(server.engine_config()),
            shutdown_rx,
        ));

        engine_tcp_send_chunks(
            &mut host_tun,
            47_200,
            1_000,
            sink,
            &[b"small-control".to_vec()],
        )
        .await;
        wait_for_sink_bytes(&sink_total, 13, "small control flow").await;
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            1,
            "small flow must only open the Control lane"
        );

        stop_engine(shutdown_tx, engine_task).await;
        wait_for_counter(&server.control_accepted, 1, "control counter").await;
        assert_eq!(server.bulk_accepted.load(Ordering::Acquire), 0);
        assert_eq!(server.direct_accepted.load(Ordering::Acquire), 0);
    })
    .await
    .expect("test timed out");
}

fn base_engine_config(network_reset: Option<watch::Receiver<u64>>) -> TunEngineConfig {
    let reality =
        RealityClientConfig::new([1u8; 32], "0123456789abcdef", TEST_SNI).expect("reality");
    let client = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        reality,
        [2u8; 16],
    );
    TunEngineConfig {
        client,
        route: RoutePolicy {
            reject_quic: false,
            drop_private_destinations: false,
            exclude_ips: ExcludeIps::default(),
            intercept_dns: false,
        },
        max_tcp_connections: 8,
        tcp_relay_idle_timeout: Some(Duration::from_secs(5)),
        udp: UdpBridgeConfig::default(),
        dns: None,
        network_reset,
    }
}

async fn engine_tcp_dns_query(
    host_tun: &mut MemoryTun,
    src_port: u16,
    iss: u32,
    dst: SocketAddr,
    query: &[u8],
) -> Vec<u8> {
    let src_ip = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    let segment = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
        build_ip_tcp_packet_slices(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            seq,
            ack,
            flags,
            65_535,
            &[],
            data,
            &[],
        )
        .expect("build TCP segment")
    };
    let mut payload = Vec::with_capacity(2 + query.len());
    payload.extend_from_slice(&(query.len() as u16).to_be_bytes());
    payload.extend_from_slice(query);
    host_tun
        .send(&segment(iss, 0, TCP_SYN, &[]))
        .await
        .expect("send SYN");

    let mut buf = vec![0u8; 4096];
    let mut server_seq = None;
    timeout(TEST_TIMEOUT, async {
        while server_seq.is_none() {
            let n = host_tun.recv(&mut buf).await.expect("recv SYN-ACK");
            let Some(ip) = parse_ip(&buf[..n]) else {
                continue;
            };
            if ip.protocol != IP_PROTO_TCP || ip.src_ip != dst.ip() {
                continue;
            }
            let Some(tcp) = parse_tcp(ip.payload) else {
                continue;
            };
            if tcp.src_port == dst.port() && tcp.dst_port == src_port && tcp.flags & TCP_SYN != 0 {
                server_seq = Some(tcp.seq);
            }
        }
    })
    .await
    .expect("SYN-ACK timeout");
    let server_seq = server_seq.expect("server sequence");
    host_tun
        .send(&segment(
            iss.wrapping_add(1),
            server_seq.wrapping_add(1),
            TCP_ACK,
            &[],
        ))
        .await
        .expect("send ACK");
    host_tun
        .send(&segment(
            iss.wrapping_add(1),
            server_seq.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            &payload,
        ))
        .await
        .expect("send DNS query");

    let mut received = Vec::new();
    timeout(TEST_TIMEOUT, async {
        loop {
            if received.len() >= 2 {
                let reply_len = usize::from(u16::from_be_bytes([received[0], received[1]]));
                if received.len() >= 2 + reply_len {
                    break;
                }
            }
            let n = host_tun.recv(&mut buf).await.expect("recv DNS reply");
            let Some(ip) = parse_ip(&buf[..n]) else {
                continue;
            };
            if ip.protocol != IP_PROTO_TCP || ip.src_ip != dst.ip() {
                continue;
            }
            let Some(tcp) = parse_tcp(ip.payload) else {
                continue;
            };
            if tcp.src_port == dst.port() && tcp.dst_port == src_port && !tcp.payload.is_empty() {
                received.extend_from_slice(tcp.payload);
            }
        }
    })
    .await
    .expect("TCP DNS reply timeout");
    let reply_len = usize::from(u16::from_be_bytes([received[0], received[1]]));
    received[2..2 + reply_len].to_vec()
}

async fn engine_tcp_round_trip(
    host_tun: &mut MemoryTun,
    src_port: u16,
    iss: u32,
    dst: SocketAddr,
    payload: &[u8],
) -> Vec<u8> {
    let src_ip = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
    let segment = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
        build_ip_tcp_packet_slices(
            src_ip,
            src_port,
            dst.ip(),
            dst.port(),
            seq,
            ack,
            flags,
            65_535,
            &[],
            data,
            &[],
        )
        .expect("build TCP segment")
    };
    host_tun
        .send(&segment(iss, 0, TCP_SYN, &[]))
        .await
        .expect("send SYN");

    let mut buf = vec![0u8; 4096];
    let mut server_seq = None;
    timeout(TEST_TIMEOUT, async {
        while server_seq.is_none() {
            let n = host_tun.recv(&mut buf).await.expect("recv SYN-ACK");
            let Some(ip) = parse_ip(&buf[..n]) else {
                continue;
            };
            if ip.protocol != IP_PROTO_TCP || ip.src_ip != dst.ip() {
                continue;
            }
            let Some(tcp) = parse_tcp(ip.payload) else {
                continue;
            };
            if tcp.src_port == dst.port() && tcp.dst_port == src_port && tcp.flags & TCP_SYN != 0 {
                server_seq = Some(tcp.seq);
            }
        }
    })
    .await
    .expect("SYN-ACK timeout");
    let server_seq = server_seq.expect("server sequence");
    host_tun
        .send(&segment(
            iss.wrapping_add(1),
            server_seq.wrapping_add(1),
            TCP_ACK,
            &[],
        ))
        .await
        .expect("send ACK");
    host_tun
        .send(&segment(
            iss.wrapping_add(1),
            server_seq.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            payload,
        ))
        .await
        .expect("send payload");

    let mut received = Vec::new();
    timeout(TEST_TIMEOUT, async {
        while received.len() < payload.len() {
            let n = host_tun.recv(&mut buf).await.expect("recv TCP reply");
            let Some(ip) = parse_ip(&buf[..n]) else {
                continue;
            };
            if ip.protocol != IP_PROTO_TCP || ip.src_ip != dst.ip() {
                continue;
            }
            let Some(tcp) = parse_tcp(ip.payload) else {
                continue;
            };
            if tcp.src_port == dst.port() && tcp.dst_port == src_port && !tcp.payload.is_empty() {
                received.extend_from_slice(tcp.payload);
            }
        }
    })
    .await
    .expect("TCP payload timeout");
    received
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_engine_tcp_udp_round_trip_and_network_reset() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let tcp_echo = spawn_tcp_echo().await;
        let udp_echo = spawn_udp_echo().await;
        let v2_config = Arc::new(server.engine_config());
        let (engine_tun, mut host_tun) = MemoryTun::pair(1500, 128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (reset_tx, reset_rx) = watch::channel(0u64);
        let activity = Arc::new(TunnelActivity::new());
        let engine_cfg = base_engine_config(Some(reset_rx));
        let engine_task = tokio::spawn(run_tun_engine_with_activity_and_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            engine_cfg,
            TunTransport::V2(Arc::clone(&v2_config)),
            shutdown_rx,
            Some(Arc::clone(&activity)),
        ));

        // UDP flow through the engine's v2 NAT bridge.
        let udp_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 19, 0, 1),
            52_100,
            Ipv4Addr::LOCALHOST,
            udp_echo.port(),
            b"engine-v2-udp",
        )
        .expect("UDP packet");
        host_tun.send(&udp_pkt).await.expect("send UDP");
        let mut buf = vec![0u8; 4096];
        let n = timeout(TEST_TIMEOUT, host_tun.recv(&mut buf))
            .await
            .expect("UDP reply timeout")
            .expect("recv UDP reply");
        let ip = parse_ipv4(&buf[..n]).expect("reply IPv4");
        assert_eq!(ip.protocol, IP_PROTO_UDP);
        let udp = parse_udp(ip.payload).expect("reply UDP");
        assert_eq!(udp.src_port, udp_echo.port());
        assert_eq!(udp.dst_port, 52_100);
        assert_eq!(udp.payload, b"engine-v2-udp");

        // TCP flow through the engine's v2 relay.
        let received =
            engine_tcp_round_trip(&mut host_tun, 45_000, 1_000, tcp_echo, b"engine-v2-tcp").await;
        assert_eq!(received, b"engine-v2-tcp");
        assert!(activity.last_success_age().is_some());
        assert!(activity.bytes_tx() > 0);
        assert!(activity.bytes_rx() > 0);
        let before_reset = server.accepted.load(Ordering::Acquire);
        assert!(before_reset >= 1);

        // Engine network reset drops the mux; the next flow reconnects.
        reset_tx.send(1).expect("send network reset");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let received_after =
            engine_tcp_round_trip(&mut host_tun, 45_001, 2_000, tcp_echo, b"engine-v2-reset").await;
        assert_eq!(received_after, b"engine-v2-reset");
        assert!(
            server.accepted.load(Ordering::Acquire) > before_reset,
            "network reset must close the old v2 mux and reconnect"
        );

        let _ = shutdown_tx.send(true);
        engine_task
            .await
            .expect("engine task join")
            .expect("engine stopped cleanly");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_local_limit_reached_does_not_record_dial_failure() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let echo = spawn_tcp_echo().await;
        let parsed = link::parse(&server.link).expect("parse link");
        let client = beam_core::v2::client::V2ClientConfig::from_link(&parsed)
            .expect("v2 client config")
            .with_max_streams_per_lane(0);
        let config = Arc::new(V2EngineConfig::new(client, [server.addr]));
        let activity = Arc::new(TunnelActivity::new());
        let transport = V2Transport::new(
            config,
            Some(Arc::clone(&activity)),
            Arc::new(DropCounters::default()),
        );

        for _ in 0..8 {
            let err = match timeout(TEST_TIMEOUT, transport.open_tcp(echo)).await {
                Ok(Ok(_)) => panic!("local stream cap must reject"),
                Ok(Err(err)) => err,
                Err(_) => panic!("open timeout"),
            };
            assert!(matches!(err, V2MuxError::LimitReached));
        }
        assert_eq!(
            activity.dial_failure_count(),
            0,
            "local stream caps must not record upstream dial failures"
        );
        assert_eq!(activity.consecutive_failure_count(), 0);
        transport.reset().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_engine_dns_doh_uses_control_lane_for_udp_and_tcp_53() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (doh, cert) = spawn_mock_doh_server().await;
        let (engine_tun, mut host_tun) = MemoryTun::pair(1500, 128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut engine_cfg = base_engine_config(None);
        engine_cfg.route.intercept_dns = true;
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
            host: "127.0.0.1".to_owned(),
            port: doh.addr.port(),
            path: "/dns-query".to_owned(),
        });
        dns_cfg.tun_dns_peer = Some(peer);
        dns_cfg.custom_root_certs = vec![cert];
        dns_cfg.query_timeout = Duration::from_secs(3);
        engine_cfg.dns = Some(dns_cfg);
        let engine_task = tokio::spawn(run_tun_engine_with_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            engine_cfg,
            TunTransport::v2(server.engine_config()),
            shutdown_rx,
        ));

        let query = build_dns_query(0x2222, "v2-dns-udp.example");
        let pkt = build_ipv4_udp_packet(Ipv4Addr::new(172, 19, 0, 1), 54_200, peer, 53, &query)
            .expect("UDP DNS packet");
        host_tun.send(&pkt).await.expect("send UDP DNS");
        let mut buf = vec![0u8; 4096];
        let n = timeout(TEST_TIMEOUT, host_tun.recv(&mut buf))
            .await
            .expect("UDP DNS reply timeout")
            .expect("recv UDP DNS reply");
        let ip = parse_ipv4(&buf[..n]).expect("DNS reply IPv4");
        assert_eq!(ip.protocol, IP_PROTO_UDP);
        let udp = parse_udp(ip.payload).expect("DNS reply UDP");
        assert_eq!(udp.dst_port, 54_200);
        assert_eq!(udp.payload[..2], 0x2222u16.to_be_bytes());
        let (ttl, ips) = beam_tun::dns::parse_dns_response_meta(udp.payload);
        assert_eq!(ttl, Some(60));
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(doh.requests.load(Ordering::Acquire), 1);
        assert!(
            !engine_task.is_finished(),
            "v2 engine with DNS must keep running"
        );
        assert!(
            server.accepted.load(Ordering::Acquire) == 1,
            "DNS dial must open only the Control mux"
        );

        let tcp_query = build_dns_query(0x3333, "v2-dns-tcp.example");
        let tcp_reply = engine_tcp_dns_query(
            &mut host_tun,
            45_300,
            3_000,
            SocketAddr::new(IpAddr::V4(peer), 53),
            &tcp_query,
        )
        .await;
        assert_eq!(tcp_reply[..2], 0x3333u16.to_be_bytes());
        let (ttl, ips) = beam_tun::dns::parse_dns_response_meta(&tcp_reply);
        assert_eq!(ttl, Some(60));
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(doh.requests.load(Ordering::Acquire), 2);
        assert_eq!(
            doh.connections.load(Ordering::Acquire),
            1,
            "both queries reuse one pooled DoH connection"
        );

        let _ = shutdown_tx.send(true);
        engine_task
            .await
            .expect("engine task join")
            .expect("engine stopped cleanly");
        timeout(TEST_TIMEOUT, async {
            loop {
                if server.control_accepted.load(Ordering::Acquire)
                    + server.bulk_accepted.load(Ordering::Acquire)
                    >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server lane counters timeout");
        assert_eq!(
            server.control_accepted.load(Ordering::Acquire),
            1,
            "DoH over v2 must use the Control lane"
        );
        assert_eq!(
            server.bulk_accepted.load(Ordering::Acquire),
            0,
            "DNS must not open a Bulk lane"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_engine_dns_uses_control_while_bulk_relay_active() {
    timeout(TEST_TIMEOUT * 2, async {
        let server = TestV2Server::start().await;
        let (doh, cert) = spawn_mock_doh_server().await;
        let echo = spawn_tcp_echo().await;
        let (engine_tun, mut host_tun) = MemoryTun::pair(1500, 128);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut engine_cfg = base_engine_config(None);
        engine_cfg.route.intercept_dns = true;
        let peer = Ipv4Addr::new(172, 19, 0, 2);
        let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
            host: "127.0.0.1".to_owned(),
            port: doh.addr.port(),
            path: "/dns-query".to_owned(),
        });
        dns_cfg.tun_dns_peer = Some(peer);
        dns_cfg.custom_root_certs = vec![cert];
        dns_cfg.query_timeout = Duration::from_secs(3);
        engine_cfg.dns = Some(dns_cfg);
        let parsed = link::parse(&server.link).expect("parse link");
        let client = beam_core::v2::client::V2ClientConfig::from_link(&parsed)
            .expect("v2 client config")
            .with_max_streams_per_lane(beam_core::v2::mux::CONTROL_RESERVED_STREAMS + 1);
        let v2_config = V2EngineConfig::from_shared(Arc::new(client), [server.addr]);
        let engine_task = tokio::spawn(run_tun_engine_with_transport(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            engine_cfg,
            TunTransport::v2(v2_config),
            shutdown_rx,
        ));

        // One small relay takes the only non-reserved Control TCP slot.
        let control_relay =
            engine_tcp_round_trip(&mut host_tun, 45_399, 3_000, echo, b"control-while-bulk").await;
        assert_eq!(control_relay, b"control-while-bulk");
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            1,
            "first small relay must start on Control"
        );

        // The next relay falls back to Bulk because the 32 reserved Control
        // slots for DoH/UDP must stay free. Keep it open while DNS runs.
        let relay =
            engine_tcp_round_trip(&mut host_tun, 45_400, 4_000, echo, b"bulk-while-dns").await;
        assert_eq!(relay, b"bulk-while-dns");
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            2,
            "relay must open the lazy Bulk lane next to Control"
        );

        let query = build_dns_query(0x4444, "v2-dns-during-bulk.example");
        let pkt = build_ipv4_udp_packet(Ipv4Addr::new(172, 19, 0, 1), 54_201, peer, 53, &query)
            .expect("UDP DNS while bulk packet");
        host_tun.send(&pkt).await.expect("send UDP DNS while bulk");
        let mut buf = vec![0u8; 4096];
        let n = timeout(TEST_TIMEOUT, host_tun.recv(&mut buf))
            .await
            .expect("UDP DNS while bulk reply timeout")
            .expect("recv UDP DNS while bulk reply");
        let ip = parse_ipv4(&buf[..n]).expect("DNS while bulk reply IPv4");
        assert_eq!(ip.protocol, IP_PROTO_UDP);
        let udp = parse_udp(ip.payload).expect("DNS while bulk reply UDP");
        assert_eq!(udp.dst_port, 54_201);
        assert_eq!(udp.payload[..2], 0x4444u16.to_be_bytes());
        let (ttl, ips) = beam_tun::dns::parse_dns_response_meta(udp.payload);
        assert_eq!(ttl, Some(60));
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
        assert_eq!(doh.requests.load(Ordering::Acquire), 1);
        assert_eq!(
            server.accepted.load(Ordering::Acquire),
            2,
            "DNS over v2 must reuse the existing Control lane"
        );

        let _ = shutdown_tx.send(true);
        engine_task
            .await
            .expect("engine task join")
            .expect("engine stopped cleanly");
        timeout(TEST_TIMEOUT, async {
            loop {
                if server.control_accepted.load(Ordering::Acquire)
                    + server.bulk_accepted.load(Ordering::Acquire)
                    >= 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server lane counters timeout");
        assert_eq!(
            server.control_accepted.load(Ordering::Acquire),
            1,
            "DNS and control traffic must use the Control lane"
        );
        assert_eq!(
            server.bulk_accepted.load(Ordering::Acquire),
            1,
            "relay traffic must use the Bulk lane"
        );
    })
    .await
    .expect("test timed out");
}
