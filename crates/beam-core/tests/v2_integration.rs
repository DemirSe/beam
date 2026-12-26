//! Deterministic loopback-only integration tests for the Beam v2 protocol.
//!
//! Every test runs against a local listener with self-signed TLS 1.3
//! certificates and a temporary replay cache. No root, external network, or
//! wall-clock sleeps are required.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beam_core::v2::auth::{IdentityStore, UserIdentity, compute_auth_mac};
use beam_core::v2::client::{V2ClientConfig, V2ClientError, V2Session};
use beam_core::v2::frame::{
    AuthCode, ChannelKind, CloseCode, Frame, TargetAddr, read_frame, write_frame,
};
use beam_core::v2::server::{ConnectionOutcome, V2ServerConfig, V2ServerError, handle_connection};
use beam_core::v2::tls::{
    build_client_config_pinned, build_server_config, generate_self_signed, server_name_from_str,
};
use beam_core::v2::{AUTH_KEY_LEN, MAX_FRAME_PAYLOAD, NONCE_LEN, PROTOCOL_VERSION};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

const TEST_SNI: &str = "whatsapp.net";
const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const OUTCOME_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct TlsMaterial {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn tls_material() -> TlsMaterial {
    assert_eq!(TEST_SNI, "whatsapp.net");
    let (cert, key) = generate_self_signed(TEST_SNI).expect("generate self-signed certificate");
    let server = build_server_config(cert.clone(), key).expect("build server TLS config");
    let client = build_client_config_pinned(cert).expect("build pinned client TLS config");
    TlsMaterial { server, client }
}

fn test_key(seed: u8) -> [u8; AUTH_KEY_LEN] {
    let mut key = [0u8; AUTH_KEY_LEN];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
    }
    key
}

fn alice_bob_identities() -> Arc<IdentityStore> {
    let store = IdentityStore::from_identities(vec![
        UserIdentity {
            name: "alice".to_owned(),
            key: Zeroizing::new(test_key(0x11)),
        },
        UserIdentity {
            name: "bob".to_owned(),
            key: Zeroizing::new(test_key(0x22)),
        },
    ])
    .expect("valid identity store");
    Arc::new(store)
}

fn server_config(
    server_tls: Arc<rustls::ServerConfig>,
    identities: Arc<IdentityStore>,
    allow_private_egress: bool,
) -> Arc<V2ServerConfig> {
    Arc::new(
        V2ServerConfig::new(server_tls, identities).with_allow_private_egress(allow_private_egress),
    )
}

fn client_config(client_tls: Arc<rustls::ClientConfig>, key: [u8; AUTH_KEY_LEN]) -> V2ClientConfig {
    V2ClientConfig::new(client_tls, TEST_SNI, Zeroizing::new(key))
}

struct TestServer {
    addr: SocketAddr,
    outcomes: mpsc::UnboundedReceiver<Result<ConnectionOutcome, V2ServerError>>,
    accept_task: JoinHandle<()>,
}

impl TestServer {
    async fn start(config: Arc<V2ServerConfig>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v2 server");
        let addr = listener.local_addr().expect("server local addr");
        let (outcome_tx, outcomes) = mpsc::unbounded_channel();

        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let config = Arc::clone(&config);
                let outcome_tx = outcome_tx.clone();
                tokio::spawn(async move {
                    let outcome = handle_connection(stream, config).await;
                    let _ = outcome_tx.send(outcome);
                });
            }
        });

        Self {
            addr,
            outcomes,
            accept_task,
        }
    }

    async fn next_outcome(&mut self) -> ConnectionOutcome {
        timeout(OUTCOME_TIMEOUT, self.outcomes.recv())
            .await
            .expect("timed out waiting for connection outcome")
            .expect("outcome channel closed")
            .expect("server connection failed")
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

struct TcpEcho {
    port: u16,
    task: JoinHandle<()>,
}

impl Drop for TcpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_tcp_echo() -> TcpEcho {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind TCP echo");
    let port = listener.local_addr().expect("TCP echo addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });
    TcpEcho { port, task }
}

struct UdpEcho {
    port: u16,
    task: JoinHandle<()>,
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_udp_echo() -> UdpEcho {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP echo");
    let port = socket.local_addr().expect("UDP echo addr").port();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if socket.send_to(&buf[..read], peer).await.is_err() {
                break;
            }
        }
    });
    UdpEcho { port, task }
}

async fn raw_tls_connect(
    addr: SocketAddr,
    client_tls: Arc<rustls::ClientConfig>,
) -> TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.expect("TCP connect");
    let _ = tcp.set_nodelay(true);
    let server_name = server_name_from_str(TEST_SNI).expect("valid test SNI");
    TlsConnector::from(client_tls)
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake")
}

async fn read_all_until_closed(mut stream: TlsStream<TcpStream>) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => received.extend_from_slice(&buf[..read]),
            // Silent reject paths close TCP without a TLS close_notify; rustls
            // reports that bare FIN as UnexpectedEof. Any other TLS error fails.
            Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => panic!("expected clean EOF, got read error: {error}"),
            Err(_) => panic!("timed out waiting for server to close connection"),
        }
    }
    received
}

fn auth_hello(
    key: &[u8; AUTH_KEY_LEN],
    version: u8,
    channel: ChannelKind,
    nonce: [u8; NONCE_LEN],
) -> Frame {
    let timestamp_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_secs();
    let mac = compute_auth_mac(key, version, channel as u8, timestamp_secs, &nonce);
    Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    }
}

async fn read_stream_until(
    session: &mut V2Session,
    stream_id: u32,
    received: &mut Vec<u8>,
    target_len: usize,
) {
    timeout(IO_TIMEOUT, async {
        while received.len() < target_len {
            match session.recv().await.expect("recv frame") {
                Some(Frame::StreamData {
                    stream_id: id,
                    data,
                }) if id == stream_id => {
                    received.extend_from_slice(&data);
                }
                Some(Frame::StreamClose {
                    stream_id: id,
                    code,
                }) if id == stream_id => {
                    panic!("stream {id} closed before full payload: {code:?}");
                }
                Some(other) => panic!("unexpected frame: {other:?}"),
                None => panic!("session closed before full payload"),
            }
        }
    })
    .await
    .expect("timed out waiting for stream bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_identity_accept_and_ping() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;

        for (name, seed, seq) in [("alice", 0x11u8, 11u64), ("bob", 0x22u8, 22u64)] {
            let client = client_config(Arc::clone(&client_tls), test_key(seed));
            let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
                .await
                .expect("authenticated connect");
            assert_eq!(
                session
                    .ping(seq, Duration::from_secs(2))
                    .await
                    .expect("ping"),
                seq
            );
            session.shutdown().await.expect("shutdown");
            assert_eq!(
                server.next_outcome().await,
                ConnectionOutcome::Accepted {
                    user_name: name.to_owned(),
                    channel: ChannelKind::Control,
                }
            );
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_key_closes_silently() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;

        let wrong_config = client_config(Arc::clone(&client_tls), test_key(0x99));
        let error = V2Session::connect(server.addr, &wrong_config, ChannelKind::Control)
            .await
            .expect_err("wrong key must fail authentication");
        assert!(
            matches!(error, V2ClientError::AuthRejected),
            "unexpected client error: {error:?}"
        );
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);

        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let wrong_key = test_key(0x99);
        let hello = auth_hello(
            &wrong_key,
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x91; NONCE_LEN],
        );
        write_frame(&mut raw, &hello).await.expect("write hello");
        let bytes = read_all_until_closed(raw).await;
        assert!(
            bytes.is_empty(),
            "server sent {} bytes to an unauthenticated peer",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_attack_closes_silently() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;

        let alice_key = test_key(0x11);
        let hello = auth_hello(
            &alice_key,
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x77; NONCE_LEN],
        );

        let mut first = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_frame(&mut first, &hello)
            .await
            .expect("write first hello");
        let ack = timeout(IO_TIMEOUT, read_frame(&mut first))
            .await
            .expect("ack timeout")
            .expect("ack read")
            .expect("ack frame");
        assert_eq!(
            ack,
            Frame::AuthAck {
                version: PROTOCOL_VERSION,
                ok: true,
                code: AuthCode::Ok,
            }
        );
        first.shutdown().await.expect("first shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );

        let mut second = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_frame(&mut second, &hello)
            .await
            .expect("write replayed hello");
        let bytes = read_all_until_closed(second).await;
        assert!(
            bytes.is_empty(),
            "replayed handshake received {} response bytes",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn version_mismatch_valid_vs_invalid_key() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;
        let wrong_version = PROTOCOL_VERSION.wrapping_add(1);

        let alice_client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let result = V2Session::connect_with_version(
            server.addr,
            &alice_client,
            ChannelKind::Control,
            wrong_version,
        )
        .await;
        match result {
            Err(V2ClientError::VersionMismatch {
                server_version,
                client_version,
            }) => {
                assert_eq!(server_version, PROTOCOL_VERSION);
                assert_eq!(client_version, wrong_version);
            }
            other => {
                panic!("valid key with wrong version must yield VersionMismatch, got {other:?}")
            }
        }
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::VersionMismatch { got: wrong_version }
        );

        let bad_client = client_config(Arc::clone(&client_tls), test_key(0x99));
        let result = V2Session::connect_with_version(
            server.addr,
            &bad_client,
            ChannelKind::Control,
            wrong_version,
        )
        .await;
        match result {
            Err(V2ClientError::AuthRejected) => {}
            other => {
                panic!("invalid key with wrong version must yield AuthRejected, got {other:?}")
            }
        }
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);

        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let wrong_key = test_key(0x99);
        let hello = auth_hello(
            &wrong_key,
            wrong_version,
            ChannelKind::Control,
            [0x92; NONCE_LEN],
        );
        write_frame(&mut raw, &hello).await.expect("write hello");
        let bytes = read_all_until_closed(raw).await;
        assert!(
            bytes.is_empty(),
            "invalid key with wrong version received {} oracle bytes",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_tcp_echo_and_bulk_transfer() {
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), true);
        let mut server = TestServer::start(config).await;

        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let control_client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut control = V2Session::connect(server.addr, &control_client, ChannelKind::Control)
            .await
            .expect("control connect");
        let control_payload = b"beam v2 control tcp echo payload";
        control
            .open_stream(1, target.clone())
            .await
            .expect("open control stream");
        control
            .send(&Frame::StreamData {
                stream_id: 1,
                data: Bytes::from_static(control_payload),
            })
            .await
            .expect("send control data");
        let mut control_echo = Vec::new();
        read_stream_until(&mut control, 1, &mut control_echo, control_payload.len()).await;
        assert_eq!(control_echo.as_slice(), control_payload.as_slice());
        control
            .send(&Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::Normal,
            })
            .await
            .expect("close control stream");
        control.shutdown().await.expect("control shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );

        let bulk_client = client_config(Arc::clone(&client_tls), test_key(0x22));
        let mut bulk = V2Session::connect(server.addr, &bulk_client, ChannelKind::Bulk)
            .await
            .expect("bulk connect");
        let total = 320 * 1024;
        assert!(total >= 300 * 1024);
        let payload: Vec<u8> = (0..total)
            .map(|index: usize| (index.wrapping_mul(31) + 7) as u8)
            .collect();

        bulk.open_stream(2, target).await.expect("open bulk stream");
        let mut sent = 0usize;
        let mut received = Vec::with_capacity(total);
        const WINDOW_FRAMES: usize = 4;
        while sent < total {
            let round_end = (sent + WINDOW_FRAMES * MAX_FRAME_PAYLOAD).min(total);
            while sent < round_end {
                let end = (sent + MAX_FRAME_PAYLOAD).min(total);
                bulk.send(&Frame::StreamData {
                    stream_id: 2,
                    data: Bytes::copy_from_slice(&payload[sent..end]),
                })
                .await
                .expect("send bulk chunk");
                sent = end;
            }
            read_stream_until(&mut bulk, 2, &mut received, sent).await;
        }
        assert_eq!(received.as_slice(), payload.as_slice());
        assert!(received.len() >= 300 * 1024);
        bulk.send(&Frame::StreamClose {
            stream_id: 2,
            code: CloseCode::Normal,
        })
        .await
        .expect("close bulk stream");
        bulk.shutdown().await.expect("bulk shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "bob".to_owned(),
                channel: ChannelKind::Bulk,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_udp_echo() {
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), true);
        let mut server = TestServer::start(config).await;

        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control connect");
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);
        let datagram = Bytes::from_static(b"beam v2 udp echo datagram");
        session
            .send(&Frame::UdpDatagram {
                stream_id: 7,
                target: target.clone(),
                data: datagram.clone(),
            })
            .await
            .expect("send udp datagram");
        let reply = timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("udp reply timeout")
            .expect("udp recv")
            .expect("udp reply frame");
        assert_eq!(
            reply,
            Frame::UdpDatagram {
                stream_id: 7,
                target,
                data: datagram,
            }
        );
        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_egress_blocks_loopback() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = Arc::new(V2ServerConfig::new(server_tls, alice_bob_identities()));
        assert!(
            !config.allow_private_egress,
            "default server config must block private egress"
        );
        let mut server = TestServer::start(config).await;

        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control connect");
        let loopback = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9);

        session
            .open_stream(1, loopback.clone())
            .await
            .expect("send TCP stream open");
        let tcp_close = timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("TCP close timeout")
            .expect("TCP close recv")
            .expect("TCP close frame");
        assert_eq!(
            tcp_close,
            Frame::StreamClose {
                stream_id: 1,
                code: CloseCode::EgressBlocked,
            }
        );

        session
            .send(&Frame::UdpDatagram {
                stream_id: 2,
                target: loopback.clone(),
                data: Bytes::from_static(b"blocked"),
            })
            .await
            .expect("send UDP datagram");
        let udp_close = timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("UDP close timeout")
            .expect("UDP close recv")
            .expect("UDP close frame");
        assert_eq!(
            udp_close,
            Frame::StreamClose {
                stream_id: 2,
                code: CloseCode::EgressBlocked,
            }
        );

        let domain_target = TargetAddr::Domain("localhost".to_owned(), 9);
        session
            .open_stream(3, domain_target)
            .await
            .expect("send domain stream open");
        let domain_close = timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("domain close timeout")
            .expect("domain close recv")
            .expect("domain close frame");
        assert_eq!(
            domain_close,
            Frame::StreamClose {
                stream_id: 3,
                code: CloseCode::EgressBlocked,
            }
        );

        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );

        let bulk_client = client_config(Arc::clone(&client_tls), test_key(0x22));
        let mut bulk = V2Session::connect(server.addr, &bulk_client, ChannelKind::Bulk)
            .await
            .expect("bulk connect");
        bulk.open_stream(4, loopback)
            .await
            .expect("send bulk TCP stream open");
        let bulk_close = timeout(IO_TIMEOUT, bulk.recv())
            .await
            .expect("bulk close timeout")
            .expect("bulk close recv")
            .expect("bulk close frame");
        assert_eq!(
            bulk_close,
            Frame::StreamClose {
                stream_id: 4,
                code: CloseCode::EgressBlocked,
            }
        );
        bulk.shutdown().await.expect("bulk shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "bob".to_owned(),
                channel: ChannelKind::Bulk,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn beam2_link_pin_connects_and_rejects_missing_or_wrong_pin() {
    timeout(TEST_TIMEOUT, async {
        let (cert, key) = generate_self_signed(TEST_SNI).expect("generate self-signed cert");
        let pin = beam_core::v2::tls::encode_cert_pin(&cert);
        let server_tls = build_server_config(cert, key).expect("build server TLS config");
        let mut server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;

        let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let alice_key = test_key(0x11);
        let good_link = beam_core::v2::link::BeamV2Link {
            key: Zeroizing::new(alice_key),
            host: server.addr.ip().to_string(),
            port: server.addr.port(),
            sni: TEST_SNI.to_owned(),
            name: "alice".to_owned(),
            pin: Some(pin.clone()),
        };
        let encoded = good_link.to_link_string().expect("format beam2 link");
        let parsed = beam_core::v2::link::parse(&encoded).expect("parse beam2 link");

        // Valid pin connects, authenticates, and relays TCP echo end-to-end.
        let mut session = V2Session::connect_from_link(&parsed, ChannelKind::Control)
            .await
            .expect("connect from pinned beam2 link");
        session
            .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_addr.port()))
            .await
            .expect("open echo stream");
        let data = Bytes::from_static(b"beam-v2-pin-ok");
        session
            .send(&Frame::StreamData {
                stream_id: 1,
                data: data.clone(),
            })
            .await
            .expect("send echo payload");
        let reply = timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("reply timeout")
            .expect("reply recv")
            .expect("reply frame");
        assert_eq!(reply, Frame::StreamData { stream_id: 1, data });
        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );

        // Missing pin fails closed before connecting.
        let mut no_pin = parsed;
        no_pin.pin = None;
        assert!(matches!(
            V2Session::connect_from_link(&no_pin, ChannelKind::Control).await,
            Err(V2ClientError::MissingPin)
        ));

        // Wrong pin fails closed at TLS handshake.
        let wrong_pin = "ERERERERERERERERERERERERERERERERERERERERERE".to_owned();
        assert_ne!(wrong_pin, pin);
        no_pin.pin = Some(wrong_pin);
        assert!(
            V2Session::connect_from_link(&no_pin, ChannelKind::Control)
                .await
                .is_err()
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_upload_backpressure_completes_without_reset() {
    timeout(TEST_TIMEOUT, async {
        // Target receives 1 MiB slowly enough to fill STREAM_WRITE_CAPACITY (8).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sink");
        let port = listener.local_addr().expect("sink addr").port();
        let total = 1024 * 1024;
        let expected_hash = total;
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept sink");
            let mut got = 0usize;
            let mut buf = vec![0u8; 8 * 1024];
            while got < total {
                let n = socket.read(&mut buf).await.expect("sink read");
                assert!(n > 0, "sink hit premature EOF at {got}/{total}");
                for (i, byte) in buf[..n].iter().enumerate() {
                    let expected = ((got + i).wrapping_mul(17) + 3) as u8;
                    assert_eq!(*byte, expected, "byte mismatch at {}", got + i);
                }
                got += n;
                if got.is_multiple_of(128 * 1024) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            socket.write_all(b"OK").await.expect("sink ack");
            got
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Bulk)
            .await
            .expect("bulk connect");

        session
            .open_stream(10, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open upload stream");

        let mut sent = 0usize;
        while sent < total {
            let end = (sent + MAX_FRAME_PAYLOAD).min(total);
            let chunk: Vec<u8> = (sent..end)
                .map(|index| (index.wrapping_mul(17) + 3) as u8)
                .collect();
            session
                .send(&Frame::StreamData {
                    stream_id: 10,
                    data: Bytes::from(chunk),
                })
                .await
                .expect("send upload chunk");
            sent = end;
        }

        let mut ack = Vec::new();
        read_stream_until(&mut session, 10, &mut ack, 2).await;
        assert_eq!(ack.as_slice(), b"OK");
        assert_eq!(sink_task.await.expect("sink join"), expected_hash);

        session
            .send(&Frame::StreamClose {
                stream_id: 10,
                code: CloseCode::Normal,
            })
            .await
            .expect("close upload stream");
        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Bulk,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_mixed_tcp_burst_keeps_ping_and_udp_responsive() {
    timeout(TEST_TIMEOUT, async {
        // TCP source blasts 512 KiB toward the client on a Control connection.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind blast");
        let tcp_port = listener.local_addr().expect("blast addr").port();
        let blast_total = 512 * 1024;
        let _blast_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept blast");
            let chunk = vec![0x5Au8; 16 * 1024];
            let mut sent = 0usize;
            while sent < blast_total {
                let end = chunk.len().min(blast_total - sent);
                if socket.write_all(&chunk[..end]).await.is_err() {
                    break;
                }
                sent += end;
            }
        });
        let udp_echo = spawn_udp_echo().await;

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control connect");

        session
            .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, tcp_port))
            .await
            .expect("open blast stream");
        let udp_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_echo.port);
        let udp_payload = Bytes::from_static(b"priority-udp-ok");
        session
            .send(&Frame::UdpDatagram {
                stream_id: 2,
                target: udp_target.clone(),
                data: udp_payload.clone(),
            })
            .await
            .expect("send udp");
        session
            .send(&Frame::Ping { seq: 4242 })
            .await
            .expect("send ping");

        let mut got_tcp = 0usize;
        let mut got_pong = false;
        let mut got_udp = false;
        while got_tcp < blast_total || !got_pong || !got_udp {
            match timeout(IO_TIMEOUT, session.recv())
                .await
                .expect("recv timeout")
                .expect("recv error")
            {
                Some(Frame::StreamData { stream_id: 1, data }) => {
                    got_tcp += data.len();
                }
                Some(Frame::StreamClose {
                    stream_id: 1,
                    code: CloseCode::Normal,
                }) => {}
                Some(Frame::Pong { seq: 4242 }) => {
                    got_pong = true;
                }
                Some(Frame::UdpDatagram {
                    stream_id: 2,
                    target,
                    data,
                }) => {
                    assert_eq!(target, udp_target);
                    assert_eq!(data, udp_payload);
                    got_udp = true;
                }
                other => panic!("unexpected frame during mixed burst: {other:?}"),
            }
        }
        assert!(got_pong, "missing Pong during TCP burst");
        assert!(got_udp, "missing UDP reply during TCP burst");
        assert_eq!(got_tcp, blast_total);

        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blackholed_tcp_open_does_not_block_ping_or_healthy_stream() {
    timeout(TEST_TIMEOUT, async {
        let echo_server = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut cfg = server_config(server_tls, alice_bob_identities(), true);
        if let Some(inner) = Arc::get_mut(&mut cfg) {
            inner.dial_timeout = Duration::from_secs(2);
        }
        let mut server = TestServer::start(cfg).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control connect");

        // Stream 1 targets TEST-NET-1 (RFC 5737) which should either hang on dial or fail
        // quickly depending on environment routing; either way Ping + stream 2 must proceed
        // immediately without waiting for dial_timeout.
        session
            .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1), 443))
            .await
            .expect("open blackhole stream");
        session
            .send(&Frame::Ping { seq: 777 })
            .await
            .expect("send ping");
        session
            .open_stream(2, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_server.port))
            .await
            .expect("open echo stream");
        let payload = Bytes::from_static(b"no-hol-block");
        session
            .send(&Frame::StreamData {
                stream_id: 2,
                data: payload.clone(),
            })
            .await
            .expect("send echo data");

        let started = tokio::time::Instant::now();
        let mut got_pong = false;
        let mut got_echo = Vec::new();
        while !got_pong || got_echo.len() < payload.len() {
            match timeout(Duration::from_millis(500), session.recv())
                .await
                .expect("ping/echo blocked by stream 1 dial")
                .expect("recv error")
            {
                Some(Frame::Pong { seq: 777 }) => got_pong = true,
                Some(Frame::StreamData { stream_id: 2, data }) => got_echo.extend_from_slice(&data),
                Some(Frame::StreamClose { stream_id: 1, .. }) => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "ping/echo took too long: {:?}",
            started.elapsed()
        );
        assert_eq!(got_echo.as_slice(), payload.as_ref());

        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_tcp_stream_closes_with_timeout_while_session_lives() {
    timeout(TEST_TIMEOUT, async {
        // Accept TCP stream 1 and keep it completely silent.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind silent");
        let port = listener.local_addr().expect("silent addr").port();
        let _silent = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.expect("accept silent");
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut cfg = server_config(server_tls, alice_bob_identities(), true);
        if let Some(inner) = Arc::get_mut(&mut cfg) {
            inner.idle_timeout = Duration::from_millis(200);
        }
        let mut server = TestServer::start(cfg).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control connect");

        session
            .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open silent stream");

        let mut closed_with_timeout = false;
        for seq in 1u64..=10 {
            // Keep the control channel itself alive with periodic pings.
            session
                .send(&Frame::Ping { seq })
                .await
                .expect("send keepalive ping");
            match timeout(Duration::from_millis(80), session.recv()).await {
                Ok(Ok(Some(Frame::StreamClose {
                    stream_id: 1,
                    code: CloseCode::Timeout,
                }))) => {
                    closed_with_timeout = true;
                    break;
                }
                Ok(Ok(Some(Frame::Pong { .. }))) => {}
                Err(_) => {}
                Ok(other) => panic!("unexpected frame: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            closed_with_timeout,
            "silent TCP stream should close with Timeout"
        );

        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_mux_control_bulk_udp_ping_round_trip() {
    use beam_core::v2::BULK_THRESHOLD_BYTES;
    use beam_core::v2::mux::V2MuxClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    timeout(TEST_TIMEOUT, async {
        let echo_server = spawn_tcp_echo().await;
        let udp_echo = spawn_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let client_cfg = Arc::new(client_config(Arc::clone(&client_tls), test_key(0x11)));
        let mux = V2MuxClient::connect(server.addr, client_cfg)
            .await
            .expect("mux connect");

        assert_eq!(mux.ping(IO_TIMEOUT).await.expect("mux ping"), 1);

        let mut control_stream = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_server.port))
            .await
            .expect("open control tcp");
        control_stream
            .write_all(b"hello-mux-control")
            .await
            .expect("write control");
        let mut buf = [0u8; 17];
        control_stream
            .read_exact(&mut buf)
            .await
            .expect("read control");
        assert_eq!(&buf, b"hello-mux-control");

        // Record bytes crossing BULK_THRESHOLD_BYTES -> promotes to Bulk.
        assert_eq!(
            mux.record_stream_bytes(control_stream.stream_id(), BULK_THRESHOLD_BYTES),
            Some(ChannelKind::Bulk)
        );
        let mut bulk_stream = mux
            .open_bulk_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_server.port))
            .await
            .expect("open bulk tcp");
        bulk_stream
            .write_all(b"hello-mux-bulk")
            .await
            .expect("write bulk");
        let mut bulk_buf = [0u8; 14];
        bulk_stream
            .read_exact(&mut bulk_buf)
            .await
            .expect("read bulk");
        assert_eq!(&bulk_buf, b"hello-mux-bulk");

        let udp_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_echo.port);
        mux.send_udp(99, udp_target.clone(), Bytes::from_static(b"mux-udp"))
            .expect("send udp");
        let reply = timeout(IO_TIMEOUT, mux.recv_udp())
            .await
            .expect("udp recv timeout")
            .expect("udp reply");
        assert_eq!(reply.stream_id, 99);
        assert_eq!(reply.target, udp_target);
        assert_eq!(reply.data.as_ref(), b"mux-udp");

        bulk_stream.shutdown().await.expect("shutdown bulk");
        control_stream.shutdown().await.expect("shutdown control");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}
