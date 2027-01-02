//! Deterministic loopback-only integration tests for the Beam v2 protocol.
//!
//! Every test runs against a local listener with self-signed TLS 1.3
//! certificates and a temporary replay cache. No root, external network, or
//! wall-clock sleeps are required.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beam_core::v2::auth::{IdentityStore, UserIdentity, compute_auth_mac};
use beam_core::v2::client::{V2ClientConfig, V2ClientError, V2Session};
use beam_core::v2::frame::{
    AuthCode, ChannelKind, CloseCode, Frame, TargetAddr, encode_frame_prefixed, read_frame,
    write_frame,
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
use tokio_rustls::TlsAcceptor;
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

struct RecordingUdpEcho {
    port: u16,
    peers: mpsc::UnboundedReceiver<SocketAddr>,
    task: JoinHandle<()>,
}

impl Drop for RecordingUdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_recording_udp_echo() -> RecordingUdpEcho {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind recording UDP echo");
    let port = socket.local_addr().expect("recording UDP echo addr").port();
    let (peer_tx, peers) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if peer_tx.send(peer).is_err() {
                break;
            }
            if socket.send_to(&buf[..read], peer).await.is_err() {
                break;
            }
        }
    });
    RecordingUdpEcho { port, peers, task }
}

async fn spawn_recording_server(
    server_tls: Arc<rustls::ServerConfig>,
) -> (SocketAddr, mpsc::UnboundedReceiver<Frame>, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind recording server");
    let addr = listener.local_addr().expect("recording server addr");
    let (frame_tx, frame_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = TlsAcceptor::from(Arc::clone(&server_tls));
            let frame_tx = frame_tx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(Some(Frame::AuthHello { version, .. })) = read_frame(&mut tls).await else {
                    return;
                };
                if write_frame(
                    &mut tls,
                    &Frame::AuthAck {
                        version,
                        ok: true,
                        code: AuthCode::Ok,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
                while let Ok(Some(frame)) = read_frame(&mut tls).await {
                    if frame_tx.send(frame).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, frame_rx, task)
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

async fn write_tls_chunk(stream: &mut TlsStream<TcpStream>, chunk: &[u8]) {
    timeout(IO_TIMEOUT, stream.write_all(chunk))
        .await
        .expect("partial write timed out")
        .expect("partial write");
    timeout(IO_TIMEOUT, stream.flush())
        .await
        .expect("partial flush timed out")
        .expect("partial flush");
    tokio::task::yield_now().await;
}

async fn write_partial_frame(stream: &mut TlsStream<TcpStream>, wire: &[u8]) {
    assert!(wire.len() > 4, "encoded frame has prefix and body");
    let (prefix, body) = wire.split_at(4);
    write_tls_chunk(stream, &prefix[..1]).await;
    write_tls_chunk(stream, &prefix[1..3]).await;
    write_tls_chunk(stream, &prefix[3..]).await;
    let mut offset = 0usize;
    let mut step = 1usize;
    while offset < body.len() {
        let end = (offset + step).min(body.len());
        write_tls_chunk(stream, &body[offset..end]).await;
        offset = end;
        step = (step % 3) + 1;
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
async fn raw_tls_partial_auth_and_ping_frames_accepted() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;

        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let hello = auth_hello(
            &test_key(0x11),
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x51; NONCE_LEN],
        );
        let mut hello_wire = Vec::new();
        encode_frame_prefixed(&hello, &mut hello_wire).expect("encode hello");
        write_partial_frame(&mut raw, &hello_wire).await;

        let ack = timeout(IO_TIMEOUT, read_frame(&mut raw))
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

        let seq = 0x0102_0304_0506_0708u64;
        let mut ping_wire = Vec::new();
        encode_frame_prefixed(&Frame::Ping { seq }, &mut ping_wire).expect("encode ping");
        write_partial_frame(&mut raw, &ping_wire).await;

        let pong = timeout(IO_TIMEOUT, read_frame(&mut raw))
            .await
            .expect("pong timeout")
            .expect("pong read")
            .expect("pong frame");
        assert_eq!(pong, Frame::Pong { seq });

        timeout(IO_TIMEOUT, raw.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("shutdown");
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
async fn raw_tls_truncated_auth_frames_rejected_silently() {
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let config = server_config(server_tls, alice_bob_identities(), false);
        let mut server = TestServer::start(config).await;

        let hello_a = auth_hello(
            &test_key(0x11),
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x52; NONCE_LEN],
        );
        let mut wire_a = Vec::new();
        encode_frame_prefixed(&hello_a, &mut wire_a).expect("encode hello a");
        let mut partial_prefix = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_tls_chunk(&mut partial_prefix, &wire_a[..2]).await;
        timeout(IO_TIMEOUT, partial_prefix.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("shutdown");
        let bytes = read_all_until_closed(partial_prefix).await;
        assert!(
            bytes.is_empty(),
            "truncated prefix received {} bytes",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, ConnectionOutcome::Rejected);

        let hello_b = auth_hello(
            &test_key(0x11),
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x53; NONCE_LEN],
        );
        let mut wire_b = Vec::new();
        encode_frame_prefixed(&hello_b, &mut wire_b).expect("encode hello b");
        let (prefix_b, body_b) = wire_b.split_at(4);
        let mut partial_body = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_tls_chunk(&mut partial_body, prefix_b).await;
        write_tls_chunk(&mut partial_body, &body_b[..3.min(body_b.len())]).await;
        timeout(IO_TIMEOUT, partial_body.shutdown())
            .await
            .expect("shutdown timeout")
            .expect("shutdown");
        let bytes = read_all_until_closed(partial_body).await;
        assert!(
            bytes.is_empty(),
            "truncated body received {} bytes",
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
            host: "localhost".to_owned(),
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
                Some(Frame::StreamHalfClose { stream_id: 1 }) => {}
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
async fn idle_tcp_stream_closes_with_normal_while_session_lives() {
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

        let mut closed_with_normal = false;
        for seq in 1u64..=10 {
            // Keep the control channel itself alive with periodic pings.
            session
                .send(&Frame::Ping { seq })
                .await
                .expect("send keepalive ping");
            match timeout(Duration::from_millis(80), session.recv()).await {
                Ok(Ok(Some(Frame::StreamClose {
                    stream_id: 1,
                    code: CloseCode::Normal,
                }))) => {
                    closed_with_normal = true;
                    break;
                }
                Ok(Ok(Some(Frame::Pong { .. }))) => {}
                Err(_) => {}
                Ok(other) => panic!("unexpected frame: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            closed_with_normal,
            "silent TCP stream should close with Normal for a clean FIN"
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
async fn stalled_target_write_overflow_closes_with_timeout() {
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind stalled target");
        let port = listener.local_addr().expect("stalled target addr").port();
        let target_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept stalled target");
            let _held = socket;
            std::future::pending::<()>().await;
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mut tls = raw_tls_connect(server.addr, client_tls).await;
        let hello = auth_hello(
            &test_key(0x11),
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x5A; NONCE_LEN],
        );
        write_frame(&mut tls, &hello).await.expect("auth hello");
        let ack = timeout(IO_TIMEOUT, read_frame(&mut tls))
            .await
            .expect("auth ack timed out")
            .expect("auth ack read")
            .expect("auth ack frame");
        assert!(matches!(
            ack,
            Frame::AuthAck {
                ok: true,
                code: AuthCode::Ok,
                ..
            }
        ));
        write_frame(
            &mut tls,
            &Frame::StreamOpen {
                stream_id: 1,
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port),
            },
        )
        .await
        .expect("open stalled target");

        let (mut reader, mut writer) = tokio::io::split(tls);
        let flood = tokio::spawn(async move {
            let frame = Frame::StreamData {
                stream_id: 1,
                data: Bytes::from(vec![0x5Au8; 8 * 1024]),
            };
            let mut wire = Vec::with_capacity(9 * 1024);
            loop {
                wire.clear();
                if encode_frame_prefixed(&frame, &mut wire).is_err() {
                    break;
                }
                if writer.write_all(&wire).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
        });

        let mut saw_timeout = false;
        timeout(Duration::from_secs(10), async {
            while let Some(frame) = read_frame(&mut reader).await.expect("read frame") {
                match frame {
                    Frame::StreamClose {
                        stream_id: 1,
                        code: CloseCode::Timeout,
                    } => {
                        saw_timeout = true;
                        break;
                    }
                    Frame::StreamClose { stream_id: 1, code } => {
                        panic!("stalled target closed with unexpected code: {code:?}")
                    }
                    _ => {}
                }
            }
        })
        .await
        .expect("waiting for timeout close timed out");
        assert!(
            saw_timeout,
            "target write stall/overflow must surface CloseCode::Timeout"
        );

        flood.abort();
        drop(reader);
        target_task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_port_stream_keeps_idle_floor_while_session_lives() {
    timeout(TEST_TIMEOUT, async {
        // Bind any free well-known push port on loopback.
        let mut bound = None;
        for port in [5228_u16, 5229, 5230, 5222, 5223, 8883, 1883] {
            if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
                bound = Some((listener, port));
                break;
            }
        }
        let (listener, push_port) = bound.expect("bind a loopback push port");
        let target = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.expect("accept push target");
            tokio::time::sleep(Duration::from_secs(5)).await;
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
            .open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, push_port))
            .await
            .expect("open push stream");

        let started = tokio::time::Instant::now();
        let mut seq = 1u64;
        while started.elapsed() < Duration::from_millis(650) {
            session
                .send(&Frame::Ping { seq })
                .await
                .expect("send keepalive ping");
            seq += 1;
            match timeout(Duration::from_millis(80), session.recv()).await {
                Ok(Ok(Some(Frame::StreamClose { stream_id: 1, code }))) => {
                    panic!("push-port stream closed at short idle timeout: {code:?}");
                }
                Ok(Ok(Some(Frame::Pong { .. }))) => {}
                Err(_) => {}
                Ok(other) => panic!("unexpected frame: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );
        target.abort();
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
        let mut udp_stream = mux.open_udp(udp_target.clone()).expect("open udp");
        let udp_id = udp_stream.stream_id();
        udp_stream
            .send(Bytes::from_static(b"mux-udp"))
            .expect("send udp");
        let reply = timeout(IO_TIMEOUT, udp_stream.recv())
            .await
            .expect("udp recv timeout")
            .expect("udp recv")
            .expect("udp reply");
        assert_eq!(reply.stream_id, udp_id);
        assert_eq!(reply.target, udp_target);
        assert_eq!(reply.data.as_ref(), b"mux-udp");
        udp_stream.close().await.expect("close udp");

        bulk_stream.shutdown().await.expect("shutdown bulk");
        control_stream.shutdown().await.expect("shutdown control");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socket_protector_runs_before_connect_and_failure_aborts() {
    use beam_core::v2::mux::{V2MuxClient, V2MuxError};
    use std::sync::Mutex as StdMutex;

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            client: client_tls, ..
        } = tls_material();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind protected listener");
        let addr = listener.local_addr().expect("protected listener addr");
        let events = Arc::new(StdMutex::new(Vec::<&'static str>::new()));
        let accept_events = Arc::clone(&events);
        let accept_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept protected dial");
            accept_events.lock().expect("events lock").push("accept");
            drop(socket);
        });

        let mut cfg = client_config(Arc::clone(&client_tls), test_key(0x11));
        let protect_events = Arc::clone(&events);
        cfg.socket_protector = Some(Arc::new(move |_fd| {
            protect_events.lock().expect("events lock").push("protect");
            Ok(())
        }));
        let _ = V2Session::connect(addr, &cfg, ChannelKind::Control).await;
        accept_task.await.expect("accept task join");
        let recorded = events.lock().expect("events lock").clone();
        assert_eq!(recorded, vec!["protect", "accept"]);

        // A protector failure must abort before connect for both session and mux.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind abort listener");
        let addr = listener.local_addr().expect("abort listener addr");
        let mut bad_cfg = client_config(Arc::clone(&client_tls), test_key(0x11));
        bad_cfg.socket_protector = Some(Arc::new(|_fd| {
            Err(std::io::Error::new(ErrorKind::PermissionDenied, "blocked"))
        }));
        let error = V2Session::connect(addr, &bad_cfg, ChannelKind::Control)
            .await
            .expect_err("failing protector must abort session connect");
        match error {
            V2ClientError::Io(error) => assert_eq!(error.kind(), ErrorKind::PermissionDenied),
            other => panic!("unexpected session error: {other:?}"),
        }
        let mux_error = V2MuxClient::connect(addr, Arc::new(bad_cfg))
            .await
            .err()
            .expect("failing protector must abort mux connect");
        match mux_error {
            V2MuxError::Client(V2ClientError::Io(error)) => {
                assert_eq!(error.kind(), ErrorKind::PermissionDenied)
            }
            other => panic!("unexpected mux error: {other:?}"),
        }
        assert!(
            timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "failed protector must not connect"
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_resolved_candidates_fallback_and_empty_list_rejected() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind closed listener");
        let bad_addr = closed_listener.local_addr().expect("closed listener addr");
        drop(closed_listener);

        let cfg = client_config(Arc::clone(&client_tls), test_key(0x11));
        let empty =
            V2Session::connect_candidates(Vec::<SocketAddr>::new(), &cfg, ChannelKind::Control)
                .await;
        assert!(matches!(
            empty,
            Err(V2ClientError::Io(error)) if error.kind() == ErrorKind::NotFound
        ));

        let mut session =
            V2Session::connect_candidates([bad_addr, server.addr], &cfg, ChannelKind::Control)
                .await
                .expect("candidate fallback connect");
        assert_eq!(
            session.ping(9, Duration::from_secs(2)).await.expect("ping"),
            9
        );
        session.shutdown().await.expect("shutdown");
        assert_eq!(
            server.next_outcome().await,
            ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            }
        );

        let mux = V2MuxClient::connect_candidates(
            [bad_addr, server.addr],
            Arc::new(client_config(Arc::clone(&client_tls), test_key(0x22))),
        )
        .await
        .expect("mux candidate fallback connect");
        assert_eq!(mux.ping(IO_TIMEOUT).await.expect("mux ping"), 1);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_stream_close_codes_and_normal_eof() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        // Egress blocked -> PermissionDenied.
        let TlsMaterial {
            server: blocked_tls,
            client: blocked_client,
        } = tls_material();
        let blocked_server =
            TestServer::start(server_config(blocked_tls, alice_bob_identities(), false)).await;
        let blocked_mux = V2MuxClient::connect(
            blocked_server.addr,
            Arc::new(client_config(blocked_client, test_key(0x11))),
        )
        .await
        .expect("blocked mux connect");
        let mut blocked = blocked_mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9))
            .await
            .expect("open blocked stream");
        let mut buf = [0u8; 8];
        let error = blocked
            .read(&mut buf)
            .await
            .expect_err("blocked stream must error");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        drop(blocked);
        blocked_mux.close().await;

        // UDP egress blocked -> PermissionDenied.
        let TlsMaterial {
            server: udp_tls,
            client: udp_client,
        } = tls_material();
        let udp_server =
            TestServer::start(server_config(udp_tls, alice_bob_identities(), false)).await;
        let udp_mux = V2MuxClient::connect(
            udp_server.addr,
            Arc::new(client_config(udp_client, test_key(0x11))),
        )
        .await
        .expect("udp mux connect");
        let mut blocked_udp = udp_mux
            .open_udp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9))
            .expect("open blocked udp");
        blocked_udp
            .send(Bytes::from_static(b"blocked"))
            .expect("send blocked udp");
        let error = timeout(IO_TIMEOUT, blocked_udp.recv())
            .await
            .expect("blocked udp recv timeout")
            .expect_err("blocked udp must error");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        drop(blocked_udp);
        udp_mux.close().await;

        // Server stream limit -> Rejected -> ConnectionRefused.
        let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind held target");
        let hold_port = hold_listener.local_addr().expect("held target addr").port();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let hold_task = tokio::spawn(async move {
            let (socket, _) = hold_listener.accept().await.expect("accept held stream");
            let _ = held_tx.send(());
            let _socket = socket;
            std::future::pending::<()>().await;
        });
        let TlsMaterial {
            server: reject_tls,
            client: reject_client,
        } = tls_material();
        let mut reject_cfg = server_config(reject_tls, alice_bob_identities(), true);
        if let Some(inner) = Arc::get_mut(&mut reject_cfg) {
            inner.max_streams_per_conn = 1;
        }
        let reject_server = TestServer::start(reject_cfg).await;
        let reject_mux = V2MuxClient::connect(
            reject_server.addr,
            Arc::new(client_config(reject_client, test_key(0x22))),
        )
        .await
        .expect("reject mux connect");
        let held = reject_mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold_port))
            .await
            .expect("open held stream");
        timeout(IO_TIMEOUT, held_rx)
            .await
            .expect("held stream accept timeout")
            .expect("held stream accept channel");
        let mut rejected = reject_mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold_port))
            .await
            .expect("open rejected stream");
        let error = rejected
            .read(&mut buf)
            .await
            .expect_err("rejected stream must error");
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "v2 stream rejected by peer");
        drop(rejected);
        drop(held);
        hold_task.abort();
        reject_mux.close().await;

        // Normal close -> data then clean EOF.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind bye target");
        let port = listener.local_addr().expect("bye target addr").port();
        let bye_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept bye target");
            socket.write_all(b"bye").await.expect("write bye");
            socket.shutdown().await.expect("shutdown bye");
        });
        let TlsMaterial {
            server: ok_tls,
            client: ok_client,
        } = tls_material();
        let ok_server =
            TestServer::start(server_config(ok_tls, alice_bob_identities(), true)).await;
        let ok_mux = V2MuxClient::connect(
            ok_server.addr,
            Arc::new(client_config(ok_client, test_key(0x11))),
        )
        .await
        .expect("ok mux connect");
        let mut normal = ok_mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open normal stream");
        let mut data = Vec::new();
        normal
            .read_to_end(&mut data)
            .await
            .expect("normal EOF read");
        assert_eq!(data, b"bye");
        bye_task.await.expect("bye target join");
        ok_mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_tcp_burst_write_applies_backpressure_without_wouldblock() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sink");
        let port = listener.local_addr().expect("sink addr").port();
        let total = 4 * 1024 * 1024;
        let sink_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept sink");
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut got = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            while got < total {
                let read = socket.read(&mut buf).await.expect("sink read");
                assert!(read > 0, "sink hit premature EOF at {got}/{total}");
                got += read;
            }
            socket.write_all(b"OK").await.expect("sink ack");
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");
        let mut stream = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open stream");
        let payload = vec![0x5Au8; total];
        stream
            .write_all(&payload)
            .await
            .expect("burst write must backpressure, not fail");
        let mut ack = [0u8; 2];
        stream.read_exact(&mut ack).await.expect("read sink ack");
        assert_eq!(&ack, b"OK");
        stream.shutdown().await.expect("shutdown stream");
        sink_task.await.expect("sink task join");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_tcp_udp_ids_do_not_collide_and_udp_routes_per_stream() {
    use beam_core::v2::mux::{V2MuxClient, V2MuxError};

    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let udp_a_echo = spawn_udp_echo().await;
        let udp_b_echo = spawn_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");

        let mut tcp = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port))
            .await
            .expect("open tcp");
        let tcp_id = tcp.stream_id();
        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_a_echo.port);
        let target_b = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_b_echo.port);
        let mut udp_a = mux.open_udp(target_a.clone()).expect("open udp a");
        let mut udp_b = mux.open_udp(target_b.clone()).expect("open udp b");
        let id_a = udp_a.stream_id();
        let id_b = udp_b.stream_id();
        assert_ne!(tcp_id, id_a);
        assert_ne!(tcp_id, id_b);
        assert_ne!(id_a, id_b);

        tcp.write_all(b"tcp-ok").await.expect("write tcp");
        let mut tcp_buf = [0u8; 6];
        tcp.read_exact(&mut tcp_buf).await.expect("read tcp");
        assert_eq!(&tcp_buf, b"tcp-ok");

        mux.close_udp(tcp_id)
            .await
            .expect("close_udp must ignore TCP stream");
        tcp.write_all(b"still-tcp")
            .await
            .expect("write tcp after close_udp");
        let mut tcp_buf2 = [0u8; 9];
        tcp.read_exact(&mut tcp_buf2)
            .await
            .expect("read tcp after close_udp");
        assert_eq!(&tcp_buf2, b"still-tcp");

        udp_a
            .send(Bytes::from_static(b"alpha"))
            .expect("send udp a");
        udp_b.send(Bytes::from_static(b"beta")).expect("send udp b");
        let reply_a = timeout(IO_TIMEOUT, udp_a.recv())
            .await
            .expect("udp a recv timeout")
            .expect("udp a recv")
            .expect("udp a reply");
        let reply_b = timeout(IO_TIMEOUT, udp_b.recv())
            .await
            .expect("udp b recv timeout")
            .expect("udp b recv")
            .expect("udp b reply");
        assert_eq!(reply_a.stream_id, id_a);
        assert_eq!(reply_a.target, target_a);
        assert_eq!(reply_a.data.as_ref(), b"alpha");
        assert_eq!(reply_b.stream_id, id_b);
        assert_eq!(reply_b.target, target_b);
        assert_eq!(reply_b.data.as_ref(), b"beta");

        mux.close_udp(id_b).await.expect("close udp b");
        assert!(matches!(
            udp_b.send(Bytes::from_static(b"closed")),
            Err(V2MuxError::Closed)
        ));
        assert!(
            timeout(IO_TIMEOUT, udp_b.recv())
                .await
                .expect("udp b close recv timeout")
                .expect("udp b recv")
                .is_none()
        );

        udp_a
            .send(Bytes::from_static(b"again"))
            .expect("send udp a again");
        let reply_a2 = timeout(IO_TIMEOUT, udp_a.recv())
            .await
            .expect("udp a2 recv timeout")
            .expect("udp a2 recv")
            .expect("udp a2 reply");
        assert_eq!(reply_a2.data.as_ref(), b"again");

        drop(udp_a);
        drop(udp_b);
        drop(tcp);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_full_cone_same_mapping_reaches_multiple_targets() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let mut echo_a = spawn_recording_udp_echo().await;
        let mut echo_b = spawn_recording_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");

        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_a.port);
        let target_b = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_b.port);
        let mut stream = mux.open_udp(target_a.clone()).expect("open udp");
        let stream_id = stream.stream_id();
        stream
            .send(Bytes::from_static(b"via-a"))
            .expect("send target a");
        stream
            .send_to(target_b.clone(), Bytes::from_static(b"via-b"))
            .expect("send target b");

        let mut replies = Vec::new();
        while replies.len() < 2 {
            let reply = timeout(IO_TIMEOUT, stream.recv())
                .await
                .expect("udp reply timeout")
                .expect("udp recv")
                .expect("udp reply");
            assert_eq!(reply.stream_id, stream_id);
            replies.push(reply);
        }
        let reply_a = replies
            .iter()
            .find(|reply| reply.data.as_ref() == b"via-a")
            .expect("reply from target a");
        let reply_b = replies
            .iter()
            .find(|reply| reply.data.as_ref() == b"via-b")
            .expect("reply from target b");
        assert_eq!(reply_a.target, target_a);
        assert_eq!(reply_b.target, target_b);

        let peer_a = timeout(IO_TIMEOUT, echo_a.peers.recv())
            .await
            .expect("peer a timeout")
            .expect("peer a");
        let peer_b = timeout(IO_TIMEOUT, echo_b.peers.recv())
            .await
            .expect("peer b timeout")
            .expect("peer b");
        assert!(peer_a.ip().is_loopback());
        assert_eq!(peer_a, peer_b, "both targets must see one mapped source");

        stream.close().await.expect("close udp");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_full_cone_accepts_unsolicited_peer_reply() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let mut echo_a = spawn_recording_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");

        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_a.port);
        let mut stream = mux.open_udp(target_a.clone()).expect("open udp");
        let stream_id = stream.stream_id();
        stream
            .send(Bytes::from_static(b"hello-a"))
            .expect("send target a");
        let reply_a = timeout(IO_TIMEOUT, stream.recv())
            .await
            .expect("a reply timeout")
            .expect("a recv")
            .expect("a reply");
        assert_eq!(reply_a.stream_id, stream_id);
        assert_eq!(reply_a.target, target_a);
        assert_eq!(reply_a.data.as_ref(), b"hello-a");

        let mapped_peer = timeout(IO_TIMEOUT, echo_a.peers.recv())
            .await
            .expect("mapped peer timeout")
            .expect("mapped peer");
        let peer_c = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind peer c");
        let target_c =
            TargetAddr::try_from(peer_c.local_addr().expect("peer c addr")).expect("peer c target");

        peer_c
            .send_to(b"unsolicited-c", mapped_peer)
            .await
            .expect("send from peer c");
        let reply_c = timeout(IO_TIMEOUT, stream.recv())
            .await
            .expect("c reply timeout")
            .expect("c recv")
            .expect("c reply");
        assert_eq!(reply_c.stream_id, stream_id);
        assert_eq!(reply_c.target, target_c);
        assert_eq!(reply_c.data.as_ref(), b"unsolicited-c");

        stream.close().await.expect("close udp");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_full_cone_separate_streams_use_distinct_mappings() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let mut echo = spawn_recording_udp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");

        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);
        let mut stream_one = mux.open_udp(target.clone()).expect("open udp one");
        let mut stream_two = mux.open_udp(target.clone()).expect("open udp two");
        let id_one = stream_one.stream_id();
        let id_two = stream_two.stream_id();
        assert_ne!(id_one, id_two);
        stream_one
            .send(Bytes::from_static(b"stream-one"))
            .expect("send stream one");
        stream_two
            .send(Bytes::from_static(b"stream-two"))
            .expect("send stream two");

        let reply_one = timeout(IO_TIMEOUT, stream_one.recv())
            .await
            .expect("stream one reply timeout")
            .expect("stream one recv")
            .expect("stream one reply");
        assert_eq!(reply_one.stream_id, id_one);
        assert_eq!(reply_one.target, target);
        assert_eq!(reply_one.data.as_ref(), b"stream-one");
        let reply_two = timeout(IO_TIMEOUT, stream_two.recv())
            .await
            .expect("stream two reply timeout")
            .expect("stream two recv")
            .expect("stream two reply");
        assert_eq!(reply_two.stream_id, id_two);
        assert_eq!(reply_two.target, target);
        assert_eq!(reply_two.data.as_ref(), b"stream-two");

        let peer_one = timeout(IO_TIMEOUT, echo.peers.recv())
            .await
            .expect("peer one timeout")
            .expect("peer one");
        let peer_two = timeout(IO_TIMEOUT, echo.peers.recv())
            .await
            .expect("peer two timeout")
            .expect("peer two");
        assert_eq!(peer_one.ip(), peer_two.ip());
        assert!(peer_one.ip().is_loopback());
        assert_ne!(
            peer_one.port(),
            peer_two.port(),
            "separate streams must use distinct mapped ports"
        );

        stream_one.close().await.expect("close stream one");
        stream_two.close().await.expect("close stream two");
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_old_single_target_client_round_trips_unchanged_wire() {
    timeout(TEST_TIMEOUT, async {
        assert_eq!(PROTOCOL_VERSION, 3);
        let mut echo = spawn_recording_udp_echo().await;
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

        let stream_id = 5u32;
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);
        for payload in [b"old-one".as_slice(), b"old-two".as_slice()] {
            session
                .send(&Frame::UdpDatagram {
                    stream_id,
                    target: target.clone(),
                    data: Bytes::copy_from_slice(payload),
                })
                .await
                .expect("send old-style udp");
            let reply = timeout(IO_TIMEOUT, session.recv())
                .await
                .expect("old udp reply timeout")
                .expect("old udp recv")
                .expect("old udp reply");
            assert_eq!(
                reply,
                Frame::UdpDatagram {
                    stream_id,
                    target: target.clone(),
                    data: Bytes::copy_from_slice(payload),
                }
            );
        }
        let peer_one = timeout(IO_TIMEOUT, echo.peers.recv())
            .await
            .expect("peer one timeout")
            .expect("peer one");
        let peer_two = timeout(IO_TIMEOUT, echo.peers.recv())
            .await
            .expect("peer two timeout")
            .expect("peer two");
        assert_eq!(
            peer_one, peer_two,
            "old single-target stream must reuse one socket"
        );

        session
            .send(&Frame::StreamClose {
                stream_id,
                code: CloseCode::Normal,
            })
            .await
            .expect("close old-style udp");
        assert_eq!(
            session
                .ping(0x55, IO_TIMEOUT)
                .await
                .expect("ping after udp close"),
            0x55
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
async fn udp_full_cone_burst_keeps_ping_control_responsive() {
    timeout(TEST_TIMEOUT, async {
        // Matches the 24-slot priority UDP reply queue. This test sends only
        // small low-rate datagrams, so all echoes are priority class and fit
        // while the writer drains.
        const BURST_FRAMES: usize = 24;
        const PING_SEQ: u64 = 0x51c0;
        const PONG_TIMEOUT: Duration = Duration::from_secs(2);

        let echo_a = spawn_udp_echo().await;
        let echo_b = spawn_udp_echo().await;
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

        let stream_id = 9u32;
        let target_a = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_a.port);
        let target_b = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo_b.port);
        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"warmup"),
            })
            .await
            .expect("send warmup udp");
        match timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("warmup reply timeout")
            .expect("warmup recv error")
            .expect("session closed before warmup reply")
        {
            Frame::UdpDatagram {
                stream_id: id,
                target,
                data,
            } => {
                assert_eq!(id, stream_id);
                assert_eq!(target, target_a);
                assert_eq!(data.as_ref(), b"warmup");
            }
            other => panic!("unexpected frame before burst: {other:?}"),
        }
        for index in 0..BURST_FRAMES {
            let target = if index % 2 == 0 {
                target_a.clone()
            } else {
                target_b.clone()
            };
            let payload = format!("burst-{index:03}");
            session
                .send(&Frame::UdpDatagram {
                    stream_id,
                    target,
                    data: Bytes::from(payload),
                })
                .await
                .expect("send burst udp");
        }
        session
            .send(&Frame::Ping { seq: PING_SEQ })
            .await
            .expect("send ping");
        let ping_sent = tokio::time::Instant::now();

        let mut saw_pong = false;
        let mut burst_replies = 0usize;
        while !saw_pong || burst_replies < BURST_FRAMES {
            if !saw_pong {
                assert!(
                    ping_sent.elapsed() <= PONG_TIMEOUT,
                    "Pong exceeded tight timeout during UDP burst"
                );
            }
            match timeout(IO_TIMEOUT, session.recv())
                .await
                .expect("recv timeout during UDP burst")
                .expect("recv error during UDP burst")
                .expect("session closed during UDP burst")
            {
                Frame::UdpDatagram {
                    stream_id: id,
                    target,
                    data,
                } => {
                    assert_eq!(id, stream_id);
                    assert!(target == target_a || target == target_b);
                    assert!(data.starts_with(b"burst-"));
                    burst_replies += 1;
                }
                Frame::Pong { seq } => {
                    assert_eq!(seq, PING_SEQ);
                    assert!(
                        ping_sent.elapsed() <= PONG_TIMEOUT,
                        "Pong exceeded tight timeout during UDP burst"
                    );
                    saw_pong = true;
                }
                Frame::StreamClose {
                    stream_id: id,
                    code,
                } => {
                    panic!("unexpected StreamClose for udp stream {id}: {code:?}");
                }
                other => panic!("unexpected frame during udp burst: {other:?}"),
            }
        }
        assert_eq!(burst_replies, BURST_FRAMES);

        // All burst replies are drained, so the server priority UDP lane has
        // room for the single probe reply.
        session
            .send(&Frame::UdpDatagram {
                stream_id,
                target: target_a.clone(),
                data: Bytes::from_static(b"alive-probe"),
            })
            .await
            .expect("send alive probe");
        match timeout(IO_TIMEOUT, session.recv())
            .await
            .expect("alive probe reply timeout")
            .expect("alive probe recv error")
            .expect("session closed before alive probe reply")
        {
            Frame::UdpDatagram {
                stream_id: id,
                target,
                data,
            } => {
                assert_eq!(id, stream_id);
                assert_eq!(target, target_a);
                assert_eq!(data.as_ref(), b"alive-probe");
            }
            Frame::StreamClose {
                stream_id: id,
                code,
            } => panic!("unexpected StreamClose for udp stream {id}: {code:?}"),
            other => panic!("unexpected frame after udp burst: {other:?}"),
        }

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
async fn mux_close_udp_and_shutdown_emit_half_and_terminal_close() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let (addr, mut frames, task) = spawn_recording_server(server_tls).await;
        let mux = V2MuxClient::connect(addr, Arc::new(client_config(client_tls, test_key(0x11))))
            .await
            .expect("mux connect");
        let mut tcp = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .expect("open tcp");
        let tcp_id = tcp.stream_id();
        let udp = mux
            .open_udp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .expect("open udp");
        let udp_id = udp.stream_id();
        assert_ne!(tcp_id, udp_id);

        tcp.shutdown().await.expect("half-close tcp");
        mux.close_udp(udp_id).await.expect("close udp");
        drop(tcp);

        let mut saw_open = false;
        let mut saw_tcp_half_close = false;
        let mut saw_tcp_close = false;
        let mut saw_udp_close = false;
        while !(saw_open && saw_tcp_half_close && saw_tcp_close && saw_udp_close) {
            let frame = timeout(IO_TIMEOUT, frames.recv())
                .await
                .expect("frame timeout")
                .expect("frame channel closed");
            match frame {
                Frame::StreamOpen { stream_id, .. } if stream_id == tcp_id => saw_open = true,
                Frame::StreamHalfClose { stream_id } if stream_id == tcp_id => {
                    saw_tcp_half_close = true;
                }
                Frame::StreamClose { stream_id, code } if stream_id == tcp_id => {
                    assert_eq!(code, CloseCode::Normal);
                    saw_tcp_close = true;
                }
                Frame::StreamClose { stream_id, code } if stream_id == udp_id => {
                    assert_eq!(code, CloseCode::Normal);
                    saw_udp_close = true;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        drop(udp);
        let probe = mux
            .open_udp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .expect("open probe udp");
        let probe_id = probe.stream_id();
        probe
            .send(Bytes::from_static(b"probe"))
            .expect("send probe udp");
        let next = timeout(IO_TIMEOUT, frames.recv())
            .await
            .expect("probe frame timeout")
            .expect("frame channel closed");
        match next {
            Frame::UdpDatagram { stream_id, .. } => assert_eq!(stream_id, probe_id),
            other => panic!("unexpected frame after UDP close: {other:?}"),
        }
        drop(probe);
        mux.close().await;
        task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_upload_half_close_streams_response_after_client_eof() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind upload target");
        let port = listener.local_addr().expect("upload target addr").port();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept upload target");
            let mut request = Vec::new();
            socket
                .read_to_end(&mut request)
                .await
                .expect("target read request");
            assert_eq!(request, b"upload-request");
            socket
                .write_all(b"response-after-eof")
                .await
                .expect("target write response");
            socket.shutdown().await.expect("target shutdown write");
            let _ = seen_tx.send(request);
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");
        let mut stream = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open upload stream");
        stream
            .write_all(b"upload-request")
            .await
            .expect("write upload request");
        stream.shutdown().await.expect("half-close upload write");
        let write_error = stream
            .write(b"x")
            .await
            .expect_err("write after local half-close must fail");
        assert_eq!(write_error.kind(), ErrorKind::BrokenPipe);

        let mut response = Vec::new();
        timeout(IO_TIMEOUT, stream.read_to_end(&mut response))
            .await
            .expect("response read timeout")
            .expect("read response after upload EOF");
        assert_eq!(response, b"response-after-eof");
        timeout(IO_TIMEOUT, seen_rx)
            .await
            .expect("target request timeout")
            .expect("target request channel");
        target_task.await.expect("upload target join");
        stream.shutdown().await.expect("idempotent half-close");
        drop(stream);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_download_half_close_keeps_upload_direction_open() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind download target");
        let port = listener.local_addr().expect("download target addr").port();
        let (upload_tx, upload_rx) = tokio::sync::oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept download target");
            socket
                .write_all(b"download-data")
                .await
                .expect("target write download");
            socket.shutdown().await.expect("target shutdown write");
            let mut upload = Vec::new();
            socket
                .read_to_end(&mut upload)
                .await
                .expect("target read upload");
            assert_eq!(upload, b"upload-after-eof");
            let _ = upload_tx.send(upload);
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");
        let mut stream = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port))
            .await
            .expect("open download stream");
        let mut download = Vec::new();
        timeout(IO_TIMEOUT, stream.read_to_end(&mut download))
            .await
            .expect("download read timeout")
            .expect("read download until EOF");
        assert_eq!(download, b"download-data");
        stream
            .write_all(b"upload-after-eof")
            .await
            .expect("upload after peer half-close");
        stream.shutdown().await.expect("half-close upload write");
        timeout(IO_TIMEOUT, upload_rx)
            .await
            .expect("target upload timeout")
            .expect("target upload channel");
        target_task.await.expect("download target join");
        drop(stream);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_terminal_stream_close_errors_and_rejects_writes() {
    use beam_core::v2::mux::V2MuxClient;

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind scripted server");
        let addr = listener.local_addr().expect("scripted server addr");
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept scripted client");
            let _ = tcp.set_nodelay(true);
            let mut tls = TlsAcceptor::from(server_tls)
                .accept(tcp)
                .await
                .expect("accept scripted TLS");
            let Some(Frame::AuthHello { version, .. }) =
                read_frame(&mut tls).await.expect("read auth hello")
            else {
                panic!("expected AuthHello");
            };
            assert_eq!(version, PROTOCOL_VERSION);
            write_frame(
                &mut tls,
                &Frame::AuthAck {
                    version: PROTOCOL_VERSION,
                    ok: true,
                    code: AuthCode::Ok,
                },
            )
            .await
            .expect("write auth ack");
            let Some(Frame::StreamOpen { stream_id, .. }) =
                read_frame(&mut tls).await.expect("read stream open")
            else {
                panic!("expected StreamOpen");
            };
            write_frame(
                &mut tls,
                &Frame::StreamData {
                    stream_id,
                    data: Bytes::from_static(b"partial"),
                },
            )
            .await
            .expect("write partial data");
            write_frame(
                &mut tls,
                &Frame::StreamClose {
                    stream_id,
                    code: CloseCode::Reset,
                },
            )
            .await
            .expect("write terminal reset");
            while let Ok(Some(_)) = read_frame(&mut tls).await {}
        });

        let mux = V2MuxClient::connect(addr, Arc::new(client_config(client_tls, test_key(0x11))))
            .await
            .expect("mux connect");
        let mut stream = mux
            .open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53))
            .await
            .expect("open scripted stream");
        let mut partial = [0u8; 7];
        timeout(IO_TIMEOUT, stream.read_exact(&mut partial))
            .await
            .expect("partial read timeout")
            .expect("read partial data");
        assert_eq!(&partial, b"partial");
        let mut next = [0u8; 1];
        let read_error = timeout(IO_TIMEOUT, stream.read(&mut next))
            .await
            .expect("reset read timeout")
            .expect_err("terminal reset must error");
        assert_eq!(read_error.kind(), ErrorKind::ConnectionReset);
        let write_error = stream
            .write(b"after-reset")
            .await
            .expect_err("write after terminal reset must fail");
        assert_eq!(write_error.kind(), ErrorKind::BrokenPipe);
        drop(stream);
        mux.close().await;
        server_task.await.expect("scripted server join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_rejects_ipv6_targets_before_network() {
    use beam_core::v2::mux::{V2MuxClient, V2MuxError};

    timeout(TEST_TIMEOUT, async {
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        assert!(matches!(
            TargetAddr::try_from(v6),
            Err(V2MuxError::Ipv6Unsupported)
        ));

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");
        assert!(matches!(
            mux.open_tcp_addr(v6).await,
            Err(V2MuxError::Ipv6Unsupported)
        ));
        assert!(matches!(
            mux.open_bulk_tcp_addr(v6).await,
            Err(V2MuxError::Ipv6Unsupported)
        ));
        assert!(matches!(
            mux.open_udp_addr(v6),
            Err(V2MuxError::Ipv6Unsupported)
        ));
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_enforces_configurable_stream_limit_and_fails_closed() {
    use beam_core::v2::mux::{V2MuxClient, V2MuxError};

    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let server =
            TestServer::start(server_config(server_tls, alice_bob_identities(), true)).await;
        let mut cfg = client_config(client_tls, test_key(0x11));
        assert_eq!(cfg.max_streams_per_lane, 128);
        cfg.max_streams_per_lane = 2;
        let mux = V2MuxClient::connect(server.addr, Arc::new(cfg))
            .await
            .expect("mux connect");
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let tcp = mux.open_tcp(target.clone()).await.expect("first tcp");
        let udp = mux.open_udp(target.clone()).expect("first udp");
        assert!(matches!(
            mux.open_tcp(target.clone()).await,
            Err(V2MuxError::LimitReached)
        ));
        assert!(matches!(
            mux.open_udp(target.clone()),
            Err(V2MuxError::LimitReached)
        ));

        drop(tcp);
        let tcp2 = mux
            .open_tcp(target)
            .await
            .expect("slot released after drop");
        drop(tcp2);
        drop(udp);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mux_detects_dead_lane_with_is_closed() {
    use beam_core::v2::mux::{V2MuxClient, V2MuxError};

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
        } = tls_material();
        let mut cfg = server_config(server_tls, alice_bob_identities(), true);
        if let Some(inner) = Arc::get_mut(&mut cfg) {
            inner.idle_timeout = Duration::from_millis(150);
        }
        let server = TestServer::start(cfg).await;
        let mux = V2MuxClient::connect(
            server.addr,
            Arc::new(client_config(client_tls, test_key(0x11))),
        )
        .await
        .expect("mux connect");
        assert!(!mux.is_closed());
        let started = tokio::time::Instant::now();
        while !mux.is_closed() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "mux did not detect dead lane"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(matches!(
            mux.open_tcp(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9)).await,
            Err(V2MuxError::Closed)
        ));
        mux.close().await;
    })
    .await
    .expect("test timed out");
}
