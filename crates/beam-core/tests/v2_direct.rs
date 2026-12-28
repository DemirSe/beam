//! Loopback-only integration tests for the Beam v2 Bulk-Direct channel.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use beam_core::v2::auth::{IdentityStore, UserIdentity, compute_auth_mac};
use beam_core::v2::client::{V2ClientConfig, V2ClientError, V2Session};
use beam_core::v2::direct::{DirectError, open_direct_tcp, open_direct_tcp_candidates};
use beam_core::v2::frame::{
    AuthCode, ChannelKind, DirectAckCode, Frame, FrameError, TargetAddr, decode_frame_for_channel,
    encode_frame, encode_frame_prefixed, read_frame, read_frame_max, write_frame,
};
use beam_core::v2::mux::V2MuxClient;
use beam_core::v2::server::{ConnectionOutcome, V2ServerConfig, V2ServerError, handle_connection};
use beam_core::v2::tls::{
    build_client_config_pinned, build_client_config_pinned_sha256, build_server_config,
    encode_cert_pin, generate_self_signed, server_name_from_str,
};
use beam_core::v2::{AUTH_KEY_LEN, NONCE_LEN, PROTOCOL_VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

const TEST_SNI: &str = "whatsapp.net";
const TEST_TIMEOUT: Duration = Duration::from_secs(20);
const OUTCOME_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().await
}

struct TlsMaterial {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    cert: rustls::pki_types::CertificateDer<'static>,
}

fn tls_material() -> TlsMaterial {
    let (cert, key) = generate_self_signed(TEST_SNI).expect("generate self-signed certificate");
    let server = build_server_config(cert.clone(), key).expect("build server TLS config");
    let client = build_client_config_pinned(cert.clone()).expect("build pinned client TLS config");
    TlsMaterial {
        server,
        client,
        cert,
    }
}

fn test_key(seed: u8) -> [u8; AUTH_KEY_LEN] {
    let mut key = [0u8; AUTH_KEY_LEN];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
    }
    key
}

fn alice_bob_identities() -> Arc<IdentityStore> {
    Arc::new(
        IdentityStore::from_identities(vec![
            UserIdentity {
                name: "alice".to_owned(),
                key: Zeroizing::new(test_key(0x11)),
            },
            UserIdentity {
                name: "bob".to_owned(),
                key: Zeroizing::new(test_key(0x22)),
            },
        ])
        .expect("valid identity store"),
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

    async fn next_outcome(&mut self) -> Result<ConnectionOutcome, V2ServerError> {
        timeout(OUTCOME_TIMEOUT, self.outcomes.recv())
            .await
            .expect("timed out waiting for connection outcome")
            .expect("outcome channel closed")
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
            Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => panic!("expected clean EOF, got read error: {error}"),
            Err(_) => panic!("timed out waiting for server to close connection"),
        }
    }
    received
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after unix epoch")
        .as_secs()
}

fn auth_hello(
    key: &[u8; AUTH_KEY_LEN],
    version: u8,
    channel: ChannelKind,
    nonce: [u8; NONCE_LEN],
) -> Frame {
    let timestamp_secs = now_unix_secs();
    let mac = compute_auth_mac(key, version, channel as u8, timestamp_secs, &nonce);
    Frame::AuthHello {
        version,
        channel,
        timestamp_secs,
        nonce,
        mac,
    }
}

async fn read_raw_frame_body<R: AsyncRead + Unpin>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| {
        std::io::Error::new(ErrorKind::InvalidData, "frame length does not fit usize")
    })?;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_frames_round_trip_and_cross_channel_rejection() {
    let _guard = test_guard().await;
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
    for frame in [
        Frame::DirectOpen {
            target: target.clone(),
        },
        Frame::DirectAck {
            ok: true,
            code: DirectAckCode::Ok,
        },
        Frame::DirectAck {
            ok: false,
            code: DirectAckCode::Rejected,
        },
        Frame::DirectAck {
            ok: false,
            code: DirectAckCode::Unsupported,
        },
        Frame::DirectAck {
            ok: false,
            code: DirectAckCode::Limit,
        },
    ] {
        let mut body = Vec::new();
        encode_frame(&frame, &mut body).expect("encode direct frame");
        let decoded = decode_frame_for_channel(&body, ChannelKind::Direct).expect("decode direct");
        assert_eq!(decoded, frame);
    }

    let mut open = Vec::new();
    encode_frame(&Frame::DirectOpen { target }, &mut open).expect("encode open");
    for channel in [ChannelKind::Control, ChannelKind::Bulk] {
        assert!(matches!(
            decode_frame_for_channel(&open, channel),
            Err(FrameError::WrongChannel)
        ));
    }
    let mut data = Vec::new();
    encode_frame(
        &Frame::StreamData {
            stream_id: 1,
            data: bytes::Bytes::from_static(b"x"),
        },
        &mut data,
    )
    .expect("encode data");
    assert!(matches!(
        decode_frame_for_channel(&data, ChannelKind::Direct),
        Err(FrameError::WrongChannel)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_small_and_multi_mib_loopback_transfer() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct stream");
        let small = b"beam bulk-direct small payload";
        stream.write_all(small).await.expect("write small");
        stream.flush().await.expect("flush small");
        let mut small_reply = vec![0u8; small.len()];
        stream
            .read_exact(&mut small_reply)
            .await
            .expect("read small");
        assert_eq!(small_reply, small);

        let total = 4 * 1024 * 1024 + 123;
        let payload: Vec<u8> = (0..total)
            .map(|index: usize| (index.wrapping_mul(31) + 7) as u8)
            .collect();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_fut = async {
            writer.write_all(&payload).await?;
            writer.shutdown().await?;
            Ok::<(), std::io::Error>(())
        };
        let read_fut = async {
            let mut received = vec![0u8; total];
            reader.read_exact(&mut received).await?;
            let mut extra = [0u8; 1];
            assert_eq!(reader.read(&mut extra).await?, 0, "expected clean EOF");
            Ok::<Vec<u8>, std::io::Error>(received)
        };
        let (received, ()) = tokio::try_join!(read_fut, write_fut).expect("multi-MiB transfer");
        assert_eq!(received, payload);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[cfg(target_os = "linux")]
fn read_tls_stat() -> Option<(u64, u64, u64)> {
    let contents = std::fs::read_to_string("/proc/net/tls_stat").ok()?;
    let mut tx_sw = None;
    let mut rx_sw = None;
    let mut decrypt_error = None;
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(value)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        match name {
            "TlsTxSw" => tx_sw = Some(value),
            "TlsRxSw" => rx_sw = Some(value),
            "TlsDecryptError" => decrypt_error = Some(value),
            _ => {}
        }
    }
    Some((tx_sw?, rx_sw?, decrypt_error?))
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_uses_ktls_when_supported() {
    let _guard = test_guard().await;
    if !beam_sys::probe_ktls_support() {
        eprintln!("skipping kTLS Direct test: TLS ULP is not available on this host");
        return;
    }
    let Some((before_tx, before_rx, before_decrypt_error)) = read_tls_stat() else {
        eprintln!("skipping kTLS Direct test: /proc/net/tls_stat is not available");
        return;
    };

    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        // Keep the client on userspace TLS so the counter deltas prove the
        // server kTLS path, not the client path.
        let mut userspace_client_tls = (*client_tls).clone();
        userspace_client_tls.enable_secret_extraction = false;
        let client = client_config(Arc::new(userspace_client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct stream");
        assert!(
            !stream.uses_kernel_tls(),
            "server kTLS test must keep the client on userspace TLS"
        );
        let total = 128 * 1024;
        let payload: Vec<u8> = (0..total)
            .map(|index: usize| (index.wrapping_mul(29) + 5) as u8)
            .collect();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_fut = async {
            writer.write_all(&payload).await?;
            writer.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        let read_fut = async {
            let mut received = vec![0u8; total];
            reader.read_exact(&mut received).await?;
            Ok::<Vec<u8>, std::io::Error>(received)
        };
        let (received, ()) = tokio::try_join!(read_fut, write_fut).expect("128 KiB round trip");
        assert_eq!(received, payload);
        drop(reader);
        drop(writer);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");

    let (after_tx, after_rx, after_decrypt_error) =
        read_tls_stat().expect("/proc/net/tls_stat should remain readable");
    assert!(
        after_tx > before_tx,
        "expected TlsTxSw to increase: before={before_tx} after={after_tx}"
    );
    assert!(
        after_rx > before_rx,
        "expected TlsRxSw to increase: before={before_rx} after={after_rx}"
    );
    assert_eq!(
        after_decrypt_error, before_decrypt_error,
        "expected no TlsDecryptError increase: before={before_decrypt_error} after={after_decrypt_error}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_client_uses_ktls_when_supported() {
    let _guard = test_guard().await;
    if !beam_sys::probe_ktls_support() {
        eprintln!("skipping client kTLS Direct test: TLS ULP is not available on this host");
        return;
    }
    let Some((before_tx, before_rx, before_decrypt_error)) = read_tls_stat() else {
        eprintln!("skipping client kTLS Direct test: /proc/net/tls_stat is not available");
        return;
    };

    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        // Disable server kTLS so the counter changes come only from the client.
        let mut server_config = (*server_tls).clone();
        server_config.enable_secret_extraction = false;
        let config = Arc::new(
            V2ServerConfig::new(Arc::new(server_config), alice_bob_identities())
                .with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct stream");
        assert!(
            stream.uses_kernel_tls(),
            "client Direct stream must use kTLS when supported"
        );
        let total = 256 * 1024;
        let payload: Vec<u8> = (0..total)
            .map(|index: usize| (index.wrapping_mul(37) + 11) as u8)
            .collect();
        stream.write_all(&payload).await.expect("client upload");
        stream.flush().await.expect("flush client upload");
        let mut received = vec![0u8; total];
        stream
            .read_exact(&mut received)
            .await
            .expect("client download echo");
        assert_eq!(received, payload);
        drop(stream);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");

    let (after_tx, after_rx, after_decrypt_error) =
        read_tls_stat().expect("/proc/net/tls_stat should remain readable");
    assert!(
        after_tx > before_tx,
        "expected client TlsTxSw to increase: before={before_tx} after={after_tx}"
    );
    assert!(
        after_rx > before_rx,
        "expected client TlsRxSw to increase: before={before_rx} after={after_rx}"
    );
    assert_eq!(
        after_decrypt_error, before_decrypt_error,
        "expected no TlsDecryptError increase: before={before_decrypt_error} after={after_decrypt_error}"
    );
    if before_decrypt_error == 0 {
        assert_eq!(
            after_decrypt_error, 0,
            "expected TlsDecryptError to stay zero on a clean run"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_client_upgrades_to_ktls_with_pending_server_first_data() {
    let _guard = test_guard().await;
    if !beam_sys::probe_ktls_support() {
        eprintln!("skipping client kTLS pending-data test: TLS ULP is not available on this host");
        return;
    }
    let Some((before_tx, before_rx, before_decrypt_error)) = read_tls_stat() else {
        eprintln!("skipping client kTLS pending-data test: /proc/net/tls_stat is not available");
        return;
    };

    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let greeting: Vec<u8> = (0..16 * 1024 + 321)
            .map(|index: usize| (index.wrapping_mul(17) + 9) as u8)
            .collect();
        let expected_greeting = greeting.clone();
        let upload = b"ktls-upload-with-pending-server-first-data".to_vec();
        let expected_upload = upload.clone();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind pending-data mock");
        let addr = listener.local_addr().expect("pending-data mock addr");
        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept pending-data mock");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("pending-data mock tls accept");
            let hello = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 128))
                .await
                .expect("hello timeout")
                .expect("hello read")
                .expect("hello present");
            assert!(matches!(
                hello,
                Frame::AuthHello {
                    channel: ChannelKind::Direct,
                    ..
                }
            ));
            let open = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 512))
                .await
                .expect("open timeout")
                .expect("open read")
                .expect("open present");
            assert_eq!(
                open,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );

            let mut auth_ack = Vec::new();
            encode_frame_prefixed(
                &Frame::AuthAck {
                    version: PROTOCOL_VERSION,
                    ok: true,
                    code: AuthCode::Ok,
                },
                &mut auth_ack,
            )
            .expect("encode auth ack");
            let mut direct_ack = Vec::new();
            encode_frame_prefixed(
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
                &mut direct_ack,
            )
            .expect("encode direct ack");

            // Queue AuthAck, DirectAck, and target data as separate TLS
            // records, then put them on the wire in one socket write. The
            // client consumes only the AuthAck and DirectAck records, so the
            // target data record is already in the client socket receive queue
            // when ktls_client_precheck runs.
            let (tcp, connection) = tls.get_mut();
            {
                let mut writer = connection.writer();
                std::io::Write::write_all(&mut writer, &auth_ack).expect("queue auth ack record");
                std::io::Write::write_all(&mut writer, &direct_ack)
                    .expect("queue direct ack record");
                std::io::Write::write_all(&mut writer, &greeting)
                    .expect("queue target data record");
                std::io::Write::flush(&mut writer).expect("flush queued records");
            }
            let mut wire = Vec::new();
            while connection.wants_write() {
                connection
                    .write_tls(&mut wire)
                    .expect("drain queued records");
            }
            assert!(!wire.is_empty(), "mock server must queue TLS records");
            tcp.write_all(&wire)
                .await
                .expect("write batched TLS records");

            let mut uploaded = vec![0u8; expected_upload.len()];
            timeout(IO_TIMEOUT, tls.read_exact(&mut uploaded))
                .await
                .expect("upload timeout")
                .expect("upload read");
            assert_eq!(uploaded, expected_upload);
            tls.write_all(&expected_upload)
                .await
                .expect("write echo over mock tls");
            tls.flush().await.expect("flush echo over mock tls");
            let _ = tls.shutdown().await;
        });

        let mut stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("open direct stream with pending server-first data");
        assert!(
            stream.uses_kernel_tls(),
            "client Direct stream must use kTLS when server-first data is socket-pending"
        );
        let mut received = vec![0u8; expected_greeting.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("greeting timeout")
            .expect("greeting read");
        assert_eq!(received, expected_greeting);

        stream.write_all(&upload).await.expect("write upload");
        stream.flush().await.expect("flush upload");
        let mut echoed = vec![0u8; upload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(echoed, upload);
        drop(stream);
        mock_task.await.expect("pending-data mock join");
    })
    .await
    .expect("test timed out");

    let (after_tx, after_rx, after_decrypt_error) =
        read_tls_stat().expect("/proc/net/tls_stat should remain readable");
    assert!(
        after_tx > before_tx,
        "expected client TlsTxSw to increase: before={before_tx} after={after_tx}"
    );
    assert!(
        after_rx > before_rx,
        "expected client TlsRxSw to increase: before={before_rx} after={after_rx}"
    );
    assert_eq!(
        after_decrypt_error, before_decrypt_error,
        "expected no TlsDecryptError increase: before={before_decrypt_error} after={after_decrypt_error}"
    );
    if before_decrypt_error == 0 {
        assert_eq!(
            after_decrypt_error, 0,
            "expected TlsDecryptError to stay zero on a clean run"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_client_falls_back_to_userspace_tls_without_secret_extraction() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let mut fallback_tls = (*client_tls).clone();
        fallback_tls.enable_secret_extraction = false;
        let client = client_config(Arc::new(fallback_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct fallback stream");
        assert!(
            !stream.uses_kernel_tls(),
            "client Direct stream must stay on userspace TLS without secret extraction"
        );
        let payload = b"userspace-fallback-direct";
        stream.write_all(payload).await.expect("write fallback");
        stream.flush().await.expect("flush fallback");
        let mut reply = vec![0u8; payload.len()];
        stream
            .read_exact(&mut reply)
            .await
            .expect("read fallback echo");
        assert_eq!(reply, payload);
        drop(stream);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_immediate_target_data_after_ack_has_no_lost_bytes() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind greeting target");
        let port = listener.local_addr().expect("greeting target addr").port();
        let greeting: Vec<u8> = (0..16 * 1024 + 321)
            .map(|index: usize| (index.wrapping_mul(13) + 3) as u8)
            .collect();
        let expected_greeting = greeting.clone();
        let request_payload = b"upload-after-immediate-greeting".to_vec();
        let expected_request = request_payload.clone();
        let target_task = tokio::spawn(async move {
            let (mut target, _) = listener.accept().await.expect("accept greeting target");
            let _ = target.set_nodelay(true);
            target
                .write_all(&greeting)
                .await
                .expect("write immediate greeting");
            target.flush().await.expect("flush immediate greeting");
            let mut request = vec![0u8; expected_request.len()];
            target
                .read_exact(&mut request)
                .await
                .expect("read upload after greeting");
            assert_eq!(request, expected_request);
            target.write_all(&request).await.expect("echo upload");
            target.flush().await.expect("flush echoed upload");
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);

        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct stream with immediate target data");
        let mut received = vec![0u8; expected_greeting.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("greeting read timeout")
            .expect("read greeting");
        assert_eq!(received, expected_greeting);

        stream
            .write_all(&request_payload)
            .await
            .expect("write upload after greeting");
        stream.flush().await.expect("flush upload after greeting");
        let mut echoed = vec![0u8; request_payload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut echoed))
            .await
            .expect("echo timeout")
            .expect("read echoed upload");
        assert_eq!(echoed, request_payload);

        drop(stream);
        target_task.await.expect("greeting target join");
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_half_close_upload_and_download() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls.clone(), alice_bob_identities())
                .with_allow_private_egress(true),
        );
        let _server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));

        // Upload half-close: target reads until client FIN, then replies.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind upload half-close target");
        let port = listener.local_addr().expect("target addr").port();
        let upload_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept upload target");
            let mut request = Vec::new();
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf).await.expect("read target") {
                    0 => break,
                    n => request.extend_from_slice(&buf[..n]),
                }
            }
            stream
                .write_all(b"reply:")
                .await
                .expect("write reply prefix");
            stream.write_all(&request).await.expect("write reply body");
            stream.flush().await.expect("flush reply");
        });

        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let mut stream = open_direct_tcp(_server.addr, &client, target)
            .await
            .expect("open upload half-close stream");
        stream.write_all(b"upload-half-close").await.expect("write");
        stream.shutdown().await.expect("shutdown upload half");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read upload half-close response");
        assert_eq!(response, b"reply:upload-half-close");
        upload_task.await.expect("upload target join");

        // Download half-close: target writes then FINs write half, keeps reading.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind download half-close target");
        let port = listener.local_addr().expect("target addr").port();
        let (done_tx, done_rx) = oneshot::channel();
        let download_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept download target");
            stream
                .write_all(b"ordered-stream-push")
                .await
                .expect("write greeting");
            stream.flush().await.expect("flush greeting");
            stream.shutdown().await.expect("shutdown target write half");
            let mut request = Vec::new();
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf).await.expect("read after half-close") {
                    0 => break,
                    n => request.extend_from_slice(&buf[..n]),
                }
            }
            let _ = done_tx.send(request);
        });

        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let mut stream = open_direct_tcp(_server.addr, &client, target)
            .await
            .expect("open download half-close stream");
        let mut greeting = Vec::new();
        stream
            .read_to_end(&mut greeting)
            .await
            .expect("read greeting and EOF");
        assert_eq!(greeting, b"ordered-stream-push");
        stream
            .write_all(b"client-still-uploads")
            .await
            .expect("write after server FIN");
        stream.shutdown().await.expect("shutdown client write half");
        let request = timeout(OUTCOME_TIMEOUT, done_rx)
            .await
            .expect("target done timeout")
            .expect("target done channel");
        assert_eq!(request, b"client-still-uploads");
        download_task.await.expect("download target join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_idle_timeout_closes_with_clean_fin() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind idle target");
        let port = listener.local_addr().expect("target addr").port();
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let target_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept idle target");
            let _ = accepted_tx.send(());
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(stream);
        });

        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let mut server_config =
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true);
        server_config.idle_timeout = Duration::from_millis(250);
        let config = Arc::new(server_config);
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open idle direct stream");
        timeout(OUTCOME_TIMEOUT, accepted_rx)
            .await
            .expect("target accept timeout")
            .expect("target accepted");

        let mut buf = [0u8; 8];
        let read = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .expect("idle close timeout")
            .expect("idle read error");
        assert_eq!(read, 0, "idle timeout must produce clean EOF");
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
        target_task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_auth_failure_bad_pin_and_replay_are_silent() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;

        // Wrong key on channel 3 closes silently.
        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let wrong = auth_hello(
            &test_key(0x99),
            PROTOCOL_VERSION,
            ChannelKind::Direct,
            [0x91; NONCE_LEN],
        );
        write_frame(&mut raw, &wrong)
            .await
            .expect("write wrong hello");
        let bytes = read_all_until_closed(raw).await;
        assert!(
            bytes.is_empty(),
            "unauthenticated direct peer received {} bytes",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, Ok(ConnectionOutcome::Rejected));

        // Replay of a valid Direct hello is rejected silently.
        let alice_key = test_key(0x11);
        let hello = auth_hello(
            &alice_key,
            PROTOCOL_VERSION,
            ChannelKind::Direct,
            [0x7A; NONCE_LEN],
        );
        let mut first = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_frame(&mut first, &hello)
            .await
            .expect("write first direct hello");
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
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );

        let mut second = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        write_frame(&mut second, &hello)
            .await
            .expect("write replayed direct hello");
        let bytes = read_all_until_closed(second).await;
        assert!(
            bytes.is_empty(),
            "replayed direct handshake received {} bytes",
            bytes.len()
        );
        assert_eq!(server.next_outcome().await, Ok(ConnectionOutcome::Rejected));

        // A wrong client key closes silently before AuthAck; DirectOpen must
        // not succeed, and the failure is ambiguous rather than explicit
        // Unsupported so the caller retries Direct with a short backoff.
        let wrong_key_client = client_config(Arc::clone(&client_tls), test_key(0x99));
        let error = open_direct_tcp(
            server.addr,
            &wrong_key_client,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
        )
        .await
        .expect_err("wrong client key must not open Direct");
        assert!(matches!(&error, DirectError::Ambiguous));
        assert!(!error.is_unsupported());
        assert_eq!(server.next_outcome().await, Ok(ConnectionOutcome::Rejected));

        // Bad pin fails at TLS and never reaches authentication.
        let (wrong_cert, _) =
            generate_self_signed(TEST_SNI).expect("generate unrelated certificate");
        let bad_pin_tls = build_client_config_pinned_sha256(
            beam_core::v2::tls::cert_fingerprint_sha256(&wrong_cert),
        )
        .expect("bad pin client tls");
        let bad_client = client_config(bad_pin_tls, alice_key);
        let error = open_direct_tcp(
            server.addr,
            &bad_client,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
        )
        .await
        .expect_err("bad pin must fail");
        assert!(
            matches!(&error, DirectError::Client(_)),
            "bad pin is a hard TLS Client error, got {error:?}"
        );
        assert!(matches!(
            server.next_outcome().await,
            Err(V2ServerError::TlsHandshake)
        ));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_cross_channel_frames_are_rejected() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let alice_key = test_key(0x11);

        // DirectOpen on Control closes the connection without a frame reply.
        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let hello = auth_hello(
            &alice_key,
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x31; NONCE_LEN],
        );
        write_frame(&mut raw, &hello)
            .await
            .expect("write control hello");
        let ack = timeout(IO_TIMEOUT, read_frame(&mut raw))
            .await
            .expect("ack timeout")
            .expect("ack read")
            .expect("ack frame");
        assert!(matches!(ack, Frame::AuthAck { ok: true, .. }));
        write_frame(
            &mut raw,
            &Frame::DirectOpen {
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            },
        )
        .await
        .expect("write direct open on control");
        let bytes = read_all_until_closed(raw).await;
        assert!(bytes.is_empty(), "Control accepted a Direct frame");
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Control,
            })
        );

        // Any non-DirectOpen frame on Direct closes the connection silently.
        let mut raw = raw_tls_connect(server.addr, Arc::clone(&client_tls)).await;
        let hello = auth_hello(
            &alice_key,
            PROTOCOL_VERSION,
            ChannelKind::Direct,
            [0x32; NONCE_LEN],
        );
        write_frame(&mut raw, &hello)
            .await
            .expect("write direct hello");
        let ack = timeout(IO_TIMEOUT, read_frame(&mut raw))
            .await
            .expect("ack timeout")
            .expect("ack read")
            .expect("ack frame");
        assert!(matches!(ack, Frame::AuthAck { ok: true, .. }));
        write_frame(&mut raw, &Frame::Ping { seq: 1 })
            .await
            .expect("write ping on direct");
        let bytes = read_all_until_closed(raw).await;
        assert!(bytes.is_empty(), "Direct accepted a Ping frame");
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );

        // Client session also rejects Direct frames on Control/Bulk before send.
        let client = client_config(Arc::clone(&client_tls), alice_key);
        let mut session = V2Session::connect(server.addr, &client, ChannelKind::Control)
            .await
            .expect("control session");
        let error = session
            .send(&Frame::DirectOpen {
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
            })
            .await
            .expect_err("DirectOpen on Control must be rejected");
        assert!(matches!(
            error,
            V2ClientError::Frame(FrameError::WrongChannel)
        ));
        session.shutdown().await.expect("session shutdown");
        let _ = server.next_outcome().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_per_user_limit_returns_limit_and_releases_slot() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities())
                .with_allow_private_egress(true)
                .with_max_direct_per_user(1),
        );
        let server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));

        let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind hold target");
        let hold_port = hold_listener.local_addr().expect("hold addr").port();
        let (release_tx, release_rx) = oneshot::channel();
        let hold_task = tokio::spawn(async move {
            let (stream, _) = hold_listener.accept().await.expect("accept hold target");
            let _ = release_rx.await;
            drop(stream);
        });
        let hold_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold_port);
        let first = open_direct_tcp(server.addr, &client, hold_target.clone())
            .await
            .expect("first direct open");

        let second = open_direct_tcp(server.addr, &client, hold_target)
            .await
            .expect_err("second direct open must hit per-user limit");
        assert!(matches!(&second, DirectError::Limit));
        assert!(!second.is_unsupported());

        let echo = spawn_tcp_echo().await;
        let echo_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);
        drop(first);
        let _ = release_tx.send(());
        hold_task.await.expect("hold target join");

        let third = timeout(OUTCOME_TIMEOUT, async {
            for _ in 0..100 {
                match open_direct_tcp(server.addr, &client, echo_target.clone()).await {
                    Ok(stream) => return stream,
                    Err(DirectError::Limit) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => panic!("unexpected third open error: {error:?}"),
                }
            }
            panic!("direct slot was not released after the first stream closed");
        })
        .await
        .expect("third open timeout");
        drop(third);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_private_target_rejection_is_fail_closed() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind blocked target");
        let port = listener.local_addr().expect("blocked target addr").port();
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(V2ServerConfig::new(server_tls, alice_bob_identities()));
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
        let error = open_direct_tcp(server.addr, &client, target)
            .await
            .expect_err("loopback target must be rejected by default");
        assert!(matches!(error, DirectError::Rejected));
        assert!(
            timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "blocked egress target must never be dialed"
        );
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_v3_like_server_is_ambiguous_and_explicit_unsupported_is_unsupported() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);

        // Old v3 server: closes silently when AuthHello carries channel = 3.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind legacy mock");
        let legacy_addr = listener.local_addr().expect("legacy addr");
        let legacy_tls = Arc::clone(&server_tls);
        let legacy_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept legacy");
            let mut tls = TlsAcceptor::from(legacy_tls)
                .accept(stream)
                .await
                .expect("legacy tls accept");
            let body = read_raw_frame_body(&mut tls)
                .await
                .expect("read legacy frame");
            assert_eq!(body.first().copied(), Some(1));
            assert_eq!(body.get(2).copied(), Some(ChannelKind::Direct as u8));
            drop(tls);
        });
        let error = open_direct_tcp(legacy_addr, &client, target.clone())
            .await
            .expect_err("v3-like server must yield Ambiguous");
        assert!(matches!(&error, DirectError::Ambiguous));
        assert!(!error.is_unsupported());
        legacy_task.await.expect("legacy task join");

        // New server can explicitly answer DirectAck::Unsupported.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind unsupported mock");
        let unsupported_addr = listener.local_addr().expect("unsupported addr");
        let mock_tls = Arc::clone(&server_tls);
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept unsupported");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("unsupported tls accept");
            let hello = read_frame_max(&mut tls, 128)
                .await
                .expect("read auth hello")
                .expect("hello present");
            assert!(matches!(
                hello,
                Frame::AuthHello {
                    channel: ChannelKind::Direct,
                    ..
                }
            ));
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
            let open = read_frame_max(&mut tls, 512)
                .await
                .expect("read direct open")
                .expect("open present");
            assert!(matches!(open, Frame::DirectOpen { .. }));
            write_frame(
                &mut tls,
                &Frame::DirectAck {
                    ok: false,
                    code: DirectAckCode::Unsupported,
                },
            )
            .await
            .expect("write unsupported ack");
            let _ = tls.flush().await;
        });
        let error = open_direct_tcp(unsupported_addr, &client, target)
            .await
            .expect_err("DirectAck::Unsupported must yield Unsupported");
        assert!(matches!(&error, DirectError::Unsupported));
        assert!(error.is_unsupported());
        mock_task.await.expect("mock task join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_tls_handshake_reset_and_eof_are_ambiguous() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            client: client_tls, ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);

        // Peer accepts TCP then resets during the TLS handshake.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind handshake reset listener");
        let reset_addr = listener.local_addr().expect("reset listener addr");
        let reset_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept reset peer");
            stream.set_zero_linger().expect("zero linger");
            drop(stream);
        });
        let error = open_direct_tcp(reset_addr, &client, target.clone())
            .await
            .expect_err("TLS handshake reset must not open Direct");
        assert!(
            matches!(error, DirectError::Ambiguous),
            "TLS handshake reset must be Ambiguous, got {error:?}"
        );
        reset_task.await.expect("reset task join");

        // Peer accepts TCP then closes before the TLS handshake completes.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind handshake EOF listener");
        let eof_addr = listener.local_addr().expect("EOF listener addr");
        let eof_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept EOF peer");
            let _ = stream.shutdown().await;
            drop(stream);
        });
        let error = open_direct_tcp(eof_addr, &client, target.clone())
            .await
            .expect_err("TLS handshake EOF must not open Direct");
        assert!(
            matches!(error, DirectError::Ambiguous),
            "TLS handshake EOF must be Ambiguous, got {error:?}"
        );
        eof_task.await.expect("EOF task join");

        // A real dial failure stays a Client error for outage accounting.
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind dial failure probe");
        let refused_addr = probe.local_addr().expect("probe addr");
        drop(probe);
        let error = open_direct_tcp(refused_addr, &client, target)
            .await
            .expect_err("refused dial must fail");
        assert!(
            matches!(
                &error,
                DirectError::Client(V2ClientError::Io(error))
                    if error.kind() == ErrorKind::ConnectionRefused
            ),
            "refused dial must stay a Client error, got {error:?}"
        );
    })
    .await
    .expect("test timed out");
}

#[derive(Clone, Copy, Debug)]
enum PostAckAction {
    CleanEof,
    Truncated,
    WrongChannel,
    UnexpectedFrame,
    UnknownTag,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_post_auth_ack_failures_are_client_errors() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);

        for action in [
            PostAckAction::CleanEof,
            PostAckAction::Truncated,
            PostAckAction::WrongChannel,
            PostAckAction::UnexpectedFrame,
            PostAckAction::UnknownTag,
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind post-ack mock");
            let addr = listener.local_addr().expect("post-ack mock addr");
            let mock_tls = Arc::clone(&server_tls);
            let mock_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept post-ack");
                let mut tls = TlsAcceptor::from(mock_tls)
                    .accept(stream)
                    .await
                    .expect("post-ack tls accept");
                let hello = read_frame_max(&mut tls, 128)
                    .await
                    .expect("read auth hello")
                    .expect("hello present");
                assert!(matches!(
                    hello,
                    Frame::AuthHello {
                        channel: ChannelKind::Direct,
                        ..
                    }
                ));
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
                let open = read_frame_max(&mut tls, 512)
                    .await
                    .expect("read direct open")
                    .expect("open present");
                assert!(matches!(open, Frame::DirectOpen { .. }));
                match action {
                    PostAckAction::CleanEof => {
                        tls.shutdown().await.expect("clean tls shutdown");
                    }
                    PostAckAction::Truncated => {
                        tls.write_all(&[0, 0, 0, 8, 10])
                            .await
                            .expect("write partial frame");
                        tls.flush().await.expect("flush partial frame");
                        tls.shutdown().await.expect("truncated tls shutdown");
                    }
                    PostAckAction::WrongChannel => {
                        write_frame(&mut tls, &Frame::Ping { seq: 1 })
                            .await
                            .expect("write ping");
                    }
                    PostAckAction::UnexpectedFrame => {
                        write_frame(
                            &mut tls,
                            &Frame::DirectOpen {
                                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443),
                            },
                        )
                        .await
                        .expect("write unexpected direct open");
                    }
                    PostAckAction::UnknownTag => {
                        tls.write_all(&[0, 0, 0, 1, 0xEE])
                            .await
                            .expect("write unknown tag");
                        tls.flush().await.expect("flush unknown tag");
                    }
                }
            });

            let error = open_direct_tcp(addr, &client, target.clone())
                .await
                .expect_err("post-AuthAck failure must be a hard Client error");
            assert!(
                !error.is_unsupported(),
                "{action:?} became Unsupported: {error:?}"
            );
            assert!(
                matches!(&error, DirectError::Client(_)),
                "{action:?}: {error:?}"
            );
            match action {
                PostAckAction::CleanEof => assert!(matches!(
                    &error,
                    DirectError::Client(V2ClientError::Io(error))
                        if error.kind() == ErrorKind::UnexpectedEof
                )),
                PostAckAction::Truncated => assert!(matches!(
                    &error,
                    DirectError::Client(V2ClientError::Frame(FrameError::Truncated))
                )),
                PostAckAction::WrongChannel => assert!(matches!(
                    &error,
                    DirectError::Client(V2ClientError::Frame(FrameError::WrongChannel))
                )),
                PostAckAction::UnexpectedFrame => assert!(matches!(
                    &error,
                    DirectError::Client(V2ClientError::UnexpectedFrame)
                )),
                PostAckAction::UnknownTag => assert!(matches!(
                    &error,
                    DirectError::Client(V2ClientError::Frame(FrameError::UnknownTag(0xEE)))
                )),
            }
            mock_task.await.expect("mock task join");
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_candidates_and_mux_method_and_protector() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        use std::sync::Mutex as StdMutex;

        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            cert,
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let server = TestServer::start(config).await;
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let mut client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let events = Arc::new(StdMutex::new(Vec::<&'static str>::new()));
        let protect_events = Arc::clone(&events);
        client.socket_protector = Some(Arc::new(move |_fd| {
            protect_events.lock().expect("events lock").push("protect");
            Ok(())
        }));
        let bad_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let mut stream =
            open_direct_tcp_candidates([bad_addr, server.addr], &client, target.clone())
                .await
                .expect("direct candidates connect");
        assert!(!events.lock().expect("events lock").is_empty());
        stream.write_all(b"protect").await.expect("write");
        let mut reply = [0u8; 7];
        stream.read_exact(&mut reply).await.expect("read echo");
        assert_eq!(&reply, b"protect");
        drop(stream);

        // V2MuxClient method reuses the configured candidates and config.
        let pin = encode_cert_pin(&cert);
        let mux = V2MuxClient::connect(server.addr, Arc::new(client))
            .await
            .expect("mux connect");
        assert!(!pin.is_empty());
        let mut stream = mux
            .open_direct_tcp(target)
            .await
            .expect("mux open_direct_tcp");
        stream.write_all(b"mux-direct").await.expect("write mux");
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.expect("read mux echo");
        assert_eq!(&reply, b"mux-direct");
        drop(stream);
        mux.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_invalid_target_is_rejected_before_network() {
    let _guard = test_guard().await;
    let _tls = tls_material();
    let client = client_config(
        build_client_config_pinned(generate_self_signed(TEST_SNI).expect("cert").0)
            .expect("client tls"),
        test_key(0x11),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("listener addr");
    let error = open_direct_tcp(addr, &client, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0))
        .await
        .expect_err("port zero must fail before connect");
    assert!(matches!(error, DirectError::InvalidTarget));
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    let mut wire = Vec::new();
    assert!(
        encode_frame_prefixed(
            &Frame::DirectOpen {
                target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0),
            },
            &mut wire,
        )
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_pipelined_client_sends_auth_hello_and_direct_open_before_reply() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind pipelined mock");
        let addr = listener.local_addr().expect("pipelined mock addr");
        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept pipelined");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("pipelined mock tls accept");

            let before = now_unix_secs();
            let first = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 128))
                .await
                .expect("first frame timeout")
                .expect("first frame read")
                .expect("first frame present");
            let Frame::AuthHello {
                version,
                channel,
                timestamp_secs,
                nonce,
                mac,
            } = first
            else {
                panic!("expected AuthHello first, got {first:?}");
            };
            assert_eq!(version, PROTOCOL_VERSION);
            assert_eq!(channel, ChannelKind::Direct);
            let expected_mac = compute_auth_mac(
                &test_key(0x11),
                PROTOCOL_VERSION,
                ChannelKind::Direct as u8,
                timestamp_secs,
                &nonce,
            );
            assert_eq!(mac, expected_mac);
            let after = now_unix_secs();
            assert!(
                timestamp_secs >= before.saturating_sub(1)
                    && timestamp_secs <= after.saturating_add(1),
                "timestamp {timestamp_secs} not near now ({before}..{after})"
            );

            let second = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 512))
                .await
                .expect("second frame timeout before reply")
                .expect("second frame read")
                .expect("second frame present");
            assert_eq!(
                second,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );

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
            write_frame(
                &mut tls,
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
            )
            .await
            .expect("write direct ack");

            let _ = done_rx.await;
            let _ = timeout(IO_TIMEOUT, tls.shutdown()).await;
        });

        let stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("pipelined direct open must succeed");
        drop(stream);
        let _ = done_tx.send(());
        mock_task.await.expect("pipelined mock task join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_multi_candidate_waits_for_auth_ack_before_direct_open() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let payload = b"multi-candidate-sequential";

        let listener_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind candidate A");
        let addr_a = listener_a.local_addr().expect("candidate A addr");
        let listener_b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind candidate B");
        let addr_b = listener_b.local_addr().expect("candidate B addr");
        assert_ne!(addr_a, addr_b);
        // Candidate B is reachable but never completes TLS, so candidate A is
        // the deterministic winner even if the Happy Eyeballs stagger fires.
        let sink_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener_b.accept().await {
                let _held = stream;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener_a.accept().await.expect("accept candidate A");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("multi-candidate mock tls accept");
            let first = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 128))
                .await
                .expect("first frame timeout")
                .expect("first frame read")
                .expect("first frame present");
            assert!(
                matches!(
                    first,
                    Frame::AuthHello {
                        channel: ChannelKind::Direct,
                        ..
                    }
                ),
                "expected AuthHello before AuthAck, got {first:?}"
            );
            assert!(
                timeout(Duration::from_millis(100), read_frame_max(&mut tls, 512))
                    .await
                    .is_err(),
                "multi-candidate dial must not pipeline DirectOpen before AuthAck"
            );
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
            let open = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 512))
                .await
                .expect("direct open timeout")
                .expect("direct open read")
                .expect("direct open present");
            assert_eq!(
                open,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );
            write_frame(
                &mut tls,
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
            )
            .await
            .expect("write direct ack");

            let mut received = vec![0u8; payload.len()];
            timeout(IO_TIMEOUT, tls.read_exact(&mut received))
                .await
                .expect("payload timeout")
                .expect("payload read");
            assert_eq!(&received, payload);
            tls.write_all(payload).await.expect("write echo");
            tls.flush().await.expect("flush echo");
            let _ = tls.shutdown().await;
        });

        let mut stream = open_direct_tcp_candidates([addr_a, addr_b], &client, target)
            .await
            .expect("multi-candidate direct open");
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut reply = vec![0u8; payload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(&reply, payload);
        drop(stream);
        mock_task.await.expect("multi-candidate mock join");
        sink_task.abort();
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_sequential_client_still_works_with_server() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let mut raw = raw_tls_connect(server.addr, client_tls).await;

        let hello = auth_hello(
            &test_key(0x11),
            PROTOCOL_VERSION,
            ChannelKind::Direct,
            [0x5A; NONCE_LEN],
        );
        write_frame(&mut raw, &hello)
            .await
            .expect("write direct auth hello");
        let auth_ack = timeout(IO_TIMEOUT, read_frame(&mut raw))
            .await
            .expect("auth ack timeout")
            .expect("auth ack read")
            .expect("auth ack present");
        assert_eq!(
            auth_ack,
            Frame::AuthAck {
                version: PROTOCOL_VERSION,
                ok: true,
                code: AuthCode::Ok,
            }
        );

        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);
        write_frame(&mut raw, &Frame::DirectOpen { target })
            .await
            .expect("write direct open after auth ack");
        let direct_ack = timeout(IO_TIMEOUT, read_frame(&mut raw))
            .await
            .expect("direct ack timeout")
            .expect("direct ack read")
            .expect("direct ack present");
        assert_eq!(
            direct_ack,
            Frame::DirectAck {
                ok: true,
                code: DirectAckCode::Ok,
            }
        );

        let payload = b"sequential-client-direct";
        raw.write_all(payload).await.expect("write payload");
        raw.flush().await.expect("flush payload");
        let mut reply = vec![0u8; payload.len()];
        timeout(IO_TIMEOUT, raw.read_exact(&mut reply))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(reply, payload);
        drop(raw);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_pipelined_client_works_with_sequential_server() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let payload = b"sequential-server-echo";

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind sequential mock");
        let addr = listener.local_addr().expect("sequential mock addr");
        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept sequential");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("sequential mock tls accept");
            let hello = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 128))
                .await
                .expect("auth hello timeout")
                .expect("auth hello read")
                .expect("auth hello present");
            assert!(matches!(
                hello,
                Frame::AuthHello {
                    version: PROTOCOL_VERSION,
                    channel: ChannelKind::Direct,
                    ..
                }
            ));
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
            let open = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 512))
                .await
                .expect("direct open timeout")
                .expect("direct open read")
                .expect("direct open present");
            assert_eq!(
                open,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );
            write_frame(
                &mut tls,
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
            )
            .await
            .expect("write direct ack");

            let mut received = vec![0u8; payload.len()];
            timeout(IO_TIMEOUT, tls.read_exact(&mut received))
                .await
                .expect("payload timeout")
                .expect("payload read");
            assert_eq!(&received, payload);
            tls.write_all(payload).await.expect("write echo");
            tls.flush().await.expect("flush echo");
            let _ = tls.shutdown().await;
        });

        let mut stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("pipelined open against sequential server");
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut reply = vec![0u8; payload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
            .await
            .expect("echo timeout")
            .expect("echo read");
        assert_eq!(&reply, payload);
        drop(stream);
        mock_task.await.expect("sequential mock task join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_sequential_opens_reuse_client_tls_arc() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        for round in 0..2 {
            let payload = format!("resumed-direct-{round}");
            let mut stream = open_direct_tcp(server.addr, &client, target.clone())
                .await
                .expect("direct open with reused client TLS");
            stream
                .write_all(payload.as_bytes())
                .await
                .expect("write payload");
            stream.flush().await.expect("flush payload");
            let mut reply = vec![0u8; payload.len()];
            timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
                .await
                .expect("echo timeout")
                .expect("echo read");
            assert_eq!(reply, payload.as_bytes());
            drop(stream);
            assert_eq!(
                server.next_outcome().await,
                Ok(ConnectionOutcome::Accepted {
                    user_name: "alice".to_owned(),
                    channel: ChannelKind::Direct,
                })
            );
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_reused_client_tls_resumes() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind resumed mock");
        let addr = listener.local_addr().expect("resumed mock addr");
        let mock_tls = Arc::clone(&server_tls);
        let mock_task = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(mock_tls);
            let mut kinds = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept resumed mock");
                let mut tls = acceptor
                    .accept(stream)
                    .await
                    .expect("resumed mock tls accept");
                kinds.push(
                    tls.get_ref()
                        .1
                        .handshake_kind()
                        .expect("server handshake kind"),
                );
                let hello = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 128))
                    .await
                    .expect("auth hello timeout")
                    .expect("auth hello read")
                    .expect("auth hello present");
                assert!(matches!(
                    hello,
                    Frame::AuthHello {
                        channel: ChannelKind::Direct,
                        ..
                    }
                ));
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
                let open = timeout(IO_TIMEOUT, read_frame_max(&mut tls, 512))
                    .await
                    .expect("direct open timeout")
                    .expect("direct open read")
                    .expect("direct open present");
                assert!(matches!(open, Frame::DirectOpen { .. }));
                write_frame(
                    &mut tls,
                    &Frame::DirectAck {
                        ok: true,
                        code: DirectAckCode::Ok,
                    },
                )
                .await
                .expect("write direct ack");
                tls.flush().await.expect("flush direct ack");
                let _ = timeout(IO_TIMEOUT, tls.shutdown()).await;
            }
            kinds
        });

        let stream = open_direct_tcp(addr, &client, target.clone())
            .await
            .expect("first direct open");
        drop(stream);
        let stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("resumed direct open");
        drop(stream);

        let kinds = mock_task.await.expect("resumed mock join");
        assert_eq!(
            kinds,
            vec![rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed]
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_client_falls_back_when_server_sends_no_tls_ticket() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let echo = spawn_tcp_echo().await;
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let mut server_tls_no_ticket = (*server_tls).clone();
        server_tls_no_ticket.send_tls13_tickets = 0;
        let config = Arc::new(
            V2ServerConfig::new(Arc::new(server_tls_no_ticket), alice_bob_identities())
                .with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port);

        let mut stream = open_direct_tcp(server.addr, &client, target)
            .await
            .expect("open direct stream without server ticket");
        assert!(
            !stream.uses_kernel_tls(),
            "client Direct stream must stay on userspace TLS without a server ticket"
        );
        let payload = b"ticketless-fallback-direct";
        stream.write_all(payload).await.expect("write fallback");
        stream.flush().await.expect("flush fallback");
        let mut reply = vec![0u8; payload.len()];
        stream
            .read_exact(&mut reply)
            .await
            .expect("read fallback echo");
        assert_eq!(reply, payload);
        drop(stream);
        assert_eq!(
            server.next_outcome().await,
            Ok(ConnectionOutcome::Accepted {
                user_name: "alice".to_owned(),
                channel: ChannelKind::Direct,
            })
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_target_immediate_fin_around_ack_is_clean() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let config = Arc::new(
            V2ServerConfig::new(server_tls, alice_bob_identities()).with_allow_private_egress(true),
        );
        let mut server = TestServer::start(config).await;
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));

        // Target accepts and closes immediately, racing the client upgrade
        // with a FIN right behind DirectAck.
        for _ in 0..8 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind immediate-fin target");
            let port = listener.local_addr().expect("fin target addr").port();
            let target_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept fin target");
                drop(stream);
            });
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
            let mut stream = open_direct_tcp(server.addr, &client, target)
                .await
                .expect("open immediate-fin direct stream");
            let mut buf = [0u8; 8];
            let read = timeout(IO_TIMEOUT, stream.read(&mut buf))
                .await
                .expect("immediate-fin read timeout")
                .expect("immediate FIN must be a clean EOF");
            assert_eq!(read, 0, "immediate-fin target must produce clean EOF");
            drop(stream);
            target_task.await.expect("fin target join");
            assert_eq!(
                server.next_outcome().await,
                Ok(ConnectionOutcome::Accepted {
                    user_name: "alice".to_owned(),
                    channel: ChannelKind::Direct,
                })
            );
        }

        // Target writes a response and immediately closes, so data and FIN
        // race the client upgrade. No response byte may be lost.
        for _ in 0..8 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind response-fin target");
            let port = listener.local_addr().expect("response target addr").port();
            let response = b"response-before-immediate-fin".to_vec();
            let expected = response.clone();
            let target_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept response target");
                stream.write_all(&response).await.expect("write response");
                stream.flush().await.expect("flush response");
                drop(stream);
            });
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, port);
            let mut stream = open_direct_tcp(server.addr, &client, target)
                .await
                .expect("open response-fin direct stream");
            let mut received = Vec::new();
            timeout(IO_TIMEOUT, stream.read_to_end(&mut received))
                .await
                .expect("response-fin read timeout")
                .expect("response before FIN must read cleanly");
            assert_eq!(received, expected);
            drop(stream);
            target_task.await.expect("response target join");
            assert_eq!(
                server.next_outcome().await,
                Ok(ConnectionOutcome::Accepted {
                    user_name: "alice".to_owned(),
                    channel: ChannelKind::Direct,
                })
            );
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_coalesced_handshake_frames_in_one_tls_record() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind coalesced mock");
        let addr = listener.local_addr().expect("coalesced mock addr");
        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let payload = b"coalesced-handshake-echo";
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept coalesced mock");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("coalesced mock tls accept");
            let hello = read_frame_max(&mut tls, 128)
                .await
                .expect("read hello")
                .expect("hello present");
            assert!(matches!(
                hello,
                Frame::AuthHello {
                    channel: ChannelKind::Direct,
                    ..
                }
            ));
            let open = read_frame_max(&mut tls, 512)
                .await
                .expect("read direct open")
                .expect("direct open present");
            assert_eq!(
                open,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );
            let mut wire = Vec::new();
            encode_frame_prefixed(
                &Frame::AuthAck {
                    version: PROTOCOL_VERSION,
                    ok: true,
                    code: AuthCode::Ok,
                },
                &mut wire,
            )
            .expect("encode auth ack");
            encode_frame_prefixed(
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
                &mut wire,
            )
            .expect("encode direct ack");
            // Single write makes rustls place both frames in one TLS record.
            tls.write_all(&wire).await.expect("write coalesced acks");
            tls.flush().await.expect("flush coalesced acks");

            let mut received = vec![0u8; payload.len()];
            timeout(IO_TIMEOUT, tls.read_exact(&mut received))
                .await
                .expect("payload timeout")
                .expect("read coalesced payload");
            assert_eq!(&received, payload);
            tls.write_all(payload).await.expect("write coalesced echo");
            tls.flush().await.expect("flush coalesced echo");
            let _ = tls.shutdown().await;
        });

        let mut stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("coalesced handshake open");
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut reply = vec![0u8; payload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
            .await
            .expect("echo timeout")
            .expect("read coalesced echo");
        assert_eq!(&reply, payload);
        drop(stream);
        mock_task.await.expect("coalesced mock join");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_coalesced_ack_and_target_data_in_one_tls_record() {
    let _guard = test_guard().await;
    timeout(TEST_TIMEOUT, async {
        let TlsMaterial {
            server: server_tls,
            client: client_tls,
            ..
        } = tls_material();
        let client = client_config(Arc::clone(&client_tls), test_key(0x11));
        let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind coalesced ack+data mock");
        let addr = listener.local_addr().expect("coalesced ack+data addr");
        let mock_tls = Arc::clone(&server_tls);
        let expected_target = target.clone();
        let payload = b"coalesced-immediate-data".to_vec();
        let expected_payload = payload.clone();
        let mock_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept ack+data mock");
            let mut tls = TlsAcceptor::from(mock_tls)
                .accept(stream)
                .await
                .expect("ack+data mock tls accept");
            let hello = read_frame_max(&mut tls, 128)
                .await
                .expect("read hello")
                .expect("hello present");
            assert!(matches!(
                hello,
                Frame::AuthHello {
                    channel: ChannelKind::Direct,
                    ..
                }
            ));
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
            tls.flush().await.expect("flush auth ack");
            let open = read_frame_max(&mut tls, 512)
                .await
                .expect("read direct open")
                .expect("direct open present");
            assert_eq!(
                open,
                Frame::DirectOpen {
                    target: expected_target,
                }
            );
            let mut wire = Vec::new();
            encode_frame_prefixed(
                &Frame::DirectAck {
                    ok: true,
                    code: DirectAckCode::Ok,
                },
                &mut wire,
            )
            .expect("encode direct ack");
            wire.extend_from_slice(&payload);
            // DirectAck and immediate target bytes share one TLS record, so
            // the client must keep the residual plaintext and fall back to
            // userspace TLS instead of losing it at the raw kTLS handoff.
            tls.write_all(&wire)
                .await
                .expect("write coalesced ack+data");
            tls.flush().await.expect("flush coalesced ack+data");
            let _ = tls.shutdown().await;
        });

        let mut stream = open_direct_tcp(addr, &client, target)
            .await
            .expect("coalesced ack+data open");
        let mut received = vec![0u8; expected_payload.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("coalesced data timeout")
            .expect("read coalesced target data");
        assert_eq!(received, expected_payload);
        let mut eof = [0u8; 1];
        let read = timeout(IO_TIMEOUT, stream.read(&mut eof))
            .await
            .expect("coalesced EOF timeout")
            .expect("coalesced EOF read");
        assert_eq!(read, 0, "coalesced stream must end with clean EOF");
        drop(stream);
        mock_task.await.expect("ack+data mock join");
    })
    .await
    .expect("test timed out");
}
