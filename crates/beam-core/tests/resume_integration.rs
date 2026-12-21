//! Loopback integration tests for the server-side `beam-resume-v1` lane.
//!
//! A raw REALITY client is built on `beam_core::client::dial_reality_tls`
//! so the test controls the VLESS addons and the resume frames directly.
//! The target is a plain TCP echo server on loopback.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use beam_core::address::{Address, NetLocation};
use beam_core::client::{
    BeamClientConfig, RealityPool, connect_tcp_resumable_or_vision,
    connect_tcp_resumable_or_vision_with_promote_hook, dial_reality_tls, dial_tcp,
};
use beam_core::reality::RealityClientConfig;
use beam_core::resume::{
    DEFAULT_WINDOW_BYTES, ResumeConfig, ResumeFrame, ResumeRegistry, encode_frame_to_vec,
    read_frame, write_frame,
};
use beam_core::tls::server::{PromotionThresholds, TlsServerConfig, handle_connection};
use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN, TlsStream};
use beam_core::vless::header::BEAM_RESUME_V1_ADDONS;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const SERVER_SECRET: [u8; 32] = [0x37; 32];
const USER_ID: [u8; 16] = [0xaa; 16];
const SHORT_ID_HEX: &str = "0123456789abcdef";
const COVER_SNI: &str = "whatsapp.net";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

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

fn server_config(
    cover_port: u16,
    max_resumable_sessions: usize,
    orphan_grace: Duration,
) -> Arc<TlsServerConfig> {
    server_config_with_promotion(
        cover_port,
        max_resumable_sessions,
        orphan_grace,
        PromotionThresholds::default(),
    )
}

fn server_config_with_promotion(
    cover_port: u16,
    max_resumable_sessions: usize,
    orphan_grace: Duration,
    promotion_thresholds: PromotionThresholds,
) -> Arc<TlsServerConfig> {
    let resume_config =
        ResumeConfig::new(max_resumable_sessions, DEFAULT_WINDOW_BYTES, orphan_grace)
            .expect("valid resume config");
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
                port: cover_port,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            USER_ID,
        )
        .expect("server config")
        .with_resume_registry(Arc::new(ResumeRegistry::new(resume_config)))
        .with_promotion_thresholds(promotion_thresholds),
    )
}

fn client_config(server_addr: SocketAddr) -> BeamClientConfig {
    let reality = RealityClientConfig::new(server_public_key(), SHORT_ID_HEX, COVER_SNI)
        .expect("reality client config");
    BeamClientConfig::new(server_addr, reality, USER_ID)
}

/// Echo target accepting connections until the test ends. The flag flips
/// when any accepted socket reaches EOF or errors.
async fn spawn_echo_target() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo target");
    let port = listener.local_addr().expect("echo addr").port();
    let closed = Arc::new(AtomicBool::new(false));
    let task_closed = Arc::clone(&closed);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let task_closed = Arc::clone(&task_closed);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(count) => {
                            if sock.write_all(&buf[..count]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                task_closed.store(true, Ordering::SeqCst);
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, closed)
}

/// Beam server accepting connections until the test ends.
async fn spawn_server(config: Arc<TlsServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind beam server");
    let address = listener.local_addr().expect("beam addr");
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let _ = handle_connection(sock, config).await;
            });
        }
    });
    address
}

fn resume_request_header(target_port: u16) -> Vec<u8> {
    let mut request = vec![0u8];
    request.extend_from_slice(&USER_ID);
    request.push(BEAM_RESUME_V1_ADDONS.len() as u8);
    request.extend_from_slice(BEAM_RESUME_V1_ADDONS);
    request.push(beam_core::vless::Command::Tcp.as_u8());
    request.extend_from_slice(&target_port.to_be_bytes());
    request.push(1);
    request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    request
}

async fn connect_outer(server_addr: SocketAddr, target_port: u16) -> TlsStream {
    let config = client_config(server_addr);
    let mut tls = timeout(IO_TIMEOUT, dial_reality_tls(&config))
        .await
        .expect("reality dial timed out")
        .expect("reality dial");
    timeout(
        IO_TIMEOUT,
        tls.write_all(&resume_request_header(target_port)),
    )
    .await
    .expect("vless header write timed out")
    .expect("vless header write");
    tls.flush().await.expect("vless header flush");
    tls
}

async fn next_frame(tls: &mut TlsStream) -> ResumeFrame {
    timeout(IO_TIMEOUT, read_frame(tls))
        .await
        .expect("resume frame read timed out")
        .expect("resume frame read io")
        .expect("resume frame present before stream close")
}

async fn read_response_header(tls: &mut TlsStream) {
    let mut header = [0u8; 2];
    timeout(IO_TIMEOUT, tls.read_exact(&mut header))
        .await
        .expect("response header read timed out")
        .expect("response header read");
    assert_eq!(header, [0x00, 0x00], "standard VLESS response header");
}

/// One resumable client session under test control.
struct ResumeTestClient {
    tls: Option<TlsStream>,
    session_id: [u8; 16],
    token: [u8; 32],
    epoch: u32,
    recv_offset: u64,
    sent_offset: u64,
}

async fn write_client_frame(tls: &mut TlsStream, frame: &ResumeFrame) {
    timeout(IO_TIMEOUT, write_frame(tls, frame))
        .await
        .expect("resume frame write timed out")
        .expect("resume frame write");
}

impl ResumeTestClient {
    fn transport(&mut self) -> &mut TlsStream {
        self.tls.as_mut().expect("outer transport present")
    }

    fn abandon(&mut self) {
        self.tls = None;
    }

    async fn open(server_addr: SocketAddr, target_port: u16, initial_data: &[u8]) -> Self {
        let mut tls = connect_outer(server_addr, target_port).await;
        write_client_frame(
            &mut tls,
            &ResumeFrame::Open {
                version: 1,
                requested_window: 32_768,
                initial_data: initial_data.to_vec(),
            },
        )
        .await;
        read_response_header(&mut tls).await;
        let frame = next_frame(&mut tls).await;
        let (session_id, token, epoch) = match frame {
            ResumeFrame::OpenOk {
                session_id,
                token,
                epoch,
                granted_window,
            } => {
                assert_eq!(epoch, 0);
                assert_eq!(granted_window, 32_768);
                (session_id, token, epoch)
            }
            other => panic!("expected OpenOk, got {other:?}"),
        };
        Self {
            tls: Some(tls),
            session_id,
            token,
            epoch,
            recv_offset: 0,
            sent_offset: u64::try_from(initial_data.len()).expect("initial len fits u64"),
        }
    }

    async fn send_ack(&mut self) {
        let offset = self.recv_offset;
        write_client_frame(
            self.transport(),
            &ResumeFrame::Ack {
                cumulative_accepted_offset: offset,
            },
        )
        .await;
    }

    /// Reads DATA frames until `expected` echo bytes arrived, absorbing
    /// interleaved ACKs from the server.
    async fn read_echo(&mut self, expected: usize) -> Vec<u8> {
        let mut received = Vec::with_capacity(expected);
        while received.len() < expected {
            match next_frame(self.transport()).await {
                ResumeFrame::Data { payload } => {
                    self.recv_offset += payload.len() as u64;
                    received.extend_from_slice(&payload);
                }
                ResumeFrame::Ack {
                    cumulative_accepted_offset,
                } => {
                    assert!(
                        cumulative_accepted_offset <= self.sent_offset,
                        "server ACK beyond sent offset"
                    );
                }
                other => panic!("unexpected frame while reading echo: {other:?}"),
            }
        }
        assert_eq!(received.len(), expected, "echo byte count");
        received
    }

    async fn exchange(&mut self, payload: &[u8]) -> Vec<u8> {
        write_client_frame(
            self.transport(),
            &ResumeFrame::Data {
                payload: payload.to_vec(),
            },
        )
        .await;
        self.sent_offset += payload.len() as u64;
        let echo = self.read_echo(payload.len()).await;
        self.send_ack().await;
        echo
    }

    /// Resumes on a fresh outer transport with the current token.
    async fn resume(&mut self, server_addr: SocketAddr, target_port: u16) {
        let mut tls = connect_outer(server_addr, target_port).await;
        write_client_frame(
            &mut tls,
            &ResumeFrame::ResumeReq {
                session_id: self.session_id,
                token: self.token,
                epoch: self.epoch + 1,
                client_recv_offset: self.recv_offset,
            },
        )
        .await;
        read_response_header(&mut tls).await;
        match next_frame(&mut tls).await {
            ResumeFrame::ResumeOk {
                new_epoch,
                new_token,
                server_recv_offset,
            } => {
                assert_eq!(new_epoch, self.epoch + 1);
                assert_eq!(
                    server_recv_offset, self.sent_offset,
                    "server received offset must count every DATA byte"
                );
                self.epoch = new_epoch;
                self.token = new_token;
            }
            other => panic!("expected ResumeOk, got {other:?}"),
        }
        self.tls = Some(tls);
    }

    async fn send_fin_and_expect_server_fin(&mut self) {
        let sent_offset = self.sent_offset;
        write_client_frame(
            self.transport(),
            &ResumeFrame::Fin {
                final_offset: sent_offset,
            },
        )
        .await;
        loop {
            match next_frame(self.transport()).await {
                ResumeFrame::Fin { final_offset } => {
                    assert_eq!(final_offset, self.recv_offset);
                    return;
                }
                ResumeFrame::Ack {
                    cumulative_accepted_offset,
                } => {
                    assert!(cumulative_accepted_offset <= self.sent_offset);
                }
                ResumeFrame::Data { payload } => {
                    self.recv_offset += payload.len() as u64;
                }
                other => panic!("unexpected frame waiting for FIN: {other:?}"),
            }
        }
    }
}

/// One resume attempt that the server must reject by closing the stream
/// without a response header, a frame, or a cover forward.
async fn assert_resume_rejected(
    server_addr: SocketAddr,
    target_port: u16,
    session_id: [u8; 16],
    token: [u8; 32],
    epoch: u32,
    client_recv_offset: u64,
) {
    let mut tls = connect_outer(server_addr, target_port).await;
    let request = ResumeFrame::ResumeReq {
        session_id,
        token,
        epoch,
        client_recv_offset,
    };
    // Best effort: the server may close as soon as it reads the frame.
    let _ = timeout(IO_TIMEOUT, write_frame(&mut tls, &request)).await;
    let mut header = [0u8; 2];
    match timeout(Duration::from_secs(3), tls.read_exact(&mut header)).await {
        Err(_) => panic!("server kept a rejected resume attempt open"),
        Ok(Ok(_)) => panic!("server answered a rejected resume attempt: {header:?}"),
        Ok(Err(_)) => {}
    }
}

fn patterned_sequence(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

#[tokio::test]
async fn mid_stream_drop_resume_replays_unacked_bytes_exactly() {
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));
        let address = spawn_server(Arc::clone(&config)).await;

        let sequence = patterned_sequence(14_000);
        let chunk_a = &sequence[0..4_000];
        let chunk_b = &sequence[4_000..9_000];
        let chunk_c = &sequence[9_000..14_000];

        // A rides the OPEN initial data; its echo is read and ACKed.
        let mut client = ResumeTestClient::open(address, echo_port, chunk_a).await;
        let echo_a = client.read_echo(chunk_a.len()).await;
        client.send_ack().await;
        assert_eq!(echo_a, chunk_a);

        // B is sent and echoed by the server into its replay ring, but
        // the client drops the outer transport before reading or ACKing
        // the echo. Only the replay may deliver B after the resume.
        write_client_frame(
            client.transport(),
            &ResumeFrame::Data {
                payload: chunk_b.to_vec(),
            },
        )
        .await;
        client.sent_offset += chunk_b.len() as u64;
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.abandon();

        // Resume at the last ACKed offset: B must replay exactly once.
        client.resume(address, echo_port).await;
        let echo_b = client.read_echo(chunk_b.len()).await;
        client.send_ack().await;
        assert_eq!(echo_b, chunk_b);

        // C flows normally on the resumed transport.
        let echo_c = client.exchange(chunk_c).await;
        assert_eq!(echo_c, chunk_c);

        // Bidirectional totals are byte-exact with no loss or duplication.
        let mut total = Vec::new();
        total.extend_from_slice(&echo_a);
        total.extend_from_slice(&echo_b);
        total.extend_from_slice(&echo_c);
        assert_eq!(total, sequence);
        assert_eq!(client.sent_offset, 14_000);
        assert_eq!(client.recv_offset, 14_000);

        client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0, "slot freed after FIN");
    })
    .await
    .expect("mid-stream resume test timed out");
}

#[tokio::test]
async fn invalid_token_stale_epoch_and_bad_offset_are_rejected() {
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));
        let address = spawn_server(Arc::clone(&config)).await;

        let first = patterned_sequence(1_000);
        let mut client = ResumeTestClient::open(address, echo_port, &first).await;
        let echo = client.read_echo(first.len()).await;
        client.send_ack().await;
        assert_eq!(echo, first);
        let stale_token = client.token;
        client.abandon();

        // Wrong token.
        let mut wrong_token = stale_token;
        wrong_token[31] ^= 0x01;
        assert_resume_rejected(
            address,
            echo_port,
            client.session_id,
            wrong_token,
            1,
            client.recv_offset,
        )
        .await;

        // Correct token but an offset past the ring end.
        assert_resume_rejected(
            address,
            echo_port,
            client.session_id,
            stale_token,
            1,
            client.recv_offset + 99_999,
        )
        .await;

        // Neither failure rotated the token: the honest resume works.
        client.resume(address, echo_port).await;
        let second = patterned_sequence(500)
            .iter()
            .map(|b| b.wrapping_add(7))
            .collect::<Vec<u8>>();
        let echo_second = client.exchange(&second).await;
        assert_eq!(echo_second, second);
        let recv_before_drop = client.recv_offset;
        client.abandon();

        // Replaying the pre-rotation request is a stale-epoch rejection.
        assert_resume_rejected(
            address,
            echo_port,
            client.session_id,
            stale_token,
            1,
            recv_before_drop,
        )
        .await;

        // The rotated token still resumes at the next epoch.
        client.resume(address, echo_port).await;
        let third = vec![0x5au8; 700];
        let echo_third = client.exchange(&third).await;
        assert_eq!(echo_third, third);
        client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("rejection test timed out");
}

#[tokio::test]
async fn second_session_is_denied_when_budget_is_one() {
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_echo_target().await;
        let config = server_config(cover_port, 1, Duration::from_secs(30));
        let address = spawn_server(Arc::clone(&config)).await;

        let first_payload = vec![0x11u8; 300];
        let mut first = ResumeTestClient::open(address, echo_port, &first_payload).await;
        let echo = first.read_echo(first_payload.len()).await;
        first.send_ack().await;
        assert_eq!(echo, first_payload);
        assert_eq!(config.resume_session_count(), 1);

        // A second concurrent OPEN is denied after the response header.
        let mut second_tls = connect_outer(address, echo_port).await;
        write_client_frame(
            &mut second_tls,
            &ResumeFrame::Open {
                version: 1,
                requested_window: 32_768,
                initial_data: Vec::new(),
            },
        )
        .await;
        read_response_header(&mut second_tls).await;
        match next_frame(&mut second_tls).await {
            ResumeFrame::OpenDenied { .. } => {}
            other => panic!("expected OpenDenied, got {other:?}"),
        }
        drop(second_tls);

        // The first session is undisturbed and still forwards bytes.
        let later = vec![0x22u8; 400];
        let echo_later = first.exchange(&later).await;
        assert_eq!(echo_later, later);
        first.send_fin_and_expect_server_fin().await;

        // The freed slot admits a fresh session.
        let mut third = ResumeTestClient::open(address, echo_port, &[]).await;
        let echo_third = third.exchange(&[0x33u8; 128]).await;
        assert_eq!(echo_third, vec![0x33u8; 128]);
        third.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("budget test timed out");
}

#[tokio::test]
async fn orphan_grace_expiry_closes_target_and_frees_slot() {
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, target_closed) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_millis(300));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam");
        let address = listener.local_addr().expect("beam addr");
        let server_config = Arc::clone(&config);
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("beam accept");
            handle_connection(sock, server_config).await
        });

        let payload = vec![0x44u8; 200];
        let mut client = ResumeTestClient::open(address, echo_port, &payload).await;
        let echo = client.read_echo(payload.len()).await;
        client.send_ack().await;
        assert_eq!(echo, payload);
        assert_eq!(config.resume_session_count(), 1);

        // Outer transport vanishes with no resume: grace must expire,
        // the target socket must close, and the registry slot must free.
        client.abandon();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let freed = config.resume_session_count() == 0;
            let closed = target_closed.load(Ordering::SeqCst);
            if freed && closed {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "orphan session did not expire (count={}, target_closed={closed})",
                config.resume_session_count()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task must finish after grace expiry")
            .expect("server task join")
            .expect("server outcome");
    })
    .await
    .expect("orphan grace test timed out");
}

#[tokio::test]
async fn stock_vision_works_alongside_resume_lane() {
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));
        let address = spawn_server(Arc::clone(&config)).await;

        // Open a resume session and hold it.
        let resume_payload = vec![0x66u8; 256];
        let mut resume_client = ResumeTestClient::open(address, echo_port, &resume_payload).await;
        let echo = resume_client.read_echo(resume_payload.len()).await;
        resume_client.send_ack().await;
        assert_eq!(echo, resume_payload);

        // Stock Vision over the same server config exchanges bytes.
        let vision_config = client_config(address);
        let vision_stream = dial_tcp(
            &vision_config,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo_port,
            },
        )
        .await
        .expect("vision dial");
        let vision_payload = vec![0x77u8; 5_000];
        let (mut vision_read, mut vision_write) = tokio::io::split(vision_stream);
        let to_write = vision_payload.clone();
        let writer = tokio::spawn(async move {
            vision_write
                .write_all(&to_write)
                .await
                .expect("vision write");
            vision_write.shutdown().await.expect("vision shutdown");
            vision_write
        });
        let mut received = Vec::new();
        vision_read
            .read_to_end(&mut received)
            .await
            .expect("vision read");
        let _ = writer.await.expect("vision writer join");
        assert_eq!(received, vision_payload);
        drop(vision_read);

        // The held resume session still forwards after the Vision flow.
        let later = vec![0x55u8; 300];
        let echo_later = resume_client.exchange(&later).await;
        assert_eq!(echo_later, later);
        resume_client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("vision coexistence test timed out");
}

/// True end-to-end: the real client `ResumableTcpStream` against the
/// real `TlsServer` resume lane. A `path_epoch` bump mid-echo forces
/// the client driver to drop its outer transport, re-dial, and resume
/// the same session; every byte must survive exactly once in both
/// directions, and the final half-close must surface as a clean EOF.
#[tokio::test]
async fn resumable_stream_survives_path_epoch_bump_mid_echo() {
    timeout(Duration::from_secs(25), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, target_closed) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));
        // Count server accepts so the test can prove the bump really
        // forced a fresh outer dial (a missed bump would pass vacuously).
        let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind beam server");
        let address = listener.local_addr().expect("beam addr");
        let accept_counter = Arc::clone(&accepts);
        let server_config = Arc::clone(&config);
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                accept_counter.fetch_add(1, Ordering::SeqCst);
                let cfg = Arc::clone(&server_config);
                tokio::spawn(async move {
                    let _ = handle_connection(sock, cfg).await;
                });
            }
        });

        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_port,
        };
        let (path_tx, path_rx) = tokio::sync::watch::channel(0u64);
        let pool = RealityPool::new(2, Duration::from_secs(30));
        let chunk_a = patterned_sequence(3_000);
        let (mut stream, _pooled) = timeout(
            Duration::from_secs(10),
            connect_tcp_resumable_or_vision(
                &client_config(address),
                destination.clone(),
                &pool,
                &chunk_a,
                Some(path_rx),
            ),
        )
        .await
        .expect("resumable connect timed out")
        .expect("resumable connect");
        assert!(
            stream.is_resumable(),
            "expected the beam-resume-v1 lane, got a Vision fallback"
        );
        assert_eq!(config.resume_session_count(), 1, "session registered");

        // A rides the OPEN initial data; its echo returns byte-exact.
        let mut echo_a = vec![0u8; chunk_a.len()];
        timeout(Duration::from_secs(10), stream.read_exact(&mut echo_a))
            .await
            .expect("echo A read timed out")
            .expect("echo A read");
        assert_eq!(echo_a, chunk_a);

        // B is in flight when the path epoch bumps: the driver drops
        // the outer transport, resumes on a fresh one, and B's echo
        // must still arrive exactly once (replay, not duplication).
        let chunk_b = patterned_sequence(20_000);
        timeout(Duration::from_secs(10), stream.write_all(&chunk_b))
            .await
            .expect("chunk B write timed out")
            .expect("chunk B write");
        timeout(Duration::from_secs(10), stream.flush())
            .await
            .expect("flush timed out")
            .expect("flush");
        path_tx.send_replace(1);
        let mut echo_b = vec![0u8; chunk_b.len()];
        timeout(Duration::from_secs(10), stream.read_exact(&mut echo_b))
            .await
            .expect("echo B read timed out")
            .expect("echo B read after handover");
        assert_eq!(echo_b, chunk_b);
        assert!(
            accepts.load(Ordering::SeqCst) >= 2,
            "path bump must force a fresh outer dial + resume"
        );

        // C flows on the resumed transport without another bump.
        let chunk_c = vec![0x5au8; 4_000];
        timeout(Duration::from_secs(10), stream.write_all(&chunk_c))
            .await
            .expect("chunk C write timed out")
            .expect("chunk C write");
        let mut echo_c = vec![0u8; chunk_c.len()];
        timeout(Duration::from_secs(10), stream.read_exact(&mut echo_c))
            .await
            .expect("echo C read timed out")
            .expect("echo C read");
        assert_eq!(echo_c, chunk_c);

        // Clean half-close: shutdown sends FIN; the echoed target sees
        // EOF, the server FINs back, and the app read returns 0.
        timeout(Duration::from_secs(10), stream.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown");
        let mut extra = [0u8; 1];
        let read = timeout(Duration::from_secs(10), stream.read(&mut extra))
            .await
            .expect("post-FIN read timed out")
            .expect("post-FIN read");
        assert_eq!(read, 0, "clean EOF after the FIN handshake");

        // The server frees the slot and the target socket closes.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let freed = config.resume_session_count() == 0;
            let closed = target_closed.load(Ordering::SeqCst);
            if freed && closed {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "session did not close after FIN (count={}, target_closed={closed})",
                config.resume_session_count()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("resumable e2e test timed out");
}

// -------------------------------------------------------------------
// Phase D promotion fixtures and tests.
// -------------------------------------------------------------------

/// Small demand thresholds so promotion triggers deterministically
/// in tests while production keeps the exact 250 ms / 256 KiB-per-1 s
/// defaults. The 1 ms window plus the explicit sleeps in the tests
/// make the throughput latch fire on the first bulk delivery afterwards
/// in either direction (ACKed S->C or accepted C->S).
fn test_promotion_thresholds() -> PromotionThresholds {
    PromotionThresholds {
        saturation: Duration::from_millis(10),
        delivered_bytes: 1024,
        window: Duration::from_millis(1),
    }
}

fn tls_record(content_type: u8, body: &[u8]) -> Vec<u8> {
    let mut record = vec![content_type, 0x03, 0x03];
    record.extend_from_slice(
        &u16::try_from(body.len())
            .expect("record body fits u16")
            .to_be_bytes(),
    );
    record.extend_from_slice(body);
    record
}

fn tls_client_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x02; 32]);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0]);
    tls_record(0x16, &body)
}

/// A structurally valid TLS 1.3 ServerHello record (cipher 0x1301,
/// `supported_versions` = TLS 1.3, record length above the detector
/// minimum), shaped exactly like a real target would send.
fn tls_server_hello_record() -> Vec<u8> {
    let mut body = vec![0x03, 0x04];
    body.extend_from_slice(&[0x42; 32]);
    body.push(32);
    body.extend_from_slice(&[0x7e; 32]);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);
    // Extensions: one supported_versions block carrying TLS 1.3.
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&[0x03, 0x04]);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("extensions fit u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);
    let mut handshake = vec![0x02];
    handshake.extend_from_slice(
        &u32::try_from(body.len())
            .expect("handshake body fits u32")
            .to_be_bytes()[1..],
    );
    handshake.extend_from_slice(&body);
    tls_record(0x16, &handshake)
}

/// `records` inner TLS application-data records, each exactly one
/// 16 KiB chunk on the wire so target reads and DATA frames stay on
/// record boundaries.
fn tls_app_data_stream(records: usize) -> Vec<u8> {
    // Real TLS 1.3 ApplicationData records carry 16 KiB plaintext + 1 B
    // inner content type + 16 B AEAD tag = 16,401 B body (16,406 B total),
    // which intentionally exceeds `MAX_PAYLOAD_LEN` (16,384 B) so tests
    // exercise `InnerRecordBoundary::bytes_to_boundary()` alignment.
    let body_len = 16_384 + 17;
    let mut stream = Vec::with_capacity(records * (body_len + TLS_RECORD_HEADER_LEN));
    for record_index in 0..records {
        let mut body = Vec::with_capacity(body_len);
        for index in 0..body_len {
            body.push(((record_index * 31 + index) % 251) as u8);
        }
        stream.extend_from_slice(&tls_record(0x17, &body));
    }
    stream
}

/// Target that answers its first read with a TLS 1.3 ServerHello
/// record (as a real TLS server would after a ClientHello) and then
/// echoes everything else byte-for-byte.
async fn spawn_tls_echo_target() -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tls echo target");
    let port = listener.local_addr().expect("tls echo addr").port();
    let closed = Arc::new(AtomicBool::new(false));
    let task_closed = Arc::clone(&closed);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let task_closed = Arc::clone(&task_closed);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if sock.write_all(&tls_server_hello_record()).await.is_err() {
                    return;
                }
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(count) => {
                            if sock.write_all(&buf[..count]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                task_closed.store(true, Ordering::SeqCst);
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, closed)
}

/// Target that answers its first read with a TLS 1.3 ServerHello
/// record (the S->C detector latch) and then discards everything
/// else, counting total received bytes. It never echoes, so a
/// bulk upload produces no S->C data beyond the ServerHello.
async fn spawn_tls_sink_target() -> (u16, Arc<AtomicU64>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tls sink target");
    let port = listener.local_addr().expect("tls sink addr").port();
    let received = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(count) => {
                        counter.fetch_add(count as u64, Ordering::SeqCst);
                    }
                }
                if sock.write_all(&tls_server_hello_record()).await.is_err() {
                    return;
                }
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(count) => {
                            counter.fetch_add(count as u64, Ordering::SeqCst);
                        }
                        Err(_) => break,
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, received)
}

/// Sends one DATA frame per 16 KiB chunk, tracking the sent offset.
async fn send_data_chunks(client: &mut ResumeTestClient, payload: &[u8]) {
    for chunk in payload.chunks(16 * 1024) {
        write_client_frame(
            client.transport(),
            &ResumeFrame::Data {
                payload: chunk.to_vec(),
            },
        )
        .await;
        client.sent_offset += chunk.len() as u64;
    }
}

/// Reads framed echo into `sink` (ACKing every DATA frame) until
/// `target_total` bytes arrived or a `PromotePrep` shows up. Returns
/// `true` when the prep was seen first.
async fn read_framed_until_prep(
    client: &mut ResumeTestClient,
    sink: &mut Vec<u8>,
    target_total: usize,
) -> bool {
    while sink.len() < target_total {
        match next_frame(client.transport()).await {
            ResumeFrame::Data { payload } => {
                client.recv_offset += payload.len() as u64;
                sink.extend_from_slice(&payload);
                client.send_ack().await;
            }
            ResumeFrame::Ack {
                cumulative_accepted_offset,
            } => {
                assert!(
                    cumulative_accepted_offset <= client.sent_offset,
                    "server ACK beyond sent offset"
                );
            }
            ResumeFrame::PromotePrep => return true,
            other => panic!("unexpected frame while reading framed echo: {other:?}"),
        }
    }
    false
}

/// After the framed echo completed without a prep, waits for the
/// prep frame itself (absorbing server ACKs). Panics on any DATA.
async fn read_until_promote_prep(client: &mut ResumeTestClient) {
    loop {
        match next_frame(client.transport()).await {
            ResumeFrame::PromotePrep => return,
            ResumeFrame::Ack { .. } => {}
            other => panic!("expected PromotePrep, got {other:?}"),
        }
    }
}

/// Reads framed echo (ACKing each DATA) until `sink` reaches
/// `target_total`; any promotion frame is a failure here.
async fn read_framed_exact(client: &mut ResumeTestClient, sink: &mut Vec<u8>, target_total: usize) {
    while sink.len() < target_total {
        match next_frame(client.transport()).await {
            ResumeFrame::Data { payload } => {
                client.recv_offset += payload.len() as u64;
                sink.extend_from_slice(&payload);
                client.send_ack().await;
            }
            ResumeFrame::Ack {
                cumulative_accepted_offset,
            } => {
                assert!(cumulative_accepted_offset <= client.sent_offset);
            }
            other => panic!("unexpected frame while reading framed echo: {other:?}"),
        }
    }
    assert_eq!(sink.len(), target_total);
}

/// Test 1 (Phase D): a plaintext bulk stream never promotes. It
/// stays framed inside the outer REALITY TLS even though the test
/// demand thresholds would latch immediately for a TLS flow.
#[tokio::test]
async fn plaintext_bulk_never_promotes() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_echo_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let total = 600_000usize;
        let stream = patterned_sequence(total);
        // OPEN payload overhead leaves 16_379 bytes for initial data.
        let mut client = ResumeTestClient::open(address, echo_port, &stream[..16_000]).await;
        let mut echoed = Vec::with_capacity(total);
        let prep = read_framed_until_prep(&mut client, &mut echoed, 16_000).await;
        assert!(!prep, "plaintext must never receive PromotePrep");
        assert_eq!(echoed, stream[..16_000]);

        let mut offset = 16_000;
        while offset < total {
            let end = (offset + 16_384).min(total);
            send_data_chunks(&mut client, &stream[offset..end]).await;
            let want = echoed.len() + (end - offset);
            let prep = read_framed_until_prep(&mut client, &mut echoed, want).await;
            assert!(!prep, "plaintext must never receive PromotePrep");
            offset = end;
        }
        assert_eq!(echoed, stream, "600_000 plaintext bytes framed byte-exact");
        assert_eq!(config.resume_session_count(), 1, "still framed/resumable");

        client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("plaintext promotion test timed out");
}

/// Test 2 (Phase D): an inner TLS 1.3 bulk stream exchanges
/// PromotePrep -> Ack -> PromoteCommit -> PromoteAck, switches to
/// the raw handoff, forwards post-promotion bytes byte-identically,
/// and frees the registry slot while the relay runs.
#[tokio::test]
async fn tls_bulk_promotes_to_raw_and_frees_slot() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_tls_echo_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let server_hello = tls_server_hello_record();
        let mut client =
            ResumeTestClient::open(address, echo_port, &tls_client_hello_record()).await;
        let mut handshake_echo = Vec::new();
        let prep =
            read_framed_until_prep(&mut client, &mut handshake_echo, server_hello.len()).await;
        assert!(!prep, "no promotion before bulk demand");
        assert_eq!(handshake_echo, server_hello);
        assert_eq!(config.resume_session_count(), 1);

        // Let the tiny throughput window elapse so the next bulk ACK
        // deterministically latches demand (production: 250 ms / 1 s).
        tokio::time::sleep(Duration::from_millis(70)).await;

        let bulk = tls_app_data_stream(4);
        send_data_chunks(&mut client, &bulk).await;
        let mut framed_echo = Vec::new();
        if !read_framed_until_prep(&mut client, &mut framed_echo, bulk.len()).await {
            read_until_promote_prep(&mut client).await;
        }
        assert_eq!(
            &bulk[..framed_echo.len()],
            framed_echo.as_slice(),
            "framed prefix is the bulk prefix"
        );

        // Drain handshake: ACK everything received, then wait for
        // the commit (absorbing server ACKs for client-to-server
        // DATA processed during the drain).
        client.send_ack().await;
        loop {
            match next_frame(client.transport()).await {
                ResumeFrame::PromoteCommit => break,
                ResumeFrame::Ack { .. } => {}
                ResumeFrame::Data { payload } => {
                    client.recv_offset += payload.len() as u64;
                    framed_echo.extend_from_slice(&payload);
                    client.send_ack().await;
                }
                other => panic!("expected PromoteCommit, got {other:?}"),
            }
        }

        // Commit handshake: ACK inside the outer TLS, flush, then
        // switch this side to raw exactly like the server does.
        write_client_frame(client.transport(), &ResumeFrame::PromoteAck).await;
        timeout(IO_TIMEOUT, client.transport().flush())
            .await
            .expect("promote ack flush timed out")
            .expect("promote ack flush");
        let mut tls = client.tls.take().expect("outer transport present");
        tls.switch_read_to_raw();
        tls.switch_write_to_raw();
        let leftover = tls.take_plaintext().expect("plaintext drain at handoff");
        assert!(leftover.is_empty(), "no stranded framed plaintext");
        client.tls = Some(tls);

        // The rest of the bulk echo arrives raw, byte-identical.
        let remaining = bulk.len() - framed_echo.len();
        let mut raw_echo = vec![0u8; remaining];
        timeout(IO_TIMEOUT, client.transport().read_exact(&mut raw_echo))
            .await
            .expect("raw bulk echo read timed out")
            .expect("raw bulk echo read");
        framed_echo.extend_from_slice(&raw_echo);
        assert_eq!(
            framed_echo, bulk,
            "echo byte-exact across the promotion boundary"
        );

        // Post-promotion bytes flow over the raw handoff.
        let post = tls_app_data_stream(1);
        timeout(IO_TIMEOUT, client.transport().write_all(&post))
            .await
            .expect("post-promotion write timed out")
            .expect("post-promotion write");
        let mut post_echo = vec![0u8; post.len()];
        timeout(IO_TIMEOUT, client.transport().read_exact(&mut post_echo))
            .await
            .expect("post-promotion echo timed out")
            .expect("post-promotion echo");
        assert_eq!(post_echo, post);

        // The registry slot is freed while the promoted relay lives.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if config.resume_session_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "promoted session still holds its registry slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        timeout(IO_TIMEOUT, client.transport().shutdown())
            .await
            .ok();
        client.abandon();
    })
    .await
    .expect("tls promotion test timed out");
}

/// Test 2b (Phase D): an upload-only bulk flow promotes. The
/// sink target never echoes, so after the ServerHello (about
/// 88 B, ACKed but far below the test threshold) there are no
/// further S->C bytes and the S->C ring never saturates; only
/// delivered C->S bytes can latch demand. Before the fix this
/// flow stayed framed forever (no PromotePrep within timeout).
#[tokio::test]
async fn upload_only_bulk_promotes_to_raw() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (sink_port, sink_received) = spawn_tls_sink_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let client_hello = tls_client_hello_record();
        let mut client = ResumeTestClient::open(address, sink_port, &client_hello).await;
        let server_hello = tls_server_hello_record();
        let mut handshake_echo = Vec::new();
        let prep =
            read_framed_until_prep(&mut client, &mut handshake_echo, server_hello.len()).await;
        assert!(!prep, "no promotion before bulk demand");
        assert_eq!(handshake_echo, server_hello);

        // Let the tiny throughput window elapse so the first bulk
        // DATA frame deterministically latches demand from
        // delivered C->S bytes alone.
        tokio::time::sleep(Duration::from_millis(70)).await;
        let bulk = tls_app_data_stream(4);
        send_data_chunks(&mut client, &bulk).await;

        // Absorb server ACKs for delivered C->S DATA until the
        // prep arrives; the sink never sends DATA back.
        loop {
            match next_frame(client.transport()).await {
                ResumeFrame::Ack {
                    cumulative_accepted_offset,
                } => {
                    assert!(
                        cumulative_accepted_offset <= client.sent_offset,
                        "server ACK beyond sent offset"
                    );
                }
                ResumeFrame::PromotePrep => break,
                other => panic!("unexpected frame during upload-only bulk: {other:?}"),
            }
        }

        // Drain handshake: ACK everything received, then wait for
        // the commit (absorbing server ACKs).
        client.send_ack().await;
        loop {
            match next_frame(client.transport()).await {
                ResumeFrame::PromoteCommit => break,
                ResumeFrame::Ack { .. } => {}
                other => panic!("expected PromoteCommit, got {other:?}"),
            }
        }

        // Commit handshake: ACK inside the outer TLS, flush, then
        // switch this side to raw exactly like the server does.
        write_client_frame(client.transport(), &ResumeFrame::PromoteAck).await;
        timeout(IO_TIMEOUT, client.transport().flush())
            .await
            .expect("promote ack flush timed out")
            .expect("promote ack flush");
        let mut tls = client.tls.take().expect("outer transport present");
        tls.switch_read_to_raw();
        tls.switch_write_to_raw();
        let leftover = tls.take_plaintext().expect("plaintext drain at handoff");
        assert!(leftover.is_empty(), "no stranded framed plaintext");
        client.tls = Some(tls);

        // Post-promotion raw bytes reach the sink byte-count exact:
        // ClientHello + framed bulk + raw post record.
        let post = tls_app_data_stream(1);
        timeout(IO_TIMEOUT, client.transport().write_all(&post))
            .await
            .expect("post-promotion write timed out")
            .expect("post-promotion write");
        let expected = (client_hello.len() + bulk.len() + post.len()) as u64;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sink_received.load(Ordering::SeqCst) >= expected {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "sink received {} of {expected} bytes",
                sink_received.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sink_received.load(Ordering::SeqCst), expected);

        // The registry slot is freed while the promoted relay lives.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if config.resume_session_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "promoted session still holds its registry slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        timeout(IO_TIMEOUT, client.transport().shutdown())
            .await
            .ok();
        client.abandon();
    })
    .await
    .expect("upload-only promotion test timed out");
}

/// Test 2c (Phase D): an upload-only trickle below the demand
/// threshold never promotes. Each 261 B record arrives well
/// under the per-window delivered-bytes threshold, so no
/// PromotePrep may appear within the bounded wait, the sink
/// receives the trickle byte-exact, and the session keeps its
/// registry slot (still framed and resumable).
#[tokio::test]
async fn upload_trickle_stays_framed() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (sink_port, sink_received) = spawn_tls_sink_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let client_hello = tls_client_hello_record();
        let mut client = ResumeTestClient::open(address, sink_port, &client_hello).await;
        let server_hello = tls_server_hello_record();
        let mut handshake_echo = Vec::new();
        let prep =
            read_framed_until_prep(&mut client, &mut handshake_echo, server_hello.len()).await;
        assert!(!prep, "no promotion before any trickle");
        assert_eq!(handshake_echo, server_hello);

        // Let the tiny throughput window elapse, then send three
        // small complete records slowly enough that no window
        // reaches the delivered-bytes threshold.
        tokio::time::sleep(Duration::from_millis(70)).await;
        let mut trickle = Vec::new();
        for _ in 0..3 {
            let record = tls_record(0x17, &vec![0xabu8; 256]);
            write_client_frame(
                client.transport(),
                &ResumeFrame::Data {
                    payload: record.clone(),
                },
            )
            .await;
            client.sent_offset += record.len() as u64;
            trickle.extend_from_slice(&record);
            match next_frame(client.transport()).await {
                ResumeFrame::Ack {
                    cumulative_accepted_offset,
                } => assert_eq!(
                    cumulative_accepted_offset, client.sent_offset,
                    "server ACKs the trickle byte-exact"
                ),
                other => panic!("unexpected frame during trickle: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Bounded wait: any frame here (above all a PromotePrep)
        // fails the test. Silence means the flow stayed framed.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        while tokio::time::Instant::now() < deadline {
            match timeout(Duration::from_millis(50), read_frame(client.transport())).await {
                Err(_) => {}
                Ok(Ok(Some(frame))) => panic!("trickle must not promote, got {frame:?}"),
                Ok(Ok(None)) => panic!("stream closed during trickle wait"),
                Ok(Err(err)) => panic!("frame read failed during trickle wait: {err:?}"),
            }
        }

        // The sink received ClientHello plus the trickle exactly,
        // and the session still holds its registry slot.
        let expected = (client_hello.len() + trickle.len()) as u64;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sink_received.load(Ordering::SeqCst) >= expected {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "sink received {} of {expected} bytes",
                sink_received.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sink_received.load(Ordering::SeqCst), expected);
        assert_eq!(
            config.resume_session_count(),
            1,
            "trickle session still holds its registry slot"
        );

        timeout(IO_TIMEOUT, client.transport().shutdown())
            .await
            .ok();
        client.abandon();
    })
    .await
    .expect("upload trickle test timed out");
}

/// Test 3 (Phase D): dropping the outer transport during the
/// PromotePrep drain aborts promotion cleanly; the session stays
/// resumable and a ResumeReq recovers every byte.
#[tokio::test]
async fn drop_during_promote_drain_aborts_and_resumes() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _) = spawn_tls_echo_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let server_hello = tls_server_hello_record();
        let mut client =
            ResumeTestClient::open(address, echo_port, &tls_client_hello_record()).await;
        let mut handshake_echo = Vec::new();
        assert!(
            !read_framed_until_prep(&mut client, &mut handshake_echo, server_hello.len()).await
        );
        assert_eq!(handshake_echo, server_hello);

        tokio::time::sleep(Duration::from_millis(70)).await;
        let bulk = tls_app_data_stream(4);
        send_data_chunks(&mut client, &bulk).await;
        let mut framed_echo = Vec::new();
        if !read_framed_until_prep(&mut client, &mut framed_echo, bulk.len()).await {
            read_until_promote_prep(&mut client).await;
        }
        assert_eq!(&bulk[..framed_echo.len()], framed_echo.as_slice());

        // Drop the outer transport mid-drain: no drain ACK, no commit.
        client.abandon();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            config.resume_session_count(),
            1,
            "aborted promotion keeps the resumable slot"
        );

        // Resume: replay plus the still-buffered target echo must
        // deliver the rest of the bulk with zero lost bytes.
        client.resume(address, echo_port).await;
        read_framed_exact(&mut client, &mut framed_echo, bulk.len()).await;
        assert_eq!(framed_echo, bulk, "all bulk bytes recovered after resume");

        // The resumed session is fully framed and functional again.
        let later = tls_app_data_stream(1);
        send_data_chunks(&mut client, &later).await;
        let mut later_echo = Vec::new();
        read_framed_exact(&mut client, &mut later_echo, later.len()).await;
        assert_eq!(later_echo, later);
        client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("drop-during-drain promotion test timed out");
}

/// Test 4 (Phase D): true end-to-end promotion through the real
/// client `ResumableTcpStream` against the real `TlsServer` resume
/// lane. An inner TLS 1.3 ServerHello plus >40 KiB of bulk (more
/// than the 32 KiB replay window, sent one record at a time so
/// both rings drain between records) promotes the session to the
/// raw handoff; the promote hook fires, the registry slot frees,
/// >20 KiB of post-promotion traffic echoes byte-exact, and a
/// client shutdown yields a clean EOF in both directions with no
/// session left registered.
#[tokio::test]
async fn resumable_stream_promotes_to_raw_end_to_end() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, target_closed) = spawn_tls_echo_target().await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let on_promoted = Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        });
        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_port,
        };
        let pool = RealityPool::new(2, Duration::from_secs(30));
        let (mut stream, _pooled) = timeout(
            Duration::from_secs(10),
            connect_tcp_resumable_or_vision_with_promote_hook(
                &client_config(address),
                destination,
                &pool,
                &tls_client_hello_record(),
                None,
                Some(on_promoted),
            ),
        )
        .await
        .expect("resumable connect timed out")
        .expect("resumable connect");
        assert!(
            stream.is_resumable(),
            "expected the beam-resume-v1 lane, got a Vision fallback"
        );
        assert_eq!(config.resume_session_count(), 1, "session registered");

        // Inner TLS 1.3 ServerHello first (the S->C detector latch),
        // before any bulk byte can be swallowed by the target's
        // first read.
        let server_hello = tls_server_hello_record();
        let mut hello_echo = vec![0u8; server_hello.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut hello_echo))
            .await
            .expect("server hello read timed out")
            .expect("server hello read");
        assert_eq!(hello_echo, server_hello);

        // All bulk bytes enter the client driver at once (more
        // than the 32 KiB window): the driver frames what fits and
        // holds the rest in pending, so no application write races
        // the promotion handshake. The echo is read back across
        // the framed-to-raw boundary.
        let bulk = tls_app_data_stream(3);
        assert!(bulk.len() > 40 * 1024, "bulk must exceed 40 KiB");
        assert!(
            bulk.len() > DEFAULT_WINDOW_BYTES,
            "bulk must exceed the 32 KiB window"
        );
        timeout(IO_TIMEOUT, stream.write_all(&bulk))
            .await
            .expect("bulk write timed out")
            .expect("bulk write");
        let mut echoed = vec![0u8; bulk.len()];
        timeout(Duration::from_secs(15), stream.read_exact(&mut echoed))
            .await
            .expect("bulk echo read timed out")
            .expect("bulk echo read");
        assert_eq!(echoed, bulk, "bulk echo byte-exact across promotion");

        // Promotion latches on ACKed throughput; give the in-flight
        // handshake a bounded window to land (no new writes race it).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !promoted.load(Ordering::SeqCst) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "promotion never fired"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // The registry slot frees as soon as promotion lands, while
        // the promoted relay still carries this stream.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if config.resume_session_count() == 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "promoted session still holds its registry slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // >20 KiB of post-promotion traffic over the raw handoff.
        let post = tls_app_data_stream(2);
        assert!(
            post.len() > 20 * 1024,
            "post-promotion data must exceed 20 KiB"
        );
        timeout(IO_TIMEOUT, stream.write_all(&post))
            .await
            .expect("post-promotion write timed out")
            .expect("post-promotion write");
        let mut post_echo = vec![0u8; post.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut post_echo))
            .await
            .expect("post-promotion echo timed out")
            .expect("post-promotion echo");
        assert_eq!(post_echo, post, "raw echo byte-exact");

        // Clean EOF both directions: shutdown half-closes, the
        // target sees EOF and closes, and the app read returns 0.
        timeout(IO_TIMEOUT, stream.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown");
        let mut extra = [0u8; 1];
        let read = timeout(IO_TIMEOUT, stream.read(&mut extra))
            .await
            .expect("post-shutdown read timed out")
            .expect("post-shutdown read");
        assert_eq!(read, 0, "clean EOF after shutdown");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let freed = config.resume_session_count() == 0;
            let closed = target_closed.load(Ordering::SeqCst);
            if freed && closed {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "session did not close (count={}, target_closed={closed})",
                config.resume_session_count()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(config.resume_session_count(), 0);
    })
    .await
    .expect("resumable promotion e2e test timed out");
}

#[tokio::test]
async fn resumable_dial_reuses_warm_pool_and_recovers_from_dead_pooled_stream() {
    use beam_core::client::dial_reality_tls;
    use std::sync::atomic::AtomicUsize;

    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let (echo_port, _target_closed) = spawn_echo_target().await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind beam server");
        let address = listener.local_addr().expect("beam addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accept_counter = Arc::clone(&accepts);
        let server_cfg = Arc::clone(&config);
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                accept_counter.fetch_add(1, Ordering::SeqCst);
                let cfg = Arc::clone(&server_cfg);
                tokio::spawn(async move {
                    let _ = handle_connection(sock, cfg).await;
                });
            }
        });

        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_port,
        };
        let cfg = client_config(address);

        // 1. Warm pooled stream is reused directly for beam-resume-v1.
        let pool = RealityPool::new(2, Duration::from_secs(30));
        let guard = pool.try_claim_warm().expect("claim warm slot");
        let warm_tls = dial_reality_tls(&cfg).await.expect("warm REALITY dial");
        guard.finish(warm_tls);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        let payload_a = patterned_sequence(2_048);
        let (mut stream_a, pooled_a) =
            connect_tcp_resumable_or_vision(&cfg, destination.clone(), &pool, &payload_a, None)
                .await
                .expect("pooled resumable connect");
        assert!(stream_a.is_resumable(), "must stay on resumable lane");
        assert!(pooled_a, "must report pooled stream reuse");
        assert_eq!(pool.warm_consumed(), 1);
        assert_eq!(pool.warm_open_failed(), 0);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "reusing warm stream must not open a second TCP connection"
        );
        let mut echo_a = vec![0u8; payload_a.len()];
        stream_a.read_exact(&mut echo_a).await.expect("echo a");
        assert_eq!(echo_a, payload_a);
        drop(stream_a);

        // 2. A dead/closed warm pooled stream falls through to a fresh dial
        // without poisoning the resume capability cache.
        let dead_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dead server");
        let dead_addr = dead_listener.local_addr().expect("dead addr");
        let dead_cfg = server_config(cover_port, 4, Duration::from_secs(30));
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            if let Ok((sock, _)) = dead_listener.accept().await {
                let conn = tokio::spawn(async move {
                    let _ = handle_connection(sock, dead_cfg).await;
                });
                let _ = close_rx.await;
                conn.abort();
            }
        });
        let dead_client_cfg = client_config(dead_addr);
        let guard2 = pool.try_claim_warm().expect("claim second warm slot");
        let stale_tls = dial_reality_tls(&dead_client_cfg)
            .await
            .expect("dial stale server");
        let _ = close_tx.send(());
        tokio::time::sleep(Duration::from_millis(50)).await;
        guard2.finish(stale_tls);

        let payload_b = patterned_sequence(1_024);
        let (mut stream_b, pooled_b) =
            connect_tcp_resumable_or_vision(&cfg, destination, &pool, &payload_b, None)
                .await
                .expect("fresh fallback after stale pooled stream");
        assert!(
            stream_b.is_resumable(),
            "stale pooled stream must fall through to fresh resume dial, not Vision"
        );
        assert!(!pooled_b, "fresh retry must report pooled=false");
        assert_eq!(
            pool.warm_peer_gone() + pool.warm_open_failed(),
            1,
            "dead pooled stream must be counted once as peer_gone or open_failed"
        );
        assert_eq!(pool.warm_consumed(), 1);
        let mut echo_b = vec![0u8; payload_b.len()];
        stream_b.read_exact(&mut echo_b).await.expect("echo b");
        assert_eq!(echo_b, payload_b);
    })
    .await
    .expect("pooled resume integration test timed out");
}

/// Echo target that sends a banner after a delay, then echoes.
async fn spawn_delayed_banner_echo_target(delay: Duration, banner: Vec<u8>) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind banner target");
    let port = listener.local_addr().expect("banner addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let banner = banner.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                if sock.write_all(&banner).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if sock.write_all(&buf[..count]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn split_frame_survives_target_arm_winning_mid_frame() {
    // Regression: the server resume loop polls the client frame in a
    // select! arm against target reads. A frame split across TLS
    // records must keep its partial bytes when the target arm wins;
    // a composed read_frame future loses them on drop and desyncs.
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let banner = b"banner-before-echo".to_vec();
        let target_port =
            spawn_delayed_banner_echo_target(Duration::from_millis(300), banner.clone()).await;
        let config = server_config(cover_port, 4, Duration::from_secs(30));
        let address = spawn_server(Arc::clone(&config)).await;

        let mut client = ResumeTestClient::open(address, target_port, &[]).await;
        let payload = b"split-frame-survives-the-target-arm".to_vec();
        let wire = encode_frame_to_vec(&ResumeFrame::Data {
            payload: payload.clone(),
        })
        .expect("encode data frame");
        assert!(wire.len() > 16);
        // First part of the frame only: the server consumes it and
        // pends mid-payload inside its frame arm.
        timeout(IO_TIMEOUT, client.transport().write_all(&wire[..10]))
            .await
            .expect("partial write timed out")
            .expect("partial write");
        client.transport().flush().await.expect("flush partial");
        // The delayed banner makes the target arm win a select round
        // while the frame is incomplete; the server forwards it.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let mut got_banner = Vec::new();
        while got_banner.len() < banner.len() {
            match next_frame(client.transport()).await {
                ResumeFrame::Data { payload: p } => {
                    client.recv_offset += p.len() as u64;
                    got_banner.extend_from_slice(&p);
                }
                ResumeFrame::Ack { .. } => {}
                other => panic!("unexpected frame before banner: {other:?}"),
            }
        }
        assert_eq!(got_banner, banner);
        // Remainder of the frame: echoed whole only if the partial
        // bytes survived the target arm winning.
        timeout(IO_TIMEOUT, client.transport().write_all(&wire[10..]))
            .await
            .expect("rest write timed out")
            .expect("rest write");
        client.transport().flush().await.expect("flush rest");
        client.sent_offset += payload.len() as u64;
        let echo = client.read_echo(payload.len()).await;
        assert_eq!(echo, payload);
        client.send_ack().await;
        client.send_fin_and_expect_server_fin().await;
        assert_eq!(config.resume_session_count(), 0, "slot freed after FIN");
    })
    .await
    .expect("split-frame resume test timed out");
}

/// Regression: a continuous upload-only TLS 1.3 flow through the real
/// `ResumableTcpStream` driver must still land on a C->S TLS record
/// boundary and promote to raw forwarding. Real TLS 1.3 ApplicationData
/// records are 16,406 B (larger than `MAX_PAYLOAD_LEN = 16,384`), so
/// unaligned 16 KiB `DATA` frames straddle every record for up to
/// ~128 MiB and leave `c2s_boundary.at_boundary()` permanently false
/// until the upload stops.
/// Capturing variant of [`spawn_tls_sink_target`] that stores every
/// received byte (up to `max_bytes`) so tests can assert byte-for-byte
/// equality and order across the framed-to-raw transition.
async fn spawn_capturing_tls_sink_target(
    max_bytes: usize,
) -> (u16, Arc<tokio::sync::Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind capturing tls sink target");
    let port = listener.local_addr().expect("capturing sink addr").port();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let store = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(count) => {
                        let mut guard = store.lock().await;
                        let room = max_bytes.saturating_sub(guard.len());
                        guard.extend_from_slice(&buf[..count.min(room)]);
                    }
                }
                if sock.write_all(&tls_server_hello_record()).await.is_err() {
                    return;
                }
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(count) => {
                            let mut guard = store.lock().await;
                            let room = max_bytes.saturating_sub(guard.len());
                            guard.extend_from_slice(&buf[..count.min(room)]);
                        }
                        Err(_) => break,
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, captured)
}

#[tokio::test]
async fn continuous_upload_only_tls_promotes_via_resumable_stream() {
    timeout(Duration::from_secs(30), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();
        let client_hello = tls_client_hello_record();
        let mut upload = tls_app_data_stream(24);
        let tail = tls_app_data_stream(1);
        assert_eq!(tail.len(), 16_406);
        upload.extend_from_slice(&tail[..100]);
        // >256 KiB post-promotion chunk sent *after* `promoted` flips true
        // so `run_raw()`'s `wake_writer()` path is always exercised.
        let post_promote_upload = tls_app_data_stream(17);
        assert!(post_promote_upload.len() > 256 * 1024);

        let mut expected =
            Vec::with_capacity(client_hello.len() + upload.len() + post_promote_upload.len());
        expected.extend_from_slice(&client_hello);
        expected.extend_from_slice(&upload);
        expected.extend_from_slice(&post_promote_upload);

        let (sink_port, sink_captured) = spawn_capturing_tls_sink_target(expected.len() + 1).await;
        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let promoted = Arc::new(AtomicBool::new(false));
        let hook_flag = Arc::clone(&promoted);
        let on_promoted = Arc::new(move || {
            hook_flag.store(true, Ordering::SeqCst);
        });
        let destination = NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: sink_port,
        };
        let pool = RealityPool::new(2, Duration::from_secs(30));
        let (mut stream, _pooled) = timeout(
            Duration::from_secs(10),
            connect_tcp_resumable_or_vision_with_promote_hook(
                &client_config(address),
                destination,
                &pool,
                &client_hello,
                None,
                Some(on_promoted),
            ),
        )
        .await
        .expect("resumable connect timed out")
        .expect("resumable connect");
        assert!(
            stream.is_resumable(),
            "expected the beam-resume-v1 lane, got a Vision fallback"
        );

        let server_hello = tls_server_hello_record();
        let mut hello_echo = vec![0u8; server_hello.len()];
        timeout(IO_TIMEOUT, stream.read_exact(&mut hello_echo))
            .await
            .expect("server hello read timed out")
            .expect("server hello read");
        assert_eq!(hello_echo, server_hello);

        // Let the test demand window elapse so sustained upload bytes
        // latch `demand.met` immediately.
        tokio::time::sleep(Duration::from_millis(70)).await;

        // Continuously upload 24 real 16,406 B TLS 1.3 records (~394 KiB)
        // plus a 100 B prefix of record 25 as one unpaused stream so
        // `c2s_boundary.at_boundary()` is false both during the 16 KiB
        // slices AND after the stream pauses. Without client-side record
        // boundary alignment, promotion can never fire here.
        timeout(IO_TIMEOUT, stream.write_all(&upload))
            .await
            .expect("upload write timed out")
            .expect("upload write");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !promoted.load(Ordering::SeqCst) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "continuous TLS 1.3 upload through ResumableTcpStream never promoted"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Write >256 KiB *after* promotion to deterministically exercise
        // raw upload forwarding and `wake_writer()` in `run_raw()`.
        timeout(IO_TIMEOUT, stream.write_all(&post_promote_upload))
            .await
            .expect("post-promote upload write timed out")
            .expect("post-promote upload write");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while config.resume_session_count() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "promoted upload session still holds its registry slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        timeout(IO_TIMEOUT, stream.shutdown())
            .await
            .expect("upload shutdown timed out")
            .expect("upload shutdown");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let len = sink_captured.lock().await.len();
            if len >= expected.len() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "sink received {len} of {} bytes",
                expected.len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let actual = sink_captured.lock().await;
        assert_eq!(
            actual.len(),
            expected.len(),
            "byte count mismatch across framed-to-raw transition"
        );
        assert_eq!(
            *actual, expected,
            "byte-for-byte mismatch across framed-to-raw transition"
        );
    })
    .await
    .expect("continuous upload promotion test timed out");
}

#[tokio::test]
async fn fin_in_promotion_phase2_forwards_half_close_and_delivers_post_eof_reply() {
    // Regression: a `ResumeFrame::Fin` arriving in `attempt_promotion()`
    // Phase 2 (after `PROMOTE_COMMIT` and before `PROMOTE_ACK`) must
    // half-close `target_write` and still complete promotion cleanly so
    // the target's post-EOF reply arrives intact instead of returning Fatal.
    timeout(Duration::from_secs(20), async {
        let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind cover");
        let cover_port = cover.local_addr().expect("cover addr").port();

        let post_eof_reply = b"post-eof-reply-ok".to_vec();
        let reply_for_task = post_eof_reply.clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind post-eof target");
        let target_port = listener.local_addr().expect("target addr").port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16 * 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if sock.write_all(&tls_server_hello_record()).await.is_err() {
                    return;
                }
                // Wait for client half-close (EOF) before sending reply.
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => return,
                    }
                }
                let _ = sock.write_all(&reply_for_task).await;
                let _ = sock.shutdown().await;
            }
        });

        let config = server_config_with_promotion(
            cover_port,
            4,
            Duration::from_secs(30),
            test_promotion_thresholds(),
        );
        let address = spawn_server(Arc::clone(&config)).await;

        let client_hello = tls_client_hello_record();
        let mut client = ResumeTestClient::open(address, target_port, &client_hello).await;
        let server_hello = tls_server_hello_record();
        let got_sh = client.read_echo(server_hello.len()).await;
        assert_eq!(got_sh, server_hello);
        client.send_ack().await;

        // Satisfy the demand window and trigger PROMOTE_PREP -> PROMOTE_COMMIT.
        tokio::time::sleep(Duration::from_millis(70)).await;
        let bulk = tls_app_data_stream(4);
        send_data_chunks(&mut client, &bulk).await;

        let mut saw_commit = false;
        while !saw_commit {
            match next_frame(client.transport()).await {
                ResumeFrame::Ack { .. } => {}
                ResumeFrame::PromotePrep => {}
                ResumeFrame::PromoteCommit => saw_commit = true,
                other => panic!("unexpected frame waiting for PromoteCommit: {other:?}"),
            }
        }

        // Send FIN *during Phase 2* (after PromoteCommit, before PromoteAck).
        let final_offset = client.sent_offset;
        write_client_frame(client.transport(), &ResumeFrame::Fin { final_offset }).await;
        write_client_frame(client.transport(), &ResumeFrame::PromoteAck).await;
        client.transport().flush().await.expect("flush promote ack");
        client.transport().switch_read_to_raw();
        client.transport().switch_write_to_raw();

        let mut got_reply = vec![0u8; post_eof_reply.len()];
        timeout(IO_TIMEOUT, client.transport().read_exact(&mut got_reply))
            .await
            .expect("post-EOF reply read timed out")
            .expect("post-EOF reply read");
        assert_eq!(got_reply, post_eof_reply);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while config.resume_session_count() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "session slot not freed after Phase-2 FIN promotion"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("phase-2 FIN promotion test timed out");
}
