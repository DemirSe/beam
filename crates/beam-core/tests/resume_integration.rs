//! Loopback integration tests for the server-side `beam-resume-v1` lane.
//!
//! A raw REALITY client is built on `beam_core::client::dial_reality_tls`
//! so the test controls the VLESS addons and the resume frames directly.
//! The target is a plain TCP echo server on loopback.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use beam_core::address::{Address, NetLocation};
use beam_core::client::{
    BeamClientConfig, RealityPool, connect_tcp_resumable_or_vision, dial_reality_tls, dial_tcp,
};
use beam_core::reality::RealityClientConfig;
use beam_core::resume::{
    DEFAULT_WINDOW_BYTES, ResumeConfig, ResumeFrame, ResumeRegistry, read_frame, write_frame,
};
use beam_core::tls::server::{TlsServerConfig, handle_connection};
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
        .with_resume_registry(Arc::new(ResumeRegistry::new(resume_config))),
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
