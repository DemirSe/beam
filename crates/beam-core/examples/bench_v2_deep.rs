//! Deep release-mode loopback benchmark comparing Beam v1 vs Beam v2 across
//! workloads not covered by `bench_v2_vs_v1`:
//!   1. Single-flow TCP upload (32 MiB client -> server)
//!   2. Small RPC/HTTP-like request-response latency (200 x 1 KiB)
//!   3. 16-flow concurrent TCP download (16 x 2 MiB = 32 MiB)
//!   4. Parallel handshake burst (20 concurrent handshakes)
//!   5. Mixed load / bufferbloat on one Control connection (v2): Ping + UDP
//!      echo latency measured while a 16 MiB TCP download saturates the link.
//!
//! Run each mode in its own process so `VmHWM` is clean:
//!   cargo run --release -p beam-core --example bench_v2_deep -- --mode v1
//!   cargo run --release -p beam-core --example bench_v2_deep -- --mode v2

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::address::{Address, NetLocation};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::client::{BeamClientConfig, dial_tcp};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::reality::RealityClientConfig;
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::tls::server::{TlsServerConfig, handle_connection as handle_v1};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};
use beam_core::v2::MAX_FRAME_PAYLOAD;
use beam_core::v2::auth::{IdentityStore, UserIdentity};
use beam_core::v2::client::{V2ClientConfig, V2Session};
use beam_core::v2::frame::{ChannelKind, CloseCode, Frame, TargetAddr};
use beam_core::v2::server::{V2ServerConfig, handle_connection as handle_v2};
use beam_core::v2::tls::{
    build_client_config_pinned_sha256, build_server_config, cert_fingerprint_sha256,
    generate_self_signed,
};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zeroize::Zeroizing;

const COVER_SNI: &str = "whatsapp.net";
#[cfg(any(target_os = "linux", target_os = "android"))]
const SERVER_SECRET: [u8; 32] = [0x55; 32];
#[cfg(any(target_os = "linux", target_os = "android"))]
const USER_ID: [u8; 16] = [0xbb; 16];
#[cfg(any(target_os = "linux", target_os = "android"))]
const SHORT_ID_HEX: &str = "0123456789abcdef";

const UPLOAD_BYTES: usize = 32 * 1024 * 1024;
const RPC_PROBES: usize = 200;
const RPC_BYTES: usize = 1024;
const FLOWS_16: usize = 16;
const FLOW_16_BYTES: usize = 2 * 1024 * 1024;
const BURST_HANDSHAKES: usize = 20;
const MIXED_TCP_BYTES: usize = 16 * 1024 * 1024;
const MIXED_UDP_PROBES: usize = 100;

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn percentile_ms(samples: &mut [Duration], pct: f64) -> f64 {
    samples.sort();
    let idx = ((samples.len().saturating_sub(1) as f64) * pct).round() as usize;
    samples[idx].as_secs_f64() * 1000.0
}

fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64()
}

fn mbps(bytes: usize, elapsed: Duration) -> f64 {
    (bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0
}

async fn spawn_tcp_sink(expected_bytes: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind sink");
    let addr = listener.local_addr().expect("sink addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0usize;
            while got < expected_bytes {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = sock.write_all(b"OK").await;
        }
    });
    addr
}

async fn spawn_tcp_sender(total_bytes: usize, accept_count: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind sender");
    let addr = listener.local_addr().expect("sender addr");
    tokio::spawn(async move {
        for _ in 0..accept_count {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let chunk = vec![0xcd_u8; 64 * 1024];
                let mut remaining = total_bytes;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if sock.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_tcp_echo(accept_count: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        for _ in 0..accept_count {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let mut buf = vec![0u8; 4096];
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
    addr
}

async fn spawn_udp_echo(count: usize) -> SocketAddr {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp echo");
    let addr = sock.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        for _ in 0..count {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn v1_client_config(beam_addr: SocketAddr) -> BeamClientConfig {
    let priv_key = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &SERVER_SECRET,
    )
    .expect("x25519 key");
    let pub_key: [u8; 32] = priv_key
        .compute_public_key()
        .expect("x25519 pub")
        .as_ref()
        .try_into()
        .expect("32 bytes");
    let reality = RealityClientConfig::new(pub_key, SHORT_ID_HEX, COVER_SNI).expect("reality cfg");
    BeamClientConfig::new(beam_addr, reality, USER_ID)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn bench_v1() {
    let cover = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind cover");
    let cover_port = cover.local_addr().expect("cover addr").port();
    let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind v1 server");
    let beam_addr = server_listener.local_addr().expect("v1 addr");
    let srv_cfg = Arc::new(
        TlsServerConfig::new(
            SERVER_SECRET,
            vec![SHORT_ID_HEX.to_owned()],
            vec![COVER_SNI.to_owned()],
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
        .expect("v1 server cfg")
        .with_allow_private_egress(true),
    );
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = server_listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let cfg = Arc::clone(&srv_cfg);
            tokio::spawn(async move {
                let _ = handle_v1(sock, cfg).await;
            });
        }
    });
    let client_cfg = v1_client_config(beam_addr);

    // 1. Upload 32 MiB (client -> server).
    let sink = spawn_tcp_sink(UPLOAD_BYTES).await;
    let t0 = Instant::now();
    let mut stream = dial_tcp(
        &client_cfg,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: sink.port(),
        },
    )
    .await
    .expect("v1 upload dial");
    let chunk = vec![0x42_u8; MAX_FRAME_PAYLOAD];
    let mut sent = 0usize;
    while sent < UPLOAD_BYTES {
        let n = chunk.len().min(UPLOAD_BYTES - sent);
        stream
            .write_all(&chunk[..n])
            .await
            .expect("v1 upload write");
        sent += n;
    }
    let mut ack = [0u8; 2];
    stream.read_exact(&mut ack).await.expect("v1 upload ack");
    assert_eq!(&ack, b"OK");
    let upload_elapsed = t0.elapsed();
    drop(stream);

    // 2. Small RPC/HTTP-like latency (200 x 1 KiB).
    let echo = spawn_tcp_echo(1).await;
    let mut rpc = dial_tcp(
        &client_cfg,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo.port(),
        },
    )
    .await
    .expect("v1 rpc dial");
    let req = vec![0x7a_u8; RPC_BYTES];
    let mut resp = vec![0u8; RPC_BYTES];
    let mut rpc_samples = Vec::with_capacity(RPC_PROBES);
    for _ in 0..RPC_PROBES {
        let t0 = Instant::now();
        rpc.write_all(&req).await.expect("v1 rpc write");
        rpc.read_exact(&mut resp).await.expect("v1 rpc read");
        rpc_samples.push(t0.elapsed());
    }
    drop(rpc);

    // 3. 16-flow concurrent download (16 x 2 MiB = 32 MiB).
    let multi16 = spawn_tcp_sender(FLOW_16_BYTES, FLOWS_16).await;
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(FLOWS_16);
    for _ in 0..FLOWS_16 {
        let cfg = client_cfg.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = dial_tcp(
                &cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: multi16.port(),
                },
            )
            .await
            .expect("v1 16f dial");
            let mut got = 0usize;
            let mut b = vec![0u8; 32 * 1024];
            while got < FLOW_16_BYTES {
                let n = s.read(&mut b).await.expect("v1 16f read");
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        }));
    }
    let mut got16 = 0usize;
    for t in tasks {
        got16 += t.await.expect("join 16f");
    }
    let multi16_elapsed = t0.elapsed();
    assert_eq!(got16, FLOWS_16 * FLOW_16_BYTES);

    // 4. Parallel handshake burst (20 concurrent handshakes).
    let burst_target = spawn_tcp_sender(0, BURST_HANDSHAKES).await;
    let t0 = Instant::now();
    let mut htasks = Vec::with_capacity(BURST_HANDSHAKES);
    for _ in 0..BURST_HANDSHAKES {
        let cfg = client_cfg.clone();
        htasks.push(tokio::spawn(async move {
            let s = dial_tcp(
                &cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: burst_target.port(),
                },
            )
            .await
            .expect("v1 burst dial");
            drop(s);
        }));
    }
    for t in htasks {
        t.await.expect("join burst");
    }
    let burst_elapsed = t0.elapsed();

    accept_task.abort();

    println!("=== Beam v1 Deep Bench ===");
    println!(
        "Upload single (32 MiB): {:.3} s -> {:.1} MiB/s ({:.0} Mbps)",
        upload_elapsed.as_secs_f64(),
        mib_per_sec(UPLOAD_BYTES, upload_elapsed),
        mbps(UPLOAD_BYTES, upload_elapsed)
    );
    println!(
        "RPC 1 KiB (200x): p50={:.2} ms  p95={:.2} ms  p99={:.2} ms",
        percentile_ms(&mut rpc_samples, 0.50),
        percentile_ms(&mut rpc_samples, 0.95),
        percentile_ms(&mut rpc_samples, 0.99),
    );
    println!(
        "TCP 16-flow (32 MiB): {:.3} s -> {:.1} MiB/s ({:.0} Mbps)",
        multi16_elapsed.as_secs_f64(),
        mib_per_sec(FLOWS_16 * FLOW_16_BYTES, multi16_elapsed),
        mbps(FLOWS_16 * FLOW_16_BYTES, multi16_elapsed)
    );
    println!(
        "Handshake burst ({BURST_HANDSHAKES}x parallel): {:.2} ms",
        burst_elapsed.as_secs_f64() * 1000.0
    );
    if let Some(hwm) = read_vm_hwm_kib() {
        println!(
            "Peak RSS (VmHWM): {:.1} MiB ({hwm} KiB)",
            hwm as f64 / 1024.0
        );
    }
}

fn v2_test_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x11u8.wrapping_add((i as u8).wrapping_mul(7));
    }
    key
}

async fn bench_v2() {
    let (cert, key) = generate_self_signed(COVER_SNI).expect("self signed");
    let pin = cert_fingerprint_sha256(&cert);
    let srv_tls = build_server_config(cert, key).expect("v2 server tls");
    let cli_tls = build_client_config_pinned_sha256(pin).expect("v2 client tls");

    let identities = Arc::new(
        IdentityStore::from_identities(vec![UserIdentity {
            name: "bench".to_owned(),
            key: Zeroizing::new(v2_test_key()),
        }])
        .expect("identities"),
    );
    let srv_cfg =
        Arc::new(V2ServerConfig::new(srv_tls, identities).with_allow_private_egress(true));
    let server_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind v2 server");
    let beam_addr = server_listener.local_addr().expect("v2 addr");
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = server_listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            let cfg = Arc::clone(&srv_cfg);
            tokio::spawn(async move {
                let _ = handle_v2(sock, cfg).await;
            });
        }
    });
    let client_cfg = V2ClientConfig::new(cli_tls, COVER_SNI, Zeroizing::new(v2_test_key()));

    // 1. Upload 32 MiB (client -> server on Bulk channel).
    let sink = spawn_tcp_sink(UPLOAD_BYTES).await;
    let t0 = Instant::now();
    let mut s = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Bulk)
        .await
        .expect("v2 upload connect");
    s.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, sink.port()))
        .await
        .expect("v2 upload open");
    let payload = Bytes::from(vec![0x42_u8; MAX_FRAME_PAYLOAD]);
    let mut sent = 0usize;
    while sent < UPLOAD_BYTES {
        let n = payload.len().min(UPLOAD_BYTES - sent);
        let data = if n == payload.len() {
            payload.clone()
        } else {
            payload.slice(..n)
        };
        s.send(&Frame::StreamData { stream_id: 1, data })
            .await
            .expect("v2 upload write");
        sent += n;
    }
    let mut ack = Vec::new();
    while ack.len() < 2 {
        match s.recv().await.expect("v2 upload ack recv") {
            Some(Frame::StreamData { data, .. }) => ack.extend_from_slice(&data),
            other => panic!("unexpected upload ack: {other:?}"),
        }
    }
    assert_eq!(&ack[..2], b"OK");
    let upload_elapsed = t0.elapsed();
    let _ = s.shutdown().await;

    // 2. Small RPC/HTTP-like latency (200 x 1 KiB).
    let echo = spawn_tcp_echo(1).await;
    let mut rpc = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Control)
        .await
        .expect("v2 rpc connect");
    rpc.open_stream(2, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, echo.port()))
        .await
        .expect("v2 rpc open");
    let req = Bytes::from(vec![0x7a_u8; RPC_BYTES]);
    let mut rpc_samples = Vec::with_capacity(RPC_PROBES);
    for _ in 0..RPC_PROBES {
        let t0 = Instant::now();
        rpc.send(&Frame::StreamData {
            stream_id: 2,
            data: req.clone(),
        })
        .await
        .expect("v2 rpc send");
        let mut got = 0usize;
        while got < RPC_BYTES {
            match rpc.recv().await.expect("v2 rpc recv") {
                Some(Frame::StreamData { data, .. }) => got += data.len(),
                other => panic!("unexpected rpc frame: {other:?}"),
            }
        }
        rpc_samples.push(t0.elapsed());
    }
    let _ = rpc
        .send(&Frame::StreamClose {
            stream_id: 2,
            code: CloseCode::Normal,
        })
        .await;
    let _ = rpc.shutdown().await;

    // 3. 16-flow concurrent download (16 x 2 MiB = 32 MiB).
    let multi16 = spawn_tcp_sender(FLOW_16_BYTES, FLOWS_16).await;
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(FLOWS_16);
    for i in 0..FLOWS_16 {
        let cfg = V2ClientConfig::new(
            Arc::clone(&client_cfg.tls),
            COVER_SNI,
            Zeroizing::new(v2_test_key()),
        );
        tasks.push(tokio::spawn(async move {
            let mut s = V2Session::connect(beam_addr, &cfg, ChannelKind::Bulk)
                .await
                .expect("v2 16f connect");
            s.open_stream(
                (i as u32) + 100,
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, multi16.port()),
            )
            .await
            .expect("v2 16f open");
            let mut got = 0usize;
            while got < FLOW_16_BYTES {
                match s.recv().await.expect("v2 16f recv") {
                    Some(Frame::StreamData { data, .. }) => got += data.len(),
                    Some(Frame::StreamClose { .. }) | None => break,
                    Some(_) => {}
                }
            }
            let _ = s.shutdown().await;
            got
        }));
    }
    let mut got16 = 0usize;
    for t in tasks {
        got16 += t.await.expect("join 16f");
    }
    let multi16_elapsed = t0.elapsed();
    assert_eq!(got16, FLOWS_16 * FLOW_16_BYTES);

    // 4. Parallel handshake burst (20 concurrent handshakes).
    let t0 = Instant::now();
    let mut htasks = Vec::with_capacity(BURST_HANDSHAKES);
    for _ in 0..BURST_HANDSHAKES {
        let cfg = V2ClientConfig::new(
            Arc::clone(&client_cfg.tls),
            COVER_SNI,
            Zeroizing::new(v2_test_key()),
        );
        htasks.push(tokio::spawn(async move {
            let s = V2Session::connect(beam_addr, &cfg, ChannelKind::Control)
                .await
                .expect("v2 burst connect");
            let _ = s.shutdown().await;
        }));
    }
    for t in htasks {
        t.await.expect("join burst");
    }
    let burst_elapsed = t0.elapsed();

    // 5. Mixed load / bufferbloat test on ONE Control connection:
    //    Send UDP + Ping probes while a 16 MiB TCP download blasts through.
    let mixed_tcp = spawn_tcp_sender(MIXED_TCP_BYTES, 1).await;
    let mixed_udp = spawn_udp_echo(MIXED_UDP_PROBES).await;
    let mut ctrl = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Control)
        .await
        .expect("v2 mixed connect");
    ctrl.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, mixed_tcp.port()))
        .await
        .expect("v2 mixed tcp open");
    let udp_target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, mixed_udp.port());
    let done = Arc::new(AtomicBool::new(false));
    let mut ping_samples = Vec::with_capacity(MIXED_UDP_PROBES);
    let mut udp_samples = Vec::with_capacity(MIXED_UDP_PROBES);
    let mut seq = 1u64;
    let mut got_tcp = 0usize;

    // Kick off first probe pair.
    let mut ping_sent_at: Option<Instant> = Some(Instant::now());
    ctrl.send(&Frame::Ping { seq }).await.expect("mixed ping");
    let mut udp_sent_at: Option<Instant> = Some(Instant::now());
    ctrl.send(&Frame::UdpDatagram {
        stream_id: 2,
        target: udp_target.clone(),
        data: Bytes::from_static(b"mixed-probe"),
    })
    .await
    .expect("mixed udp");

    while got_tcp < MIXED_TCP_BYTES || seq < MIXED_UDP_PROBES as u64 {
        match ctrl.recv().await.expect("mixed recv") {
            Some(Frame::StreamData { stream_id: 1, data }) => {
                got_tcp += data.len();
            }
            Some(Frame::StreamClose { stream_id: 1, .. }) => {
                done.store(true, Ordering::Relaxed);
            }
            Some(Frame::Pong { seq: rseq }) if rseq == seq => {
                if let Some(t) = ping_sent_at.take() {
                    ping_samples.push(t.elapsed());
                }
                if seq < MIXED_UDP_PROBES as u64 && udp_sent_at.is_none() {
                    seq += 1;
                    ping_sent_at = Some(Instant::now());
                    ctrl.send(&Frame::Ping { seq }).await.expect("mixed ping");
                    udp_sent_at = Some(Instant::now());
                    ctrl.send(&Frame::UdpDatagram {
                        stream_id: 2,
                        target: udp_target.clone(),
                        data: Bytes::from_static(b"mixed-probe"),
                    })
                    .await
                    .expect("mixed udp");
                }
            }
            Some(Frame::UdpDatagram { stream_id: 2, .. }) => {
                if let Some(t) = udp_sent_at.take() {
                    udp_samples.push(t.elapsed());
                }
                if seq < MIXED_UDP_PROBES as u64 && ping_sent_at.is_none() {
                    seq += 1;
                    ping_sent_at = Some(Instant::now());
                    ctrl.send(&Frame::Ping { seq }).await.expect("mixed ping");
                    udp_sent_at = Some(Instant::now());
                    ctrl.send(&Frame::UdpDatagram {
                        stream_id: 2,
                        target: udp_target.clone(),
                        data: Bytes::from_static(b"mixed-probe"),
                    })
                    .await
                    .expect("mixed udp");
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    let _ = ctrl.shutdown().await;
    accept_task.abort();

    println!("=== Beam v2 Deep Bench ===");
    println!(
        "Upload single (32 MiB): {:.3} s -> {:.1} MiB/s ({:.0} Mbps)",
        upload_elapsed.as_secs_f64(),
        mib_per_sec(UPLOAD_BYTES, upload_elapsed),
        mbps(UPLOAD_BYTES, upload_elapsed)
    );
    println!(
        "RPC 1 KiB (200x): p50={:.2} ms  p95={:.2} ms  p99={:.2} ms",
        percentile_ms(&mut rpc_samples, 0.50),
        percentile_ms(&mut rpc_samples, 0.95),
        percentile_ms(&mut rpc_samples, 0.99),
    );
    println!(
        "TCP 16-flow (32 MiB): {:.3} s -> {:.1} MiB/s ({:.0} Mbps)",
        multi16_elapsed.as_secs_f64(),
        mib_per_sec(FLOWS_16 * FLOW_16_BYTES, multi16_elapsed),
        mbps(FLOWS_16 * FLOW_16_BYTES, multi16_elapsed)
    );
    println!(
        "Handshake burst ({BURST_HANDSHAKES}x parallel): {:.2} ms",
        burst_elapsed.as_secs_f64() * 1000.0
    );
    if !ping_samples.is_empty() {
        println!(
            "Mixed Control Ping under 16 MiB TCP ({}x): p50={:.2} ms  p95={:.2} ms  p99={:.2} ms",
            ping_samples.len(),
            percentile_ms(&mut ping_samples, 0.50),
            percentile_ms(&mut ping_samples, 0.95),
            percentile_ms(&mut ping_samples, 0.99),
        );
    }
    if !udp_samples.is_empty() {
        println!(
            "Mixed Control UDP under 16 MiB TCP ({}x): p50={:.2} ms  p95={:.2} ms  p99={:.2} ms",
            udp_samples.len(),
            percentile_ms(&mut udp_samples, 0.50),
            percentile_ms(&mut udp_samples, 0.95),
            percentile_ms(&mut udp_samples, 0.99),
        );
    }
    if let Some(hwm) = read_vm_hwm_kib() {
        println!(
            "Peak RSS (VmHWM): {:.1} MiB ({hwm} KiB)",
            hwm as f64 / 1024.0
        );
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args
        .windows(2)
        .find(|w| w[0] == "--mode")
        .map(|w| w[1].as_str())
        .unwrap_or("v2");
    match mode {
        "v1" => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                bench_v1().await;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                eprintln!("v1 mode requires Linux or Android");
                std::process::exit(2);
            }
        }
        "v2" => bench_v2().await,
        other => panic!("unknown --mode {other:?} (expected v1 or v2)"),
    }
}
