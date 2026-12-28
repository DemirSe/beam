//! Rootless release-mode loopback benchmark comparing Beam v1 (REALITY + Vision
//! + XUDP) against Beam v2 (TCP + TLS 1.3 + Control/Bulk + UDP).
//!
//! Run each mode in its own process so `VmHWM` (peak RSS) is clean per version:
//!   cargo run --release -p beam-core --example bench_v2_vs_v1 -- --mode v1
//!   cargo run --release -p beam-core --example bench_v2_vs_v1 -- --mode v2

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::address::{Address, NetLocation};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::client::xudp::{XudpClient, XudpClientConfig};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::client::{BeamClientConfig, dial_tcp};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::reality::RealityClientConfig;
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::tls::server::{TlsServerConfig, handle_connection as handle_v1};
#[cfg(any(target_os = "linux", target_os = "android"))]
use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};
use beam_core::v2::auth::{IdentityStore, UserIdentity};
use beam_core::v2::client::{V2ClientConfig, V2Session};
use beam_core::v2::frame::{ChannelKind, Frame, TargetAddr};
use beam_core::v2::server::{V2ServerConfig, handle_connection as handle_v2};
use beam_core::v2::tls::{
    build_client_config_pinned_sha256, build_server_config, cert_fingerprint_sha256,
    generate_self_signed,
};
use bytes::Bytes;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use zeroize::Zeroizing;

const COVER_SNI: &str = "whatsapp.net";
#[cfg(any(target_os = "linux", target_os = "android"))]
const SERVER_SECRET: [u8; 32] = [0x55; 32];
#[cfg(any(target_os = "linux", target_os = "android"))]
const USER_ID: [u8; 16] = [0xbb; 16];
#[cfg(any(target_os = "linux", target_os = "android"))]
const SHORT_ID_HEX: &str = "0123456789abcdef";

const SINGLE_BULK_BYTES: usize = 32 * 1024 * 1024;
const MULTI_FLOWS: usize = 4;
const MULTI_FLOW_BYTES: usize = 8 * 1024 * 1024;
const UDP_PROBES: usize = 200;
const HANDSHAKE_SAMPLES: usize = 20;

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

async fn spawn_tcp_sender(total_bytes: usize, accept_count: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp sender");
    let addr = listener.local_addr().expect("tcp sender addr");
    tokio::spawn(async move {
        for _ in 0..accept_count {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let chunk = vec![0xab_u8; 64 * 1024];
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
            let cfg = Arc::clone(&srv_cfg);
            tokio::spawn(async move {
                let _ = handle_v1(sock, cfg).await;
            });
        }
    });

    let client_cfg = v1_client_config(beam_addr);

    // 1. Handshake latency (20 fresh TCP+REALITY+VLESS connections).
    let hs_target = spawn_tcp_sender(0, HANDSHAKE_SAMPLES).await;
    let mut hs_samples = Vec::with_capacity(HANDSHAKE_SAMPLES);
    for _ in 0..HANDSHAKE_SAMPLES {
        let t0 = Instant::now();
        let stream = dial_tcp(
            &client_cfg,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: hs_target.port(),
            },
        )
        .await
        .expect("v1 handshake");
        hs_samples.push(t0.elapsed());
        drop(stream);
    }

    // 2. Single-flow TCP bulk (32 MiB).
    let single_target = spawn_tcp_sender(SINGLE_BULK_BYTES, 1).await;
    let t0 = Instant::now();
    let mut stream = dial_tcp(
        &client_cfg,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: single_target.port(),
        },
    )
    .await
    .expect("v1 single dial");
    let mut got = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    while got < SINGLE_BULK_BYTES {
        let n = stream.read(&mut buf).await.expect("v1 read");
        if n == 0 {
            break;
        }
        got += n;
    }
    let single_elapsed = t0.elapsed();
    assert_eq!(got, SINGLE_BULK_BYTES, "v1 single short read");
    drop(stream);

    // 3. Multi-flow TCP bulk (4 × 8 MiB = 32 MiB).
    let multi_target = spawn_tcp_sender(MULTI_FLOW_BYTES, MULTI_FLOWS).await;
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(MULTI_FLOWS);
    for _ in 0..MULTI_FLOWS {
        let cfg = client_cfg.clone();
        tasks.push(tokio::spawn(async move {
            let mut s = dial_tcp(
                &cfg,
                NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: multi_target.port(),
                },
            )
            .await
            .expect("v1 multi dial");
            let mut n_total = 0usize;
            let mut b = vec![0u8; 64 * 1024];
            while n_total < MULTI_FLOW_BYTES {
                let n = s.read(&mut b).await.expect("v1 multi read");
                if n == 0 {
                    break;
                }
                n_total += n;
            }
            n_total
        }));
    }
    let mut multi_got = 0usize;
    for t in tasks {
        multi_got += t.await.expect("join");
    }
    let multi_elapsed = t0.elapsed();
    assert_eq!(multi_got, MULTI_FLOWS * MULTI_FLOW_BYTES);

    // 4. UDP echo latency (200 probes via XUDP).
    let udp_target = spawn_udp_echo(UDP_PROBES).await;
    let xudp = XudpClient::connect(&client_cfg, XudpClientConfig::default())
        .await
        .expect("v1 xudp connect");
    let mut flow = xudp
        .open_session(NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: udp_target.port(),
        })
        .expect("v1 open udp flow");
    let mut udp_samples = Vec::with_capacity(UDP_PROBES);
    for i in 0..UDP_PROBES {
        let payload = format!("probe-{i:04}");
        let t0 = Instant::now();
        flow.send(payload.as_bytes()).await.expect("v1 udp send");
        let reply = flow.recv().await.expect("v1 udp recv");
        assert_eq!(reply.payload.as_slice(), payload.as_bytes());
        udp_samples.push(t0.elapsed());
    }
    drop(flow);
    xudp.close().await;
    accept_task.abort();

    print_summary(
        "Beam v1 (REALITY + Vision + XUDP)",
        single_elapsed,
        multi_elapsed,
        &mut hs_samples,
        &mut udp_samples,
    );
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

    // 1. Handshake latency (20 fresh TCP+TLS1.3+HMAC connections).
    let mut hs_samples = Vec::with_capacity(HANDSHAKE_SAMPLES);
    for _ in 0..HANDSHAKE_SAMPLES {
        let t0 = Instant::now();
        let session = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Control)
            .await
            .expect("v2 handshake");
        hs_samples.push(t0.elapsed());
        let _ = session.shutdown().await;
    }

    // 2. Single-flow TCP bulk (32 MiB on Bulk channel).
    let single_target = spawn_tcp_sender(SINGLE_BULK_BYTES, 1).await;
    let t0 = Instant::now();
    let mut session = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Bulk)
        .await
        .expect("v2 single connect");
    session
        .open_stream(
            1,
            TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, single_target.port()),
        )
        .await
        .expect("v2 open single stream");
    let mut got = 0usize;
    while got < SINGLE_BULK_BYTES {
        match session.recv().await.expect("v2 single recv") {
            Some(Frame::StreamData { data, .. }) => got += data.len(),
            Some(Frame::StreamClose { .. }) | None => break,
            Some(_) => {}
        }
    }
    let single_elapsed = t0.elapsed();
    assert_eq!(got, SINGLE_BULK_BYTES, "v2 single short read");
    let _ = session.shutdown().await;

    // 3. Multi-flow TCP bulk (4 × 8 MiB = 32 MiB on 4 Bulk connections).
    let multi_target = spawn_tcp_sender(MULTI_FLOW_BYTES, MULTI_FLOWS).await;
    let t0 = Instant::now();
    let mut tasks = Vec::with_capacity(MULTI_FLOWS);
    for i in 0..MULTI_FLOWS {
        let cfg = V2ClientConfig::new(
            Arc::clone(&client_cfg.tls),
            COVER_SNI,
            Zeroizing::new(v2_test_key()),
        );
        tasks.push(tokio::spawn(async move {
            let mut s = V2Session::connect(beam_addr, &cfg, ChannelKind::Bulk)
                .await
                .expect("v2 multi connect");
            s.open_stream(
                (i as u32) + 10,
                TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, multi_target.port()),
            )
            .await
            .expect("v2 multi open");
            let mut n_total = 0usize;
            while n_total < MULTI_FLOW_BYTES {
                match s.recv().await.expect("v2 multi recv") {
                    Some(Frame::StreamData { data, .. }) => n_total += data.len(),
                    Some(Frame::StreamClose { .. }) | None => break,
                    Some(_) => {}
                }
            }
            let _ = s.shutdown().await;
            n_total
        }));
    }
    let mut multi_got = 0usize;
    for t in tasks {
        multi_got += t.await.expect("join");
    }
    let multi_elapsed = t0.elapsed();
    assert_eq!(multi_got, MULTI_FLOWS * MULTI_FLOW_BYTES);

    // 4. UDP echo latency (200 probes on Control channel).
    let udp_target = spawn_udp_echo(UDP_PROBES).await;
    let mut ctrl = V2Session::connect(beam_addr, &client_cfg, ChannelKind::Control)
        .await
        .expect("v2 control connect");
    let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_target.port());
    let mut udp_samples = Vec::with_capacity(UDP_PROBES);
    for i in 0..UDP_PROBES {
        let payload = Bytes::from(format!("probe-{i:04}"));
        let t0 = Instant::now();
        ctrl.send(&Frame::UdpDatagram {
            stream_id: 1,
            target: target.clone(),
            data: payload.clone(),
        })
        .await
        .expect("v2 udp send");
        loop {
            match ctrl.recv().await.expect("v2 udp recv") {
                Some(Frame::UdpDatagram { data, .. }) => {
                    assert_eq!(data, payload);
                    udp_samples.push(t0.elapsed());
                    break;
                }
                Some(_) => continue,
                None => panic!("v2 control closed during udp bench"),
            }
        }
    }
    let _ = ctrl.shutdown().await;
    accept_task.abort();

    print_summary(
        "Beam v2 (TCP + TLS 1.3 + Control/Bulk)",
        single_elapsed,
        multi_elapsed,
        &mut hs_samples,
        &mut udp_samples,
    );
}

fn print_summary(
    label: &str,
    single_elapsed: Duration,
    multi_elapsed: Duration,
    hs_samples: &mut [Duration],
    udp_samples: &mut [Duration],
) {
    let single_mib = SINGLE_BULK_BYTES as f64 / (1024.0 * 1024.0);
    let single_mibs = single_mib / single_elapsed.as_secs_f64();
    let single_mbps = (SINGLE_BULK_BYTES as f64 * 8.0) / 1_000_000.0 / single_elapsed.as_secs_f64();

    let multi_bytes = (MULTI_FLOWS * MULTI_FLOW_BYTES) as f64;
    let multi_mibs = (multi_bytes / (1024.0 * 1024.0)) / multi_elapsed.as_secs_f64();
    let multi_mbps = (multi_bytes * 8.0) / 1_000_000.0 / multi_elapsed.as_secs_f64();

    let hs_p50 = percentile_ms(hs_samples, 0.50);
    let hs_p95 = percentile_ms(hs_samples, 0.95);
    let udp_p50 = percentile_ms(udp_samples, 0.50);
    let udp_p95 = percentile_ms(udp_samples, 0.95);
    let udp_p99 = percentile_ms(udp_samples, 0.99);

    println!("=== {label} ===");
    println!("Handshake ({HANDSHAKE_SAMPLES}x): p50={hs_p50:.2} ms  p95={hs_p95:.2} ms");
    println!(
        "TCP single (32 MiB): {:.3} s -> {single_mibs:.1} MiB/s ({single_mbps:.0} Mbps)",
        single_elapsed.as_secs_f64()
    );
    println!(
        "TCP 4-flow (32 MiB): {:.3} s -> {multi_mibs:.1} MiB/s ({multi_mbps:.0} Mbps)",
        multi_elapsed.as_secs_f64()
    );
    println!(
        "UDP echo ({UDP_PROBES}x): p50={udp_p50:.2} ms  p95={udp_p95:.2} ms  p99={udp_p99:.2} ms"
    );
    if let Some(hwm) = read_vm_hwm_kib() {
        println!(
            "Peak RSS (VmHWM, client+server+targets): {:.1} MiB ({hwm} KiB)",
            hwm as f64 / 1024.0
        );
    }
}

#[tokio::main]
async fn main() {
    let mut mode = String::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--mode" {
            mode = args.next().unwrap_or_default();
        }
    }
    match mode.as_str() {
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
        _ => {
            eprintln!("usage: bench_v2_vs_v1 --mode v1|v2");
            std::process::exit(2);
        }
    }
}
