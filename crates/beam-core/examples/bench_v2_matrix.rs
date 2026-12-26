//! Comprehensive 101-metric rootless verification and benchmark matrix for Beam v2.
//!
//! Covers frame codec, hostile rejections, auth/replay scaling, TLS 1.3 SHA-256
//! pinning, `beam2://` links, adaptive keepalive, hybrid promotion, egress
//! fail-closed checks, security silent-close checks, stream caps, TCP download &
//! upload payload matrices, UDP size matrices, concurrency, and peak RSS.
//!
//! Run in release mode:
//!   cargo run --release -p beam-core --example bench_v2_matrix

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beam_core::v2::auth::{AuthResult, IdentityStore, ReplayCache, UserIdentity, compute_auth_mac};
use beam_core::v2::client::{V2ClientConfig, V2ClientError, V2Session};
use beam_core::v2::frame::{
    AuthCode, ChannelKind, CloseCode, Frame, MAX_ENCODED_FRAME_LEN, TargetAddr, decode_frame,
    encode_frame, encode_frame_prefixed, read_frame, write_frame,
};
use beam_core::v2::keepalive::{
    AdaptiveKeepalive, DEFAULT_ACTIVE_INTERVAL, DEFAULT_KEEPALIVE_TIMEOUT,
    DEFAULT_SCREEN_OFF_INTERVAL, DebugLogWindow, HybridChannelTracker, PowerState, PriorityQueue,
};
use beam_core::v2::link::{BeamV2Link, parse as parse_link};
use beam_core::v2::server::{V2ServerConfig, handle_connection};
use beam_core::v2::tls::{
    build_client_config_pinned_sha256, build_server_config, cert_fingerprint_sha256,
    decode_cert_pin, encode_cert_pin, generate_self_signed, verify_cert_pin,
};
use beam_core::v2::{
    BULK_THRESHOLD_BYTES, MAX_FRAME_PAYLOAD, NONCE_LEN, PROTOCOL_VERSION, TAG_LEN,
};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

const TEST_SNI: &str = "whatsapp.net";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct Suite {
    passed: usize,
    failed: usize,
}

impl Suite {
    fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
        }
    }

    fn record(&mut self, name: &str, ok: bool, detail: impl std::fmt::Display) {
        let idx = self.passed + self.failed + 1;
        let status = if ok { "PASS" } else { "FAIL" };
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
        println!("[{idx:03}] {status} | {name:<44} | {detail}");
    }
}

fn test_key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = seed
            .wrapping_add((i as u8).wrapping_mul(13))
            .wrapping_add(1);
    }
    k
}

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn spawn_server(cfg: Arc<V2ServerConfig>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    let task = tokio::spawn(async move {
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
    (addr, task)
}

async fn spawn_tcp_sender(total: usize, accepts: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind sender");
    let addr = listener.local_addr().expect("sender addr");
    tokio::spawn(async move {
        for _ in 0..accepts {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let buf = vec![0x5a_u8; 64 * 1024];
                let mut left = total;
                while left > 0 {
                    let n = left.min(buf.len());
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    left -= n;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_tcp_sink(total: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind sink");
    let addr = listener.local_addr().expect("sink addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0usize;
            while got < total {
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

async fn spawn_udp_echo(count: usize) -> SocketAddr {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp echo");
    let addr = sock.local_addr().expect("udp addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        for _ in 0..count {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn raw_tls_send_and_read(
    addr: SocketAddr,
    cli_tls: Arc<rustls::ClientConfig>,
    frame: &Frame,
) -> Vec<u8> {
    let tcp = TcpStream::connect(addr).await.expect("raw connect");
    let sni = rustls::pki_types::ServerName::try_from(TEST_SNI.to_owned()).expect("sni");
    let mut tls = TlsConnector::from(cli_tls)
        .connect(sni, tcp)
        .await
        .expect("raw tls");
    write_frame(&mut tls, frame).await.expect("raw write");
    let mut out = Vec::new();
    let _ = timeout(Duration::from_millis(500), tls.read_to_end(&mut out)).await;
    out
}

fn build_hello(key: &[u8; 32], version: u8, channel: ChannelKind, nonce: [u8; NONCE_LEN]) -> Frame {
    let ts = now_secs();
    let mac = compute_auth_mac(key, version, channel as u8, ts, &nonce);
    Frame::AuthHello {
        version,
        channel,
        timestamp_secs: ts,
        nonce,
        mac,
    }
}

fn frame_roundtrip(suite: &mut Suite, label: &str, frame: &Frame, iters: usize) {
    let mut buf = Vec::with_capacity(MAX_FRAME_PAYLOAD + 64);
    let t0 = Instant::now();
    let mut ok = true;
    for _ in 0..iters {
        buf.clear();
        if encode_frame(frame, &mut buf).is_err() {
            ok = false;
            break;
        }
        match decode_frame(&buf) {
            Ok(decoded) if &decoded == frame => {}
            _ => {
                ok = false;
                break;
            }
        }
    }
    let ns_per_op = t0.elapsed().as_nanos() as f64 / iters as f64;
    suite.record(label, ok, format!("{ns_per_op:.0} ns/op ({iters}x)"));
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let mut s = Suite::new();
    let mut wire = Vec::new();

    // --- Section A: Frame codec (16 metrics) ---
    frame_roundtrip(
        &mut s,
        "codec.auth_hello",
        &Frame::AuthHello {
            version: PROTOCOL_VERSION,
            channel: ChannelKind::Control,
            timestamp_secs: 1_700_000_000,
            nonce: [0x11; NONCE_LEN],
            mac: [0x22; TAG_LEN],
        },
        10_000,
    );
    frame_roundtrip(
        &mut s,
        "codec.auth_ack_ok",
        &Frame::AuthAck {
            version: PROTOCOL_VERSION,
            ok: true,
            code: AuthCode::Ok,
        },
        10_000,
    );
    frame_roundtrip(
        &mut s,
        "codec.stream_open_ipv4",
        &Frame::StreamOpen {
            stream_id: 7,
            target: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
        },
        10_000,
    );
    frame_roundtrip(
        &mut s,
        "codec.stream_open_domain",
        &Frame::StreamOpen {
            stream_id: 8,
            target: TargetAddr::Domain("example.com".to_owned(), 443),
        },
        10_000,
    );
    for size in [64usize, 512, 1024, 4096, 16_384] {
        frame_roundtrip(
            &mut s,
            &format!("codec.stream_data_{size}B"),
            &Frame::StreamData {
                stream_id: 1,
                data: Bytes::from(vec![0xab; size]),
            },
            2_000,
        );
    }
    frame_roundtrip(
        &mut s,
        "codec.stream_close",
        &Frame::StreamClose {
            stream_id: 1,
            code: CloseCode::Normal,
        },
        10_000,
    );
    for size in [64usize, 512, 1400] {
        frame_roundtrip(
            &mut s,
            &format!("codec.udp_datagram_{size}B"),
            &Frame::UdpDatagram {
                stream_id: 2,
                target: TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53),
                data: Bytes::from(vec![0xcd; size]),
            },
            2_000,
        );
    }
    frame_roundtrip(&mut s, "codec.ping", &Frame::Ping { seq: 1 }, 10_000);
    frame_roundtrip(&mut s, "codec.pong", &Frame::Pong { seq: u64::MAX }, 10_000);

    // Rollback safety on encode_frame_prefixed error.
    wire.clear();
    wire.extend_from_slice(b"keep");
    let bad_frame = Frame::StreamData {
        stream_id: 1,
        data: Bytes::from(vec![0u8; MAX_FRAME_PAYLOAD + 1]),
    };
    let rollback_ok = encode_frame_prefixed(&bad_frame, &mut wire).is_err() && wire == b"keep";
    s.record(
        "codec.prefixed_rollback_on_err",
        rollback_ok,
        "wire unchanged",
    );

    // --- Section B: Hostile frame rejections (8 metrics) ---
    let zero_len = [0u8, 0, 0, 0];
    let ok = read_frame(&mut &zero_len[..]).await.is_err();
    s.record("hostile.zero_length_prefix", ok, "rejected");

    let huge = ((MAX_ENCODED_FRAME_LEN + 1) as u32).to_be_bytes();
    let ok = read_frame(&mut &huge[..]).await.is_err();
    s.record("hostile.oversized_prefix", ok, "rejected before alloc");

    let truncated = [0u8, 0, 0, 10, 7, 1, 2];
    let ok = read_frame(&mut &truncated[..]).await.is_err();
    s.record("hostile.truncated_body", ok, "rejected");

    let ok = decode_frame(&[250u8, 0, 0]).is_err();
    s.record("hostile.unknown_tag", ok, "rejected");

    let ok = decode_frame(&[7u8, 0, 0, 0, 0, 0, 0, 0, 1, 0xff]).is_err();
    s.record("hostile.trailing_bytes", ok, "rejected");

    let ok = decode_frame(&[2u8, PROTOCOL_VERSION, 2, 0]).is_err();
    s.record("hostile.invalid_auth_ack_bool", ok, "rejected");

    let ok = encode_frame(
        &Frame::StreamOpen {
            stream_id: 1,
            target: TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 0),
        },
        &mut wire,
    )
    .is_err();
    s.record("hostile.zero_target_port", ok, "rejected");

    let ok = encode_frame(
        &Frame::StreamOpen {
            stream_id: 1,
            target: TargetAddr::Domain("a".repeat(256), 443),
        },
        &mut wire,
    )
    .is_err();
    s.record("hostile.domain_too_long", ok, "rejected");

    // --- Section C: Auth & Replay scaling (10 metrics) ---
    let ts = now_secs();
    for count in [1usize, 8, 32, 64] {
        let ids: Vec<UserIdentity> = (0..count)
            .map(|i| UserIdentity {
                name: format!("u{i}"),
                key: Zeroizing::new(test_key((i + 1) as u8)),
            })
            .collect();
        let store = IdentityStore::from_identities(ids).expect("store");
        let replay = ReplayCache::new(60, 1024);
        let key = test_key(count as u8);
        let t0 = Instant::now();
        let mut all_ok = true;
        for i in 0..50usize {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mac = compute_auth_mac(
                &key,
                PROTOCOL_VERSION,
                ChannelKind::Control as u8,
                ts,
                &nonce,
            );
            if !matches!(
                store.verify_hello(
                    &replay,
                    ts,
                    PROTOCOL_VERSION,
                    ChannelKind::Control as u8,
                    ts,
                    &nonce,
                    &mac
                ),
                AuthResult::Accepted { .. }
            ) {
                all_ok = false;
            }
        }
        let us = t0.elapsed().as_micros() as f64 / 50.0;
        s.record(
            &format!("auth.verify_valid_{count}_users"),
            all_ok,
            format!("{us:.1} us/auth"),
        );
    }

    let store_64 = IdentityStore::from_identities(
        (0..64)
            .map(|i| UserIdentity {
                name: format!("u{i}"),
                key: Zeroizing::new(test_key((i + 1) as u8)),
            })
            .collect(),
    )
    .expect("store64");
    let replay = ReplayCache::new(60, 1024);
    let bad_key = test_key(0xee);
    let bad_nonce = [0xaa; NONCE_LEN];
    let bad_mac = compute_auth_mac(
        &bad_key,
        PROTOCOL_VERSION,
        ChannelKind::Control as u8,
        ts,
        &bad_nonce,
    );
    let t0 = Instant::now();
    let rejected = matches!(
        store_64.verify_hello(
            &replay,
            ts,
            PROTOCOL_VERSION,
            ChannelKind::Control as u8,
            ts,
            &bad_nonce,
            &bad_mac
        ),
        AuthResult::Reject
    );
    s.record(
        "auth.verify_invalid_64_users",
        rejected,
        format!("{:.1} us", t0.elapsed().as_micros() as f64),
    );

    let good_key = test_key(1);
    let vm_nonce = [0x33; NONCE_LEN];
    let vm_mac = compute_auth_mac(
        &good_key,
        PROTOCOL_VERSION + 1,
        ChannelKind::Control as u8,
        ts,
        &vm_nonce,
    );
    let ok = matches!(
        store_64.verify_hello(
            &replay,
            ts,
            PROTOCOL_VERSION + 1,
            ChannelKind::Control as u8,
            ts,
            &vm_nonce,
            &vm_mac
        ),
        AuthResult::VersionMismatch { .. }
    );
    s.record("auth.version_mismatch_valid_key", ok, "VersionMismatch");

    let bad_vm_mac = compute_auth_mac(
        &bad_key,
        PROTOCOL_VERSION + 1,
        ChannelKind::Control as u8,
        ts,
        &vm_nonce,
    );
    let ok = matches!(
        store_64.verify_hello(
            &replay,
            ts,
            PROTOCOL_VERSION + 1,
            ChannelKind::Control as u8,
            ts,
            &vm_nonce,
            &bad_vm_mac
        ),
        AuthResult::Reject
    );
    s.record(
        "auth.version_mismatch_invalid_key",
        ok,
        "Reject (no oracle)",
    );

    let exp_nonce = [0x44; NONCE_LEN];
    let exp_mac = compute_auth_mac(
        &good_key,
        PROTOCOL_VERSION,
        ChannelKind::Control as u8,
        ts - 120,
        &exp_nonce,
    );
    let ok = matches!(
        store_64.verify_hello(
            &replay,
            ts,
            PROTOCOL_VERSION,
            ChannelKind::Control as u8,
            ts - 120,
            &exp_nonce,
            &exp_mac
        ),
        AuthResult::Reject
    );
    s.record("auth.expired_timestamp", ok, "Reject");

    let dup_nonce = [0x55; NONCE_LEN];
    let ok = replay.check_and_record(&dup_nonce, ts) && !replay.check_and_record(&dup_nonce, ts);
    s.record("auth.replay_duplicate_rejected", ok, "2nd rejected");

    let big_replay = ReplayCache::new(60, 1000);
    let t0 = Instant::now();
    let mut all_inserted = true;
    for i in 0..1000u64 {
        let mut n = [0u8; NONCE_LEN];
        n[..8].copy_from_slice(&i.to_be_bytes());
        all_inserted &= big_replay.check_and_record(&n, ts);
    }
    let overflow_rejected = !big_replay.check_and_record(&[0xff; NONCE_LEN], ts);
    s.record(
        "auth.replay_cap_1000_fail_closed",
        all_inserted && overflow_rejected,
        format!("{:.2} ms", t0.elapsed().as_secs_f64() * 1000.0),
    );

    // --- Section D: TLS 1.3 & SHA-256 pinning (7 metrics) ---
    let t0 = Instant::now();
    let (cert, key) = generate_self_signed(TEST_SNI).expect("self signed");
    s.record(
        "tls.generate_self_signed",
        true,
        format!("{:.2} ms", t0.elapsed().as_secs_f64() * 1000.0),
    );
    let fp = cert_fingerprint_sha256(&cert);
    s.record(
        "tls.cert_fingerprint_sha256",
        fp.iter().any(|&b| b != 0),
        "32 bytes",
    );
    let pin = encode_cert_pin(&cert);
    s.record(
        "tls.encode_cert_pin_len",
        pin.len() == 43,
        format!("{} chars", pin.len()),
    );
    let decoded_pin = decode_cert_pin(&pin);
    s.record(
        "tls.decode_cert_pin_match",
        decoded_pin.ok() == Some(fp),
        "exact match",
    );
    s.record(
        "tls.verify_cert_pin_match",
        verify_cert_pin(&cert, &pin),
        "accepted",
    );
    s.record(
        "tls.verify_cert_pin_mismatch",
        !verify_cert_pin(&cert, "ERERERERERERERERERERERERERERERERERERERERERE"),
        "rejected",
    );
    let cli_tls = build_client_config_pinned_sha256(fp).expect("pinned client tls");
    let srv_tls = build_server_config(cert, key).expect("server tls");
    s.record("tls.build_pinned_client_config", true, "TLS 1.3 only");

    // --- Section E: beam2:// link codec (8 metrics) ---
    let alice_key = test_key(0x11);
    let link_ipv4 = BeamV2Link {
        key: Zeroizing::new(alice_key),
        host: "203.0.113.10".to_owned(),
        port: 8443,
        sni: TEST_SNI.to_owned(),
        name: "alice".to_owned(),
        pin: Some(pin.clone()),
    };
    let enc_ipv4 = link_ipv4.to_link_string().expect("encode ipv4");
    let dec_ipv4 = parse_link(&enc_ipv4).expect("decode ipv4");
    s.record(
        "link.roundtrip_ipv4_pin",
        dec_ipv4.host == "203.0.113.10" && dec_ipv4.pin.as_deref() == Some(pin.as_str()),
        "ok",
    );
    let link_dom = BeamV2Link {
        key: Zeroizing::new(alice_key),
        host: "vpn.example.org".to_owned(),
        port: 8443,
        sni: TEST_SNI.to_owned(),
        name: "telefon-1".to_owned(),
        pin: Some(pin.clone()),
    };
    let enc_dom = link_dom.to_link_string().expect("encode dom");
    let dec_dom = parse_link(&enc_dom).expect("decode dom");
    s.record(
        "link.roundtrip_domain_pin",
        dec_dom.host == "vpn.example.org",
        "ok",
    );
    let link_utf8 = BeamV2Link {
        key: Zeroizing::new(alice_key),
        host: "203.0.113.10".to_owned(),
        port: 8443,
        sni: TEST_SNI.to_owned(),
        name: "Mustafa Çağrı".to_owned(),
        pin: None,
    };
    let enc_utf8 = link_utf8.to_link_string().expect("encode utf8");
    let dec_utf8 = parse_link(&enc_utf8).expect("decode utf8");
    s.record(
        "link.roundtrip_utf8_name",
        dec_utf8.name == "Mustafa Çağrı",
        "ok",
    );
    let dbg = format!("{dec_ipv4:?}");
    let key_b64 = enc_ipv4
        .split('@')
        .next()
        .unwrap_or("x")
        .trim_start_matches("beam2://");
    s.record("link.debug_redacts_key", !dbg.contains(key_b64), "redacted");
    s.record(
        "link.reject_bad_scheme",
        parse_link("vless://abc@1.1.1.1:443").is_err(),
        "rejected",
    );
    s.record(
        "link.reject_missing_key",
        parse_link("beam2://@1.1.1.1:8443").is_err(),
        "rejected",
    );
    s.record(
        "link.reject_bad_pin",
        parse_link(&format!(
            "beam2://{key_b64}@1.1.1.1:8443?sni=whatsapp.net&pin=bad"
        ))
        .is_err(),
        "rejected",
    );
    s.record(
        "link.reject_oversized",
        parse_link(&format!("beam2://{}{}", "a".repeat(1025), "@1.1.1.1:8443")).is_err(),
        "rejected",
    );

    // --- Section F: Keepalive, Hybrid, Priority, DebugLogWindow (8 metrics) ---
    let ka = AdaptiveKeepalive::default();
    s.record(
        "policy.keepalive_active_25s",
        ka.interval_for(PowerState::Active) == DEFAULT_ACTIVE_INTERVAL,
        "25s",
    );
    s.record(
        "policy.keepalive_screen_off_120s",
        ka.interval_for(PowerState::ScreenOff) == DEFAULT_SCREEN_OFF_INTERVAL,
        "120s",
    );
    s.record(
        "policy.keepalive_timeout_15s",
        ka.timeout() == DEFAULT_KEEPALIVE_TIMEOUT,
        "15s",
    );
    s.record(
        "policy.keepalive_reject_zero",
        AdaptiveKeepalive::new(
            Duration::ZERO,
            Duration::from_secs(120),
            Duration::from_secs(15),
        )
        .is_err(),
        "rejected",
    );
    let mut tracker = HybridChannelTracker::with_limits(64, BULK_THRESHOLD_BYTES).expect("tracker");
    let before = tracker.record_bytes(1, BULK_THRESHOLD_BYTES - 1);
    s.record(
        "policy.hybrid_stays_control",
        !before && !tracker.is_bulk(1),
        "< 256 KiB",
    );
    let after = tracker.record_bytes(1, 1);
    s.record(
        "policy.hybrid_promotes_bulk",
        after && tracker.is_bulk(1),
        "== 256 KiB",
    );
    let mut pq: PriorityQueue<u32> = PriorityQueue::with_limits(8, 8, 2).expect("pq");
    let pushed = pq.push_bulk(10) && pq.push_high(1) && pq.push_high(2) && pq.push_high(3);
    let order = (pq.pop(), pq.pop(), pq.pop());
    s.record(
        "policy.priority_anti_starvation",
        pushed && order == (Some(1), Some(2), Some(10)),
        "high,high,bulk",
    );
    let now = Instant::now();
    let mut dbg_win = DebugLogWindow::new();
    dbg_win.enable(now);
    let win_ok = dbg_win.is_enabled(now + Duration::from_secs(60))
        && !dbg_win.is_enabled(now + Duration::from_secs(15 * 60 + 1));
    s.record("policy.debug_window_15m_expiry", win_ok, "auto-expires");

    // --- Section G: Egress fail-closed (live loopback server, 10 metrics) ---
    let ids = Arc::new(
        IdentityStore::from_identities(vec![UserIdentity {
            name: "alice".to_owned(),
            key: Zeroizing::new(alice_key),
        }])
        .expect("ids"),
    );
    let locked_cfg = Arc::new(V2ServerConfig::new(Arc::clone(&srv_tls), Arc::clone(&ids)));
    s.record(
        "egress.default_private_false",
        !locked_cfg.allow_private_egress,
        "false",
    );
    let (locked_addr, locked_task) = spawn_server(locked_cfg).await;
    let cli_cfg = V2ClientConfig::new(Arc::clone(&cli_tls), TEST_SNI, Zeroizing::new(alice_key));
    let mut locked_sess = V2Session::connect(locked_addr, &cli_cfg, ChannelKind::Control)
        .await
        .expect("connect locked");
    let blocked_ips = [
        ("egress.block_loopback_tcp", Ipv4Addr::LOCALHOST),
        ("egress.block_rfc1918_10", Ipv4Addr::new(10, 0, 0, 1)),
        ("egress.block_rfc1918_172", Ipv4Addr::new(172, 16, 0, 1)),
        ("egress.block_rfc1918_192", Ipv4Addr::new(192, 168, 1, 1)),
        ("egress.block_cgnat_100_64", Ipv4Addr::new(100, 64, 0, 1)),
        (
            "egress.block_metadata_169_254",
            Ipv4Addr::new(169, 254, 169, 254),
        ),
        ("egress.block_unspecified_0", Ipv4Addr::UNSPECIFIED),
    ];
    for (i, (label, ip)) in blocked_ips.iter().enumerate() {
        let sid = (i + 1) as u32;
        locked_sess
            .open_stream(sid, TargetAddr::Ipv4(*ip, 80))
            .await
            .expect("open blocked");
        let resp = timeout(IO_TIMEOUT, locked_sess.recv())
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
        s.record(
            label,
            matches!(resp, Some(Frame::StreamClose { stream_id, code: CloseCode::EgressBlocked }) if stream_id == sid),
            "EgressBlocked",
        );
    }
    locked_sess
        .send(&Frame::UdpDatagram {
            stream_id: 20,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 53),
            data: Bytes::from_static(b"q"),
        })
        .await
        .expect("udp blocked");
    let resp = timeout(IO_TIMEOUT, locked_sess.recv())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    s.record(
        "egress.block_loopback_udp",
        matches!(
            resp,
            Some(Frame::StreamClose {
                stream_id: 20,
                code: CloseCode::EgressBlocked
            })
        ),
        "EgressBlocked",
    );
    locked_sess
        .open_stream(21, TargetAddr::Domain("localhost".to_owned(), 80))
        .await
        .expect("domain blocked");
    let resp = timeout(IO_TIMEOUT, locked_sess.recv())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    s.record(
        "egress.block_localhost_domain",
        matches!(
            resp,
            Some(Frame::StreamClose {
                stream_id: 21,
                code: CloseCode::EgressBlocked
            })
        ),
        "EgressBlocked",
    );
    let _ = locked_sess.shutdown().await;
    locked_task.abort();

    // --- Section H: Security fail-closed (6 metrics) ---
    let mut open_cfg = V2ServerConfig::new(srv_tls, ids).with_allow_private_egress(true);
    open_cfg.max_streams_per_conn = 2;
    let (addr, srv_task) = spawn_server(Arc::new(open_cfg)).await;

    let bad_bytes = raw_tls_send_and_read(
        addr,
        Arc::clone(&cli_tls),
        &build_hello(
            &test_key(0x99),
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x71; NONCE_LEN],
        ),
    )
    .await;
    s.record(
        "sec.wrong_key_silent_close",
        bad_bytes.is_empty(),
        format!("{} B", bad_bytes.len()),
    );

    let replay_hello = build_hello(
        &alice_key,
        PROTOCOL_VERSION,
        ChannelKind::Control,
        [0x72; NONCE_LEN],
    );
    let ok_bytes = raw_tls_send_and_read(addr, Arc::clone(&cli_tls), &replay_hello).await;
    let rep_bytes = raw_tls_send_and_read(addr, Arc::clone(&cli_tls), &replay_hello).await;
    s.record(
        "sec.replay_silent_close",
        !ok_bytes.is_empty() && rep_bytes.is_empty(),
        format!("{} B on replay", rep_bytes.len()),
    );

    let bad_vm = raw_tls_send_and_read(
        addr,
        Arc::clone(&cli_tls),
        &build_hello(
            &test_key(0x99),
            PROTOCOL_VERSION + 1,
            ChannelKind::Control,
            [0x73; NONCE_LEN],
        ),
    )
    .await;
    s.record(
        "sec.bad_key_wrong_ver_silent",
        bad_vm.is_empty(),
        format!("{} B", bad_vm.len()),
    );

    let vm_res =
        V2Session::connect_with_version(addr, &cli_cfg, ChannelKind::Control, PROTOCOL_VERSION + 1)
            .await;
    s.record(
        "sec.valid_key_wrong_ver_mismatch",
        matches!(vm_res, Err(V2ClientError::VersionMismatch { .. })),
        "VersionMismatch",
    );

    let mut post_auth = V2Session::connect(addr, &cli_cfg, ChannelKind::Control)
        .await
        .expect("post auth");
    let _ = post_auth
        .send(&build_hello(
            &alice_key,
            PROTOCOL_VERSION,
            ChannelKind::Control,
            [0x74; NONCE_LEN],
        ))
        .await;
    let closed = matches!(
        timeout(IO_TIMEOUT, post_auth.recv()).await,
        Ok(Ok(None)) | Ok(Err(_))
    );
    s.record("sec.post_handshake_auth_closes", closed, "closed");

    let mut bulk_udp = V2Session::connect(addr, &cli_cfg, ChannelKind::Bulk)
        .await
        .expect("bulk udp");
    let _ = bulk_udp
        .send(&Frame::UdpDatagram {
            stream_id: 1,
            target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 9999),
            data: Bytes::from_static(b"no"),
        })
        .await;
    let closed = matches!(
        timeout(IO_TIMEOUT, bulk_udp.recv()).await,
        Ok(Ok(None)) | Ok(Err(_))
    );
    s.record("sec.udp_on_bulk_closes", closed, "closed");

    // --- Section I: Stream limits & Ping (8 metrics) ---
    let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind hold");
    let hold = hold_listener.local_addr().expect("hold addr");
    tokio::spawn(async move {
        let mut kept = Vec::new();
        for _ in 0..3 {
            if let Ok((sock, _)) = hold_listener.accept().await {
                kept.push(sock);
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(kept);
    });
    let mut lim = V2Session::connect(addr, &cli_cfg, ChannelKind::Control)
        .await
        .expect("lim conn");
    lim.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold.port()))
        .await
        .expect("s1");
    lim.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold.port()))
        .await
        .expect("dup s1");
    let mut dup_rejected = false;
    for _ in 0..8 {
        if let Ok(Ok(Some(Frame::StreamClose {
            stream_id: 1,
            code: CloseCode::Rejected,
        }))) = timeout(IO_TIMEOUT, lim.recv()).await
        {
            dup_rejected = true;
            break;
        }
    }
    s.record(
        "limit.duplicate_stream_id_rejected",
        dup_rejected,
        "Rejected",
    );

    lim.open_stream(2, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold.port()))
        .await
        .expect("s2");
    lim.open_stream(3, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, hold.port()))
        .await
        .expect("s3 over cap");
    let mut cap_rejected = false;
    for _ in 0..20 {
        if let Ok(Ok(Some(Frame::StreamClose {
            stream_id: 3,
            code: CloseCode::Rejected,
        }))) = timeout(IO_TIMEOUT, lim.recv()).await
        {
            cap_rejected = true;
            break;
        }
    }
    s.record(
        "limit.max_streams_cap_rejected",
        cap_rejected,
        "cap=2 Rejected",
    );

    lim.send(&Frame::StreamData {
        stream_id: 999,
        data: Bytes::from_static(b"x"),
    })
    .await
    .expect("unknown");
    let mut unk_reset = false;
    for _ in 0..20 {
        if let Ok(Ok(Some(Frame::StreamClose {
            stream_id: 999,
            code: CloseCode::Reset,
        }))) = timeout(IO_TIMEOUT, lim.recv()).await
        {
            unk_reset = true;
            break;
        }
    }
    s.record("limit.unknown_stream_data_reset", unk_reset, "Reset");

    let udp_echo_i = spawn_udp_echo(2).await;
    let _ = lim
        .send(&Frame::StreamClose {
            stream_id: 1,
            code: CloseCode::Normal,
        })
        .await;
    let _ = lim
        .send(&Frame::StreamClose {
            stream_id: 2,
            code: CloseCode::Normal,
        })
        .await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    lim.send(&Frame::UdpDatagram {
        stream_id: 40,
        target: TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_echo_i.port()),
        data: Bytes::from_static(b"hi"),
    })
    .await
    .expect("udp40");
    let mut udp_reused = false;
    for _ in 0..10 {
        if let Ok(Ok(Some(Frame::UdpDatagram { stream_id: 40, .. }))) =
            timeout(IO_TIMEOUT, lim.recv()).await
        {
            udp_reused = true;
            break;
        }
    }
    s.record(
        "limit.close_cleanup_allows_reuse",
        udp_reused,
        "slot reused",
    );

    lim.send(&Frame::StreamData {
        stream_id: 40,
        data: Bytes::from_static(b"tcp-on-udp"),
    })
    .await
    .expect("tcp on udp");
    let mut mismatch_rej = false;
    for _ in 0..10 {
        if let Ok(Ok(Some(Frame::StreamClose {
            stream_id: 40,
            code: CloseCode::Rejected,
        }))) = timeout(IO_TIMEOUT, lim.recv()).await
        {
            mismatch_rej = true;
            break;
        }
    }
    s.record(
        "limit.stream_data_on_udp_rejected",
        mismatch_rej,
        "Rejected",
    );

    for seq in [1u64, 100, u64::MAX] {
        let mut p = V2Session::connect(addr, &cli_cfg, ChannelKind::Control)
            .await
            .expect("ping conn");
        let t0 = Instant::now();
        let got = p.ping(seq, IO_TIMEOUT).await.ok();
        s.record(
            &format!("ping.echo_seq_{seq}"),
            got == Some(seq),
            format!("{:.2} ms", t0.elapsed().as_secs_f64() * 1000.0),
        );
        let _ = p.shutdown().await;
    }
    let _ = lim.shutdown().await;

    // --- Section J: TCP Download & Upload payload matrix (10 metrics) ---
    for size in [
        64usize,
        1024,
        16 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
    ] {
        let src = spawn_tcp_sender(size, 1).await;
        let mut sess = V2Session::connect(addr, &cli_cfg, ChannelKind::Bulk)
            .await
            .expect("dl conn");
        let t0 = Instant::now();
        sess.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, src.port()))
            .await
            .expect("dl open");
        let mut got = 0usize;
        while got < size {
            match timeout(IO_TIMEOUT, sess.recv()).await {
                Ok(Ok(Some(Frame::StreamData { data, .. }))) => got += data.len(),
                _ => break,
            }
        }
        let dt = t0.elapsed();
        let mibs = (size as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
        s.record(
            &format!("tcp_dl.{size}B"),
            got == size,
            format!("{mibs:.1} MiB/s ({:.2} ms)", dt.as_secs_f64() * 1000.0),
        );
        let _ = sess.shutdown().await;
    }
    for size in [16 * 1024usize, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024] {
        let sink = spawn_tcp_sink(size).await;
        let mut sess = V2Session::connect(addr, &cli_cfg, ChannelKind::Bulk)
            .await
            .expect("ul conn");
        let t0 = Instant::now();
        sess.open_stream(1, TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, sink.port()))
            .await
            .expect("ul open");
        let chunk = Bytes::from(vec![0x7e_u8; MAX_FRAME_PAYLOAD]);
        let mut sent = 0usize;
        while sent < size {
            let n = chunk.len().min(size - sent);
            let data = if n == chunk.len() {
                chunk.clone()
            } else {
                chunk.slice(..n)
            };
            sess.send(&Frame::StreamData { stream_id: 1, data })
                .await
                .expect("ul send");
            sent += n;
        }
        let mut ack = Vec::new();
        while ack.len() < 2 {
            match timeout(IO_TIMEOUT, sess.recv()).await {
                Ok(Ok(Some(Frame::StreamData { data, .. }))) => ack.extend_from_slice(&data),
                _ => break,
            }
        }
        let dt = t0.elapsed();
        let mibs = (size as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
        s.record(
            &format!("tcp_ul.{size}B"),
            ack.starts_with(b"OK"),
            format!("{mibs:.1} MiB/s ({:.2} ms)", dt.as_secs_f64() * 1000.0),
        );
        let _ = sess.shutdown().await;
    }

    // --- Section K: UDP payload size matrix (6 metrics) ---
    let udp_sizes = [32usize, 64, 256, 512, 1200, 1400];
    let udp_srv = spawn_udp_echo(udp_sizes.len() * 20).await;
    let mut u_sess = V2Session::connect(addr, &cli_cfg, ChannelKind::Control)
        .await
        .expect("udp conn");
    let u_tgt = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, udp_srv.port());
    for (idx, size) in udp_sizes.iter().enumerate() {
        let payload = Bytes::from(vec![(idx + 1) as u8; *size]);
        let mut times = Vec::with_capacity(20);
        let mut ok = true;
        for _ in 0..20 {
            let t0 = Instant::now();
            u_sess
                .send(&Frame::UdpDatagram {
                    stream_id: 50,
                    target: u_tgt.clone(),
                    data: payload.clone(),
                })
                .await
                .expect("udp send");
            match timeout(IO_TIMEOUT, u_sess.recv()).await {
                Ok(Ok(Some(Frame::UdpDatagram { data, .. }))) if data == payload => {
                    times.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        times.sort_by(f64::total_cmp);
        let p50 = times.get(times.len() / 2).copied().unwrap_or(0.0);
        s.record(
            &format!("udp_echo.{size}B"),
            ok,
            format!("p50={p50:.2} ms (20x)"),
        );
    }
    let _ = u_sess.shutdown().await;

    // --- Section L: Concurrency & Peak RSS matrix (4 metrics) ---
    for flows in [2usize, 8, 32] {
        let per_flow = 256 * 1024usize;
        let src = spawn_tcp_sender(per_flow, flows).await;
        let t0 = Instant::now();
        let mut handles = Vec::with_capacity(flows);
        for i in 0..flows {
            let cfg =
                V2ClientConfig::new(Arc::clone(&cli_tls), TEST_SNI, Zeroizing::new(alice_key));
            handles.push(tokio::spawn(async move {
                let mut c = V2Session::connect(addr, &cfg, ChannelKind::Bulk)
                    .await
                    .expect("conc");
                c.open_stream(
                    (i + 1) as u32,
                    TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, src.port()),
                )
                .await
                .expect("open");
                let mut got = 0usize;
                while got < per_flow {
                    match timeout(IO_TIMEOUT, c.recv()).await {
                        Ok(Ok(Some(Frame::StreamData { data, .. }))) => got += data.len(),
                        _ => break,
                    }
                }
                let _ = c.shutdown().await;
                got
            }));
        }
        let mut total = 0usize;
        for h in handles {
            total += h.await.expect("join");
        }
        let dt = t0.elapsed();
        let mibs = (total as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
        s.record(
            &format!("concurrency.{flows}_flows_256KiB"),
            total == flows * per_flow,
            format!("{mibs:.1} MiB/s ({:.2} ms)", dt.as_secs_f64() * 1000.0),
        );
    }

    let hwm_kib = read_vm_hwm_kib().unwrap_or(0);
    let hwm_mib = hwm_kib as f64 / 1024.0;
    s.record(
        "memory.peak_rss_under_64MiB",
        hwm_kib > 0 && hwm_mib < 64.0,
        format!("{hwm_mib:.1} MiB ({hwm_kib} KiB)"),
    );

    srv_task.abort();
    println!("============================================================");
    println!(
        "TOTAL METRICS: {} | PASSED: {} | FAILED: {}",
        s.passed + s.failed,
        s.passed,
        s.failed
    );
    if s.failed > 0 {
        std::process::exit(1);
    }
}
