use super::*;
use crate::happy_eyeballs::{
    HAPPY_EYEBALLS_DELAY, HappyEyeballsError, MAX_CONCURRENT_DIAL_ATTEMPTS, MAX_DIAL_CANDIDATES,
    dial_addresses_with, interleave_address_families,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

struct UnexpectedEofReader;

impl AsyncRead for UnexpectedEofReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
    }
}

#[test]
fn empty_and_vision_flows_are_supported_but_unknown_ones_are_not() {
    assert!(is_supported_flow(None));
    assert!(is_supported_flow(Some("")));
    assert!(is_supported_flow(Some(crate::vless::VISION_FLOW)));
    assert!(!is_supported_flow(Some("xtls-rprx-vision-typo")));
}

#[test]
fn cover_timeout_is_capped_like_an_authenticated_dial() {
    assert_eq!(cover_timeout(Duration::from_secs(60)), MAX_DIAL_TIMEOUT);
    assert_eq!(
        cover_timeout(Duration::from_secs(2)),
        Duration::from_secs(2)
    );
}

#[tokio::test]
async fn reassembles_a_client_hello_split_across_records() {
    let hello: &[u8] = sealed_test_hello();
    let body = &hello[TLS_RECORD_HEADER_LEN..];
    let split = 100;
    assert!(split > 4 && split < body.len());

    let mut first = Vec::new();
    first.extend_from_slice(&hello[..3]);
    first.extend_from_slice(&(split as u16).to_be_bytes());
    first.extend_from_slice(&body[..split]);

    let rest = &body[split..];
    let mut second = Vec::new();
    second.extend_from_slice(&hello[..3]);
    second.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    second.extend_from_slice(rest);

    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let write = async move {
        writer.write_all(&first).await.expect("first record");
        writer.write_all(&second).await.expect("second record");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        read_client_hello_record(&mut reader, &test_config())
            .await
            .expect("fragmented ClientHello read")
    };
    let (_, read) = tokio::join!(write, read);

    let ClientHelloRead::Complete { record, wire } = read else {
        panic!("fragmented ClientHello must be reassembled");
    };
    assert_eq!(
        record, hello,
        "normalized record must match the single-record form"
    );
    assert_eq!(
        wire.len(),
        hello.len() + TLS_RECORD_HEADER_LEN,
        "both original records must be preserved for cover fallback"
    );
    let hello = ClientHello::parse(&record).expect("reassembled ClientHello must parse");
    assert_eq!(hello.server_name, Some("whatsapp.net"));
}

#[tokio::test]
async fn reassembles_a_client_hello_split_inside_the_handshake_header() {
    let hello: &[u8] = sealed_test_hello();
    let body = &hello[TLS_RECORD_HEADER_LEN..];
    let split = 2;
    assert!(split < 4 && split < body.len());

    let mut first = Vec::new();
    first.extend_from_slice(&hello[..3]);
    first.extend_from_slice(&(split as u16).to_be_bytes());
    first.extend_from_slice(&body[..split]);

    let rest = &body[split..];
    let mut second = Vec::new();
    second.extend_from_slice(&hello[..3]);
    second.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    second.extend_from_slice(rest);

    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let write = async move {
        writer.write_all(&first).await.expect("first record");
        writer.write_all(&second).await.expect("second record");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        read_client_hello_record(&mut reader, &test_config())
            .await
            .expect("header-split ClientHello read")
    };
    let (_, read) = tokio::join!(write, read);
    let ClientHelloRead::Complete { record, wire } = read else {
        panic!("header-split ClientHello must be reassembled");
    };
    assert_eq!(record, hello);
    assert_eq!(wire.len(), hello.len() + TLS_RECORD_HEADER_LEN);
    ClientHello::parse(&record).expect("reassembled header must parse");
}

#[tokio::test(start_paused = true)]
async fn client_hello_read_times_out_on_a_stalled_header() {
    struct Stall;
    impl AsyncRead for Stall {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    let mut reader = Stall;
    let deadline = Instant::now() + Duration::from_secs(1);
    let task = tokio::spawn(async move {
        read_client_hello_record_with_limits(
            &mut reader,
            deadline,
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        )
        .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let read = task.await.expect("task").expect("read");
    assert!(matches!(
        read,
        ClientHelloRead::Forward {
            prefix,
            complete_hello: false
        } if prefix.is_empty()
    ));
}

#[tokio::test(start_paused = true)]
async fn client_hello_read_times_out_on_a_stalled_body() {
    struct StallAfterHeader {
        sent: usize,
    }
    impl AsyncRead for StallAfterHeader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.sent == 0 {
                let header = [0x16, 0x03, 0x01, 0x00, 0x01];
                buf.put_slice(&header);
                this.sent = header.len();
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    let mut reader = StallAfterHeader { sent: 0 };
    let deadline = Instant::now() + Duration::from_secs(1);
    let task = tokio::spawn(async move {
        read_client_hello_record_with_limits(
            &mut reader,
            deadline,
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        )
        .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let read = task.await.expect("task").expect("read");
    assert!(matches!(
        read,
        ClientHelloRead::Forward {
            prefix,
            complete_hello: false
        } if prefix == [0x16, 0x03, 0x01, 0x00, 0x01]
    ));
}

#[tokio::test]
async fn fragmented_client_hello_authenticates_like_a_single_record() {
    use base64::Engine as _;

    let hello: &[u8] = sealed_test_hello();
    let body = &hello[TLS_RECORD_HEADER_LEN..];
    let split = 100;
    let mut first = Vec::new();
    first.extend_from_slice(&hello[..3]);
    first.extend_from_slice(&(split as u16).to_be_bytes());
    first.extend_from_slice(&body[..split]);
    let rest = &body[split..];
    let mut second = Vec::new();
    second.extend_from_slice(&hello[..3]);
    second.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    second.extend_from_slice(rest);

    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let write = async move {
        writer.write_all(&first).await.expect("first record");
        writer.write_all(&second).await.expect("second record");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        read_client_hello_record(&mut reader, &test_config())
            .await
            .expect("fragmented ClientHello read")
    };
    let (_, read) = tokio::join!(write, read);
    let ClientHelloRead::Complete { record, .. } = read else {
        panic!("fragmented ClientHello must be reassembled");
    };

    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode("YLxrYleugiQ4iDDvCtbKHw3SNGAlEHJO6PR-BN6ypH4")
        .expect("test key");
    let key: [u8; 32] = key.try_into().expect("32-byte test key");
    let short_ids = [[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]];
    let server_names = vec!["whatsapp.net".to_owned()];
    let static_key = crate::reality::auth::parse_x25519_secret(&key).expect("test key parses");
    let config = RealityAuthConfig {
        static_key: &static_key,
        short_ids: &short_ids,
        server_names: &server_names,
        min_client_version: [0, 0, 0],
        max_client_version: [255, 255, 255],
        max_time_diff: None,
    };

    let single = ClientHello::parse(hello).expect("single ClientHello");
    let fragmented = ClientHello::parse(&record).expect("fragmented ClientHello");
    let single_auth = authenticate(&single, &config).expect("single authentication");
    let fragmented_auth = authenticate(&fragmented, &config).expect("fragmented authentication");
    assert_eq!(single_auth.session_id, fragmented_auth.session_id);
    assert_eq!(single_auth.short_id, fragmented_auth.short_id);
    assert_eq!(single_auth.timestamp, fragmented_auth.timestamp);
    assert_eq!(&single_auth.auth_key[..], &fragmented_auth.auth_key[..]);
}

#[tokio::test]
async fn dial_limits_target_mss_and_connects() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        drop(stream);
    });
    let destination = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: address.port(),
    };

    let stream = dial(&destination, Duration::from_secs(2), true)
        .await
        .expect("dial");
    let mss = beam_sys::get_tcp_maxseg(stream.as_raw_fd()).expect("target MSS");
    assert!(
        mss <= TARGET_MSS,
        "target MSS {mss} exceeded the configured {TARGET_MSS}"
    );
    server.await.expect("server task");
}

#[tokio::test]
async fn dial_does_not_need_dns_admission_for_a_numeric_target() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("v4 listener");
    let v4_port = listener.local_addr().expect("v4 address").port();
    let v4_server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("v4 accept");
        drop(stream);
    });

    // Bind and probe IPv6 before holding the budget: some hosts accept a
    // bind but blackhole a loopback connect, and the probe must not be
    // attributed to the DNS budget.
    let v6 = match tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        Ok(listener) => {
            let port = listener.local_addr().expect("v6 address").port();
            let server = tokio::spawn(async move {
                let (probe, _) = listener.accept().await.expect("v6 probe accept");
                drop(probe);
                let (stream, _) = listener.accept().await.expect("v6 accept");
                drop(stream);
            });
            let probe = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, port));
            match tokio::time::timeout(Duration::from_secs(1), probe).await {
                Ok(Ok(stream)) => {
                    drop(stream);
                    Some((port, server))
                }
                _ => {
                    server.abort();
                    assert!(
                        std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
                        "IPv6 loopback connect unavailable"
                    );
                    None
                }
            }
        }
        Err(_) => {
            assert!(
                std::env::var_os("BEAM_REQUIRE_IPV6_TESTS").is_none(),
                "IPv6 loopback unavailable"
            );
            None
        }
    };

    // A resolver outage must not delay a destination that is already an
    // address: no `getaddrinfo` job exists to bound.
    let _held = crate::dns::hold_all_permits_for_test().await;
    let destination = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: v4_port,
    };
    let stream = dial(&destination, Duration::from_secs(2), true)
        .await
        .expect("an IPv4 literal must not wait for the DNS budget");
    drop(stream);
    v4_server.await.expect("v4 server task");

    let Some((port, server)) = v6 else {
        return;
    };
    let destination = NetLocation {
        address: Address::Ipv6(Ipv6Addr::LOCALHOST),
        port,
    };
    let stream = dial(&destination, Duration::from_secs(2), true)
        .await
        .expect("an IPv6 literal must not wait for the DNS budget");
    drop(stream);
    server.await.expect("v6 server task");
}

#[test]
fn interleave_address_families_alternates_preserves_preference_dedups_and_bounds() {
    let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
    let v6_b = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));
    let v6_c = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3), 443));
    let v4_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
    let v4_b = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 443));

    assert_eq!(
        interleave_address_families(&[v6_a, v6_b, v6_a, v6_c, v4_a, v4_b, v4_a]),
        vec![v6_a, v4_a, v6_b, v4_b, v6_c]
    );
    assert_eq!(
        interleave_address_families(&[v4_a, v4_b, v6_a]),
        vec![v4_a, v6_a, v4_b]
    );

    let many: Vec<SocketAddr> = (1..=32u16)
        .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .collect();
    assert_eq!(
        interleave_address_families(&many).len(),
        MAX_DIAL_CANDIDATES
    );
}

#[tokio::test(start_paused = true)]
async fn happy_eyeballs_fails_over_stalled_primary_within_stagger_delay() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct DropNotify(Arc<Notify>);
    impl Drop for DropNotify {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let v6_stalled = SocketAddr::from((Ipv6Addr::LOCALHOST, 10001));
    let v6_stalled_2 = SocketAddr::from((Ipv6Addr::LOCALHOST, 10002));
    let v4_healthy = SocketAddr::from((Ipv4Addr::LOCALHOST, 10003));

    let dropped = Arc::new(Notify::new());
    let attempts = Arc::new(AtomicUsize::new(0));

    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(3);
    // Two stalled IPv6 addresses before one healthy IPv4 address: interleaving
    // puts v4_healthy second, so it wins right after one 250 ms stagger delay
    // instead of waiting 2000 ms+ sequentially.
    let winner = dial_addresses_with(
        &[v6_stalled, v6_stalled_2, v4_healthy],
        deadline,
        HAPPY_EYEBALLS_DELAY,
        |addr| {
            let attempts = Arc::clone(&attempts);
            let dropped = Arc::clone(&dropped);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                if addr.is_ipv6() {
                    let _guard = DropNotify(dropped);
                    std::future::pending::<io::Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            }
        },
    )
    .await
    .expect("healthy IPv4 fallback must win");
    let elapsed = start.elapsed();

    assert_eq!(winner, v4_healthy);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        elapsed, HAPPY_EYEBALLS_DELAY,
        "stalled primary must fail over at the exact stagger delay"
    );
    timeout(Duration::from_secs(1), dropped.notified())
        .await
        .expect("losing stalled connect attempt must be aborted and dropped");
    eprintln!(
        "[responsiveness] happy_eyeballs_stalled_v6_to_v4        failover={:6.2}ms (was 2000.00ms)",
        elapsed.as_secs_f64() * 1000.0
    );
}

#[tokio::test(start_paused = true)]
async fn happy_eyeballs_fast_failure_skips_stagger_delay() {
    let refused = SocketAddr::from((Ipv6Addr::LOCALHOST, 10011));
    let healthy = SocketAddr::from((Ipv4Addr::LOCALHOST, 10012));

    let start = tokio::time::Instant::now();
    let deadline = start + Duration::from_secs(3);
    let winner = dial_addresses_with(
        &[refused, healthy],
        deadline,
        Duration::from_millis(500),
        |addr| async move {
            if addr.is_ipv6() {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "fast refused",
                ))
            } else {
                Ok(addr)
            }
        },
    )
    .await
    .expect("healthy fallback must win");
    let elapsed = start.elapsed();

    assert_eq!(winner, healthy);
    assert!(
        elapsed < Duration::from_millis(50),
        "fast primary failure must launch secondary immediately without waiting 500 ms (got {elapsed:?})"
    );
}

#[tokio::test]
async fn happy_eyeballs_healthy_primary_does_not_dial_secondary() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let attempts = Arc::new(AtomicUsize::new(0));
    let primary = SocketAddr::from((Ipv6Addr::LOCALHOST, 10021));
    let secondary = SocketAddr::from((Ipv4Addr::LOCALHOST, 10022));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);

    let winner = dial_addresses_with(
        &[primary, secondary],
        deadline,
        HAPPY_EYEBALLS_DELAY,
        |addr| {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Ok(addr)
            }
        },
    )
    .await
    .expect("primary must succeed");

    assert_eq!(winner, primary);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "a fast healthy primary must not dial the secondary address"
    );
}

#[tokio::test(start_paused = true)]
async fn happy_eyeballs_bounds_concurrent_in_flight_attempts_and_times_out() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let addrs: Vec<SocketAddr> = (1..=8u16)
        .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, 20000 + port)))
        .collect();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(120);

    let err = dial_addresses_with(&addrs, deadline, Duration::from_millis(10), |_addr| {
        let active = Arc::clone(&active);
        let peak = Arc::clone(&peak);
        async move {
            let current = active.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(current, Ordering::SeqCst);
            let _guard = ActiveGuard(active);
            std::future::pending::<io::Result<SocketAddr>>().await
        }
    })
    .await
    .expect_err("all stalled addresses must time out");

    assert!(
        matches!(err, HappyEyeballsError::Timeout),
        "destination dial must map the shared timeout: {err:?}"
    );
    assert_eq!(
        peak.load(Ordering::SeqCst),
        MAX_CONCURRENT_DIAL_ATTEMPTS,
        "in-flight dial attempts must reach and stop at {MAX_CONCURRENT_DIAL_ATTEMPTS}"
    );
}

#[tokio::test]
async fn happy_eyeballs_returns_io_error_when_all_candidates_fail() {
    let addrs = [
        SocketAddr::from((Ipv6Addr::LOCALHOST, 10031)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 10032)),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let err = dial_addresses_with(&addrs, deadline, HAPPY_EYEBALLS_DELAY, |_addr| async move {
        Err::<SocketAddr, _>(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "all refused",
        ))
    })
    .await
    .expect_err("all failing candidates must return an error");

    assert!(
        matches!(err, HappyEyeballsError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused),
        "expected ConnectionRefused IO error, got {err:?}"
    );
}

#[tokio::test]
async fn dial_fails_over_to_the_next_address() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("listener");
    let port = listener.local_addr().expect("listener address").port();
    let server = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    // Port 1 is normally refused immediately; the second address must
    // still be attempted.
    let addresses = [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let stream = dial_addresses(&addresses, deadline)
        .await
        .expect("second address must be attempted");
    assert_eq!(
        stream.peer_addr().expect("peer address").ip(),
        IpAddr::from(Ipv4Addr::LOCALHOST)
    );
    server.await.expect("server task");
}

#[tokio::test]
async fn bare_fin_is_a_half_close_not_a_fatal_relay_error() {
    let mut reader = UnexpectedEofReader;
    let mut writer = tokio::io::sink();
    let copied = copy_direction(&mut reader, &mut writer, Duration::from_secs(1), None, None)
        .await
        .expect("bare FIN must be a clean half-close");
    assert_eq!(copied, 0);
}

/// Builds one ClientHello sealed for the test server key below, with a
/// fixed client private key, random, version, timestamp, and short id.
/// The bytes are built once and shared by the tests that need a complete,
/// authenticating ClientHello record.
fn sealed_test_hello() -> &'static [u8] {
    static HELLO: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    HELLO.get_or_init(build_sealed_test_hello).as_slice()
}

fn build_sealed_test_hello() -> Vec<u8> {
    use aws_lc_rs::{aead, agreement, hkdf};
    use base64::Engine as _;

    let server_private: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode("YLxrYleugiQ4iDDvCtbKHw3SNGAlEHJO6PR-BN6ypH4")
        .expect("test server key")
        .try_into()
        .expect("32-byte test server key");
    let client_private = [0x22; 32];
    let client_secret =
        agreement::PrivateKey::from_private_key(&agreement::X25519, &client_private)
            .expect("test client key");
    let client_public = client_secret
        .compute_public_key()
        .expect("test client public key")
        .as_ref()
        .to_vec();
    let server_secret =
        agreement::PrivateKey::from_private_key(&agreement::X25519, &server_private)
            .expect("test server key parses");
    let server_public = server_secret
        .compute_public_key()
        .expect("test server public key")
        .as_ref()
        .to_vec();

    let mut random = [0u8; 32];
    for (index, byte) in random.iter_mut().enumerate() {
        *byte = index as u8;
    }

    let mut extensions = Vec::new();
    let name = b"whatsapp.net";
    let mut sni_data = Vec::new();
    sni_data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni_data.push(0);
    sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(name);
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_data);

    extensions.extend_from_slice(&0x002b_u16.to_be_bytes());
    extensions.extend_from_slice(&3_u16.to_be_bytes());
    extensions.extend_from_slice(&[2, 0x03, 0x04]);

    // supported_groups (0x000a): x25519, secp256r1, secp384r1.
    extensions.extend_from_slice(&0x000a_u16.to_be_bytes());
    extensions.extend_from_slice(&8_u16.to_be_bytes());
    extensions.extend_from_slice(&6_u16.to_be_bytes());
    extensions.extend_from_slice(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);

    // ec_point_formats (0x000b): uncompressed.
    extensions.extend_from_slice(&0x000b_u16.to_be_bytes());
    extensions.extend_from_slice(&2_u16.to_be_bytes());
    extensions.extend_from_slice(&[1, 0]);

    // signature_algorithms (0x000d).
    extensions.extend_from_slice(&0x000d_u16.to_be_bytes());
    let signature_schemes: [u16; 4] = [0x0403, 0x0804, 0x0401, 0x0501];
    extensions.extend_from_slice(&10_u16.to_be_bytes());
    extensions.extend_from_slice(&8_u16.to_be_bytes());
    for scheme in signature_schemes {
        extensions.extend_from_slice(&scheme.to_be_bytes());
    }

    let mut ks_data = Vec::new();
    ks_data.extend_from_slice(&((4 + client_public.len()) as u16).to_be_bytes());
    ks_data.extend_from_slice(&0x001d_u16.to_be_bytes());
    ks_data.extend_from_slice(&(client_public.len() as u16).to_be_bytes());
    ks_data.extend_from_slice(&client_public);
    extensions.extend_from_slice(&0x0033_u16.to_be_bytes());
    extensions.extend_from_slice(&(ks_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&ks_data);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303_u16.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    let cipher_suites = [0x1301_u16, 0x1302, 0x1303];
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&0x0301_u16.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);

    let mut shared_secret = [0u8; 32];
    agreement::agree(
        &client_secret,
        agreement::UnparsedPublicKey::new(&agreement::X25519, &server_public),
        (),
        |value| {
            shared_secret.copy_from_slice(value);
            Ok(())
        },
    )
    .expect("test key agreement");

    let mut auth_key = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20])
        .extract(&shared_secret)
        .expand(&[b"REALITY"], hkdf::HKDF_SHA256.hmac_algorithm())
        .expect("HKDF expansion")
        .fill(&mut auth_key)
        .expect("HKDF fill");

    let mut plaintext = [0u8; 16];
    plaintext[..3].copy_from_slice(&[26, 3, 27]);
    plaintext[4..8].copy_from_slice(&1_700_000_000_u32.to_be_bytes());
    plaintext[8..].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);

    let cipher = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &auth_key).expect("AES key"),
    );
    let nonce = aead::Nonce::try_assume_unique_for_key(&random[20..32]).expect("AES nonce");
    let mut sealed = plaintext.to_vec();
    cipher
        .seal_in_place_append_tag(nonce, aead::Aad::from(&record[5..]), &mut sealed)
        .expect("AES-GCM seal");
    // Record header (5) + handshake header (4) + legacy version (2) +
    // random (32) + session-id length (1).
    let session_id_offset = 5 + 4 + 2 + 32 + 1;
    assert_eq!(record[session_id_offset - 1], 32);
    record[session_id_offset..session_id_offset + 32].copy_from_slice(&sealed);
    record
}

fn test_config() -> TlsServerConfig {
    TlsServerConfig::new(
        [0x11; 32],
        vec!["0123456789abcdef".to_string()],
        vec!["whatsapp.net".to_string()],
        [0, 0, 0],
        [255, 255, 255],
        None,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
        },
        Duration::from_secs(5),
        TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        [0x22; 16],
    )
    .expect("test configuration")
    .with_allow_private_egress(true)
}

#[test]
fn replay_cache_rejects_duplicates_and_stays_bounded() {
    let window = Some(Duration::from_secs(60));
    let cache = ReplayCache::new(window);
    let now = Instant::now();
    let wall = 1_000_000;
    // Shard 15 takes 255 loop entries below, so the 256th slot stays free here.
    let id = [0xF7u8; 32];
    assert_eq!(cache.phase(id, now), ReplayPhase::Unseen);
    assert!(cache.try_reserve_at(id, now));
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::InFlight { reservations: 1 }
    );
    assert_eq!(
        cache.insert_at(id, wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::Settled {
            deadline: replay_deadline(wall, now, Some(u64::from(wall)), window),
            reservations: 0,
        }
    );
    assert!(!cache.try_reserve_at(id, now));
    let mut oldest = [0u8; 32];
    for index in 0..REPLAY_CACHE_CAPACITY - 1 {
        let mut next = [0u8; 32];
        // Spread entries round-robin across shards so no shard exceeds its
        // share of the total bound; the low bytes keep every id distinct.
        next[0] = ((index % REPLAY_SHARDS) as u8) << 4;
        next[8..16].copy_from_slice(&(index as u64).to_be_bytes());
        assert_eq!(
            cache.insert_at(next, wall, now, Some(u64::from(wall))),
            ReplayInsert::Inserted,
            "entry {index} must fit the cache"
        );
        if index == 0 {
            oldest = next;
        }
    }
    let mut extra = [0xffu8; 32];
    extra[..8].copy_from_slice(&(REPLAY_CACHE_CAPACITY as u64).to_be_bytes());
    assert_eq!(
        cache.insert_at(extra, wall, now, Some(u64::from(wall))),
        ReplayInsert::Full,
        "a full cache must reject, not evict"
    );
    let stats = cache.stats(now);
    assert_eq!(stats.entries, REPLAY_CACHE_CAPACITY);
    assert_eq!(stats.in_flight, 0);
    assert_eq!(cache.heap_len(), REPLAY_CACHE_CAPACITY);
    assert!(
        !cache.try_reserve_at(oldest, now),
        "the oldest live id must not be evicted"
    );
}

#[test]
fn replay_cache_uses_the_configured_capacity() {
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 2);
    let now = Instant::now();
    let wall = 1_000_000;
    // Capacity 2 splits into one slot in shard 0 and one in shard 1.
    assert_eq!(
        cache.insert_at([0x00; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.insert_at([0x10; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.insert_at([0x20; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
    assert_eq!(cache.stats(now).entries, 2);
    assert_eq!(cache.heap_len(), 2);
}

#[test]
fn replay_entry_expires_at_timestamp_plus_window() {
    let window = Duration::from_secs(300);
    let cache = ReplayCache::with_capacity(Some(window), 2);
    let now = Instant::now();
    let base: u32 = 1_000_000;
    let wall = u64::from(base);
    assert_eq!(
        cache.insert_at([0x04; 32], base, now, Some(wall)),
        ReplayInsert::Inserted
    );
    // difference == window is still accepted by check_timestamp.
    cache.expire(now + window);
    assert_ne!(
        cache.phase([0x04; 32], now + window),
        ReplayPhase::Unseen,
        "the boundary second must stay cached"
    );
    cache.expire(now + window + REPLAY_RETENTION_SLACK);
    assert_eq!(
        cache.phase([0x04; 32], now + window + REPLAY_RETENTION_SLACK),
        ReplayPhase::Unseen
    );
    let next_timestamp = base + u32::try_from(window.as_secs()).expect("test window fits u32") + 1;
    let next_wall = u64::from(next_timestamp);
    assert_eq!(
        cache.insert_at(
            [4; 32],
            next_timestamp,
            now + window + REPLAY_RETENTION_SLACK,
            Some(next_wall)
        ),
        ReplayInsert::Inserted
    );
}

#[test]
fn replay_deadline_covers_the_timestamp_window() {
    let now = Instant::now();
    let window = Some(Duration::from_secs(300));
    let base: u32 = 1_000_000;
    let wall = u64::from(base);
    let retention = |timestamp: u32| {
        replay_deadline(timestamp, now, Some(wall), window).saturating_duration_since(now)
    };
    assert_eq!(retention(base), Duration::from_secs(301));
    assert_eq!(retention(base + 300), Duration::from_secs(601));
    assert_eq!(retention(base - 300), Duration::from_secs(1));
    assert_eq!(retention(base - 301), Duration::from_secs(1));
    assert_eq!(
        replay_deadline(base, now, None, window).saturating_duration_since(now),
        Duration::from_secs(601)
    );
    assert_eq!(
        replay_deadline(base, now, Some(wall), None).saturating_duration_since(now),
        Duration::from_secs(300)
    );
}

#[test]
fn replay_deadline_handles_an_unrepresentable_window() {
    let now = Instant::now();
    let base: u32 = 1_000_000;
    let deadline = replay_deadline(base, now, Some(u64::from(base)), Some(Duration::MAX));
    assert!(deadline >= now, "an extreme window must not panic");
    let without_wall = replay_deadline(base, now, None, Some(Duration::MAX));
    assert!(
        without_wall >= now,
        "an extreme window without wall time must not panic"
    );
}

#[test]
fn replay_cache_limits_in_flight_duplicates() {
    let cache = ReplayCache::new(Some(Duration::from_secs(60)));
    let now = Instant::now();
    let id = [9u8; 32];
    for _ in 0..REPLAY_MAX_IN_FLIGHT_PER_ID {
        assert!(cache.try_reserve_at(id, now));
    }
    assert!(!cache.try_reserve_at(id, now));
    cache.release(id);
    assert!(cache.try_reserve_at(id, now));
    assert_eq!(cache.stats(now).in_flight, 1);
    assert_eq!(
        cache.insert_at(id, 1_000_000, now, Some(1_000_000)),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.stats(now).in_flight,
        1,
        "the other reservations remain outstanding after settlement"
    );
    assert!(!cache.try_reserve_at(id, now));
    for _ in 0..REPLAY_MAX_IN_FLIGHT_PER_ID - 1 {
        cache.release(id);
    }
    assert_eq!(cache.stats(now).in_flight, 0);
}

#[test]
fn failed_replay_insert_keeps_the_in_flight_bound() {
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 1);
    let now = Instant::now();
    let wall = 1_000_000;
    assert_eq!(
        cache.insert_at([0x01; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert!(cache.try_reserve_at([9; 32], now));
    assert_eq!(
        cache.insert_at([9; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Full,
        "a full cache must reject"
    );
    assert_eq!(
        cache.phase([9; 32], now),
        ReplayPhase::InFlight { reservations: 1 },
        "a rejected insert must not erase another copy's reservation"
    );
    for _ in 0..REPLAY_MAX_IN_FLIGHT_PER_ID - 1 {
        assert!(cache.try_reserve_at([9; 32], now));
    }
    assert!(
        !cache.try_reserve_at([9; 32], now),
        "the fifth copy must be rejected"
    );
    assert_eq!(
        cache.insert_at([0x01; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Duplicate,
        "a settled id must still reject"
    );
    assert_eq!(cache.stats(now).entries, 1);
    for _ in 0..REPLAY_MAX_IN_FLIGHT_PER_ID {
        cache.release([9; 32]);
    }
    assert_eq!(cache.phase([9; 32], now), ReplayPhase::Unseen);
    assert_eq!(cache.stats(now).in_flight, 0);
}

#[test]
fn replay_phase_transitions_are_explicit() {
    let window = Some(Duration::from_secs(60));
    let cache = ReplayCache::new(window);
    let now = Instant::now();
    let wall = 1_000_000;
    let id = [5u8; 32];
    assert_eq!(cache.phase(id, now), ReplayPhase::Unseen);
    assert!(cache.try_reserve_at(id, now));
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::InFlight { reservations: 1 }
    );
    assert!(cache.try_reserve_at(id, now));
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::InFlight { reservations: 2 }
    );
    cache.release(id);
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::InFlight { reservations: 1 }
    );
    let deadline = replay_deadline(wall, now, Some(u64::from(wall)), window);
    assert_eq!(
        cache.insert_at(id, wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.phase(id, now),
        ReplayPhase::Settled {
            deadline,
            reservations: 0
        }
    );
    assert!(!cache.try_reserve_at(id, now));
    assert_eq!(
        cache.insert_at(id, wall, now, Some(u64::from(wall))),
        ReplayInsert::Duplicate
    );
    cache.expire(now + Duration::from_secs(61));
    assert_eq!(
        cache.phase(id, now + Duration::from_secs(61)),
        ReplayPhase::Unseen
    );
}

#[test]
fn replay_first_wins_survives_timestamp_deadline_expiry() {
    let window = Some(Duration::from_secs(300));
    let cache = ReplayCache::with_capacity(window, 2);
    let now = Instant::now();
    let base: u32 = 1_000_000;
    let wall = u64::from(base);
    let id = [0x06u8; 32];
    // Two copies of a ClientHello aged to the last accepted second.
    assert!(cache.try_reserve_at(id, now));
    assert!(cache.try_reserve_at(id, now));
    let aged = base - 300;
    assert_eq!(
        cache.insert_at(id, aged, now, Some(wall)),
        ReplayInsert::Inserted
    );
    // The timestamp deadline is one second, but the second copy is still
    // in flight. The settled marker must outlive it.
    let later = now + Duration::from_secs(2);
    assert_eq!(
        cache.insert_at(id, aged, later, Some(wall + 2)),
        ReplayInsert::Duplicate
    );
    cache.release_at(id, later);
    assert_eq!(
        cache.phase(id, later),
        ReplayPhase::Unseen,
        "the last release removes the drained marker after expiry"
    );
}

#[test]
fn replay_stats_track_settled_and_in_flight() {
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 2);
    let now = Instant::now();
    let wall = 1_000_000;
    assert!(cache.try_reserve_at([1; 32], now));
    assert_eq!(
        cache.insert_at([1; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert!(cache.try_reserve_at([2; 32], now));
    let stats = cache.stats(now);
    assert_eq!(stats.entries, 1);
    assert_eq!(stats.in_flight, 1);
    assert_eq!(stats.capacity, 2);
    cache.release([2; 32]);
    assert_eq!(cache.stats(now).in_flight, 0);
}

#[test]
fn replay_counters_match_states() {
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 4);
    let now = Instant::now();
    let wall = 1_000_000;
    assert!(cache.try_reserve_at([1; 32], now));
    assert_eq!(
        cache.insert_at([1; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert!(cache.try_reserve_at([2; 32], now));
    assert!(cache.try_reserve_at([2; 32], now));
    assert!(cache.try_reserve_at([3; 32], now));
    let stats = cache.stats(now);
    assert_eq!(stats.in_flight, cache.in_flight_states());
    assert_eq!(stats.entries, cache.heap_len());
    cache.release([2; 32]);
    cache.release([2; 32]);
    cache.release([3; 32]);
    let after = now + Duration::from_secs(61);
    let stats = cache.stats(after);
    assert_eq!(stats.entries, 0);
    assert_eq!(cache.heap_len(), 0);
    assert_eq!(stats.in_flight, 0);
}

#[test]
fn replay_insert_full_does_not_drop_a_reservation() {
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 1);
    let now = Instant::now();
    let wall = 1_000_000;
    assert_eq!(
        cache.insert_at([0x01; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert!(cache.try_reserve_at([0x02; 32], now));
    assert_eq!(
        cache.insert_at([0x02; 32], wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
    assert_eq!(
        cache.phase([0x02; 32], now),
        ReplayPhase::InFlight { reservations: 1 }
    );
    assert_eq!(cache.stats(now).in_flight, 1);
    cache.release([0x02; 32]);
    assert_eq!(cache.phase([0x02; 32], now), ReplayPhase::Unseen);
}

#[test]
fn replay_cache_shards_share_one_capacity_bound() {
    // 32 inserts round-robin across all 16 shards: two per shard.
    let cache = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 32);
    let now = Instant::now();
    let wall = 1_000_000;
    let mut first = [0u8; 32];
    for shard in 0..16_u8 {
        for copy in [0x00_u8, 0x01] {
            let mut id = [0u8; 32];
            id[0] = (shard << 4) | copy;
            if shard == 0 && copy == 0x00 {
                first = id;
            }
            assert_eq!(
                cache.insert_at(id, wall, now, Some(u64::from(wall))),
                ReplayInsert::Inserted,
                "shard {shard} copy {copy} must fit"
            );
        }
    }
    let stats = cache.stats(now);
    assert_eq!(stats.entries, 32);
    assert_eq!(stats.capacity, 32);
    assert_eq!(cache.heap_len(), 32);
    // Every shard is full, so any further id is rejected without eviction.
    let mut extra = [0xF0u8; 32];
    assert_eq!(
        cache.insert_at(extra, wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
    extra[0] = 0x00;
    assert_eq!(
        cache.insert_at(extra, wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
    // A settled id in another shard is still a duplicate, not a capacity event.
    assert_eq!(
        cache.insert_at(first, wall, now, Some(u64::from(wall))),
        ReplayInsert::Duplicate
    );
    assert!(!cache.try_reserve_at(first, now));
    assert_eq!(cache.stats(now).entries, 32);
}

#[test]
fn replay_cache_shards_reserve_concurrently() {
    use std::sync::Arc;

    let cache = Arc::new(ReplayCache::with_capacity(
        Some(Duration::from_secs(60)),
        64,
    ));
    let now = Instant::now();
    std::thread::scope(|scope| {
        for shard in 0..16_u8 {
            let cache = Arc::clone(&cache);
            scope.spawn(move || {
                let mut id = [0u8; 32];
                id[0] = shard << 4;
                assert!(cache.try_reserve_at(id, now));
                assert_eq!(
                    cache.insert_at(id, 1_000_000, now, Some(1_000_000)),
                    ReplayInsert::Inserted
                );
            });
        }
    });
    let stats = cache.stats(now);
    assert_eq!(stats.entries, 16);
    assert_eq!(stats.in_flight, 0);
}

#[test]
fn replay_cache_small_capacity_and_skewed_ids_honor_exact_global_bound() {
    // Capacity < REPLAY_SHARDS must still admit any id regardless of shard.
    let small = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 2);
    let now = Instant::now();
    let wall = 1_000_000;
    let id_a = [0xF0; 32];
    let id_b = [0xE0; 32];
    let id_c = [0xD0; 32];
    assert_eq!(
        small.insert_at(id_a, wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        small.insert_at(id_b, wall, now, Some(u64::from(wall))),
        ReplayInsert::Inserted
    );
    assert_eq!(
        small.insert_at(id_c, wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
    // After expiry across shards, a new insert succeeds without manual expire().
    let later = now + Duration::from_secs(62);
    assert_eq!(
        small.insert_at(id_c, wall + 62, later, Some(u64::from(wall + 62))),
        ReplayInsert::Inserted
    );

    // Skewed ids sharing the same prefix byte must still fill exact capacity.
    let skewed = ReplayCache::with_capacity(Some(Duration::from_secs(60)), 64);
    for i in 0..64_u8 {
        let mut id = [0xAA; 32];
        id[31] = i;
        assert_eq!(
            skewed.insert_at(id, wall, now, Some(u64::from(wall))),
            ReplayInsert::Inserted
        );
    }
    let mut overflow = [0xAA; 32];
    overflow[31] = 64;
    assert_eq!(
        skewed.insert_at(overflow, wall, now, Some(u64::from(wall))),
        ReplayInsert::Full
    );
}

#[test]
fn replay_full_path_expires_all_shards_before_returning_full() {
    // Two entries expire 20 ms apart (synthetic clock), and the second
    // probe lands 20 ms after the first probe's cold `Full` -- inside the
    // removed 50 ms full-sweep cooldown. This fails against the old
    // throttled path: the first probe took the full-sweep branch (stamping
    // `last_full_sweep_ms`, never advancing `expire_cursor`), so the
    // second probe was throttled to expiring only the rotating shard
    // `cursor.fetch_add(1) & 15 == 0`, plus its own shard via the first
    // attempt. The second victim is placed in neither shard, so the old
    // code kept `total_settled == capacity` and returned `Full` despite
    // the expiry. The current cold path expires every shard before
    // deciding, so it admits the second probe.
    //
    // A zero window makes retention `window + slack == 1s`, so inserting
    // the victims 20 ms apart puts their deadlines 20 ms apart.
    let cache = ReplayCache::with_capacity(Some(Duration::ZERO), 2);
    let wall: u64 = 1_000_000;

    // Shard assignment is keyed by a per-instance random hasher, so search
    // candidate ids for the shard placement this scenario needs instead
    // of assuming any id lands in a particular shard.
    fn pick_id(
        cache: &ReplayCache,
        used: &mut Vec<[u8; 32]>,
        want: impl Fn(usize) -> bool,
    ) -> [u8; 32] {
        for n in 0..8192_u32 {
            let mut id = [0xA5u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            if !used.contains(&id) && want(cache.shard_index(&id)) {
                used.push(id);
                return id;
            }
        }
        panic!("no candidate id in a suitable shard within the search bound");
    }

    let mut used: Vec<[u8; 32]> = Vec::new();
    let first_victim = pick_id(&cache, &mut used, |_| true);
    // Not shard 0: the old rotating cursor's first throttled stop.
    let second_victim = pick_id(&cache, &mut used, |shard| shard != 0);
    let first_probe = pick_id(&cache, &mut used, |shard| {
        shard != cache.shard_index(&first_victim)
    });
    let second_probe = pick_id(&cache, &mut used, |shard| {
        shard != 0 && shard != cache.shard_index(&second_victim)
    });
    assert_ne!(cache.shard_index(&second_victim), 0);
    assert_ne!(
        cache.shard_index(&second_probe),
        cache.shard_index(&second_victim)
    );
    assert_ne!(
        cache.shard_index(&first_probe),
        cache.shard_index(&first_victim)
    );

    let t0 = Instant::now();
    let first_deadline = t0 + Duration::from_secs(1);
    let second_deadline = first_deadline + Duration::from_millis(20);
    let stamp = u32::try_from(wall).expect("wall fits u32");
    assert_eq!(
        cache.insert_at(first_victim, stamp, t0, Some(wall)),
        ReplayInsert::Inserted
    );
    assert_eq!(
        cache.insert_at(
            second_victim,
            stamp,
            t0 + Duration::from_millis(20),
            Some(wall)
        ),
        ReplayInsert::Inserted
    );

    // First expiry: 5 ms past the first victim's deadline, 15 ms before
    // the second's. The cache is full and the freed slot is only in a
    // sibling shard, so admission depends on the cold all-shard sweep.
    // (No stats/expire call at or after the second deadline before the
    // second probe: that itself would expire every shard and mask the
    // throttle regression this test pins.)
    let first_probe_at = first_deadline + Duration::from_millis(5);
    assert!(first_probe_at < second_deadline);
    assert_eq!(
        cache.insert_at(first_probe, stamp + 1, first_probe_at, Some(wall + 1)),
        ReplayInsert::Inserted,
        "first post-expiry probe must be admitted via the all-shard sweep"
    );
    assert_eq!(cache.stats(first_probe_at).entries, 2);

    // Second expiry, 20 ms after the first probe (inside the old 50 ms
    // cooldown) and 5 ms past the second victim's deadline. The freed
    // slot is only in that victim's sibling shard, so throttled
    // single-shard (rotating or own-shard) expiry would miss it and
    // wrongly return `Full`.
    let second_probe_at = first_probe_at + Duration::from_millis(20);
    assert!(second_probe_at > second_deadline);
    assert_eq!(
        cache.insert_at(second_probe, stamp + 1, second_probe_at, Some(wall + 1)),
        ReplayInsert::Inserted,
        "second expiry within 20 ms must be found by expiring all shards \
         before returning Full"
    );
    assert_eq!(cache.stats(second_probe_at).entries, 2);
}

#[tokio::test]
async fn dial_rejects_a_zero_port_without_a_lookup() {
    let destination = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: 0,
    };
    let error = dial(&destination, Duration::from_millis(50), false)
        .await
        .expect_err("port zero is not routable");
    assert!(matches!(
        error,
        TlsServerError::InvalidDestination {
            reason: "port must be non-zero"
        }
    ));

    // A domain destination is rejected before any DNS work.
    let domain = NetLocation {
        address: Address::Domain("localhost".to_owned()),
        port: 0,
    };
    assert!(matches!(
        dial(&domain, Duration::from_millis(50), false).await,
        Err(TlsServerError::InvalidDestination { .. })
    ));
}

#[tokio::test]
async fn an_idle_cover_relay_closes_normally() {
    // An unauthenticated probe that stops sending ends at the idle
    // deadline. That is a normal close, not a failed cover relay.
    let (client, _client_peer) = tokio::io::duplex(1024);
    let (cover, _cover_peer) = tokio::io::duplex(1024);
    let outcome = relay_cover_bidirectional(
        client,
        cover,
        Duration::from_millis(50),
        Duration::from_secs(5),
        None,
    )
    .await
    .expect("an idle cover relay is not a failure");
    assert_eq!(outcome, ConnectionOutcome::IdleClosed { path: "cover" });
}

#[test]
fn a_cover_read_timeout_is_an_idle_close() {
    let outcome = cover_outcome(Err(TlsServerError::Timeout {
        stage: "relay read",
    }))
    .expect("a read timeout is an idle close");
    assert_eq!(outcome, ConnectionOutcome::IdleClosed { path: "cover" });
}

#[test]
fn a_cover_write_timeout_keeps_its_stage() {
    // The sink stopped accepting for the whole idle window: the probe was
    // truncated, so this is not a normal idle close.
    let error = cover_outcome(Err(TlsServerError::Timeout {
        stage: "relay write",
    }))
    .expect_err("a write timeout is not an idle close");
    assert!(
        matches!(
            error,
            TlsServerError::Timeout {
                stage: "relay write"
            }
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn a_cover_shutdown_timeout_keeps_its_stage() {
    // The final record could not be flushed: the probe was truncated, so
    // this is not a normal idle close.
    let error = cover_outcome(Err(TlsServerError::Timeout {
        stage: "relay shutdown",
    }))
    .expect_err("a shutdown timeout is not an idle close");
    assert!(
        matches!(
            error,
            TlsServerError::Timeout {
                stage: "relay shutdown"
            }
        ),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn bidirectional_relay_keeps_a_one_way_transfer_alive() {
    let (left, mut left_peer) = tokio::io::duplex(1024);
    let (right, mut right_peer) = tokio::io::duplex(1024);
    let task = tokio::spawn(relay_bidirectional(
        left,
        right,
        Duration::from_millis(100),
        None,
    ));

    for _ in 0..5 {
        left_peer.write_all(b"x").await.expect("left write");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        !task.is_finished(),
        "the idle download direction must not cancel an active upload"
    );
    left_peer.shutdown().await.expect("left shutdown");
    right_peer.shutdown().await.expect("right shutdown");

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("relay did not finish")
        .expect("relay task panicked");
    assert!(result.is_ok(), "relay failed: {result:?}");
}

#[tokio::test]
async fn a_stalled_write_is_cut_when_the_connection_is_idle() {
    let (mut reader, mut feed) = tokio::io::duplex(64);
    // The sink peer never reads, so the writer stops accepting bytes.
    let (mut writer, _sink) = tokio::io::duplex(64);
    let activity = Arc::new(RelayActivity::new());
    let clock = Arc::clone(&activity);
    let task = tokio::spawn(async move {
        copy_direction(
            &mut reader,
            &mut writer,
            Duration::from_millis(50),
            Some(&clock),
            None,
        )
        .await
    });

    feed.write_all(&[0x7a; 128]).await.expect("feed");
    let result = timeout(Duration::from_secs(1), task)
        .await
        .expect("an idle connection must cut the stalled write")
        .expect("relay task panicked");
    assert!(
        matches!(
            result,
            Err(TlsServerError::Timeout {
                stage: "relay write"
            })
        ),
        "an idle connection must fail as a write timeout, got {result:?}"
    );
}

#[tokio::test]
async fn a_stalled_write_without_a_shared_clock_is_cut() {
    // Only this direction's own progress can re-arm the deadline without a
    // shared clock, so a stalled sink must end the relay, not retry forever.
    let (mut reader, mut feed) = tokio::io::duplex(64);
    // The sink peer never reads, so the writer stops accepting bytes.
    let (mut writer, _sink) = tokio::io::duplex(64);
    let task = tokio::spawn(async move {
        copy_direction(
            &mut reader,
            &mut writer,
            Duration::from_millis(50),
            None,
            None,
        )
        .await
    });

    feed.write_all(&[0x7a; 128]).await.expect("feed");
    let result = timeout(Duration::from_secs(1), task)
        .await
        .expect("a stalled write must not retry forever")
        .expect("relay task panicked");
    assert!(
        matches!(
            result,
            Err(TlsServerError::Timeout {
                stage: "relay write"
            })
        ),
        "a stalled write without a shared clock must time out, got {result:?}"
    );
}

#[tokio::test]
async fn a_stalled_write_survives_an_active_opposite_direction() {
    let (left, left_peer) = tokio::io::duplex(1024);
    let (right, right_peer) = tokio::io::duplex(1024);
    let (mut left_peer_read, mut left_peer_write) = tokio::io::split(left_peer);
    // The upload sink is never read, so its buffer fills.
    let (_right_peer_read, mut right_peer_write) = tokio::io::split(right_peer);
    let idle = Duration::from_millis(50);
    let task = tokio::spawn(relay_bidirectional(left, right, idle, None));

    let upload = tokio::spawn(async move {
        loop {
            if left_peer_write.write_all(&[b'y'; 1024]).await.is_err() {
                break;
            }
        }
    });
    // The download direction keeps the shared activity clock recent.
    let download = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        loop {
            if right_peer_write.write_all(b"x").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            if left_peer_read.read(&mut buffer).await.is_err() {
                break;
            }
        }
    });

    tokio::time::sleep(idle * 5).await;
    assert!(
        !task.is_finished(),
        "a blocked write must not cut a connection whose other direction is active"
    );

    // Once the opposite direction stops, the connection is idle and the
    // stalled write must end the relay.
    download.abort();
    let result = timeout(Duration::from_secs(1), task)
        .await
        .expect("an idle connection must end the stalled write")
        .expect("relay task panicked");
    assert!(
        matches!(result, Err(TlsServerError::Timeout { .. })),
        "an idle connection must end the relay, got {result:?}"
    );
    upload.abort();
}

#[tokio::test]
async fn an_idle_relay_read_times_out() {
    let mut reader = StalledReader;
    let mut writer = SpyWriter::default();
    let idle = Duration::from_millis(50);
    let started = Instant::now();
    let result = copy_direction(&mut reader, &mut writer, idle, None, None).await;
    assert!(
        matches!(
            result,
            Err(TlsServerError::Timeout {
                stage: "relay read"
            })
        ),
        "a fully idle relay must fail as a read timeout, got {result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the idle deadline must fire promptly"
    );
    assert_eq!(
        writer.shutdowns, 0,
        "a timed-out relay must not half-close the writer"
    );
}

#[tokio::test]
async fn an_idle_read_survives_while_the_sibling_direction_is_active() {
    // The read side stalls, but the opposite direction keeps the shared clock
    // recent across several idle windows. Every fired deadline must re-arm
    // instead of cutting the relay.
    let activity = std::sync::Arc::new(RelayActivity::new());
    let idle = Duration::from_millis(100);
    let mut reader = StalledReader;
    let mut writer = SpyWriter::default();
    let clock = std::sync::Arc::clone(&activity);
    let task = tokio::spawn(async move {
        copy_direction(&mut reader, &mut writer, idle, Some(&clock), None).await
    });

    for _ in 0..6 {
        activity.touch();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !task.is_finished(),
        "a stalled read must survive while its sibling direction is active"
    );

    // Once the sibling goes quiet, the next fired deadline must end the relay.
    let result = timeout(Duration::from_secs(1), task)
        .await
        .expect("an idle relay must finish")
        .expect("relay task panicked");
    assert!(
        matches!(
            result,
            Err(TlsServerError::Timeout {
                stage: "relay read"
            })
        ),
        "an idle relay must fail as a read timeout, got {result:?}"
    );
}

#[tokio::test]
async fn a_stalled_splice_write_survives_a_recent_shared_clock() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    let (source, mut source_peer) = UnixStream::pair().expect("source pair");
    let (sink, _sink_peer) = UnixStream::pair().expect("sink pair");
    let activity = Arc::new(RelayActivity::new());
    let idle = Duration::from_millis(200);
    let config = splice_config(idle, 16 * 1024);

    // `_sink_peer` never reads, so the one-way relay fills the socket and
    // cannot make progress.
    let feeder = std::thread::spawn(move || {
        let data = [0u8; 64 * 1024];
        while source_peer.write_all(&data).is_ok() {}
    });
    let heartbeat_for = Duration::from_millis(600);
    let heartbeat = tokio::spawn({
        let activity = Arc::clone(&activity);
        async move {
            let deadline = tokio::time::Instant::now() + heartbeat_for;
            while tokio::time::Instant::now() < deadline {
                activity.touch();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    });

    let started = std::time::Instant::now();
    let source_fd: OwnedFd = source.into();
    let sink_fd: OwnedFd = sink.into();
    beam_sys::set_nonblocking(source_fd.as_raw_fd()).expect("nonblocking source");
    beam_sys::set_nonblocking(sink_fd.as_raw_fd()).expect("nonblocking sink");
    let relay_activity = Arc::clone(&activity);
    let relay = tokio::spawn(async move {
        copy_one_way_async_with_metrics(source_fd, sink_fd, &config, Some(&relay_activity), None)
            .await
    });
    let result = timeout(Duration::from_secs(5), relay)
        .await
        .expect("the stalled splice must end after the shared clock goes stale")
        .expect("splice task");
    heartbeat.abort();
    assert!(
        started.elapsed() >= heartbeat_for,
        "the splice must not cut a direction while the shared clock is recent: {:?}",
        started.elapsed()
    );
    assert_eq!(
        result
            .expect_err("a stalled splice sink must time out")
            .kind(),
        io::ErrorKind::TimedOut
    );
    feeder.join().expect("feeder thread");
}

#[tokio::test]
async fn handoff_waits_for_the_completed_read_to_be_written() {
    struct HandoffReader {
        chunk: &'static [u8],
        handoff: watch::Sender<bool>,
        fired: bool,
    }

    impl AsyncRead for HandoffReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.fired {
                return Poll::Ready(Ok(()));
            }
            this.fired = true;
            buf.put_slice(this.chunk);
            // The handoff is published in the same poll that completes the
            // read, so the write below races the notification.
            let _ = this.handoff.send(true);
            Poll::Ready(Ok(()))
        }
    }

    let (handoff, mut handoff_rx) = watch::channel(false);
    let mut reader = HandoffReader {
        chunk: b"final-bytes",
        handoff,
        fired: false,
    };
    let mut writer = Vec::new();
    let (copied, raw_read) = copy_direction_until_handoff(
        &mut reader,
        &mut writer,
        Duration::from_millis(50),
        &mut handoff_rx,
        None,
        None,
    )
    .await
    .expect("relay until handoff");

    assert!(raw_read, "the handoff must be observed");
    assert_eq!(copied, 11);
    assert_eq!(
        writer, b"final-bytes",
        "the completed read must reach the writer before raw mode"
    );
}

/// Sink that records whether the relay shut it down.
#[derive(Default)]
struct SpyWriter {
    written: Vec<u8>,
    shutdowns: usize,
}

impl AsyncWrite for SpyWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

/// Source that never produces another byte.
struct StalledReader;

impl AsyncRead for StalledReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// Source that closes without sending anything.
struct ClosedReader;

impl AsyncRead for ClosedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Source that hands out one chunk and then stalls.
struct ChunkReader {
    chunk: &'static [u8],
    sent: bool,
}

impl AsyncRead for ChunkReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.sent {
            return Poll::Pending;
        }
        self.sent = true;
        buf.put_slice(self.chunk);
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_published_handoff_skips_the_shutdown() {
    let (_handoff, mut handoff_rx) = watch::channel(true);
    let mut reader = StalledReader;
    let mut writer = SpyWriter::default();

    let (copied, raw_read) = timeout(
        Duration::from_secs(5),
        copy_direction_until_handoff(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            &mut handoff_rx,
            None,
            None,
        ),
    )
    .await
    .expect("an armed handoff must not wait for a read")
    .expect("relay until handoff");

    assert_eq!(copied, 0);
    assert!(raw_read);
    assert_eq!(
        writer.shutdowns, 0,
        "the caller keeps writing the socket after a raw handoff"
    );
}

#[tokio::test]
async fn a_handoff_published_while_a_read_blocks_skips_the_shutdown() {
    let (handoff, mut handoff_rx) = watch::channel(false);
    let mut reader = StalledReader;
    let mut writer = SpyWriter::default();
    let publisher = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = handoff.send(true);
    });

    let (copied, raw_read) = timeout(
        Duration::from_secs(5),
        copy_direction_until_handoff(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            &mut handoff_rx,
            None,
            None,
        ),
    )
    .await
    .expect("the handoff must wake the blocked read")
    .expect("relay until handoff");

    publisher.await.expect("publisher task");
    assert_eq!(copied, 0);
    assert!(raw_read);
    assert_eq!(writer.shutdowns, 0);
}

#[tokio::test]
async fn a_closed_reader_before_the_handoff_shuts_the_writer_down() {
    let (_handoff, mut handoff_rx) = watch::channel(false);
    let mut reader = ClosedReader;
    let mut writer = SpyWriter::default();

    let (copied, raw_read) = copy_direction_until_handoff(
        &mut reader,
        &mut writer,
        Duration::from_millis(50),
        &mut handoff_rx,
        None,
        None,
    )
    .await
    .expect("relay until handoff");

    assert_eq!(copied, 0);
    assert!(!raw_read, "a peer close is not a raw handoff");
    assert_eq!(writer.shutdowns, 1, "the half-close must be forwarded");
}

#[tokio::test]
async fn a_promoted_copy_hands_over_without_shutting_the_writer_down() {
    let mut reader = ChunkReader {
        chunk: b"data",
        sent: false,
    };
    let mut writer = SpyWriter::default();

    let (copied, promoted) = timeout(
        Duration::from_secs(5),
        copy_direction_bounded(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            None,
            Some(4),
            None,
        ),
    )
    .await
    .expect("promotion must not wait for a read")
    .expect("bounded copy");

    assert_eq!(copied, 4);
    assert!(promoted);
    assert_eq!(writer.written, b"data");
    assert_eq!(
        writer.shutdowns, 0,
        "splice takes over the socket the writer still owns"
    );
}

#[tokio::test]
async fn a_stopped_relay_ends_the_copy_and_shuts_the_writer_down() {
    let activity = RelayActivity::new();
    activity.stop();
    let mut reader = StalledReader;
    let mut writer = SpyWriter::default();

    let (copied, promoted) = timeout(
        Duration::from_secs(5),
        copy_direction_bounded(
            &mut reader,
            &mut writer,
            Duration::from_secs(30),
            Some(&activity),
            None,
            None,
        ),
    )
    .await
    .expect("a stopped relay must not wait for a read")
    .expect("bounded copy");

    assert_eq!((copied, promoted), (0, false));
    assert_eq!(writer.shutdowns, 1);
}

#[tokio::test]
async fn the_plain_copy_shuts_the_writer_down_at_eof() {
    let mut reader = ClosedReader;
    let mut writer = SpyWriter::default();

    let copied = copy_direction(
        &mut reader,
        &mut writer,
        Duration::from_millis(50),
        None,
        None,
    )
    .await
    .expect("plain copy");

    assert_eq!(copied, 0);
    assert_eq!(writer.shutdowns, 1);
}

#[tokio::test]
async fn cover_relays_with_async_copy() {
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().expect("cover address").port();
    let cover_task = tokio::spawn(async move {
        let (mut cover, _) = cover_listener.accept().await.expect("cover accept");
        let mut record = [0u8; 5];
        cover.read_exact(&mut record).await.expect("cover read");
        assert_eq!(&record, b"hello");
        cover.write_all(b"world").await.expect("cover write");
        cover.shutdown().await.expect("cover shutdown");
    });

    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: cover_port,
    };
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let proxy =
        tokio::spawn(async move { forward_to_cover(client, b"hello", false, None, &config).await });
    let mut peer = connect.await.expect("connect task");

    let mut response = [0u8; 5];
    timeout(Duration::from_secs(2), peer.read_exact(&mut response))
        .await
        .expect("fallback relay response")
        .expect("fallback relay read");
    assert_eq!(&response, b"world");
    peer.shutdown().await.expect("peer shutdown");

    let outcome = timeout(Duration::from_secs(2), proxy)
        .await
        .expect("fallback relay did not finish")
        .expect("fallback relay task");
    assert!(matches!(outcome, Ok(ConnectionOutcome::CoverForwarded)));
    cover_task.await.expect("cover task");
}

#[tokio::test(start_paused = true)]
async fn cover_relay_is_cut_at_its_maximum_lifetime() {
    let (probe, mut probe_peer) = tokio::io::duplex(1024);
    let (cover, mut cover_peer) = tokio::io::duplex(1024);
    let idle = Duration::from_secs(30);
    let lifetime = Duration::from_millis(100);
    let relay = tokio::spawn(relay_cover_bidirectional(
        probe, cover, idle, lifetime, None,
    ));

    // Keep both directions active: the idle timeout alone would let this
    // relay hold its cover permit for `idle`.
    let started = tokio::time::Instant::now();
    let traffic = tokio::spawn(async move {
        let mut buffer = [0u8; 16];
        loop {
            if probe_peer.write_all(b"probe").await.is_err() {
                break;
            }
            if cover_peer.write_all(b"cover").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            if cover_peer.read(&mut buffer).await.is_err()
                || probe_peer.read(&mut buffer).await.is_err()
            {
                break;
            }
        }
    });

    let outcome = timeout(Duration::from_secs(1), relay)
        .await
        .expect("an active cover relay must be cut at its maximum lifetime")
        .expect("cover relay task");
    assert!(outcome.is_ok(), "cover relay failed: {outcome:?}");
    assert!(
        started.elapsed() < idle,
        "the relay must end at the lifetime bound, not the idle timeout"
    );
    traffic.abort();
}

#[tokio::test]
async fn cover_relay_ends_when_the_probe_half_closes() {
    // The cover peer accepts the forwarded record but never answers and
    // never closes. Before the fix the relay waited for the 30 s cover
    // idle timeout after the client was gone, pinning a cover permit.
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().expect("cover address").port();
    let cover_task = tokio::spawn(async move {
        let (mut cover, _) = cover_listener.accept().await.expect("cover accept");
        let mut record = [0u8; 5];
        cover.read_exact(&mut record).await.expect("cover read");
        assert_eq!(&record, b"hello");
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: cover_port,
    };
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let proxy =
        tokio::spawn(async move { forward_to_cover(client, b"hello", false, None, &config).await });
    let mut peer = connect.await.expect("connect task");

    // The probe disconnects without waiting for a cover reply. This is
    // the documented parity tradeoff: a response sent after this FIN is
    // dropped; a half-closed probe must not pin a cover slot.
    peer.shutdown().await.expect("peer shutdown");

    let outcome = timeout(Duration::from_secs(2), proxy)
        .await
        .expect("cover relay must not wait for the cover idle timeout")
        .expect("cover relay task");
    assert!(matches!(outcome, Ok(ConnectionOutcome::CoverForwarded)));
    cover_task.abort();
}

#[tokio::test]
async fn cover_relay_ends_when_the_cover_closes_first() {
    // Symmetric case: the cover peer closes while the probe keeps its
    // write side open. Waiting for the client direction would hold the
    // slot until the idle timeout; the relay must end on the cover EOF.
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().expect("cover address").port();
    let cover_task = tokio::spawn(async move {
        let (mut cover, _) = cover_listener.accept().await.expect("cover accept");
        let mut record = [0u8; 5];
        cover.read_exact(&mut record).await.expect("cover read");
        cover.shutdown().await.expect("cover shutdown");
    });

    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: cover_port,
    };
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let proxy =
        tokio::spawn(async move { forward_to_cover(client, b"hello", false, None, &config).await });
    let mut peer = connect.await.expect("connect task");

    // The client stays open; only the cover closes.
    let outcome = timeout(Duration::from_secs(2), proxy)
        .await
        .expect("cover EOF must end the relay without waiting for the client")
        .expect("cover relay task");
    assert!(matches!(outcome, Ok(ConnectionOutcome::CoverForwarded)));
    peer.shutdown().await.expect("peer shutdown");
    cover_task.await.expect("cover task");
}

#[tokio::test]
async fn empty_probe_reports_closed_before_hello() {
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    // Drop the peer without writing anything: the next read returns EOF
    // before a single plausible ClientHello byte arrives.
    let peer = connect.await.expect("connect task");
    drop(peer);

    let config = Arc::new(test_config());
    let before = config.cover_limiter.available_permits();
    let outcome = timeout(
        Duration::from_secs(2),
        handle_connection_admitted(server, Arc::clone(&config), None),
    )
    .await
    .expect("handler timed out")
    .expect("handler failed");
    assert_eq!(outcome, ConnectionOutcome::ClosedBeforeHello);
    assert_eq!(
        config.cover_limiter.available_permits(),
        before,
        "an empty probe must not dial the cover"
    );
}

#[tokio::test]
async fn cover_forward_releases_the_preauth_permit_on_failure() {
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let _peer = connect.await.expect("connect task");

    // A bound but unlistening socket refuses the dial immediately and
    // cannot be taken over by another process while the test runs.
    let closed_cover = TcpSocket::new_v4().expect("cover socket");
    closed_cover
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("cover bind");
    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: closed_cover.local_addr().expect("cover address").port(),
    };

    let preauth_limiter = Arc::new(IpLimiter::new(4, 4));
    let permit = preauth_limiter
        .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("preauth permit");
    assert_eq!(preauth_limiter.available_permits(), 3);
    let result = timeout(
        Duration::from_secs(2),
        forward_to_cover(client, b"hello", false, Some(permit), &config),
    )
    .await
    .expect("cover forward did not finish");
    assert!(
        result.is_err(),
        "an unlistening cover port must fail the dial"
    );
    assert_eq!(
        preauth_limiter.available_permits(),
        4,
        "the pre-auth permit must be released after the failed cover dial"
    );
    assert_eq!(config.cover_inflight(), 0);
    drop(closed_cover);
}

#[tokio::test]
async fn exhausted_cover_bound_answers_with_a_tls_alert_without_dialing() {
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let mut peer = connect.await.expect("connect task");

    let mut config = test_config();
    // The cover port is bound but unlistening, so a dial from the rejection
    // arm would fail the call instead of returning `CoverLimited`.
    let closed_cover = TcpSocket::new_v4().expect("cover socket");
    closed_cover
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("cover bind");
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: closed_cover.local_addr().expect("cover address").port(),
    };
    // Fill the global pool from other sources, so this source sees the
    // global arm rather than its own per-source bucket.
    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }

    let started = Instant::now();
    let outcome = timeout(
        Duration::from_secs(2),
        forward_to_cover(client, b"hello", true, None, &config),
    )
    .await
    .expect("the rejection arm must return without dialing")
    .expect("a limited probe is not an error");
    assert_eq!(outcome, ConnectionOutcome::CoverLimited);

    // The observable response is one fatal `internal_error` alert and then
    // a close. The exact bytes matter: a probe that instead sees a bare FIN
    // can tell the limiter from a real overloaded server.
    assert_eq!(
        COVER_LIMIT_ALERT,
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50],
        "alert must be a fatal internal_error record"
    );
    let mut buffer = [0u8; 32];
    let read = timeout(Duration::from_secs(2), peer.read(&mut buffer))
        .await
        .expect("the rejected probe must be answered, not held open")
        .expect("peer read");
    assert_eq!(
        &buffer[..read],
        &COVER_LIMIT_ALERT,
        "the rejected probe must receive exactly the alert"
    );
    // Timing class: the answer is immediate. A deliberate delay would also
    // hide the limiter, but it would pin the task and give the probe a
    // different, easily timed signature.
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the alert must be immediate, took {:?}",
        started.elapsed()
    );
    let eof = timeout(Duration::from_secs(2), peer.read(&mut buffer))
        .await
        .expect("the rejected probe must be closed after the alert")
        .expect("peer read after alert");
    assert_eq!(eof, 0, "the alert must be followed by a close");

    let snapshot = config.metrics().snapshot();
    assert_eq!(snapshot.cover_limited, 1);
    assert_eq!(snapshot.cover_limited_global, 1);
    assert_eq!(
        snapshot.cover_limited_per_ip, 0,
        "the per-source bound must not be the reachable ceiling"
    );
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);
    drop(permits);
    drop(closed_cover);
}

#[tokio::test]
async fn exhausted_cover_bound_still_silently_closes_a_non_tls_prefix() {
    // A plaintext probe must not receive a TLS alert: the cover would not
    // answer a non-record stream inside TLS either, so a synthetic alert
    // there would add a signature instead of removing one.
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let mut peer = connect.await.expect("connect task");

    let config = test_config();
    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }

    let outcome = timeout(
        Duration::from_secs(2),
        forward_to_cover(client, b"GET / HTTP/1.1\r\n\r\n", false, None, &config),
    )
    .await
    .expect("the rejection arm must return without dialing")
    .expect("a limited probe is not an error");
    assert_eq!(outcome, ConnectionOutcome::CoverLimited);

    let mut buffer = [0u8; 32];
    let read = timeout(Duration::from_secs(2), peer.read(&mut buffer))
        .await
        .expect("the rejected probe must be closed, not held open")
        .expect("peer read");
    assert_eq!(
        read, 0,
        "a non-TLS prefix must be closed without a synthetic TLS response"
    );
    assert_eq!(config.metrics().snapshot().cover_limited_global, 1);
    drop(permits);
}

#[tokio::test]
async fn unauthenticated_client_hello_gets_the_alert_only_when_the_pool_is_full() {
    // The end-to-end path: a wrong-key ClientHello goes to the cover, and
    // only capacity changes the answer. That is the no-oracle property the
    // alert must keep.
    let hello: &[u8] = sealed_test_hello();
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().expect("cover address").port();
    let cover_task = tokio::spawn(async move {
        let (mut cover, _) = cover_listener.accept().await.expect("cover accept");
        let mut buffer = vec![0u8; hello.len()];
        cover.read_exact(&mut buffer).await.expect("cover read");
        cover.write_all(b"served").await.expect("cover write");
        cover.shutdown().await.expect("cover shutdown");
    });

    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: cover_port,
    };
    let config = Arc::new(config);
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();

    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }

    // Full pool: the wrong-key ClientHello is a capacity rejection.
    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("rejected client connect");
        client.write_all(hello).await.expect("send ClientHello");
        client
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    let outcome = timeout(
        Duration::from_secs(2),
        handle_connection_admitted(server, Arc::clone(&config), None),
    )
    .await
    .expect("the limited probe must return")
    .expect("a limited probe is not an error");
    assert_eq!(outcome, ConnectionOutcome::CoverLimited);
    let mut rejected_client = connect.await.expect("rejected connect task");
    let mut alert = [0u8; 32];
    let read = timeout(Duration::from_secs(2), rejected_client.read(&mut alert))
        .await
        .expect("alert read")
        .expect("alert read result");
    assert_eq!(&alert[..read], &COVER_LIMIT_ALERT);
    drop(rejected_client);

    // One free slot: the same unauthenticated ClientHello reaches cover.
    drop(permits);
    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("forwarded client connect");
        client.write_all(hello).await.expect("send ClientHello");
        client
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    let forward_config = Arc::clone(&config);
    let proxy =
        tokio::spawn(async move { handle_connection_admitted(server, forward_config, None).await });
    let mut client = connect.await.expect("forwarded connect task");
    let mut response = [0u8; 6];
    timeout(Duration::from_secs(2), client.read_exact(&mut response))
        .await
        .expect("the wrong-key probe must reach the cover when a slot is free")
        .expect("cover response read");
    assert_eq!(&response, b"served");
    client.shutdown().await.expect("client shutdown");
    let outcome = timeout(Duration::from_secs(2), proxy)
        .await
        .expect("cover relay did not finish")
        .expect("cover relay task");
    assert!(matches!(outcome, Ok(ConnectionOutcome::CoverForwarded)));
    assert_eq!(config.metrics().snapshot().cover_limited, 1);
    cover_task.await.expect("cover task");
}

#[tokio::test]
async fn fragmented_complete_client_hello_with_trailing_byte_gets_the_cover_limit_alert() {
    // A complete ClientHello split across records, with one trailing byte
    // after the handshake message in the later record, is still a complete
    // ClientHello. Under a full cover pool it must get the same alert as
    // the single-record form; a truncated hello must still get silence.
    let hello: &[u8] = sealed_test_hello();
    let body = &hello[TLS_RECORD_HEADER_LEN..];
    let split = 100;
    let mut first = Vec::new();
    first.extend_from_slice(&hello[..3]);
    first.extend_from_slice(&(split as u16).to_be_bytes());
    first.extend_from_slice(&body[..split]);
    let rest = &body[split..];
    let mut wire = first.clone();
    wire.extend_from_slice(&hello[..3]);
    wire.extend_from_slice(&((rest.len() + 1) as u16).to_be_bytes());
    wire.extend_from_slice(rest);
    wire.push(0x00);

    let mut config = test_config();
    let closed_cover = TcpSocket::new_v4().expect("cover socket");
    closed_cover
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("cover bind");
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: closed_cover.local_addr().expect("cover address").port(),
    };
    let config = Arc::new(config);
    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();

    // Complete (fragmented, trailing byte) ClientHello: alert, then close.
    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("complete client connect");
        client
            .write_all(&wire)
            .await
            .expect("send fragmented ClientHello");
        client
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    let outcome = timeout(
        Duration::from_secs(2),
        handle_connection_admitted(server, Arc::clone(&config), None),
    )
    .await
    .expect("the limited probe must return")
    .expect("a limited probe is not an error");
    assert_eq!(outcome, ConnectionOutcome::CoverLimited);
    let mut complete_client = connect.await.expect("complete connect task");
    let mut buffer = [0u8; 32];
    let read = timeout(Duration::from_secs(2), complete_client.read(&mut buffer))
        .await
        .expect("alert read")
        .expect("alert read result");
    assert_eq!(
        &buffer[..read],
        &COVER_LIMIT_ALERT,
        "a fragmented complete ClientHello must get the cover-limit alert"
    );
    drop(complete_client);

    // Truncated ClientHello (first fragment only, then EOF): silence.
    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("truncated client connect");
        client
            .write_all(&first)
            .await
            .expect("send truncated ClientHello");
        client.shutdown().await.expect("client shutdown");
        client
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    let outcome = timeout(
        Duration::from_secs(2),
        handle_connection_admitted(server, Arc::clone(&config), None),
    )
    .await
    .expect("the limited truncated probe must return")
    .expect("a limited probe is not an error");
    assert_eq!(outcome, ConnectionOutcome::CoverLimited);
    let mut truncated_client = connect.await.expect("truncated connect task");
    let read = timeout(Duration::from_secs(2), truncated_client.read(&mut buffer))
        .await
        .expect("closing read")
        .expect("closing read result");
    assert_eq!(
        read, 0,
        "a truncated ClientHello must be closed without bytes"
    );
    assert_eq!(config.metrics().snapshot().cover_limited, 2);
    drop(permits);
    drop(closed_cover);
}

#[tokio::test]
async fn cover_slot_is_reusable_immediately_after_a_rejected_burst() {
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().expect("cover address").port();
    let cover_task = tokio::spawn(async move {
        let (mut cover, _) = cover_listener.accept().await.expect("cover accept");
        let mut record = [0u8; 5];
        cover.read_exact(&mut record).await.expect("cover read");
        assert_eq!(&record, b"hello");
        cover.write_all(b"world").await.expect("cover write");
        cover.shutdown().await.expect("cover shutdown");
    });

    let mut config = test_config();
    config.cover = NetLocation {
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        port: cover_port,
    };
    let config = Arc::new(config);
    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();

    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }

    // Probe 1 meets the full pool and is answered with the alert.
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("rejected client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let mut rejected_peer = connect.await.expect("rejected connect task");
    assert_eq!(
        forward_to_cover(client, b"hello", true, None, &config)
            .await
            .expect("limited probe"),
        ConnectionOutcome::CoverLimited
    );
    let mut alert = [0u8; 32];
    let read = timeout(Duration::from_secs(2), rejected_peer.read(&mut alert))
        .await
        .expect("alert read")
        .expect("alert read result");
    assert_eq!(&alert[..read], &COVER_LIMIT_ALERT);
    drop(rejected_peer);

    // The burst ends and every slot is free again.
    drop(permits);
    assert_eq!(config.cover_inflight(), 0);

    // Probe 2 is served by the cover at once: no permit leaks and no task
    // from the rejected burst keeps a slot.
    let connect = tokio::spawn(async move {
        TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("recovered client connect")
    });
    let (client, _) = front_listener.accept().await.expect("front accept");
    let mut peer = connect.await.expect("recovered connect task");
    let relay_config = Arc::clone(&config);
    let proxy = tokio::spawn(async move {
        forward_to_cover(client, b"hello", false, None, &relay_config).await
    });
    let mut response = [0u8; 5];
    timeout(Duration::from_secs(2), peer.read_exact(&mut response))
        .await
        .expect("the next probe must reach the cover immediately")
        .expect("cover response read");
    assert_eq!(&response, b"world");
    peer.shutdown().await.expect("peer shutdown");
    let outcome = timeout(Duration::from_secs(2), proxy)
        .await
        .expect("cover relay did not finish")
        .expect("cover relay task");
    assert!(matches!(outcome, Ok(ConnectionOutcome::CoverForwarded)));
    assert_eq!(config.cover_inflight(), 0);
    cover_task.await.expect("cover task");
}

#[tokio::test]
async fn authenticated_connection_is_admitted_while_the_cover_pool_is_full() {
    use base64::Engine as _;

    let hello: &[u8] = sealed_test_hello();
    let key: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode("YLxrYleugiQ4iDDvCtbKHw3SNGAlEHJO6PR-BN6ypH4")
        .expect("test key")
        .try_into()
        .expect("32-byte key");

    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().expect("front address").port();

    let conn_permits = Arc::new(Semaphore::new(8));
    let config = Arc::new(
        TlsServerConfig::new(
            key,
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            None,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 9,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        )
        .expect("config")
        .with_connection_limiter(Arc::clone(&conn_permits)),
    );

    // Hold every cover slot before the authenticated ClientHello arrives.
    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8));
        permits.push(
            config
                .cover_limiter
                .try_acquire(other)
                .expect("cover permit"),
        );
    }
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);

    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("authenticated client connect");
        client.write_all(hello).await.expect("send ClientHello");
        client
    });
    let (server, _) = front_listener.accept().await.expect("front accept");
    let server_config = Arc::clone(&config);
    let task =
        tokio::spawn(async move { handle_connection_admitted(server, server_config, None).await });
    let mut client = connect.await.expect("authenticated connect task");

    // The authenticated path must take its own connection permit and never
    // touch the full cover pool.
    let deadline = Instant::now() + Duration::from_secs(2);
    while conn_permits.available_permits() > 7 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        conn_permits.available_permits(),
        7,
        "an authenticated connection must still get its permit while the cover pool is full"
    );
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);
    assert_eq!(config.metrics().snapshot().cover_limited, 0);

    // The sealed hello has no client flight, so the handshake cannot finish;
    // the outcome must still be a handshake failure, never `CoverLimited`.
    client.shutdown().await.expect("client shutdown");
    drop(client);
    let outcome = timeout(Duration::from_secs(10), task)
        .await
        .expect("authenticated handler must exit")
        .expect("authenticated handler task");
    assert!(outcome.is_err(), "aborted handshake must fail: {outcome:?}");
    assert_eq!(conn_permits.available_permits(), 8);
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);
    assert_eq!(
        config.metrics().snapshot().cover_limited,
        0,
        "an authenticated ClientHello must never be counted as a limited probe"
    );
    drop(permits);
}

#[tokio::test]
async fn cover_limit_is_global_and_bounded() {
    let config = test_config();
    let mut permits = Vec::new();
    for index in 0..COVER_MAX_CONCURRENCY {
        let ip = std::net::IpAddr::from([10, 0, 0, index as u8]);
        permits.push(
            config
                .cover_limiter
                .try_acquire(ip)
                .expect("cover permit must be available below the limit"),
        );
    }
    assert!(
        config
            .cover_limiter
            .try_acquire(std::net::IpAddr::from([10, 0, 1, 1]))
            .is_err(),
        "the cover limit must reject one more relay"
    );
    permits.pop();
    assert!(
        config
            .cover_limiter
            .try_acquire(std::net::IpAddr::from([10, 0, 1, 1]))
            .is_ok(),
        "a released cover permit must be reusable"
    );
}

#[test]
fn one_source_can_use_the_whole_cover_bound() {
    let config = test_config();
    let ip = std::net::IpAddr::from([10, 0, 0, 1]);
    let mut permits = Vec::new();
    for _ in 0..COVER_MAX_CONCURRENCY {
        permits.push(
            config
                .cover_limiter
                .try_acquire(ip)
                .expect("a single source must reach the global cover bound"),
        );
    }
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);
    // The global bound, not the per-source bound, is the observable ceiling.
    assert_eq!(
        config
            .cover_limiter
            .try_acquire(std::net::IpAddr::from([10, 0, 1, 1]))
            .expect_err("the global cover bound must still hold"),
        crate::admission::IpLimitReject::Global
    );
    permits.pop();
    assert!(config.cover_limiter.try_acquire(ip).is_ok());
}

#[test]
fn two_cover_sources_do_not_block_each_other() {
    let config = test_config();
    let first = std::net::IpAddr::from([10, 0, 0, 1]);
    let second = std::net::IpAddr::from([10, 0, 0, 2]);
    let half = COVER_MAX_CONCURRENCY / 2;
    let mut permits = Vec::new();
    for _ in 0..half {
        permits.push(
            config
                .cover_limiter
                .try_acquire(first)
                .expect("the first source must reach half the bound"),
        );
    }
    for _ in 0..half {
        permits.push(
            config
                .cover_limiter
                .try_acquire(second)
                .expect("the second source must not be blocked by the first"),
        );
    }
    // Only the shared global pool limits the pair.
    assert_eq!(config.cover_inflight(), COVER_MAX_CONCURRENCY);
}

#[test]
fn temporary_certificate_is_ed25519_and_hmac_signed() {
    let config = test_config();
    let original = config.certificate.certificate_der.clone();
    assert!(
        original
            .windows(5)
            .any(|window| window == [0x06, 0x03, 0x2b, 0x65, 0x70]),
        "certificate must use the Ed25519 OID 1.3.101.112"
    );

    let auth_key = [0x42u8; 32];
    let signed = config
        .signed_certificate(&auth_key)
        .expect("HMAC-signed certificate");
    assert_eq!(signed.len(), original.len());
    let signature_offset = signed.len() - 64;
    assert_eq!(
        &signed[..signature_offset],
        &original[..original.len() - 64]
    );
    assert_ne!(
        &signed[signature_offset..],
        &original[original.len() - 64..]
    );
    assert_eq!(
        &signed[signature_offset..],
        &hmac_signature(&auth_key, &config.certificate.public_key).expect("expected HMAC")
    );
    // NB-2: pin key/message order against the frozen pre-migration golden
    // (M4 in `reality/client.rs`), not only against this same function.
    assert_eq!(
        hex::encode(hmac_signature(&[0x77u8; 32], &[0x5au8; 32]).expect("expected HMAC")),
        "e2e6708a3f1ede8c7cfe6e4e766886aa185bb027f71d86d18d0fd6cec343b6fc118d4b9b4ed61f1ca1a18998dd86ca984cec3294af298b69542b06e5478b0aa9"
    );

    config
        .build_server_config(&auth_key)
        .expect("modified certificate must load into rustls");
}

#[test]
fn reality_signing_key_forces_ed25519() {
    let config = test_config();
    let signer = config
        .certificate
        .signing_key
        .choose_scheme(&[])
        .expect("the Chrome fingerprint offers no Ed25519 scheme");
    assert_eq!(signer.scheme(), SignatureScheme::ED25519);
}

#[test]
fn xudp_config_can_be_overridden() {
    let xudp = XudpConfig {
        max_sessions: 7,
        ..XudpConfig::default()
    };
    let config = test_config().with_xudp(xudp.clone());
    assert_eq!(config.xudp, xudp);
}

#[test]
fn account_id_ignores_vless_route_bytes() {
    let mut configured = [0x11; 16];
    configured[6] = 6;
    configured[7] = 7;
    let mut routed = configured;
    routed[6] = 0xaa;
    routed[7] = 0xbb;
    assert_eq!(account_id(&configured), account_id(&routed));
    assert_ne!(account_id(&configured), configured);
}

#[test]
fn relay_idle_timeout_can_be_overridden() {
    let config = test_config().with_relay_idle_timeout(Duration::from_secs(7));
    assert_eq!(config.relay_idle_timeout, Duration::from_secs(7));
}

#[test]
fn rejects_invalid_record_bounds() {
    let result = TlsServerConfig::new(
        [0x11; 32],
        Vec::new(),
        Vec::new(),
        [0, 0, 0],
        [255, 255, 255],
        None,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
        },
        Duration::from_secs(5),
        TLS_RECORD_HEADER_LEN - 1,
        [0x22; 16],
    );
    assert!(matches!(result, Err(TlsServerError::InvalidConfig { .. })));
}

#[test]
fn rejects_dead_server_configs_at_construction() {
    fn build(
        short_ids: Vec<String>,
        server_names: Vec<String>,
        min_client_version: [u8; 3],
        max_client_version: [u8; 3],
        handshake_timeout: Duration,
    ) -> Result<TlsServerConfig, TlsServerError> {
        TlsServerConfig::new(
            [0x11; 32],
            short_ids,
            server_names,
            min_client_version,
            max_client_version,
            None,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 9,
            },
            handshake_timeout,
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        )
    }

    let short_ids = || vec!["0123".to_string()];
    let server_names = || vec!["whatsapp.net".to_string()];
    let timeout = Duration::from_secs(5);

    assert!(matches!(
        build(short_ids(), vec![], [0, 0, 0], [255, 255, 255], timeout),
        Err(TlsServerError::InvalidConfig {
            reason: "server_names must be non-empty"
        })
    ));
    assert!(matches!(
        build(vec![], server_names(), [0, 0, 0], [255, 255, 255], timeout),
        Err(TlsServerError::InvalidConfig {
            reason: "short_ids must be non-empty"
        })
    ));
    assert!(matches!(
        build(
            short_ids(),
            server_names(),
            [1, 0, 0],
            [0, 255, 255],
            timeout
        ),
        Err(TlsServerError::InvalidConfig {
            reason: "minimum client version exceeds the maximum"
        })
    ));
    for excessive in [Duration::from_secs(86_401), Duration::MAX] {
        assert!(
            matches!(
                build(
                    short_ids(),
                    server_names(),
                    [0, 0, 0],
                    [255, 255, 255],
                    excessive
                ),
                Err(TlsServerError::InvalidConfig {
                    reason: "handshake timeout exceeds the supported bound"
                })
            ),
            "timeout {excessive:?} must be rejected at config time"
        );
    }
    build(
        short_ids(),
        server_names(),
        [0, 0, 0],
        [255, 255, 255],
        Duration::from_secs(86_400),
    )
    .expect("the config-layer timeout bound must be accepted");
}

#[test]
fn rejects_an_oversized_timestamp_window() {
    let result = TlsServerConfig::new(
        [0x11; 32],
        vec!["0123456789abcdef".to_string()],
        vec!["whatsapp.net".to_string()],
        [0, 0, 0],
        [255, 255, 255],
        Some(MAX_TIMESTAMP_WINDOW + Duration::from_secs(1)),
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
        },
        Duration::from_secs(5),
        TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        [0x22; 16],
    );
    assert!(matches!(result, Err(TlsServerError::InvalidConfig { .. })));
}

#[test]
fn rejects_malformed_short_id_at_config_time() {
    for short_id in ["", "0", "123", "zz", "0g", "0123456789abcdef00"] {
        let result = TlsServerConfig::new(
            [0x11; 32],
            vec![short_id.to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            None,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 9,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        );
        assert!(
            matches!(result, Err(TlsServerError::InvalidConfig { .. })),
            "short id {short_id:?} must be rejected at config time"
        );
    }
}

#[test]
fn decodes_and_zero_pads_short_ids_at_config_time() {
    let config = TlsServerConfig::new(
        [0x11; 32],
        vec!["0123".to_string(), "0123456789abcdef".to_string()],
        vec!["whatsapp.net".to_string()],
        [0, 0, 0],
        [255, 255, 255],
        None,
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
        },
        Duration::from_secs(5),
        TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
        [0x22; 16],
    )
    .expect("valid short ids must be accepted");

    assert_eq!(
        config.short_ids,
        vec![
            [0x01, 0x23, 0, 0, 0, 0, 0, 0],
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        ]
    );
}

#[tokio::test]
async fn replay_stream_serves_prefix_then_socket() {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        stream.write_all(b"socket").await.expect("server write");
    });

    let stream = TcpStream::connect(address).await.expect("client connect");
    let mut replay = ReplayStream::new(stream, b"prefix".to_vec());
    let mut buffer = [0u8; 10];
    replay.read_exact(&mut buffer).await.expect("replay read");
    assert_eq!(&buffer, b"prefixsock");
    server.await.expect("server task");
}

#[test]
fn rejects_fractional_timestamp_window() {
    for window in [
        Duration::from_millis(500),
        Duration::from_millis(1_500),
        Duration::from_nanos(1),
    ] {
        let result = TlsServerConfig::new(
            [0x11; 32],
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            Some(window),
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 9,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        );
        assert!(
            matches!(
                result,
                Err(TlsServerError::InvalidConfig {
                    reason: "timestamp window must use whole seconds"
                })
            ),
            "fractional window {window:?} must be rejected"
        );
    }

    // Whole-second windows (including zero and production 300s) succeed.
    for window in [Duration::ZERO, Duration::from_secs(300)] {
        TlsServerConfig::new(
            [0x11; 32],
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            Some(window),
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 9,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        )
        .expect("whole-second window must be accepted");
    }
}

#[tokio::test]
async fn single_record_client_hello_uses_zero_copy_variant() {
    let hello: &[u8] = sealed_test_hello();
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let write = async move {
        writer.write_all(hello).await.expect("write single record");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        read_client_hello_record(&mut reader, &test_config())
            .await
            .expect("single-record ClientHello read")
    };
    let (_, read) = tokio::join!(write, read);
    match read {
        ClientHelloRead::SingleRecord(record) => assert_eq!(record, hello),
        _ => panic!("single-record ClientHello must avoid cloning into Complete"),
    }
}

#[tokio::test]
async fn admitted_tls_replay_lifecycle_stays_consistent_across_outcomes() {
    use base64::Engine as _;

    let hello: &[u8] = sealed_test_hello();
    let key: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode("YLxrYleugiQ4iDDvCtbKHw3SNGAlEHJO6PR-BN6ypH4")
        .expect("test key")
        .try_into()
        .expect("32-byte key");

    // Cover listener echoes back what it receives and closes immediately.
    let cover_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("cover listener");
    let cover_port = cover_listener.local_addr().unwrap().port();
    let cover_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = cover_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let front_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("front listener");
    let front_port = front_listener.local_addr().unwrap().port();

    let conn_permits = Arc::new(Semaphore::new(8));
    let preauth_limiter = Arc::new(IpLimiter::new(8, 8));
    let config = Arc::new(
        TlsServerConfig::new(
            key,
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            None,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: cover_port,
            },
            Duration::from_secs(2),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            [0x22; 16],
        )
        .expect("config")
        .with_allow_private_egress(true)
        .with_connection_limiter(Arc::clone(&conn_permits)),
    );

    let parsed_hello = ClientHello::parse(hello).expect("sealed hello must parse");
    let auth = authenticate(&parsed_hello, &config.reality_config())
        .expect("sealed hello must authenticate");

    // 1. Aborted TLS handshake before Finished must release its in-flight
    //    replay reservation and permits without settling the id.
    let connect = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("client connect");
        client.write_all(hello).await.expect("send ClientHello");
        client.shutdown().await.expect("close before Finished");
    });
    let (server, _) = front_listener.accept().await.expect("accept");
    let preauth = preauth_limiter
        .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("preauth permit");
    let first_outcome =
        handle_connection_admitted(server, Arc::clone(&config), Some(preauth)).await;
    connect.await.expect("client task");
    assert!(
        first_outcome.is_err(),
        "aborted TLS handshake must fail before Finished: {first_outcome:?}"
    );
    assert_eq!(config.replay_stats().in_flight, 0);
    assert_eq!(config.replay_stats().entries, 0);
    assert_eq!(config.metrics().snapshot().replay_rejected, 0);
    assert_eq!(conn_permits.available_permits(), 8);
    assert_eq!(preauth_limiter.available_permits(), 8);

    // 2. Concurrent copies up to REPLAY_MAX_IN_FLIGHT_PER_ID are admitted
    //    into TLS; an extra copy beyond the cap is rejected as a replay
    //    and forwarded to the cover; closing the stalled copies restores
    //    in_flight and all permits to clean baseline.
    let mut stalled_clients = Vec::new();
    let mut stalled_servers = Vec::new();
    for _ in 0..REPLAY_MAX_IN_FLIGHT_PER_ID {
        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
                .await
                .expect("stalled client connect");
            client.write_all(hello).await.expect("send ClientHello");
            client
        });
        let (server, _) = front_listener.accept().await.expect("accept stalled");
        let preauth = preauth_limiter
            .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("preauth permit");
        let cfg = Arc::clone(&config);
        stalled_servers.push(tokio::spawn(async move {
            handle_connection_admitted(server, cfg, Some(preauth)).await
        }));
        stalled_clients.push(client_task.await.expect("stalled client"));
    }

    // Wait until all in-flight reservations have been acquired.
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while conn_permits.available_permits() > 8 - REPLAY_MAX_IN_FLIGHT_PER_ID
        && tokio::time::Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(config.replay_stats().in_flight, 1);
    assert_eq!(config.replay_stats().entries, 0);

    // Fifth concurrent copy hits the per-id in-flight cap and goes to cover.
    let overflow_client = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("overflow client connect");
        client
            .write_all(hello)
            .await
            .expect("send overflow ClientHello");
        client.shutdown().await.expect("shutdown overflow client");
    });
    let (overflow_server, _) = front_listener.accept().await.expect("accept overflow");
    let overflow_preauth = preauth_limiter
        .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("overflow preauth");
    let overflow_outcome =
        handle_connection_admitted(overflow_server, Arc::clone(&config), Some(overflow_preauth))
            .await
            .expect("overflow replay must forward to cover cleanly");
    overflow_client.await.expect("overflow client task");
    assert_eq!(overflow_outcome, ConnectionOutcome::CoverForwarded);
    assert_eq!(config.metrics().snapshot().replay_rejected, 1);

    // Drop stalled clients so their handshakes fail and release reservations.
    drop(stalled_clients);
    for task in stalled_servers {
        let _ = timeout(Duration::from_secs(3), task)
            .await
            .expect("stalled server must exit");
    }
    assert_eq!(config.replay_stats().in_flight, 0);
    assert_eq!(config.replay_stats().entries, 0);
    assert_eq!(conn_permits.available_permits(), 8);
    assert_eq!(preauth_limiter.available_permits(), 8);

    // 3. Settling the id via replay completion rejects subsequent copies
    //    through handle_connection_admitted and forwards them to cover.
    let res = config
        .replay_reserve(auth.session_id)
        .expect("reservation must succeed after earlier failures released");
    assert_eq!(
        config.replay_insert(auth.session_id, auth.timestamp),
        ReplayInsert::Inserted
    );
    res.commit();
    assert_eq!(config.replay_stats().entries, 1);
    assert_eq!(config.replay_stats().in_flight, 0);

    let replay_client = tokio::spawn(async move {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port))
            .await
            .expect("replay client connect");
        client
            .write_all(hello)
            .await
            .expect("send replayed ClientHello");
        client.shutdown().await.expect("shutdown replay client");
    });
    let (replay_server, _) = front_listener.accept().await.expect("accept replay");
    let replay_preauth = preauth_limiter
        .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("replay preauth");
    let replay_outcome =
        handle_connection_admitted(replay_server, Arc::clone(&config), Some(replay_preauth))
            .await
            .expect("settled replay must forward to cover");
    replay_client.await.expect("replay client task");
    assert_eq!(replay_outcome, ConnectionOutcome::CoverForwarded);
    assert_eq!(config.metrics().snapshot().replay_rejected, 2);
    assert_eq!(config.replay_stats().entries, 1);
    assert_eq!(config.replay_stats().in_flight, 0);
    assert_eq!(conn_permits.available_permits(), 8);
    assert_eq!(preauth_limiter.available_permits(), 8);

    cover_task.abort();
}

#[tokio::test]
async fn destination_socket_sets_nodelay_keepcnt_and_user_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback destination");
    let addr = listener.local_addr().expect("destination addr");
    let accept_task = tokio::spawn(async move { listener.accept().await });

    let stream = connect_target_socket(addr)
        .await
        .expect("connect destination");
    let _accepted = accept_task.await.expect("accept join").expect("accept");

    assert!(
        stream.nodelay().expect("read TCP_NODELAY"),
        "destination socket must enable TCP_NODELAY"
    );
    assert!(
        beam_sys::get_tcp_keepalive(stream.as_raw_fd()).expect("read SO_KEEPALIVE"),
        "destination socket must enable SO_KEEPALIVE"
    );
    assert_eq!(
        beam_sys::get_tcp_keepcnt(stream.as_raw_fd()).expect("read TCP_KEEPCNT"),
        TARGET_TCP_KEEPALIVE_COUNT,
        "destination socket must bound keepalive probe count"
    );
    assert_eq!(
        beam_sys::get_tcp_user_timeout(stream.as_raw_fd()).expect("read TCP_USER_TIMEOUT"),
        TARGET_TCP_USER_TIMEOUT,
        "destination socket must bound unacked writes with TCP_USER_TIMEOUT"
    );
    assert!(
        TARGET_TCP_USER_TIMEOUT
            >= TARGET_TCP_KEEPALIVE_IDLE
                + TARGET_TCP_KEEPALIVE_INTERVAL * (TARGET_TCP_KEEPALIVE_COUNT - 1),
        "TCP_USER_TIMEOUT must allow multiple keepalive probes before aborting an idle socket"
    );
}

#[tokio::test]
async fn connection_future_size_stays_bounded() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let connect = tokio::net::TcpStream::connect(addr);
    let (stream, _peer) = tokio::try_join!(connect, listener.accept()).expect("pair");
    let config = Arc::new(
        TlsServerConfig::new(
            [1u8; 32],
            vec!["0102030405060708".to_owned()],
            vec!["example.com".to_owned()],
            [0, 0, 0],
            [0, 0, 0],
            None,
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 443,
            },
            Duration::from_secs(10),
            16_384,
            [2u8; 16],
        )
        .expect("valid config"),
    );

    let fut = handle_connection_admitted(stream, config, None);
    let size = std::mem::size_of_val(&fut);
    // Before #278, inline [0u8; 16645] relay buffers and unboxed TlsStream
    // bloated handle_connection_admitted to ~35-40+ KiB per spawned task.
    // Even in debug builds (unoptimized generator layout), it must stay well
    // below 12 KiB.
    assert!(
        size <= 12 * 1024,
        "handle_connection_admitted future grew to {size} bytes (expected <= 12288)"
    );
    drop(fut);
}

/// Feeds a fixed number of bytes in fixed-size chunks and records the largest
/// read buffer each poll was offered, so a test can observe the relay's own
/// buffer sizing.
struct BufferSizingReader {
    remaining: usize,
    chunk: usize,
    peak: usize,
}

impl AsyncRead for BufferSizingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining == 0 {
            return Poll::Ready(Ok(()));
        }
        static FILL: [u8; 65_536] = [0x5a; 65_536];
        self.peak = self.peak.max(buf.remaining());
        let take = self.chunk.min(self.remaining).min(buf.remaining());
        buf.put_slice(&FILL[..take]);
        self.remaining -= take;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn small_exchanges_keep_the_small_relay_buffer() {
    let mut reader = BufferSizingReader {
        remaining: RELAY_BUFFER_START - 100,
        chunk: 512,
        peak: 0,
    };
    let mut writer = tokio::io::sink();
    let copied = copy_direction(&mut reader, &mut writer, Duration::from_secs(5), None, None)
        .await
        .expect("small relay must finish cleanly");
    assert_eq!(copied, (RELAY_BUFFER_START - 100) as u64);
    // Pin the per-direction budget in bytes: both sizes are a memory promise,
    // not just an internal alias.
    assert_eq!(RELAY_BUFFER_START, 4_096);
    assert_eq!(RELAY_BUFFER_LEN, 16_645);
    assert_eq!(
        reader.peak, 4_096,
        "a direction that relays less than the starting size in total must not allocate a full record"
    );
}

#[tokio::test]
async fn segment_paced_bulk_directions_grow_to_a_full_record_buffer() {
    // Reads capped far below the starting buffer: no single read ever fills
    // it, but the cumulative relayed bytes pass one full record, so the
    // direction must still grow (the pre-fix rule pinned it at 4 KiB).
    let mut reader = BufferSizingReader {
        remaining: 4 * RELAY_BUFFER_LEN,
        chunk: 512,
        peak: 0,
    };
    let mut writer = tokio::io::sink();
    let copied = copy_direction(&mut reader, &mut writer, Duration::from_secs(5), None, None)
        .await
        .expect("segment-paced bulk relay must finish cleanly");
    assert_eq!(copied, (4 * RELAY_BUFFER_LEN) as u64);
    assert_eq!(
        reader.peak, 16_645,
        "a segment-paced bulk direction must grow to one TLS record"
    );
}

#[tokio::test]
async fn bulk_directions_grow_to_a_full_record_buffer() {
    let mut reader = BufferSizingReader {
        remaining: 4 * RELAY_BUFFER_LEN,
        chunk: 65_536,
        peak: 0,
    };
    let mut writer = tokio::io::sink();
    let copied = copy_direction(&mut reader, &mut writer, Duration::from_secs(5), None, None)
        .await
        .expect("bulk relay must finish cleanly");
    assert_eq!(copied, (4 * RELAY_BUFFER_LEN) as u64);
    assert_eq!(
        reader.peak, 16_645,
        "a direction that fills the starting buffer must grow to one TLS record"
    );
}

#[test]
fn default_egress_policy_rejects_private_local_and_unspecified_ip_literals() {
    for rejected in [
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "169.254.169.254",
        "169.254.0.1",
        "fe80::1",
        "febf::1",
        "fc00::1",
        "fd00::1",
        "0.0.0.0",
        "0.0.0.1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
        "100.100.100.200",
        "100.64.0.1",
        "100.127.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "198.19.255.254",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "::ffff:100.100.100.200",
        "::ffff:224.0.0.1",
        "ff02::1",
        "ff00::1",
        "2001:db8::1",
    ] {
        let ip: IpAddr = rejected.parse().expect("test IP literal");
        assert!(
            is_private_egress_ip(ip),
            "{rejected} must be rejected by the default egress policy"
        );
    }
    for allowed in [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "172.15.255.255",
        "172.32.0.0",
        "192.169.0.1",
        "100.63.255.255",
        "100.128.0.0",
        "198.20.0.0",
        "2606:4700:4700::1111",
    ] {
        let ip: IpAddr = allowed.parse().expect("test IP literal");
        assert!(
            !is_private_egress_ip(ip),
            "{allowed} must be allowed by the default egress policy"
        );
    }
}

#[tokio::test]
async fn dial_rejects_private_destinations_before_connecting() {
    for destination in [
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
        },
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 9,
        },
        NetLocation {
            address: Address::Ipv4(Ipv4Addr::new(169, 254, 169, 254)),
            port: 9,
        },
        NetLocation {
            address: Address::Ipv6(Ipv6Addr::LOCALHOST),
            port: 9,
        },
        NetLocation {
            address: Address::Ipv6(Ipv6Addr::UNSPECIFIED),
            port: 9,
        },
    ] {
        let result = dial(&destination, Duration::from_millis(50), false).await;
        assert!(
            matches!(result, Err(TlsServerError::InvalidDestination { .. })),
            "{destination:?} must be rejected before connect: {result:?}"
        );
    }
}
