use super::*;
use crate::stack::RelayBufPool;
use tokio::sync::Notify;

fn build_query(tx_id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

#[test]
fn mobile_profile_uses_a_smaller_pool_and_shorter_ttl() {
    let upstream = DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    };
    let desktop = DnsConfig::new(upstream.clone());
    assert_eq!(desktop.pool_max_size, MAX_DNS_POOL_SIZE);
    assert_eq!(desktop.pool_max_size, 8);
    assert_eq!(desktop.cache_size, 4096);
    assert_eq!(desktop.pool_idle_ttl, DNS_POOL_IDLE_TTL);
    assert_eq!(
        desktop.pool_max_concurrent, 16,
        "desktop raises concurrent queries to 16 while idle stays at 8"
    );
    assert_eq!(desktop.pool_max_concurrent, MAX_DNS_POOL_CONCURRENT);
    assert_eq!(desktop.stale_grace, Duration::from_secs(300));

    let mobile = DnsConfig::mobile(upstream);
    assert_eq!(mobile.pool_max_size, MOBILE_DNS_POOL_SIZE);
    assert_eq!(mobile.pool_idle_ttl, MOBILE_DNS_POOL_IDLE_TTL);
    assert_eq!(mobile.pool_max_concurrent, MOBILE_DNS_POOL_CONCURRENT);
    assert_eq!(mobile.pool_max_concurrent, 8, "mobile concurrency is 8");
    assert!(
        mobile.pool_max_concurrent < desktop.pool_max_concurrent,
        "mobile must bound concurrent handshakes harder than desktop"
    );
    assert_eq!(
        mobile.stale_grace,
        Duration::from_secs(300),
        "mobile keeps the desktop serve-stale grace"
    );
    assert_eq!(
        DnsConfig::new(DnsUpstream::Doh {
            host: "1.1.1.1".to_owned(),
            port: 443,
            path: "/dns-query".to_owned(),
        })
        .with_stale_grace(Duration::ZERO)
        .stale_grace,
        Duration::ZERO,
        "with_stale_grace builder overrides the default; zero disables"
    );
    assert!(
        mobile.pool_max_size < desktop.pool_max_size,
        "mobile must bound warm connections harder"
    );
    assert!(
        mobile.pool_idle_ttl <= desktop.pool_idle_ttl,
        "mobile must not hold warm DNS sockets longer than desktop"
    );
    assert_eq!(
        mobile.cache_size, desktop.cache_size,
        "the response cache stays at the desktop default"
    );
}

#[tokio::test]
async fn mobile_interceptor_pools_enforce_idle_concurrent_and_ttl_limits() {
    // C-31: exercise the real `DnsInterceptor::new(DnsConfig::mobile(..))`
    // wiring, not just the config values.
    let upstream = DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    };
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let (tun_tx, _tun_rx) = mpsc::channel(8);
    let interceptor = DnsInterceptor::new(client_cfg, DnsConfig::mobile(upstream), tun_tx);

    assert_eq!(interceptor.doh_pool.max_idle, 2, "doh idle budget");
    assert_eq!(
        interceptor.doh_pool.available_permits(),
        MOBILE_DNS_POOL_CONCURRENT,
        "doh concurrency is raised to the mobile value of 8"
    );
    assert_eq!(
        interceptor.doh_pool.idle_ttl,
        Duration::from_secs(60),
        "doh idle TTL"
    );
}

#[test]
fn interceptor_pool_budgets_are_clamped_so_semaphore_never_panics() {
    // C-14: an embedder passing `usize::MAX` must be clamped instead of
    // panicking `Semaphore::new` or pinning an unbounded idle pool.
    let upstream = DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    };
    let make_interceptor = |pool_max_size: usize, pool_max_concurrent: usize| {
        let dummy_reality = beam_core::reality::RealityClientConfig::new(
            [1u8; 32],
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        let client_cfg = BeamClientConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            dummy_reality,
            [2u8; 16],
        );
        let mut dns_cfg = DnsConfig::new(upstream.clone());
        dns_cfg.pool_max_size = pool_max_size;
        dns_cfg.pool_max_concurrent = pool_max_concurrent;
        let (tun_tx, _tun_rx) = mpsc::channel(8);
        DnsInterceptor::new(client_cfg, dns_cfg, tun_tx)
    };

    let maxed = make_interceptor(usize::MAX, usize::MAX);
    assert_eq!(maxed.doh_pool.max_idle, DNS_POOL_BUDGET_UPPER_LIMIT);
    assert_eq!(
        maxed.doh_pool.available_permits(),
        DNS_POOL_BUDGET_UPPER_LIMIT
    );

    // Direct pool construction is clamped too, independent of the interceptor.
    let pool: KeepAlivePool<()> = KeepAlivePool::new(
        "clamp_test_pool",
        usize::MAX,
        usize::MAX,
        Duration::from_secs(20),
    );
    assert_eq!(pool.max_idle, DNS_POOL_BUDGET_UPPER_LIMIT);
    assert_eq!(pool.available_permits(), DNS_POOL_BUDGET_UPPER_LIMIT);

    let zeroed = make_interceptor(0, 0);
    assert_eq!(zeroed.doh_pool.max_idle, 1);
    assert_eq!(zeroed.doh_pool.available_permits(), 1);
}

#[tokio::test]
async fn network_change_clears_idle_pools_eagerly() {
    let (interceptor, _tun_rx) = test_interceptor();
    let doh_generation = interceptor.doh_pool.generation();

    interceptor.on_network_change();

    assert_ne!(
        interceptor.doh_pool.generation(),
        doh_generation,
        "a DoH stream dialed before the change must not be pooled"
    );
}

/// Builds the exact wire form for root (`.`) and trailing-dot names.
fn build_dot_query(tx_id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[0..2].copy_from_slice(&tx_id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    let labels = name.trim_end_matches('.');
    if !labels.is_empty() {
        for label in labels.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn build_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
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

#[test]
fn parses_valid_query_and_rejects_malformed_or_looped() {
    let q = build_query(0x1234, "Example.COM", 1);
    let parsed = parse_dns_query(&q).expect("valid query");
    assert_eq!(parsed.tx_id, 0x1234);
    assert_eq!(parsed.qname, "example.com");
    assert_eq!(parsed.qtype, 1);
    assert_eq!(parsed.qclass, 1);

    // Truncated
    assert!(parse_dns_query(&q[..11]).is_none());
    // Self-referencing compression pointer loop at offset 12
    let mut looped = q[..12].to_vec();
    looped.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    assert!(parse_dns_query(&looped).is_none());
}

#[test]
fn extracts_response_ttl_and_ips() {
    let q = build_query(0xabcd, "nas.lan", 1);
    let r = build_a_response(&q, Ipv4Addr::new(192, 168, 1, 50), 120);
    let (ttl, ips) = parse_dns_response_meta(&r);
    assert_eq!(ttl, Some(120));
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]);
}

#[test]
fn cache_hit_shares_wire_and_evicts_lru() {
    let mut cache = DnsCache::new(2);
    let t0 = Instant::now();
    let q1 = parse_dns_query(&build_query(0x1111, "a.example", 1)).expect("q1");
    let q2 = parse_dns_query(&build_query(0x2222, "b.example", 1)).expect("q2");
    let q3 = parse_dns_query(&build_query(0x3333, "c.example", 1)).expect("q3");

    let r1 = build_a_response(
        &build_query(0x1111, "a.example", 1),
        Ipv4Addr::new(1, 1, 1, 1),
        30,
    );
    let r2 = build_a_response(
        &build_query(0x2222, "b.example", 1),
        Ipv4Addr::new(2, 2, 2, 2),
        30,
    );
    let r3 = build_a_response(
        &build_query(0x3333, "c.example", 1),
        Ipv4Addr::new(3, 3, 3, 3),
        30,
    );

    cache.insert(&q1, Arc::from(r1), 30, t0);
    cache.insert(&q2, Arc::from(r2), 30, t0);

    // A hit shares the cached wire buffer and refreshes LRU; the cached
    // buffer keeps its original `tx_id` because the reply path patches it.
    let q1_again = DnsQuery {
        tx_id: 0x9999,
        ..q1.clone()
    };
    let hit = cache
        .get(&q1_again, t0 + Duration::from_secs(5))
        .expect("hit");
    assert_eq!(u16::from_be_bytes([hit[0], hit[1]]), 0x1111);

    // Insert q3 -> evicts LRU (q2).
    cache.insert(&q3, Arc::from(r3), 30, t0 + Duration::from_secs(6));
    assert!(cache.get(&q2, t0 + Duration::from_secs(7)).is_none());
    assert!(cache.get(&q1, t0 + Duration::from_secs(7)).is_some());

    // Expired after TTL.
    assert!(cache.get(&q1, t0 + Duration::from_secs(31)).is_none());
}

#[test]
fn cache_never_exceeds_max_entries_for_unique_names() {
    const MAX: usize = 64;
    let t0 = Instant::now();
    let mut cache = DnsCache::new(MAX);
    for idx in 0..(4 * MAX) {
        let name = format!("host{idx}.example");
        let wire = build_query(0x1234, &name, 1);
        let query = parse_dns_query(&wire).expect("query");
        let resp = build_a_response(&wire, Ipv4Addr::new(9, 9, 9, 9), 30);
        cache.insert(&query, Arc::from(resp), 30, t0);
        let total: usize = cache.entries.values().map(HashMap::len).sum();
        assert!(total <= MAX, "{total} entries cached for a {MAX} bound");
    }
    assert_eq!(cache.len, MAX, "the cache must fill up to its bound");
}

#[test]
fn ttl_zero_answer_is_not_cached() {
    let q = build_query(0x4242, "nocache.example", 1);
    // RFC 1035 §3.2.1: TTL 0 means "do not cache".
    assert_eq!(
        parse_dns_response_meta(&build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 0)).0,
        None
    );
    // Non-zero TTLs keep the `MIN_CACHE_TTL_SECS` floor.
    assert_eq!(
        parse_dns_response_meta(&build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 1)).0,
        Some(MIN_CACHE_TTL_SECS)
    );
    assert_eq!(
        parse_dns_response_meta(&build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 120)).0,
        Some(120)
    );
}

#[test]
fn cache_separates_dnssec_ok_from_plain_queries() {
    let mut cache = DnsCache::new(4);
    let now = Instant::now();
    let plain_wire = build_query_with_edns0_do(0x1234, "dnssec.example", 1, false);
    let signed_wire = build_query_with_edns0_do(0x1234, "dnssec.example", 1, true);
    let q_plain = parse_dns_query(&plain_wire).expect("plain query");
    let q_signed = parse_dns_query(&signed_wire).expect("signed query");
    assert!(!q_plain.dnssec_ok);
    assert!(q_signed.dnssec_ok);

    cache.insert(
        &q_plain,
        Arc::from(build_a_response(
            &build_query(0x1234, "dnssec.example", 1),
            Ipv4Addr::new(1, 2, 3, 4),
            60,
        )),
        60,
        now,
    );
    cache.insert(
        &q_signed,
        Arc::from(build_a_response(
            &build_query(0x1234, "dnssec.example", 1),
            Ipv4Addr::new(5, 6, 7, 8),
            60,
        )),
        60,
        now,
    );

    let plain_hit = cache.get(&q_plain, now).expect("plain hit");
    let signed_hit = cache.get(&q_signed, now).expect("signed hit");
    assert_eq!(
        parse_dns_response_meta(&plain_hit).1,
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
    assert_eq!(
        parse_dns_response_meta(&signed_hit).1,
        vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]
    );
}

#[test]
fn tcp_query_bound_keeps_edns0_do_above_the_udp_limit() {
    let mut wire = build_query_with_edns0_do(0xbeef, "large.example", 1, true);
    let rdata = 1300u16;
    let len_pos = wire.len() - 2;
    wire[len_pos..].copy_from_slice(&rdata.to_be_bytes());
    wire.extend(vec![0u8; usize::from(rdata)]);
    assert!(wire.len() > MAX_DNS_QUERY_BYTES);
    assert!(wire.len() < MAX_DOH_RESPONSE_BYTES);

    let parsed = parse_dns_query_bounded(&wire, MAX_DOH_RESPONSE_BYTES).expect("large TCP query");
    assert!(
        parsed.dnssec_ok,
        "the EDNS0 DO bit must enter the cache key"
    );
    assert!(parse_dns_query(&wire).is_none(), "UDP stays at 1232 bytes");
}

#[test]
fn rejects_response_question_mismatch() {
    let query = parse_dns_query(&build_query(0x1111, "good.example", 1)).expect("query");

    // Case-insensitive match on the same name/type/class is accepted.
    let matching = build_a_response(
        &build_query(0x1111, "Good.Example", 1),
        Ipv4Addr::new(1, 2, 3, 4),
        60,
    );
    assert!(response_question_matches(
        &query,
        &matching,
        Some(query.tx_id)
    ));

    let wrong_name = build_a_response(
        &build_query(0x1111, "evil.example", 1),
        Ipv4Addr::new(1, 2, 3, 4),
        60,
    );
    assert!(!response_question_matches(
        &query,
        &wrong_name,
        Some(query.tx_id)
    ));

    let wrong_type = build_a_response(
        &build_query(0x1111, "good.example", 28),
        Ipv4Addr::new(1, 2, 3, 4),
        60,
    );
    assert!(!response_question_matches(
        &query,
        &wrong_type,
        Some(query.tx_id)
    ));

    let mut class_query = build_query(0x1111, "good.example", 1);
    let class_at = class_query.len() - 2;
    class_query[class_at..].copy_from_slice(&3u16.to_be_bytes());
    let wrong_class = build_a_response(&class_query, Ipv4Addr::new(1, 2, 3, 4), 60);
    assert!(!response_question_matches(
        &query,
        &wrong_class,
        Some(query.tx_id)
    ));

    // Truncated, question-less, multi-question, and QR=0 responses never match.
    assert!(!response_question_matches(
        &query,
        &matching[..11],
        Some(query.tx_id)
    ));
    let mut no_question = matching.clone();
    no_question[4] = 0;
    no_question[5] = 0;
    assert!(!response_question_matches(
        &query,
        &no_question,
        Some(query.tx_id)
    ));

    let mut two_questions = matching.clone();
    two_questions[4] = 0;
    two_questions[5] = 2;
    assert!(!response_question_matches(
        &query,
        &two_questions,
        Some(query.tx_id)
    ));

    let mut qr_zero = matching.clone();
    qr_zero[2] &= !0x80;
    assert!(!response_question_matches(
        &query,
        &qr_zero,
        Some(query.tx_id)
    ));

    let mut multi_q_query = build_query(0x1111, "good.example", 1);
    multi_q_query[4] = 0;
    multi_q_query[5] = 2;
    assert!(parse_dns_query(&multi_q_query).is_none());
}

#[test]
fn doh_id_zero_is_allowed_and_wrong_id_rejected() {
    let query_wire = build_query(0x1234, "id.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    // A cacheable answer with a non-zero wrong ID is rejected.
    let bad = build_a_response(
        &build_query(0xbeef, "id.example", 1),
        Ipv4Addr::new(203, 0, 113, 9),
        60,
    );
    assert!(
        validated_response_meta(&query, &bad, Some(query.tx_id)).is_none(),
        "wrong-ID reply must be rejected before caching"
    );
    let (interceptor, _) = test_interceptor();
    assert!(
        interceptor
            .cache
            .lock()
            .expect("cache")
            .get(&query, Instant::now())
            .is_none(),
        "a rejected reply must not enter the cache"
    );

    // RFC 8484 DoH answers carry ID 0 while the client query keeps its ID.
    let mut doh_resp = build_a_response(&query_wire, Ipv4Addr::new(1, 1, 1, 1), 60);
    doh_resp[0..2].copy_from_slice(&0u16.to_be_bytes());
    let (ttl, ips) = validated_response_meta(&query, &doh_resp, None).expect("DoH ID 0 accepted");
    assert_eq!(ttl, Some(60));
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
}

#[test]
fn validated_response_ttl_matches_validated_response_meta() {
    let query_wire = build_query(0x1234, "ttl.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    let doh: Option<u16> = None;
    let local = Some(query.tx_id);
    let mut good = build_a_response(&query_wire, Ipv4Addr::new(1, 1, 1, 1), 60);
    good[0..2].copy_from_slice(&0u16.to_be_bytes());
    let mut truncated = good.clone();
    truncated[2] |= 0x02; // TC=1
    let mut ttl_zero = build_a_response(&query_wire, Ipv4Addr::new(1, 1, 1, 1), 0);
    ttl_zero[0..2].copy_from_slice(&0u16.to_be_bytes());
    let mut cut = good.clone();
    cut.truncate(query_wire.len()); // question intact, answer section gone
    let bad_id = build_a_response(
        &build_query(0xbeef, "ttl.example", 1),
        Ipv4Addr::new(1, 1, 1, 1),
        60,
    );
    for (resp, expected) in [
        (&good, doh),
        (&truncated, doh),
        (&ttl_zero, doh),
        (&cut, doh),
        (&bad_id, local),
    ] {
        assert_eq!(
            validated_response_ttl(&query, resp, expected),
            validated_response_meta(&query, resp, expected).map(|(ttl, _ips)| ttl)
        );
    }
    assert_eq!(validated_response_ttl(&query, &good, doh), Some(Some(60)));
    assert_eq!(validated_response_ttl(&query, &bad_id, local), None);
}

#[test]
fn parses_dns_upstreams() {
    assert_eq!(
        DnsUpstream::parse("https://dns.nextdns.io/abc123").expect("doh"),
        DnsUpstream::Doh {
            host: "dns.nextdns.io".into(),
            port: 443,
            path: "/abc123".into(),
        }
    );
    assert_eq!(
        DnsUpstream::parse("https://1.1.1.1:8443/dns-query").expect("doh port"),
        DnsUpstream::Doh {
            host: "1.1.1.1".into(),
            port: 8443,
            path: "/dns-query".into(),
        }
    );
    // Only https:// DoH upstreams are supported.
    for rejected in ["tcp://1.1.1.1:53", "udp://1.1.1.1:53", "8.8.8.8:53"] {
        let err = DnsUpstream::parse(rejected).expect_err("plain upstream rejected");
        assert!(
            err.contains("only https:// DoH upstreams are supported"),
            "{rejected}: {err}"
        );
    }
    assert!(DnsUpstream::parse("https://evil.com/\r\nX: y").is_err());
    assert!(DnsUpstream::parse("https://[bad]/dns-query").is_err());
    assert!(DnsUpstream::parse("http://1.1.1.1/dns-query").is_err());
    assert!(DnsUpstream::parse("tcp://1.1.1.1:0").is_err());
    assert!(DnsUpstream::parse("udp://1.1.1.1:0").is_err());
}

#[tokio::test]
async fn oversized_udp_query_gets_immediate_servfail_with_matching_id() {
    let (interceptor, mut tun_rx) = test_interceptor();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let mut wire = build_query(0xbeef, "big.example", 1);
    wire.resize(MAX_DNS_QUERY_BYTES + 1, 0);
    assert_eq!(wire.len(), MAX_DNS_QUERY_BYTES + 1);
    let dropped_before = interceptor.stats().dropped_malformed;

    interceptor.handle_query(src, dst, &wire);

    let reply = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("oversized UDP query must get an immediate SERVFAIL, not a drop")
        .expect("reply packet");
    let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
        .expect("udp");
    assert_eq!(udp.payload.len(), 12, "SERVFAIL must be header-only");
    assert_eq!(
        u16::from_be_bytes([udp.payload[0], udp.payload[1]]),
        0xbeef,
        "transaction ID must be copied from the query"
    );
    assert_eq!(udp.payload[2] & 0x80, 0x80, "QR must be 1");
    assert_eq!(udp.payload[2] & 0x01, 0x01, "RD bit must be copied");
    assert_eq!(udp.payload[3] & 0x0f, 2, "RCODE must be SERVFAIL");
    assert!(
        udp.payload[4..12].iter().all(|&b| b == 0),
        "all section counts must be zero"
    );
    assert_eq!(
        interceptor.stats().dropped_malformed,
        dropped_before + 1,
        "the oversized query must still be counted"
    );
}

#[test]
fn dns_upstream_display_omits_the_doh_path() {
    // Profile IDs and tokens live in the DoH path, and this string reaches
    // startup logs and `--check` stdout.
    let doh = DnsUpstream::parse("https://dns.nextdns.io/sekret-profile-id").expect("doh");
    assert_eq!(doh.to_string(), "https://dns.nextdns.io:443");
    assert!(!doh.to_string().contains("sekret-profile-id"));
    assert!(!format!("{doh:?}").contains("sekret-profile-id"));

    let custom = DnsUpstream::parse("https://1.1.1.1:8443/SECRET/dns-query").expect("doh");
    assert_eq!(custom.to_string(), "https://1.1.1.1:8443");
    assert!(!custom.to_string().contains("SECRET"));
    assert!(!format!("{custom:?}").contains("SECRET"));
}

#[tokio::test]
async fn doh_http_response_handles_ipv6_host_incremental_chunked_and_te_precedence() {
    assert_eq!(
        format_http_host_header("2606:4700:4700::1111", 443),
        "[2606:4700:4700::1111]"
    );
    assert_eq!(
        format_http_host_header("2606:4700:4700::1111", 8443),
        "[2606:4700:4700::1111]:8443"
    );
    assert_eq!(
        format_http_host_header("dns.nextdns.io", 443),
        "dns.nextdns.io"
    );

    // Incremental chunked response must return immediately on 0\r\n\r\n
    // without waiting for EOF, and Transfer-Encoding must win over Content-Length.
    let (mut client, mut server) = tokio::io::duplex(512);
    let wire_body = build_a_response(
        &build_query(0x5555, "chunked.test", 1),
        Ipv4Addr::new(1, 2, 3, 4),
        60,
    );
    let expected = wire_body.clone();
    let writer = tokio::spawn(async move {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 9999\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            wire_body.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(&wire_body).await.expect("body");
        server.write_all(b"\r\n0\r\n\r\n").await.expect("term");
        // Deliberately keep `server` open to prove we do not wait for EOF!
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let parsed = timeout(Duration::from_secs(1), read_doh_http_response(&mut client))
        .await
        .expect("chunked DoH must not block waiting for EOF")
        .expect("valid chunked response");
    assert_eq!(parsed, expected);
    writer.abort();

    // Malformed chunk missing CRLF after payload must error.
    assert!(try_decode_chunked_body(b"4\r\nabcdXX0\r\n\r\n").is_err());

    // TC=1 truncated DNS response must NOT be cached; NOERROR NODATA must be cached briefly.
    let mut tc_resp = build_a_response(
        &build_query(0x6666, "trunc.test", 1),
        Ipv4Addr::new(5, 6, 7, 8),
        120,
    );
    tc_resp[2] |= 0x02; // TC=1
    assert_eq!(parse_dns_response_meta(&tc_resp).0, None);

    let mut nodata = build_query(0x7777, "nodata.test", 28);
    nodata[2] = 0x81;
    nodata[3] = 0x80; // QR=1, NOERROR, ANCOUNT=0
    assert_eq!(
        parse_dns_response_meta(&nodata).0,
        Some(NEGATIVE_CACHE_TTL_SECS)
    );
}

#[test]
fn builds_valid_servfail() {
    let q = build_query(0x4242, "fail.example", 1);
    let sf = build_servfail_response(&q).expect("servfail");
    assert_eq!(u16::from_be_bytes([sf[0], sf[1]]), 0x4242);
    assert_eq!(sf[2] & 0x80, 0x80); // QR=1
    assert_eq!(sf[3] & 0x0f, 2); // SERVFAIL
}

#[test]
fn skip_dns_name_matches_parse_dns_name_offsets_and_errors() {
    let mut wire = vec![0u8; 12];
    wire.extend_from_slice(&[3, b'w', b'w', b'w']); // 12..16
    wire.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']); // 16..24
    wire.push(0); // 24: root ends the first name
    wire.extend_from_slice(&[3, b'c', b'o', b'm', 0xc0, 0x10]); // 25..31 pointer -> 16

    // Uncompressed name and compression-pointer name must report the same
    // end offset as `parse_dns_name`.
    for (start, expected) in [(12usize, 25usize), (25, 31)] {
        let skipped = skip_dns_name(&wire, start).expect("valid name");
        let (_, parsed) = parse_dns_name(&wire, start).expect("valid name");
        assert_eq!(skipped, expected, "skip offset for start {start}");
        assert_eq!(skipped, parsed, "offset must match parse for start {start}");
    }

    // Pointer loop at offset 12 (`12 -> 12`), truncated label, truncated
    // pointer, and reserved label flags must all be rejected by both.
    let loop_wire = [vec![0u8; 12], vec![0xc0, 0x0c]].concat();
    let truncated_label = [3u8, b'a'];
    let truncated_pointer = [0xc0u8];
    let reserved_flags = [0x40u8];
    for (bad, start) in [
        (&loop_wire[..], 12usize),
        (&truncated_label[..], 0),
        (&truncated_pointer[..], 0),
        (&reserved_flags[..], 0),
    ] {
        assert!(skip_dns_name(bad, start).is_none(), "must reject bad name");
        assert!(parse_dns_name(bad, start).is_none(), "must reject bad name");
    }
    assert!(skip_dns_name(&wire, wire.len()).is_none(), "start past end");

    // Name-length limit: four 63-byte labels fit, a fifth exceeds
    // `MAX_DNS_NAME_LEN` and is rejected by both parsers.
    let mut fits = Vec::new();
    for _ in 0..4 {
        fits.push(63u8);
        fits.extend_from_slice(&[b'a'; 63]);
    }
    fits.push(0);
    assert_eq!(skip_dns_name(&fits, 0), Some(fits.len()));
    assert_eq!(
        parse_dns_name(&fits, 0).map(|(_, off)| off),
        Some(fits.len())
    );

    let mut too_long = fits[..fits.len() - 1].to_vec();
    too_long.push(63);
    too_long.extend_from_slice(&[b'a'; 63]);
    too_long.push(0);
    assert!(skip_dns_name(&too_long, 0).is_none());
    assert!(parse_dns_name(&too_long, 0).is_none());

    // Bytes >= 0x80 expand to 2-byte UTF-8 in `parse_dns_name`, so
    // 63+63+61 bytes of 0xFF exceed the bound by expanded length even
    // though the wire length (189) fits.
    let mut non_ascii = Vec::new();
    for label_len in [63usize, 63, 61] {
        non_ascii.push(label_len as u8);
        non_ascii.extend_from_slice(&[0xffu8; 63][..label_len]);
    }
    non_ascii.push(0);
    assert!(skip_dns_name(&non_ascii, 0).is_none());
    assert!(parse_dns_name(&non_ascii, 0).is_none());

    // Parity edge: 63+63+2 bytes of 0xFF fit by raw length (130 incl. dots)
    // but expand to 258 bytes, over the 255 bound. Both parsers must reject.
    let mut edge = Vec::new();
    for label_len in [63usize, 63, 2] {
        edge.push(label_len as u8);
        edge.extend_from_slice(&[0xffu8; 63][..label_len]);
    }
    edge.push(0);
    assert!(skip_dns_name(&edge, 0).is_none());
    assert!(
        parse_dns_name(&edge, 0).is_none(),
        "expanded length must be checked"
    );
}

#[tokio::test]
async fn lan_and_dotless_names_forward_to_tunnel() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake tunnel server");
    let tunnel_addr = listener.local_addr().expect("addr");
    let (interceptor, mut tun_rx) = test_interceptor_with_server(tunnel_addr);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_000);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    for (tx_id, name) in [(0x7001u16, "nas.lan"), (0x7002, "router")] {
        interceptor.handle_query(src, dst, &build_query(tx_id, name, 1));
        // The tunneled resolver must be dialed (no local split any more);
        // dropping the stream makes the DoH exchange fail -> SERVFAIL.
        let (stream, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("the tunneled resolver must be dialed")
            .expect("accept");
        drop(stream);
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp");
        assert_eq!(
            udp.payload[3] & 0x0f,
            2,
            "{name}: fake tunnel cannot answer"
        );
    }
    assert_eq!(interceptor.stats().misses, 2);
}

#[tokio::test]
async fn root_and_trailing_dot_names_forward_to_tunnel() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake tunnel server");
    let tunnel_addr = listener.local_addr().expect("addr");
    let (interceptor, mut tun_rx) = test_interceptor_with_server(tunnel_addr);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    for (tx_id, name) in [(0xd101u16, "."), (0xd102, "router.")] {
        interceptor.handle_query(src, dst, &build_dot_query(tx_id, name, 1));
        let (stream, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("the tunneled resolver must be dialed")
            .expect("accept");
        drop(stream);
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp");
        assert_eq!(
            udp.payload[3] & 0x0f,
            2,
            "{name}: fake tunnel cannot answer"
        );
    }
}

#[tokio::test]
async fn dotted_and_dotless_names_forward_to_tunnel() {
    for name in ["example.com", "router"] {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fake tunnel server");
        let tunnel_addr = listener.local_addr().expect("addr");
        let (interceptor, mut tun_rx) = test_interceptor_with_server(tunnel_addr);

        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_002);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
        interceptor.handle_query(src, dst, &build_query(0xa201, name, 1));
        let (stream, _) = timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("the tunneled resolver must be dialed")
            .expect("accept");
        drop(stream);

        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp");
        assert_eq!(
            udp.payload[3] & 0x0f,
            2,
            "{name}: fake tunnel cannot answer"
        );
        assert_eq!(interceptor.stats().misses, 1, "{name}");
    }
}
fn test_interceptor() -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1))
}

fn test_interceptor_with_server(
    server_addr: SocketAddr,
) -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    let (tun_tx, tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(server_addr, dummy_reality, [2u8; 16]);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    dns_cfg.query_timeout = Duration::from_millis(300);
    (DnsInterceptor::new(client_cfg, dns_cfg, tun_tx), tun_rx)
}

fn tcp_stream_pair() -> (TunTcpStream, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    let (in_tx, in_rx) = mpsc::channel(8);
    let (out_tx, out_rx) = mpsc::channel(8);
    let stream = TunTcpStream::new_with_accounting(
        in_rx,
        out_tx,
        Arc::new(Notify::new()),
        None,
        None,
        None,
        RelayBufPool::new(),
    );
    (stream, in_tx, out_rx)
}

fn tcp_frame(wire: &[u8]) -> Vec<u8> {
    let len = u16::try_from(wire.len()).expect("test frame fits");
    let mut out = Vec::with_capacity(2 + wire.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(wire);
    out
}

async fn read_tcp_frame(rx: &mut mpsc::Receiver<Vec<u8>>) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    while buf.len() < 2 {
        buf.extend_from_slice(&rx.recv().await?);
    }
    let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    while buf.len() < 2 + len {
        buf.extend_from_slice(&rx.recv().await?);
    }
    Some(buf[2..2 + len].to_vec())
}

fn build_large_response(query: &[u8], txt_records: usize) -> Vec<u8> {
    let mut resp = build_a_response(query, Ipv4Addr::new(203, 0, 113, 42), 120);
    let count = u16::try_from(1 + txt_records).expect("test record count");
    resp[6..8].copy_from_slice(&count.to_be_bytes());
    for _ in 0..txt_records {
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&201u16.to_be_bytes());
        resp.push(200u8);
        resp.extend_from_slice(&[b'x'; 200]);
    }
    resp
}

#[tokio::test]
async fn tcp_dns_rejects_zero_and_oversized_length_prefixes() {
    for prefix in [0u16, u16::MAX] {
        let (interceptor, _tun_rx) = test_interceptor();
        let (stream, in_tx, mut out_rx) = tcp_stream_pair();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_002);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
        in_tx
            .send(prefix.to_be_bytes().to_vec())
            .await
            .expect("queue prefix");

        let serve = tokio::spawn(async move {
            interceptor.serve_tcp_stream(src, dst, stream).await;
        });
        timeout(Duration::from_secs(1), serve)
            .await
            .expect("bad prefix closes the stream")
            .expect("stream task joined");
        assert!(out_rx.try_recv().is_err(), "bad prefix must get no reply");
    }
}

#[tokio::test]
async fn tcp_dns_drops_malformed_queries_without_a_reply() {
    let mut qr = build_query(0x5101, "answer.example", 1);
    qr[2] |= 0x80;
    let mut qdcount = build_query(0x5102, "empty.example", 1);
    qdcount[4..6].copy_from_slice(&0u16.to_be_bytes());

    for wire in [qr, qdcount] {
        let (interceptor, _tun_rx) = test_interceptor();
        let counters = Arc::clone(&interceptor.counters);
        let (stream, in_tx, mut out_rx) = tcp_stream_pair();
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_006);
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
        in_tx.send(tcp_frame(&wire)).await.expect("queue query");

        let serve = tokio::spawn(async move {
            interceptor.serve_tcp_stream(src, dst, stream).await;
        });
        timeout(Duration::from_secs(2), serve)
            .await
            .expect("malformed query closes the stream")
            .expect("stream task joined");
        assert!(
            out_rx.try_recv().is_err(),
            "malformed query must get no reply"
        );
        assert_eq!(counters.snapshot().dropped_malformed, 1);
    }
}

#[tokio::test]
async fn tcp_dns_serves_two_pipelined_queries_sequentially() {
    let (interceptor, _tun_rx) = test_interceptor();
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_003);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let first = build_query(0x1111, "one.example", 1);
    let second = build_query(0x2222, "two.example", 1);
    in_tx.send(tcp_frame(&first)).await.expect("queue first");
    in_tx.send(tcp_frame(&second)).await.expect("queue second");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    // The closed-loopback tunnel upstream fails both queries; the stream
    // must still answer them sequentially, in order, with SERVFAIL.
    for expected in [0x1111u16, 0x2222] {
        let resp = timeout(Duration::from_secs(3), read_tcp_frame(&mut out_rx))
            .await
            .expect("pipelined reply")
            .expect("reply bytes");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), expected);
        assert_eq!(resp[3] & 0x0f, 2);
    }

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
}

#[tokio::test]
async fn tcp_dns_overload_returns_servfail_with_the_query_tx_id() {
    let (interceptor, _tun_rx) = test_interceptor();
    let held = interceptor
        .inflight
        .clone()
        .try_acquire_many_owned(MAX_INFLIGHT_DNS_QUERIES as u32)
        .expect("hold all query permits");
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_004);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0xBEEF, "busy.example", 1);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("SERVFAIL reply")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xBEEF);
    assert_eq!(resp[2] & 0x02, 0);
    assert_eq!(resp[3] & 0x0f, 2);

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
    drop(held);
}

#[tokio::test]
async fn tcp_dns_upstream_failure_returns_servfail_without_caching_it() {
    let (interceptor, _tun_rx) = test_interceptor();
    let counters = Arc::clone(&interceptor.counters);
    let cache = Arc::clone(&interceptor.cache);
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_005);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0xCAFE, "slow.example", 1);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("SERVFAIL after upstream failure")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xCAFE);
    assert_eq!(resp[3] & 0x0f, 2);
    let stats = counters.snapshot();
    assert_eq!(stats.hits, 0);
    assert_eq!(stats.servfail_upstream, 1);
    assert!(cache.lock().expect("cache lock").entries.is_empty());

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
}

#[tokio::test]
async fn network_change_cancels_inflight_query_without_reply_or_cache_entry() {
    // A tunnel endpoint that accepts TCP but never speaks, so the query
    // can only finish by reaching `query_timeout` or cancellation.
    let silent_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind silent upstream");
    let silent_addr = silent_listener.local_addr().expect("addr");
    let _silent_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = silent_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut stream = stream;
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut [0u8; 1]).await;
                std::future::pending::<()>().await;
            });
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(silent_addr, dummy_reality, [2u8; 16]);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    // Far longer than the deadline below, so only cancellation can finish
    // the query in time.
    dns_cfg.query_timeout = Duration::from_secs(30);
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let wire = build_query(0x9001, "nas.lan", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_100);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);
    assert_eq!(
        interceptor.inflight.available_permits(),
        MAX_INFLIGHT_DNS_QUERIES - 1,
        "the in-flight query must hold its inflight permit"
    );

    interceptor.on_network_change();
    timeout(Duration::from_secs(2), async {
        while interceptor.inflight.available_permits() != MAX_INFLIGHT_DNS_QUERIES {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a network change must release the inflight permit promptly");

    assert!(
        tun_rx.try_recv().is_err(),
        "a cancelled query must not send a stale reply"
    );
    // Still a miss: nothing was cached, so the answer can never be replayed.
    interceptor.handle_query(src, dst, &wire);
    let stats = interceptor.stats();
    assert_eq!(
        stats.hits, 0,
        "a cancelled query must not populate the cache"
    );
    assert_eq!(stats.misses, 2);
    assert_eq!(stats.servfail_upstream, 0);
}

#[tokio::test]
async fn counters_track_concurrency_limit_servfail() {
    let (interceptor, mut tun_rx) = test_interceptor();
    // Hold every inflight permit so the next query hits the limit.
    let permits = interceptor
        .inflight
        .clone()
        .try_acquire_many_owned(MAX_INFLIGHT_DNS_QUERIES as u32)
        .expect("reserve inflight permits");

    let wire = build_query(0x8001, "example.com", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);

    let reply = tun_rx.recv().await.expect("servfail reply");
    let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
        .expect("udp");
    assert_eq!(udp.payload[3] & 0x0f, 2, "must be SERVFAIL");
    assert_eq!(interceptor.stats().servfail_concurrency, 1);
    assert_eq!(interceptor.stats().servfail_upstream, 0);
    drop(permits);
}

#[tokio::test]
async fn counters_track_upstream_failures() {
    // A tunneled upstream that cannot be reached fails fast and counts an
    // upstream SERVFAIL (the client config points at a closed loopback port).
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_002);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let (failing, mut failing_rx) = test_interceptor();
    let wire = build_query(0x8202, "example.com", 1);
    failing.handle_query(src, dst, &wire);
    let reply = timeout(Duration::from_secs(3), failing_rx.recv())
        .await
        .expect("servfail within timeout")
        .expect("reply");
    let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
        .expect("udp");
    assert_eq!(udp.payload[3] & 0x0f, 2);
    let stats = failing.stats();
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.servfail_upstream, 1);
    assert_eq!(stats.hits, 0);
}
#[tokio::test]
async fn cache_hits_count_tun_tx_full_drops() {
    // A 1-slot reply channel: the second cached hit cannot be queued.
    let (tun_tx, tun_rx) = mpsc::channel(1);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    dns_cfg.cache_size = 8;
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let query = parse_dns_query(&build_query(0x9101, "cached.example", 1)).expect("query");
    interceptor.cache.lock().expect("cache").insert(
        &query,
        Arc::from(build_a_response(
            &build_query(0x9101, "cached.example", 1),
            Ipv4Addr::new(203, 0, 113, 5),
            60,
        )),
        60,
        Instant::now(),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let wire = build_query(0x9101, "cached.example", 1);
    // The channel holds one reply; every further cached hit is dropped.
    for _ in 0..4 {
        interceptor.handle_query(src, dst, &wire);
    }
    let stats = interceptor.stats();
    assert_eq!(stats.hits, 4);
    assert_eq!(stats.tun_tx_dropped, 3);
    assert_eq!(tun_rx.len(), 1);
}

#[tokio::test]
async fn unframeable_dns_reply_counts_as_a_tun_tx_drop() {
    let (tun_tx, mut tun_rx) = mpsc::channel(4);
    let counters = DnsCounters::default();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Larger than a UDP datagram can carry: building the packet returns None.
    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        &vec![0u8; 70_000],
        PayloadPatch::default(),
        None,
    );

    assert_eq!(counters.tun_tx_dropped.get(), 1);
    assert!(tun_rx.try_recv().is_err());
}

#[tokio::test]
async fn send_udp_reply_reuses_and_recycles_pool_buffer() {
    let pool = Arc::new(crate::udp::ReplyBufPool::default());
    let (tun_tx, mut tun_rx) = mpsc::channel(4);
    let counters = DnsCounters::default();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"dns-payload",
        PayloadPatch::default(),
        Some(&pool),
    );
    let first = tun_rx.try_recv().expect("first reply");
    let capacity = first.capacity();
    assert!(pool.is_empty(), "take removes the pooled buffer");
    pool.put(first);
    assert!(!pool.is_empty(), "recycled buffer returned to pool");

    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"second-payload",
        PayloadPatch::default(),
        Some(&pool),
    );
    let second = tun_rx.try_recv().expect("second reply");
    assert!(second.capacity() >= capacity);
    assert!(pool.is_empty());
    pool.put(second);

    // A payload the packet builder cannot frame counts the drop and returns
    // the recycled buffer to the pool.
    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        &vec![0u8; 70_000],
        PayloadPatch::default(),
        Some(&pool),
    );
    assert!(!pool.is_empty(), "unframeable reply recycles its buffer");
    assert_eq!(counters.tun_tx_dropped.get(), 1);
}

#[tokio::test]
async fn send_udp_reply_recycles_pool_buffer_on_full_and_closed_channel() {
    let pool = Arc::new(crate::udp::ReplyBufPool::default());
    let (tun_tx, mut tun_rx) = mpsc::channel(1);
    let counters = DnsCounters::default();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"one",
        PayloadPatch::default(),
        Some(&pool),
    );
    let first = tun_rx.try_recv().expect("first reply");
    pool.put(first);
    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"two",
        PayloadPatch::default(),
        Some(&pool),
    );
    assert_eq!(counters.tun_tx_dropped.get(), 0);

    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"three",
        PayloadPatch::default(),
        Some(&pool),
    );
    assert_eq!(counters.tun_tx_dropped.get(), 1);
    assert!(!pool.is_empty(), "full channel returns the pooled buffer");

    drop(tun_rx);
    send_udp_reply(
        &tun_tx,
        &counters,
        src,
        dst,
        b"four",
        PayloadPatch::default(),
        Some(&pool),
    );
    assert_eq!(counters.tun_tx_dropped.get(), 2);
    assert!(!pool.is_empty(), "closed channel returns the pooled buffer");
}

#[tokio::test]
async fn interceptor_handle_query_uses_wired_reply_pool() {
    let pool = Arc::new(crate::udp::ReplyBufPool::default());
    let mut seed = Vec::with_capacity(2048);
    seed.extend_from_slice(b"seed");
    let seeded_capacity = seed.capacity();
    pool.put(seed);
    assert!(!pool.is_empty(), "seeded reply buffer must enter the pool");

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    let interceptor =
        DnsInterceptor::new(client_cfg, dns_cfg, tun_tx).with_reply_pool(Arc::clone(&pool));

    let query_wire = build_query(0x9101, "cached.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    interceptor.cache.lock().expect("cache").insert(
        &query,
        Arc::from(build_a_response(
            &query_wire,
            Ipv4Addr::new(203, 0, 113, 5),
            60,
        )),
        60,
        Instant::now(),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &query_wire);
    let first = tun_rx.try_recv().expect("cached reply");
    assert!(
        first.capacity() >= seeded_capacity,
        "interceptor reply must reuse the wired pool buffer: capacity {} < {seeded_capacity}",
        first.capacity()
    );
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&first).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x9101);
    assert_eq!(
        parse_dns_response_meta(payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]
    );
    assert!(
        pool.is_empty(),
        "taking the pooled buffer must empty the pool"
    );
    pool.put(first);
    assert!(
        !pool.is_empty(),
        "returned reply buffer must recycle into the pool"
    );
    let recycled = pool.take();
    assert!(
        recycled.capacity() >= seeded_capacity,
        "recycled buffer capacity must be preserved"
    );
    pool.put(recycled);

    // A second cached flow with a different tx_id still patches and builds
    // a valid reply from the recycled pool buffer.
    let second_wire = build_query(0x9102, "cached.example", 1);
    interceptor.handle_query(src, dst, &second_wire);
    let second = tun_rx.try_recv().expect("second cached reply");
    assert!(
        second.capacity() >= seeded_capacity,
        "second interceptor reply must reuse the wired pool buffer"
    );
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&second).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x9102);
    assert_eq!(
        parse_dns_response_meta(payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))]
    );
    assert!(
        pool.is_empty(),
        "second reply must consume the recycled pool buffer"
    );
}

#[test]
fn empty_noerror_response_for_aaaa_unconditionally() {
    let q = build_query(0xabcd, "example.com", 28);
    let resp = build_empty_noerror_response(&q).expect("noerror");
    assert_eq!(&resp[0..2], &[0xab, 0xcd]);
    assert_eq!(resp[2] & 0x80, 0x80); // QR=1
    assert_eq!(resp[3] & 0x0f, 0); // RCODE=0 (NOERROR)
    assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT=0
    assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0); // ARCOUNT=0 (no OPT in query)

    // When the query includes an EDNS0 OPT record, synthetic replies must
    // preserve EDNS0 OPT (ARCOUNT=1) so systemd-resolved does not degrade.
    let mut q_edns = build_query(0x1234, "example.com", 28);
    q_edns[11] = 1; // ARCOUNT=1
    q_edns.extend_from_slice(&EDNS0_OPT_RR);
    assert!(query_edns0_bounded(&q_edns, MAX_DNS_QUERY_BYTES).is_some());

    let resp_edns = build_empty_noerror_response(&q_edns).expect("noerror edns0");
    assert_eq!(u16::from_be_bytes([resp_edns[10], resp_edns[11]]), 1);
    assert!(resp_edns.ends_with(&EDNS0_OPT_RR));

    let sf_edns = build_servfail_response(&q_edns).expect("servfail edns0");
    assert_eq!(sf_edns[3] & 0x0f, 2); // SERVFAIL
    assert_eq!(u16::from_be_bytes([sf_edns[10], sf_edns[11]]), 1);
    assert!(sf_edns.ends_with(&EDNS0_OPT_RR));

    // Malformed/truncated Additional section must never panic.
    let mut q_trunc = build_query(0x5678, "example.com", 28);
    q_trunc[11] = 1;
    q_trunc.extend_from_slice(&[0x00, 0x00, 0x29]); // truncated OPT
    assert!(query_edns0_bounded(&q_trunc, MAX_DNS_QUERY_BYTES).is_none());
}

#[test]
fn aaaa_expanded_overlong_name_rejected_by_borrowed_parser() {
    // 63+63+1 bytes of 0xFF: the raw dotted length fits, but the expanded
    // UTF-8 length is 256 > MAX_DNS_NAME_LEN, so `parse_dns_name` rejects
    // it. The borrowed parser must agree; otherwise `answer_query` would
    // take the AAAA suppression path below, where building the empty
    // NOERROR reply fails and the query is dropped uncounted instead of
    // counted malformed at parse time.
    let mut q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label_len in [63usize, 63, 1] {
        q.push(label_len as u8);
        q.extend_from_slice(&[0xffu8; 63][..label_len]);
    }
    q.push(0);
    q.extend_from_slice(&28u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    assert!(parse_dns_query_borrowed_bounded(&q, MAX_DNS_QUERY_BYTES).is_none());
    assert!(parse_dns_query(&q).is_none());
    assert!(build_empty_noerror_response_bounded(&q, MAX_DNS_QUERY_BYTES).is_none());
}

#[tokio::test]
async fn doh_keepalive_reuses_single_stream_for_sequential_queries() {
    let (mut client, mut server) = tokio::io::duplex(2048);
    let q1 = build_query(0x1111, "one.example", 1);
    let q2 = build_query(0x2222, "two.example", 1);
    let r1 = build_a_response(&q1, Ipv4Addr::new(1, 1, 1, 1), 60);
    let r2 = build_a_response(&q2, Ipv4Addr::new(2, 2, 2, 2), 60);
    let r1_srv = r1.clone();
    let r2_srv = r2.clone();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        for resp in [&r1_srv, &r2_srv] {
            let n = server.read(&mut buf).await.expect("read req");
            assert!(n > 0);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                resp.len()
            );
            server.write_all(hdr.as_bytes()).await.expect("write hdr");
            server.write_all(resp).await.expect("write body");
            server.flush().await.expect("flush");
        }
    });

    let prefix = build_doh_request_prefix("/dns-query", "1.1.1.1");
    let (got1, reusable1) = send_doh_http_request(&mut client, &prefix, &q1)
        .await
        .expect("req1");
    assert_eq!(got1, r1);
    assert!(reusable1, "keep-alive response must be marked reusable");

    let (got2, reusable2) = send_doh_http_request(&mut client, &prefix, &q2)
        .await
        .expect("req2");
    assert_eq!(got2, r2);
    assert!(reusable2);

    srv_task.await.expect("server done");
}

#[test]
fn pooled_doh_attempt_timeout_caps_and_leaves_fresh_dial_budget() {
    assert_eq!(
        pooled_doh_attempt_timeout(DEFAULT_QUERY_TIMEOUT),
        DOH_POOLED_ATTEMPT_TIMEOUT_CAP
    );
    let small = Duration::from_millis(800);
    let sub = pooled_doh_attempt_timeout(small);
    assert_eq!(sub, Duration::from_millis(200));
    assert!(
        sub + sub < small,
        "two pooled attempts must leave budget for a fresh dial"
    );
    assert_eq!(pooled_doh_attempt_timeout(Duration::ZERO), Duration::ZERO);
}

#[tokio::test]
async fn keepalive_pool_reuses_expires_bounds_and_clears() {
    let t0 = Instant::now();
    let pool: KeepAlivePool<u32> = KeepAlivePool::new(
        "keepalive_test_pool",
        MAX_DNS_POOL_SIZE,
        MAX_DNS_POOL_CONCURRENT,
        DNS_POOL_IDLE_TTL,
    );

    // LIFO reuse within idle TTL.
    let (_, g0) = pool.take(t0);
    pool.put(1, g0, t0);
    pool.put(2, g0, t0 + Duration::from_secs(1));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.take(t0 + Duration::from_secs(5)).0, Some(2));
    assert_eq!(pool.take(t0 + Duration::from_secs(5)).0, Some(1));
    assert_eq!(pool.take(t0 + Duration::from_secs(5)).0, None);

    // Idle expiry discards stale streams passively.
    pool.put(10, g0, t0);
    assert_eq!(pool.take(t0 + DNS_POOL_IDLE_TTL).0, None);

    // Bounded to MAX_DNS_POOL_SIZE.
    for i in 0..(MAX_DNS_POOL_SIZE as u32 + 3) {
        pool.put(i, g0, t0);
    }
    assert_eq!(pool.len(), MAX_DNS_POOL_SIZE);

    // Clear empties the pool and rejects stale-generation puts.
    pool.clear();
    assert_eq!(pool.len(), 0);
    pool.put(99, g0, t0);
    assert_eq!(pool.len(), 0);
    assert_eq!(pool.take(t0).0, None);
}

#[test]
fn put_fresh_rejects_stale_mux_generation() {
    let source = Arc::new(AtomicU64::new(7));
    let pool: KeepAlivePool<u32> = KeepAlivePool::new(
        "put_fresh_mux_gen_test",
        MAX_DNS_POOL_SIZE,
        MAX_DNS_POOL_CONCURRENT,
        DNS_POOL_IDLE_TTL,
    );
    pool.set_source_generation(Arc::clone(&source));
    let now = Instant::now();
    let clear_gen = pool.clear_generation();

    pool.put_fresh(1, clear_gen, 7, now);
    assert_eq!(pool.len(), 1, "current mux generation must be accepted");

    source.fetch_add(1, Ordering::AcqRel);
    pool.put_fresh(2, clear_gen, 7, now);
    assert_eq!(
        pool.len(),
        0,
        "fresh stream from a replaced mux must not enter the pool"
    );
    pool.put_fresh(3, clear_gen, 8, now);
    assert_eq!(pool.len(), 1, "stream from the current mux is accepted");
}

fn build_query_with_edns0(tx_id: u16, name: &str, qtype: u16, udp_payload_size: u16) -> Vec<u8> {
    let mut q = build_query(tx_id, name, qtype);
    q[11] = 1; // ARCOUNT = 1
    q.push(0x00); // root name
    q.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
    q.extend_from_slice(&udp_payload_size.to_be_bytes()); // CLASS = UDP payload size
    q.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE / version / flags
    q.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    q
}

/// Builds a query with an EDNS0 `OPT` record and the given DNSSEC OK bit.
fn build_query_with_edns0_do(tx_id: u16, name: &str, qtype: u16, dnssec_ok: bool) -> Vec<u8> {
    let mut q = build_query_with_edns0(tx_id, name, qtype, 1232);
    if dnssec_ok {
        // DO is the top bit of the OPT TTL flags word, 4 bytes from the end
        // of the record when RDLENGTH is 0.
        let do_byte = q.len() - 4;
        q[do_byte] |= 0x80;
    }
    q
}

#[tokio::test]
async fn concurrency_limit_full_replies_with_servfail() {
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    // Exhaust all inflight DNS query permits.
    let _held_permits = interceptor
        .inflight
        .acquire_many(MAX_INFLIGHT_DNS_QUERIES as u32)
        .await
        .expect("acquire all permits");

    let q = build_query_with_edns0(0xBEEF, "saturated.example", 1, 1232);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &q);

    let pkt = tun_rx
        .try_recv()
        .expect("concurrency saturation must reply with SERVFAIL immediately");
    let ip = crate::packet::parse_ip(&pkt).expect("ip");
    let udp = crate::packet::parse_udp(ip.payload).expect("udp");
    assert_eq!(udp.src_port, 53);
    assert_eq!(udp.dst_port, 54_123);
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0xBEEF);
    assert_eq!(udp.payload[2] & 0x80, 0x80); // QR=1
    assert_eq!(udp.payload[3] & 0x0f, 2); // RCODE=2 (SERVFAIL)
    assert_eq!(u16::from_be_bytes([udp.payload[10], udp.payload[11]]), 1); // EDNS0 OPT preserved
    assert!(udp.payload.ends_with(&EDNS0_OPT_RR));
}

#[tokio::test]
async fn doh_oversized_response_parsed_cleanly_and_truncated_for_udp() {
    let q_edns = build_query_with_edns0(0xCAFE, "large.example", 16, 4096);
    let q_plain = build_query(0xCAFE, "large.example", 16);

    // Build a valid DNS response > 4096 bytes: 1 A record + 25 TXT records (~5.3 KiB).
    let mut big_resp = build_a_response(&q_plain, Ipv4Addr::new(203, 0, 113, 42), 120);
    let txt_records: u16 = 25;
    let total_ancount: u16 = 1 + txt_records;
    big_resp[6..8].copy_from_slice(&total_ancount.to_be_bytes());
    for _ in 0..txt_records {
        big_resp.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
        big_resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        big_resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        big_resp.extend_from_slice(&120u32.to_be_bytes()); // TTL
        big_resp.extend_from_slice(&201u16.to_be_bytes()); // RDLENGTH
        big_resp.push(200u8); // TXT string length
        big_resp.extend_from_slice(&[b'x'; 200]);
    }
    assert!(
        big_resp.len() > 4096 && big_resp.len() <= MAX_DOH_RESPONSE_BYTES,
        "test response should exceed legacy 4096 cap (len={})",
        big_resp.len()
    );

    let (mut client, mut server) = tokio::io::duplex(16_384);
    let wire_for_srv = big_resp.clone();
    let srv = tokio::spawn(async move {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: Application/DNS-Message; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            wire_for_srv.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(&wire_for_srv).await.expect("body");
        server.flush().await.expect("flush");
    });

    let parsed = read_doh_http_response(&mut client)
        .await
        .expect("oversized DoH response up to MAX_DOH_RESPONSE_BYTES must parse cleanly");
    srv.await.expect("srv");
    assert_eq!(parsed, big_resp);

    let (ttl, ips) = parse_dns_response_meta(&parsed);
    assert_eq!(ttl, Some(120));
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);

    // For UDP delivery, oversized response must be synthesized as TC=1
    // preserving tx_id, question, and EDNS0 OPT.
    let udp_reply_edns = fit_response_for_udp(&q_edns, &parsed).expect("truncated edns reply");
    assert!(udp_reply_edns.len() <= MAX_UDP_DNS_RESPONSE_BYTES);
    assert_eq!(
        u16::from_be_bytes([udp_reply_edns[0], udp_reply_edns[1]]),
        0xCAFE
    );
    assert_eq!(udp_reply_edns[2] & 0x80, 0x80); // QR=1
    assert_eq!(udp_reply_edns[2] & 0x02, 0x02); // TC=1
    assert_eq!(udp_reply_edns[3] & 0x0f, 0); // NOERROR
    assert_eq!(
        u16::from_be_bytes([udp_reply_edns[4], udp_reply_edns[5]]),
        1
    ); // QDCOUNT=1
    assert_eq!(
        u16::from_be_bytes([udp_reply_edns[6], udp_reply_edns[7]]),
        0
    ); // ANCOUNT=0
    assert_eq!(
        u16::from_be_bytes([udp_reply_edns[10], udp_reply_edns[11]]),
        1
    ); // ARCOUNT=1 (EDNS0 OPT preserved)
    assert!(udp_reply_edns.ends_with(&EDNS0_OPT_RR));

    // Non-EDNS0 query must truncate without adding OPT.
    let udp_reply_plain = fit_response_for_udp(&q_plain, &parsed).expect("truncated plain reply");
    assert!(udp_reply_plain.len() <= CLASSIC_UDP_DNS_RESPONSE_BYTES);
    assert_eq!(udp_reply_plain[2] & 0x02, 0x02); // TC=1
    assert_eq!(
        u16::from_be_bytes([udp_reply_plain[10], udp_reply_plain[11]]),
        0
    );

    // Client EDNS0 UDP payload size (e.g. 600 bytes) is respected when smaller than 1232.
    let q_edns_600 = build_query_with_edns0(0x1234, "mid.example", 16, 600);
    let mut resp_550 = build_a_response(
        &build_query(0x1234, "mid.example", 16),
        Ipv4Addr::new(1, 2, 3, 4),
        60,
    );
    resp_550.resize(550, 0);
    assert_eq!(
        fit_response_for_udp(&q_edns_600, &resp_550).expect("fits 600"),
        resp_550
    );
    let mut resp_700 = resp_550;
    resp_700.resize(700, 0);
    let trunc_700 = fit_response_for_udp(&q_edns_600, &resp_700).expect("exceeds 600");
    assert_eq!(trunc_700[2] & 0x02, 0x02); // TC=1
}

#[tokio::test]
async fn doh_rejects_invalid_or_missing_content_type() {
    let valid_body = build_a_response(
        &build_query(0x9001, "ct.example", 1),
        Ipv4Addr::new(9, 9, 9, 9),
        60,
    );

    // 1. HTML error page with 200 status must be rejected.
    {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let html = b"<html><body>Captive portal</body></html>";
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            html.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(html).await.expect("body");
        drop(server);
        let err = read_doh_http_response(&mut client)
            .await
            .expect_err("text/html must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // 2. Non-DNS application/* Content-Type must be rejected.
    {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            valid_body.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(&valid_body).await.expect("body");
        drop(server);
        let err = read_doh_http_response(&mut client)
            .await
            .expect_err("application/json must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // 3. Missing Content-Type must be rejected.
    {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            valid_body.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(&valid_body).await.expect("body");
        drop(server);
        let err = read_doh_http_response(&mut client)
            .await
            .expect_err("missing Content-Type must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // 4. Case-insensitive application/dns-message with parameters must succeed.
    {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: APPLICATION/DNS-MESSAGE; charset=binary\r\nContent-Length: {}\r\n\r\n",
            valid_body.len()
        );
        server.write_all(hdr.as_bytes()).await.expect("hdr");
        server.write_all(&valid_body).await.expect("body");
        drop(server);
        let got = read_doh_http_response(&mut client)
            .await
            .expect("case-insensitive application/dns-message with params must succeed");
        assert_eq!(got, valid_body);
    }
}

#[test]
fn doh_pool_generation_rejects_stale_put_after_clear() {
    let pool: KeepAlivePool<u32> = KeepAlivePool::new(
        "doh_pool",
        MAX_DNS_POOL_SIZE,
        MAX_DNS_POOL_CONCURRENT,
        DNS_POOL_IDLE_TTL,
    );
    let now = Instant::now();
    let gen0 = pool.generation();
    pool.put(1, gen0, now);

    let (taken, taken_gen) = pool.take(now);
    assert_eq!(taken, Some(1));
    assert_eq!(taken_gen, gen0);

    // Network change clears the pool and advances generation.
    pool.clear();
    assert_ne!(pool.generation(), gen0);

    // Returning the pre-transition stream must be silently dropped.
    pool.put(1, taken_gen, now);
    assert_eq!(pool.take(now).0, None);

    // A freshly dialed stream at the current generation is accepted.
    let gen1 = pool.generation();
    pool.put(2, gen1, now);
    assert_eq!(pool.take(now).0, Some(2));
}

#[test]
fn malformed_queries_count_as_dropped_malformed() {
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Truncated header, QR=1 response bit, and QDCOUNT=0 are all rejected.
    let mut qr_set = build_query(0x0001, "evil.example", 1);
    qr_set[2] |= 0x80;
    let mut no_question = build_query(0x0002, "evil.example", 1);
    no_question[4] = 0;
    no_question[5] = 0;
    for bad in [&[0u8; 5][..], &qr_set, &no_question] {
        interceptor.handle_query(src, dst, bad);
    }
    assert_eq!(interceptor.stats().dropped_malformed, 3);
    assert!(
        tun_rx.try_recv().is_err(),
        "malformed queries send no reply"
    );
}

#[tokio::test]
async fn clear_keepalive_pools_drops_idle_doh_sockets() {
    let (interceptor, _tun_rx) = test_interceptor();
    // Seed the DoH pool alone first: `has_idle_keepalive_pools` must see
    // it through the doh clause even with the other pools empty.
    let (doh_client, _doh_server) = tokio::io::duplex(64);
    let doh_stream: DohTlsStream = Box::new(doh_client);
    let doh_generation = interceptor.doh_pool.generation();
    interceptor
        .doh_pool
        .put(doh_stream, doh_generation, Instant::now());
    assert_eq!(interceptor.doh_pool.len(), 1);
    assert!(
        interceptor.has_idle_keepalive_pools(),
        "doh-only idle pool must count as reclaimable spare"
    );
    interceptor.clear_keepalive_pools();
    assert!(!interceptor.has_idle_keepalive_pools());

    assert_eq!(
        interceptor.doh_pool.len(),
        0,
        "screen-off must drop idle DoH sockets"
    );
}

#[tokio::test]
async fn clear_keepalive_pools_rejects_inflight_doh_put_via_interceptor() {
    // Path-level twin of the pool-level generation test: the rejection
    // must fire through `DnsInterceptor::clear_keepalive_pools`, the
    // API the engine idle-reclaim path calls.
    let (interceptor, _tun_rx) = test_interceptor();
    let (client, _server) = tokio::io::duplex(64);
    let stream: DohTlsStream = Box::new(client);
    let generation = interceptor.doh_pool.generation();
    interceptor.doh_pool.put(stream, generation, Instant::now());
    // Checkout simulates an in-flight query holding the stream.
    let (inflight, inflight_gen) = interceptor.doh_pool.take(Instant::now());
    let inflight = inflight.expect("seeded doh stream");
    assert!(!interceptor.has_idle_keepalive_pools());

    interceptor.clear_keepalive_pools();
    interceptor
        .doh_pool
        .put(inflight, inflight_gen, Instant::now());
    assert_eq!(
        interceptor.doh_pool.len(),
        0,
        "stale put after interceptor clear must be rejected"
    );
    assert!(interceptor.doh_pool.take(Instant::now()).0.is_none());
}

#[test]
fn borrowed_cache_lookup_has_hit_miss_eviction_parity() {
    let mut cache = DnsCache::new(2);
    let t0 = Instant::now();
    let q_a = parse_dns_query(&build_query(0x1111, "parity.example", 1)).expect("q");
    let q_aaaa = parse_dns_query(&build_query(0x2222, "parity.example", 28)).expect("q");
    let q_c = parse_dns_query(&build_query(0x3333, "other.example", 1)).expect("q");
    cache.insert(
        &q_a,
        Arc::from(build_a_response(
            &build_query(0x1111, "parity.example", 1),
            Ipv4Addr::new(1, 1, 1, 1),
            30,
        )),
        30,
        t0,
    );
    cache.insert(
        &q_aaaa,
        Arc::from(build_a_response(
            &build_query(0x2222, "parity.example", 28),
            Ipv4Addr::new(1, 1, 1, 1),
            30,
        )),
        30,
        t0,
    );
    // Same name but different type/class/DO bit are distinct entries.
    assert!(cache.get(&q_a, t0).is_some());
    assert!(cache.get(&q_aaaa, t0).is_some());
    let mut q_other_class = q_a.clone();
    q_other_class.qclass = 3;
    assert!(cache.get(&q_other_class, t0).is_none());
    let mut q_other_name = q_a.clone();
    q_other_name.qname = "elsewhere.example".to_owned();
    assert!(cache.get(&q_other_name, t0).is_none());
    // Misses insert nothing; `q_a` was refreshed first, so inserting a
    // third name evicts the older `q_a` entry.
    cache.insert(
        &q_c,
        Arc::from(build_a_response(
            &build_query(0x3333, "other.example", 1),
            Ipv4Addr::new(3, 3, 3, 3),
            30,
        )),
        30,
        t0,
    );
    assert!(cache.get(&q_a, t0).is_none());
    assert!(cache.get(&q_aaaa, t0).is_some());
    assert!(cache.get(&q_c, t0).is_some());
    // Expired entries miss and are removed.
    assert!(cache.get(&q_c, t0 + Duration::from_secs(31)).is_none());
}

#[test]
fn doh_prefixed_request_matches_legacy_format_byte_for_byte() {
    for (host, port, path) in [
        ("dns.nextdns.io", 443, "/abc123"),
        ("1.1.1.1", 8443, "/dns-query"),
        ("2606:4700:4700::1111", 443, "/dns-query"),
    ] {
        let host_header = format_http_host_header(host, port);
        let prefix = build_doh_request_prefix(path, &host_header);
        for len in [0usize, 12, 33, 512, 1232] {
            let query = vec![0xABu8; len];
            let mut expected = format!(
                    "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {len}\r\nConnection: keep-alive\r\n\r\n"
                )
                .into_bytes();
            expected.extend_from_slice(&query);
            let assembled = build_doh_request(&prefix, &query);
            assert_eq!(assembled, expected, "host={host} port={port} len={len}");
        }
    }
}

#[test]
fn doh_prefix_debug_redacts_the_secret_path() {
    let prefix = build_doh_request_prefix("/secret-path-abc123", "dns.example");
    assert_eq!(format!("{prefix:?}"), "\"<redacted>\"");
    assert!(
        prefix
            .windows(b"/secret-path-abc123".len())
            .any(|w| w == b"/secret-path-abc123"),
        "the raw bytes must still hold the path for the request itself"
    );
}

/// Appends one RR owned by the question name at offset 12 and returns the
/// byte offset of its TTL field.
fn push_rr(out: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) -> usize {
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let ttl_offset = out.len();
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdlength = u16::try_from(rdata.len()).expect("test rdata fits");
    out.extend_from_slice(&rdlength.to_be_bytes());
    out.extend_from_slice(rdata);
    ttl_offset
}

/// Builds a `len`-byte query whose Additional section holds one EDNS0 OPT
/// that advertises 1232 bytes and pads with a PADDING option.
fn build_padded_edns0_query(tx_id: u16, qtype: u16, len: usize) -> Vec<u8> {
    let mut q = build_query(tx_id, "huge.example", qtype);
    q[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
    let rdata_len = len
        .checked_sub(q.len() + EDNS0_OPT_RR.len())
        .expect("room for OPT");
    assert!(rdata_len >= 4, "at least one option header must fit");
    q.push(0); // root owner
    q.extend_from_slice(&41u16.to_be_bytes()); // OPT
    q.extend_from_slice(&[0x04, 0xd0]); // advertised UDP payload 1232
    q.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // TTL: DO set
    let rdlength = u16::try_from(rdata_len).expect("rdata fits");
    q.extend_from_slice(&rdlength.to_be_bytes());
    q.push(0x00);
    q.push(0x0c); // PADDING option
    let pad_len = u16::try_from(rdata_len - 4).expect("padding fits");
    q.extend_from_slice(&pad_len.to_be_bytes());
    q.resize(len, 0);
    assert_eq!(q.len(), len);
    q
}

fn test_aaaa_suppression_interceptor() -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    let (tun_tx, tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    dns_cfg.query_timeout = Duration::from_millis(300);
    (DnsInterceptor::new(client_cfg, dns_cfg, tun_tx), tun_rx)
}

/// Returns `true` when the IPv4 header and the UDP checksum of `pkt`
/// validate, so a rewritten TTL is covered by the checksum the stub checks.
fn udp4_checksum_ok(pkt: &[u8]) -> bool {
    const IP_HEADER: usize = 20;
    const UDP_HEADER: usize = 8;
    if pkt.len() < IP_HEADER + UDP_HEADER {
        return false;
    }
    let udp_len = usize::from(u16::from_be_bytes([pkt[IP_HEADER + 4], pkt[IP_HEADER + 5]]));
    let Some(udp) = pkt.get(IP_HEADER..IP_HEADER.saturating_add(udp_len)) else {
        return false;
    };
    let pseudo = sum_words(&pkt[12..20]) + u64::from(17u8) + udp_len as u64;
    fold_checksum(sum_words(&pkt[..IP_HEADER])) == 0 && fold_checksum(pseudo + sum_words(udp)) == 0
}

fn sum_words(data: &[u8]) -> u64 {
    let (pairs, odd) = data.as_chunks::<2>();
    let mut sum = pairs
        .iter()
        .map(|pair| u64::from(u16::from_be_bytes(*pair)))
        .sum::<u64>();
    if let Some(&byte) = odd.first() {
        sum += u64::from(byte) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[tokio::test]
async fn cached_answer_serves_the_remaining_ttl() {
    let (interceptor, mut tun_rx) = test_interceptor();
    let query = build_query(0x2323, "ttl.example", 1);

    // AN A 300, NS 200, AR A 100, AR OPT (its TTL word is flags, not a TTL).
    let mut resp = query.clone();
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1, NOERROR
    resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp[8..10].copy_from_slice(&1u16.to_be_bytes()); // NSCOUNT=1
    resp[10..12].copy_from_slice(&2u16.to_be_bytes()); // ARCOUNT=2
    let an_ttl = push_rr(&mut resp, 1, 300, &[203, 0, 113, 7]);
    let ns_ttl = push_rr(&mut resp, 2, 200, &[3, b'n', b's', b'1', 0]);
    let ar_ttl = push_rr(&mut resp, 1, 100, &[198, 51, 100, 1]);
    let opt_off = resp.len();
    resp.extend_from_slice(&EDNS0_OPT_RR);

    // Seed the cache as if the answer had been stored 7 s ago.
    let parsed = parse_dns_query(&query).expect("query");
    interceptor.cache.lock().expect("cache lock").insert(
        &parsed,
        Arc::from(resp.as_slice()),
        300,
        Instant::now() - Duration::from_secs(7),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_000);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &query);
    let pkt = tun_rx
        .try_recv()
        .expect("a cache hit answers synchronously");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(
        u16::from_be_bytes([payload[0], payload[1]]),
        0x2323,
        "the served answer must carry the client tx_id"
    );
    for (offset, original, remaining) in [
        (an_ttl, 300u32, 293u32),
        (ns_ttl, 200, 193),
        (ar_ttl, 100, 93),
    ] {
        assert_eq!(
            u32::from_be_bytes(payload[offset..offset + 4].try_into().expect("4 bytes")),
            remaining,
            "a 7 s old cached RR (original {original} s) must serve its remaining TTL"
        );
    }
    assert_eq!(
        &payload[opt_off..],
        &resp[opt_off..],
        "the OPT class, flags and options must never be aged"
    );
    assert_eq!(
        payload.len(),
        resp.len(),
        "a TTL rewrite must not resize it"
    );
    assert!(
        udp4_checksum_ok(&pkt),
        "the rewritten TTLs must be covered by the packet checksums"
    );
    let mut corrupt = pkt.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    assert!(
        !udp4_checksum_ok(&corrupt),
        "the checksum check must reject a changed payload"
    );

    // The extractor skips the OPT TTL word and fails safe on a bad tail.
    let fields = response_ttl_fields(&resp).expect("well-formed response");
    assert_eq!(fields.len(), 3, "AN, NS and AR non-OPT TTLs only");
    assert_eq!(
        fields[0],
        (u32::try_from(an_ttl).expect("offset fits u32"), 300)
    );
    assert!(
        fields
            .iter()
            .all(|&(offset, _)| offset as usize != opt_off + 4),
        "the OPT TTL word holds flags, never a lifetime"
    );
    let mut cut = resp.clone();
    cut.truncate(resp.len() - 3);
    assert!(
        response_ttl_fields(&cut).is_none(),
        "an unparsable RR tail disables aging instead of dropping the answer"
    );
    assert!(response_ttl_fields(&[]).is_none());
    assert!(response_ttl_fields(&resp[..11]).is_none());

    // A hit at insert time still serves the cached bytes unchanged.
    let query2 = build_query(0x2424, "now.example", 1);
    let resp2 = build_a_response(&query2, Ipv4Addr::new(203, 0, 113, 8), 240);
    let parsed2 = parse_dns_query(&query2).expect("query");
    interceptor.cache.lock().expect("cache lock").insert(
        &parsed2,
        Arc::from(resp2.as_slice()),
        240,
        Instant::now(),
    );
    interceptor.handle_query(src, dst, &query2);
    let pkt2 = tun_rx
        .try_recv()
        .expect("a cache hit answers synchronously");
    let payload2 = crate::packet::parse_udp(crate::packet::parse_ip(&pkt2).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(
        u16::from_be_bytes([payload2[0], payload2[1]]),
        0x2424,
        "the served answer must carry the client tx_id"
    );
    assert_eq!(
        &payload2[2..],
        &resp2[2..],
        "a hit at insert time must serve the cached bytes unchanged"
    );
    assert!(udp4_checksum_ok(&pkt2), "checksums must still validate");
}

#[tokio::test]
async fn tcp_synthetic_answers_keep_the_client_opt_above_the_udp_limit() {
    let query = build_padded_edns0_query(0x4343, 28, 2048);
    let opt_len = EDNS0_OPT_RR.len();

    // SERVFAIL for a >1232-byte TCP query keeps the client's OPT record.
    let servfail =
        build_servfail_response_bounded(&query, MAX_DOH_RESPONSE_BYTES).expect("servfail");
    assert_eq!(
        u16::from_be_bytes([servfail[10], servfail[11]]),
        1,
        "a synthetic TCP answer to a >1232-byte query must keep ARCOUNT=1 for the OPT"
    );
    assert_eq!(
        &servfail[servfail.len() - opt_len..],
        &EDNS0_OPT_RR[..],
        "the 11-byte OPT record must be echoed at the end of the synthetic answer"
    );

    // The UDP-bound wrapper still rejects the same query above 1232 bytes.
    assert!(
        build_servfail_response_bounded(&query, MAX_DNS_QUERY_BYTES).is_none(),
        "UDP/53 stays pinned at 1232"
    );

    // The unconditional AAAA suppression on TCP/53 keeps it too.
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let (interceptor, _tun_rx) = test_aaaa_suppression_interceptor();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");
    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let reply = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("framed reply")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0x4343);
    assert_eq!(reply[3] & 0x0f, 0, "AAAA suppression answers NOERROR");
    assert_eq!(
        u16::from_be_bytes([reply[10], reply[11]]),
        1,
        "the synthetic AAAA answer must keep the client's OPT"
    );
    assert_eq!(&reply[reply.len() - opt_len..], &EDNS0_OPT_RR[..]);

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");

    // Every synthetic builder keeps the OPT only within its own limit.
    let empty = build_empty_noerror_response_bounded(&query, MAX_DOH_RESPONSE_BYTES)
        .expect("bounded empty answer");
    assert_eq!(u16::from_be_bytes([empty[10], empty[11]]), 1);
    assert_eq!(&empty[empty.len() - opt_len..], &EDNS0_OPT_RR[..]);
    let truncated = build_truncated_response_with_rcode(&query, 3, MAX_DOH_RESPONSE_BYTES)
        .expect("bounded truncated answer");
    assert_eq!(truncated[2] & 0x02, 0x02, "TC=1 must be set");
    assert_eq!(truncated[3] & 0x0f, 3, "the rcode must be preserved");
    assert_eq!(u16::from_be_bytes([truncated[10], truncated[11]]), 1);
    assert_eq!(&truncated[truncated.len() - opt_len..], &EDNS0_OPT_RR[..]);

    // UDP/53 stays pinned at 1232 and above 16384 every builder refuses.
    assert!(build_empty_noerror_response_bounded(&query, MAX_DNS_QUERY_BYTES).is_none());
    assert!(build_truncated_response_with_rcode(&query, 0, MAX_DNS_QUERY_BYTES).is_none());
    assert!(parse_dns_query_bounded(&query, MAX_DNS_QUERY_BYTES).is_none());
    let oversized = build_padded_edns0_query(0x4345, 28, MAX_DOH_RESPONSE_BYTES + 1);
    assert!(build_servfail_response_bounded(&oversized, MAX_DOH_RESPONSE_BYTES).is_none());
}

#[test]
fn borrowed_query_matches_owned_on_valid_and_malformed_wires() {
    // Agreement harness: the borrowed fast-path parser must accept exactly
    // what the owned parser accepts, with identical fields.
    fn assert_agrees(wire: &[u8]) {
        let owned = parse_dns_query(wire);
        let borrowed = parse_dns_query_borrowed(wire);
        match (owned, borrowed) {
            (Some(o), Some(b)) => {
                assert_eq!(o.tx_id, b.tx_id, "tx_id for {wire:02x?}");
                assert_eq!(o.qname, b.qname(), "qname for {wire:02x?}");
                assert_eq!(o.qtype, b.qtype, "qtype");
                assert_eq!(o.qclass, b.qclass, "qclass");
                assert_eq!(o.dnssec_ok, b.dnssec_ok, "dnssec_ok");
            }
            (None, None) => {}
            (o, b) => panic!(
                "owned/borrowed parsers disagree on {wire:02x?}: owned={}, borrowed={}",
                o.is_some(),
                b.is_some()
            ),
        }
    }

    assert_agrees(&build_query(0x1234, "Example.COM", 1));
    assert_agrees(&build_query(0x1234, "a.example", 28));
    assert_agrees(&build_dot_query(0x1234, ".", 1));
    assert_agrees(&build_dot_query(0x1234, "example.com.", 1));
    // 253-char QNAME (63.63.63.61): longest valid dotted form.
    let long_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long_name.len(), 253);
    assert_agrees(&build_query(0x1234, &long_name, 1));
    // One label too long: both must reject.
    assert_agrees(&build_query(
        0x1234,
        &format!("{}.example", "e".repeat(300)),
        1,
    ));
    // Pointer in the question (to the header): degenerate but deterministic.
    let mut pointed = vec![0u8; 12];
    pointed[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    pointed[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    pointed[4..6].copy_from_slice(&1u16.to_be_bytes());
    pointed.extend_from_slice(&[0xc0, 0x00, 0x00, 0x01, 0x00, 0x01]);
    assert_agrees(&pointed);
    // Self-pointer loop: both must reject via the hop limit.
    let mut looped = vec![0u8; 12];
    looped[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    looped[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    looped[4..6].copy_from_slice(&1u16.to_be_bytes());
    looped.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    assert_agrees(&looped);
    // Reserved label type, overlong label, QR set, wrong qdcounts, truncation.
    let mut reserved = build_query(0x1234, "a.example", 1);
    reserved[12] = 0x40;
    assert_agrees(&reserved);
    let mut overlong = build_query(0x1234, "a.example", 1);
    overlong[12] = 64;
    assert_agrees(&overlong);
    let mut qr = build_query(0x1234, "a.example", 1);
    qr[2] |= 0x80;
    assert_agrees(&qr);
    for qdcount in [0u16, 2u16] {
        let mut q = build_query(0x1234, "a.example", 1);
        q[4..6].copy_from_slice(&qdcount.to_be_bytes());
        assert_agrees(&q);
    }
    let full = build_query(0x1234, "a.example", 1);
    for cut in [11usize, 12, 13, full.len() - 1] {
        assert_agrees(&full[..cut]);
    }
    assert_agrees(&[0u8; 4]);
    assert_agrees(&[]);
    // Oversized wire rejected by both default-bound entry points.
    let mut huge = build_query(0x1234, &long_name, 1);
    huge.resize(MAX_DNS_QUERY_BYTES + 1, 0);
    assert_agrees(&huge);

    // Non-ASCII wire label bytes (`>= 0x80`) must match `parse_dns_name`'s
    // `(ch as char).to_ascii_lowercase()` UTF-8 encoding verbatim.
    for raw_label in [&b"caf\xe9"[..], &b"caf\xc3\xa9"[..], &[0xffu8; 63][..]] {
        let mut wire = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        wire.push(raw_label.len() as u8);
        wire.extend_from_slice(raw_label);
        wire.push(3);
        wire.extend_from_slice(b"lan");
        wire.push(0);
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        assert_agrees(&wire);
        let owned = parse_dns_query(&wire).expect("owned non-ascii");
        let borrowed = parse_dns_query_borrowed(&wire).expect("borrowed non-ascii");
        assert_eq!(borrowed.qname(), owned.qname);
        assert!(!borrowed.qname().is_empty());
    }
}

#[test]
fn borrowed_cache_lookup_serves_the_same_hit_as_owned() {
    let wire = build_query(0x4242, "hit-parity.example", 1);
    let owned = parse_dns_query(&wire).expect("query");
    let response = build_a_response(&wire, Ipv4Addr::new(203, 0, 113, 7), 300);
    let now = Instant::now();
    let mut cache = DnsCache::new(8);
    cache.insert(&owned, Arc::from(response.as_slice()), 300, now);
    let borrowed = parse_dns_query_borrowed(&wire).expect("borrowed");
    let via_owned = cache.get_hit(&owned, now).expect("owned hit");
    let via_borrowed = cache
        .get_hit_borrowed_cd(
            borrowed.qname(),
            borrowed.qtype,
            borrowed.qclass,
            borrowed.dnssec_ok,
            borrowed.checking_disabled,
            now,
        )
        .expect("borrowed hit");
    assert_eq!(via_owned.wire.as_ref(), via_borrowed.wire.as_ref());
    assert_eq!(via_owned.elapsed_secs, via_borrowed.elapsed_secs);
    assert_eq!(
        via_owned.ttl_fields.as_ref(),
        via_borrowed.ttl_fields.as_ref()
    );
    // Unknown names still miss without allocating.
    assert!(
        cache
            .get_hit_borrowed_cd("absent.example", 1, 1, false, false, now)
            .is_none()
    );
}

#[test]
fn borrowed_udp_limit_matches_the_standalone_cap() {
    // No EDNS0: classic 512 B ceiling.
    let plain = build_query(0x1111, "plain.example", 1);
    let borrowed = parse_dns_query_borrowed(&plain).expect("borrowed");
    assert_eq!(borrowed.udp_limit, CLASSIC_UDP_DNS_RESPONSE_BYTES);
    assert_eq!(borrowed.udp_limit, udp_dns_response_limit(&plain));
    // EDNS0 advertisements clamp to the 1232 B MTU-safe ceiling.
    for (advertised, expected) in [
        (600u16, 600usize),
        (1232u16, 1232usize),
        (4096u16, MAX_UDP_DNS_RESPONSE_BYTES),
        (512u16, 512usize),
    ] {
        let q = build_query_with_edns0(0x2222, "edns.example", 1, advertised);
        let borrowed = parse_dns_query_borrowed(&q).expect("borrowed edns");
        assert_eq!(borrowed.udp_limit, expected, "advertised {advertised}");
        assert_eq!(borrowed.udp_limit, udp_dns_response_limit(&q));
    }
}

fn encode_dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn build_many_a_response(query: &[u8], ttls: &[u32]) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2] = 0x81;
    out[3] = 0x80;
    out[6..8].copy_from_slice(&u16::try_from(ttls.len()).expect("count fits").to_be_bytes());
    for &ttl in ttls {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&Ipv4Addr::new(203, 0, 113, 7).octets());
    }
    out
}

#[test]
fn oversized_129_record_response_is_rejected_not_clamped() {
    let q = build_query(0x1290, "many.example", 1);
    let mut ttls = vec![300u32; 128];
    ttls.push(0);
    let resp = build_many_a_response(&q, &ttls);
    assert_eq!(parse_dns_response_meta(&resp), (None, Vec::new()));
    assert!(response_ttl_fields(&resp).is_none());
    // Oversized section counts are malformed at the query-parser level too.
    let mut big_ar = build_query(0x1291, "many.example", 1);
    big_ar[10..12].copy_from_slice(&129u16.to_be_bytes());
    assert!(parse_dns_query(&big_ar).is_none());
    assert!(parse_dns_query_borrowed(&big_ar).is_none());
}

fn build_owned_a_response(query: &[u8], owner: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2] = 0x81;
    out[3] = 0x80;
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    encode_dns_name(&mut out, owner);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

#[test]
fn truncated_and_wrong_owner_answers_yield_no_ips_but_cname_chain_does() {
    let q = build_query(0x7777, "alias.example", 1);
    let mut truncated = build_a_response(&q, Ipv4Addr::new(198, 51, 100, 9), 60);
    truncated[2] |= 0x02;
    assert_eq!(parse_dns_response_meta(&truncated), (None, Vec::new()));
    let wrong = build_owned_a_response(&q, "evil.example", Ipv4Addr::new(198, 51, 100, 10));
    assert!(parse_dns_response_meta(&wrong).1.is_empty());
    // CNAME chain: alias.example -> target.example -> A
    let mut chain = q.clone();
    chain[2] = 0x81;
    chain[3] = 0x80;
    chain[6..8].copy_from_slice(&2u16.to_be_bytes());
    chain.extend_from_slice(&[0xc0, 0x0c]);
    chain.extend_from_slice(&5u16.to_be_bytes());
    chain.extend_from_slice(&1u16.to_be_bytes());
    chain.extend_from_slice(&60u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_dns_name(&mut rdata, "target.example");
    chain.extend_from_slice(&u16::try_from(rdata.len()).expect("fits").to_be_bytes());
    chain.extend_from_slice(&rdata);
    encode_dns_name(&mut chain, "target.example");
    chain.extend_from_slice(&1u16.to_be_bytes());
    chain.extend_from_slice(&1u16.to_be_bytes());
    chain.extend_from_slice(&60u32.to_be_bytes());
    chain.extend_from_slice(&4u16.to_be_bytes());
    chain.extend_from_slice(&Ipv4Addr::new(203, 0, 113, 55).octets());
    assert_eq!(
        parse_dns_response_meta(&chain).1,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]
    );
    // A non-IN (CH) CNAME must not extend the chain for an IN query, even
    // when the target's A record is IN.
    let mut chain_ch = q.clone();
    chain_ch[2] = 0x81;
    chain_ch[3] = 0x80;
    chain_ch[6..8].copy_from_slice(&2u16.to_be_bytes());
    chain_ch.extend_from_slice(&[0xc0, 0x0c]);
    chain_ch.extend_from_slice(&5u16.to_be_bytes());
    chain_ch.extend_from_slice(&3u16.to_be_bytes()); // CH class
    chain_ch.extend_from_slice(&60u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_dns_name(&mut rdata, "target.example");
    chain_ch.extend_from_slice(&u16::try_from(rdata.len()).expect("fits").to_be_bytes());
    chain_ch.extend_from_slice(&rdata);
    encode_dns_name(&mut chain_ch, "target.example");
    chain_ch.extend_from_slice(&1u16.to_be_bytes());
    chain_ch.extend_from_slice(&1u16.to_be_bytes());
    chain_ch.extend_from_slice(&60u32.to_be_bytes());
    chain_ch.extend_from_slice(&4u16.to_be_bytes());
    chain_ch.extend_from_slice(&Ipv4Addr::new(203, 0, 113, 56).octets());
    assert!(
        parse_dns_response_meta(&chain_ch).1.is_empty(),
        "CH-class CNAME must not resolve an IN query"
    );
}

#[test]
fn cache_evicts_by_bytes_not_only_entry_count() {
    let mut cache = DnsCache::new(2);
    let now = Instant::now();
    let padded = |name: &str| {
        let wire = build_query(0x1234, name, 1);
        let mut resp = build_a_response(&wire, Ipv4Addr::new(1, 2, 3, 4), 60);
        resp.extend(vec![0u8; 5000]);
        resp
    };
    let q1 = parse_dns_query(&build_query(0x1111, "one.example", 1)).expect("q1");
    let q2 = parse_dns_query(&build_query(0x2222, "two.example", 1)).expect("q2");
    cache.insert(&q1, Arc::from(padded("one.example")), 60, now);
    cache.insert(&q2, Arc::from(padded("two.example")), 60, now);
    assert!(cache.get(&q1, now).is_none(), "byte cap must evict LRU");
    assert!(cache.get(&q2, now).is_some());
}

#[test]
fn cd_bit_enters_both_parsers_and_the_cache_key() {
    let mut cd_wire = build_query(0x1234, "cd.example", 1);
    cd_wire[3] |= 0x10;
    let plain_wire = build_query(0x1234, "cd.example", 1);
    let owned_cd = parse_dns_query(&cd_wire).expect("cd query");
    let owned_plain = parse_dns_query(&plain_wire).expect("plain query");
    assert!(owned_cd.checking_disabled);
    assert!(!owned_plain.checking_disabled);
    let borrowed_cd = parse_dns_query_borrowed(&cd_wire).expect("borrowed cd");
    assert!(borrowed_cd.checking_disabled);
    assert!(
        !parse_dns_query_borrowed(&plain_wire)
            .expect("borrowed plain")
            .checking_disabled
    );
    let mut cache = DnsCache::new(4);
    let now = Instant::now();
    cache.insert(
        &owned_plain,
        Arc::from(build_a_response(&plain_wire, Ipv4Addr::new(1, 1, 1, 1), 60)),
        60,
        now,
    );
    cache.insert(
        &owned_cd,
        Arc::from(build_a_response(&cd_wire, Ipv4Addr::new(2, 2, 2, 2), 60)),
        60,
        now,
    );
    assert_eq!(
        parse_dns_response_meta(&cache.get(&owned_plain, now).expect("plain hit")).1,
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    );
    assert_eq!(
        parse_dns_response_meta(&cache.get(&owned_cd, now).expect("cd hit")).1,
        vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]
    );
}

#[test]
fn dns_stale_cache_hit_serves_ttl_zero_inside_grace_and_misses_after_it() {
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));
    let t0 = Instant::now();
    let query_wire = build_query(0x1111, "stale.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    let wire = build_a_response(&query_wire, Ipv4Addr::new(203, 0, 113, 9), 2);
    let fields = response_ttl_fields(&wire).expect("ttl fields");
    assert!(!fields.is_empty());
    cache.insert(&query, Arc::from(wire.as_slice()), 2, t0);

    // Fresh hit before expiry; the stale-only peek refuses fresh entries.
    let fresh = cache
        .get_hit_borrowed_cd(
            "stale.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(1),
        )
        .expect("fresh hit");
    assert!(!fresh.is_stale);
    assert_eq!(fresh.elapsed_secs, 1);
    assert!(
        cache
            .get_stale_hit_borrowed_cd(
                "stale.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(1),
            )
            .is_none(),
        "stale-only peek must not return fresh entries"
    );

    // Inside grace (expired 1 s ago): served stale, RR TTLs patch to 0.
    let stale = cache
        .get_hit_borrowed_cd(
            "stale.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(3),
        )
        .expect("stale hit inside grace");
    assert!(stale.is_stale);
    assert_eq!(stale.elapsed_secs, 3);
    let patched = patch_reply(
        &stale.wire,
        PayloadPatch {
            tx_id: None,
            ttl_fields: &stale.ttl_fields,
            elapsed_secs: stale.elapsed_secs,
            zero_ttl: stale.is_stale,
        },
    );
    for &(offset, original) in fields.iter() {
        assert_eq!(original, 2);
        let at = offset as usize;
        assert_eq!(
            u32::from_be_bytes(patched[at..at + 4].try_into().expect("ttl word")),
            0,
            "stale answer must carry TTL 0 so stubs do not re-cache it"
        );
    }
    assert!(
        cache
            .get_stale_hit_borrowed_cd(
                "stale.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(3),
            )
            .is_some(),
        "stale-only peek returns the entry for serve-stale-on-error"
    );

    // Refresh gating: due at expiry, snoozed for the failure cooldown.
    assert!(cache.stale_refresh_due(
        "stale.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(3),
    ));
    cache.snooze_stale_refresh(
        "stale.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(3),
    );
    assert!(
        !cache.stale_refresh_due(
            "stale.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(7),
        ),
        "failure cooldown must suppress refresh retries"
    );
    assert!(cache.stale_refresh_due(
        "stale.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(9),
    ));

    // Past stale_until (t0 + 2 s TTL + 300 s grace) it is a plain miss.
    assert!(
        cache
            .get_hit_borrowed_cd(
                "stale.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(303),
            )
            .is_none(),
        "entry past stale_until must miss, not serve"
    );
    assert!(
        cache
            .get_stale_hit_borrowed_cd(
                "stale.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(303),
            )
            .is_none()
    );
}

#[test]
fn dns_stale_refresh_snooze_backs_off_exponentially_and_resets_on_insert() {
    // The pure sequence: 5 s -> 10 s -> 20 s -> 40 s -> 60 s cap.
    assert_eq!(
        stale_refresh_failure_cooldown(0),
        Duration::from_secs(5),
        "no recorded failure yet counts as the first failure"
    );
    assert_eq!(stale_refresh_failure_cooldown(1), Duration::from_secs(5));
    assert_eq!(stale_refresh_failure_cooldown(2), Duration::from_secs(10));
    assert_eq!(stale_refresh_failure_cooldown(3), Duration::from_secs(20));
    assert_eq!(stale_refresh_failure_cooldown(4), Duration::from_secs(40));
    assert_eq!(stale_refresh_failure_cooldown(5), Duration::from_secs(60));
    assert_eq!(stale_refresh_failure_cooldown(100), Duration::from_secs(60));

    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));
    let t0 = Instant::now();
    let query_wire = build_query(0x2222, "backoff.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    let wire: Arc<[u8]> =
        Arc::from(build_a_response(&query_wire, Ipv4Addr::new(203, 0, 113, 10), 2).as_slice());
    cache.insert(&query, Arc::clone(&wire), 2, t0);
    let due = |cache: &DnsCache, at: Instant| {
        cache.stale_refresh_due("backoff.example", 1, 1, false, false, at)
    };
    let snooze = |cache: &mut DnsCache, at: Instant| {
        cache.snooze_stale_refresh("backoff.example", 1, 1, false, false, at);
    };

    // Failure 1 at expiry+1 s: 5 s cooldown, due again at t0+8.
    snooze(&mut cache, t0 + Duration::from_secs(3));
    assert!(!due(&cache, t0 + Duration::from_secs(7)));
    assert!(due(&cache, t0 + Duration::from_secs(8)));
    // Failure 2: 10 s cooldown, due at t0+18 (a flat 5 s snooze would
    // already be due at t0+13).
    snooze(&mut cache, t0 + Duration::from_secs(8));
    assert!(!due(&cache, t0 + Duration::from_secs(17)));
    assert!(due(&cache, t0 + Duration::from_secs(18)));
    // Failure 3: 20 s. Failure 4: 40 s. Failure 5: 60 s cap.
    snooze(&mut cache, t0 + Duration::from_secs(18));
    assert!(!due(&cache, t0 + Duration::from_secs(37)));
    assert!(due(&cache, t0 + Duration::from_secs(38)));
    snooze(&mut cache, t0 + Duration::from_secs(38));
    assert!(!due(&cache, t0 + Duration::from_secs(77)));
    assert!(due(&cache, t0 + Duration::from_secs(78)));
    snooze(&mut cache, t0 + Duration::from_secs(78));
    assert!(!due(&cache, t0 + Duration::from_secs(137)));
    assert!(due(&cache, t0 + Duration::from_secs(138)));

    // A successful refresh inserts a fresh entry: the failure count resets,
    // so the next failure snoozes by the 5 s base again, not the 60 s cap.
    cache.insert(&query, Arc::clone(&wire), 2, t0 + Duration::from_secs(138));
    snooze(&mut cache, t0 + Duration::from_secs(140));
    assert!(
        !due(&cache, t0 + Duration::from_secs(144)),
        "reset-on-success: first failure after a fresh insert waits only 5 s"
    );
    assert!(due(&cache, t0 + Duration::from_secs(145)));
}

#[tokio::test]
async fn dns_background_refresh_skips_when_foreground_leader_in_flight() {
    let (interceptor, mut tun_rx) =
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 57_002);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Stale entry (stored 70 s ago with a 60 s TTL, inside the grace).
    let query_wire = build_query(0x5205, "hot.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    let resp = build_a_response(&query_wire, Ipv4Addr::new(203, 0, 113, 62), 60);
    interceptor.cache.lock().expect("cache").insert(
        &query,
        Arc::from(resp.as_slice()),
        60,
        Instant::now() - Duration::from_secs(70),
    );

    // A foreground leader for the same question is already in flight under
    // its transport-specific key (TCP, no UDP ceiling).
    let foreground_key = InFlightKey {
        qname: "hot.example".to_owned(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
        is_tcp: true,
        udp_payload_limit: 0,
        net_gen: *interceptor.net_gen.borrow(),
    };
    let (_leader_tx, leader_rx) = watch::channel(None);
    interceptor
        .in_flight
        .lock()
        .expect("in_flight")
        .insert(foreground_key.clone(), leader_rx);

    interceptor.handle_query(src, dst, &build_query(0x5211, "hot.example", 1));
    let pkt = tun_rx.try_recv().expect("stale reply queued");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload
        .to_vec();
    let (_, ips) = parse_dns_response_meta(&payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))]);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        0,
        "a foreground leader in flight must suppress the duplicate background refresh"
    );

    // Once the foreground leader is gone, the next stale hit spawns the
    // coalesced background refresh as before.
    interceptor
        .in_flight
        .lock()
        .expect("in_flight")
        .remove(&foreground_key);
    interceptor.handle_query(src, dst, &build_query(0x5212, "hot.example", 1));
    let _pkt = tun_rx.try_recv().expect("stale reply queued");
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "with no leader in flight the background refresh spawns normally"
    );
}

#[test]
fn dns_negative_answers_never_serve_stale() {
    let t0 = Instant::now();
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));

    // NXDOMAIN (rcode 3): cached fresh, never served stale.
    let nx_query_wire = build_query(0x2222, "nx.example", 1);
    let nx_query = parse_dns_query(&nx_query_wire).expect("nx query");
    let mut nx_wire = nx_query_wire.clone();
    nx_wire[2] = 0x81;
    nx_wire[3] = 0x83; // QR + RA + NXDOMAIN, no answers
    cache.insert(&nx_query, Arc::from(nx_wire.as_slice()), 15, t0);
    assert!(
        cache
            .get_hit_borrowed_cd(
                "nx.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(14)
            )
            .is_some(),
        "negative answer still serves while fresh"
    );
    assert!(
        cache
            .get_hit_borrowed_cd(
                "nx.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(16)
            )
            .is_none(),
        "NXDOMAIN must never be served stale"
    );

    // NODATA (NOERROR, zero answers): cached fresh, never served stale.
    let nd_query_wire = build_query(0x2223, "nodata.example", 1);
    let nd_query = parse_dns_query(&nd_query_wire).expect("nodata query");
    let mut nd_wire = nd_query_wire.clone();
    nd_wire[2] = 0x81;
    nd_wire[3] = 0x80; // QR + RA + NOERROR, ANCOUNT stays 0
    cache.insert(&nd_query, Arc::from(nd_wire.as_slice()), 15, t0);
    assert!(
        cache
            .get_hit_borrowed_cd(
                "nodata.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(14),
            )
            .is_some()
    );
    assert!(
        cache
            .get_hit_borrowed_cd(
                "nodata.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(16),
            )
            .is_none(),
        "NODATA must never be served stale"
    );

    // Grace disabled (zero): positive tunneled answers expire as before.
    let mut no_grace = DnsCache::new(8);
    let q_wire = build_query(0x2225, "plain.example", 1);
    let q = parse_dns_query(&q_wire).expect("query");
    let w = build_a_response(&q_wire, Ipv4Addr::new(203, 0, 113, 10), 2);
    no_grace.insert(&q, Arc::from(w.as_slice()), 2, t0);
    assert!(
        no_grace
            .get_hit_borrowed_cd(
                "plain.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(3)
            )
            .is_none(),
        "zero grace disables serve-stale"
    );
}

#[tokio::test]
async fn dns_stale_hit_returns_immediately_spawns_one_refresh_and_cooldown_bounds_retries() {
    let (tun_tx, mut tun_rx) = mpsc::channel(64);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    // Tunneled upstream points at a dead loopback port: the background
    // refresh fails at once (the serve-stale-on-error case), while the
    // caller must still get the stale answer without waiting on it.
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "1.1.1.1".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    });
    dns_cfg.query_timeout = Duration::from_millis(300);
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);
    assert_eq!(interceptor.dns_config.stale_grace, Duration::from_secs(300));

    // Seed an entry stored 3 s ago with a 2 s TTL: expired 1 s ago,
    // deep inside the 300 s serve-stale grace.
    let seed_wire = build_query(0x1111, "stale.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 9), 2);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        2,
        Instant::now() - Duration::from_secs(3),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_100);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let started = Instant::now();
    for i in 0..16u16 {
        interceptor.handle_query(src, dst, &build_query(0x2000 + i, "stale.example", 1));
    }
    assert!(
        started.elapsed() < Duration::from_millis(5),
        "16 stale hits must be served synchronously, not behind the upstream: {:?}",
        started.elapsed()
    );
    for i in 0..16u16 {
        let pkt = tun_rx.try_recv().expect("stale reply queued synchronously");
        let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp")
            .payload;
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x2000 + i);
        assert_eq!(payload[3] & 0x0f, 0, "stale hit must not be SERVFAIL");
        let (_, ips) = parse_dns_response_meta(payload);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))]);
        for &(offset, _) in response_ttl_fields(payload).expect("ttl fields").iter() {
            let at = offset as usize;
            assert_eq!(
                u32::from_be_bytes(payload[at..at + 4].try_into().expect("ttl word")),
                0,
                "stale reply must carry TTL 0"
            );
        }
    }
    assert_eq!(interceptor.stale_hits(), 16);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "a burst of stale hits must spawn exactly one background refresh"
    );

    // The refresh to the dead upstream fails and snoozes: poll until the
    // failure cooldown is visible, then prove a further stale hit is
    // still served stale (not SERVFAIL) with no new refresh during it.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let due = interceptor.cache.lock().expect("cache").stale_refresh_due(
            "stale.example",
            1,
            1,
            false,
            false,
            Instant::now(),
        );
        if !due {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !interceptor.cache.lock().expect("cache").stale_refresh_due(
            "stale.example",
            1,
            1,
            false,
            false,
            Instant::now()
        ),
        "failed background refresh must enter the 5 s cooldown"
    );
    interceptor.handle_query(src, dst, &build_query(0x2100, "stale.example", 1));
    let pkt = tun_rx.try_recv().expect("stale reply during cooldown");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(
        payload[3] & 0x0f,
        0,
        "outage must serve stale, not SERVFAIL"
    );
    assert_eq!(interceptor.stale_hits(), 17);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "cooldown must prevent a refresh storm on persistent outage"
    );

    // After the cooldown instant passes, the next stale hit may refresh
    // again (registration is synchronous, so the count moves at once).
    {
        let mut cache = interceptor.cache.lock().expect("cache");
        let inner = cache.entries.get_mut("stale.example").expect("entry");
        let entry = inner.values_mut().next().expect("entry value");
        entry.next_refresh_at = Instant::now() - Duration::from_secs(1);
    }
    interceptor.handle_query(src, dst, &build_query(0x2101, "stale.example", 1));
    let _ = tun_rx.try_recv().expect("stale reply after cooldown");
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        2,
        "a stale hit after the cooldown must spawn a new refresh"
    );
}

#[tokio::test]
async fn dns_past_stale_grace_blocks_on_upstream_and_servfails() {
    let (interceptor, mut tun_rx) =
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
    // Stored 400 s ago with a 2 s TTL: past expiry + 300 s grace.
    let seed_wire = build_query(0x3111, "old.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 11), 2);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        2,
        Instant::now() - Duration::from_secs(400),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_101);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &build_query(0x3101, "old.example", 1));
    assert!(
        tun_rx.try_recv().is_err(),
        "past-grace query must block on the upstream, not answer instantly"
    );
    let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("reply timeout")
        .expect("reply packet");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    assert_eq!(
        payload[3] & 0x0f,
        2,
        "dead upstream past grace must SERVFAIL"
    );
    assert_eq!(interceptor.stale_hits(), 0);
    assert_eq!(interceptor.stale_refresh_spawned(), 0);
    assert_eq!(interceptor.stats().hits, 0);
    assert_eq!(interceptor.stats().misses, 1);
}

#[tokio::test]
async fn dns_pool_concurrency_16_burst_about_4x_faster_than_4_with_idle_caps() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Each task mirrors a pooled query: hold one slot across simulated
    // upstream service time, then `put` (which enforces the idle cap)
    // before releasing the permit, exactly like `resolve_*_over_beam`.
    async fn run_burst(concurrency: usize, idle_cap: usize) -> (Duration, usize, usize) {
        let pool = Arc::new(KeepAlivePool::new(
            "burst_test_pool",
            idle_cap,
            concurrency,
            Duration::from_secs(30),
        ));
        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Instant::now();
        let mut handles = Vec::with_capacity(64);
        for _ in 0..64 {
            let pool = Arc::clone(&pool);
            let current = Arc::clone(&current);
            let peak = Arc::clone(&peak);
            handles.push(tokio::spawn(async move {
                let permit = pool.slots.acquire().await.expect("pool slot");
                let in_flight = current.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(in_flight, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                current.fetch_sub(1, Ordering::SeqCst);
                let (_, generation) = pool.take(Instant::now());
                pool.put((), generation, Instant::now());
                drop(permit);
            }));
        }
        for handle in handles {
            handle.await.expect("burst task");
        }
        (started.elapsed(), peak.load(Ordering::SeqCst), pool.len())
    }

    let (t4, peak4, idle4) = run_burst(4, MAX_DNS_POOL_SIZE).await;
    let (t16, peak16, idle16) = run_burst(MAX_DNS_POOL_CONCURRENT, MAX_DNS_POOL_SIZE).await;
    let (t_mobile, peak_mobile, idle_mobile) =
        run_burst(MOBILE_DNS_POOL_CONCURRENT, MOBILE_DNS_POOL_SIZE).await;

    assert!((2..=4).contains(&peak4), "concurrency 4 peak: {peak4}");
    assert!((8..=16).contains(&peak16), "concurrency 16 peak: {peak16}");
    assert!(
        (4..=MOBILE_DNS_POOL_CONCURRENT).contains(&peak_mobile),
        "mobile peak: {peak_mobile}"
    );
    // Tasks take pooled units back out, so the ending length is at most
    // the cap; equality-on-put is covered by the pool unit tests.
    assert!(
        idle4 <= MAX_DNS_POOL_SIZE,
        "desktop idle pool stays capped at 4: {idle4}"
    );
    assert!(
        idle16 <= MAX_DNS_POOL_SIZE,
        "desktop idle pool stays capped at 4: {idle16}"
    );
    assert!(
        idle_mobile <= MOBILE_DNS_POOL_SIZE,
        "mobile idle pool stays capped at 2: {idle_mobile}"
    );
    assert!(
        t4 >= Duration::from_millis(600),
        "64 queries at concurrency 4 must queue into 16 waves: {t4:?}"
    );
    assert!(
        t16 * 2 < t4,
        "concurrency 16 must complete the burst about 4x faster than 4: t16={t16:?} t4={t4:?}"
    );
    // Ideal mobile time is exactly t4/2, so a strict 2x comparison flakes
    // on scheduler noise. Require < 2/3 of t4 instead: concurrency 4
    // (~t4) still fails this, concurrency 8 (~t4/2) passes with margin.
    assert!(
        t_mobile * 3 < t4 * 2,
        "mobile concurrency 8 must still beat the old shared 4 queue: t_mobile={t_mobile:?} t4={t4:?}"
    );
}

#[tokio::test]
async fn dns_stale_hit_zeroes_every_ttl_with_heterogeneous_rr_ttls() {
    // B1 regression: expiry tracks the minimum TTL (60 s), so aging alone
    // would serve the 3600 s RR at 3539 s. A stale reply must zero both.
    let (interceptor, mut tun_rx) =
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
    let seed_wire = build_query(0x5151, "multi.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_many_a_response(&seed_wire, &[60, 3600]);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        60,
        Instant::now() - Duration::from_secs(61),
    );
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_110);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &build_query(0x5152, "multi.example", 1));
    let pkt = tun_rx.try_recv().expect("stale reply queued synchronously");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    let fields = response_ttl_fields(payload).expect("ttl fields");
    assert_eq!(fields.len(), 2);
    for &(offset, _) in fields.iter() {
        let at = offset as usize;
        assert_eq!(
            u32::from_be_bytes(payload[at..at + 4].try_into().expect("ttl word")),
            0,
            "every RR TTL in a stale reply must be 0, including long-lived ones"
        );
    }
}

#[test]
fn dns_stale_eligibility_requires_patchable_owned_answer() {
    // B2 + NB1 regression: wires that cannot be TTL-patched, hold only an
    // OPT pseudo-RR, or hold only wrong-owner answers must never serve stale.
    let t0 = Instant::now();
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));

    // B2: valid A answer, truncated AR tail (OPT rdlength past end).
    let q_wire = build_query(0x6161, "trunc.example", 1);
    let query = parse_dns_query(&q_wire).expect("query");
    let mut wire = build_a_response(&q_wire, Ipv4Addr::new(203, 0, 113, 21), 2);
    wire[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
    wire.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 100]); // OPT, rdlen 100, no rdata
    assert!(response_ttl_fields(&wire).is_none(), "tail must not parse");
    assert!(
        parse_dns_response_meta(&wire).0.is_some(),
        "meta ignores AR, so this wire reaches the cache"
    );
    cache.insert(&query, Arc::from(wire.as_slice()), 2, t0);
    assert!(
        cache
            .get_hit_borrowed_cd(
                "trunc.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(1)
            )
            .is_some(),
        "fresh serving is unchanged"
    );
    assert!(
        cache
            .get_hit_borrowed_cd(
                "trunc.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(3)
            )
            .is_none(),
        "unpatchable wire must miss past expiry, not serve stale"
    );
    assert!(
        cache
            .get_stale_hit_borrowed_cd(
                "trunc.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(3)
            )
            .is_none()
    );

    // NB1: answer section with only an OPT pseudo-RR.
    let opt_q = build_query(0x6162, "opt.example", 1);
    let opt_query = parse_dns_query(&opt_q).expect("opt query");
    let mut opt_wire = opt_q.clone();
    opt_wire[2] = 0x81;
    opt_wire[3] = 0x80;
    opt_wire[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    opt_wire.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    cache.insert(&opt_query, Arc::from(opt_wire.as_slice()), 60, t0);
    assert!(
        cache
            .get_hit_borrowed_cd(
                "opt.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(61)
            )
            .is_none(),
        "OPT-only answers must never serve stale"
    );

    // NB1: wrong-owner A answer (meta IPs are owner-filtered to empty).
    let mine_q = build_query(0x6163, "mine.example", 1);
    let mine_query = parse_dns_query(&mine_q).expect("mine query");
    let wrong = build_owned_a_response(&mine_q, "evil.example", Ipv4Addr::new(203, 0, 113, 22));
    assert!(parse_dns_response_meta(&wrong).1.is_empty());
    cache.insert(&mine_query, Arc::from(wrong.as_slice()), 60, t0);
    assert!(
        cache
            .get_hit_borrowed_cd(
                "mine.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(1)
            )
            .is_some(),
        "fresh serving is unchanged"
    );
    assert!(
        cache
            .get_hit_borrowed_cd(
                "mine.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(61)
            )
            .is_none(),
        "wrong-owner answers must never serve stale"
    );
    assert!(
        cache
            .get_stale_hit_borrowed_cd(
                "mine.example",
                1,
                1,
                false,
                false,
                t0 + Duration::from_secs(61)
            )
            .is_none()
    );
}

#[test]
fn dns_cache_byte_cap_counts_ttl_fields() {
    // NB5 regression: charged bytes are wire bytes plus 8 per TTL field,
    // on insert, replacement eviction, and the debug mirror alike.
    let t0 = Instant::now();
    let mut cache = DnsCache::with_stale_grace(1, Duration::from_secs(300));
    let q_wire = build_query(0x7171, "bytes.example", 1);
    let query = parse_dns_query(&q_wire).expect("query");
    let wire = build_large_response(&q_wire, 18); // 1 A + 18 TXT
    let wire_len = wire.len();
    let fields = response_ttl_fields(&wire).expect("ttl fields").len();
    assert_eq!(fields, 19);
    cache.insert(&query, Arc::from(wire.as_slice()), 120, t0);
    assert_eq!(cache.bytes, wire_len + fields * 8);

    // Evicting it for a one-entry replacement must subtract the same total.
    let small_q = build_query(0x7172, "small.example", 1);
    let small_query = parse_dns_query(&small_q).expect("small query");
    let small = build_a_response(&small_q, Ipv4Addr::new(203, 0, 113, 31), 60);
    let small_len = small.len();
    cache.insert(&small_query, Arc::from(small.as_slice()), 60, t0);
    assert_eq!(cache.len, 1);
    assert_eq!(cache.bytes, small_len + 8);
}

#[tokio::test]
async fn dns_pool_slot_wait_budget_times_out_for_background_refresh() {
    // NB4 regression: a bounded slot wait expires instead of queueing for
    // the whole outer query timeout; the unbounded wait still succeeds.
    let pool = Arc::new(KeepAlivePool::<()>::new(
        "slot_wait_test",
        1,
        1,
        Duration::from_secs(30),
    ));
    let held = pool.slots.acquire().await.expect("slot");
    let err = timeout(
        Duration::from_secs(2),
        pool.acquire_slot(Some(Duration::from_millis(20))),
    )
    .await
    .expect("bounded wait must return")
    .expect_err("budget must expire while the only slot is held");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    drop(held);
    let _permit = timeout(
        Duration::from_secs(2),
        pool.acquire_slot(Some(Duration::from_secs(1))),
    )
    .await
    .expect("wait after release must return")
    .expect("slot after release");
}

#[test]
fn dns_refresh_ahead_flags_last_quarter_and_respects_cooldown() {
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));
    let t0 = Instant::now();
    let wire = build_query(0x5151, "hot.example", 1);
    let query = parse_dns_query(&wire).expect("query");
    let resp = build_a_response(&wire, Ipv4Addr::new(203, 0, 113, 77), 60);
    cache.insert(&query, Arc::from(resp.as_slice()), 60, t0);

    let early = cache
        .get_hit_borrowed_cd(
            "hot.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(44),
        )
        .expect("fresh hit");
    assert!(!early.is_stale);
    assert!(
        !early.refresh_ahead,
        "44 s elapsed leaves more than 25% of a 60 s TTL"
    );
    assert!(!cache.background_refresh_due(
        "hot.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(44),
    ));

    let due = cache
        .get_hit_borrowed_cd(
            "hot.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(45),
        )
        .expect("fresh hit");
    assert!(due.refresh_ahead, "45 s elapsed leaves exactly 25% of 60 s");
    assert!(cache.background_refresh_due(
        "hot.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(45),
    ));

    cache.snooze_stale_refresh(
        "hot.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(45),
    );
    assert!(
        !cache.background_refresh_due(
            "hot.example",
            1,
            1,
            false,
            false,
            t0 + Duration::from_secs(49),
        ),
        "a failed refresh snoozes refresh-ahead for the failure cooldown"
    );
    assert!(cache.background_refresh_due(
        "hot.example",
        1,
        1,
        false,
        false,
        t0 + Duration::from_secs(50),
    ));
}

#[tokio::test]
async fn dns_refresh_ahead_serves_fresh_hit_and_spawns_one_refresh() {
    let (interceptor, mut tun_rx) =
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 57_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let reply_payload = |rx: &mut mpsc::Receiver<Vec<u8>>| {
        let pkt = rx.try_recv().expect("reply queued synchronously");
        crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp")
            .payload
            .to_vec()
    };

    // Fresh entry with plenty of TTL left: no refresh-ahead.
    let cool_wire = build_query(0x5201, "cool.example", 1);
    let cool_query = parse_dns_query(&cool_wire).expect("cool query");
    let cool_resp = build_a_response(&cool_wire, Ipv4Addr::new(203, 0, 113, 61), 60);
    interceptor.cache.lock().expect("cache").insert(
        &cool_query,
        Arc::from(cool_resp.as_slice()),
        60,
        Instant::now(),
    );
    interceptor.handle_query(src, dst, &build_query(0x5210, "cool.example", 1));
    let payload = reply_payload(&mut tun_rx);
    let (_, ips) = parse_dns_response_meta(&payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 61))]);
    assert_eq!(interceptor.stats().hits, 1);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        0,
        "a fresh hit with more than 25% TTL left must not refresh ahead"
    );

    // Hot entry stored 50 s ago with a 60 s TTL: 10 s (<= 25%) remains.
    let hot_wire = build_query(0x5202, "hot.example", 1);
    let hot_query = parse_dns_query(&hot_wire).expect("hot query");
    let hot_resp = build_a_response(&hot_wire, Ipv4Addr::new(203, 0, 113, 62), 60);
    interceptor.cache.lock().expect("cache").insert(
        &hot_query,
        Arc::from(hot_resp.as_slice()),
        60,
        Instant::now() - Duration::from_secs(50),
    );
    for i in 0..8u16 {
        interceptor.handle_query(src, dst, &build_query(0x5220 + i, "hot.example", 1));
        let payload = reply_payload(&mut tun_rx);
        assert_eq!(
            payload[3] & 0x0f,
            0,
            "a refresh-ahead hit is a fresh NOERROR answer, not SERVFAIL"
        );
        let (_, ips) = parse_dns_response_meta(&payload);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 62))]);
        for &(offset, _) in response_ttl_fields(&payload).expect("ttl fields").iter() {
            let at = offset as usize;
            let ttl = u32::from_be_bytes(payload[at..at + 4].try_into().expect("ttl word"));
            assert!(
                ttl > 0,
                "refresh-ahead hits serve the fresh TTL, not the stale TTL 0"
            );
        }
    }
    assert_eq!(interceptor.stats().hits, 9);
    assert_eq!(
        interceptor.stale_hits(),
        0,
        "refresh-ahead hits are fresh cache hits, not serve-stale hits"
    );
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "a burst of refresh-ahead hits must coalesce into one background refresh"
    );

    // The failed background refresh (dead upstream) snoozes the key, so a
    // later hit inside the cooldown must not spawn another one.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let due = interceptor
            .cache
            .lock()
            .expect("cache")
            .background_refresh_due("hot.example", 1, 1, false, false, Instant::now());
        if !due {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !interceptor
            .cache
            .lock()
            .expect("cache")
            .background_refresh_due("hot.example", 1, 1, false, false, Instant::now(),)
    );
    interceptor.handle_query(src, dst, &build_query(0x5230, "hot.example", 1));
    let payload = reply_payload(&mut tun_rx);
    assert_eq!(payload[3] & 0x0f, 0);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "failure cooldown must suppress repeat refresh-ahead leaders"
    );
}

// --- Mock DoH (HTTPS) behind a loopback `beam` REALITY server ---
//
// These tests exercise the real tunneled DoH path end to end: the
// interceptor dials a loopback REALITY server (`beam_core::tls::
// handle_connection`), which dials the mock DoH listener; the mock serves
// HTTPS with a runtime-generated self-signed Ed25519 cert for 127.0.0.1
// (hand-built DER signed via aws-lc-rs, already a dev-dependency, so no
// key material is committed and no dependency is added). The interceptor
// trusts the cert through the existing `DnsConfig::custom_root_certs`
// hook; production webpki verification is unchanged.

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::VecDeque;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(target_os = "linux", target_os = "android"))]
const MOCK_DOH_SECRET: [u8; 32] = [0x37; 32];
#[cfg(any(target_os = "linux", target_os = "android"))]
const MOCK_DOH_USER_ID: [u8; 16] = [0xaa; 16];

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mock_doh_der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let mut len_bytes = [0u8; 4];
        let mut n = content.len();
        let mut i = 4;
        while n > 0 {
            i -= 1;
            len_bytes[i] = (n % 256) as u8;
            n /= 256;
        }
        out.push(0x80 | (4 - i) as u8);
        out.extend_from_slice(&len_bytes[i..]);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn mock_doh_der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    mock_doh_der_tlv(0x30, &content)
}

/// Runtime-generated self-signed cert (CN + SAN IP 127.0.0.1) plus its
/// rustls server config.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn mock_doh_tls_material() -> (CertificateDer<'static>, Arc<rustls::ServerConfig>) {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    let oid = |bytes: &[u8]| mock_doh_der_tlv(0x06, bytes);
    let key_pair = Ed25519KeyPair::generate().expect("mock DoH key");
    let mut pub_bits = vec![0u8];
    pub_bits.extend_from_slice(key_pair.public_key().as_ref());
    // Ed25519 AlgorithmIdentifier: OID 1.3.101.112, parameters absent.
    let alg = mock_doh_der_seq(&[oid(&[0x2b, 0x65, 0x70])]);
    let name = mock_doh_der_seq(&[mock_doh_der_tlv(
        0x31,
        &mock_doh_der_seq(&[
            oid(&[0x55, 0x04, 0x03]),
            mock_doh_der_tlv(0x0c, b"127.0.0.1"),
        ]),
    )]);
    let spki = mock_doh_der_seq(&[alg.clone(), mock_doh_der_tlv(0x03, &pub_bits)]);
    let validity = mock_doh_der_seq(&[
        mock_doh_der_tlv(0x17, b"240101000000Z"),
        mock_doh_der_tlv(0x17, b"491231000000Z"),
    ]);
    // No BasicConstraints extension: webpki rejects a CA:TRUE cert presented
    // as the end-entity (CaUsedAsEndEntity) even when it is the trust anchor.
    let san_ext = mock_doh_der_seq(&[
        oid(&[0x55, 0x1d, 0x11]),
        mock_doh_der_tlv(
            0x04,
            &mock_doh_der_seq(&[mock_doh_der_tlv(0x87, &[127, 0, 0, 1])]),
        ),
    ]);
    let tbs = mock_doh_der_seq(&[
        mock_doh_der_tlv(0xa0, &mock_doh_der_tlv(0x02, &[2])),
        mock_doh_der_tlv(0x02, &[1]),
        alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        mock_doh_der_tlv(0xa3, &mock_doh_der_seq(&[san_ext])),
    ]);
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(key_pair.sign(&tbs).as_ref());
    let cert = CertificateDer::from(mock_doh_der_seq(&[
        tbs,
        alg,
        mock_doh_der_tlv(0x03, &sig_bits),
    ]));
    let pkcs8 = key_pair.to_pkcs8().expect("mock DoH pkcs8");
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("mock DoH TLS 1.3")
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key_der)
    .expect("mock DoH server config");
    (cert, Arc::new(config))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Clone, Copy)]
enum MockDohAction {
    Answer(Ipv4Addr, u32),
    Http500,
    Servfail,
    Hang,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct MockDohServer {
    addr: SocketAddr,
    requests: Arc<AtomicU64>,
    conns: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl MockDohServer {
    fn request_count(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
    fn conn_count(&self) -> u64 {
        self.conns.load(Ordering::Relaxed)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn mock_doh_read_request<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(header_end) = find_crlf_crlf(&buf) {
            let header = String::from_utf8_lossy(&buf[..header_end]);
            let mut content_length = 0usize;
            for line in header.lines() {
                if let Some((key, value)) = line.split_once(':')
                    && key.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            if buf.len() >= header_end + 4 + content_length {
                return Some(buf[header_end + 4..header_end + 4 + content_length].to_vec());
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

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn start_mock_doh_server(
    server_config: Arc<rustls::ServerConfig>,
    script: Vec<MockDohAction>,
    fallback: MockDohAction,
) -> MockDohServer {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock DoH");
    let addr = listener.local_addr().expect("mock DoH addr");
    let requests = Arc::new(AtomicU64::new(0));
    let conns = Arc::new(AtomicU64::new(0));
    let queue = Arc::new(Mutex::new(VecDeque::from(script)));
    let task = tokio::spawn({
        let requests = Arc::clone(&requests);
        let conns = Arc::clone(&conns);
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                conns.fetch_add(1, Ordering::Relaxed);
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&server_config));
                let queue = Arc::clone(&queue);
                let requests = Arc::clone(&requests);
                tokio::spawn(async move {
                    let mut tls = match acceptor.accept(tcp).await {
                        Ok(stream) => stream,
                        Err(_) => return,
                    };
                    loop {
                        let Some(query) = mock_doh_read_request(&mut tls).await else {
                            break;
                        };
                        requests.fetch_add(1, Ordering::Relaxed);
                        let action = queue
                            .lock()
                            .ok()
                            .and_then(|mut q| q.pop_front())
                            .unwrap_or(fallback);
                        let (head, body, close) = match action {
                            MockDohAction::Hang => {
                                // Half-open stream: request bytes were read,
                                // no response is ever written or closed.
                                std::future::pending::<()>().await;
                                break;
                            }
                            MockDohAction::Answer(ip, ttl) => {
                                let mut body = build_a_response(&query, ip, ttl);
                                body[0] = 0;
                                body[1] = 0; // RFC 8484: DoH answers carry ID 0
                                (
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                        body.len()
                                    ),
                                    body,
                                    false,
                                )
                            }
                            MockDohAction::Servfail => {
                                let mut body =
                                    build_servfail_response(&query).unwrap_or_default();
                                if body.len() >= 2 {
                                    body[0] = 0;
                                    body[1] = 0;
                                }
                                (
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                        body.len()
                                    ),
                                    body,
                                    false,
                                )
                            }
                            MockDohAction::Http500 => (
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                                Vec::new(),
                                true,
                            ),
                        };
                        if tls.write_all(head.as_bytes()).await.is_err()
                            || tls.write_all(&body).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                        if close {
                            break;
                        }
                    }
                });
            }
        }
    });
    MockDohServer {
        addr,
        requests,
        conns,
        task,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn start_mock_doh_reality() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock REALITY");
    let addr = listener.local_addr().expect("mock REALITY addr");
    let server_config = Arc::new(
        beam_core::tls::TlsServerConfig::new(
            MOCK_DOH_SECRET,
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            Some(Duration::from_secs(300)),
            NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: 1,
            },
            Duration::from_secs(5),
            TLS_RECORD_HEADER_LEN + MAX_RECORD_LEN,
            MOCK_DOH_USER_ID,
        )
        .expect("mock REALITY server config")
        .with_allow_private_egress(true),
    );
    let task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let config = Arc::clone(&server_config);
            tokio::spawn(async move {
                let _ = beam_core::tls::handle_connection(sock, config).await;
            });
        }
    });
    (addr, task)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn mock_doh_interceptor(
    script: Vec<MockDohAction>,
    fallback: MockDohAction,
) -> (
    DnsInterceptor,
    mpsc::Receiver<Vec<u8>>,
    MockDohServer,
    tokio::task::JoinHandle<()>,
) {
    let (cert, server_tls) = mock_doh_tls_material();
    let doh = start_mock_doh_server(server_tls, script, fallback).await;
    let (reality_addr, reality_task) = start_mock_doh_reality().await;
    let secret_key = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &MOCK_DOH_SECRET,
    )
    .expect("mock REALITY secret");
    let public: [u8; 32] = secret_key
        .compute_public_key()
        .expect("mock REALITY public")
        .as_ref()
        .try_into()
        .expect("32-byte public key");
    let reality =
        beam_core::reality::RealityClientConfig::new(public, "0123456789abcdef", "whatsapp.net")
            .expect("mock REALITY client config");
    let mut client_cfg = BeamClientConfig::new(reality_addr, reality, MOCK_DOH_USER_ID);
    client_cfg.handshake_timeout = Duration::from_secs(5);
    let (tun_tx, tun_rx) = mpsc::channel(8);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::Doh {
        host: "127.0.0.1".to_owned(),
        port: doh.addr.port(),
        path: "/dns-query".to_owned(),
    });
    dns_cfg.custom_root_certs = vec![cert];
    dns_cfg.query_timeout = Duration::from_secs(3);
    (
        DnsInterceptor::new(client_cfg, dns_cfg, tun_tx),
        tun_rx,
        doh,
        reality_task,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn mock_doh_next_payload(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
    let pkt = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("mock DoH reply must arrive")
        .expect("reply packet");
    crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload
        .to_vec()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn mock_doh_happy_path_cache_hit_and_pool_reuse() {
    let (interceptor, mut tun_rx, doh, reality_task) = mock_doh_interceptor(
        vec![
            MockDohAction::Answer(Ipv4Addr::new(1, 2, 3, 4), 120),
            MockDohAction::Answer(Ipv4Addr::new(5, 6, 7, 8), 120),
        ],
        MockDohAction::Answer(Ipv4Addr::new(9, 9, 9, 9), 60),
    )
    .await;
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_100);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    interceptor.handle_query(src, dst, &build_query(0x1001, "one.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x1001);
    assert_eq!(
        parse_dns_response_meta(&payload),
        (Some(120), vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))])
    );
    assert_eq!(doh.request_count(), 1);
    assert_eq!(doh.conn_count(), 1);

    // Second query for the same name hits the cache: no new DoH request.
    interceptor.handle_query(src, dst, &build_query(0x1002, "one.example", 1));
    let cached = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(u16::from_be_bytes([cached[0], cached[1]]), 0x1002);
    assert_eq!(
        parse_dns_response_meta(&cached).1,
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
    assert_eq!(doh.request_count(), 1, "cache hit must not re-query DoH");

    // A distinct uncached name reuses the pooled connection.
    interceptor.handle_query(src, dst, &build_query(0x1003, "two.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]
    );
    assert_eq!(doh.request_count(), 2);
    assert_eq!(
        doh.conn_count(),
        1,
        "second query must reuse the pooled stream"
    );

    reality_task.abort();
    doh.task.abort();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn mock_doh_pool_evicts_stream_on_http_500() {
    let (interceptor, mut tun_rx, doh, reality_task) = mock_doh_interceptor(
        vec![
            MockDohAction::Answer(Ipv4Addr::new(1, 1, 1, 1), 120),
            MockDohAction::Http500,
            MockDohAction::Answer(Ipv4Addr::new(2, 2, 2, 2), 120),
            MockDohAction::Answer(Ipv4Addr::new(3, 3, 3, 3), 120),
        ],
        MockDohAction::Answer(Ipv4Addr::new(9, 9, 9, 9), 60),
    )
    .await;
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_101);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    interceptor.handle_query(src, dst, &build_query(0x2001, "one.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    );
    assert_eq!(doh.conn_count(), 1);
    assert_eq!(
        interceptor.doh_pool.len(),
        1,
        "healthy stream must be pooled"
    );

    // The pooled stream now returns HTTP 500: it must be evicted, and the
    // query retried once on a fresh connection.
    interceptor.handle_query(src, dst, &build_query(0x2002, "two.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]
    );
    assert_eq!(doh.conn_count(), 2, "HTTP 500 must evict the pooled stream");
    assert_eq!(doh.request_count(), 3);

    // The fresh replacement stream is pooled and reused for the next name.
    interceptor.handle_query(src, dst, &build_query(0x2003, "three.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3))]
    );
    assert_eq!(doh.conn_count(), 2, "replacement stream must be reused");
    assert_eq!(doh.request_count(), 4);

    reality_task.abort();
    doh.task.abort();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn mock_doh_half_open_pooled_stream_falls_back_to_fresh_dial() {
    let (mut interceptor, mut tun_rx, doh, reality_task) = mock_doh_interceptor(
        vec![
            MockDohAction::Answer(Ipv4Addr::new(1, 1, 1, 1), 120),
            MockDohAction::Hang,
            MockDohAction::Answer(Ipv4Addr::new(2, 2, 2, 2), 120),
        ],
        MockDohAction::Answer(Ipv4Addr::new(9, 9, 9, 9), 60),
    )
    .await;
    let query_timeout = Duration::from_secs(1);
    Arc::get_mut(&mut interceptor.dns_config)
        .expect("unique dns config before queries")
        .query_timeout = query_timeout;
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_103);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // First query dials fresh and leaves a warm pooled connection behind.
    interceptor.handle_query(src, dst, &build_query(0x4001, "warm.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    );
    assert_eq!(doh.conn_count(), 1);
    assert_eq!(interceptor.doh_pool.len(), 1);

    // Second query reuses the pooled connection, which accepts the request
    // and never replies. The stale attempt must time out early enough for a
    // fresh dial to answer inside the outer query_timeout.
    let started = Instant::now();
    interceptor.handle_query(src, dst, &build_query(0x4002, "half-open.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x4002);
    assert_ne!(
        payload[3] & 0x0f,
        2,
        "half-open pooled stream must not end in SERVFAIL"
    );
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))],
        "answer must come from the fresh dial fallback"
    );
    assert!(
        started.elapsed() < query_timeout,
        "fresh fallback must complete before the outer query_timeout: {:?}",
        started.elapsed()
    );
    assert_eq!(
        doh.conn_count(),
        2,
        "half-open pooled stream must be replaced by a fresh dial"
    );
    assert_eq!(doh.request_count(), 3);

    reality_task.abort();
    doh.task.abort();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn mock_doh_serve_stale_cooldown_on_servfail() {
    let (interceptor, mut tun_rx, doh, reality_task) =
        mock_doh_interceptor(vec![], MockDohAction::Servfail).await;
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_102);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Seed an entry already 10 s past expiry but inside the 300 s grace.
    let seed_wire = build_query(0x3000, "stale.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let stale_wire = build_a_response(&seed_wire, Ipv4Addr::new(9, 9, 9, 9), 300);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(stale_wire.as_slice()),
        300,
        Instant::now() - Duration::from_secs(310),
    );

    // Stale hit: served at once with TTL 0 while a background refresh runs.
    interceptor.handle_query(src, dst, &build_query(0x3001, "stale.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x3001);
    assert_eq!(payload[3] & 0x0f, 0, "stale answer must not be SERVFAIL");
    let ttl_fields = response_ttl_fields(&payload).expect("ttl fields patched");
    assert!(
        !ttl_fields.is_empty() && ttl_fields.iter().all(|(_, ttl)| *ttl == 0),
        "stale answer TTLs must patch to 0"
    );
    assert_eq!(
        parse_dns_response_meta(&payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
    );
    assert_eq!(interceptor.stale_hits(), 1);

    // The background refresh reaches the mock, gets SERVFAIL, and snoozes.
    timeout(Duration::from_secs(5), async {
        while doh.request_count() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background refresh must reach the mock DoH server");
    timeout(Duration::from_secs(5), async {
        while interceptor.cache.lock().expect("cache").stale_refresh_due(
            "stale.example",
            1,
            1,
            false,
            false,
            Instant::now(),
        ) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("failed refresh must enter the failure cooldown");

    // Next stale hit is served again, but the cooldown suppresses any new
    // refresh attempt (handle_query decides synchronously, so the spawned
    // counter proves no second leader exists).
    interceptor.handle_query(src, dst, &build_query(0x3002, "stale.example", 1));
    let payload = mock_doh_next_payload(&mut tun_rx).await;
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 0x3002);
    assert_eq!(payload[3] & 0x0f, 0);
    assert_eq!(interceptor.stale_hits(), 2);
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "cooldown must suppress repeat refresh leaders"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(doh.request_count(), 1, "no retry storm during cooldown");

    reality_task.abort();
    doh.task.abort();
}
