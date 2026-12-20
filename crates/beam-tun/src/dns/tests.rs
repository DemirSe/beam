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

/// Polls until `followers` coalesced followers hold follower permits.
/// Replaces fixed sleeps: on a loaded runner a spawned task may register
/// after any fixed window, and a late arrival would become a second leader
/// and flake the upstream-hit assertion.
async fn wait_for_followers(interceptor: &DnsInterceptor, followers: usize) {
    let expected = MAX_INFLIGHT_DNS_QUERIES - followers;
    timeout(Duration::from_secs(5), async {
        while interceptor.inflight_followers.available_permits() != expected {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("followers must all register within 5 s");
}

/// Returns `true` if `qname` equals `suffix` or is a subdomain of `suffix`
/// (test oracle for [`SuffixSet`]; production matching lives there only).
fn matches_domain_suffix(qname: &str, suffix: &str) -> bool {
    let q = qname.trim_matches('.');
    let s = suffix.trim_matches('.');
    if q.is_empty() || s.is_empty() {
        return false;
    }
    if q.len() == s.len() {
        return q.eq_ignore_ascii_case(s);
    }
    if q.len() <= s.len() {
        return false;
    }
    let split = q.len() - s.len();
    q.as_bytes()[split - 1] == b'.' && q[split..].eq_ignore_ascii_case(s)
}

#[test]
fn suffix_set_matches_along_label_boundaries() {
    let set = SuffixSet::new(["Lan", ".local.", "", "corp.example"]);
    assert_eq!(set.len(), 3, "empty suffixes are dropped");
    assert!(set.matches("nas.lan"));
    assert!(set.matches("lan"), "an exact suffix matches");
    assert!(set.matches("host.corp.example"));
    assert!(set.matches("corp.example"));
    assert!(!set.matches("notlan.com"));
    assert!(!set.matches("mylan"));
    assert!(!set.matches("example"));
    assert!(!set.matches(""));
    assert!(!SuffixSet::new(Vec::<String>::new()).matches("nas.lan"));

    // The matcher must accept exactly what the linear scan accepted.
    let suffixes = ["lan", "local", "corp.example.com"];
    let set = SuffixSet::new(suffixes);
    for name in [
        "nas.lan",
        "lan",
        "a.b.corp.example.com",
        "x.local",
        "corp.example.com",
        "public.example.com",
        "notlan.com",
        "mylan",
        "lan.invalid",
        "",
    ] {
        let expected = suffixes.iter().any(|s| matches_domain_suffix(name, s));
        assert_eq!(set.matches(name), expected, "{name}");
    }
}

#[test]
fn mobile_profile_uses_a_smaller_pool_and_shorter_ttl() {
    let upstream =
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let desktop = DnsConfig::new(upstream.clone(), None);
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

    let mobile = DnsConfig::mobile(upstream, None);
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
        DnsConfig::new(
            DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            None,
        )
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
    assert!(!mobile.single_label_local);
    assert_eq!(
        mobile.cache_size, desktop.cache_size,
        "the response cache stays at the desktop default"
    );
}

#[tokio::test]
async fn mobile_interceptor_pools_enforce_idle_concurrent_and_ttl_limits() {
    // C-31: exercise the real `DnsInterceptor::new(DnsConfig::mobile(..))`
    // wiring, not just the config values.
    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let upstream =
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let (tun_tx, _tun_rx) = mpsc::channel(8);
    let interceptor = DnsInterceptor::new(
        client_cfg,
        DnsConfig::mobile(upstream, Some(local_addr)),
        tun_tx,
    );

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
    assert_eq!(interceptor.tcp_pool.max_idle, 2, "tcp idle budget");
    assert_eq!(
        interceptor.tcp_pool.available_permits(),
        MOBILE_DNS_POOL_CONCURRENT,
        "tcp concurrency is raised to the mobile value of 8"
    );
    assert_eq!(
        interceptor.tcp_pool.idle_ttl,
        Duration::from_secs(60),
        "tcp idle TTL"
    );
    assert_eq!(
        interceptor.local_udp_pool.max_idle, 2,
        "local UDP idle budget"
    );
    assert_eq!(
        interceptor.local_udp_pool.idle_ttl,
        Duration::from_secs(60),
        "local UDP idle TTL"
    );

    // Local UDP pool, functionally: a fresh socket is reusable inside the
    // TTL, a socket idle for the full TTL is dropped, and at most two
    // idle sockets are retained.
    let t0 = Instant::now();
    let (_, generation) = interceptor.local_udp_pool.take(local_addr, t0);
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    interceptor
        .local_udp_pool
        .put(sock, local_addr, generation, t0);
    let (fresh, _) = interceptor
        .local_udp_pool
        .take(local_addr, t0 + Duration::from_secs(59));
    assert!(fresh.is_some(), "socket inside the TTL must be reusable");
    let sock = fresh.expect("fresh socket");
    interceptor
        .local_udp_pool
        .put(sock, local_addr, generation, t0 + Duration::from_secs(59));
    let (stale, _) = interceptor
        .local_udp_pool
        .take(local_addr, t0 + Duration::from_secs(119));
    assert!(stale.is_none(), "socket idle for the TTL must expire");
    assert_eq!(
        interceptor.local_udp_pool.len(),
        0,
        "expired local sockets are dropped passively"
    );

    for i in 0..3u16 {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let key = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000 + i);
        interceptor.local_udp_pool.put(sock, key, generation, t0);
    }
    assert_eq!(
        interceptor.local_udp_pool.len(),
        2,
        "mobile local UDP pool must keep at most two idle sockets"
    );
}

#[test]
fn interceptor_pool_budgets_are_clamped_so_semaphore_never_panics() {
    // C-14: an embedder passing `usize::MAX` must be clamped instead of
    // panicking `Semaphore::new` or pinning an unbounded idle pool.
    let upstream =
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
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
        let mut dns_cfg = DnsConfig::new(upstream.clone(), None);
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
    assert_eq!(maxed.tcp_pool.max_idle, DNS_POOL_BUDGET_UPPER_LIMIT);
    assert_eq!(
        maxed.tcp_pool.available_permits(),
        DNS_POOL_BUDGET_UPPER_LIMIT
    );
    assert_eq!(maxed.local_udp_pool.max_idle, DNS_POOL_BUDGET_UPPER_LIMIT);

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
    assert_eq!(zeroed.tcp_pool.max_idle, 1);
    assert_eq!(zeroed.tcp_pool.available_permits(), 1);
    assert_eq!(zeroed.local_udp_pool.max_idle, 1);
}

#[tokio::test]
async fn network_change_clears_idle_pools_eagerly() {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let (interceptor, _tun_rx) = test_interceptor(Some(local));

    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let key = sock.local_addr().expect("addr");
    let (_, generation) = interceptor.local_udp_pool.take(key, Instant::now());
    interceptor
        .local_udp_pool
        .put(sock, key, generation, Instant::now());
    assert_eq!(
        interceptor.local_udp_pool.len(),
        1,
        "one idle socket pooled"
    );
    let doh_generation = interceptor.doh_pool.generation();
    let tcp_generation = interceptor.tcp_pool.generation();

    interceptor.on_network_change();

    assert_eq!(
        interceptor.local_udp_pool.len(),
        0,
        "a network change drops idle local DNS sockets at once"
    );
    assert_ne!(
        interceptor.doh_pool.generation(),
        doh_generation,
        "a DoH stream dialed before the change must not be pooled"
    );
    assert_ne!(
        interceptor.tcp_pool.generation(),
        tcp_generation,
        "a DNS-over-TCP stream dialed before the change must not be pooled"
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
fn suffix_matching_handles_boundaries() {
    assert!(matches_domain_suffix("router.lan", "lan"));
    assert!(matches_domain_suffix("printer.local.", ".local"));
    assert!(matches_domain_suffix("lan", "lan"));
    assert!(!matches_domain_suffix("notlan.com", "lan"));
    assert!(!matches_domain_suffix("mylan", "lan"));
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

    cache.insert(&q1, Arc::from(r1), 30, false, t0);
    cache.insert(&q2, Arc::from(r2), 30, true, t0);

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
    cache.insert(&q3, Arc::from(r3), 30, false, t0 + Duration::from_secs(6));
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
        cache.insert(&query, Arc::from(resp), 30, false, t0);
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
        false,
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
        false,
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

#[tokio::test]
async fn plain_reply_ids_are_verified_and_doh_id_zero_is_allowed() {
    let tcp = DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let udp = DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
    let doh = DnsUpstream::Doh {
        host: "dns.example".to_owned(),
        port: 443,
        path: "/dns-query".to_owned(),
    };
    let query_wire = build_query(0x1234, "id.example", 1);
    let query = parse_dns_query(&query_wire).expect("query");
    assert_eq!(
        expected_response_tx_id(&tcp, false, query.tx_id),
        Some(query.tx_id)
    );
    assert_eq!(
        expected_response_tx_id(&udp, false, query.tx_id),
        Some(query.tx_id)
    );
    assert_eq!(expected_response_tx_id(&doh, false, query.tx_id), None);
    assert_eq!(
        expected_response_tx_id(&doh, true, query.tx_id),
        Some(query.tx_id),
        "local replies are plain DNS even with a DoH tunnel upstream"
    );

    // A well-formed, cacheable plain-TCP answer with the wrong ID.
    let bad = build_a_response(
        &build_query(0xbeef, "id.example", 1),
        Ipv4Addr::new(203, 0, 113, 9),
        60,
    );
    let (mut client, mut server) = tokio::io::duplex(1024);
    let wire = bad.clone();
    let srv = tokio::spawn(async move {
        let mut len_buf = [0u8; 2];
        server.read_exact(&mut len_buf).await.expect("len");
        let n = usize::from(u16::from_be_bytes(len_buf));
        let mut q = vec![0u8; n];
        server.read_exact(&mut q).await.expect("query");
        let resp_len = u16::try_from(wire.len()).expect("resp len");
        server
            .write_all(&resp_len.to_be_bytes())
            .await
            .expect("resp len");
        server.write_all(&wire).await.expect("resp body");
    });
    let tcp_resp = send_tcp_dns_request(&mut client, &query_wire)
        .await
        .expect("tcp response");
    srv.await.expect("fake tcp dns server");
    assert_eq!(u16::from_be_bytes([tcp_resp[0], tcp_resp[1]]), 0xbeef);
    assert_eq!(parse_dns_response_meta(&tcp_resp).0, Some(60));
    assert!(
        validated_response_meta(
            &query,
            &tcp_resp,
            expected_response_tx_id(&tcp, false, query.tx_id)
        )
        .is_none(),
        "wrong-ID plain TCP reply must be rejected before caching"
    );
    assert!(
        validated_response_meta(
            &query,
            &tcp_resp,
            expected_response_tx_id(&udp, false, query.tx_id)
        )
        .is_none(),
        "plain UDP must reject the same wrong-ID reply"
    );
    let (interceptor, _) = test_interceptor(None);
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
    let (ttl, ips) = validated_response_meta(
        &query,
        &doh_resp,
        expected_response_tx_id(&doh, false, query.tx_id),
    )
    .expect("DoH ID 0 accepted");
    assert_eq!(ttl, Some(60));
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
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
    assert_eq!(
        DnsUpstream::parse("tcp://1.1.1.1:53").expect("tcp"),
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53))
    );
    assert_eq!(
        DnsUpstream::parse("8.8.8.8:53").expect("udp"),
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53))
    );
    assert!(DnsUpstream::parse("https://evil.com/\r\nX: y").is_err());
    assert!(DnsUpstream::parse("https://[bad]/dns-query").is_err());
    assert!(DnsUpstream::parse("http://1.1.1.1/dns-query").is_err());
    assert!(DnsUpstream::parse("tcp://1.1.1.1:0").is_err());
    assert!(DnsUpstream::parse("udp://1.1.1.1:0").is_err());
}

#[tokio::test]
async fn oversized_query_is_rejected_before_a_udp_only_upstream_dial() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tunnel listener");
    let server_addr = listener.local_addr().expect("listener address");
    let (interceptor, _) = test_interceptor_with_server(server_addr, None);
    let udp = DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let mut oversized = build_query(0x4321, "big.example", 1);
    oversized.extend(vec![0u8; 1300]);
    assert!(oversized.len() > MAX_DNS_QUERY_BYTES);

    let err = resolve_tunneled(
        &interceptor.client_config,
        &udp,
        &interceptor.tls_config,
        &interceptor.doh_pool,
        &interceptor.tcp_pool,
        &interceptor.udp_mux_pool,
        None,
        interceptor.counters.as_ref(),
        &oversized,
        Duration::from_millis(200),
        None,
        None,
    )
    .await
    .expect_err("a UDP-only upstream must reject an oversized query");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert!(
        timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "an oversized query must not dial the tunnel"
    );
}

#[tokio::test]
async fn oversized_udp_query_gets_immediate_servfail_with_matching_id() {
    let (interceptor, mut tun_rx) = test_interceptor(None);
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

    assert_eq!(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53))
            .to_string(),
        "tcp://1.1.1.1:53"
    );
    assert_eq!(
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5353)).to_string(),
        "udp://[::1]:5353"
    );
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
async fn local_suffix_bypasses_tunnel_and_caches_reply() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        let resp = build_a_response(&buf[..n], Ipv4Addr::new(192, 168, 1, 99), 60);
        local_dns.send_to(&resp, peer).await.expect("send");
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let q1 = build_query(0x7001, "nas.lan", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54000);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &q1);

    let reply_pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("timeout")
        .expect("reply pkt");
    let ip = crate::packet::parse_ip(&reply_pkt).expect("ip");
    let udp = crate::packet::parse_udp(ip.payload).expect("udp");
    let (ttl, ips) = parse_dns_response_meta(udp.payload);
    assert_eq!(ttl, Some(60));
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))]);
    server_task.await.expect("server done");

    // Second query with different tx_id must hit cache (mock server already exited!).
    let q2 = build_query(0x7002, "nas.lan", 1);
    interceptor.handle_query(src, dst, &q2);
    let cached_pkt = tun_rx.try_recv().expect("sync cache hit");
    let udp2 = crate::packet::parse_udp(crate::packet::parse_ip(&cached_pkt).expect("ip").payload)
        .expect("udp");
    assert_eq!(
        u16::from_be_bytes([udp2.payload[0], udp2.payload[1]]),
        0x7002
    );
    // One upstream miss, one cache hit, no SERVFAIL.
    let stats = interceptor.stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.servfail_upstream, 0);
    assert_eq!(stats.servfail_mismatch, 0);
}

#[tokio::test]
async fn dotless_names_use_local_upstream_by_default() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for expected_ip in [Ipv4Addr::new(192, 168, 1, 77), Ipv4Addr::new(127, 0, 0, 1)] {
            let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
            let resp = build_a_response(&buf[..n], expected_ip, 60);
            local_dns.send_to(&resp, peer).await.expect("send");
        }
    });

    let (interceptor, mut tun_rx) = test_interceptor(Some(local_addr));
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for (tx_id, name, ip) in [
        (0xa101u16, "router", Ipv4Addr::new(192, 168, 1, 77)),
        (0xa102u16, "localhost", Ipv4Addr::new(127, 0, 0, 1)),
    ] {
        interceptor.handle_query(src, dst, &build_query(tx_id, name, 1));
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp");
        let (ttl, ips) = parse_dns_response_meta(udp.payload);
        assert_eq!(ttl, Some(60), "{name}");
        assert_eq!(ips, vec![IpAddr::V4(ip)], "{name}");
    }
    server_task.await.expect("local server done");
    assert_eq!(interceptor.stats().servfail_upstream, 0);
}

#[tokio::test]
async fn root_uses_the_tunnel_and_trailing_dot_router_uses_local_dns() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake tunnel server");
    let tunnel_addr = listener.local_addr().expect("tunnel address");
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local DNS");
    let local_addr = local_dns.local_addr().expect("local DNS address");
    let (seen_tx, mut seen_rx) = mpsc::channel(4);
    let local_server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = local_dns.recv_from(&mut buf).await else {
                return;
            };
            if let Some(query) = parse_dns_query(&buf[..n]) {
                let _ = seen_tx.send(query.qname).await;
            }
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(192, 168, 1, 9), 60);
            let _ = local_dns.send_to(&resp, peer).await;
        }
    });

    let (interceptor, mut tun_rx) = test_interceptor_with_server(tunnel_addr, Some(local_addr));
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_010);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    interceptor.handle_query(src, dst, &build_dot_query(0xd101, ".", 1));
    let root_pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("root reply")
        .expect("root packet");
    let root_udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&root_pkt).expect("ip").payload)
            .expect("udp");
    assert_eq!(root_udp.payload[3] & 0x0f, 2, "root must use the tunnel");
    assert!(
        seen_rx.try_recv().is_err(),
        "root must not use the local resolver"
    );

    interceptor.handle_query(src, dst, &build_dot_query(0xd102, "router.", 1));
    let local_pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("local reply")
        .expect("local packet");
    let local_udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&local_pkt).expect("ip").payload)
            .expect("udp");
    assert_eq!(
        parse_dns_response_meta(local_udp.payload).1,
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))]
    );
    assert_eq!(seen_rx.recv().await.expect("local query"), "router");
    local_server.abort();
}

#[tokio::test]
async fn dotted_global_and_escape_hatch_forward_to_tunnel() {
    for (single_label_local, name) in [(true, "example.com"), (false, "router")] {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fake tunnel server");
        let tunnel_addr = listener.local_addr().expect("addr");
        let (tun_tx, mut tun_rx) = mpsc::channel(8);
        let dummy_reality = beam_core::reality::RealityClientConfig::new(
            [1u8; 32],
            "0123456789abcdef",
            "whatsapp.net",
        )
        .expect("reality");
        let client_cfg = BeamClientConfig::new(tunnel_addr, dummy_reality, [2u8; 16]);
        let mut dns_cfg = DnsConfig::new(
            DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            None,
        );
        dns_cfg.single_label_local = single_label_local;
        dns_cfg.query_timeout = Duration::from_millis(200);
        let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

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

fn test_interceptor(
    local_upstream: Option<SocketAddr>,
) -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    test_interceptor_with_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        local_upstream,
    )
}

fn test_interceptor_with_server(
    server_addr: SocketAddr,
    local_upstream: Option<SocketAddr>,
) -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    let (tun_tx, tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(server_addr, dummy_reality, [2u8; 16]);
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        local_upstream,
    );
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
async fn tcp_dns_returns_the_full_answer_above_the_udp_limit() {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local DNS");
    let local_addr = local.local_addr().expect("local DNS addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DNS_QUERY_BYTES];
        let (n, peer) = local.recv_from(&mut buf).await.expect("query");
        let resp = build_large_response(&buf[..n], 8);
        assert!(resp.len() > MAX_UDP_DNS_RESPONSE_BYTES);
        local.send_to(&resp, peer).await.expect("reply");
    });

    let (interceptor, _tun_rx) = test_interceptor(Some(local_addr));
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0x5A5A, "large.lan", 16);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("framed reply")
        .expect("reply bytes");
    assert!(
        resp.len() > MAX_UDP_DNS_RESPONSE_BYTES,
        "full answer required"
    );
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x5A5A);
    assert_eq!(resp[2] & 0x02, 0, "TCP answer must not set TC");
    assert_eq!(resp[3] & 0x0f, 0);

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
    server.await.expect("local DNS server done");
}

#[tokio::test]
async fn tcp_dns_rejects_zero_and_oversized_length_prefixes() {
    for prefix in [0u16, u16::MAX] {
        let (interceptor, _tun_rx) = test_interceptor(None);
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
        let (interceptor, _tun_rx) = test_interceptor(None);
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
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local DNS");
    let local_addr = local.local_addr().expect("local DNS addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DNS_QUERY_BYTES];
        for ip in [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)] {
            let (n, peer) = local.recv_from(&mut buf).await.expect("query");
            let resp = build_a_response(&buf[..n], ip, 60);
            local.send_to(&resp, peer).await.expect("reply");
        }
    });

    let (interceptor, _tun_rx) = test_interceptor(Some(local_addr));
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_003);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let first = build_query(0x1111, "one.lan", 1);
    let second = build_query(0x2222, "two.lan", 1);
    in_tx.send(tcp_frame(&first)).await.expect("queue first");
    in_tx.send(tcp_frame(&second)).await.expect("queue second");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    for expected in [0x1111u16, 0x2222] {
        let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
            .await
            .expect("pipelined reply")
            .expect("reply bytes");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), expected);
        assert_eq!(resp[3] & 0x0f, 0);
    }

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
    server.await.expect("local DNS server done");
}

#[tokio::test]
async fn tcp_dns_overload_returns_servfail_with_the_query_tx_id() {
    let (interceptor, _tun_rx) = test_interceptor(None);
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
async fn tcp_dns_timeout_returns_servfail_without_caching_it() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind silent local DNS");
    let silent_addr = silent.local_addr().expect("silent DNS addr");
    let (interceptor, _tun_rx) = test_interceptor(Some(silent_addr));
    let counters = Arc::clone(&interceptor.counters);
    let cache = Arc::clone(&interceptor.cache);
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_005);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0xCAFE, "slow.lan", 1);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("SERVFAIL after timeout")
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
async fn local_tcp_retry_answers_truncated_over_tcp() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local TCP DNS");
    let local_addr = listener.local_addr().expect("local TCP addr");
    let udp = UdpSocket::bind(local_addr)
        .await
        .expect("bind local UDP DNS on the same port");
    let udp_server = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DNS_QUERY_BYTES];
        let (n, peer) = timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .expect("UDP leg receives the query")
            .expect("UDP recv");
        let resp = build_truncated_response(&buf[..n]).expect("truncated response");
        udp.send_to(&resp, peer).await.expect("send truncated UDP");
    });
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("TCP retry connects")
            .expect("TCP accept");
        let mut len_buf = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
            .await
            .expect("TCP length read")
            .expect("TCP length");
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut query = vec![0u8; len];
        timeout(Duration::from_secs(2), stream.read_exact(&mut query))
            .await
            .expect("TCP query read")
            .expect("TCP query");
        let resp = build_a_response(&query, Ipv4Addr::new(203, 0, 113, 9), 120);
        timeout(Duration::from_secs(2), stream.write_all(&tcp_frame(&resp)))
            .await
            .expect("TCP reply write")
            .expect("TCP write");
    });

    let (interceptor, _tun_rx) = test_interceptor(Some(local_addr));
    let cache = Arc::clone(&interceptor.cache);
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_008);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let query = build_query(0xAB01, "nas.lan", 1);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("full TCP reply")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xAB01);
    assert_eq!(resp[2] & 0x02, 0, "TCP clients must not receive TC=1");
    assert_eq!(
        parse_dns_response_meta(&resp).1,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))],
        "the full TCP answer must be delivered"
    );
    assert_eq!(
        cache.lock().expect("cache lock").entries.len(),
        1,
        "the retried answer is cached like any other local answer"
    );

    udp_server.await.expect("UDP leg done");
    tcp_server.await.expect("TCP leg done");
    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
}

#[tokio::test]
async fn oversized_tcp_query_to_local_name_uses_local_tcp() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local TCP DNS");
    let local_addr = listener.local_addr().expect("local TCP addr");
    let udp = UdpSocket::bind(local_addr)
        .await
        .expect("bind local UDP DNS on the same port");
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("oversized query uses TCP")
            .expect("TCP accept");
        let mut len_buf = [0u8; 2];
        timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
            .await
            .expect("TCP length read")
            .expect("TCP length");
        let len = usize::from(u16::from_be_bytes(len_buf));
        assert_eq!(len, 2048);
        let mut query = vec![0u8; len];
        timeout(Duration::from_secs(2), stream.read_exact(&mut query))
            .await
            .expect("TCP query read")
            .expect("TCP query");
        // A real resolver answers the question, not the caller's padding.
        let resp = build_a_response(
            &build_query(0xAB02, "big.lan", 1),
            Ipv4Addr::new(203, 0, 113, 10),
            120,
        );
        timeout(Duration::from_secs(2), stream.write_all(&tcp_frame(&resp)))
            .await
            .expect("TCP reply write")
            .expect("TCP write");
    });

    let (interceptor, _tun_rx) = test_interceptor(Some(local_addr));
    let pool = Arc::clone(&interceptor.local_udp_pool);
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_009);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let mut query = build_query(0xAB02, "big.lan", 1);
    query.resize(2048, 0);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("full TCP reply")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xAB02);
    assert_eq!(resp[2] & 0x02, 0);
    assert_eq!(
        parse_dns_response_meta(&resp).1,
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
        "an oversized local query must get the full TCP answer"
    );
    assert_eq!(
        pool.len(),
        0,
        "the oversized query must not build a UDP socket"
    );

    let mut buf = [0u8; MAX_LOCAL_UDP_RECV_BYTES];
    assert!(
        timeout(Duration::from_millis(200), udp.recv_from(&mut buf))
            .await
            .is_err(),
        "the oversized query must go straight to TCP"
    );
    tcp_server.await.expect("TCP leg done");
    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
}

#[tokio::test]
async fn oversized_tcp_query_to_local_name_never_sends_udp() {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local DNS");
    let local_addr = local.local_addr().expect("local DNS addr");
    let (interceptor, _tun_rx) = test_interceptor(Some(local_addr));
    let counters = Arc::clone(&interceptor.counters);
    let cache = Arc::clone(&interceptor.cache);
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_007);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let mut query = build_query(0xABCD, "big.lan", 1);
    query.resize(2048, 0);
    assert!(query.len() > MAX_DNS_QUERY_BYTES);
    in_tx.send(tcp_frame(&query)).await.expect("queue query");

    let serve = tokio::spawn(async move {
        interceptor.serve_tcp_stream(src, dst, stream).await;
    });
    let resp = timeout(Duration::from_secs(2), read_tcp_frame(&mut out_rx))
        .await
        .expect("SERVFAIL reply")
        .expect("reply bytes");
    assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xABCD);
    assert_eq!(resp[3] & 0x0f, 2, "oversized local query must SERVFAIL");

    let mut buf = [0u8; MAX_LOCAL_UDP_RECV_BYTES];
    assert!(
        timeout(Duration::from_millis(100), local.recv_from(&mut buf))
            .await
            .is_err(),
        "oversized query must not be sent to the UDP-only local upstream"
    );
    let stats = counters.snapshot();
    assert_eq!(stats.servfail_upstream, 1);
    assert_eq!(stats.servfail_mismatch, 0);
    // Windows can report a closed local TCP port as a timeout instead of
    // a refusal; both take the same SERVFAIL path.
    assert!(
        stats.timeout <= 1,
        "unexpected timeout count {}",
        stats.timeout
    );
    assert!(cache.lock().expect("cache lock").entries.is_empty());

    drop(in_tx);
    timeout(Duration::from_secs(1), serve)
        .await
        .expect("stream task ends on EOF")
        .expect("stream task joined");
}

#[tokio::test]
async fn local_and_bypass_names_fail_closed_without_local_upstream() {
    // A connection here would prove that the tunneled resolver ran.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake tunnel server");
    let server_addr = listener.local_addr().expect("addr");
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(server_addr, dummy_reality, [2u8; 16]);
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    dns_cfg.query_timeout = Duration::from_millis(200);
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_020);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for (tx_id, name) in [
        (0xa001u16, "router.lan"),
        (0xa002u16, "host.bypass.test"),
        (0xa003u16, "router"),
    ] {
        let wire = build_query(tx_id, name, 1);
        interceptor.handle_query(src, dst, &wire);
        let pkt = tun_rx.try_recv().expect("immediate SERVFAIL");
        let udp = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
            .expect("udp");
        assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), tx_id);
        assert_eq!(udp.payload[3] & 0x0f, 2, "must be SERVFAIL");
    }

    assert_eq!(interceptor.stats().misses, 0, "no tunneled lookup started");
    assert_eq!(interceptor.stats().hits, 0, "no cached answer was used");
    assert_eq!(interceptor.cache.lock().expect("cache").len, 0);
    assert!(
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "the tunneled resolver must never connect"
    );
}

#[tokio::test]
async fn network_change_cancels_inflight_query_without_reply_or_cache_entry() {
    // A local upstream that binds but never answers, so the query can only
    // finish by reaching `query_timeout`.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind silent upstream");
    let silent_addr = silent.local_addr().expect("addr");

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(silent_addr),
    );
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
    drop(silent);
}

#[tokio::test]
async fn counters_track_concurrency_limit_servfail() {
    let (interceptor, mut tun_rx) = test_interceptor(None);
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
async fn counters_track_loop_guard_and_upstream_failures() {
    // A local upstream whose address equals the query destination triggers
    // the loop guard before any packet leaves the process.
    let (interceptor, mut tun_rx) = test_interceptor(Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
        53,
    )));
    let wire = build_query(0x8101, "nas.lan", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_002);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);
    let reply = tun_rx.recv().await.expect("loop-guard servfail");
    let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
        .expect("udp");
    assert_eq!(udp.payload[3] & 0x0f, 2);
    assert_eq!(interceptor.stats().loop_guard, 1);

    // A tunneled upstream that cannot be reached fails fast and counts an
    // upstream SERVFAIL (the client config points at a closed loopback port).
    let (failing, mut failing_rx) = test_interceptor(None);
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
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainUdp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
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
        false,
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
async fn counters_track_question_mismatch() {
    // The local server answers with a different question, so the reply is
    // rejected before it can be cached or delivered.
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        assert_eq!(n, build_query(0x8301, "nas.lan", 1).len());
        // Same tx_id, wrong question name: the socket-level check passes and
        // the question check is what must reject it.
        let evil = build_query(0x8301, "evil.example", 1);
        let resp = build_a_response(&evil, Ipv4Addr::new(6, 6, 6, 6), 60);
        local_dns.send_to(&resp, peer).await.expect("send");
    });

    let (interceptor, mut tun_rx) = test_interceptor(Some(local_addr));
    let wire = build_query(0x8301, "nas.lan", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_003);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);
    let reply = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("reply")
        .expect("packet");
    let udp = crate::packet::parse_udp(crate::packet::parse_ip(&reply).expect("ip").payload)
        .expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x8301);
    assert_eq!(
        udp.payload[3] & 0x0f,
        2,
        "mismatched replies become SERVFAIL"
    );
    assert_eq!(interceptor.stats().servfail_mismatch, 1);
    server.await.expect("server done");
}

#[tokio::test]
async fn local_udp_pool_reuses_sockets_and_evicts_stale_ones() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let peers = Arc::new(Mutex::new(Vec::new()));
    let peers_srv = Arc::clone(&peers);
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let mut buf = [0u8; 512];
            let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
            peers_srv.lock().expect("lock").push(peer);
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(192, 168, 1, 7), 60);
            local_dns.send_to(&resp, peer).await.expect("send");
        }
    });

    let pool = LocalUdpPool::default();
    let q1 = build_query(0x9001, "nas.lan", 1);
    resolve_local_udp(&pool, local_addr, &q1, 0x9001, Duration::from_secs(2), None)
        .await
        .expect("first resolve");
    assert_eq!(
        pool.len(),
        1,
        "successful exchange returns the socket to the pool"
    );

    let q2 = build_query(0x9002, "nas.lan", 1);
    resolve_local_udp(&pool, local_addr, &q2, 0x9002, Duration::from_secs(2), None)
        .await
        .expect("second resolve");
    let used = peers.lock().expect("lock").clone();
    assert_eq!(used.len(), 2);
    assert_eq!(
        used[0], used[1],
        "the pooled socket must be reused (same source port)"
    );

    // A generation bump on network change invalidates the pooled socket.
    pool.clear();
    assert_eq!(pool.len(), 0);
    let stale_generation = 0u64;
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    pool.put(sock, local_addr, stale_generation, Instant::now());
    assert_eq!(
        pool.len(),
        0,
        "a socket dialed before the network change must not be pooled"
    );

    // A `tx_id` mismatch must drop the socket instead of pooling it.
    let q3 = build_query(0x9003, "nas.lan", 1);
    assert!(
        resolve_local_udp(&pool, local_addr, &q3, 0xffff, Duration::from_secs(2), None)
            .await
            .is_err()
    );
    assert_eq!(pool.len(), 0, "mismatched replies must not poison the pool");
    server.await.expect("server done");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn local_socket_protector_runs_after_bind_before_connect() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        let resp = build_a_response(&buf[..n], Ipv4Addr::new(192, 168, 1, 7), 60);
        local_dns.send_to(&resp, peer).await.expect("send");
    });

    // Success path: the protector sees the bound socket's fd exactly once.
    let seen: Arc<Mutex<Vec<std::os::fd::RawFd>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    let protector: SocketProtector = Arc::new(move |fd| {
        // The fd must already name a socket when the protector runs.
        let link = std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .map_err(|err| io::Error::new(err.kind(), "protector cannot inspect fd"))?;
        if !link.to_string_lossy().starts_with("socket:") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protector got a non-socket fd",
            ));
        }
        seen_cb.lock().expect("lock").push(fd);
        Ok(())
    });
    let pool = LocalUdpPool::default();
    let query = build_query(0xa001, "nas.lan", 1);
    let reply = resolve_local_udp(
        &pool,
        local_addr,
        &query,
        0xa001,
        Duration::from_secs(2),
        Some(protector),
    )
    .await
    .expect("protected resolve succeeds");
    assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0xa001);
    assert_eq!(seen.lock().expect("lock").len(), 1);
    server.await.expect("server done");

    // Error path: a fresh socket fails before `connect`, so no packet can
    // leave and the refused socket never reaches the pool.
    let failing: SocketProtector = Arc::new(|_| Err(io::Error::other("VpnService.protect denied")));
    let pool = LocalUdpPool::default();
    let err = resolve_local_udp(
        &pool,
        local_addr,
        &query,
        0xa001,
        Duration::from_secs(2),
        Some(failing),
    )
    .await
    .expect_err("a protector error must fail the resolve");
    assert_eq!(err.kind(), io::ErrorKind::Other);
    assert_eq!(pool.len(), 0, "a refused socket must not be pooled");
}

#[tokio::test]
async fn local_udp_pool_evicts_idle_sockets_and_stays_bounded() {
    let pool = LocalUdpPool::default();
    let key = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);

    // The pool is capped: extra sockets are dropped instead of queued.
    for _ in 0..(MAX_DNS_POOL_SIZE + 2) {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        pool.put(sock, key, 0, Instant::now());
    }
    assert_eq!(pool.len(), MAX_DNS_POOL_SIZE);

    // A socket past the idle TTL is evicted on the next borrow, never handed out.
    {
        let mut state = pool.state.lock().expect("pool state");
        let stale = Instant::now()
            .checked_sub(DNS_POOL_IDLE_TTL + Duration::from_secs(1))
            .expect("monotonic clock");
        for entry in state.idle.iter_mut() {
            entry.last_used = stale;
        }
    }
    let (taken, _) = pool.take(key, Instant::now());
    assert!(taken.is_none(), "an expired socket must not be reused");
    assert_eq!(pool.len(), 0);

    // A fresh entry is handed out exactly once.
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    pool.put(sock, key, 0, Instant::now());
    assert!(pool.take(key, Instant::now()).0.is_some());
    assert_eq!(pool.len(), 0);
}

#[tokio::test]
async fn stale_local_udp_reply_is_discarded_and_never_repooled() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        // A short/corrupt datagram and a late duplicate from an earlier query.
        local_dns
            .send_to(b"\x00\x01", peer)
            .await
            .expect("send short");
        let stale = build_a_response(
            &build_query(0x7001, "nas.lan", 1),
            Ipv4Addr::new(1, 1, 1, 1),
            60,
        );
        local_dns.send_to(&stale, peer).await.expect("send stale");
        let resp = build_a_response(&buf[..n], Ipv4Addr::new(192, 168, 1, 9), 60);
        local_dns.send_to(&resp, peer).await.expect("send valid");
    });

    let pool = LocalUdpPool::default();
    let query = build_query(0x7002, "nas.lan", 1);
    let reply = resolve_local_udp(
        &pool,
        local_addr,
        &query,
        0x7002,
        Duration::from_secs(2),
        None,
    )
    .await
    .expect("the stale reply must be skipped, not failed on");
    assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0x7002);
    assert_eq!(
        pool.len(),
        0,
        "a socket that saw a stale reply must not return to the pool"
    );
    server.await.expect("server done");

    // The discard loop is bounded: a flood of stale replies still fails.
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let flood = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (_n, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        let stale = build_a_response(
            &build_query(0x7003, "nas.lan", 1),
            Ipv4Addr::new(1, 1, 1, 1),
            60,
        );
        for _ in 0..=MAX_LOCAL_UDP_STALE_REPLIES {
            local_dns.send_to(&stale, peer).await.expect("send stale");
        }
    });
    let pool = LocalUdpPool::default();
    assert!(
        resolve_local_udp(
            &pool,
            local_addr,
            &query,
            0x7002,
            Duration::from_secs(2),
            None
        )
        .await
        .is_err(),
        "a stale-reply flood must give up instead of looping forever"
    );
    flood.await.expect("flood done");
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
    );

    assert_eq!(counters.tun_tx_dropped.get(), 1);
    assert!(tun_rx.try_recv().is_err());
}

#[test]
fn empty_noerror_response_for_aaaa_in_ipv4_only_mode() {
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

#[tokio::test]
async fn tcp_dns_pool_reuses_expires_bounds_and_clears() {
    let t0 = Instant::now();
    let pool: KeepAlivePool<u32> = KeepAlivePool::new(
        "tcp_dns_pool",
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

    // Sequential RFC 1035 DNS-over-TCP queries reuse a single stream.
    let (mut client, mut server) = tokio::io::duplex(2048);
    let q1 = build_query(0x3131, "tcp-one.example", 1);
    let q2 = build_query(0x3232, "tcp-two.example", 1);
    let r1 = build_a_response(&q1, Ipv4Addr::new(9, 9, 9, 9), 60);
    let r2 = build_a_response(&q2, Ipv4Addr::new(8, 8, 4, 4), 60);
    let r1_srv = r1.clone();
    let r2_srv = r2.clone();

    let srv = tokio::spawn(async move {
        for resp in [&r1_srv, &r2_srv] {
            let mut len_buf = [0u8; 2];
            server.read_exact(&mut len_buf).await.expect("read len");
            let qlen = usize::from(u16::from_be_bytes(len_buf));
            let mut qbuf = vec![0u8; qlen];
            server.read_exact(&mut qbuf).await.expect("read query");

            let rlen = u16::try_from(resp.len()).expect("resp len");
            server
                .write_all(&rlen.to_be_bytes())
                .await
                .expect("write rlen");
            server.write_all(resp).await.expect("write resp");
            server.flush().await.expect("flush");
        }
    });

    assert_eq!(
        send_tcp_dns_request(&mut client, &q1).await.expect("q1"),
        r1
    );
    assert_eq!(
        send_tcp_dns_request(&mut client, &q2).await.expect("q2"),
        r2
    );
    srv.await.expect("srv");
}

#[tokio::test]
async fn plain_udp_shared_mux_reuses_invalidates_and_resets() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FakeMux {
        id: usize,
        open: AtomicBool,
    }

    impl MuxHealth for FakeMux {
        fn is_open(&self) -> bool {
            self.open.load(Ordering::Acquire)
        }
    }

    let pool = Arc::new(UdpDnsMuxPool::<FakeMux>::new());
    let dials = Arc::new(AtomicUsize::new(0));

    // Initial connect dials once and caches.
    let dials1 = Arc::clone(&dials);
    let (m1, reused1) = pool
        .get_or_connect(|| async move {
            let id = dials1.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(FakeMux {
                id,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("first connect");
    assert_eq!(m1.id, 1);
    assert!(!reused1);
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    // Concurrent queries reuse the same open mux without re-dialing.
    let (m1_a, reused_a) = pool
        .get_or_connect(|| async {
            dials.fetch_add(1, Ordering::SeqCst);
            Ok(FakeMux {
                id: 99,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("reused connect");
    assert!(reused_a);
    assert!(Arc::ptr_eq(&m1, &m1_a));
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    // Stale mux invalidation triggers one fresh dial; re-invalidating the
    // old handle does NOT evict the new mux.
    pool.invalidate(&m1);
    let dials2 = Arc::clone(&dials);
    let (m2, reused2) = pool
        .get_or_connect(|| async move {
            let id = dials2.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(FakeMux {
                id,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("reconnect after invalidate");
    assert_eq!(m2.id, 2);
    assert!(!reused2);
    pool.invalidate(&m1); // stale handle must not evict m2
    let (m2_again, reused2_again) = pool
        .get_or_connect(|| async {
            dials.fetch_add(1, Ordering::SeqCst);
            Ok(FakeMux {
                id: 99,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("still m2");
    assert!(reused2_again);
    assert!(Arc::ptr_eq(&m2, &m2_again));

    // Closed mux triggers automatic reconnect.
    m2.open.store(false, Ordering::Release);
    let dials3 = Arc::clone(&dials);
    let (m3, reused3) = pool
        .get_or_connect(|| async move {
            let id = dials3.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(FakeMux {
                id,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("reconnect after close");
    assert_eq!(m3.id, 3);
    assert!(!reused3);

    // `clear()` (called on network change) drops the cached mux AND
    // prevents an in-flight dial from an older generation from repopulating.
    pool.clear();
    let entered = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    let pool_bg = Arc::clone(&pool);
    let entered_bg = Arc::clone(&entered);
    let proceed_bg = Arc::clone(&proceed);
    let dials_bg = Arc::clone(&dials);
    let inflight = tokio::spawn(async move {
        pool_bg
            .get_or_connect(|| async move {
                entered_bg.notify_one();
                proceed_bg.notified().await;
                let id = dials_bg.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(FakeMux {
                    id,
                    open: AtomicBool::new(true),
                })
            })
            .await
    });
    entered.notified().await;
    pool.clear(); // network changed mid-dial
    proceed.notify_one();
    let (stale_fresh, _) = inflight.await.expect("join").expect("old dial ok");
    assert_eq!(stale_fresh.id, 4);

    // Next caller must dial again because the generation changed mid-dial.
    let dials5 = Arc::clone(&dials);
    let (m5, reused5) = pool
        .get_or_connect(|| async move {
            let id = dials5.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(FakeMux {
                id,
                open: AtomicBool::new(true),
            })
        })
        .await
        .expect("post-clear dial");
    assert_eq!(m5.id, 5);
    assert!(!reused5);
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
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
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
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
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
async fn bypass_domain_cache_hit_refires_on_bypass_ips() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let refires = Arc::new(AtomicUsize::new(0));
    let refires_cb = Arc::clone(&refires);
    // A cached bypass answer still needs a detected local upstream.
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    dns_cfg.on_bypass_ips = Some(Arc::new(move |ips: Vec<IpAddr>| {
        let refires_inner = Arc::clone(&refires_cb);
        tokio::task::spawn_blocking(move || {
            refires_inner.fetch_add(ips.len(), Ordering::SeqCst);
        })
    }));
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    // Seed the cache as a first (miss) lookup would have.
    let seed_wire = build_query(0x1111, "host.bypass.test", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 7), 60);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp),
        60,
        false,
        Instant::now(),
    );

    // A cache hit must reply immediately AND re-fire the bypass callback.
    let mut hit_wire = seed_wire.clone();
    hit_wire[0..2].copy_from_slice(&0x2222u16.to_be_bytes());
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &hit_wire);
    let pkt = tokio::time::timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("reply arrives")
        .expect("packet");
    let udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload).expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x2222);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(refires.load(Ordering::SeqCst), 1);
    assert_eq!(interceptor.stats().hits, 1);
}

#[tokio::test]
async fn bypass_domain_miss_installs_route_before_reply() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Fake local DNS server answering one A query off the TUN.
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake dns");
    let server_addr = server.local_addr().expect("server addr");
    let srv = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_LOCAL_UDP_RECV_BYTES];
        loop {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                return;
            };
            if n < 12 {
                continue;
            }
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(203, 0, 113, 9), 60);
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let installed = Arc::new(AtomicBool::new(false));
    let installed_cb = Arc::clone(&installed);
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(server_addr),
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    // A slow blocking install: if the reply were sent before the await,
    // it would arrive while `installed` is still false.
    dns_cfg.on_bypass_ips = Some(Arc::new(move |_ips: Vec<IpAddr>| {
        let installed_inner = Arc::clone(&installed_cb);
        tokio::task::spawn_blocking(move || {
            std::thread::sleep(Duration::from_millis(150));
            installed_inner.store(true, Ordering::SeqCst);
        })
    }));
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let wire = build_query(0x3333, "host.bypass.test", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);
    let pkt = tokio::time::timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("reply arrives")
        .expect("packet");
    let udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload).expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x3333);
    assert!(
        installed.load(Ordering::SeqCst),
        "bypass route install must finish before the DNS reply is sent"
    );
    srv.abort();
}

#[tokio::test]
async fn clear_keepalive_pools_drops_idle_tcp_and_local_udp_sockets() {
    let (interceptor, _tun_rx) = test_interceptor(None);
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
    let (client, _server) = tokio::io::duplex(64);
    let stream: TcpDnsStream = Box::new(client);
    let generation = interceptor.tcp_pool.generation();
    interceptor.tcp_pool.put(stream, generation, Instant::now());
    let key = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let (_, udp_generation) = interceptor.local_udp_pool.take(key, Instant::now());
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    interceptor
        .local_udp_pool
        .put(sock, key, udp_generation, Instant::now());
    assert_eq!(interceptor.doh_pool.len(), 1);
    assert_eq!(interceptor.tcp_pool.len(), 1);
    assert_eq!(interceptor.local_udp_pool.len(), 1);
    assert!(interceptor.has_idle_keepalive_pools());

    interceptor.clear_keepalive_pools();
    assert!(!interceptor.has_idle_keepalive_pools());

    assert_eq!(
        interceptor.doh_pool.len(),
        0,
        "screen-off must drop idle DoH sockets"
    );
    assert_eq!(
        interceptor.tcp_pool.len(),
        0,
        "screen-off must drop idle TCP DNS sockets"
    );
    assert_eq!(
        interceptor.local_udp_pool.len(),
        0,
        "screen-off must drop idle local UDP sockets"
    );
}

#[tokio::test]
async fn clear_keepalive_pools_rejects_inflight_doh_put_via_interceptor() {
    // Path-level twin of the pool-level generation test: the rejection
    // must fire through `DnsInterceptor::clear_keepalive_pools`, the
    // API the engine idle-reclaim path calls.
    let (interceptor, _tun_rx) = test_interceptor(None);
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

#[tokio::test]
async fn pooled_tcp_mismatch_servfails_and_evicts_the_stream() {
    let (interceptor, mut tun_rx) = test_interceptor(None);
    let cache = Arc::clone(&interceptor.cache);
    let (client, mut server) = tokio::io::duplex(2048);
    let upstream = tokio::spawn(async move {
        let mut len_buf = [0u8; 2];
        server.read_exact(&mut len_buf).await.expect("query length");
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut query = vec![0u8; len];
        server.read_exact(&mut query).await.expect("query");

        let mut bad = build_a_response(&query, Ipv4Addr::new(9, 9, 9, 9), 60);
        bad[0..2].copy_from_slice(&0xffffu16.to_be_bytes());
        let resp_len = u16::try_from(bad.len()).expect("response length");
        server
            .write_all(&resp_len.to_be_bytes())
            .await
            .expect("response length");
        server.write_all(&bad).await.expect("response");

        let mut byte = [0u8; 1];
        matches!(
            timeout(Duration::from_millis(500), server.read(&mut byte)).await,
            Ok(Ok(0))
        )
    });
    let stream: TcpDnsStream = Box::new(client);
    let generation = interceptor.tcp_pool.generation();
    interceptor.tcp_pool.put(stream, generation, Instant::now());
    assert_eq!(interceptor.tcp_pool.len(), 1);

    let wire = build_query(0x1234, "pooled.example", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_130);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);

    let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("SERVFAIL reply")
        .expect("reply packet");
    let udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload).expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x1234);
    assert_eq!(udp.payload[3] & 0x0f, 2, "mismatch must be SERVFAIL");
    assert_eq!(
        interceptor.stats(),
        DnsSnapshot {
            misses: 1,
            servfail_mismatch: 1,
            ..DnsSnapshot::default()
        }
    );
    assert_eq!(cache.lock().expect("cache").len, 0);
    assert_eq!(
        interceptor.tcp_pool.len(),
        0,
        "poisoned stream must be evicted"
    );
    assert!(
        upstream.await.expect("upstream task"),
        "stream must be closed"
    );
}

#[tokio::test]
async fn bypass_miss_replies_despite_hung_route_install() {
    // A hung `on_bypass_ips` install must not stall the DNS reply: the
    // miss path awaits it for at most `BYPASS_ROUTE_TIMEOUT` (500 ms).
    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake dns");
    let server_addr = server.local_addr().expect("server addr");
    let srv = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_LOCAL_UDP_RECV_BYTES];
        loop {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                return;
            };
            if n < 12 {
                continue;
            }
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(203, 0, 113, 9), 60);
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(server_addr),
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    dns_cfg.on_bypass_ips = Some(Arc::new(|_ips: Vec<IpAddr>| {
        tokio::spawn(async move {
            std::future::pending::<()>().await;
        })
    }));
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let wire = build_query(0x4444, "host.bypass.test", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    let start = TokioInstant::now();
    interceptor.handle_query(src, dst, &wire);
    let pkt = timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("a hung route install must not stall the reply")
        .expect("packet");
    let elapsed = start.elapsed();
    let udp =
        crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload).expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x4444);
    assert!(
        elapsed < Duration::from_secs(2),
        "reply must arrive near the 500 ms bound, took {elapsed:?}"
    );
    srv.abort();
}

#[tokio::test]
async fn hung_bypass_installs_hold_permits_until_they_finish() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let server = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind fake dns");
    let server_addr = server.local_addr().expect("server addr");
    let srv = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_LOCAL_UDP_RECV_BYTES];
        loop {
            let Ok((n, peer)) = server.recv_from(&mut buf).await else {
                return;
            };
            if n < 12 {
                continue;
            }
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(203, 0, 113, 9), 60);
            let _ = server.send_to(&resp, peer).await;
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(64);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let finished = Arc::new(AtomicBool::new(false));
    // Always release stubbed blocking tasks, even if an assertion fails.
    struct ReleaseInstalls(Arc<AtomicBool>);
    impl Drop for ReleaseInstalls {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let _release = ReleaseInstalls(Arc::clone(&finished));
    let calls = Arc::new(AtomicUsize::new(0));
    let finished_cb = Arc::clone(&finished);
    let calls_cb = Arc::clone(&calls);
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(server_addr),
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    dns_cfg.on_bypass_ips = Some(Arc::new(move |_ips: Vec<IpAddr>| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        let finished_inner = Arc::clone(&finished_cb);
        tokio::task::spawn_blocking(move || {
            while !finished_inner.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    }));
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Miss path: the reply still arrives after the 500 ms deadline, but
    // the hung install must keep holding its permit.
    let start = TokioInstant::now();
    interceptor.handle_query(src, dst, &build_query(0x5555, "host.bypass.test", 1));
    timeout(Duration::from_secs(3), tun_rx.recv())
        .await
        .expect("reply despite hung install")
        .expect("packet");
    assert!(start.elapsed() >= BYPASS_ROUTE_TIMEOUT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        interceptor.bypass_permits.available_permits(),
        MAX_BYPASS_REFIRE_INFLIGHT - 1
    );

    // More misses fill the remaining permits but cannot exceed the bound.
    for i in 0..8u16 {
        let wire = build_query(0x6000 + i, &format!("host{i}.bypass.test"), 1);
        interceptor.handle_query(src, dst, &wire);
    }
    timeout(Duration::from_secs(3), async {
        while tun_rx.len() < 8 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("all eight replies");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        MAX_BYPASS_REFIRE_INFLIGHT,
        "miss installs must stay bounded"
    );
    assert_eq!(interceptor.bypass_permits.available_permits(), 0);

    finished.store(true, Ordering::SeqCst);
    timeout(Duration::from_secs(3), async {
        while interceptor.bypass_permits.available_permits() != MAX_BYPASS_REFIRE_INFLIGHT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("permit released when the install finishes");

    // Cache-hit path: a hung re-fire must also hold its permit.
    finished.store(false, Ordering::SeqCst);
    let before = calls.load(Ordering::SeqCst);
    for i in 0..50u16 {
        let mut hit = build_query(0x5555, "host.bypass.test", 1);
        hit[0..2].copy_from_slice(&i.to_be_bytes());
        interceptor.handle_query(src, dst, &hit);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let fired = calls.load(Ordering::SeqCst) - before;
    assert!(fired > 0 && fired <= MAX_BYPASS_REFIRE_INFLIGHT);
    assert_eq!(
        interceptor.bypass_permits.available_permits(),
        MAX_BYPASS_REFIRE_INFLIGHT - fired
    );
    finished.store(true, Ordering::SeqCst);
    timeout(Duration::from_secs(3), async {
        while interceptor.bypass_permits.available_permits() != MAX_BYPASS_REFIRE_INFLIGHT {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("re-fire permits released when installs finish");
    srv.abort();
}

#[tokio::test]
async fn bypass_cache_hit_refire_stays_bounded_under_flood() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (tun_tx, _tun_rx) = mpsc::channel(64);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        dummy_reality,
        [2u8; 16],
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cb = Arc::clone(&calls);
    // A cached bypass answer still needs a detected local upstream.
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
    );
    dns_cfg.bypass_domains = vec!["bypass.test".to_owned()];
    dns_cfg.on_bypass_ips = Some(Arc::new(move |ips: Vec<IpAddr>| {
        calls_cb.fetch_add(ips.len(), Ordering::SeqCst);
        tokio::spawn(async {})
    }));
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let seed_wire = build_query(0x1111, "host.bypass.test", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 7), 60);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp),
        60,
        false,
        Instant::now(),
    );

    // Flood 50 cache hits synchronously: no await points, so spawned
    // re-fires cannot release permits mid-flood.
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_123);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for i in 0..50u16 {
        let mut hit_wire = seed_wire.clone();
        hit_wire[0..2].copy_from_slice(&i.to_be_bytes());
        interceptor.handle_query(src, dst, &hit_wire);
    }
    assert_eq!(interceptor.stats().hits, 50);
    // Let the spawned re-fires run to completion.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let fired = calls.load(Ordering::SeqCst);
    assert!(
        fired <= MAX_BYPASS_REFIRE_INFLIGHT,
        "50 cache hits must not fork-storm: {fired} installs, bound is {MAX_BYPASS_REFIRE_INFLIGHT}"
    );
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
        false,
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
        false,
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
        false,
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

fn test_ipv4_only_interceptor() -> (DnsInterceptor, mpsc::Receiver<Vec<u8>>) {
    let (tun_tx, tun_rx) = mpsc::channel(8);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
    dns_cfg.query_timeout = Duration::from_millis(300);
    dns_cfg.ipv4_only = true;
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
    let (interceptor, mut tun_rx) = test_interceptor(None);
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
        false,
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
        false,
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

    // The `ipv4_only` AAAA suppression on TCP/53 keeps it too.
    let (stream, in_tx, mut out_rx) = tcp_stream_pair();
    let (interceptor, _tun_rx) = test_ipv4_only_interceptor();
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
        "the ipv4_only synthetic answer must keep the client's OPT"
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

#[tokio::test]
async fn local_query_advertises_no_more_than_the_local_receive_buffer() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let server_addr = server.local_addr().expect("addr");
    let seen = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, peer) = server.recv_from(&mut buf).await.expect("query");
        let forwarded = buf[..n].to_vec();
        server.send_to(&forwarded, peer).await.expect("echo reply");
        forwarded
    });

    // A client-controlled OPT that advertises 65535 bytes.
    let mut query = build_query(0x5454, "nas.lan", 1);
    query[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
    let opt_class = query.len() + 3; // root owner, type, then the CLASS field
    query.extend_from_slice(&[
        0x00, 0x00, 0x29, 0xff, 0xff, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    ]);

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind client");
    client.connect(server_addr).await.expect("connect");
    exchange_local_udp(&client, &query, 0x5454, Duration::from_secs(1))
        .await
        .expect("local exchange");
    let forwarded = seen.await.expect("server task");

    assert_eq!(
        forwarded.len(),
        query.len(),
        "the forwarded query keeps its size"
    );
    assert_eq!(
        &forwarded[..opt_class],
        &query[..opt_class],
        "everything before the OPT CLASS is unchanged"
    );
    assert_eq!(
        &forwarded[opt_class + 2..],
        &query[opt_class + 2..],
        "OPT type, TTL flags and options are unchanged"
    );
    assert_eq!(
        u16::from_be_bytes([forwarded[opt_class], forwarded[opt_class + 1]]),
        u16::try_from(MAX_LOCAL_UDP_RECV_BYTES).expect("4096 fits u16"),
        "a local query must not advertise more than the 4096-byte receive buffer"
    );

    // The clamp is fail-safe and idempotent.
    assert_eq!(
        query_edns0_bounded(&forwarded, MAX_DNS_QUERY_BYTES),
        Some((MAX_LOCAL_UDP_RECV_BYTES, true)),
        "the DO bit and every other OPT byte must survive the clamp"
    );
    assert!(
        matches!(clamped_local_query(&forwarded), Cow::Borrowed(_)),
        "clamping a clamped query is a no-op"
    );
    let no_opt = build_query(0x5455, "nas.lan", 1);
    assert!(
        matches!(clamped_local_query(&no_opt), Cow::Borrowed(_)),
        "a query without OPT is forwarded unchanged"
    );
    let small = build_padded_edns0_query(0x5456, 1, 70);
    assert!(
        matches!(clamped_local_query(&small), Cow::Borrowed(_)),
        "an advertisement of 1232 fits the receive buffer"
    );
    let mut malformed = query.clone();
    malformed.truncate(query.len() - 1);
    assert!(
        matches!(clamped_local_query(&malformed), Cow::Borrowed(_)),
        "a malformed OPT is forwarded unchanged"
    );
}

#[tokio::test]
async fn concurrent_identical_queries_coalesce_to_single_upstream_lookup() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BURST: u16 = 16;

    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local dns");
    let local_addr = local_dns.local_addr().expect("local dns addr");
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = Arc::clone(&upstream_hits);
    let release = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release);

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        // Wait for the first query, hold until the test signals that all
        // concurrent queries have been submitted, then answer any received.
        let (len, peer) = local_dns.recv_from(&mut buf).await.expect("recv first");
        upstream_hits_srv.fetch_add(1, Ordering::SeqCst);
        let first_req = buf[..len].to_vec();
        release_srv.notified().await;
        let first_resp = build_a_response(&first_req, Ipv4Addr::new(192, 168, 1, 42), 60);
        local_dns
            .send_to(&first_resp, peer)
            .await
            .expect("send first");

        // Drain any duplicate queries that should NOT have been sent.
        // All followers registered before release (see
        // `wait_for_followers`), so any duplicate is already queued in
        // this socket and a short bounded check suffices.
        while let Ok(Ok((len, peer))) =
            timeout(Duration::from_millis(10), local_dns.recv_from(&mut buf)).await
        {
            upstream_hits_srv.fetch_add(1, Ordering::SeqCst);
            let resp = build_a_response(&buf[..len], Ipv4Addr::new(192, 168, 1, 42), 60);
            let _ = local_dns.send_to(&resp, peer).await;
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(64);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "aabb", "example.com")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_200);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for i in 0..BURST {
        let wire = build_query(0x4000 + i, "burst.lan", 1);
        interceptor.handle_query(src, dst, &wire);
    }

    // Wait until every non-leader task has registered as a follower, so
    // no late arrival can become a second leader after release.
    wait_for_followers(&interceptor, (BURST - 1) as usize).await;
    release.notify_one();

    let mut seen_tx_ids = HashSet::with_capacity(usize::from(BURST));
    for _ in 0..BURST {
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let ip = crate::packet::parse_ip(&pkt).expect("ip");
        let udp = crate::packet::parse_udp(ip.payload).expect("udp");
        let tx_id = u16::from_be_bytes([udp.payload[0], udp.payload[1]]);
        let (ttl, ips) = parse_dns_response_meta(udp.payload);
        assert_eq!(ttl, Some(60));
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))]);
        assert!(
            seen_tx_ids.insert(tx_id),
            "duplicate tx_id {tx_id:#x} received"
        );
    }
    assert_eq!(seen_tx_ids.len(), usize::from(BURST));
    server_task.await.expect("server task");

    let hits = upstream_hits.load(Ordering::SeqCst);
    eprintln!("[dns-coalesce] burst={BURST}  upstream_queries={hits}");
    assert_eq!(
        hits, 1,
        "16 concurrent identical queries must coalesce into 1 upstream lookup (got {hits})"
    );
}

#[tokio::test]
async fn coalesced_upstream_failure_sends_servfail_to_all_waiters_and_clears_inflight() {
    use std::collections::HashSet;

    const WAITERS: u16 = 4;

    // Bind a UDP socket that ignores the first wave (causing timeout), then
    // answers the follow-up query to prove the in-flight slot was cleared.
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local dns");
    let local_addr = local_dns.local_addr().expect("local dns addr");
    let answer_now = Arc::new(tokio::sync::Notify::new());
    let answer_now_srv = Arc::clone(&answer_now);

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        // Read and drop the leader query so the wave times out.
        let _ = local_dns.recv_from(&mut buf).await;
        answer_now_srv.notified().await;
        // Now answer the retry query.
        let (len, peer) = local_dns.recv_from(&mut buf).await.expect("recv retry");
        let resp = build_a_response(&buf[..len], Ipv4Addr::new(192, 168, 1, 77), 30);
        local_dns.send_to(&resp, peer).await.expect("send retry");
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(32);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "aabb", "example.com")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    dns_cfg.query_timeout = Duration::from_millis(80);
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_201);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for i in 0..WAITERS {
        let wire = build_query(0x5000 + i, "timeout-wave.lan", 1);
        interceptor.handle_query(src, dst, &wire);
    }

    let mut seen = HashSet::new();
    for _ in 0..WAITERS {
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("servfail timeout")
            .expect("servfail pkt");
        let ip = crate::packet::parse_ip(&pkt).expect("ip");
        let udp = crate::packet::parse_udp(ip.payload).expect("udp");
        let tx_id = u16::from_be_bytes([udp.payload[0], udp.payload[1]]);
        let rcode = udp.payload[3] & 0x0f;
        assert_eq!(rcode, 2, "failed coalesced wave must return SERVFAIL");
        seen.insert(tx_id);
    }
    assert_eq!(seen.len(), usize::from(WAITERS));

    // Subsequent query must succeed (not stuck on a stale in-flight entry).
    answer_now.notify_one();
    let retry = build_query(0x5099, "timeout-wave.lan", 1);
    interceptor.handle_query(src, dst, &retry);
    let ok_pkt = timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .expect("retry timeout")
        .expect("retry pkt");
    let ip = crate::packet::parse_ip(&ok_pkt).expect("ip");
    let udp = crate::packet::parse_udp(ip.payload).expect("udp");
    assert_eq!(u16::from_be_bytes([udp.payload[0], udp.payload[1]]), 0x5099);
    let (_, ips) = parse_dns_response_meta(udp.payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77))]);
    server_task.await.expect("server task");
}

#[tokio::test]
async fn mixed_edns0_and_classic_udp_queries_do_not_cross_contaminate_tc() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local dns");
    let local_addr = local_dns.local_addr().expect("local dns addr");

    // Upstream returns TC=1 to classic no-EDNS0 queries and a full A answer
    // to EDNS0 queries, holding the first reply briefly so both overlap.
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut pending = Vec::new();
        for _ in 0..2 {
            let (len, peer) = local_dns.recv_from(&mut buf).await.expect("recv query");
            pending.push((buf[..len].to_vec(), peer));
        }
        for (req, peer) in pending {
            let has_opt = query_edns0_bounded(&req, MAX_DNS_QUERY_BYTES).is_some();
            let resp = if has_opt {
                let tx_id = u16::from_be_bytes([req[0], req[1]]);
                let base = build_query(tx_id, "mixed-edns.lan", 1);
                build_a_response(&base, Ipv4Addr::new(192, 168, 1, 88), 60)
            } else {
                build_truncated_response_with_rcode(&req, 0, MAX_DNS_QUERY_BYTES)
                    .expect("tc response")
            };
            local_dns.send_to(&resp, peer).await.expect("send reply");
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(16);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "aabb", "example.com")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_202);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Classic 512 B query (no OPT) first, followed immediately by EDNS0 1232 B query.
    let classic = build_query(0x6101, "mixed-edns.lan", 1);
    let mut edns = build_query(0x6102, "mixed-edns.lan", 1);
    edns[10..12].copy_from_slice(&1u16.to_be_bytes());
    edns.extend_from_slice(&EDNS0_OPT_RR);

    interceptor.handle_query(src, dst, &classic);
    interceptor.handle_query(src, dst, &edns);

    let mut got_classic = false;
    let mut got_edns = false;
    for _ in 0..2 {
        let pkt = timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("reply pkt");
        let ip = crate::packet::parse_ip(&pkt).expect("ip");
        let udp = crate::packet::parse_udp(ip.payload).expect("udp");
        let tx_id = u16::from_be_bytes([udp.payload[0], udp.payload[1]]);
        let tc = (udp.payload[2] & 0x02) != 0;
        if tx_id == 0x6101 {
            assert!(tc, "classic query must preserve its TC=1 response");
            got_classic = true;
        } else if tx_id == 0x6102 {
            assert!(!tc, "EDNS0 follower must not receive classic leader's TC=1");
            let (_, ips) = parse_dns_response_meta(udp.payload);
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88))]);
            got_edns = true;
        } else {
            panic!("unexpected tx_id {tx_id:#x}");
        }
    }
    assert!(got_classic && got_edns);
    server_task.await.expect("server task");
}

#[tokio::test]
async fn network_change_cancels_coalesced_followers_without_reply() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local dns");
    let local_addr = local_dns.local_addr().expect("local dns addr");

    // Upstream never replies, keeping leader + followers suspended until handover.
    let (tun_tx, mut tun_rx) = mpsc::channel(16);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "aabb", "example.com")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_203);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for i in 0..4u16 {
        let wire = build_query(0x6200 + i, "handover-coalesce.lan", 1);
        interceptor.handle_query(src, dst, &wire);
    }

    // Wait until the leader query reaches the upstream socket, then trigger handover.
    let mut buf = [0u8; 512];
    timeout(Duration::from_secs(1), local_dns.recv_from(&mut buf))
        .await
        .expect("leader recv timeout")
        .expect("leader recv");

    interceptor.on_network_change();
    // Wait briefly: all 4 inflight permits must be released and zero replies emitted.
    let mut released = false;
    for _ in 0..50 {
        if interceptor.inflight.available_permits() == MAX_INFLIGHT_DNS_QUERIES {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        released,
        "on_network_change must release leader and follower inflight permits"
    );
    assert!(
        tun_rx.try_recv().is_err(),
        "handover-cancelled coalesced queries must not emit stale replies"
    );
    assert!(
        interceptor.in_flight.lock().expect("lock").is_empty(),
        "in_flight map must be empty after handover"
    );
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
    cache.insert(&owned, Arc::from(response.as_slice()), 300, false, now);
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

#[test]
fn suffix_set_matches_ascii_case_insensitively() {
    let set = SuffixSet::new(["lan", "corp.example"]);
    assert!(set.matches("printer.LAN"));
    assert!(set.matches("APP.Corp.Example."));
    assert!(set.matches("LAN"));
    assert!(!set.matches("NOTLAN"));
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
    cache.insert(&q1, Arc::from(padded("one.example")), 60, false, now);
    cache.insert(&q2, Arc::from(padded("two.example")), 60, false, now);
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
        false,
        now,
    );
    cache.insert(
        &owned_cd,
        Arc::from(build_a_response(&cd_wire, Ipv4Addr::new(2, 2, 2, 2), 60)),
        60,
        false,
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

#[tokio::test]
async fn identical_burst_of_129_coalesces_without_burning_leader_permits() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    const BURST: u16 = 129;
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let release = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release);
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = local_dns.recv_from(&mut buf).await.expect("recv first");
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let first = buf[..len].to_vec();
        release_srv.notified().await;
        let resp = build_a_response(&first, Ipv4Addr::new(192, 168, 1, 42), 60);
        local_dns.send_to(&resp, peer).await.expect("send");
        // Duplicates, if any, were queued before release; a short bounded
        // check suffices (all followers registered beforehand).
        while let Ok(Ok((len, peer))) =
            timeout(Duration::from_millis(10), local_dns.recv_from(&mut buf)).await
        {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let resp = build_a_response(&buf[..len], Ipv4Addr::new(192, 168, 1, 42), 60);
            let _ = local_dns.send_to(&resp, peer).await;
        }
    });
    let (tun_tx, mut tun_rx) = mpsc::channel(256);
    let dummy_reality =
        beam_core::reality::RealityClientConfig::new([1u8; 32], "aabb", "example.com")
            .expect("reality");
    let client_cfg = BeamClientConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1),
        dummy_reality,
        [2u8; 16],
    );
    let dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        Some(local_addr),
    );
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_300);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    for i in 0..BURST {
        interceptor.handle_query(src, dst, &build_query(0x3000 + i, "burst129.lan", 1));
    }
    wait_for_followers(&interceptor, (BURST - 1) as usize).await;
    release.notify_one();
    let mut seen = HashSet::new();
    for _ in 0..BURST {
        let pkt = timeout(Duration::from_secs(5), tun_rx.recv())
            .await
            .expect("reply timeout")
            .expect("pkt");
        let ip = crate::packet::parse_ip(&pkt).expect("ip");
        let udp = crate::packet::parse_udp(ip.payload).expect("udp");
        assert_eq!(
            udp.payload[3] & 0x0f,
            0,
            "every burst query must be answered"
        );
        let (_, ips) = parse_dns_response_meta(udp.payload);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))]);
        seen.insert(u16::from_be_bytes([udp.payload[0], udp.payload[1]]));
    }
    assert_eq!(seen.len(), usize::from(BURST));
    timeout(Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .expect("server");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_answer_blocked_on_cache_lock_after_network_change_is_not_cached() {
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let local_addr = local_dns.local_addr().expect("addr");
    let release = Arc::new(tokio::sync::Notify::new());
    let release_srv = Arc::clone(&release);
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = local_dns.recv_from(&mut buf).await.expect("recv");
        let req = buf[..len].to_vec();
        release_srv.notified().await;
        let resp = build_a_response(&req, Ipv4Addr::new(192, 168, 1, 88), 60);
        local_dns.send_to(&resp, peer).await.expect("send");
    });
    let (interceptor, mut tun_rx) = test_interceptor(Some(local_addr));
    let wire = build_query(0x6464, "race.lan", 1);
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 54_301);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &wire);
    // A holder OS thread owns the cache lock (leader is still awaiting the
    // server) and clears local entries under it only after release, exactly
    // like on_network_change after its generation bump. All waiting while the
    // mutex is held stays on the OS thread (never Tokio timers) so a resolver
    // worker blocking on cache.lock() cannot starve the timer that releases it.
    let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let cache_arc = Arc::clone(&interceptor.cache);
    let net_gen = interceptor.net_gen.clone();
    let holder = std::thread::spawn(move || {
        let mut guard = cache_arc.lock().expect("cache lock");
        let _ = acq_tx.send(());
        go_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("holder go signal");
        std::thread::sleep(Duration::from_millis(150));
        net_gen.send_modify(|g| *g = g.wrapping_add(1));
        guard.clear_local();
        drop(guard);
    });
    acq_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("holder acquires cache lock");
    release.notify_one();
    let _ = go_tx.send(());
    tokio::task::spawn_blocking(move || holder.join().expect("holder thread"))
        .await
        .expect("holder join");
    let _pkt = timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("reply timeout")
        .expect("reply pkt");
    timeout(Duration::from_secs(5), server)
        .await
        .expect("server timeout")
        .expect("server");
    let query = parse_dns_query(&wire).expect("query");
    let cached = interceptor
        .cache
        .lock()
        .expect("cache")
        .get(&query, Instant::now());
    assert!(
        cached.is_none(),
        "stale local answer must not re-enter cache"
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
    cache.insert(&query, Arc::from(wire.as_slice()), 2, false, t0);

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
    cache.insert(&query, Arc::clone(&wire), 2, false, t0);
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
    cache.insert(
        &query,
        Arc::clone(&wire),
        2,
        false,
        t0 + Duration::from_secs(138),
    );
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
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1), None);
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
        false,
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
        use_local: false,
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
fn dns_negative_and_local_answers_never_serve_stale() {
    let t0 = Instant::now();
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));

    // NXDOMAIN (rcode 3): cached fresh, never served stale.
    let nx_query_wire = build_query(0x2222, "nx.example", 1);
    let nx_query = parse_dns_query(&nx_query_wire).expect("nx query");
    let mut nx_wire = nx_query_wire.clone();
    nx_wire[2] = 0x81;
    nx_wire[3] = 0x83; // QR + RA + NXDOMAIN, no answers
    cache.insert(&nx_query, Arc::from(nx_wire.as_slice()), 15, false, t0);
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
    cache.insert(&nd_query, Arc::from(nd_wire.as_slice()), 15, false, t0);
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

    // Local positive answer: fresh hit only, expires synchronously.
    let local_query_wire = build_query(0x2224, "host.lan", 1);
    let local_query = parse_dns_query(&local_query_wire).expect("local query");
    let local_wire = build_a_response(&local_query_wire, Ipv4Addr::new(192, 168, 1, 50), 2);
    cache.insert(&local_query, Arc::from(local_wire.as_slice()), 2, true, t0);
    assert!(
        cache
            .get_hit_borrowed_cd("host.lan", 1, 1, false, false, t0 + Duration::from_secs(1))
            .is_some(),
        "local answer serves while fresh"
    );
    assert!(
        cache
            .get_hit_borrowed_cd("host.lan", 1, 1, false, false, t0 + Duration::from_secs(3))
            .is_none(),
        "local answers must never be served stale"
    );
    assert!(
        cache
            .get_stale_hit_borrowed_cd("host.lan", 1, 1, false, false, t0 + Duration::from_secs(3))
            .is_none(),
        "serve-stale-on-error must never return local answers"
    );

    // Grace disabled (zero): positive tunneled answers expire as before.
    let mut no_grace = DnsCache::new(8);
    let q_wire = build_query(0x2225, "plain.example", 1);
    let q = parse_dns_query(&q_wire).expect("query");
    let w = build_a_response(&q_wire, Ipv4Addr::new(203, 0, 113, 10), 2);
    no_grace.insert(&q, Arc::from(w.as_slice()), 2, false, t0);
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
    let mut dns_cfg = DnsConfig::new(
        DnsUpstream::PlainTcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
        None,
    );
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
        false,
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
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1), None);
    // Stored 400 s ago with a 2 s TTL: past expiry + 300 s grace.
    let seed_wire = build_query(0x3111, "old.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 11), 2);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        2,
        false,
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
async fn dns_local_answer_never_served_stale_on_upstream_failure() {
    // Local upstream socket exists but never answers (binding only).
    let local_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local dns");
    let local_addr = local_dns.local_addr().expect("local addr");
    let (interceptor, mut tun_rx) = test_interceptor_with_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        Some(local_addr),
    );
    // Expired local positive entry, seeded as a local miss would store it.
    let seed_wire = build_query(0x4111, "host.lan", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(192, 168, 1, 60), 2);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        2,
        true,
        Instant::now() - Duration::from_secs(3),
    );

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_102);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &build_query(0x4101, "host.lan", 1));
    assert!(
        tun_rx.try_recv().is_err(),
        "expired local answer must wait on the local upstream"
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
        "local upstream failure must SERVFAIL, never serve the expired local answer"
    );
    assert_eq!(interceptor.stale_hits(), 0);
    assert_eq!(interceptor.stale_refresh_spawned(), 0);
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
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1), None);
    let seed_wire = build_query(0x5151, "multi.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_many_a_response(&seed_wire, &[60, 3600]);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        60,
        false,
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
    cache.insert(&query, Arc::from(wire.as_slice()), 2, false, t0);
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
    cache.insert(&opt_query, Arc::from(opt_wire.as_slice()), 60, false, t0);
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
    cache.insert(&mine_query, Arc::from(wrong.as_slice()), 60, false, t0);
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
    cache.insert(&query, Arc::from(wire.as_slice()), 120, false, t0);
    assert_eq!(cache.bytes, wire_len + fields * 8);

    // Evicting it for a one-entry replacement must subtract the same total.
    let small_q = build_query(0x7172, "small.example", 1);
    let small_query = parse_dns_query(&small_q).expect("small query");
    let small = build_a_response(&small_q, Ipv4Addr::new(203, 0, 113, 31), 60);
    let small_len = small.len();
    cache.insert(&small_query, Arc::from(small.as_slice()), 60, false, t0);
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn dns_stale_refresh_uncacheable_servfail_enters_failure_cooldown() {
    // B3 regression: a validated SERVFAIL refresh inserts nothing; it must
    // still snooze, or every later stale hit respawns a refresh at once.
    // Loopback REALITY server + loopback TCP DNS server answering SERVFAIL.
    use beam_core::address::{Address, NetLocation};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dns_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind dns server");
    let dns_addr = dns_listener.local_addr().expect("dns addr");
    let dns_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = dns_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut query = vec![0u8; len];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let Some(resp) = build_servfail_response(&query) else {
                        break;
                    };
                    if stream.write_all(&tcp_frame(&resp)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    const SECRET: [u8; 32] = [0x37; 32];
    const USER_ID: [u8; 16] = [0xaa; 16];
    let warm_key =
        aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, &SECRET)
            .expect("warm test key");
    let public: [u8; 32] = warm_key
        .compute_public_key()
        .expect("warm test public")
        .as_ref()
        .try_into()
        .expect("32-byte public key");
    let server_config = Arc::new(
        beam_core::tls::TlsServerConfig::new(
            SECRET,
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
            beam_core::tls::TLS_RECORD_HEADER_LEN + beam_core::tls::MAX_RECORD_LEN,
            USER_ID,
        )
        .expect("server config"),
    );
    let reality_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind reality server");
    let server_addr = reality_listener.local_addr().expect("reality addr");
    let reality_server = tokio::spawn(async move {
        loop {
            let Ok((sock, _peer)) = reality_listener.accept().await else {
                break;
            };
            let config = Arc::clone(&server_config);
            tokio::spawn(async move {
                let _ = beam_core::tls::handle_connection(sock, config).await;
            });
        }
    });

    let (tun_tx, mut tun_rx) = mpsc::channel(64);
    let reality =
        beam_core::reality::RealityClientConfig::new(public, "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let mut client_cfg = BeamClientConfig::new(server_addr, reality, USER_ID);
    client_cfg.handshake_timeout = Duration::from_secs(5);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::PlainTcp(dns_addr), None);
    dns_cfg.query_timeout = Duration::from_secs(3);
    let interceptor = DnsInterceptor::new(client_cfg, dns_cfg, tun_tx);

    let seed_wire = build_query(0x8181, "servfail.example", 1);
    let seed_query = parse_dns_query(&seed_wire).expect("seed query");
    let seed_resp = build_a_response(&seed_wire, Ipv4Addr::new(203, 0, 113, 41), 2);
    interceptor.cache.lock().expect("cache").insert(
        &seed_query,
        Arc::from(seed_resp.as_slice()),
        2,
        false,
        Instant::now() - Duration::from_secs(3),
    );
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 55_111);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);
    interceptor.handle_query(src, dst, &build_query(0x8182, "servfail.example", 1));
    let _ = tun_rx.try_recv().expect("stale reply");
    assert_eq!(interceptor.stale_refresh_spawned(), 1);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let due = interceptor.cache.lock().expect("cache").stale_refresh_due(
            "servfail.example",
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
            "servfail.example",
            1,
            1,
            false,
            false,
            Instant::now()
        ),
        "validated SERVFAIL refresh must enter the 5 s cooldown"
    );
    for i in 0..8u16 {
        interceptor.handle_query(src, dst, &build_query(0x8190 + i, "servfail.example", 1));
        let _ = tun_rx.try_recv().expect("stale reply during cooldown");
    }
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        1,
        "cooldown must hold after an uncacheable validated refresh"
    );

    {
        let mut cache = interceptor.cache.lock().expect("cache");
        let inner = cache.entries.get_mut("servfail.example").expect("entry");
        let entry = inner.values_mut().next().expect("entry value");
        entry.next_refresh_at = Instant::now() - Duration::from_secs(1);
    }
    interceptor.handle_query(src, dst, &build_query(0x81a0, "servfail.example", 1));
    let _ = tun_rx.try_recv().expect("stale reply after cooldown");
    assert_eq!(
        interceptor.stale_refresh_spawned(),
        2,
        "a stale hit after the cooldown must spawn a new refresh"
    );
    reality_server.abort();
    dns_server.abort();
}

#[test]
fn dns_refresh_ahead_flags_last_quarter_and_respects_cooldown() {
    let mut cache = DnsCache::with_stale_grace(8, Duration::from_secs(300));
    let t0 = Instant::now();
    let wire = build_query(0x5151, "hot.example", 1);
    let query = parse_dns_query(&wire).expect("query");
    let resp = build_a_response(&wire, Ipv4Addr::new(203, 0, 113, 77), 60);
    cache.insert(&query, Arc::from(resp.as_slice()), 60, false, t0);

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
        test_interceptor_with_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1), None);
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
        false,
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
        false,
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn dns_pooled_dials_use_reality_pool_and_fall_back_cold() {
    use beam_core::address::{Address as BeamAddress, NetLocation as BeamLocation};
    use beam_core::client::RealityPool;
    use beam_core::client::pool::DEFAULT_POOL_TTL;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // TCP DNS server answering A 203.0.113.88 (TTL 60).
    let tcp_dns_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind tcp dns");
    let tcp_dns_addr = tcp_dns_listener.local_addr().expect("tcp dns addr");
    let tcp_dns_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp_dns_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut query = vec![0u8; len];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let resp = build_a_response(&query, Ipv4Addr::new(203, 0, 113, 88), 60);
                    if stream.write_all(&tcp_frame(&resp)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // UDP DNS server answering A 203.0.113.89 (TTL 60).
    let udp_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp dns");
    let udp_dns_addr = udp_dns.local_addr().expect("udp dns addr");
    let udp_dns_server = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, peer)) = udp_dns.recv_from(&mut buf).await else {
                break;
            };
            let resp = build_a_response(&buf[..n], Ipv4Addr::new(203, 0, 113, 89), 60);
            let _ = udp_dns.send_to(&resp, peer).await;
        }
    });

    // Loopback REALITY beam server accepting any number of mux/TCP streams.
    const SECRET: [u8; 32] = [0x37; 32];
    const USER_ID: [u8; 16] = [0xaa; 16];
    let key =
        aws_lc_rs::agreement::PrivateKey::from_private_key(&aws_lc_rs::agreement::X25519, &SECRET)
            .expect("test server key");
    let public: [u8; 32] = key
        .compute_public_key()
        .expect("test server public")
        .as_ref()
        .try_into()
        .expect("32-byte public key");
    let server_config = Arc::new(
        beam_core::tls::TlsServerConfig::new(
            SECRET,
            vec!["0123456789abcdef".to_string()],
            vec!["whatsapp.net".to_string()],
            [0, 0, 0],
            [255, 255, 255],
            Some(Duration::from_secs(300)),
            BeamLocation {
                address: BeamAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: 1,
            },
            Duration::from_secs(5),
            beam_core::tls::TLS_RECORD_HEADER_LEN + beam_core::tls::MAX_RECORD_LEN,
            USER_ID,
        )
        .expect("server config"),
    );
    let beam_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind beam");
    let beam_addr = beam_listener.local_addr().expect("beam addr");
    let beam_server = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = beam_listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&server_config);
            tokio::spawn(async move {
                let _ = beam_core::tls::handle_connection(sock, cfg).await;
            });
        }
    });

    let reality =
        beam_core::reality::RealityClientConfig::new(public, "0123456789abcdef", "whatsapp.net")
            .expect("reality");
    let mut client_cfg = BeamClientConfig::new(beam_addr, reality, USER_ID);
    client_cfg.handshake_timeout = Duration::from_secs(2);

    let pool = Arc::new(RealityPool::new(4, DEFAULT_POOL_TTL));
    async fn warm_pool(pool: &RealityPool, client_cfg: &BeamClientConfig) {
        let tls = beam_core::client::dial_reality_tls(client_cfg)
            .await
            .expect("warm REALITY TLS");
        pool.try_claim_warm().expect("warm claim").finish(tls);
    }
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 58_001);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)), 53);

    // Pooled DNS-over-TCP consumes the warmed stream.
    warm_pool(&pool, &client_cfg).await;
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::PlainTcp(tcp_dns_addr), None);
    dns_cfg.query_timeout = Duration::from_secs(3);
    let interceptor = DnsInterceptor::new(client_cfg.clone(), dns_cfg, tun_tx)
        .with_reality_pool(Arc::clone(&pool));
    interceptor.handle_query(src, dst, &build_query(0x7101, "pooled-tcp.example", 1));
    let pkt = timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("reply timeout")
        .expect("reply packet");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    let (_, ips) = parse_dns_response_meta(payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
    assert_eq!(
        pool.warm_consumed(),
        1,
        "DNS-over-TCP must consume the warmed REALITY stream"
    );
    assert_eq!(pool.idle_len(), 0);

    // Pooled DNS-over-UDP consumes a second warmed stream for its XUDP mux.
    warm_pool(&pool, &client_cfg).await;
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::PlainUdp(udp_dns_addr), None);
    dns_cfg.query_timeout = Duration::from_secs(3);
    let interceptor = DnsInterceptor::new(client_cfg.clone(), dns_cfg, tun_tx)
        .with_reality_pool(Arc::clone(&pool));
    interceptor.handle_query(src, dst, &build_query(0x7102, "pooled-udp.example", 1));
    let pkt = timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("reply timeout")
        .expect("reply packet");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    let (_, ips) = parse_dns_response_meta(payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 89))]);
    assert_eq!(
        pool.warm_consumed(),
        2,
        "DNS-over-UDP mux must consume the warmed REALITY stream"
    );
    assert_eq!(pool.idle_len(), 0);

    // Pool miss / cold fallback: an empty pool still answers via a fresh dial.
    let (tun_tx, mut tun_rx) = mpsc::channel(8);
    let mut dns_cfg = DnsConfig::new(DnsUpstream::PlainTcp(tcp_dns_addr), None);
    dns_cfg.query_timeout = Duration::from_secs(3);
    let interceptor = DnsInterceptor::new(client_cfg.clone(), dns_cfg, tun_tx)
        .with_reality_pool(Arc::clone(&pool));
    interceptor.handle_query(src, dst, &build_query(0x7103, "cold-fallback.example", 1));
    let pkt = timeout(Duration::from_secs(5), tun_rx.recv())
        .await
        .expect("reply timeout")
        .expect("reply packet");
    let payload = crate::packet::parse_udp(crate::packet::parse_ip(&pkt).expect("ip").payload)
        .expect("udp")
        .payload;
    let (_, ips) = parse_dns_response_meta(payload);
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
    assert_eq!(
        pool.warm_consumed(),
        2,
        "a pool miss must cold-dial without consuming a warmed stream"
    );
    assert_eq!(pool.warm_open_failed(), 0);

    beam_server.abort();
    tcp_dns_server.abort();
    udp_dns_server.abort();
}
