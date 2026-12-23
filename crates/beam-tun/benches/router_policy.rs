//! Micro-benchmark for `RoutePolicy::classify` on a realistic TUN mix.
//!
//! Run with: `cargo bench -p beam-tun --bench router_policy`

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use beam_tun::packet::{
    TCP_SYN, build_ip_tcp_packet_slices, build_ip_udp_packet, build_ipv4_udp_packet, parse_ip,
};
use beam_tun::{RouteDecision, RoutePolicy};

fn main() {
    // RoutePolicy::classify per-packet cost on a realistic TUN mix: every
    // packet pays exclude-list, DNS-port, IPv6-reject, and privacy checks.
    let policy = RoutePolicy {
        intercept_dns: true,
        ..RoutePolicy::default()
    };
    let src4 = Ipv4Addr::new(172, 19, 0, 1);
    let pub4 = Ipv4Addr::new(1, 1, 1, 1);
    let lan4 = Ipv4Addr::new(192, 168, 1, 1);
    let byp4 = Ipv4Addr::new(10, 1, 2, 3);
    let src6: Ipv6Addr = "fd00:be:a::1".parse().expect("tun v6");
    let pub6: Ipv6Addr = "2606:4700:4700::1111".parse().expect("global v6");
    let ula6: Ipv6Addr = "fd00::42".parse().expect("ula v6");
    let pkt_bytes: Vec<Vec<u8>> = vec![
        // Public TCP 443 (ProxyTcp).
        build_ip_tcp_packet_slices(
            IpAddr::V4(src4),
            40_000,
            IpAddr::V4(pub4),
            443,
            100,
            0,
            TCP_SYN,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("tcp"),
        // QUIC UDP 443 (RejectIcmpUnreachable).
        build_ipv4_udp_packet(src4, 40_001, pub4, 443, b"quic").expect("quic"),
        // Public DNS 53 (InterceptDns).
        build_ipv4_udp_packet(src4, 40_002, pub4, 53, b"dns").expect("dns"),
        // Private DNS 53 (InterceptDns wins over the drop).
        build_ipv4_udp_packet(src4, 40_003, lan4, 53, b"dns").expect("lan dns"),
        // LAN traffic (Drop).
        build_ipv4_udp_packet(src4, 40_004, lan4, 8080, b"x").expect("lan"),
        // Private-range UDP + TCP (Drop).
        build_ipv4_udp_packet(src4, 40_005, byp4, 9999, b"x").expect("bypass udp"),
        build_ip_tcp_packet_slices(
            IpAddr::V4(src4),
            40_006,
            IpAddr::V4(byp4),
            8080,
            200,
            0,
            TCP_SYN,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("bypass tcp"),
        // Global IPv6 UDP and ULA IPv6 UDP (both RejectIcmpUnreachable).
        build_ip_udp_packet(IpAddr::V6(src6), 40_007, IpAddr::V6(pub6), 8080, b"x")
            .expect("v6 udp"),
        build_ip_udp_packet(IpAddr::V6(src6), 40_008, IpAddr::V6(ula6), 8080, b"x")
            .expect("ula udp"),
    ];
    let views: Vec<_> = pkt_bytes
        .iter()
        .map(|b| parse_ip(b).expect("bench packet"))
        .collect();
    assert_eq!(views.len(), 9);
    assert_eq!(policy.classify(&views[0]), RouteDecision::ProxyTcp);
    assert_eq!(
        policy.classify(&views[1]),
        RouteDecision::RejectIcmpUnreachable
    );
    assert_eq!(policy.classify(&views[2]), RouteDecision::InterceptDns);
    assert_eq!(policy.classify(&views[3]), RouteDecision::InterceptDns);
    assert_eq!(policy.classify(&views[4]), RouteDecision::Drop);
    assert_eq!(policy.classify(&views[5]), RouteDecision::Drop);
    assert_eq!(policy.classify(&views[6]), RouteDecision::Drop);
    assert_eq!(
        policy.classify(&views[7]),
        RouteDecision::RejectIcmpUnreachable
    );
    assert_eq!(
        policy.classify(&views[8]),
        RouteDecision::RejectIcmpUnreachable
    );

    const CLASSIFY_ROUNDS: usize = 20_000;
    let start = Instant::now();
    let mut drops = 0usize;
    for _ in 0..CLASSIFY_ROUNDS {
        for view in &views {
            if black_box(policy.classify(black_box(view))) == RouteDecision::Drop {
                drops += 1;
            }
        }
    }
    black_box(drops);
    let classify_lookups = (CLASSIFY_ROUNDS * views.len()) as f64;
    println!(
        "  classify 9-pkt mix {:8.2} ns/packet   {:?} total (drops: {drops})",
        start.elapsed().as_secs_f64() * 1e9 / classify_lookups,
        start.elapsed(),
    );
}
