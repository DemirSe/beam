//! Micro-benchmark for the pre-indexed bypass CIDR lookup (#170).
//!
//! Compares the previous linear scan over configured prefixes with the
//! normalized `BypassCidrs` binary search for the same prefix set.
//!
//! Run with: `cargo bench -p beam-tun --bench router_policy`

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use beam_tun::packet::{
    TCP_SYN, build_ip_tcp_packet_slices, build_ip_udp_packet, build_ipv4_udp_packet, parse_ip,
};
use beam_tun::{BypassCidrs, IpNet, RouteDecision, RoutePolicy};

const PREFIX_COUNT: usize = 64;
const IP_SAMPLES: usize = 4096;
const ROUNDS: usize = 200;

fn prefixes() -> Vec<IpNet> {
    let mut nets = Vec::with_capacity(PREFIX_COUNT);
    for idx in 0..PREFIX_COUNT {
        let a = 10 + (idx % 100) as u8;
        let b = (idx * 3 % 256) as u8;
        nets.push(IpNet::parse_cidr(&format!("{a}.{b}.0.0/16")).expect("ipv4 prefix"));
    }
    for idx in 0..(PREFIX_COUNT / 2) {
        nets.push(
            IpNet::parse_cidr(&format!("2001:db8:{:x}::/48", idx % 256)).expect("ipv6 prefix"),
        );
    }
    nets
}

fn samples() -> Vec<IpAddr> {
    (0..IP_SAMPLES)
        .map(|idx| {
            let _ = idx;
            if idx % 8 == 0 {
                IpAddr::V6(Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    (idx % 128) as u16,
                    0,
                    0,
                    0,
                    0,
                    1,
                ))
            } else {
                IpAddr::V4(Ipv4Addr::new(
                    10 + (idx % 110) as u8,
                    (idx * 7 % 256) as u8,
                    (idx % 256) as u8,
                    1,
                ))
            }
        })
        .collect()
}

fn main() {
    let nets = prefixes();
    let index = BypassCidrs::new(&nets);
    let ips = samples();
    assert!(!index.is_empty());

    // Equivalence check before timing: one wrong answer invalidates the run.
    for ip in &ips {
        assert_eq!(
            index.contains(*ip),
            nets.iter().any(|net| net.contains(*ip)),
            "indexed lookup disagrees with the linear scan for {ip}"
        );
    }

    let mut linear_hits = 0usize;
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for ip in &ips {
            if black_box(nets.iter().any(|net| net.contains(*ip))) {
                linear_hits += 1;
            }
        }
    }
    let linear = start.elapsed();

    let mut indexed_hits = 0usize;
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for ip in &ips {
            if black_box(index.contains(*ip)) {
                indexed_hits += 1;
            }
        }
    }
    let indexed = start.elapsed();
    assert_eq!(linear_hits, indexed_hits);

    let lookups = (ROUNDS * IP_SAMPLES) as f64;
    let linear_ns = linear.as_secs_f64() * 1e9 / lookups;
    let indexed_ns = indexed.as_secs_f64() * 1e9 / lookups;
    println!(
        "router bypass-CIDR lookup ({} prefixes after merge, {} lookups/round)",
        index.len(),
        IP_SAMPLES
    );
    println!(
        "  linear scan     {linear_ns:8.2} ns/lookup   {:?} total",
        linear
    );
    println!(
        "  indexed (new)   {indexed_ns:8.2} ns/lookup   {:?} total",
        indexed
    );
    println!(
        "  speedup         {:8.2}x  (hits: {indexed_hits})",
        linear_ns / indexed_ns
    );

    // Empty policy is the hot-path fast case: the index must cost nothing.
    let empty = BypassCidrs::default();
    let start = Instant::now();
    for _ in 0..ROUNDS {
        for ip in &ips {
            let _ = black_box(empty.is_empty() || empty.contains(*ip));
        }
    }
    let empty_ns = start.elapsed().as_secs_f64() * 1e9 / lookups;
    println!("  empty fast path {empty_ns:8.3} ns/lookup");

    // RoutePolicy::classify per-packet cost on a realistic TUN mix: every
    // packet pays exclude-list, DNS-port, bypass-CIDR, and privacy checks.
    let policy = RoutePolicy {
        bypass_cidrs: BypassCidrs::new(&nets),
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
        // Bypassed CIDR UDP + TCP (Drop).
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
        // Global IPv6 UDP (ProxyUdp) and ULA IPv6 UDP (Drop).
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
    assert_eq!(policy.classify(&views[7]), RouteDecision::ProxyUdp);
    assert_eq!(policy.classify(&views[8]), RouteDecision::Drop);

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
