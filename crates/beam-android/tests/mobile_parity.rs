//! Cross-language parity for the Android config rules, mobile limits, the JNI
//! entrypoints, and the state ordinals the UI shares with the engine.
//!
//! The Kotlin `ConfigParityTest` reads the same two files through the test
//! classloader, so a rule that drifts on either side fails one of the suites.
//! These values are the only shared copy: production code keeps its constants.
//! The JNI and state contracts have no resource: this suite reads the Kotlin
//! source and the bridge module.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use beam_android::config::{
    AndroidEngineConfig, DEFAULT_MTU, MAX_BYPASS_CIDRS, MAX_MOBILE_TCP_CONNECTIONS, MAX_MTU,
    MIN_MOBILE_TCP_CONNECTIONS, MIN_MTU, MOBILE_DNS_CACHE_SIZE, MOBILE_IDLE_TIMEOUT,
};
use beam_android::engine::{
    STATE_CONNECTED, STATE_CONNECTING, STATE_DEGRADED, STATE_DISCONNECTED, STATE_DISCONNECTING,
};
use beam_tun::{DnsUpstream, IpNet, MOBILE_XUDP_SHARDS, TcpStackConfig, UdpBridgeConfig};
use serde::Deserialize;

const CORPUS: &str =
    include_str!("../../../clients/android/app/src/test/resources/config-corpus.json");
const LIMITS: &str =
    include_str!("../../../clients/android/app/src/test/resources/mobile-limits.json");
/// The Kotlin half of the state and JNI contract, read at compile time so an
/// ordinal or a declaration that drifts fails this suite.
const BRIDGE_KT: &str = include_str!(
    "../../../clients/android/app/src/main/java/com/beam/android/vpn/BeamNativeBridge.kt"
);
/// The Rust half of the JNI contract.
const JNI_BRIDGE_RS: &str = include_str!("../src/jni_bridge.rs");
/// The Kotlin VPN builder that declares `TUN_DNS_IPV4`.
const VPN_CONFIG_BUILDER_KT: &str = include_str!(
    "../../../clients/android/app/src/main/java/com/beam/android/vpn/VpnConfigBuilder.kt"
);

#[derive(Deserialize)]
struct Corpus {
    doh: Vec<DohCase>,
    cidr: Vec<CidrCase>,
    bypass: Vec<BypassCase>,
}

#[derive(Deserialize)]
struct DohCase {
    input: String,
    accept: bool,
    #[serde(default)]
    normalized: Option<String>,
    /// Set only where Kotlin normalizes an input the engine parser rejects on
    /// its own. The sanitizer is then the documented bridge between the two.
    /// Only an accepted case may carry it, and only when `normalized` differs
    /// from `input`, so the exemption always marks a real normalization.
    #[serde(default)]
    rust_raw: Option<bool>,
}

#[derive(Deserialize)]
struct CidrCase {
    input: String,
    accept_ipv4_only: bool,
    accept_ipv6: bool,
}

#[derive(Deserialize)]
struct BypassCase {
    input: String,
    kept: bool,
    parses: bool,
}

#[derive(Deserialize)]
struct Limits {
    mtu: usize,
    min_mtu: usize,
    max_mtu: usize,
    default_max_tcp_connections: usize,
    high_ram_max_tcp_connections: usize,
    dns_cache_entries: usize,
    udp_shards: usize,
    idle_timeout_seconds: u64,
    max_bypass_cidrs: usize,
    min_mobile_tcp_connections: usize,
    max_mobile_tcp_connections: usize,
}

fn corpus() -> Corpus {
    serde_json::from_str(CORPUS).expect("config corpus")
}

/// The `const val NAME = N` pairs declared by `object VpnState`, in source order.
///
/// Only that block is read: every other constant in the file belongs to another
/// owner and must not affect the state contract. A declaration inside the block
/// that is not `const val NAME = N` is ignored, so the caller's length check is
/// what fails when a value is added.
fn vpn_state_ordinals(source: &str) -> Vec<(String, i64)> {
    let mut found = Vec::new();
    let mut inside = false;
    for line in source.lines().map(str::trim) {
        if !inside {
            inside = line == "object VpnState {";
            continue;
        }
        if line == "}" {
            break;
        }
        let Some(declaration) = line.strip_prefix("const val ") else {
            continue;
        };
        let (name, value) = declaration
            .split_once('=')
            .unwrap_or_else(|| panic!("unparsable const val: {declaration}"));
        let value: i64 = value
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("non-integer const val: {declaration}"));
        found.push((name.trim().to_owned(), value));
    }
    found
}

fn limits() -> Limits {
    serde_json::from_str(LIMITS).expect("mobile limits")
}

/// Parameter count of the parenthesised list that `signature` starts with.
///
/// Neither side nests parentheses inside a parameter list, so a depth counter
/// over one slice is enough; a nested list would fail loudly here.
fn param_count(signature: &str) -> usize {
    let open = signature.find('(').expect("a parameter list");
    let mut depth = 0usize;
    let mut close = None;
    for (offset, ch) in signature[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.expect("a closing parenthesis");
    signature[open + 1..close]
        .split(',')
        .filter(|param| !param.trim().is_empty())
        .count()
}

/// `external fun` declarations of a Kotlin file and their parameter counts.
fn kotlin_external_funs(source: &str) -> BTreeMap<String, usize> {
    const MARKER: &str = "external fun ";
    let mut found = BTreeMap::new();
    let mut rest = source;
    while let Some(offset) = rest.find(MARKER) {
        let after = &rest[offset + MARKER.len()..];
        let name: String = after
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect();
        assert!(!name.is_empty(), "unparsable declaration: {after}");
        found.insert(name, param_count(after));
        rest = after;
    }
    found
}

/// Exported JNI functions of the bridge module and their parameter counts.
fn rust_jni_exports(source: &str) -> BTreeMap<String, usize> {
    const MARKER: &str = "pub extern \"system\" fn Java_com_beam_android_vpn_BeamNativeBridge_";
    source
        .match_indices(MARKER)
        .map(|(offset, _)| {
            let after = &source[offset + MARKER.len()..];
            let name: String = after
                .chars()
                .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
                .collect();
            assert!(!name.is_empty(), "unparsable export: {after}");
            (name, param_count(after))
        })
        .collect()
}

#[test]
fn jni_entrypoints_match_the_kotlin_declarations() {
    // A renamed export or a changed parameter count is a `LinkageError` or a
    // wrong JNI call on a device, which only the emulator job would catch. The
    // names and the arity are compile-time facts on both sides, so compare them
    // here as well.
    let kotlin = kotlin_external_funs(BRIDGE_KT);
    let rust = rust_jni_exports(JNI_BRIDGE_RS);
    assert!(
        !kotlin.is_empty() && !rust.is_empty(),
        "parsed no declarations: kotlin {kotlin:?}, rust {rust:?}"
    );
    assert_eq!(
        kotlin.keys().collect::<Vec<_>>(),
        rust.keys().collect::<Vec<_>>(),
        "every external fun needs one Rust export of the same name"
    );
    for (name, kotlin_params) in &kotlin {
        // `JNIEnv` and the class reference are the two parameters the JVM passes
        // implicitly, so Kotlin declares two fewer.
        assert_eq!(
            rust[name],
            kotlin_params + 2,
            "{name} must keep its parameter count"
        );
    }
}

#[test]
fn state_ordinals_match_the_kotlin_bridge() {
    // The engine publishes these ordinals over JNI; the Kotlin `VpnState` decides
    // the notification text and the UI. An inserted, reordered, or renumbered
    // value on either side must fail here instead of reaching a user.
    let engine = [
        ("DISCONNECTED", STATE_DISCONNECTED),
        ("CONNECTING", STATE_CONNECTING),
        ("CONNECTED", STATE_CONNECTED),
        ("DEGRADED", STATE_DEGRADED),
        ("DISCONNECTING", STATE_DISCONNECTING),
    ];
    let kotlin = vpn_state_ordinals(BRIDGE_KT);
    assert_eq!(
        kotlin.len(),
        engine.len(),
        "Kotlin VpnState must declare exactly the engine states: {kotlin:?}"
    );
    for ((name, ordinal), (kotlin_name, kotlin_ordinal)) in engine.iter().zip(&kotlin) {
        assert_eq!(*name, kotlin_name.as_str(), "VpnState declaration order");
        assert_eq!(
            i64::from(*ordinal),
            *kotlin_ordinal,
            "VpnState.{name} must equal the engine ordinal"
        );
    }
}

#[test]
fn doh_cases_match_the_kotlin_validator() {
    for case in corpus().doh {
        // `rust_raw: false` skips the comparison below, because Kotlin's
        // sanitizer is the bridge for inputs the engine parser rejects on its
        // own. Kotlin's ConfigParityTest pins the normalized string, and this
        // assertion keeps the exemption narrow: it is valid only for an
        // accepted case that the sanitizer actually rewrites. A rejected input
        // needs no exemption, and an input that normalizes to itself would
        // only hide a real disagreement.
        if case.rust_raw == Some(false) {
            assert!(
                case.accept,
                "rust_raw: false is only for accepted cases: {:?}",
                case.input
            );
            assert!(
                case.normalized
                    .as_deref()
                    .is_some_and(|normalized| normalized != case.input),
                "rust_raw: false must mark a real normalization: {:?}",
                case.input
            );
        }
        let parsed = DnsUpstream::parse(&case.input);
        assert_eq!(
            case.rust_raw.unwrap_or(case.accept),
            parsed.is_ok(),
            "raw DoH input {:?}",
            case.input
        );
        if !case.accept {
            assert!(
                case.normalized.is_none(),
                "rejected DoH has normalized: {}",
                case.input
            );
            continue;
        }
        let Some(normalized) = case.normalized.as_deref() else {
            panic!("accepted DoH needs normalized: {}", case.input);
        };
        let reference = DnsUpstream::parse(normalized)
            .unwrap_or_else(|error| panic!("normalized DoH {normalized:?}: {error}"));
        // Only a raw input the engine also accepts must normalize to the same
        // upstream; the uppercase case is bridged by Kotlin's sanitizer.
        if parsed.is_ok() {
            assert_eq!(parsed, Ok(reference), "DoH input {:?}", case.input);
        }
    }
}

#[test]
fn cidr_cases_match_the_kotlin_parser() {
    for case in corpus().cidr {
        let parses = IpNet::parse_cidr(&case.input).is_some();
        // Rust has no API-level IPv6 gate; the permissive Kotlin verdict is the
        // one the engine parser must agree with.
        assert_eq!(case.accept_ipv6, parses, "CIDR input {:?}", case.input);
        // `allowIpv6 = false` keeps exactly the parsable IPv4 prefixes.
        assert_eq!(
            case.accept_ipv4_only,
            parses && !case.input.contains(':'),
            "IPv4-only CIDR input {:?}",
            case.input
        );
    }
}

/// True when `net` covers any address of the TUN subnet `198.19.0.0/30`.
fn covers_tun_subnet(net: IpNet) -> bool {
    (0..4).any(|host| net.contains(IpAddr::V4(Ipv4Addr::new(198, 19, 0, host))))
}

/// True for a `/0` prefix, which Kotlin drops so it cannot capture all traffic.
fn is_zero_prefix(net: IpNet) -> bool {
    matches!(net, IpNet::V4 { mask: 0, .. } | IpNet::V6 { mask: 0, .. })
}

#[test]
fn bypass_cases_match_the_kotlin_sanitizer() {
    for case in corpus().bypass {
        let parsed = IpNet::parse_cidr(&case.input);
        assert_eq!(
            case.parses,
            parsed.is_some(),
            "bypass input {:?}",
            case.input
        );
        // Kotlin keeps a prefix only when it parses, is not `/0`, and does not
        // cover the TUN /30. Repeating the three-part rule here compares the
        // actual verdict instead of only the parse result.
        let kept = parsed.is_some_and(|net| !is_zero_prefix(net) && !covers_tun_subnet(net));
        assert_eq!(case.kept, kept, "bypass verdict {:?}", case.input);
    }
}

#[test]
fn constants_match_the_limits_table() {
    let limits = limits();
    assert_eq!(limits.mtu, DEFAULT_MTU);
    assert_eq!(limits.min_mtu, MIN_MTU);
    assert_eq!(limits.max_mtu, MAX_MTU);
    assert_eq!(
        limits.default_max_tcp_connections,
        TcpStackConfig::mobile().max_connections
    );
    assert_eq!(
        limits.high_ram_max_tcp_connections,
        MAX_MOBILE_TCP_CONNECTIONS
    );
    assert_eq!(limits.dns_cache_entries, MOBILE_DNS_CACHE_SIZE);
    assert_eq!(limits.udp_shards, MOBILE_XUDP_SHARDS);
    assert_eq!(
        UdpBridgeConfig::mobile().max_shards,
        limits.udp_shards,
        "the mobile UDP bridge must pin sessions to the table's shard count"
    );
    assert_eq!(limits.idle_timeout_seconds, MOBILE_IDLE_TIMEOUT.as_secs());
    assert_eq!(limits.max_bypass_cidrs, MAX_BYPASS_CIDRS);
    assert_eq!(
        limits.min_mobile_tcp_connections,
        MIN_MOBILE_TCP_CONNECTIONS
    );
    assert_eq!(
        limits.max_mobile_tcp_connections,
        MAX_MOBILE_TCP_CONNECTIONS
    );
    assert_eq!(AndroidEngineConfig::default().mtu, limits.mtu);
    assert!(limits.min_mobile_tcp_connections <= limits.default_max_tcp_connections);
}

#[test]
fn validate_accepts_the_limits_and_rejects_one_step_past_them() {
    let limits = limits();
    let config = |mtu: usize, max_tcp: Option<usize>, bypass: usize| AndroidEngineConfig {
        mtu,
        max_tcp_connections: max_tcp,
        bypass_cidrs: vec!["192.168.0.0/16".to_owned(); bypass],
        ..AndroidEngineConfig::default()
    };

    config(
        limits.min_mtu,
        Some(limits.min_mobile_tcp_connections),
        limits.max_bypass_cidrs,
    )
    .validate()
    .expect("lower limits must validate");
    config(limits.max_mtu, Some(limits.max_mobile_tcp_connections), 0)
        .validate()
        .expect("upper limits must validate");

    for cfg in [
        config(limits.min_mtu - 1, None, 0),
        config(limits.max_mtu + 1, None, 0),
        config(limits.mtu, Some(limits.min_mobile_tcp_connections - 1), 0),
        config(limits.mtu, Some(limits.max_mobile_tcp_connections + 1), 0),
        config(limits.mtu, None, limits.max_bypass_cidrs + 1),
    ] {
        assert!(cfg.validate().is_err(), "{cfg:?} must be rejected");
    }
}

#[test]
fn tun_dns_peer_matches_kotlin_vpn_config_builder() {
    // Kotlin advertises `VpnConfigBuilder.TUN_DNS_IPV4` as the VPN DNS server.
    // Rust must propagate that exact address into `DnsConfig.tun_dns_peer` so
    // TCP/53 fallback queries (large/DNSSEC responses) are intercepted instead
    // of dropped as non-global traffic.
    let kotlin_dns = VPN_CONFIG_BUILDER_KT
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            let value = trimmed.strip_prefix("const val TUN_DNS_IPV4 = ")?;
            Some(value.trim().trim_matches('"'))
        })
        .expect("VpnConfigBuilder.kt must declare TUN_DNS_IPV4");
    let expected: Ipv4Addr = kotlin_dns
        .parse()
        .expect("VpnConfigBuilder.TUN_DNS_IPV4 must be a valid IPv4 address");

    let cfg = AndroidEngineConfig {
        vless_uri: "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sni=example.com&sid=01020304&flow=xtls-rprx-vision".to_owned(),
        server_ip: Some("198.51.100.1".to_owned()),
        doh_url: "https://1.1.1.1/dns-query".to_owned(),
        tun_dns_ipv4: kotlin_dns.to_owned(),
        ..AndroidEngineConfig::default()
    };
    let engine = cfg
        .build_engine_config(None, None)
        .expect("Android build_engine_config");
    assert!(
        engine.route.intercept_dns,
        "Android engine must enable DNS interception"
    );
    let dns = engine.dns.expect("Android engine must carry DnsConfig");
    assert_eq!(
        dns.tun_dns_peer,
        Some(expected),
        "Android dns_config must set tun_dns_peer to Kotlin TUN_DNS_IPV4"
    );
}

#[test]
fn android_engine_enables_resume_on_443() {
    // Android turns on the resumable lane and adds 443 to it: short TLS
    // flows survive handovers, and sustained bulk on 443 promotes to raw
    // forwarding (Phase D) instead of staying resumable.
    let cfg = AndroidEngineConfig {
        vless_uri: "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sni=example.com&sid=01020304&flow=xtls-rprx-vision".to_owned(),
        server_ip: Some("198.51.100.1".to_owned()),
        ..AndroidEngineConfig::default()
    };
    let engine = cfg
        .build_engine_config(None, None)
        .expect("Android build_engine_config");
    assert!(
        engine.enable_resume,
        "Android TunEngineConfig must enable resume"
    );
    assert_eq!(
        engine.resume_extra_ports,
        vec![443],
        "Android TunEngineConfig must treat port 443 as resumable"
    );
}
