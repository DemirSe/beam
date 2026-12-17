//! End-to-end IPv4 fragment reassembly tests for the `beam-tun` engine (#260).
//!
//! Raw inner packets -> `MemoryTun` -> `TunEngine` -> REALITY/VLESS/XUDP ->
//! loopback UDP echo. One datagram that the sender kernel fragments at the TUN
//! MTU must arrive as one datagram, and every reassembly bound must be enforced
//! and counted.

#![cfg(any(target_os = "linux", target_os = "android"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use beam_core::address::{Address, NetLocation};
use beam_core::client::BeamClientConfig;
use beam_core::reality::RealityClientConfig;
use beam_core::tls::server::{TlsServerConfig, handle_connection};
use beam_core::tls::{MAX_RECORD_LEN, TLS_RECORD_HEADER_LEN};
use beam_tun::device::{MemoryTun, TunDevice};
use beam_tun::packet::{
    IP_PROTO_ICMPV6, IP_PROTO_UDP, build_ipv4_udp_packet, parse_ip, parse_ipv4, parse_udp,
};
use beam_tun::reassembly::{MAX_FRAGMENTS, MAX_REASSEMBLIES, MAX_REASSEMBLY_BYTES};
use beam_tun::{
    DropSnapshot, ProxyTcpStack, RoutePolicy, TcpStackConfig, TunEngineConfig, TunnelActivity,
    UdpBridgeConfig, run_tun_engine, run_tun_engine_with_activity,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const SERVER_SECRET: [u8; 32] = [0x55; 32];
const USER_ID: [u8; 16] = [0xbb; 16];
const SHORT_ID_HEX: &str = "0123456789abcdef";
const COVER_SNI: &str = "whatsapp.net";
const SRC: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
const DST: Ipv4Addr = Ipv4Addr::new(142, 250, 1, 1);
/// Poll budget for counters that the engine updates asynchronously.
const WAIT: Duration = Duration::from_secs(5);

fn make_server_config(cover_port: u16) -> Arc<TlsServerConfig> {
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
        .expect("server config"),
    )
}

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

fn make_client_config(beam_addr: SocketAddr) -> BeamClientConfig {
    let pub_key = server_public_key();
    let reality =
        RealityClientConfig::new(pub_key, SHORT_ID_HEX, COVER_SNI).expect("reality client cfg");
    BeamClientConfig::new(beam_addr, reality, USER_ID)
}

/// Engine configuration without a reachable server: fragments never complete
/// in the bound tests, so nothing is dialed.
fn offline_config() -> TunEngineConfig {
    TunEngineConfig {
        client: make_client_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
        route: RoutePolicy {
            reject_quic: false,
            reject_ipv6: false,
            drop_private_destinations: false,
            exclude_ips: Default::default(),
            bypass_cidrs: Default::default(),
            intercept_dns: false,
        },
        max_tcp_connections: 4,
        tcp_relay_idle_timeout: None,
        udp: UdpBridgeConfig::default(),
        dns: None,
        network_reset: None,
        enable_resume: false,
        resume_extra_ports: Vec::new(),
    }
}

/// Splits `pkt` into `mtu`-sized fragments the way a sender kernel does.
fn fragment(pkt: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    assert!(pkt.len() > mtu, "packet already fits");
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let per_fragment = (mtu - ihl) & !7;
    let body = &pkt[ihl..];
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < body.len() {
        let end = (offset + per_fragment).min(body.len());
        let more = end < body.len();
        let mut frag = Vec::with_capacity(ihl + end - offset);
        frag.extend_from_slice(&pkt[..ihl]);
        frag[2..4].copy_from_slice(&((ihl + end - offset) as u16).to_be_bytes());
        let flags_frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
        frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        // The header checksum is left stale: the engine does not verify an
        // inner IPv4 checksum, and reassembly writes a fresh one.
        frag.extend_from_slice(&body[offset..end]);
        fragments.push(frag);
        offset = end;
    }
    fragments
}

/// Builds one IPv4 fragment at `offset` with `len` payload bytes.
fn payload_fragment(id: u16, offset: usize, len: usize, more: bool) -> Vec<u8> {
    let mut frag = vec![0u8; 20 + len];
    frag[0] = 0x45;
    frag[2..4].copy_from_slice(&((20 + len) as u16).to_be_bytes());
    frag[4..6].copy_from_slice(&id.to_be_bytes());
    let flags_frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
    frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    frag[8] = 64;
    frag[9] = IP_PROTO_UDP;
    frag[12..16].copy_from_slice(&SRC.octets());
    frag[16..20].copy_from_slice(&DST.octets());
    frag
}

/// Builds a first IPv6 fragment (offset 0, more-fragments set).
fn ipv6_fragment() -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + 16];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&16u16.to_be_bytes());
    pkt[6] = 44; // Fragment header
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&[0xfd; 16]);
    pkt[24..40].copy_from_slice(&[0xfe; 16]);
    pkt[40] = IP_PROTO_UDP;
    pkt[43] = 1; // identification
    pkt
}

/// Engine without a reachable server: fragments never complete in the bound
/// tests, so nothing is dialed.
struct OfflineEngine {
    host: MemoryTun,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), beam_tun::EngineError>>,
    activity: Arc<TunnelActivity>,
}

impl OfflineEngine {
    fn start() -> Self {
        let (engine_tun, host) = MemoryTun::pair(1500, 512);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let activity = Arc::new(TunnelActivity::new());
        let task = tokio::spawn(run_tun_engine_with_activity(
            engine_tun,
            ProxyTcpStack::new(TcpStackConfig::default()),
            offline_config(),
            shutdown_rx,
            Some(Arc::clone(&activity)),
        ));
        Self {
            host,
            shutdown,
            task,
            activity,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        self.task.await.expect("engine task").expect("engine ok");
    }
}

/// Waits until `ready` accepts the snapshot, so the engine can update counters
/// asynchronously.
async fn wait_for(
    activity: &Arc<TunnelActivity>,
    ready: impl Fn(&DropSnapshot) -> bool,
) -> DropSnapshot {
    timeout(WAIT, async {
        loop {
            let snapshot = activity.drop_snapshot();
            if ready(&snapshot) {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("drop counters did not reach the expected state")
}

/// Sends a 1473-byte UDP payload through a real beam server to a loopback echo
/// target and returns the echoed payload. `reverse` sends the fragments in the
/// opposite order.
async fn echo_fragmented_datagram(payload: &[u8], reverse: bool) -> Vec<u8> {
    let target_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp target");
    let target_port = target_udp.local_addr().expect("udp addr").port();
    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, peer) = target_udp.recv_from(&mut buf).await.expect("udp recv");
        assert!(n > 0);
        target_udp.send_to(&buf[..n], peer).await.expect("udp send");
    });

    let cover_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind cover");
    let cover_port = cover_listener.local_addr().expect("cover addr").port();
    let beam_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind beam");
    let beam_addr = beam_listener.local_addr().expect("beam addr");
    let server_cfg = make_server_config(cover_port);
    let server = tokio::spawn(async move {
        let (sock, _) = beam_listener.accept().await.expect("accept beam");
        handle_connection(sock, server_cfg).await
    });

    let (engine_tun, mut host_tun) = MemoryTun::pair(1500, 64);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut config = offline_config();
    config.client = make_client_config(beam_addr);
    let stack = ProxyTcpStack::new(TcpStackConfig::default());
    let engine = tokio::spawn(run_tun_engine(engine_tun, stack, config, shutdown_rx));

    let packet = build_ipv4_udp_packet(SRC, 52_000, Ipv4Addr::LOCALHOST, target_port, payload)
        .expect("udp packet");
    assert_eq!(packet.len(), 20 + 8 + payload.len());
    let mut fragments = fragment(&packet, 1500);
    assert_eq!(fragments.len(), 2, "the datagram must not fit the TUN MTU");
    if reverse {
        fragments.reverse();
    }
    for frag in &fragments {
        host_tun.send(frag).await.expect("send fragment");
    }

    let mut buf = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(5), host_tun.recv(&mut buf))
        .await
        .expect("reassembled datagram timed out")
        .expect("recv datagram");
    let reply = parse_ipv4(&buf[..n]).expect("reply ip");
    assert_eq!(reply.src_ip, Ipv4Addr::LOCALHOST);
    assert_eq!(reply.dst_ip, SRC);
    let udp = parse_udp(reply.payload).expect("reply udp");
    assert_eq!(udp.src_port, target_port);
    assert_eq!(udp.dst_port, 52_000);
    let echoed = udp.payload.to_vec();
    assert_eq!(echoed, payload, "the echoed payload must be intact");

    let _ = shutdown_tx.send(true);
    let _ = engine.await;
    drop(host_tun);
    let _ = timeout(Duration::from_secs(3), echo).await;
    let _ = timeout(Duration::from_secs(3), server).await;
    drop(cover_listener);
    echoed
}

#[tokio::test]
async fn a_fragmented_1473_byte_udp_payload_arrives_as_one_datagram() {
    timeout(Duration::from_secs(15), async {
        let payload = vec![0x5a; 1473];
        let echoed = echo_fragmented_datagram(&payload, false).await;
        assert_eq!(echoed.len(), 1473);
    })
    .await
    .expect("reassembly e2e timed out");
}

#[tokio::test]
async fn fragments_that_arrive_out_of_order_still_complete() {
    timeout(Duration::from_secs(15), async {
        let payload = vec![0x6b; 1473];
        let echoed = echo_fragmented_datagram(&payload, true).await;
        assert_eq!(echoed, payload);
    })
    .await
    .expect("out-of-order e2e timed out");
}

#[tokio::test]
async fn a_missing_first_fragment_never_completes_and_is_counted_as_a_timeout() {
    let mut engine = OfflineEngine::start();
    let packet = build_ipv4_udp_packet(SRC, 40_000, DST, 443, &[0x22; 1473]).expect("udp packet");
    let fragments = fragment(&packet, 1500);
    // Only the trailing fragment: the datagram can never become complete.
    engine
        .host
        .send(&fragments[1])
        .await
        .expect("send trailing fragment");

    let snapshot = wait_for(&engine.activity, |snap| snap.reassembly_timeout >= 1).await;
    assert_eq!(snapshot.reassembled, 0);
    assert_eq!(snapshot.reassembly_dropped, 0);
    assert!(
        engine.host.try_recv().is_none(),
        "an incomplete datagram must emit nothing"
    );
    engine.stop().await;
}

#[tokio::test]
async fn the_concurrent_reassembly_bound_drops_and_counts_the_extra_datagram() {
    let mut engine = OfflineEngine::start();
    // One 1480-byte first fragment per datagram: each stays incomplete, and the
    // entry bound is reached long before the byte bound.
    for id in 0..MAX_REASSEMBLIES as u16 {
        engine
            .host
            .send(&payload_fragment(id, 0, 1480, true))
            .await
            .expect("send first fragment");
    }
    engine
        .host
        .send(&payload_fragment(MAX_REASSEMBLIES as u16, 0, 8, true))
        .await
        .expect("send one fragment too many");

    let snapshot = wait_for(&engine.activity, |snap| snap.reassembly_table_full >= 1).await;
    assert_eq!(snapshot.reassembled, 0);
    assert_eq!(snapshot.reassembly_dropped, 0);
    engine.stop().await;
}

#[tokio::test]
async fn the_reassembly_byte_bound_drops_and_counts_the_extra_fragment() {
    let mut engine = OfflineEngine::start();
    // Five 1480-byte non-final fragments per datagram never complete, so the
    // buffered payload grows until the byte budget refuses a fragment.
    let per_datagram = MAX_REASSEMBLY_BYTES / (5 * 1480) + 1;
    assert!(
        per_datagram < MAX_REASSEMBLIES,
        "the byte bound must bind before the entry bound"
    );
    for id in 0..per_datagram as u16 {
        for block in 0..5 {
            engine
                .host
                .send(&payload_fragment(id, block * 1480, 1480, true))
                .await
                .expect("send fragment");
        }
    }

    let snapshot = wait_for(&engine.activity, |snap| snap.reassembly_table_full >= 1).await;
    assert_eq!(snapshot.reassembled, 0);
    assert_eq!(snapshot.reassembly_dropped, 0);
    engine.stop().await;
}

#[tokio::test]
async fn invalid_fragments_discard_the_datagram_and_are_counted() {
    let mut engine = OfflineEngine::start();
    // Overlap: the second fragment sits inside the first.
    for frag in [
        payload_fragment(1, 0, 1480, true),
        payload_fragment(1, 8, 8, true),
        // Duplicate offset.
        payload_fragment(2, 0, 1480, true),
        payload_fragment(2, 0, 1480, true),
        // The last fragment declares 1488 bytes, then a fragment starts past it.
        payload_fragment(3, 1480, 8, false),
        payload_fragment(3, 1504, 8, true),
    ] {
        engine.host.send(&frag).await.expect("send fragment");
    }
    // Too many fragments for one datagram: the last one is refused.
    for block in 0..MAX_FRAGMENTS {
        engine
            .host
            .send(&payload_fragment(4, block * 8, 8, true))
            .await
            .expect("send fragment");
    }
    engine
        .host
        .send(&payload_fragment(4, MAX_FRAGMENTS * 8, 8, true))
        .await
        .expect("send one fragment too many");

    let snapshot = wait_for(&engine.activity, |snap| snap.reassembly_dropped >= 4).await;
    assert_eq!(snapshot.reassembled, 0);
    assert_eq!(snapshot.reassembly_timeout, 0);
    assert!(
        engine.host.try_recv().is_none(),
        "a rejected datagram must not be forwarded or answered"
    );
    engine.stop().await;
}

#[tokio::test]
async fn an_ipv6_fragment_gets_one_packet_too_big_and_is_never_reassembled() {
    let mut engine = OfflineEngine::start();
    engine
        .host
        .send(&ipv6_fragment())
        .await
        .expect("send fragment");

    let snapshot = wait_for(&engine.activity, |snap| snap.fragment >= 1).await;
    assert_eq!(snapshot.reassembled, 0);
    assert_eq!(snapshot.reassembly_dropped, 0);
    assert_eq!(snapshot.reassembly_timeout, 0);
    assert_eq!(snapshot.reassembly_table_full, 0);

    // The fragment is still rejected, but the sender now learns the TUN MTU
    // instead of retrying into silence.
    let reply = timeout(WAIT, async {
        loop {
            if let Some(pkt) = engine.host.try_recv() {
                return pkt;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("packet too big timed out");
    let icmp = parse_ip(&reply).expect("icmpv6 ip");
    assert_eq!(icmp.protocol, IP_PROTO_ICMPV6);
    assert_eq!(icmp.dst_ip, IpAddr::V6(Ipv6Addr::from([0xfd; 16])));
    assert_eq!((icmp.payload[0], icmp.payload[1]), (2, 0));
    assert_eq!(
        u32::from_be_bytes([
            icmp.payload[4],
            icmp.payload[5],
            icmp.payload[6],
            icmp.payload[7]
        ]),
        1500,
        "the MTU field carries the TUN MTU"
    );

    // One reply per source per second.
    assert!(
        engine.host.try_recv().is_none(),
        "a second fragment inside the window stays silent"
    );
    engine.stop().await;
}
