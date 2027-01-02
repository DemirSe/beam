//! Shared UDP packet helpers and reply-buffer pool for the v2 TUN engine.
//!
//! The v2 UDP NAT bridge lives in [`crate::v2_transport::V2UdpNatBridge`] and
//! uses these helpers to synthesize IPv4/IPv6 UDP reply packets.

use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use crate::packet::{
    IP_PROTO_UDP, IPV4_MIN_HEADER_LEN, IPV6_HEADER_LEN, UDP_HEADER_LEN, sum_bytes,
};

/// Default number of lazy mux shards on desktop (profile parity).
pub const DEFAULT_XUDP_SHARDS: usize = 4;
/// Shard count for the mobile profile (`UdpBridgeConfig::mobile`).
pub const MOBILE_XUDP_SHARDS: usize = 4;
/// Hard upper bound for the configured shard cap.
pub const MAX_XUDP_SHARDS: usize = 8;
/// Largest UDP payload forwarded by the v2 bridge and reassembly table.
pub const MAX_UDP_PAYLOAD_LEN: usize = 8192;

const DEFAULT_MAX_UDP_SESSIONS: usize = 256;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper capacity bound for a pooled reply buffer: a reply is at most one MTU
/// (8192 B on the Android TUN, plus `Vec` growth overshoot).
const REPLY_BUF_RETAIN_CAP: usize = 16384;
/// Bounded spare-buffer pool for synthesized TUN reply packets (UDP replies and
/// DNS answers alike). The engine returns each buffer after writing it to the
/// device, so a reply stream reuses one allocation per datagram.
const REPLY_BUF_POOL_MAX: usize = 32;

/// Tuning parameters for the UDP NAT bridge.
#[derive(Clone, Copy, Debug)]
pub struct UdpBridgeConfig {
    /// Maximum concurrent `(src_ip, src_port)` NAT entries.
    pub max_sessions: usize,
    /// Idle expiry for a NAT session with no outbound or inbound traffic.
    pub idle_timeout: Duration,
    /// Maximum number of lazy mux shards (kept for profile parity with the
    /// Android client config).
    pub max_shards: usize,
}

impl Default for UdpBridgeConfig {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_UDP_SESSIONS,
            idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            max_shards: DEFAULT_XUDP_SHARDS,
        }
    }
}

impl UdpBridgeConfig {
    /// Low-RAM always-on profile for Android `VpnService`: 128 NAT sessions
    /// with a 60 s idle expiry, so an idle phone holds no UDP timer wakeups.
    pub fn mobile() -> Self {
        Self {
            max_sessions: 128,
            idle_timeout: Duration::from_secs(60),
            max_shards: MOBILE_XUDP_SHARDS,
        }
    }
}

/// Bounded, passive pool of synthesized TUN reply packet buffers.
///
/// Every UDP reply and DNS answer is built into a buffer taken from here, and
/// the engine returns each buffer after writing it, so the next reply reuses
/// that allocation instead of calling the allocator per datagram. The pool
/// holds at most [`REPLY_BUF_POOL_MAX`] buffers and has no background task or
/// timer.
#[derive(Debug, Default)]
pub(crate) struct ReplyBufPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl ReplyBufPool {
    /// Takes one spare buffer, or an empty one when the pool has none.
    pub(crate) fn take(&self) -> Vec<u8> {
        match self.free.lock() {
            Ok(mut free) => free.pop().unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    /// Drops every retained buffer so burst-peak capacity returns to the
    /// allocator on idle reclaim. The [`REPLY_BUF_POOL_MAX`] bound in
    /// [`Self::put`] is unchanged; later replies reallocate on demand.
    pub(crate) fn clear(&self) {
        if let Ok(mut free) = self.free.lock() {
            free.clear();
            free.shrink_to_fit();
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.free.lock().map(|free| free.is_empty()).unwrap_or(true)
    }

    /// Returns `buf` unless it is empty, oversized, or the pool is full.
    pub(crate) fn put(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > REPLY_BUF_RETAIN_CAP {
            return;
        }
        let Ok(mut free) = self.free.lock() else {
            return;
        };
        if free.len() >= REPLY_BUF_POOL_MAX {
            return;
        }
        buf.clear();
        free.push(buf);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.free.lock().map(|free| free.len()).unwrap_or(0)
    }
}

/// Folds a ones-complement sum and inverts it, exactly as
/// `packet::fold_checksum` does for the shared builders.
fn fold_checksum(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

fn l4_udp_checksum(src_ip: IpAddr, dst_ip: IpAddr, segment: &[u8]) -> u16 {
    // The UDP pseudo-header is the source address, the destination address, a
    // zero pad byte, the protocol, and the UDP length.
    let mut sum = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum_bytes(&s.octets()) + sum_bytes(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum_bytes(&s.octets()) + sum_bytes(&d.octets()),
        _ => 0,
    };
    sum += u64::from(IP_PROTO_UDP);
    sum += segment.len() as u64;
    sum += sum_bytes(segment);
    fold_checksum(sum)
}

/// Writes one IPv4 or IPv6 UDP packet with valid checksums into `buf`, reusing
/// its allocation instead of allocating a fresh packet per datagram.
///
/// The wire layout matches `packet::build_ip_udp_packet` byte for byte;
/// `build_ip_udp_packet_into_matches_the_shared_builder` pins the two together.
/// Returns `None` when the addresses are mixed-family or the packet does not
/// fit the 16-bit IP length field.
pub(crate) fn build_ip_udp_packet_into(
    buf: &mut Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<()> {
    let udp_len = UDP_HEADER_LEN.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let (header_len, ipv4_total_len) = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let total = u16::try_from(IPV4_MIN_HEADER_LEN.checked_add(udp_len)?).ok()?;
            (IPV4_MIN_HEADER_LEN, Some(total))
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => (IPV6_HEADER_LEN, None),
        _ => return None,
    };
    let total_bytes = header_len.checked_add(udp_len)?;
    buf.clear();
    // Only the IP and UDP headers are zero-filled; the payload is appended, so
    // a full datagram is never written twice.
    let header_total = header_len.checked_add(UDP_HEADER_LEN)?;
    buf.reserve(total_bytes);
    buf.resize(header_total, 0);

    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total_len = ipv4_total_len?;
            let ip = &mut buf[..IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&total_len.to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = IP_PROTO_UDP;
            ip[12..16].copy_from_slice(&src.octets());
            ip[16..20].copy_from_slice(&dst.octets());
            let ip_cksum = fold_checksum(sum_bytes(ip));
            ip[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let ip = &mut buf[..IPV6_HEADER_LEN];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
            ip[6] = IP_PROTO_UDP;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&src.octets());
            ip[24..40].copy_from_slice(&dst.octets());
        }
        _ => return None,
    }

    // The payload is appended rather than copied into a pre-zeroed region, so a
    // full datagram is written once.
    buf.extend_from_slice(payload);
    let udp = &mut buf[header_len..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    let cksum = l4_udp_checksum(src_ip, dst_ip, udp);
    // RFC 768: a computed zero checksum field means "no checksum".
    udp[6..8].copy_from_slice(&(if cksum == 0 { 0xffff } else { cksum }).to_be_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn mobile_profile_bounds_sessions_and_expiry() {
        let cfg = UdpBridgeConfig::mobile();
        assert_eq!(cfg.max_sessions, 128);
        assert_eq!(cfg.idle_timeout, Duration::from_secs(60));
        assert_eq!(cfg.max_shards, MOBILE_XUDP_SHARDS);
        assert_eq!(MOBILE_XUDP_SHARDS, 4, "mobile shards stay pinned at 4");
        assert_eq!(UdpBridgeConfig::default().max_shards, DEFAULT_XUDP_SHARDS);
    }

    #[test]
    fn build_ip_udp_packet_into_matches_the_shared_builder() {
        use crate::packet::build_ip_udp_packet;
        let v4_src = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let v4_dst = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let v6_src = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let v6_dst = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let payloads: [&[u8]; 5] = [b"", b"x", b"dns-v4", &[0xab; 512], &[0x5a; 1233]];
        let mut buf = Vec::new();
        // Prime with the largest packet so every later build fits in place.
        build_ip_udp_packet_into(&mut buf, v6_src, 40_000, v6_dst, 53, &[0x5a; 1233])
            .expect("prime the pooled buffer");
        let (primed_ptr, primed_cap) = (buf.as_ptr(), buf.capacity());

        for payload in payloads {
            for (src, dst) in [(v4_src, v4_dst), (v6_src, v6_dst)] {
                let expected =
                    build_ip_udp_packet(src, 40_000, dst, 53, payload).expect("shared builder");
                build_ip_udp_packet_into(&mut buf, src, 40_000, dst, 53, payload)
                    .expect("pooled builder");
                assert_eq!(buf, expected, "wire bytes must match the shared builder");
            }
        }
        assert_eq!(
            (buf.as_ptr(), buf.capacity()),
            (primed_ptr, primed_cap),
            "a reused buffer must keep its allocation between packets"
        );
        // Mixed families cannot be encoded into one IP packet.
        assert!(
            build_ip_udp_packet_into(&mut buf, v4_src, 1, v6_dst, 2, b"x").is_none(),
            "a mixed-family packet must be rejected"
        );
    }

    #[test]
    fn reply_buf_pool_reuses_buffers_and_stays_bounded() {
        let pool = ReplyBufPool::default();
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.take().capacity(), 0);

        for _ in 0..(REPLY_BUF_POOL_MAX + 4) {
            pool.put(Vec::with_capacity(1500));
        }
        assert_eq!(pool.len(), REPLY_BUF_POOL_MAX, "the pool must stay bounded");

        let buf = pool.take();
        assert!(buf.is_empty(), "pooled buffers are returned cleared");
        assert!(buf.capacity() >= 1500);

        // Zero-capacity and oversized buffers are not retained.
        let before = pool.len();
        pool.put(Vec::new());
        pool.put(Vec::with_capacity(REPLY_BUF_RETAIN_CAP + 1));
        assert_eq!(pool.len(), before);

        // Idle reclaim drops every retained buffer; the pool stays usable
        // and bounded afterwards.
        pool.clear();
        assert_eq!(pool.len(), 0, "clear must drop retained buffers");
        assert!(pool.is_empty());
        pool.put(Vec::with_capacity(1500));
        assert_eq!(pool.len(), 1);
        assert!(pool.take().capacity() >= 1500);
    }
}
