//! Zero-panic IPv4, IPv6, TCP, UDP, ICMPv4, and ICMPv6 packet parsing and synthesis.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP protocol / next-header numbers.
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_ICMPV6: u8 = 58;

/// IPv6 extension header next-header values (RFC 8200).
const IPV6_NEXT_HOP_BY_HOP: u8 = 0;
const IPV6_NEXT_ROUTING: u8 = 43;
const IPV6_NEXT_FRAGMENT: u8 = 44;
const IPV6_NEXT_DEST_OPTS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Minimum IPv4 header length in bytes.
pub const IPV4_MIN_HEADER_LEN: usize = 20;
/// Fixed IPv6 header length in bytes.
pub const IPV6_HEADER_LEN: usize = 40;
/// Largest quoted original packet in an ICMPv6 error: the IPv6 minimum MTU
/// (1280, RFC 8200 § 5) minus the 40-byte IPv6 header and the 8-byte ICMPv6
/// header, so an error reply never exceeds 1280 bytes.
pub const ICMPV6_QUOTE_MAX: usize = 1232;
/// UDP header length in bytes.
pub const UDP_HEADER_LEN: usize = 8;
/// Minimum TCP header length in bytes.
pub const TCP_MIN_HEADER_LEN: usize = 20;

/// TCP header flag constants.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Parsed view of an IPv4 or IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketView<'a> {
    /// IP header length in bytes (`20..=60` for IPv4, `>= 40` for IPv6 including extension headers).
    pub header_len: usize,
    /// Transport protocol (`IP_PROTO_TCP`, `IP_PROTO_UDP`, etc.).
    pub protocol: u8,
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Complete trimmed IP packet (`..total_len`).
    pub raw: &'a [u8],
    /// L4 payload slice (`header_len..total_len`).
    pub payload: &'a [u8],
}

/// Parsed view of an IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PacketView<'a> {
    pub header_len: usize,
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub raw: &'a [u8],
    pub payload: &'a [u8],
}

/// Parsed view of a UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPacketView<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Parsed view of a TCP segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegmentView<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: &'a [u8],
    pub payload: &'a [u8],
}

/// Parses an IPv4 or IPv6 packet.
pub fn parse_ip(packet: &[u8]) -> Option<IpPacketView<'_>> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            let v4 = parse_ipv4(packet)?;
            Some(IpPacketView {
                header_len: v4.header_len,
                protocol: v4.protocol,
                src_ip: IpAddr::V4(v4.src_ip),
                dst_ip: IpAddr::V4(v4.dst_ip),
                raw: v4.raw,
                payload: v4.payload,
            })
        }
        6 => parse_ipv6(packet),
        _ => None,
    }
}

/// Returns `true` when `packet` is a fragmented IPv4 or IPv6 packet.
///
/// [`parse_ip`] rejects fragments instead of reassembling them; this helper only
/// classifies the drop reason for diagnostics and never panics on short input.
/// The IPv6 extension-header walk is bounded by the same
/// [`MAX_IPV6_EXT_HEADERS`] limit as [`parse_ipv6`].
///
/// [`parse_ip`]: crate::packet::parse_ip
pub fn is_fragment(packet: &[u8]) -> bool {
    match packet.first().map(|first| first >> 4) {
        Some(4) => {
            if packet.len() < IPV4_MIN_HEADER_LEN {
                return false;
            }
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            (flags_frag & 0x3fff) != 0
        }
        Some(6) => {
            if packet.len() < IPV6_HEADER_LEN {
                return false;
            }
            let mut next = packet[6];
            let mut offset = IPV6_HEADER_LEN;
            for _ in 0..=MAX_IPV6_EXT_HEADERS {
                match next {
                    IPV6_NEXT_FRAGMENT => return true,
                    IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS => {
                        let Some(end) = offset.checked_add(2) else {
                            return false;
                        };
                        let Some(header) = packet.get(offset..end) else {
                            return false;
                        };
                        // Byte 0 is the next header, byte 1 the length in 8-byte units.
                        next = header[0];
                        let header_len = (usize::from(header[1]) + 1) * 8;
                        offset = match offset.checked_add(header_len) {
                            Some(next_offset) => next_offset,
                            None => return false,
                        };
                    }
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}

/// Parsed view of one IPv4 fragment, used to quote it in an ICMP error without
/// reassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4FragmentView<'a> {
    /// IPv4 header length in bytes (`20..=60`).
    pub header_len: usize,
    /// Transport protocol of the original datagram.
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    /// IPv4 identification field, shared by every fragment of one datagram.
    pub id: u16,
    /// Fragment offset in bytes (0 for the first fragment).
    pub fragment_offset: usize,
    /// More-fragments flag.
    pub more_fragments: bool,
    /// Complete fragment packet (`..total_len`).
    pub raw: &'a [u8],
}

/// Parses a fragmented IPv4 packet header without reassembly.
///
/// Unlike [`parse_ipv4`] this accepts the MF flag and a non-zero fragment
/// offset; it only validates the header the way an ICMP quote needs it.
pub fn parse_ipv4_fragment(packet: &[u8]) -> Option<Ipv4FragmentView<'_>> {
    if packet.len() < IPV4_MIN_HEADER_LEN || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > packet.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    // Flags in the top 3 bits, fragment offset in the low 13 bits (8-byte units).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    Some(Ipv4FragmentView {
        header_len: ihl,
        protocol: packet[9],
        src_ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst_ip: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        id: u16::from_be_bytes([packet[4], packet[5]]),
        fragment_offset: usize::from(flags_frag & 0x1fff) * 8,
        more_fragments: (flags_frag & 0x2000) != 0,
        raw: &packet[..total_len],
    })
}

/// Parses an IPv4 packet, rejecting truncated, non-IPv4, or fragmented packets.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4PacketView<'_>> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return None;
    }
    if (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > packet.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if (flags_frag & 0x3fff) != 0 {
        return None;
    }

    let protocol = packet[9];
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let raw = &packet[..total_len];
    let payload = &raw[ihl..total_len];

    Some(Ipv4PacketView {
        header_len: ihl,
        protocol,
        src_ip,
        dst_ip,
        raw,
        payload,
    })
}

/// Parses an IPv6 packet, walking standard extension headers (Hop-by-Hop,
/// Routing, Destination Options) and rejecting fragmented or malformed packets.
pub fn parse_ipv6(packet: &[u8]) -> Option<IpPacketView<'_>> {
    if packet.len() < IPV6_HEADER_LEN {
        return None;
    }
    if (packet[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN.checked_add(payload_len)?;
    if total_len > packet.len() {
        return None;
    }
    let src_bytes: [u8; 16] = packet[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
    let raw = &packet[..total_len];

    let (offset, protocol) = walk_ipv6_ext_headers(raw, total_len)?;
    // Fragments are rejected instead of reassembled.
    if protocol == IPV6_NEXT_FRAGMENT {
        return None;
    }

    Some(IpPacketView {
        header_len: offset,
        protocol,
        src_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
        dst_ip: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
        raw,
        payload: &raw[offset..total_len],
    })
}

/// Walks the skippable IPv6 extension headers of `raw` (`total_len` bytes) and
/// returns the offset and next-header value of the first header that is not
/// Hop-by-Hop, Routing, or Destination Options.
///
/// A Fragment header stops the walk, so [`parse_ipv6`] can reject it and
/// [`parse_ipv6_fragment`] can parse it. Returns `None` for a truncated chain or
/// one longer than [`MAX_IPV6_EXT_HEADERS`].
fn walk_ipv6_ext_headers(raw: &[u8], total_len: usize) -> Option<(usize, u8)> {
    let mut next = raw.get(6).copied()?;
    let mut offset = IPV6_HEADER_LEN;
    let mut ext_hops = 0usize;
    while matches!(
        next,
        IPV6_NEXT_HOP_BY_HOP | IPV6_NEXT_ROUTING | IPV6_NEXT_DEST_OPTS
    ) {
        if ext_hops >= MAX_IPV6_EXT_HEADERS {
            return None;
        }
        let prefix_end = offset.checked_add(2)?;
        if prefix_end > total_len {
            return None;
        }
        let header = raw.get(offset..prefix_end)?;
        // Byte 0 is the next header, byte 1 the length in 8-byte units.
        next = header[0];
        let ext_len = usize::from(header[1]).checked_add(1)?.checked_mul(8)?;
        offset = offset.checked_add(ext_len)?;
        if offset > total_len {
            return None;
        }
        ext_hops += 1;
    }
    Some((offset, next))
}

/// Parsed view of one IPv6 fragment, used to quote it in an ICMPv6 error
/// without reassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6FragmentView<'a> {
    /// Byte offset where the fragment header ends: the transport header of a
    /// first fragment starts here.
    pub header_len: usize,
    /// Transport protocol carried by the fragment header.
    pub protocol: u8,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    /// Fragment identification, shared by every fragment of one datagram.
    pub identification: u32,
    /// Fragment offset in bytes (0 for the first fragment).
    pub fragment_offset: usize,
    /// More-fragments flag.
    pub more_fragments: bool,
    /// Complete fragment packet (`..total_len`).
    pub raw: &'a [u8],
}

/// Parses a fragmented IPv6 packet header without reassembly.
///
/// Unlike [`parse_ipv6`] this stops at the Fragment header and accepts a
/// non-zero offset; it only validates what an ICMPv6 quote needs. Returns
/// `None` when the packet is not IPv6, is truncated, or carries no fragment
/// header.
pub fn parse_ipv6_fragment(packet: &[u8]) -> Option<Ipv6FragmentView<'_>> {
    if packet.len() < IPV6_HEADER_LEN || (packet[0] >> 4) != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = IPV6_HEADER_LEN.checked_add(payload_len)?;
    if total_len > packet.len() {
        return None;
    }
    let src_bytes: [u8; 16] = packet[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
    let raw = &packet[..total_len];

    let (fragment_offset, next) = walk_ipv6_ext_headers(raw, total_len)?;
    if next != IPV6_NEXT_FRAGMENT {
        return None;
    }
    let header_len = fragment_offset.checked_add(8)?;
    let header = raw.get(fragment_offset..header_len)?;
    // Byte 0 is the next header, bytes 2..4 hold the offset and flags, and
    // bytes 4..8 the identification (RFC 8200 § 4.5).
    let offset_flags = u16::from_be_bytes([header[2], header[3]]);
    Some(Ipv6FragmentView {
        header_len,
        protocol: header[0],
        src_ip: Ipv6Addr::from(src_bytes),
        dst_ip: Ipv6Addr::from(dst_bytes),
        identification: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
        fragment_offset: usize::from(offset_flags >> 3) * 8,
        more_fragments: (offset_flags & 1) != 0,
        raw,
    })
}

/// Parses a UDP datagram from an IP payload slice.
pub fn parse_udp(payload: &[u8]) -> Option<UdpPacketView<'_>> {
    if payload.len() < UDP_HEADER_LEN {
        return None;
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let udp_len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > payload.len() {
        return None;
    }
    Some(UdpPacketView {
        src_port,
        dst_port,
        payload: &payload[UDP_HEADER_LEN..udp_len],
    })
}

/// Parses a TCP segment from an IP payload slice.
pub fn parse_tcp(payload: &[u8]) -> Option<TcpSegmentView<'_>> {
    if payload.len() < TCP_MIN_HEADER_LEN {
        return None;
    }
    let data_offset = usize::from(payload[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > payload.len() {
        return None;
    }
    Some(TcpSegmentView {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ack: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        flags: payload[13],
        window: u16::from_be_bytes([payload[14], payload[15]]),
        options: &payload[TCP_MIN_HEADER_LEN..data_offset],
        payload: &payload[data_offset..],
    })
}

/// One selective-acknowledgement block from a TCP SACK option (RFC 2018):
/// the half-open byte range `[left_edge, right_edge)` in sequence space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SackBlock {
    pub left_edge: u32,
    pub right_edge: u32,
}

/// Parses MSS, RFC 7323 Window Scale, and RFC 2018 SACK-Permitted from TCP
/// SYN options. The third element is `true` only for a well-formed
/// SACK-Permitted option (kind 4, length 2).
pub fn parse_tcp_syn_options(options: &[u8]) -> (Option<u16>, Option<u8>, bool) {
    let mut mss = None;
    let mut wscale = None;
    let mut sack_permitted = false;
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = usize::from(options[i + 1]);
                if len < 2 || i + len > options.len() {
                    break;
                }
                if kind == 2 && len == 4 {
                    mss = Some(u16::from_be_bytes([options[i + 2], options[i + 3]]));
                } else if kind == 3 && len == 3 {
                    wscale = Some(options[i + 2].min(14));
                } else if kind == 4 && len == 2 {
                    sack_permitted = true;
                }
                i += len;
            }
        }
    }
    (mss, wscale, sack_permitted)
}

/// Parses RFC 2018 SACK blocks (option kind 5) from TCP options.
///
/// Returns at most 4 blocks (the RFC 2018 limit per option) and their count.
/// A SACK option is accepted only with length `2 + 8*n` for `n` in `1..=4`;
/// malformed or truncated options are ignored without panicking, and option
/// walking stops at the same malformed-length boundary as
/// [`parse_tcp_syn_options`]. Empty ranges are returned as-is; the caller
/// clips them to the send window.
pub fn parse_tcp_sack_blocks(options: &[u8]) -> ([SackBlock; 4], usize) {
    let mut blocks = [SackBlock::default(); 4];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = usize::from(options[i + 1]);
                if len < 2 || i + len > options.len() {
                    break;
                }
                if kind == 5 {
                    let body = len.saturating_sub(2);
                    let n = body / 8;
                    if body % 8 == 0 && (1..=4).contains(&n) {
                        for k in 0..n {
                            if count >= 4 {
                                break;
                            }
                            let off = i + 2 + k * 8;
                            let left = u32::from_be_bytes([
                                options[off],
                                options[off + 1],
                                options[off + 2],
                                options[off + 3],
                            ]);
                            let right = u32::from_be_bytes([
                                options[off + 4],
                                options[off + 5],
                                options[off + 6],
                                options[off + 7],
                            ]);
                            blocks[count] = SackBlock {
                                left_edge: left,
                                right_edge: right,
                            };
                            count += 1;
                        }
                    }
                    // Malformed SACK lengths are ignored; walking resumes
                    // after this option because its length was validated.
                }
                i += len;
            }
        }
    }
    (blocks, count)
}

/// Builds a complete IPv4 or IPv6 TCP packet directly from two payload slices
/// (e.g. `VecDeque::as_slices()`), avoiding intermediate payload allocations.
#[allow(clippy::too_many_arguments)]
pub fn build_ip_tcp_packet_slices(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload_a: &[u8],
    payload_b: &[u8],
) -> Option<Vec<u8>> {
    let mut pkt = Vec::new();
    if build_ip_tcp_packet_slices_into(
        &mut pkt, src_ip, src_port, dst_ip, dst_port, seq, ack, flags, window, options, payload_a,
        payload_b,
    ) {
        Some(pkt)
    } else {
        None
    }
}

/// Builds a complete IPv4 or IPv6 TCP packet directly into a caller-supplied
/// buffer `pkt`, reusing its allocation when capacity is already sufficient.
///
/// Returns `true` on success (with `pkt.len() == total_len`), or `false` on
/// invalid arguments (leaving `pkt` cleared).
#[allow(clippy::too_many_arguments)]
pub fn build_ip_tcp_packet_slices_into(
    pkt: &mut Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload_a: &[u8],
    payload_b: &[u8],
) -> bool {
    pkt.clear();
    if options.len() > 40 || !options.len().is_multiple_of(4) {
        return false;
    }
    let tcp_header_len = TCP_MIN_HEADER_LEN + options.len();
    let Some(payload_len) = payload_a.len().checked_add(payload_b.len()) else {
        return false;
    };
    let Some(tcp_len) = tcp_header_len.checked_add(payload_len) else {
        return false;
    };

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let Some(total_len) = IPV4_MIN_HEADER_LEN.checked_add(tcp_len) else {
                return false;
            };
            let Ok(total_len_u16) = u16::try_from(total_len) else {
                return false;
            };
            pkt.reserve(total_len);
            let s4_octets = s4.octets();
            let d4_octets = d4.octets();
            let s4_hi = u64::from(u16::from_be_bytes([s4_octets[0], s4_octets[1]]));
            let s4_lo = u64::from(u16::from_be_bytes([s4_octets[2], s4_octets[3]]));
            let d4_hi = u64::from(u16::from_be_bytes([d4_octets[0], d4_octets[1]]));
            let d4_lo = u64::from(u16::from_be_bytes([d4_octets[2], d4_octets[3]]));
            // Constant IPv4 header words: ver/ihl/dscp (0x4500) + DF (0x4000) +
            // ttl/proto (64<<8 | 6 = 0x4006) = 0xc506.
            let addr_sum = s4_hi + s4_lo + d4_hi + d4_lo;
            let ip_cksum = fold_checksum(0xc506 + u64::from(total_len_u16) + addr_sum);

            let mut hdr = [0u8; IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN];
            hdr[0] = 0x45;
            hdr[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
            hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            hdr[8] = 64;
            hdr[9] = IP_PROTO_TCP;
            hdr[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            hdr[12..16].copy_from_slice(&s4_octets);
            hdr[16..20].copy_from_slice(&d4_octets);
            write_tcp_header(
                &mut hdr[IPV4_MIN_HEADER_LEN..],
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
                tcp_header_len,
            );
            // Accumulate the TCP checksum from the header and the source
            // slices before copying them, instead of re-reading the assembled
            // packet a second time. The 20-byte header and the options
            // (length a multiple of 4) stay word-aligned; only the payload
            // pair needs the odd-boundary join in `sum_bytes_pair`. The
            // header checksum field is still zero here, as the fold needs.
            let tcp_hdr_sum = u64::from(src_port)
                + u64::from(dst_port)
                + u64::from(seq >> 16)
                + u64::from(seq & 0xffff)
                + u64::from(ack >> 16)
                + u64::from(ack & 0xffff)
                + u64::from(u16::from_be_bytes([
                    ((tcp_header_len / 4) as u8) << 4,
                    flags,
                ]))
                + u64::from(window);
            let options_sum = if options.is_empty() {
                0
            } else {
                sum_bytes(options)
            };
            let tcp_sum = addr_sum
                + u64::from(IP_PROTO_TCP)
                + tcp_len as u64
                + tcp_hdr_sum
                + options_sum
                + sum_bytes_pair(payload_a, payload_b);
            let tcp_cksum = fold_checksum(tcp_sum);
            pkt.extend_from_slice(&hdr);
            if !options.is_empty() {
                pkt.extend_from_slice(options);
            }
            if !payload_a.is_empty() {
                pkt.extend_from_slice(payload_a);
            }
            if !payload_b.is_empty() {
                pkt.extend_from_slice(payload_b);
            }
            pkt[IPV4_MIN_HEADER_LEN + 16..IPV4_MIN_HEADER_LEN + 18]
                .copy_from_slice(&tcp_cksum.to_be_bytes());
            true
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let Ok(tcp_len_u16) = u16::try_from(tcp_len) else {
                return false;
            };
            let Some(total_len) = IPV6_HEADER_LEN.checked_add(tcp_len) else {
                return false;
            };
            pkt.reserve(total_len);
            let s6_octets = s6.octets();
            let d6_octets = d6.octets();
            let mut hdr = [0u8; IPV6_HEADER_LEN + TCP_MIN_HEADER_LEN];
            hdr[0] = 0x60; // version 6
            hdr[4..6].copy_from_slice(&tcp_len_u16.to_be_bytes());
            hdr[6] = IP_PROTO_TCP;
            hdr[7] = 64; // hop limit
            hdr[8..24].copy_from_slice(&s6_octets);
            hdr[24..40].copy_from_slice(&d6_octets);

            write_tcp_header(
                &mut hdr[IPV6_HEADER_LEN..],
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
                tcp_header_len,
            );
            let tcp_hdr_sum = u64::from(src_port)
                + u64::from(dst_port)
                + u64::from(seq >> 16)
                + u64::from(seq & 0xffff)
                + u64::from(ack >> 16)
                + u64::from(ack & 0xffff)
                + u64::from(u16::from_be_bytes([
                    ((tcp_header_len / 4) as u8) << 4,
                    flags,
                ]))
                + u64::from(window);
            let options_sum = if options.is_empty() {
                0
            } else {
                sum_bytes(options)
            };
            let tcp_sum = sum_bytes(&s6_octets)
                + sum_bytes(&d6_octets)
                + u64::from(IP_PROTO_TCP)
                + tcp_len as u64
                + tcp_hdr_sum
                + options_sum
                + sum_bytes_pair(payload_a, payload_b);
            let tcp_cksum = fold_checksum(tcp_sum);
            pkt.extend_from_slice(&hdr);
            if !options.is_empty() {
                pkt.extend_from_slice(options);
            }
            if !payload_a.is_empty() {
                pkt.extend_from_slice(payload_a);
            }
            if !payload_b.is_empty() {
                pkt.extend_from_slice(payload_b);
            }
            pkt[IPV6_HEADER_LEN + 16..IPV6_HEADER_LEN + 18]
                .copy_from_slice(&tcp_cksum.to_be_bytes());
            true
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn write_tcp_header(
    tcp: &mut [u8],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    tcp_header_len: usize,
) {
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = ((tcp_header_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&window.to_be_bytes());
}

/// Builds a complete IPv4/UDP packet with valid IPv4 header and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    build_ip_udp_packet(
        IpAddr::V4(src_ip),
        src_port,
        IpAddr::V4(dst_ip),
        dst_port,
        payload,
    )
}

/// Builds a complete IPv4 or IPv6 UDP packet with valid checksums.
pub fn build_ip_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    build_ip_udp_packet_patched(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload,
        PayloadPatch::default(),
    )
}

/// In-place rewrites applied to a DNS payload while its packet is assembled,
/// so a cache hit never clones the shared wire buffer (#168).
#[derive(Clone, Copy, Default)]
pub struct PayloadPatch<'a> {
    /// New 2-byte DNS `tx_id`, written at payload offset 0.
    pub tx_id: Option<u16>,
    /// `(payload offset, original TTL)` for every RR TTL field to age.
    pub ttl_fields: &'a [(u32, u32)],
    /// Whole seconds since the answer was stored, subtracted from each TTL.
    pub elapsed_secs: u32,
    /// Serve-stale replies patch every TTL to 0, not `original - elapsed`:
    /// cache expiry tracks only the minimum answer TTL, so aging alone
    /// would leave longer-lived RRs with a positive TTL past their grace.
    pub zero_ttl: bool,
}

/// Fills the 8-byte UDP header and payload of `udp` (exactly the UDP slice of
/// a packet under construction) and applies `patch` to the payload.
///
/// Shared by the IPv4 and IPv6 arms of [`build_ip_udp_packet_patched`] so the
/// port/length/payload fill and the checksum write exist once. Returns `None`
/// when `patch` does not fit the payload.
fn fill_udp_header(
    udp: &mut [u8],
    src_port: u16,
    dst_port: u16,
    udp_len_u16: u16,
    payload: &[u8],
    patch: PayloadPatch<'_>,
) -> Option<()> {
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[UDP_HEADER_LEN..].copy_from_slice(payload);
    apply_payload_patch(udp, patch)
}

/// Writes a UDP checksum over `udp`, mapping a computed zero to `0xffff` (RFC
/// 768: a zero field means "no checksum").
fn store_udp_checksum(udp: &mut [u8], cksum: u16) {
    let cksum = if cksum == 0 { 0xffff } else { cksum };
    udp[6..8].copy_from_slice(&cksum.to_be_bytes());
}

/// Builds a UDP/IPv4 or UDP/IPv6 packet like [`build_ip_udp_packet`], but
/// applies `patch` to the payload while copying.
///
/// The DNS interceptor uses this to rewrite the 2-byte DNS `tx_id` and the RR
/// TTLs of a cached reply without cloning the shared wire buffer (#168).
pub fn build_ip_udp_packet_patched(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
    patch: PayloadPatch<'_>,
) -> Option<Vec<u8>> {
    let mut pkt = Vec::new();
    build_ip_udp_packet_patched_into(&mut pkt, src_ip, src_port, dst_ip, dst_port, payload, patch)?;
    Some(pkt)
}

/// Builds a patched UDP/IPv4 or UDP/IPv6 packet into `pkt`, reusing its
/// allocation instead of allocating a fresh packet per DNS reply.
pub fn build_ip_udp_packet_patched_into(
    pkt: &mut Vec<u8>,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
    patch: PayloadPatch<'_>,
) -> Option<()> {
    let udp_len = UDP_HEADER_LEN.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let total_len = IPV4_MIN_HEADER_LEN.checked_add(udp_len)?;
            let total_len_u16 = u16::try_from(total_len).ok()?;
            pkt.clear();
            pkt.resize(total_len, 0);
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
            pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = IP_PROTO_UDP;
            pkt[12..16].copy_from_slice(&s4.octets());
            pkt[16..20].copy_from_slice(&d4.octets());
            let ip_cksum = internet_checksum(&pkt[..IPV4_MIN_HEADER_LEN]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            let udp = &mut pkt[IPV4_MIN_HEADER_LEN..];
            fill_udp_header(udp, src_port, dst_port, udp_len_u16, payload, patch)?;

            let cksum = l4_ipv4_checksum(s4, d4, IP_PROTO_UDP, udp);
            store_udp_checksum(udp, cksum);
            Some(())
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let total_len = IPV6_HEADER_LEN.checked_add(udp_len)?;
            pkt.clear();
            pkt.resize(total_len, 0);
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
            pkt[6] = IP_PROTO_UDP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());

            let udp = &mut pkt[IPV6_HEADER_LEN..];
            fill_udp_header(udp, src_port, dst_port, udp_len_u16, payload, patch)?;

            let cksum = l4_ipv6_checksum(s6, d6, IP_PROTO_UDP, udp);
            store_udp_checksum(udp, cksum);
            Some(())
        }
        _ => None,
    }
}

/// Builds a TCP `RST` (or `RST|ACK`) reply for a rejected incoming IPv4 or IPv6
/// TCP segment (RFC 793 §3.4). Returns `None` if the incoming segment already
/// has `RST` set or is not a valid TCP packet.
pub fn build_tcp_rst_for_packet(original: &IpPacketView<'_>) -> Option<Vec<u8>> {
    if original.protocol != IP_PROTO_TCP {
        return None;
    }
    let seg = parse_tcp(original.payload)?;
    if (seg.flags & TCP_RST) != 0 {
        return None;
    }
    let (seq, ack, flags) = if (seg.flags & TCP_ACK) != 0 {
        (seg.ack, 0, TCP_RST)
    } else {
        let mut seg_len = seg.payload.len() as u32;
        if (seg.flags & TCP_SYN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        if (seg.flags & TCP_FIN) != 0 {
            seg_len = seg_len.wrapping_add(1);
        }
        (0, seg.seq.wrapping_add(seg_len), TCP_RST | TCP_ACK)
    };
    build_ip_tcp_packet_slices(
        original.dst_ip,
        seg.dst_port,
        original.src_ip,
        seg.src_port,
        seq,
        ack,
        flags,
        0,
        &[],
        &[],
        &[],
    )
}

/// Builds an ICMPv4 (Type 3, Code 3) or ICMPv6 (Type 1, Code 4) Port
/// Unreachable reply for `original`.
pub fn build_icmp_port_unreachable(original: &IpPacketView<'_>) -> Option<Vec<u8>> {
    match (original.src_ip, original.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let quote_len = original
                .raw
                .len()
                .min(original.header_len.saturating_add(8));
            build_icmpv4_error(dst4, src4, 3, None, &original.raw[..quote_len])
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let quote_len = original.raw.len().min(ICMPV6_QUOTE_MAX);
            let quote = &original.raw[..quote_len];
            let icmp_len = 8 + quote.len();
            let icmp_len_u16 = u16::try_from(icmp_len).ok()?;
            let total_len = IPV6_HEADER_LEN + icmp_len;

            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&icmp_len_u16.to_be_bytes());
            pkt[6] = IP_PROTO_ICMPV6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&dst6.octets());
            pkt[24..40].copy_from_slice(&src6.octets());

            let icmp = &mut pkt[IPV6_HEADER_LEN..];
            icmp[0] = 1; // Destination Unreachable
            icmp[1] = 4; // Port Unreachable
            icmp[8..].copy_from_slice(quote);
            let icmp_cksum = l4_ipv6_checksum(dst6, src6, IP_PROTO_ICMPV6, icmp);
            icmp[2..4].copy_from_slice(&icmp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Builds an ICMPv4 Destination Unreachable reply addressed to `reply_dst` and
/// sourced from `reply_src`, with `code` and the original datagram `quote`.
///
/// Code 4 (Fragmentation Needed, RFC 1191) carries the path MTU in the low 16
/// bits of the otherwise unused field; every other code leaves it zero.
fn build_icmpv4_error(
    reply_src: Ipv4Addr,
    reply_dst: Ipv4Addr,
    code: u8,
    next_hop_mtu: Option<u16>,
    quote: &[u8],
) -> Option<Vec<u8>> {
    let icmp_len = 8usize.checked_add(quote.len())?;
    let total_len = IPV4_MIN_HEADER_LEN.checked_add(icmp_len)?;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_ICMP;
    pkt[12..16].copy_from_slice(&reply_src.octets());
    pkt[16..20].copy_from_slice(&reply_dst.octets());
    let ip_cksum = internet_checksum(&pkt[..IPV4_MIN_HEADER_LEN]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    let icmp = &mut pkt[IPV4_MIN_HEADER_LEN..];
    icmp[0] = 3; // Destination Unreachable
    icmp[1] = code;
    if let Some(mtu) = next_hop_mtu {
        icmp[6..8].copy_from_slice(&mtu.to_be_bytes());
    }
    icmp[8..].copy_from_slice(quote);
    let icmp_cksum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(pkt)
}

/// Builds an ICMPv4 Type 3 Code 4 (Fragmentation Needed) reply for a first UDP
/// fragment, quoting the original IP header and its first 8 payload bytes.
///
/// Returns `None` for non-first fragments (the transport header is missing),
/// for non-UDP datagrams, and when the fragment holds fewer than the 8 quoted
/// payload bytes. TCP needs no reply because its MSS is clamped on the tunnel,
/// and a UDP-only rule means an ICMP error can never trigger another ICMP.
pub fn build_icmp_frag_needed(frag: &Ipv4FragmentView<'_>, next_hop_mtu: u16) -> Option<Vec<u8>> {
    if frag.protocol != IP_PROTO_UDP || frag.fragment_offset != 0 || !frag.more_fragments {
        return None;
    }
    let quote_len = frag.header_len.checked_add(8)?;
    let quote = frag.raw.get(..quote_len)?;
    build_icmpv4_error(frag.dst_ip, frag.src_ip, 4, Some(next_hop_mtu), quote)
}

/// Builds an ICMPv6 Type 2 Code 0 (Packet Too Big) reply for a first IPv6
/// fragment, sourced from `reply_src` and quoting the fragment.
///
/// The quote is the whole fragment up to [`ICMPV6_QUOTE_MAX`] bytes, which
/// always covers the IPv6 header and the 8-byte fragment header, so the whole
/// reply stays within the IPv6 minimum MTU.
///
/// Returns `None` for a later fragment, an atomic or unfragmented packet, and a
/// fragmented ICMPv6 error: an ICMPv6 error must never answer another one
/// (RFC 4443 § 2.4).
pub fn build_icmpv6_packet_too_big(
    frag: &Ipv6FragmentView<'_>,
    next_hop_mtu: u16,
    reply_src: Ipv6Addr,
) -> Option<Vec<u8>> {
    if frag.fragment_offset != 0 || !frag.more_fragments {
        return None;
    }
    if frag.protocol == IP_PROTO_ICMPV6 {
        // Errors are types below 128 (RFC 4443 § 2); a missing type byte cannot
        // be verified as a query, so it stays silent too.
        match frag.raw.get(frag.header_len) {
            Some(type_byte) if *type_byte >= 128 => {}
            _ => return None,
        }
    }
    let quote = frag.raw.get(..frag.raw.len().min(ICMPV6_QUOTE_MAX))?;
    let icmp_len = 8usize.checked_add(quote.len())?;
    let icmp_len_u16 = u16::try_from(icmp_len).ok()?;

    let mut pkt = vec![0u8; IPV6_HEADER_LEN.checked_add(icmp_len)?];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&icmp_len_u16.to_be_bytes());
    pkt[6] = IP_PROTO_ICMPV6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&reply_src.octets());
    pkt[24..40].copy_from_slice(&frag.src_ip.octets());

    let icmp = &mut pkt[IPV6_HEADER_LEN..];
    icmp[0] = 2; // Packet Too Big, Code 0
    icmp[4..8].copy_from_slice(&u32::from(next_hop_mtu).to_be_bytes());
    icmp[8..].copy_from_slice(quote);
    let icmp_cksum = l4_ipv6_checksum(reply_src, frag.src_ip, IP_PROTO_ICMPV6, icmp);
    icmp[2..4].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(pkt)
}

/// Builds the unfragmented IPv4 packet for a completed reassembly.
///
/// `first_header` is the header of the offset-0 fragment and `payload_len` the
/// payload length implied by the last fragment. The fragment flags are cleared,
/// the total length and header checksum are rewritten, and the payload stays
/// zeroed for the caller to fill. Returns `None` for an invalid header or a
/// total length that does not fit in an IPv4 packet.
pub fn build_reassembled_ipv4(first_header: &[u8], payload_len: usize) -> Option<Vec<u8>> {
    if first_header.len() < IPV4_MIN_HEADER_LEN || (first_header[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(first_header[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > first_header.len() {
        return None;
    }
    let total_len = ihl.checked_add(payload_len)?;
    let total_len_u16 = u16::try_from(total_len).ok()?;

    let mut pkt = vec![0u8; total_len];
    pkt[..ihl].copy_from_slice(&first_header[..ihl]);
    pkt[2..4].copy_from_slice(&total_len_u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0u16.to_be_bytes());
    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_cksum = internet_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    Some(pkt)
}

/// Frames a first fragment as the small self-contained fragment packet that
/// [`build_icmp_frag_needed`] quotes: its IPv4 header plus the first 8 payload
/// bytes, with a matching total length and header checksum.
///
/// The result keeps the `MF` flag and offset 0, so it is still a first fragment
/// for the ICMP builder. Returns `None` when the header is invalid or the
/// payload prefix is shorter than the 8 bytes an ICMP quote needs.
pub fn ipv4_fragment_quote(header: &[u8], payload_prefix: &[u8]) -> Option<Vec<u8>> {
    if header.len() < IPV4_MIN_HEADER_LEN || (header[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(header[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > header.len() || payload_prefix.len() < 8 {
        return None;
    }
    let quote_len = ihl.checked_add(8)?;
    let quote_len_u16 = u16::try_from(quote_len).ok()?;
    let mut quote = vec![0u8; quote_len];
    quote[..ihl].copy_from_slice(&header[..ihl]);
    quote[2..4].copy_from_slice(&quote_len_u16.to_be_bytes());
    quote[10..12].copy_from_slice(&[0, 0]);
    let ip_cksum = internet_checksum(&quote[..ihl]);
    quote[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    quote[ihl..].copy_from_slice(&payload_prefix[..8]);
    Some(quote)
}

/// Sums `data` as big-endian 16-bit words for the internet checksum.
///
/// The result equals the plain word sum modulo 65535, which is what the checksum
/// fold consumes. Exploits RFC 1071 endian independence: accumulates native
/// 32-bit words in 8-way unrolled `u64` lanes (no per-word byte swap, so LLVM
/// auto-vectorizes the loop with SIMD `paddq`) and performs a single 16-bit
/// byte swap after folding on little-endian hosts.
///
/// Public because the `packet_checksum` benchmark compares it with a scalar
/// reference for the same bytes; hidden so it stays out of the public docs.
#[doc(hidden)]
pub fn sum_bytes(data: &[u8]) -> u64 {
    let (blocks, tail) = data.as_chunks::<32>();
    let mut s0 = 0u64;
    let mut s1 = 0u64;
    let mut s2 = 0u64;
    let mut s3 = 0u64;
    let mut s4 = 0u64;
    let mut s5 = 0u64;
    let mut s6 = 0u64;
    let mut s7 = 0u64;
    for b in blocks {
        s0 += u64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
        s1 += u64::from(u32::from_ne_bytes([b[4], b[5], b[6], b[7]]));
        s2 += u64::from(u32::from_ne_bytes([b[8], b[9], b[10], b[11]]));
        s3 += u64::from(u32::from_ne_bytes([b[12], b[13], b[14], b[15]]));
        s4 += u64::from(u32::from_ne_bytes([b[16], b[17], b[18], b[19]]));
        s5 += u64::from(u32::from_ne_bytes([b[20], b[21], b[22], b[23]]));
        s6 += u64::from(u32::from_ne_bytes([b[24], b[25], b[26], b[27]]));
        s7 += u64::from(u32::from_ne_bytes([b[28], b[29], b[30], b[31]]));
    }
    let mut sum = (s0 + s1) + (s2 + s3) + (s4 + s5) + (s6 + s7);
    let (words, rem) = tail.as_chunks::<4>();
    for w in words {
        sum += u64::from(u32::from_ne_bytes(*w));
    }
    let (pairs, last) = rem.as_chunks::<2>();
    for pair in pairs {
        sum += u64::from(u16::from_ne_bytes(*pair));
    }
    if let Some(&odd_byte) = last.first() {
        #[cfg(target_endian = "little")]
        {
            sum += u64::from(odd_byte);
        }
        #[cfg(target_endian = "big")]
        {
            sum += u64::from(odd_byte) << 8;
        }
    }
    #[cfg(target_endian = "little")]
    {
        // Fold to 16 bits in native little-endian, then swap once to big-endian.
        // Three 16-bit folds handle carries even when the 32-bit fold overflows 32 bits.
        sum = (sum & 0xffff_ffff) + (sum >> 32);
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        u64::from((sum as u16).swap_bytes())
    }
    #[cfg(target_endian = "big")]
    {
        sum
    }
}

/// Sums two consecutive slices as one byte stream, so callers can checksum
/// payload slices before copying them into the packet being built.
///
/// The result is equivalent to `sum_bytes` over the concatenation under the
/// modulo-65535 equivalence the checksum fold consumes. An even-length
/// first slice keeps word alignment and sums independently; an odd-length
/// first slice ends mid-word, so its last byte is the high byte of the word
/// completed by the second slice's first byte, and the rest of the second
/// slice continues word-aligned.
fn sum_bytes_pair(a: &[u8], b: &[u8]) -> u64 {
    if a.len().is_multiple_of(2) || b.is_empty() {
        return sum_bytes(a) + sum_bytes(b);
    }
    let last = a[a.len() - 1];
    sum_bytes(&a[..a.len() - 1]) + (u64::from(last) << 8 | u64::from(b[0])) + sum_bytes(&b[1..])
}

#[inline]
fn fold_checksum(mut sum: u64) -> u16 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum(sum_bytes(data))
}

/// Applies `patch` inside a UDP segment, returning `None` when a check fails.
/// The caller runs this before the L4 checksum, so both rewrites are covered.
fn apply_payload_patch(udp: &mut [u8], patch: PayloadPatch<'_>) -> Option<()> {
    if let Some(tx_id) = patch.tx_id {
        let start = UDP_HEADER_LEN;
        let slot = udp.get_mut(start..start.checked_add(2)?)?;
        slot.copy_from_slice(&tx_id.to_be_bytes());
    }
    for &(offset, original) in patch.ttl_fields {
        let start = UDP_HEADER_LEN.checked_add(usize::try_from(offset).ok()?)?;
        let slot = udp.get_mut(start..start.checked_add(4)?)?;
        let remaining = if patch.zero_ttl {
            0
        } else {
            original.saturating_sub(patch.elapsed_secs)
        };
        slot.copy_from_slice(&remaining.to_be_bytes());
    }
    Some(())
}

fn l4_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = sum_bytes(&src.octets()) + sum_bytes(&dst.octets());
    sum += u64::from(proto);
    sum += segment.len() as u64;
    sum += sum_bytes(segment);
    fold_checksum(sum)
}

fn l4_ipv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = sum_bytes(&src.octets()) + sum_bytes(&dst.octets());
    sum += segment.len() as u64;
    sum += u64::from(proto);
    sum += sum_bytes(segment);
    fold_checksum(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patched_into_reuses_buffer_and_matches_fresh_builder() {
        let src4 = Ipv4Addr::new(172, 19, 0, 1);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);
        let src6: Ipv6Addr = "fd00:1::1".parse().expect("v6 src");
        let dst6: Ipv6Addr = "fd00:2::2".parse().expect("v6 dst");
        let payload: Vec<u8> = (0u8..32).collect();
        let ttl_fields = [(4u32, 120u32)];
        let patch = PayloadPatch {
            tx_id: Some(0x1234),
            ttl_fields: &ttl_fields,
            elapsed_secs: 5,
            zero_ttl: false,
        };

        let fresh4 = build_ip_udp_packet_patched(
            IpAddr::V4(src4),
            5353,
            IpAddr::V4(dst4),
            53,
            &payload,
            patch,
        )
        .expect("fresh v4");
        let fresh6 = build_ip_udp_packet_patched(
            IpAddr::V6(src6),
            5353,
            IpAddr::V6(dst6),
            53,
            &payload,
            patch,
        )
        .expect("fresh v6");

        // Pre-fill a larger buffer to prove stale bytes are cleared.
        let mut reused = vec![0xAA; 2048];
        let original_capacity = reused.capacity();
        build_ip_udp_packet_patched_into(
            &mut reused,
            IpAddr::V4(src4),
            5353,
            IpAddr::V4(dst4),
            53,
            &payload,
            patch,
        )
        .expect("into v4");
        assert_eq!(reused, fresh4);
        assert_eq!(reused.capacity(), original_capacity);

        build_ip_udp_packet_patched_into(
            &mut reused,
            IpAddr::V6(src6),
            5353,
            IpAddr::V6(dst6),
            53,
            &payload,
            patch,
        )
        .expect("into v6");
        assert_eq!(reused, fresh6);
        assert_eq!(reused.capacity(), original_capacity);

        assert!(
            build_ip_udp_packet_patched_into(
                &mut reused,
                IpAddr::V4(src4),
                5353,
                IpAddr::V6(dst6),
                53,
                &payload,
                patch,
            )
            .is_none()
        );
    }

    #[test]
    fn udp_packet_round_trips_ipv4_and_ipv6() {
        let src4 = Ipv4Addr::new(172, 19, 0, 1);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);
        let pkt4 = build_ipv4_udp_packet(src4, 50000, dst4, 53, b"dns-v4").expect("build v4");
        assert_eq!(internet_checksum(&pkt4[..20]), 0);
        let ip4 = parse_ip(&pkt4).expect("parse v4");
        assert_eq!(ip4.src_ip, IpAddr::V4(src4));
        assert_eq!(ip4.dst_ip, IpAddr::V4(dst4));
        assert_eq!(parse_udp(ip4.payload).expect("udp4").payload, b"dns-v4");

        let src6: Ipv6Addr = "fd00:1::1".parse().expect("v6");
        let dst6: Ipv6Addr = "fd00:2::2".parse().expect("v6");
        let pkt6 = build_ip_udp_packet(IpAddr::V6(src6), 50001, IpAddr::V6(dst6), 53, b"dns-v6")
            .expect("build v6");
        let ip6 = parse_ip(&pkt6).expect("parse v6");
        assert_eq!(ip6.src_ip, IpAddr::V6(src6));
        assert_eq!(ip6.dst_ip, IpAddr::V6(dst6));
        assert_eq!(parse_udp(ip6.payload).expect("udp6").payload, b"dns-v6");
    }

    #[test]
    fn tcp_checksum_is_valid_for_odd_payload_splits() {
        // The checksum accumulates over the source slices before copying;
        // an odd-length first slice joins mid-word into the second, which
        // is where a naive per-slice sum would corrupt the result.
        let src4 = Ipv4Addr::new(172, 19, 0, 1);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);
        for (a, b) in [
            (b"abc" as &[u8], b"defgh" as &[u8]),
            (b"abc", b""),
            (b"abcd", b"xyz"),
        ] {
            let pkt = build_ip_tcp_packet_slices(
                IpAddr::V4(src4),
                50000,
                IpAddr::V4(dst4),
                443,
                7,
                9,
                TCP_ACK | TCP_PSH,
                65535,
                &[],
                a,
                b,
            )
            .expect("build v4");
            assert_eq!(internet_checksum(&pkt[..20]), 0, "v4 header {a:?}/{b:?}");
            assert_eq!(
                l4_ipv4_checksum(src4, dst4, IP_PROTO_TCP, &pkt[20..]),
                0,
                "v4 tcp {a:?}/{b:?}"
            );
        }

        let src6: Ipv6Addr = "fd00:1::1".parse().expect("v6 src");
        let dst6: Ipv6Addr = "fd00:2::2".parse().expect("v6 dst");
        let pkt = build_ip_tcp_packet_slices(
            IpAddr::V6(src6),
            50000,
            IpAddr::V6(dst6),
            443,
            7,
            9,
            TCP_ACK | TCP_PSH,
            65535,
            &[],
            b"abc",
            b"defgh",
        )
        .expect("build v6");
        assert_eq!(
            l4_ipv6_checksum(src6, dst6, IP_PROTO_TCP, &pkt[40..]),
            0,
            "v6 tcp odd split"
        );
    }

    #[test]
    fn icmp_port_unreachable_quotes_ipv4_and_ipv6() {
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 19, 0, 1),
            40000,
            Ipv4Addr::new(142, 250, 1, 1),
            443,
            b"quic",
        )
        .expect("build udp");
        let ip = parse_ip(&pkt).expect("parse ip");
        let icmp_pkt = build_icmp_port_unreachable(&ip).expect("build icmp");
        assert_eq!(internet_checksum(&icmp_pkt[..20]), 0);
        assert_eq!(internet_checksum(&icmp_pkt[20..]), 0);
        let reply_ip = parse_ip(&icmp_pkt).expect("parse reply");
        assert_eq!(reply_ip.protocol, IP_PROTO_ICMP);
        assert_eq!(reply_ip.payload[0], 3);
        assert_eq!(reply_ip.payload[1], 3);
    }

    /// Splits an IPv4 packet into `mtu`-sized fragments the way a sending
    /// kernel would, so the engine sees exactly what the kernel emits.
    fn fragment_ipv4(pkt: &[u8], mtu: usize) -> Vec<Vec<u8>> {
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
            let total = (ihl + end - offset) as u16;
            frag[2..4].copy_from_slice(&total.to_be_bytes());
            let flags_frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
            frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            frag[10..12].copy_from_slice(&[0, 0]);
            let ip_cksum = internet_checksum(&frag[..ihl]);
            frag[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            frag.extend_from_slice(&body[offset..end]);
            fragments.push(frag);
            offset = end;
        }
        fragments
    }

    #[test]
    fn oversized_udp_yields_one_frag_needed_and_1472_yields_none() {
        let src = Ipv4Addr::new(172, 19, 0, 1);
        let dst = Ipv4Addr::new(142, 250, 1, 1);

        // 1472 payload bytes fill a 1500-byte packet exactly: no fragment, so
        // the engine forwards it and must not answer with an ICMP error.
        let fits = build_ipv4_udp_packet(src, 40_000, dst, 443, &[0x11; 1472]).expect("fits");
        assert_eq!(fits.len(), 1500);
        assert!(!is_fragment(&fits));
        let unfragmented = parse_ipv4_fragment(&fits).expect("view");
        assert!(build_icmp_frag_needed(&unfragmented, 1500).is_none());

        // One more payload byte is fragmented at the TUN MTU and currently lost.
        let oversized = build_ipv4_udp_packet(src, 40_000, dst, 443, &[0x22; 1473]).expect("big");
        assert_eq!(oversized.len(), 1501);
        let fragments = fragment_ipv4(&oversized, 1500);
        assert_eq!(fragments.len(), 2);
        assert!(parse_ip(&fragments[0]).is_none(), "fragments stay rejected");

        let first = parse_ipv4_fragment(&fragments[0]).expect("first fragment");
        assert_eq!(first.fragment_offset, 0);
        assert!(first.more_fragments);
        let icmp = build_icmp_frag_needed(&first, 1400).expect("frag needed");
        assert_eq!(internet_checksum(&icmp[..20]), 0);
        assert_eq!(internet_checksum(&icmp[20..]), 0);

        let reply = parse_ip(&icmp).expect("parse icmp");
        assert_eq!(reply.src_ip, IpAddr::V4(dst));
        assert_eq!(reply.dst_ip, IpAddr::V4(src));
        assert_eq!(reply.protocol, IP_PROTO_ICMP);
        let body = reply.payload;
        assert_eq!(body[0], 3);
        assert_eq!(body[1], 4);
        assert_eq!(u16::from_be_bytes([body[6], body[7]]), 1400);
        // Quote: the original IP header plus the first 8 payload bytes.
        assert_eq!(&body[8..28], &fragments[0][..20]);
        assert_eq!(&body[28..36], &fragments[0][20..28]);

        // The trailing fragment carries no transport header, so it must not
        // produce a second reply.
        let second = parse_ipv4_fragment(&fragments[1]).expect("second fragment");
        assert!(build_icmp_frag_needed(&second, 1400).is_none());
    }

    #[test]
    fn fragmented_icmp_error_never_gets_a_frag_needed_reply() {
        let src = Ipv4Addr::new(172, 19, 0, 1);
        let dst = Ipv4Addr::new(142, 250, 1, 1);
        let mut pkt = vec![0u8; 1500];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1500u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
        pkt[8] = 64;
        pkt[9] = IP_PROTO_ICMP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20] = 3; // an ICMP Destination Unreachable error
        pkt[21] = 4;

        assert!(is_fragment(&pkt));
        let frag = parse_ipv4_fragment(&pkt).expect("fragment");
        assert!(build_icmp_frag_needed(&frag, 1500).is_none());
    }

    /// Builds one IPv6 fragment: a fragment header plus `payload`, behind the
    /// 40-byte IPv6 header.
    fn ipv6_fragment(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        fragment_offset_bytes: usize,
        more_fragments: bool,
        next_header: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![0u8; 8];
        body[0] = next_header;
        let offset_flags = (((fragment_offset_bytes / 8) as u16) << 3) | u16::from(more_fragments);
        body[2..4].copy_from_slice(&offset_flags.to_be_bytes());
        body[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        body.extend_from_slice(payload);
        build_ipv6_with_headers(src, dst, IPV6_NEXT_FRAGMENT, &body)
    }

    const V6_SRC: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xbe, 0xa, 0, 0, 0, 0, 2);
    const V6_DST: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    const V6_TUN: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xbe, 0xa, 0, 0, 0, 0, 1);

    #[test]
    fn packet_too_big_carries_the_mtu_and_swaps_the_addresses() {
        let payload = vec![0x5a; 1472];
        let frag_pkt = ipv6_fragment(V6_SRC, V6_DST, 0, true, IP_PROTO_UDP, &payload);
        assert!(is_fragment(&frag_pkt));
        assert!(parse_ip(&frag_pkt).is_none(), "fragments stay rejected");

        let frag = parse_ipv6_fragment(&frag_pkt).expect("first fragment");
        assert_eq!(frag.fragment_offset, 0);
        assert!(frag.more_fragments);
        assert_eq!(frag.protocol, IP_PROTO_UDP);
        assert_eq!(frag.identification, 0x1122_3344);
        assert_eq!(frag.header_len, IPV6_HEADER_LEN + 8);

        let reply = build_icmpv6_packet_too_big(&frag, 1400, V6_TUN).expect("packet too big");
        // The IPv6 minimum MTU caps the quote, so the reply is exactly 1280.
        assert_eq!(reply.len(), IPV6_HEADER_LEN + 8 + ICMPV6_QUOTE_MAX);
        assert_eq!(reply.len(), 1280);
        assert_eq!(reply[0], 0x60);
        assert_eq!(
            usize::from(u16::from_be_bytes([reply[4], reply[5]])),
            reply.len() - IPV6_HEADER_LEN
        );
        assert_eq!(reply[6], IP_PROTO_ICMPV6);
        assert_eq!(reply[7], 64);
        assert_eq!(&reply[8..24], &V6_TUN.octets());
        assert_eq!(&reply[24..40], &V6_SRC.octets());

        let icmp = &reply[IPV6_HEADER_LEN..];
        assert_eq!((icmp[0], icmp[1]), (2, 0), "Type 2 Code 0");
        assert_eq!(
            u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]),
            1400,
            "MTU field carries the TUN MTU"
        );
        assert_eq!(
            l4_ipv6_checksum(V6_TUN, V6_SRC, IP_PROTO_ICMPV6, icmp),
            0,
            "valid ICMPv6 checksum"
        );
        // Quote: the IPv6 header, the fragment header, and the payload prefix.
        assert_eq!(&icmp[8..], &frag_pkt[..ICMPV6_QUOTE_MAX]);
    }

    #[test]
    fn packet_too_big_stays_silent_for_later_atomic_and_whole_packets() {
        // A later fragment holds no transport header.
        let later = ipv6_fragment(V6_SRC, V6_DST, 1408, false, IP_PROTO_UDP, &[0u8; 8]);
        let later = parse_ipv6_fragment(&later).expect("later fragment");
        assert_eq!(later.fragment_offset, 1408);
        assert!(!later.more_fragments);
        assert!(build_icmpv6_packet_too_big(&later, 1400, V6_TUN).is_none());

        // An atomic fragment (offset 0, MF clear) is not a fragmented datagram.
        let atomic = ipv6_fragment(V6_SRC, V6_DST, 0, false, IP_PROTO_UDP, &[0u8; 8]);
        let atomic = parse_ipv6_fragment(&atomic).expect("atomic fragment");
        assert!(build_icmpv6_packet_too_big(&atomic, 1400, V6_TUN).is_none());

        // An unfragmented packet carries no fragment header at all.
        let plain = build_ip_udp_packet(IpAddr::V6(V6_SRC), 40_000, IpAddr::V6(V6_DST), 443, b"x")
            .expect("plain v6 udp");
        assert!(parse_ipv6_fragment(&plain).is_none());
    }

    #[test]
    fn a_fragmented_icmpv6_error_never_gets_a_packet_too_big() {
        // Type 1 (Destination Unreachable) is an error.
        let error = ipv6_fragment(
            V6_SRC,
            V6_DST,
            0,
            true,
            IP_PROTO_ICMPV6,
            &[1, 4, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let error = parse_ipv6_fragment(&error).expect("icmpv6 error fragment");
        assert!(build_icmpv6_packet_too_big(&error, 1400, V6_TUN).is_none());

        // Type 128 (Echo Request) is a query, so it may be answered.
        let echo = ipv6_fragment(
            V6_SRC,
            V6_DST,
            0,
            true,
            IP_PROTO_ICMPV6,
            &[128, 0, 0, 0, 0, 1, 0, 1],
        );
        let echo = parse_ipv6_fragment(&echo).expect("icmpv6 echo fragment");
        assert!(build_icmpv6_packet_too_big(&echo, 1400, V6_TUN).is_some());
    }

    #[test]
    fn ipv6_fragment_header_is_found_behind_an_extension_header() {
        let mut body = vec![IPV6_NEXT_FRAGMENT, 0, 0, 0, 0, 0, 0, 0];
        body.extend_from_slice(&[IP_PROTO_UDP, 0, 0, 1, 0, 0, 0, 9]); // offset 0, MF
        body.extend_from_slice(&[0u8; 8]);
        let pkt = build_ipv6_with_headers(V6_SRC, V6_DST, IPV6_NEXT_DEST_OPTS, &body);
        assert!(parse_ipv6(&pkt).is_none(), "parse_ipv6 still rejects it");

        let frag = parse_ipv6_fragment(&pkt).expect("fragment behind a dest-opts header");
        assert_eq!(frag.header_len, IPV6_HEADER_LEN + 8 + 8);
        assert_eq!(frag.fragment_offset, 0);
        assert!(frag.more_fragments);
        assert_eq!(frag.identification, 9);
        assert_eq!(frag.src_ip, V6_SRC);
        assert_eq!(frag.dst_ip, V6_DST);
    }

    #[test]
    fn tcp_rst_for_ipv6_syn_sets_rst_ack_and_ignores_rst() {
        let src6 = IpAddr::V6("fd00:be:a::1".parse().expect("v6"));
        let dst6 = IpAddr::V6("2001:4860:4860::8888".parse().expect("v6"));
        let syn = build_ip_tcp_packet_slices(
            src6,
            51234,
            dst6,
            443,
            1000,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let rst = build_tcp_rst_for_packet(&parse_ip(&syn).expect("ip")).expect("rst");
        let rst_ip = parse_ip(&rst).expect("rst ip");
        assert_eq!(rst_ip.src_ip, dst6);
        assert_eq!(rst_ip.dst_ip, src6);
        let seg = parse_tcp(rst_ip.payload).expect("rst tcp");
        assert_eq!(seg.src_port, 443);
        assert_eq!(seg.dst_port, 51234);
        assert_eq!(seg.flags, TCP_RST | TCP_ACK);
        assert_eq!(seg.ack, 1001);
        // Never reply to an incoming RST.
        assert!(build_tcp_rst_for_packet(&rst_ip).is_none());
    }

    fn sack_option(blocks: &[(u32, u32)]) -> Vec<u8> {
        let mut opt = vec![5u8, (2 + 8 * blocks.len()) as u8];
        for &(left, right) in blocks {
            opt.extend_from_slice(&left.to_be_bytes());
            opt.extend_from_slice(&right.to_be_bytes());
        }
        opt
    }

    #[test]
    fn syn_options_report_sack_permitted_only_for_well_formed_kind_4() {
        // MSS + NOP + Window Scale + SACK-Permitted.
        let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6, 4, 2, 1, 1];
        let (mss, wscale, sack) = parse_tcp_syn_options(&opts);
        assert_eq!(mss, Some(1460));
        assert_eq!(wscale, Some(6));
        assert!(sack);

        // No SACK-Permitted: not negotiated.
        let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6];
        let (_, _, sack) = parse_tcp_syn_options(&opts);
        assert!(!sack);

        // Malformed kind 4 (length other than 2) does not negotiate either.
        for opts in [&[4, 3, 9, 0][..], &[4, 1][..], &[4][..], &[][..]] {
            let (_, _, sack) = parse_tcp_syn_options(opts);
            assert!(!sack, "options {opts:?}");
        }
    }

    #[test]
    fn sack_blocks_parse_one_to_four_and_ignore_malformed_options() {
        for n in 1..=4usize {
            let blocks_in: Vec<(u32, u32)> = (0..n)
                .map(|k| (1000 + 100 * k as u32, 1100 + 100 * k as u32))
                .collect();
            let mut opts = vec![1u8]; // leading NOP
            opts.extend_from_slice(&sack_option(&blocks_in));
            opts.extend_from_slice(&[0, 0]);
            let (blocks, count) = parse_tcp_sack_blocks(&opts);
            assert_eq!(count, n);
            for (got, want) in blocks.iter().take(count).zip(&blocks_in) {
                assert_eq!((got.left_edge, got.right_edge), *want);
            }
        }

        // Malformed or truncated inputs never panic and yield no blocks.
        let malformed: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![1, 1, 1],
            vec![5],
            vec![5, 2],                                 // zero blocks
            vec![5, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10], // length not 2+8*n
            vec![5, 10, 1, 2, 3],                       // truncated body
            vec![5, 255, 1, 2, 3],                      // length past options
            vec![5, 0, 1, 2],                           // length below 2
            vec![4, 2, 1, 1],                           // SACK-Permitted, not SACK
            {
                // five blocks exceed RFC 2018
                let mut v = vec![5u8, 42];
                v.extend_from_slice(&[0u8; 40]);
                v
            },
        ];
        for opts in &malformed {
            let (_, count) = parse_tcp_sack_blocks(opts);
            assert_eq!(count, 0, "options {opts:?}");
        }
    }

    fn build_ipv6_with_headers(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        first_next_header: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; IPV6_HEADER_LEN + body.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        pkt[6] = first_next_header;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[IPV6_HEADER_LEN..].copy_from_slice(body);
        pkt
    }

    #[test]
    fn ipv6_walks_valid_extension_headers() {
        let src: Ipv6Addr = "fd00:1::1".parse().expect("src");
        let dst: Ipv6Addr = "fd00:2::2".parse().expect("dst");
        let udp_payload = b"ext-hdr-ok";
        let mut udp = vec![0u8; UDP_HEADER_LEN + udp_payload.len()];
        udp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        let udp_len = udp.len() as u16;
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[UDP_HEADER_LEN..].copy_from_slice(udp_payload);

        // Hop-by-Hop (8 bytes, hdr_ext_len = 0) -> Routing (16 bytes, hdr_ext_len = 1)
        // -> Destination Options (8 bytes, hdr_ext_len = 0) -> UDP (17).
        let mut body = Vec::new();
        body.extend_from_slice(&[IPV6_NEXT_ROUTING, 0, 0, 0, 0, 0, 0, 0]);
        let mut routing = vec![0u8; 16];
        routing[0] = IPV6_NEXT_DEST_OPTS;
        routing[1] = 1;
        body.extend_from_slice(&routing);
        body.extend_from_slice(&[IP_PROTO_UDP, 0, 0, 0, 0, 0, 0, 0]);
        body.extend_from_slice(&udp);

        let pkt = build_ipv6_with_headers(src, dst, IPV6_NEXT_HOP_BY_HOP, &body);
        let parsed = parse_ipv6(&pkt).expect("parse ipv6 with ext headers");
        assert_eq!(parsed.header_len, IPV6_HEADER_LEN + 8 + 16 + 8);
        assert_eq!(parsed.protocol, IP_PROTO_UDP);
        assert_eq!(parsed.src_ip, IpAddr::V6(src));
        assert_eq!(parsed.dst_ip, IpAddr::V6(dst));
        let parsed_udp = parse_udp(parsed.payload).expect("udp");
        assert_eq!(parsed_udp.payload, udp_payload);
    }

    #[test]
    fn is_fragment_walks_the_same_extension_depth_as_parse_ipv6() {
        let src: Ipv6Addr = "fd00:1::1".parse().expect("src");
        let dst: Ipv6Addr = "fd00:2::2".parse().expect("dst");

        // Five Destination Options headers before the Fragment header: deeper
        // than the old four-hop limit, still inside MAX_IPV6_EXT_HEADERS.
        let hops = 5;
        let mut body = Vec::new();
        for i in 0..hops {
            let next = if i + 1 == hops {
                IPV6_NEXT_FRAGMENT
            } else {
                IPV6_NEXT_DEST_OPTS
            };
            body.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        body.extend_from_slice(&[IP_PROTO_UDP, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4]);
        let pkt = build_ipv6_with_headers(src, dst, IPV6_NEXT_DEST_OPTS, &body);
        assert!(
            is_fragment(&pkt),
            "a fragment header behind five extension headers must be classified"
        );
        assert!(parse_ipv6(&pkt).is_none());

        // The same depth without a Fragment header is not a fragment.
        let mut clean = Vec::new();
        for i in 0..hops {
            let next = if i + 1 == hops {
                IP_PROTO_TCP
            } else {
                IPV6_NEXT_DEST_OPTS
            };
            clean.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        let clean_pkt = build_ipv6_with_headers(src, dst, IPV6_NEXT_DEST_OPTS, &clean);
        assert!(!is_fragment(&clean_pkt));

        // Never panics on short input.
        assert!(!is_fragment(&[]));
        assert!(!is_fragment(&[0x60]));
        assert!(!is_fragment(&[0x45]));
    }

    #[test]
    fn ipv6_rejects_fragment_header() {
        let src: Ipv6Addr = "fd00:1::1".parse().expect("src");
        let dst: Ipv6Addr = "fd00:2::2".parse().expect("dst");

        // Direct Fragment header (next_header = 44).
        let frag_body = [IP_PROTO_UDP, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4];
        let direct = build_ipv6_with_headers(src, dst, IPV6_NEXT_FRAGMENT, &frag_body);
        assert!(parse_ipv6(&direct).is_none());

        // Hop-by-Hop followed by Fragment header.
        let mut chained_body = vec![IPV6_NEXT_FRAGMENT, 0, 0, 0, 0, 0, 0, 0];
        chained_body.extend_from_slice(&frag_body);
        let chained = build_ipv6_with_headers(src, dst, IPV6_NEXT_HOP_BY_HOP, &chained_body);
        assert!(parse_ipv6(&chained).is_none());
    }

    #[test]
    fn ipv6_rejects_malformed_truncated_and_excessive_extension_headers() {
        let src: Ipv6Addr = "fd00:1::1".parse().expect("src");
        let dst: Ipv6Addr = "fd00:2::2".parse().expect("dst");

        // Truncated before 2-byte extension header prefix.
        let tiny = build_ipv6_with_headers(src, dst, IPV6_NEXT_HOP_BY_HOP, &[IP_PROTO_TCP]);
        assert!(parse_ipv6(&tiny).is_none());

        // Truncated extension header body (claims 16 bytes, only 8 bytes present).
        let truncated = build_ipv6_with_headers(
            src,
            dst,
            IPV6_NEXT_DEST_OPTS,
            &[IP_PROTO_TCP, 1, 0, 0, 0, 0, 0, 0],
        );
        assert!(parse_ipv6(&truncated).is_none());

        // Exceeds MAX_IPV6_EXT_HEADERS (9 chained Destination Options headers).
        let mut deep_body = Vec::new();
        for i in 0..=MAX_IPV6_EXT_HEADERS {
            let next = if i == MAX_IPV6_EXT_HEADERS {
                IP_PROTO_TCP
            } else {
                IPV6_NEXT_DEST_OPTS
            };
            deep_body.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        let deep = build_ipv6_with_headers(src, dst, IPV6_NEXT_DEST_OPTS, &deep_body);
        assert!(parse_ipv6(&deep).is_none());
    }

    /// Byte-pair reference implementation that the checksum fold of the
    /// unrolled [`sum_bytes`] must reproduce bit for bit.
    fn scalar_sum_bytes(data: &[u8]) -> u64 {
        let mut sum = 0u64;
        let mut idx = 0;
        while idx + 1 < data.len() {
            sum += u64::from(u16::from_be_bytes([data[idx], data[idx + 1]]));
            idx += 2;
        }
        if idx < data.len() {
            sum += u64::from(data[idx]) << 8;
        }
        sum
    }

    fn scalar_checksum(data: &[u8]) -> u16 {
        let mut sum = scalar_sum_bytes(data);
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn sum_bytes_is_bit_exact_with_the_scalar_reference() {
        let mut buf = vec![0u8; 1500 + 8];
        let mut state = 0x1234_5678u32;
        for byte in buf.iter_mut() {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (state >> 16) as u8;
        }
        for offset in 0..8 {
            for len in 0..=1500 {
                let data = &buf[offset..offset + len];
                assert_eq!(
                    sum_bytes(data) % 65_535,
                    scalar_sum_bytes(data) % 65_535,
                    "word sum diverges at offset {offset} len {len}"
                );
                assert_eq!(
                    internet_checksum(data),
                    scalar_checksum(data),
                    "checksum mismatch at offset {offset} len {len}"
                );
            }
        }
        // Edge cases: all-zero, all-0xFF, and >256 KiB where the 32-bit fold
        // itself carries past 32 bits (262_152 bytes of 0xFF -> 0x1_0000_ffff).
        for data in [vec![0u8; 1500], vec![0xffu8; 1500], vec![0xffu8; 262_152]] {
            assert_eq!(
                sum_bytes(&data) % 65_535,
                scalar_sum_bytes(&data) % 65_535,
                "edge-case word sum mismatch for len {}",
                data.len()
            );
            assert_eq!(
                internet_checksum(&data),
                scalar_checksum(&data),
                "edge-case checksum mismatch for len {}",
                data.len()
            );
        }
    }
}
