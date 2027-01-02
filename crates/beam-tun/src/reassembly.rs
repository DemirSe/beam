//! Bounded IPv4 fragment reassembly for inner datagrams (#260).
//!
//! The local kernel fragments an app datagram that is larger than the TUN MTU.
//! Before reassembly every fragment was rejected, so the datagram was lost.
//! Here the fragments of one datagram are buffered until the set is complete,
//! and the completed packet is forwarded like an unfragmented one.
//!
//! Every bound is hard: at most [`MAX_REASSEMBLIES`] datagrams, at most
//! [`MAX_REASSEMBLY_BYTES`] buffered payload bytes, at most [`MAX_FRAGMENTS`]
//! fragments and [`MAX_DATAGRAM_BYTES`] payload bytes per datagram, and at most
//! [`REASSEMBLY_DEADLINE`] before an incomplete datagram is dropped. An
//! overlapping, duplicate, or contradictory fragment discards the whole
//! datagram, so two copies can never disagree about its contents.
//!
//! IPv6 never reaches this table: [`parse_ipv4_fragment`] rejects it, and the
//! caller keeps its existing IPv6 fragment path.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::packet::{
    Ipv4FragmentView, build_reassembled_ipv4, ipv4_fragment_quote, parse_ipv4_fragment,
};
use crate::stats::DropCounters;
use crate::udp::MAX_UDP_PAYLOAD_LEN;

/// Most fragmented datagrams buffered at the same time.
pub const MAX_REASSEMBLIES: usize = 64;
/// Most fragment payload bytes buffered across every datagram.
pub const MAX_REASSEMBLY_BYTES: usize = 256 * 1024;
/// Largest inner datagram payload that is still worth reassembling: a UDP
/// header plus the largest payload the UDP bridge forwards. A larger datagram
/// gets the existing ICMP fragmentation-needed reply instead.
pub const MAX_DATAGRAM_BYTES: usize = 8 + MAX_UDP_PAYLOAD_LEN;
/// Most fragments in one datagram. The default MTU produces 6, and any valid
/// IPv4 MTU (>= 576) needs at most 15 for [`MAX_DATAGRAM_BYTES`].
pub const MAX_FRAGMENTS: usize = 16;
/// Time an incomplete datagram may hold its fragments. The local kernel emits
/// the fragments of one datagram back to back, so one second is generous.
pub const REASSEMBLY_DEADLINE: Duration = Duration::from_secs(1);

/// Result of offering one received packet to the reassembly table.
#[derive(Debug)]
pub(crate) enum Reassembled {
    /// Buffered and still incomplete: stay silent.
    Incomplete,
    /// The fragments formed one inner IPv4 packet.
    Complete(Vec<u8>),
    /// The datagram was rejected and is already counted. Carries the stored
    /// first fragment as an ICMP quote when the datagram was too large.
    Rejected(Option<Vec<u8>>),
    /// Not reassembled here (IPv6, malformed, or out of budget): the caller
    /// keeps its existing fragment-rejection path.
    Fallback,
}

/// Identity of one fragmented datagram (RFC 791 key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    id: u16,
}

impl Key {
    fn of(frag: &Ipv4FragmentView<'_>) -> Self {
        Self {
            src: frag.src_ip,
            dst: frag.dst_ip,
            protocol: frag.protocol,
            id: frag.id,
        }
    }
}

/// One datagram that is still missing fragments.
#[derive(Debug)]
struct Pending {
    /// IPv4 header of the offset-0 fragment, without its payload.
    header: Option<Vec<u8>>,
    /// `(payload offset, bytes)` for every stored fragment.
    fragments: Vec<(usize, Vec<u8>)>,
    /// Payload length declared by the last fragment, once it has arrived.
    total_len: Option<usize>,
    /// Sum of the stored fragment payload lengths.
    buffered: usize,
    /// Arrival time of the first stored fragment.
    created: Instant,
}

impl Pending {
    fn new(now: Instant) -> Self {
        Self {
            header: None,
            fragments: Vec::with_capacity(MAX_FRAGMENTS),
            total_len: None,
            buffered: 0,
            created: now,
        }
    }

    /// Returns the stored first fragment as an ICMP quote, or `None` when no
    /// usable first fragment arrived.
    fn quote(&self) -> Option<Vec<u8>> {
        let header = self.header.as_deref()?;
        let (_, first) = self.fragments.iter().find(|(offset, _)| *offset == 0)?;
        ipv4_fragment_quote(header, first.get(..8)?)
    }

    /// Builds the unfragmented packet. Every fragment is placed at its offset,
    /// so the order of arrival does not matter.
    fn finish(self) -> Option<Vec<u8>> {
        let total_len = self.total_len?;
        let header = self.header?;
        let mut pkt = build_reassembled_ipv4(&header, total_len)?;
        let payload_start = pkt.len().checked_sub(total_len)?;
        for (offset, data) in &self.fragments {
            let start = payload_start.checked_add(*offset)?;
            let end = start.checked_add(data.len())?;
            pkt.get_mut(start..end)?.copy_from_slice(data);
        }
        Some(pkt)
    }
}

/// Bounded IPv4 fragment reassembly table of one TUN engine.
#[derive(Debug, Default)]
pub(crate) struct Reassembler {
    pending: HashMap<Key, Pending>,
    /// Payload bytes buffered across every entry.
    bytes: usize,
}

impl Reassembler {
    /// Offers one received packet to the table.
    ///
    /// Never panics. Every rejection is counted in `drops` before it returns,
    /// and no input can buffer more than [`MAX_REASSEMBLY_BYTES`] of payload.
    pub(crate) fn push(&mut self, raw: &[u8], now: Instant, drops: &DropCounters) -> Reassembled {
        self.expire(now, drops);
        let Some(frag) = parse_ipv4_fragment(raw) else {
            return Reassembled::Fallback;
        };
        let key = Key::of(&frag);
        let payload = &frag.raw[frag.header_len..];
        let len = payload.len();

        // RFC 791: only the last fragment may have a length that is not a
        // multiple of eight, and no fragment may be empty.
        if len == 0 || (frag.more_fragments && !len.is_multiple_of(8)) {
            drops.reassembly_dropped.incr();
            self.remove(&key);
            return Reassembled::Rejected(None);
        }
        let Some(end) = frag.fragment_offset.checked_add(len) else {
            drops.reassembly_dropped.incr();
            self.remove(&key);
            return Reassembled::Rejected(None);
        };
        // Too large to forward through the tunnel even when complete: keep the
        // existing ICMP fragmentation-needed reply, quoting the stored first
        // fragment. Without one the caller applies its old fragment path.
        if end > MAX_DATAGRAM_BYTES {
            drops.reassembly_dropped.incr();
            return match self.remove(&key) {
                Some(entry) => Reassembled::Rejected(entry.quote()),
                None => Reassembled::Fallback,
            };
        }

        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_REASSEMBLIES {
            drops.reassembly_table_full.incr();
            return Reassembled::Fallback;
        }
        if self.bytes.saturating_add(len) > MAX_REASSEMBLY_BYTES {
            drops.reassembly_table_full.incr();
            return Reassembled::Fallback;
        }

        let mut rejected = false;
        {
            let entry = self.pending.entry(key).or_insert_with(|| Pending::new(now));
            // Overlap: some stored fragment intersects this one. With aligned
            // offsets a duplicate offset is the common shape of this check.
            let overlaps = entry.fragments.iter().any(|(offset, data)| {
                frag.fragment_offset < offset.saturating_add(data.len()) && *offset < end
            });
            // A last fragment defines the datagram length. A stored fragment
            // past it, or a second different length, contradicts the fragments.
            let contradiction = if frag.more_fragments {
                entry.total_len.is_some_and(|total| end > total)
            } else {
                entry.total_len.is_some_and(|total| total != end)
                    || entry
                        .fragments
                        .iter()
                        .any(|(offset, data)| offset.saturating_add(data.len()) > end)
            };
            let too_many = entry.fragments.len() >= MAX_FRAGMENTS;
            if overlaps || contradiction || too_many {
                rejected = true;
            } else {
                if !frag.more_fragments {
                    entry.total_len = Some(end);
                }
                if frag.fragment_offset == 0 && entry.header.is_none() {
                    entry.header = Some(frag.raw[..frag.header_len].to_vec());
                }
                entry
                    .fragments
                    .push((frag.fragment_offset, payload.to_vec()));
                entry.buffered += len;
            }
        }
        if rejected {
            drops.reassembly_dropped.incr();
            self.remove(&key);
            return Reassembled::Rejected(None);
        }
        self.bytes += len;

        let complete = self
            .pending
            .get(&key)
            .is_some_and(|entry| entry.total_len == Some(entry.buffered));
        if !complete {
            return Reassembled::Incomplete;
        }
        let Some(entry) = self.remove(&key) else {
            return Reassembled::Incomplete;
        };
        match entry.finish() {
            Some(pkt) => {
                drops.reassembled.incr();
                Reassembled::Complete(pkt)
            }
            None => {
                drops.reassembly_dropped.incr();
                Reassembled::Rejected(None)
            }
        }
    }

    /// Drops every datagram older than [`REASSEMBLY_DEADLINE`] and counts each
    /// one as a timeout. Returns the number of dropped datagrams.
    pub(crate) fn expire(&mut self, now: Instant, drops: &DropCounters) -> usize {
        let mut freed = 0usize;
        let mut removed = 0u64;
        self.pending.retain(|_, entry| {
            if now.saturating_duration_since(entry.created) >= REASSEMBLY_DEADLINE {
                freed += entry.buffered;
                removed += 1;
                false
            } else {
                true
            }
        });
        self.bytes = self.bytes.saturating_sub(freed);
        drops.reassembly_timeout.add(removed);
        removed as usize
    }

    /// Earliest deadline among the buffered datagrams.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .map(|entry| entry.created + REASSEMBLY_DEADLINE)
            .min()
    }

    /// Removes one entry and returns its payload budget.
    fn remove(&mut self, key: &Key) -> Option<Pending> {
        let entry = self.pending.remove(key)?;
        self.bytes = self.bytes.saturating_sub(entry.buffered);
        Some(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_ip_udp_packet, parse_ip};
    use std::net::IpAddr;

    const SRC: Ipv4Addr = Ipv4Addr::new(172, 19, 0, 1);
    const DST: Ipv4Addr = Ipv4Addr::new(142, 250, 1, 1);

    /// Splits `pkt` into `mtu`-sized IPv4 fragments with valid checksums.
    fn fragments(pkt: &[u8], mtu: usize, id: u16) -> Vec<Vec<u8>> {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let per_fragment = (mtu - ihl) & !7;
        let body = &pkt[ihl..];
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < body.len() {
            let end = (offset + per_fragment).min(body.len());
            let more = end < body.len();
            let mut frag = vec![0u8; ihl + end - offset];
            frag[..ihl].copy_from_slice(&pkt[..ihl]);
            frag[2..4].copy_from_slice(&((ihl + end - offset) as u16).to_be_bytes());
            frag[4..6].copy_from_slice(&id.to_be_bytes());
            let flags_frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
            frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            frag[ihl..].copy_from_slice(&body[offset..end]);
            out.push(frag);
            offset = end;
        }
        out
    }

    fn datagram(payload_len: usize) -> Vec<u8> {
        build_ip_udp_packet(
            IpAddr::V4(SRC),
            40_000,
            IpAddr::V4(DST),
            443,
            &vec![0x5a; payload_len],
        )
        .expect("udp packet")
    }

    #[test]
    fn out_of_order_fragments_complete_once_and_keep_the_content() {
        let drops = DropCounters::default();
        let pkt = datagram(1473);
        let mut frags = fragments(&pkt, 1500, 7);
        assert_eq!(frags.len(), 2);
        frags.reverse();
        let now = Instant::now();

        let mut table = Reassembler::default();
        assert!(matches!(
            table.push(&frags[0], now, &drops),
            Reassembled::Incomplete
        ));
        let done = match table.push(&frags[1], now, &drops) {
            Reassembled::Complete(done) => done,
            other => panic!("second fragment must complete the datagram: {other:?}"),
        };
        assert_eq!(done.len(), pkt.len());
        assert_eq!(&done[12..20], &pkt[12..20], "addresses must survive");
        assert_eq!(&done[20..], &pkt[20..], "payload must survive");
        assert!(parse_ip(&done).is_some(), "completed packet must parse");
        assert_eq!(drops.reassembled.get(), 1);
        assert_eq!(table.bytes, 0, "completion must release the budget");
    }

    #[test]
    fn duplicate_and_contradictory_fragments_discard_the_datagram() {
        let drops = DropCounters::default();
        let now = Instant::now();
        let mut table = Reassembler::default();
        let frags = fragments(&datagram(1473), 1500, 9);

        // Duplicate offset: the second copy must not be merged.
        table.push(&frags[0], now, &drops);
        assert!(matches!(
            table.push(&frags[0], now, &drops),
            Reassembled::Rejected(None)
        ));
        assert_eq!(drops.reassembly_dropped.get(), 1);

        // A non-last fragment that starts past the length the last one declared.
        let tail = &fragments(&datagram(1480), 1500, 13)[1];
        table.push(tail, now, &drops);
        let mut beyond = tail.clone();
        beyond[2..4].copy_from_slice(&28u16.to_be_bytes());
        beyond[6..8].copy_from_slice(&(188u16 | 0x2000).to_be_bytes()); // offset 1504
        assert!(matches!(
            table.push(&beyond, now, &drops),
            Reassembled::Rejected(None)
        ));
        assert_eq!(drops.reassembly_dropped.get(), 2);
        assert_eq!(table.bytes, 0);
    }

    #[test]
    fn expiry_drops_incomplete_datagrams_and_counts_them() {
        let drops = DropCounters::default();
        let now = Instant::now();
        let mut table = Reassembler::default();
        let frags = fragments(&datagram(1473), 1500, 12);
        assert!(matches!(
            table.push(&frags[0], now, &drops),
            Reassembled::Incomplete
        ));
        let deadline = table.next_deadline().expect("armed deadline");
        assert_eq!(table.expire(deadline, &drops), 1);
        assert_eq!(drops.reassembly_timeout.get(), 1);
        assert_eq!(table.next_deadline(), None);
        assert_eq!(table.bytes, 0);
    }
}
