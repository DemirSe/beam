use super::*;
use std::net::Ipv4Addr;

const SRC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
const DST_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const SRC_PORT: u16 = 40_000;
const DST_PORT: u16 = 443;

fn make_seg(seq: u32, ack: u32, flags: u8, window: u16, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    build_ip_tcp_packet_slices(
        SRC_IP,
        SRC_PORT,
        DST_IP,
        DST_PORT,
        seq,
        ack,
        flags,
        window,
        opts,
        payload,
        &[],
    )
    .expect("build tcp seg")
}

/// Pushes one bare segment from `src_port` so a test can fill the table with
/// distinct 4-tuples.
fn push_from_port(stack: &mut ProxyTcpStack, src_port: u16, seq: u32, flags: u8, window: u16) {
    let seg = build_ip_tcp_packet_slices(
        SRC_IP,
        src_port,
        DST_IP,
        DST_PORT,
        seq,
        0,
        flags,
        window,
        &[],
        &[],
        &[],
    )
    .expect("build tcp seg");
    let _ = stack.push_ip_tcp(&seg); // must_use result intentionally ignored (setup side effect only)
}

fn handshake(stack: &mut ProxyTcpStack, client_isn: u32) -> (u32, AcceptedTcpStream) {
    // SYN with MSS=1460 and WScale=6
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6];
    let _ = stack.push_ip_tcp(&make_seg(client_isn, 0, TCP_SYN, 65535, &opts, &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(10, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1);
    let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    // RFC 7323 §2.2: SYN+ACK window must be unscaled (65535 for >=64 KiB buffer).
    assert_eq!(syn_ack.window, u16::MAX);

    let srv_isn = syn_ack.seq;
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        client_isn.wrapping_add(1),
        srv_isn.wrapping_add(1),
        TCP_ACK,
        1024,
        &[],
        &[],
    ));
    tx.clear();
    stack.poll(20, &mut tx, &mut accepted);
    assert_eq!(accepted.len(), 1);
    (srv_isn.wrapping_add(1), accepted.pop().expect("accepted"))
}

#[test]
fn i32_min_sequence_offset_does_not_panic() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _stream) = handshake(&mut stack, 1000);
    // `seq = rcv_nxt + 0x8000_0000` produces `rel == i32::MIN`.
    let hostile_seq = 1001u32.wrapping_add(0x8000_0000);
    let _ = stack.push_ip_tcp(&make_seg(hostile_seq, srv_nxt, TCP_ACK, 1024, &[], b"boom")); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    // Must survive without panicking and without advancing rcv_nxt.
    let conn = stack.conns.values().next().expect("conn alive");
    assert_eq!(conn.rcv_nxt, 1001);
}

#[tokio::test]
async fn ooo_reassembly_and_ooo_fin_deliver_in_order_and_emit_dup_acks() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, acc) = handshake(&mut stack, 5000);
    let (mut reader, _writer) = acc.stream.into_split();

    // Send second chunk + FIN out-of-order (ahead of rcv_nxt = 5001).
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        5006,
        srv_nxt,
        TCP_ACK | TCP_FIN,
        1024,
        &[],
        b"world",
    ));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    // Must emit an immediate dup-ACK for the OOO segment.
    assert_eq!(tx.len(), 1);
    let dup_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(dup_ack.ack, 5001);

    // Now send the missing first chunk ("hello").
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(5001, srv_nxt, TCP_ACK, 1024, &[], b"hello")); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);

    let chunk = reader.recv_chunk().await.expect("reassembled data");
    assert_eq!(chunk.data(), b"helloworld");
    // OOO FIN must now have closed the reader cleanly (EOF).
    assert!(reader.recv_chunk().await.is_none());
}

#[tokio::test]
async fn full_coalesce_window_keeps_its_capacity_while_a_small_flush_downsizes_it() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, stream) = handshake(&mut stack, 1000);
    let (mut reader, _writer) = stream.stream.into_split();
    let conn = stack.conns.values_mut().next().expect("conn");

    conn.rcv_coalesce = vec![0xab; RELAY_COALESCE_BYTES];
    conn.flush_rcv_to_relay();
    assert!(reader.try_recv_chunk().is_some(), "full window delivered");
    assert!(
        conn.rcv_coalesce.capacity() >= RELAY_COALESCE_BYTES,
        "a full window must stay allocated for the next bulk chunk"
    );

    conn.rcv_coalesce = vec![0xcd; 1024];
    conn.flush_rcv_to_relay();
    assert!(reader.try_recv_chunk().is_some(), "partial chunk delivered");
    assert_eq!(
        conn.rcv_coalesce.capacity(),
        RELAY_SMALL_BUF_BYTES,
        "a partial chunk keeps one small reusable buffer instead of pinning 64 KiB"
    );
    assert!(
        conn.rcv_coalesce.is_empty(),
        "the replacement buffer must stay empty"
    );

    // A second small flush keeps a small reusable buffer instead of pinning
    // 64 KiB (do not compare raw heap pointers across allocators).
    conn.rcv_coalesce.extend_from_slice(&[0xef; 512]);
    conn.flush_rcv_to_relay();
    assert!(reader.try_recv_chunk().is_some(), "second partial chunk");
    assert_eq!(
        conn.rcv_coalesce.capacity(),
        RELAY_SMALL_BUF_BYTES,
        "a steady small-chunk upload keeps the small reusable buffer class"
    );
    assert!(
        conn.rcv_coalesce.is_empty(),
        "the replacement buffer must stay empty"
    );
}

#[test]
fn stalled_small_pending_chunks_stay_memory_bounded() {
    // C-12: chunks waiting in `pending_to_relay` (relay stalled, never
    // flushed) must not retain burst capacity, and the small replacement
    // must not swallow a pooled 64 KiB bulk buffer.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _stream) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.relay_pool
        .put(Vec::with_capacity(RELAY_COALESCE_BYTES));

    for chunk_idx in 0..32 {
        let mut buf = Vec::with_capacity(RELAY_COALESCE_BYTES);
        buf.extend_from_slice(&[0x5a; 128]);
        conn.rcv_coalesce = buf;
        conn.queue_coalesce_chunk();

        let queued = conn.pending_to_relay.back().expect("queued chunk");
        assert_eq!(queued.len(), 128, "chunk {chunk_idx}");
        assert!(
            queued.capacity() <= 1024,
            "stalled chunk {chunk_idx} retained {} bytes of capacity for 128 bytes",
            queued.capacity()
        );
        assert!(
            conn.rcv_coalesce.capacity() <= RELAY_SMALL_BUF_BYTES * 2,
            "small replacement {chunk_idx} retained {} bytes of capacity",
            conn.rcv_coalesce.capacity()
        );
        assert!(conn.rcv_coalesce.is_empty(), "chunk {chunk_idx}");
    }

    assert_eq!(conn.pending_to_relay.len(), 32);
    assert_eq!(conn.pending_to_relay_bytes, 32 * 128);
    let retained: usize = conn.pending_to_relay.iter().map(Vec::capacity).sum();
    assert!(
        retained <= 32 * 1024,
        "32 stalled small chunks retained {retained} capacity bytes"
    );
    // The bulk buffer was left pooled for the next bulk chunk, not shrunk
    // into service as a small replacement.
    let bulk = conn
        .relay_pool
        .take_at_least(RELAY_COALESCE_BYTES)
        .expect("bulk buffer stays pooled");
    assert!(bulk.capacity() >= RELAY_COALESCE_BYTES);
}

#[test]
fn small_coalesce_chunks_keep_pooled_capacity() {
    // At or below the 16 KiB shrink floor, a pooled 4 KiB buffer must pass
    // through untouched instead of paying a shrink-and-regrow per chunk.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _stream) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    let mut buf = Vec::with_capacity(RELAY_SMALL_BUF_BYTES);
    buf.extend_from_slice(&[0x5a; 128]);
    let cap_before = buf.capacity();
    conn.rcv_coalesce = buf;
    conn.queue_coalesce_chunk();
    let queued = conn.pending_to_relay.back().expect("queued chunk");
    assert_eq!(queued.len(), 128);
    assert_eq!(
        queued.capacity(),
        cap_before,
        "a small pooled buffer must not be reallocated by the shrink path"
    );
}

#[test]
fn drain_ooo_delivers_across_the_u32_wraparound() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");

    // Start two bytes before the wrap so the queued segments cross it.
    conn.rcv_nxt = u32::MAX - 1;
    conn.rcv_coalesce.clear();
    conn.ooo.clear();
    conn.ooo_bytes = 0;
    for (seq, payload) in [(u32::MAX - 1, &b"ab"[..]), (0, &b"cd"[..]), (2, &b"ef"[..])] {
        conn.ooo.insert(seq, payload.to_vec());
        conn.ooo_bytes += payload.len();
    }

    conn.drain_ooo();
    assert_eq!(conn.rcv_coalesce, b"abcdef");
    assert_eq!(conn.rcv_nxt, 4);
    assert!(conn.ooo.is_empty());
    assert_eq!(conn.ooo_bytes, 0);
}

#[test]
fn drain_ooo_skips_stale_and_keeps_unready_segments() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.rcv_nxt = 100;
    conn.rcv_coalesce.clear();
    conn.ooo.clear();
    conn.ooo_bytes = 0;

    conn.ooo.insert(90, b"stale".to_vec()); // fully behind: dropped
    conn.ooo.insert(99, b"overlap".to_vec()); // last byte is in window
    conn.ooo.insert(112, b"gap".to_vec()); // still ahead: stays
    conn.ooo_bytes = 5 + 7 + 3;
    conn.drain_ooo();

    // "overlap" starts at 99, so byte 100 onward is accepted.
    assert_eq!(conn.rcv_coalesce, b"verlap");
    assert_eq!(conn.rcv_nxt, 106);
    assert_eq!(conn.ooo.keys().copied().collect::<Vec<_>>(), vec![112]);
    assert_eq!(conn.ooo_bytes, 3);
}

#[test]
fn drain_ooo_preserves_future_and_drains_stale_across_wraparound() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");

    // Hole right before u32::MAX: wrapped future segments at 0 and 2 must
    // stay queued, NOT be discarded as stale.
    conn.rcv_nxt = u32::MAX - 1;
    conn.rcv_coalesce.clear();
    conn.ooo.clear();
    conn.ooo_bytes = 0;
    conn.ooo.insert(0, b"cd".to_vec());
    conn.ooo.insert(2, b"ef".to_vec());
    conn.ooo_bytes = 4;
    conn.drain_ooo();
    assert!(conn.rcv_coalesce.is_empty());
    assert_eq!(conn.rcv_nxt, u32::MAX - 1);
    assert_eq!(conn.ooo.keys().copied().collect::<Vec<_>>(), vec![0, 2]);
    assert_eq!(conn.ooo_bytes, 4);

    // Stale segment behind u32::MAX when rcv_nxt has already wrapped to 1
    // must be drained so it cannot pin ooo_bytes forever.
    conn.rcv_nxt = 1;
    conn.ooo.clear();
    conn.ooo.insert(u32::MAX - 1, b"ab".to_vec()); // bytes MAX-1..=MAX (stale)
    conn.ooo.insert(3, b"gh".to_vec()); // future: stays
    conn.ooo_bytes = 4;
    conn.drain_ooo();
    assert!(conn.rcv_coalesce.is_empty());
    assert_eq!(conn.rcv_nxt, 1);
    assert_eq!(conn.ooo.keys().copied().collect::<Vec<_>>(), vec![3]);
    assert_eq!(conn.ooo_bytes, 2);

    // Overlapping ready segments resolve oldest-first.
    conn.rcv_nxt = 100;
    conn.ooo.clear();
    conn.ooo.insert(98, b"xxOLD!".to_vec()); // covers 98..104 -> "OLD!"
    conn.ooo.insert(100, b"NEW!".to_vec()); // covers 100..104 -> skipped after 98 advances rcv_nxt
    conn.ooo_bytes = 10;
    conn.drain_ooo();
    assert_eq!(conn.rcv_coalesce, b"OLD!");
    assert_eq!(conn.rcv_nxt, 104);
    assert!(conn.ooo.is_empty());
    assert_eq!(conn.ooo_bytes, 0);

    // Non-wrapping boundary (`rcv_nxt = 0x8000_0000`, `lo = 0`): ready set
    // is `0..=0x8000_0000` (oldest ready key `0` is stale and dropped, then
    // `0x8000_0000` is delivered; `0x8000_0004` stays queued).
    conn.rcv_nxt = 0x8000_0000;
    conn.rcv_coalesce.clear();
    conn.ooo.clear();
    conn.ooo.insert(0, b"stale".to_vec());
    conn.ooo.insert(0x8000_0000, b"ok".to_vec());
    conn.ooo.insert(0x8000_0004, b"later".to_vec());
    conn.ooo_bytes = 12;
    conn.drain_ooo();
    assert_eq!(conn.rcv_coalesce, b"ok");
    assert_eq!(conn.rcv_nxt, 0x8000_0002);
    assert_eq!(
        conn.ooo.keys().copied().collect::<Vec<_>>(),
        vec![0x8000_0004]
    );
    assert_eq!(conn.ooo_bytes, 5);
}

#[test]
fn iss_is_not_constant_across_connections() {
    let first = next_iss();
    let mut distinct = 0;
    for _ in 0..64 {
        if next_iss() != first {
            distinct += 1;
        }
    }
    assert!(distinct >= 32, "ISN looks constant: {distinct}/64 differ");
}

#[test]
fn out_of_order_segments_are_not_admitted_into_a_full_window() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF, // 64 KiB
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.rcv_nxt = 5001;
    conn.ooo.clear();
    conn.ooo_bytes = 0;
    // In-order data already fills the whole receive buffer.
    conn.rcv_coalesce = vec![0xab; MIN_TCP_BUF];
    assert_eq!(conn.rcv_wnd_bytes(), 0);

    assert!(
        conn.process_data(6001, b"out-of-order"),
        "a segment ahead of rcv_nxt is out-of-order"
    );
    assert!(conn.ooo.is_empty(), "a full window must admit no OOO bytes");
    assert_eq!(conn.ooo_bytes, 0);
    assert_eq!(conn.rcv_nxt, 5001, "rcv_nxt must not move for OOO data");
}

#[test]
fn drain_ooo_keeps_queued_data_until_the_window_opens() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF, // 64 KiB
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.rcv_nxt = 5001;
    conn.rcv_coalesce.clear();
    conn.ooo.clear();
    conn.ooo.insert(5001, b"hello".to_vec());
    conn.ooo_bytes = 5;

    // Window closed by in-order data: the ready segment must stay queued.
    conn.rcv_coalesce = vec![0xab; MIN_TCP_BUF];
    assert_eq!(conn.rcv_wnd_bytes(), 0);
    conn.drain_ooo();
    assert_eq!(
        conn.ooo.get(&5001).map(Vec::as_slice),
        Some(&b"hello"[..]),
        "a full window must not drop queued OOO data"
    );
    assert_eq!(conn.ooo_bytes, 5);
    assert_eq!(conn.rcv_nxt, 5001);

    // Window opens: notify the flow's dirty handle (as `TunTcpReader` does
    // when draining `in_flight_relay`) so `poll()` delivers the preserved
    // OOO bytes automatically without waiting for a peer retransmit.
    conn.rcv_coalesce.clear();
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx_out = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(1010, &mut tx_out, &mut accepted);
    let conn = stack.conns.values_mut().next().expect("conn");
    assert!(conn.ooo.is_empty());
    assert_eq!(conn.ooo_bytes, 0);
    assert_eq!(conn.rcv_nxt, 5006);
    assert!(
        !tx_out.is_empty(),
        "poll() must emit a cumulative ACK when OOO data advances rcv_nxt"
    );
    assert_eq!(
        conn.in_flight_relay.swap(0, Ordering::AcqRel),
        5,
        "the 5 preserved OOO bytes must have been flushed to the relay"
    );

    // Partial accept: only the free window bytes advance and the rest is
    // re-queued at the new `rcv_nxt` instead of being dropped.
    conn.rcv_nxt = 6000;
    conn.rcv_coalesce = vec![0xab; MIN_TCP_BUF - 4];
    conn.ooo.clear();
    conn.ooo.insert(6000, b"abcdef".to_vec());
    conn.ooo_bytes = 6;
    conn.drain_ooo();
    // The in-order buffer reaches the coalesce flush size here, so the
    // accepted prefix is checked on the relay queue.
    let delivered: Vec<u8> = conn
        .pending_to_relay
        .iter()
        .flat_map(|chunk| chunk.iter().copied())
        .collect();
    assert!(
        delivered.ends_with(b"abcd"),
        "the accepted prefix must be delivered to the relay"
    );
    assert_eq!(conn.rcv_nxt, 6004, "only the free window bytes may advance");
    assert_eq!(
        conn.ooo.get(&6004).map(Vec::as_slice),
        Some(&b"ef"[..]),
        "the remainder must be re-queued at the new rcv_nxt"
    );
    assert_eq!(conn.ooo_bytes, 2);

    // A segment already queued at the new `rcv_nxt` must survive the
    // re-queue, and the accounting must match the map footprint.
    conn.rcv_nxt = 7000;
    conn.pending_to_relay.clear();
    conn.pending_to_relay_bytes = 0;
    // Leaves exactly 4 bytes of window once the popped segment is released.
    conn.rcv_coalesce = vec![0xab; MIN_TCP_BUF - 8];
    conn.ooo.clear();
    conn.ooo.insert(7000, b"abcdef".to_vec());
    conn.ooo.insert(7004, b"efgh".to_vec());
    conn.ooo_bytes = 10;
    conn.drain_ooo();
    assert_eq!(conn.rcv_nxt, 7004);
    assert_eq!(
        conn.ooo.get(&7004).map(Vec::as_slice),
        Some(&b"efgh"[..]),
        "an overlapping queued segment must not be overwritten"
    );
    assert_eq!(
        conn.ooo_bytes,
        conn.ooo.values().map(Vec::len).sum::<usize>(),
        "ooo_bytes must match the queued map footprint"
    );

    // Even when `in_order + ooo_bytes == max_rcv_buf` (so `rcv_wnd_bytes()`
    // is still 0), freeing enough in-order space for the ready OOO segment
    // must allow `poll()` to drain it without deadlocking.
    conn.rcv_nxt = 8000;
    conn.rcv_coalesce.clear();
    conn.pending_to_relay.clear();
    conn.pending_to_relay_bytes = 0;
    conn.in_flight_relay
        .store(MIN_TCP_BUF - 2, Ordering::Release);
    conn.ooo.clear();
    conn.ooo.insert(8000, b"ef".to_vec());
    conn.ooo_bytes = 2;
    assert_eq!(conn.rcv_wnd_bytes(), 0);
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx_out.clear();
    stack.poll(1020, &mut tx_out, &mut accepted);
    let conn = stack.conns.values_mut().next().expect("conn");
    assert!(conn.ooo.is_empty());
    assert_eq!(conn.ooo_bytes, 0);
    assert_eq!(conn.rcv_nxt, 8002);

    // Once the peer's FIN is consumed, `poll()` must not drain any bogus
    // OOO segment sitting past the FIN sequence number.
    conn.in_flight_relay.store(0, Ordering::Release);
    conn.ooo.insert(8003, b"post-fin".to_vec());
    conn.ooo_bytes = 8;
    let fin_seg = make_seg(8002, conn.snd_nxt, TCP_FIN | TCP_ACK, 65535, &[], &[]);
    let _ = stack.push_ip_tcp(&fin_seg); // must_use result intentionally ignored (setup side effect only)
    tx_out.clear();
    stack.poll(1030, &mut tx_out, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.state, TcpState::CloseWait);
    assert_eq!(
        conn.rcv_nxt, 8003,
        "rcv_nxt must stop at FIN+1 and never advance over post-FIN OOO data"
    );
}

#[test]
fn closing_retransmits_fin_on_rto_and_acks_retransmitted_peer_fin() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _acc) = handshake(&mut stack, 7000);
    let conn = stack.conns.values_mut().next().expect("conn");
    // Enter Closing as `consume_peer_fin` leaves a FinWait1 flow: peer FIN
    // consumed (rcv_nxt = isn + 2), our FIN sent but unacked.
    let fin_seq = srv_nxt.wrapping_sub(1);
    conn.state = TcpState::Closing;
    conn.fin_sent = true;
    conn.fin_seq = fin_seq;
    conn.snd_una = fin_seq;
    conn.rcv_nxt = 7002;
    conn.peer_fin_received = true;
    conn.tx_buf.clear();
    conn.rto_deadline_ms = Some(100);
    conn.dirty_handle.as_ref().expect("dirty handle").wake();

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(200, &mut tx, &mut accepted);
    let fin = tx
        .iter()
        .find_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
        .expect("RTO in Closing must retransmit our FIN");
    assert_eq!(fin.flags & TCP_FIN, TCP_FIN, "retransmitted FIN flag");
    assert_eq!(fin.seq, fin_seq, "retransmitted FIN seq");

    // A retransmitted peer FIN (seq = rcv_nxt - 1) must get an ACK.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(7001, fin_seq, TCP_FIN | TCP_ACK, 1024, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(210, &mut tx, &mut accepted);
    let ack = tx
        .iter()
        .find_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
        .expect("retransmitted peer FIN in Closing must be ACKed");
    assert_eq!(
        ack.flags & TCP_ACK,
        TCP_ACK,
        "challenge/cumulative ACK flag"
    );
    assert_eq!(ack.ack, 7002, "ACK must cover the consumed peer FIN");

    // Variant: the retransmitted peer FIN also ACKs our FIN
    // (ack = fin_seq + 1). `process_ack` moves Closing -> Closed before
    // the FIN branch runs, so the ACK must still be emitted directly.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(
        7001,
        fin_seq.wrapping_add(1),
        TCP_FIN | TCP_ACK,
        1024,
        &[],
        &[],
    )); // must_use result intentionally ignored (setup side effect only)
    stack.poll(220, &mut tx, &mut accepted);
    let closing_ack = tx
        .iter()
        .find_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
        .expect("peer FIN retransmit that ACKs our FIN must still be ACKed");
    assert_eq!(closing_ack.flags & TCP_ACK, TCP_ACK, "ACK flag");
    assert_eq!(
        closing_ack.ack, 7002,
        "ACK must cover the consumed peer FIN"
    );
    assert_eq!(
        closing_ack.seq,
        fin_seq.wrapping_add(1),
        "ACK must use snd_nxt (our FIN consumed)"
    );
    assert!(
        stack.conns.is_empty(),
        "flow must close once both FINs are ACKed"
    );
}

#[test]
fn in_order_tail_at_window_edge_is_requeued_not_dropped() {
    // Scaled-window case: the advertised window is capped at 65535 by
    // `our_wscale == 0`, not by the buffer, so a straddling segment's tail
    // still fits `max_rcv_buf` and must be re-queued (then drained), not
    // dropped.
    let cfg = TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.rcv_nxt = 5001;
    conn.our_wscale = 0;
    conn.max_rcv_buf = 2 * MIN_TCP_BUF;
    conn.rcv_coalesce = vec![0xab; 65530];
    conn.ooo.clear();
    conn.ooo.insert(5007, b"gh".to_vec());
    conn.ooo_bytes = 2;
    // Advertised window is the 65535 scaling cap, although 65540 buffer
    // bytes are free.
    assert_eq!(conn.rcv_wnd_bytes(), 65535);

    let mut payload = vec![b'x'; 65535];
    payload.extend_from_slice(b"ef");
    assert!(!conn.process_data(5001, &payload), "in-order segment");
    // The 2-byte tail fits the buffer: it is re-queued at the new rcv_nxt
    // and drained in order instead of being discarded.
    assert_eq!(conn.rcv_nxt, 5001 + 65537, "tail bytes must be delivered");
    assert_eq!(conn.rcv_coalesce, b"ef", "delivered tail ends the stream");
    assert!(
        conn.in_order_rcv_bytes() + conn.ooo_bytes <= conn.max_rcv_buf,
        "strict max_rcv_buf bound must hold"
    );
    assert_eq!(
        conn.ooo_bytes,
        conn.ooo.values().map(Vec::len).sum::<usize>(),
        "ooo_bytes must match the queued map footprint"
    );
}

#[test]
fn in_order_tail_at_buffer_full_window_edge_is_dropped() {
    // Buffer-full case: the segment straddles the window edge only because
    // the buffer itself is full, so re-queueing its tail would break the
    // `max_rcv_buf` bound. The tail is dropped for the peer to retransmit.
    let cfg = TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.rcv_nxt = 5001;
    conn.rcv_coalesce = vec![0xab; MIN_TCP_BUF - 6];
    conn.ooo.clear();
    conn.ooo.insert(5007, b"gh".to_vec());
    conn.ooo_bytes = 2;
    assert_eq!(conn.rcv_wnd_bytes(), 4);

    assert!(!conn.process_data(5001, b"abcdef"), "in-order segment");
    assert_eq!(conn.rcv_nxt, 5005, "only accepted bytes advance rcv_nxt");
    assert!(conn.rcv_coalesce.ends_with(b"abcd"));
    assert_eq!(
        conn.ooo.get(&5005),
        None,
        "tail would exceed max_rcv_buf and must be dropped"
    );
    assert_eq!(conn.ooo.get(&5007).map(Vec::as_slice), Some(&b"gh"[..]));
    assert_eq!(conn.ooo_bytes, 2);
    assert!(
        conn.in_order_rcv_bytes() + conn.ooo_bytes <= conn.max_rcv_buf,
        "strict max_rcv_buf bound must hold"
    );
    assert_eq!(
        conn.ooo_bytes,
        conn.ooo.values().map(Vec::len).sum::<usize>(),
        "ooo_bytes must match the queued map footprint"
    );
}

#[test]
fn in_window_rst_gets_challenge_ack_out_of_window_rst_is_silent() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _acc) = handshake(&mut stack, 3000);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Blind RST with seq 0 is outside the receive window (rcv_nxt = 3001):
    // RFC 5961 drops it silently, with no challenge ACK (RFC 5961 §4.2).
    let _ = stack.push_ip_tcp(&make_seg(0, 0, TCP_RST, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(30, &mut tx, &mut accepted);
    let conn = stack
        .conns
        .values()
        .next()
        .expect("flow must survive a blind RST");
    assert_eq!(conn.state, TcpState::Established);
    assert_eq!(
        conn.last_activity_ms, 10,
        "rejected RST must not refresh the idle clock (handshake ACK was pushed after the poll at 10)"
    );
    assert!(
        tx.is_empty(),
        "out-of-window RST must be dropped silently, got {} packets",
        tx.len()
    );

    // An in-window RST at a sequence other than rcv_nxt gets one challenge
    // ACK and the flow stays open.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(3010, 0, TCP_RST, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("flow must survive");
    assert_eq!(conn.state, TcpState::Established);
    assert_eq!(
        conn.last_activity_ms, 10,
        "challenge ACK must not stamp activity"
    );
    assert_eq!(tx.len(), 1, "in-window RST must get a challenge ACK");
    let challenge = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(challenge.flags & TCP_ACK, TCP_ACK);
    assert_eq!(challenge.ack, 3001, "challenge ACK must name rcv_nxt");
    assert_eq!(challenge.seq, srv_nxt, "challenge ACK must use snd_nxt");

    // A burst of in-window RSTs before one poll coalesces to one ACK.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(3011, 0, TCP_RST, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    let _ = stack.push_ip_tcp(&make_seg(3012, 0, TCP_RST, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "RST burst must coalesce to one challenge ACK");
    assert!(stack.conns.values().next().is_some(), "flow must survive");

    // An RST exactly at rcv_nxt is still accepted.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(3001, 0, TCP_RST, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(60, &mut tx, &mut accepted);
    assert!(
        stack.conns.is_empty(),
        "in-sequence RST must close the flow"
    );
}

#[test]
fn ack_beyond_snd_nxt_does_not_poison_window_state() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _acc) = handshake(&mut stack, 4000);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    let (wnd_before, wl2_before) = {
        let conn = stack.conns.values().next().expect("conn");
        (conn.snd_wnd, conn.snd_wl2)
    };

    // ACK far beyond anything sent, with window 0, at the current seg seq.
    let _ = stack.push_ip_tcp(&make_seg(
        4001,
        srv_nxt.wrapping_add(50_000),
        TCP_ACK,
        0,
        &[],
        &[],
    )); // must_use result intentionally ignored (setup side effect only)
    stack.poll(30, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.snd_wnd, wnd_before,
        "future ACK must not shrink the window"
    );
    assert_eq!(
        conn.snd_wl2, wl2_before,
        "future ACK must not poison SND.WL2"
    );

    // The later legitimate window update at the same seg seq still applies.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(4001, srv_nxt, TCP_ACK, 512, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_wnd, 512u32 << conn.peer_wscale);
}

#[test]
fn receive_buffer_is_strictly_bounded_by_max_rcv_buf() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF, // 64 KiB
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, _acc) = handshake(&mut stack, 100);

    // Blast 128 KiB without reading from the relay.
    let mut seq = 101u32;
    let payload = vec![0x42u8; 1024];
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..128 {
        let _ = stack.push_ip_tcp(&make_seg(seq, srv_nxt, TCP_ACK, 1024, &[], &payload)); // must_use result intentionally ignored (setup side effect only)
        seq = seq.wrapping_add(payload.len() as u32);
    }
    stack.poll(50, &mut tx, &mut accepted);

    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.rcv_nxt,
        101 + MIN_TCP_BUF as u32,
        "stack must never accept/ACK bytes past max_rcv_buf"
    );
    assert_eq!(conn.rcv_wnd_bytes(), 0);
    assert!(
        conn.in_order_rcv_bytes() + conn.ooo_bytes <= conn.max_rcv_buf,
        "in-order plus OOO bytes must stay within max_rcv_buf"
    );
    assert_eq!(
        conn.ooo_bytes,
        conn.ooo.values().map(Vec::len).sum::<usize>(),
        "ooo_bytes must match the queued map footprint"
    );
}

#[test]
fn zero_window_persist_probes_and_idle_reclaims_stalled_conn() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, acc) = handshake(&mut stack, 200);
    let (_reader, writer) = acc.stream.into_split();

    // Peer advertises zero window.
    let _ = stack.push_ip_tcp(&make_seg(201, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    // Queue data from relay -> triggers persist timer.
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(b"blocked-by-zero-window");
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "must not transmit into zero window");

    // Advance past INITIAL_RTO_MS -> persist probe must fire.
    stack.poll(40 + INITIAL_RTO_MS, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "persist probe ACK must be emitted");

    // Advance past default idle_timeout_ms -> stalled connection must be reclaimed.
    let idle_timeout_ms = TcpStackConfig::default().idle_timeout_ms as i64;
    drop(writer);
    tx.clear();
    stack.poll(40 + idle_timeout_ms + 1000, &mut tx, &mut accepted);
    assert!(stack.conns.is_empty(), "idle connection must be reclaimed");
}

#[test]
fn zero_window_persist_probes_indefinitely_without_consuming_data_rto_budget() {
    let cfg = TcpStackConfig {
        idle_timeout_ms: 600_000,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 300);
    let (_reader, _writer) = acc.stream.into_split();

    let _ = stack.push_ip_tcp(&make_seg(301, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(b"blocked-by-zero-window");
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "must not transmit into zero window");

    // Far more probes than the retransmit ceiling the data path uses.
    let mut now = 40;
    for probe in 0..40 {
        now += MAX_PERSIST_MS;
        tx.clear();
        stack.poll(now, &mut tx, &mut accepted);
        assert_eq!(tx.len(), 1, "persist probe {probe} must be emitted");
        let conn = stack.conns.values().next().expect("flow stays open");
        assert_eq!(conn.state, TcpState::Established);
        assert_eq!(
            conn.retries, 0,
            "persist probes must not consume the data retransmit budget"
        );
        assert!(
            conn.persist_ms <= MAX_PERSIST_MS,
            "probe spacing must stay capped at MAX_PERSIST_MS"
        );
        if probe >= 4 {
            assert_eq!(
                conn.persist_ms, MAX_PERSIST_MS,
                "probe spacing reaches the cap"
            );
        }
        let probe_seq = parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq;
        assert_eq!(
            probe_seq,
            conn.snd_una.wrapping_sub(1),
            "probe must not advance snd_nxt"
        );
        assert_eq!(conn.snd_nxt, conn.snd_una);
    }
}

#[test]
fn zero_window_persist_probes_are_capped_when_the_peer_keeps_zeroing() {
    let cfg = TcpStackConfig {
        idle_timeout_ms: 3_600_000,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 300);
    let (_reader, _writer) = acc.stream.into_split();

    let _ = stack.push_ip_tcp(&make_seg(301, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(b"blocked-by-zero-window");
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "must not transmit into zero window");

    // The peer answers every probe with another zero-window ACK, so the idle
    // timeout never fires and only the probe cap can reclaim the flow.
    let mut now = 40;
    let mut peer_seq = 302u32;
    for probe in 1..=MAX_PERSIST_PROBES {
        now += MAX_BACKOFF_RTO_MS;
        let snd_una = stack.conns.values().next().expect("conn").snd_una;
        peer_seq = peer_seq.wrapping_add(1);
        let _ = stack.push_ip_tcp(&make_seg(peer_seq, snd_una, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
        tx.clear();
        stack.poll(now, &mut tx, &mut accepted);
        assert_eq!(tx.len(), 1, "probe {probe} must be emitted");
        let seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        assert_eq!(seg.flags, TCP_ACK, "probe {probe} must not reset");
        assert_eq!(seg.seq, snd_una.wrapping_sub(1));
        let conn = stack.conns.values().next().expect("flow stays open");
        assert_eq!(conn.persist_probes, probe);
        assert_eq!(
            conn.retries, 0,
            "persist probes must not consume the data retransmit budget"
        );
    }

    // The probe budget is exhausted: the next expiry resets the flow.
    now += MAX_BACKOFF_RTO_MS;
    peer_seq = peer_seq.wrapping_add(1);
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        peer_seq,
        stack.conns.values().next().expect("c").snd_una,
        TCP_ACK,
        0,
        &[],
        &[],
    ));
    tx.clear();
    stack.poll(now, &mut tx, &mut accepted);
    assert!(
        stack.conns.is_empty(),
        "an exhausted persist budget must reset the flow"
    );
    assert!(
        tx.iter().any(|pkt| parse_ip(pkt)
            .and_then(|ip| parse_tcp(ip.payload))
            .is_some_and(|seg| (seg.flags & TCP_RST) != 0)),
        "expected a TCP RST after the persist probe budget"
    );
}

#[test]
fn data_rto_survives_twenty_retransmits_before_resetting() {
    let cfg = TcpStackConfig {
        idle_timeout_ms: 3_600_000,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, acc) = handshake(&mut stack, 400);
    let (_reader, _writer) = acc.stream.into_split();

    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(b"unacked-rto-payload");
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "queued data must be sent once");

    let mut now = 50;
    for retransmit in 1..=MAX_RETRIES {
        // Step by the live (exponentially backed-off) RTO, not a fixed cap.
        now += stack.conns.values().next().expect("conn").rto_ms;
        tx.clear();
        stack.poll(now, &mut tx, &mut accepted);
        let conn = stack.conns.values().next().expect("flow must survive");
        assert_eq!(conn.retries, retransmit);
        assert!(
            tx.iter().all(|pkt| {
                parse_ip(pkt)
                    .and_then(|ip| parse_tcp(ip.payload))
                    .is_some_and(|seg| (seg.flags & TCP_RST) == 0)
            }),
            "retransmit {retransmit} must not reset the flow"
        );
    }

    // The retransmit budget is now exhausted: the next expiry resets.
    now += stack.conns.values().next().expect("conn").rto_ms;
    tx.clear();
    stack.poll(now, &mut tx, &mut accepted);
    assert!(stack.conns.is_empty(), "exhausted RTO budget must reset");
    assert!(
        tx.iter().any(|pkt| parse_ip(pkt)
            .and_then(|ip| parse_tcp(ip.payload))
            .is_some_and(|seg| (seg.flags & TCP_RST) != 0)),
        "expected a TCP RST after the retransmit budget"
    );
}

#[tokio::test]
async fn unexpected_syn_on_established_flow_resets_old_and_accepts_new() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, acc) = handshake(&mut stack, 500);
    let (mut reader, _writer) = acc.stream.into_split();

    // The local peer restarted and reuses the 4-tuple with a fresh ISN.
    let new_isn = 9_000u32;
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6];
    let _ = stack.push_ip_tcp(&make_seg(new_isn, 0, TCP_SYN, 65_535, &opts, &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    assert_eq!(tx.len(), 2, "expected RST for the stale flow then SYN|ACK");
    let rst = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_ne!(rst.flags & TCP_RST, 0, "stale flow must be reset");
    let syn_ack = parse_tcp(parse_ip(&tx[1]).expect("ip").payload).expect("tcp");
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    let new_srv_isn = syn_ack.seq;

    assert_eq!(stack.conns.len(), 1, "only the new socket may remain");
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.state, TcpState::SynReceived);
    assert_eq!(conn.rcv_nxt, new_isn.wrapping_add(1));
    assert!(
        reader.recv_chunk().await.is_none(),
        "the stale relay stream must close"
    );

    // The new handshake must complete on the same 4-tuple.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        new_isn.wrapping_add(1),
        new_srv_isn.wrapping_add(1),
        TCP_ACK,
        4096,
        &[],
        &[],
    ));
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(accepted.len(), 1, "new flow must be accepted immediately");
}

#[tokio::test]
async fn late_duplicate_syn_keeps_flow_while_a_new_isn_replaces_it() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let client_isn = 700u32;
    let (srv_nxt, acc) = handshake(&mut stack, client_isn);
    let (mut reader, _writer) = acc.stream.into_split();
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6];
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Reordered duplicate of the original SYN (same ISN): challenge ACK only.
    let _ = stack.push_ip_tcp(&make_seg(client_isn, 0, TCP_SYN, 65_535, &opts, &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "a duplicate SYN must get exactly one ACK");
    let challenge = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(challenge.flags, TCP_ACK, "duplicate SYN must not be reset");
    assert_eq!(stack.conns.len(), 1, "the live flow must survive");
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.state, TcpState::Established);
    assert_eq!(conn.rcv_isn, client_isn);
    assert_eq!(conn.rcv_nxt, client_isn.wrapping_add(1));

    // The kept flow still carries data.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        client_isn.wrapping_add(1),
        srv_nxt,
        TCP_ACK,
        1024,
        &[],
        b"still-alive",
    ));
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(
        reader.recv_chunk().await.expect("data").data(),
        b"still-alive"
    );

    // A different ISN means a new connection on the same 4-tuple: RST + SYN|ACK.
    let new_isn = 9_000u32;
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(new_isn, 0, TCP_SYN, 65_535, &opts, &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 2, "expected RST then SYN|ACK");
    let rst = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_ne!(rst.flags & TCP_RST, 0, "the stale flow must be reset");
    let syn_ack = parse_tcp(parse_ip(&tx[1]).expect("ip").payload).expect("tcp");
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.state, TcpState::SynReceived);
    assert_eq!(conn.rcv_isn, new_isn);
    assert!(reader.recv_chunk().await.is_none(), "old relay must close");
}

fn small_buffer_stack() -> ProxyTcpStack {
    ProxyTcpStack::new(TcpStackConfig {
        socket_buffer_bytes: MIN_TCP_BUF,
        ..TcpStackConfig::default()
    })
}

/// Fills the receive path with 64 KiB so the relay channel holds the whole
/// receive buffer and the advertised window is zero.
fn fill_receive_path(stack: &mut ProxyTcpStack, srv_nxt: u32) {
    fill_receive_path_with(stack, srv_nxt, MIN_TCP_BUF);
}

/// Fills the receive path with `bytes` of in-order data and returns the next
/// peer send sequence number. `bytes` must be a multiple of 1024.
fn fill_receive_path_with(stack: &mut ProxyTcpStack, srv_nxt: u32, bytes: usize) -> u32 {
    let payload = vec![0x42u8; 1024];
    let mut seq = 101u32;
    for _ in 0..(bytes / payload.len()) {
        let _ = stack.push_ip_tcp(&make_seg(seq, srv_nxt, TCP_ACK, 1024, &[], &payload)); // must_use result intentionally ignored (setup side effect only)
        seq = seq.wrapping_add(payload.len() as u32);
    }
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    seq
}

#[tokio::test]
async fn dropping_the_relay_reader_releases_in_flight_bytes() {
    let mut stack = small_buffer_stack();
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (reader, _writer) = acc.stream.into_split();
    fill_receive_path(&mut stack, srv_nxt);

    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.in_flight_relay.load(Ordering::Acquire), MIN_TCP_BUF);
    assert_eq!(conn.rcv_wnd_bytes(), 0);

    // The relay dies without reading; the queued bytes must not stay charged.
    drop(reader);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.in_flight_relay.load(Ordering::Acquire),
        0,
        "unread queued chunks must be released on drop"
    );
    assert_eq!(
        conn.rcv_wnd_bytes(),
        MIN_TCP_BUF as u32,
        "the receive window must reopen after the relay closes"
    );
}

#[tokio::test]
async fn dropping_an_unsplit_stream_releases_in_flight_bytes() {
    let mut stack = small_buffer_stack();
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    fill_receive_path(&mut stack, srv_nxt);

    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.in_flight_relay.load(Ordering::Acquire), MIN_TCP_BUF);

    drop(acc.stream);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.in_flight_relay.load(Ordering::Acquire), 0);
    assert_eq!(conn.rcv_wnd_bytes(), MIN_TCP_BUF as u32);
}

#[test]
fn segments_are_processed_on_push_without_a_queue() {
    let drops = Arc::new(DropCounters::default());
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    stack.set_drop_counters(Arc::clone(&drops));

    // Direct processing: the SYN creates the flow and emits its SYN|ACK into
    // `pending_tx` at push time, with no poll in between and no incoming
    // queue that could overflow.
    let syn = make_seg(1000, 0, TCP_SYN, 65_535, &[], &[]);
    assert!(stack.push_ip_tcp(&syn));
    assert_eq!(
        stack.conns.len(),
        1,
        "push must create the flow immediately"
    );
    assert_eq!(
        stack.pending_tx.len(),
        1,
        "the SYN|ACK waits in pending_tx for the next poll"
    );

    // Duplicate SYNs re-send SYN|ACK immediately; still no queue to overflow.
    for _ in 0..4 {
        assert!(stack.push_ip_tcp(&syn));
    }
    assert_eq!(drops.snapshot().tcp_rx_overflow, 0);
    assert_eq!(stack.pending_tx.len(), 5);

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(10, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 5, "poll drains every pending SYN|ACK in order");
    assert_eq!(stack.conns.len(), 1);
    assert!(stack.pending_tx.is_empty(), "poll must drain pending TX");
}

#[test]
fn stale_window_advertisement_cannot_rewind_snd_wnd() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _acc) = handshake(&mut stack, 1000);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    let conn = stack.conns.values().next().expect("conn");
    let window = conn.snd_wnd;
    assert_eq!(conn.snd_wl1, 1001);
    assert_eq!(conn.snd_wl2, srv_nxt);
    assert!(window > 0);

    // Reordered stale ACK: same SEG.SEQ as SND.WL1, older SEG.ACK, zero window.
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        1001,
        srv_nxt.wrapping_sub(1),
        TCP_ACK,
        0,
        &[],
        &[],
    ));
    stack.poll(30, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_wnd, window, "stale ACK must not rewind snd_wnd");

    // A newer segment may still update the window.
    let _ = stack.push_ip_tcp(&make_seg(1002, srv_nxt, TCP_ACK, 512, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_wnd, 512u32 << 6);
    assert_eq!(conn.snd_wl1, 1002);
}

#[tokio::test]
async fn u32_sequence_wraparound_transfers_cleanly() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let client_isn = u32::MAX - 3;
    let (srv_nxt, acc) = handshake(&mut stack, client_isn);
    let (mut reader, _writer) = acc.stream.into_split();

    let seq1 = client_isn.wrapping_add(1); // u32::MAX - 2
    let _ = stack.push_ip_tcp(&make_seg(seq1, srv_nxt, TCP_ACK, 1024, &[], b"123456")); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    let chunk = reader.recv_chunk().await.expect("wrapped data");
    assert_eq!(chunk.data(), b"123456");
}

#[tokio::test]
async fn window_growth_emits_prompt_window_update_ack() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: 1024 * 1024, // 1 MiB -> growth_step = 128 KiB
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 1000);
    let (mut reader, _writer) = acc.stream.into_split();

    // Fill 512 KiB so advertised window drops to 512 KiB (still above reopen_threshold).
    let payload = vec![0x5a_u8; 1024];
    let mut seq = 1001u32;
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..512 {
        let _ = stack.push_ip_tcp(&make_seg(seq, srv_nxt, TCP_ACK, 1024, &[], &payload)); // must_use result intentionally ignored (setup side effect only)
        seq = seq.wrapping_add(payload.len() as u32);
    }
    stack.poll(30, &mut tx, &mut accepted);
    tx.clear();

    // Accept >= 128 KiB from the relay chunks; next poll emits a Window Update ACK.
    let mut drained = 0usize;
    while drained < 300 * 1024 {
        let mut chunk = reader.recv_chunk().await.expect("chunk");
        let len = chunk.len();
        chunk.accept(len);
        drained += len;
    }
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "expected prompt window-update ACK after >=128 KiB accepted"
    );
    let ack_seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack_seg.flags, TCP_ACK);
    assert_eq!(ack_seg.ack, seq);
}

#[tokio::test]
async fn zero_window_persist_probe_acknowledges_the_reopened_window() {
    // The client config derives 512 KiB per direction at 256 flows.
    let cfg = TcpStackConfig {
        socket_buffer_bytes: 512 * 1024,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 1000);
    let (mut reader, _writer) = acc.stream.into_split();

    // Fill the 512 KiB receive buffer so the advertised window reaches zero.
    let payload = vec![0x5a_u8; 1024];
    let mut seq = 1001u32;
    for _ in 0..512 {
        let _ = stack.push_ip_tcp(&make_seg(seq, srv_nxt, TCP_ACK, 1024, &[], &payload)); // must_use result intentionally ignored (setup side effect only)
        seq = seq.wrapping_add(payload.len() as u32);
    }
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.rcv_wnd_bytes(), 0);
    assert_eq!(conn.last_advertised_wnd, 0);

    // One 64 KiB chunk accepted below the one-MSS reopen threshold leaves a
    // sub-MSS window: no unsolicited ACK is expected, so the peer's persist
    // probe remains the backup path that elicits the window update.
    let mut chunk = reader.recv_chunk().await.expect("queued chunk");
    assert_eq!(chunk.len(), RELAY_COALESCE_BYTES);
    assert_eq!(chunk.accept(1024), 1024);
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "small window growth must stay silent");

    let conn = stack.conns.values().next().expect("conn");
    // A persist probe carries the peer's send sequence space: its
    // seq is one before the next byte we expect from it (`rcv_nxt`).
    let probe_seq = conn.rcv_nxt.wrapping_sub(1);
    let unrelated_seq = conn.rcv_nxt.wrapping_sub(2);
    let _ = stack.push_ip_tcp(&make_seg(unrelated_seq, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(45, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "an unrelated seq must not reopen the window");

    let _ = stack.push_ip_tcp(&make_seg(probe_seq, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "persist probe must get one window ACK");
    let ack_seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack_seg.flags, TCP_ACK);
    assert_eq!(ack_seg.seq, srv_nxt);
    assert_eq!(
        ack_seg.window, 8,
        "1024 bytes scaled by 128 must be advertised"
    );

    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(probe_seq, srv_nxt, TCP_ACK, 0, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(60, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "repeated must not flood window ACKs");
}

#[tokio::test]
async fn window_stays_closed_after_relay_read_until_upstream_accepts() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: 128 * 1024,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    let next_seq = fill_receive_path_with(&mut stack, srv_nxt, 128 * 1024);

    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.in_flight_relay.load(Ordering::Acquire), 128 * 1024);
    assert_eq!(conn.rcv_wnd_bytes(), 0);
    assert_eq!(conn.last_advertised_wnd, 0);

    // Reading the first guarded chunk must not reopen the advertised window.
    let mut chunk = reader.recv_chunk().await.expect("first chunk");
    assert_eq!(chunk.len(), RELAY_COALESCE_BYTES);
    assert_eq!(
        stack
            .conns
            .values()
            .next()
            .expect("conn")
            .in_flight_relay
            .load(Ordering::Acquire),
        128 * 1024,
        "relay read must hold the chunk's full credit"
    );
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    // Duplicate data forces a flow poll and a fresh ACK; the window must
    // still be advertised as zero without an upstream acceptance.
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        101,
        srv_nxt,
        TCP_ACK,
        1024,
        &[],
        &[0x42u8; 1024],
    ));
    stack.poll(40, &mut tx, &mut accepted);
    let ack = tx
        .iter()
        .find_map(|pkt| parse_tcp(parse_ip(pkt).expect("ip").payload))
        .expect("duplicate data must elicit an ACK");
    assert_eq!(
        ack.window, 0,
        "reading the chunk alone must not reopen the advertised window"
    );

    // Accepting 4 KiB reopens the window at the byte-aligned amount, far below
    // the old max_rcv_buf/4 (32 KiB) threshold.
    assert_eq!(chunk.accept(4096), 4096);
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "credit accept must emit one window-update ACK");
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert_eq!(ack.window, 32, "4 KiB scaled by 128 must be advertised");
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.in_flight_relay.load(Ordering::Acquire),
        128 * 1024 - 4096
    );
    assert_eq!(conn.last_advertised_wnd, 4096);
    assert_eq!(next_seq, 101 + 128 * 1024);
}

#[tokio::test]
async fn zero_window_reopens_promptly_at_one_mss() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: 128 * 1024,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    let next_seq = fill_receive_path_with(&mut stack, srv_nxt, 128 * 1024);
    let mss = stack.conns.values().next().expect("conn").mss;
    assert_eq!(
        stack
            .conns
            .values()
            .next()
            .expect("conn")
            .last_advertised_wnd,
        0
    );

    // Accept two MSS: at least one full segment fits, but still far below the
    // old max_rcv_buf/4 (32 KiB) threshold and without any persist probe.
    let accepted = mss * 2;
    assert!(accepted >= mss && accepted < 128 * 1024 / 4);
    let mut chunk = reader.recv_chunk().await.expect("first chunk");
    assert_eq!(chunk.accept(accepted), accepted);
    let mut tx = Vec::new();
    let mut accepted_streams = Vec::new();
    stack.poll(40, &mut tx, &mut accepted_streams);
    assert_eq!(
        tx.len(),
        1,
        "zero-window must reopen promptly after one MSS without a persist probe"
    );
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert!(ack.window > 0, "reopened window must be advertised");

    // The peer's next segment fits the reopened window and is accepted.
    let payload = vec![0x99u8; mss];
    let _ = stack.push_ip_tcp(&make_seg(next_seq, srv_nxt, TCP_ACK, 1024, &[], &payload)); // must_use result intentionally ignored (setup side effect only)
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted_streams);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.rcv_nxt, next_seq.wrapping_add(mss as u32));
    assert_eq!(conn.ooo_bytes, 0);
    assert_eq!(
        conn.in_flight_relay.load(Ordering::Acquire),
        128 * 1024 - accepted + mss
    );
}

#[tokio::test]
async fn sub_mss_credit_release_does_not_emit_tiny_window_updates() {
    let mut stack = small_buffer_stack();
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    let next_seq = fill_receive_path_with(&mut stack, srv_nxt, MIN_TCP_BUF);
    let conn = stack.conns.values().next().expect("conn");
    let mss = conn.mss;
    let wscale = conn.our_wscale;
    let quantum = 1u32 << wscale;
    let scaled_mss = (mss as u32).div_ceil(quantum) * quantum;
    assert!(
        scaled_mss > mss as u32,
        "test must exercise a non-quantized MSS (mss={mss}, quantum={quantum})"
    );
    let mut chunk = reader.recv_chunk().await.expect("chunk");
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    let first = mss / 3;
    assert_eq!(chunk.accept(first), first);
    stack.poll(40, &mut tx, &mut accepted);
    assert!(
        tx.is_empty(),
        "sub-MSS credit release must not emit a tiny window update"
    );

    let to_one_mss = mss - first;
    assert_eq!(chunk.accept(to_one_mss), to_one_mss);
    stack.poll(50, &mut tx, &mut accepted);
    assert!(
        tx.is_empty(),
        "one unscaled MSS still rounds below mss on the wire (floor(mss/quantum)*quantum)"
    );

    let to_scaled_threshold = (scaled_mss - mss as u32) as usize;
    assert_eq!(chunk.accept(to_scaled_threshold), to_scaled_threshold);
    stack.poll(55, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "the first wire window at least one MSS must emit exactly one window update"
    );
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert_eq!(ack.window as u32, scaled_mss >> wscale);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.last_advertised_wnd, scaled_mss);

    // A later pure ACK forces another flow poll while the window sits in the
    // rounded band; it must not repeat the same window update.
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(next_seq, srv_nxt, TCP_ACK, 1024, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(60, &mut tx, &mut accepted);
    assert!(
        tx.is_empty(),
        "no repeated window update while the wire window is unchanged"
    );
}

async fn assert_growth_threshold(buffer_bytes: usize, fill_bytes: usize, growth_step: usize) {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: buffer_bytes,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    let _ = fill_receive_path_with(&mut stack, srv_nxt, fill_bytes);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.last_advertised_wnd as usize, buffer_bytes - fill_bytes);

    let mut chunk = reader.recv_chunk().await.expect("chunk");
    assert_eq!(chunk.len(), fill_bytes);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    let below = growth_step - 128;
    assert_eq!(chunk.accept(below), below);
    stack.poll(40, &mut tx, &mut accepted);
    assert!(
        tx.is_empty(),
        "growth below the eighth threshold must stay silent"
    );

    assert_eq!(chunk.accept(128), 128);
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "growth at the eighth threshold must emit one window update"
    );
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    let expected_wnd = (buffer_bytes - fill_bytes + growth_step) as u32;
    assert_eq!(ack.window as u32, expected_wnd >> 7);
}

#[tokio::test]
async fn ordinary_window_growth_uses_eighth_threshold() {
    assert_growth_threshold(128 * 1024, 32 * 1024, 16 * 1024).await;
    assert_growth_threshold(64 * 1024, 16 * 1024, 8 * 1024).await;
}

#[tokio::test]
async fn credit_release_wakes_stack_without_upstream_ack() {
    let mut stack = small_buffer_stack();
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    fill_receive_path(&mut stack, srv_nxt);

    // No incoming packet and no upstream ACK: only the credit release wakes.
    let mut chunk = reader.recv_chunk().await.expect("chunk");
    assert_eq!(chunk.len(), MIN_TCP_BUF);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "relay read alone must emit no packet");

    chunk.accept(4096);
    let mut tx = Vec::new();
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "credit release alone must wake the flow and emit a window update"
    );
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert_eq!(ack.window, 32);
    assert_eq!(ack.ack, 101 + MIN_TCP_BUF as u32);
}

#[tokio::test]
async fn failed_write_or_abort_releases_credit() {
    let mut stack = small_buffer_stack();
    let (srv_nxt, acc) = handshake(&mut stack, 100);
    let (mut reader, _writer) = acc.stream.into_split();
    fill_receive_path(&mut stack, srv_nxt);
    let chunk = reader.recv_chunk().await.expect("chunk");
    assert_eq!(chunk.len(), MIN_TCP_BUF);

    // Simulate an upstream write failure/abort: dropping the chunk releases
    // its credit without upstream acceptance.
    drop(chunk);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.in_flight_relay.load(Ordering::Acquire), 0);
    assert_eq!(conn.rcv_wnd_bytes(), MIN_TCP_BUF as u32);

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "dropped credit must reopen the window");
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert_eq!(ack.window as usize, MIN_TCP_BUF >> 7);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.last_advertised_wnd, MIN_TCP_BUF as u32);
}

#[tokio::test]
async fn reset_all_emits_rst_and_closes_relay_streams() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, acc) = handshake(&mut stack, 4000);
    let (mut reader, _writer) = acc.stream.into_split();

    let mut tx = Vec::new();
    stack.reset_all(&mut tx);
    assert!(stack.conns.is_empty());
    assert_eq!(tx.len(), 1);
    let rst = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_ne!(rst.flags & TCP_RST, 0, "expected TCP RST on reset_all");
    assert!(
        reader.recv_chunk().await.is_none(),
        "relay stream must close"
    );
}

#[tokio::test]
async fn ipv6_tcp_handshake_data_and_fin() {
    let src6: IpAddr = "fd00:be:a::1".parse().expect("src6");
    let dst6: IpAddr = "2001:db8::1".parse().expect("dst6");
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());

    let syn = build_ip_tcp_packet_slices(
        src6,
        44_000,
        dst6,
        443,
        9000,
        0,
        TCP_SYN,
        65535,
        &[2, 4, 0x05, 0xa0, 1, 3, 3, 6],
        &[],
        &[],
    )
    .expect("v6 syn");
    let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(10, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1);
    let syn_ack_ip = parse_ip(&tx[0]).expect("v6 ip");
    assert_eq!(syn_ack_ip.src_ip, dst6);
    assert_eq!(syn_ack_ip.dst_ip, src6);
    let syn_ack = parse_tcp(syn_ack_ip.payload).expect("v6 syn-ack");
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);

    let ack_data = build_ip_tcp_packet_slices(
        src6,
        44_000,
        dst6,
        443,
        9001,
        syn_ack.seq.wrapping_add(1),
        TCP_ACK | TCP_PSH,
        1024,
        &[],
        b"hello-ipv6",
        &[],
    )
    .expect("v6 data");
    tx.clear();
    let _ = stack.push_ip_tcp(&ack_data); // must_use result intentionally ignored (setup side effect only)
    stack.poll(20, &mut tx, &mut accepted);
    assert_eq!(accepted.len(), 1);

    let (mut reader, mut writer) = accepted.pop().expect("acc").stream.into_split();
    assert_eq!(
        reader.recv_chunk().await.expect("data").data(),
        b"hello-ipv6"
    );

    writer
        .send_chunk(b"reply-ipv6".to_vec())
        .await
        .expect("send");
    writer.shutdown();
    tx.clear();
    stack.poll(30, &mut tx, &mut accepted);
    assert!(tx.iter().any(|p| {
        parse_ip(p)
            .and_then(|ip| parse_tcp(ip.payload))
            .is_some_and(|seg| seg.payload == b"reply-ipv6")
    }));
}

#[tokio::test]
async fn zero_window_reopens_without_wscale() {
    let cfg = TcpStackConfig {
        socket_buffer_bytes: 4 * 1024 * 1024,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    // SYN with MSS only (no RFC 7323 WScale -> our_wscale == 0, effective_max_wnd == 65_535).
    let opts = [2, 4, 0x05, 0xb4];
    let _ = stack.push_ip_tcp(&make_seg(1000, 0, TCP_SYN, 65535, &opts, &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(10, &mut tx, &mut accepted);
    let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    let srv_nxt = syn_ack.seq.wrapping_add(1);
    let _ = stack.push_ip_tcp(&make_seg(1001, srv_nxt, TCP_ACK, 65535, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    tx.clear();
    stack.poll(20, &mut tx, &mut accepted);
    let (_reader, _writer) = accepted.pop().expect("acc").stream.into_split();

    // Simulate last advertised window = 0 while current_wnd is now full (65_535).
    let conn = stack.conns.values_mut().next().expect("conn");
    assert_eq!(conn.our_wscale, 0);
    conn.last_advertised_wnd = 0;
    conn.need_ack = false;
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx.clear();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "zero-window must reopen even when our_wscale == 0"
    );
}

#[test]
fn syn_rejected_with_rst_ack_when_at_max_connections() {
    let cfg = TcpStackConfig {
        max_connections: 1,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let (_srv_nxt, _acc) = handshake(&mut stack, 1000);
    assert_eq!(stack.conns.len(), 1);

    let syn_seq = 7777u32;
    let second_src_port = SRC_PORT + 1;
    let syn = build_ip_tcp_packet_slices(
        SRC_IP,
        second_src_port,
        DST_IP,
        DST_PORT,
        syn_seq,
        0,
        TCP_SYN,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("build second syn");
    let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);

    assert!(accepted.is_empty());
    assert_eq!(stack.conns.len(), 1);
    assert_eq!(tx.len(), 1, "expected immediate RST|ACK for rejected SYN");
    let ip = parse_ip(&tx[0]).expect("ip");
    assert_eq!(ip.src_ip, DST_IP);
    assert_eq!(ip.dst_ip, SRC_IP);
    let rst = parse_tcp(ip.payload).expect("tcp");
    assert_eq!(rst.src_port, DST_PORT);
    assert_eq!(rst.dst_port, second_src_port);
    assert_eq!(rst.flags, TCP_RST | TCP_ACK);
    assert_eq!(rst.seq, 0);
    assert_eq!(rst.ack, syn_seq.wrapping_add(1));
}

#[tokio::test]
async fn failed_dial_abort_resets_early_acked_bytes() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, acc) = handshake(&mut stack, 6000);
    let (mut reader, mut writer) = acc.stream.into_split();

    // Application data can arrive while the upstream dial is still pending.
    // The local stack ACKs it and hands it to the relay.
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        6001,
        srv_nxt,
        TCP_ACK | TCP_PSH,
        65535,
        &[],
        b"POST /",
    ));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "early bytes must be ACKed locally");
    let ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack.flags, TCP_ACK);
    assert_eq!(ack.ack, 6001 + 6);
    assert_eq!(
        reader.recv_chunk().await.expect("early bytes").data(),
        b"POST /"
    );

    // The engine calls `abort()` when the upstream dial fails or times out.
    writer.abort();
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert!(stack.conns.is_empty(), "failed dial must not hang the flow");
    assert_eq!(tx.len(), 1, "failed dial must emit one RST");
    let rst = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(rst.flags, TCP_RST | TCP_ACK);
    assert_eq!(rst.flags & TCP_FIN, 0, "a failed dial must not send FIN");
    assert_eq!(rst.seq, srv_nxt);
    assert_eq!(rst.ack, 6001 + 6);
}

#[tokio::test]
async fn dirty_queue_avoids_polling_idle_flows_and_tracks_earliest_deadline() {
    let cfg = TcpStackConfig {
        max_connections: 64,
        idle_timeout_ms: 10_000,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let mut streams = Vec::new();
    let mut srv_nxts = Vec::new();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Establish 32 flows staggered by 100 ms each (last_activity_ms = 1000 + i * 100).
    for i in 0u16..32 {
        let port = SRC_PORT + i;
        let now = 1000 + i64::from(i) * 100;
        let syn = build_ip_tcp_packet_slices(
            SRC_IP,
            port,
            DST_IP,
            DST_PORT,
            1000,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        tx.clear();
        stack.poll(now, &mut tx, &mut accepted);
        let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
        let srv_nxt = syn_ack.seq.wrapping_add(1);
        let ack = build_ip_tcp_packet_slices(
            SRC_IP,
            port,
            DST_IP,
            DST_PORT,
            1001,
            srv_nxt,
            TCP_ACK,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("ack");
        let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
        tx.clear();
        stack.poll(now, &mut tx, &mut accepted);
        srv_nxts.push(srv_nxt);
        streams.push(accepted.pop().expect("accepted").stream.into_split());
    }
    assert_eq!(stack.conns.len(), 32);

    // Earliest deadline is flow 0 at 1000 + 10_000 = 11_000.
    assert_eq!(stack.poll_delay_ms(5000), Some(6000));

    // Wake only flow 5 via relay writer -> poll must touch ONLY flow 5, not the 31 idle flows.
    streams[5]
        .1
        .send_chunk(b"only-flow-5".to_vec())
        .await
        .expect("send");
    tx.clear();
    stack.poll(5100, &mut tx, &mut accepted);
    assert_eq!(
        stack.last_poll_count, 1,
        "idle flows must not be re-polled on single-flow wakeup"
    );
    assert_eq!(tx.len(), 1);
    // Flow 5 now has an RTO deadline at 5100 + INITIAL_RTO_MS = 5300 (earlier than flow 0's 11_000).
    assert_eq!(stack.poll_delay_ms(5100), Some(INITIAL_RTO_MS as u64));

    // ACK flow 5's data so its RTO clears; earliest deadline must lazily return to flow 0 (11_000).
    let ack5 = build_ip_tcp_packet_slices(
        SRC_IP,
        SRC_PORT + 5,
        DST_IP,
        DST_PORT,
        1001,
        srv_nxts[5].wrapping_add(11),
        TCP_ACK,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("ack5");
    let _ = stack.push_ip_tcp(&ack5); // must_use result intentionally ignored (setup side effect only)
    tx.clear();
    stack.poll(5150, &mut tx, &mut accepted);
    assert_eq!(stack.last_poll_count, 1);
    assert_eq!(stack.poll_delay_ms(5150), Some(11_000 - 5150));

    // reset_all must clear conns, dirty queue, and timers cleanly.
    tx.clear();
    stack.reset_all(&mut tx);
    assert!(stack.conns.is_empty());
    assert_eq!(tx.len(), 32);
    assert_eq!(stack.poll_delay_ms(5200), None);
}

#[tokio::test]
async fn data_arriving_in_close_wait_and_last_ack_emits_cumulative_ack() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, acc) = handshake(&mut stack, 2000);
    let (_reader, mut writer) = acc.stream.into_split();

    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Peer sends data ("abc") + FIN -> state transitions to CloseWait, rcv_nxt = 2005.
    let _ = stack.push_ip_tcp(&make_seg(
        // must_use result intentionally ignored (setup side effect only)
        2001,
        srv_nxt,
        TCP_ACK | TCP_FIN,
        1024,
        &[],
        b"abc",
    ));
    stack.poll(30, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.state, TcpState::CloseWait);
    assert_eq!(conn.rcv_nxt, 2005);

    // Retransmitted/duplicate data arrives in CloseWait -> must emit cumulative ACK (ack = 2005).
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(2001, srv_nxt, TCP_ACK, 1024, &[], b"abc")); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "expected cumulative ACK in CloseWait");
    let ack_cw = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack_cw.flags, TCP_ACK);
    assert_eq!(ack_cw.ack, 2005);
    assert_eq!(stack.conns.values().next().expect("conn").rcv_nxt, 2005);

    // Relay shuts down write side -> stack sends FIN and transitions to LastAck.
    writer.shutdown();
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(
        stack.conns.values().next().expect("conn").state,
        TcpState::LastAck
    );

    // Retransmitted/duplicate data arrives in LastAck -> must emit cumulative ACK (ack = 2005).
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(2001, srv_nxt, TCP_ACK, 1024, &[], b"abc")); // must_use result intentionally ignored (setup side effect only)
    stack.poll(60, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "expected cumulative ACK in LastAck");
    let ack_la = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(ack_la.flags, TCP_ACK);
    assert_eq!(ack_la.ack, 2005);
    assert_eq!(stack.conns.values().next().expect("conn").rcv_nxt, 2005);
}

#[test]
fn custom_handshake_and_idle_timeouts_take_effect() {
    let cfg = TcpStackConfig {
        handshake_timeout_ms: 1_500,
        idle_timeout_ms: 4_000,
        ..TcpStackConfig::default()
    };
    let mut stack = ProxyTcpStack::new(cfg);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // 1. Half-open SYN expires at custom handshake_timeout_ms (1_500 ms), not 10_000 ms.
    // The SYN is processed on push at the stack clock (last poll, initially
    // 0), so its deadline is 0 + 1_500.
    let _ = stack.push_ip_tcp(&make_seg(100, 0, TCP_SYN, 65535, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(100, &mut tx, &mut accepted);
    assert_eq!(stack.conns.len(), 1);
    tx.clear();
    stack.poll(1499, &mut tx, &mut accepted);
    assert_eq!(stack.conns.len(), 1);
    tx.clear();
    stack.poll(1500, &mut tx, &mut accepted);
    assert!(
        stack.conns.is_empty(),
        "half-open handshake must expire at custom handshake_timeout_ms"
    );

    // 2. Established connection expires at custom idle_timeout_ms (4_000 ms), not 300_000 ms.
    let (_srv_nxt, _acc) = handshake(&mut stack, 500);
    assert_eq!(stack.conns.len(), 1);
    // `handshake()` pushes its ACK after its poll at 10, so the segment
    // stamps activity at 10 and the idle deadline is 4010.
    assert_eq!(stack.poll_delay_ms(20), Some(3_990));
    tx.clear();
    stack.poll(4009, &mut tx, &mut accepted);
    assert_eq!(stack.conns.len(), 1);
    tx.clear();
    stack.poll(4010, &mut tx, &mut accepted);
    assert!(
        stack.conns.is_empty(),
        "established connection must expire at custom idle_timeout_ms"
    );
    assert_eq!(tx.len(), 1, "idle expiration must emit RST");
    let rst = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_ne!(rst.flags & TCP_RST, 0);
}

#[test]
fn large_burst_is_processed_on_push_and_drains_at_poll() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _acc) = handshake(&mut stack, 1000);

    // Push one burst well beyond the old incoming-queue shrink thresholds.
    // Direct processing folds it into flow state at push time, so the
    // receive sequence has already advanced before any poll runs and no
    // burst-sized incoming buffer is retained.
    let payload = vec![0x11u8; 1200];
    let mut seq = 1001u32;
    for _ in 0..512 {
        assert!(stack.push_ip_tcp(&make_seg(seq, srv_nxt, TCP_ACK, 65535, &[], &payload)));
        seq = seq.wrapping_add(payload.len() as u32);
    }
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.rcv_nxt, seq, "burst must be folded in at push time");

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(50, &mut tx, &mut accepted);
    assert!(stack.pending_tx.is_empty(), "poll must drain pending TX");
}

#[test]
fn tx_buf_pool_recycles_within_bounds_and_clears_stale_bytes() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    // Oversized buffer must be rejected.
    stack.recycle_tx_buf(vec![0xAA; TX_BUF_MAX_RETAIN_CAP + 1]);
    assert!(stack.tx_buf_pool.is_empty());

    // Pool caps at TX_BUF_POOL_MAX entries.
    for _ in 0..(TX_BUF_POOL_MAX + 16) {
        stack.recycle_tx_buf(vec![0xFF; 1500]);
    }
    assert_eq!(stack.tx_buf_pool.len(), TX_BUF_POOL_MAX);

    // Reusing a dirty buffer must produce an identical packet to a fresh allocation.
    let mut dirty = vec![0xDE; 1500];
    let ptr = dirty.as_ptr();
    assert!(build_ip_tcp_packet_slices_into(
        &mut dirty,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        443,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        50000,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        1024,
        &[],
        b"hello ",
        b"world",
    ));
    assert_eq!(dirty.as_ptr(), ptr, "buffer capacity must be reused");
    let fresh = build_ip_tcp_packet_slices(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        443,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        50000,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        1024,
        &[],
        b"hello ",
        b"world",
    )
    .expect("fresh packet");
    assert_eq!(dirty, fresh);

    // Same stale-byte check for IPv6 packets.
    let mut dirty6 = vec![0xCD; 1500];
    let ptr6 = dirty6.as_ptr();
    let src6 = IpAddr::V6("2001:db8::2".parse().expect("ipv6"));
    let dst6 = IpAddr::V6("2001:db8::1".parse().expect("ipv6"));
    assert!(build_ip_tcp_packet_slices_into(
        &mut dirty6,
        src6,
        443,
        dst6,
        50001,
        3000,
        4000,
        TCP_ACK | TCP_PSH,
        2048,
        &[],
        b"ipv6-",
        b"reuse",
    ));
    assert_eq!(dirty6.as_ptr(), ptr6, "IPv6 buffer capacity must be reused");
    let fresh6 = build_ip_tcp_packet_slices(
        src6,
        443,
        dst6,
        50001,
        3000,
        4000,
        TCP_ACK | TCP_PSH,
        2048,
        &[],
        b"ipv6-",
        b"reuse",
    )
    .expect("fresh ipv6 packet");
    assert_eq!(dirty6, fresh6);
}

#[test]
fn a_full_window_is_emitted_in_bounded_bursts_and_continued_on_the_next_poll() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, stream) = handshake(&mut stack, 1000);
    let (_reader, _writer) = stream.stream.into_split();
    let conn = stack.conns.values_mut().next().expect("conn");
    let mss = conn.mss;
    assert!(mss >= 536, "the handshake negotiates a usable MSS");
    let burst = FLOW_TX_SEGMENTS_PER_POLL * mss;
    // Two polls' worth of queued data.
    conn.tx_buf.extend(std::iter::repeat_n(0x5a, 2 * burst));

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    // A fresh ACK opens a large peer window and puts the flow in the batch.
    let _ = stack.push_ip_tcp(&make_seg(1001, srv_nxt, TCP_ACK, 65_535, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        FLOW_TX_SEGMENTS_PER_POLL,
        "one flow must not emit more than its bounded burst per poll"
    );
    assert!(
        tx.len() * mss <= FLOW_TX_BYTES_PER_POLL,
        "the burst must also respect the per-poll byte bound"
    );
    let conn = stack.conns.values().next().expect("conn");
    let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
    assert_eq!(in_flight, FLOW_TX_SEGMENTS_PER_POLL * mss);

    // The remaining window continues on the next poll without a new packet:
    // `flush_tx` re-queues a capped flow so it is not stranded until the RTO.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        FLOW_TX_SEGMENTS_PER_POLL,
        "the next poll continues the capped flow"
    );
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.snd_nxt.wrapping_sub(conn.snd_una) as usize,
        2 * FLOW_TX_SEGMENTS_PER_POLL * mss,
        "all queued data is in flight after two bounded polls"
    );

    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    assert!(
        tx.is_empty(),
        "a drained flow must not keep re-queueing itself"
    );
}

#[test]
fn flow_tx_byte_cap_stops_emission_below_segment_cap_with_large_mss() {
    // C-33: with an 8192-byte MSS the 256 KiB byte cap binds long before
    // the 128-segment cap (32 segments), and the capped flow continues
    // on the next poll instead of stalling until an ACK/RTO.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, stream) = handshake(&mut stack, 1000);
    let (_reader, _writer) = stream.stream.into_split();
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.mss = 8192;
    conn.tx_buf
        .extend(std::iter::repeat_n(0x5a, 2 * FLOW_TX_BYTES_PER_POLL));

    let expected_segments = FLOW_TX_BYTES_PER_POLL / 8192;
    assert!(
        expected_segments < FLOW_TX_SEGMENTS_PER_POLL,
        "test setup: byte cap must bind before the segment cap"
    );

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    let _ = stack.push_ip_tcp(&make_seg(1001, srv_nxt, TCP_ACK, 65_535, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        expected_segments,
        "byte cap must stop emission at {expected_segments} large segments"
    );
    let payload_bytes: usize = tx
        .iter()
        .map(|pkt| {
            parse_tcp(parse_ip(pkt).expect("ip").payload)
                .expect("tcp")
                .payload
                .len()
        })
        .sum();
    assert_eq!(
        payload_bytes, FLOW_TX_BYTES_PER_POLL,
        "one poll must emit exactly the byte-capped burst"
    );
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.snd_nxt.wrapping_sub(conn.snd_una) as usize,
        FLOW_TX_BYTES_PER_POLL
    );

    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        expected_segments,
        "the capped remainder must continue on the next poll"
    );
}

#[test]
fn syn_at_capacity_evicts_the_oldest_stale_flow_on_the_first_attempt() {
    const FILL: u16 = 64;
    let mut stack = ProxyTcpStack::new(TcpStackConfig {
        max_connections: FILL as usize,
        ..TcpStackConfig::mobile()
    });
    let drops = Arc::new(DropCounters::default());
    stack.set_drop_counters(Arc::clone(&drops));

    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    for port in 0..FILL {
        push_from_port(&mut stack, 40_000 + port, 1000, TCP_SYN, 65_535);
    }
    stack.poll(10, &mut tx, &mut accepted);
    assert_eq!(stack.conns.len(), FILL as usize, "the table is full");

    let probe_now = 200_000i64;
    for conn in stack.conns.values_mut() {
        conn.state = TcpState::Established;
        conn.state_deadline_ms = None;
        conn.heap_deadline_ms = None;
        conn.last_activity_ms = probe_now;
    }
    let stale_flow = *stack.conns.keys().next().expect("a filler flow");
    let stale = stack.conns.get_mut(&stale_flow).expect("stale flow");
    stale.state = TcpState::CloseWait;
    stale.last_activity_ms = 0;

    // One SYN finds the only eligible victim, however large the table is: the
    // scan is a full pass, not a rotating candidate window that could miss it.
    // Poll at the probe time first so the stack clock (stamped on push) is
    // the probe time, as in the engine loop.
    stack.poll(probe_now, &mut tx, &mut accepted);
    tx.clear();
    push_from_port(&mut stack, 41_000, 5000, TCP_SYN, 65_535);
    stack.poll(probe_now, &mut tx, &mut accepted);
    assert!(
        !stack.conns.contains_key(&stale_flow),
        "the stale flow is gone"
    );
    assert_eq!(
        stack.last_evict_candidates, FILL as usize,
        "the first SYN examines the whole table and finds the victim"
    );
    assert_eq!(
        stack.conns.len(),
        FILL as usize,
        "the evicted slot is reused by the new SYN"
    );
    assert_eq!(
        drops.tcp_limit.get(),
        0,
        "an evictable stale flow must never cost a tcp_limit drop"
    );
    let rst_count = tx
        .iter()
        .filter(|p| (parse_tcp(parse_ip(p).unwrap().payload).unwrap().flags & TCP_RST) != 0)
        .count();
    assert_eq!(
        rst_count, 1,
        "exactly one RST (the victim) and no spurious SYN resets"
    );
}

#[test]
fn soft_eviction_prefers_closing_then_stale_syn_then_idle_established_and_never_active() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig {
        max_connections: 2,
        ..TcpStackConfig::mobile()
    });
    let drops = Arc::new(DropCounters::default());
    stack.set_drop_counters(Arc::clone(&drops));

    let client = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    let server = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Admit two active Established flows (ports 40001 and 40002).
    for (port, seq) in [(40001u16, 1000u32), (40002u16, 2000u32)] {
        let syn = build_ip_tcp_packet_slices(
            client,
            port,
            server,
            443,
            seq,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        stack.poll(100, &mut tx, &mut accepted);
        let syn_ack_pkt = tx.pop().expect("synack");
        let syn_ack = parse_tcp(parse_ip(&syn_ack_pkt).unwrap().payload).unwrap();
        let ack = build_ip_tcp_packet_slices(
            client,
            port,
            server,
            443,
            seq + 1,
            syn_ack.seq + 1,
            TCP_ACK,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("ack");
        let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
        stack.poll(100, &mut tx, &mut accepted);
    }
    assert_eq!(stack.conns.len(), 2);

    // Both flows are fresh (<60 s idle): a 3rd SYN must NOT evict them.
    let syn3 = build_ip_tcp_packet_slices(
        client,
        40003,
        server,
        443,
        3000,
        0,
        TCP_SYN,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("syn3");
    let _ = stack.push_ip_tcp(&syn3); // must_use result intentionally ignored (setup side effect only)
    stack.poll(200, &mut tx, &mut accepted);
    assert_eq!(stack.conns.len(), 2);
    assert_eq!(drops.tcp_limit.get(), 1);
    tx.clear();

    // Mark flow 40001 as Closing (FinWait2) and keep 40002 active with queued tx_buf.
    let flow1: FlowKey = (client, 40001, server, 443);
    let flow2: FlowKey = (client, 40002, server, 443);
    let aborted1 = Arc::clone(&stack.conns.get(&flow1).unwrap().aborted);
    stack.conns.get_mut(&flow1).unwrap().state = TcpState::FinWait2;
    stack.conns.get_mut(&flow1).unwrap().last_activity_ms = 300 - SOFT_EVICT_ESTABLISHED_IDLE_MS;
    stack
        .conns
        .get_mut(&flow2)
        .unwrap()
        .tx_buf
        .extend(b"active");

    // Now a 3rd SYN evicts the Closing flow1, sends RST, sets aborted, and admits 40003.
    stack.poll(300, &mut tx, &mut accepted);
    tx.clear();
    let _ = stack.push_ip_tcp(&syn3); // must_use result intentionally ignored (setup side effect only)
    stack.poll(300, &mut tx, &mut accepted);
    assert!(
        aborted1.load(Ordering::Acquire),
        "evicted flow must be marked aborted"
    );
    assert!(
        !stack.conns.contains_key(&flow1),
        "closing flow must be evicted first"
    );
    assert!(stack.conns.contains_key(&flow2), "active flow must survive");
    assert!(stack.conns.contains_key(&(client, 40003, server, 443)));
    assert_eq!(drops.tcp_limit.get(), 1, "eviction avoids tcp_limit drop");
    assert!(
        tx.iter()
            .any(|p| (parse_tcp(parse_ip(p).unwrap().payload).unwrap().flags & TCP_RST) != 0),
        "evicted flow must emit RST"
    );
    tx.clear();

    // Flow 40003 is SynReceived; after >=3 s it becomes Tier-2 evictable while
    // active flow2 (with buffered data) still cannot be evicted.
    let syn4 = build_ip_tcp_packet_slices(
        client,
        40004,
        server,
        443,
        4000,
        0,
        TCP_SYN,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("syn4");
    stack.poll(300 + SOFT_EVICT_SYN_MIN_AGE_MS, &mut tx, &mut accepted);
    tx.clear();
    let _ = stack.push_ip_tcp(&syn4); // must_use result intentionally ignored (setup side effect only)
    stack.poll(300 + SOFT_EVICT_SYN_MIN_AGE_MS, &mut tx, &mut accepted);
    assert!(!stack.conns.contains_key(&(client, 40003, server, 443)));
    assert!(stack.conns.contains_key(&flow2));
    assert!(stack.conns.contains_key(&(client, 40004, server, 443)));

    // A buffered, stalled CloseWait is not a tier-1 victim. When an idle
    // established flow is available, that flow yields its slot instead.
    let close_wait_flow: FlowKey = (client, 40004, server, 443);
    let conn = stack
        .conns
        .get_mut(&close_wait_flow)
        .expect("close wait flow");
    conn.state = TcpState::CloseWait;
    conn.state_deadline_ms = None;
    conn.tx_buf.extend(b"unacked-download-tail");
    conn.snd_wnd = 0; // peer's zero window keeps the tail buffered
    let idle_at = 300 + SOFT_EVICT_SYN_MIN_AGE_MS;
    let conn = stack.conns.get_mut(&flow2).expect("idle flow");
    conn.tx_buf.clear();
    conn.last_activity_ms = idle_at;

    let syn5 = build_ip_tcp_packet_slices(
        client,
        40005,
        server,
        443,
        5000,
        0,
        TCP_SYN,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("syn5");
    stack.poll(
        idle_at + SOFT_EVICT_ESTABLISHED_IDLE_MS,
        &mut tx,
        &mut accepted,
    );
    tx.clear();
    let _ = stack.push_ip_tcp(&syn5); // must_use result intentionally ignored (setup side effect only)
    stack.poll(
        idle_at + SOFT_EVICT_ESTABLISHED_IDLE_MS,
        &mut tx,
        &mut accepted,
    );
    assert!(
        stack.conns.contains_key(&close_wait_flow),
        "buffered CloseWait must not be evicted"
    );
    assert!(
        !stack
            .conns
            .get(&close_wait_flow)
            .expect("close wait")
            .tx_buf
            .is_empty(),
        "its unacked tail must survive"
    );
    assert!(
        !stack.conns.contains_key(&flow2),
        "idle empty flow must be evicted instead"
    );
    assert!(stack.conns.contains_key(&(client, 40005, server, 443)));
}

#[test]
fn idle_buffer_shrink_releases_burst_capacity_without_adding_timers() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::mobile());
    let client = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    let server = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let flow: FlowKey = (client, 41000, server, 443);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    let syn = build_ip_tcp_packet_slices(
        client,
        41000,
        server,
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
    let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
    stack.poll(100, &mut tx, &mut accepted);
    let syn_ack_pkt = tx.pop().expect("synack");
    let syn_ack = parse_tcp(parse_ip(&syn_ack_pkt).unwrap().payload).unwrap();
    let ack = build_ip_tcp_packet_slices(
        client,
        41000,
        server,
        443,
        1001,
        syn_ack.seq + 1,
        TCP_ACK,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("ack");
    let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
    stack.poll(100, &mut tx, &mut accepted);

    // Simulate a completed burst leaving oversized empty capacity.
    let conn = stack.conns.get_mut(&flow).expect("flow");
    conn.tx_buf.reserve(64 * 1024);
    assert!(conn.tx_buf.capacity() > IDLE_TX_BUF_SHRINK_THRESHOLD);

    // Before IDLE_BUF_SHRINK_AFTER_MS, buffer stays retained (no hot-path churn).
    conn.shrink_idle_bufs(100 + IDLE_BUF_SHRINK_AFTER_MS - 1);
    assert!(conn.tx_buf.capacity() > IDLE_TX_BUF_SHRINK_THRESHOLD);

    // After IDLE_BUF_SHRINK_AFTER_MS while empty, capacity shrinks to 0.
    conn.shrink_idle_bufs(100 + IDLE_BUF_SHRINK_AFTER_MS);
    assert_eq!(conn.tx_buf.capacity(), 0);

    // Zero extra wakeup timers: next delay is still the 30-minute idle timeout.
    let delay = stack.poll_delay_ms(100).expect("idle deadline");
    assert_eq!(delay, TcpStackConfig::mobile().idle_timeout_ms);
}

#[test]
fn mobile_high_ram_profile_halves_buffers_above_128_flows() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig {
        max_connections: 256,
        ..TcpStackConfig::mobile()
    });
    let client = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    let server = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    for i in 0..130u16 {
        let syn = build_ip_tcp_packet_slices(
            client,
            30000 + i,
            server,
            443,
            1000 + u32::from(i),
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        stack.poll(100, &mut tx, &mut accepted);
        tx.clear();
    }
    assert_eq!(stack.conns.len(), 130);
    let first = stack.conns.get(&(client, 30000, server, 443)).unwrap();
    let overflow = stack.conns.get(&(client, 30129, server, 443)).unwrap();
    assert_eq!(first.max_rcv_buf, 128 * 1024);
    assert_eq!(overflow.max_rcv_buf, 64 * 1024);
}

#[test]
fn soft_eviction_requires_idle_age_for_an_empty_close_wait() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let client = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    let server = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    for (port, seq) in [(40001u16, 1000u32), (40002u16, 2000u32)] {
        let syn = build_ip_tcp_packet_slices(
            client,
            port,
            server,
            443,
            seq,
            0,
            TCP_SYN,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        stack.poll(100, &mut tx, &mut accepted);
        let syn_ack_pkt = tx.pop().expect("synack");
        let syn_ack = parse_tcp(parse_ip(&syn_ack_pkt).expect("ip").payload).expect("tcp");
        let ack = build_ip_tcp_packet_slices(
            client,
            port,
            server,
            443,
            seq + 1,
            syn_ack.seq + 1,
            TCP_ACK,
            65_535,
            &[],
            &[],
            &[],
        )
        .expect("ack");
        let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
        stack.poll(100, &mut tx, &mut accepted);
    }

    let fresh: FlowKey = (client, 40001, server, 443);
    let idle: FlowKey = (client, 40002, server, 443);
    let now = 100 + SOFT_EVICT_ESTABLISHED_IDLE_MS;
    stack.conns.get_mut(&fresh).expect("fresh flow").state = TcpState::CloseWait;
    stack
        .conns
        .get_mut(&fresh)
        .expect("fresh flow")
        .last_activity_ms = now;
    stack
        .conns
        .get_mut(&idle)
        .expect("idle flow")
        .last_activity_ms = now - SOFT_EVICT_ESTABLISHED_IDLE_MS;

    let (evicted, _) = ProxyTcpStack::evict_one_stale_conn(
        &mut stack.conns,
        &mut stack.reserved_budget_bytes,
        now,
        &mut tx,
    );
    assert!(evicted);
    assert!(
        !stack.conns.contains_key(&idle),
        "the old idle established flow must be evicted"
    );
    assert!(
        stack.conns.contains_key(&fresh),
        "a fresh empty CloseWait must not be evicted first"
    );
}

#[test]
fn soft_eviction_never_evicts_protected_push_ports_and_respects_3m_idle_threshold() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig {
        max_connections: 2,
        ..TcpStackConfig::mobile()
    });
    let drops = Arc::new(DropCounters::default());
    stack.set_drop_counters(Arc::clone(&drops));

    let client = IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1));
    let server = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // Establish one FCM push socket (port 5228) at t=100 and one HTTPS socket (443) at t=200.
    for (sport, dport, t, seq) in [
        (42001u16, 5228u16, 100i64, 1000u32),
        (42002, 443, 200, 2000),
    ] {
        let syn = build_ip_tcp_packet_slices(
            client,
            sport,
            server,
            dport,
            seq,
            0,
            TCP_SYN,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("syn");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        stack.poll(t, &mut tx, &mut accepted);
        let syn_ack_pkt = tx.pop().expect("synack");
        let syn_ack = parse_tcp(parse_ip(&syn_ack_pkt).unwrap().payload).unwrap();
        let ack = build_ip_tcp_packet_slices(
            client,
            sport,
            server,
            dport,
            seq + 1,
            syn_ack.seq + 1,
            TCP_ACK,
            65535,
            &[],
            &[],
            &[],
        )
        .expect("ack");
        let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
        stack.poll(t, &mut tx, &mut accepted);
    }

    let push_flow: FlowKey = (client, 42001, server, 5228);
    let https_flow: FlowKey = (client, 42002, server, 443);

    // At t = 200 + 180_000 - 1: push_flow is past 180 s idle but protected;
    // https_flow is 1 ms short of 180 s -> neither may be evicted.
    let syn3 = build_ip_tcp_packet_slices(
        client,
        42003,
        server,
        443,
        3000,
        0,
        TCP_SYN,
        65535,
        &[],
        &[],
        &[],
    )
    .expect("syn3");
    stack.poll(
        200 + SOFT_EVICT_ESTABLISHED_IDLE_MS - 1,
        &mut tx,
        &mut accepted,
    );
    tx.clear();
    let _ = stack.push_ip_tcp(&syn3); // must_use result intentionally ignored (setup side effect only)
    stack.poll(
        200 + SOFT_EVICT_ESTABLISHED_IDLE_MS - 1,
        &mut tx,
        &mut accepted,
    );
    assert!(
        stack.conns.contains_key(&push_flow),
        "FCM port 5228 must be exempt"
    );
    assert!(stack.conns.contains_key(&https_flow));
    assert_eq!(drops.tcp_limit.get(), 1);
    tx.clear();

    // At t = 200 + 180_000: https_flow reaches 180 s idle and yields its slot,
    // while the older FCM push_flow (5228) stays untouched.
    stack.poll(200 + SOFT_EVICT_ESTABLISHED_IDLE_MS, &mut tx, &mut accepted);
    tx.clear();
    let _ = stack.push_ip_tcp(&syn3); // must_use result intentionally ignored (setup side effect only)
    stack.poll(200 + SOFT_EVICT_ESTABLISHED_IDLE_MS, &mut tx, &mut accepted);
    assert!(
        stack.conns.contains_key(&push_flow),
        "FCM port 5228 must survive"
    );
    assert!(
        !stack.conns.contains_key(&https_flow),
        "idle 443 flow should be evicted"
    );
    assert!(stack.conns.contains_key(&(client, 42003, server, 443)));
}

#[cfg(not(target_os = "android"))]
#[test]
fn conn_limit_warning_is_rate_limited_under_a_burst() {
    let drops = DropCounters::default();
    let limiter = RateLimiter::new(1, Duration::from_millis(50));
    let fired = (0..8)
        .filter(|_| note_conn_limit(Some(&drops), 4, &limiter))
        .count();
    assert_eq!(drops.tcp_limit.get(), 8, "every rejection is counted");
    assert_eq!(fired, 1, "one warning line per window under a burst");
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        note_conn_limit(Some(&drops), 4, &limiter),
        "the next window must warn again"
    );
}

#[test]
fn conn_limit_warning_without_counters_still_rate_limits() {
    let limiter = RateLimiter::new(1, Duration::from_secs(10));
    assert!(note_conn_limit(None, 4, &limiter));
    assert!(!note_conn_limit(None, 4, &limiter));
}

#[test]
fn relay_read_chunk_matches_linux_production() {
    assert_eq!(S2C_READ_CHUNK_BYTES, 64 * 1024);
    assert_eq!(S2C_STREAM_CHANNEL_CAP, 1);
}

#[test]
fn relay_drain_bounds_tx_buf_before_extending() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, _acc) = handshake(&mut stack, 500);
    let (relay_tx, relay_rx) = mpsc::channel(S2C_STREAM_CHANNEL_CAP);
    let pool = RelayBufPool::new();
    let max_snd_buf = {
        let conn = stack.conns.values_mut().next().expect("conn");
        conn.tx_buf
            .extend(vec![1u8; conn.max_snd_buf - S2C_READ_CHUNK_BYTES / 2]);
        conn.from_relay = Some(relay_rx);
        conn.max_snd_buf
    };
    relay_tx
        .try_send(vec![2u8; S2C_READ_CHUNK_BYTES])
        .expect("one queued relay chunk");

    let conn = stack.conns.values_mut().next().expect("conn");
    conn.drain_from_relay(30, &pool);
    assert_eq!(
        conn.tx_buf.len(),
        max_snd_buf,
        "tx_buf must not grow past the send buffer bound"
    );
    assert!(conn.relay_pending.is_some(), "remainder must be retained");

    conn.tx_buf.drain(..S2C_READ_CHUNK_BYTES / 2);
    conn.drain_from_relay(31, &pool);
    assert!(conn.relay_pending.is_none(), "remainder must be drained");
    assert!(
        conn.tx_buf
            .iter()
            .rev()
            .take(S2C_READ_CHUNK_BYTES)
            .all(|&byte| byte == 2),
        "staged bytes must keep their order"
    );
}

#[test]
fn desktop_and_mobile_profiles_select_expected_s2c_channel_cap() {
    // Mobile profile (<= 128 KiB socket buffer) keeps the tight S2C_STREAM_CHANNEL_CAP.
    let mut mobile_stack = ProxyTcpStack::new(TcpStackConfig::mobile());
    let (_srv_nxt, mobile_accepted) = handshake(&mut mobile_stack, 100);
    let (_r, mut mobile_w) = mobile_accepted.stream.into_split();
    for _ in 0..S2C_STREAM_CHANNEL_CAP {
        assert!(mobile_w.try_send_chunk(vec![1u8; 4]).is_ok());
    }
    assert!(matches!(
        mobile_w.try_send_chunk(vec![1u8; 4]),
        Err(crate::stack::TrySendChunkError::Full(_))
    ));

    // Desktop profile (> 128 KiB socket buffer) gets S2C_DESKTOP_STREAM_CHANNEL_CAP.
    let mut desktop_stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (_srv_nxt, desktop_accepted) = handshake(&mut desktop_stack, 200);
    let (_r, mut desktop_w) = desktop_accepted.stream.into_split();
    for _ in 0..S2C_DESKTOP_STREAM_CHANNEL_CAP {
        assert!(desktop_w.try_send_chunk(vec![2u8; 4]).is_ok());
    }
    assert!(matches!(
        desktop_w.try_send_chunk(vec![2u8; 4]),
        Err(crate::stack::TrySendChunkError::Full(_))
    ));
}

fn sack_option_bytes(blocks: &[(u32, u32)]) -> Vec<u8> {
    let mut opt = vec![5u8, (2 + 8 * blocks.len()) as u8];
    for &(left, right) in blocks {
        opt.extend_from_slice(&left.to_be_bytes());
        opt.extend_from_slice(&right.to_be_bytes());
    }
    while opt.len() % 4 != 0 {
        opt.push(1); // NOP padding to 4-byte alignment
    }
    opt
}

/// Handshake with caller-supplied SYN options; also returns the SYN-ACK
/// options so negotiation tests can inspect them.
fn handshake_with_opts(
    stack: &mut ProxyTcpStack,
    client_isn: u32,
    opts: &[u8],
) -> (u32, AcceptedTcpStream, Vec<u8>) {
    let _ = stack.push_ip_tcp(&make_seg(client_isn, 0, TCP_SYN, 65535, opts, &[])); // must_use result intentionally ignored (setup side effect only)
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(10, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1);
    let syn_ack = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(syn_ack.flags, TCP_SYN | TCP_ACK);
    let syn_ack_options = syn_ack.options.to_vec();
    let srv_isn = syn_ack.seq;
    let _ = stack.push_ip_tcp(&make_seg(
        client_isn.wrapping_add(1),
        srv_isn.wrapping_add(1),
        TCP_ACK,
        1024,
        &[],
        &[],
    )); // must_use result intentionally ignored (setup side effect only)
    tx.clear();
    stack.poll(20, &mut tx, &mut accepted);
    assert_eq!(accepted.len(), 1);
    (
        srv_isn.wrapping_add(1),
        accepted.pop().expect("accepted"),
        syn_ack_options,
    )
}

#[test]
fn sack_permitted_negotiated_only_when_peer_offers_it() {
    // Peer offers SACK-Permitted: SYN-ACK must confirm it (NOP-padded).
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6, 4, 2, 1, 1];
    let (_srv_nxt, _stream, syn_ack_options) = handshake_with_opts(&mut stack, 1000, &opts);
    assert_eq!(&syn_ack_options[8..12], &[4, 2, 1, 1]);
    assert!(crate::packet::parse_tcp_syn_options(&syn_ack_options).2);
    let conn = stack.conns.values().next().expect("conn");
    assert!(conn.sack_enabled);

    // Peer omits SACK-Permitted: no confirmation, SACK stays disabled.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let opts = [2, 4, 0x05, 0xb4, 1, 3, 3, 6];
    let (_srv_nxt, _stream, syn_ack_options) = handshake_with_opts(&mut stack, 1000, &opts);
    assert!(!crate::packet::parse_tcp_syn_options(&syn_ack_options).2);
    assert!(!syn_ack_options.windows(2).any(|w| w == [4, 2]));
    let conn = stack.conns.values().next().expect("conn");
    assert!(!conn.sack_enabled);
}

#[test]
fn sack_selective_retransmit_sends_only_missing_holes() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    // MSS 536 keeps segments countable; SACK-Permitted offered.
    let opts = [2, 4, 0x02, 0x18, 1, 3, 3, 6, 4, 2, 1, 1];
    let (srv_nxt, _stream, _) = handshake_with_opts(&mut stack, 1000, &opts);
    let una = srv_nxt;
    let mss = 536u32;
    let conn = stack.conns.values_mut().next().expect("conn");
    assert_eq!(conn.mss, mss as usize);
    assert!(conn.sack_enabled);
    for seg in 0..6u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xa0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 6, "six segments must be sent");
    for (k, pkt) in tx.iter().enumerate() {
        let seg = parse_tcp(parse_ip(pkt).expect("ip").payload).expect("tcp");
        assert_eq!(seg.seq, una.wrapping_add(k as u32 * mss));
        assert!(seg.payload.iter().all(|&b| b == 0xa0 + k as u8));
    }

    // Peer received segment 0, dropped 1-2, received 3-5: cumulative ACK
    // for segment 0 plus one SACK block covering 3..6.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[(una.wrapping_add(3 * mss), una.wrapping_add(6 * mss))]);
    let _ = stack.push_ip_tcp(&make_seg(
        1001,
        una.wrapping_add(mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    )); // must_use result intentionally ignored (setup side effect only)
    stack.poll(40, &mut tx, &mut accepted);

    // Exactly the two holes are retransmitted; SACKed segments are not.
    assert_eq!(tx.len(), 2, "only the two missing holes must be resent");
    for (k, pkt) in tx.iter().enumerate() {
        let seg = parse_tcp(parse_ip(pkt).expect("ip").payload).expect("tcp");
        assert_eq!(seg.seq, una.wrapping_add((k as u32 + 1) * mss));
        assert_eq!(seg.payload.len() as u32, mss);
        assert!(
            seg.payload.iter().all(|&b| b == 0xa1 + k as u8),
            "hole {k} must carry its original bytes"
        );
    }
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_una, una.wrapping_add(mss));
    assert_eq!(
        conn.sack_scoreboard[0],
        Some((una.wrapping_add(3 * mss), una.wrapping_add(6 * mss)))
    );

    // A cumulative ACK covering the holes prunes the scoreboard.
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(
        1002,
        una.wrapping_add(6 * mss),
        TCP_ACK,
        1024,
        &[],
        &[],
    )); // must_use result intentionally ignored (setup side effect only)
    stack.poll(50, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_una, una.wrapping_add(6 * mss));
    assert!(conn.sack_scoreboard_empty());
    assert!(conn.tx_buf.is_empty());
}

#[test]
fn sack_next_hole_retransmits_when_ack_advances_past_filled_hole() {
    // Regression: with two separated holes, filling the first hole advances
    // the cumulative ACK to the second hole. The recovery gate must not
    // force the second hole to wait for a backed-off RTO.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let opts = [2, 4, 0x02, 0x18, 1, 3, 3, 6, 4, 2, 1, 1];
    let (srv_nxt, _stream, _) = handshake_with_opts(&mut stack, 2000, &opts);
    let una = srv_nxt;
    let mss = 536u32;
    let conn = stack.conns.values_mut().next().expect("conn");
    for seg in 0..9u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xa0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 9, "nine segments must be sent");

    // Peer received 0,2,3,4 and 6,7,8; holes at 1 and 5.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[
        (una.wrapping_add(2 * mss), una.wrapping_add(5 * mss)),
        (una.wrapping_add(6 * mss), una.wrapping_add(9 * mss)),
    ]);
    let _ = stack.push_ip_tcp(&make_seg(
        2001,
        una.wrapping_add(mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    ));
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 2, "both holes must be retransmitted");
    assert_eq!(
        parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(mss)
    );
    assert_eq!(
        parse_tcp(parse_ip(&tx[1]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(5 * mss)
    );

    // Retransmit of hole 1 arrives: cumulative ACK jumps to hole 5 and the
    // surviving SACK block is unchanged. Hole 5 must retransmit now, not
    // at the next RTO.
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[(una.wrapping_add(6 * mss), una.wrapping_add(9 * mss))]);
    let _ = stack.push_ip_tcp(&make_seg(
        2002,
        una.wrapping_add(5 * mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    ));
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "second hole must retransmit on ACK progress");
    let seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(seg.seq, una.wrapping_add(5 * mss));
    assert!(seg.payload.iter().all(|&b| b == 0xa5));
}

#[test]
fn sack_ack_progress_retransmits_only_the_next_hole() {
    // Regression (lab bench A/B): an ACK advancing inside recovery must
    // retransmit only the next hole (one segment). Emitting every
    // current hole re-sends holes this epoch already resent (the
    // scoreboard has no retransmitted marking) and cost ~3% download
    // throughput at 250 ms RTT in the preprod lab gate.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let opts = [2, 4, 0x02, 0x18, 1, 3, 3, 6, 4, 2, 1, 1];
    let (srv_nxt, _stream, _) = handshake_with_opts(&mut stack, 6000, &opts);
    let una = srv_nxt;
    let mss = 536u32;
    let conn = stack.conns.values_mut().next().expect("conn");
    for seg in 0..9u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xa0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 9, "nine segments must be sent");

    // Peer received 0,2,3,4,6,8; holes at 1, 5, 7. The fresh SACK
    // trigger retransmits all three holes (bounded to 4 segments).
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[
        (una.wrapping_add(2 * mss), una.wrapping_add(5 * mss)),
        (una.wrapping_add(6 * mss), una.wrapping_add(7 * mss)),
        (una.wrapping_add(8 * mss), una.wrapping_add(9 * mss)),
    ]);
    let _ = stack.push_ip_tcp(&make_seg(
        6001,
        una.wrapping_add(mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    ));
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 3, "fresh trigger retransmits all three holes");

    // Hole 1 filled: cumulative ACK stops at hole 5. Progress must
    // retransmit only hole 5 now, not hole 7 again.
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[
        (una.wrapping_add(6 * mss), una.wrapping_add(7 * mss)),
        (una.wrapping_add(8 * mss), una.wrapping_add(9 * mss)),
    ]);
    let _ = stack.push_ip_tcp(&make_seg(
        6002,
        una.wrapping_add(5 * mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    ));
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "ACK progress retransmits only the next hole");
    let seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(seg.seq, una.wrapping_add(5 * mss));
    assert!(seg.payload.iter().all(|&b| b == 0xa5));

    // Hole 5 filled: cumulative ACK stops at hole 7, which now
    // retransmits on the next advancing ACK.
    tx.clear();
    stack.poll(60, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[(una.wrapping_add(8 * mss), una.wrapping_add(9 * mss))]);
    let _ = stack.push_ip_tcp(&make_seg(
        6003,
        una.wrapping_add(7 * mss),
        TCP_ACK,
        1024,
        &sack_opts,
        &[],
    ));
    stack.poll(60, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "next advancing ACK retransmits hole 7");
    let seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(seg.seq, una.wrapping_add(7 * mss));
    assert!(seg.payload.iter().all(|&b| b == 0xa7));
}

#[test]
fn dup_ack_next_hole_retransmits_when_ack_advances_past_filled_hole() {
    // Non-SACK twin: holes at 1, 3 and 5. Filling hole 1 by fast
    // retransmit, hole 3 by fast retransmit, then losing hole 3's
    // retransmit and refilling it by RTO must each trigger an immediate
    // retransmit of the next hole on cumulative-ACK progress.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _stream) = handshake(&mut stack, 3000);
    let una = srv_nxt;
    let conn = stack.conns.values_mut().next().expect("conn");
    let mss = conn.mss as u32;
    for seg in 0..8u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xb0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 8, "eight segments must be sent");

    // Peer received 0,2,4,6,7: the seg-2 arrival carries the advancing
    // cum ACK at 1, then three dup ACKs (segs 4,6,7) fast-retransmit hole 1.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    for seq in 0..4u32 {
        let _ = stack.push_ip_tcp(&make_seg(
            3001 + seq,
            una.wrapping_add(mss),
            TCP_ACK,
            1024,
            &[],
            &[],
        ));
    }
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "hole 1 must fast retransmit");
    assert_eq!(
        parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(mss)
    );

    // Hole 1 filled: ACK jumps over buffered 2 to hole 3, which must
    // retransmit immediately (no new dup ACKs will arrive).
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(
        3010,
        una.wrapping_add(3 * mss),
        TCP_ACK,
        1024,
        &[],
        &[],
    ));
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "hole 3 must retransmit on ACK progress");
    assert_eq!(
        parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(3 * mss)
    );

    // Hole 3's retransmit is lost too: the RTO refills it, and the ACK
    // jump to hole 5 must immediately retransmit hole 5.
    tx.clear();
    stack.poll(50 + INITIAL_RTO_MS * 4, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "RTO must refill hole 3");
    assert_eq!(
        parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(3 * mss)
    );
    tx.clear();
    let _ = stack.push_ip_tcp(&make_seg(
        3011,
        una.wrapping_add(5 * mss),
        TCP_ACK,
        1024,
        &[],
        &[],
    ));
    stack.poll(50 + INITIAL_RTO_MS * 4, &mut tx, &mut accepted);
    assert_eq!(
        tx.len(),
        1,
        "hole 5 must retransmit on ACK progress after RTO refill"
    );
    assert_eq!(
        parse_tcp(parse_ip(&tx[0]).expect("ip").payload)
            .expect("tcp")
            .seq,
        una.wrapping_add(5 * mss)
    );
}

#[test]
fn ack_progress_past_all_in_flight_does_not_retransmit_unsent_tail() {
    // Regression (QC1): when an advancing ACK inside a recovery epoch
    // moves snd_una all the way to snd_nxt, the recovery-progress
    // fallback must not emit the head of tx_buf: those bytes are unsent
    // new data, and emitting them as a "retransmit" (without advancing
    // snd_nxt) makes flush_tx send the identical segment again.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _stream) = handshake(&mut stack, 4000);
    let una = srv_nxt;
    let conn = stack.conns.values_mut().next().expect("conn");
    let mss = conn.mss as u32;
    for seg in 0..4u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xb0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 4, "four segments must be sent");

    // Peer lost seg 0 and dup-ACKs segs 1..3: fast retransmit of seg 0
    // enters a recovery epoch covering all four in-flight segments.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    for seq in 1..4u32 {
        let _ = stack.push_ip_tcp(&make_seg(4000 + seq, una, TCP_ACK, 1024, &[], &[]));
    }
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "seg 0 must fast retransmit");

    // Two more segments queue unsent behind the in-flight four.
    let conn = stack.conns.values_mut().next().expect("conn");
    for seg in 4..6u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xb0 + seg, mss as usize));
    }

    // The retransmit lands: the cumulative ACK jumps to snd_nxt while
    // recovery was active. The poll must emit only the two new segments,
    // each exactly once (the buggy fallback emitted seg 4 twice).
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(
        4010,
        una.wrapping_add(4 * mss),
        TCP_ACK,
        1024,
        &[],
        &[],
    ));
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 2, "only the two unsent segments may be emitted");
    let seqs: Vec<u32> = tx
        .iter()
        .map(|p| {
            parse_tcp(parse_ip(p).expect("ip").payload)
                .expect("tcp")
                .seq
        })
        .collect();
    assert_eq!(
        seqs,
        vec![una.wrapping_add(4 * mss), una.wrapping_add(5 * mss)]
    );
}

#[test]
fn ack_progress_retransmit_clamps_to_partial_in_flight_remainder() {
    // Regression (QC1 round 3): with a partial final segment still in
    // flight (remainder < MSS) and unsent data queued behind it, the
    // ACK-progress fallback must emit only the partial remainder.
    // Clamping by tx_buf alone sent never-sent tail bytes past snd_nxt
    // as a "retransmit" and duplicated them via flush_tx.
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _stream) = handshake(&mut stack, 5000);
    let una = srv_nxt;
    let conn = stack.conns.values_mut().next().expect("conn");
    let mss = conn.mss as u32;
    for seg in 0..4u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xc0 + seg, mss as usize));
    }
    conn.tx_buf.extend(std::iter::repeat_n(0xc4, 200));
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(30, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 5, "four full segments plus the partial must send");

    // Peer lost seg 0, received 1..3 and the partial seg 4: three dup
    // ACKs fast-retransmit seg 0 and enter recovery.
    tx.clear();
    stack.poll(40, &mut tx, &mut accepted);
    for seq in 1..4u32 {
        let _ = stack.push_ip_tcp(&make_seg(5000 + seq, una, TCP_ACK, 1024, &[], &[]));
    }
    stack.poll(40, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "seg 0 must fast retransmit");

    // One full segment queues unsent behind the in-flight partial.
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(std::iter::repeat_n(0xc5, mss as usize));

    // Seg 0's retransmit lands; the peer still misses the partial:
    // cumulative ACK stops 200 bytes short of snd_nxt. The fallback
    // must retransmit exactly those 200 bytes, then flush sends the
    // queued segment once.
    tx.clear();
    stack.poll(50, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(
        5010,
        una.wrapping_add(4 * mss),
        TCP_ACK,
        1024,
        &[],
        &[],
    ));
    stack.poll(50, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 2, "partial retransmit plus one new segment");
    let first = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(first.seq, una.wrapping_add(4 * mss));
    assert_eq!(first.payload.len(), 200, "retransmit clamped to remainder");
    assert!(first.payload.iter().all(|&b| b == 0xc4));
    let second = parse_tcp(parse_ip(&tx[1]).expect("ip").payload).expect("tcp");
    assert_eq!(second.seq, una.wrapping_add(4 * mss + 200));
    assert_eq!(second.payload.len(), mss as usize);
    assert!(second.payload.iter().all(|&b| b == 0xc5));
}

#[test]
fn adaptive_rto_uses_fast_samples_and_karn_ignores_retransmits() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let (srv_nxt, _stream) = handshake(&mut stack, 1000);
    let mut tx = Vec::new();
    let mut accepted = Vec::new();

    // First data segment, ACKed 10 ms later: SRTT=10, RTTVAR=5,
    // RTO = clamp(10 + 20, 50, 60_000) = 50 ms floor.
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(std::iter::repeat_n(b'a', 100));
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    stack.poll(100, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1);
    let end_a = stack.conns.values().next().expect("conn").snd_nxt;
    assert_eq!(end_a, srv_nxt.wrapping_add(100));
    tx.clear();
    stack.poll(110, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(1001, end_a, TCP_ACK, 1024, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(110, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.srtt_ms, Some(10.0));
    assert_eq!(conn.rttvar_ms, Some(5.0));
    assert_eq!(conn.rto_ms, MIN_RTO_MS);

    // Second segment times out at the 50 ms floor and is retransmitted.
    let conn = stack.conns.values_mut().next().expect("conn");
    conn.tx_buf.extend(std::iter::repeat_n(b'b', 100));
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    tx.clear();
    stack.poll(120, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1);
    let end_b = stack.conns.values().next().expect("conn").snd_nxt;
    tx.clear();
    stack.poll(120 + MIN_RTO_MS, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "RTO must retransmit the segment");
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.retries, 1);
    assert_eq!(conn.rto_ms, MIN_RTO_MS * 2, "RTO backoff must double");
    assert_eq!(conn.rtt_seq, None, "Karn: retransmit drops the sample");

    // The ACK for the retransmitted segment arrives 140 ms after the
    // retransmit: advancing `snd_una` must not fold it into SRTT.
    tx.clear();
    stack.poll(260, &mut tx, &mut accepted);
    let _ = stack.push_ip_tcp(&make_seg(1002, end_b, TCP_ACK, 1024, &[], &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(260, &mut tx, &mut accepted);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.snd_una, end_b);
    assert_eq!(
        conn.srtt_ms,
        Some(10.0),
        "retransmit ACK must not corrupt SRTT"
    );
    assert_eq!(conn.rttvar_ms, Some(5.0));
    assert_eq!(
        conn.rto_ms, MIN_RTO_MS,
        "fresh ACK restores the adaptive RTO"
    );
    assert_eq!(conn.retries, 0);
}

#[test]
fn rto_timeout_clears_sack_scoreboard_and_backs_off_exponentially() {
    let mut stack = ProxyTcpStack::new(TcpStackConfig::default());
    let opts = [2, 4, 0x02, 0x18, 1, 3, 3, 6, 4, 2, 1, 1];
    let (srv_nxt, _stream, _) = handshake_with_opts(&mut stack, 1000, &opts);
    let una = srv_nxt;
    let mss = 536u32;
    let conn = stack.conns.values_mut().next().expect("conn");
    for seg in 0..4u8 {
        conn.tx_buf
            .extend(std::iter::repeat_n(0xb0 + seg, mss as usize));
    }
    conn.dirty_handle.as_ref().expect("dirty handle").wake();
    let mut tx = Vec::new();
    let mut accepted = Vec::new();
    stack.poll(100, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 4);
    assert_eq!(
        stack.conns.values().next().expect("conn").rto_ms,
        INITIAL_RTO_MS
    );

    // One SACKed segment beyond a hole: recorded, but below the fast
    // retransmit threshold (1 of 3 segments), so nothing is resent yet.
    tx.clear();
    stack.poll(110, &mut tx, &mut accepted);
    let sack_opts = sack_option_bytes(&[(una.wrapping_add(mss), una.wrapping_add(2 * mss))]);
    let _ = stack.push_ip_tcp(&make_seg(1001, una, TCP_ACK, 1024, &sack_opts, &[])); // must_use result intentionally ignored (setup side effect only)
    stack.poll(110, &mut tx, &mut accepted);
    assert!(tx.is_empty(), "one SACKed segment must not fast-retransmit");
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(
        conn.sack_scoreboard[0],
        Some((una.wrapping_add(mss), una.wrapping_add(2 * mss)))
    );
    assert!(conn.rtt_seq.is_some());

    // RTO at 100 + 200 ms: scoreboard and RTT sample are dropped, the
    // head segment is retransmitted, and the RTO doubles to 400 ms.
    tx.clear();
    stack.poll(100 + INITIAL_RTO_MS, &mut tx, &mut accepted);
    assert_eq!(tx.len(), 1, "RTO must retransmit from snd_una");
    let seg = parse_tcp(parse_ip(&tx[0]).expect("ip").payload).expect("tcp");
    assert_eq!(seg.seq, una);
    let conn = stack.conns.values().next().expect("conn");
    assert!(
        conn.sack_scoreboard_empty(),
        "RTO must clear the scoreboard"
    );
    assert_eq!(conn.rtt_seq, None);
    assert_eq!(conn.retries, 1);
    assert_eq!(conn.rto_ms, INITIAL_RTO_MS * 2);

    // The next timeout doubles again (400 -> 800 ms).
    tx.clear();
    stack.poll(
        100 + INITIAL_RTO_MS + INITIAL_RTO_MS * 2,
        &mut tx,
        &mut accepted,
    );
    assert_eq!(tx.len(), 1);
    let conn = stack.conns.values().next().expect("conn");
    assert_eq!(conn.retries, 2);
    assert_eq!(conn.rto_ms, INITIAL_RTO_MS * 4);
}
