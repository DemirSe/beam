//! Static throughput benchmark for the `ProxyTcpStack` download hot path.
//!
//! Exercises the real TCP handshake, `RelayBufPool`, `TunTcpWriter::send_chunk`,
//! `ProxyTcpStack::poll` segmentation/checksumming, TX buffer recycling, and
//! cumulative ACK feedback over 100 MiB (both 1-flow and 4-flow concurrent).
//!
//! Run with: `cargo bench -p beam-tun --bench tun_tcp_throughput`

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use beam_tun::packet::{TCP_ACK, TCP_SYN, build_ip_tcp_packet_slices, parse_ip, parse_tcp};
use beam_tun::{NetStack, ProxyTcpStack, TcpStackConfig};

const TOTAL_BYTES: usize = 100 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
const SERVER_PORT: u16 = 443;
const PEER_WSCALE: u8 = 7;
const PEER_ADV_WND: u16 = 4096; // 4096 << 7 = 512 KiB

struct BenchResult {
    secs: f64,
    gbps: f64,
    packets: u64,
    mpps: f64,
}

async fn run_download(flows: usize) -> BenchResult {
    let bytes_per_flow = TOTAL_BYTES / flows;
    let total_expected = bytes_per_flow * flows;

    let mut stack = ProxyTcpStack::new(TcpStackConfig {
        mtu: 1500,
        max_connections: 256,
        socket_buffer_bytes: 512 * 1024,
        handshake_timeout_ms: 10_000,
        idle_timeout_ms: 300_000,
    });
    let waker = stack.waker();

    let mut tx_batch: Vec<Vec<u8>> = Vec::with_capacity(256);
    let mut accepted = Vec::with_capacity(flows);

    // 1. Complete 3-way handshake for all flows.
    let syn_opts: [u8; 8] = [2, 4, 0x05, 0xb4, 1, 3, 3, PEER_WSCALE];
    let mut peer_rcv_nxt = vec![0u32; flows];
    let mut peer_snd_nxt = vec![1000u32; flows];

    for (i, snd_nxt) in peer_snd_nxt.iter_mut().enumerate() {
        let src_port = 40_000 + i as u16;
        let syn = build_ip_tcp_packet_slices(
            CLIENT_IP,
            src_port,
            SERVER_IP,
            SERVER_PORT,
            *snd_nxt,
            0,
            TCP_SYN,
            65_535,
            &syn_opts,
            &[],
            &[],
        )
        .expect("SYN packet");
        let _ = stack.push_ip_tcp(&syn); // must_use result intentionally ignored (setup side effect only)
        *snd_nxt = snd_nxt.wrapping_add(1);
    }
    stack.poll(1, &mut tx_batch, &mut accepted);
    assert_eq!(tx_batch.len(), flows, "expected SYN|ACK for every flow");

    for pkt in tx_batch.drain(..) {
        let ip = parse_ip(&pkt).expect("SYN|ACK IP");
        let seg = parse_tcp(ip.payload).expect("SYN|ACK TCP");
        let idx = (seg.dst_port - 40_000) as usize;
        peer_rcv_nxt[idx] = seg.seq.wrapping_add(1);
        stack.recycle_tx_buf(pkt);
    }

    for i in 0..flows {
        let src_port = 40_000 + i as u16;
        let ack = build_ip_tcp_packet_slices(
            CLIENT_IP,
            src_port,
            SERVER_IP,
            SERVER_PORT,
            peer_snd_nxt[i],
            peer_rcv_nxt[i],
            TCP_ACK,
            PEER_ADV_WND,
            &[],
            &[],
            &[],
        )
        .expect("handshake ACK");
        let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
    }
    stack.poll(2, &mut tx_batch, &mut accepted);
    assert_eq!(accepted.len(), flows, "all flows must be accepted");

    // 2. Spawn producer tasks simulating `s2c` upstream readers.
    let start = Instant::now();
    let mut producers = Vec::with_capacity(flows);
    for conn in accepted.drain(..) {
        let (_r, mut tun_w) = conn.stream.into_split();
        producers.push(tokio::spawn(async move {
            let mut remaining = bytes_per_flow;
            while remaining > 0 {
                let n = remaining.min(CHUNK_BYTES);
                let mut buf = tun_w.take_buf(CHUNK_BYTES);
                buf.resize(n, 0x5a);
                match tun_w.try_send_chunk(buf) {
                    Ok(()) => {}
                    Err(beam_tun::stack::TrySendChunkError::Full(buf)) => {
                        tun_w.send_chunk(buf).await.expect("send_chunk");
                    }
                    Err(beam_tun::stack::TrySendChunkError::Closed) => panic!("closed"),
                }
                remaining -= n;
            }
            tun_w.shutdown();
        }));
    }

    // 3. Drive stack poll + cumulative ACK feedback until all bytes arrive.
    let mut received_bytes = 0usize;
    let mut packets = 0u64;
    let mut unacked_per_flow = vec![0usize; flows];
    let mut now_ms = 3i64;

    while received_bytes < total_expected {
        stack.poll(now_ms, &mut tx_batch, &mut accepted);
        if tx_batch.is_empty() {
            waker.notified().await;
            now_ms += 1;
            continue;
        }
        for pkt in tx_batch.drain(..) {
            let ip = parse_ip(&pkt).expect("TX IP");
            let seg = parse_tcp(ip.payload).expect("TX TCP");
            let idx = (seg.dst_port - 40_000) as usize;
            let plen = seg.payload.len();
            if plen > 0 {
                peer_rcv_nxt[idx] = seg.seq.wrapping_add(plen as u32);
                received_bytes += plen;
                unacked_per_flow[idx] += plen;
            }
            packets += 1;
            black_box(pkt.len());
            stack.recycle_tx_buf(pkt);
        }
        for i in 0..flows {
            if unacked_per_flow[i] > 0 {
                let src_port = 40_000 + i as u16;
                let ack = build_ip_tcp_packet_slices(
                    CLIENT_IP,
                    src_port,
                    SERVER_IP,
                    SERVER_PORT,
                    peer_snd_nxt[i],
                    peer_rcv_nxt[i],
                    TCP_ACK,
                    PEER_ADV_WND,
                    &[],
                    &[],
                    &[],
                )
                .expect("data ACK");
                let _ = stack.push_ip_tcp(&ack); // must_use result intentionally ignored (setup side effect only)
                unacked_per_flow[i] = 0;
            }
        }
    }

    for handle in producers {
        handle.await.expect("producer join");
    }

    let secs = start.elapsed().as_secs_f64();
    let gbps = (total_expected as f64 * 8.0) / secs / 1e9;
    let mpps = (packets as f64) / secs / 1e6;
    BenchResult {
        secs,
        gbps,
        packets,
        mpps,
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Warm-up
    let _ = rt.block_on(run_download(1));

    let single = rt.block_on(run_download(1));
    let multi4 = rt.block_on(run_download(4));

    println!(
        "ProxyTcpStack download hot-path ({} MiB, MTU 1500)",
        TOTAL_BYTES / (1024 * 1024)
    );
    println!(
        "  1-flow : {:6.2} Gbps | {:6.2} Mpps | {:6.1} ms ({} pkts)",
        single.gbps,
        single.mpps,
        single.secs * 1000.0,
        single.packets
    );
    println!(
        "  4-flow : {:6.2} Gbps | {:6.2} Mpps | {:6.1} ms ({} pkts)",
        multi4.gbps,
        multi4.mpps,
        multi4.secs * 1000.0,
        multi4.packets
    );
}
