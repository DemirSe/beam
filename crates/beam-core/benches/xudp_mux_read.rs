//! Micro-benchmark for the XUDP mux read path.
//!
//! Drives the real [`handle_mux_stream`] reader over a Unix socket pair with
//! pre-encoded frames, so the number covers reassembly, frame parsing, session
//! lookup, and the UDP `send_to` of every datagram. The destination socket
//! drains its queue and never replies, which keeps the measurement on the
//! request path without reply-queue drops.
//!
//! Run with: `cargo bench -p beam-core --bench xudp_mux_read`

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn main() {}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod bench {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    use beam_core::address::{Address, NetLocation};
    use beam_core::xudp::frame::{
        FrameOption, FrameSpec, SessionStatus, TargetNetwork, encode_frame,
    };
    use beam_core::xudp::{XudpConfig, XudpSessionLimiter, handle_mux_stream};

    const SESSIONS: u16 = 16;
    const PAYLOAD_LEN: usize = 512;
    const FRAMES_PER_ROUND: usize = 512;
    const ROUNDS: usize = 200;
    const PAYLOAD: [u8; PAYLOAD_LEN] = [0x5a; PAYLOAD_LEN];

    fn open_frames(destination: &NetLocation) -> Vec<u8> {
        let mut open = Vec::new();
        for id in 1..=SESSIONS {
            let spec = FrameSpec {
                session_id: id,
                status: SessionStatus::New,
                option: FrameOption::DATA,
                network: Some(TargetNetwork::Udp),
                destination: Some(destination),
                global_id: None,
                payload: &PAYLOAD,
            };
            encode_frame(&mut open, spec).expect("encode New frame");
        }
        open
    }

    fn keep_frames(payload: &[u8]) -> Vec<u8> {
        let mut keep = Vec::with_capacity(payload.len() + 32);
        for index in 0..FRAMES_PER_ROUND {
            let spec = FrameSpec {
                session_id: (index as u16 % SESSIONS) + 1,
                status: SessionStatus::Keep,
                option: FrameOption::DATA,
                network: None,
                destination: None,
                global_id: None,
                payload,
            };
            encode_frame(&mut keep, spec).expect("encode Keep frame");
        }
        keep
    }

    pub fn run() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let config = Arc::new(XudpConfig {
            session_idle_timeout: Duration::from_secs(30),
            close_expiry: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            ..XudpConfig::default()
        });

        let elapsed = runtime.block_on(async {
            // A blocking thread owns the sink, so the receive count never
            // depends on the benchmark runtime scheduling it promptly.
            let sink = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .expect("sink socket");
            sink.set_read_timeout(Some(Duration::from_millis(50)))
                .expect("read timeout");
            // A generous socket buffer keeps a scheduling hiccup in the drain
            // thread from turning into a dropped loopback datagram.
            let _ = sink.set_nonblocking(false);
            let sink_addr = sink.local_addr().expect("sink address");
            let received = Arc::new(AtomicUsize::new(0));
            let stopped = Arc::new(AtomicBool::new(false));
            let (received_sink, stopped_sink) = (Arc::clone(&received), Arc::clone(&stopped));
            let sink_thread = std::thread::spawn(move || {
                let mut buffer = vec![0u8; 65_536];
                while !stopped_sink.load(Ordering::Relaxed) {
                    match sink.recv_from(&mut buffer) {
                        Ok((len, _)) => {
                            received_sink.fetch_add(len, Ordering::Relaxed);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => return,
                    }
                }
            });

            let destination = NetLocation {
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                port: sink_addr.port(),
            };
            let open = open_frames(&destination);
            let keep = keep_frames(&PAYLOAD);

            let (mut writer, server) = UnixStream::pair().expect("socket pair");
            let task = tokio::spawn(handle_mux_stream(
                server,
                Arc::clone(&config),
                XudpSessionLimiter::default(),
            ));
            writer.write_all(&open).await.expect("open frames");

            let expected = ROUNDS * FRAMES_PER_ROUND * PAYLOAD_LEN;
            let start = Instant::now();
            for _ in 0..ROUNDS {
                writer.write_all(&keep).await.expect("round frames");
            }
            writer.flush().await.expect("flush");
            // Wait until the sink has received every datagram, so the number
            // covers the handler's whole pipeline instead of only its reads. A
            // saturated run can drop a few datagrams at the UDP send queue, so
            // quiescence ends the wait instead of a fixed deadline.
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut last = 0usize;
            let mut idle_since = Instant::now();
            loop {
                let now = received.load(Ordering::Relaxed);
                if now >= expected {
                    break;
                }
                if now != last {
                    last = now;
                    idle_since = Instant::now();
                }
                if idle_since.elapsed() >= Duration::from_millis(300) || Instant::now() >= deadline
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let elapsed = start.elapsed();
            let delivered = received.load(Ordering::Relaxed);
            drop(writer);
            let _ = task.await;
            stopped.store(true, Ordering::Relaxed);
            let _ = sink_thread.join();
            (elapsed, delivered, expected)
        });
        let (elapsed, delivered, expected) = elapsed;

        let frames_total = (ROUNDS * FRAMES_PER_ROUND) as f64;
        let ns_per_frame = elapsed.as_secs_f64() * 1e9 / frames_total;
        let mib_per_second =
            frames_total * PAYLOAD_LEN as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
        println!(
            "xudp mux read path: {SESSIONS} sessions x {PAYLOAD_LEN} B payload, {FRAMES_PER_ROUND} Keep frames/round, {ROUNDS} rounds"
        );
        println!(
            "  server handler     {ns_per_frame:8.1} ns/frame   {mib_per_second:8.1} MiB/s   {:?} total, delivered {delivered}/{expected} B",
            elapsed
        );

        // Syscall floor: the same socket pair and UDP sink, with no parsing and
        // no session state, so the handler number can be read as overhead above
        // the bare read+sendto cost.
        let floor = runtime.block_on(async {
            let sink = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .expect("floor sink");
            let sink_addr = sink.local_addr().expect("sink address");
            std::thread::spawn(move || {
                let mut buffer = vec![0u8; 65_536];
                loop {
                    if sink.recv_from(&mut buffer).is_err() {
                        return;
                    }
                }
            });
            let (mut writer, mut reader) = UnixStream::pair().expect("socket pair");
            let datagrams = keep_frames(&PAYLOAD);
            let target = SocketAddr::from((Ipv4Addr::LOCALHOST, sink_addr.port()));
            let total = ROUNDS * FRAMES_PER_ROUND;
            let writer_task = tokio::spawn(async move {
                for _ in 0..ROUNDS {
                    if writer.write_all(&datagrams).await.is_err() {
                        return;
                    }
                }
                let _ = writer.flush().await;
            });
            // Every 512-byte Keep frame is 519 bytes; skip the 7-byte header.
            const FRAME_LEN: usize = PAYLOAD_LEN + 7;
            let socket = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("floor socket");
            let mut buffer = vec![0u8; 65_536];
            let start = Instant::now();
            let mut sent = 0usize;
            while sent < total {
                let Ok(read) = reader.read(&mut buffer).await else {
                    break;
                };
                if read == 0 {
                    break;
                }
                let mut offset = 0usize;
                while offset + FRAME_LEN <= read {
                    let payload_start = offset + 7;
                    let _ = socket
                        .try_send_to(&buffer[payload_start..payload_start + PAYLOAD_LEN], target);
                    offset += FRAME_LEN;
                    sent += 1;
                }
            }
            let elapsed = start.elapsed();
            let _ = writer_task.await;
            (elapsed, sent)
        });
        println!(
            "  syscall floor      {:8.1} ns/frame   (read + try_send_to, no parse or session state)",
            floor.0.as_secs_f64() * 1e9 / floor.1 as f64
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn main() {
    bench::run();
}
