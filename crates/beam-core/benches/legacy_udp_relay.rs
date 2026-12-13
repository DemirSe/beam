//! Burst-relay benchmark for the legacy length-prefixed UDP path.
//!
//! Drives the real [`handle_udp_stream`] fixed-destination path (its
//! `handle_fixed` relay) over a Unix socket pair with pre-encoded
//! length-prefixed frames. A loopback UDP responder answers every request
//! datagram with one burst of 16 echo datagrams (1200-byte QUIC-like and
//! 200-byte VoIP-like), so the number covers stream reassembly, UDP
//! `send_to`, the reply drain (awaited receive and non-blocking drain),
//! reply framing, and stream writes. The bench reads every
//! framed reply back off the stream and times the whole round trip per
//! reply datagram, plus process user/sys CPU time.
//!
//! Run with: `cargo bench -p beam-core --bench legacy_udp_relay`

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn main() {}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod bench {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    use beam_core::address::{Address, NetLocation};
    use beam_core::udp::legacy::{LegacyUdpConfig, handle_udp_stream};

    const BURST: usize = 16;
    const REQUEST_LEN: usize = 1200;
    const REQUESTS_PER_ROUND: usize = 8;
    const ROUNDS: usize = 2048;
    const WARMUP_ROUNDS: usize = 2;
    const READ_CHUNK_LEN: usize = 8192;
    // `USER_HZ` on Linux x86_64 and Android arm64 (verified with
    // `getconf CLK_TCK`); only used to report CPU time, never for timing.
    const TICKS_PER_SEC: f64 = 100.0;

    /// Reads `(utime_ticks, stime_ticks)` for this process from
    /// `/proc/self/stat`. Returns `(0, 0)` when the file cannot be read.
    fn cpu_ticks() -> (u64, u64) {
        let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
            return (0, 0);
        };
        let Some(rest) = stat.rsplit(')').next() else {
            return (0, 0);
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // Field 3 (state) is index 0 here, so utime (14) is 11 and stime (15)
        // is 12.
        let parse = |index: usize| fields.get(index).and_then(|f| f.parse::<u64>().ok());
        (parse(11).unwrap_or(0), parse(12).unwrap_or(0))
    }

    fn cpu_ms_since(start: (u64, u64)) -> (f64, f64) {
        let (user, sys) = cpu_ticks();
        (
            (user.saturating_sub(start.0)) as f64 * 1000.0 / TICKS_PER_SEC,
            (sys.saturating_sub(start.1)) as f64 * 1000.0 / TICKS_PER_SEC,
        )
    }

    /// Blocking loopback responder: every request datagram is answered with
    /// one burst of `BURST` datagrams of `reply_len` bytes back to the sender.
    fn spawn_responder(
        reply_len: usize,
    ) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("responder socket");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("responder read timeout");
        let addr = socket.local_addr().expect("responder address");
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_thread = Arc::clone(&stopped);
        let handle = std::thread::spawn(move || {
            let mut request = vec![0u8; 65_536];
            let reply = vec![0xa5u8; reply_len];
            while !stopped_thread.load(Ordering::Relaxed) {
                // Timeout, EINTR, or a transient error must never stop the
                // responder: a dead responder stalls the round.
                if let Ok((_, sender)) = socket.recv_from(&mut request) {
                    for _ in 0..BURST {
                        let _ = socket.send_to(&reply, sender);
                    }
                }
            }
        });
        (addr, stopped, handle)
    }

    fn request_frames() -> Vec<u8> {
        let payload = vec![0x3c; REQUEST_LEN];
        let mut frames = Vec::with_capacity(REQUESTS_PER_ROUND * (REQUEST_LEN + 2));
        for _ in 0..REQUESTS_PER_ROUND {
            frames.extend_from_slice(&(REQUEST_LEN as u16).to_be_bytes());
            frames.extend_from_slice(&payload);
        }
        frames
    }

    /// Reads length-prefixed reply frames until `want_payload` reply payload
    /// bytes have been framed in total (counting bytes already in `buffer`).
    /// Returns the total reply payload bytes seen. Stops early on EOF, a
    /// per-round deadline, or 300 ms without progress, so a lossy run reports
    /// a short count instead of hanging.
    async fn read_replies_until(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
        mut seen: usize,
        want_payload: usize,
    ) -> usize {
        let mut chunk = vec![0u8; READ_CHUNK_LEN];
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut last = seen;
        let mut idle_since = Instant::now();
        loop {
            loop {
                if buffer.len() < 2 {
                    break;
                }
                let len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
                if buffer.len() < 2 + len {
                    break;
                }
                seen += len;
                buffer.drain(..2 + len);
                last = seen;
                idle_since = Instant::now();
                if seen >= want_payload {
                    return seen;
                }
            }
            if seen != last {
                last = seen;
                idle_since = Instant::now();
            }
            if idle_since.elapsed() >= Duration::from_millis(300) || Instant::now() >= deadline {
                return seen;
            }
            match tokio::time::timeout(Duration::from_secs(2), client.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return seen,
                Ok(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
    }

    fn run_scenario(runtime: &tokio::runtime::Runtime, reply_len: usize, label: &str) {
        let config = Arc::new(LegacyUdpConfig {
            io_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(60),
            ..LegacyUdpConfig::new()
        });
        let (elapsed, got_replies, got_payload, cpu_user_ms, cpu_sys_ms) =
            runtime.block_on(async {
                let (responder_addr, responder_stop, responder_thread) = spawn_responder(reply_len);
                let destination = NetLocation {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: responder_addr.port(),
                };
                let frames = request_frames();

                let (mut client, server) = UnixStream::pair().expect("socket pair");
                let handler_config = Arc::clone(&config);
                let task = tokio::spawn(async move {
                    handle_udp_stream(server, destination, &handler_config).await
                });

                let mut buffer: Vec<u8> = Vec::with_capacity(READ_CHUNK_LEN);
                let mut seen_payload = 0usize;
                let replies_per_round = REQUESTS_PER_ROUND * BURST;
                let mut want = 0usize;
                for _ in 0..WARMUP_ROUNDS {
                    want += replies_per_round * reply_len;
                    client.write_all(&frames).await.expect("warmup frames");
                    seen_payload =
                        read_replies_until(&mut client, &mut buffer, seen_payload, want).await;
                }
                // Recompute the timed baseline from what actually arrived.
                let timed_start_payload = seen_payload;
                want = timed_start_payload;

                let cpu_start = cpu_ticks();
                let start = Instant::now();
                // Three consecutive short rounds mean replies have stopped
                // arriving (a lost session or a wedged responder), so end
                // the scenario short instead of grinding through every
                // remaining round's idle wait. The printed delivered count
                // makes the short run visible to the caller.
                let mut short_rounds = 0u32;
                for _ in 0..ROUNDS {
                    want += replies_per_round * reply_len;
                    client.write_all(&frames).await.expect("round frames");
                    seen_payload =
                        read_replies_until(&mut client, &mut buffer, seen_payload, want).await;
                    if seen_payload < want {
                        short_rounds += 1;
                        if short_rounds >= 3 {
                            break;
                        }
                    } else {
                        short_rounds = 0;
                    }
                }
                let elapsed = start.elapsed();
                let (cpu_user_ms, cpu_sys_ms) = cpu_ms_since(cpu_start);
                let got_payload = seen_payload - timed_start_payload;
                drop(client);
                let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
                responder_stop.store(true, Ordering::Relaxed);
                let _ = responder_thread.join();
                (
                    elapsed,
                    got_payload / reply_len,
                    got_payload,
                    cpu_user_ms,
                    cpu_sys_ms,
                )
            });

        let expected_replies = ROUNDS * REQUESTS_PER_ROUND * BURST;
        let secs = elapsed.as_secs_f64();
        let kpps = got_replies as f64 / secs / 1000.0;
        let ns_per_reply = elapsed.as_nanos() as f64 / got_replies.max(1) as f64;
        println!(
            "legacy udp relay ({label}): {BURST} x {reply_len} B replies/request, {REQUESTS_PER_ROUND} requests/round, {ROUNDS} rounds"
        );
        println!(
            "  replies            {ns_per_reply:8.1} ns/reply   {kpps:8.1} kreplies/s   {:?} total, delivered {got_replies}/{expected_replies} ({got_payload} B)",
            elapsed
        );
        println!(
            "RESULT bench=legacy_udp_relay scenario={label} replies_sent={expected_replies} replies_got={got_replies} elapsed_ns={} kpps={kpps:.1} ns_per_reply={ns_per_reply:.1} cpu_user_ms={cpu_user_ms:.1} cpu_sys_ms={cpu_sys_ms:.1}",
            elapsed.as_nanos()
        );
    }

    pub fn run() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        run_scenario(&runtime, 1200, "quic1200");
        run_scenario(&runtime, 200, "voip200");
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn main() {
    bench::run();
}
