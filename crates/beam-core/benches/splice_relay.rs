//! Micro-benchmark comparing the former blocking `spawn_blocking` + `poll(2)`
//! splice loop against the new `AsyncFd`-driven `copy_one_way_async` (#277).
//!
//! Run with: `cargo bench -p beam-core --bench splice_relay`

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux_bench {
    use std::io::{self, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use beam_core::relay::{RelayActivity, RelayConfig, RelayStats, copy_one_way_async};
    use beam_sys::{EventFd, PollEvents, PollFd, SpliceFlags, pipe, poll, splice};

    const PIPE_SIZE: usize = 128 * 1024;
    const WORK_PER_ROUND: usize = 1024 * 1024;
    const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);

    /// Minimal replica of the former blocking `copy_one_way` loop (`poll(2)` +
    /// `EventFd` + 250 ms `STOP_POLL_INTERVAL`) used as the A/B baseline.
    struct BaselineStop {
        stopped: AtomicBool,
        event_fd: EventFd,
    }

    impl BaselineStop {
        fn new() -> Self {
            Self {
                stopped: AtomicBool::new(false),
                event_fd: EventFd::new().expect("eventfd"),
            }
        }

        fn stop(&self) {
            self.stopped.store(true, Ordering::Release);
            let _ = self.event_fd.notify();
        }
    }

    fn baseline_copy_one_way(
        source: OwnedFd,
        sink: OwnedFd,
        pipe_size: usize,
        stop: Option<&BaselineStop>,
    ) -> io::Result<RelayStats> {
        let (pipe_read, pipe_write) = pipe()?;
        let _ = beam_sys::set_pipe_size(pipe_write.as_raw_fd(), pipe_size);

        let src_fd = source.as_raw_fd();
        let sink_fd = sink.as_raw_fd();
        let stop_fd = stop.map(|s| s.event_fd.as_raw_fd());

        let mut in_pipe = 0_usize;
        let mut pipe_full = false;
        let mut read_done = false;
        let mut read_ready = true;
        let mut stats = RelayStats::default();

        loop {
            if stop.is_some_and(|s| s.stopped.load(Ordering::Acquire)) {
                return Ok(stats);
            }
            if read_ready && !read_done {
                stats.splice_calls += 1;
                match splice(
                    src_fd,
                    pipe_write.as_raw_fd(),
                    WORK_PER_ROUND,
                    SpliceFlags::MOVE | SpliceFlags::NONBLOCK,
                ) {
                    Ok(0) => {
                        read_done = true;
                        stats.eofs += 1;
                    }
                    Ok(n) => {
                        in_pipe += n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if in_pipe > 0 {
                            let mut p = [PollFd::new(src_fd, PollEvents::READ)];
                            stats.polls += 1;
                            pipe_full = poll(&mut p, Some(Duration::ZERO)).unwrap_or(0) > 0
                                && p[0].revents().contains(PollEvents::READ);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
                read_ready = false;
            }

            let mut remaining = WORK_PER_ROUND;
            while in_pipe > 0 && remaining > 0 {
                let len = in_pipe.min(remaining);
                stats.splice_calls += 1;
                match splice(
                    pipe_read.as_raw_fd(),
                    sink_fd,
                    len,
                    SpliceFlags::MOVE | SpliceFlags::NONBLOCK,
                ) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "pipe EOF with buffered data",
                        ));
                    }
                    Ok(n) => {
                        in_pipe -= n;
                        stats.bytes_a_to_b += n as u64;
                        remaining -= n;
                        pipe_full = false;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                    Err(e) => return Err(e),
                }
            }

            if read_done && in_pipe == 0 {
                beam_sys::shutdown_write(sink_fd)?;
                stats.half_closes += 1;
                return Ok(stats);
            }

            let mut fds = [
                if !read_done && !pipe_full {
                    PollFd::new(src_fd, PollEvents::READ)
                } else {
                    PollFd::ignored()
                },
                if !read_done && pipe_full {
                    PollFd::new(pipe_write.as_raw_fd(), PollEvents::WRITE)
                } else {
                    PollFd::ignored()
                },
                if in_pipe > 0 {
                    PollFd::new(sink_fd, PollEvents::WRITE)
                } else {
                    PollFd::ignored()
                },
                stop_fd.map_or(PollFd::ignored(), |fd| PollFd::new(fd, PollEvents::READ)),
            ];
            stats.polls += 1;
            let timeout = if stop.is_some() {
                STOP_POLL_INTERVAL
            } else {
                Duration::from_secs(30)
            };
            match poll(&mut fds, Some(timeout)) {
                Ok(_) => {
                    read_ready = !fds[0].revents().is_empty() || !fds[1].revents().is_empty();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        (client, server)
    }

    fn into_nonblocking_fd<T: Into<OwnedFd>>(stream: T) -> OwnedFd {
        let fd: OwnedFd = stream.into();
        beam_sys::set_nonblocking(fd.as_raw_fd()).expect("set_nonblocking");
        fd
    }

    fn bench_single_stream_tcp() {
        const TOTAL_BYTES: usize = 256 * 1024 * 1024;
        const CHUNK: usize = 64 * 1024;
        let cfg = RelayConfig::new().with_pipe_size(PIPE_SIZE);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");

        // Baseline: spawn_blocking + poll(2)
        let (base_elapsed, base_stats) = rt.block_on(async {
            let (mut client, relay_a) = tcp_pair();
            let (relay_b, mut target) = tcp_pair();
            let src = into_nonblocking_fd(relay_a);
            let dst = into_nonblocking_fd(relay_b);

            let started = Instant::now();
            let relay = tokio::task::spawn_blocking(move || {
                baseline_copy_one_way(src, dst, PIPE_SIZE, None)
            });
            let writer = thread::spawn(move || {
                let buf = vec![0x5au8; CHUNK];
                let mut left = TOTAL_BYTES;
                while left > 0 {
                    let n = left.min(buf.len());
                    client.write_all(&buf[..n]).expect("write");
                    left -= n;
                }
                client.shutdown(Shutdown::Write).expect("shutdown");
            });
            let reader = thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                let mut total = 0_usize;
                loop {
                    let n = target.read(&mut buf).expect("read");
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });

            let stats = relay.await.expect("join").expect("baseline relay");
            writer.join().expect("writer");
            let rx = reader.join().expect("reader");
            assert_eq!(rx, TOTAL_BYTES);
            (started.elapsed(), stats)
        });

        // Candidate: copy_one_way_async (AsyncFd)
        let (async_elapsed, async_stats) = rt.block_on(async {
            let (mut client, relay_a) = tcp_pair();
            let (relay_b, mut target) = tcp_pair();
            let src = into_nonblocking_fd(relay_a);
            let dst = into_nonblocking_fd(relay_b);
            let cfg = cfg.clone();

            let started = Instant::now();
            let relay = tokio::spawn(async move { copy_one_way_async(src, dst, &cfg, None).await });
            let writer = thread::spawn(move || {
                let buf = vec![0x5au8; CHUNK];
                let mut left = TOTAL_BYTES;
                while left > 0 {
                    let n = left.min(buf.len());
                    client.write_all(&buf[..n]).expect("write");
                    left -= n;
                }
                client.shutdown(Shutdown::Write).expect("shutdown");
            });
            let reader = thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                let mut total = 0_usize;
                loop {
                    let n = target.read(&mut buf).expect("read");
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });

            let stats = relay.await.expect("join").expect("async relay");
            writer.join().expect("writer");
            let rx = reader.join().expect("reader");
            assert_eq!(rx, TOTAL_BYTES);
            (started.elapsed(), stats)
        });

        let mib = TOTAL_BYTES as f64 / (1024.0 * 1024.0);
        let base_mibs = mib / base_elapsed.as_secs_f64();
        let async_mibs = mib / async_elapsed.as_secs_f64();

        println!(
            "\n=== 1. Single-Stream Bulk TCP Loopback ({TOTAL_BYTES} bytes, 128 KiB pipe) ==="
        );
        println!(
            "  blocking (poll): {:8.1} MiB/s  ({:6.2} ms)  splice_calls={:6}  polls={:6}",
            base_mibs,
            base_elapsed.as_secs_f64() * 1000.0,
            base_stats.splice_calls,
            base_stats.polls
        );
        println!(
            "  async (AsyncFd): {:8.1} MiB/s  ({:6.2} ms)  splice_calls={:6}  polls={:6}",
            async_mibs,
            async_elapsed.as_secs_f64() * 1000.0,
            async_stats.splice_calls,
            async_stats.polls
        );
        println!("  throughput ratio: {:.2}x", async_mibs / base_mibs);
    }

    fn bench_concurrent_bulk() {
        const STREAMS: usize = 64;
        const BYTES_PER_STREAM: usize = 2 * 1024 * 1024;
        const CHUNK: usize = 32 * 1024;
        let cfg = RelayConfig::new().with_pipe_size(PIPE_SIZE);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(128)
            .enable_all()
            .build()
            .expect("runtime");

        let run_case = |use_async: bool| {
            let cfg = cfg.clone();
            rt.block_on(async move {
                let started = Instant::now();
                let mut tasks = Vec::with_capacity(STREAMS);
                let mut io_tasks = Vec::with_capacity(STREAMS * 2);

                for _ in 0..STREAMS {
                    let (client, relay_a) = UnixStream::pair().expect("pair");
                    let (relay_b, target) = UnixStream::pair().expect("pair");
                    let src = into_nonblocking_fd(relay_a);
                    let dst = into_nonblocking_fd(relay_b);

                    if use_async {
                        let cfg = cfg.clone();
                        tasks.push(tokio::spawn(async move {
                            copy_one_way_async(src, dst, &cfg, None).await
                        }));
                    } else {
                        tasks.push(tokio::spawn(async move {
                            tokio::task::spawn_blocking(move || {
                                baseline_copy_one_way(src, dst, PIPE_SIZE, None)
                            })
                            .await
                            .expect("join")
                        }));
                    }

                    let client = tokio::net::UnixStream::from_std({
                        client.set_nonblocking(true).expect("nb");
                        client
                    })
                    .expect("tokio unix");
                    let target = tokio::net::UnixStream::from_std({
                        target.set_nonblocking(true).expect("nb");
                        target
                    })
                    .expect("tokio unix");

                    io_tasks.push(tokio::spawn(async move {
                        use tokio::io::AsyncWriteExt;
                        let mut w = client;
                        let buf = vec![0x33u8; CHUNK];
                        let mut left = BYTES_PER_STREAM;
                        while left > 0 {
                            let n = left.min(buf.len());
                            w.write_all(&buf[..n]).await.expect("write");
                            left -= n;
                        }
                        w.shutdown().await.expect("shutdown");
                    }));
                    io_tasks.push(tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        let mut r = target;
                        let mut buf = vec![0u8; CHUNK];
                        let mut total = 0_usize;
                        loop {
                            let n = r.read(&mut buf).await.expect("read");
                            if n == 0 {
                                break;
                            }
                            total += n;
                        }
                        assert_eq!(total, BYTES_PER_STREAM);
                    }));
                }

                let mut total_polls = 0_u64;
                for task in tasks {
                    let stats = task.await.expect("join").expect("relay");
                    assert_eq!(stats.bytes_a_to_b, BYTES_PER_STREAM as u64);
                    total_polls += stats.polls;
                }
                for io_task in io_tasks {
                    io_task.await.expect("io join");
                }
                (started.elapsed(), total_polls)
            })
        };

        let (base_elapsed, base_polls) = run_case(false);
        let (async_elapsed, async_polls) = run_case(true);
        let total_mib = (STREAMS * BYTES_PER_STREAM) as f64 / (1024.0 * 1024.0);

        println!(
            "\n=== 2. Concurrent Bulk Fan-Out ({STREAMS} streams x {} MiB = {:.0} MiB, 2 worker threads) ===",
            BYTES_PER_STREAM / (1024 * 1024),
            total_mib
        );
        println!(
            "  blocking (64 OS threads): {:7.1} MiB/s  ({:6.2} ms)  total_polls={base_polls}",
            total_mib / base_elapsed.as_secs_f64(),
            base_elapsed.as_secs_f64() * 1000.0
        );
        println!(
            "  async    ( 0 OS threads): {:7.1} MiB/s  ({:6.2} ms)  total_polls={async_polls}",
            total_mib / async_elapsed.as_secs_f64(),
            async_elapsed.as_secs_f64() * 1000.0
        );
        println!(
            "  speedup: {:.2}x",
            base_elapsed.as_secs_f64() / async_elapsed.as_secs_f64()
        );
    }

    fn bench_idle_wakeups() {
        const IDLE_STREAMS: usize = 100;
        const IDLE_WINDOW: Duration = Duration::from_secs(1);
        let cfg = RelayConfig::new()
            .with_pipe_size(PIPE_SIZE)
            .with_idle_timeout(Duration::from_secs(30));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(160)
            .enable_all()
            .build()
            .expect("runtime");

        // Baseline: 100 idle blocking relays
        let (base_polls, base_stop_ms) = rt.block_on(async {
            let stop = Arc::new(BaselineStop::new());
            let mut keep_alive = Vec::with_capacity(IDLE_STREAMS * 2);
            let mut tasks = Vec::with_capacity(IDLE_STREAMS);
            for _ in 0..IDLE_STREAMS {
                let (client, relay_a) = UnixStream::pair().expect("pair");
                let (relay_b, target) = UnixStream::pair().expect("pair");
                keep_alive.push((client, target));
                let src = into_nonblocking_fd(relay_a);
                let dst = into_nonblocking_fd(relay_b);
                let stop = Arc::clone(&stop);
                tasks.push(tokio::task::spawn_blocking(move || {
                    baseline_copy_one_way(src, dst, PIPE_SIZE, Some(&stop))
                }));
            }
            tokio::time::sleep(IDLE_WINDOW).await;
            let t0 = Instant::now();
            stop.stop();
            let mut polls = 0_u64;
            for task in tasks {
                polls += task.await.expect("join").expect("baseline").polls;
            }
            drop(keep_alive);
            (polls, t0.elapsed().as_secs_f64() * 1000.0)
        });

        // Candidate: 100 idle async relays
        let (async_polls, async_stop_ms) = rt.block_on(async {
            let activity = Arc::new(RelayActivity::new());
            let mut keep_alive = Vec::with_capacity(IDLE_STREAMS * 2);
            let mut tasks = Vec::with_capacity(IDLE_STREAMS);
            for _ in 0..IDLE_STREAMS {
                let (client, relay_a) = UnixStream::pair().expect("pair");
                let (relay_b, target) = UnixStream::pair().expect("pair");
                keep_alive.push((client, target));
                let src = into_nonblocking_fd(relay_a);
                let dst = into_nonblocking_fd(relay_b);
                let cfg = cfg.clone();
                let activity = Arc::clone(&activity);
                tasks.push(tokio::spawn(async move {
                    copy_one_way_async(src, dst, &cfg, Some(&activity)).await
                }));
            }
            tokio::time::sleep(IDLE_WINDOW).await;
            let t0 = Instant::now();
            activity.stop();
            let mut polls = 0_u64;
            for task in tasks {
                polls += task.await.expect("join").expect("async").polls;
            }
            drop(keep_alive);
            (polls, t0.elapsed().as_secs_f64() * 1000.0)
        });

        println!("\n=== 3. Idle Spliced Directions ({IDLE_STREAMS} directions for 1.0 s) ===");
        println!(
            "  blocking (poll + eventfd): total_polls={base_polls:4}  stop_latency={base_stop_ms:5.2} ms  blocking_threads={IDLE_STREAMS}  eventfds=1"
        );
        println!(
            "  async    (AsyncFd+Notify): total_polls={async_polls:4}  stop_latency={async_stop_ms:5.2} ms  blocking_threads=  0  eventfds=0"
        );
        println!(
            "  wakeup reduction: {:.2}x fewer waits",
            base_polls as f64 / async_polls.max(1) as f64
        );
    }

    fn bench_blocking_pool_isolation() {
        const ACTIVE_SPLICE: usize = 32;
        const BLOCKING_POOL: usize = 32;
        const PROBES: usize = 16;
        let cfg = RelayConfig::new()
            .with_pipe_size(PIPE_SIZE)
            .with_idle_timeout(Duration::from_secs(30));

        // Baseline: 32 active blocking splice directions saturate a 32-thread blocking pool.
        let base_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(BLOCKING_POOL)
            .enable_all()
            .build()
            .expect("runtime");

        let base_probe_timed_out = base_rt.block_on(async {
            let stop = Arc::new(BaselineStop::new());
            let mut keep_alive = Vec::with_capacity(ACTIVE_SPLICE);
            let mut tasks = Vec::with_capacity(ACTIVE_SPLICE);
            for _ in 0..ACTIVE_SPLICE {
                let (client, relay_a) = UnixStream::pair().expect("pair");
                let (relay_b, target) = UnixStream::pair().expect("pair");
                keep_alive.push((client, target));
                let src = into_nonblocking_fd(relay_a);
                let dst = into_nonblocking_fd(relay_b);
                let stop = Arc::clone(&stop);
                tasks.push(tokio::task::spawn_blocking(move || {
                    baseline_copy_one_way(src, dst, PIPE_SIZE, Some(&stop))
                }));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let probe = tokio::time::timeout(
                Duration::from_millis(200),
                tokio::task::spawn_blocking(|| 42_u32),
            )
            .await;
            let timed_out = probe.is_err();
            stop.stop();
            for task in tasks {
                let _ = task.await;
            }
            drop(keep_alive);
            timed_out
        });

        // Candidate: 32 active async splice directions leave the entire blocking pool free.
        let async_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(BLOCKING_POOL)
            .enable_all()
            .build()
            .expect("runtime");

        let async_probe_us = async_rt.block_on(async {
            let activity = Arc::new(RelayActivity::new());
            let mut keep_alive = Vec::with_capacity(ACTIVE_SPLICE);
            let mut tasks = Vec::with_capacity(ACTIVE_SPLICE);
            for _ in 0..ACTIVE_SPLICE {
                let (client, relay_a) = UnixStream::pair().expect("pair");
                let (relay_b, target) = UnixStream::pair().expect("pair");
                keep_alive.push((client, target));
                let src = into_nonblocking_fd(relay_a);
                let dst = into_nonblocking_fd(relay_b);
                let cfg = cfg.clone();
                let activity = Arc::clone(&activity);
                tasks.push(tokio::spawn(async move {
                    copy_one_way_async(src, dst, &cfg, Some(&activity)).await
                }));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            let t0 = Instant::now();
            for _ in 0..PROBES {
                let v = tokio::task::spawn_blocking(|| 42_u32).await.expect("probe");
                assert_eq!(v, 42);
            }
            let avg_us = t0.elapsed().as_micros() as f64 / PROBES as f64;
            activity.stop();
            for task in tasks {
                let _ = task.await;
            }
            drop(keep_alive);
            avg_us
        });

        println!(
            "\n=== 4. Blocking Pool Isolation ({ACTIVE_SPLICE} active splice dirs, max_blocking_threads={BLOCKING_POOL}) ==="
        );
        println!(
            "  blocking (poll): spawn_blocking probe timed out (>200 ms) = {base_probe_timed_out}"
        );
        println!(
            "  async (AsyncFd): {PROBES} spawn_blocking probes completed, avg latency = {async_probe_us:.1} us"
        );
    }

    /// Paced-writer regression arm (async only): 8 KiB every 1 ms. The removed
    /// adaptive batching added about 1 ms to half of these chunks while saving
    /// no measurable CPU, so per-chunk latency and splice calls are the signal.
    fn bench_paced_writer() {
        const CHUNKS: usize = 400;
        const CHUNK: usize = 8 * 1024;
        let cfg = RelayConfig::new().with_pipe_size(PIPE_SIZE);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");

        let (stats, latencies) = rt.block_on(async {
            let (mut client, relay_a) = UnixStream::pair().expect("pair");
            let (relay_b, target) = UnixStream::pair().expect("pair");
            let src = into_nonblocking_fd(relay_a);
            let dst = into_nonblocking_fd(relay_b);
            let relay = tokio::spawn(async move { copy_one_way_async(src, dst, &cfg, None).await });
            let writer = thread::spawn(move || {
                let mut sent_at = Vec::with_capacity(CHUNKS);
                let buf = vec![0x5au8; CHUNK];
                for _ in 0..CHUNKS {
                    client.write_all(&buf).expect("write");
                    sent_at.push(Instant::now());
                    thread::sleep(Duration::from_millis(1));
                }
                client.shutdown(Shutdown::Write).expect("shutdown");
                sent_at
            });
            let reader = thread::spawn(move || {
                let mut target = target;
                let mut received_at = Vec::with_capacity(CHUNKS);
                let mut received = 0_usize;
                let mut buf = [0_u8; CHUNK];
                loop {
                    let n = target.read(&mut buf).expect("read");
                    if n == 0 {
                        break;
                    }
                    received += n;
                    while received >= (received_at.len() + 1) * CHUNK {
                        received_at.push(Instant::now());
                    }
                }
                assert_eq!(received, CHUNKS * CHUNK);
                received_at
            });
            let stats = relay.await.expect("join").expect("async relay");
            let sent_at = writer.join().expect("writer");
            let received_at = reader.join().expect("reader");
            let mut latencies: Vec<Duration> = sent_at
                .iter()
                .zip(&received_at)
                .map(|(sent, got)| got.saturating_duration_since(*sent))
                .collect();
            latencies.sort();
            (stats, latencies)
        });

        println!(
            "\n=== 5. Paced Writer ({CHUNKS} x {} KiB every 1 ms, async) ===",
            CHUNK / 1024
        );
        println!(
            "  async (AsyncFd): splice_calls={}  polls={}  latency p50={:.0} us  p95={:.0} us  mean={:.0} us",
            stats.splice_calls,
            stats.polls,
            latencies[latencies.len() / 2].as_micros(),
            latencies[(latencies.len() * 95) / 100].as_micros(),
            latencies.iter().map(Duration::as_micros).sum::<u128>() / latencies.len() as u128
        );
    }

    /// Pipe-full regression arm (async only): a slow reader keeps the sink and
    /// the 128 KiB pipe full. The granted-size shortcut removes the wasted
    /// failed splice and readiness poll on each arithmetically full fill.
    fn bench_pipe_full() {
        const TOTAL_BYTES: usize = 16 * 1024 * 1024;
        const CHUNK: usize = 64 * 1024;
        let cfg = RelayConfig::new().with_pipe_size(PIPE_SIZE);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");

        let (elapsed, stats) = rt.block_on(async {
            let (mut client, relay_a) = UnixStream::pair().expect("pair");
            let (relay_b, target) = UnixStream::pair().expect("pair");
            let src = into_nonblocking_fd(relay_a);
            let dst = into_nonblocking_fd(relay_b);
            let started = Instant::now();
            let relay = tokio::spawn(async move { copy_one_way_async(src, dst, &cfg, None).await });
            let writer = thread::spawn(move || {
                let buf = vec![0x5au8; CHUNK];
                let mut left = TOTAL_BYTES;
                while left > 0 {
                    let n = left.min(buf.len());
                    client.write_all(&buf[..n]).expect("write");
                    left -= n;
                }
                client.shutdown(Shutdown::Write).expect("shutdown");
            });
            let reader = thread::spawn(move || {
                let mut target = target;
                thread::sleep(Duration::from_millis(200));
                let mut buf = [0_u8; 16 * 1024];
                let mut total = 0_usize;
                loop {
                    let n = target.read(&mut buf).expect("read");
                    if n == 0 {
                        break;
                    }
                    total += n;
                    thread::sleep(Duration::from_micros(150));
                }
                total
            });
            let stats = relay.await.expect("join").expect("async relay");
            writer.join().expect("writer");
            let rx = reader.join().expect("reader");
            assert_eq!(rx, TOTAL_BYTES);
            (started.elapsed(), stats)
        });

        println!(
            "\n=== 6. Pipe-Full Slow Reader ({} MiB, 128 KiB pipe, async) ===",
            TOTAL_BYTES / (1024 * 1024)
        );
        println!(
            "  async (AsyncFd): {:6.2} ms  splice_calls={:6}  polls={:6}  splices_per_mib={:.1}",
            elapsed.as_secs_f64() * 1000.0,
            stats.splice_calls,
            stats.polls,
            stats.splice_calls as f64 / (TOTAL_BYTES as f64 / (1024.0 * 1024.0))
        );
    }

    pub fn run() {
        bench_single_stream_tcp();
        bench_concurrent_bulk();
        bench_idle_wakeups();
        bench_blocking_pool_isolation();
        bench_paced_writer();
        bench_pipe_full();
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux_bench::run();
}
