//! Async [`TunDevice`] over the descriptor that `VpnService` detached.

use std::io;
use std::time::Duration;

use beam_sys::LinuxTun;
use beam_tun::{TUN_TX_WRITABLE_TIMEOUT, TunDevice};
use tokio::io::unix::AsyncFd;

/// Tokio adapter around [`LinuxTun`] for a started `VpnService` tunnel.
pub struct AndroidTun {
    inner: AsyncFd<LinuxTun>,
    mtu: usize,
    /// Total writability wait budget for one packet (or one batch flush).
    /// Tests widen it so scheduling jitter cannot race the 50 ms default.
    tx_writable_timeout: Duration,
}

/// Bounded `Interrupted` retries for one packet read or write. The inner
/// `LinuxTun::read_packet` already retries 32 times; this bound stops a
/// signal flood from spinning the loops forever after that is exhausted.
const MAX_INTERRUPTED: u32 = 16;

/// Calls `read` until it reports something other than `Interrupted`, counting
/// interruptions into `interrupted` (shared across the `recv` phases) and
/// returning the `Interrupted` error once the bound is exceeded.
fn read_packet_bounded<F>(interrupted: &mut u32, buf: &mut [u8], mut read: F) -> io::Result<usize>
where
    F: FnMut(&mut [u8]) -> io::Result<usize>,
{
    loop {
        match read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                *interrupted += 1;
                if *interrupted > MAX_INTERRUPTED {
                    return Err(err);
                }
            }
            other => return other,
        }
    }
}

impl AndroidTun {
    /// Registers `tun` with the current Tokio runtime, which must already be
    /// running.
    pub fn new(tun: LinuxTun, mtu: usize) -> io::Result<Self> {
        // The deprecated constructor keeps this crate free of `unsafe`:
        // `LinuxTun` owns its descriptor for the wrapper's whole lifetime, so
        // the registration cannot outlive the descriptor it refers to.
        #[allow(deprecated)]
        let inner = AsyncFd::new(tun)?;
        Ok(Self {
            inner,
            mtu,
            tx_writable_timeout: TUN_TX_WRITABLE_TIMEOUT,
        })
    }

    /// Returns the interface name that `VpnService.Builder` created.
    pub fn name(&self) -> &str {
        self.inner.get_ref().name()
    }

    /// Writes one packet against a fresh [`TUN_TX_WRITABLE_TIMEOUT`] budget.
    async fn write_packet_wait(&self, packet: &[u8]) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + self.tx_writable_timeout;
        self.write_packet_until(packet, deadline).await
    }

    /// Writes one packet, awaiting writability only when the descriptor reports
    /// `WouldBlock`, until `deadline` elapses. A burst therefore costs no
    /// readiness registration per packet; only a full queue parks the task,
    /// and only until the shared deadline. `send_batch` passes one deadline
    /// for the whole flush so a stalled batch costs ~one budget, not one
    /// budget per packet.
    async fn write_packet_until(
        &self,
        packet: &[u8],
        write_deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        // Bounded `Interrupted` retries: a signal flood must surface an
        // error instead of spinning on this packet forever.
        let mut interrupted = 0u32;
        let mut attempted = false;
        loop {
            // `timeout_at` alone is a soft deadline: Tokio polls the inner
            // future before the delay, and the `Interrupted` retry below
            // breaks back to a direct write with stale readiness. Check the
            // deadline explicitly before every retry and at the top of the
            // wait loop. The descriptor is non-blocking, so the first direct
            // write is one syscall that lands instantly or fails
            // `WouldBlock` without parking: attempt it even when the
            // deadline has already passed (a stale shared batch deadline),
            // and let the deadline govern any wait beyond that attempt.
            if attempted && tokio::time::Instant::now() >= write_deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TUN device not writable before the TX deadline",
                ));
            }
            attempted = true;
            match self.inner.get_ref().write_packet(packet) {
                Ok(n) if n == packet.len() => return Ok(()),
                // Short write: the packet was not fully queued, so it must
                // surface as an unsent packet (batch index not advanced),
                // never as a truncated packet counted as sent.
                Ok(n) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("short TUN write: {n} of {} bytes", packet.len()),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(err),
            }
            loop {
                if tokio::time::Instant::now() >= write_deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TUN device not writable before the TX deadline",
                    ));
                }
                let mut guard =
                    match tokio::time::timeout_at(write_deadline, self.inner.writable()).await {
                        Ok(Ok(guard)) => guard,
                        Ok(Err(err)) => return Err(err),
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "TUN device not writable before the TX deadline",
                            ));
                        }
                    };
                match guard.try_io(|inner| inner.get_ref().write_packet(packet)) {
                    Ok(Ok(n)) if n == packet.len() => return Ok(()),
                    Ok(Ok(n)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("short TUN write: {n} of {} bytes", packet.len()),
                        ));
                    }
                    // `try_io` maps a `WouldBlock` from the closure to
                    // `Err(TryIoError)` (and clears readiness), so an
                    // `Ok(Err(WouldBlock))` here is unreachable in practice;
                    // keep it as a defensive break back to the direct write,
                    // whose loop-top deadline check bounds the retry.
                    Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                        interrupted += 1;
                        if interrupted > MAX_INTERRUPTED {
                            return Err(err);
                        }
                        break;
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_try_io) => continue,
                }
            }
        }
    }
}

impl TunDevice for AndroidTun {
    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut interrupted = 0_u32;
        match read_packet_bounded(&mut interrupted, buf, |b| {
            self.inner.get_ref().read_packet(b)
        }) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        loop {
            let mut guard = self.inner.readable().await?;
            // Readiness succeeded: progress was made, so the direct-read
            // phase's interruptions must not carry into this phase.
            interrupted = 0;
            match guard.try_io(|inner| {
                read_packet_bounded(&mut interrupted, buf, |b| inner.get_ref().read_packet(b))
            }) {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut interrupted = 0_u32;
        match read_packet_bounded(&mut interrupted, buf, |b| {
            self.inner.get_ref().read_packet(b)
        }) {
            Ok(0) => Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => Ok(Some(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.write_packet_wait(packet).await
    }

    async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        // One shared deadline for the whole flush: a stalled device costs
        // ~one budget total. Each packet still makes its first instant
        // direct attempt even past the deadline (see `write_packet_until`);
        // a `WouldBlock` there surfaces `TimedOut` immediately with no
        // extra wait, and the caller drops/counts the remainder.
        let deadline = tokio::time::Instant::now() + self.tx_writable_timeout;
        for (index, packet) in packets.iter().enumerate() {
            if let Err(err) = self.write_packet_until(packet, deadline).await {
                return (index, Some(err));
            }
        }
        (packets.len(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::Duration;

    /// Builds a TUN over one end of a socket pair, standing in for the
    /// `VpnService` descriptor on host tests.
    fn socketpair_tun(mtu: usize) -> (AndroidTun, UnixStream) {
        let (local, peer) = UnixStream::pair().expect("socketpair");
        let tun =
            LinuxTun::from_detached_fd(local.into_raw_fd(), "tun0").expect("detached descriptor");
        let tun = AndroidTun::new(tun, mtu).expect("registered TUN");
        (tun, peer)
    }

    #[tokio::test]
    async fn send_writes_a_packet_to_the_descriptor() {
        let (mut tun, mut peer) = socketpair_tun(1500);
        assert_eq!(tun.mtu(), 1500);
        assert_eq!(tun.name(), "tun0");

        tun.send(b"ip-packet").await.expect("send");

        let mut received = [0_u8; 16];
        let n = peer.read(&mut received).expect("peer read");
        assert_eq!(&received[..n], b"ip-packet");
    }

    #[tokio::test]
    async fn recv_reads_a_packet_and_try_recv_is_non_blocking() {
        let (mut tun, mut peer) = socketpair_tun(1500);

        assert!(
            tun.try_recv_into(&mut [0_u8; 64])
                .expect("try_recv")
                .is_none(),
            "no packet is queued yet"
        );

        peer.write_all(b"inbound").expect("peer write");
        let mut buf = [0_u8; 64];
        let n = tun.recv(&mut buf).await.expect("recv");
        assert_eq!(&buf[..n], b"inbound");
    }

    /// Builds a TUN over one end of a datagram socket pair, so packet
    /// boundaries and `WouldBlock` behave like a `VpnService` descriptor.
    fn datagram_tun() -> (AndroidTun, UnixDatagram) {
        let (local, peer) = UnixDatagram::pair().expect("socketpair");
        let tun =
            LinuxTun::from_detached_fd(local.into_raw_fd(), "tun0").expect("detached descriptor");
        (AndroidTun::new(tun, 1500).expect("registered TUN"), peer)
    }

    /// Caps the TUN end's send buffer before the queue-full test fills it, so
    /// `WouldBlock` arrives after a packet or two on any host. Without the
    /// cap, a host whose `wmem_default` is at least 16 MiB accepts the full
    /// 4096-packet filler cap without ever refusing, and the fill queues
    /// that much kernel memory before failing. The kernel doubles the
    /// request, so the effective value is checked rather than assumed.
    fn limit_send_buffer(tun: &AndroidTun) {
        use std::os::fd::AsRawFd as _;

        let fd = tun.inner.get_ref().as_raw_fd();
        beam_sys::set_udp_send_buffer(fd, 4096).expect("cap TUN send buffer");
        let effective = beam_sys::get_udp_send_buffer(fd).expect("read TUN send buffer");
        assert!(
            effective > 0 && effective <= 16_384,
            "send buffer cap did not take effect: effective {effective}"
        );
    }

    /// Fills the TUN send queue until the descriptor itself refuses with
    /// `WouldBlock` and returns how many filler packets were queued. Any
    /// other outcome (the 4096 cap, or a different error) means the queue
    /// was never demonstrably full and a writability wait would not be
    /// exercised.
    fn fill_until_would_block(tun: &AndroidTun) -> usize {
        let filler = [0_u8; 4096];
        let mut queued: usize = 0;
        let hit_would_block = loop {
            match tun.inner.get_ref().write_packet(&filler) {
                Ok(_) => {
                    queued += 1;
                    if queued >= 4096 {
                        break false;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break true,
                Err(err) => panic!("filler write failed unexpectedly: {err}"),
            }
        };
        assert!(
            hit_would_block,
            "filler never hit WouldBlock after {queued} packets; the queue \
             was not demonstrably full"
        );
        assert!(
            queued > 0 && queued < 4096,
            "queued {queued} filler packets, expected 1..4096"
        );
        queued
    }

    /// Returns a payload larger than a default Unix-datagram send buffer, so the
    /// socket rejects it with `EMSGSIZE` instead of queueing it.
    fn oversized_packet() -> Vec<u8> {
        let wmem_default = std::fs::read_to_string("/proc/sys/net/core/wmem_default")
            .ok()
            .and_then(|text| text.trim().parse::<usize>().ok())
            .unwrap_or(212_992);
        vec![0_u8; wmem_default.saturating_mul(2).saturating_add(65_536)]
    }

    #[tokio::test]
    async fn send_batch_writes_every_packet_in_order() {
        let (mut tun, peer) = datagram_tun();
        let packets = vec![
            b"packet-1".to_vec(),
            b"packet-2".to_vec(),
            b"packet-3".to_vec(),
        ];

        let (sent, err) = tun.send_batch(&packets).await;
        assert_eq!(sent, 3);
        assert!(err.is_none());

        let mut buf = [0_u8; 64];
        for expected in &packets {
            let n = peer.recv(&mut buf).expect("peer recv");
            assert_eq!(&buf[..n], expected.as_slice());
        }
    }

    #[tokio::test]
    async fn send_batch_waits_for_writability_when_the_queue_is_full() {
        let (mut tun, peer) = datagram_tun();
        limit_send_buffer(&tun);
        let queued = fill_until_would_block(&tun);

        // The batch's first write hits a full queue, and this drain only frees
        // space afterwards, so the batch must park on writability rather than
        // fail. Widen the per-batch budget so the drain task's wakeup cannot
        // race the 50 ms production deadline under load.
        tun.tx_writable_timeout = Duration::from_secs(5);
        peer.set_nonblocking(true).expect("nonblocking peer");
        let peer = tokio::net::UnixDatagram::from_std(peer).expect("async peer");
        let packets = vec![b"burst-1".to_vec(), b"burst-2".to_vec()];
        let expected = packets.clone();
        let drain = tokio::spawn(async move {
            let mut buf = [0_u8; 8192];
            let mut drained = Vec::new();
            for _ in 0..queued + expected.len() {
                let n = peer.recv(&mut buf).await.expect("peer recv");
                drained.push(buf[..n].to_vec());
            }
            drained
        });

        let (sent, err) = tokio::time::timeout(Duration::from_secs(5), tun.send_batch(&packets))
            .await
            .expect("send_batch timed out waiting for writability");
        assert_eq!(sent, 2);
        assert!(err.is_none());

        let drained = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .expect("drain task timed out")
            .expect("drain task");
        assert_eq!(&drained[queued..], packets.as_slice());
    }

    #[tokio::test]
    async fn send_batch_reports_the_failing_packet_index() {
        let (mut tun, peer) = datagram_tun();
        let packets = vec![b"delivered".to_vec(), oversized_packet()];

        let (sent, err) = tun.send_batch(&packets).await;
        assert_eq!(sent, 1, "the first packet was written");
        let err = err.expect("the oversized packet must fail");
        // Linux and Android use the asm-generic `EMSGSIZE` for this rejection.
        const EMSGSIZE: i32 = 90;
        assert_eq!(err.raw_os_error(), Some(EMSGSIZE), "{err}");

        let mut buf = [0_u8; 64];
        let n = peer.recv(&mut buf).expect("peer recv");
        assert_eq!(&buf[..n], b"delivered");
    }

    #[tokio::test]
    async fn send_to_stalled_tun_times_out_instead_of_hanging() {
        let (mut tun, _peer) = datagram_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);

        // The peer never drains, so this send must surface the bounded-wait
        // error promptly instead of parking on writability forever.
        let start = std::time::Instant::now();
        let err = tun
            .send(b"stalled-packet")
            .await
            .expect_err("send to a stalled TUN must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40),
            "stalled send gave up before the 50 ms budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled send took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn send_batch_to_stalled_tun_times_out_within_one_shared_budget() {
        let (mut tun, _peer) = datagram_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);

        // The peer never drains. One shared batch deadline must bound the
        // whole flush to ~50 ms, not 50 ms per packet (8 x 50 ms = 400 ms).
        let packets: Vec<Vec<u8>> = (0..8).map(|_| b"stalled".to_vec()).collect();
        let start = std::time::Instant::now();
        let (sent, err) = tun.send_batch(&packets).await;
        let err = err.expect("a stalled batch must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert_eq!(sent, 0, "no packet fits a full queue");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40),
            "stalled batch gave up before the shared 50 ms budget: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "stalled batch took {elapsed:?}; expected ~one shared 50 ms \
             budget, not one budget per packet"
        );
    }

    #[test]
    fn persistent_interrupted_reads_stop_at_the_bound() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let stub_calls = Arc::clone(&calls);
        let mut interrupted = 0_u32;
        let err = read_packet_bounded(&mut interrupted, &mut [0_u8; 64], |buf| {
            let attempt = stub_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if attempt <= 100 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                buf[0] = 7;
                Ok(1)
            }
        })
        .expect_err("persistent Interrupted must surface instead of spinning");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            usize::try_from(MAX_INTERRUPTED).expect("bound fits usize") + 1
        );
    }

    #[tokio::test]
    async fn expired_deadline_still_attempts_one_instant_write() {
        let expired = tokio::time::Instant::now() - Duration::from_secs(1);

        // Instantly writable: the first attempt lands even though the
        // (shared batch) deadline already passed, with no parking.
        let (tun, peer) = datagram_tun();
        tun.write_packet_until(b"past-deadline", expired)
            .await
            .expect("first instant write past the deadline must land");
        let mut buf = [0_u8; 64];
        let n = peer.recv(&mut buf).expect("peer recv");
        assert_eq!(&buf[..n], b"past-deadline");

        // Full queue: the first attempt fails WouldBlock and the expired
        // deadline surfaces TimedOut immediately, without waiting.
        let (tun, _peer) = datagram_tun();
        limit_send_buffer(&tun);
        let _queued = fill_until_would_block(&tun);
        let start = std::time::Instant::now();
        let err = tun
            .write_packet_until(b"stalled", expired)
            .await
            .expect_err("a full queue past the deadline must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "expired-deadline write waited instead of failing fast: {:?}",
            start.elapsed()
        );
    }
}
