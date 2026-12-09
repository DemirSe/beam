//! Async [`TunDevice`] over the descriptor that `VpnService` detached.

use std::io;

use beam_sys::LinuxTun;
use beam_tun::TunDevice;
use tokio::io::unix::AsyncFd;

/// Tokio adapter around [`LinuxTun`] for a started `VpnService` tunnel.
pub struct AndroidTun {
    inner: AsyncFd<LinuxTun>,
    mtu: usize,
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
        Ok(Self { inner, mtu })
    }

    /// Returns the interface name that `VpnService.Builder` created.
    pub fn name(&self) -> &str {
        self.inner.get_ref().name()
    }

    /// Writes one packet, awaiting writability only when the descriptor reports
    /// `WouldBlock`. A burst therefore costs no readiness registration per
    /// packet; only a full queue parks the task.
    async fn write_packet_wait(&self, packet: &[u8]) -> io::Result<()> {
        // Bounded `Interrupted` retries: a signal flood must surface an
        // error instead of spinning on this packet forever.
        const MAX_INTERRUPTED_WRITES: u32 = 16;
        let mut interrupted = 0u32;
        loop {
            match self.inner.get_ref().write_packet(packet) {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_INTERRUPTED_WRITES {
                        return Err(err);
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Err(err),
            }
            loop {
                let mut guard = self.inner.writable().await?;
                match guard.try_io(|inner| inner.get_ref().write_packet(packet)) {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(err))
                        if err.kind() == io::ErrorKind::Interrupted
                            || err.kind() == io::ErrorKind::WouldBlock =>
                    {
                        if err.kind() == io::ErrorKind::Interrupted {
                            interrupted += 1;
                            if interrupted > MAX_INTERRUPTED_WRITES {
                                return Err(err);
                            }
                        }
                        break;
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(_would_block) => continue,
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
        loop {
            match self.inner.get_ref().read_packet(buf) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read_packet(buf)) {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(Ok(n)) => return Ok(n),
                Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            match self.inner.get_ref().read_packet(buf) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(n) => return Ok(Some(n)),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.write_packet_wait(packet).await
    }

    async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        for (index, packet) in packets.iter().enumerate() {
            if let Err(err) = self.write_packet_wait(packet).await {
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
        let filler = [0_u8; 4096];
        let mut queued: usize = 0;
        // Fill until the descriptor itself refuses with `WouldBlock`. Any
        // other outcome (the 4096 cap, or a different error) means the queue
        // was never demonstrably full and the writability wait below would
        // not be exercised.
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

        // The batch's first write hits a full queue, and this drain only frees
        // space afterwards, so the batch must park on writability rather than
        // fail.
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
}
