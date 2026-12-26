//! Platform-independent Layer 3 TUN device abstraction.

use std::future::Future;
use std::io;

use tokio::sync::mpsc;

/// Maximum total time one TUN packet write (or one `send_batch` flush) may
/// park waiting for the device to become writable. A stalled device surfaces
/// `TimedOut` on expiry so the caller drops the packet instead of parking
/// the single-threaded `beam-tun` engine or shutdown forever. Shared by the
/// Linux and Android adapters so both bound a flush identically.
pub const TUN_TX_WRITABLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// A Layer 3 IP packet interface (Linux `/dev/net/tun`, Windows `WinTun`,
/// Android `VpnService` fd, or an in-memory test channel).
pub trait TunDevice: Send + 'static {
    /// Interface MTU in bytes (typically 1500).
    fn mtu(&self) -> usize;

    /// Whether the device accepts coalesced GSO superpackets on transmit
    /// (Linux `IFF_VNET_HDR` with TSO). Defaults to `false`.
    fn tx_gso(&self) -> bool {
        false
    }

    /// Receives one IP packet into `buf` and returns its byte length.
    fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Non-blocking receive of one additional queued packet for batching.
    /// Returns `Ok(None)` when no packet is immediately ready.
    fn try_recv_into(&mut self, _buf: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }

    /// Sends one complete IP packet to the OS / peer.
    fn send(&mut self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Sends a batch of complete IP packets, returning `(sent, first_err)`.
    ///
    /// If `first_err` is `Some(err)`, `packets[sent]` is the packet that failed;
    /// callers can inspect `err`, account for a transient drop, and continue at
    /// `sent + 1`. Implementations such as WinTun override this to amortize
    /// ring-buffer locking across the whole batch.
    fn send_batch<'a>(
        &'a mut self,
        packets: &'a [Vec<u8>],
    ) -> impl Future<Output = (usize, Option<io::Error>)> + Send + 'a {
        async move {
            for (index, packet) in packets.iter().enumerate() {
                if let Err(err) = self.send(packet).await {
                    return (index, Some(err));
                }
            }
            (packets.len(), None)
        }
    }
}

/// An in-memory bidirectional [`TunDevice`] pair for rootless tests.
pub struct MemoryTun {
    mtu: usize,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl MemoryTun {
    /// Creates a connected pair of in-memory TUN devices with `capacity` queued
    /// packets in each direction.
    pub fn pair(mtu: usize, capacity: usize) -> (Self, Self) {
        let cap = capacity.max(1);
        let (tx_a, rx_b) = mpsc::channel(cap);
        let (tx_b, rx_a) = mpsc::channel(cap);
        (
            Self {
                mtu,
                rx: rx_a,
                tx: tx_a,
            },
            Self {
                mtu,
                rx: rx_b,
                tx: tx_b,
            },
        )
    }

    /// Tries to receive a packet without waiting (useful in tests).
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.rx.try_recv().ok()
    }
}

impl TunDevice for MemoryTun {
    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(pkt) = self.rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "memory tun closed",
            ));
        };
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet exceeds receive buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let Ok(pkt) = self.rx.try_recv() else {
            return Ok(None);
        };
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet exceeds receive buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.tx
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "memory tun peer closed"))
    }

    async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        let mut sent = 0usize;
        for packet in packets {
            match self.tx.try_send(packet.clone()) {
                Ok(()) => sent += 1,
                Err(mpsc::error::TrySendError::Full(owned)) => {
                    if self.tx.send(owned).await.is_err() {
                        return (
                            sent,
                            Some(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "memory tun peer closed",
                            )),
                        );
                    }
                    sent += 1;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return (
                        sent,
                        Some(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "memory tun peer closed",
                        )),
                    );
                }
            }
        }
        (sent, None)
    }
}
