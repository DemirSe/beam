//! Async WinTun adapter implementing [`beam_tun::TunDevice`].
//!
//! WinTun only offers a blocking wait for received packets, so a dedicated
//! `beam-wintun-rx` thread owns the receive side and forwards length-prefixed
//! batches over a bounded channel, recycling drained batch buffers back to the
//! reader thread to avoid per-batch heap allocation and copying. The async side
//! writes straight into the ring (batching `tx_lock` across `send_batch`): a
//! full ring is transient, and the caller counts the drop.

use std::io;
use std::sync::LazyLock;
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use beam_tun::RateLimiter;
use beam_tun::rx_batch::{
    BatchDecoder, RX_BATCH_MAX_BYTES, RX_BATCH_MAX_PACKETS, push_frame, push_frame_forced,
};
use tokio::sync::mpsc;
use tracing::{debug, warn};

#[cfg(windows)]
use beam_sys::windows::wintun::{
    DEFAULT_RING_CAPACITY, WINTUN_0_14_1_AMD64_SHA256, WinTunAdapter, WinTunLib, WinTunSession,
    WinTunShutdown, decode_sha256_hex,
};
#[cfg(windows)]
use beam_tun::TunDevice;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::thread::JoinHandle;

/// Tunnel type recorded on the adapter, so Device Manager groups it under beam.
#[cfg(windows)]
const TUNNEL_TYPE: &str = "Beam";

/// Batches queued between the reader thread and the async receiver.
///
/// Each queued item is one length-prefixed batch of up to 32 packets / 64 KiB
/// (see `beam_tun::rx_batch`). Eight slots keep the same 256-packet slack the
/// pre-batching queue had (about 30 ms at 8.6k packets/s) instead of growing
/// queueing delay 32x, and cap the footprint at 8 * 64 KiB.
const RX_QUEUE_CAPACITY: usize = 8;

/// Initial capacity for a newly allocated RX batch buffer before recycling.
const INITIAL_BATCH_CAPACITY: usize = 8 * 1024;

/// Maximum buffer capacity eligible for recycling, so a one-off jumbo packet
/// does not pin > 68 KiB permanently in the pool.
const MAX_RECYCLED_BATCH_CAP: usize = RX_BATCH_MAX_BYTES + 4096;

/// At most 3 oversized-packet warnings per 30 s window.
static OVERSIZE_PACKET_LOG: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3, Duration::from_secs(30)));

/// Platform-independent async receiver over length-prefixed RX batches with
/// bounded buffer recycling.
struct RxBatchQueue {
    /// `None` once shutdown closed the queue to release a blocked reader.
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    /// Returns drained batch buffers to the reader thread without blocking.
    recycle_tx: std_mpsc::SyncSender<Vec<u8>>,
    /// Batch currently being decoded; empty once fully consumed.
    decoder: BatchDecoder,
}

impl RxBatchQueue {
    fn new(rx: mpsc::Receiver<Vec<u8>>, recycle_tx: std_mpsc::SyncSender<Vec<u8>>) -> Self {
        Self {
            rx: Some(rx),
            recycle_tx,
            decoder: BatchDecoder::new(),
        }
    }

    fn close(&mut self) {
        drop(self.rx.take());
    }

    fn recycle_if_drained(&mut self) {
        if let Some(buf) = self.decoder.take_if_drained()
            && buf.capacity() <= MAX_RECYCLED_BATCH_CAP
        {
            let _ = self.recycle_tx.try_send(buf);
        }
    }

    /// Pops the next packet that fits in `buf` from the current batch, skipping
    /// any oversized packet instead of returning a fatal device error.
    fn next_fitting_packet(&mut self, buf: &mut [u8]) -> Option<usize> {
        while let Some(packet) = self.decoder.next_packet() {
            if packet.len() <= buf.len() {
                let len = packet.len();
                buf[..len].copy_from_slice(packet);
                self.recycle_if_drained();
                return Some(len);
            }
            if let Some(suppressed) = OVERSIZE_PACKET_LOG.allow() {
                warn!(
                    packet_len = packet.len(),
                    buf_len = buf.len(),
                    suppressed,
                    "dropping oversized WinTun packet"
                );
            }
        }
        self.recycle_if_drained();
        None
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(len) = self.next_fitting_packet(buf) {
                return Ok(len);
            }
            let Some(queue) = self.rx.as_mut() else {
                return Err(closed());
            };
            let Some(batch) = queue.recv().await else {
                return Err(closed());
            };
            self.decoder.push_batch(batch);
        }
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(len) = self.next_fitting_packet(buf) {
            return Ok(Some(len));
        }
        loop {
            let Some(queue) = self.rx.as_mut() else {
                return Err(closed());
            };
            let batch = match queue.try_recv() {
                Ok(batch) => batch,
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => return Err(closed()),
            };
            self.decoder.push_batch(batch);
            if let Some(len) = self.next_fitting_packet(buf) {
                return Ok(Some(len));
            }
        }
    }
}

/// Async handle to a WinTun adapter and its Layer 3 session.
#[cfg(windows)]
pub struct AsyncWinTun {
    session: Arc<WinTunSession>,
    shutdown: WinTunShutdown,
    name: String,
    mtu: usize,
    queue: RxBatchQueue,
    reader: Option<JoinHandle<()>>,
}

#[cfg(windows)]
impl AsyncWinTun {
    /// Creates (or reopens) the named WinTun adapter and starts a session.
    ///
    /// `wintun.dll` is loaded from the executable directory after its pinned
    /// SHA-256 was verified, so neither `PATH` nor the current directory can
    /// supply the module.
    pub fn open(name: &str, mtu: usize) -> io::Result<Self> {
        if mtu == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WinTun MTU must be positive",
            ));
        }
        let digest = decode_sha256_hex(WINTUN_0_14_1_AMD64_SHA256)?;
        let lib = Arc::new(WinTunLib::load_from_exe_dir(Some(&digest))?);
        let adapter = Arc::new(WinTunAdapter::create(lib, name, TUNNEL_TYPE)?);
        let session = Arc::new(adapter.start_session(DEFAULT_RING_CAPACITY)?);
        let shutdown = session.shutdown_handle();
        let (tx, rx) = mpsc::channel::<Vec<u8>>(RX_QUEUE_CAPACITY);
        let (recycle_tx, recycle_rx) = std_mpsc::sync_channel::<Vec<u8>>(RX_QUEUE_CAPACITY);
        let reader_session = Arc::clone(&session);
        let reader = std::thread::Builder::new()
            .name("beam-wintun-rx".into())
            .spawn(move || {
                pump_rx_loop(
                    tx,
                    recycle_rx,
                    |max_packets, on_packet| reader_session.drain_rx_batch(max_packets, on_packet),
                    || reader_session.wait_for_rx(),
                )
            })?;
        Ok(Self {
            session,
            shutdown,
            name: name.to_owned(),
            mtu,
            queue: RxBatchQueue::new(rx, recycle_tx),
            reader: Some(reader),
        })
    }

    /// LUID of the adapter's network interface, for IP Helper and WFP calls.
    pub fn luid(&self) -> u64 {
        self.session.luid()
    }

    /// Adapter name as passed to [`AsyncWinTun::open`].
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(windows)]
impl TunDevice for AsyncWinTun {
    fn mtu(&self) -> usize {
        self.mtu
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.queue.recv(buf).await
    }

    fn try_recv_into(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.queue.try_recv_into(buf)
    }

    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.session.send_packet(packet)
    }

    async fn send_batch(&mut self, packets: &[Vec<u8>]) -> (usize, Option<io::Error>) {
        self.session.send_packets(packets)
    }
}

#[cfg(windows)]
impl Drop for AsyncWinTun {
    fn drop(&mut self) {
        // Signal first: a reader blocked in `wait_for_rx` or draining the ring
        // observes the atomic flag and event immediately.
        let _ = self.shutdown.signal();
        // Then close the queue, which releases a reader blocked in
        // `blocking_send` on a full queue. Both waits are bounded, so the join
        // below cannot hang.
        self.queue.close();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Error reported once the receive side of the device stopped.
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "WinTun receive queue closed")
}

/// Generic RX batch pump shared between the Windows WinTun reader thread and
/// cross-platform unit tests.
///
/// Drains up to [`RX_BATCH_MAX_PACKETS`] packets (or [`RX_BATCH_MAX_BYTES`]
/// bytes) directly into a recycled batch buffer under a single `drain_batch`
/// call, waiting via `wait_rx` only when the ring is empty.
fn pump_rx_loop<D, W>(
    tx: mpsc::Sender<Vec<u8>>,
    recycle_rx: std_mpsc::Receiver<Vec<u8>>,
    mut drain_batch: D,
    mut wait_rx: W,
) where
    D: FnMut(usize, &mut dyn FnMut(&[u8]) -> bool) -> io::Result<usize>,
    W: FnMut() -> io::Result<()>,
{
    let mut carried: Vec<u8> = Vec::new();
    let mut spare: Option<Vec<u8>> = None;
    loop {
        let mut batch = spare.take().unwrap_or_else(|| match recycle_rx.try_recv() {
            Ok(mut buf) => {
                buf.clear();
                buf
            }
            Err(_) => Vec::with_capacity(INITIAL_BATCH_CAPACITY),
        });
        let mut count = 0;
        if !carried.is_empty() {
            push_frame_forced(&mut batch, &carried);
            carried.clear();
            count += 1;
        }

        let remaining = RX_BATCH_MAX_PACKETS.saturating_sub(count);
        if remaining > 0 {
            let mut on_packet = |pkt: &[u8]| -> bool {
                if pkt.is_empty() {
                    return true;
                }
                if count == 0 {
                    push_frame_forced(&mut batch, pkt);
                    count += 1;
                    return true;
                }
                if push_frame(&mut batch, pkt) {
                    count += 1;
                    true
                } else {
                    carried.clear();
                    carried.extend_from_slice(pkt);
                    false
                }
            };
            match drain_batch(remaining, &mut on_packet) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    debug!(error = %err, "WinTun session shut down; reader thread exiting");
                    return;
                }
                Err(err) => {
                    warn!(error = %err, "WinTun receive failed; reader thread exiting");
                    return;
                }
            }
        }

        if count == 0 {
            // Keep the empty buffer across `wait_rx()` instead of dropping and
            // reallocating on every idle wakeup.
            batch.clear();
            spare = Some(batch);
            match wait_rx() {
                Ok(()) => continue,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    debug!(error = %err, "WinTun session shut down; reader thread exiting");
                    return;
                }
                Err(err) => {
                    warn!(error = %err, "WinTun wait failed; reader thread exiting");
                    return;
                }
            }
        }

        if tx.blocking_send(batch).is_err() {
            debug!("WinTun receive queue closed; reader thread exiting");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    #[tokio::test]
    async fn oversized_packet_is_dropped_without_killing_the_stream() {
        let (tx, rx) = mpsc::channel(4);
        let (recycle_tx, recycle_rx) = std_mpsc::sync_channel(4);
        let mut batch = Vec::new();
        push_frame(&mut batch, &[1, 2, 3, 4, 5]); // exceeds 4-byte buf
        push_frame(&mut batch, &[9, 8, 7]); // fits
        tx.send(batch).await.unwrap();

        let mut queue = RxBatchQueue::new(rx, recycle_tx);
        let mut buf = [0u8; 4];
        let n = queue.recv(&mut buf).await.expect("oversize skipped");
        assert_eq!(n, 3);
        assert_eq!(&buf[..3], &[9, 8, 7]);
        // Drained batch buffer was recycled back to the pool.
        assert!(recycle_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn try_recv_into_reports_eof_when_sender_disconnects() {
        let (tx, rx) = mpsc::channel(2);
        let (recycle_tx, _recycle_rx) = std_mpsc::sync_channel(2);
        drop(tx);
        let mut queue = RxBatchQueue::new(rx, recycle_tx);
        let mut buf = [0u8; 16];
        let err = queue
            .try_recv_into(&mut buf)
            .expect_err("disconnected must return EOF");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn pump_batches_carries_over_skips_empty_and_recycles_buffers() {
        let (tx, rx) = mpsc::channel(4);
        let (recycle_tx, recycle_rx) = std_mpsc::sync_channel(4);

        let mut packets: VecDeque<Vec<u8>> = VecDeque::new();
        packets.push_back(Vec::new()); // 0-byte packet must be skipped
        packets.push_back(vec![0xAA; 40_000]);
        packets.push_back(vec![0xBB; 40_000]); // forces carry-over past 64 KiB
        packets.push_back(vec![0xCC; 128]);

        let producer = std::thread::spawn(move || {
            pump_rx_loop(
                tx,
                recycle_rx,
                |max_packets, on_packet| {
                    let mut drained = 0;
                    while drained < max_packets {
                        let Some(pkt) = packets.pop_front() else {
                            break;
                        };
                        drained += 1;
                        if !on_packet(&pkt) {
                            break;
                        }
                    }
                    Ok(drained)
                },
                || Err(io::Error::new(io::ErrorKind::UnexpectedEof, "done")),
            );
        });

        let mut queue = RxBatchQueue::new(rx, recycle_tx);
        let mut buf = vec![0u8; 65_535];

        let n1 = queue.recv(&mut buf).await.unwrap();
        assert_eq!(n1, 40_000);
        assert!(buf[..n1].iter().all(|&b| b == 0xAA));

        let n2 = queue.recv(&mut buf).await.unwrap();
        assert_eq!(n2, 40_000);
        assert!(buf[..n2].iter().all(|&b| b == 0xBB));

        let n3 = queue.recv(&mut buf).await.unwrap();
        assert_eq!(n3, 128);
        assert!(buf[..n3].iter().all(|&b| b == 0xCC));

        let eof = queue.recv(&mut buf).await.unwrap_err();
        assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
        producer.join().unwrap();
    }

    #[tokio::test]
    async fn pump_reuses_recycled_buffer_across_idle_waits() {
        let (tx, mut rx) = mpsc::channel(2);
        let (recycle_tx, recycle_rx) = std_mpsc::sync_channel(2);

        // Seed the recycle pool with a known allocation and record its pointer.
        let seeded = Vec::with_capacity(4096);
        let seeded_ptr = seeded.as_ptr();
        recycle_tx.send(seeded).unwrap();

        let step = std::cell::Cell::new(0usize);
        let producer = std::thread::spawn(move || {
            pump_rx_loop(
                tx,
                recycle_rx,
                |_max_packets, on_packet| {
                    let cur = step.get() + 1;
                    step.set(cur);
                    // First call: empty ring (triggers `wait_rx()` and tests
                    // that `spare` preserves the seeded buffer without dropping).
                    if cur == 1 {
                        return Ok(0);
                    }
                    if cur == 2 {
                        let _ = on_packet(&[1, 2, 3, 4]);
                        return Ok(1);
                    }
                    Ok(0)
                },
                || {
                    if step.get() == 1 {
                        Ok(())
                    } else {
                        Err(io::Error::new(io::ErrorKind::UnexpectedEof, "done"))
                    }
                },
            );
        });

        let batch = rx.recv().await.expect("received batch");
        assert_eq!(
            batch.as_ptr(),
            seeded_ptr,
            "pump must preserve and reuse the recycled buffer across idle waits"
        );
        drop(rx);
        producer.join().unwrap();
    }
}
