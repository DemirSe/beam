//! Micro-benchmark for the Vision read path.
//!
//! Feeds pre-encoded Vision blocks through the real [`VisionStream`] reader and
//! measures how fast plaintext reaches a 16 KiB caller buffer, which is what the
//! relay uses. The inner stream is an in-memory stand-in for the TLS adapter, so
//! the number covers Vision framing, the inner read hop, and the copies into
//! the caller.
//!
//! Run with: `cargo bench -p beam-core --bench vision_read`

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
mod unix_bench {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Instant;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    use beam_core::tls::stream::{RawTlsHandoff, TlsStreamError};
    use beam_core::vision::frame::{Command, encode_block};
    use beam_core::vision::stream::VisionStream;
    use rand::SeedableRng;
    use rand::rngs::SmallRng;

    const CONTENT_LEN: usize = 8000;
    const TOTAL_BYTES: usize = 256 * 1024 * 1024;
    const CALLER_BUF: usize = 16 * 1024;
    const USER_ID: [u8; 16] = [0x42; 16];

    /// In-memory stand-in for the TLS adapter: it reads wire bytes straight from
    /// its buffer, so the benchmark isolates the Vision layer.
    struct WireSource {
        wire: Vec<u8>,
        offset: usize,
    }

    impl AsyncRead for WireSource {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let remaining = &self.wire[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WireSource {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl RawTlsHandoff for WireSource {
        fn switch_read_to_raw(&mut self) {}
        fn switch_write_to_raw(&mut self) {}
        fn take_plaintext(&mut self) -> Result<Vec<u8>, TlsStreamError> {
            Ok(Vec::new())
        }
    }

    fn wire(blocks: usize) -> Vec<u8> {
        let content = [0x5au8; CONTENT_LEN];
        let mut wire = Vec::with_capacity(blocks * CONTENT_LEN);
        encode_block(&mut wire, Some(USER_ID), Command::Continue, &content, 0)
            .expect("first block");
        for _ in 1..blocks {
            encode_block(&mut wire, None, Command::Continue, &content, 0).expect("block");
        }
        wire
    }

    pub fn run() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let blocks = TOTAL_BYTES / CONTENT_LEN;
        let wire = wire(blocks);

        let elapsed = runtime.block_on(async {
            let source = WireSource { wire, offset: 0 };
            let mut vision =
                VisionStream::new(source, USER_ID, Vec::new(), SmallRng::seed_from_u64(1));
            let mut out = vec![0u8; CALLER_BUF];
            let mut read = 0usize;
            let start = Instant::now();
            while read < blocks * CONTENT_LEN {
                match vision.read(&mut out).await {
                    Ok(0) => break,
                    Ok(count) => read += count,
                    Err(error) => panic!("vision read failed: {error}"),
                }
            }
            let elapsed = start.elapsed();
            assert!(read >= blocks * CONTENT_LEN, "all blocks must arrive");
            elapsed
        });

        let mib_per_second =
            (blocks * CONTENT_LEN) as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
        let ns_per_block = elapsed.as_secs_f64() * 1e9 / blocks as f64;
        println!(
            "vision read path: {CONTENT_LEN} B content/block, {blocks} blocks, {CALLER_BUF} B caller buffer"
        );
        println!(
            "  VisionStream read  {mib_per_second:8.1} MiB/s   {ns_per_block:8.1} ns/block   {:?} total",
            elapsed
        );
    }
}

#[cfg(unix)]
fn main() {
    unix_bench::run();
}
